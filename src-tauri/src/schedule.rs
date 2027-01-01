//! Runs saved automations at the times their projects name.
//!
//! The launcher has to be open; in the tray is enough. A time that passed
//! while it was closed, or while the computer slept, is skipped rather than
//! made up: a login that was meant for 09:00 is not wanted at 14:20.

use crate::automation::Project;
use crate::errcode;
use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// A late look still runs what came due this many minutes ago.
const GRACE_MINUTES: u64 = 5;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Schedule {
    #[serde(default)]
    pub enabled: bool,
    /// The profile the runs drive. Opened for the run when it is closed.
    #[serde(default)]
    pub profile_id: String,
    /// Local time of the first run of a day, `HH:MM`.
    pub at: String,
    /// 0 = Sunday … 6 = Saturday. Empty means every day.
    #[serde(default)]
    pub days: Vec<u8>,
    /// Run again this often after `at` until midnight; 0 runs once a day.
    #[serde(default)]
    pub every_minutes: u32,
}

impl Schedule {
    pub(crate) fn has_valid_time(&self) -> bool {
        self.first_minute().is_some() && self.days.iter().all(|d| *d <= 6)
    }

    /// The last minute at or before `now` this was due in, both local.
    pub(crate) fn latest_due(&self, now: u64) -> Option<u64> {
        (now.saturating_sub(7 * DAY)..=now)
            .rev()
            .find(|m| self.is_due(*m))
    }

    fn first_minute(&self) -> Option<u32> {
        let (hours, minutes) = self.at.split_once(':')?;
        let (h, m) = (hours.parse::<u32>().ok()?, minutes.parse::<u32>().ok()?);
        (h < 24 && m < 60).then_some(h * 60 + m)
    }

    /// Refuse what would silently never run.
    pub fn check(&self) -> Result<()> {
        if !self.enabled {
            return Ok(());
        }
        if !self.has_valid_time() {
            return Err(anyhow!(errcode::code("automation.scheduleBadTime")));
        }
        if self.profile_id.is_empty() {
            return Err(anyhow!(errcode::code("automation.scheduleNeedsProfile")));
        }
        Ok(())
    }

    fn is_due(&self, local_minute: u64) -> bool {
        let Some(first) = self.first_minute() else {
            return false;
        };
        // 1 January 1970 was a Thursday.
        let weekday = ((local_minute / DAY + 4) % 7) as u8;
        let minute = (local_minute % DAY) as u32;
        self.enabled
            && (self.days.is_empty() || self.days.contains(&weekday))
            && match minute.checked_sub(first) {
                Some(0) => true,
                Some(after) => self.every_minutes > 0 && after % self.every_minutes == 0,
                None => false,
            }
    }
}

/// Minutes in a day.
const DAY: u64 = 24 * 60;

/// What this computer's clock shows at a unix minute, in minutes since the
/// start of 1970. SQLite's, because the standard library has no time zones and
/// SQLite is already linked.
///
/// shortcut: Windows reads the time zone once per process, so after moving the
/// computer to another zone the launcher has to be restarted.
pub(crate) fn local(unix_minute: u64) -> Result<u64> {
    let db = rusqlite::Connection::open_in_memory()?;
    let seconds: i64 = db.query_row(
        "select cast(strftime('%s', ?1, 'unixepoch', 'localtime') as integer)",
        [i64::try_from(unix_minute * 60)?],
        |row| row.get(0),
    )?;
    Ok(u64::try_from(seconds)? / 60)
}

pub(crate) fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// The minutes to look at, given the last one already looked at.
fn minutes_to_check(last: u64, now: u64) -> std::ops::RangeInclusive<u64> {
    (last + 1).max(now.saturating_sub(GRACE_MINUTES))..=now
}

/// The local minutes that passed after `before` and up to `now`. More of them
/// than of unix minutes when summer time starts, so what was due in the hour
/// that does not exist still runs.
fn local_minutes(before: u64, now: u64) -> std::ops::RangeInclusive<u64> {
    (before + 1).max(now.saturating_sub(60 + GRACE_MINUTES))..=now
}

/// Whether a run due at `minute` already happened: the clock shows the same
/// hour twice when summer time ends, or was set back a little.
fn already_ran(last: Option<&u64>, minute: u64) -> bool {
    last.is_some_and(|last| (minute..minute + 120).contains(last))
}

/// How a scheduled run ended. Kept until the launcher closes.
#[derive(Debug, Clone, Serialize)]
pub struct LastRun {
    /// When it started, in unix seconds.
    pub at: u64,
    pub ok: bool,
    /// Why it was not a success.
    pub error: Option<String>,
}

fn last_runs_map() -> &'static Mutex<HashMap<String, LastRun>> {
    static M: OnceLock<Mutex<HashMap<String, LastRun>>> = OnceLock::new();
    M.get_or_init(Default::default)
}

/// The last scheduled run of each project, by project id.
pub fn last_runs() -> HashMap<String, LastRun> {
    last_runs_map()
        .lock()
        .map(|m| m.clone())
        .unwrap_or_default()
}

/// Projects whose scheduled run has not ended, so a run longer than its
/// interval is not started a second time.
fn in_flight() -> &'static Mutex<HashSet<String>> {
    static S: OnceLock<Mutex<HashSet<String>>> = OnceLock::new();
    S.get_or_init(Default::default)
}

async fn run_one(project: Project, profile_id: String) {
    if !in_flight()
        .lock()
        .is_ok_and(|mut s| s.insert(project.id.clone()))
    {
        return;
    }
    let at = unix_seconds();
    let result = crate::runner::run_scheduled(&project.id, &profile_id).await;
    let (ok, error) = match result {
        Ok(None) => return finished(&project.id),
        Ok(Some(report)) => {
            let step = report.steps.iter().rev().find_map(|s| s.error.clone());
            (report.ok, step.or(report.stopped_because))
        }
        Err(e) => (false, Some(e.to_string())),
    };
    if let Ok(mut map) = last_runs_map().lock() {
        let error = error.filter(|_| !ok);
        map.insert(project.id.clone(), LastRun { at, ok, error });
    }
    finished(&project.id);
    crate::notify_store_changed("automation");
}

fn finished(project_id: &str) {
    if let Ok(mut set) = in_flight().lock() {
        set.remove(project_id);
    }
}

/// `ran` holds the local minute each project was last due in.
fn start_due(unix: std::ops::RangeInclusive<u64>, ran: &mut HashMap<String, u64>) -> Result<()> {
    let minutes = local_minutes(local(unix.start() - 1)?, local(*unix.end())?);
    for project in crate::automation::list()? {
        let due = project.run.schedule.as_ref().and_then(|s| {
            let minute = minutes.clone().rev().find(|m| s.is_due(*m))?;
            Some((minute, s.profile_id.clone()))
        });
        if let Some((minute, profile_id)) = due {
            if already_ran(ran.get(&project.id), minute) {
                continue;
            }
            ran.insert(project.id.clone(), minute);
            tauri::async_runtime::spawn(run_one(project, profile_id));
        }
    }
    Ok(())
}

pub async fn watch_loop() {
    // The minute the launcher opens in is left out, so a restart within it does
    // not run the same schedule twice.
    let mut last = unix_seconds() / 60;
    let mut ran = HashMap::new();
    loop {
        tokio::time::sleep(Duration::from_secs(15)).await;
        let now = unix_seconds() / 60;
        let minutes = minutes_to_check(last, now);
        // Also when the clock was set back: wait from the new time on.
        last = now;
        if minutes.is_empty() {
            continue;
        }
        if let Err(e) = start_due(minutes, &mut ran) {
            eprintln!("[launcher] schedules not checked: {e:#}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A local minute on the first such weekday of 1970.
    fn at(weekday: u64, hour: u64, minute: u64) -> u64 {
        (weekday + 3) % 7 * DAY + hour * 60 + minute
    }

    fn schedule(time: &str, days: &[u8], every_minutes: u32) -> Schedule {
        Schedule {
            enabled: true,
            profile_id: "p".into(),
            at: time.into(),
            days: days.into(),
            every_minutes,
        }
    }

    #[test]
    fn a_daily_schedule_is_due_at_its_minute_only() {
        let s = schedule("09:30", &[], 0);
        assert!(s.is_due(at(0, 9, 30)));
        assert!(s.is_due(at(6, 9, 30)));
        assert!(!s.is_due(at(0, 9, 31)));
        assert!(!s.is_due(at(0, 9, 29)));
        let off = Schedule {
            enabled: false,
            ..s
        };
        assert!(!off.is_due(at(0, 9, 30)));
    }

    #[test]
    fn a_repeating_schedule_starts_at_its_time_and_keeps_to_its_days() {
        let s = schedule("09:30", &[1, 2], 60);
        assert!(s.is_due(at(1, 9, 30)));
        assert!(s.is_due(at(2, 23, 30)));
        assert!(!s.is_due(at(1, 8, 30)), "not before the first run");
        assert!(!s.is_due(at(1, 10, 0)));
        assert!(!s.is_due(at(3, 9, 30)));
    }

    #[test]
    fn a_schedule_that_could_never_run_is_refused() {
        for time in ["", "9", "24:00", "09:60", "aa:bb"] {
            assert!(schedule(time, &[], 0).check().is_err(), "{time:?}");
        }
        assert!(schedule("09:30", &[7], 0).check().is_err());
        let mut s = schedule("09:30", &[0, 6], 0);
        assert!(s.check().is_ok());
        s.profile_id.clear();
        assert!(s.check().is_err());
        s.enabled = false;
        assert!(s.check().is_ok(), "one that is off may be half filled in");
    }

    #[test]
    fn a_late_look_catches_up_a_few_minutes_and_never_repeats_one() {
        assert_eq!(minutes_to_check(100, 101), 101..=101);
        assert_eq!(minutes_to_check(100, 103), 101..=103);
        assert!(minutes_to_check(100, 100).is_empty());
        assert!(minutes_to_check(100, 90).is_empty(), "the clock went back");
        // Eight hours asleep: only the last few minutes.
        assert_eq!(minutes_to_check(100, 580), 575..=580);
    }

    #[test]
    fn a_change_of_the_clock_neither_skips_nor_repeats_a_run() {
        let s = schedule("02:30", &[], 0);
        // Summer time starts: 01:59 is followed by 03:00.
        assert!(local_minutes(at(0, 1, 59), at(0, 3, 0)).any(|m| s.is_due(m)));
        // It ends: 02:59 is followed by 02:00, and 02:30 comes round again.
        assert!(local_minutes(at(0, 2, 59), at(0, 2, 0)).is_empty());
        assert!(already_ran(Some(&at(0, 2, 30)), at(0, 2, 30)));
        assert!(!already_ran(Some(&at(0, 2, 30)), at(1, 2, 30)));
        assert!(!already_ran(Some(&at(0, 2, 30)), at(0, 2, 45)));
        assert!(!already_ran(None, at(0, 2, 30)));
    }

    #[test]
    fn local_time_is_within_a_day_of_utc_and_moves_with_it() {
        let now = unix_seconds() / 60;
        assert!(local(now).unwrap().abs_diff(now) <= DAY);
        assert_eq!(local(now).unwrap() + 1, local(now + 1).unwrap());
    }
}

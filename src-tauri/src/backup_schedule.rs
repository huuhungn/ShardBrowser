//! Backs up every profile to a folder by itself, at the times the operator set.
//!
//! The launcher has to be open. Unlike a scheduled automation, a time that
//! passed while it was closed is made up at the next start: a late backup is
//! still a backup. A profile whose browser is open waits until it is closed.
//!
//! A new file only counts, and only pushes out an older one, after it was read
//! back from the folder and restored in full into a throwaway place.

use crate::profile::{self, ProfileErrorKind};
use crate::schedule::{local, unix_seconds, Schedule};
use crate::{errcode, store};
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, UNIX_EPOCH};
use zeroize::Zeroizing;

const SUFFIX: &str = ".shxbak";
/// A file that was not restored on trial yet. Never taken for a backup.
const UNPROVEN: &str = ".shxbak.part";
const MAX_KEEP: u32 = 100;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Config {
    enabled: bool,
    folder: String,
    /// Local time, `HH:MM`.
    at: String,
    /// 0 = Sunday … 6 = Saturday. Empty means every day.
    days: Vec<u8>,
    /// How many backups of one profile stay.
    keep: u32,
    /// Sealed as the two-factor keys are, never in the clear.
    passphrase: Option<String>,
    /// Everything is due since this moment, in unix seconds.
    asked_at: u64,
    done: BTreeMap<String, Done>,
}

/// The last attempt at one profile.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
struct Done {
    /// In unix seconds.
    at: u64,
    /// The newest proven file, by name, and when it was made.
    file: Option<String>,
    file_at: u64,
    /// SHA-256 of that file, hex.
    sha256: String,
    /// What the profile looked like then, to leave one that did not change alone.
    source: String,
    error: Option<String>,
}

impl Config {
    fn load() -> Result<Self> {
        store::read_json_or_default(&store::backup_schedule_path()?)
    }

    fn save(&self) -> Result<()> {
        let path = store::backup_schedule_path()?;
        let body = serde_json::to_string_pretty(self)?;
        profile::atomic_write(&path, body.as_bytes()).map_err(|e| {
            // The cause names a new temporary file each time, and a problem that
            // reads differently every minute makes the window reload.
            eprintln!("[launcher] backup schedule not saved: {e:#}");
            let folder = path.parent().unwrap_or(&path).display().to_string();
            anyhow!(errcode::code_with(
                "migrate.notWritable",
                &[("path", &folder)]
            ))
        })
    }

    fn schedule(&self) -> Schedule {
        Schedule {
            enabled: true,
            profile_id: String::new(),
            at: self.at.clone(),
            days: self.days.clone(),
            every_minutes: 0,
        }
    }

    /// Whether a pass begun with `self` may still write where `now` points.
    fn same_target(&self, now: &Config) -> bool {
        now.enabled && self.folder == now.folder && self.passphrase == now.passphrase
    }
}

fn lock() -> MutexGuard<'static, ()> {
    static L: Mutex<()> = Mutex::new(());
    L.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn wake() -> &'static tokio::sync::Notify {
    static N: tokio::sync::Notify = tokio::sync::Notify::const_new();
    &N
}

/// What the pass under way, or the last one, has to tell.
#[derive(Debug, Clone, Default, PartialEq)]
struct Status {
    running: bool,
    /// Why no profile at all can be backed up.
    problem: Option<String>,
    /// Profiles that were open or busy.
    waiting: usize,
}

fn status() -> MutexGuard<'static, Status> {
    static S: Mutex<Status> = Mutex::new(Status {
        running: false,
        problem: None,
        waiting: 0,
    });
    S.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Shown from the first profile that is really packed, and not for a look that
/// finds every profile still open: the window reloads its lists each time.
fn show_running() {
    if !std::mem::replace(&mut status().running, true) {
        crate::notify_store_changed("backups");
    }
}

#[derive(Debug, Serialize)]
pub struct Failure {
    name: String,
    error: String,
}

/// What the Settings page shows. Never the passphrase.
#[derive(Debug, Serialize)]
pub struct View {
    enabled: bool,
    folder: String,
    at: String,
    days: Vec<u8>,
    keep: u32,
    has_passphrase: bool,
    running: bool,
    problem: Option<String>,
    waiting: usize,
    /// Profiles that have a proven backup, and when the newest was made.
    backed_up: usize,
    last_at: Option<u64>,
    failed: Vec<Failure>,
}

fn view() -> Result<View> {
    let config = {
        let _lock = lock();
        Config::load()?
    };
    let names: BTreeMap<String, String> = profile::list_all()?
        .into_iter()
        .map(|p| (p.id, p.name))
        .collect();
    let done: Vec<(&String, &Done)> = config
        .done
        .iter()
        .filter_map(|(id, done)| Some((names.get(id)?, done)))
        .collect();
    let now = status().clone();
    Ok(View {
        enabled: config.enabled,
        folder: config.folder.clone(),
        at: if config.at.is_empty() {
            "03:00".into()
        } else {
            config.at.clone()
        },
        days: config.days.clone(),
        keep: if config.keep == 0 { 7 } else { config.keep },
        has_passphrase: config.passphrase.is_some(),
        running: now.running,
        problem: now.problem.filter(|_| config.enabled),
        waiting: if config.enabled { now.waiting } else { 0 },
        backed_up: done.iter().filter(|(_, d)| d.file.is_some()).count(),
        last_at: done
            .iter()
            .filter(|(_, d)| d.file.is_some())
            .map(|(_, d)| d.file_at)
            .max(),
        failed: done
            .iter()
            .filter_map(|(name, d)| {
                Some(Failure {
                    name: name.to_string(),
                    error: d.error.clone()?,
                })
            })
            .collect(),
    })
}

/// The folder, if it is one for backups. Not made when it is missing: that is
/// an external disk that is not plugged in, or a mistake.
fn find_folder(folder: &str) -> Result<PathBuf> {
    let refuse = |key: &str| anyhow!(errcode::code_with(key, &[("path", folder)]));
    let path = Path::new(folder);
    if !path.is_absolute() || !path.is_dir() {
        return Err(refuse("backupSchedule.folderMissing"));
    }
    let real = path.canonicalize()?;
    for own in [store::data_root()?, store::config_root()?] {
        if real.starts_with(own.canonicalize()?) {
            return Err(refuse("backupSchedule.folderIsOurs"));
        }
    }
    Ok(path.to_path_buf())
}

/// [`find_folder`], and a file can be written there.
fn usable_folder(folder: &str) -> Result<PathBuf> {
    let path = find_folder(folder)?;
    crate::migrate::writable(&path)?;
    Ok(path)
}

fn seal_passphrase(plain: &str) -> Result<String> {
    if plain.chars().count() < shardx_core::passphrase::MIN_PASSPHRASE_LEN {
        return Err(anyhow!(errcode::code("backupSchedule.passphraseTooShort")));
    }
    crate::two_factor::seal(plain.as_bytes())
        .map_err(|_| anyhow!(errcode::code("backupSchedule.passphraseNotKept")))
}

fn open_passphrase(config: &Config) -> Result<Zeroizing<String>> {
    config
        .passphrase
        .as_ref()
        .and_then(|sealed| STANDARD.decode(sealed).ok())
        .and_then(|blob| crate::two_factor::unseal(&blob))
        .and_then(|plain| String::from_utf8(plain).ok())
        .map(Zeroizing::new)
        .ok_or_else(|| anyhow!(errcode::code("backupSchedule.passphraseLost")))
}

#[derive(Debug, Deserialize)]
pub struct Change {
    enabled: bool,
    folder: String,
    at: String,
    days: Vec<u8>,
    keep: u32,
    /// None keeps the one there is.
    passphrase: Option<String>,
}

fn apply(change: Change) -> Result<()> {
    let _lock = lock();
    let old = Config::load()?;
    let mut new = Config {
        enabled: change.enabled,
        folder: change.folder,
        at: change.at,
        days: change.days,
        keep: change.keep.clamp(1, MAX_KEEP),
        ..old.clone()
    };
    if !new.schedule().has_valid_time() {
        return Err(anyhow!(errcode::code("automation.scheduleBadTime")));
    }
    if let Some(passphrase) = &change.passphrase {
        new.passphrase = Some(seal_passphrase(passphrase)?);
    }
    if new.enabled {
        usable_folder(&new.folder)?;
        open_passphrase(&new)?;
    } else {
        // Not kept longer than it is needed.
        new.passphrase = None;
    }
    // Another folder, or files the new passphrase does not open: start over.
    if new.folder != old.folder || change.passphrase.is_some() {
        new.done.clear();
        new.asked_at = unix_seconds();
    }
    new.save()
}

/// Local time for a file name, `YYYYMMDD-HHMMSS`.
fn stamp(unix: u64) -> Result<String> {
    Ok(rusqlite::Connection::open_in_memory()?.query_row(
        "select strftime('%Y%m%d-%H%M%S', ?1, 'unixepoch', 'localtime')",
        [i64::try_from(unix)?],
        |row| row.get(0),
    )?)
}

fn file_name(profile_name: &str, stamp: &str, id: &str) -> String {
    let safe: String = profile_name
        .chars()
        .map(|c| {
            if c.is_control() || r#"/\<>:"|?*"#.contains(c) {
                '_'
            } else {
                c
            }
        })
        .take(60)
        .collect();
    format!("{} {stamp} {id}{SUFFIX}", safe.trim())
}

/// The time stamp of a file [`file_name`] named for this profile.
fn stamp_in<'a>(name: &'a str, id: &str, suffix: &str) -> Option<&'a str> {
    let rest = name
        .strip_suffix(suffix)?
        .strip_suffix(id)?
        .strip_suffix(' ')?;
    let stamp = rest.get(rest.len().checked_sub(15)?..)?;
    let (day, time) = stamp.split_once('-')?;
    let digits = |s: &str, n| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    (digits(day, 8) && digits(time, 6)).then_some(stamp)
}

/// Leave the `keep` newest backups of a profile, `newest` among them whatever
/// the clock says. A file stamped after `limit` was made while the clock was
/// ahead: it goes first, or it would take the place of every newer one. Touches
/// nothing this module did not name.
fn prune(folder: &Path, id: &str, keep: u32, newest: &str, limit: &str) -> Result<()> {
    let mut old: Vec<(bool, String, PathBuf)> = Vec::new();
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if stamp_in(&name, id, UNPROVEN).is_some() {
            // Left by a launcher that was ended while it wrote.
            let _ = std::fs::remove_file(entry.path());
        } else if let Some(stamp) = stamp_in(&name, id, SUFFIX).filter(|_| name != newest) {
            old.push((stamp <= limit, stamp.to_string(), entry.path()));
        }
    }
    old.sort_by(|a, b| b.cmp(a));
    for (_, _, path) in old.into_iter().skip(keep.saturating_sub(1) as usize) {
        std::fs::remove_file(path)?;
    }
    Ok(())
}

/// Changes whenever the profile, its proxy or a file of its browser does: how
/// many files there are, and when the newest was written.
fn source_of(record: &str, udd: &Path) -> Result<String> {
    fn walk(dir: &Path, newest: &mut u128, count: &mut u64) -> std::io::Result<()> {
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let meta = entry.metadata()?;
            if meta.is_dir() {
                walk(&entry.path(), newest, count)?;
                continue;
            }
            *count += 1;
            *newest = (*newest).max(nanos(&meta));
        }
        Ok(())
    }
    fn nanos(meta: &std::fs::Metadata) -> u128 {
        let since = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok());
        since.map_or(0, |d| d.as_nanos())
    }
    let (mut newest, mut count) = (0, 0);
    walk(udd, &mut newest, &mut count)?;
    let record = Sha256::digest(record.as_bytes());
    Ok(format!("{record:x}-{newest}-{count}"))
}

/// Where backups are restored on trial: beside the settings, and readable by
/// this user only, since it holds a whole profile for a moment.
fn trial_dir() -> Result<PathBuf> {
    let dir = store::config_root()?.join("backup-check");
    if dir.exists() {
        std::fs::remove_dir_all(&dir)?;
    }
    std::fs::create_dir(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir)
}

/// Restore `file` into a throwaway folder and compare what came out.
fn prove(file: &Path, passphrase: &str, plaintext_bytes: u64, record: &str) -> Result<()> {
    let dir = trial_dir()?;
    let out = dir.join("profile");
    let restored = shardx_core::backup_file::restore(file, &out, passphrase).and_then(|got| {
        anyhow::ensure!(
            got.plaintext_bytes == plaintext_bytes && got.record.is_some_and(|r| r.0 == record),
            "the restored copy differs"
        );
        Ok(())
    });
    let _ = std::fs::remove_dir_all(&dir);
    restored.map_err(|e| {
        anyhow!(errcode::code_with(
            "backupSchedule.notRestorable",
            &[("error", &format!("{e:#}"))]
        ))
    })
}

struct Job {
    id: String,
    name: String,
    folder: PathBuf,
    passphrase: Zeroizing<String>,
    last: Option<Done>,
}

/// Back one profile up. None when it is in use; then it is tried again soon.
/// The older files stay: see [`record_done`].
fn back_up(job: &Job) -> Result<Option<Done>> {
    let Some(turn) = crate::runner::try_turn(&job.id) else {
        return Ok(None);
    };
    let claim = match profile::begin_profile_backup(&job.id) {
        Ok(claim) => claim,
        Err(e) => {
            return match profile::profile_error_kind(&e) {
                Some(ProfileErrorKind::Running | ProfileErrorKind::Busy) => Ok(None),
                _ => Err(e),
            }
        }
    };
    if !profile::path_for(&job.id)?.exists() {
        // Deleted since the list was read.
        return Ok(None);
    }
    let at = unix_seconds();
    let udd = profile::user_data_dir(&job.id)?;
    let record = crate::backup_cmd::record_of(&job.id)?;
    if let Some(last) = &job.last {
        let intact = |file: &String| {
            shardx_core::backup_file::inspect(&job.folder.join(file))
                .is_ok_and(|info| info.sha256 == last.sha256)
        };
        if last.source == source_of(&record, &udd)? && last.file.as_ref().is_some_and(intact) {
            return Ok(Some(Done {
                at,
                error: None,
                ..last.clone()
            }));
        }
    }
    // Before the long work, and only now: while a profile stays open this is
    // reached once a minute, and must not write to the disk each time.
    crate::migrate::writable(&job.folder)?;
    {
        // What cannot be written down would be made again and again.
        let _lock = lock();
        Config::load()?.save()?;
    }
    show_running();
    let sealed =
        shardx_core::backup_file::seal_profile(&job.id, &udd, &job.passphrase, Some(&record))?;
    // After the packing, which can itself touch the browser's databases.
    let source = source_of(&record, &udd)?;
    // The browser may start again: what follows works on the copy.
    drop(claim);
    drop(turn);

    let name = file_name(&job.name, &stamp(at)?, &job.id);
    let fresh = job.folder.join(format!("{name}.part"));
    let _ = std::fs::remove_file(&fresh);
    let written = crate::migrate::write_new(&fresh, &sealed.bytes)
        .with_context(|| {
            errcode::code_with(
                "migrate.notWritable",
                &[("path", &job.folder.display().to_string())],
            )
        })
        .and_then(|()| {
            let bytes = sealed.info.plaintext_bytes;
            prove(&fresh, &job.passphrase, bytes, &record)
        })
        .and_then(|()| {
            Ok(crate::durable::replace_file(
                &fresh,
                &job.folder.join(&name),
            )?)
        });
    if let Err(e) = written {
        let _ = std::fs::remove_file(&fresh);
        return Err(e);
    }
    Ok(Some(Done {
        at,
        file: Some(name),
        file_at: at,
        sha256: sealed.info.sha256,
        source,
        error: None,
    }))
}

/// Write down what came of one profile, and only then let go of its oldest
/// files. False when the settings changed so that the rest is not wanted.
fn record_done(config: &Config, folder: &Path, id: &str, done: Done) -> Result<bool> {
    let _lock = lock();
    let mut now = Config::load()?;
    if !config.same_target(&now) {
        return Ok(false);
    }
    now.done.insert(id.into(), done.clone());
    now.save()?;
    if let (Some(newest), None) = (&done.file, &done.error) {
        // A day of room, for the change from summer time.
        let limit = stamp(done.at + 24 * 60 * 60)?;
        if let Err(e) = prune(folder, id, now.keep, newest, &limit) {
            eprintln!("[launcher] old backups not removed: {e:#}");
        }
    }
    Ok(true)
}

/// Whether a profile last tried at `done` is due again. A moment from the
/// future was noted while the clock was wrong, and tells nothing.
fn is_due(done: Option<&Done>, now: u64, asked_at: u64, due_minute: u64) -> Result<bool> {
    let Some(done) = done else { return Ok(true) };
    Ok(done.at > now
        || (done.at < asked_at && asked_at <= now)
        || local(done.at / 60)? < due_minute)
}

/// Back up what is due. Answers how many profiles are still waiting.
async fn pass(config: &Config, due_minute: u64) -> Result<usize> {
    let now = unix_seconds();
    let mut due = Vec::new();
    for p in profile::list_all()? {
        if is_due(config.done.get(&p.id), now, config.asked_at, due_minute)? {
            due.push(p);
        }
    }
    if due.is_empty() {
        return Ok(0);
    }
    let folder = find_folder(&config.folder)?;
    let passphrase = open_passphrase(config)?;
    let mut waiting = 0;
    for p in due {
        if crate::migrate::in_progress() {
            waiting += 1;
            continue;
        }
        let job = Job {
            last: config.done.get(&p.id).cloned(),
            folder: folder.clone(),
            passphrase: passphrase.clone(),
            id: p.id,
            name: p.name,
        };
        let (job, result) = tokio::task::spawn_blocking(move || {
            let result = back_up(&job);
            (job, result)
        })
        .await?;
        let done = match result {
            Ok(Some(done)) => done,
            Ok(None) => {
                waiting += 1;
                continue;
            }
            Err(e) => {
                // A disk unplugged meanwhile is not this profile's fault: all
                // that is left goes on when it is back.
                usable_folder(&config.folder)?;
                Done {
                    at: unix_seconds(),
                    error: Some(format!("{e:#}")),
                    ..job.last.unwrap_or_default()
                }
            }
        };
        if !record_done(config, &folder, &job.id, done)? {
            return Ok(0);
        }
    }
    Ok(waiting)
}

pub async fn watch_loop() {
    // Left by a launcher that was ended during a trial restore.
    if let Ok(root) = store::config_root() {
        let _ = std::fs::remove_dir_all(root.join("backup-check"));
    }
    // What the last pass finished; until something else is due the profiles
    // are not even listed.
    let mut settled = None;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(60)) => {}
            _ = wake().notified() => settled = None,
        }
        let look = || -> Result<Option<(Config, u64)>> {
            let _lock = lock();
            let config = Config::load()?;
            if !config.enabled || crate::migrate::in_progress() {
                return Ok(None);
            }
            let due = config.schedule().latest_due(local(unix_seconds() / 60)?);
            Ok(due.map(|due| (config, due)))
        };
        let (waiting, problem) = match look() {
            Ok(None) => continue,
            Ok(Some((config, due))) => {
                let key = (config.asked_at, due);
                if settled == Some(key) {
                    continue;
                }
                match pass(&config, due).await {
                    Ok(0) => {
                        settled = Some(key);
                        (0, None)
                    }
                    Ok(waiting) => (waiting, None),
                    Err(e) => (0, Some(format!("{e:#}"))),
                }
            }
            Err(e) => (0, Some(format!("{e:#}"))),
        };
        let now = Status {
            running: false,
            problem,
            waiting,
        };
        // Not every minute while a profile stays open: the window reloads its lists.
        if std::mem::replace(&mut *status(), now.clone()) != now {
            crate::notify_store_changed("backups");
        }
    }
}

// Off the window's thread: the folder may be on a share that does not answer.
#[tauri::command(async)]
pub fn backup_schedule_get() -> Result<View, String> {
    view().map_err(|e| format!("{e:#}"))
}

#[tauri::command(async)]
pub fn backup_schedule_set(change: Change) -> Result<View, String> {
    apply(change).map_err(|e| format!("{e:#}"))?;
    *status() = Status::default();
    wake().notify_one();
    backup_schedule_get()
}

/// Everything is due now, the failed ones too.
#[tauri::command(async)]
pub fn backup_schedule_run_now() -> Result<(), String> {
    let asked = || -> Result<()> {
        let _lock = lock();
        let mut config = Config::load()?;
        usable_folder(&config.folder)?;
        config.asked_at = unix_seconds();
        config.save()
    };
    asked().map_err(|e| format!("{e:#}"))?;
    wake().notify_one();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PASSPHRASE: &str = "correct horse";

    /// Stores of its own, with one profile bound to a proxy.
    struct Rig {
        temp: tempfile::TempDir,
        _lifecycle: MutexGuard<'static, ()>,
        _config: MutexGuard<'static, ()>,
    }

    impl Drop for Rig {
        fn drop(&mut self) {
            store::set_data_root(None);
            store::set_config_root(None);
        }
    }

    impl Rig {
        fn new() -> Self {
            let config = store::config_root_test_lock()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let lifecycle = profile::lifecycle_test_guard();
            let temp = tempfile::tempdir().unwrap();
            store::set_config_root(Some(temp.path().join("config")));
            store::set_data_root(Some(temp.path().join("data")));
            std::fs::create_dir(temp.path().join("backups")).unwrap();
            Rig {
                temp,
                _lifecycle: lifecycle,
                _config: config,
            }
        }

        fn folder(&self) -> PathBuf {
            self.temp.path().join("backups")
        }

        fn files(&self) -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(self.folder())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }

        fn change(&self, passphrase: Option<&str>) -> Change {
            Change {
                enabled: true,
                folder: self.folder().display().to_string(),
                at: "03:00".into(),
                days: vec![],
                keep: 2,
                passphrase: passphrase.map(Into::into),
            }
        }
    }

    fn add_profile(name: &str) -> String {
        let proxy = serde_json::from_value(json!({
            "name": "Exit", "kind": "socks5", "host": "192.0.2.1", "port": 1080,
            "username": "u", "password": "proxy-password"
        }))
        .unwrap();
        let proxy = crate::proxy::upsert_dedup(proxy).unwrap();
        let mut stored: profile::StoredProfile = serde_json::from_value(json!({
            "name": name, "notes": "kept",
            "launch": { "restore_session": true, "extra_args": "--no-sandbox" },
            "_meta": { "proxy_id": proxy.id, "tags": ["shop"] }
        }))
        .unwrap();
        profile::save_raw(&mut stored).unwrap();
        let udd = profile::user_data_dir(&stored.meta.id).unwrap();
        std::fs::create_dir_all(udd.join("Default")).unwrap();
        std::fs::write(udd.join("Default/Preferences"), b"{}").unwrap();
        stored.meta.id
    }

    fn job(rig: &Rig, id: &str, last: Option<Done>) -> Job {
        Job {
            id: id.into(),
            name: "Shop: 1".into(),
            folder: rig.folder(),
            passphrase: Zeroizing::new(PASSPHRASE.into()),
            last,
        }
    }

    #[test]
    fn a_missed_time_is_still_due_and_a_done_one_is_not() {
        let daily = Config {
            at: "03:00".into(),
            ..Default::default()
        }
        .schedule();
        let day = 20_000 * 24 * 60;
        assert_eq!(daily.latest_due(day + 14 * 60), Some(day + 3 * 60));
        assert_eq!(daily.latest_due(day + 60), Some(day - 21 * 60));
        // 20 000 days after 1 January 1970 is a Friday: Sunday was five days before.
        let weekly = Config {
            at: "03:00".into(),
            days: vec![0],
            ..Default::default()
        }
        .schedule();
        let sunday = day - 5 * 24 * 60 + 3 * 60;
        assert_eq!(weekly.latest_due(day + 14 * 60), Some(sunday));

        let now = 1_800_000_000;
        let due = local(now / 60).unwrap();
        let at = |at| Done {
            at,
            ..Default::default()
        };
        assert!(is_due(None, now, 0, due).unwrap());
        assert!(is_due(Some(&at(now - 120)), now, 0, due).unwrap());
        assert!(!is_due(Some(&at(now)), now, 0, due).unwrap());
        assert!(is_due(Some(&at(now - 1)), now, now, due - 60).unwrap());
        // Tried while the clock was a year ahead.
        assert!(is_due(Some(&at(now + 31_536_000)), now, 0, due).unwrap());
    }

    #[test]
    fn only_the_oldest_files_of_the_same_profile_are_removed() {
        let dir = tempfile::tempdir().unwrap();
        let put = |name: &str| std::fs::write(dir.path().join(name), b"x").unwrap();
        let old: Vec<String> = ["20270101-030000", "20270102-030000", "20270103-030000"]
            .iter()
            .map(|stamp| file_name("Shop a/b", stamp, "id-1"))
            .collect();
        assert_eq!(old[0], "Shop a_b 20270101-030000 id-1.shxbak");
        old.iter().for_each(|name| put(name));
        let others = [
            file_name("Shop a/b", "20200101-030000", "id-2"),
            "Shop a_b.shxbak".to_string(),
            "holiday 2020 id-1.shxbak".to_string(),
            "notes id-1.shxbak.part".to_string(),
        ];
        others.iter().for_each(|name| put(name));
        put("Shop a_b 20270104-030000 id-1.shxbak.part");
        // The clock was set back: the newest file has the oldest name.
        let newest = file_name("Shop", "20260101-030000", "id-1");
        put(&newest);

        // Of the others the newest stays, but not one from a clock a year ahead.
        put(&file_name("Shop", "20280103-030000", "id-1"));
        prune(dir.path(), "id-1", 2, &newest, "20270105-030000").unwrap();
        let mut left: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        left.sort();
        let mut want = others.to_vec();
        want.extend([newest, old[2].clone()]);
        want.sort();
        assert_eq!(left, want);
    }

    #[test]
    fn a_backup_is_proven_then_left_alone_until_the_profile_changes() {
        let rig = Rig::new();
        let id = add_profile("Shop: 1".replace(':', "").as_str());
        let first = back_up(&job(&rig, &id, None)).unwrap().unwrap();
        let name = first.file.clone().unwrap();
        assert_eq!(rig.files(), std::slice::from_ref(&name));
        assert!(name.starts_with("Shop_ 1 ") && name.ends_with(&format!(" {id}.shxbak")));
        assert!(!store::config_root().unwrap().join("backup-check").exists());

        let again = back_up(&job(&rig, &id, Some(first.clone())))
            .unwrap()
            .unwrap();
        assert_eq!(
            (again.file, again.file_at),
            (first.file.clone(), first.file_at)
        );
        // Gone from the folder: made again, though the profile is the same.
        std::fs::remove_file(rig.folder().join(&name)).unwrap();
        back_up(&job(&rig, &id, Some(first.clone()))).unwrap();
        assert_eq!(rig.files().len(), 1);

        let preferences = profile::user_data_dir(&id)
            .unwrap()
            .join("Default/Preferences");
        std::fs::write(preferences, b"{\"changed\":1}").unwrap();
        // The new file does not restore (here: there is no place to try it): the
        // old one stays, and no half of a new one.
        let name = rig.files().remove(0);
        let trial = store::config_root().unwrap().join("backup-check");
        std::fs::write(&trial, b"in the way").unwrap();
        assert!(back_up(&job(&rig, &id, Some(first.clone()))).is_err());
        assert_eq!(rig.files(), [name]);
        std::fs::remove_file(&trial).unwrap();
        let second = back_up(&job(&rig, &id, Some(first.clone())))
            .unwrap()
            .unwrap();
        assert_ne!(second.source, first.source);

        // So does a new password of its proxy, which is in no file of the profile.
        let bound = profile::load_raw(&id).unwrap().meta.proxy_id.unwrap();
        let mut proxy = crate::proxy::get(&bound).unwrap().unwrap();
        proxy.password = "another".into();
        crate::proxy::upsert(proxy).unwrap();
        let third = back_up(&job(&rig, &id, Some(second.clone())))
            .unwrap()
            .unwrap();
        assert_ne!(third.source, second.source);

        // And a file that is there but cut short.
        let file = rig.folder().join(third.file.as_ref().unwrap());
        std::fs::write(&file, b"").unwrap();
        let fourth = back_up(&job(&rig, &id, Some(third))).unwrap().unwrap();
        assert!(
            std::fs::metadata(rig.folder().join(fourth.file.unwrap()))
                .unwrap()
                .len()
                > 0
        );

        // In use: not an error, and tried again later.
        let claim = profile::begin_profile_backup(&id).unwrap();
        assert!(back_up(&job(&rig, &id, None)).unwrap().is_none());
        drop(claim);
        let turn = crate::runner::try_turn(&id).unwrap();
        assert!(back_up(&job(&rig, &id, None)).unwrap().is_none());
        drop(turn);
    }

    #[test]
    fn a_file_that_does_not_restore_is_not_a_backup() {
        let rig = Rig::new();
        let id = add_profile("Shop");
        let done = back_up(&job(&rig, &id, None)).unwrap().unwrap();
        let file = rig.folder().join(done.file.unwrap());
        let good = std::fs::read(&file).unwrap();
        for damaged in [&good[..good.len() - 1], &good[..40]] {
            std::fs::write(&file, damaged).unwrap();
            let error = prove(&file, PASSPHRASE, 1, "").unwrap_err().to_string();
            assert!(
                errcode::has_code(&error, "backupSchedule.notRestorable"),
                "{error}"
            );
        }
        std::fs::write(&file, &good).unwrap();
        assert!(
            prove(&file, PASSPHRASE, 1, "").is_err(),
            "not what was packed"
        );
        assert!(!store::config_root().unwrap().join("backup-check").exists());

        let mut lost = job(&rig, &id, None);
        lost.folder = rig.folder().join("unplugged");
        let error = format!("{:#}", back_up(&lost).unwrap_err());
        assert!(errcode::has_code(&error, "migrate.notWritable"), "{error}");
    }

    #[test]
    fn a_backup_becomes_a_new_profile() {
        let rig = Rig::new();
        let id = add_profile("Shop");
        let done = back_up(&job(&rig, &id, None)).unwrap().unwrap();
        let file = rig.folder().join(done.file.unwrap());
        let before = profile::load_raw(&id).unwrap();

        // The original is still there: the restored one gets a name of its own.
        let name = crate::backup_cmd::restore_new(&file, PASSPHRASE).unwrap();
        assert_ne!(name, "Shop");
        profile::delete(&id).unwrap();
        std::fs::remove_file(store::proxies_path().unwrap()).unwrap();
        assert_eq!(
            crate::backup_cmd::restore_new(&file, PASSPHRASE).unwrap(),
            "Shop"
        );

        let made = profile::list_all().unwrap();
        let made = made.iter().find(|p| p.name == "Shop").unwrap();
        assert_ne!(made.id, id);
        let stored = profile::load_raw(&made.id).unwrap();
        assert_eq!(stored.config["notes"], before.config["notes"]);
        assert_eq!(stored.meta.tags, ["shop"]);
        // As an import: no switches from a file.
        assert_eq!(stored.config["launch"], json!({ "restore_session": true }));
        let proxy = crate::proxy::get(&stored.meta.proxy_id.unwrap())
            .unwrap()
            .unwrap();
        assert_eq!(proxy.password, "proxy-password");
        let udd = profile::user_data_dir(&made.id).unwrap();
        assert!(udd.join("Default/Preferences").exists());

        // A wrong passphrase leaves nothing behind.
        let count = || {
            std::fs::read_dir(store::user_data_root().unwrap())
                .unwrap()
                .count()
        };
        let had = count();
        assert!(crate::backup_cmd::restore_new(&file, "wrong horse").is_err());
        assert_eq!(count(), had);
    }

    #[test]
    fn a_backup_brings_back_both_proxies_of_a_chain() {
        let rig = Rig::new();
        let id = add_profile("Shop");
        let bound = profile::load_raw(&id).unwrap().meta.proxy_id.unwrap();
        let first = crate::proxy::parse_single("http://a:b@192.0.2.9:8080").unwrap();
        let first = crate::proxy::upsert(first).unwrap();
        crate::proxy::edit(&bound, |p, _| p.via = first.id.clone()).unwrap();
        let done = back_up(&job(&rig, &id, None)).unwrap().unwrap();
        let file = rig.folder().join(done.file.unwrap());

        std::fs::remove_file(store::proxies_path().unwrap()).unwrap();
        let name = crate::backup_cmd::restore_new(&file, PASSPHRASE).unwrap();
        let made = profile::list_all().unwrap();
        let made = made.iter().find(|p| p.name == name).unwrap();
        let meta = profile::load_raw(&made.id).unwrap().meta;
        let proxy = crate::proxy::bound_to(&meta).unwrap().unwrap();
        assert_eq!(proxy.host, "192.0.2.1");
        let hop = crate::proxy::first_hop(&proxy).unwrap().unwrap();
        assert_eq!(
            (hop.host.as_str(), hop.password.as_str()),
            ("192.0.2.9", "b")
        );

        // Backed up after the first proxy was deleted: the profile comes back,
        // and still does not go to the second proxy straight from here.
        crate::proxy::delete(&hop.id).unwrap();
        let done = back_up(&job(&rig, &made.id, None)).unwrap().unwrap();
        let file = rig.folder().join(done.file.unwrap());
        std::fs::remove_file(store::proxies_path().unwrap()).unwrap();
        let name = crate::backup_cmd::restore_new(&file, PASSPHRASE).unwrap();
        let made = profile::list_all().unwrap();
        let made = made.iter().find(|p| p.name == name).unwrap();
        let meta = profile::load_raw(&made.id).unwrap().meta;
        let error = format!("{:#}", crate::proxy::bound_to(&meta).unwrap_err());
        assert!(errcode::has_code(&error, "proxy.viaMissing"), "{error}");
    }

    #[test]
    fn a_name_from_before_the_rules_still_becomes_a_profile() {
        let rig = Rig::new();
        let id = add_profile("Shop");
        let restored_as = |name: &str| {
            let mut stored = profile::load_raw(&id).unwrap();
            stored.config.insert("name".into(), name.into());
            let path = profile::path_for(&id).unwrap();
            std::fs::write(path, serde_json::to_vec(&stored).unwrap()).unwrap();
            let done = back_up(&job(&rig, &id, None)).unwrap().unwrap();
            crate::backup_cmd::restore_new(&rig.folder().join(done.file.unwrap()), PASSPHRASE)
        };
        assert_eq!(restored_as("old/shop: 1").unwrap(), "old_shop_ 1");
        assert_eq!(restored_as("CON").unwrap(), "Profile");
        // "old_shop_ 1" is taken by now, with or without the space.
        assert_eq!(restored_as(" Old/shop: 1").unwrap(), "Old_shop_ 1 (copy)");
    }

    #[test]
    fn a_schedule_that_could_not_work_is_refused() {
        let rig = Rig::new();
        let refused = |change: Change, key: &str| {
            let error = apply(change).unwrap_err().to_string();
            assert!(errcode::has_code(&error, key), "{error}");
        };
        refused(rig.change(None), "backupSchedule.passphraseLost");
        refused(
            rig.change(Some("short")),
            "backupSchedule.passphraseTooShort",
        );
        let inside = store::profiles_dir().unwrap().display().to_string();
        let change = |folder: String| Change {
            folder,
            ..rig.change(Some(PASSPHRASE))
        };
        refused(change(inside), "backupSchedule.folderIsOurs");
        refused(change("backups".into()), "backupSchedule.folderMissing");
        let mut bad_time = rig.change(Some(PASSPHRASE));
        bad_time.at = "25:00".into();
        refused(bad_time, "automation.scheduleBadTime");

        apply(rig.change(Some(PASSPHRASE))).unwrap();
        let file = std::fs::read_to_string(store::backup_schedule_path().unwrap()).unwrap();
        assert!(!file.contains(PASSPHRASE));
        assert!(!serde_json::to_string(&view().unwrap())
            .unwrap()
            .contains(PASSPHRASE));
    }

    /// A browser of an earlier launcher run is not in the tracker, but still
    /// holds the folder.
    #[test]
    fn a_profile_held_by_a_browser_the_launcher_lost_waits() {
        let rig = Rig::new();
        let id = add_profile("Held");
        let udd = profile::user_data_dir(&id).unwrap();
        #[cfg(windows)]
        let held = {
            use std::os::windows::fs::OpenOptionsExt;
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .share_mode(1)
                .open(udd.join("lockfile"))
                .unwrap()
        };
        #[cfg(unix)]
        std::os::unix::fs::symlink(
            format!("host-{}", std::process::id()),
            udd.join("SingletonLock"),
        )
        .unwrap();

        assert!(back_up(&job(&rig, &id, None)).unwrap().is_none());
        assert!(rig.files().is_empty());

        #[cfg(windows)]
        drop(held);
        #[cfg(unix)]
        std::fs::remove_file(udd.join("SingletonLock")).unwrap();
        assert!(back_up(&job(&rig, &id, None)).unwrap().is_some());
    }

    #[test]
    fn a_pass_backs_up_every_profile_that_is_free() {
        let rig = Rig::new();
        let (free, open) = (add_profile("Free"), add_profile("Open"));
        apply(rig.change(Some(PASSPHRASE))).unwrap();
        let claim = profile::begin_profile_backup(&open).unwrap();
        // Read once: a new minute between two passes would make them due again.
        let due = local(unix_seconds() / 60).unwrap();
        let run = || {
            let config = Config::load().unwrap();
            tokio::runtime::Runtime::new()
                .unwrap()
                .block_on(pass(&config, due))
                .unwrap()
        };
        assert_eq!(run(), 1);
        assert_eq!(view().unwrap().backed_up, 1);
        // Another look while it is still open writes nothing.
        let config_file = store::backup_schedule_path().unwrap();
        let written = || std::fs::metadata(&config_file).unwrap().modified().unwrap();
        let before = written();
        assert_eq!(run(), 1);
        assert_eq!(written(), before);
        drop(claim);
        assert_eq!(run(), 0);
        assert_eq!(rig.files().len(), 2);
        let config = Config::load().unwrap();
        assert!(config.done[&free].error.is_none() && config.done[&open].file.is_some());

        // Files the new passphrase does not open are not taken for its backups.
        apply(rig.change(Some("another horse"))).unwrap();
        assert!(Config::load().unwrap().done.is_empty());
        assert_eq!(view().unwrap().backed_up, 0);

        // Fewer are to stay: that goes for a profile that did not change too.
        for day in 1..=3 {
            let name = file_name("Free", &format!("2026010{day}-030000"), &free);
            std::fs::write(rig.folder().join(name), b"older").unwrap();
        }
        assert_eq!(run(), 0);
        let of_free = || {
            rig.files()
                .iter()
                .filter(|name| name.contains(&free))
                .count()
        };
        assert_eq!(of_free(), 2);
        let mut fewer = rig.change(None);
        fewer.keep = 1;
        apply(fewer).unwrap();
        let mut config = Config::load().unwrap();
        config.done.get_mut(&free).unwrap().at = 1;
        config.save().unwrap();
        assert_eq!(run(), 0);
        assert_eq!(of_free(), 1);

        // Off: the passphrase is not kept.
        let mut off = rig.change(None);
        off.enabled = false;
        apply(off).unwrap();
        assert!(Config::load().unwrap().passphrase.is_none());
    }
}

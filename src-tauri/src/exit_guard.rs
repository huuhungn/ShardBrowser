//! Exit-IP guard at launch and the location watch while a profile runs.
//!
//! A proxied profile that leaves through this computer's own address has no
//! proxy at all, whatever the settings say. Before the browser starts, the
//! address the proxy exits from is compared with the address of this computer;
//! the same lookup then becomes the baseline for the watch, which warns once
//! when a running profile's exit moves to another country.
//!
//! The network parts are small; the decisions are pure functions below them.

use crate::{process::Tracker, profile, proxy};
use serde::Serialize;
use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A good direct lookup is reused this long: the address of this computer does
/// not change between two launches, and the service is not asked twice.
const DIRECT_TTL: Duration = Duration::from_secs(10 * 60);
/// A failed one is remembered briefly, so a bulk launch does not wait out the
/// lookup timeout once per profile.
const DIRECT_FAILED_TTL: Duration = Duration::from_secs(60);
/// How often a running profile's exit is looked at.
const RECHECK_EVERY: Duration = Duration::from_secs(10 * 60);
/// The least time between two looks at the same profile when the window gains focus.
const FOCUS_DEBOUNCE: Duration = Duration::from_secs(2 * 60);

// ---- decisions ----

fn same_ip(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() || b.is_empty() {
        return false;
    }
    match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
        (Ok(x), Ok(y)) => x == y,
        _ => a.eq_ignore_ascii_case(b),
    }
}

/// Whether the launch must stop: a proxied profile whose proxy exits from this
/// computer's own address. A lookup that failed (`None`) never blocks, since
/// nothing was shown to be equal; a profile without a proxy is never checked.
pub fn blocks_launch(
    has_proxy: bool,
    check_on: bool,
    allow_real_ip: bool,
    exit_ip: Option<&str>,
    direct_ip: Option<&str>,
) -> bool {
    has_proxy
        && check_on
        && !allow_real_ip
        && matches!((exit_ip, direct_ip), (Some(e), Some(d)) if same_ip(e, d))
}

/// Where a profile's traffic comes out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Place {
    pub ip: String,
    /// ISO 3166-1 alpha-2, upper case; empty when the service did not say.
    pub code: String,
    /// What the operator reads: the country name, else the code, else the IP.
    pub label: String,
}

impl Place {
    fn of(geo: &proxy::GeoInfo) -> Self {
        let label = [&geo.country, &geo.country_code, &geo.ip]
            .into_iter()
            .find(|s| !s.is_empty())
            .cloned()
            .unwrap_or_default();
        Place {
            ip: geo.ip.clone(),
            code: geo.country_code.to_ascii_uppercase(),
            label,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    /// What a warning is deduplicated on: the new country, or the new IP when a
    /// country is unknown on either side.
    pub key: String,
    pub from: String,
    pub to: String,
}

/// A move to another country; or, when a country is unknown, to another IP.
/// A new IP in the same country is not news: rotating proxies do that.
pub fn change_between(base: &Place, now: &Place) -> Option<Change> {
    if !base.code.is_empty() && !now.code.is_empty() {
        return (base.code != now.code).then(|| Change {
            key: now.code.clone(),
            from: base.label.clone(),
            to: now.label.clone(),
        });
    }
    (!now.ip.is_empty() && !same_ip(&base.ip, &now.ip)).then(|| Change {
        key: now.ip.clone(),
        from: if base.ip.is_empty() {
            base.label.clone()
        } else {
            base.ip.clone()
        },
        to: now.ip.clone(),
    })
}

/// One warning per change: the same destination is not announced twice in a
/// row, and going back to where the launch was resets it, so a second move
/// away is announced again.
pub fn next_warning(last: &mut Option<String>, change: Option<Change>) -> Option<Change> {
    let Some(change) = change else {
        *last = None;
        return None;
    };
    if last.as_deref() == Some(change.key.as_str()) {
        return None;
    }
    *last = Some(change.key.clone());
    Some(change)
}

// ---- the computer's own address ----

static DIRECT: tokio::sync::Mutex<Option<(Instant, Option<String>)>> =
    tokio::sync::Mutex::const_new(None);

/// This computer's public IP, looked up without any proxy (the geo lookup with
/// no proxy goes out directly, never through the Launcher network setting).
/// `None` when it could not be found; callers then do not block.
pub async fn direct_ip() -> Option<String> {
    // Held across the lookup on purpose: a bulk launch waits for one request
    // instead of sending one per profile.
    let mut slot = DIRECT.lock().await;
    if let Some((at, ip)) = slot.as_ref() {
        let ttl = if ip.is_some() {
            DIRECT_TTL
        } else {
            DIRECT_FAILED_TTL
        };
        if at.elapsed() < ttl {
            return ip.clone();
        }
    }
    let ip = match proxy::geo_check_via(None, None).await {
        Ok(g) if !g.ip.is_empty() => Some(g.ip),
        Ok(_) => None,
        Err(e) => {
            eprintln!("[launcher] own-IP lookup failed ({e}); the real-IP guard is skipped");
            None
        }
    };
    *slot = Some((Instant::now(), ip.clone()));
    ip
}

// ---- running profiles ----

struct Watch {
    proxy: proxy::ProxyEntry,
    /// None until a lookup succeeds; the first one then becomes the baseline.
    base: Option<Place>,
    last_check: Instant,
    last_warned: Option<String>,
}

static WATCH: Mutex<Option<HashMap<String, Watch>>> = Mutex::new(None);
static PENDING: Mutex<Vec<LocationWarning>> = Mutex::new(Vec::new());

fn watches() -> std::sync::MutexGuard<'static, Option<HashMap<String, Watch>>> {
    WATCH.lock().unwrap_or_else(|p| p.into_inner())
}

/// What the interface shows: `from` and `to` are already readable.
#[derive(Debug, Clone, Serialize)]
pub struct LocationWarning {
    pub profile_id: String,
    pub name: String,
    pub from: String,
    pub to: String,
}

/// Start watching a profile whose browser has just been started; `exit` is the
/// lookup the launch made, if it got one.
pub fn watch(profile_id: &str, proxy: &proxy::ProxyEntry, exit: Option<&proxy::GeoInfo>) {
    watches().get_or_insert_with(HashMap::new).insert(
        profile_id.to_string(),
        Watch {
            proxy: proxy.clone(),
            base: exit.map(Place::of),
            last_check: Instant::now(),
            last_warned: None,
        },
    );
}

/// Look again at every watched profile that has not been looked at for `gap`.
async fn sweep(gap: Duration) {
    let due: Vec<(String, proxy::ProxyEntry)> = {
        let mut guard = watches();
        let Some(all) = guard.as_mut() else { return };
        // A stopped profile is no longer watched.
        all.retain(|id, _| Tracker::shared().is_running(id));
        all.iter_mut()
            .filter(|(_, w)| w.last_check.elapsed() >= gap)
            .map(|(id, w)| {
                w.last_check = Instant::now();
                (id.clone(), w.proxy.clone())
            })
            .collect()
    };
    let mut lookups = tokio::task::JoinSet::new();
    for (id, entry) in due {
        lookups.spawn(async move { (id, proxy::geo_check(&entry, None).await) });
    }
    let mut warned = false;
    while let Some(done) = lookups.join_next().await {
        // A lookup that failed says nothing about where the profile is.
        let Ok((id, Ok(geo))) = done else { continue };
        if geo.ip.is_empty() {
            continue;
        }
        warned |= record(&id, Place::of(&geo));
    }
    if warned {
        if let Some(w) = crate::main_window() {
            use tauri::Emitter;
            let _ = w.emit("location-changed", ());
        }
    }
}

/// Take a new look at `id`; true if it queued a warning.
fn record(id: &str, now: Place) -> bool {
    let mut guard = watches();
    let Some(w) = guard.as_mut().and_then(|all| all.get_mut(id)) else {
        return false;
    };
    let Some(base) = w.base.clone() else {
        w.base = Some(now);
        return false;
    };
    let Some(change) = next_warning(&mut w.last_warned, change_between(&base, &now)) else {
        return false;
    };
    drop(guard);
    let name = profile::load_raw(id)
        .ok()
        .and_then(|p| {
            p.config
                .get("name")
                .and_then(|v| v.as_str())
                .map(String::from)
        })
        .filter(|n| !n.trim().is_empty())
        .unwrap_or_else(|| id.to_string());
    PENDING
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .push(LocationWarning {
            profile_id: id.to_string(),
            name,
            from: change.from,
            to: change.to,
        });
    true
}

/// The 10-minute look. Runs for the life of the launcher; with nothing watched
/// it only wakes up and finds nothing to do.
pub async fn watch_loop() {
    loop {
        tokio::time::sleep(Duration::from_secs(60)).await;
        sweep(RECHECK_EVERY).await;
    }
}

/// The window gained focus: look at the profiles not seen for two minutes.
#[tauri::command]
pub async fn location_recheck() {
    sweep(FOCUS_DEBOUNCE).await;
}

/// The warnings waiting to be shown, once each.
#[tauri::command]
pub fn location_warnings_take() -> Vec<LocationWarning> {
    std::mem::take(&mut *PENDING.lock().unwrap_or_else(|p| p.into_inner()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn place(ip: &str, code: &str) -> Place {
        Place {
            ip: ip.into(),
            code: code.into(),
            label: code.into(),
        }
    }

    #[test]
    fn an_exit_equal_to_the_real_ip_blocks() {
        assert!(blocks_launch(
            true,
            true,
            false,
            Some("1.2.3.4"),
            Some("1.2.3.4")
        ));
        assert!(blocks_launch(
            true,
            true,
            false,
            Some(" 1.2.3.4 "),
            Some("1.2.3.4")
        ));
        assert!(blocks_launch(
            true,
            true,
            false,
            Some("2001:DB8::1"),
            Some("2001:db8:0::1")
        ));
    }

    #[test]
    fn a_different_exit_passes() {
        assert!(!blocks_launch(
            true,
            true,
            false,
            Some("1.2.3.4"),
            Some("5.6.7.8")
        ));
    }

    #[test]
    fn a_profile_without_a_proxy_is_never_checked() {
        assert!(!blocks_launch(
            false,
            true,
            false,
            Some("1.2.3.4"),
            Some("1.2.3.4")
        ));
    }

    #[test]
    fn a_profile_with_the_check_off_is_not_checked() {
        assert!(!blocks_launch(
            true,
            false,
            false,
            Some("1.2.3.4"),
            Some("1.2.3.4")
        ));
    }

    #[test]
    fn the_one_launch_override_passes() {
        assert!(!blocks_launch(
            true,
            true,
            true,
            Some("1.2.3.4"),
            Some("1.2.3.4")
        ));
    }

    #[test]
    fn a_lookup_that_failed_or_came_back_empty_never_blocks() {
        assert!(!blocks_launch(true, true, false, Some("1.2.3.4"), None));
        assert!(!blocks_launch(true, true, false, None, Some("1.2.3.4")));
        assert!(!blocks_launch(true, true, false, None, None));
        assert!(!blocks_launch(true, true, false, Some(""), Some("")));
    }

    #[test]
    fn another_country_is_a_change_and_the_same_country_is_not() {
        let base = place("1.1.1.1", "US");
        let moved = change_between(&base, &place("2.2.2.2", "DE")).unwrap();
        assert_eq!(
            (moved.key.as_str(), moved.from.as_str(), moved.to.as_str()),
            ("DE", "US", "DE")
        );
        // A rotating proxy: new address, same country.
        assert!(change_between(&base, &place("3.3.3.3", "US")).is_none());
    }

    #[test]
    fn without_a_country_a_new_ip_is_the_change() {
        let base = place("1.1.1.1", "");
        let moved = change_between(&base, &place("2.2.2.2", "")).unwrap();
        assert_eq!(moved.key, "2.2.2.2");
        assert!(change_between(&base, &place("1.1.1.1", "")).is_none());
        // Nothing known about where it is now.
        assert!(change_between(&base, &place("", "")).is_none());
    }

    #[test]
    fn a_change_is_announced_once_and_again_only_after_a_return() {
        let mut last = None;
        let to = |c: &str| change_between(&place("1.1.1.1", "US"), &place("2.2.2.2", c));
        assert!(next_warning(&mut last, to("DE")).is_some());
        // Still there on the next look: silent.
        assert!(next_warning(&mut last, to("DE")).is_none());
        // Somewhere else again: a new warning.
        assert!(next_warning(&mut last, to("FR")).is_some());
        // Back where the launch was, then away again: announced again.
        assert!(next_warning(&mut last, to("US")).is_none());
        assert!(next_warning(&mut last, to("FR")).is_some());
    }
}

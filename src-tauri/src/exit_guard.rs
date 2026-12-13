//! Exit-IP guard at launch and the location watch while a profile runs.
//!
//! A proxied profile that leaves through this computer's own address has no
//! proxy at all, whatever the settings say. Before the browser starts, the
//! address the proxy exits from is compared with the address of this computer;
//! the same lookup then becomes the baseline for the watch, which warns once
//! when a running profile's exit moves to another country.
//!
//! The network parts are small; the decisions are pure functions below them.

use crate::{
    last_launch::{Exit, LastLaunch},
    process::Tracker,
    profile, proxy,
};
use serde::Serialize;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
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

/// The same address however it is written: an IPv4 address carried inside an
/// IPv6 one (`::ffff:1.2.3.4`) is that IPv4 address.
fn same_ip(a: &str, b: &str) -> bool {
    let (a, b) = (a.trim(), b.trim());
    if a.is_empty() || b.is_empty() {
        return false;
    }
    match (a.parse::<IpAddr>(), b.parse::<IpAddr>()) {
        (Ok(x), Ok(y)) => x.to_canonical() == y.to_canonical(),
        _ => a.eq_ignore_ascii_case(b),
    }
}

/// Whether the launch must stop: a proxied profile whose proxy exits from this
/// computer's own address, over either IP family. A lookup that failed (no
/// address) never blocks, since nothing was shown to be equal; a profile without
/// a proxy is never checked.
pub fn blocks_launch(
    has_proxy: bool,
    check_on: bool,
    allow_real_ip: bool,
    exit_ip: Option<&str>,
    own_ips: &[String],
) -> bool {
    has_proxy
        && check_on
        && !allow_real_ip
        && exit_ip.is_some_and(|e| own_ips.iter().any(|own| same_ip(e, own)))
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
/// A new IP in the same country is not news: rotating proxies do that. A look
/// that cannot name the country, after the launch could, says nothing.
pub fn change_between(base: &Place, now: &Place) -> Option<Change> {
    if !base.code.is_empty() {
        if now.code.is_empty() {
            return None;
        }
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

// ---- profiles sharing one exit address ----

/// Where a proxied profile leaves from, as far as is known: the exit the last
/// launch saw when it went through the proxy the profile still has, else the
/// latest test of that proxy. A profile without a proxy has no exit to compare:
/// every direct profile shares this computer's address by design.
pub fn profile_exit(
    proxy_id: Option<&str>,
    last: Option<&LastLaunch>,
    tested: Option<&Exit>,
) -> Option<Exit> {
    let proxy_id = proxy_id.filter(|p| !p.is_empty())?;
    last.filter(|l| l.proxy_id == proxy_id && !l.exit_ip.is_empty())
        .map(|l| Exit {
            ip: l.exit_ip.clone(),
            country: l.exit_country.clone(),
        })
        .or_else(|| tested.cloned())
        .filter(|e| !e.ip.trim().is_empty())
}

/// For each profile that shares its exit IP, the other profiles on it. `exits`
/// are (profile id, exit IP); the same address written two ways is one address.
pub fn shared_exit_peers(exits: &[(String, String)]) -> HashMap<String, Vec<String>> {
    let key = |ip: &str| {
        ip.trim().parse::<IpAddr>().map_or_else(
            |_| ip.trim().to_ascii_lowercase(),
            |a| a.to_canonical().to_string(),
        )
    };
    let mut by_ip: HashMap<String, Vec<&str>> = HashMap::new();
    for (id, ip) in exits.iter().filter(|(_, ip)| !ip.trim().is_empty()) {
        by_ip.entry(key(ip)).or_default().push(id);
    }
    let mut peers = HashMap::new();
    for ids in by_ip.values().filter(|ids| ids.len() > 1) {
        for id in ids {
            let mut others: Vec<String> = ids
                .iter()
                .filter(|other| *other != id)
                .map(|s| s.to_string())
                .collect();
            others.sort();
            peers.insert(id.to_string(), others);
        }
    }
    peers
}

/// Fill `exit` and `shared_exit_with` of every listed profile.
pub fn mark_exits(metas: &mut [profile::ProfileMeta], tested: &HashMap<String, Exit>) {
    for m in metas.iter_mut() {
        let tested = m.proxy_id.as_ref().and_then(|p| tested.get(p));
        m.exit = profile_exit(m.proxy_id.as_deref(), m.last_launch.as_ref(), tested);
    }
    let exits: Vec<(String, String)> = metas
        .iter()
        .filter_map(|m| m.exit.as_ref().map(|e| (m.id.clone(), e.ip.clone())))
        .collect();
    let mut peers = shared_exit_peers(&exits);
    for m in metas {
        m.shared_exit_with = peers.remove(&m.id).unwrap_or_default();
    }
}

// ---- the computer's own address ----

static DIRECT: tokio::sync::Mutex<Option<(Instant, Vec<String>)>> =
    tokio::sync::Mutex::const_new(None);

/// This computer's public addresses, looked up without any proxy (the geo
/// lookup with no proxy goes out directly, never through the Launcher network
/// setting): one over IPv4 and one over IPv6, since a proxy can exit on the
/// family the other lookup never saw. A family with no route simply has no
/// address. Empty when nothing was found; callers then do not block.
pub async fn direct_ips() -> Vec<String> {
    // Held across the lookup on purpose: a bulk launch waits for one request
    // instead of sending one per profile.
    let mut slot = DIRECT.lock().await;
    if let Some((at, ips)) = slot.as_ref() {
        let ttl = if ips.is_empty() {
            DIRECT_FAILED_TTL
        } else {
            DIRECT_TTL
        };
        if at.elapsed() < ttl {
            return ips.clone();
        }
    }
    let family = |local: IpAddr| async move {
        proxy::geo_check_direct_from(local)
            .await
            .ok()
            .map(|g| g.ip)
            .filter(|ip| !ip.is_empty())
    };
    let (v4, v6) = tokio::join!(
        family(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        family(IpAddr::V6(Ipv6Addr::UNSPECIFIED))
    );
    let ips: Vec<String> = [v4, v6].into_iter().flatten().collect();
    if ips.is_empty() {
        eprintln!("[launcher] own-IP lookup failed; the real-IP guard is skipped");
    }
    *slot = Some((Instant::now(), ips.clone()));
    ips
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

/// Stop watching a profile (it was started again without a proxy).
pub fn unwatch(profile_id: &str) {
    if let Some(all) = watches().as_mut() {
        all.remove(profile_id);
    }
}

/// The due profiles by the proxy they use: profiles sharing one proxy leave
/// from one exit IP, so it is looked up once and the answer serves them all.
fn group_by_proxy(due: Vec<(String, proxy::ProxyEntry)>) -> Vec<(proxy::ProxyEntry, Vec<String>)> {
    let mut groups: Vec<(proxy::ProxyEntry, Vec<String>)> = Vec::new();
    for (id, entry) in due {
        match groups.iter_mut().find(|(p, _)| p.same_connection(&entry)) {
            Some((_, ids)) => ids.push(id),
            None => groups.push((entry, vec![id])),
        }
    }
    groups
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
    for (entry, ids) in group_by_proxy(due) {
        lookups.spawn(async move { (ids, proxy::geo_check(&entry, None).await) });
    }
    let mut warned = false;
    while let Some(done) = lookups.join_next().await {
        // A lookup that failed says nothing about where the profiles are.
        let Ok((ids, Ok(geo))) = done else { continue };
        if geo.ip.is_empty() {
            continue;
        }
        for id in ids {
            warned |= record(&id, Place::of(&geo));
        }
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

    fn own(ips: &[&str]) -> Vec<String> {
        ips.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn an_exit_equal_to_the_real_ip_blocks() {
        let v4 = own(&["1.2.3.4"]);
        assert!(blocks_launch(true, true, false, Some("1.2.3.4"), &v4));
        assert!(blocks_launch(true, true, false, Some(" 1.2.3.4 "), &v4));
        assert!(blocks_launch(
            true,
            true,
            false,
            Some("2001:DB8::1"),
            &own(&["2001:db8:0::1"])
        ));
    }

    #[test]
    fn either_family_of_a_dual_stack_computer_blocks() {
        let both = own(&["1.2.3.4", "2001:db8::1"]);
        assert!(blocks_launch(true, true, false, Some("1.2.3.4"), &both));
        assert!(blocks_launch(true, true, false, Some("2001:db8::1"), &both));
        assert!(!blocks_launch(true, true, false, Some("5.6.7.8"), &both));
        assert!(!blocks_launch(
            true,
            true,
            false,
            Some("2001:db8::2"),
            &both
        ));
    }

    #[test]
    fn an_ipv4_address_inside_an_ipv6_one_is_the_same_address() {
        assert!(blocks_launch(
            true,
            true,
            false,
            Some("::ffff:1.2.3.4"),
            &own(&["1.2.3.4"])
        ));
        assert!(blocks_launch(
            true,
            true,
            false,
            Some("1.2.3.4"),
            &own(&["::ffff:1.2.3.4"])
        ));
        assert!(!blocks_launch(
            true,
            true,
            false,
            Some("::ffff:1.2.3.5"),
            &own(&["1.2.3.4"])
        ));
    }

    #[test]
    fn a_different_exit_passes() {
        assert!(!blocks_launch(
            true,
            true,
            false,
            Some("1.2.3.4"),
            &own(&["5.6.7.8"])
        ));
    }

    #[test]
    fn a_profile_without_a_proxy_is_never_checked() {
        assert!(!blocks_launch(
            false,
            true,
            false,
            Some("1.2.3.4"),
            &own(&["1.2.3.4"])
        ));
    }

    #[test]
    fn a_profile_with_the_check_off_is_not_checked() {
        assert!(!blocks_launch(
            true,
            false,
            false,
            Some("1.2.3.4"),
            &own(&["1.2.3.4"])
        ));
    }

    #[test]
    fn the_one_launch_override_passes() {
        assert!(!blocks_launch(
            true,
            true,
            true,
            Some("1.2.3.4"),
            &own(&["1.2.3.4"])
        ));
    }

    #[test]
    fn a_lookup_that_failed_or_came_back_empty_never_blocks() {
        assert!(!blocks_launch(true, true, false, Some("1.2.3.4"), &[]));
        assert!(!blocks_launch(true, true, false, None, &own(&["1.2.3.4"])));
        assert!(!blocks_launch(true, true, false, None, &[]));
        assert!(!blocks_launch(true, true, false, Some(""), &own(&[""])));
    }

    #[test]
    fn a_look_that_cannot_name_the_country_is_not_a_change() {
        let base = place("1.1.1.1", "US");
        assert!(change_between(&base, &place("2.2.2.2", "")).is_none());
    }

    fn proxy_at(host: &str, user: &str) -> proxy::ProxyEntry {
        proxy::ProxyEntry {
            id: String::new(),
            name: String::new(),
            kind: proxy::ProxyKind::Socks5,
            host: host.into(),
            port: 1080,
            username: user.into(),
            password: "pw".into(),
            country: String::new(),
            notes: String::new(),
        }
    }

    #[test]
    fn profiles_on_one_proxy_share_one_lookup() {
        let due = vec![
            ("a".to_string(), proxy_at("p1.example", "u")),
            ("b".to_string(), proxy_at("p2.example", "u")),
            ("c".to_string(), proxy_at("p1.example", "u")),
            // Same host, another login: another exit.
            ("d".to_string(), proxy_at("p1.example", "other")),
        ];
        let groups = group_by_proxy(due);
        let ids: Vec<Vec<&str>> = groups
            .iter()
            .map(|(_, ids)| ids.iter().map(String::as_str).collect())
            .collect();
        assert_eq!(ids, vec![vec!["a", "c"], vec!["b"], vec!["d"]]);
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

    fn exits(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(id, ip)| (id.to_string(), ip.to_string()))
            .collect()
    }

    #[test]
    fn profiles_on_one_exit_ip_name_each_other_and_nobody_else() {
        let peers = shared_exit_peers(&exits(&[
            ("a", "203.0.113.9"),
            ("b", "203.0.113.9"),
            ("c", "203.0.113.9"),
            ("d", "198.51.100.1"),
        ]));
        assert_eq!(peers["a"], ["b", "c"]);
        assert_eq!(peers["c"], ["a", "b"]);
        assert!(!peers.contains_key("d"), "a lone exit is not shared");
    }

    #[test]
    fn one_address_written_two_ways_is_shared_and_an_empty_one_never_is() {
        let peers = shared_exit_peers(&exits(&[
            ("a", "::ffff:203.0.113.9"),
            ("b", " 203.0.113.9 "),
            ("c", ""),
            ("d", ""),
        ]));
        assert_eq!(peers["a"], ["b"]);
        assert!(!peers.contains_key("c") && !peers.contains_key("d"));
    }

    fn launch_via(proxy: &str, ip: &str) -> LastLaunch {
        LastLaunch {
            proxy_id: proxy.into(),
            exit_ip: ip.into(),
            exit_country: "US".into(),
            ..LastLaunch::default()
        }
    }

    fn tested(ip: &str, country: &str) -> Exit {
        Exit {
            ip: ip.into(),
            country: country.into(),
        }
    }

    #[test]
    fn the_exit_of_a_profile_is_its_launch_through_this_proxy_else_the_proxy_test() {
        let seen = launch_via("p1", "1.1.1.1");
        let proxy_test = tested("2.2.2.2", "DE");
        let ip = |e: Option<Exit>| e.map(|e| (e.ip, e.country));
        assert_eq!(
            ip(profile_exit(Some("p1"), Some(&seen), Some(&proxy_test))),
            Some(("1.1.1.1".into(), "US".into()))
        );
        // The proxy was swapped after the launch: the old exit says nothing.
        assert_eq!(
            ip(profile_exit(Some("p2"), Some(&seen), Some(&proxy_test))),
            Some(("2.2.2.2".into(), "DE".into()))
        );
        assert_eq!(
            ip(profile_exit(Some("p1"), None, Some(&proxy_test))),
            Some(("2.2.2.2".into(), "DE".into()))
        );
        assert_eq!(profile_exit(Some("p1"), None, None), None);
        // No proxy: nothing to compare, whatever was recorded.
        assert_eq!(profile_exit(None, Some(&seen), Some(&proxy_test)), None);
    }

    #[test]
    fn the_list_marks_every_profile_that_shares_a_proxy_exit() {
        let meta = |id: &str, proxy: Option<&str>, last: Option<LastLaunch>| profile::ProfileMeta {
            id: id.into(),
            proxy_id: proxy.map(String::from),
            last_launch: last,
            ..profile::ProfileMeta::default()
        };
        let mut metas = vec![
            meta("a", Some("p1"), None),
            meta("b", Some("p2"), None),
            meta("c", Some("p3"), Some(launch_via("p3", "9.9.9.9"))),
            meta("d", None, None),
        ];
        let tests = HashMap::from([
            ("p1".to_string(), tested("9.9.9.9", "NL")),
            ("p2".to_string(), tested("8.8.8.8", "FR")),
        ]);
        mark_exits(&mut metas, &tests);
        assert_eq!(metas[0].exit, Some(tested("9.9.9.9", "NL")));
        assert_eq!(metas[3].exit, None);
        assert_eq!(metas[0].shared_exit_with, ["c"]);
        assert_eq!(metas[2].shared_exit_with, ["a"]);
        assert!(metas[1].shared_exit_with.is_empty() && metas[3].shared_exit_with.is_empty());
    }
}

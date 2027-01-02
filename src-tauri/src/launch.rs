use crate::{
    bookmarks, exit_guard, extensions,
    process::{self, Tracker},
    profile, proxy, settings, store,
};
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Stdio;

/// Launch result: OS pid plus CDP endpoint when remote-debugging is on.
pub struct LaunchOutcome {
    pub pid: u32,
    pub launch_instance_token: String,
    pub cdp: Option<process::CdpInfo>,
}

struct LaunchOptions {
    args: Vec<String>,
    extension_dirs: Vec<PathBuf>,
    /// Restore the previous session on an interactive launch. Default true,
    /// matching what the browser does on its own. Automation profiles set this
    /// false: a profile driven by CDP accumulates tabs nobody closes, and
    /// reopening it then reloads all of them at once.
    restore_session: bool,
}

impl Default for LaunchOptions {
    fn default() -> Self {
        Self {
            args: Vec::new(),
            extension_dirs: Vec::new(),
            restore_session: true,
        }
    }
}

/// Resolve the ShardX executable from settings, runtime cache, or dev guess.
pub fn resolve_binary() -> Result<PathBuf> {
    if let Some(p) = settings::load()?.browser_path {
        let pb = PathBuf::from(p);
        if pb.exists() {
            return Ok(pb);
        }
    }
    if let Ok(pb) = crate::runtime::binary_path() {
        if pb.exists() {
            return Ok(pb);
        }
    }
    #[cfg(target_os = "macos")]
    let guess = "/Users/kritos/Documents/GitHub/ShardXBrowser/build/src/out/Release_GN_arm64/ShardX.app/Contents/MacOS/ShardX";
    #[cfg(target_os = "windows")]
    let guess = "C:\\Program Files\\ShardX\\ShardX.exe";
    #[cfg(target_os = "linux")]
    let guess = "/opt/shardx/shardx";
    let pb = PathBuf::from(guess);
    if pb.exists() {
        return Ok(pb);
    }
    anyhow::bail!(crate::errcode::code("launch.browserMissing"))
}

/// Switches for a CDP-enabled launch. `--shardx-automation` gates the engine's
/// `Motion` domain, which human clicks and typing go through; without it every
/// `Motion.*` call answers "wasn't found". Unused, it costs nothing: the domain
/// stays out of `Schema.getDomains` either way.
///
/// The last two keep a page answering while its window is covered, minimised or
/// off the screen: Chromium drops a hidden page to idle priority, and on a busy
/// computer every CDP call to it then waits for minutes. Timers of hidden pages
/// stay throttled, because a page can measure that.
pub(crate) const CDP_ARGS: [&str; 5] = [
    "--remote-debugging-port=0",
    "--remote-allow-origins=*",
    "--shardx-automation",
    "--disable-renderer-backgrounding",
    DRAW_WHEN_COVERED,
];

/// Every launch has this one. Chromium stops drawing a window that others cover
/// and tells its page it is hidden: the Live view then showed the last picture.
const DRAW_WHEN_COVERED: &str = "--disable-backgrounding-occluded-windows";

fn cdp_args(enable_cdp: bool) -> &'static [&'static str] {
    if enable_cdp {
        &CDP_ARGS
    } else {
        &[DRAW_WHEN_COVERED]
    }
}

/// Whether the global "Real screen" mode applies to a profile: never to a phone, which keeps
/// the handset's screen, since a phone reporting this computer's monitor claims one no phone has.
fn wants_real_screen(
    mode: Option<&str>,
    config: &serde_json::Map<String, serde_json::Value>,
) -> bool {
    mode == Some("real") && !crate::runtime::claims_mobile(config)
}

/// Whether a start gets `--shardx-lean`: the "Lighter browser windows" setting, for a window
/// only. A headless start has no window to lighten.
fn wants_lean(lean_windows: bool, headless: bool) -> bool {
    lean_windows && !headless
}

/// A window to go with the claimed screen (#67). Without one the engine passes
/// no --window-size and Chromium uses the REAL monitor's work area, so a
/// profile claiming 1920x1080 opened in a window sized for the host and sitting
/// outside its own claimed screen. A profile that names a usable window keeps
/// it. A window block that names no size (`maximized` alone, say) keeps its
/// other keys and gains the derived size, which is what a maximized window
/// fills. Derived per launch, never written back, so the stored profile (and team
/// sync) is untouched. Ported from upstream 081770c.
fn fill_window_from_screen(raw: &mut serde_json::Map<String, serde_json::Value>) {
    let Some(scr) = raw.get("screen").and_then(|v| v.as_object()) else {
        return;
    };
    let w = scr.get("width").and_then(|v| v.as_i64()).unwrap_or(0);
    let h = scr.get("height").and_then(|v| v.as_i64()).unwrap_or(0);
    if w <= 0 || h <= 0 {
        return;
    }
    let avail_w = scr
        .get("avail_width")
        .and_then(|v| v.as_i64())
        .unwrap_or(w)
        .max(1);
    let avail_h = scr
        .get("avail_height")
        .and_then(|v| v.as_i64())
        .unwrap_or(h)
        .max(1);
    let names_a_window = raw
        .get("window")
        .and_then(|v| v.as_object())
        .is_some_and(|win| {
            win.get("outer_width").and_then(|v| v.as_i64()).unwrap_or(0) > 0
                && win
                    .get("outer_height")
                    .and_then(|v| v.as_i64())
                    .unwrap_or(0)
                    > 0
        });
    if names_a_window {
        return;
    }
    let outer_h = (avail_h - 1).max(1);
    let mut win = raw
        .get("window")
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    win.insert("outer_width".into(), avail_w.into());
    win.insert("outer_height".into(), outer_h.into());
    win.insert("inner_width".into(), avail_w.into());
    win.insert("inner_height".into(), (outer_h - 87).max(1).into());
    raw.insert("window".into(), win.into());
    eprintln!(
        "[launcher] display: profile named no window — derived {avail_w}x{outer_h} \
         from its claimed {w}x{h} screen"
    );
}

/// Give one side of a window another length, keeping the space the browser's own bars take.
fn set_window_side(
    win: &mut serde_json::Map<String, Value>,
    outer_key: &str,
    inner_key: &str,
    length: i64,
    usual_bars: i64,
) {
    let size = |key: &str| win.get(key).and_then(Value::as_i64).unwrap_or(0);
    let (outer, inner) = (size(outer_key), size(inner_key));
    win.insert(outer_key.into(), length.into());
    if inner > 0 {
        // Docked DevTools count as bars too: more than half the window is not the browser's.
        let bars = Some(outer - inner)
            .filter(|bars| (0..length / 2).contains(bars))
            .unwrap_or(usual_bars);
        win.insert(inner_key.into(), (length - bars).max(1).into());
    }
}

/// Shrink a window that is larger than the claimed screen's work area: a page can compare the
/// two, and no real browser reports a window its own screen cannot hold. Each side that does
/// not fit takes the size `fill_window_from_screen` derives and keeps the space the browser's
/// own bars take. Phones have no window to fit. Per launch, never written back.
/// Idea from ProxyShard/ShardBrowser v2.1.8 (MIT).
fn fit_window_to_screen(raw: &mut serde_json::Map<String, serde_json::Value>) {
    if crate::runtime::claims_mobile(raw) {
        return;
    }
    let screen = |key: &str| {
        raw.get("screen")
            .and_then(|s| s.get(key))
            .and_then(|v| v.as_i64())
            .filter(|v| *v > 0)
    };
    let (Some(w), Some(h)) = (screen("width"), screen("height")) else {
        return;
    };
    let avail_w = screen("avail_width").unwrap_or(w).min(w);
    let avail_h = screen("avail_height").unwrap_or(h).min(h);
    let Some(win) = raw.get_mut("window").and_then(|v| v.as_object_mut()) else {
        return;
    };
    for (outer_key, inner_key, avail, derived, usual_bars) in [
        ("outer_width", "inner_width", avail_w, avail_w, 0),
        ("outer_height", "inner_height", avail_h, avail_h - 1, 87),
    ] {
        let outer = win.get(outer_key).and_then(|v| v.as_i64()).unwrap_or(0);
        if outer <= avail {
            continue;
        }
        let fitted = derived.max(1);
        set_window_side(win, outer_key, inner_key, fitted, usual_bars);
        eprintln!("[launcher] display: {outer_key} {outer} is larger than the claimed screen, using {fitted}");
    }
}

/// Outer size of a window block, when it names a usable one.
fn window_size(raw: &serde_json::Map<String, Value>) -> Option<(i64, i64)> {
    let win = raw.get("window")?;
    let side = |key: &str| win.get(key).and_then(Value::as_i64).filter(|v| *v > 0);
    Some((side("outer_width")?, side("outer_height")?))
}

/// Where the browser window was when it last closed, as the browser saved it.
fn window_placement(udd: &std::path::Path) -> Value {
    std::fs::read(udd.join("Default").join("Preferences"))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
        .and_then(|mut saved| {
            Some(
                saved
                    .get_mut("browser")?
                    .get_mut("window_placement")?
                    .take(),
            )
        })
        .unwrap_or_default()
}

/// The size in a saved placement: `Some(None)` for a maximized window, `None` when unknown.
fn closed_window(placement: &Value) -> Option<Option<(i64, i64)>> {
    if placement.get("maximized").and_then(Value::as_bool) == Some(true) {
        return Some(None);
    }
    let edge = |key: &str| placement.get(key).and_then(Value::as_i64);
    let w = edge("right")?.checked_sub(edge("left")?)?;
    let h = edge("bottom")?.checked_sub(edge("top")?)?;
    // Smaller than the browser lets a person make it: not a window somebody chose.
    (w >= 300 && h >= 200).then_some(Some((w, h)))
}

/// The window size a person gave a profile (ProxyShard/ShardBrowser#280), kept in the file
/// `launcher-window.json` of its user data folder. The engine restores the position of a window
/// by itself, then resizes it to the profile's own `window` on every start.
#[derive(Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
struct WindowMemory {
    /// The window and screen of the stored profile: after an edit of either, `chosen` is void.
    asked: String,
    /// The size the last start opened with; `None` when a script or a sync group had the window,
    /// so the size it was left with is nobody's choice.
    opened: Option<(i64, i64)>,
    chosen: Option<(i64, i64)>,
    /// The placement the last start found. Still there at the next start, that start was stopped
    /// before the browser saved its own, and the size may be one a script left.
    found: Value,
}

impl WindowMemory {
    const FILE: &'static str = "launcher-window.json";

    fn load(config: &serde_json::Map<String, Value>, udd: &std::path::Path) -> Self {
        let part = |key: &str| config.get(key).unwrap_or(&Value::Null).to_string();
        let asked = format!("{} {}", part("window"), part("screen"));
        let last = std::fs::read(udd.join(Self::FILE))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Self>(&bytes).ok())
            .filter(|last| last.asked == asked)
            .unwrap_or_default();
        let found = window_placement(udd);
        let closed = closed_window(&found).filter(|_| found != last.found);
        let chosen = match last.opened.zip(closed) {
            Some((_, None)) => None,
            // The browser saves a pixel or two more than it was asked for: not a resize.
            Some(((w, h), Some(closed)))
                if (closed.0 - w).abs() > 2 || (closed.1 - h).abs() > 2 =>
            {
                Some(closed)
            }
            _ => last.chosen,
        };
        Self {
            asked,
            opened: None,
            chosen,
            found,
        }
    }

    /// Put the size into the profile about to start, for a window a person will use.
    fn apply(&mut self, raw: &mut serde_json::Map<String, Value>, real_screen: bool) {
        let maximized = raw.get("window").and_then(|win| win.get("maximized"));
        if crate::runtime::claims_mobile(raw) || maximized.and_then(Value::as_bool) == Some(true) {
            return;
        }
        if let (Some((w, h)), Some(win)) = (
            self.chosen,
            raw.get_mut("window").and_then(Value::as_object_mut),
        ) {
            set_window_side(win, "outer_width", "inner_width", w, 0);
            set_window_side(win, "outer_height", "inner_height", h, 87);
            if !real_screen {
                fit_window_to_screen(raw);
            }
        }
        self.opened = window_size(raw);
    }

    /// Written once the browser runs, so a cancelled start forgets nothing.
    fn save(&self, udd: &std::path::Path) {
        let saved = serde_json::to_vec(self)
            .map_err(anyhow::Error::from)
            .and_then(|json| Ok(std::fs::write(udd.join(Self::FILE), json)?));
        if let Err(e) = saved {
            eprintln!("[launcher] display: window size not recorded: {e}");
        }
    }
}

/// Autofill checks that end in a Windows password test. On a new user data folder the browser
/// tries an empty password on the account it runs under: Windows logs a failed sign-in (event
/// 4625) for every new profile, and ten of them in ten minutes lock the account.
/// Found by aliasmode/aliasmode#351 (Apache-2.0); confirmed on engine 159.0.8154.58.
const WINDOWS_SIGN_IN_CHECKS: [&str; 2] =
    ["AutofillAiWalletPrivatePasses", "AutofillAmbientAutofill"];

/// The one `--disable-features` switch of a launch, with the features the operator's own
/// switches name taken out of `extra`: Chromium reads only the last switch of that name, so two
/// of them would silently bring back what the first one turned off.
fn disabled_features_arg(webgpu: bool, windows: bool, extra: &mut Vec<String>) -> Option<String> {
    const SWITCH: &str = "--disable-features=";
    let mut features: Vec<String> = Vec::new();
    if !webgpu {
        features.push("WebGPU".into());
    }
    if windows {
        features.extend(WINDOWS_SIGN_IN_CHECKS.map(String::from));
    }
    extra.retain(|arg| match arg.strip_prefix(SWITCH) {
        Some(named) => {
            features.extend(named.split(',').filter(|f| !f.is_empty()).map(String::from));
            false
        }
        None => true,
    });
    (!features.is_empty()).then(|| format!("{SWITCH}{}", features.join(",")))
}

/// Engines, as (Chromium version, engine build), that crash when a profile
/// claiming Linux starts behind a proxy (ProxyShard/ShardBrowser#234: chrome.exe
/// exits 0x80000003). A rebuild of the same Chromium has its own build, so a
/// fixed engine lifts the block without a launcher release.
const LINUX_PROXY_CRASH_ENGINES: &[(&str, &str)] =
    &[("159.0.8154.58", "1"), ("159.0.8154.59", "1")];

/// Whether the profile claims a Linux desktop. Android says Linux too, and a
/// phone is not what crashes.
fn claims_linux_desktop(config: &serde_json::Map<String, Value>) -> bool {
    let platform = config
        .get("navigator")
        .and_then(|n| n.get("platform"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    (platform.starts_with("linux") || platform.starts_with("x11"))
        && !crate::runtime::claims_mobile(config)
}

/// Whether a start must be refused: a Linux desktop claim behind a proxy, on an
/// engine in `LINUX_PROXY_CRASH_ENGINES`. An unknown engine is not blocked; an
/// unknown build matches on the version alone.
fn linux_proxy_crashes_engine(
    config: &serde_json::Map<String, Value>,
    has_proxy: bool,
    engine: Option<(&str, Option<&str>)>,
) -> bool {
    has_proxy
        && claims_linux_desktop(config)
        && engine.is_some_and(|(version, build)| {
            LINUX_PROXY_CRASH_ENGINES
                .iter()
                .any(|(v, b)| *v == version && build.unwrap_or(b) == *b)
        })
}

/// Same file, whatever the spelling of the path (case on Windows, `.` parts).
fn same_file(a: &Path, b: &Path) -> bool {
    match (a.canonicalize(), b.canonicalize()) {
        (Ok(a), Ok(b)) => a == b,
        _ => a == b,
    }
}

pub async fn launch_profile(
    profile_id: &str,
    enable_cdp: bool,
    headless: bool,
    allow_real_ip: bool,
) -> Result<LaunchOutcome> {
    launch_profile_synced(profile_id, enable_cdp, headless, None, 0, "", allow_real_ip).await
}

/// As `launch_profile`, but joins the browser to a synchronisation group:
/// every profile launched under the same `sync_group` mirrors input.
/// `allow_real_ip` lets this one launch through when the proxy exits from this
/// computer's own address.
pub async fn launch_profile_synced(
    profile_id: &str,
    enable_cdp: bool,
    headless: bool,
    sync_group: Option<&str>,
    bus_port: u16,
    bus_token: &str,
    allow_real_ip: bool,
) -> Result<LaunchOutcome> {
    let launch_claim = profile::begin_profile_launch(profile_id)?;
    let _cancel_scope = CancelScope::start(profile_id);
    let bin = resolve_binary()?;
    let stored = profile::load_raw(profile_id)?;
    let udd = profile::user_data_dir(profile_id)?;
    // A browser this launcher did not start (an earlier launcher run, or one
    // started by hand) already holds the profile; a new launch would only be
    // handed over to it and exit.
    if crate::process::lock_is_live(&udd) {
        anyhow::bail!(crate::errcode::code("launch.openElsewhere"));
    }

    // Stored proxy by id, else ephemeral inline (quick profiles, not in store).
    let bound_proxy = proxy::bound_to(&stored.meta)?;
    // A proxy the operator gives as an engine argument counts as one.
    let has_proxy = bound_proxy.is_some()
        || names_a_proxy(&settings::load().map(|s| s.extra_args).unwrap_or_default());
    // Only the engine this launcher installed has a known version; a browser path
    // the operator set is not judged.
    let engine = crate::runtime::binary_path()
        .ok()
        .filter(|managed| same_file(managed, &bin))
        .and_then(|_| crate::runtime::engine_version())
        .map(|version| (version, crate::runtime::engine_build()));
    let known_engine = engine
        .as_ref()
        .map(|(version, build)| (version.as_str(), build.as_deref()));
    if linux_proxy_crashes_engine(&stored.config, has_proxy, known_engine) {
        anyhow::bail!(crate::errcode::code("launch.linuxProxyEngineCrash"));
    }
    if known_engine.is_none() && has_proxy && claims_linux_desktop(&stored.config) {
        eprintln!(
            "[launcher] Linux fingerprint behind a proxy: engine version unknown or a custom browser path, so the crash guard is skipped"
        );
    }

    // The three lookups before the browser starts run side by side, so the
    // exit-IP guard adds no wait of its own: the UDP probe, the geo lookup
    // through the proxy (shared with the auto timezone and the WebRTC address
    // below, not repeated), and this computer's own address.
    let udp_probe = async {
        let Some(p) = bound_proxy.as_ref() else {
            return false;
        };
        if !matches!(p.kind, proxy::ProxyKind::Socks5) {
            return false;
        }
        // Live UDP probe; QUIC/WebRTC gating uses current capability not stale cache.
        match proxy::probe_udp(p).await {
            Ok(ms) => {
                eprintln!("[launcher] UDP relay OK ({ms} ms) for proxy {}", p.host);
                true
            }
            Err(e) => {
                // Fail closed. A cached pass is no evidence: a proxy edited
                // in place keeps its test history, and a VPN can make UDP
                // look fine at test time. Enabling QUIC/WebRTC on a relay
                // that drops UDP leaks or stalls the profile (CarterLeeAlt
                // 5b418a9; upstream 6c3f65a "udp-test-vpn").
                eprintln!(
                    "[launcher] UDP probe failed for proxy {} ({e}); QUIC and proxied WebRTC stay off",
                    p.host
                );
                false
            }
        }
    };
    let exit_lookup = async {
        let p = bound_proxy.as_ref()?;
        match proxy::geo_check(p, None).await {
            Ok(g) => Some(g),
            Err(e) => {
                eprintln!("[launcher] proxy geo failed: {e}");
                None
            }
        }
    };
    let leak_check = stored.meta.leak_check.unwrap_or(true);
    let own_ip_lookup = async {
        if bound_proxy.is_some() && leak_check && !allow_real_ip {
            exit_guard::direct_ips().await
        } else {
            Vec::new()
        }
    };
    let (proxy_udp_ok, exit_geo, own_ips) = tokio::join!(udp_probe, exit_lookup, own_ip_lookup);
    // A proxy whose lookup failed is not stopped here: that is how it has always
    // been, and a failed own-IP lookup proves nothing, so it lets the launch go.
    if exit_guard::blocks_launch(
        bound_proxy.is_some(),
        leak_check,
        allow_real_ip,
        exit_geo.as_ref().map(|g| g.ip.as_str()),
        &own_ips,
    ) {
        anyhow::bail!(crate::errcode::code_with(
            "launch.exitIpIsRealIp",
            &[("ip", exit_geo.as_ref().map_or("", |g| g.ip.as_str()))],
        ));
    }

    // Strip `_meta` wrapper and resolve "auto" sentinels before serialising.
    let mut raw = stored.config.clone();
    raw.remove("_meta");
    let launch_options = parse_launch_options(raw.remove("launch"))
        .context(crate::errcode::code("launch.optionsInvalid"))?;
    // Preserve legacy profile data in storage, but do not hand it to the
    // closed-source engine until the coherence gate in the design note passes.
    remove_unavailable_custom_fonts(&mut raw);
    let source = resolve_auto_fields(&mut raw, bound_proxy.as_ref(), exit_geo.clone()).await;
    fill_locale_from_language(&mut raw);
    crate::speech::settle_voices(&mut raw);
    ensure_name(&mut raw, profile_id);
    let last_launch = crate::last_launch::capture(
        &raw,
        exit_geo.as_ref(),
        source,
        bound_proxy.as_ref().map(|p| p.id.as_str()),
    );
    // A version Chrome could not report never reaches the engine, wherever the profile came from.
    crate::settle_platform_version(&mut raw);
    fill_window_from_screen(&mut raw);
    // The claimed screen still has to fit this monitor: the profile may have
    // moved to a smaller machine since it was created, and a window cannot be
    // larger than the screen it opens on. A display that holds the claim
    // leaves it untouched. "Real screen" mode hands the host's screen to the
    // engine instead, so there is nothing to fit.
    let real_screen = settings::load()
        .map(|s| wants_real_screen(s.screen_resolution_mode.as_deref(), &raw))
        .unwrap_or(false);
    if !real_screen {
        fit_window_to_screen(&mut raw);
        if let Some(w) = crate::main_window() {
            crate::clamp_screen_to_real_display(&w, &mut raw);
        }
    }
    let mut window_memory = WindowMemory::load(&stored.config, &udd);
    // A window somebody uses, not one a script sizes its clicks for or a sync group tiles.
    if !headless && !enable_cdp && sync_group.is_none() {
        window_memory.apply(&mut raw, real_screen);
    }
    let json =
        serde_json::to_string(&raw).context(crate::errcode::code("launch.serializeProfile"))?;

    // Pass fingerprint by file path — inline JSON overflows Windows' 32767-char CreateProcess limit.
    let fp_file = udd.join("fingerprint.json");
    std::fs::write(&fp_file, &json).context(crate::errcode::code("launch.writeFingerprint"))?;

    // Pre-warm Widevine CDM to avoid first-DRM-page component-updater stall.
    if let Err(e) = install_widevine(&udd) {
        eprintln!("[launcher] widevine pre-warm skipped: {e}");
    }

    let mut cmd = tokio::process::Command::new(&bin);
    cmd.arg(format!("--fingerprint-profile={}", fp_file.display()));
    // Never in the long `\\?\` form, also for a deep folder: the engine then keeps
    // no cookies, extensions or service workers on disk.
    cmd.arg(format!("--user-data-dir={}", udd.display()));

    // Per-profile window icon. A failure here is cosmetic, never fatal.
    let color = stored.meta.color.clone().filter(|c| !c.trim().is_empty());
    match crate::runtime::runtime_dir().and_then(|dir| {
        // Display name lives in the config, not in _meta; id as fallback.
        let name = stored
            .config
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(profile_id);
        crate::profile_icon::ensure_icon(&dir, name, color.as_deref())
    }) {
        Ok(path) => {
            cmd.arg(format!("--shardx-profile-icon={}", path.display()));
        }
        Err(e) => {
            eprintln!("[launcher] profile icon unavailable: {e:#}");
        }
    }
    // Turned off in Settings, no name in the omnibox or the window title.
    // Otherwise the same accent behind the profile-name pill, so the icon and
    // the window never disagree about a profile's colour. Left off for "auto":
    // the pill then keeps the toolbar colour, which follows the theme.
    let show_name = settings::load().map_or(true, |s| s.show_profile_name);
    for arg in profile_name_args(show_name, color.as_deref()) {
        cmd.arg(arg);
    }
    cmd.arg("--no-first-run");

    // The browser's OWN strings -- form validation bubbles, context menus, the
    // built-in error and PDF pages -- come from Chromium's UI locale, which it
    // reads from the host OS unless told otherwise. A profile that claims
    // en-US but whose right-click menu is in Russian has announced the machine
    // behind it, so pass the locale the profile actually resolved to.
    if let Some(locale) = raw
        .get("icu_locale")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
    {
        cmd.arg(format!("--lang={locale}"));
    }

    for arg in &launch_options.args {
        cmd.arg(arg);
    }
    // Extensions come from two places: explicit launch options (ours) and the
    // extension library (upstream). Chromium loads only what
    // --disable-extensions-except allows, so both lists go in together.
    let mut ext_paths: Vec<String> = launch_options
        .extension_dirs
        .iter()
        .map(|p| p.display().to_string())
        .collect();
    ext_paths.extend(
        extensions::launch_paths(profile_id, &stored.meta.folder, &stored.meta.extensions)
            .iter()
            .map(|p| p.display().to_string()),
    );
    if !ext_paths.is_empty() {
        let joined = ext_paths.join(",");
        cmd.arg(format!("--disable-extensions-except={joined}"));
        cmd.arg(format!("--load-extension={joined}"));
    }

    // Folder bookmarks, written before the browser reads the file.
    match bookmarks::apply_to_profile(&udd, &stored.meta.folder) {
        Ok(n) if n > 0 => eprintln!("[launcher] {n} folder bookmark(s) applied"),
        Ok(_) => {}
        Err(e) => eprintln!("[launcher] bookmarks skipped: {e}"),
    }
    // Interactive launches: restore previous session, suppress crash bubble.
    // `launch.restore_session: false` opts a profile out — automation profiles
    // pile up tabs that nobody closes, and restoring them all at once is what
    // makes a long-idle profile crawl on reopen.
    if !headless && !enable_cdp {
        if launch_options.restore_session {
            cmd.arg("--restore-last-session");
        }
        cmd.arg("--hide-crash-restore-bubble");
    }

    // Credentials the engine cannot carry inline (#100) and a proxy behind
    // another one go through a loopback relay; it must outlive the spawn, so the
    // tracker takes it below.
    let mut proxy_relay = None;
    if let Some(p) = bound_proxy.as_ref() {
        let proxy_arg = if crate::proxy_relay::needs_relay(p) {
            let relay = crate::proxy_relay::start(p.clone()).await?;
            let arg = relay.proxy_server_arg();
            eprintln!(
                "[launcher] engine reaches proxy {} over a loopback relay",
                p.host
            );
            proxy_relay = Some(relay);
            arg
        } else {
            p.to_proxy_server_arg()
        };
        cmd.arg(format!("--proxy-server={proxy_arg}"));

        // QUIC: enable only when proxy UDP relay verified; rely on Alt-Svc upgrade path.
        if proxy_udp_ok {
            cmd.arg("--enable-quic");
            eprintln!(
                "[launcher] QUIC enabled (Alt-Svc upgrade path): proxy {} UDP relay verified",
                p.host
            );
        } else {
            cmd.arg("--disable-quic");
            eprintln!(
                "[launcher] QUIC disabled: proxy {} has no working UDP relay",
                p.host
            );
        }
    } else if !names_a_proxy(&settings::load().map(|s| s.extra_args).unwrap_or_default()) {
        // No proxy bound means direct, not "whatever the OS is set to". Without
        // this, Chromium follows a system proxy (Clash, v2rayN, a corporate PAC)
        // while timezone and geo were resolved from the direct IP, so the
        // profile's exit IP and its claimed location disagree (CarterLeeAlt
        // a673138). An operator who routes through a proxy on purpose names it
        // in the global extra arguments, which this leaves alone.
        cmd.arg("--no-proxy-server");
    }

    // WebRTC IP policy: block / tcp_only / auto (auto = relay if UDP, else tcp_only).
    let webrtc_mode = raw.get("webrtc").and_then(|v| v.as_str()).unwrap_or("auto");
    let latest = bound_proxy.as_ref().and_then(|p| proxy::latest_test(&p.id));
    // Live geo for ICE-candidate spoofing, cached snapshot as fallback.
    let proxy_public_ip: Option<String> = if bound_proxy.is_some() {
        match exit_geo.as_ref() {
            Some(g) if !g.ip.is_empty() => Some(g.ip.clone()),
            _ => latest
                .as_ref()
                .map(|s| s.ip.clone())
                .filter(|ip| !ip.is_empty()),
        }
    } else {
        None
    };
    match webrtc_mode {
        "block" => {
            cmd.arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
            cmd.arg("--shardx-webrtc-policy=block");
            eprintln!("[launcher] WebRTC blocked (servers stripped, relay-only, UDP off)");
        }
        "tcp_only" => {
            cmd.arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
            cmd.arg("--shardx-webrtc-policy=tcp_only");
            if let Some(ip) = proxy_public_ip.as_deref() {
                cmd.arg(format!("--shardx-webrtc-public-ip={ip}"));
            }
            eprintln!("[launcher] WebRTC: TCP-only (servers stripped, mDNS host only, UDP off)");
        }
        _ => {
            if bound_proxy.is_none() {
                // No proxy bound — let WebRTC use the host network natively
                // (real IP shows in ICE candidates, which is what the user wants
                // when they explicitly didn't bind a proxy).
                eprintln!("[launcher] WebRTC auto -> native (no proxy bound)");
            } else if !proxy_udp_ok {
                cmd.arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
                cmd.arg("--shardx-webrtc-policy=tcp_only");
                if let Some(ip) = proxy_public_ip.as_deref() {
                    cmd.arg(format!("--shardx-webrtc-public-ip={ip}"));
                }
                eprintln!("[launcher] WebRTC auto -> TCP-only (no proxied UDP available)");
            } else {
                eprintln!("[launcher] WebRTC auto -> through proxy UDP relay");
            }
        }
    }

    // Screen resolution mode: presence-only switch to use host monitor.
    let s = settings::load()?;
    if wants_real_screen(s.screen_resolution_mode.as_deref(), &raw) {
        cmd.arg("--shardx-real-screen");
    }

    // The bus is the process's link to the launcher, not the group's — the page
    // helper reports over it on launches that belong to no group at all.
    if bus_port != 0 {
        cmd.arg(format!("--shardx-bus=127.0.0.1:{bus_port}"));
        cmd.arg(format!("--shardx-bus-token={bus_token}"));
        cmd.arg(format!("--shardx-sync-profile={profile_id}"));
    }
    if let Some(group) = sync_group {
        cmd.arg(format!("--shardx-sync-group={group}"));
    }
    if s.helper_enabled {
        // In a group too: the fill travels as a command, not as input, so each
        // window fills with its own generated person.
        cmd.arg("--shardx-helper");
    }
    if s.camera_enabled {
        // No value — the picture is chosen in the running browser. Without the
        // switch the machine's own camera answers.
        cmd.arg("--shardx-camera");
    }

    // CDP: port=0 makes Chrome pick free port and write DevToolsActivePort.
    if enable_cdp {
        let _ = std::fs::remove_file(udd.join("DevToolsActivePort"));
    }
    cmd.args(cdp_args(enable_cdp));

    if headless {
        cmd.arg("--headless=new");
    }
    if wants_lean(s.lean_windows, headless) {
        cmd.arg("--shardx-lean");
    }

    // Disable WebGPU when profile omits `webgpu` (matches real Linux Chrome).
    let webgpu_present = raw.get("webgpu").map(|v| !v.is_null()).unwrap_or(false);
    let mut extra_args = settings::parse_extra_args(&s.extra_args);
    cmd.args(disabled_features_arg(
        webgpu_present,
        cfg!(windows),
        &mut extra_args,
    ));
    // Operator's own switches, last so they win a repeat.
    cmd.args(extra_args);

    cmd.stdout(Stdio::null()).stderr(Stdio::null());
    #[cfg(target_os = "windows")]
    {
        // 0x08000000 = CREATE_NO_WINDOW — suppress the brief console flash
        // when a Tauri GUI app spawns the engine binary.
        cmd.creation_flags(0x08000000);
    }
    // The proxy probe and the geo lookup are the slow part; a cancel made while
    // they ran stops here, before any browser exists. The relay, if one was
    // started, closes when it drops on the way out.
    check_cancel(profile_id)?;
    let mut child = cmd
        .spawn()
        .context(crate::errcode::code("launch.spawnFailed"))?;
    window_memory.save(&udd);
    if let Err(error) = profile::touch_launched(profile_id, None, last_launch) {
        let _ = child.kill().await;
        let _ = child.wait().await;
        return Err(error).context(crate::errcode::code("launch.persistMetadata"));
    }
    let tracked = Tracker::shared().track_with_relay(
        profile_id.to_string(),
        child,
        stored.meta.temporary,
        proxy_relay,
        Some(udd.clone()),
    );
    drop(launch_claim);
    // A cancel made while the browser was being started: Stop could not see it yet.
    if let Err(cancelled) = check_cancel(profile_id) {
        Tracker::shared().kill(profile_id).await?;
        return Err(cancelled);
    }
    match bound_proxy.as_ref() {
        Some(p) => exit_guard::watch(profile_id, p, exit_geo.as_ref()),
        // Started again without a proxy: nothing left to watch.
        None => exit_guard::unwatch(profile_id),
    }

    let cdp = if enable_cdp {
        match read_devtools_endpoint(profile_id, &udd).await {
            Some(c) => {
                eprintln!(
                    "[launcher] CDP ready for {profile_id}: {}",
                    c.web_socket_debugger_url
                );
                if Tracker::shared().set_cdp_if_instance(
                    profile_id,
                    &tracked.launch_instance_token,
                    c.clone(),
                ) {
                    Some(c)
                } else {
                    None
                }
            }
            None => {
                eprintln!("[launcher] CDP: DevToolsActivePort not found within timeout");
                None
            }
        }
    } else {
        None
    };

    Ok(LaunchOutcome {
        pid: tracked.pid,
        launch_instance_token: tracked.launch_instance_token,
        cdp,
    })
}

fn parse_launch_options(value: Option<Value>) -> Result<LaunchOptions> {
    let Some(value) = value else {
        return Ok(LaunchOptions::default());
    };
    let obj = value
        .as_object()
        .context(crate::errcode::code("launch.optionsNotObject"))?;
    Ok(LaunchOptions {
        args: parse_launch_args(obj.get("args"))?,
        extension_dirs: parse_dirs(obj.get("extension_dirs"), "launch.extension_dirs")?,
        restore_session: match obj.get("restore_session") {
            None | Some(Value::Null) => true,
            Some(v) => v
                .as_bool()
                .context(crate::errcode::code("launch.restoreSessionNotBool"))?,
        },
    })
}

fn remove_unavailable_custom_fonts(raw: &mut serde_json::Map<String, Value>) -> bool {
    raw.remove("custom_fonts").is_some()
}

fn parse_launch_args(value: Option<&Value>) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for arg in parse_string_list(value, "launch.args", 256)? {
        let arg = sanitize_launch_arg(&arg)?;
        if seen.insert(arg.clone()) {
            out.push(arg);
        }
    }
    Ok(out)
}

fn parse_string_list(value: Option<&Value>, label: &str, max_len: usize) -> Result<Vec<String>> {
    let Some(value) = value else {
        return Ok(Vec::new());
    };
    let arr = value
        .as_array()
        .with_context(|| crate::errcode::code_with("launch.listNotArray", &[("label", label)]))?;
    let mut out = Vec::new();
    for item in arr {
        let s = item
            .as_str()
            .with_context(|| {
                crate::errcode::code_with("launch.listNotStrings", &[("label", label)])
            })?
            .trim();
        if s.is_empty() {
            continue;
        }
        if s.len() > max_len || s.chars().any(|c| c.is_control()) {
            anyhow::bail!(crate::errcode::code_with(
                "launch.listBadString",
                &[("label", label)]
            ));
        }
        out.push(s.to_string());
    }
    Ok(out)
}

fn parse_dirs(value: Option<&Value>, label: &str) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for s in parse_string_list(value, label, 1024)? {
        if s.contains(',') {
            anyhow::bail!(crate::errcode::code_with(
                "launch.dirHasComma",
                &[("label", label)]
            ));
        }
        let path = PathBuf::from(&s);
        if !path.is_absolute() {
            anyhow::bail!(crate::errcode::code_with(
                "launch.dirNotAbsolute",
                &[("label", label)]
            ));
        }
        if !path.is_dir() {
            anyhow::bail!(crate::errcode::code_with(
                "launch.dirMissing",
                &[("label", label), ("path", &s)],
            ));
        }
        let canonical = path
            .canonicalize()
            .with_context(|| format!("canonicalize {s}"))?;
        let key = canonical.to_string_lossy().to_string();
        if seen.insert(key) {
            out.push(canonical);
        }
    }
    Ok(out)
}

fn sanitize_launch_arg(arg: &str) -> Result<String> {
    if !arg.starts_with("--") || arg == "--" {
        anyhow::bail!(crate::errcode::code_with(
            "launch.argPrefix",
            &[("arg", arg)]
        ));
    }
    if arg.len() > 512 || arg.chars().any(|c| c.is_control() || c.is_whitespace()) {
        anyhow::bail!(crate::errcode::code("launch.argBadChars"));
    }
    let name = arg[2..]
        .split(['=', ' '])
        .next()
        .unwrap_or_default()
        .trim()
        .to_ascii_lowercase();
    if !SAFE_LAUNCH_SWITCHES.contains(&name.as_str()) {
        anyhow::bail!(crate::errcode::code_with(
            "launch.argNotAllowed",
            &[("name", &name)]
        ));
    }
    Ok(arg.trim().to_string())
}

const SAFE_LAUNCH_SWITCHES: &[&str] = &[
    "allow-file-access-from-files",
    "autoplay-policy",
    "disable-background-networking",
    "disable-background-timer-throttling",
    "disable-backgrounding-occluded-windows",
    "disable-breakpad",
    "disable-component-update",
    "disable-dev-shm-usage",
    "disable-gpu-watchdog",
    "disable-notifications",
    "disable-popup-blocking",
    "disable-renderer-backgrounding",
    "force-color-profile",
    "ignore-certificate-errors",
    "mute-audio",
    "start-maximized",
    "use-fake-device-for-media-stream",
    "use-fake-ui-for-media-stream",
    "window-position",
    "window-size",
];

/// Poll `<udd>/DevToolsActivePort` for ~6s; line 1 = port, line 2 = ws path.
/// Profiles whose launch was cancelled while still on its way (upstream
/// 081770c, "cancel-start"). A launch behind a slow proxy can sit in Starting
/// for a long while; the probes finish their call and the launch stops at the
/// last look before the browser would start. One that already started its
/// browser is past cancelling: Stop handles that one.
static CANCELS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

pub fn cancel(profile_id: &str) {
    let mut c = CANCELS.lock().unwrap_or_else(|p| p.into_inner());
    if !c.iter().any(|p| p == profile_id) {
        c.push(profile_id.to_string());
    }
}

fn check_cancel(profile_id: &str) -> Result<()> {
    let hit = CANCELS
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .iter()
        .any(|p| p == profile_id);
    if hit {
        anyhow::bail!(crate::errcode::code("launch.cancelled"));
    }
    Ok(())
}

/// Clears a profile's cancel when its launch starts and when it ends, however
/// it ends: a cancel is for the launch that was on its way, never the next one.
struct CancelScope(String);

impl CancelScope {
    fn start(profile_id: &str) -> Self {
        Self::clear(profile_id);
        CancelScope(profile_id.to_string())
    }

    fn clear(profile_id: &str) {
        CANCELS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .retain(|p| p != profile_id);
    }
}

impl Drop for CancelScope {
    fn drop(&mut self) {
        Self::clear(&self.0);
    }
}

/// The engine switches for the profile-name pill: hidden, or tinted with the
/// profile's colour when it has one.
fn profile_name_args(show: bool, color: Option<&str>) -> Vec<String> {
    match (show, color) {
        (false, _) => vec!["--shardx-hide-profile-name".into()],
        (true, Some(c)) => vec![format!("--shardx-profile-pill-color={c}")],
        (true, None) => Vec::new(),
    }
}

/// Whether the operator's extra arguments choose a proxy themselves.
fn names_a_proxy(extra_args: &str) -> bool {
    settings::parse_extra_args(extra_args).iter().any(|a| {
        ["--proxy-server", "--proxy-pac-url", "--proxy-auto-detect"]
            .iter()
            .any(|p| a.starts_with(p))
    })
}

/// How long a launch waits for the browser to publish its debugging port. Six
/// seconds was not enough for a cold engine behind a slow proxy, and the start
/// then reported no CDP for a browser that came up moments later (upstream
/// 6c3f65a, "start-cdp-wait").
const CDP_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// None also as soon as the browser has gone or was told to stop.
async fn read_devtools_endpoint(profile_id: &str, udd: &Path) -> Option<process::CdpInfo> {
    let file = udd.join("DevToolsActivePort");
    let deadline = std::time::Instant::now() + CDP_WAIT;
    let up =
        || Tracker::shared().is_running(profile_id) && !Tracker::shared().is_closing(profile_id);
    while std::time::Instant::now() < deadline && up() {
        if let Ok(txt) = std::fs::read_to_string(&file) {
            let mut lines = txt.lines();
            if let (Some(port_s), Some(path)) = (lines.next(), lines.next()) {
                if let Ok(port) = port_s.trim().parse::<u16>() {
                    return Some(process::CdpInfo {
                        port,
                        http_url: format!("http://127.0.0.1:{port}"),
                        web_socket_debugger_url: format!("ws://127.0.0.1:{port}{}", path.trim()),
                    });
                }
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    None
}

/// A fixed language with no locale of its own: Intl and the browser's menus would otherwise
/// take this computer's language.
fn fill_locale_from_language(cfg: &mut serde_json::Map<String, serde_json::Value>) {
    let named = |v: Option<&serde_json::Value>| {
        v.and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != "auto")
            .map(str::to_owned)
    };
    if named(cfg.get("icu_locale")).is_some() {
        return;
    }
    if let Some(language) = named(cfg.get("navigator").and_then(|n| n.get("language"))) {
        cfg.insert("icu_locale".into(), language.into());
    }
}

/// The engine refuses a whole fingerprint without a name, says nothing, and shows
/// pages this computer's own values instead.
fn ensure_name(cfg: &mut serde_json::Map<String, serde_json::Value>, id: &str) {
    if cfg
        .get("name")
        .and_then(Value::as_str)
        .is_none_or(str::is_empty)
    {
        cfg.insert("name".into(), id.into());
    }
}

/// Resolve "auto" sentinels in profile JSON; with proxy: live → cached → country tag → host warn.
/// `exit_geo` is the launch's own lookup through the proxy, None when it failed.
/// Returns where the values came from (empty when nothing was auto).
async fn resolve_auto_fields(
    cfg: &mut serde_json::Map<String, serde_json::Value>,
    proxy_opt: Option<&proxy::ProxyEntry>,
    exit_geo: Option<proxy::GeoInfo>,
) -> &'static str {
    let want_tz_auto = cfg.get("timezone").and_then(|v| v.as_str()) == Some("auto");
    let want_lang_auto = cfg
        .get("navigator")
        .and_then(|n| n.get("language"))
        .and_then(|v| v.as_str())
        == Some("auto");
    let want_geo_auto = matches!(
        cfg.get("geolocation")
            .and_then(|g| g.get("mode"))
            .and_then(|v| v.as_str()),
        Some("auto")
    );

    if !(want_tz_auto || want_lang_auto || want_geo_auto) {
        return "";
    }

    eprintln!(
        "[launcher] resolving auto fields (tz={} lang={} geo={} proxy={})",
        want_tz_auto,
        want_lang_auto,
        want_geo_auto,
        proxy_opt
            .map(|p| format!("{}:{}", p.host, p.port))
            .unwrap_or_else(|| "(direct)".into()),
    );

    // ---- geo source ----
    let mut source = "";
    let geo: Option<proxy::GeoInfo> = match proxy_opt {
        Some(p) => match exit_geo {
            Some(g) => {
                source = "proxy-live";
                Some(g)
            }
            None => {
                eprintln!("[launcher] proxy geo unavailable — falling back to cached snapshot");
                if let Some(snap) = proxy::latest_test(&p.id) {
                    if !snap.country_code.is_empty() || !snap.timezone.is_empty() {
                        source = "cached-snapshot";
                        Some(proxy::GeoInfo {
                            ip: snap.ip,
                            country: snap.country,
                            country_code: snap.country_code,
                            region: snap.region,
                            city: snap.city,
                            isp: snap.isp,
                            timezone: snap.timezone,
                            latitude: snap.latitude,
                            longitude: snap.longitude,
                            provider: snap.provider,
                        })
                    } else {
                        None
                    }
                } else {
                    None
                }
                .or_else(|| {
                    if !p.country.is_empty() {
                        source = "country-tag";
                        Some(proxy::GeoInfo {
                            ip: String::new(),
                            country: String::new(),
                            country_code: p.country.clone(),
                            region: String::new(),
                            city: String::new(),
                            isp: String::new(),
                            timezone: String::new(),
                            latitude: 0.0,
                            longitude: 0.0,
                            provider: String::new(),
                        })
                    } else {
                        None
                    }
                })
            }
        },
        None => match proxy::geo_check_via(None, None).await {
            Ok(g) => {
                source = "direct-live";
                Some(g)
            }
            Err(e) => {
                eprintln!("[launcher] direct geo failed: {e} — falling back to host TZ/locale");
                None
            }
        },
    };

    let host_warn = || {
        if proxy_opt.is_some() {
            eprintln!(
                "[launcher] WARNING: proxy is bound but every geo source failed; \
                 using UTC and en-US — re-test the proxy or set the timezone manually."
            );
        }
    };

    // ---- concrete tz/locale/lat/lng ----
    let (resolved_tz, resolved_locale, resolved_lat, resolved_lng) = match geo {
        Some(ref g) => {
            let tz = if !g.timezone.is_empty() {
                g.timezone.clone()
            } else {
                proxy::country_to_timezone(&g.country_code).to_string()
            };
            let locale = proxy::country_to_locale(&g.country_code).to_string();
            let lat = if g.latitude != 0.0 {
                Some(g.latitude)
            } else {
                None
            };
            let lng = if g.longitude != 0.0 {
                Some(g.longitude)
            } else {
                None
            };
            (tz, locale, lat, lng)
        }
        None => {
            host_warn();
            let (tz, locale) = unlocated_zone(proxy_opt.is_some(), host_timezone(), host_locale());
            (tz, locale, None, None)
        }
    };

    eprintln!("[launcher] resolved tz={resolved_tz} locale={resolved_locale} (source={source})");

    if want_tz_auto {
        cfg.insert(
            "timezone".into(),
            serde_json::Value::String(resolved_tz.clone()),
        );
    }

    if want_lang_auto {
        let (language, accept, languages) = auto_language_fields(&resolved_locale);
        if let Some(nav) = cfg.get_mut("navigator").and_then(|v| v.as_object_mut()) {
            nav.insert(
                "language".into(),
                serde_json::Value::String(language.clone()),
            );
            nav.insert("accept_language".into(), serde_json::Value::String(accept));
            nav.insert("languages".into(), serde_json::Value::Array(languages));
        }
        // Always overwrite icu_locale so it matches resolved navigator.language.
        cfg.insert("icu_locale".into(), serde_json::Value::String(language));
    }

    if want_geo_auto {
        if let (Some(lat), Some(lng)) = (resolved_lat, resolved_lng) {
            cfg.insert(
                "geolocation".into(),
                serde_json::json!({
                    "mode": "manual",
                    "latitude": lat,
                    "longitude": lng,
                    "accuracy": 50.0,
                }),
            );
        } else {
            cfg.remove("geolocation");
        }
    }
    if geo.is_none() {
        "host"
    } else {
        source
    }
}

/// navigator.language, Accept-Language and navigator.languages for a resolved locale. Chrome's own list
/// for that language, not a fixed English tail.
fn auto_language_fields(locale: &str) -> (String, String, Vec<serde_json::Value>) {
    let list = crate::chrome_languages::chrome_languages(locale);
    let accept = crate::chrome_languages::accept_language_header(&list);
    // Chrome reports the first listed language as navigator.language (and chrome_languages
    // canonicalises the tag), so take it from the list rather than the raw locale.
    let language = list[0].clone();
    let languages = list.into_iter().map(serde_json::Value::String).collect();
    (language, accept, languages)
}

/// An edit that changes navigator.language takes `icu_locale`, the language list and
/// Accept-Language along, except those the edit set itself; the profile editor does the
/// same. The engine reads `icu_locale` first, so a stale one kept Intl and the browser's own
/// menus in the old language. Idea from ProxyShard/ShardBrowser v2.1.8 (MIT).
pub(crate) fn language_edit_carries_locale(
    old: &serde_json::Map<String, serde_json::Value>,
    new: &mut serde_json::Map<String, serde_json::Value>,
) {
    use serde_json::Value;
    let nav = |c: &serde_json::Map<String, Value>, key: &str| {
        c.get("navigator")
            .and_then(|n| n.get(key))
            .cloned()
            .unwrap_or_default()
    };
    let Some(language) = nav(new, "language").as_str().map(str::to_owned) else {
        return;
    };
    let icu = |c: &serde_json::Map<String, Value>| c.get("icu_locale").cloned().unwrap_or_default();
    // Chrome's list starts with the page language. Chrome's own list for another language was read
    // back before an earlier edit, so it and the values that start with its first tag are no choice.
    let first_tag = |v: &Value| {
        let text = v.as_str().or_else(|| v[0].as_str()).unwrap_or_default();
        text.split([',', ';']).next().unwrap_or("").to_owned()
    };
    let base = |tag: &str| tag.split('-').next().unwrap_or("").to_lowercase();
    let list_tag = first_tag(&nav(new, "languages"));
    let stale = language != "auto"
        && !list_tag.is_empty()
        && base(&list_tag) != base(&language)
        && nav(new, "languages") == Value::Array(auto_language_fields(&list_tag).2);
    let same_list = nav(new, "languages") == nav(old, "languages");
    if nav(old, "language") == language.as_str() && (!stale || same_list) {
        return;
    }
    // "auto" is resolved at each launch, which writes all of them.
    let (first, accept, languages) = if language == "auto" {
        (Value::Null, Value::Null, Value::Null)
    } else {
        let (first, accept, languages) = auto_language_fields(&language);
        (first.into(), accept.into(), Value::Array(languages))
    };
    // Left out, null or as stored: the edit did not choose a value. The short form of the
    // stored tag ("de" for "de-DE") is no new language, so what is stored for it stays.
    let same_language = first == nav(old, "language");
    let untouched = |now: &Value, before: &Value| {
        now.is_null() || (stale && first_tag(now) == list_tag) || (!same_language && now == before)
    };
    let list_follows = untouched(&nav(new, "languages"), &nav(old, "languages"));
    let accept_follows = untouched(&nav(new, "accept_language"), &nav(old, "accept_language"));
    let icu_follows = untouched(&icu(new), &icu(old));
    let keeps_list = !list_follows && same_list;
    let accept = match nav(new, "languages").as_array() {
        Some(kept) if !list_follows => {
            let kept: Vec<String> = kept
                .iter()
                .filter_map(|l| l.as_str().map(str::to_owned))
                .collect();
            crate::chrome_languages::accept_language_header(&kept).into()
        }
        _ => accept,
    };

    if let Some(target) = new.get_mut("navigator").and_then(|n| n.as_object_mut()) {
        // Chrome reports the first listed language: "de" is stored as "de-DE".
        if first.is_string() && (list_follows || keeps_list) {
            target.insert("language".into(), first.clone());
        }
        if list_follows {
            target.insert("languages".into(), languages);
        }
        if accept_follows {
            target.insert("accept_language".into(), accept);
        }
    }
    if icu_follows {
        new.insert("icu_locale".into(), first);
    }
}

/// Copy cached Widevine CDM into `<udd>/WidevineCdm/<version>/` (versioned layout
/// required by Chromium's DefaultComponentInstaller). No-op if cache absent.
fn install_widevine(udd: &Path) -> Result<()> {
    let src = store::widevine_cache_dir()?;
    if !src.exists() {
        anyhow::bail!(crate::errcode::code_with(
            "launch.cacheMissing",
            &[("path", &src.display().to_string())],
        ));
    }
    let manifest_path = src.join("manifest.json");
    if !manifest_path.exists() {
        anyhow::bail!(crate::errcode::code("launch.cacheNeedsReseed"));
    }
    let manifest_text = std::fs::read_to_string(&manifest_path)?;
    let manifest: serde_json::Value = serde_json::from_str(&manifest_text)
        .context(crate::errcode::code("launch.widevineParse"))?;
    let version = manifest
        .get("version")
        .and_then(|v| v.as_str())
        .ok_or_else(|| anyhow::anyhow!(crate::errcode::code("launch.widevineNoVersion")))?;

    let widevine_root = udd.join("WidevineCdm");
    let versioned = widevine_root.join(version);
    if versioned.exists() {
        return write_widevine_hint(&widevine_root, &versioned);
    }
    // Clean up any stale flat layout from older launcher versions.
    let flat_manifest = widevine_root.join("manifest.json");
    if flat_manifest.exists() {
        for stray in ["manifest.json", "LICENSE", "_platform_specific"] {
            let p = widevine_root.join(stray);
            if p.is_dir() {
                let _ = std::fs::remove_dir_all(&p);
            } else if p.exists() {
                let _ = std::fs::remove_file(&p);
            }
        }
    }
    copy_dir_recursive(&src, &versioned)
        .with_context(|| format!("copy {} → {}", src.display(), versioned.display()))?;
    // Chromium reads this single-line marker on startup.
    std::fs::write(
        widevine_root.join("latest-component-updated-version"),
        version,
    )?;
    write_widevine_hint(&widevine_root, &versioned)?;
    eprintln!("[launcher] widevine pre-warmed: {}", versioned.display());
    Ok(())
}

/// The hint Chrome on Linux loads its component CDM from at start, before the sandbox closes
/// (component_widevine_cdm_hint_file_linux.cc): without it a CDM put in place here is found
/// only by the next start. Other platforms find the version folder themselves; the file is
/// harmless there.
fn write_widevine_hint(root: &Path, versioned: &Path) -> Result<()> {
    let hint = root.join("latest-component-updated-widevine-cdm");
    let body = serde_json::json!({ "Path": versioned.to_string_lossy() }).to_string();
    if std::fs::read_to_string(&hint).ok().as_deref() != Some(body.as_str()) {
        std::fs::write(&hint, body)?;
    }
    Ok(())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        let ty = entry.file_type()?;
        if ty.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else if ty.is_symlink() {
            // Resolve symlinks so dst tree stays portable across hosts.
            let target = std::fs::read_link(&from)?;
            let resolved = if target.is_absolute() {
                target
            } else {
                from.parent().unwrap().join(target)
            };
            if resolved.is_dir() {
                copy_dir_recursive(&resolved, &to)?;
            } else {
                std::fs::copy(&resolved, &to)?;
            }
        } else {
            std::fs::copy(&from, &to)?;
        }
    }
    Ok(())
}

/// The time zone and language of a profile no lookup could place. Behind a proxy
/// never this computer's own: they would say where the operator really is.
fn unlocated_zone(proxied: bool, tz: Option<String>, locale: Option<String>) -> (String, String) {
    let own = |value: Option<String>, neutral: &str| {
        value
            .filter(|_| !proxied)
            .unwrap_or_else(|| neutral.to_string())
    };
    (own(tz, "UTC"), own(locale, "en-US"))
}

/// Read host TZ from /etc/localtime symlink, fall back to $TZ.
fn host_timezone() -> Option<String> {
    if let Ok(target) = std::fs::read_link("/etc/localtime") {
        let path = target.to_string_lossy().into_owned();
        for prefix in ["/usr/share/zoneinfo/", "/var/db/timezone/zoneinfo/"] {
            if let Some(tz) = path.strip_prefix(prefix) {
                return Some(tz.to_string());
            }
        }
    }
    std::env::var("TZ").ok().filter(|s| !s.is_empty())
}

/// Extract BCP-47 locale from $LANG/$LC_ALL ("en_US.UTF-8" → "en-US").
fn host_locale() -> Option<String> {
    for var in ["LANG", "LC_ALL", "LC_MESSAGES"] {
        if let Ok(v) = std::env::var(var) {
            let stripped = v.split('.').next().unwrap_or("").replace('_', "-");
            if stripped.contains('-') {
                return Some(stripped);
            }
        }
    }
    None
}

#[cfg(test)]
mod cancel_tests {
    use super::{cancel, check_cancel, CancelScope};

    #[test]
    fn a_cancel_stops_only_the_launch_it_was_made_for() {
        let id = "cancel-test-profile";
        let scope = CancelScope::start(id);
        assert!(check_cancel(id).is_ok());
        cancel(id);
        let err = check_cancel(id).unwrap_err().to_string();
        assert!(err.contains("launch.cancelled"), "{err}");
        assert!(check_cancel("another-profile").is_ok());
        drop(scope);
        // Late, after that launch returned: the next launch starts clean.
        cancel(id);
        let _next = CancelScope::start(id);
        assert!(check_cancel(id).is_ok());
    }
}

#[cfg(test)]
mod missing_proxy_tests {
    #[test]
    fn a_proxy_nobody_could_place_never_gets_this_computers_time_zone() {
        let zone = |proxied, tz: Option<&str>, locale: Option<&str>| {
            super::unlocated_zone(proxied, tz.map(Into::into), locale.map(Into::into))
        };
        let own = (Some("Asia/Ho_Chi_Minh"), Some("vi-VN"));
        assert_eq!(zone(true, own.0, own.1), ("UTC".into(), "en-US".into()));
        assert_eq!(
            zone(false, own.0, own.1),
            ("Asia/Ho_Chi_Minh".into(), "vi-VN".into())
        );
        assert_eq!(zone(false, None, None), ("UTC".into(), "en-US".into()));
    }

    #[test]
    fn a_profile_whose_proxy_is_gone_refuses_to_start() {
        let _config = crate::store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let _lifecycle = crate::profile::lifecycle_test_guard();
        let dir = tempfile::tempdir().unwrap();
        crate::store::set_config_root(Some(dir.path().to_path_buf()));
        // Not an engine: a launch that got past the proxy fails to spawn it.
        let engine = dir.path().join("not-an-engine.txt");
        std::fs::write(&engine, b"").unwrap();
        let mut settings = crate::settings::load().unwrap();
        settings.browser_path = Some(engine.display().to_string());
        crate::settings::save(&settings).unwrap();
        let mut stored = crate::profile::StoredProfile::default();
        stored.meta.proxy_id = Some("deleted-proxy".into());
        crate::profile::save_raw(&mut stored).unwrap();

        // Blocking, so the store locks are not held across an await.
        let result = tokio::runtime::Runtime::new()
            .unwrap()
            .block_on(super::launch_profile(&stored.meta.id, false, true, false));
        crate::store::set_config_root(None);
        let err = format!("{:#}", result.err().expect("the launch must be refused"));
        assert!(
            crate::errcode::has_code(&err, "proxy.boundProxyMissing"),
            "{err}"
        );
    }
}

#[cfg(test)]
mod linux_proxy_tests {
    use super::{linux_proxy_crashes_engine as blocked, names_a_proxy, same_file};
    use serde_json::json;

    fn config(platform: &str) -> serde_json::Map<String, serde_json::Value> {
        json!({ "navigator": { "platform": platform } })
            .as_object()
            .unwrap()
            .clone()
    }

    const BAD: Option<(&str, Option<&str>)> = Some(("159.0.8154.58", Some("1")));

    #[test]
    fn a_linux_profile_behind_a_proxy_is_refused_on_a_crashing_engine() {
        for engine in ["159.0.8154.58", "159.0.8154.59"] {
            assert!(blocked(
                &config("Linux x86_64"),
                true,
                Some((engine, Some("1")))
            ));
            assert!(blocked(&config("Linux"), true, Some((engine, Some("1")))));
            // An unknown build still blocks.
            assert!(blocked(&config("Linux"), true, Some((engine, None))));
        }
    }

    #[test]
    fn a_proxy_given_as_an_engine_argument_counts() {
        let linux = config("Linux x86_64");
        assert!(blocked(
            &linux,
            names_a_proxy("--proxy-server=http://10.0.0.1:3128"),
            BAD
        ));
        assert!(blocked(
            &linux,
            names_a_proxy("--proxy-pac-url=http://corp/p.pac"),
            BAD
        ));
        assert!(!blocked(&linux, names_a_proxy("--mute-audio"), BAD));
    }

    #[test]
    fn everything_else_still_starts() {
        let linux = config("Linux x86_64");
        // Another OS, with a proxy, on a crashing engine.
        for platform in ["Windows", "Win32", "MacIntel", "macOS"] {
            assert!(!blocked(&config(platform), true, BAD));
        }
        // No proxy.
        assert!(!blocked(&linux, false, BAD));
        // Another engine, a rebuild of the same Chromium, or one that is not known.
        assert!(!blocked(&linux, true, Some(("158.0.8127.36", Some("4")))));
        assert!(!blocked(&linux, true, Some(("159.0.8154.60", Some("1")))));
        assert!(!blocked(&linux, true, Some(("159.0.8154.58", Some("2")))));
        assert!(!blocked(&linux, true, None));
        // A phone says Linux too.
        let mut phone = config("Linux armv8l");
        phone.insert("client_hints".into(), json!({ "mobile": true }));
        assert!(!blocked(&phone, true, BAD));
    }

    #[test]
    fn a_path_is_the_managed_engine_however_it_is_spelled() {
        let dir = tempfile::tempdir().unwrap();
        let engine = dir.path().join("shardx.exe");
        std::fs::write(&engine, b"").unwrap();
        let other = dir.path().join("other.exe");
        std::fs::write(&other, b"").unwrap();
        assert!(same_file(&engine, &dir.path().join(".").join("shardx.exe")));
        assert!(!same_file(&engine, &other));
        #[cfg(windows)]
        assert!(same_file(&engine, &dir.path().join("SHARDX.EXE")));
        // A path that cannot be resolved falls back to the plain comparison.
        let gone = dir.path().join("gone.exe");
        assert!(same_file(&gone, &gone));
        assert!(!same_file(&gone, &engine));
    }
}

#[cfg(test)]
mod direct_profile_tests {
    use super::names_a_proxy;

    #[test]
    fn only_an_operator_proxy_switch_keeps_the_system_route() {
        assert!(!names_a_proxy(""));
        assert!(!names_a_proxy("--mute-audio --lang=en"));
        assert!(names_a_proxy(
            "--mute-audio --proxy-server=http://10.0.0.1:3128"
        ));
        assert!(names_a_proxy("--proxy-pac-url=http://corp/proxy.pac"));
    }

    #[test]
    fn a_hidden_profile_name_drops_the_pill_colour_too() {
        use super::profile_name_args;
        assert_eq!(
            profile_name_args(false, Some("#3366ff")),
            ["--shardx-hide-profile-name"]
        );
        assert_eq!(
            profile_name_args(true, Some("#3366ff")),
            ["--shardx-profile-pill-color=#3366ff"]
        );
        assert!(profile_name_args(true, None).is_empty());
    }
}

#[cfg(test)]
mod window_from_screen_tests {
    use super::fill_window_from_screen;
    use serde_json::json;

    fn obj(v: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn derives_a_window_from_the_claimed_screen() {
        let mut raw = obj(json!({
            "screen": { "width": 1920, "height": 1080,
                        "avail_width": 1920, "avail_height": 1032 }
        }));
        fill_window_from_screen(&mut raw);
        let w = raw["window"].as_object().unwrap();
        assert_eq!(w["outer_width"], 1920);
        assert_eq!(w["outer_height"], 1031);
        assert_eq!(w["inner_width"], 1920);
        assert_eq!(w["inner_height"], 944);
    }

    #[test]
    fn leaves_a_profile_that_names_its_own_window() {
        let mut raw = obj(json!({
            "screen": { "width": 1920, "height": 1080,
                        "avail_width": 1920, "avail_height": 1032 },
            "window": { "outer_width": 1280, "outer_height": 800,
                        "inner_width": 1280, "inner_height": 713 }
        }));
        fill_window_from_screen(&mut raw);
        let w = raw["window"].as_object().unwrap();
        assert_eq!(w["outer_width"], 1280, "a captured window must survive");
        assert_eq!(w["inner_height"], 713);
    }

    #[test]
    fn falls_back_to_the_full_screen_when_avail_is_absent() {
        let mut raw = obj(json!({ "screen": { "width": 1366, "height": 768 } }));
        fill_window_from_screen(&mut raw);
        let w = raw["window"].as_object().unwrap();
        assert_eq!(w["outer_width"], 1366);
        assert_eq!(w["outer_height"], 767);
    }

    #[test]
    fn does_nothing_without_a_screen() {
        let mut raw = obj(json!({ "name": "no screen here" }));
        fill_window_from_screen(&mut raw);
        assert!(raw.get("window").is_none());
    }

    #[test]
    fn a_window_block_without_a_size_keeps_its_other_keys() {
        let mut raw = obj(json!({
            "screen": { "width": 1600, "height": 900,
                        "avail_width": 1600, "avail_height": 860 },
            "window": { "maximized": true }
        }));
        fill_window_from_screen(&mut raw);
        assert_eq!(raw["window"]["maximized"], true);
        assert_eq!(raw["window"]["outer_width"], 1600);
        assert_eq!(raw["window"]["outer_height"], 859);
    }

    #[test]
    fn a_window_larger_than_its_screen_is_shrunk_to_fit() {
        let screen = json!({ "width": 1366, "height": 768,
                             "avail_width": 1366, "avail_height": 728 });
        let fit = |window: serde_json::Value| {
            let mut raw = obj(json!({ "screen": screen, "window": window }));
            super::fit_window_to_screen(&mut raw);
            raw["window"].clone()
        };
        // Both sides too large: the browser's bars (16 and 87 px) are kept.
        assert_eq!(
            fit(json!({ "outer_width": 1920, "outer_height": 1040,
                        "inner_width": 1904, "inner_height": 953, "x": 3 })),
            json!({ "outer_width": 1366, "outer_height": 727,
                    "inner_width": 1350, "inner_height": 640, "x": 3 })
        );
        // Taken with DevTools docked: the page area must not shrink to nothing.
        assert_eq!(
            fit(json!({ "outer_width": 1366, "outer_height": 1040,
                        "inner_width": 1366, "inner_height": 300 }))["inner_height"],
            640
        );
        // Only the side that does not fit changes; a window that fits is left alone.
        let tall = json!({ "outer_width": 1280, "outer_height": 900 });
        assert_eq!(
            fit(tall),
            json!({ "outer_width": 1280, "outer_height": 727 })
        );
        let fits = json!({ "outer_width": 1366, "outer_height": 728,
                           "inner_width": 1366, "inner_height": 641 });
        assert_eq!(fit(fits.clone()), fits);

        // A phone reports its own numbers, and a profile without a screen has nothing to fit.
        for mut raw in [
            obj(json!({ "client_hints": { "mobile": true },
                        "screen": { "width": 412, "height": 915 },
                        "window": { "outer_width": 500, "outer_height": 1000 } })),
            obj(json!({ "window": { "outer_width": 5000, "outer_height": 5000 } })),
        ] {
            let before = raw.clone();
            super::fit_window_to_screen(&mut raw);
            assert_eq!(raw, before);
        }
    }

    #[test]
    fn a_window_reopens_at_the_size_it_was_closed_with() {
        let dir = tempfile::tempdir().unwrap();
        let udd = dir.path();
        std::fs::create_dir(udd.join("Default")).unwrap();
        let preferences = udd.join("Default").join("Preferences");
        let close_at = |w: i64, h: i64, maximized: bool| {
            let placement = json!({ "left": 300, "top": 120, "right": 300 + w, "bottom": 120 + h,
                "maximized": maximized });
            let saved = json!({ "browser": { "window_placement": placement } });
            std::fs::write(&preferences, saved.to_string()).unwrap();
        };
        let profile = |w: i64, h: i64| {
            json!({
                "screen": { "width": 1920, "height": 1080, "avail_height": 1040 },
                "window": {
                    "outer_width": w, "outer_height": h, "inner_width": w, "inner_height": h - 87
                }
            })
        };
        // A start by hand or by a script; gives back width, height and inner height.
        let start = |config: &serde_json::Value, by_hand: bool| {
            let config = config.as_object().unwrap();
            let mut raw = config.clone();
            let mut memory = super::WindowMemory::load(config, udd);
            if by_hand {
                memory.apply(&mut raw, false);
            }
            memory.save(udd);
            let side = |key: &str| raw["window"][key].as_i64().unwrap();
            (
                side("outer_width"),
                side("outer_height"),
                side("inner_height"),
            )
        };
        let p = profile(1280, 900);

        // No record of an earlier start: the profile's own size, whatever the browser saved.
        close_at(1000, 700, false);
        assert_eq!(start(&p, true), (1280, 900, 813));
        // The browser rounds the size it saves. Nobody resized that window, and it must not grow.
        close_at(1282, 901, false);
        assert_eq!(start(&p, true), (1280, 900, 813));
        // Resized by a person: kept, with the same browser bars, over as many starts as it takes.
        close_at(1000, 700, false);
        assert_eq!(start(&p, true), (1000, 700, 613));
        close_at(1001, 702, false);
        assert_eq!(start(&p, true), (1000, 700, 613));

        // A script's window has the profile's size, and the size it leaves is nobody's choice.
        assert_eq!(start(&p, false), (1280, 900, 813));
        close_at(640, 480, false);
        assert_eq!(start(&p, true), (1000, 700, 613));
        // Stopped before the browser saved a placement: the script's is still the one there.
        assert_eq!(start(&p, true), (1000, 700, 613));

        // Larger than the claimed screen can hold, unreadable or absurd.
        close_at(2400, 1200, false);
        assert_eq!(start(&p, true), (1920, 1039, 952));
        close_at(10, 10, false);
        assert_eq!(start(&p, true).0, 1920);
        // Closed maximized: back to the full size of the profile.
        close_at(800, 600, true);
        assert_eq!(start(&p, true), (1280, 900, 813));

        // An edit of the window, or of the screen alone, voids the remembered size.
        close_at(1000, 700, false);
        assert_eq!(start(&p, true), (1000, 700, 613));
        let edited = profile(1400, 800);
        assert_eq!(start(&edited, true), (1400, 800, 713));
        assert_eq!(start(&edited, true), (1400, 800, 713));
        close_at(1010, 710, false);
        assert_eq!(start(&edited, true), (1010, 710, 623));
        let mut other_screen = edited.clone();
        other_screen["screen"]["width"] = json!(2560);
        assert_eq!(start(&other_screen, true), (1400, 800, 713));
        std::fs::write(&preferences, "{").unwrap();
        assert_eq!(start(&other_screen, true), (1400, 800, 713));

        // A phone, and a window that claims to be maximized, keep the size of the profile.
        for (block, key) in [("client_hints", "mobile"), ("window", "maximized")] {
            let mut fixed = profile(1280, 900);
            fixed[block][key] = json!(true);
            assert_eq!(start(&fixed, true), (1280, 900, 813));
            close_at(1000, 700, false);
            assert_eq!(start(&fixed, true), (1280, 900, 813), "{key}");
        }
    }

    #[test]
    fn disabled_features_travel_in_one_switch() {
        let mut extra = vec![
            "--mute-audio".to_string(),
            "--disable-features=Foo,Bar".to_string(),
        ];
        assert_eq!(
            super::disabled_features_arg(false, true, &mut extra).as_deref(),
            Some("--disable-features=WebGPU,AutofillAiWalletPrivatePasses,AutofillAmbientAutofill,Foo,Bar")
        );
        assert_eq!(extra, ["--mute-audio"]);
        // Only Windows tests a password, and a launch with nothing to turn off has no switch.
        assert_eq!(
            super::disabled_features_arg(false, false, &mut extra).as_deref(),
            Some("--disable-features=WebGPU")
        );
        assert_eq!(super::disabled_features_arg(true, false, &mut extra), None);
    }

    #[test]
    fn an_empty_window_block_is_still_filled() {
        let mut raw = obj(json!({
            "screen": { "width": 1600, "height": 900,
                        "avail_width": 1600, "avail_height": 860 },
            "window": {}
        }));
        fill_window_from_screen(&mut raw);
        assert_eq!(raw["window"]["outer_width"], 1600);
        assert_eq!(raw["window"]["outer_height"], 859);
    }
}

#[cfg(test)]
mod launch_option_tests {
    use super::{parse_launch_options, remove_unavailable_custom_fonts};
    use serde_json::json;

    fn temp_dir(name: &str) -> std::path::PathBuf {
        let dir =
            std::env::temp_dir().join(format!("shardx-launch-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_covered_window_is_drawn_with_and_without_cdp() {
        use super::{cdp_args, DRAW_WHEN_COVERED};
        assert!(cdp_args(true).contains(&DRAW_WHEN_COVERED));
        // And nothing that opens a debugging port.
        assert_eq!(cdp_args(false), [DRAW_WHEN_COVERED]);
    }

    #[test]
    fn launch_options_allow_safe_args_and_extension_dirs() {
        let ext = temp_dir("extension");
        let value = json!({
            "args": ["--mute-audio", "--window-size=1200,900", "--mute-audio"],
            "extension_dirs": [ext.to_string_lossy()]
        });

        let opts = parse_launch_options(Some(value)).unwrap();

        assert_eq!(opts.args, vec!["--mute-audio", "--window-size=1200,900"]);
        assert_eq!(opts.extension_dirs.len(), 1);
    }

    #[test]
    fn launch_options_restore_session_defaults_on_and_opts_out() {
        // Absent key keeps the browser's own behaviour.
        assert!(parse_launch_options(None).unwrap().restore_session);
        assert!(
            parse_launch_options(Some(json!({})))
                .unwrap()
                .restore_session
        );
        assert!(
            parse_launch_options(Some(json!({"restore_session": null})))
                .unwrap()
                .restore_session
        );

        // Automation profiles opt out explicitly.
        assert!(
            !parse_launch_options(Some(json!({"restore_session": false})))
                .unwrap()
                .restore_session
        );

        // A non-boolean is a profile authoring mistake, not a silent default.
        assert!(parse_launch_options(Some(json!({"restore_session": "no"}))).is_err());
    }

    #[test]
    fn launch_options_reject_profile_isolation_switches() {
        let value = json!({ "args": ["--user-data-dir=C:\\tmp\\other"] });

        assert!(parse_launch_options(Some(value)).is_err());
    }

    #[test]
    fn launch_options_reject_embedded_whitespace() {
        let value = json!({ "args": ["--mute-audio --user-data-dir=C:\\tmp\\other"] });

        assert!(parse_launch_options(Some(value)).is_err());
    }

    #[test]
    fn legacy_custom_fonts_are_not_handed_to_the_engine() {
        let mut raw = json!({
            "custom_fonts": { "mode": "append", "dirs": ["C:\\fonts"] },
            "navigator": { "platform": "Win32" }
        })
        .as_object()
        .unwrap()
        .clone();

        assert!(remove_unavailable_custom_fonts(&mut raw));
        assert!(!raw.contains_key("custom_fonts"));
        assert_eq!(raw["navigator"]["platform"], "Win32");
    }
}

#[cfg(test)]
mod real_screen_and_widevine_hint_tests {
    use super::{wants_lean, wants_real_screen, write_widevine_hint};
    use serde_json::json;

    #[test]
    fn lean_windows_are_passed_only_when_asked_for_and_never_to_headless() {
        assert!(wants_lean(true, false));
        assert!(!wants_lean(false, false), "off by default");
        assert!(!wants_lean(true, true), "headless has no window");
        assert!(!wants_lean(false, true));
    }

    fn obj(v: serde_json::Value) -> serde_json::Map<String, serde_json::Value> {
        v.as_object().unwrap().clone()
    }

    #[test]
    fn real_screen_mode_applies_to_a_desktop_and_never_to_a_phone() {
        let desktop = obj(
            json!({ "navigator": { "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64)" } }),
        );
        let phone = obj(json!({ "client_hints": { "mobile": true } }));
        let tablet = obj(
            json!({ "navigator": { "user_agent": "Mozilla/5.0 (Linux; Android 10; K)" },
            "client_hints": { "mobile": false, "platform": "Android" } }),
        );
        assert!(wants_real_screen(Some("real"), &desktop));
        assert!(!wants_real_screen(Some("real"), &phone));
        assert!(
            !wants_real_screen(Some("real"), &tablet),
            "a tablet is a handset too"
        );
        assert!(!wants_real_screen(Some("fingerprint"), &desktop));
        assert!(!wants_real_screen(None, &desktop));
    }

    #[test]
    fn the_widevine_hint_names_the_version_folder_and_is_not_rewritten_when_current() {
        let root = std::env::temp_dir().join(format!("shardx-wv-hint-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let versioned = root.join("4.10.2891.0");
        write_widevine_hint(&root, &versioned).unwrap();
        let hint = root.join("latest-component-updated-widevine-cdm");
        let got: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&hint).unwrap()).unwrap();
        assert_eq!(got["Path"], versioned.to_string_lossy().as_ref());
        let first = std::fs::metadata(&hint).unwrap().modified().unwrap();
        write_widevine_hint(&root, &versioned).unwrap();
        assert_eq!(std::fs::metadata(&hint).unwrap().modified().unwrap(), first);
        // A newer CDM replaces the path.
        let newer = root.join("4.10.2900.0");
        write_widevine_hint(&root, &newer).unwrap();
        let got: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&hint).unwrap()).unwrap();
        assert_eq!(got["Path"], newer.to_string_lossy().as_ref());
        let _ = std::fs::remove_dir_all(&root);
    }
}

#[cfg(test)]
mod name_tests {
    use serde_json::json;

    #[test]
    fn a_fingerprint_without_a_name_gets_one() {
        for (cfg, want) in [
            (json!({}), "id-1"),
            (json!({ "name": "" }), "id-1"),
            (json!({ "name": 5 }), "id-1"),
            (json!({ "name": "Shop" }), "Shop"),
        ] {
            let mut cfg = cfg.as_object().unwrap().clone();
            super::ensure_name(&mut cfg, "id-1");
            assert_eq!(cfg["name"], want);
        }
    }
}

#[cfg(test)]
mod auto_language_tests {
    use super::{auto_language_fields, fill_locale_from_language};

    #[test]
    fn a_fixed_language_names_the_locale_only_when_the_profile_does_not() {
        let icu = |config: serde_json::Value| {
            let mut config = config.as_object().unwrap().clone();
            fill_locale_from_language(&mut config);
            config.get("icu_locale").cloned().unwrap_or_default()
        };
        let nav = serde_json::json!({ "language": "de-DE" });
        assert_eq!(icu(serde_json::json!({ "navigator": nav })), "de-DE");
        assert_eq!(
            icu(serde_json::json!({ "navigator": nav, "icu_locale": null })),
            "de-DE"
        );
        assert_eq!(
            icu(serde_json::json!({ "navigator": nav, "icu_locale": "de-AT" })),
            "de-AT"
        );
        assert!(icu(serde_json::json!({ "navigator": { "language": "auto" } })).is_null());
        assert!(icu(serde_json::json!({})).is_null());
    }

    /// Real Chrome reports navigator.language as the first entry of navigator.languages.
    #[test]
    fn language_is_the_first_listed_language() {
        for locale in ["en-US", "es-MX", "sr-RS@latin", "zh-Hant-TW", "fil"] {
            let (language, _, languages) = auto_language_fields(locale);
            assert_eq!(languages[0], language.as_str(), "{locale}");
        }
    }
}

#[cfg(test)]
mod future_size {
    /// Tauri builds an async command's future on the main thread, which Windows
    /// gives 1 MB. Upstream's launch outgrew that (a stack overflow on every
    /// Start, ProxyShard/ShardBrowser 2cdfa350); this one measured about 6 KB
    /// in a debug build. The cap leaves a wide margin; a failure here means
    /// something large now lives across an await in the launch: box it, or
    /// `Box::pin` the launch body as upstream did.
    #[test]
    fn launch_future_stays_far_below_the_main_thread_stack() {
        let future = super::launch_profile_synced("p", false, false, None, 0, "", false);
        let size = std::mem::size_of_val(&future);
        assert!(size < 128 * 1024, "launch future is {size} bytes");
    }
}

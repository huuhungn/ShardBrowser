// Tracker for launched ShardX child processes; keyed by profile_id.

use anyhow::Result;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::process::Child;

/// How long a browser that was asked to close may take to write its session
/// before it is killed. A busy computer needs well over five seconds; the MCP
/// server gives a stop fifteen in all.
const CLOSE_GRACE: std::time::Duration = std::time::Duration::from_secs(10);

/// Ask the browser at `pid` to close, as clicking its X does. False when it has
/// no window to ask, as in a headless run: see [`ask_over_cdp`]. Not `taskkill`: that goes through
/// WMI, which took half a minute per call on a busy computer.
#[cfg(windows)]
fn ask_to_close(pid: u32) -> bool {
    use windows_sys::Win32::Foundation::{BOOL, HWND, LPARAM};
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        EnumWindows, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, WM_CLOSE,
    };

    struct Search {
        pid: u32,
        asked: bool,
    }
    unsafe extern "system" fn each(hwnd: HWND, search: LPARAM) -> BOOL {
        let search = &mut *(search as *mut Search);
        let mut owner = 0;
        GetWindowThreadProcessId(hwnd, &mut owner);
        if owner == search.pid && IsWindowVisible(hwnd) != 0 {
            search.asked |= PostMessageW(hwnd, WM_CLOSE, 0, 0) != 0;
        }
        1
    }
    let mut search = Search { pid, asked: false };
    // SAFETY: `search` outlives the call, which runs `each` on this thread only.
    unsafe { EnumWindows(Some(each), &mut search as *mut Search as LPARAM) };
    search.asked
}

/// Ask a browser without a window to close. Killed instead, it loses the cookies
/// of its last half minute, which Chromium had not written to disk yet.
#[cfg(windows)]
async fn ask_over_cdp(profile_id: &str) -> bool {
    match Tracker::shared().cdp(profile_id) {
        Some(cdp) => crate::cdp::close_browser(&cdp.web_socket_debugger_url).await,
        None => false,
    }
}

/// Kill a browser that is not our child. Its helper processes go with it.
#[cfg(windows)]
fn kill_pid(pid: u32) {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{OpenProcess, TerminateProcess, PROCESS_TERMINATE};
    // SAFETY: the handle is checked, used and closed here.
    unsafe {
        let process = OpenProcess(PROCESS_TERMINATE, 0, pid);
        if !process.is_null() {
            TerminateProcess(process, 1);
            CloseHandle(process);
        }
    }
}

/// Whether a browser holds `udd`, read the way Chromium reads it. Windows:
/// Chromium keeps `lockfile` open, shared for reading only, while the profile
/// runs and deletes it on close, so an open that shares nothing fails with a
/// sharing violation (32). Ported from upstream's `reset::lock_is_live`.
#[cfg(windows)]
pub(crate) fn lock_is_live(udd: &std::path::Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    let lock = udd.join("lockfile");
    if std::fs::symlink_metadata(&lock).is_err() {
        return false;
    }
    match std::fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(&lock)
    {
        Ok(_) => false,
        Err(e) => e.raw_os_error() == Some(32),
    }
}

/// Unix: a `SingletonLock` link to "<host>-<pid>"; live while that pid is.
/// The host is not trusted alone (macOS renames the computer with the
/// network), so a live pid counts on any host, as Chromium's own check does.
#[cfg(unix)]
pub(crate) fn lock_is_live(udd: &std::path::Path) -> bool {
    lock_pid(udd).is_some_and(|pid| {
        // SAFETY: signal 0 delivers nothing; it only asks whether the pid exists.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    })
}

#[cfg(unix)]
fn lock_pid(udd: &std::path::Path) -> Option<i32> {
    let target = std::fs::read_link(udd.join("SingletonLock")).ok()?;
    let (host, pid) = target.to_str()?.rsplit_once('-')?;
    let pid = pid.parse::<i32>().ok()?;
    (!host.is_empty() && pid > 0).then_some(pid)
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn lock_is_live(_udd: &std::path::Path) -> bool {
    false
}

/// Stop a browser that holds `udd` but is not the child we started, so Stop
/// still works on a profile whose launch was handed over.
#[cfg_attr(not(windows), allow(unused_variables))]
async fn stop_lock_holder(profile_id: &str, udd: &std::path::Path) {
    #[cfg(unix)]
    if let Some(pid) = lock_pid(udd) {
        // SAFETY: a pid read from the profile's own lock; SIGTERM lets it flush.
        unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) };
    }
    #[cfg(windows)]
    {
        let mut asked = false;
        for pid in browser_pids_for(udd) {
            asked |= ask_to_close(pid);
        }
        if !asked {
            ask_over_cdp(profile_id).await;
        }
    }
    for _ in 0..CLOSE_GRACE.as_millis() / 500 {
        if !lock_is_live(udd) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    }
    #[cfg(windows)]
    for pid in browser_pids_for(udd) {
        kill_pid(pid);
    }
}

/// Browser (not renderer/GPU) processes whose command line names `udd`.
#[cfg(windows)]
fn browser_pids_for(udd: &std::path::Path) -> Vec<u32> {
    use std::os::windows::process::CommandExt;
    // The path travels in an environment variable, never inside the script,
    // so no character in it can change what PowerShell runs.
    let script = "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" |         Where-Object { $_.CommandLine -and $_.CommandLine.Replace('/', '\\').Contains($env:SHARDX_UDD)         -and -not $_.CommandLine.Contains('--type=') } | ForEach-Object { $_.ProcessId }";
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        // Backslashes only, as the script turns the command line's.
        .env("SHARDX_UDD", udd.to_string_lossy().replace('/', "\\"))
        .creation_flags(0x08000000)
        .output();
    out.map(|o| {
        String::from_utf8_lossy(&o.stdout)
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    })
    .unwrap_or_default()
}

pub struct Tracker {
    inner: Mutex<HashMap<String, ChildEntry>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillOutcome {
    Stopped { pid: u32 },
    NotRunning,
    PidMismatch { expected_pid: u32, actual_pid: u32 },
    LaunchInstanceMismatch { pid: u32 },
}

pub struct TrackedProcess {
    pub pid: u32,
    pub launch_instance_token: String,
}

struct ChildEntry {
    pid: u32,
    launch_instance_token: String,
    killer: tokio::sync::mpsc::Sender<()>,
    /// Set as soon as a stop is asked for, and cleared if that stop fails.
    closing: Arc<AtomicBool>,
    /// Set once DevToolsActivePort is read; None for UI launches.
    cdp: Option<CdpInfo>,
    /// Safe, ephemeral human-verification handoff reported by MCP.
    verification: Option<VerificationStatus>,
    /// Process start; serialised as elapsed ms in RunningProfile.
    started_at: Instant,
}

/// CDP endpoint for an API-launched profile.
#[derive(Debug, Clone, serde::Serialize)]
pub struct CdpInfo {
    pub port: u16,
    pub http_url: String,
    /// ws://127.0.0.1:<port>/devtools/browser/<id> for Puppeteer/Playwright.
    pub web_socket_debugger_url: String,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct VerificationStatus {
    pub required: bool,
    pub provider: String,
    pub kind: String,
    pub updated_at: u64,
}

/// A browser that ends with an error within this time of its start never
/// opened a window. One the operator closes ends without an error.
const EARLY_EXIT: std::time::Duration = std::time::Duration::from_secs(20);

/// Whether a browser that nobody stopped failed to start. One still holding the
/// profile has only changed process (#109).
fn failed_to_start(success: bool, ran: std::time::Duration, still_open: bool) -> bool {
    !success && ran < EARLY_EXIT && !still_open
}

fn early_exit_reason(status: &std::process::ExitStatus) -> String {
    #[allow(unused_mut)]
    let mut key = "launch.endedAtStart";
    // Ubuntu 23.10 and newer keep Chromium's sandbox from starting this way.
    #[cfg(target_os = "linux")]
    if std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .is_ok_and(|v| v.trim() == "1")
    {
        key = "launch.endedAtStartSandbox";
    }
    crate::errcode::code_with(key, &[("status", &status.to_string())])
}

impl Tracker {
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(HashMap::new()),
        }
    }

    /// Take a spawned child + monitor it; entry removed on exit/kill.
    #[cfg(test)]
    pub fn track(
        &'static self,
        profile_id: String,
        child: Child,
        temporary: bool,
    ) -> TrackedProcess {
        self.track_with_relay(profile_id, child, temporary, None, None)
    }

    /// [`Tracker::track`], keeping `relay` open exactly as long as the browser
    /// runs: the engine's only route to its proxy, closed when it exits. `udd`
    /// is the profile's user-data dir, whose lock says whether a browser still
    /// holds it after the child we started has gone.
    pub fn track_with_relay(
        &'static self,
        profile_id: String,
        mut child: Child,
        temporary: bool,
        relay: Option<crate::proxy_relay::RelayHandle>,
        udd: Option<std::path::PathBuf>,
    ) -> TrackedProcess {
        let pid = child.id().unwrap_or(0);
        let launch_instance_token = uuid::Uuid::new_v4().to_string();
        let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(1);
        let closing = Arc::new(AtomicBool::new(false));

        {
            let mut g = self.inner.lock().unwrap();
            g.insert(
                profile_id.clone(),
                ChildEntry {
                    pid,
                    launch_instance_token: launch_instance_token.clone(),
                    killer: tx,
                    closing: closing.clone(),
                    cdp: None,
                    verification: None,
                    started_at: Instant::now(),
                },
            );
        }

        // Graceful shutdown (SIGTERM / WM_CLOSE) → grace → hard kill.
        // Graceful path flushes session state so next launch skips the restore prompt.
        let started_at = Instant::now();
        let tracked_launch_instance_token = launch_instance_token.clone();
        tokio::spawn(async move {
            let mut stopped = false;
            let mut ended = None;
            tokio::select! {
                status = child.wait() => ended = status.ok(),
                _ = rx.recv() => {
                    stopped = true;
                    // A further Stop must not wait on a full channel.
                    rx.close();
                    #[cfg(unix)]
                    {
                        if let Some(p) = child.id() {
                            // SAFETY: libc::kill on a child pid we own.
                            unsafe { libc::kill(p as libc::pid_t, libc::SIGTERM); }
                        }
                    }
                    // One with nothing to ask yet has nothing new to save either,
                    // and asked that early it takes over ten seconds to close, so
                    // it is ended at once. An older one may be closing already.
                    #[cfg(windows)]
                    let grace = if child.id().is_some_and(ask_to_close)
                        || ask_over_cdp(&profile_id).await
                        || Self::shared().cdp(&profile_id).is_some()
                        || started_at.elapsed().as_secs() >= 5
                    {
                        CLOSE_GRACE
                    } else {
                        std::time::Duration::ZERO
                    };
                    #[cfg(not(windows))]
                    let grace = CLOSE_GRACE;
                    let graceful = tokio::time::timeout(
                        grace,
                        child.wait(),
                    ).await;
                    if graceful.is_err() {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                    }
                }
            }
            if let Some(status) = ended.filter(|s| {
                let still_open = udd.as_deref().is_some_and(lock_is_live);
                failed_to_start(s.success(), started_at.elapsed(), still_open)
            }) {
                eprintln!("[launcher] {profile_id}: the browser ended at start ({status})");
                crate::notify_browser_died(&profile_id, &early_exit_reason(&status));
            }
            // The process we started is gone, which is not the same as the
            // browser being gone (#109). A launcher running as administrator
            // makes Chromium on Windows restart itself without those rights,
            // and a browser left by an earlier launcher run takes over a new
            // launch through Chromium's singleton; either way our child exits
            // at once while the real browser carries on. Dropping the entry
            // then showed the open profile as Idle, offered no Stop, and closed
            // the proxy relay under it. The profile's lock is the answer
            // Chromium itself reads, so wait on it, and still honour Stop.
            if let Some(udd) = udd.as_deref() {
                if stopped {
                    // Stop can come just as the child hands the profile over.
                    if lock_is_live(udd) {
                        stop_lock_holder(&profile_id, udd).await;
                    }
                } else {
                    let step = std::time::Duration::from_secs(2);
                    let mut waited = std::time::Duration::ZERO;
                    // A lock nobody releases must not pin a profile to Running
                    // for the rest of the session.
                    while lock_is_live(udd) && waited < std::time::Duration::from_secs(12 * 3600) {
                        tokio::select! {
                            _ = tokio::time::sleep(step) => waited += step,
                            Some(()) = rx.recv() => {
                                stop_lock_holder(&profile_id, udd).await;
                                if lock_is_live(udd) {
                                    closing.store(false, Ordering::Relaxed);
                                }
                            }
                        }
                    }
                }
            }
            drop(relay);
            // Bump the persisted total runtime; non-temporary only (temp
            // profiles get deleted next line so their counter is moot).
            // Every step below is best-effort: a panic here used to abort the
            // task before the tracker entry was dropped, leaving a phantom
            // "running" row whose Stop button could never clear it.
            if !temporary {
                let elapsed_ms = started_at.elapsed().as_millis() as u64;
                let bump = std::panic::catch_unwind(|| {
                    crate::profile::add_runtime(&profile_id, elapsed_ms)
                });
                match bump {
                    Ok(Err(e)) => eprintln!("[launcher] add_runtime({profile_id}) failed: {e}"),
                    Err(_) => eprintln!("[launcher] add_runtime({profile_id}) panicked"),
                    Ok(Ok(())) => {}
                }
            }
            // Tear down temporary profile (config + udd) on close.
            if temporary {
                let cleanup = std::panic::catch_unwind(|| crate::profile::delete(&profile_id));
                match cleanup {
                    Ok(Ok(())) => {
                        eprintln!("[launcher] temporary profile {profile_id} deleted on close")
                    }
                    Ok(Err(e)) => {
                        eprintln!("[launcher] temporary profile {profile_id} cleanup failed: {e}")
                    }
                    Err(_) => {
                        eprintln!("[launcher] temporary profile {profile_id} cleanup panicked")
                    }
                }
            }
            // Keep the entry visible until every final profile write/delete is
            // complete so a user mutation cannot race shutdown cleanup.
            Self::shared().remove_if_instance(&profile_id, &tracked_launch_instance_token);
        });

        TrackedProcess {
            pid,
            launch_instance_token,
        }
    }

    /// Attach CDP only to the exact launch instance that requested it.
    pub fn set_cdp_if_instance(
        &self,
        profile_id: &str,
        launch_instance_token: &str,
        cdp: CdpInfo,
    ) -> bool {
        if let Ok(mut g) = self.inner.lock() {
            if let Some(e) = g.get_mut(profile_id) {
                if e.launch_instance_token == launch_instance_token {
                    e.cdp = Some(cdp);
                    return true;
                }
            }
        }
        false
    }

    /// CDP endpoint when the profile was launched with remote debugging.
    pub fn cdp(&self, profile_id: &str) -> Option<CdpInfo> {
        self.inner.lock().ok()?.get(profile_id)?.cdp.clone()
    }

    /// Whether the profile's browser was told to stop and is on its way out.
    pub fn is_closing(&self, profile_id: &str) -> bool {
        self.inner.lock().is_ok_and(|entries| {
            entries
                .get(profile_id)
                .is_some_and(|e| e.closing.load(Ordering::Relaxed))
        })
    }

    pub fn is_running(&self, profile_id: &str) -> bool {
        self.inner
            .lock()
            .map(|entries| entries.contains_key(profile_id))
            .unwrap_or(true)
    }

    #[cfg(test)]
    pub fn set_running_for_test(&self, profile_id: &str, running: bool) {
        let mut entries = self.inner.lock().expect("tracker lock");
        if running {
            let (killer, _receiver) = tokio::sync::mpsc::channel(1);
            entries.insert(
                profile_id.to_string(),
                ChildEntry {
                    pid: 0,
                    launch_instance_token: "test-instance".into(),
                    killer,
                    closing: Default::default(),
                    cdp: None,
                    verification: None,
                    started_at: Instant::now(),
                },
            );
        } else {
            entries.remove(profile_id);
        }
    }

    #[cfg(test)]
    pub(crate) fn set_running_instance_for_test(
        &self,
        profile_id: &str,
        pid: u32,
        launch_instance_token: &str,
    ) -> tokio::sync::mpsc::Receiver<()> {
        let mut entries = self.inner.lock().expect("tracker lock");
        let (killer, receiver) = tokio::sync::mpsc::channel(1);
        entries.insert(
            profile_id.to_string(),
            ChildEntry {
                pid,
                launch_instance_token: launch_instance_token.into(),
                killer,
                closing: Default::default(),
                cdp: None,
                verification: None,
                started_at: Instant::now(),
            },
        );
        receiver
    }

    /// Update the in-memory verification handoff for a running profile.
    pub fn set_verification(
        &self,
        profile_id: &str,
        verification: Option<VerificationStatus>,
    ) -> bool {
        let Ok(mut g) = self.inner.lock() else {
            return false;
        };
        let Some(entry) = g.get_mut(profile_id) else {
            return false;
        };
        entry.verification = verification;
        true
    }

    pub fn running(&self) -> Vec<RunningProfile> {
        let g = self.inner.lock().unwrap();
        g.iter()
            .map(|(id, e)| RunningProfile {
                profile_id: id.clone(),
                pid: e.pid,
                cdp: e.cdp.clone(),
                verification: e.verification.clone(),
                uptime_ms: e.started_at.elapsed().as_millis() as u64,
            })
            .collect()
    }

    pub async fn kill_if_instance(
        &self,
        profile_id: &str,
        expected_pid: u32,
        expected_launch_instance_token: &str,
    ) -> Result<KillOutcome> {
        let target = {
            let g = self.inner.lock().unwrap();
            let Some(entry) = g.get(profile_id) else {
                return Ok(KillOutcome::NotRunning);
            };
            if entry.pid != expected_pid {
                return Ok(KillOutcome::PidMismatch {
                    expected_pid,
                    actual_pid: entry.pid,
                });
            }
            if entry.launch_instance_token != expected_launch_instance_token {
                return Ok(KillOutcome::LaunchInstanceMismatch { pid: entry.pid });
            }
            entry.closing.store(true, Ordering::Relaxed);
            (entry.killer.clone(), entry.pid)
        };
        let (killer, pid) = target;
        let _ = killer.try_send(());
        Ok(KillOutcome::Stopped { pid })
    }

    fn remove_if_instance(&self, profile_id: &str, launch_instance_token: &str) -> bool {
        let Ok(mut entries) = self.inner.lock() else {
            return false;
        };
        let matches = entries
            .get(profile_id)
            .map(|entry| entry.launch_instance_token == launch_instance_token)
            .unwrap_or(false);
        if matches {
            entries.remove(profile_id);
        }
        matches
    }

    pub async fn kill(&self, profile_id: &str) -> Result<bool> {
        let killer = {
            let entries = self.inner.lock().unwrap();
            let Some(entry) = entries.get(profile_id) else {
                return Ok(false);
            };
            entry.closing.store(true, Ordering::Relaxed);
            entry.killer.clone()
        };
        // The tracking task owns the Child handle and performs graceful stop
        // plus its hard-kill fallback without reacquiring the process by PID.
        // Full: a stop is waiting there already.
        let _ = killer.try_send(());
        Ok(true)
    }

    pub fn shared() -> &'static Tracker {
        static INSTANCE: std::sync::OnceLock<Tracker> = std::sync::OnceLock::new();
        INSTANCE.get_or_init(Tracker::new)
    }
}

/// Held by tests that put children in `Tracker::shared()` and by tests that
/// need it to hold none of theirs, such as the data root move's.
#[cfg(test)]
pub(crate) static SHARED_TRACKER_TEST_LOCK: tokio::sync::Mutex<()> =
    tokio::sync::Mutex::const_new(());

#[derive(Debug, Clone, serde::Serialize)]
pub struct RunningProfile {
    pub profile_id: String,
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cdp: Option<CdpInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification: Option<VerificationStatus>,
    /// Milliseconds since the engine was spawned; frontend formats as
    /// "1h 23m" / "12m 30s" / "45s".
    pub uptime_ms: u64,
}

#[cfg(test)]
mod tests {
    use super::{KillOutcome, Tracker};
    use std::time::Duration;
    use tokio::process::Command;

    async fn assert_immediate_exit_is_finalized(temporary: bool) {
        let _shared = super::SHARED_TRACKER_TEST_LOCK.lock().await;
        let profile_id = format!(
            "process-immediate-exit-{}-{}",
            if temporary { "temporary" } else { "persistent" },
            uuid::Uuid::new_v4()
        );
        let mut command = if cfg!(windows) {
            let mut command = Command::new("cmd.exe");
            command.args(["/C", "exit", "0"]);
            command
        } else {
            let mut command = Command::new("sh");
            command.args(["-c", "exit 0"]);
            command
        };
        let child = command.spawn().expect("spawn immediate exit child");
        Tracker::shared().track(profile_id.clone(), child, temporary);

        for _ in 0..100 {
            if !Tracker::shared().is_running(&profile_id) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("immediate exit child remained tracked: {profile_id}");
    }

    #[test]
    fn only_a_browser_that_failed_by_itself_at_start_is_reported() {
        let secs = std::time::Duration::from_secs;
        assert!(super::failed_to_start(false, secs(1), false));
        // Closed by the operator, restarted under another process, or long open.
        assert!(!super::failed_to_start(true, secs(1), false));
        assert!(!super::failed_to_start(false, secs(1), true));
        assert!(!super::failed_to_start(false, secs(60), false));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn persistent_immediate_exit_is_finalized() {
        assert_immediate_exit_is_finalized(false).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn temporary_immediate_exit_is_finalized() {
        assert_immediate_exit_is_finalized(true).await;
    }

    /// The tracker entry outlives the child only until finalization runs. That
    /// bookkeeping writes to the profile on disk, and a profile that cannot be
    /// written (missing, unreadable, corrupt JSON) must not strand the entry:
    /// a stranded entry shows the user a Running row with a Stop button that
    /// can never clear, because the child it refers to is already gone.
    #[tokio::test(flavor = "current_thread")]
    async fn exit_is_finalized_even_when_profile_bookkeeping_fails() {
        let _shared = super::SHARED_TRACKER_TEST_LOCK.lock().await;
        // No profile of this id exists on disk, so add_runtime's load fails.
        let profile_id = format!("process-missing-profile-{}", uuid::Uuid::new_v4());
        let mut command = if cfg!(windows) {
            let mut command = Command::new("cmd.exe");
            command.args(["/C", "exit", "0"]);
            command
        } else {
            let mut command = Command::new("sh");
            command.args(["-c", "exit 0"]);
            command
        };
        let child = command.spawn().expect("spawn immediate exit child");
        Tracker::shared().track(profile_id.clone(), child, false);

        for _ in 0..100 {
            if !Tracker::shared().is_running(&profile_id) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("failed bookkeeping stranded a phantom running entry: {profile_id}");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn launch_instance_guard_never_stops_a_same_pid_replacement() {
        let tracker = Tracker::new();
        let mut replacement_killer = tracker.set_running_instance_for_test(
            "profile-instance-guard",
            111,
            "replacement-instance",
        );

        let outcome = tracker
            .kill_if_instance("profile-instance-guard", 111, "owned-instance")
            .await
            .expect("instance mismatch should be a normal guarded outcome");

        assert_eq!(outcome, KillOutcome::LaunchInstanceMismatch { pid: 111 });
        assert!(matches!(
            replacement_killer.try_recv(),
            Err(tokio::sync::mpsc::error::TryRecvError::Empty)
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn launch_instance_guard_stops_only_the_exact_owned_instance() {
        let tracker = Tracker::new();
        let mut owned_killer =
            tracker.set_running_instance_for_test("profile-instance-owned", 111, "owned-instance");

        let outcome = tracker
            .kill_if_instance("profile-instance-owned", 111, "owned-instance")
            .await
            .expect("owned launch instance should be stoppable");

        assert_eq!(outcome, KillOutcome::Stopped { pid: 111 });
        assert_eq!(owned_killer.recv().await, Some(()));
    }

    /// Hold the profile lock the way a running browser does.
    #[cfg(windows)]
    fn hold_lock(udd: &std::path::Path) -> Box<dyn std::any::Any> {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ only, as Chromium opens it.
        Box::new(
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .share_mode(1)
                .open(udd.join("lockfile"))
                .expect("open lockfile"),
        )
    }

    #[cfg(unix)]
    fn hold_lock(udd: &std::path::Path) -> Box<dyn std::any::Any> {
        struct Link(std::path::PathBuf);
        impl Drop for Link {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.0);
            }
        }
        let link = udd.join("SingletonLock");
        std::os::unix::fs::symlink(format!("testhost-{}", std::process::id()), &link)
            .expect("plant SingletonLock");
        Box::new(Link(link))
    }

    #[test]
    fn a_held_profile_lock_reads_as_live_and_a_released_one_does_not() {
        let udd = tempfile::tempdir().unwrap();
        assert!(!super::lock_is_live(udd.path()), "no lock at all");

        let held = hold_lock(udd.path());
        assert!(super::lock_is_live(udd.path()));

        drop(held);
        assert!(!super::lock_is_live(udd.path()));
    }

    /// A headless browser has no window to ask, so Stop asks over CDP. Killed
    /// instead, it lost the cookies it had not written to disk yet.
    #[cfg(windows)]
    #[tokio::test(flavor = "current_thread")]
    async fn a_browser_without_a_window_is_asked_to_close_over_cdp() {
        use futures_util::{SinkExt, StreamExt};
        let _shared = super::SHARED_TRACKER_TEST_LOCK.lock().await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (profile_id, pid) = track_without_a_window(Some(port));
        // Stands in for the engine: answers the command, then exits.
        let asked_id = profile_id.clone();
        let engine = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = tokio_tungstenite::accept_async(socket).await.unwrap();
            let asked = socket.next().await.unwrap().unwrap().into_text().unwrap();
            let reply = r#"{"id":1,"result":{}}"#.to_string();
            let _ = socket
                .send(tokio_tungstenite::tungstenite::Message::Text(reply))
                .await;
            // Saving takes a while, and must not be cut short.
            tokio::time::sleep(Duration::from_millis(1500)).await;
            let still_there = Tracker::shared().is_running(&asked_id);
            super::kill_pid(pid);
            (asked, still_there)
        });

        assert!(Tracker::shared().kill(&profile_id).await.unwrap());
        let (asked, still_there) = tokio::time::timeout(Duration::from_secs(8), engine)
            .await
            .expect("Stop never asked the browser over CDP")
            .unwrap();
        assert!(asked.contains("Browser.close"), "{asked}");
        assert!(still_there, "killed while it was closing");
        crate::runner::wait_until_closed(&profile_id, Duration::from_secs(8)).await;
        assert!(!Tracker::shared().is_running(&profile_id));
    }

    /// A child with no window, tracked with CDP on `port` when there is one.
    #[cfg(windows)]
    fn track_without_a_window(port: Option<u16>) -> (String, u32) {
        let profile_id = format!("process-headless-{}", uuid::Uuid::new_v4());
        let child = Command::new("ping.exe")
            .args(["-n", "60", "127.0.0.1"])
            .creation_flags(0x08000000)
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("spawn a child without a window");
        let tracked = Tracker::shared().track(profile_id.clone(), child, false);
        if let Some(port) = port {
            assert!(Tracker::shared().set_cdp_if_instance(
                &profile_id,
                &tracked.launch_instance_token,
                super::CdpInfo {
                    port,
                    http_url: format!("http://127.0.0.1:{port}"),
                    web_socket_debugger_url: format!("ws://127.0.0.1:{port}/devtools/browser/x"),
                },
            ));
        }
        (profile_id, tracked.pid)
    }

    /// No window and no CDP: a browser that is only starting is ended at once,
    /// but one whose CDP has gone is closing, and may still be saving.
    #[cfg(windows)]
    #[tokio::test(flavor = "current_thread")]
    async fn only_a_browser_that_is_still_starting_is_ended_at_once() {
        let _shared = super::SHARED_TRACKER_TEST_LOCK.lock().await;
        let (starting, _) = track_without_a_window(None);
        // A port nothing listens on any more.
        let gone = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = gone.local_addr().unwrap().port();
        drop(gone);
        let (closing, pid) = track_without_a_window(Some(port));

        assert!(Tracker::shared().kill(&starting).await.unwrap());
        assert!(Tracker::shared().kill(&closing).await.unwrap());
        crate::runner::wait_until_closed(&starting, Duration::from_secs(4)).await;
        assert!(!Tracker::shared().is_running(&starting));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert!(Tracker::shared().is_running(&closing), "cut short");

        super::kill_pid(pid);
        crate::runner::wait_until_closed(&closing, Duration::from_secs(8)).await;
        assert!(!Tracker::shared().is_running(&closing));
    }

    /// #109: the child exits at once (a handed-over launch) while a browser
    /// still holds the profile. The profile must stay Running until the lock
    /// goes, not drop to Idle with its window open.
    #[tokio::test(flavor = "current_thread")]
    async fn a_handed_over_browser_keeps_the_profile_running_until_its_lock_goes() {
        let _shared = super::SHARED_TRACKER_TEST_LOCK.lock().await;
        let udd = tempfile::tempdir().unwrap();
        let held = hold_lock(udd.path());
        let profile_id = format!("process-handover-{}", uuid::Uuid::new_v4());
        let mut command = if cfg!(windows) {
            let mut command = Command::new("cmd.exe");
            command.args(["/C", "exit", "0"]);
            command
        } else {
            let mut command = Command::new("sh");
            command.args(["-c", "exit 0"]);
            command
        };
        let child = command.spawn().expect("spawn immediate exit child");
        Tracker::shared().track_with_relay(
            profile_id.clone(),
            child,
            false,
            None,
            Some(udd.path().to_path_buf()),
        );

        tokio::time::sleep(Duration::from_millis(1500)).await;
        assert!(
            Tracker::shared().is_running(&profile_id),
            "the profile dropped to Idle while its browser held the lock"
        );

        drop(held);
        for _ in 0..100 {
            if !Tracker::shared().is_running(&profile_id) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the entry outlived the lock: {profile_id}");
    }

    #[test]
    fn stale_finalizer_never_removes_a_replacement_instance() {
        let tracker = Tracker::new();
        let _receiver =
            tracker.set_running_instance_for_test("profile-instance-finalizer", 111, "instance-2");

        assert!(!tracker.remove_if_instance("profile-instance-finalizer", "instance-1"));
        assert!(tracker.is_running("profile-instance-finalizer"));
        assert!(tracker.remove_if_instance("profile-instance-finalizer", "instance-2"));
        assert!(!tracker.is_running("profile-instance-finalizer"));
    }

    #[test]
    fn stale_cdp_completion_never_updates_a_replacement_instance() {
        let tracker = Tracker::new();
        let _receiver =
            tracker.set_running_instance_for_test("profile-instance-cdp", 111, "instance-2");
        let stale_cdp = super::CdpInfo {
            port: 9222,
            http_url: "http://127.0.0.1:9222".into(),
            web_socket_debugger_url: "ws://127.0.0.1:9222/devtools/browser/stale".into(),
        };

        assert!(!tracker.set_cdp_if_instance("profile-instance-cdp", "instance-1", stale_cdp));
        assert!(tracker.cdp("profile-instance-cdp").is_none());
    }
}

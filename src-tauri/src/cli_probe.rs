// Shared launcher for the MCP client CLIs (claude, codex, hermes). They ship
// differently on Windows: a native `.exe` on PATH, or an npm shim `<name>.cmd`
// in %APPDATA%\npm. Rust's std only appends `.exe` when it resolves a bare
// program name, never the rest of PATHEXT, so a `.cmd`-only install reads as
// "not found". The program is therefore resolved here, `.exe` before `.cmd`,
// and launched by its full path (std runs a `.cmd` through cmd.exe and escapes
// the arguments itself).
//
// The Launcher lives in the tray from login, so the PATH it inherited can be
// stale or partial: a CLI installed later, or an Explorer restarted from a
// process that never had the user's PATH, leaves `~\.local\bin` or
// `%APPDATA%\npm` out and every client reads as "not installed". On Windows the
// search also reads the current user and machine PATH from the registry, and
// the child gets that merged PATH so an npm shim still finds `node`.
//
// The card inspects these on demand, and the release build has no console
// (windows_subsystem = "windows", see lib.rs), so each spawn would flash a
// console window without CREATE_NO_WINDOW.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};
use std::time::Duration;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// What running a client CLI produced.
pub enum Probe {
    /// Every candidate name was not found: the program is not installed.
    NotFound,
    /// The program exists but could not be launched.
    Failed,
    /// The program did not answer within the timeout.
    TimedOut,
    /// The program ran to completion; inspect its status and output.
    Ran(Output),
}

/// The file names a bare program name may have on disk, in the order tried.
fn file_names(program: &str) -> Vec<String> {
    if cfg!(windows) {
        vec![format!("{program}.exe"), format!("{program}.cmd")]
    } else {
        vec![program.to_string()]
    }
}

/// Join PATH lists, keeping the first occurrence of each directory.
/// Windows compares directories without regard to case or a trailing slash.
fn merge_path_lists(lists: &[OsString]) -> OsString {
    let mut seen = std::collections::HashSet::new();
    let dirs: Vec<PathBuf> = lists
        .iter()
        .flat_map(std::env::split_paths)
        .filter(|dir| !dir.as_os_str().is_empty())
        .filter(|dir| {
            let key = dir
                .to_string_lossy()
                .trim_end_matches(['\\', '/'])
                .to_string();
            seen.insert(if cfg!(windows) {
                key.to_lowercase()
            } else {
                key
            })
        })
        .collect();
    std::env::join_paths(dirs).unwrap_or_default()
}

/// The first `dir/<file name>` that is a file, by PATH order, then name order.
fn find_program(program: &str, path: &OsString) -> Option<PathBuf> {
    let names = file_names(program);
    std::env::split_paths(path).find_map(|dir| {
        names
            .iter()
            .map(|name| dir.join(name))
            .find(|candidate| candidate.is_file())
    })
}

/// The process PATH followed by the user's and the machine's current PATH.
fn search_path() -> OsString {
    let mut lists = vec![std::env::var_os("PATH").unwrap_or_default()];
    lists.extend(registry::current_paths());
    merge_path_lists(&lists)
}

#[cfg(windows)]
mod registry {
    use std::ffi::OsString;
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::Foundation::{ERROR_MORE_DATA, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegGetValueW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE, RRF_RT_REG_EXPAND_SZ,
        RRF_RT_REG_SZ,
    };

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(Some(0)).collect()
    }

    /// `Path` under `root\subkey`, with %VARIABLES% expanded by the API.
    // shortcut: the API expands from this process's environment, so a variable
    // that only lives in HKCU\Environment (nvm's %NVM_SYMLINK%) stays literal;
    // expand from the registry environment too if such a setup is reported.
    fn read_path(root: HKEY, subkey: &str) -> Option<OsString> {
        let subkey = wide(subkey);
        let name = wide("Path");
        let mut buf = vec![0u16; 4096];
        // Expansion can outgrow the size the first call reports: retry larger.
        for _ in 0..4 {
            let mut bytes = (buf.len() * 2) as u32;
            // SAFETY: subkey and name are NUL-terminated UTF-16 that outlive
            // the call; buf is writable for `bytes` bytes and the API writes at
            // most that many, reporting the size it wrote back in `bytes`.
            let rc = unsafe {
                RegGetValueW(
                    root,
                    subkey.as_ptr(),
                    name.as_ptr(),
                    RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ,
                    std::ptr::null_mut(),
                    buf.as_mut_ptr().cast(),
                    &mut bytes,
                )
            };
            if rc == ERROR_MORE_DATA {
                buf.resize((bytes as usize / 2 + 1).max(buf.len() * 2), 0);
                continue;
            }
            if rc != ERROR_SUCCESS {
                return None;
            }
            let units = (bytes as usize / 2).min(buf.len());
            let end = buf[..units].iter().position(|&c| c == 0).unwrap_or(units);
            return Some(OsString::from_wide(&buf[..end]));
        }
        None
    }

    pub fn current_paths() -> Vec<OsString> {
        [
            (
                HKEY_LOCAL_MACHINE,
                r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment",
            ),
            (HKEY_CURRENT_USER, "Environment"),
        ]
        .into_iter()
        .filter_map(|(root, subkey)| read_path(root, subkey))
        .collect()
    }
}

#[cfg(not(windows))]
mod registry {
    pub fn current_paths() -> Vec<std::ffi::OsString> {
        Vec::new()
    }
}

/// Run `program args...` with a timeout. The program is looked up on the
/// process PATH plus (on Windows) the user's and machine's registry PATH, and
/// gets that merged PATH itself. stdin is closed; stdout and stderr are
/// captured. The child is killed if this future is dropped. A timed-out run is
/// tried again `retries` times (see `run_resolved`).
pub async fn run(program: &str, args: &[&str], timeout: Duration, retries: u32) -> Probe {
    let path = search_path();
    let Some(exe) = find_program(program, &path) else {
        return Probe::NotFound;
    };
    run_resolved(&exe, args, &path, timeout, retries).await
}

/// Run an already resolved program, trying again after a timeout up to
/// `retries` times. Only for a native `.exe`: killing an npm `.cmd` shim stops
/// cmd.exe but leaves its node running, so a retry would stack a second one.
async fn run_resolved(
    exe: &Path,
    args: &[&str],
    path: &OsString,
    timeout: Duration,
    retries: u32,
) -> Probe {
    for attempt in 0..=retries {
        let mut cmd = tokio::process::Command::new(exe);
        cmd.args(args)
            .env("PATH", path)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        match tokio::time::timeout(timeout, cmd.output()).await {
            Ok(Ok(output)) => return Probe::Ran(output),
            // Removed between the lookup and the spawn.
            Ok(Err(err)) if err.kind() == std::io::ErrorKind::NotFound => return Probe::NotFound,
            Ok(Err(_)) => return Probe::Failed,
            Err(_) if attempt < retries => continue,
            Err(_) => return Probe::TimedOut,
        }
    }
    Probe::TimedOut
}

#[cfg(test)]
mod tests {
    use super::*;

    fn touch(dir: &Path, name: &str) {
        std::fs::write(dir.join(name), b"").unwrap();
    }

    fn list(dirs: &[&Path]) -> OsString {
        std::env::join_paths(dirs).unwrap()
    }

    #[test]
    fn merge_keeps_order_and_drops_duplicates() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let first = list(&[a.path(), b.path()]);
        let mut again = a.path().as_os_str().to_os_string();
        if cfg!(windows) {
            again = OsString::from(format!("{}\\", a.path().display()).to_uppercase());
        }
        let merged = merge_path_lists(&[first, again, OsString::new()]);
        let dirs: Vec<PathBuf> = std::env::split_paths(&merged).collect();
        assert_eq!(dirs, vec![a.path().to_path_buf(), b.path().to_path_buf()]);
    }

    #[test]
    fn finds_a_program_only_in_a_later_list() {
        // The stale process PATH lacks the CLI; the registry PATH has it.
        let stale = tempfile::tempdir().unwrap();
        let user = tempfile::tempdir().unwrap();
        let name = if cfg!(windows) {
            "claude.exe"
        } else {
            "claude"
        };
        touch(user.path(), name);
        assert!(find_program("claude", &list(&[stale.path()])).is_none());
        let merged = merge_path_lists(&[list(&[stale.path()]), list(&[user.path()])]);
        assert_eq!(
            find_program("claude", &merged),
            Some(user.path().join(name))
        );
    }

    #[test]
    fn earlier_directory_wins() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let name = if cfg!(windows) {
            "hermes.exe"
        } else {
            "hermes"
        };
        touch(a.path(), name);
        touch(b.path(), name);
        assert_eq!(
            find_program("hermes", &list(&[a.path(), b.path()])),
            Some(a.path().join(name))
        );
    }

    #[cfg(windows)]
    #[test]
    fn exe_beats_cmd_and_cmd_alone_is_found() {
        let dir = tempfile::tempdir().unwrap();
        touch(dir.path(), "codex.cmd");
        let path = list(&[dir.path()]);
        assert_eq!(
            find_program("codex", &path),
            Some(dir.path().join("codex.cmd"))
        );
        touch(dir.path(), "codex.exe");
        assert_eq!(
            find_program("codex", &path),
            Some(dir.path().join("codex.exe"))
        );
    }

    /// A script that sleeps `secs`, then prints "done": a stand-in for a slow CLI.
    fn slow_script(dir: &Path, secs: u32) -> PathBuf {
        if cfg!(windows) {
            let p = dir.join("slow.cmd");
            // ping waits ~1 s per extra echo request.
            let body = format!("@ping -n {} 127.0.0.1 >nul\r\n@echo done\r\n", secs + 1);
            std::fs::write(&p, body).unwrap();
            p
        } else {
            // Run through /bin/sh: exec'ing a script just written can fail with
            // ETXTBSY while other test threads fork.
            let p = dir.join("slow.sh");
            std::fs::write(&p, format!("sleep {secs}\necho done\n")).unwrap();
            p
        }
    }

    /// The program and arguments that run `script` on this platform.
    fn script_call(script: &Path) -> (PathBuf, Vec<String>) {
        if cfg!(windows) {
            (script.to_path_buf(), Vec::new())
        } else {
            (PathBuf::from("/bin/sh"), vec![script.display().to_string()])
        }
    }

    #[tokio::test]
    async fn a_timeout_is_retried_before_it_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let (exe, args) = script_call(&slow_script(dir.path(), 3));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let path = std::env::var_os("PATH").unwrap_or_default();
        let started = std::time::Instant::now();
        let probe = run_resolved(&exe, &args, &path, Duration::from_millis(700), 1).await;
        assert!(matches!(probe, Probe::TimedOut));
        // Two full attempts, not one.
        assert!(
            started.elapsed() >= Duration::from_millis(1400),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn without_retries_a_timeout_is_reported_after_one_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let (exe, args) = script_call(&slow_script(dir.path(), 3));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let path = std::env::var_os("PATH").unwrap_or_default();
        let started = std::time::Instant::now();
        let probe = run_resolved(&exe, &args, &path, Duration::from_millis(700), 0).await;
        assert!(matches!(probe, Probe::TimedOut));
        assert!(
            started.elapsed() < Duration::from_millis(1400),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn a_program_that_answers_in_time_runs_once() {
        let dir = tempfile::tempdir().unwrap();
        let (exe, args) = script_call(&slow_script(dir.path(), 0));
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        let path = std::env::var_os("PATH").unwrap_or_default();
        match run_resolved(&exe, &args, &path, Duration::from_secs(10), 1).await {
            Probe::Ran(out) => assert!(String::from_utf8_lossy(&out.stdout).contains("done")),
            _ => panic!("expected the script to run"),
        }
    }

    #[cfg(windows)]
    #[test]
    fn registry_path_is_readable() {
        // Every Windows install has a machine PATH; the reader must return it.
        assert!(!registry::current_paths().is_empty());
    }
}

// Shared launcher for the MCP client CLIs (claude, codex, hermes). They ship
// differently on Windows: a native `.exe` on PATH, or an npm shim `<name>.cmd`
// in %APPDATA%\npm. Rust's std only appends `.exe` when it resolves a bare
// program name, never the rest of PATHEXT, so a `.cmd`-only install reads as
// "not found". Try the bare name first, then `<name>.cmd` (std runs a `.cmd`
// through cmd.exe and escapes the arguments itself).
//
// The card inspects these on demand, and the release build has no console
// (windows_subsystem = "windows", see lib.rs), so each spawn would flash a
// console window without CREATE_NO_WINDOW.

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

#[cfg(windows)]
fn candidates(program: &str) -> Vec<String> {
    vec![program.to_string(), format!("{program}.cmd")]
}

#[cfg(not(windows))]
fn candidates(program: &str) -> Vec<String> {
    vec![program.to_string()]
}

/// Run `program args...` with a timeout, falling back to the Windows `.cmd`
/// shim when the bare name is not found. stdin is closed; stdout and stderr are
/// captured. The child is killed if this future is dropped.
pub async fn run(program: &str, args: &[&str], timeout: Duration) -> Probe {
    for candidate in candidates(program) {
        let mut cmd = tokio::process::Command::new(&candidate);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        #[cfg(windows)]
        cmd.creation_flags(CREATE_NO_WINDOW);

        match tokio::time::timeout(timeout, cmd.output()).await {
            Ok(Ok(output)) => return Probe::Ran(output),
            // Only a missing program is worth trying the next candidate for.
            Ok(Err(err)) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Ok(Err(_)) => return Probe::Failed,
            Err(_) => return Probe::TimedOut,
        }
    }
    Probe::NotFound
}

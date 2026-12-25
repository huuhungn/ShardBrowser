//! `staleProfileProcesses` from mcp/index.js: browser processes still using a profile's
//! user-data folder that the launcher no longer tracks. Inventory only; nothing is killed.

use crate::checkpoint::received;
use crate::js::{self, prop, strict_eq};
use serde_json::Value;
use std::collections::{HashMap, HashSet};

pub struct Proc {
    pid: f64,
    parent_pid: f64,
    command: String,
}

/// `Number(v)`; `None` is `undefined`.
fn number(v: Option<&Value>) -> f64 {
    match v {
        None | Some(Value::Object(_)) => f64::NAN,
        Some(Value::Null) => 0.0,
        Some(Value::Bool(b)) => f64::from(u8::from(*b)),
        Some(Value::Number(n)) => n.as_f64().unwrap_or(f64::NAN),
        Some(v) => {
            let text = js::string(Some(v));
            if js::trim(&text).is_empty() {
                0.0
            } else {
                crate::js_number(&text).unwrap_or(f64::NAN)
            }
        }
    }
}

/// The PowerShell `Get-CimInstance ... | ConvertTo-Json` output: one object or an array.
fn parse_windows(out: &str) -> Result<Vec<Proc>, String> {
    let trimmed = js::trim(out);
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let parsed = js::parse(trimmed).ok_or_else(|| format!("{trimmed:?} is not valid JSON"))?;
    let items = match parsed {
        Value::Array(items) => items,
        v => vec![v],
    };
    items
        .iter()
        .map(|p| {
            Ok(Proc {
                pid: number(prop(p, "ProcessId")?),
                parent_pid: number(prop(p, "ParentProcessId")?),
                command: prop(p, "CommandLine")?
                    .filter(|v| js::truthy(Some(v)))
                    .map(|v| js::string(Some(v)))
                    .unwrap_or_default(),
            })
        })
        .collect()
}

/// `ps -axo pid=,ppid=,command=` lines.
fn parse_ps(out: &str) -> Vec<Proc> {
    out.lines()
        .filter_map(|line| {
            let line = js::trim(line);
            let (pid, rest) = line.split_once(char::is_whitespace)?;
            let (ppid, command) = js::trim(rest).split_once(char::is_whitespace)?;
            let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
            (digits(pid) && digits(ppid)).then(|| Proc {
                pid: pid.parse().unwrap_or(f64::NAN),
                parent_pid: ppid.parse().unwrap_or(f64::NAN),
                command: js::trim(command).to_owned(),
            })
        })
        .filter(|p| !p.command.is_empty())
        .collect()
}

async fn list() -> Result<Vec<Proc>, String> {
    const SCRIPT: &str = "Get-CimInstance Win32_Process -Filter \"Name='chrome.exe'\" | Select-Object ProcessId,ParentProcessId,ExecutablePath,CommandLine | ConvertTo-Json -Compress";
    let (file, args): (&str, &[&str]) = if cfg!(windows) {
        ("powershell.exe", &["-NoProfile", "-Command", SCRIPT])
    } else {
        ("ps", &["-axo", "pid=,ppid=,command="])
    };
    let mut cmd = tokio::process::Command::new(file);
    cmd.args(args).stdin(std::process::Stdio::null());
    if cfg!(windows) {
        cmd.stderr(std::process::Stdio::null());
    }
    #[cfg(windows)]
    cmd.creation_flags(crate::CREATE_NO_WINDOW);
    let out = cmd
        .output()
        .await
        .map_err(|e| format!("spawnSync {file} {}", spawn_code(&e)))?;
    if !out.status.success() {
        return Err(format!("Command failed: {file} {}", args.join(" ")));
    }
    let out = String::from_utf8_lossy(&out.stdout);
    if cfg!(windows) {
        parse_windows(&out)
    } else {
        Ok(parse_ps(&out))
    }
}

fn spawn_code(e: &std::io::Error) -> &'static str {
    match e.kind() {
        std::io::ErrorKind::NotFound => "ENOENT",
        std::io::ErrorKind::PermissionDenied => "EACCES",
        _ => "EIO",
    }
}

/// Where the launcher keeps `user-data/`, as the launcher resolves it (see `data_root()` in the
/// launcher's store.rs).
fn launcher_user_data_root() -> String {
    let config = launcher_config_dir();
    let settings = std::fs::read_to_string(format!("{config}/shardx-launcher/settings.json")).ok();
    user_data_root_from(&config, settings.as_deref())
}

/// `<data_root>/user-data` when settings.json sets a non-empty `data_root` (moved in the
/// launcher's Settings), else `<config>/shardx-launcher/user-data`. Unreadable or malformed
/// settings fall back to the default.
fn user_data_root_from(config: &str, settings: Option<&str>) -> String {
    settings
        .map(|text| text.strip_prefix('\u{feff}').unwrap_or(text))
        // shortcut: UTF-16 settings.json (hand-edited by PowerShell) falls back to the default dir; read bytes and decode if that ever matters.
        .and_then(|text| serde_json::from_str::<Value>(text).ok())
        .and_then(|v| {
            v.get("data_root")?
                .as_str()
                .filter(|r| !r.is_empty())
                .map(str::to_owned)
        })
        .map_or_else(
            || format!("{config}/shardx-launcher/user-data"),
            |root| format!("{root}/user-data"),
        )
}

/// The folder holding the launcher's own `shardx-launcher/`.
pub(crate) fn launcher_config_dir() -> String {
    data_dir_from(|k| std::env::var(k).ok())
}

/// The launcher's `dirs::config_dir()`: on Linux `$XDG_CONFIG_HOME` when absolute, else
/// `~/.config` (not `~/.local/share`, where the Node server looked and never found a profile).
fn data_dir_from(env: impl Fn(&str) -> Option<String>) -> String {
    let var = |k| env(k).filter(|v| !v.is_empty());
    let home = || {
        var(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
            .or_else(|| Some(std::env::home_dir()?.to_string_lossy().into_owned()))
            .unwrap_or_default()
    };
    if cfg!(windows) {
        var("APPDATA").unwrap_or_else(|| format!("{}\\AppData\\Roaming", home()))
    } else if cfg!(target_os = "macos") {
        format!("{}/Library/Application Support", home())
    } else {
        var("XDG_CONFIG_HOME")
            .filter(|v| v.starts_with('/'))
            .unwrap_or_else(|| format!("{}/.config", home()))
    }
}

/// `normalizeProcessText(path.join(user_data_root, id))`: lower case, `/` separators, with
/// `path.join`'s `.`/`..` resolution.
fn user_data_dir(user_data_root: &str, id: &str, windows: bool) -> String {
    let joined = format!("{user_data_root}/{id}");
    let is_sep = |c: char| c == '/' || (windows && c == '\\');
    let absolute = joined.starts_with(is_sep);
    let mut parts: Vec<&str> = Vec::new();
    for part in joined.split(is_sep) {
        match part {
            "" | "." => {}
            ".." if parts.last().is_some_and(|p| *p != "..") => {
                parts.pop();
            }
            ".." if absolute => {}
            part => parts.push(part),
        }
    }
    let mut out = format!("{}{}", if absolute { "/" } else { "" }, parts.join("/"));
    if joined.ends_with(is_sep) {
        out.push('/');
    }
    out.to_lowercase().replace('\\', "/")
}

fn descendant_pids(procs: &[Proc], roots: &[f64]) -> HashSet<u64> {
    let mut by_parent: HashMap<u64, Vec<f64>> = HashMap::new();
    for p in procs
        .iter()
        .filter(|p| p.pid.is_finite() && p.parent_pid.is_finite())
    {
        by_parent
            .entry(p.parent_pid.to_bits())
            .or_default()
            .push(p.pid);
    }
    let mut seen = HashSet::new();
    let mut stack = roots.to_vec();
    while let Some(parent) = stack.pop() {
        for &child in by_parent.get(&parent.to_bits()).into_iter().flatten() {
            if seen.insert(child.to_bits()) {
                stack.push(child);
            }
        }
    }
    seen
}

/// `cmd` holds `arg` as a whole argument: after the start, whitespace or a quote, and before the
/// end, whitespace or a quote (so profile dir `a` is not `a-old`).
/// shortcut: `ps` prints argv unquoted, so dir `a` still matches `a b`; read /proc/<pid>/cmdline
/// if profile dirs with spaces must be told apart on Unix.
fn has_arg(cmd: &str, arg: &str) -> bool {
    let edge = |c: Option<char>| c.is_none_or(|c| c.is_whitespace() || c == '"');
    cmd.match_indices(arg).any(|(i, _)| {
        edge(cmd[..i].chars().next_back()) && edge(cmd[i + arg.len()..].chars().next())
    })
}

fn stale(procs: &[Proc], tracked: &[f64], user_data_dir: &str) -> Vec<f64> {
    let descendants = descendant_pids(procs, tracked);
    let flag = format!("--user-data-dir={user_data_dir}");
    let quoted = format!("--user-data-dir=\"{user_data_dir}\"");
    procs
        .iter()
        .filter(|p| p.pid.is_finite())
        .filter(|p| !tracked.contains(&p.pid) && !descendants.contains(&p.pid.to_bits()))
        .filter(|p| {
            // The launcher hands a deep profile folder to the engine as `\\?\C:\…`.
            let cmd = p
                .command
                .to_lowercase()
                .replace('\\', "/")
                .replace("//?/", "");
            has_arg(&cmd, &flag) || has_arg(&cmd, &quoted)
        })
        .map(|p| p.pid)
        .collect()
}

/// `running.filter(...)` as JS words its TypeErrors.
fn entries<'a>(running: &'a Value, id: Option<&Value>) -> Result<Vec<&'a Value>, String> {
    let items = match running {
        Value::Array(items) => items,
        Value::Null => return Err("Cannot read properties of null (reading 'filter')".to_owned()),
        _ => return Err("running.filter is not a function".to_owned()),
    };
    let mut out = Vec::new();
    for r in items {
        if strict_eq(prop(r, "profile_id")?, id) {
            out.push(r);
        }
    }
    Ok(out)
}

/// `(running_tracked, tracked_pids, stale_pids)` for the tool's report.
pub async fn inspect(
    running: &Value,
    id: Option<&Value>,
) -> Result<(bool, Vec<f64>, Vec<f64>), String> {
    let entries = entries(running, id)?;
    let mut tracked: Vec<f64> = Vec::new();
    for pid in entries.iter().map(|r| number(r.get("pid"))) {
        // A JS Set: -0 and 0 are one value.
        let pid = pid + 0.0;
        if pid.is_finite() && !tracked.contains(&pid) {
            tracked.push(pid);
        }
    }
    let Some(Value::String(id)) = id else {
        return Err(format!(
            "The \"path\" argument must be of type string. {}",
            received(id)
        ));
    };
    let dir = user_data_dir(&launcher_user_data_root(), id, cfg!(windows));
    let stale = stale(&list().await?, &tracked, &dir);
    Ok((!entries.is_empty(), tracked, stale))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn p(pid: f64, parent_pid: f64, command: &str) -> Proc {
        Proc {
            pid,
            parent_pid,
            command: command.to_owned(),
        }
    }

    #[test]
    fn powershell_json_is_one_object_or_an_array() {
        let one = parse_windows(
            r#"{"ProcessId":10,"ParentProcessId":1,"ExecutablePath":null,"CommandLine":null}"#,
        )
        .unwrap();
        assert_eq!(
            (one[0].pid, one[0].parent_pid, one[0].command.as_str()),
            (10.0, 1.0, "")
        );
        let many = parse_windows(
            "\r\n[{\"ProcessId\":10,\"ParentProcessId\":1,\"CommandLine\":\"chrome.exe --type=gpu\"},{\"ProcessId\":\"11\",\"ParentProcessId\":10}]\r\n",
        )
        .unwrap();
        assert_eq!(many.len(), 2);
        assert_eq!(many[0].command, "chrome.exe --type=gpu");
        assert_eq!(many[1].pid, 11.0);
        assert!(parse_windows("  \r\n").unwrap().is_empty());
        assert!(parse_windows("oops").is_err());
    }

    #[test]
    fn ps_lines_need_pid_ppid_and_a_command() {
        let procs = parse_ps(
            "  10     1 /usr/bin/chrome --user-data-dir=/x\n 11 10  \nbad 1 x\n12 1 a  b \n",
        );
        let got: Vec<_> = procs
            .iter()
            .map(|p| (p.pid, p.parent_pid, p.command.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                (10.0, 1.0, "/usr/bin/chrome --user-data-dir=/x"),
                (12.0, 1.0, "a  b")
            ]
        );
    }

    #[test]
    fn descendants_follow_every_generation_once() {
        let procs =
            [(2.0, 1.0), (3.0, 2.0), (4.0, 3.0), (5.0, 9.0), (3.0, 4.0)].map(|(a, b)| p(a, b, ""));
        let d = descendant_pids(&procs, &[1.0]);
        let mut got: Vec<_> = d.iter().map(|b| f64::from_bits(*b)).collect();
        got.sort_by(f64::total_cmp);
        assert_eq!(got, [2.0, 3.0, 4.0]);
        assert!(descendant_pids(&procs, &[]).is_empty());
    }

    #[test]
    fn stale_skips_tracked_trees_and_other_profiles() {
        let dir = user_data_dir(
            r"C:\Users\A\AppData\Roaming/shardx-launcher/user-data",
            "p-1",
            true,
        );
        assert_eq!(
            dir,
            "c:/users/a/appdata/roaming/shardx-launcher/user-data/p-1"
        );
        let flag = r"--user-data-dir=C:\Users\A\AppData\Roaming\shardx-launcher\user-data\P-1";
        let procs = [
            p(100.0, 1.0, flag),
            p(101.0, 100.0, &format!("{flag} --type=renderer")),
            p(200.0, 1.0, flag),
            p(201.0, 200.0, flag),
            p(300.0, 1.0, r"--user-data-dir=C:\x\user-data\p-2"),
            p(
                400.0,
                1.0,
                r"C:\Users\A\AppData\Roaming\shardx-launcher\user-data\p-1",
            ),
            p(f64::NAN, 1.0, flag),
        ];
        assert_eq!(stale(&procs, &[100.0], &dir), [200.0, 201.0]);
        let others = [
            p(1.0, 0.0, &format!("chrome {flag}-old --type=gpu")),
            p(2.0, 0.0, &format!("chrome {flag}0")),
            p(3.0, 0.0, &format!("chrome {flag}/sub")),
            p(4.0, 0.0, &format!("chrome --x{flag}")),
            p(
                5.0,
                0.0,
                &format!("chrome --user-data-dir=C:\\other {}", &flag[16..]),
            ),
            p(
                6.0,
                0.0,
                &format!("\"chrome.exe\" \"{flag}\" --no-first-run"),
            ),
            p(
                7.0,
                0.0,
                &flag.replace("=C", "=\"C").replace("P-1", "P-1\""),
            ),
            p(8.0, 0.0, &flag.replace("=C", r"=\\?\C")),
        ];
        assert_eq!(stale(&others, &[], &dir), [6.0, 7.0, 8.0]);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn linux_data_dir_is_the_launchers_config_dir() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        assert_eq!(
            data_dir_from(env(&[("HOME", "/home/u")])),
            "/home/u/.config"
        );
        assert_eq!(
            data_dir_from(env(&[("HOME", "/home/u"), ("XDG_CONFIG_HOME", "/x/cfg")])),
            "/x/cfg"
        );
        // dirs ignores a relative XDG path, and XDG_DATA_HOME never applied.
        assert_eq!(
            data_dir_from(env(&[
                ("HOME", "/home/u"),
                ("XDG_CONFIG_HOME", "rel"),
                ("XDG_DATA_HOME", "/x/data"),
            ])),
            "/home/u/.config"
        );
    }

    #[test]
    fn user_data_dir_resolves_like_path_join() {
        assert_eq!(
            user_data_dir(
                "/home/u/.local/share/shardx-launcher/user-data",
                "a/../b",
                false
            ),
            "/home/u/.local/share/shardx-launcher/user-data/b"
        );
        assert_eq!(
            user_data_dir("/d/shardx-launcher/user-data", "../../..", false),
            "/"
        );
        assert_eq!(
            user_data_dir("/d/shardx-launcher/user-data", "x/", false),
            "/d/shardx-launcher/user-data/x/"
        );
        assert_eq!(
            user_data_dir("/d/shardx-launcher/user-data", r"a\b", false),
            "/d/shardx-launcher/user-data/a/b"
        );
        assert_eq!(
            user_data_dir(r"C:\D\shardx-launcher\user-data", r"a\.\B", true),
            "c:/d/shardx-launcher/user-data/a/b"
        );
    }

    #[test]
    fn user_data_root_follows_the_launchers_data_root() {
        let default = "C:/cfg/shardx-launcher/user-data";
        let root = |settings| user_data_root_from("C:/cfg", settings);
        assert_eq!(
            root(Some(r#"{"data_root":"D:\\Data"}"#)),
            r"D:\Data/user-data"
        );
        assert_eq!(
            user_data_dir(&root(Some(r#"{"data_root":"D:\\Data"}"#)), "p-1", true),
            "d:/data/user-data/p-1"
        );
        // The launcher's decode_text drops a UTF-8 BOM.
        assert_eq!(
            root(Some("\u{feff}{\"data_root\":\"/mnt/x\"}")),
            "/mnt/x/user-data"
        );
        for (settings, want) in [
            (r#"{"data_root":"D:\\Data\\"}"#, "d:/data/user-data/p-1"),
            (r#"{"data_root":"/mnt/x/"}"#, "/mnt/x/user-data/p-1"),
        ] {
            assert_eq!(user_data_dir(&root(Some(settings)), "p-1", true), want);
        }
        assert_eq!(
            user_data_root_from("/c", Some(r#"{"data_root":"/mnt/big/sx","x":1}"#)),
            "/mnt/big/sx/user-data"
        );
        for settings in [
            None,
            Some(r#"{}"#),
            Some(r#"{"data_root":""}"#),
            Some(r#"{"data_root":null}"#),
            Some(r#"{"data_root":5}"#),
            Some("{not json"),
            Some(""),
            Some("[]"),
        ] {
            assert_eq!(root(settings), default, "{settings:?}");
        }
    }

    #[test]
    fn numbers_and_running_entries_as_js_reads_them() {
        assert_eq!(number(Some(&json!(" 12 "))), 12.0);
        assert_eq!(number(Some(&json!(""))), 0.0);
        assert_eq!(number(Some(&Value::Null)), 0.0);
        assert!(number(None).is_nan());
        assert!(number(Some(&json!("x1"))).is_nan());
        assert_eq!(number(Some(&json!([5]))), 5.0);
        assert_eq!(
            entries(&json!(null), Some(&json!("a"))).unwrap_err(),
            "Cannot read properties of null (reading 'filter')"
        );
        assert_eq!(
            entries(&json!({}), Some(&json!("a"))).unwrap_err(),
            "running.filter is not a function"
        );
        assert_eq!(
            entries(&json!([1, {"profile_id": "a"}]), Some(&json!("a")))
                .unwrap()
                .len(),
            1
        );
    }
}

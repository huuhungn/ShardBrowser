//! mcp/verification-checkpoint.js: the checkpoint the browser tools write when a Cloudflare
//! verification needs a person, and the Windows toast that announces it.

use crate::js::{self, strict_eq, truthy};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_AGE_MS: f64 = 24.0 * 60.0 * 60.0 * 1000.0;
/// A checkpoint is a few hundred bytes; anything above this is read as corrupt.
const MAX_BYTES: u64 = 1 << 20;

/// Node's `ERR_INVALID_ARG_TYPE` description of a value that is not a string.
pub fn received(v: Option<&Value>) -> String {
    let Some(v) = v else {
        return "Received undefined".to_owned();
    };
    match v {
        Value::Null => "Received null".to_owned(),
        Value::Array(_) => "Received an instance of Array".to_owned(),
        Value::Object(_) => "Received an instance of Object".to_owned(),
        v => {
            let shown = js::string(Some(v));
            let shown = if shown.chars().count() > 28 {
                format!("{}...", shown.chars().take(25).collect::<String>())
            } else {
                shown
            };
            format!("Received type {} ({shown})", js::type_name(Some(v)))
        }
    }
}

pub fn read(profile_id: Option<&Value>) -> Result<Option<Value>, String> {
    read_in(&dir(), profile_id, now_ms())
}

fn dir() -> PathBuf {
    PathBuf::from(node_tmpdir(|k| std::env::var(k).ok(), cfg!(windows)))
        .join("shardx-mcp-verification-checkpoints")
}

fn now_ms() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0.0, |d| d.as_millis() as f64)
}

/// `saveVerificationCheckpoint(profileId, challenge, { operation })`: (public checkpoint, created).
pub fn save(profile_id: &str, challenge: &Value, operation: &str) -> Result<(Value, bool), String> {
    save_in(&dir(), profile_id, challenge, operation, now_ms())
}

fn save_in(
    dir: &Path,
    profile_id: &str,
    challenge: &Value,
    operation: &str,
    now: f64,
) -> Result<(Value, bool), String> {
    let id = json!(profile_id);
    let existing = read_in(dir, Some(&id), now)?;
    let timestamp = iso(now);
    let or = |k: &str, default: &str| {
        let v = challenge.get(k).filter(|v| truthy(Some(v)));
        v.cloned().unwrap_or_else(|| json!(default))
    };
    let detected_at = existing
        .as_ref()
        .and_then(|e| e.get("detected_at"))
        .filter(|v| truthy(Some(v)))
        .cloned()
        .unwrap_or_else(|| json!(timestamp));
    let checkpoint = json!({
        "version": 1,
        "profile_id": profile_id,
        "required": true,
        "provider": or("provider", "cloudflare"),
        "kind": or("kind", "interstitial"),
        "confidence": or("confidence", "unknown"),
        "operation": operation,
        "detected_at": detected_at,
        "last_seen_at": timestamp,
    });
    private_dir(dir, true).map_err(|e| e.to_string())?;
    let file = path(dir, Some(&id))?;
    let temporary = file.with_extension(format!("json.{}.tmp", uuid::Uuid::new_v4()));
    let written = write_private(
        &temporary,
        &format!("{}\n", js::stringify(&checkpoint, true)),
    )
    .and_then(|()| std::fs::rename(&temporary, &file));
    let _ = std::fs::remove_file(&temporary);
    written.map_err(|e| e.to_string())?;
    let public = read_in(dir, Some(&id), now)?.unwrap_or(Value::Null);
    Ok((public, existing.is_none()))
}

#[cfg(unix)]
fn write_private(file: &Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(file)?;
    f.write_all(text.as_bytes())
}

#[cfg(not(unix))]
fn write_private(file: &Path, text: &str) -> std::io::Result<()> {
    std::fs::write(file, text)
}

/// Checks (and with `create`, makes) the checkpoint folder. On Unix it must be a real directory
/// of this user, kept at mode 0700: TMPDIR may name a folder other users can write to.
/// shortcut: checked by path, then used by path, so a parent writable by others without the
/// sticky bit could swap it in between; use openat with O_NOFOLLOW if such a TMPDIR matters.
#[cfg(unix)]
fn private_dir(dir: &Path, create: bool) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    if create {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    let meta = std::fs::symlink_metadata(dir)?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let me = unsafe { libc::geteuid() };
    if !meta.is_dir() || meta.uid() != me {
        let msg = format!("{} is not a directory owned by this user", dir.display());
        return Err(std::io::Error::other(msg));
    }
    if meta.mode() & 0o077 != 0 {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// TEMP on Windows is under the user's own profile.
#[cfg(not(unix))]
fn private_dir(dir: &Path, create: bool) -> std::io::Result<()> {
    if create {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::symlink_metadata(dir).map(|_| ())
}

/// `clearVerificationCheckpoint(profileId)`.
pub fn clear(profile_id: &str) -> Result<(), String> {
    let dir = dir();
    let file = path(&dir, Some(&json!(profile_id)))?;
    match private_dir(&dir, false) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        checked => checked.map_err(|e| e.to_string())?,
    }
    match std::fs::remove_file(file) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
        _ => Ok(()),
    }
}

/// `notifyVerificationRequired()`: a detached PowerShell toast on Windows. Node reports a
/// spawn failure asynchronously, so the answer is `true` whenever it tried.
pub fn notify() -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        let script = [
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null",
            "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] > $null",
            "$xml = New-Object Windows.Data.Xml.Dom.XmlDocument",
            "$xml.LoadXml('<toast><visual><binding template=\"ToastGeneric\"><text>ShardX verification required</text><text>Open the visible browser profile to complete Cloudflare verification.</text></binding></visual></toast>')",
            "$toast = [Windows.UI.Notifications.ToastNotification]::new($xml)",
            "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('ShardX Launcher').Show($toast)",
        ]
        .join("\r\n");
        let utf16: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let encoded = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, utf16);
        let root = std::env::var("SystemRoot")
            .ok()
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| r"C:\Windows".to_owned());
        let powershell =
            PathBuf::from(root).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        // DETACHED_PROCESS | CREATE_NO_WINDOW
        let _ = std::process::Command::new(powershell)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-EncodedCommand",
                &encoded,
            ])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .creation_flags(0x0000_0008 | 0x0800_0000)
            .spawn();
        true
    }
    #[cfg(not(windows))]
    false
}

/// `new Date(ms).toISOString()`.
fn iso(ms: f64) -> String {
    let ms = ms as i64;
    let (days, rest) = (ms.div_euclid(86_400_000), ms.rem_euclid(86_400_000));
    // Howard Hinnant's civil_from_days.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3_600_000,
        rest / 60_000 % 60,
        rest / 1000 % 60,
        rest % 1000
    )
}

/// Node's `os.tmpdir()` (`std::env::temp_dir` reads TMP before TEMP on Windows), except that
/// Unix without TMPDIR, TMP or TEMP uses XDG_CACHE_HOME or ~/.cache rather than the shared /tmp.
fn node_tmpdir(var: impl Fn(&str) -> Option<String>, windows: bool) -> String {
    let get = |k: &str| var(k).filter(|v| !v.is_empty());
    let (mut dir, sep) = if windows {
        let root = || get("SystemRoot").or_else(|| get("windir"));
        // `(SystemRoot || windir) + "\\temp"`: "undefined\\temp" when neither is set.
        let fallback = || format!(r"{}\temp", root().unwrap_or_else(|| "undefined".to_owned()));
        (
            get("TEMP").or_else(|| get("TMP")).unwrap_or_else(fallback),
            '\\',
        )
    } else {
        let dir = get("TMPDIR").or_else(|| get("TMP")).or_else(|| get("TEMP"));
        let home = || get("HOME").map(|h| format!("{}/.cache", h.trim_end_matches('/')));
        let home = || get("XDG_CACHE_HOME").or_else(home);
        (dir.or_else(home).unwrap_or_else(|| "/tmp".to_owned()), '/')
    };
    if dir.len() > 1 && dir.ends_with(sep) && !(windows && dir.ends_with(":\\")) {
        dir.pop();
    }
    dir
}

fn path(dir: &Path, profile_id: Option<&Value>) -> Result<PathBuf, String> {
    let Some(Value::String(id)) = profile_id else {
        return Err(format!(
            "The \"data\" argument must be of type string or an instance of Buffer, TypedArray, or DataView. {}",
            received(profile_id)
        ));
    };
    let key: String = Sha256::digest(id.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    Ok(dir.join(format!("{key}.json")))
}

/// A missing file is `None`; a corrupt (or over MAX_BYTES), foreign or expired one is removed and
/// `None`.
fn read_in(dir: &Path, profile_id: Option<&Value>, now: f64) -> Result<Option<Value>, String> {
    let file = path(dir, profile_id)?;
    // Fail closed: a folder that is not this user's is an error, not "no checkpoint".
    match private_dir(dir, false) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        checked => checked.map_err(|e| e.to_string())?,
    }
    let read = std::fs::File::open(&file).and_then(|f| {
        let mut bytes = Vec::new();
        std::io::Read::read_to_end(&mut std::io::Read::take(f, MAX_BYTES + 1), &mut bytes)
            .map(|_| bytes)
    });
    let bytes = match read {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            let _ = std::fs::remove_file(&file);
            return Ok(None);
        }
    };
    let checkpoint = (bytes.len() as u64 <= MAX_BYTES)
        .then(|| js::parse(&String::from_utf8_lossy(&bytes)))
        .flatten()
        .filter(Value::is_object);
    let valid = checkpoint.as_ref().is_some_and(|c| {
        let seen = [c.get("last_seen_at"), c.get("detected_at")]
            .into_iter()
            .find(|v| truthy(*v))
            .flatten()
            .and_then(|v| date_parse(&js::string(Some(v))));
        strict_eq(c.get("version"), Some(&json!(1)))
            && strict_eq(c.get("profile_id"), profile_id)
            && truthy(c.get("required"))
            && seen.is_some_and(|seen| now - seen <= MAX_AGE_MS)
    });
    if !valid {
        let _ = std::fs::remove_file(&file);
        return Ok(None);
    }
    let c = checkpoint.unwrap_or_default();
    let field = |k| c.get(k).cloned();
    Ok(Some(js::object([
        ("required", Some(json!(true))),
        ("provider", field("provider")),
        ("kind", field("kind")),
        ("confidence", field("confidence")),
        ("operation", field("operation")),
        ("detected_at", field("detected_at")),
        ("last_seen_at", field("last_seen_at")),
    ])))
}

/// `Date.parse` for the ECMAScript date-time string format (what `toISOString` writes), in ms.
///
/// shortcut: a date-time without an offset is read as UTC (JS reads local time), and V8's
/// fallback forms such as "Jan 1 2026" are rejected; only a hand-written checkpoint has them.
fn date_parse(s: &str) -> Option<f64> {
    let b = s.as_bytes();
    let mut i = 0;
    let num = |i: &mut usize, n: usize| -> Option<i64> {
        let digits = s.get(*i..*i + n)?;
        if !digits.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        *i += n;
        digits.parse().ok()
    };
    let year = match b.first()? {
        b'+' | b'-' => {
            let sign = if b[0] == b'-' { -1 } else { 1 };
            i = 1;
            let y = num(&mut i, 6)?;
            if sign == -1 && y == 0 {
                return None;
            }
            sign * y
        }
        _ => num(&mut i, 4)?,
    };
    let (mut month, mut day) = (1, 1);
    if b.get(i) == Some(&b'-') {
        i += 1;
        month = num(&mut i, 2)?;
        if b.get(i) == Some(&b'-') {
            i += 1;
            day = num(&mut i, 2)?;
        }
    }
    let (mut h, mut m, mut sec, mut ms) = (0, 0, 0, 0.0);
    let mut offset_min = 0;
    if b.get(i) == Some(&b'T') {
        i += 1;
        h = num(&mut i, 2)?;
        (b.get(i) == Some(&b':')).then_some(())?;
        i += 1;
        m = num(&mut i, 2)?;
        if b.get(i) == Some(&b':') {
            i += 1;
            sec = num(&mut i, 2)?;
            if b.get(i) == Some(&b'.') {
                i += 1;
                let start = i;
                while b.get(i).is_some_and(u8::is_ascii_digit) {
                    i += 1;
                }
                let frac = s.get(start..i).filter(|f| !f.is_empty())?;
                ms = format!("0.{frac}").parse::<f64>().ok()? * 1000.0;
                ms = ms.trunc();
            }
        }
        match b.get(i) {
            Some(b'Z') => i += 1,
            Some(&c @ (b'+' | b'-')) => {
                i += 1;
                let oh = num(&mut i, 2)?;
                (b.get(i) == Some(&b':')).then_some(())?;
                i += 1;
                let om = num(&mut i, 2)?;
                if oh > 23 || om > 59 {
                    return None;
                }
                offset_min = (oh * 60 + om) * if c == b'-' { -1 } else { 1 };
            }
            _ => {}
        }
    }
    let valid = i == b.len()
        && (1..=12).contains(&month)
        && (1..=31).contains(&day)
        && (h < 24 || (h == 24 && m == 0 && sec == 0 && ms == 0.0))
        && m < 60
        && sec < 60;
    if !valid {
        return None;
    }
    let days = days_from_civil(year, month, day);
    let t = ((days * 24 + h) * 60 + m - offset_min) * 60 + sec;
    let t = t as f64 * 1000.0 + ms;
    (t.abs() <= 8.64e15).then_some(t)
}

/// Days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's algorithm).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: f64 = 1_767_225_600_000.0; // 2026-01-01T00:00:00Z

    #[test]
    fn save_keeps_the_first_detection_and_clear_removes_it() {
        let d =
            Dir(std::env::temp_dir().join(format!("shardx-ckpt-save-{}", uuid::Uuid::new_v4())));
        let challenge = json!({"detected": true, "provider": "cloudflare", "kind": "interstitial", "confidence": "medium"});
        let (first, created) = save_in(&d.0, "p1", &challenge, "browser_navigate", NOW).unwrap();
        assert!(created);
        assert_eq!(first["detected_at"], "2026-01-01T00:00:00.000Z");
        assert_eq!(first["operation"], "browser_navigate");
        let (again, created) =
            save_in(&d.0, "p1", &json!({}), "challenge_check", NOW + 1500.0).unwrap();
        assert!(!created);
        assert_eq!(again["detected_at"], "2026-01-01T00:00:00.000Z");
        assert_eq!(again["last_seen_at"], "2026-01-01T00:00:01.500Z");
        assert_eq!(again["confidence"], "unknown");
        assert_eq!(iso(951_782_400_000.0), "2000-02-29T00:00:00.000Z");
    }

    struct Dir(PathBuf);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn dir() -> Dir {
        let d =
            std::env::temp_dir().join(format!("shardx-checkpoint-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&d).unwrap();
        Dir(d)
    }

    fn write(d: &Dir, id: &str, text: &str) -> PathBuf {
        let file = path(&d.0, Some(&json!(id))).unwrap();
        std::fs::write(&file, text).unwrap();
        file
    }

    fn checkpoint(id: &str, last_seen: &str) -> String {
        js::stringify(
            &json!({"version": 1, "profile_id": id, "required": true, "provider": "cloudflare",
                    "kind": "interstitial", "confidence": "high", "operation": "safe_open_url",
                    "detected_at": "2025-12-31T20:00:00.000Z", "last_seen_at": last_seen}),
            true,
        ) + "\n"
    }

    #[test]
    fn tmpdir_follows_node_precedence() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| v.to_string())
            }
        };
        let win = |pairs| node_tmpdir(env(pairs), true);
        let unix = |pairs| node_tmpdir(env(pairs), false);
        assert_eq!(
            win(&[("TMP", r"C:\tmp"), ("TEMP", r"C:\temp\")]),
            r"C:\temp"
        );
        assert_eq!(win(&[("TEMP", ""), ("TMP", r"C:\tmp\\")]), r"C:\tmp\");
        assert_eq!(win(&[("TEMP", r"D:\")]), r"D:\");
        assert_eq!(win(&[("TEMP", r"\")]), r"\");
        assert_eq!(
            win(&[("windir", r"C:\Windows"), ("SystemRoot", r"C:\WINDOWS")]),
            r"C:\WINDOWS\temp"
        );
        assert_eq!(win(&[("windir", r"C:\Windows")]), r"C:\Windows\temp");
        assert_eq!(win(&[]), r"undefined\temp");
        assert_eq!(
            unix(&[("TEMP", "/c"), ("TMP", "/b/"), ("TMPDIR", "/a/")]),
            "/a"
        );
        assert_eq!(unix(&[("TEMP", "/c/"), ("TMP", "/b//")]), "/b/");
        assert_eq!(unix(&[("TMPDIR", "/")]), "/");
        assert_eq!(unix(&[("TMP", r"C:\x\")]), r"C:\x\");
        assert_eq!(unix(&[]), "/tmp");
        assert_eq!(unix(&[("HOME", "/home/u/")]), "/home/u/.cache");
        assert_eq!(unix(&[("HOME", "/home/u"), ("XDG_CACHE_HOME", "/c")]), "/c");
        assert_eq!(unix(&[("HOME", "/home/u"), ("TMPDIR", "/t")]), "/t");
        assert_eq!(win(&[("HOME", r"C:\h"), ("TEMP", r"C:\t")]), r"C:\t");
    }

    #[test]
    fn file_name_is_the_sha256_of_the_profile_id() {
        let p = path(Path::new("d"), Some(&json!("profile-1"))).unwrap();
        assert_eq!(
            p.file_name().unwrap().to_str().unwrap(),
            format!("{:x}.json", Sha256::digest(b"profile-1"))
        );
        assert_eq!(
            path(Path::new("d"), Some(&json!(42))).unwrap_err(),
            "The \"data\" argument must be of type string or an instance of Buffer, TypedArray, or DataView. Received type number (42)"
        );
        assert_eq!(received(Some(&Value::Null)), "Received null");
        assert_eq!(received(None), "Received undefined");
    }

    #[test]
    fn a_fresh_checkpoint_is_public_and_minimal() {
        let d = dir();
        let file = write(
            &d,
            "profile-1",
            &checkpoint("profile-1", "2025-12-31T23:00:00.000Z"),
        );
        let c = read_in(&d.0, Some(&json!("profile-1")), NOW)
            .unwrap()
            .unwrap();
        assert_eq!(
            js::stringify(&c, false),
            r#"{"required":true,"provider":"cloudflare","kind":"interstitial","confidence":"high","operation":"safe_open_url","detected_at":"2025-12-31T20:00:00.000Z","last_seen_at":"2025-12-31T23:00:00.000Z"}"#
        );
        assert!(file.exists());
    }

    #[test]
    fn missing_is_none_and_creates_nothing() {
        let d = dir();
        assert_eq!(read_in(&d.0, Some(&json!("profile-1")), NOW), Ok(None));
        assert_eq!(std::fs::read_dir(&d.0).unwrap().count(), 0);
    }

    #[test]
    fn expired_corrupt_foreign_and_wrong_version_are_removed() {
        let d = dir();
        for text in [
            checkpoint("profile-1", "2025-12-30T23:59:59.999Z"),
            "{not json".to_owned(),
            "null".to_owned(),
            checkpoint("profile-2", "2025-12-31T23:00:00.000Z"),
            checkpoint("profile-1", "yesterday"),
            checkpoint("profile-1", "2025-12-31T23:00:00.000Z")
                .replace("\"version\": 1", "\"version\": 2"),
            checkpoint("profile-1", "2025-12-31T23:00:00.000Z")
                .replace("\"required\": true", "\"required\": 0"),
        ] {
            let file = write(&d, "profile-1", &text);
            assert_eq!(
                read_in(&d.0, Some(&json!("profile-1")), NOW),
                Ok(None),
                "{text}"
            );
            assert!(!file.exists(), "{text}");
        }
    }

    #[test]
    fn a_checkpoint_over_the_size_limit_is_removed_unread() {
        let d = dir();
        let text = checkpoint("p", "2025-12-31T23:00:00.000Z");
        let fill = |n: usize| text.clone() + &" ".repeat(n - text.len());
        write(&d, "p", &fill(MAX_BYTES as usize));
        assert!(read_in(&d.0, Some(&json!("p")), NOW).unwrap().is_some());
        let file = write(&d, "p", &fill(MAX_BYTES as usize + 1));
        assert_eq!(read_in(&d.0, Some(&json!("p")), NOW), Ok(None));
        assert!(!file.exists());
    }

    #[cfg(unix)]
    #[test]
    fn the_folder_is_private_to_this_user() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        let d = dir();
        let made = d.0.join("new").join("checkpoints");
        save_in(&made, "p", &json!({}), "browser_navigate", NOW).unwrap();
        assert_eq!(mode(&made), 0o700);
        let open = d.0.join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert_eq!(read_in(&open, Some(&json!("p")), NOW), Ok(None));
        assert_eq!(mode(&open), 0o700);
        let link = d.0.join("link");
        std::os::unix::fs::symlink(&made, &link).unwrap();
        let refused = format!("{} is not a directory owned by this user", link.display());
        assert_eq!(read_in(&link, Some(&json!("p")), NOW), Err(refused.clone()));
        assert_eq!(
            save_in(&link, "p", &json!({}), "browser_navigate", NOW).map(|_| ()),
            Err(refused)
        );
    }

    #[test]
    fn exactly_24_hours_old_is_still_valid_and_detected_at_is_the_fallback() {
        let d = dir();
        write(&d, "p", &checkpoint("p", "2025-12-31T00:00:00Z"));
        assert!(read_in(&d.0, Some(&json!("p")), NOW).unwrap().is_some());
        let text =
            checkpoint("p", "").replace("2025-12-31T20:00:00.000Z", "2025-12-31T21:00:00+01:00");
        write(&d, "p", &text);
        assert!(read_in(&d.0, Some(&json!("p")), NOW).unwrap().is_some());
    }

    #[test]
    fn date_parse_follows_the_iso_format() {
        assert_eq!(date_parse("1970-01-01T00:00:00.000Z"), Some(0.0));
        assert_eq!(date_parse("2026-01-01T00:00:00Z"), Some(NOW));
        assert_eq!(date_parse("2026-01-01"), Some(NOW));
        assert_eq!(date_parse("2026"), Some(NOW));
        assert_eq!(date_parse("2026-01-01T01:00+01:00"), Some(NOW));
        assert_eq!(date_parse("2025-12-31T23:59:59.9999Z"), Some(NOW - 1.0));
        assert_eq!(date_parse("+002026-01-01T00:00:00Z"), Some(NOW));
        assert_eq!(date_parse("1969-12-31T23:59:59.999Z"), Some(-1.0));
        for bad in [
            "",
            "2026-13-01",
            "2026-01-01T",
            "2026-01-01 00:00",
            "-000000-01-01",
            "2026-01-01T25:00Z",
        ] {
            assert_eq!(date_parse(bad), None, "{bad}");
        }
    }
}

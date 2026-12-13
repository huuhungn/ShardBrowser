//! `max_chars` and `filename` of the tools that return page content: a cap on what goes back to
//! the client, or the whole output written to a file in the server's output folder.

use crate::js;
use serde_json::{Map, Value, json};
use std::path::{Component, Path, PathBuf};

/// The tools that take `max_chars` and `filename`.
pub const TOOLS: &[&str] = &[
    "browser_find",
    "browser_evaluate",
    "browser_content",
    "browser_text",
    "browser_links",
    "browser_get_html",
    "browser_get_texts",
    "browser_aria_snapshot",
];

const DEFAULT_MAX_CHARS: usize = 50_000;

/// The `max_chars` of a validated call, the default when it gives none.
pub fn max_chars(args: &Map<String, Value>) -> usize {
    args.get("max_chars")
        .and_then(Value::as_f64)
        .map_or(DEFAULT_MAX_CHARS, |n| n as usize)
}

pub struct Limit {
    max_chars: usize,
    filename: Option<String>,
    /// `browser_links` returns its array as JSON text.
    json_text: bool,
}

impl Limit {
    /// The limit a validated call asks for; `None` for a tool that has none.
    pub fn of(tool: &str, args: &Map<String, Value>) -> Option<Limit> {
        TOOLS.contains(&tool).then(|| Limit {
            max_chars: max_chars(args),
            filename: args
                .get("filename")
                .and_then(Value::as_str)
                .map(str::to_owned),
            json_text: tool == "browser_links",
        })
    }

    /// `result` as the tool returned it when it fits; otherwise the cut text (a list keeps whole
    /// elements and stays valid JSON) with a marker, or the path and size of the file it was
    /// written to.
    pub fn apply(&self, result: Result<Value, String>) -> Result<Value, String> {
        let value = result?;
        let text = match &value {
            Value::String(s) => s.clone(),
            other => js::stringify(other, true),
        };
        if let Some(name) = &self.filename {
            return write(&output_dir(), name, &text);
        }
        let total = text.chars().count();
        if total <= self.max_chars {
            return Ok(value);
        }
        let list = match &value {
            Value::Array(items) => Some(items.clone()),
            Value::String(s) if self.json_text && s.starts_with('[') => {
                serde_json::from_str::<Vec<Value>>(s).ok()
            }
            _ => None,
        };
        if let Some(items) = list {
            return Ok(cut_list(&items, self.max_chars, total));
        }
        Ok(Value::String(cut(
            &text,
            self.max_chars,
            total,
            "Call again with a larger max_chars, or with filename to write the whole output to a file.",
        )))
    }
}

/// The first `max_chars` characters of `text` (`total` long) and a marker with `hint`.
fn cut(text: &str, max_chars: usize, total: usize, hint: &str) -> String {
    let end = text
        .char_indices()
        .nth(max_chars)
        .map_or(text.len(), |(i, _)| i);
    format!(
        "{}\n\n[Output cut: showing the first {max_chars} of {total} characters. {hint}]",
        &text[..end]
    )
}

/// `text` cut at the default `max_chars`, for output that rides along with another tool's result.
pub fn cap(text: &str) -> String {
    let total = text.chars().count();
    if total <= DEFAULT_MAX_CHARS {
        return text.to_owned();
    }
    cut(
        text,
        DEFAULT_MAX_CHARS,
        total,
        "Call browser_aria_snapshot with mode \"ai\" and max_chars or filename for the whole snapshot.",
    )
}

/// The elements of `items` that fit in `max_chars`, then a marker element with the counts.
fn cut_list(items: &[Value], max_chars: usize, total_chars: usize) -> Value {
    let mut used = 2;
    let mut kept = Vec::new();
    for item in items {
        // The element's own text plus its indent, comma and line break.
        let size = js::stringify(item, true).chars().count() + 4;
        if used + size > max_chars {
            break;
        }
        used += size;
        kept.push(item.clone());
    }
    kept.push(json!({
        "output_cut": true,
        "shown": kept.len(),
        "total": items.len(),
        "total_chars": total_chars,
        "note": "Call again with a larger max_chars, or with filename to write the whole list to a file.",
    }));
    Value::Array(kept)
}

/// The one folder `filename` is resolved under, in the OS temp folder: `shardx-mcp/output`, and on
/// unix `shardx-mcp-<uid>/output`, so that another user cannot claim the shared name first.
fn output_dir() -> PathBuf {
    std::env::temp_dir().join(app_dir()).join("output")
}

#[cfg(unix)]
fn app_dir() -> String {
    // SAFETY: geteuid has no preconditions and cannot fail.
    format!("shardx-mcp-{}", unsafe { libc::geteuid() })
}

#[cfg(not(unix))]
fn app_dir() -> String {
    "shardx-mcp".to_owned()
}

/// Writes `text` to `name` under `base`. `name` is a plain relative name or sub-path: nothing
/// that is absolute, drive- or share-qualified, a stream, a device or `..`. Parent folders are
/// created; a symlink on the way (or at the file) is refused. Returns the file's absolute path.
fn write(base: &Path, name: &str, text: &str) -> Result<Value, String> {
    let path = write_bytes(base, name, text.as_bytes())?;
    Ok(json!({
        "path": path.display().to_string(),
        "bytes": text.len(),
        "chars": text.chars().count(),
    }))
}

/// Saves `bytes` (a screenshot, a PDF) under the output folder as `filename` does for text:
/// its absolute path and size.
pub fn save(name: &str, bytes: &[u8]) -> Result<Value, String> {
    let path = write_bytes(&output_dir(), name, bytes)?;
    Ok(json!({ "path": path.display().to_string(), "bytes": bytes.len() }))
}

/// The file `name` under `base`, written whole; its absolute path.
fn write_bytes(base: &Path, name: &str, bytes: &[u8]) -> Result<PathBuf, String> {
    let path = target(base, name)?;
    refuse_links(base, &path)?;
    own_dir(base)?;
    std::fs::create_dir_all(path.parent().unwrap_or(base))
        .map_err(|e| format!("filename: cannot create the folder: {e}"))?;
    open(&path)
        .and_then(|mut f| std::io::Write::write_all(&mut f, bytes))
        .map_err(|e| format!("filename: cannot write {}: {e}", path.display()))?;
    Ok(path)
}

/// Where `name` lands under `base`, or why it may not.
fn target(base: &Path, name: &str) -> Result<PathBuf, String> {
    let refuse = |why: &str| {
        Err(format!(
            "filename {name:?} {why}: give a plain relative name such as page.html or run1/page.html; it is saved under {}",
            base.display()
        ))
    };
    if name.is_empty() {
        return refuse("is empty");
    }
    let mut path = base.to_owned();
    for part in name.split(['/', '\\']) {
        if part.is_empty() || part == "." || part == ".." {
            return refuse("has an empty, `.` or `..` part, or is absolute");
        }
        if part.contains(':') {
            return refuse("has a `:` (drive, stream or share)");
        }
        if part
            .chars()
            .any(|c| c.is_control() || "<>\"|?*".contains(c))
        {
            return refuse("has a character that is not allowed in a file name");
        }
        if part.ends_with(['.', ' ']) {
            return refuse("has a part ending in a dot or space");
        }
        if reserved(part) {
            return refuse("names a reserved device");
        }
        path.push(part);
    }
    // Belt and braces: whatever the platform parses out of the name must be a plain part.
    let plain = path
        .strip_prefix(base)
        .is_ok_and(|rest| rest.components().all(|c| matches!(c, Component::Normal(_))));
    if !plain {
        return refuse("does not stay inside the output folder");
    }
    Ok(path)
}

/// A Windows device name, with or without an extension (`NUL`, `com1.txt`, `CONOUT$`).
fn reserved(part: &str) -> bool {
    let stem = part
        .split('.')
        .next()
        .unwrap_or(part)
        .trim_end()
        .to_ascii_uppercase();
    let numbered = |prefix: &str| {
        stem.strip_prefix(prefix).is_some_and(|n| {
            matches!(
                n,
                "0" | "1"
                    | "2"
                    | "3"
                    | "4"
                    | "5"
                    | "6"
                    | "7"
                    | "8"
                    | "9"
                    | "\u{b9}"
                    | "\u{b2}"
                    | "\u{b3}"
            )
        })
    };
    matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || numbered("COM")
        || numbered("LPT")
}

/// `base` and the `shardx-mcp` folder above it, which this server makes: not the OS temp folder
/// (it may be a link, or shared). A `base` elsewhere (tests) has no such folder above it.
fn ours(base: &Path) -> impl Iterator<Item = &Path> {
    base.parent()
        .filter(|p| {
            p.file_name()
                .is_some_and(|n| n.to_string_lossy().starts_with("shardx-mcp"))
        })
        .into_iter()
        .chain([base])
}

/// Refuses a symlink in `ours` or at any step from `base` down to `path`.
fn refuse_links(base: &Path, path: &Path) -> Result<(), String> {
    for dir in ours(base) {
        if std::fs::symlink_metadata(dir).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!(
                "filename: {} is a symlink; refusing to follow it",
                dir.display()
            ));
        }
    }
    let mut at = base.to_owned();
    for part in path
        .strip_prefix(base)
        .map_err(|e| e.to_string())?
        .components()
    {
        at.push(part);
        if std::fs::symlink_metadata(&at).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!(
                "filename: {} is a symlink; refusing to follow it",
                at.display()
            ));
        }
    }
    Ok(())
}

/// The output folders, made private to this user (0700) and refused when another user owns one:
/// anyone could have planted it in the shared temp folder. A folder an older version made with
/// the default mode is tightened too.
#[cfg(unix)]
fn own_dir(base: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(base)
        .map_err(|e| format!("filename: cannot create the folder {}: {e}", base.display()))?;
    for dir in ours(base) {
        let cannot =
            |e: std::io::Error| format!("filename: cannot use the folder {}: {e}", dir.display());
        let meta = std::fs::symlink_metadata(dir).map_err(cannot)?;
        // SAFETY: geteuid has no preconditions and cannot fail.
        if meta.uid() != unsafe { libc::geteuid() } {
            return Err(format!(
                "filename: {} is owned by another user; refusing to write there",
                dir.display()
            ));
        }
        if meta.permissions().mode() & 0o077 != 0 {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                .map_err(cannot)?;
        }
    }
    Ok(())
}

#[cfg(not(unix))]
fn own_dir(_: &Path) -> Result<(), String> {
    Ok(())
}

#[cfg(unix)]
fn open(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

#[cfg(not(unix))]
fn open(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit(max_chars: usize) -> Limit {
        Limit {
            max_chars,
            filename: None,
            json_text: false,
        }
    }

    fn scratch() -> PathBuf {
        std::env::temp_dir().join(format!("shardx-limit-{}", uuid::Uuid::new_v4()))
    }

    #[test]
    fn only_the_content_tools_have_a_limit() {
        let args = Map::new();
        assert!(Limit::of("browser_content", &args).is_some());
        assert!(Limit::of("browser_aria_snapshot", &args).is_some());
        assert!(Limit::of("browser_evaluate", &args).is_some());
        assert!(Limit::of("browser_screenshot", &args).is_none());
        assert_eq!(
            Limit::of("browser_text", &args).unwrap().max_chars,
            DEFAULT_MAX_CHARS
        );
    }

    #[test]
    fn a_small_result_is_returned_as_it_was() {
        let list = json!(["a", "b"]);
        assert_eq!(limit(100).apply(Ok(list.clone())).unwrap(), list);
        let text = json!("héllo");
        assert_eq!(limit(5).apply(Ok(text.clone())).unwrap(), text);
    }

    #[test]
    fn a_long_text_is_cut_on_a_character_with_the_total() {
        let out = limit(3).apply(Ok(json!("héllo wörld"))).unwrap();
        let out = out.as_str().unwrap();
        assert!(out.starts_with("hél\n\n[Output cut: showing the first 3 of 11 characters."));
        assert!(out.contains("max_chars") && out.contains("filename"));
        assert!(limit(3).apply(Err("boom".into())).is_err());
    }

    #[test]
    fn a_long_list_keeps_whole_elements_and_stays_valid_json() {
        let items: Vec<Value> = (0..50)
            .map(|i| json!({ "text": format!("link {i}"), "href": "https://a.test/" }))
            .collect();
        let out = limit(300).apply(Ok(Value::Array(items.clone()))).unwrap();
        let out = out.as_array().unwrap();
        let (marker, kept) = out.split_last().unwrap();
        assert!(!kept.is_empty() && kept.len() < 50);
        assert_eq!(kept, &items[..kept.len()]);
        assert_eq!(marker["output_cut"], true);
        assert_eq!(marker["shown"], kept.len());
        assert_eq!(marker["total"], 50);
        assert!(marker["note"].as_str().unwrap().contains("filename"));
        // browser_links hands its list over as JSON text: the cut is JSON text again.
        let text = js::stringify(&Value::Array(items), true);
        let links = Limit {
            max_chars: 300,
            filename: None,
            json_text: true,
        };
        let cut = links.apply(Ok(Value::String(text))).unwrap();
        assert_eq!(cut.as_array().unwrap().last().unwrap()["output_cut"], true);
        // One element bigger than the cap leaves only the marker.
        let one = limit(10).apply(Ok(json!(["x".repeat(100)]))).unwrap();
        assert_eq!(one.as_array().unwrap().len(), 1);
    }

    #[test]
    fn a_filename_gets_the_whole_output_under_the_base() {
        let base = scratch();
        let out = write(&base, "deep/sub\\page.html", "héllo wörld").unwrap();
        let file = base.join("deep").join("sub").join("page.html");
        assert_eq!(out["chars"], 11);
        assert_eq!(out["bytes"], 13);
        assert_eq!(out["path"], file.display().to_string());
        assert!(Path::new(out["path"].as_str().unwrap()).is_absolute());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "héllo wörld");
        // The named file is replaced, nothing else.
        write(&base, "deep/sub/page.html", "new").unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "new");
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn binary_output_is_saved_whole_under_the_base() {
        let base = scratch();
        let path = write_bytes(&base, "shots/a.png", &[0, 159, 255, 10]).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), [0, 159, 255, 10]);
        assert!(write_bytes(&base, "../a.png", &[1]).is_err());
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn a_filename_that_leaves_the_output_folder_is_refused() {
        let base = scratch();
        for name in [
            "",
            "/etc/passwd",
            "\\windows\\x",
            "C:\\x.txt",
            "C:x.txt",
            "D:/x",
            "\\\\server\\share\\x",
            "\\\\.\\COM1",
            "//host/share/x",
            "../x.txt",
            "a/../../x.txt",
            "a/./b",
            "a//b",
            "dir/",
            "page.html:stream",
            "a/b:c/d",
            "CON",
            "nul.txt",
            "Com1",
            "lpt9.log",
            "a/AUX/b",
            "CONOUT$",
            "COM\u{b9}",
            "x.",
            "x ",
            "a\0b",
            "a\nb",
            "a|b",
            "a*b",
        ] {
            assert!(target(&base, name).is_err(), "{name:?}");
        }
        for name in [
            "page.html",
            "run1/page.html",
            "com10.txt",
            "console.log",
            "a b/c.d",
        ] {
            let path = target(&base, name).unwrap();
            assert!(path.starts_with(&base), "{name}");
        }
        assert!(!base.exists(), "a refusal creates nothing");
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_on_the_way_or_at_the_file_is_not_followed() {
        let base = scratch();
        let outside = scratch();
        std::fs::create_dir_all(&base).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, base.join("dir")).unwrap();
        std::fs::write(outside.join("secret.txt"), "keep").unwrap();
        std::os::unix::fs::symlink(outside.join("secret.txt"), base.join("file.txt")).unwrap();
        let through_dir = write(&base, "dir/new.txt", "x").unwrap_err();
        assert!(through_dir.contains("symlink"), "{through_dir}");
        let at_file = write(&base, "file.txt", "x").unwrap_err();
        assert!(at_file.contains("symlink"), "{at_file}");
        assert!(!outside.join("new.txt").exists());
        assert_eq!(
            std::fs::read_to_string(outside.join("secret.txt")).unwrap(),
            "keep"
        );
        std::fs::remove_dir_all(&base).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_as_the_output_folder_is_not_followed() {
        use std::os::unix::fs::PermissionsExt;
        let outside = scratch();
        std::fs::create_dir_all(&outside).unwrap();
        let base = scratch();
        std::os::unix::fs::symlink(&outside, &base).unwrap();
        let err = write(&base, "new.txt", "x").unwrap_err();
        assert!(err.contains("symlink"), "{err}");
        assert!(!outside.join("new.txt").exists());
        std::fs::remove_file(&base).unwrap();
        // A new output folder is private to this user.
        write(&base, "new.txt", "x").unwrap();
        let mode = std::fs::metadata(&base).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o700);
        std::fs::remove_dir_all(&base).unwrap();
        std::fs::remove_dir_all(&outside).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn an_output_folder_of_an_older_version_is_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let top = scratch();
        let base = top.join("shardx-mcp-old").join("output");
        std::fs::create_dir_all(&base).unwrap();
        for dir in [&base, base.parent().unwrap()] {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        write(&base, "new.txt", "x").unwrap();
        for dir in [&base, base.parent().unwrap()] {
            let mode = std::fs::metadata(dir).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o700, "{}", dir.display());
        }
        std::fs::remove_dir_all(&top).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn the_output_folder_name_holds_the_user_id() {
        let name = output_dir();
        let parent = name
            .parent()
            .unwrap()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .into_owned();
        assert!(
            parent.starts_with("shardx-mcp-") && parent[11..].parse::<u32>().is_ok(),
            "{parent}"
        );
    }

    #[test]
    fn a_pdf_limit_is_the_default_unless_max_chars_is_given() {
        let mut args = Map::new();
        assert_eq!(max_chars(&args), DEFAULT_MAX_CHARS);
        args.insert("max_chars".into(), json!(10));
        assert_eq!(max_chars(&args), 10);
    }
}

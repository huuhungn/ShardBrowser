//! `max_chars` and `filename` of the tools that return page content: a cap on what goes back to
//! the client, or the whole output written to a file the caller names.

use crate::js;
use serde_json::{Map, Value, json};
use std::path::{Component, Path, PathBuf};

/// The tools that take `max_chars` and `filename`.
const TOOLS: &[&str] = &[
    "browser_content",
    "browser_text",
    "browser_links",
    "browser_get_html",
    "browser_get_texts",
    "browser_aria_snapshot",
];

const DEFAULT_MAX_CHARS: usize = 50_000;

pub struct Limit {
    max_chars: usize,
    filename: Option<String>,
}

impl Limit {
    /// The limit a validated call asks for; `None` for a tool that has none.
    pub fn of(tool: &str, args: &Map<String, Value>) -> Option<Limit> {
        TOOLS.contains(&tool).then(|| Limit {
            max_chars: args
                .get("max_chars")
                .and_then(Value::as_f64)
                .map_or(DEFAULT_MAX_CHARS, |n| n as usize),
            filename: args
                .get("filename")
                .and_then(Value::as_str)
                .map(str::to_owned),
        })
    }

    /// `result` as the tool returned it when it fits; otherwise the cut text with a marker, or
    /// the path and size of the file it was written to.
    pub fn apply(&self, result: Result<Value, String>) -> Result<Value, String> {
        let value = result?;
        let text = match &value {
            Value::String(s) => s.clone(),
            other => js::stringify(other, true),
        };
        if let Some(name) = &self.filename {
            return write(name, &text);
        }
        let total = text.chars().count();
        if total <= self.max_chars {
            return Ok(value);
        }
        let end = text
            .char_indices()
            .nth(self.max_chars)
            .map_or(text.len(), |(i, _)| i);
        Ok(Value::String(format!(
            "{}\n\n[Output cut: showing the first {} of {total} characters. Call again with a larger max_chars, or with filename to write the whole output to a file.]",
            &text[..end],
            self.max_chars
        )))
    }
}

/// Writes `text` to the file the caller named: absolute, or relative to the working directory
/// and never through `..`. Parent folders are created; nothing but that file is written.
fn write(name: &str, text: &str) -> Result<Value, String> {
    let path = target(name)?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("filename: cannot create {}: {e}", parent.display()))?;
    }
    std::fs::write(&path, text)
        .map_err(|e| format!("filename: cannot write {}: {e}", path.display()))?;
    Ok(json!({
        "path": path.display().to_string(),
        "bytes": text.len(),
        "chars": text.chars().count(),
    }))
}

fn target(name: &str) -> Result<PathBuf, String> {
    let path = Path::new(name);
    if name.trim().is_empty() {
        return Err("filename must not be empty".to_owned());
    }
    if path.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("filename must not contain '..'".to_owned());
    }
    if path.is_absolute() {
        return Ok(path.to_owned());
    }
    std::env::current_dir()
        .map(|dir| dir.join(path))
        .map_err(|e| format!("filename: no working directory: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limit(max_chars: usize, filename: Option<&str>) -> Limit {
        Limit {
            max_chars,
            filename: filename.map(str::to_owned),
        }
    }

    #[test]
    fn only_the_content_tools_have_a_limit() {
        let args = Map::new();
        assert!(Limit::of("browser_content", &args).is_some());
        assert!(Limit::of("browser_aria_snapshot", &args).is_some());
        assert!(Limit::of("browser_evaluate", &args).is_none());
        assert_eq!(
            Limit::of("browser_text", &args).unwrap().max_chars,
            DEFAULT_MAX_CHARS
        );
    }

    #[test]
    fn a_small_result_is_returned_as_it_was() {
        let list = json!(["a", "b"]);
        assert_eq!(limit(100, None).apply(Ok(list.clone())).unwrap(), list);
        let text = json!("héllo");
        assert_eq!(limit(5, None).apply(Ok(text.clone())).unwrap(), text);
    }

    #[test]
    fn a_long_result_is_cut_on_a_character_with_the_total() {
        let out = limit(3, None).apply(Ok(json!("héllo wörld"))).unwrap();
        let out = out.as_str().unwrap();
        assert!(out.starts_with("hél\n\n[Output cut: showing the first 3 of 11 characters."));
        assert!(out.contains("max_chars") && out.contains("filename"));
        assert!(limit(3, None).apply(Err("boom".into())).is_err());
    }

    #[test]
    fn a_filename_gets_the_whole_output_and_reports_the_size() {
        let dir = std::env::temp_dir().join(format!("shardx-limit-{}", uuid::Uuid::new_v4()));
        let file = dir.join("deep").join("page.html");
        let out = limit(3, file.to_str())
            .apply(Ok(json!("héllo wörld")))
            .unwrap();
        assert_eq!(out["chars"], 11);
        assert_eq!(out["bytes"], 13);
        assert_eq!(out["path"], file.display().to_string());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "héllo wörld");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_filename_that_escapes_or_is_empty_is_refused() {
        for name in ["../x.txt", "a/../../x.txt", "", "  "] {
            assert!(
                limit(1, Some(name)).apply(Ok(json!("x"))).is_err(),
                "{name}"
            );
        }
        let rel = target("out/page.html").unwrap();
        assert_eq!(rel, std::env::current_dir().unwrap().join("out/page.html"));
    }
}

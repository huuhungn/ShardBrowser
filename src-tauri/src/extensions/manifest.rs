//! manifest.json as Chrome reads it, the `key` that gives an extension its id,
//! and what the extension may do.
//!
//! The reading and the key edit are ported from ProxyShard/ShardBrowser v2.1.9
//! `space/local/extensions/manifest_edit.rs` (MIT).

use crate::errcode::code;
use anyhow::{anyhow, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Serialize;
use serde_json::Value;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

/// A JSON file of an extension as Chrome reads it: a BOM and comments allowed.
pub fn read_json(path: &Path) -> Result<Value> {
    let text = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    parse(&text).map_err(|_| anyhow!(code("extensions.badManifest")))
}

pub fn parse(text: &str) -> Result<Value> {
    Ok(serde_json::from_str(&strip_comments(
        text.trim_start_matches('\u{feff}'),
    ))?)
}

/// `//` and `/* */` comments outside strings blanked byte for byte, so offsets hold.
fn strip_comments(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = b.to_vec();
    let (mut i, mut in_str) = (0, false);
    while i < b.len() {
        if in_str {
            match b[i] {
                b'\\' => i += 1,
                b'"' => in_str = false,
                _ => {}
            }
            i += 1;
            continue;
        }
        let end = match (b[i], b.get(i + 1)) {
            (b'/', Some(b'/')) => b[i..]
                .iter()
                .position(|&c| c == b'\n')
                .map_or(b.len(), |n| i + n),
            (b'/', Some(b'*')) => b[i + 2..]
                .windows(2)
                .position(|w| w == b"*/")
                .map_or(b.len(), |n| i + n + 4),
            (c, _) => {
                in_str = c == b'"';
                i += 1;
                continue;
            }
        };
        out[i..end].fill(b' ');
        i = end;
    }
    // Comments start and end on ASCII, so whole characters were blanked.
    String::from_utf8(out).unwrap_or_default()
}

/// Give the extension the id its Web Store page has: Chrome derives an unpacked
/// extension's id from `key`, and from the folder's path without one.
pub fn set_key(root: &Path, der: &[u8]) -> Result<()> {
    let path = root.join("manifest.json");
    let key = STANDARD.encode(der);
    let mut text = fs::read_to_string(&path)?;
    let mut manifest = parse(&text)?;
    let fields = manifest
        .as_object_mut()
        .ok_or_else(|| anyhow!(code("extensions.badManifest")))?;
    match fields.get("key").and_then(Value::as_str) {
        Some(k) if k == key => return Ok(()),
        None if !fields.contains_key("key") && !fields.is_empty() => {
            // Written as text, so the rest stays as shipped.
            let at = strip_comments(&text).find('{').context("no object")? + 1;
            text.insert_str(at, &format!("\n  \"key\": \"{key}\","));
        }
        _ => {
            fields.insert("key".into(), Value::String(key));
            text = serde_json::to_string_pretty(&manifest)?;
        }
    }
    Ok(fs::write(&path, text)?)
}

const ALL_FILES: &str = "file:///*";

fn is_file(pattern: &str) -> bool {
    pattern.starts_with("file:")
}

/// What an extension may do without asking again once it is loaded.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Access {
    /// Reads and changes every site.
    pub all_sites: bool,
    /// The site patterns it names; with every site, only those for local files.
    pub sites: Vec<String>,
    /// API permissions (`tabs`, `cookies`, `debugger`...).
    pub permissions: Vec<String>,
}

impl Access {
    pub fn of(manifest: &Value) -> Access {
        let strings = |v: Option<&Value>| -> Vec<String> {
            v.and_then(Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(|x| x.as_str().map(str::to_string))
                .collect()
        };
        // MV2 keeps sites among the permissions.
        let (mut sites, mut permissions): (BTreeSet<String>, BTreeSet<String>) =
            strings(manifest.get("permissions"))
                .into_iter()
                .partition(|p| p == "<all_urls>" || p.contains("://"));
        sites.extend(strings(manifest.get("host_permissions")));
        for script in manifest
            .get("content_scripts")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            sites.extend(strings(script.get("matches")));
        }
        // Not a permission by name, but it reads whatever page the developer tools
        // are open on.
        if manifest.get("devtools_page").is_some() {
            permissions.insert("devtools_page".to_string());
        }
        let all_sites = sites.iter().any(|s| {
            s == "<all_urls>"
                || s.split_once("://")
                    .is_some_and(|(_, rest)| rest.split('/').next() == Some("*"))
        });
        // An extension loaded from a folder also gets the files its patterns name.
        if sites.contains("<all_urls>") {
            sites.insert(ALL_FILES.to_string());
        }
        if all_sites {
            sites.retain(|s| is_file(s));
        }
        Access {
            all_sites,
            sites: sites.into_iter().collect(),
            permissions: permissions.into_iter().collect(),
        }
    }

    /// What `self` may do that `old` could not. Chrome grants it without a word
    /// to an extension loaded from the command line, so the person must see it.
    pub fn beyond(&self, old: &Access) -> Access {
        let new = |now: &[String], was: &[String]| -> Vec<String> {
            now.iter().filter(|x| !was.contains(x)).cloned().collect()
        };
        Access {
            all_sites: self.all_sites && !old.all_sites,
            sites: new(&self.sites, &old.sites)
                .into_iter()
                .filter(|s| !old.all_sites || is_file(s))
                .collect(),
            permissions: new(&self.permissions, &old.permissions),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn a_manifest_with_a_bom_and_comments_is_read() {
        let m = parse("\u{feff}{ // name\n \"name\": \"a // b\", /* x */ \"v\": \"\\\"/*\" }");
        assert_eq!(m.unwrap(), json!({"name": "a // b", "v": "\"/*"}));
    }

    #[test]
    fn the_key_goes_in_once_and_replaces_another() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("manifest.json");
        let key = || read_json(&path).unwrap()["key"].clone();
        fs::write(&path, "\u{feff}// shipped\n{\"name\": \"A\"}").unwrap();
        set_key(dir.path(), b"one").unwrap();
        let once = fs::read_to_string(&path).unwrap();
        assert!(once.contains("// shipped"));
        assert_eq!(key(), json!(STANDARD.encode("one")));
        set_key(dir.path(), b"one").unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), once);
        set_key(dir.path(), b"two").unwrap();
        assert_eq!(key(), json!(STANDARD.encode("two")));
        assert_eq!(read_json(&path).unwrap()["name"], "A");
    }

    #[test]
    fn access_counts_hosts_wherever_the_manifest_puts_them() {
        let old = Access::of(&json!({
            "permissions": ["storage", "https://etsy.com/*"],
            "content_scripts": [{"matches": ["https://*.etsy.com/*"]}],
        }));
        assert_eq!(old.permissions, ["storage"]);
        assert_eq!(old.sites, ["https://*.etsy.com/*", "https://etsy.com/*"]);
        assert!(!old.all_sites);
        for all in ["<all_urls>", "*://*/*", "https://*/*"] {
            let new = Access::of(&json!({
                "permissions": ["storage", "cookies"], "host_permissions": [all],
            }));
            assert!(new.all_sites, "{all}");
            let more = new.beyond(&old);
            assert!(more.all_sites);
            let files = all == "<all_urls>";
            assert_eq!(more.sites, [ALL_FILES][..usize::from(files)]);
            assert_eq!(more.permissions, ["cookies"]);
            assert_eq!(new.beyond(&new), Access::default());
            // Local files are not among "every site".
            let web = Access::of(&json!({"host_permissions": ["*://*/*"]}));
            assert_eq!(new.beyond(&web).sites.len(), usize::from(files));
            // Fewer sites is no growth.
            assert_eq!(old.beyond(&new), Access::default());
        }
    }

    #[test]
    fn a_developer_tools_panel_and_every_site_are_asked_for_apart() {
        let panel = Access::of(&json!({"devtools_page": "panel.html"}));
        let none = Access::of(&json!({}));
        assert_eq!(panel.beyond(&none).permissions, ["devtools_page"]);
        let all = Access::of(&json!({
            "devtools_page": "panel.html", "host_permissions": ["*://*/*"],
        }));
        assert!(all.beyond(&panel).all_sites);
    }
}

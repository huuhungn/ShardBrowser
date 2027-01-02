//! Newer versions of the extensions that came from the Chrome Web Store.

use super::manifest::{read_json, Access};
use super::*;
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex, MutexGuard};

const UPDATE_URL: &str = "https://clients2.google.com/service/update2/crx";
/// Ids per request: the store refuses an address much over 2000 characters.
const PER_REQUEST: usize = 20;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Update {
    /// Library id, not the store's.
    pub id: String,
    pub version: String,
}

/// What an update did, or what it would let the extension do first.
#[derive(Debug, Serialize)]
pub struct Updated {
    /// None when it waits for a yes to `asks_for`.
    pub entry: Option<ExtensionEntry>,
    pub version: String,
    pub asks_for: Access,
}

/// `1.10` is newer than `1.9`, and `1.0` is no newer than `1`.
fn newer(a: &str, b: &str) -> bool {
    let parts = |s: &str| -> Option<Vec<u32>> {
        let mut v = s
            .split('.')
            .map(|p| p.parse().ok())
            .collect::<Option<Vec<u32>>>()?;
        v.resize(v.len().max(4), 0);
        Some(v)
    };
    matches!((parts(a), parts(b)), (Some(a), Some(b)) if a > b)
}

/// The store id and version of every update a gupdate answer offers.
fn offered(xml: &str) -> Vec<(&str, &str)> {
    fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
        let at = tag.find(&format!(" {name}=\""))? + name.len() + 3;
        tag[at..].split('"').next()
    }
    xml.split("<app")
        .skip(1)
        .filter_map(|app| {
            let check = app.split("</app>").next()?.split("<updatecheck").nth(1)?;
            Some((attr(app, "appid")?, attr(check, "version")?))
        })
        .collect()
}

/// Ask the store about everything that came from it.
pub async fn check() -> Result<Vec<Update>> {
    let ours: Vec<ExtensionEntry> = list()?
        .into_iter()
        .filter(|e| !e.store_id.is_empty())
        .collect();
    if ours.is_empty() {
        return Ok(Vec::new());
    }
    let client = store_client()?
        .timeout(std::time::Duration::from_secs(25))
        .build()?;
    let mut out = Vec::new();
    for some in ours.chunks(PER_REQUEST) {
        let mut url = url::Url::parse(UPDATE_URL)?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("response", "updatecheck")
                .append_pair("acceptformat", "crx3")
                .append_pair("prodversion", crate::runtime::CHROMIUM_VERSION);
            for e in some {
                query.append_pair("x", &format!("id={}&v={}&uc", e.store_id, e.version));
            }
        }
        let answer = download(&client, url.as_str(), 1 << 20).await?;
        let answer = String::from_utf8_lossy(&answer);
        for (store_id, version) in offered(&answer) {
            out.extend(
                some.iter()
                    .filter(|e| e.store_id == store_id && newer(version, &e.version))
                    .map(|e| Update {
                        id: e.id.clone(),
                        version: version.to_string(),
                    }),
            );
        }
    }
    Ok(out)
}

/// Put the store's current version in place of the one in the library. Access
/// the old one did not have is returned first, unless `accepted` names this very
/// version: the store may have a newer one by the time the person says yes.
pub async fn update(id: &str, accepted: Option<&str>) -> Result<Updated> {
    let entry = read_entry(id)?;
    if entry.store_id.is_empty() {
        anyhow::bail!("{}", errcode::code("extensions.notFromStore"));
    }
    refuse_in_use(id)?;
    let bytes = download_package(&resolve_download_url(&entry.store_id)?).await?;
    let signed = from_store(&bytes, &entry.store_id, crx::WEB_STORE)?;
    put(&entry, &bytes, &signed, accepted)
}

/// Library ids each profile's browser was last started with, by profile.
pub(super) fn loaded() -> MutexGuard<'static, HashMap<String, Vec<String>>> {
    static LOADED: LazyLock<Mutex<HashMap<String, Vec<String>>>> = LazyLock::new(Default::default);
    LOADED.lock().unwrap_or_else(|e| e.into_inner())
}

/// A running browser reads the extension's files as it needs them. One that this
/// launcher run did not start may have loaded anything.
fn refuse_in_use(id: &str) -> Result<()> {
    let root = store::user_data_root()?;
    let running: HashSet<String> = crate::process::Tracker::shared()
        .running()
        .into_iter()
        .map(|r| r.profile_id)
        .collect();
    let loaded = loaded();
    let ours = running
        .iter()
        .filter(|p| loaded.get(*p).is_none_or(|ids| ids.iter().any(|x| x == id)))
        .count();
    let strangers = crate::profile::list_all()?
        .iter()
        .filter(|p| !running.contains(&p.id) && crate::process::lock_is_live(&root.join(&p.id)))
        .count();
    let n = ours + strangers;
    if n > 0 {
        anyhow::bail!(
            "{}",
            errcode::code_with("extensions.inUse", &[("n", &n.to_string())])
        );
    }
    Ok(())
}

fn put(
    entry: &ExtensionEntry,
    bytes: &[u8],
    signed: &crx::Signed,
    accepted: Option<&str>,
) -> Result<Updated> {
    refuse_while_moving()?;
    let dir = dir_for(&entry.id)?;
    let new = dir.with_extension("new");
    let _ = fs::remove_dir_all(&new);
    let done = (|| {
        unpack(bytes, &new, Some(signed))?;
        let was = read_json(&manifest_root(&dir).join("manifest.json"))?;
        let now = read_json(&manifest_root(&new).join("manifest.json"))?;
        let version = now["version"].as_str().unwrap_or_default().to_string();
        if !newer(&version, &entry.version) {
            anyhow::bail!("{}", errcode::code("extensions.noUpdate"));
        }
        let asks_for = Access::of(&now).beyond(&Access::of(&was));
        if asks_for != Access::default() && accepted != Some(version.as_str()) {
            return Ok(Updated {
                entry: None,
                version,
                asks_for,
            });
        }
        // Again, now that no browser can start: one may have during the download.
        let _claim = crate::profile::begin_extension_update()?;
        refuse_in_use(&entry.id)?;
        swap(&dir, &new)?;
        Ok(Updated {
            entry: Some(read_entry(&entry.id)?),
            version,
            asks_for,
        })
    })();
    let _ = fs::remove_dir_all(&new);
    done
}

/// Held while a folder changes places, so nobody reads the library in between.
pub(super) fn library_lock() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

fn swap(dir: &Path, new: &Path) -> Result<()> {
    let _lock = library_lock();
    for own in [ADDED, SIDECAR] {
        if dir.join(own).exists() {
            fs::copy(dir.join(own), new.join(own))?;
        }
    }
    let old = dir.with_extension("old");
    if old.exists() {
        fs::remove_dir_all(&old)?;
    }
    fs::rename(dir, &old)?;
    if let Err(e) = fs::rename(new, dir) {
        fs::rename(&old, dir)?;
        return Err(e.into());
    }
    let _ = fs::remove_dir_all(&old);
    Ok(())
}

/// Bring back an extension whose update was cut short between its two renames.
pub(super) fn settle(lib: &Path) {
    let _lock = library_lock();
    for entry in fs::read_dir(lib).into_iter().flatten().flatten() {
        let old = entry.path();
        if old.extension().is_some_and(|x| x == "old") && !old.with_extension("").exists() {
            let _ = fs::rename(&old, old.with_extension(""));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{library, packed};
    use super::*;
    use crate::extensions::crx::testkit::{crx, Key};

    #[test]
    fn versions_compare_by_number() {
        for (a, b, want) in [
            ("1.10", "1.9", true),
            ("9.1.19.4", "9.1.19.3", true),
            ("1.0", "1", false),
            ("1.9", "1.10", false),
            ("", "1.0", false),
            ("1.0.1", "1.0", true),
        ] {
            assert_eq!(newer(a, b), want, "{a} over {b}");
        }
    }

    #[test]
    fn only_offered_versions_are_read_from_the_answer() {
        let xml = r#"<?xml version="1.0"?><gupdate server="prod"><daystart elapsed_days="1"/><app appid="aaa" status="ok"><updatecheck codebase="https://x/a.crx" fp="1.0a" status="ok" version="9.1.19.4"/></app><app appid="bbb" status="ok"><updatecheck status="noupdate"/></app><app appid="ccc" status="error-unknownApplication"/></gupdate>"#;
        assert_eq!(offered(xml), [("aaa", "9.1.19.4")]);
    }

    #[test]
    fn an_update_asks_before_more_access_and_keeps_what_the_library_knows() {
        let (_dir, _config, _lifecycle) = library();
        let (dev, store) = (Key::new(), Key::new());
        let package = |version: &str, permissions: &[&str]| {
            crx(&dev, &[&dev, &store], &packed(version, permissions))
        };
        let add = |bytes: Vec<u8>| {
            let signed = from_store(&bytes, &dev.id(), store.hash()).unwrap();
            install(|dst| unpack(&bytes, dst, Some(&signed)).map(|()| Some(signed))).unwrap()
        };
        let one = add(package("1.0", &["storage"]));
        set_everywhere(&one.id, true).unwrap();
        set_folder(&one.id, "Etsy", true).unwrap();

        let two = package("2.0", &["storage", "cookies"]);
        let signed = from_store(&two, &dev.id(), store.hash()).unwrap();
        let asked = put(&one, &two, &signed, None).unwrap();
        assert!(asked.entry.is_none());
        assert_eq!(asked.asks_for.permissions, ["cookies"]);
        assert_eq!(read_entry(&one.id).unwrap().version, "1.0");

        // A yes to another version is no yes to this one.
        let asked = put(&one, &two, &signed, Some("1.9")).unwrap();
        assert!(asked.entry.is_none());

        let now = put(&one, &two, &signed, Some("2.0"))
            .unwrap()
            .entry
            .unwrap();
        assert_eq!(
            (now.id.as_str(), now.version.as_str()),
            (one.id.as_str(), "2.0")
        );
        assert!(now.everywhere);
        assert_eq!(now.folders, ["Etsy"]);
        assert_eq!(now.store_id, dev.id());
        assert_eq!(now.added_at, one.added_at);
        // The same package again is no update.
        assert!(put(&now, &two, &signed, Some("2.0")).is_err());
        assert_eq!(list().unwrap().len(), 1);
        // Another extension's package is not taken for this one.
        assert!(from_store(&two, &"a".repeat(32), store.hash()).is_err());
    }

    #[test]
    fn an_update_cut_short_leaves_the_old_version_in_the_library() {
        let (_dir, _config, _lifecycle) = library();
        let bytes = packed("1.0", &[]);
        let one = install(|dst| unpack(&bytes, dst, None).map(|()| None)).unwrap();
        let dir = dir_for(&one.id).unwrap();
        fs::rename(&dir, dir.with_extension("old")).unwrap();
        assert_eq!(list().unwrap()[0].id, one.id);
        assert!(dir.join("manifest.json").exists());
    }

    #[test]
    fn a_removed_extension_does_not_come_back_from_a_leftover_of_its_update() {
        let (_dir, _config, _lifecycle) = library();
        let bytes = packed("1.0", &[]);
        let one = install(|dst| unpack(&bytes, dst, None).map(|()| None)).unwrap();
        fs::create_dir(dir_for(&one.id).unwrap().with_extension("old")).unwrap();
        delete(&one.id).unwrap();
        assert!(library_ids().unwrap().is_empty());
    }

    #[test]
    fn what_a_browser_loaded_counts_after_the_switch_is_turned_off() {
        let (_dir, _config, _lifecycle) = library();
        let bytes = packed("1.0", &[]);
        let one = install(|dst| unpack(&bytes, dst, None).map(|()| None)).unwrap();
        set_everywhere(&one.id, true).unwrap();
        let profile = "extension-in-use";
        assert_eq!(launch_paths(profile, "", &[]).len(), 1);
        set_everywhere(&one.id, false).unwrap();
        let tracker = crate::process::Tracker::shared();
        tracker.set_running_for_test(profile, true);
        let (busy, other) = (refuse_in_use(&one.id), refuse_in_use("another"));
        tracker.set_running_for_test(profile, false);
        assert!(busy.unwrap_err().to_string().contains("extensions.inUse"));
        assert!(other.is_ok());
    }
}

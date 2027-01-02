//! Extension library. Name, description and icon are read out of the extension
//! itself, so the grid matches what the browser will load.

mod crx;
mod manifest;
pub mod market;
pub mod updates;

use crate::errcode;
use crate::store;
use anyhow::{Context, Result};
use base64::Engine;
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
pub struct ExtensionEntry {
    pub id: String,
    pub name: String,
    pub version: String,
    pub description: String,
    /// Largest icon the manifest declares, as a `data:` URL. Empty when the
    /// extension ships none.
    pub icon: String,
    /// Unpacked directory handed to `--load-extension`.
    pub path: String,
    pub size_bytes: u64,
    /// "@<unix_secs>", same marker profiles use.
    pub added_at: String,
    /// Asks for the `proxy` permission, so it can change the profile's exit.
    pub controls_proxy: bool,
    /// The Chrome Web Store's id for it; empty when it did not come from there.
    pub store_id: String,
    /// Loaded in every profile, whatever the profile itself picked.
    pub everywhere: bool,
    /// Folders whose profiles all load it, the ones added later too.
    pub folders: Vec<String>,
    pub access: manifest::Access,
}

/// When it was added, and what the library knows of it that the extension
/// itself does not say. Both lie in the extension's folder.
const ADDED: &str = ".added";
const SIDECAR: &str = ".library.json";

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Sidecar {
    store_id: String,
    everywhere: bool,
    folders: Vec<String>,
}

fn sidecar(dir: &Path) -> Sidecar {
    fs::read_to_string(dir.join(SIDECAR))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Load it in every profile, or only where it is picked.
pub fn set_everywhere(id: &str, on: bool) -> Result<()> {
    edit_sidecar(id, |side| side.everywhere = on)
}

/// Load it in every profile of a folder, or no longer. The profiles keep what
/// they picked themselves.
pub fn set_folder(id: &str, folder: &str, on: bool) -> Result<()> {
    edit_sidecar(id, |side| {
        side.folders.retain(|f| f != folder);
        if on && !folder.trim().is_empty() {
            side.folders.push(folder.to_string());
            side.folders.sort();
        }
    })
}

/// Give folder `new` the set of `old` too, before the profiles move there.
pub fn share_folder(old: &str, new: &str) -> Result<()> {
    for id in folder_set(old)? {
        set_folder(&id, new, true)?;
    }
    Ok(())
}

/// The set of a folder goes with the folder.
pub fn forget_folder(folder: &str) -> Result<()> {
    for id in folder_set(folder)? {
        set_folder(&id, folder, false)?;
    }
    Ok(())
}

fn folder_set(folder: &str) -> Result<Vec<String>> {
    let mut ids = library_ids()?;
    ids.retain(|id| dir_for(id).is_ok_and(|dir| sidecar(&dir).folders.iter().any(|f| f == folder)));
    Ok(ids)
}

fn edit_sidecar(id: &str, edit: impl FnOnce(&mut Sidecar)) -> Result<()> {
    refuse_while_moving()?;
    let dir = dir_for(id)?;
    if !dir.is_dir() {
        anyhow::bail!("{}", errcode::code("extensions.invalidId"));
    }
    let _lock = updates::library_lock();
    let mut side = sidecar(&dir);
    edit(&mut side);
    crate::profile::atomic_write(&dir.join(SIDECAR), serde_json::to_string(&side)?.as_bytes())
}

/// What a profile loads: its own picks, then what its folder and every profile
/// load. Kept by profile, so an update knows which browsers to wait for.
pub fn launch_paths(profile_id: &str, folder: &str, picked: &[String]) -> Vec<PathBuf> {
    let mut ids = picked.to_vec();
    let mut shared = library_ids().unwrap_or_default();
    shared.retain(|id| {
        dir_for(id).is_ok_and(|dir| {
            let side = sidecar(&dir);
            side.everywhere || side.folders.iter().any(|f| f == folder)
        })
    });
    shared.sort();
    ids.extend(shared);
    let mut seen = std::collections::HashSet::new();
    ids.retain(|id| seen.insert(id.clone()));
    let paths = ids.iter().filter_map(|id| load_path(id)).collect();
    updates::loaded().insert(profile_id.to_string(), ids);
    paths
}

fn dir_for(id: &str) -> Result<PathBuf> {
    if id.is_empty() || id.contains(['/', '\\', '.', ':']) {
        anyhow::bail!("{}", errcode::code("extensions.invalidId"));
    }
    Ok(store::extensions_dir()?.join(id))
}

/// `--load-extension` wants the directory holding manifest.json. A .crx often
/// unpacks with everything under one top-level folder; follow that down.
fn manifest_root(dir: &Path) -> PathBuf {
    if dir.join("manifest.json").exists() {
        return dir.to_path_buf();
    }
    if let Ok(rd) = fs::read_dir(dir) {
        let subs: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .collect();
        if subs.len() == 1 && subs[0].join("manifest.json").exists() {
            return subs[0].clone();
        }
    }
    dir.to_path_buf()
}

fn library_ids() -> Result<Vec<String>> {
    let root = store::extensions_dir()?;
    updates::settle(&root);
    let mut out = Vec::new();
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        if entry.path().is_dir() {
            out.push(entry.file_name().to_string_lossy().to_string());
        }
    }
    Ok(out)
}

pub fn list() -> Result<Vec<ExtensionEntry>> {
    let mut out: Vec<ExtensionEntry> = library_ids()?
        .iter()
        .filter_map(|id| read_entry(id).ok())
        .collect();
    out.sort_by_key(|a| a.name.to_lowercase());
    Ok(out)
}

/// Directory to hand `--load-extension`, or None when the id is unknown.
pub fn load_path(id: &str) -> Option<PathBuf> {
    let dir = dir_for(id).ok()?;
    let root = manifest_root(&dir);
    root.join("manifest.json").exists().then_some(root)
}

fn read_entry(id: &str) -> Result<ExtensionEntry> {
    let dir = dir_for(id)?;
    let root = manifest_root(&dir);
    let manifest = manifest::read_json(&root.join("manifest.json"))?;
    let side = sidecar(&dir);
    let msgs = locale_messages(&root, &manifest);
    let sv = |key: &str| -> String {
        resolve_msg(
            manifest.get(key).and_then(|v| v.as_str()).unwrap_or(""),
            &msgs,
        )
    };
    let added_at = fs::read_to_string(dir.join(ADDED))
        .ok()
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    Ok(ExtensionEntry {
        id: id.to_string(),
        name: {
            let n = sv("name");
            if n.is_empty() {
                id.to_string()
            } else {
                n
            }
        },
        version: sv("version"),
        description: sv("description"),
        icon: best_icon(&root, &manifest).unwrap_or_default(),
        path: root.display().to_string(),
        size_bytes: dir_size(&dir),
        added_at,
        controls_proxy: asks_for_proxy(&manifest),
        store_id: side.store_id,
        everywhere: side.everywhere,
        folders: side.folders,
        access: manifest::Access::of(&manifest),
    })
}

/// The `proxy` permission lets an extension send the browser's traffic past the
/// profile's proxy.
fn asks_for_proxy(manifest: &serde_json::Value) -> bool {
    ["permissions", "optional_permissions"]
        .iter()
        .filter_map(|key| manifest.get(key)?.as_array())
        .flatten()
        .any(|p| p == "proxy")
}

/// A path the manifest names, when it stays in the extension's folder. Joining
/// `\\host\share` would even sign in to that host, just by looking.
fn inside(root: &Path, rel: &str) -> Option<PathBuf> {
    let rel = Path::new(rel);
    rel.components()
        .all(|c| matches!(c, Component::Normal(_) | Component::CurDir))
        .then(|| root.join(rel))
}

/// `__MSG_key__` placeholders, resolved against the default locale's
/// messages.json — Chrome Web Store extensions name themselves that way, and
/// without this the grid would read "__MSG_appName__".
fn locale_messages(root: &Path, manifest: &serde_json::Value) -> serde_json::Value {
    let Some(loc) = manifest.get("default_locale").and_then(|v| v.as_str()) else {
        return serde_json::Value::Null;
    };
    inside(&root.join("_locales"), loc)
        .and_then(|dir| manifest::read_json(&dir.join("messages.json")).ok())
        .unwrap_or_default()
}

fn resolve_msg(raw: &str, msgs: &serde_json::Value) -> String {
    let Some(key) = raw
        .strip_prefix("__MSG_")
        .and_then(|r| r.strip_suffix("__"))
    else {
        return raw.to_string();
    };
    // Chrome looks message names up ignoring case.
    msgs.as_object()
        .and_then(|all| all.iter().find(|(name, _)| name.eq_ignore_ascii_case(key)))
        .and_then(|(_, v)| v.get("message"))
        .and_then(|v| v.as_str())
        .unwrap_or(raw)
        .to_string()
}

/// Largest declared icon as a data: URL. MV2 puts them under `icons`, MV3 the
/// same, and some extensions only carry an action icon — try all three.
fn best_icon(root: &Path, manifest: &serde_json::Value) -> Option<String> {
    fn largest(map: &serde_json::Value, best: &mut Option<(u64, String)>) {
        let Some(obj) = map.as_object() else { return };
        for (k, v) in obj {
            let Some(rel) = v.as_str() else { continue };
            let size: u64 = k.parse().unwrap_or(0);
            if best.as_ref().map(|(s, _)| size > *s).unwrap_or(true) {
                *best = Some((size, rel.to_string()));
            }
        }
    }

    let mut best: Option<(u64, String)> = None;
    if let Some(v) = manifest.get("icons") {
        largest(v, &mut best);
    }
    if best.is_none() {
        for key in ["action", "browser_action", "page_action"] {
            let Some(v) = manifest.get(key).and_then(|a| a.get("default_icon")) else {
                continue;
            };
            match v.as_str() {
                Some(s) => best = Some((0, s.to_string())),
                None => largest(v, &mut best),
            }
        }
    }
    let (_, rel) = best?;
    let path = inside(root, rel.trim_start_matches('/'))?;
    let bytes = fs::read(&path).ok()?;
    let mime = match path.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "svg" => "image/svg+xml",
        "jpg" | "jpeg" => "image/jpeg",
        "webp" => "image/webp",
        _ => "image/png",
    };
    Some(format!(
        "data:{mime};base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    ))
}

fn dir_size(dir: &Path) -> u64 {
    let mut total = 0;
    let Ok(rd) = fs::read_dir(dir) else { return 0 };
    for e in rd.flatten() {
        match e.file_type() {
            Ok(t) if t.is_dir() => total += dir_size(&e.path()),
            Ok(_) => total += e.metadata().map(|m| m.len()).unwrap_or(0),
            Err(_) => {}
        }
    }
    total
}

fn refuse_while_moving() -> Result<()> {
    // A move of the data root would delete what this writes into the old one.
    if crate::migrate::in_progress() {
        anyhow::bail!("{}", errcode::code("profile.beingMovedRetry"));
    }
    Ok(())
}

/// Import a .crx, a .zip or an already-unpacked folder. Returns the new entry,
/// or the one the library has when it is the same Web Store extension.
pub fn import(src: &Path) -> Result<ExtensionEntry> {
    refuse_while_moving()?;
    if src.is_dir() {
        return install(|dst| copy_dir(src, dst).map(|()| None));
    }
    let size = fs::metadata(src)
        .with_context(|| format!("read {}", src.display()))?
        .len();
    if size > MAX_ARCHIVE_BYTES {
        anyhow::bail!("{}", errcode::code("extensions.archiveTooLarge"));
    }
    let bytes = fs::read(src).with_context(|| format!("read {}", src.display()))?;
    // A package saved from the Web Store is known by the store's signature.
    install_package(&bytes, crx::verify(&bytes, crx::WEB_STORE).ok())
}

fn install_package(bytes: &[u8], signed: Option<crx::Signed>) -> Result<ExtensionEntry> {
    if let Some(have) = signed.as_ref().and_then(|s| in_library(&s.id)) {
        return Ok(have);
    }
    install(|dst| {
        unpack(bytes, dst, signed.as_ref())?;
        Ok(signed)
    })
}

/// The one with this Web Store id: a browser loads no second one.
fn in_library(store_id: &str) -> Option<ExtensionEntry> {
    list().ok()?.into_iter().find(|e| e.store_id == store_id)
}

/// A new library folder, filled by `fill`, which says what the package was signed for.
fn install(fill: impl FnOnce(&Path) -> Result<Option<crx::Signed>>) -> Result<ExtensionEntry> {
    refuse_while_moving()?;
    let id = uuid::Uuid::new_v4().simple().to_string();
    let dst = dir_for(&id)?;
    fs::create_dir_all(&dst)?;
    let done = fill(&dst).and_then(|signed| {
        if !manifest_root(&dst).join("manifest.json").exists() {
            anyhow::bail!("{}", errcode::code("extensions.noManifest"));
        }
        // Written over whatever the package itself brought under these names.
        let side = Sidecar {
            store_id: signed.map(|s| s.id).unwrap_or_default(),
            ..Default::default()
        };
        fs::write(dst.join(SIDECAR), serde_json::to_string(&side)?)?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        fs::write(dst.join(ADDED), format!("@{now}"))?;
        read_entry(&id)
    });
    if done.is_err() {
        let _ = fs::remove_dir_all(&dst);
    }
    done
}

/// Import from a Web Store page, a bare extension id, or a direct .crx / .zip
/// URL. A store page is not the file, so the id is pulled out and the download
/// built from it. One already in the library is returned as it is.
pub async fn import_url(raw: &str) -> Result<ExtensionEntry> {
    refuse_while_moving()?;
    let url = resolve_download_url(raw)?;
    let store_id = webstore_id(raw.trim());
    if let Some(have) = store_id.as_deref().and_then(in_library) {
        return Ok(have);
    }
    let bytes = download_package(&url).await?;
    let signed = match &store_id {
        Some(id) => Some(from_store(&bytes, id, crx::WEB_STORE)?),
        None => crx::verify(&bytes, crx::WEB_STORE).ok(),
    };
    install_package(&bytes, signed)
}

/// The package, when the Web Store signed it for `id`.
fn from_store(bytes: &[u8], id: &str, publisher: [u8; 32]) -> Result<crx::Signed> {
    let signed = crx::verify(bytes, publisher)?;
    if signed.id != id {
        anyhow::bail!("{}", errcode::code("extensions.badSignature"));
    }
    Ok(signed)
}

/// Requests to the store, or for a package: through the Launcher network setting.
fn store_client() -> Result<reqwest::ClientBuilder> {
    Ok(crate::net::client_builder()?
        .user_agent(format!(
            "Mozilla/5.0 Chrome/{}",
            crate::runtime::CHROMIUM_VERSION
        ))
        .connect_timeout(std::time::Duration::from_secs(15))
        .read_timeout(std::time::Duration::from_secs(30)))
}

async fn download_package(url: &str) -> Result<Vec<u8>> {
    let bytes = download(&store_client()?.build()?, url, MAX_ARCHIVE_BYTES).await?;
    if bytes.len() < 4 {
        anyhow::bail!("{}", errcode::code("extensions.emptyDownload"));
    }
    // Say so before unzip does: a page that 200s with HTML is the usual mistake.
    if bytes.starts_with(b"<") {
        anyhow::bail!("{}", errcode::code("extensions.linkIsWebPage"));
    }
    Ok(bytes)
}

async fn download(client: &reqwest::Client, url: &str, max: u64) -> Result<Vec<u8>> {
    let resp = client
        .get(url)
        .send()
        .await
        .with_context(|| format!("fetch {url}"))?;
    // The store answers 204 for an id it does not know rather than 404.
    if resp.status() == reqwest::StatusCode::NO_CONTENT {
        anyhow::bail!("{}", errcode::code("extensions.notInWebStore"));
    }
    let mut resp = resp
        .error_for_status()
        .with_context(|| format!("fetch {url}"))?;
    // The cap holds while streaming: a missing or false Content-Length proves nothing.
    let mut bytes = Vec::new();
    while let Some(chunk) = resp.chunk().await? {
        if (bytes.len() + chunk.len()) as u64 > max {
            anyhow::bail!("{}", errcode::code("extensions.archiveTooLarge"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

/// Web Store address or bare id → the update endpoint that serves the .crx.
/// Anything else is taken as a direct link to the file.
fn resolve_download_url(raw: &str) -> Result<String> {
    let raw = raw.trim();
    if raw.is_empty() {
        anyhow::bail!("{}", errcode::code("extensions.noLink"));
    }
    if let Some(id) = webstore_id(raw) {
        return Ok(format!(
            "https://clients2.google.com/service/update2/crx?response=redirect&acceptformat=crx2,crx3&prodversion={}&x=id%3D{}%26uc",
            crate::runtime::CHROMIUM_VERSION,
            id,
        ));
    }
    if !raw.starts_with("http://") && !raw.starts_with("https://") {
        anyhow::bail!("{}", errcode::code("extensions.neitherLinkNorId"));
    }
    Ok(raw.to_string())
}

/// Extension ids are 32 characters of a-p. Accepts a bare id, or picks it out
/// of either shape of Web Store address.
fn webstore_id(raw: &str) -> Option<String> {
    let is_id = |s: &str| s.len() == 32 && s.bytes().all(|b| (b'a'..=b'p').contains(&b));
    if is_id(raw) {
        return Some(raw.to_string());
    }
    if !raw.contains("chromewebstore.google.com") && !raw.contains("chrome.google.com/webstore") {
        return None;
    }
    raw.split(&['/', '?', '#'][..])
        .find(|seg| is_id(seg))
        .map(|s| s.to_string())
}

pub fn delete(id: &str) -> Result<()> {
    let dir = dir_for(id)?;
    let _lock = updates::library_lock();
    // What an update left behind goes first: it would bring the extension back.
    for dir in [dir.with_extension("old"), dir.with_extension("new"), dir] {
        if dir.exists() {
            fs::remove_dir_all(dir)?;
        }
    }
    Ok(())
}

/// Limits on what an imported extension may take: the declared sizes in an
/// archive are the sender's word, so nothing is allocated from them and every
/// byte actually written is counted.
const MAX_ARCHIVE_BYTES: u64 = 256 << 20;
const MAX_ENTRY_BYTES: u64 = 128 << 20;
const MAX_UNPACKED_BYTES: u64 = 512 << 20;
/// Empty files and folders weigh nothing but still cost one inode each.
const MAX_ENTRIES: usize = 50_000;
/// Real CRX headers (a few signatures and a public key) are well under this.
const MAX_CRX_HEADER_BYTES: usize = 1 << 20;

/// A .crx is a header followed by a plain zip; strip the header and unzip. A
/// signed one gets the key that gives it the id its store page has.
fn unpack(bytes: &[u8], dst: &Path, signed: Option<&crx::Signed>) -> Result<()> {
    unpack_zip(
        &bytes[crx_payload_offset(bytes)?..],
        dst,
        MAX_ENTRY_BYTES,
        MAX_UNPACKED_BYTES,
    )?;
    match signed {
        Some(s) => manifest::set_key(&manifest_root(dst), &s.key),
        None => Ok(()),
    }
}

fn unpack_zip(zip_bytes: &[u8], dst: &Path, max_entry: u64, max_total: u64) -> Result<()> {
    let cursor = std::io::Cursor::new(zip_bytes);
    let mut zip = zip::ZipArchive::new(cursor).context(errcode::code("extensions.notAnArchive"))?;
    if zip.len() > MAX_ENTRIES {
        anyhow::bail!("{}", errcode::code("extensions.archiveTooLarge"));
    }
    let mut total = 0u64;
    for i in 0..zip.len() {
        let mut f = zip.by_index(i)?;
        let Some(rel) = f.enclosed_name() else {
            continue;
        };
        let out = dst.join(rel);
        if f.is_dir() {
            fs::create_dir_all(&out)?;
            continue;
        }
        if let Some(parent) = out.parent() {
            fs::create_dir_all(parent)?;
        }
        // One byte past the allowance is enough to tell the entry overran it.
        let allowance = max_entry.min(max_total - total);
        let mut file = fs::File::create(&out)?;
        let written = std::io::copy(&mut f.by_ref().take(allowance + 1), &mut file)?;
        if written > allowance {
            anyhow::bail!("{}", errcode::code("extensions.archiveTooLarge"));
        }
        total += written;
    }
    Ok(())
}

/// Byte offset of the zip inside a .crx (0 for a plain .zip).
fn crx_payload_offset(bytes: &[u8]) -> Result<usize> {
    if bytes.len() < 16 || &bytes[0..4] != b"Cr24" {
        return Ok(0);
    }
    let u32_at = |i: usize| -> u32 {
        u32::from_le_bytes([bytes[i], bytes[i + 1], bytes[i + 2], bytes[i + 3]])
    };
    let (fixed, declared) = match u32_at(4) {
        2 => (16, u64::from(u32_at(8)) + u64::from(u32_at(12))),
        3 => (12, u64::from(u32_at(8))),
        v => anyhow::bail!(
            "{}",
            errcode::code_with("extensions.crxVersionUnsupported", &[("v", &v.to_string())])
        ),
    };
    if fixed + declared >= bytes.len() as u64 {
        anyhow::bail!("{}", errcode::code("extensions.crxHeaderTruncated"));
    }
    if declared > MAX_CRX_HEADER_BYTES as u64 {
        anyhow::bail!("{}", errcode::code("extensions.archiveTooLarge"));
    }
    Ok((fixed + declared) as usize)
}

fn copy_dir(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &to)?;
        } else {
            fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// A scratch library, and the locks that keep it this test's own.
    pub fn library() -> (
        tempfile::TempDir,
        std::sync::MutexGuard<'static, ()>,
        std::sync::MutexGuard<'static, ()>,
    ) {
        let config = crate::store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let lifecycle = crate::profile::lifecycle_test_guard();
        let dir = tempfile::tempdir().unwrap();
        crate::store::set_config_root(Some(dir.path().to_path_buf()));
        (dir, config, lifecycle)
    }

    /// A zipped extension that also claims a place in the library.
    pub fn packed(version: &str, permissions: &[&str]) -> Vec<u8> {
        let manifest = serde_json::json!({
            "name": "__MSG_AppName__", "default_locale": "en", "version": version,
            "manifest_version": 3, "permissions": permissions,
        });
        zip_of(&[
            ("manifest.json", manifest.to_string().into_bytes()),
            (
                "_locales/en/messages.json",
                br#"{"appname": {"message": "Shop helper"}}"#.to_vec(),
            ),
            (
                ".library.json",
                br#"{"store_id": "claimed", "everywhere": true, "folders": ["Etsy"]}"#.to_vec(),
            ),
        ])
    }

    #[test]
    fn every_profile_loads_what_is_on_everywhere_after_its_own_picks() {
        let (dir, _config, _lifecycle) = library();
        let add = |version: &str| {
            let file = dir.path().join("ext.zip");
            std::fs::write(&file, packed(version, &[])).unwrap();
            super::import(&file).unwrap()
        };
        let (picked, shared, other) = (add("1"), add("2"), add("3"));
        assert_eq!(picked.name, "Shop helper");
        // What a package says of itself under the library's names does not count.
        assert!(!picked.everywhere && picked.store_id.is_empty() && picked.folders.is_empty());

        let paths = |ids: &[&str]| -> Vec<String> {
            let ids: Vec<String> = ids.iter().map(|id| id.to_string()).collect();
            super::launch_paths("any", "", &ids)
                .iter()
                .map(|p| p.file_name().unwrap().to_string_lossy().to_string())
                .collect()
        };
        assert_eq!(paths(&[&picked.id]), [picked.id.as_str()]);
        super::set_everywhere(&shared.id, true).unwrap();
        assert_eq!(paths(&[&picked.id]), [picked.id.as_str(), &shared.id]);
        assert_eq!(paths(&[&shared.id, "gone"]), [shared.id.as_str()]);
        super::set_everywhere(&shared.id, false).unwrap();
        assert!(paths(&[]).is_empty());
        assert!(super::set_everywhere("../x", true).is_err());
        assert!(super::set_everywhere("nobody", true).is_err());
        super::delete(&other.id).unwrap();
        assert_eq!(super::list().unwrap().len(), 2);
    }

    #[test]
    fn a_folder_has_a_set_that_goes_with_its_name() {
        let (dir, _config, _lifecycle) = library();
        let file = dir.path().join("ext.zip");
        std::fs::write(&file, packed("1", &[])).unwrap();
        let id = super::import(&file).unwrap().id;
        let loads = |folder: &str| !super::launch_paths("any", folder, &[]).is_empty();

        super::set_folder(&id, "Etsy", true).unwrap();
        super::set_folder(&id, "Etsy", true).unwrap();
        assert_eq!(super::list().unwrap()[0].folders, ["Etsy"]);
        assert!(loads("Etsy") && !loads("Etsy ") && !loads("Amazon") && !loads(""));
        // A profile without a folder is in no folder.
        super::set_folder(&id, " ", true).unwrap();
        assert!(!loads(""));

        // An update that could not clean up leaves this behind.
        std::fs::create_dir(super::dir_for(&id).unwrap().with_extension("old")).unwrap();
        // Nobody has to be in the folder for its set to follow.
        crate::profile::rename_folder("Etsy", "Etsy US").unwrap();
        assert!(loads("Etsy US") && !loads("Etsy"));
        crate::profile::rename_folder("Etsy US", "Etsy US").unwrap();
        assert!(loads("Etsy US"));
        crate::profile::delete_folder("Etsy US", false).unwrap();
        assert!(!loads("Etsy US"));
        assert!(super::set_folder("nobody", "Etsy", true).is_err());
    }

    #[test]
    fn an_extension_that_can_change_the_proxy_is_told_apart() {
        let asks = |m: serde_json::Value| super::asks_for_proxy(&m);
        assert!(asks(
            serde_json::json!({"permissions": ["storage", "proxy"]})
        ));
        assert!(asks(serde_json::json!({"optional_permissions": ["proxy"]})));
        assert!(!asks(
            serde_json::json!({"permissions": ["storage", {"proxy": 1}]})
        ));
        assert!(!asks(serde_json::json!({"permissions": "proxy"})));
    }

    /// The download URL must come out as one unbroken string. It was once
    /// written with a line continuation and shipped with the indentation still
    /// in it, which the store answered with a 404.
    #[test]
    fn webstore_url_has_no_whitespace() {
        let id = "acmacodkjbdgmoleebolmdjonilkdbch";
        for raw in [
            id,
            "https://chromewebstore.google.com/detail/rabby-wallet/acmacodkjbdgmoleebolmdjonilkdbch",
            "https://chromewebstore.google.com/detail/rabby-wallet/acmacodkjbdgmoleebolmdjonilkdbch?hl=en",
            "https://chrome.google.com/webstore/detail/rabby-wallet/acmacodkjbdgmoleebolmdjonilkdbch",
        ] {
            let u = super::resolve_download_url(raw).unwrap();
            assert!(!u.contains(char::is_whitespace), "whitespace in {u}");
            assert!(u.starts_with("https://clients2.google.com/service/update2/crx?"), "{u}");
            assert!(u.ends_with(&format!("x=id%3D{id}%26uc")), "{u}");
        }
    }

    fn zip_of(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
        use std::io::Write;
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        let opts = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        for (name, data) in entries {
            w.start_file(*name, opts).unwrap();
            w.write_all(data).unwrap();
        }
        w.finish().unwrap().into_inner()
    }

    fn crx3(header_len: u32, payload: &[u8]) -> Vec<u8> {
        let mut v = b"Cr24".to_vec();
        v.extend_from_slice(&3u32.to_le_bytes());
        v.extend_from_slice(&header_len.to_le_bytes());
        v.resize(12 + header_len as usize, 0);
        v.extend_from_slice(payload);
        v
    }

    /// A few KB of zip can declare and inflate to gigabytes; the cap has to
    /// hold on what is written, not on what the archive says.
    #[test]
    fn unpack_refuses_an_entry_that_inflates_past_the_cap() {
        let dir = tempfile::tempdir().unwrap();
        let bomb = zip_of(&[("big.bin", vec![0u8; 4 << 20])]);
        assert!(bomb.len() < 64 << 10);
        let err = super::unpack_zip(&bomb, dir.path(), 1 << 20, 8 << 20).unwrap_err();
        assert!(
            crate::errcode::has_code(&format!("{err:#}"), "extensions.archiveTooLarge"),
            "{err:#}"
        );
    }

    #[test]
    fn unpack_refuses_a_total_past_the_cap_and_accepts_within_it() {
        let dir = tempfile::tempdir().unwrap();
        let zip = zip_of(&[
            ("manifest.json", b"{}".to_vec()),
            ("a.bin", vec![1u8; 600 << 10]),
            ("b.bin", vec![2u8; 600 << 10]),
        ]);
        super::unpack_zip(&zip, dir.path(), 1 << 20, 2 << 20).unwrap();
        assert_eq!(
            std::fs::metadata(dir.path().join("b.bin")).unwrap().len(),
            600 << 10
        );
        let err = super::unpack_zip(&zip, dir.path(), 1 << 20, 1 << 20).unwrap_err();
        assert!(
            crate::errcode::has_code(&format!("{err:#}"), "extensions.archiveTooLarge"),
            "{err:#}"
        );
    }

    #[test]
    fn crx_header_beyond_the_sane_limit_is_refused() {
        let zip = zip_of(&[("manifest.json", b"{}".to_vec())]);
        // Fits inside the file but is far larger than any real header.
        let big = super::MAX_CRX_HEADER_BYTES as u32 + 1;
        let err = super::crx_payload_offset(&crx3(big, &zip)).unwrap_err();
        assert!(
            crate::errcode::has_code(&format!("{err:#}"), "extensions.archiveTooLarge"),
            "{err:#}"
        );
        // A length that runs past the end of the file stays "truncated".
        let err = super::crx_payload_offset(&crx3(8, &zip)[..20]).unwrap_err();
        assert!(
            crate::errcode::has_code(&format!("{err:#}"), "extensions.crxHeaderTruncated"),
            "{err:#}"
        );
        let mut lying = crx3(8, &zip);
        lying[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = super::crx_payload_offset(&lying).unwrap_err();
        assert!(
            crate::errcode::has_code(&format!("{err:#}"), "extensions.crxHeaderTruncated"),
            "{err:#}"
        );
        // A normal header gives the zip start.
        let ok = crx3(300, &zip);
        assert_eq!(super::crx_payload_offset(&ok).unwrap(), 312);
    }

    #[test]
    fn direct_links_pass_through() {
        assert_eq!(
            super::resolve_download_url("https://example.com/a.crx").unwrap(),
            "https://example.com/a.crx"
        );
        assert!(super::resolve_download_url("not a link").is_err());
        assert!(super::resolve_download_url("").is_err());
    }

    #[test]
    fn a_manifest_names_only_files_of_its_own_folder() {
        let root = std::path::Path::new("library");
        assert!(super::inside(root, "img/./icon.png").is_some());
        for out in ["../secret.png", "img/../../secret.png", "/etc/passwd"] {
            assert!(super::inside(root, out).is_none(), "{out}");
        }
        #[cfg(windows)]
        for out in [
            r"\\host\share\i.png",
            "//host/share/i.png",
            r"C:\i.png",
            "C:i.png",
            r"\i.png",
        ] {
            assert!(super::inside(root, out).is_none(), "{out}");
        }
    }
}

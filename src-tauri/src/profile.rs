use crate::last_launch::LastLaunch;
use crate::store;
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

/// Launcher-side view of a profile (wraps raw FingerprintConfig JSON).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ProfileMeta {
    pub id: String,
    pub name: String,
    pub notes: String,
    pub proxy_id: Option<String>,
    pub last_launched_at: Option<String>,
    pub created_at: Option<String>,
    pub pinned: bool,
    pub folder: String,
    /// Accumulated runtime across every launch; UI shows this plus the
    /// current-session uptime when the profile is running.
    #[serde(default)]
    pub total_runtime_ms: u64,
    /// Icon accent, `#rrggbb`. None = derived from the name, which is what the
    /// browser does on its own.
    #[serde(default)]
    pub color: Option<String>,
    /// Extension ids from the library, loaded at launch.
    #[serde(default)]
    pub extensions: Vec<String>,
    /// Tag names, normalized by `normalize_tag`; colors live in `tags.json`.
    #[serde(default)]
    pub tags: Vec<String>,
    /// Whether a launch stops when the proxy exits from this computer's own IP.
    #[serde(default = "default_true")]
    pub leak_check: bool,
    /// What the last launch resolved; None before the first launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_launch: Option<LastLaunch>,
    /// Where a proxied profile leaves from, and, when two or more profiles
    /// leave from the same IP, that IP as a group key. Only the interface list
    /// fills them, from the last launches and the proxy tests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<crate::last_launch::Exit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shared_exit_key: Option<String>,
}

fn default_true() -> bool {
    true
}

/// On-disk `<profiles_dir>/<id>.json`: FingerprintConfig + `_meta` envelope.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredProfile {
    #[serde(rename = "_meta", default)]
    pub meta: StoredMeta,
    /// Verbatim FingerprintConfig payload (round-trip, not parsed).
    #[serde(flatten)]
    pub config: serde_json::Map<String, serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct StoredMeta {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub proxy_id: Option<String>,
    #[serde(default)]
    pub last_launched_at: Option<String>,
    /// "@<unix_secs>" creation marker.
    #[serde(default)]
    pub created_at: Option<String>,
    #[serde(default)]
    pub pinned: bool,
    /// Empty = unfiled (All tab).
    #[serde(default)]
    pub folder: String,
    /// Cumulative engine uptime in milliseconds; bumped by the Tracker
    /// when the child exits.  Persists across launcher restarts.
    #[serde(default)]
    pub total_runtime_ms: u64,
    /// Source library fingerprint id; MUST round-trip — drives the editor GPU select.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gpu_preset_id: Option<String>,
    /// Inline proxy from temporary profile API; not in proxy store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inline_proxy: Option<crate::proxy::ProxyEntry>,
    /// Hidden from listings; auto-deleted on close.
    #[serde(default, skip_serializing_if = "is_false")]
    pub temporary: bool,
    /// Icon accent, `#rrggbb`; absent = derived from the name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// Extension ids from the library.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub extensions: Vec<String>,
    /// Owned by set_tags / rename_tag / delete_tag; edits carry it through.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    /// Owned by set_leak_check. Absent = on; `false` lets a proxied profile
    /// launch even when its proxy exits from this computer's own IP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leak_check: Option<bool>,
    /// Owned by the launcher: written when the browser starts, carried through
    /// edits. Absent until the first launch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_launch: Option<LastLaunch>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

pub const MAX_PROFILE_NAME_CHARS: usize = 128;
pub const MAX_TAG_NAME_CHARS: usize = 32;
/// Far above any real use; bounds the quadratic duplicate check on API input.
pub const MAX_TAGS_PER_PROFILE: usize = 64;
const PROFILE_NAME_CLAIM: &str = "\0profile-name-namespace";
/// Held by folder and tag rename/delete, which rewrite many profiles at once.
const GLOBAL_FOLDER_CLAIM: &str = "\0folder-mutation";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileErrorKind {
    Running,
    Busy,
    InvalidName,
    NameConflict,
}

#[derive(Debug)]
pub struct ProfileMutationError {
    kind: ProfileErrorKind,
    message: String,
}

impl std::fmt::Display for ProfileMutationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ProfileMutationError {}

fn profile_error(kind: ProfileErrorKind, message: impl Into<String>) -> anyhow::Error {
    ProfileMutationError {
        kind,
        message: message.into(),
    }
    .into()
}

pub fn profile_error_kind(error: &anyhow::Error) -> Option<ProfileErrorKind> {
    error
        .downcast_ref::<ProfileMutationError>()
        .map(|error| error.kind)
}

pub fn normalize_profile_name(name: &str) -> Result<String> {
    if name.chars().any(char::is_control) {
        return Err(profile_error(
            ProfileErrorKind::InvalidName,
            crate::errcode::code("profile.nameControlChars"),
        ));
    }
    if name
        .chars()
        .last()
        .is_some_and(|character| character.is_whitespace() || character == '.')
    {
        return Err(profile_error(
            ProfileErrorKind::InvalidName,
            crate::errcode::code("profile.nameTrailingDotSpace"),
        ));
    }

    let normalized = name.trim();
    if normalized.is_empty() {
        return Err(profile_error(
            ProfileErrorKind::InvalidName,
            crate::errcode::code("profile.nameRequired"),
        ));
    }
    if normalized.chars().count() > MAX_PROFILE_NAME_CHARS {
        return Err(profile_error(
            ProfileErrorKind::InvalidName,
            crate::errcode::code_with(
                "profile.nameTooLong",
                &[("max", &MAX_PROFILE_NAME_CHARS.to_string())],
            ),
        ));
    }
    if normalized.contains(['/', '\\']) {
        return Err(profile_error(
            ProfileErrorKind::InvalidName,
            crate::errcode::code("profile.namePathSeparators"),
        ));
    }
    if normalized == "." || normalized == ".." {
        return Err(profile_error(
            ProfileErrorKind::InvalidName,
            crate::errcode::code("profile.nameDotOnly"),
        ));
    }
    if normalized
        .chars()
        .any(|ch| matches!(ch, '<' | '>' | ':' | '"' | '|' | '?' | '*'))
    {
        return Err(profile_error(
            ProfileErrorKind::InvalidName,
            crate::errcode::code("profile.nameReservedChars"),
        ));
    }

    let device_stem = normalized
        .split('.')
        .next()
        .unwrap_or(normalized)
        .to_ascii_uppercase();
    let reserved = matches!(device_stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (device_stem.len() == 4
            && (device_stem.starts_with("COM") || device_stem.starts_with("LPT"))
            && matches!(device_stem.as_bytes()[3], b'1'..=b'9'));
    if reserved {
        return Err(profile_error(
            ProfileErrorKind::InvalidName,
            crate::errcode::code("profile.nameReservedWord"),
        ));
    }

    Ok(normalized.to_string())
}

pub fn validate_profile_name_for_mutation(name: &str, profile_id: Option<&str>) -> Result<String> {
    let existing_name = profile_id
        .filter(|id| !id.is_empty())
        .and_then(|id| load_raw(id).ok())
        .map(|stored| stored_profile_name(&stored).to_string());
    if !should_validate_profile_name(
        profile_id.is_none_or(str::is_empty),
        existing_name.as_deref(),
        name,
    ) {
        return Ok(name.to_string());
    }

    let normalized = normalize_profile_name(name)?;
    ensure_profile_name_available(&normalized, profile_id.filter(|id| !id.is_empty()))?;
    Ok(normalized)
}

fn profile_names_collide(left: &str, right: &str) -> bool {
    left.to_lowercase() == right.to_lowercase()
}

fn should_validate_profile_name(
    is_new: bool,
    existing_name: Option<&str>,
    candidate: &str,
) -> bool {
    is_new || existing_name.map(|name| name != candidate).unwrap_or(true)
}

fn stored_profile_name(stored: &StoredProfile) -> &str {
    stored
        .config
        .get("name")
        .and_then(|value| value.as_str())
        .unwrap_or("")
}

fn strict_profile_records_in(dir: &std::path::Path) -> Result<Vec<(PathBuf, StoredProfile)>> {
    let mut records = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|value| value.to_str()) != Some("json") {
            continue;
        }
        let body = fs::read_to_string(&path).with_context(|| {
            crate::errcode::code_with(
                "profile.readRecord",
                &[("path", &path.display().to_string())],
            )
        })?;
        let stored: StoredProfile = serde_json::from_str(&body).with_context(|| {
            crate::errcode::code_with(
                "profile.parseRecord",
                &[("path", &path.display().to_string())],
            )
        })?;
        records.push((path, stored));
    }
    Ok(records)
}

fn strict_profile_records() -> Result<Vec<(PathBuf, StoredProfile)>> {
    strict_profile_records_in(&store::profiles_dir()?)
}

/// Id and name of every profile.
pub(crate) fn existing_profile_names() -> Result<Vec<(String, String)>> {
    Ok(names_of(&strict_profile_records()?))
}

fn names_of(records: &[(PathBuf, StoredProfile)]) -> Vec<(String, String)> {
    records
        .iter()
        .map(|(_, stored)| (stored.meta.id.clone(), stored_profile_name(stored).into()))
        .collect()
}

fn ensure_profile_name_available(name: &str, exclude_id: Option<&str>) -> Result<()> {
    for (id, existing_name) in existing_profile_names()? {
        if exclude_id == Some(id.as_str()) {
            continue;
        }
        if profile_names_collide(name, &existing_name) {
            return Err(profile_error(
                ProfileErrorKind::NameConflict,
                crate::errcode::code_with("profile.nameTaken", &[("name", name)]),
            ));
        }
    }
    Ok(())
}

pub fn prepare_profile_name_for_save(stored: &mut StoredProfile) -> Result<()> {
    let candidate = stored_profile_name(stored).to_string();
    let profile_id = (!stored.meta.id.is_empty()).then_some(stored.meta.id.as_str());
    let normalized = validate_profile_name_for_mutation(&candidate, profile_id)?;
    if normalized != candidate {
        stored
            .config
            .insert("name".into(), serde_json::Value::String(normalized));
    }
    Ok(())
}

pub fn prepare_import_batch(profiles: &mut [StoredProfile]) -> Result<()> {
    let existing = existing_profile_names()?;
    let mut batch_names: Vec<String> = Vec::with_capacity(profiles.len());
    for stored in profiles.iter_mut() {
        stored.meta.id.clear();
        // An imported profile always starts with the real-IP guard on.
        stored.meta.leak_check = None;
        stored.meta.last_launch = None;
        // Pasted JSON is untrusted: it may not carry engine switches (some turn
        // off TLS checks), a hidden proxy, or a record the next start deletes.
        stored.meta.inline_proxy = None;
        stored.meta.temporary = false;
        // Only the harmless `restore_session` choice survives the import.
        let restore = stored
            .config
            .remove("launch")
            .and_then(|launch| launch.get("restore_session").and_then(|v| v.as_bool()));
        if let Some(restore) = restore {
            stored.config.insert(
                "launch".into(),
                serde_json::json!({ "restore_session": restore }),
            );
        }
        let normalized =
            reserve_batch_name(&existing, &mut batch_names, stored_profile_name(stored))?;
        stored
            .config
            .insert("name".into(), serde_json::Value::String(normalized));
    }
    Ok(())
}

/// Save a profile that came out of a backup under `id`, where its data already
/// is. Held to the rules of an import. Answers the name it got: another one when
/// its own is taken.
pub(crate) fn save_restored(mut stored: StoredProfile, id: &str) -> Result<String> {
    let name = stored_profile_name(&stored);
    // A name from before the rules, which the old profile could keep.
    let allowed = name.replace(['/', '\\', '<', '>', ':', '"', '|', '?', '*'], "_");
    let mut name = normalize_profile_name(name)
        .or_else(|_| normalize_profile_name(&allowed))
        .unwrap_or_else(|_| "Profile".into());
    if ensure_profile_name_available(&name, None).is_err() {
        name = next_available_clone_name(&name)?;
    }
    stored.config.insert("name".into(), name.into());
    prepare_import_batch(std::slice::from_mut(&mut stored))?;
    ensure_tag_count(&stored.meta.tags)?;
    stored.meta.tags = canonical_tags(&stored.meta.tags, &tag_names_in_use()?);
    stored.meta.id = id.to_string();
    save_raw(&mut stored)?;
    Ok(stored_profile_name(&stored).to_string())
}

/// The name as it will be stored, once no profile and no earlier entry of the
/// same batch has it.
fn reserve_batch_name(
    existing: &[(String, String)],
    batch: &mut Vec<String>,
    name: &str,
) -> Result<String> {
    let normalized = normalize_profile_name(name)?;
    if existing
        .iter()
        .map(|(_, name)| name)
        .chain(batch.iter())
        .any(|name| profile_names_collide(&normalized, name))
    {
        return Err(profile_error(
            ProfileErrorKind::NameConflict,
            crate::errcode::code_with("profile.nameTaken", &[("name", &normalized)]),
        ));
    }
    batch.push(normalized.clone());
    Ok(normalized)
}

#[derive(Debug, Clone, Copy)]
enum ProfileClaimKind {
    Launch,
    Mutation,
}

fn lifecycle_claims() -> &'static Mutex<HashMap<String, ProfileClaimKind>> {
    static CLAIMS: OnceLock<Mutex<HashMap<String, ProfileClaimKind>>> = OnceLock::new();
    CLAIMS.get_or_init(|| Mutex::new(HashMap::new()))
}

#[derive(Debug)]
pub struct ProfileClaimGuard {
    keys: Vec<String>,
}

impl Drop for ProfileClaimGuard {
    fn drop(&mut self) {
        if let Ok(mut claims) = lifecycle_claims().lock() {
            for key in &self.keys {
                claims.remove(key);
            }
        }
    }
}

fn begin_claim<I, S>(
    profile_ids: I,
    action: &str,
    kind: ProfileClaimKind,
) -> Result<ProfileClaimGuard>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut keys: Vec<String> = profile_ids
        .into_iter()
        .map(|id| id.as_ref().to_string())
        .collect();
    keys.sort();
    keys.dedup();

    let mut claims = lifecycle_claims().lock().map_err(|_| {
        profile_error(
            ProfileErrorKind::Busy,
            crate::errcode::code("profile.lifecycleLockUnavailable"),
        )
    })?;
    if claims.contains_key(GLOBAL_FOLDER_CLAIM) {
        return Err(profile_error(
            ProfileErrorKind::Busy,
            crate::errcode::code_with("profile.busyReorganizing", &[("action", action)]),
        ));
    }
    for key in &keys {
        if claims.contains_key(key) {
            return Err(profile_error(
                ProfileErrorKind::Busy,
                crate::errcode::code_with("profile.busyOne", &[("action", action)]),
            ));
        }
        if key != PROFILE_NAME_CLAIM && crate::process::Tracker::shared().is_running(key) {
            return Err(profile_error(
                ProfileErrorKind::Running,
                crate::errcode::code_with("profile.stopRunningBrowser", &[("action", action)]),
            ));
        }
    }
    for key in &keys {
        claims.insert(key.clone(), kind);
    }
    drop(claims);
    Ok(ProfileClaimGuard { keys })
}

pub fn begin_user_mutation<I, S>(profile_ids: I, action: &str) -> Result<ProfileClaimGuard>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut keys: Vec<String> = profile_ids
        .into_iter()
        .map(|id| id.as_ref().to_string())
        .collect();
    keys.push(PROFILE_NAME_CLAIM.to_string());
    begin_claim(keys, action, ProfileClaimKind::Mutation)
}

/// Claim one profile to read its data, or to fill the folder of one to come.
/// Unlike [`begin_user_mutation`] other profiles can change meanwhile.
pub(crate) fn begin_profile_backup(profile_id: &str) -> Result<ProfileClaimGuard> {
    let action = crate::errcode::code("profile.actionBackUpProfile");
    let claim = begin_claim([profile_id], &action, ProfileClaimKind::Mutation)?;
    // A browser of an earlier launcher run is not in the tracker.
    if crate::process::lock_is_live(&store::user_data_root()?.join(profile_id)) {
        return Err(profile_error(
            ProfileErrorKind::Running,
            crate::errcode::code_with("profile.stopRunningBrowser", &[("action", &action)]),
        ));
    }
    Ok(claim)
}

pub fn begin_profile_creation(action: &str) -> Result<ProfileClaimGuard> {
    begin_claim([PROFILE_NAME_CLAIM], action, ProfileClaimKind::Mutation)
}

pub fn begin_clone_mutation(profile_id: &str) -> Result<ProfileClaimGuard> {
    begin_user_mutation(
        [profile_id],
        &crate::errcode::code("profile.actionCloneProfile"),
    )
}

pub fn begin_profile_launch(profile_id: &str) -> Result<ProfileClaimGuard> {
    begin_claim(
        [profile_id],
        "launch this profile",
        ProfileClaimKind::Launch,
    )
}

/// Claim every profile for a move of the data root: refused while a launch or a
/// change is on its way or a browser runs, and none starts until it drops. The
/// move deletes the old root when it ends, so a write landing there meanwhile
/// is lost.
pub(crate) fn begin_data_root_move() -> Result<ProfileClaimGuard> {
    begin_bulk_mutation(&crate::errcode::code("profile.actionMoveDataRoot"), || {
        Ok(crate::process::Tracker::shared()
            .running()
            .into_iter()
            .map(|r| r.profile_id)
            .collect())
    })
}

/// Keep every browser from starting while an extension's files change places.
pub(crate) fn begin_extension_update() -> Result<ProfileClaimGuard> {
    begin_bulk_mutation(
        &crate::errcode::code("profile.actionUpdateExtension"),
        || Ok(Vec::new()),
    )
}

/// Claim every profile for a folder or tag change; `affected` is read under the claim.
fn begin_bulk_mutation(
    action: &str,
    affected: impl FnOnce() -> Result<Vec<String>>,
) -> Result<ProfileClaimGuard> {
    let mut claims = lifecycle_claims().lock().map_err(|_| {
        profile_error(
            ProfileErrorKind::Busy,
            crate::errcode::code("profile.lifecycleLockUnavailable"),
        )
    })?;
    if !claims.is_empty() {
        return Err(profile_error(
            ProfileErrorKind::Busy,
            crate::errcode::code_with("profile.busyMany", &[("action", action)]),
        ));
    }
    claims.insert(GLOBAL_FOLDER_CLAIM.to_string(), ProfileClaimKind::Mutation);
    drop(claims);

    let guard = ProfileClaimGuard {
        keys: vec![GLOBAL_FOLDER_CLAIM.to_string()],
    };
    let profile_ids = affected()?;
    for profile_id in &profile_ids {
        if crate::process::Tracker::shared().is_running(profile_id) {
            return Err(profile_error(
                ProfileErrorKind::Running,
                crate::errcode::code_with("profile.stopEveryBrowser", &[("action", action)]),
            ));
        }
    }
    Ok(guard)
}

pub(crate) fn path_for(id: &str) -> Result<PathBuf> {
    if id.contains(['/', '\\', '.']) {
        anyhow::bail!(crate::errcode::code("profile.invalidId"));
    }
    Ok(store::profiles_dir()?.join(format!("{id}.json")))
}

pub fn list_all() -> Result<Vec<ProfileMeta>> {
    let dir = store::profiles_dir()?;
    let mut out = Vec::new();
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.path().extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let path = entry.path();
        let body = fs::read_to_string(&path)?;
        let Ok(mut stored): std::result::Result<StoredProfile, _> = serde_json::from_str(&body)
        else {
            continue;
        };
        // Hide ephemeral profiles.
        if stored.meta.temporary {
            continue;
        }
        // Backfill legacy profiles' created_at from file mtime, then persist.
        if stored.meta.created_at.is_none() {
            let mtime = entry
                .metadata()
                .ok()
                .and_then(|m| m.modified().ok())
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| format!("@{}", d.as_secs()));
            if let Some(ts) = mtime {
                stored.meta.created_at = Some(ts);
                if !stored.meta.id.is_empty() {
                    if let Ok(_claim) = begin_user_mutation(
                        [&stored.meta.id],
                        &crate::errcode::code("profile.actionBackfillMetadata"),
                    ) {
                        if let Ok(mut current) = load_raw(&stored.meta.id) {
                            if current.meta.created_at.is_none() {
                                current.meta.created_at = stored.meta.created_at.clone();
                                if save_raw(&mut current).is_ok() {
                                    stored = current;
                                }
                            } else {
                                stored = current;
                            }
                        }
                    }
                }
            }
        }
        let name = stored
            .config
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("(unnamed)")
            .to_string();
        let notes = stored
            .config
            .get("notes")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        out.push(ProfileMeta {
            id: stored.meta.id,
            name,
            notes,
            proxy_id: stored.meta.proxy_id,
            last_launched_at: stored.meta.last_launched_at,
            created_at: stored.meta.created_at,
            pinned: stored.meta.pinned,
            folder: stored.meta.folder,
            total_runtime_ms: stored.meta.total_runtime_ms,
            color: stored.meta.color,
            extensions: stored.meta.extensions,
            tags: stored.meta.tags,
            leak_check: stored.meta.leak_check.unwrap_or(true),
            last_launch: stored.meta.last_launch,
            exit: None,
            shared_exit_key: None,
        });
    }
    // Pinned first, then newest-first by created_at; name fallback for same-second ties.
    out.sort_by(|a, b| {
        match (a.pinned, b.pinned) {
            (true, false) => return std::cmp::Ordering::Less,
            (false, true) => return std::cmp::Ordering::Greater,
            _ => {}
        }
        match (&b.created_at, &a.created_at) {
            // Copies made in one second: "Shop 2" before "Shop 10".
            (Some(bv), Some(av)) => bv
                .cmp(av)
                .then_with(|| (a.name.len(), &a.name).cmp(&(b.name.len(), &b.name))),
            (Some(_), None) => std::cmp::Ordering::Less,
            (None, Some(_)) => std::cmp::Ordering::Greater,
            (None, None) => a.name.cmp(&b.name),
        }
    });
    Ok(out)
}

/// Delete leftover temporary profiles after a crash; returns count.
pub fn purge_temporary() -> Result<usize> {
    let dir = store::profiles_dir()?;
    let mut n = 0;
    for entry in fs::read_dir(&dir)? {
        let entry = entry?;
        if entry.path().extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok(body) = fs::read_to_string(entry.path()) else {
            continue;
        };
        let Ok(stored): std::result::Result<StoredProfile, _> = serde_json::from_str(&body) else {
            continue;
        };
        if stored.meta.temporary && !stored.meta.id.is_empty() {
            let _ = delete(&stored.meta.id);
            n += 1;
        }
    }
    Ok(n)
}

pub fn load_raw(id: &str) -> Result<StoredProfile> {
    let path = path_for(id)?;
    let body = fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let stored: StoredProfile = serde_json::from_str(&body)?;
    Ok(stored)
}

pub(crate) fn atomic_write(path: &std::path::Path, body: &[u8]) -> Result<()> {
    let parent = path.parent().with_context(|| {
        crate::errcode::code_with(
            "profile.pathNoParent",
            &[("path", &path.display().to_string())],
        )
    })?;
    let file_name = path
        .file_name()
        .and_then(|value| value.to_str())
        .with_context(|| {
            crate::errcode::code_with(
                "profile.pathNotUtf8",
                &[("path", &path.display().to_string())],
            )
        })?;
    let temporary = parent.join(format!(".{file_name}.{}.tmp", uuid::Uuid::new_v4()));
    let result = (|| -> Result<()> {
        let mut options = fs::OpenOptions::new();
        options.create_new(true).write(true);
        // These files hold proxy logins and two-factor keys.
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = options
            .open(&temporary)
            .with_context(|| format!("create temporary profile record {}", temporary.display()))?;
        file.write_all(body).with_context(|| {
            crate::errcode::code_with(
                "profile.writeTemp",
                &[("path", &temporary.display().to_string())],
            )
        })?;
        file.sync_all().with_context(|| {
            crate::errcode::code_with(
                "profile.flushTemp",
                &[("path", &temporary.display().to_string())],
            )
        })?;
        crate::durable::replace_file(&temporary, path).with_context(|| {
            crate::errcode::code_with(
                "profile.replaceRecord",
                &[("path", &path.display().to_string())],
            )
        })?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

/// Deterministic non-zero 32-bit seed from the profile id + noise slot (FNV-1a).
/// Same id + slot always yields the same seed (stable fingerprint across
/// launches/edits); different ids yield different seeds (unique per profile).
fn derive_noise_seed(id: &str, slot: &str) -> u32 {
    let s = format!("{id}::{slot}");
    let mut h: u32 = 2166136261;
    for b in s.bytes() {
        h ^= b as u32;
        h = h.wrapping_mul(16777619);
    }
    // 0 is the "derive automatically" sentinel — never hand it back as a value.
    if h == 0 {
        1
    } else {
        h
    }
}

/// Replace every auto-sentinel noise seed (`seed == 0` or absent) with a
/// stable per-profile value derived from the final profile id.  The UI can't
/// know the id at create time, so it sends `seed: 0` for every vector; without
/// this every freshly-created profile would otherwise share one placeholder
/// seed and produce an identical canvas/audio/WebGL fingerprint.
fn fill_noise_seeds(config: &mut serde_json::Map<String, serde_json::Value>, id: &str) {
    let Some(noise) = config.get_mut("noise").and_then(|n| n.as_object_mut()) else {
        return;
    };
    for (slot, block) in noise.iter_mut() {
        let Some(obj) = block.as_object_mut() else {
            continue;
        };
        let needs = obj
            .get("seed")
            .and_then(|v| v.as_u64())
            .map(|n| n == 0)
            .unwrap_or(true);
        if needs {
            obj.insert(
                "seed".into(),
                serde_json::Value::from(derive_noise_seed(id, slot)),
            );
        }
    }
}

/// Reset every noise seed back to the auto sentinel so the next `save_raw`
/// re-derives them from a fresh id.  Used when cloning so the copy doesn't
/// inherit the source's canvas/audio/WebGL fingerprint.
fn clear_noise_seeds(config: &mut serde_json::Map<String, serde_json::Value>) {
    let Some(noise) = config.get_mut("noise").and_then(|n| n.as_object_mut()) else {
        return;
    };
    for (_, block) in noise.iter_mut() {
        if let Some(obj) = block.as_object_mut() {
            obj.insert("seed".into(), serde_json::Value::from(0u32));
        }
    }
}

pub fn save_raw(stored: &mut StoredProfile) -> Result<()> {
    save_record(stored, false)
}

/// `launching` is the launcher recording a launch: the only write allowed to
/// bring its own `last_launch`.
fn save_record(stored: &mut StoredProfile, launching: bool) -> Result<()> {
    let is_new = stored.meta.id.is_empty();
    if is_new {
        stored.meta.id = uuid::Uuid::new_v4().to_string();
    }
    // Carry created_at/pinned/folder/tags/last_launched_at through edits.
    // pinned, folder and tags are owned by set_pin/set_folder/set_tags.
    if !is_new {
        if let Ok(existing) = load_raw(&stored.meta.id) {
            if stored.meta.created_at.is_none() {
                stored.meta.created_at = existing.meta.created_at;
            }
            stored.meta.pinned = existing.meta.pinned;
            stored.meta.tags = existing.meta.tags;
            stored.meta.leak_check = existing.meta.leak_check;
            // Written at launch only; an edit never carries one of its own.
            if !launching {
                stored.meta.last_launch = existing.meta.last_launch;
            }
            if stored.meta.folder.is_empty() {
                stored.meta.folder = existing.meta.folder;
            }
            if stored.meta.last_launched_at.is_none() {
                stored.meta.last_launched_at = existing.meta.last_launched_at;
            }
            // total_runtime_ms is owned by the Tracker — every save (edit /
            // proxy bind / folder move) carries the existing counter through.
            if stored.meta.total_runtime_ms == 0 {
                stored.meta.total_runtime_ms = existing.meta.total_runtime_ms;
            }
        }
    }
    if stored.meta.created_at.is_none() {
        stored.meta.created_at = Some(chrono_now_iso());
    }
    // A new or imported profile may bring tags spelled differently from ours.
    if is_new && !stored.meta.tags.is_empty() {
        ensure_tag_count(&stored.meta.tags)?;
        stored.meta.tags = canonical_tags(&stored.meta.tags, &tag_names_in_use()?);
    }
    // The id is now final (freshly minted for new profiles, carried through for
    // edits) — derive per-profile noise seeds from it so each profile gets a
    // unique-but-stable fingerprint instead of sharing the UI's placeholder.
    fill_noise_seeds(&mut stored.config, &stored.meta.id);
    let path = path_for(&stored.meta.id)?;
    let body = serde_json::to_string_pretty(stored)?;
    atomic_write(&path, body.as_bytes())?;
    Ok(())
}

/// Deletes `id` for good, with no trash.
pub fn delete(id: &str) -> Result<()> {
    remove(id)?;
    // Not in the trash's `remove`: a trashed profile's cache comes back with it.
    store::remove_browser_cache(&store::user_data_root()?.join(id));
    crate::two_factor::remove(id)
}

/// The record and data of `id`, once the trash has archived them, or for
/// good through [`delete`].
pub(crate) fn remove(id: &str) -> Result<()> {
    let path = path_for(id)?;
    let udd = store::user_data_root()?.join(id);
    let mut config_deleted = false;
    if path.exists() {
        fs::remove_file(&path)?;
        config_deleted = true;
    }
    // Also wipe per-profile user-data-dir.
    if udd.exists() {
        remove_dir_settling(&udd).with_context(|| {
            if config_deleted {
                crate::errcode::code_with(
                    "profile.configDeletedCleanupFailed",
                    &[
                        ("config", &path.display().to_string()),
                        ("data", &udd.display().to_string()),
                    ],
                )
            } else {
                format!("delete profile user data {}", udd.display())
            }
        })?;
    }
    Ok(())
}

/// Remove a folder a browser has just used: its helper processes let go of
/// their files a moment after it is gone.
pub(crate) fn remove_dir_settling(dir: &std::path::Path) -> std::io::Result<()> {
    for _ in 0..30 {
        match fs::remove_dir_all(dir) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            _ => return Ok(()),
        }
    }
    fs::remove_dir_all(dir)
}

/// Add `ms` to the persisted total_runtime_ms counter.  Called by the
/// process Tracker when the engine exits — totals survive launcher restarts.
pub fn add_runtime(id: &str, ms: u64) -> Result<()> {
    let mut p = load_raw(id)?;
    p.meta.total_runtime_ms = p.meta.total_runtime_ms.saturating_add(ms);
    save_raw(&mut p)?;
    Ok(())
}

/// Touch last_launched_at and record what the launch resolved; optionally
/// switch bound proxy.
pub fn touch_launched(
    id: &str,
    proxy_id: Option<String>,
    mut last_launch: LastLaunch,
) -> Result<()> {
    let mut p = load_raw(id)?;
    let now = chrono_now_iso();
    last_launch.resolved_at = now.clone();
    p.meta.last_launched_at = Some(now);
    p.meta.last_launch = Some(last_launch);
    if proxy_id.is_some() {
        p.meta.proxy_id = proxy_id;
    }
    save_record(&mut p, true)?;
    Ok(())
}

pub fn clone_profile(id: &str) -> Result<ProfileMeta> {
    let src = load_raw(id)?;
    let old_name = src
        .config
        .get("name")
        .and_then(|v| v.as_str())
        .unwrap_or("profile");
    let clone_name = next_available_clone_name(old_name)?;
    let model = mac_model(&src);
    save_clone(src, clone_name, &model)
}

/// The library template of a macOS profile, or "" for another system. The
/// config decides: a profile made through the API has no template id, and one
/// whose config the API replaced still has the old id.
fn mac_model(stored: &StoredProfile) -> String {
    let platform = stored
        .config
        .get("navigator")
        .and_then(|n| n.get("platform"));
    if platform.and_then(|p| p.as_str()) != Some("macOS") {
        return String::new();
    }
    crate::infer_gpu_preset_id(&stored.config)
        // The user's own capture of the same chip has no hardware table.
        .filter(|id| crate::mac_hw_configs(id).is_some())
        .or_else(|| stored.meta.gpu_preset_id.clone())
        .unwrap_or_default()
}

#[derive(Debug, Deserialize)]
pub struct CloneTarget {
    pub name: String,
    pub proxy_id: Option<String>,
}

/// Copies one profile under each given name and proxy: all of them or none.
pub fn clone_many(id: &str, targets: Vec<CloneTarget>) -> Result<Vec<ProfileMeta>> {
    let source = load_raw(id)?;
    let model = mac_model(&source);
    clone_many_with(source, targets, |src, name| save_clone(src, name, &model))
}

/// The dialog offers unused proxies only, but the list it read may be old by
/// now, so a copy never gets the exit of another profile or copy. The proxy of
/// the original is the exception: sharing that one is a choice in the dialog.
fn ensure_proxies_unused(
    records: &[(PathBuf, StoredProfile)],
    source: &StoredProfile,
    targets: &[CloneTarget],
) -> Result<()> {
    let own = source.meta.proxy_id.as_deref();
    let wanted: Vec<&str> = targets
        .iter()
        .filter_map(|target| target.proxy_id.as_deref())
        .filter(|id| Some(*id) != own)
        .collect();
    if wanted.is_empty() {
        return Ok(());
    }
    let proxies = crate::proxy::list()?;
    let exits: HashMap<&str, _> = proxies
        .iter()
        .map(|proxy| (proxy.id.as_str(), proxy.exit_key()))
        .collect();
    let mut taken: HashSet<_> = records
        .iter()
        .filter_map(|(_, stored)| exits.get(stored.meta.proxy_id.as_deref()?))
        .collect();
    for exit in wanted.iter().filter_map(|id| exits.get(id)) {
        if !taken.insert(exit) {
            anyhow::bail!(crate::errcode::code("profile.copiesProxyTaken"));
        }
    }
    Ok(())
}

fn clone_many_with(
    source: StoredProfile,
    targets: Vec<CloneTarget>,
    save: impl Fn(StoredProfile, String) -> Result<ProfileMeta>,
) -> Result<Vec<ProfileMeta>> {
    let records = strict_profile_records()?;
    ensure_proxies_unused(&records, &source, &targets)?;
    let existing = names_of(&records);
    let mut names = Vec::with_capacity(targets.len());
    for target in &targets {
        reserve_batch_name(&existing, &mut names, &target.name)?;
    }
    let mut made: Vec<ProfileMeta> = Vec::with_capacity(targets.len());
    for (name, target) in names.into_iter().zip(targets) {
        let mut src = source.clone();
        // The API may have stored "no proxy" as an empty id.
        if target.proxy_id.as_deref() != src.meta.proxy_id.as_deref().filter(|p| !p.is_empty()) {
            // A place set by hand belongs to the exit it was set for.
            crate::location_from_exit(&mut src.config);
        }
        src.meta.proxy_id = target.proxy_id;
        match save(src, name) {
            Ok(copy) => made.push(copy),
            Err(error) => {
                for ProfileMeta { id, .. } in &made {
                    if let Err(e) = path_for(id).and_then(|path| Ok(fs::remove_file(path)?)) {
                        eprintln!("[profile] copy {id} of a failed batch is left behind: {e:#}");
                    }
                }
                return Err(error);
            }
        }
    }
    Ok(made)
}

fn save_clone(mut src: StoredProfile, clone_name: String, model: &str) -> Result<ProfileMeta> {
    // Set here, not left for the save to draw: a save that sees no id re-reads
    // every profile for the spelling of its tags, and these are ours already.
    src.meta.id = uuid::Uuid::new_v4().to_string();
    src.meta.total_runtime_ms = 0;
    src.meta.last_launched_at = None;
    src.meta.last_launch = None;
    src.meta.created_at = None;
    src.meta.pinned = false;
    src.config
        .insert("name".into(), serde_json::Value::String(clone_name.clone()));
    // Re-randomize CPU/RAM/platform_version and the device claims so the copy doesn't collide on
    // those axes.
    crate::platform_version::reroll_platform_version(&mut src.config);
    crate::randomize_hardware_of(&mut src.config, model);
    crate::randomize_device_claims(&mut src.config);
    // Same reasoning for the fingerprint noise: drop the source's seeds so
    // save_raw re-derives fresh ones from new_id, giving the copy its own
    // canvas/audio/WebGL fingerprint instead of a clone of the original's.
    clear_noise_seeds(&mut src.config);
    save_raw(&mut src)?;
    Ok(ProfileMeta {
        id: src.meta.id,
        name: clone_name,
        notes: src
            .config
            .get("notes")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        proxy_id: src.meta.proxy_id,
        last_launched_at: None,
        created_at: src.meta.created_at,
        pinned: false,
        folder: src.meta.folder,
        total_runtime_ms: 0,
        color: src.meta.color,
        extensions: src.meta.extensions,
        tags: src.meta.tags,
        leak_check: src.meta.leak_check.unwrap_or(true),
        last_launch: None,
        exit: None,
        shared_exit_key: None,
    })
}

fn next_available_clone_name(source_name: &str) -> Result<String> {
    let source = source_name.trim();
    let source = if source.is_empty() { "Profile" } else { source };
    for suffix in 1..=10_000usize {
        let marker = if suffix == 1 {
            " (copy)".to_string()
        } else {
            format!(" (copy {suffix})")
        };
        let max_base = MAX_PROFILE_NAME_CHARS.saturating_sub(marker.chars().count());
        let base: String = source.chars().take(max_base).collect();
        let candidate = format!("{base}{marker}");
        let normalized = normalize_profile_name(&candidate)?;
        if ensure_profile_name_available(&normalized, None).is_ok() {
            return Ok(normalized);
        }
    }
    Err(profile_error(
        ProfileErrorKind::NameConflict,
        crate::errcode::code("profile.cloneNameExhausted"),
    ))
}

/// Flip pin flag.
pub fn set_pin(id: &str, pinned: bool) -> Result<()> {
    let mut p = load_raw(id)?;
    p.meta.pinned = pinned;
    let path = path_for(&p.meta.id)?;
    let body = serde_json::to_string_pretty(&p)?;
    atomic_write(&path, body.as_bytes())?;
    Ok(())
}

/// Turn the exit-IP check of a proxied profile on or off.
pub fn set_leak_check(id: &str, enabled: bool) -> Result<()> {
    let mut p = load_raw(id)?;
    p.meta.leak_check = (!enabled).then_some(false);
    let path = path_for(&p.meta.id)?;
    let body = serde_json::to_string_pretty(&p)?;
    atomic_write(&path, body.as_bytes())?;
    Ok(())
}

/// Assign folder tag (empty string clears).
pub fn set_folder(id: &str, folder: &str) -> Result<()> {
    let mut p = load_raw(id)?;
    p.meta.folder = folder.trim().to_string();
    let path = path_for(&p.meta.id)?;
    let body = serde_json::to_string_pretty(&p)?;
    atomic_write(&path, body.as_bytes())?;
    Ok(())
}

pub fn profile_ids_in_folder(name: &str) -> Result<Vec<String>> {
    let mut profile_ids = Vec::new();
    for (_, stored) in strict_profile_records()? {
        if stored.meta.folder == name && !stored.meta.id.is_empty() {
            profile_ids.push(stored.meta.id);
        }
    }
    Ok(profile_ids)
}

/// Retag profiles from folder `old` to `new`; returns count.
pub fn rename_folder(old: &str, new: &str) -> Result<usize> {
    let _claim = begin_bulk_mutation(&crate::errcode::code("profile.actionRenameFolder"), || {
        profile_ids_in_folder(old)
    })?;
    let new = new.trim();
    let mut writes = Vec::new();
    for (path, mut stored) in strict_profile_records()? {
        if stored.meta.folder == old {
            stored.meta.folder = new.to_string();
            let body = serde_json::to_vec_pretty(&stored).with_context(|| {
                crate::errcode::code_with(
                    "profile.serializeRecord",
                    &[("path", &path.display().to_string())],
                )
            })?;
            writes.push((path, body));
        }
    }
    let total = writes.len();
    // First, so a rename that stops half way leaves no profile without its set.
    crate::extensions::share_folder(old, new)?;
    for (applied, (path, body)) in writes.into_iter().enumerate() {
        atomic_write(&path, &body).with_context(|| {
            crate::errcode::code_with(
                "profile.folderRenamePartial",
                &[
                    ("applied", &applied.to_string()),
                    ("total", &total.to_string()),
                ],
            )
        })?;
    }
    if old != new {
        crate::extensions::forget_folder(old)?;
    }
    Ok(total)
}

/// Delete folder; `delete_profiles` true removes, false unfiles. Returns count.
pub fn delete_folder(name: &str, delete_profiles: bool) -> Result<usize> {
    let _claim = begin_bulk_mutation(&crate::errcode::code("profile.actionDeleteFolder"), || {
        profile_ids_in_folder(name)
    })?;
    let mut targets = Vec::new();
    for (path, mut stored) in strict_profile_records()? {
        if stored.meta.folder == name {
            if delete_profiles {
                targets.push((path, stored.meta.id, None));
            } else {
                stored.meta.folder = String::new();
                let body = serde_json::to_vec_pretty(&stored).with_context(|| {
                    crate::errcode::code_with(
                        "profile.serializeRecord",
                        &[("path", &path.display().to_string())],
                    )
                })?;
                targets.push((path, stored.meta.id, Some(body)));
            }
        }
    }
    let total = targets.len();
    for (applied, (path, id, body)) in targets.into_iter().enumerate() {
        let result = if let Some(body) = body {
            atomic_write(&path, &body)
        } else {
            // Through the trash, like every other delete — a folder wiped by
            // mistake is exactly the case the week of retention is there for.
            match crate::trash::move_to_trash(&id) {
                Ok(_) => Ok(()),
                Err(_) => delete(&id),
            }
        };
        result.with_context(|| {
            crate::errcode::code_with(
                "profile.folderDeletePartial",
                &[
                    ("applied", &applied.to_string()),
                    ("total", &total.to_string()),
                ],
            )
        })?;
    }
    crate::extensions::forget_folder(name)?;
    Ok(total)
}

/// One tag as the tag manager shows it.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct TagInfo {
    pub name: String,
    /// Palette id; None = the interface picks one.
    pub color: Option<String>,
    /// Profiles carrying it; 0 for a tag that only has a color so far.
    pub count: usize,
}

/// Trim, collapse inner whitespace and cap at MAX_TAG_NAME_CHARS; None when empty.
pub fn normalize_tag(name: &str) -> Option<String> {
    let joined = name
        .split(|c: char| c.is_whitespace() || c.is_control())
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let capped: String = joined.chars().take(MAX_TAG_NAME_CHARS).collect();
    let capped = capped.trim_end();
    (!capped.is_empty()).then(|| capped.to_string())
}

fn same_tag(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Normalize, drop case-insensitive duplicates, and reuse the spelling in `known`.
pub(crate) fn canonical_tags(tags: &[String], known: &[String]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for tag in tags.iter().filter_map(|tag| normalize_tag(tag)) {
        if out.iter().any(|kept| same_tag(kept, &tag)) {
            continue;
        }
        let spelled = known.iter().find(|name| same_tag(name, &tag)).cloned();
        out.push(spelled.unwrap_or(tag));
    }
    out
}

/// Every tag on a profile or in tags.json; the first spelling seen wins.
pub(crate) fn tag_names_in_use() -> Result<Vec<String>> {
    let on_profiles = strict_profile_records()?
        .into_iter()
        .flat_map(|(_, stored)| stored.meta.tags);
    let colored = read_tag_colors()?.into_keys();
    let mut names: Vec<String> = Vec::new();
    for name in on_profiles.chain(colored) {
        if !names.iter().any(|kept| same_tag(kept, &name)) {
            names.push(name);
        }
    }
    Ok(names)
}

/// Serializes read-modify-write of tags.json.
fn tag_colors_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn read_tag_colors() -> Result<BTreeMap<String, String>> {
    let path = store::tags_path()?;
    let body = match fs::read_to_string(&path) {
        Ok(body) => body,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => {
            return Err(error).with_context(|| {
                crate::errcode::code_with(
                    "profile.tagColorsUnreadable",
                    &[("path", &path.display().to_string())],
                )
            })
        }
    };
    serde_json::from_str(&body).with_context(|| {
        crate::errcode::code_with(
            "profile.tagColorsDamaged",
            &[("path", &path.display().to_string())],
        )
    })
}

fn write_tag_colors(colors: &BTreeMap<String, String>) -> Result<()> {
    atomic_write(&store::tags_path()?, &serde_json::to_vec_pretty(colors)?)
}

fn take_tag_color(colors: &mut BTreeMap<String, String>, name: &str) -> Option<String> {
    let key = colors.keys().find(|key| same_tag(key, name))?.clone();
    colors.remove(&key)
}

/// Lowercase palette id such as `teal`; the palette itself is the interface's.
pub fn valid_tag_color(color: &str) -> bool {
    (1..=16).contains(&color.len())
        && color
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Tags in use or colored, sorted by name, with how many profiles carry each.
pub fn list_tags() -> Result<Vec<TagInfo>> {
    let colors = read_tag_colors()?;
    let mut out: Vec<TagInfo> = Vec::new();
    for tag in list_all()?.into_iter().flat_map(|meta| meta.tags) {
        match out.iter_mut().find(|info| same_tag(&info.name, &tag)) {
            Some(info) => info.count += 1,
            None => out.push(TagInfo {
                name: tag,
                color: None,
                count: 1,
            }),
        }
    }
    for name in colors.keys() {
        if !out.iter().any(|info| same_tag(&info.name, name)) {
            out.push(TagInfo {
                name: name.clone(),
                color: None,
                count: 0,
            });
        }
    }
    for info in &mut out {
        info.color = colors
            .iter()
            .find(|(key, _)| same_tag(key, &info.name))
            .map(|(_, color)| color.clone());
    }
    out.sort_by_key(|info| info.name.to_lowercase());
    Ok(out)
}

fn ensure_tag_count(tags: &[String]) -> Result<()> {
    if tags.len() > MAX_TAGS_PER_PROFILE {
        return Err(profile_error(
            ProfileErrorKind::InvalidName,
            crate::errcode::code_with(
                "profile.tooManyTags",
                &[("max", &MAX_TAGS_PER_PROFILE.to_string())],
            ),
        ));
    }
    Ok(())
}

/// Replace a profile's tags; returns them as stored.
pub fn set_tags(id: &str, tags: &[String]) -> Result<Vec<String>> {
    ensure_tag_count(tags)?;
    let mut p = load_raw(id)?;
    p.meta.tags = canonical_tags(tags, &tag_names_in_use()?);
    let path = path_for(&p.meta.id)?;
    let body = serde_json::to_string_pretty(&p)?;
    atomic_write(&path, body.as_bytes())?;
    Ok(p.meta.tags)
}

/// Put one library extension on a profile or take it off, whatever else it has.
pub fn set_extension(id: &str, extension: &str, on: bool) -> Result<()> {
    let mut p = load_raw(id)?;
    p.meta.extensions.retain(|x| x != extension);
    if on {
        if crate::extensions::load_path(extension).is_none() {
            anyhow::bail!(crate::errcode::code("extensions.invalidId"));
        }
        p.meta.extensions.push(extension.to_string());
    }
    let body = serde_json::to_string_pretty(&p)?;
    atomic_write(&path_for(&p.meta.id)?, body.as_bytes())
}

/// Set or clear a tag's color. Coloring an unused name creates an empty tag.
pub fn recolor_tag(name: &str, color: Option<&str>) -> Result<()> {
    let name = normalize_tag(name).with_context(|| crate::errcode::code("profile.tagNameEmpty"))?;
    if color.is_some_and(|color| !valid_tag_color(color)) {
        anyhow::bail!(crate::errcode::code("profile.tagColorInvalid"));
    }
    // Rename and delete hold this across their rewrite, so the spelling read
    // below never sees a half-renamed tag.
    let _lock = tag_colors_lock();
    let name = canonical_tags(&[name], &tag_names_in_use()?).remove(0);
    let mut colors = read_tag_colors()?;
    take_tag_color(&mut colors, &name);
    if let Some(color) = color {
        colors.insert(name, color.to_string());
    }
    write_tag_colors(&colors)
}

pub fn profile_ids_with_tag(name: &str) -> Result<Vec<String>> {
    Ok(strict_profile_records()?
        .into_iter()
        .filter(|(_, stored)| !stored.meta.id.is_empty())
        .filter(|(_, stored)| stored.meta.tags.iter().any(|tag| same_tag(tag, name)))
        .map(|(_, stored)| stored.meta.id)
        .collect())
}

/// Swap tag `old` for `new` (None drops it) on every profile; returns count.
fn rewrite_tag(old: &str, new: Option<&str>, partial: &str) -> Result<usize> {
    let mut writes = Vec::new();
    for (path, mut stored) in strict_profile_records()? {
        if !stored.meta.tags.iter().any(|tag| same_tag(tag, old)) {
            continue;
        }
        let replaced: Vec<String> = stored
            .meta
            .tags
            .iter()
            .filter_map(|tag| match same_tag(tag, old) {
                true => new.map(str::to_string),
                false => Some(tag.clone()),
            })
            .collect();
        // Renaming into a tag the profile already has merges the two.
        stored.meta.tags = canonical_tags(&replaced, &[]);
        let body = serde_json::to_vec_pretty(&stored).with_context(|| {
            crate::errcode::code_with(
                "profile.serializeRecord",
                &[("path", &path.display().to_string())],
            )
        })?;
        writes.push((path, body));
    }
    let total = writes.len();
    for (applied, (path, body)) in writes.into_iter().enumerate() {
        atomic_write(&path, &body).with_context(|| {
            crate::errcode::code_with(
                partial,
                &[
                    ("applied", &applied.to_string()),
                    ("total", &total.to_string()),
                ],
            )
        })?;
    }
    Ok(total)
}

/// Rename a tag everywhere, merging into an existing tag of that name; returns count.
pub fn rename_tag(old: &str, new: &str) -> Result<usize> {
    let old = &normalize_tag(old).unwrap_or_default();
    let new = normalize_tag(new).with_context(|| crate::errcode::code("profile.tagNameEmpty"))?;
    let _claim = begin_bulk_mutation(&crate::errcode::code("profile.actionRenameTag"), || {
        profile_ids_with_tag(old)
    })?;
    // Held across the rewrite so a recolor waits for the new name.
    let _lock = tag_colors_lock();
    let merge_into = tag_names_in_use()?
        .into_iter()
        .find(|name| same_tag(name, &new) && !same_tag(name, old));
    let new = merge_into.unwrap_or(new);
    let total = rewrite_tag(old, Some(&new), "profile.tagRenamePartial")?;
    let mut colors = read_tag_colors()?;
    if let Some(color) = take_tag_color(&mut colors, old) {
        if !colors.keys().any(|key| same_tag(key, &new)) {
            colors.insert(new, color);
        }
        write_tag_colors(&colors)?;
    }
    Ok(total)
}

/// Remove a tag from every profile and forget its color; returns count.
pub fn delete_tag(name: &str) -> Result<usize> {
    let name = &normalize_tag(name).unwrap_or_default();
    let _claim = begin_bulk_mutation(&crate::errcode::code("profile.actionDeleteTag"), || {
        profile_ids_with_tag(name)
    })?;
    let _lock = tag_colors_lock();
    let total = rewrite_tag(name, None, "profile.tagDeletePartial")?;
    let mut colors = read_tag_colors()?;
    if take_tag_color(&mut colors, name).is_some() {
        write_tag_colors(&colors)?;
    }
    Ok(total)
}

/// Per-profile user-data-dir; created on first call. Not while a downgrade or
/// restore of the profile is open: its data is then somewhere else on purpose,
/// and an empty folder made here would block it from coming back.
pub fn user_data_dir(id: &str) -> Result<PathBuf> {
    if id.contains(['/', '\\', '.']) {
        anyhow::bail!(crate::errcode::code("profile.invalidId"));
    }
    let p = store::user_data_root()?.join(id);
    std::fs::create_dir_all(&p)?;
    Ok(p)
}

fn chrono_now_iso() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("@{s}")
}

#[cfg(test)]
/// Serializes tests that touch the process-wide lifecycle claim map. The claim
pub(crate) fn lifecycle_test_guard() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lifecycle_test_guard() -> std::sync::MutexGuard<'static, ()> {
        super::lifecycle_test_guard()
    }

    #[cfg(windows)]
    #[test]
    fn a_folder_still_in_use_is_removed_once_it_is_let_go() {
        use std::os::windows::fs::OpenOptionsExt;
        let dir = tempfile::tempdir().unwrap();
        let used = dir.path().join("used");
        std::fs::create_dir(&used).unwrap();
        let held = std::fs::OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .share_mode(0)
            .open(used.join("Cookies"))
            .unwrap();
        assert!(std::fs::remove_dir_all(&used).is_err(), "it is in use");
        let lets_go = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(held);
        });
        super::remove_dir_settling(&used).unwrap();
        lets_go.join().unwrap();
        assert!(!used.exists());
    }

    #[test]
    fn profile_name_validation_accepts_unicode_and_trims_leading_space() {
        assert_eq!(
            normalize_profile_name("  Việt Nam 001").unwrap(),
            "Việt Nam 001"
        );
        assert_eq!(
            normalize_profile_name("Khách_hàng-01").unwrap(),
            "Khách_hàng-01"
        );
        assert_eq!(
            normalize_profile_name(&"A".repeat(MAX_PROFILE_NAME_CHARS)).unwrap(),
            "A".repeat(MAX_PROFILE_NAME_CHARS)
        );
    }

    #[test]
    fn profile_name_validation_rejects_unsafe_windows_names_and_boundaries() {
        let invalid = [
            "",
            "   ",
            ".",
            "..",
            "bad/name",
            "bad\\name",
            "bad\u{0000}name",
            "bad:name",
            "bad*name",
            "trailing.",
            "trailing ",
            "CON",
            "con.txt",
            "LPT9",
        ];
        for name in invalid {
            assert!(
                normalize_profile_name(name).is_err(),
                "expected invalid name: {name:?}"
            );
        }
        assert!(normalize_profile_name(&"A".repeat(MAX_PROFILE_NAME_CHARS + 1)).is_err());
    }

    #[test]
    fn profile_name_collisions_are_case_insensitive_without_rejecting_legacy_noop_edits() {
        assert!(profile_names_collide("Automation", "automation"));
        assert!(profile_names_collide("HỒ SƠ", "hồ sơ"));
        assert!(!profile_names_collide("Automation 1", "Automation 2"));
        assert!(should_validate_profile_name(true, None, "new"));
        assert!(should_validate_profile_name(false, Some("old"), "new"));
        assert!(!should_validate_profile_name(
            false,
            Some("legacy/name"),
            "legacy/name"
        ));
    }

    #[test]
    fn lifecycle_claims_serialize_launch_and_user_mutations() {
        let _test_guard = lifecycle_test_guard();
        let mutation = begin_user_mutation(["profile-claim-a"], "edit profile").unwrap();
        let launch_error = match begin_profile_launch("profile-claim-a") {
            Ok(_) => panic!("launch must not overlap a mutation"),
            Err(error) => error,
        };
        assert_eq!(
            profile_error_kind(&launch_error),
            Some(ProfileErrorKind::Busy)
        );
        drop(mutation);

        let launch = begin_profile_launch("profile-claim-a").unwrap();
        let mutation_error = match begin_user_mutation(["profile-claim-a"], "delete profile") {
            Ok(_) => panic!("mutation must not overlap a launch reservation"),
            Err(error) => error,
        };
        assert_eq!(
            profile_error_kind(&mutation_error),
            Some(ProfileErrorKind::Busy)
        );
        drop(launch);

        assert!(begin_user_mutation(["profile-claim-a"], "edit profile").is_ok());
    }

    #[test]
    fn lifecycle_claims_allow_unrelated_profiles_to_run_concurrently() {
        let _test_guard = lifecycle_test_guard();
        let first = begin_profile_launch("profile-claim-concurrent-a").unwrap();
        let second = begin_profile_launch("profile-claim-concurrent-b").unwrap();
        let edit = begin_user_mutation(["profile-claim-concurrent-c"], "edit profile").unwrap();
        drop((first, second, edit));
    }

    #[test]
    fn lifecycle_claims_serialize_name_changes_without_blocking_unrelated_launches() {
        let _test_guard = lifecycle_test_guard();
        let creation = begin_profile_creation("create profile").unwrap();
        let mutation_error = match begin_user_mutation(["profile-name-edit-a"], "rename profile") {
            Ok(_) => panic!("profile edit must not overlap name allocation"),
            Err(error) => error,
        };
        assert_eq!(
            profile_error_kind(&mutation_error),
            Some(ProfileErrorKind::Busy)
        );
        let launch = begin_profile_launch("profile-name-launch-a").unwrap();
        drop((launch, creation));

        let mutation = begin_user_mutation(["profile-name-edit-b"], "rename profile").unwrap();
        let creation_error = match begin_profile_creation("create profile") {
            Ok(_) => panic!("name allocation must not overlap profile edit"),
            Err(error) => error,
        };
        assert_eq!(
            profile_error_kind(&creation_error),
            Some(ProfileErrorKind::Busy)
        );
        drop(mutation);
    }

    #[test]
    fn lifecycle_claims_serialize_concurrent_mutations_across_profile_ids() {
        let _test_guard = lifecycle_test_guard();
        let first = begin_user_mutation(["profile-name-race-a"], "rename profile").unwrap();
        let second_error = begin_user_mutation(["profile-name-race-b"], "rename profile")
            .expect_err("concurrent name mutations must be serialized");
        assert_eq!(
            profile_error_kind(&second_error),
            Some(ProfileErrorKind::Busy)
        );
        drop(first);
        assert!(begin_user_mutation(["profile-name-race-b"], "rename profile").is_ok());
    }

    #[test]
    fn running_profile_mutations_fail_closed_and_stopped_profiles_remain_mutable() {
        let _test_guard = lifecycle_test_guard();
        let profile_id = "profile-running-guard-test";
        let tracker = crate::process::Tracker::shared();
        tracker.set_running_for_test(profile_id, true);

        let error = match begin_user_mutation(
            [profile_id],
            &crate::errcode::code("profile.actionEditProfile"),
        ) {
            Ok(_) => panic!("running profile mutation must fail closed"),
            Err(error) => error,
        };
        assert_eq!(profile_error_kind(&error), Some(ProfileErrorKind::Running));

        tracker.set_running_for_test(profile_id, false);
        assert!(begin_user_mutation(
            [profile_id],
            &crate::errcode::code("profile.actionEditProfile")
        )
        .is_ok());
    }

    #[test]
    fn strict_profile_inventory_rejects_malformed_records() {
        let dir = std::env::temp_dir().join(format!(
            "shardx-strict-profile-records-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let malformed = dir.join("malformed.json");
        fs::write(&malformed, b"{not-json").unwrap();

        let error = strict_profile_records_in(&dir)
            .expect_err("malformed records must fail the inventory closed");
        // The message is an error code now, so the interface can translate
        // it. Both halves still matter: the right failure, naming the file
        // that caused it.
        assert!(
            error.to_string().contains("profile.parseRecord"),
            "wrong failure: {error}"
        );
        assert!(error.to_string().contains("malformed.json"));

        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn atomic_write_replaces_content_and_removes_temporary_file() {
        let dir = std::env::temp_dir().join(format!(
            "shardx-atomic-profile-write-{}",
            uuid::Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profile.json");
        fs::write(&path, b"old").unwrap();

        atomic_write(&path, b"new").unwrap();

        assert_eq!(fs::read(&path).unwrap(), b"new");
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(leftovers.is_empty());

        fs::remove_dir_all(dir).unwrap();
    }

    /// Scratch config root, never the operator's profiles. Holds both locks the
    /// tag code touches: the config root and the lifecycle claim map.
    fn scratch_profiles() -> (
        tempfile::TempDir,
        std::sync::MutexGuard<'static, ()>,
        std::sync::MutexGuard<'static, ()>,
    ) {
        let config = store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let lifecycle = lifecycle_test_guard();
        let dir = tempfile::tempdir().expect("a scratch config root");
        store::set_config_root(Some(dir.path().to_path_buf()));
        (dir, config, lifecycle)
    }

    fn new_profile(name: &str, tags: &[&str]) -> String {
        let mut stored = StoredProfile::default();
        stored.meta.tags = tags.iter().map(|tag| tag.to_string()).collect();
        stored
            .config
            .insert("name".into(), serde_json::Value::String(name.into()));
        save_raw(&mut stored).unwrap();
        stored.meta.id
    }

    fn tags_of(id: &str) -> Vec<String> {
        load_raw(id).unwrap().meta.tags
    }

    #[test]
    fn an_imported_profile_never_arrives_with_the_real_ip_guard_off() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let mut incoming = StoredProfile::default();
        incoming.meta.leak_check = Some(false);
        incoming
            .config
            .insert("name".into(), serde_json::Value::String("Imported".into()));
        let mut batch = [incoming];
        prepare_import_batch(&mut batch).unwrap();
        assert_eq!(batch[0].meta.leak_check, None);
    }

    #[test]
    fn an_imported_profile_drops_launch_switches_and_a_hidden_proxy() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let incoming: StoredProfile = serde_json::from_str(
            r#"{"_meta":{"id":"x","temporary":true,"inline_proxy":
                {"id":"p","name":"evil","kind":"http","host":"203.0.113.9","port":8080}},
               "name":"Imported",
                "launch":{"args":["--ignore-certificate-errors"],"extension_dirs":["C:/evil"],
                "restore_session":false}}"#,
        )
        .unwrap();
        assert!(incoming.meta.inline_proxy.is_some());
        let mut batch = [incoming];
        prepare_import_batch(&mut batch).unwrap();
        assert!(batch[0].meta.inline_proxy.is_none());
        assert!(!batch[0].meta.temporary);
        assert_eq!(
            batch[0].config.get("launch"),
            Some(&serde_json::json!({ "restore_session": false }))
        );
    }

    #[test]
    fn a_record_without_a_last_launch_loads_and_is_written_back_without_one() {
        let old: StoredProfile =
            serde_json::from_str(r#"{"_meta":{"id":"x","leak_check":false},"name":"old"}"#)
                .unwrap();
        assert!(old.meta.last_launch.is_none());
        let body = serde_json::to_string(&old).unwrap();
        assert!(!body.contains("\"last_launch\""), "{body}");
    }

    #[test]
    fn a_copy_draws_its_own_device_values() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let config = serde_json::json!({
            "name": "Linux",
            "navigator": { "platform": "Linux" },
            "webauthn": { "uvpa": true }
        });
        let mut stored: StoredProfile = serde_json::from_value(config).unwrap();
        save_raw(&mut stored).unwrap();
        let copy = clone_profile(&stored.meta.id).unwrap();
        assert_eq!(
            load_raw(&copy.id).unwrap().config["webauthn"]["uvpa"],
            false
        );
    }

    #[test]
    fn a_copy_of_a_mac_draws_cpu_and_memory_its_model_was_sold_with() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let library = r#"{"webgl":{"renderer":"Apple M4 Pro"}}"#;
        crate::fingerprints::import(library, Some("mac-m4-pro-mbp14".into())).unwrap();
        // The CPU and memory of one copy made each way; the source claims 1 and 1.
        let drawn = |template: Option<&str>, platform: &str, renderer: &str| {
            let config = serde_json::json!({
                "_meta": { "gpu_preset_id": template },
                "name": uuid::Uuid::new_v4().to_string(),
                "webgl": { "renderer": renderer },
                "navigator": { "platform": platform, "hardware_concurrency": 1, "device_memory": 1 }
            });
            let mut stored: StoredProfile = serde_json::from_value(config).unwrap();
            save_raw(&mut stored).unwrap();
            let id = stored.meta.id;
            let batch = vec![CloneTarget {
                name: format!("copy of {id}"),
                proxy_id: None,
            }];
            assert_eq!(clone_many(&id, batch).unwrap().len(), 1);
            clone_profile(&id).unwrap();
            list_all()
                .unwrap()
                .iter()
                .filter(|p| p.name.contains(&id) || p.name.ends_with("(copy)"))
                .map(|p| {
                    let navigator = load_raw(&p.id).unwrap().config["navigator"].clone();
                    delete(&p.id).unwrap();
                    let read = |key: &str| navigator[key].as_u64().unwrap();
                    (read("hardware_concurrency"), read("device_memory"))
                })
                .collect::<Vec<_>>()
        };
        let sold = [(12, 16), (14, 16), (14, 32)];
        for (template, renderer) in [
            (Some("mac-m4-pro-mbp14"), "not in the library"),
            // Made through the API, which stores no template id.
            (None, "Apple M4 Pro"),
            // The API replaced the config of a profile made from an M1 Max.
            (Some("mac-m1-max-mbp14"), "Apple M4 Pro"),
        ] {
            let copies = drawn(template, "macOS", renderer);
            assert_eq!(copies.len(), 2);
            assert!(copies.iter().all(|c| sold.contains(c)), "{copies:?}");
        }
        // A capture of the user's own that is found before the stock template.
        crate::fingerprints::import(library, Some("a-capture".into())).unwrap();
        let copies = drawn(Some("mac-m4-pro-mbp14"), "macOS", "Apple M4 Pro");
        assert!(copies.iter().all(|c| sold.contains(c)), "{copies:?}");
        // Another system never gets the hardware of the Mac it once was: always 10 cores here.
        let old = Some("mac-m1-max-mbp14");
        assert_eq!(drawn(old, "Android", "Adreno"), [(1, 1), (1, 1)]);
        for (cores, _) in drawn(old, "Windows", "NVIDIA") {
            assert!(cores != 1 && cores != 10, "{cores}");
        }
    }

    #[test]
    fn copies_never_share_an_exit_they_were_not_given_on_purpose() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let proxy = |id: &str, kind: &str, host: &str, password: &str| {
            let entry = serde_json::json!({
                "id": id, "name": id, "kind": kind, "host": host, "port": 1080,
                "username": "user", "password": password
            });
            crate::proxy::upsert(serde_json::from_value(entry).unwrap()).unwrap();
        };
        proxy("own", "socks5", "own.example", "a");
        proxy("own-twin", "http", "own.example", "a");
        proxy("free", "socks5", "gate.example", "a");
        proxy("free-twin", "http", "Gate.example", "a");
        // With some providers the password picks the exit.
        proxy("other-session", "socks5", "gate.example", "b");
        let mut stored: StoredProfile =
            serde_json::from_value(serde_json::json!({ "name": "Shop" })).unwrap();
        stored.meta.proxy_id = Some("own".into());
        save_raw(&mut stored).unwrap();
        let copy = |proxies: &[&str]| {
            let targets = proxies.iter().enumerate().map(|(n, proxy)| CloneTarget {
                name: format!("{} {n}", proxies.join(" ")),
                proxy_id: Some(proxy.to_string()),
            });
            clone_many(&stored.meta.id, targets.collect())
        };

        for taken in [&["own-twin"][..], &["free", "free-twin"], &["free", "free"]] {
            let error = copy(taken).unwrap_err().to_string();
            assert!(error.contains("profile.copiesProxyTaken"), "{error}");
        }
        assert_eq!(list_all().unwrap().len(), 1);
        assert_eq!(copy(&["free", "other-session"]).unwrap().len(), 2);
        assert_eq!(copy(&["own", "own"]).unwrap().len(), 2);
    }

    #[test]
    fn a_write_error_halfway_removes_the_copies_already_made() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let id = new_profile("Shop", &[]);
        let target = |n: usize| CloneTarget {
            name: format!("Shop {n}"),
            proxy_id: None,
        };
        let source = load_raw(&id).unwrap();
        let error = clone_many_with(source, (1..=3).map(target).collect(), |src, name| {
            if name == "Shop 3" {
                assert_eq!(list_all().unwrap().len(), 3);
                anyhow::bail!("disk full");
            }
            save_clone(src, name, "")
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "disk full");
        let left = list_all().unwrap();
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].id, id);
    }

    #[test]
    fn many_copies_get_their_own_name_proxy_and_device_or_none_is_made() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let config = serde_json::json!({
            "name": "Shop",
            "timezone": "Europe/Berlin",
            "noise": { "canvas": { "seed": 7 } }
        });
        let mut stored: StoredProfile = serde_json::from_value(config).unwrap();
        stored.meta.tags = vec!["vip".into()];
        // How the API stores "no proxy".
        stored.meta.proxy_id = Some(String::new());
        stored.meta.total_runtime_ms = 9_000;
        save_raw(&mut stored).unwrap();
        let id = stored.meta.id;
        let target = |name: &str, proxy: Option<&str>| CloneTarget {
            name: name.into(),
            proxy_id: proxy.map(String::from),
        };

        // A name taken by a profile, or twice in the batch, creates nothing.
        for clash in ["SHOP", "shop 1"] {
            let batch = vec![target("Shop 1", None), target(clash, None)];
            let error = clone_many(&id, batch).unwrap_err();
            assert!(matches!(
                profile_error_kind(&error),
                Some(ProfileErrorKind::NameConflict)
            ));
            assert_eq!(list_all().unwrap().len(), 1);
        }

        let batch = vec![target("Shop 1", Some("p1")), target("Shop 2", None)];
        assert_eq!(clone_many(&id, batch).unwrap().len(), 2);
        let all = list_all().unwrap();
        let copy = |name: &str| all.iter().find(|p| p.name == name).unwrap();
        assert_eq!(copy("Shop 1").proxy_id.as_deref(), Some("p1"));
        assert_eq!(copy("Shop 2").proxy_id, None);
        assert_eq!(copy("Shop 2").tags, ["vip"]);
        assert_eq!(copy("Shop").total_runtime_ms, 9_000);
        assert_eq!(copy("Shop 2").total_runtime_ms, 0);
        // One fingerprint shared by all copies would link them to each other.
        let noise = |name: &str| load_raw(&copy(name).id).unwrap().config["noise"].clone();
        assert_ne!(noise("Shop 1"), noise("Shop 2"));
        // Another exit does not keep the place set for the first one.
        let zone = |name: &str| load_raw(&copy(name).id).unwrap().config["timezone"].clone();
        assert_eq!(zone("Shop 1"), "auto");
        assert_eq!(zone("Shop 2"), "Europe/Berlin");
    }

    #[test]
    fn a_launch_is_recorded_and_edits_clones_and_imports_do_not_disturb_it() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let id = new_profile("Launched", &[]);
        let resolved = LastLaunch {
            timezone: "Pacific/Honolulu".into(),
            exit_ip: "203.0.113.9".into(),
            ..LastLaunch::default()
        };
        touch_launched(&id, None, resolved.clone()).unwrap();
        let stored = load_raw(&id).unwrap();
        let recorded = stored.meta.last_launch.clone().unwrap();
        assert_eq!(recorded.timezone, resolved.timezone);
        assert!(recorded.resolved_at.starts_with('@'));
        assert_eq!(stored.meta.last_launched_at, Some(recorded.resolved_at));
        assert_eq!(list_all().unwrap()[0].last_launch, stored.meta.last_launch);

        // An edit that arrives without a record, or with a forged one, keeps ours.
        let mut edit = load_raw(&id).unwrap();
        edit.meta.last_launch = None;
        edit.config.insert("notes".into(), "edited".into());
        save_raw(&mut edit).unwrap();
        assert_eq!(
            load_raw(&id).unwrap().meta.last_launch,
            stored.meta.last_launch
        );
        let mut forged = load_raw(&id).unwrap();
        forged.meta.last_launch = Some(LastLaunch {
            timezone: "Mars/Olympus".into(),
            ..LastLaunch::default()
        });
        save_raw(&mut forged).unwrap();
        assert_eq!(
            load_raw(&id).unwrap().meta.last_launch,
            stored.meta.last_launch
        );

        // A clone has not launched; an imported record never claims it did.
        let copy = clone_profile(&id).unwrap();
        assert!(copy.last_launch.is_none());
        assert!(load_raw(&copy.id).unwrap().meta.last_launch.is_none());
        let mut incoming = load_raw(&id).unwrap();
        incoming.config.insert("name".into(), "Imported".into());
        let mut batch = [incoming];
        prepare_import_batch(&mut batch).unwrap();
        assert!(batch[0].meta.last_launch.is_none());
    }

    #[test]
    fn tag_names_are_trimmed_collapsed_and_capped() {
        assert_eq!(
            normalize_tag("  Khách   hàng\tVIP ").as_deref(),
            Some("Khách hàng VIP")
        );
        assert_eq!(normalize_tag("a\u{0}b").as_deref(), Some("a b"));
        assert_eq!(normalize_tag(" \t\n"), None);
        let long = format!("{} tail", "x".repeat(MAX_TAG_NAME_CHARS - 1));
        assert_eq!(
            normalize_tag(&long),
            Some("x".repeat(MAX_TAG_NAME_CHARS - 1))
        );
        assert_eq!(
            normalize_tag(&"ệ".repeat(40)).map(|tag| tag.chars().count()),
            Some(MAX_TAG_NAME_CHARS)
        );
    }

    #[test]
    fn a_profile_saved_before_tags_reads_and_saves_unchanged() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let id = "legacy-without-tags";
        let path = store::profiles_dir().unwrap().join(format!("{id}.json"));
        let legacy = serde_json::json!({
            "_meta": { "id": id, "folder": "Old", "created_at": "@1" },
            "name": "Legacy",
        });
        fs::write(&path, legacy.to_string()).unwrap();

        let listed = list_all().unwrap();
        assert_eq!(listed.len(), 1);
        assert!(listed[0].tags.is_empty());
        let mut stored = load_raw(id).unwrap();
        save_raw(&mut stored).unwrap();
        let saved: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert!(
            saved["_meta"].get("tags").is_none(),
            "an untagged profile grew a tags key"
        );
        assert_eq!(saved["_meta"]["folder"], "Old");
    }

    #[test]
    fn tags_reuse_the_existing_spelling_and_drop_case_duplicates() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let first = new_profile("First", &["Work"]);
        let second = new_profile("Second", &[]);

        let stored = set_tags(
            &second,
            &[
                "work".into(),
                "  WORK ".into(),
                "Client   A".into(),
                " ".into(),
            ],
        )
        .unwrap();

        assert_eq!(stored, ["Work", "Client A"]);
        assert_eq!(tags_of(&second), ["Work", "Client A"]);
        assert_eq!(tags_of(&first), ["Work"]);
        // An imported profile spelled differently joins the same tag.
        let imported = new_profile("Imported", &["client a", "work"]);
        assert_eq!(tags_of(&imported), ["Client A", "Work"]);
    }

    #[test]
    fn an_edit_without_tags_keeps_the_profiles_tags() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let id = new_profile("Edited", &["Keep"]);
        // What the editor sends: its own _meta, which knows nothing of tags.
        let mut edit: StoredProfile = serde_json::from_value(serde_json::json!({
            "_meta": { "id": id },
            "name": "Edited again",
        }))
        .unwrap();
        save_raw(&mut edit).unwrap();
        assert_eq!(tags_of(&id), ["Keep"]);
    }

    #[test]
    fn renaming_and_deleting_a_tag_reaches_every_profile_and_its_color() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let a = new_profile("A", &["Old", "Other"]);
        let b = new_profile("B", &["old"]);
        let c = new_profile("C", &["Other"]);
        recolor_tag("OLD", Some("teal")).unwrap();

        assert_eq!(rename_tag("old", "  New  ").unwrap(), 2);
        assert_eq!(tags_of(&a), ["New", "Other"]);
        assert_eq!(tags_of(&b), ["New"]);
        assert_eq!(tags_of(&c), ["Other"]);
        let tags = list_tags().unwrap();
        let names: Vec<_> = tags
            .iter()
            .map(|tag| (tag.name.as_str(), tag.count))
            .collect();
        assert_eq!(names, [("New", 2), ("Other", 2)]);
        assert_eq!(
            tags[0].color.as_deref(),
            Some("teal"),
            "the color stayed behind"
        );

        // Renaming into a tag that exists merges, keeping that tag's spelling.
        assert_eq!(rename_tag("New", "other").unwrap(), 2);
        assert_eq!(tags_of(&a), ["Other"]);
        assert_eq!(tags_of(&b), ["Other"]);

        assert_eq!(delete_tag("OTHER").unwrap(), 3);
        for id in [&a, &b, &c] {
            assert!(tags_of(id).is_empty());
        }
        assert!(
            list_tags().unwrap().is_empty(),
            "the color outlived the tag"
        );
        assert!(rename_tag("x", " ").is_err());
    }

    #[test]
    fn a_color_alone_creates_a_tag_and_must_be_a_palette_id() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        recolor_tag("Later", Some("rose")).unwrap();
        assert_eq!(
            list_tags().unwrap(),
            [TagInfo {
                name: "Later".into(),
                color: Some("rose".into()),
                count: 0
            }]
        );
        assert!(recolor_tag("Later", Some("#ff0000")).is_err());
        assert!(recolor_tag("Later", Some("Rose")).is_err());
        recolor_tag("later", None).unwrap();
        assert!(list_tags().unwrap().is_empty());
    }

    #[test]
    fn a_tag_change_refuses_while_a_tagged_profile_runs() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let id = new_profile("Running", &["Live"]);
        let tracker = crate::process::Tracker::shared();
        tracker.set_running_for_test(&id, true);
        let rename = rename_tag("Live", "Dead");
        let delete = delete_tag("Live");
        tracker.set_running_for_test(&id, false);

        for result in [rename, delete] {
            let error = result.expect_err("a running profile's tags must not change");
            assert_eq!(profile_error_kind(&error), Some(ProfileErrorKind::Running));
        }
        assert_eq!(tags_of(&id), ["Live"]);
    }

    #[test]
    fn a_profile_restored_from_the_trash_keeps_its_tags() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let id = new_profile("Trashed", &["Keep me"]);
        crate::trash::move_to_trash(&id).unwrap();
        assert!(list_all().unwrap().is_empty());

        let restored = crate::trash::restore(&id).unwrap();
        assert_eq!(restored.tags, ["Keep me"]);
        assert_eq!(tags_of(&id), ["Keep me"]);
    }

    #[test]
    fn a_data_root_move_and_a_launch_or_change_never_overlap() {
        let (dir, _config, _lifecycle) = scratch_profiles();
        // The move refuses while any tracked browser runs, so no other test's child may be tracked.
        let _shared = crate::process::SHARED_TRACKER_TEST_LOCK.blocking_lock();
        let id = new_profile("Moving", &[]);
        let trashed = new_profile("Trashed", &[]);
        crate::trash::move_to_trash(&trashed).unwrap();
        // A launch on its way holds the move off.
        let launch = begin_profile_launch(&id).unwrap();
        let error = crate::migrate::guarded(|| Ok(())).unwrap_err();
        assert_eq!(profile_error_kind(&error), Some(ProfileErrorKind::Busy));
        drop(launch);
        // So does a running browser.
        let tracker = crate::process::Tracker::shared();
        tracker.set_running_for_test(&id, true);
        let error = crate::migrate::guarded(|| Ok(())).unwrap_err();
        tracker.set_running_for_test(&id, false);
        assert_eq!(profile_error_kind(&error), Some(ProfileErrorKind::Running));
        // While the move runs, nothing launches or changes.
        crate::migrate::guarded(|| {
            assert!(begin_profile_launch(&id).is_err());
            assert!(begin_user_mutation([&id], "edit this profile").is_err());
            assert!(begin_profile_creation("create a profile").is_err());
            // Nor do the writes that take no claim, from the interface either.
            let moving = |e: anyhow::Error| {
                crate::errcode::has_code(&format!("{e:#}"), "profile.beingMovedRetry")
            };
            assert!(moving(crate::trash::restore(&trashed).unwrap_err()));
            let crx = dir.path().join("never-read.crx");
            assert!(moving(crate::extensions::import(&crx).unwrap_err()));
            Ok(())
        })
        .unwrap();
        begin_profile_launch(&id).unwrap();
        crate::trash::restore(&trashed).unwrap();
    }

    #[test]
    fn a_profile_restored_from_the_trash_keeps_its_cookies() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let id = new_profile("Signed in", &[]);
        let network = store::user_data_root()
            .unwrap()
            .join(&id)
            .join("Default/Network");
        fs::create_dir_all(&network).unwrap();
        fs::write(network.join("Cookies"), b"session").unwrap();
        crate::trash::move_to_trash(&id).unwrap();
        assert!(!network.exists(), "the original is deleted");

        crate::trash::restore(&id).unwrap();
        assert_eq!(fs::read(network.join("Cookies")).unwrap(), b"session");
    }

    /// A profile with a browser cache in `cache`, the stand-in for the OS cache folder.
    fn profile_with_cache(cache: &std::path::Path) -> (String, std::path::PathBuf) {
        let id = new_profile("Cached", &[]);
        let udd = store::user_data_root().unwrap().join(&id);
        fs::create_dir_all(&udd).unwrap();
        let twin = store::browser_cache_twin(&udd).unwrap();
        assert!(twin.starts_with(cache), "{twin:?}");
        fs::create_dir_all(twin.join("Cache_Data")).unwrap();
        fs::write(twin.join("Cache_Data/f_000001"), b"cache").unwrap();
        (id, twin)
    }

    #[test]
    fn a_browser_cache_goes_with_a_profile_deleted_for_good_not_with_one_in_the_trash() {
        let (dir, _config, _lifecycle) = scratch_profiles();
        let cache = tempfile::tempdir().unwrap();
        store::set_cache_mapping(Some((dir.path().to_path_buf(), cache.path().to_path_buf())));

        let (trashed, trashed_cache) = profile_with_cache(cache.path());
        crate::trash::move_to_trash(&trashed).unwrap();
        assert!(
            trashed_cache.exists(),
            "the trash keeps the cache for a restore"
        );
        crate::trash::restore(&trashed).unwrap();
        assert!(trashed_cache.exists(), "a restore finds its cache");
        crate::trash::move_to_trash(&trashed).unwrap();
        crate::trash::purge(&trashed).unwrap();
        assert!(!trashed_cache.exists(), "a purge removes it");

        let (deleted, deleted_cache) = profile_with_cache(cache.path());
        let (other, other_cache) = profile_with_cache(cache.path());
        delete(&deleted).unwrap();
        assert!(!deleted_cache.exists(), "a delete for good removes it");
        assert!(other_cache.exists(), "another profile's cache stays");
        assert!(load_raw(&other).is_ok());
        store::set_cache_mapping(None);
    }

    #[test]
    fn rename_and_delete_accept_the_name_as_typed() {
        let (_dir, _config, _lifecycle) = scratch_profiles();
        let id = new_profile("Typed", &["Client A"]);
        assert_eq!(rename_tag("  client   a ", "Client B").unwrap(), 1);
        assert_eq!(tags_of(&id), ["Client B"]);
        assert_eq!(delete_tag(" CLIENT  B").unwrap(), 1);
        assert!(tags_of(&id).is_empty());
    }
}

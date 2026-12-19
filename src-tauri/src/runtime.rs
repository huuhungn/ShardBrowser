//! Self-bootstrapping runtime: download ShardX browser + Widevine from R2.
//! Emits `runtime:progress` and `runtime:done` events to the Tauri frontend.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use tauri::{Emitter, Window};
use tokio::io::AsyncWriteExt;

const PUB_BASE: &str = "https://pub-e57a7c60f6934eb09a6600bf2fc59cdc.r2.dev";
/// Version manifest (GitHub raw) — one tiny GET yields every archive's current
/// etag, so install/status checks never poll R2/S3 per-archive.
/// Pinned to this fork, not upstream: the manifest carries the engine version,
/// the grease brand and the TLS/JA4 parameters, so an upstream push would
/// otherwise re-target every installed custom Launcher without review. Our
/// runtime.json is updated deliberately, after the launcher can honour it, and
/// names the SHA-256 of each archive under `sha256`: one without is refused.
const MANIFEST_URL: &str =
    "https://raw.githubusercontent.com/huuhungn/ShardBrowser/main/runtime.json";
/// Chromium version baked into the current bundle (used for Mac Framework path).
pub const CHROMIUM_VERSION: &str = "159.0.8154.58";

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ArchiveSpec {
    pub key: String,
    pub label: String,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct PlatformSpec {
    pub browser: ArchiveSpec,
    pub widevine: Option<ArchiveSpec>,
}

/// Archives required for this host; None on unsupported platforms.
pub fn host_spec() -> Option<PlatformSpec> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    return Some(PlatformSpec {
        browser: ArchiveSpec {
            key: "ShardX-Mac-arm64.zip".into(),
            label: "ShardX browser (macOS arm64)".into(),
        },
        widevine: Some(ArchiveSpec {
            key: "ShardX-Widevine-Mac-arm64.zip".into(),
            label: "Widevine CDM".into(),
        }),
    });
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    return Some(PlatformSpec {
        browser: ArchiveSpec {
            key: "ShardX-Windows.zip".into(),
            label: "ShardX browser (Windows x64)".into(),
        },
        widevine: Some(ArchiveSpec {
            key: "ShardX-Widevine-Win.zip".into(),
            label: "Widevine CDM".into(),
        }),
    });
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    return Some(PlatformSpec {
        browser: ArchiveSpec {
            key: "ShardX-Linux.zip".into(),
            label: "ShardX browser (Linux x64)".into(),
        },
        widevine: Some(ArchiveSpec {
            key: "ShardX-Widevine-Linux.zip".into(),
            label: "Widevine CDM".into(),
        }),
    });
    #[allow(unreachable_code)]
    None
}

/// Runtime dir under the platform data dir; kept outside the launcher bundle.
pub fn runtime_dir() -> Result<PathBuf> {
    Ok(dirs::data_dir()
        .context(crate::errcode::code("runtime.noPlatformDataDir"))?
        .join("shardx-launcher")
        .join("runtime"))
}

/// Path to the chrome binary inside the extracted runtime.
pub fn binary_path() -> Result<PathBuf> {
    Ok(runtime_dir()?.join(binary_rel()))
}

/// The chrome binary relative to the runtime dir (or to a staging dir).
fn binary_rel() -> PathBuf {
    #[cfg(target_os = "macos")]
    return Path::new("ShardX-Mac-arm64")
        .join("ShardX.app")
        .join("Contents")
        .join("MacOS")
        .join("ShardX");
    #[cfg(target_os = "windows")]
    return Path::new("ShardX-Windows").join("chrome.exe");
    #[cfg(target_os = "linux")]
    return Path::new("ShardX-Linux").join("chrome");
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    return Path::new(engine_root_dir()).join("chrome");
}

fn manifest_path() -> Result<PathBuf> {
    Ok(runtime_dir()?.join("manifest.json"))
}

/// Top-level dir (under runtime_dir) the engine archive extracts into. Wiped
/// before a re-extract so stale files from the previous version can't linger.
fn engine_root_dir() -> &'static str {
    #[cfg(target_os = "macos")]
    return "ShardX-Mac-arm64";
    #[cfg(target_os = "windows")]
    return "ShardX-Windows";
    #[cfg(target_os = "linux")]
    return "ShardX-Linux";
    #[cfg(not(any(target_os = "macos", target_os = "windows", target_os = "linux")))]
    return "ShardX-Engine";
}

/// A new engine is extracted here, beside the one in use, and swapped in only
/// once it is complete. The previous engine waits in `ENGINE_OLD` until the new
/// one is in place, so a broken download never leaves the host without one.
const ENGINE_STAGING: &str = ".engine-staging";
const ENGINE_OLD: &str = ".engine-old";

// Bundled fingerprint library (cross-platform); seeds fingerprints dir on first run.
const FINGERPRINTS_ARCHIVE_KEY: &str = "ShardX-Fingerprints.zip";
const FINGERPRINTS_TOP_DIR: &str = "shardx-fingerprints";

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
struct Manifest {
    browser_etag: Option<String>,
    widevine_etag: Option<String>,
    fingerprints_etag: Option<String>,
    /// Chromium version the *already-created* profiles were last migrated to.
    /// Lets us bump saved profiles' UA + client_hints when the engine updates,
    /// independent of the fingerprint-library seed.
    #[serde(default)]
    applied_chromium_version: Option<String>,
    /// Signature (`<version>|<grease_brand>|<grease_version>`) of the engine
    /// descriptor the profiles/fingerprints were last migrated against. Migration
    /// re-runs whenever this changes — so adding grease (or any future field) to
    /// the manifest auto-triggers a re-migration even for users already on the
    /// current `applied_chromium_version`. No bump-the-constant ceremony.
    #[serde(default)]
    applied_signature: Option<String>,
    /// Build stamp of the archive currently extracted; the fallback for
    /// archives that carry no `shardx-build` file.
    #[serde(default)]
    installed_engine_build: Option<String>,
    /// Chromium version of the engine binary currently extracted on disk.
    /// The engine update is detected by comparing THIS to the manifest's
    /// `chromium_version` — robust where the etag check failed (e.g. a user who
    /// updated the app but whose stored etag already matched).
    #[serde(default)]
    installed_chromium_version: Option<String>,
}

/// Chromium version of the engine actually on disk (ground truth), read from
/// the bundle layout: the macOS Framework `Versions/<ver>/` dir, the Windows
/// `<ver>.manifest` file. Returns `None` on Linux (no on-disk marker) — callers
/// fall back to the stored `installed_chromium_version`.
fn installed_engine_version() -> Option<String> {
    let base = runtime_dir().ok()?;
    #[cfg(target_os = "macos")]
    {
        let versions = base
            .join("ShardX-Mac-arm64")
            .join("ShardX.app")
            .join("Contents")
            .join("Frameworks")
            .join("ShardX Framework.framework")
            .join("Versions");
        for ent in fs::read_dir(&versions).ok()?.flatten() {
            let name = ent.file_name().to_string_lossy().to_string();
            if name != "Current" && name.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                return Some(name);
            }
        }
        None
    }
    #[cfg(target_os = "windows")]
    {
        let dir = base.join("ShardX-Windows");
        // Marker is the `<version>.manifest` sidecar next to chrome.exe. Require
        // the stem to parse as a dotted version so a stray/leftover file can't
        // feed a bogus version into the update check.
        let looks_like_version =
            |s: &str| s.split('.').count() >= 2 && s.starts_with(|c: char| c.is_ascii_digit());
        for ent in fs::read_dir(&dir).ok()?.flatten() {
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) == Some("manifest") {
                if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                    if looks_like_version(stem) {
                        return Some(stem.to_string());
                    }
                }
            }
        }
        None
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let _ = base;
        None
    }
}

/// Effective installed engine version. Trusts the version recorded at install
/// time (authoritative — written only after a successful download+extract) over
/// re-reading it off disk, whose layout varies per-OS and can carry stale files
/// from a previous version (a leftover `<old>.manifest` made Windows re-download
/// forever). On-disk detection is the fallback for legacy installs that predate
/// `installed_chromium_version`.
/// Build stamp on disk: `<engine>/shardx-build` when the archive ships one,
/// else what was recorded at install time.
fn installed_engine_build(local: &Manifest) -> Option<String> {
    let from_disk = runtime_dir()
        .ok()
        .map(|base| base.join(engine_root_dir()).join("shardx-build"))
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    from_disk.or_else(|| local.installed_engine_build.clone())
}

/// Build stamp of the engine on disk: a rebuild of the same Chromium has its own.
pub fn engine_build() -> Option<String> {
    installed_engine_build(&load_manifest())
}

/// The version an install records and migrates profiles to: the manifest's, else
/// the engine already on disk (a launcher newer than its engine must not label
/// it with its own constant), else the constant.
fn target_version(manifest: &RemoteManifest, local: &Manifest) -> String {
    manifest
        .chromium_version
        .clone()
        .or_else(|| effective_installed_version(local))
        .unwrap_or_else(|| CHROMIUM_VERSION.to_string())
}

fn effective_installed_version(local: &Manifest) -> Option<String> {
    local
        .installed_chromium_version
        .clone()
        .or_else(installed_engine_version)
}

/// Engine version the GPU-capability cache is keyed against. A Chromium bump can
/// move ANGLE, which changes the extension list, so a probe result is only valid
/// for the engine build it ran on.
pub fn engine_version() -> Option<String> {
    effective_installed_version(&load_manifest())
}

fn load_manifest() -> Manifest {
    let Ok(p) = manifest_path() else {
        return Manifest::default();
    };
    fs::read_to_string(p)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

fn save_manifest(m: &Manifest) -> Result<()> {
    let p = manifest_path()?;
    fs::create_dir_all(p.parent().unwrap())?;
    fs::write(p, serde_json::to_string_pretty(m)?)?;
    Ok(())
}

#[derive(Serialize, Clone, Debug)]
pub struct RuntimeStatus {
    pub installed: bool,
    pub binary_path: Option<PathBuf>,
    pub installed_browser_etag: Option<String>,
    pub remote_browser_etag: Option<String>,
    pub update_available: bool,
    pub spec: Option<PlatformSpec>,
    /// True once the fingerprint library bundle has been extracted.
    pub fingerprints_installed: bool,
    /// The published engine wants a newer launcher than this one. No engine
    /// update is offered while this is true — update the app first.
    pub needs_newer_launcher: bool,
    /// What the manifest asks for, when it asks for anything.
    pub min_launcher_version: Option<String>,
    pub launcher_version: String,
}

/// The Chrome build each desktop OS is being shipped, keyed as `navigator.platform` names it
/// ("macOS", "Windows", "Linux"). Google can ship one major under several builds: 158 went
/// out as 158.0.8127.37 for macOS and Windows and 158.0.8127.36 for Linux.
type DesktopVersions = std::collections::BTreeMap<String, String>;

#[derive(Default)]
struct RemoteManifest {
    archives: std::collections::HashMap<String, String>,
    /// SHA-256 of each archive, hex. The archives sit in a bucket this fork
    /// does not control; this is what says which bytes are the engine.
    sha256: std::collections::HashMap<String, String>,
    chromium_version: Option<String>,
    /// GREASE brand/version the engine emits in `sec-ch-ua`. Not derivable from
    /// the version number (it rotates per major release), so it travels in the
    /// manifest as data — migration writes it into every profile/fingerprint.
    grease_brand: Option<String>,
    grease_version: Option<String>,
    /// TLS ClientHello shape for this engine build — currently
    /// `signature_algorithms` / `cipher_suites`.  Travels as data for the same
    /// reason GREASE does: it changes with the Chromium major (152 added the
    /// ML-DSA post-quantum signature schemes 0x0904-0x0906) and cannot be
    /// derived from the version number.  A profile still advertising the
    /// previous release's list under the new user agent is a JA4 mismatch a
    /// detector reads straight out of `ja4_r`.
    tls: Option<serde_json::Value>,
    /// Which build of the engine archive this is, apart from its Chromium
    /// version. Not the manifest-wide `revision`, which also moves for a TLS
    /// or GREASE edit — those want a migration, not a fresh download.
    engine_build: Option<String>,
    /// Lowest launcher version this engine build can be driven by; absent means
    /// any. An older launcher gets a browser it cannot configure.
    min_launcher_version: Option<String>,
    /// The Chrome for Android build of the same major, which phone profiles
    /// report: Android ships its own build numbers, and a phone with a desktop
    /// one is a build no phone has.
    android_chromium_version: Option<String>,
    /// The build each desktop OS reports, when it is not `chromium_version`, which stays the
    /// engine's own version: it is what an installed engine is compared to.
    desktop_chromium_versions: Option<DesktopVersions>,
}

/// Fetch the version manifest (GitHub raw) — one request yielding every
/// archive's current etag + the chromium version, so install/status never poll
/// R2/S3 per-archive. Empty/None when unreachable.
async fn fetch_manifest() -> RemoteManifest {
    fetch_manifest_from(MANIFEST_URL).await
}

async fn fetch_manifest_from(url: &str) -> RemoteManifest {
    let Ok(builder) = crate::net::client_builder() else {
        return RemoteManifest::default();
    };
    fetch_manifest_with(url, builder).await
}

async fn fetch_manifest_with(url: &str, builder: reqwest::ClientBuilder) -> RemoteManifest {
    async fn inner(url: &str, builder: reqwest::ClientBuilder) -> Option<RemoteManifest> {
        // Bounded: the first-run gate waits on this, and a network that accepts
        // and never answers would otherwise keep the window blank (#114).
        let resp = builder
            .connect_timeout(std::time::Duration::from_secs(4))
            .timeout(std::time::Duration::from_secs(8))
            .build()
            .ok()?
            .get(url)
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let v: serde_json::Value = resp.json().await.ok()?;
        let str_map = |k: &str| {
            v.get(k)
                .and_then(|a| a.as_object())
                .map(|o| {
                    o.iter()
                        .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
                .unwrap_or_default()
        };
        let str_field = |k: &str| v.get(k).and_then(|s| s.as_str()).map(String::from);
        Some(RemoteManifest {
            archives: str_map("archives"),
            sha256: str_map("sha256"),
            chromium_version: str_field("chromium_version"),
            grease_brand: str_field("grease_brand"),
            grease_version: str_field("grease_version"),
            tls: v.get("tls").filter(|t| t.is_object()).cloned(),
            // Written as a number or a string; both mean the same thing.
            engine_build: v.get("engine_build").and_then(|b| match b {
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            }),
            min_launcher_version: str_field("min_launcher_version"),
            android_chromium_version: str_field("android_chromium_version"),
            desktop_chromium_versions: v
                .get("desktop_chromium_versions")
                .and_then(|m| m.as_object())
                .map(|o| {
                    o.iter()
                        .filter_map(|(k, val)| val.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect::<DesktopVersions>()
                })
                .filter(|m| !m.is_empty()),
        })
    }
    inner(url, builder).await.unwrap_or_default()
}

/// Migrate every `*.json` in `dir` to a new engine descriptor: bump
/// `navigator.user_agent` (Chrome/<major>.0.0.0) and the version fields in
/// `client_hints` — `brand_version` / `brand_full_version` / `chrome_build` /
/// `chrome_patch` (derived from the version), plus `grease_brand` /
/// `grease_version` / `grease_full_version` (from the manifest, since GREASE
/// can't be derived from the version number), and the fixes `migrate_value`
/// lists. An imported fingerprint keeps its config under `payload`; that is
/// what gets migrated, with the `chrome` label it shows in the library.
/// `templates` (the saved profiles' folder only) also brings a profile's WebGPU features to those of
/// the library template it names, in the same read and write. A file that cannot be written is
/// reported and skipped, the rest go on. Returns the number of files changed.
#[allow(clippy::too_many_arguments)] // the engine descriptor's fields, one per manifest key
fn migrate_dir_to(
    dir: &Path,
    chromium_version: &str,
    grease_brand: Option<&str>,
    grease_version: Option<&str>,
    tls: Option<&serde_json::Value>,
    android_version: Option<&str>,
    desktop_versions: Option<&DesktopVersions>,
    templates: Option<&std::collections::HashMap<String, serde_json::Value>>,
) -> Result<usize> {
    let mut n = 0usize;
    for ent in fs::read_dir(dir)?.flatten() {
        let p = ent.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&p) else {
            continue;
        };
        let Ok(mut file) = serde_json::from_str::<serde_json::Value>(&text) else {
            continue;
        };
        let wrapped =
            file.get("payload").is_some_and(|v| v.is_object()) && file.get("chrome").is_some();
        let cfg = if wrapped {
            &mut file["payload"]
        } else {
            &mut file
        };
        let migrated = migrate_value(
            cfg,
            chromium_version,
            grease_brand,
            grease_version,
            tls,
            android_version,
            desktop_versions,
        );
        let adopted = templates.is_some_and(|t| adopt_webgpu_features_from(cfg, t));
        if migrated || adopted {
            if wrapped {
                if let Some(v) = file.pointer("/payload/client_hints/brand_version").cloned() {
                    file["chrome"] = v;
                }
            }
            let written = serde_json::to_string_pretty(&file)
                .map_err(anyhow::Error::from)
                .and_then(|body| crate::profile::atomic_write(&p, body.as_bytes()));
            match written {
                Ok(()) => n += 1,
                Err(e) => eprintln!("[runtime] could not migrate {}: {e:#}", p.display()),
            }
        }
    }
    Ok(n)
}

/// One profile's config brought to the engine descriptor; whether it changed.
fn migrate_value(
    cfg: &mut serde_json::Value,
    chromium_version: &str,
    grease_brand: Option<&str>,
    grease_version: Option<&str>,
    tls: Option<&serde_json::Value>,
    android_version: Option<&str>,
    desktop_versions: Option<&DesktopVersions>,
) -> bool {
    let parts: Vec<&str> = chromium_version.split('.').collect();
    if parts.len() != 4 {
        return false;
    }
    let major = parts[0];
    let same_major = |v: &&str| v.split('.').count() == 4 && v.split('.').next() == Some(major);
    // A phone reports the Android build of this major, and a desktop profile the build its OS
    // is shipped, when the manifest names one.
    let chromium_version = if cfg.as_object().is_some_and(claims_mobile) {
        android_version
            .filter(same_major)
            .unwrap_or(chromium_version)
    } else {
        let platform = cfg
            .pointer("/navigator/platform")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string();
        desktop_versions
            .and_then(|m| m.get(&platform))
            .map(String::as_str)
            .filter(same_major)
            .unwrap_or(chromium_version)
    };
    let parts: Vec<&str> = chromium_version.split('.').collect();
    let build: i64 = parts[2].parse().unwrap_or(0);
    let patch: i64 = parts[3].parse().unwrap_or(0);
    {
        let mut changed = false;

        // navigator.user_agent: replace the Chrome/<ver> token with major.0.0.0.
        if let Some(ua) = cfg
            .pointer("/navigator/user_agent")
            .and_then(|v| v.as_str())
            .map(String::from)
        {
            if let Some(idx) = ua.find("Chrome/") {
                let rest = &ua[idx + 7..];
                let end = rest.find(' ').unwrap_or(rest.len());
                let new_ua = format!("{}Chrome/{}.0.0.0{}", &ua[..idx], major, &rest[end..]);
                if new_ua != ua {
                    if let Some(slot) = cfg.pointer_mut("/navigator/user_agent") {
                        *slot = serde_json::Value::String(new_ua);
                        changed = true;
                    }
                }
            }
        }

        if let Some(ch) = cfg.get_mut("client_hints").and_then(|v| v.as_object_mut()) {
            let mut wants: Vec<(&str, serde_json::Value)> = vec![
                ("brand_version", serde_json::json!(major)),
                ("brand_full_version", serde_json::json!(chromium_version)),
                ("chrome_build", serde_json::json!(build)),
                ("chrome_patch", serde_json::json!(patch)),
            ];
            // GREASE — only when the manifest carries it (rotates per release).
            if let Some(gb) = grease_brand {
                wants.push(("grease_brand", serde_json::json!(gb)));
            }
            if let Some(gv) = grease_version {
                wants.push(("grease_version", serde_json::json!(gv)));
                wants.push((
                    "grease_full_version",
                    serde_json::json!(format!("{gv}.0.0.0")),
                ));
            }
            for (k, want) in wants {
                if ch.get(k) != Some(&want) {
                    ch.insert(k.to_string(), want);
                    changed = true;
                }
            }
        }

        // TLS: overwrite only the keys the manifest actually carries, so a
        // profile's own `shuffle_extensions` (or any field we don't ship) is
        // preserved.  A profile with no `tls` block at all is left alone —
        // absent means "use the engine default", not "stale".
        if let (Some(want_tls), Some(cfg_tls)) = (
            tls.and_then(|t| t.as_object()),
            cfg.get_mut("tls").and_then(|v| v.as_object_mut()),
        ) {
            for (k, want) in want_tls {
                if cfg_tls.get(k) != Some(want) {
                    cfg_tls.insert(k.clone(), want.clone());
                    changed = true;
                }
            }
        }

        if add_apple_webgpu_features(cfg) {
            changed = true;
        }
        if add_chrome_brand(cfg) {
            changed = true;
        }
        if cfg
            .as_object_mut()
            .is_some_and(crate::settle_platform_version)
        {
            changed = true;
        }
        changed
    }
}

/// Mirrors the engine's fingerprint::ProfileClaimsMobile(): the same three
/// signals, so launcher and engine agree on what a phone is. navigator.platform
/// is not one of them: Chrome for Android says "Linux armv8l" there.
pub(crate) fn claims_mobile(config: &serde_json::Map<String, serde_json::Value>) -> bool {
    let ch = config.get("client_hints");
    let lower = |v: Option<&serde_json::Value>| {
        v.and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    ch.and_then(|c| c.get("mobile"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
        || lower(ch.and_then(|c| c.get("platform"))).starts_with("android")
        || lower(config.get("navigator").and_then(|n| n.get("user_agent"))).contains("android")
}

/// The brand Chrome lists in `userAgentData.brands` and `Sec-CH-UA`, Android included.
const CHROME_BRAND: &str = "Google Chrome";

/// Names the brand on a phone profile that names none: Android templates lacked it, and the
/// brand list then held only "Chromium" and GREASE. A brand the profile names stays.
fn add_chrome_brand(cfg: &mut serde_json::Value) -> bool {
    if !cfg.as_object().is_some_and(claims_mobile) {
        return false;
    }
    let Some(ch) = cfg.get_mut("client_hints").and_then(|v| v.as_object_mut()) else {
        return false;
    };
    if ch
        .get("brand")
        .and_then(|v| v.as_str())
        .is_some_and(|b| !b.is_empty())
    {
        return false;
    }
    ch.insert("brand".into(), CHROME_BRAND.into());
    true
}

/// WebGPU features Chrome 156 reports on Apple M-series that older templates lack.
const APPLE_WEBGPU_ADDED: &[&str] = &["texture-compression-unaligned"];
/// Chrome 157 adds these from M2 on (Dawn: Apple8 with Mac2, or Apple9); M1 has none.
const APPLE_M2_WEBGPU_ADDED: &[&str] = &["atomic-vec2u-min-max"];

/// Adds `APPLE_WEBGPU_ADDED` (and from M2 on `APPLE_M2_WEBGPU_ADDED`) to an Apple M-series
/// `webgpu.features`; touches nothing else. An absent or empty list means "the host's own".
fn add_apple_webgpu_features(cfg: &mut serde_json::Value) -> bool {
    let generation: Option<u32> = cfg
        .pointer("/webgl/renderer")
        .and_then(|v| v.as_str())
        .and_then(|r| r.find("Apple M").map(|i| &r[i + 7..]))
        .and_then(|rest| {
            rest.split(|c: char| !c.is_ascii_digit())
                .next()?
                .parse()
                .ok()
        });
    let apple_adapter = cfg.pointer("/webgpu/vendor").and_then(|v| v.as_str()) == Some("apple");
    let Some(generation) = generation.filter(|_| apple_adapter) else {
        return false;
    };
    let Some(list) = cfg
        .pointer_mut("/webgpu/features")
        .and_then(|v| v.as_array_mut())
    else {
        return false;
    };
    if list.is_empty() {
        return false;
    }
    let m2: &[&str] = if generation >= 2 {
        APPLE_M2_WEBGPU_ADDED
    } else {
        &[]
    };
    let mut changed = false;
    for &feat in APPLE_WEBGPU_ADDED.iter().chain(m2) {
        if list.iter().any(|v| v.as_str() == Some(feat)) {
            continue;
        }
        let at = list
            .iter()
            .position(|v| v.as_str().is_some_and(|s| s > feat))
            .unwrap_or(list.len());
        list.insert(at, serde_json::Value::String(feat.to_string()));
        changed = true;
    }
    changed
}

/// WebGPU features the template gained for the same GPU (Chrome 158 reports subgroup-size-control
/// and texture-compression-unaligned on Windows 11): the list becomes the template's, in its order,
/// followed by what only the profile has, so it reads like a fresh profile's. A Windows 10 claim
/// does not take the ones only Windows 11 reports. An absent or empty list means "the host's own",
/// and another GPU or a platform other than Windows is left alone. Ported from
/// ProxyShard/ShardBrowser@959333ea (MIT), narrowed to Windows.
fn adopt_webgpu_features(cfg: &mut serde_json::Value, src: &serde_json::Value) -> bool {
    use crate::platform_version::{claims_windows10, WINDOWS11_WEBGPU_FEATURES};
    if cfg.pointer("/navigator/platform").and_then(|v| v.as_str()) != Some("Windows") {
        return false;
    }
    let same_gpu = ["/webgpu/vendor", "/webgpu/architecture"]
        .iter()
        .all(|k| cfg.pointer(k).is_some() && cfg.pointer(k) == src.pointer(k));
    if !same_gpu {
        return false;
    }
    let win10 = cfg.as_object().is_some_and(claims_windows10);
    let Some(want) = src.pointer("/webgpu/features").and_then(|v| v.as_array()) else {
        return false;
    };
    let want: Vec<serde_json::Value> = want
        .iter()
        .filter(|f| {
            f.as_str()
                .is_some_and(|n| !(win10 && WINDOWS11_WEBGPU_FEATURES.contains(&n)))
        })
        .cloned()
        .collect();
    let Some(have) = cfg
        .pointer_mut("/webgpu/features")
        .and_then(|v| v.as_array_mut())
    else {
        return false;
    };
    if have.is_empty() {
        return false;
    }
    let mut merged = want.clone();
    merged.extend(have.iter().filter(|f| !want.contains(f)).cloned());
    if merged == *have {
        return false;
    }
    *have = merged;
    true
}

/// A saved profile that names a library template (`_meta.gpu_preset_id`) takes the WebGPU features
/// it gained; nothing but `webgpu.features` is touched.
fn adopt_webgpu_features_from(
    cfg: &mut serde_json::Value,
    templates: &std::collections::HashMap<String, serde_json::Value>,
) -> bool {
    let Some(src) = cfg
        .pointer("/_meta/gpu_preset_id")
        .and_then(|v| v.as_str())
        .and_then(|id| templates.get(id))
    else {
        return false;
    };
    adopt_webgpu_features(cfg, src)
}

/// Migrate both the saved profiles AND the fingerprint library (bundled +
/// user-added) to `chromium_version`. Bundled templates are already at the new
/// version after the seed; user-added fingerprints get their UA + client_hints
/// bumped here (their custom fields are preserved). `None` when the library could not be read, so
/// the profiles could not take their template's WebGPU features: the migration is not complete.
fn migrate_all_to(
    chromium_version: &str,
    grease_brand: Option<&str>,
    grease_version: Option<&str>,
    tls: Option<&serde_json::Value>,
    android_version: Option<&str>,
    desktop_versions: Option<&DesktopVersions>,
) -> Option<usize> {
    let mut n = 0;
    let mut complete = true;
    if let Ok(d) = crate::store::profiles_dir() {
        // After the library is seeded: the templates are what the profiles are measured against.
        let templates = match crate::fingerprints::list_all() {
            Ok(entries) => Some(entries.into_iter().map(|e| (e.id, e.payload)).collect()),
            Err(e) => {
                eprintln!(
                    "[runtime] fingerprint library unreadable, WebGPU features not adopted: {e:#}"
                );
                complete = false;
                None
            }
        };
        n += migrate_dir_to(
            &d,
            chromium_version,
            grease_brand,
            grease_version,
            tls,
            android_version,
            desktop_versions,
            templates.as_ref(),
        )
        .unwrap_or(0);
    }
    if let Ok(d) = crate::store::fingerprints_dir() {
        n += migrate_dir_to(
            &d,
            chromium_version,
            grease_brand,
            grease_version,
            tls,
            android_version,
            desktop_versions,
            None,
        )
        .unwrap_or(0);
    }
    complete.then_some(n)
}

/// [`migrate_all_to`] off the async threads: it waits for a downgrade flow,
/// which can take a while. It is awaited, not skipped, because the caller
/// records the signature as applied once it returns. `None` when the work
/// panicked or could not finish: nothing is then known to be migrated.
async fn migrate_all_blocking(
    chromium_version: String,
    grease_brand: Option<String>,
    grease_version: Option<String>,
    tls: Option<serde_json::Value>,
    android_version: Option<String>,
    desktop_versions: Option<DesktopVersions>,
) -> Option<usize> {
    blocking(move || {
        migrate_all_to(
            &chromium_version,
            grease_brand.as_deref(),
            grease_version.as_deref(),
            tls.as_ref(),
            android_version.as_deref(),
            desktop_versions.as_ref(),
        )
    })
    .await
    .flatten()
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tauri::async_runtime::spawn_blocking(work).await.ok()
}

/// What to record as applied after a migration: the new value if it ran,
/// otherwise what was there, so the next start tries again.
fn applied_after<T>(migrated: bool, new: T, previous: Option<T>) -> Option<T> {
    if migrated {
        Some(new)
    } else {
        previous
    }
}

/// Raised when `migrate_value` learns a new fix, so a launcher update reruns the
/// migration once even on a manifest it has already applied. 2: WebGPU features the library
/// template gained for the same GPU, Windows 11's only on 11.
const MIGRATION_REV: u32 = 2;

/// What a migration was applied for; the install path and the start share it.
/// TLS is part of it: without it a manifest that changes only the ClientHello
/// shape would be a no-op for anyone already on this version, and their
/// profiles would keep the previous release's JA4.
fn migration_signature(target: &str, m: &RemoteManifest) -> String {
    let desktop = m
        .desktop_chromium_versions
        .as_ref()
        .map(|d| {
            let joined: Vec<String> = d.iter().map(|(os, v)| format!("{os}={v}")).collect();
            format!("|d{}", joined.join(","))
        })
        .unwrap_or_default();
    format!(
        "{target}|{}|{}|{}|{}{desktop}|m{MIGRATION_REV}",
        m.grease_brand.as_deref().unwrap_or(""),
        m.grease_version.as_deref().unwrap_or(""),
        m.tls.as_ref().map(|t| t.to_string()).unwrap_or_default(),
        m.android_chromium_version.as_deref().unwrap_or(""),
    )
}

/// Startup hook: migrate saved profiles + the fingerprint library (bundled +
/// user-added) to the manifest's engine descriptor when not already done. One
/// GitHub-manifest GET (never S3). Guarded by `migration_signature`, so a change
/// to any manifest field it covers, or to `MIGRATION_REV`, re-triggers migration
/// even for users already on the current version. Also covers users whose
/// engine auto-updated via the etag path without an explicit install.
pub async fn ensure_profiles_migrated() {
    let m = fetch_manifest().await;
    let Some(target) = m.chromium_version.clone() else {
        return;
    };
    let sig = migration_signature(&target, &m);
    let mut local = load_manifest();
    if local.applied_signature.as_deref() == Some(sig.as_str()) {
        return;
    }
    // An engine still on another version (an update not in yet, one that failed,
    // or one this launcher refuses): its profiles keep its version; the install
    // migrates after the swap.
    let on_disk = binary_path().is_ok_and(|p| p.exists());
    if on_disk && effective_installed_version(&local).is_some_and(|v| v != target) {
        return;
    }
    // A migration that did not finish is not recorded as applied: the next
    // start runs it again.
    let Some(n) = migrate_all_blocking(
        target.clone(),
        m.grease_brand.clone(),
        m.grease_version.clone(),
        m.tls.clone(),
        m.android_chromium_version.clone(),
        m.desktop_chromium_versions.clone(),
    )
    .await
    else {
        return;
    };
    if n > 0 {
        eprintln!("[runtime] migrated {n} profile/fingerprint file(s) to {sig}");
    }
    local.applied_chromium_version = Some(target);
    local.applied_signature = Some(sig);
    let _ = save_manifest(&local);
}

/// Dotted-numeric comparison. Non-numeric parts compare as 0, which is what
/// makes "2.0.2-rc1" sort with "2.0.2" rather than below every release.
fn version_lt(a: &str, b: &str) -> bool {
    let part = |s: &str| -> Vec<u32> {
        s.split(['.', '-', '+'])
            .map(|p| p.parse::<u32>().unwrap_or(0))
            .collect()
    };
    let (va, vb) = (part(a), part(b));
    for i in 0..va.len().max(vb.len()) {
        let (x, y) = (
            va.get(i).copied().unwrap_or(0),
            vb.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x < y;
        }
    }
    false
}

/// This launcher's own version, as published.
fn launcher_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Whether this launcher is new enough for the engine build the manifest
/// describes.
fn engine_needs_newer_launcher(m: &RemoteManifest) -> bool {
    m.min_launcher_version
        .as_deref()
        .is_some_and(|min| version_lt(launcher_version(), min))
}

/// Whether the published engine differs from the one on disk: Chromium version,
/// `engine_build`, or the archive hash. Any one of them is enough, and an
/// unknown local value is not a mismatch.
fn engine_outdated(local: &Manifest, remote: &RemoteManifest, browser_key: &str) -> bool {
    let version_moved = remote
        .chromium_version
        .as_deref()
        .is_some_and(|rv| effective_installed_version(local).as_deref() != Some(rv));
    let differs = |have: Option<String>, want: Option<&str>| match (have, want) {
        (Some(h), Some(w)) => !h.is_empty() && h != w,
        _ => false,
    };
    let build_moved = differs(
        installed_engine_build(local),
        remote.engine_build.as_deref(),
    );
    let hash_moved = differs(
        local.browser_etag.clone(),
        remote.archives.get(browser_key).map(|s| s.as_str()),
    );
    version_moved || build_moved || hash_moved
}

#[tauri::command]
pub async fn runtime_status() -> Result<RuntimeStatus, String> {
    if let Ok(base) = runtime_dir() {
        recover_interrupted_swap(&base);
    }
    let spec = host_spec();
    let installed = binary_path().map(|p| p.exists()).unwrap_or(false);
    let mut m = load_manifest();
    let manifest = fetch_manifest().await;
    let remote = spec
        .as_ref()
        .and_then(|s| manifest.archives.get(&s.browser.key).cloned());
    // Manifest unreachable → everything reads None and we assume up to date.
    let needs_newer_launcher = engine_needs_newer_launcher(&manifest);

    // An engine installed before build stamps has none recorded, and unknown is
    // never a mismatch — so adopt one once, or the first bump never lands.
    if installed && manifest.engine_build.is_some() && installed_engine_build(&m).is_none() {
        let mut adopt = m.clone();
        adopt.installed_engine_build = manifest.engine_build.clone();
        if save_manifest(&adopt).is_ok() {
            m = adopt;
        }
    }

    let update_available = installed
        && !needs_newer_launcher
        && spec
            .as_ref()
            .is_some_and(|s| engine_outdated(&m, &manifest, &s.browser.key));
    // Stamp present AND dir has ≥1 .json (catches user-nuked dir).
    let fingerprints_installed = m.fingerprints_etag.is_some()
        && crate::store::fingerprints_dir()
            .map(|d| {
                fs::read_dir(&d)
                    .map(|it| {
                        it.flatten()
                            .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
                    })
                    .unwrap_or(false)
            })
            .unwrap_or(false);

    Ok(RuntimeStatus {
        installed,
        binary_path: if installed { binary_path().ok() } else { None },
        installed_browser_etag: m.browser_etag,
        remote_browser_etag: remote,
        update_available,
        spec,
        fingerprints_installed,
        needs_newer_launcher,
        min_launcher_version: manifest.min_launcher_version,
        launcher_version: launcher_version().to_string(),
    })
}

/// Why the engine cannot be replaced right now, or `None` when it is free.
///
/// Swapping the engine deletes the tree a running profile executes from. On
/// Windows that fails partway with os error 32 and leaves a half-deleted
/// install; elsewhere it yanks files from under a live browser. Naming the
/// profiles is the difference between a fixable message and a mystery.
fn engine_busy_message(running: &[String]) -> Option<String> {
    if running.is_empty() {
        return None;
    }
    Some(format!(
        "Stop the {} running profile(s) before updating the engine: {}",
        running.len(),
        running.join(", "),
    ))
}

#[tauri::command]
pub async fn runtime_install(window: Window, force: bool) -> Result<RuntimeStatus, String> {
    let spec = host_spec().ok_or("Host platform has no published ShardX archive")?;
    let base = runtime_dir().map_err(|e| e.to_string())?;
    fs::create_dir_all(&base).map_err(|e| e.to_string())?;

    let installed_now = binary_path().map(|p| p.exists()).unwrap_or(false);
    let local = load_manifest();
    let manifest = fetch_manifest().await;
    let target_ver = target_version(&manifest, &local);

    // Refused rather than installed: this build could not configure it.
    if engine_needs_newer_launcher(&manifest) {
        return Err(crate::errcode::code_with(
            "runtime.launcherTooOld",
            &[
                (
                    "required",
                    manifest.min_launcher_version.as_deref().unwrap_or("?"),
                ),
                ("current", launcher_version()),
            ],
        ));
    }

    // Manifest unreachable → don't force a re-download.
    let need_browser =
        force || !installed_now || engine_outdated(&local, &manifest, &spec.browser.key);

    // Replacing the engine deletes the tree a running profile is executing from.
    // On Windows that fails outright (os error 32) partway through, leaving a
    // half-deleted engine; on Unix it silently pulls the files out from under a
    // live browser. Either way the operator loses the session, so refuse while
    // any profile is up and name them.
    if need_browser {
        let running: Vec<String> = crate::process::Tracker::shared()
            .running()
            .into_iter()
            .map(|r| r.profile_id)
            .collect();
        if let Some(message) = engine_busy_message(&running) {
            return Err(message);
        }
    }

    recover_interrupted_swap(&base);
    let browser_etag = if need_browser {
        // A clean tree, never an extract over the old one: that would keep files
        // the new version dropped -- above all the previous `<version>.manifest`,
        // which poisons version detection into an endless re-download. The new
        // tree is built in staging and swapped in, so the old engine survives a
        // download or extract that fails.
        install_engine(&window, &spec.browser, &base, &manifest.sha256)
            .await
            .map_err(|e| e.to_string())?
    } else {
        local.browser_etag.clone().unwrap_or_default()
    };

    let widevine_etag = if let Some(wv) = &spec.widevine {
        // Re-download Widevine only when browser changed or manifest lacks a stamp.
        if need_browser || local.widevine_etag.is_none() {
            let etag = download_and_extract(&window, wv, &base, &manifest.sha256)
                .await
                .map_err(|e| e.to_string())?;
            place_widevine(&base).map_err(|e| e.to_string())?;
            Some(etag)
        } else {
            local.widevine_etag.clone()
        }
    } else {
        None
    };

    // Fingerprint seed: overwrites bundled templates, leaves user-added files;
    // skipped when the etag matches. User-added FP get version-migrated below.
    let fp_remote = manifest
        .archives
        .get(FINGERPRINTS_ARCHIVE_KEY)
        .map(|s| s.as_str());
    let fp_etag = install_fingerprints(
        &window,
        force,
        local.fingerprints_etag.as_deref(),
        fp_remote,
        &manifest.sha256,
    )
    .await
    .map_err(|e| e.to_string())?
    .or(local.fingerprints_etag);

    // Migrate already-created profiles AND the fingerprint library (incl.
    // user-added) to the new engine descriptor (UA + client_hints incl. grease).
    // Runs only when the version-or-grease signature changed since last time.
    let sig = migration_signature(&target_ver, &manifest);
    let mut migrated = true;
    if local.applied_signature.as_deref() != Some(sig.as_str()) {
        match migrate_all_blocking(
            target_ver.clone(),
            manifest.grease_brand.clone(),
            manifest.grease_version.clone(),
            manifest.tls.clone(),
            manifest.android_chromium_version.clone(),
            manifest.desktop_chromium_versions.clone(),
        )
        .await
        {
            Some(n) if n > 0 => {
                eprintln!("[runtime] migrated {n} profile/fingerprint file(s) to {sig}");
            }
            Some(_) => {}
            None => migrated = false,
        }
    }

    save_manifest(&Manifest {
        browser_etag: Some(browser_etag),
        widevine_etag,
        fingerprints_etag: fp_etag,
        applied_chromium_version: applied_after(
            migrated,
            target_ver.clone(),
            local.applied_chromium_version.clone(),
        ),
        applied_signature: applied_after(migrated, sig, local.applied_signature.clone()),
        // Authoritative: we just successfully extracted exactly target_ver (the
        // old tree was wiped first). Recording the known value beats re-reading
        // it off disk, which is what let a leftover `<old>.manifest` keep the
        // version "stuck" and re-download every launch.
        installed_chromium_version: Some(target_ver),
        // Carried through when nothing was downloaded.
        installed_engine_build: if need_browser {
            manifest.engine_build.clone()
        } else {
            local.installed_engine_build.clone()
        },
    })
    .map_err(|e| e.to_string())?;

    let _ = window.emit("runtime:done", ());
    runtime_status().await
}

/// Download + seed fingerprint library. Bundled templates are always
/// overwritten (so version bumps propagate); user-added files are left in place.
async fn install_fingerprints(
    window: &Window,
    force: bool,
    local_etag: Option<&str>,
    remote_etag: Option<&str>,
    hashes: &std::collections::HashMap<String, String>,
) -> Result<Option<String>> {
    if !force {
        if let (Some(local), Some(remote)) = (local_etag, remote_etag) {
            if local == remote {
                return Ok(None);
            }
        }
    }

    let dir = crate::store::fingerprints_dir()?;
    let spec = ArchiveSpec {
        key: FINGERPRINTS_ARCHIVE_KEY.into(),
        label: "Fingerprint library".into(),
    };
    // Stage outside fingerprints_dir to keep the zip wrapper dir out of the library.
    let staging = dir.join(".staging");
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;
    let etag = download_and_extract(window, &spec, &staging, hashes).await?;

    let src = staging.join(FINGERPRINTS_TOP_DIR);
    let walk = if src.exists() { src } else { staging.clone() };
    let mut added = 0;
    let mut overwritten = 0;
    for ent in fs::read_dir(&walk)? {
        let ent = ent?;
        let p = ent.path();
        if p.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        // Always overwrite bundled templates so engine-version bumps reach
        // existing libraries. User-added fingerprints (names not in the bundle)
        // are never iterated here, so they stay untouched.
        let dst = dir.join(p.file_name().unwrap());
        let existed = dst.exists();
        fs::copy(&p, &dst)?;
        if existed {
            overwritten += 1;
        } else {
            added += 1;
        }
    }
    let _ = fs::remove_dir_all(&staging);
    eprintln!("[runtime] fingerprints sync: added={added} overwritten={overwritten}");
    Ok(Some(etag))
}

/// Download and extract the engine into staging, then swap it in.
async fn install_engine(
    window: &Window,
    spec: &ArchiveSpec,
    base: &Path,
    hashes: &std::collections::HashMap<String, String>,
) -> Result<String> {
    let staging = base.join(ENGINE_STAGING);
    let _ = fs::remove_dir_all(&staging);
    fs::create_dir_all(&staging)?;
    let result = match download_and_extract(window, spec, &staging, hashes).await {
        Ok(etag) => swap_engine(base, &staging).map(|()| etag),
        Err(e) => Err(e),
    };
    let _ = fs::remove_dir_all(&staging);
    result
}

/// Replace the live engine with the one extracted in `staging`, by rename.
/// Refuses an extract that holds no browser binary, and puts the old engine
/// back when the second rename fails, so every failure leaves a working engine.
fn swap_engine(base: &Path, staging: &Path) -> Result<()> {
    if !staging.join(binary_rel()).is_file() {
        anyhow::bail!(crate::errcode::code("runtime.archiveIncomplete"));
    }
    let live = base.join(engine_root_dir());
    let old = base.join(ENGINE_OLD);
    let _ = fs::remove_dir_all(&old);
    let had_old = live.exists();
    if had_old {
        // On Windows a still-running engine refuses here (os error 32), before
        // anything has moved.
        fs::rename(&live, &old)?;
    }
    if let Err(e) = fs::rename(staging.join(engine_root_dir()), &live) {
        if had_old {
            let _ = fs::rename(&old, &live);
        }
        return Err(e.into());
    }
    // Whatever else the archive holds at its top level lands beside the engine,
    // as the old extract-in-place did.
    for ent in fs::read_dir(staging)?.flatten() {
        if ent.path().extension().and_then(|e| e.to_str()) == Some("tmp") {
            continue;
        }
        let dst = base.join(ent.file_name());
        if dst.is_dir() {
            let _ = fs::remove_dir_all(&dst);
        }
        fs::rename(ent.path(), &dst)?;
    }
    let _ = fs::remove_dir_all(&old);
    Ok(())
}

/// A launcher that died between the two renames of `swap_engine` leaves the
/// old engine parked in `ENGINE_OLD` and none live; put it back.
fn recover_interrupted_swap(base: &Path) {
    let live = base.join(engine_root_dir());
    let old = base.join(ENGINE_OLD);
    let inside = binary_rel()
        .strip_prefix(engine_root_dir())
        .map(Path::to_path_buf)
        .unwrap_or_default();
    if !live.exists() && old.join(inside).is_file() {
        let _ = fs::rename(&old, &live);
    }
}

/// Stream archive → temp file → check its SHA-256 → extract; emits
/// `runtime:progress` events.
async fn download_and_extract(
    window: &Window,
    spec: &ArchiveSpec,
    base: &Path,
    hashes: &std::collections::HashMap<String, String>,
) -> Result<String> {
    use sha2::Digest;
    let url = format!("{PUB_BASE}/{}", spec.key);
    // No total timeout -- the archive is hundreds of megabytes on any link --
    // but a stalled connection fails instead of hanging the setup screen.
    let mut resp = crate::net::client_builder()?
        .connect_timeout(std::time::Duration::from_secs(10))
        .read_timeout(std::time::Duration::from_secs(60))
        .build()?
        .get(&url)
        .send()
        .await?
        .error_for_status()?;
    let total = resp.content_length().unwrap_or(0);
    let etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.trim_matches('"').to_string())
        .unwrap_or_default();

    let tmp = base.join(format!("{}.tmp", spec.key));
    let mut hasher = sha2::Sha256::new();
    {
        let mut out = tokio::fs::File::create(&tmp).await?;
        let mut received: u64 = 0;
        let mut last_pct: u64 = u64::MAX;
        while let Some(chunk) = resp.chunk().await? {
            out.write_all(&chunk).await?;
            hasher.update(&chunk);
            received += chunk.len() as u64;
            // Emit once per integer percent.
            let pct = received.saturating_mul(100).checked_div(total).unwrap_or(0);
            if pct != last_pct {
                last_pct = pct;
                let _ = window.emit(
                    "runtime:progress",
                    serde_json::json!({
                        "label": spec.label,
                        "phase": "download",
                        "received": received,
                        "total": total,
                        "percent": pct,
                    }),
                );
            }
        }
        out.flush().await?;
    }
    let actual = format!("{:x}", hasher.finalize());
    if let Err(e) = check_sha256(
        &spec.key,
        hashes.get(&spec.key).map(String::as_str),
        &actual,
    ) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    let _ = window.emit(
        "runtime:progress",
        serde_json::json!({
            "label": spec.label,
            "phase": "extract",
            "received": total,
            "total": total,
            "percent": 100,
        }),
    );

    let zip_path = tmp.clone();
    let dest = base.to_path_buf();
    tokio::task::spawn_blocking(move || -> Result<()> {
        // On macOS / Linux shell out to the system `unzip`: the Rust `zip`
        // crate's `extract()` does not restore symlinks (rewrites them as
        // text files) or +x bits, and Linux archives that store entries
        // out-of-order vs. their parent dirs trip its file-create with
        // ENOENT ("os error 2") before the parent dir entry is processed.
        // `unzip` handles all three correctly.
        #[cfg(unix)]
        {
            use std::process::Command;
            fs::create_dir_all(&dest)?;
            let out = Command::new("unzip")
                .arg("-q")
                .arg("-o")
                .arg(&zip_path)
                .arg("-d")
                .arg(&dest)
                .output()
                .map_err(|e| {
                    anyhow::anyhow!(crate::errcode::code_with(
                        "runtime.unzipMissing",
                        &[("detail", &e.to_string())]
                    ))
                })?;
            // unzip exit codes: 0 = clean, 1 = warnings (e.g. archives
            // zipped on Windows have backslashes; extraction still
            // completes correctly), 2+ = real fatal errors per unzip(1).
            let code = out.status.code().unwrap_or(-1);
            if code > 1 {
                let stderr = String::from_utf8_lossy(&out.stderr);
                anyhow::bail!(crate::errcode::code_with(
                    "runtime.unzipFailed",
                    &[
                        ("path", &zip_path.display().to_string()),
                        ("code", &code.to_string()),
                        ("detail", stderr.trim())
                    ]
                ));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let f = fs::File::open(&zip_path)?;
            let mut archive = zip::ZipArchive::new(f)?;
            archive.extract(&dest)?;
            Ok(())
        }
    })
    .await??;

    let _ = fs::remove_file(&tmp);

    // Linux/mac archives produced on Windows lose every Unix exec bit;
    // restore +x on every ELF/Mach-O file under the runtime tree (not
    // just the main binary — chrome spawns chrome_crashpad_handler,
    // chrome_sandbox, etc., and they all need the exec bit).
    #[cfg(unix)]
    {
        if let Ok(root) = runtime_dir() {
            fix_unix_exec_bits(&root);
        }
    }

    Ok(etag)
}

/// Only the bytes the manifest names are extracted. An archive the manifest
/// has no hash for (or no manifest at all) is refused too: the bucket is not
/// this fork's, and the engine runs with every profile's cookies.
fn check_sha256(key: &str, expected: Option<&str>, actual: &str) -> Result<()> {
    let Some(expected) = expected else {
        anyhow::bail!(crate::errcode::code_with(
            "runtime.archiveUnverified",
            &[("archive", key)]
        ));
    };
    if !expected.eq_ignore_ascii_case(actual) {
        anyhow::bail!(crate::errcode::code_with(
            "runtime.archiveChecksumMismatch",
            &[("archive", key)]
        ));
    }
    Ok(())
}

/// First-4-bytes magic check; matches ELF + every Mach-O flavour.
#[cfg(unix)]
fn fix_unix_exec_bits(root: &Path) {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    const MAGIC: &[[u8; 4]] = &[
        [0x7f, b'E', b'L', b'F'], // ELF
        [0xfe, 0xed, 0xfa, 0xcf],
        [0xcf, 0xfa, 0xed, 0xfe], // Mach-O 64 BE/LE
        [0xfe, 0xed, 0xfa, 0xce],
        [0xce, 0xfa, 0xed, 0xfe], // Mach-O 32 BE/LE
        [0xca, 0xfe, 0xba, 0xbe],
        [0xbe, 0xba, 0xfe, 0xca], // Mach-O universal
    ];
    fn walk(dir: &Path, magic: &[[u8; 4]]) {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        for ent in entries.flatten() {
            let p = ent.path();
            let Ok(ft) = ent.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                walk(&p, magic);
                continue;
            }
            if !ft.is_file() {
                continue;
            }
            let mut head = [0u8; 4];
            let Ok(mut f) = fs::File::open(&p) else {
                continue;
            };
            if f.read_exact(&mut head).is_err() {
                continue;
            }
            if !magic.contains(&head) {
                continue;
            }
            if let Ok(meta) = fs::metadata(&p) {
                let mut perm = meta.permissions();
                perm.set_mode(perm.mode() | 0o111);
                let _ = fs::set_permissions(&p, perm);
            }
        }
    }
    walk(root, MAGIC);
}

/// Move Widevine to `<Framework>.framework/Versions/<ver>/Libraries/WidevineCdm/`.
#[cfg(target_os = "macos")]
fn place_widevine(base: &Path) -> Result<()> {
    let src = base.join("ShardX-Widevine-Mac-arm64").join("WidevineCdm");
    if !src.exists() {
        return Ok(());
    }
    let versions = base
        .join("ShardX-Mac-arm64")
        .join("ShardX.app")
        .join("Contents")
        .join("Frameworks")
        .join("ShardX Framework.framework")
        .join("Versions");
    // The engine's own version folder: the constant lags whenever the manifest
    // moves to a build this launcher was not compiled with.
    let version = framework_version(&versions).unwrap_or_else(|| CHROMIUM_VERSION.to_string());
    let dst = versions.join(version).join("Libraries").join("WidevineCdm");
    if dst.exists() {
        let _ = fs::remove_dir_all(&dst);
    }
    fs::create_dir_all(
        dst.parent()
            .context(crate::errcode::code("runtime.noWidevineParent"))?,
    )?;
    fs::rename(&src, &dst)?;
    let _ = fs::remove_dir(base.join("ShardX-Widevine-Mac-arm64"));
    Ok(())
}

/// The one `<major>.<minor>.<build>.<patch>` folder under a framework's
/// `Versions/` (beside the `Current` link), when there is exactly one.
#[cfg(any(target_os = "macos", test))]
fn framework_version(versions: &Path) -> Option<String> {
    let mut found = fs::read_dir(versions).ok()?.flatten().filter_map(|e| {
        let name = e.file_name().into_string().ok()?;
        let dotted =
            name.split('.').count() == 4 && name.split('.').all(|p| p.parse::<u32>().is_ok());
        (dotted && e.path().is_dir()).then_some(name)
    });
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

/// Windows flat layout: WidevineCdm/ sits beside chrome.exe.
#[cfg(target_os = "windows")]
fn place_widevine(base: &Path) -> Result<()> {
    let src = base.join("ShardX-Widevine-Win").join("WidevineCdm");
    if !src.exists() {
        return Ok(());
    }
    let dst = base.join("ShardX-Windows").join("WidevineCdm");
    if dst.exists() {
        let _ = fs::remove_dir_all(&dst);
    }
    fs::rename(&src, &dst)?;
    let _ = fs::remove_dir(base.join("ShardX-Widevine-Win"));
    Ok(())
}

/// Linux: WidevineCdm/ next to chrome binary (flat layout).
#[cfg(target_os = "linux")]
fn place_widevine(base: &Path) -> Result<()> {
    let src = base.join("ShardX-Widevine-Linux").join("WidevineCdm");
    if !src.exists() {
        return Ok(());
    }
    let dst = base.join("ShardX-Linux").join("WidevineCdm");
    if dst.exists() {
        let _ = fs::remove_dir_all(&dst);
    }
    fs::rename(&src, &dst)?;
    let _ = fs::remove_dir(base.join("ShardX-Widevine-Linux"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const M1: &str = "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)";

    /// Prints where the engine lives so the MCP browser harness can set
    /// `SHARDX_TEST_ENGINE` without guessing a path.
    #[test]
    #[ignore]
    fn print_engine_path() {
        println!("{}", binary_path().unwrap().display());
    }

    fn mac(renderer: &str, vendor: &str, features: serde_json::Value) -> serde_json::Value {
        json!({
            "navigator": { "platform": "macOS", "platform_version": "15.6.1" },
            "webgl": { "renderer": renderer },
            "webgpu": { "vendor": vendor, "features": features },
        })
    }

    #[test]
    fn apple_m_lists_gain_the_chrome_157_features_in_order_and_once() {
        let mut m1 = mac(
            M1,
            "apple",
            json!(["shader-f16", "texture-compression-etc2", "timestamp-query"]),
        );
        assert!(add_apple_webgpu_features(&mut m1));
        assert_eq!(
            m1["webgpu"]["features"],
            json!([
                "shader-f16",
                "texture-compression-etc2",
                "texture-compression-unaligned",
                "timestamp-query"
            ]),
            "M1 has no atomic-vec2u-min-max"
        );
        assert!(!add_apple_webgpu_features(&mut m1), "once");

        let m3 = "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Max, Unspecified Version)";
        let mut m3 = mac(
            m3,
            "apple",
            json!(["shader-f16", "texture-compression-unaligned"]),
        );
        assert!(add_apple_webgpu_features(&mut m3));
        assert_eq!(
            m3["webgpu"]["features"],
            json!([
                "atomic-vec2u-min-max",
                "shader-f16",
                "texture-compression-unaligned"
            ])
        );
    }

    #[test]
    fn other_gpus_and_host_webgpu_lists_are_left_alone() {
        let feats = json!(["shader-f16"]);
        let intel =
            "ANGLE (Intel, ANGLE Metal Renderer: Intel(R) UHD Graphics 630, Unspecified Version)";
        let apple_gpu = "ANGLE (Apple, ANGLE Metal Renderer: Apple GPU, Unspecified Version)";
        for mut cfg in [
            mac(intel, "intel", feats.clone()),
            mac(M1, "intel", feats.clone()),
            mac(apple_gpu, "apple", feats.clone()),
            mac(M1, "apple", json!([])),
            json!({ "webgl": { "renderer": M1 }, "webgpu": { "vendor": "apple" } }),
        ] {
            let before = cfg.clone();
            assert!(!add_apple_webgpu_features(&mut cfg));
            assert_eq!(cfg, before);
        }
    }

    #[test]
    fn claims_mobile_matches_the_engines_three_signals() {
        let m = |v: serde_json::Value| claims_mobile(v.as_object().unwrap());
        assert!(m(json!({"client_hints": {"mobile": true}})));
        assert!(m(json!({"client_hints": {"platform": "Android"}})));
        assert!(m(
            json!({"navigator": {"user_agent": "Mozilla/5.0 (Linux; Android 15) Chrome"}})
        ));
        assert!(!m(
            json!({"navigator": {"user_agent": "Mozilla/5.0 (Macintosh) Chrome"}})
        ));
        assert!(!m(json!({"navigator": {"platform": "Linux armv8l"}})));
    }

    fn phone() -> serde_json::Value {
        json!({ "navigator": { "platform": "Android",
                "user_agent": "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Mobile Safari/537.36" },
            "client_hints": { "mobile": true, "brand_version": "156", "brand_full_version": "156.0.8078.48" } })
    }

    #[test]
    fn a_phone_reports_the_android_build_and_chromes_brand() {
        let mut p = phone();
        assert!(migrate_value(
            &mut p,
            "157.0.8103.50",
            None,
            None,
            None,
            Some("157.0.8103.38"),
            None
        ));
        let ch = &p["client_hints"];
        assert_eq!(ch["brand_full_version"], "157.0.8103.38");
        assert_eq!(
            (ch["chrome_build"].as_i64(), ch["chrome_patch"].as_i64()),
            (Some(8103), Some(38))
        );
        assert_eq!(ch["brand"], "Google Chrome");
        assert!(p["navigator"]["user_agent"]
            .as_str()
            .unwrap()
            .contains("Chrome/157.0.0.0 Mobile"));
        assert!(
            !migrate_value(
                &mut p,
                "157.0.8103.50",
                None,
                None,
                None,
                Some("157.0.8103.38"),
                None
            ),
            "once"
        );

        // An Android build of another major is not trusted; the engine's own is used.
        let mut q = phone();
        assert!(migrate_value(
            &mut q,
            "157.0.8103.50",
            None,
            None,
            None,
            Some("156.0.1.1"),
            None
        ));
        assert_eq!(q["client_hints"]["brand_full_version"], "157.0.8103.50");
    }

    #[test]
    fn a_desktop_profile_keeps_the_engine_build_and_its_brand() {
        let mut d = json!({ "navigator": { "platform": "Windows", "platform_version": "15.0.0",
                "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/156.0.0.0 Safari/537.36" },
            "client_hints": { "mobile": false, "brand": "Microsoft Edge", "platform_version": "15.0.0" } });
        assert!(migrate_value(
            &mut d,
            "157.0.8103.50",
            None,
            None,
            None,
            Some("157.0.8103.38"),
            None
        ));
        assert_eq!(d["client_hints"]["brand_full_version"], "157.0.8103.50");
        assert_eq!(d["client_hints"]["brand"], "Microsoft Edge");
    }

    #[test]
    fn each_desktop_os_reports_the_build_it_is_shipped() {
        let versions: DesktopVersions = [
            ("macOS", "158.0.8127.37"),
            ("Windows", "158.0.8127.37"),
            ("Linux", "158.0.8127.36"),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        for (platform, want) in [
            ("macOS", "158.0.8127.37"),
            ("Windows", "158.0.8127.37"),
            ("Linux", "158.0.8127.36"),
        ] {
            let mut p = json!({ "navigator": { "platform": platform, "user_agent": "Mozilla/5.0 Chrome/157.0.0.0 Safari/537.36" },
                "client_hints": { "mobile": false, "brand_full_version": "157.0.8103.50" } });
            assert!(migrate_value(
                &mut p,
                "158.0.8127.36",
                None,
                None,
                None,
                None,
                Some(&versions)
            ));
            assert_eq!(p["client_hints"]["brand_full_version"], want, "{platform}");
            assert_eq!(
                p["client_hints"]["chrome_patch"].as_i64(),
                want.rsplit('.').next().unwrap().parse().ok(),
                "{platform}"
            );
            assert!(
                !migrate_value(
                    &mut p,
                    "158.0.8127.36",
                    None,
                    None,
                    None,
                    None,
                    Some(&versions)
                ),
                "once: {platform}"
            );
        }
        // A phone keeps the Android build; another major and an unnamed OS take the engine's.
        let mut p = phone();
        migrate_value(
            &mut p,
            "158.0.8127.36",
            None,
            None,
            None,
            Some("158.0.8127.42"),
            Some(&versions),
        );
        assert_eq!(p["client_hints"]["brand_full_version"], "158.0.8127.42");
        let other: DesktopVersions = [("Windows".to_string(), "157.0.8103.50".to_string())]
            .into_iter()
            .collect();
        let mut w =
            json!({ "navigator": { "platform": "Windows" }, "client_hints": { "mobile": false } });
        migrate_value(
            &mut w,
            "158.0.8127.36",
            None,
            None,
            None,
            None,
            Some(&other),
        );
        assert_eq!(w["client_hints"]["brand_full_version"], "158.0.8127.36");
        let mut l =
            json!({ "navigator": { "platform": "Linux" }, "client_hints": { "mobile": false } });
        migrate_value(
            &mut l,
            "158.0.8127.36",
            None,
            None,
            None,
            None,
            Some(&other),
        );
        assert_eq!(l["client_hints"]["brand_full_version"], "158.0.8127.36");
    }

    #[test]
    fn a_saved_profile_loses_a_windows_version_chrome_never_reports() {
        let mut p = json!({ "navigator": { "platform": "Windows", "platform_version": "17.0.0" },
            "client_hints": { "brand_full_version": "157.0.8103.50", "brand_version": "157",
                "chrome_build": 8103, "chrome_patch": 50, "platform_version": "17.0.0" } });
        assert!(migrate_value(
            &mut p,
            "157.0.8103.50",
            None,
            None,
            None,
            None,
            None
        ));
        assert_eq!(p["navigator"]["platform_version"], "19.0.0");
        assert_eq!(p["client_hints"]["platform_version"], "19.0.0");
        assert!(
            !migrate_value(&mut p, "157.0.8103.50", None, None, None, None, None),
            "once"
        );
    }

    #[test]
    fn an_imported_fingerprint_is_migrated_under_its_wrapper_once() {
        let dir =
            std::env::temp_dir().join(format!("shardx-migrate-wrapped-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("imported.json");
        let entry = json!({ "id": "imported", "label": "Imported", "platform": "Windows",
            "chrome": "156", "gpu": "", "tag_color": "", "payload": {
                "navigator": { "platform": "Windows", "platform_version": "19.0.0",
                    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/156.0.0.0 Safari/537.36" },
                "client_hints": { "brand_version": "156", "platform_version": "19.0.0" } } });
        std::fs::write(&file, entry.to_string()).unwrap();

        assert_eq!(
            migrate_dir_to(&dir, "157.0.8103.50", None, None, None, None, None, None).unwrap(),
            1
        );
        let got: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
        assert_eq!(got["chrome"], "157");
        assert_eq!(
            got["payload"]["client_hints"]["brand_full_version"],
            "157.0.8103.50"
        );
        assert!(
            got.get("navigator").is_none(),
            "nothing written beside the payload"
        );
        assert_eq!(
            migrate_dir_to(&dir, "157.0.8103.50", None, None, None, None, None, None).unwrap(),
            0
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A Windows profile on the `win-iris-xe` template; `features` is what its WebGPU list holds.
    fn win_profile(version: &str, features: serde_json::Value) -> serde_json::Value {
        json!({ "_meta": { "gpu_preset_id": "win-iris-xe", "proxy_id": null },
            "name": "shop-1", "notes": "keep me", "timezone": "auto",
            "navigator": { "platform": "Windows", "platform_version": version, "language": "auto" },
            "client_hints": { "platform_version": version, "brand_version": "157",
                "brand_full_version": "157.0.8103.50", "chrome_build": 8103, "chrome_patch": 50 },
            "webgpu": { "vendor": "intel", "architecture": "gen-12lp", "features": features,
                "subgroupMinSize": 8, "subgroupMaxSize": 32 } })
    }

    /// Chrome 158's list for that GPU on Windows 11.
    fn win_template() -> serde_json::Value {
        json!({ "webgpu": { "vendor": "intel", "architecture": "gen-12lp",
            "features": ["shader-f16", "subgroups", "texture-component-swizzle",
                "texture-compression-unaligned", "subgroup-size-control"] } })
    }

    #[test]
    fn a_windows_profile_gains_the_webgpu_features_its_template_gained() {
        let src = win_template();
        // The template's order, then what only the profile has: a fresh profile's list.
        let mut eleven = win_profile(
            "19.0.0",
            json!(["subgroups", "shader-f16", "clip-distances"]),
        );
        assert!(adopt_webgpu_features(&mut eleven, &src));
        assert_eq!(
            eleven["webgpu"]["features"],
            json!([
                "shader-f16",
                "subgroups",
                "texture-component-swizzle",
                "texture-compression-unaligned",
                "subgroup-size-control",
                "clip-distances"
            ])
        );
        let mut fresh = win_profile("19.0.0", src["webgpu"]["features"].clone());
        assert!(
            !adopt_webgpu_features(&mut fresh, &src),
            "a fresh profile is already there"
        );
        assert!(!adopt_webgpu_features(&mut eleven, &src), "once");
        // Chrome on Windows 10 reports neither of the two, so the rest still comes.
        let mut ten = win_profile("10.0.0", json!(["subgroups", "shader-f16"]));
        assert!(adopt_webgpu_features(&mut ten, &src));
        assert_eq!(
            ten["webgpu"]["features"],
            json!(["shader-f16", "subgroups", "texture-component-swizzle"])
        );
    }

    #[test]
    fn webgpu_features_are_left_alone_off_a_windows_template_match() {
        let src = win_template();
        let mut other_gpu = win_profile("19.0.0", json!(["subgroups"]));
        other_gpu["webgpu"]["architecture"] = json!("xe-lpg");
        let mut mac = win_profile("19.0.0", json!(["subgroups"]));
        mac["navigator"]["platform"] = json!("macOS");
        let mut bare = win_profile("19.0.0", json!(null));
        bare["webgpu"].as_object_mut().unwrap().remove("features");
        for mut keep in [
            other_gpu,
            mac,
            bare,
            // A host-own list stays the host's.
            win_profile("19.0.0", json!([])),
        ] {
            let before = keep.clone();
            assert!(!adopt_webgpu_features(&mut keep, &src));
            assert_eq!(keep, before);
        }
    }

    #[test]
    fn saved_profiles_take_the_template_features_once_and_nothing_else_changes() {
        let dir = std::env::temp_dir().join(format!("shardx-adopt-webgpu-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let old = json!(["subgroups", "shader-f16"]);
        let mut unknown = win_profile("19.0.0", old.clone());
        unknown["_meta"]["gpu_preset_id"] = json!("my-own-capture");
        let mut no_preset = win_profile("19.0.0", old.clone());
        no_preset["_meta"] = json!({ "proxy_id": null });
        let files = [
            ("eleven", win_profile("19.0.0", old.clone())),
            ("ten", win_profile("10.0.0", old.clone())),
            ("unknown", unknown),
            ("no-preset", no_preset),
        ];
        for (name, cfg) in &files {
            std::fs::write(
                dir.join(format!("{name}.json")),
                serde_json::to_string_pretty(cfg).unwrap(),
            )
            .unwrap();
        }
        std::fs::write(dir.join("broken.json"), "{ not json").unwrap();
        std::fs::write(dir.join("notes.txt"), "keep").unwrap();
        let templates: std::collections::HashMap<_, _> =
            [("win-iris-xe".to_string(), win_template())]
                .into_iter()
                .collect();
        let migrate = || {
            migrate_dir_to(
                &dir,
                "157.0.8103.50",
                None,
                None,
                None,
                None,
                None,
                Some(&templates),
            )
            .unwrap()
        };
        let read = |name: &str| -> serde_json::Value {
            serde_json::from_str(
                &std::fs::read_to_string(dir.join(format!("{name}.json"))).unwrap(),
            )
            .unwrap()
        };

        assert_eq!(migrate(), 2);

        let mut eleven = win_profile("19.0.0", old.clone());
        eleven["webgpu"]["features"] = json!([
            "shader-f16",
            "subgroups",
            "texture-component-swizzle",
            "texture-compression-unaligned",
            "subgroup-size-control"
        ]);
        assert_eq!(read("eleven"), eleven, "only webgpu.features moved");
        let mut ten = win_profile("10.0.0", old.clone());
        ten["webgpu"]["features"] = json!(["shader-f16", "subgroups", "texture-component-swizzle"]);
        assert_eq!(read("ten"), ten);
        for (name, cfg) in &files[2..] {
            assert_eq!(&read(name), cfg, "{name} untouched");
        }
        assert_eq!(
            std::fs::read_to_string(dir.join("broken.json")).unwrap(),
            "{ not json"
        );
        assert_eq!(migrate(), 0, "once");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file that cannot be replaced does not stop the ones after it. A read-only file refuses the
    /// rename on Windows only.
    #[cfg(windows)]
    #[allow(clippy::permissions_set_readonly_false)] // Windows only: undone so the folder can go
    #[test]
    fn a_file_that_cannot_be_written_does_not_stop_the_migration() {
        let dir = std::env::temp_dir().join(format!("shardx-migrate-skip-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let old = json!(["subgroups"]);
        for name in ["a", "b", "c"] {
            std::fs::write(
                dir.join(format!("{name}.json")),
                serde_json::to_string_pretty(&win_profile("19.0.0", old.clone())).unwrap(),
            )
            .unwrap();
        }
        let locked = dir.join("b.json");
        let mut perms = std::fs::metadata(&locked).unwrap().permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(&locked, perms).unwrap();
        let templates = [("win-iris-xe".to_string(), win_template())]
            .into_iter()
            .collect();

        let n = migrate_dir_to(
            &dir,
            "157.0.8103.50",
            None,
            None,
            None,
            None,
            None,
            Some(&templates),
        )
        .unwrap();

        assert_eq!(n, 2, "the two writable files are migrated");
        let mut perms = std::fs::metadata(&locked).unwrap().permissions();
        perms.set_readonly(false);
        std::fs::set_permissions(&locked, perms).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn widevine_goes_to_the_framework_version_on_disk() {
        let dir = std::env::temp_dir().join(format!("shardx-fw-versions-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("157.0.8103.50")).unwrap();
        std::fs::create_dir_all(dir.join("Current")).unwrap();
        assert_eq!(framework_version(&dir).as_deref(), Some("157.0.8103.50"));
        std::fs::create_dir_all(dir.join("156.0.8078.48")).unwrap();
        assert_eq!(framework_version(&dir), None, "two versions: not a guess");
        assert_eq!(framework_version(&dir.join("missing")), None);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_install_without_a_manifest_keeps_the_version_on_disk() {
        let on_disk = Manifest {
            installed_chromium_version: Some("158.0.8127.36".into()),
            ..Manifest::default()
        };
        let silent = RemoteManifest::default();
        assert_eq!(target_version(&silent, &on_disk), "158.0.8127.36");
        let named = RemoteManifest {
            chromium_version: Some("159.0.8154.58".into()),
            ..RemoteManifest::default()
        };
        assert_eq!(target_version(&named, &on_disk), "159.0.8154.58");
    }

    #[test]
    fn the_migration_signature_moves_with_the_android_build_and_the_revision() {
        let m = RemoteManifest {
            android_chromium_version: Some("157.0.8103.50".into()),
            ..Default::default()
        };
        let sig = migration_signature("157.0.8103.50", &m);
        assert!(
            sig.ends_with(&format!("|157.0.8103.50|m{MIGRATION_REV}")),
            "{sig}"
        );
        assert_ne!(
            sig,
            migration_signature("157.0.8103.50", &RemoteManifest::default())
        );
    }

    #[test]
    fn the_migration_signature_moves_with_the_desktop_builds() {
        let with = |v: &str| RemoteManifest {
            desktop_chromium_versions: Some(
                [("Windows".to_string(), v.to_string())]
                    .into_iter()
                    .collect(),
            ),
            ..Default::default()
        };
        let a = migration_signature("158.0.8127.36", &with("158.0.8127.37"));
        assert!(a.contains("|dWindows=158.0.8127.37|m"), "{a}");
        assert_ne!(
            a,
            migration_signature("158.0.8127.36", &with("158.0.8127.38"))
        );
        assert_ne!(
            a,
            migration_signature("158.0.8127.36", &RemoteManifest::default())
        );
    }

    /// NEW-F: a migration that panics is not "applied": the caller gets `None`
    /// and records nothing new, so the next start runs it again.
    #[test]
    fn a_migration_that_panicked_is_not_recorded_as_applied() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        assert_eq!(rt.block_on(blocking(|| 3usize)), Some(3));
        let lost = rt.block_on(blocking(|| -> usize { panic!("the migration failed") }));
        assert_eq!(lost, None);
        assert_eq!(applied_after(true, "new", Some("old")), Some("new"));
        assert_eq!(applied_after(false, "new", Some("old")), Some("old"));
        assert_eq!(applied_after(false, "new", None), None);
    }

    /// #114: a network that accepts the connection and never answers used to
    /// hold the first-run gate, and with it the whole window, indefinitely.
    #[tokio::test]
    async fn a_manifest_host_that_never_answers_gives_up() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/runtime.json", listener.local_addr().unwrap());
        let _held = std::thread::spawn(move || {
            let conns: Vec<_> = listener.incoming().take(1).collect();
            std::thread::sleep(std::time::Duration::from_secs(60));
            drop(conns);
        });

        let started = std::time::Instant::now();
        let got = tokio::time::timeout(
            std::time::Duration::from_secs(20),
            fetch_manifest_with(&url, reqwest::Client::builder().no_proxy()),
        )
        .await
        .expect("fetch_manifest must give up on its own");

        assert!(got.archives.is_empty());
        assert!(started.elapsed() < std::time::Duration::from_secs(15));
    }

    #[test]
    fn an_archive_is_extracted_only_with_the_checksum_the_manifest_names() {
        use crate::errcode::has_code;
        let hash = "44fb1a3afd884d650904b88637eef8cede162ea5d302292a7b8813deafb751dc";
        check_sha256("a.zip", Some(hash), hash).unwrap();
        check_sha256("a.zip", Some(&hash.to_uppercase()), hash).unwrap();
        let wrong = check_sha256("a.zip", Some(hash), &"0".repeat(64)).unwrap_err();
        assert!(has_code(
            &wrong.to_string(),
            "runtime.archiveChecksumMismatch"
        ));
        let none = check_sha256("a.zip", None, hash).unwrap_err();
        assert!(has_code(&none.to_string(), "runtime.archiveUnverified"));
    }

    /// The manifest this fork publishes: each checksum names an archive and is
    /// a SHA-256, so a typo refuses installs here rather than on a user's machine.
    #[tokio::test]
    async fn the_published_manifest_carries_archive_checksums() {
        use std::io::{Read, Write};
        let body = include_str!("../../runtime.json");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/runtime.json", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.read(&mut [0u8; 4096]);
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        });

        let got = fetch_manifest_with(&url, reqwest::Client::builder().no_proxy()).await;
        assert!(!got.sha256.is_empty());
        // Every archive the launcher may download is named: one without is refused at install.
        for key in got.archives.keys() {
            assert!(got.sha256.contains_key(key), "{key} has no sha256");
        }
        // Each desktop OS names a build of the engine's major.
        let engine = got.chromium_version.as_deref().unwrap();
        let desktop = got.desktop_chromium_versions.as_ref().unwrap();
        for (os, v) in desktop {
            assert_eq!(v.split('.').next(), engine.split('.').next(), "{os}: {v}");
        }
        for (key, hash) in &got.sha256 {
            assert!(got.archives.contains_key(key), "{key} is not an archive");
            assert!(
                hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
                "{key}: {hash}"
            );
        }
    }

    #[test]
    fn a_complete_engine_replaces_the_old_one() {
        let base = tempfile::tempdir().unwrap();
        let staging = base.path().join(ENGINE_STAGING);
        plant(base.path(), "old");
        plant(&staging, "new");

        swap_engine(base.path(), &staging).unwrap();

        assert_eq!(read_bin(base.path()), "new");
        assert!(!base.path().join(ENGINE_OLD).exists());
    }

    #[test]
    fn an_extract_without_a_browser_leaves_the_old_engine() {
        let base = tempfile::tempdir().unwrap();
        let staging = base.path().join(ENGINE_STAGING);
        plant(base.path(), "old");
        fs::create_dir_all(staging.join(engine_root_dir())).unwrap();

        let err = swap_engine(base.path(), &staging).unwrap_err();

        assert!(err.to_string().contains("runtime.archiveIncomplete"));
        assert_eq!(read_bin(base.path()), "old");
    }

    #[test]
    fn a_swap_cut_short_is_undone_on_the_next_check() {
        let base = tempfile::tempdir().unwrap();
        plant(base.path(), "old");
        fs::rename(
            base.path().join(engine_root_dir()),
            base.path().join(ENGINE_OLD),
        )
        .unwrap();

        recover_interrupted_swap(base.path());

        assert_eq!(read_bin(base.path()), "old");
    }

    fn plant(root: &Path, body: &str) {
        let bin = root.join(binary_rel());
        fs::create_dir_all(bin.parent().unwrap()).unwrap();
        fs::write(bin, body).unwrap();
    }

    fn read_bin(root: &Path) -> String {
        fs::read_to_string(root.join(binary_rel())).unwrap()
    }

    #[test]
    fn a_free_engine_has_no_complaint() {
        assert_eq!(engine_busy_message(&[]), None);
    }

    #[test]
    fn a_busy_engine_names_every_profile_holding_it() {
        let msg = engine_busy_message(&["alpha".to_string(), "beta".to_string()])
            .expect("running profiles must block the install");
        assert!(msg.contains("alpha"), "{msg}");
        assert!(msg.contains("beta"), "{msg}");
        // The count tells the operator how many tabs to go close.
        assert!(msg.contains('2'), "{msg}");
    }
}

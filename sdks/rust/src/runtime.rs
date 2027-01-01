//! Runtime cache: download ShardX engine + Widevine CDM + fingerprint
//! library from the ProxyShard CDN, extract into a per-user cache dir, place
//! Widevine inside the engine bundle, remember etags so subsequent runs are
//! zero-network. Mirrors `src-tauri/src/runtime.rs` in the launcher and the
//! Node/Python SDK `runtime` module.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;

pub const PUB_BASE: &str = "https://pub-e57a7c60f6934eb09a6600bf2fc59cdc.r2.dev";
pub const CHROMIUM_VERSION: &str = "159.0.8154.58";
/// This SDK's own version, compared against the manifest's `min_sdk_version`.
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Version manifest (GitHub raw) — one tiny GET yields every archive's current
/// etag, so we never poll R2/S3 (no per-archive HEAD).
pub const MANIFEST_URL: &str =
    "https://raw.githubusercontent.com/huuhungn/ShardBrowser/main/runtime.json";

const FINGERPRINTS_KEY: &str = "ShardX-Fingerprints.zip";
const FINGERPRINTS_TOP_DIR: &str = "shardx-fingerprints";

/// Download-progress callback: `(label, received_bytes, total_bytes)`.
pub type ProgressCb = Arc<dyn Fn(&str, u64, u64) + Send + Sync>;

/// One downloadable archive on the CDN.
#[derive(Clone, Debug)]
pub struct Archive {
    pub key: String,
    pub label: String,
}

/// Per-host archive set + extracted paths.
#[derive(Clone, Debug)]
pub struct HostSpec {
    pub browser: Archive,
    pub widevine: Option<Archive>,
    pub binary_subpath: Vec<String>,
    pub widevine_subpath: Vec<String>,
}

fn arc(key: &str, label: &str) -> Archive {
    Archive {
        key: key.into(),
        label: label.into(),
    }
}

/// Archives + layout for the current host; errors on unsupported platforms.
#[allow(clippy::needless_return)]
pub fn host_spec() -> Result<HostSpec> {
    let p = |parts: &[&str]| parts.iter().map(|s| s.to_string()).collect::<Vec<_>>();

    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        return Ok(HostSpec {
            browser: arc("ShardX-Mac-arm64.zip", "ShardX browser (macOS arm64)"),
            widevine: Some(arc("ShardX-Widevine-Mac-arm64.zip", "Widevine CDM")),
            binary_subpath: p(&[
                "ShardX-Mac-arm64",
                "ShardX.app",
                "Contents",
                "MacOS",
                "ShardX",
            ]),
            widevine_subpath: p(&[
                "ShardX-Mac-arm64",
                "ShardX.app",
                "Contents",
                "Frameworks",
                "ShardX Framework.framework",
                "Versions",
                CHROMIUM_VERSION,
                "Libraries",
                "WidevineCdm",
            ]),
        });
    }
    #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
    {
        return Ok(HostSpec {
            browser: arc("ShardX-Windows.zip", "ShardX browser (Windows x64)"),
            widevine: Some(arc("ShardX-Widevine-Win.zip", "Widevine CDM")),
            binary_subpath: p(&["ShardX-Windows", "chrome.exe"]),
            widevine_subpath: p(&["ShardX-Windows", "WidevineCdm"]),
        });
    }
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    {
        return Ok(HostSpec {
            browser: arc("ShardX-Linux.zip", "ShardX browser (Linux x64)"),
            widevine: Some(arc("ShardX-Widevine-Linux.zip", "Widevine CDM")),
            binary_subpath: p(&["ShardX-Linux", "chrome"]),
            widevine_subpath: p(&["ShardX-Linux", "WidevineCdm"]),
        });
    }
    #[allow(unreachable_code)]
    Err(anyhow!(
        "Unsupported host. ShardX ships mac-arm64, win-x64, linux-x64."
    ))
}

/// Default per-user cache dir (mirrors the Node SDK layout, `shardx-sdk`).
#[allow(clippy::needless_return)]
pub fn default_cache_dir() -> PathBuf {
    let home = dirs::home_dir().unwrap_or_else(|| PathBuf::from("."));
    #[cfg(target_os = "macos")]
    {
        return home
            .join("Library")
            .join("Application Support")
            .join("shardx-sdk");
    }
    #[cfg(target_os = "windows")]
    {
        return std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.clone())
            .join("shardx-sdk");
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        return std::env::var_os("XDG_CACHE_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".cache"))
            .join("shardx-sdk");
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Manifest {
    #[serde(default)]
    engine_generation: Option<String>,
    browser_etag: Option<String>,
    widevine_etag: Option<String>,
    fingerprints_etag: Option<String>,
    /// Chromium version of the engine last written to disk — the fallback when
    /// the on-disk version marker can't be read (e.g. Linux).
    #[serde(default)]
    installed_chromium_version: Option<String>,
    /// Build stamp of the archive last extracted; fallback when it ships none.
    #[serde(default)]
    installed_engine_build: Option<String>,
    /// Chrome for Android build of the engine's major, for phone profiles.
    #[serde(default)]
    installed_android_chromium_version: Option<String>,
    #[serde(default)]
    installed_desktop_chromium_versions: Option<DesktopVersions>,
}

/// The Chrome build each desktop OS is shipped, keyed as `navigator.platform` names it ("macOS",
/// "Windows", "Linux"), when it is not the engine's own: 158 went out as 158.0.8127.37 for macOS
/// and Windows and 158.0.8127.36 for Linux.
pub type DesktopVersions = std::collections::BTreeMap<String, String>;

/// Engines, as (Chromium version, engine build), that crash when a profile
/// claiming desktop Linux runs behind a proxy (ProxyShard/ShardBrowser#234).
const LINUX_PROXY_CRASH_ENGINES: &[(&str, &str)] =
    &[("159.0.8154.58", "1"), ("159.0.8154.59", "1")];

/// Whether an engine is in `LINUX_PROXY_CRASH_ENGINES`; an unknown build matches on the version alone.
pub fn linux_proxy_crashes(version: &str, build: Option<&str>) -> bool {
    LINUX_PROXY_CRASH_ENGINES
        .iter()
        .any(|(v, b)| *v == version && build.unwrap_or(b) == *b)
}

pub struct Runtime {
    pub root: PathBuf,
    pub spec: HostSpec,
    pub(crate) engine_selection: tokio::sync::RwLock<()>,
    engine_root: std::sync::Mutex<PathBuf>,
    installed_manifest: std::sync::Mutex<Manifest>,
    profiles_override: Option<PathBuf>,
    /// Where the archives come from; a test serves its own.
    archive_base: String,
    progress: Option<ProgressCb>,
    pub(crate) checked: AtomicBool,
    /// Engine chromium version (manifest-driven; set on install()).
    engine_version: std::sync::Mutex<String>,
    /// GREASE brand/version from the manifest (rotates per release; can't be
    /// derived from the version). `(brand, version)`, set on install().
    grease: std::sync::Mutex<(Option<String>, Option<String>)>,
    /// TLS block from the manifest (signature_algorithms / cipher_suites),
    /// applied to profiles on launch so the JA4 hash keeps matching the Chrome
    /// version the profile claims. Set on install().
    tls: std::sync::Mutex<Option<serde_json::Value>>,
    /// Chrome for Android build of the engine's major, for phone profiles.
    android_version: std::sync::Mutex<Option<String>>,
    /// The build each desktop OS reports (see `DesktopVersions`).
    desktop_versions: std::sync::Mutex<Option<DesktopVersions>>,
}

impl Runtime {
    pub fn new(
        cache_dir: Option<PathBuf>,
        profiles_dir: Option<PathBuf>,
        progress: Option<ProgressCb>,
    ) -> Result<Self> {
        let root = cache_dir.unwrap_or_else(default_cache_dir);
        fs::create_dir_all(&root).with_context(|| format!("create cache dir {root:?}"))?;
        let manifest: Manifest = fs::read(root.join("manifest.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        let engine_root = generation_root(&root, &manifest)?;
        Ok(Self {
            engine_root: std::sync::Mutex::new(engine_root),
            installed_manifest: std::sync::Mutex::new(manifest),
            root,
            spec: host_spec()?,
            engine_selection: tokio::sync::RwLock::new(()),
            profiles_override: profiles_dir,
            archive_base: PUB_BASE.to_string(),
            progress,
            checked: AtomicBool::new(false),
            engine_version: std::sync::Mutex::new(CHROMIUM_VERSION.to_string()),
            grease: std::sync::Mutex::new((None, None)),
            tls: std::sync::Mutex::new(None),
            android_version: std::sync::Mutex::new(None),
            desktop_versions: std::sync::Mutex::new(None),
        })
    }

    /// GREASE `(brand, version)` from the manifest (set on install()).
    pub fn grease(&self) -> (Option<String>, Option<String>) {
        self.grease.lock().unwrap().clone()
    }

    /// Chrome for Android build phone profiles report (set on install()).
    pub fn android_chromium_version(&self) -> Option<String> {
        self.android_version.lock().unwrap().clone()
    }

    /// The build each desktop OS reports, keyed as `navigator.platform` names it (set on install()).
    pub fn desktop_chromium_versions(&self) -> Option<DesktopVersions> {
        self.desktop_versions.lock().unwrap().clone()
    }

    /// The build a profile of this platform reports instead of `chromium_version()`, if any.
    pub fn claimed_chromium_version(&self, platform: &str, mobile: bool) -> Option<String> {
        if mobile {
            return self.android_chromium_version();
        }
        self.desktop_versions
            .lock()
            .unwrap()
            .as_ref()
            .and_then(|m| m.get(platform))
            .filter(|v| !v.is_empty())
            .cloned()
    }

    /// TLS overrides from the manifest (set on install()).
    pub fn tls(&self) -> Option<serde_json::Value> {
        self.tls.lock().unwrap().clone()
    }

    /// Engine chromium version (manifest-driven; set on install()).
    pub fn chromium_version(&self) -> String {
        self.engine_version.lock().unwrap().clone()
    }

    /// The engine on disk as (Chromium version, engine build), from what the install recorded.
    pub fn installed_engine(&self) -> Option<(String, Option<String>)> {
        let local = if self.checked.load(Ordering::Relaxed) {
            self.installed_manifest.lock().unwrap().clone()
        } else {
            self.load_manifest()
        };
        Some((
            self.effective_installed_version(&local)?,
            self.installed_engine_build(&local),
        ))
    }

    pub fn manifest_path(&self) -> PathBuf {
        self.root.join("manifest.json")
    }

    pub fn binary_path(&self) -> PathBuf {
        let mut p = self.engine_root.lock().unwrap().clone();
        for seg in &self.spec.binary_subpath {
            p.push(seg);
        }
        p
    }

    pub fn fingerprints_dir(&self) -> PathBuf {
        let d = self.root.join("fingerprints");
        let _ = fs::create_dir_all(&d);
        d
    }

    /// Per-profile user-data-dir root. `<cache>/profiles/` unless overridden.
    pub fn profiles_root(&self) -> PathBuf {
        let d = self
            .profiles_override
            .clone()
            .unwrap_or_else(|| self.root.join("profiles"));
        let _ = fs::create_dir_all(&d);
        d
    }

    pub fn installed(&self) -> bool {
        self.binary_path().exists()
    }

    /// Chromium version of the engine actually on disk — read from the mac
    /// Framework `Versions/<ver>/` dir or the win `<ver>.manifest` file. `None`
    /// on Linux (no on-disk version marker) or when unreadable.
    fn installed_engine_version(&self) -> Option<String> {
        #[cfg(target_os = "macos")]
        {
            let versions = self
                .engine_root
                .lock()
                .unwrap()
                .join("ShardX-Mac-arm64")
                .join("ShardX.app")
                .join("Contents")
                .join("Frameworks")
                .join("ShardX Framework.framework")
                .join("Versions");
            for ent in fs::read_dir(&versions).ok()?.flatten() {
                let name = ent.file_name().to_string_lossy().into_owned();
                if name != "Current" && name.chars().next().is_some_and(|c| c.is_ascii_digit()) {
                    return Some(name);
                }
            }
            None
        }
        #[cfg(target_os = "windows")]
        {
            // Only accept a `<version>.manifest` whose stem parses as a version,
            // so a stray/leftover manifest can't pin a bogus version.
            for ent in fs::read_dir(self.engine_root.lock().unwrap().join("ShardX-Windows"))
                .ok()?
                .flatten()
            {
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) == Some("manifest") {
                    if let Some(stem) = p.file_stem().and_then(|s| s.to_str()) {
                        if stem.contains('.') && stem.starts_with(|c: char| c.is_ascii_digit()) {
                            return Some(stem.to_string());
                        }
                    }
                }
            }
            None
        }
        #[cfg(not(any(target_os = "macos", target_os = "windows")))]
        {
            None
        }
    }

    /// Effective installed version. Trusts the version recorded at install time
    /// (authoritative — written only after a successful extract) over re-reading
    /// it off disk, which can carry stale files from a previous version. On-disk
    /// detection is the fallback for legacy installs with no recorded version.
    fn effective_installed_version(&self, local: &Manifest) -> Option<String> {
        local
            .installed_chromium_version
            .clone()
            .or_else(|| self.installed_engine_version())
    }

    /// Build stamp on disk: `<engine>/shardx-build` when the archive ships one,
    /// else what was recorded at install time.
    fn installed_engine_build(&self, local: &Manifest) -> Option<String> {
        self.installed_engine_build_at(local, &self.engine_root.lock().unwrap())
    }

    fn installed_engine_build_at(&self, local: &Manifest, root: &Path) -> Option<String> {
        self.spec
            .binary_subpath
            .first()
            .map(|dir| root.join(dir).join("shardx-build"))
            .and_then(|p| fs::read_to_string(p).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| local.installed_engine_build.clone())
    }

    /// Chromium version, `engine_build`, or the archive hash — any one of them
    /// means the engine moved. An unknown local value is not a mismatch.
    fn engine_outdated_at(&self, local: &Manifest, remote: &RemoteManifest, root: &Path) -> bool {
        let version_moved = remote
            .chromium_version
            .as_deref()
            .is_some_and(|rv| self.effective_installed_version(local).as_deref() != Some(rv));
        let differs = |have: Option<String>, want: Option<&str>| match (have, want) {
            (Some(h), Some(w)) => !h.is_empty() && h != w,
            _ => false,
        };
        let build_moved = differs(
            self.installed_engine_build_at(local, root),
            remote.engine_build.as_deref(),
        );
        let hash_moved = differs(
            local.browser_etag.clone(),
            remote
                .archives
                .get(&self.spec.browser.key)
                .map(|s| s.as_str()),
        );
        version_moved || build_moved || hash_moved
    }

    fn load_manifest(&self) -> Manifest {
        fs::read_to_string(self.manifest_path())
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default()
    }

    fn save_manifest(&self, m: &Manifest) -> Result<()> {
        let tmp = self
            .root
            .join(format!(".manifest.{:032x}.tmp", rand::random::<u128>()));
        let result = (|| -> Result<()> {
            fs::write(&tmp, serde_json::to_vec_pretty(m)?)?;
            replace_manifest(&tmp, &self.manifest_path())
        })();
        let _ = fs::remove_file(tmp);
        result
    }

    /// Ensure the engine + Widevine + fingerprints are present and current.
    /// Cheap no-op after the first successful call in-process unless `force`.
    /// One installer at a time per cache dir, across processes.
    pub async fn install(&self, force: bool) -> Result<()> {
        if self.checked.load(Ordering::Relaxed) && !force {
            return Ok(());
        }
        let _selection = self.engine_selection.write().await;
        // Fetched before the lock: a slow network must not hold other installers.
        let remote = fetch_manifest().await;
        fs::create_dir_all(&self.root)?;
        let _lock = InstallLock::acquire(&self.root).await?;
        self.install_locked(force, remote).await
    }

    async fn install_locked(&self, force: bool, remote: RemoteManifest) -> Result<()> {
        // Read the local manifest only now: a process that held the lock before
        // us may have installed what we came for.
        let mut local = self.load_manifest();
        let candidate_root = generation_root(&self.root, &local)?;
        // Refused rather than installed: this SDK could not configure it.
        if let Some(min) = remote.min_sdk_version.as_deref() {
            if version_lt(SDK_VERSION, min) {
                anyhow::bail!(
                    "this engine build needs shardx {min} or newer — you are on {SDK_VERSION}; \
                     upgrade the SDK first"
                );
            }
        }
        // Unknown is never a mismatch, so adopt a stamp once or the first bump
        // never lands.
        if self.installed()
            && remote.engine_build.is_some()
            && self
                .installed_engine_build_at(&local, &candidate_root)
                .is_none()
        {
            local.installed_engine_build = remote.engine_build.clone();
        }
        // A None manifest (unreachable) forces nothing.
        let candidate_binary = self
            .spec
            .binary_subpath
            .iter()
            .fold(candidate_root.clone(), |p, s| p.join(s));
        let need_browser = force
            || !candidate_binary.is_file()
            || self.engine_outdated_at(&local, &remote, &candidate_root);
        if need_browser || (self.spec.widevine.is_some() && local.widevine_etag.is_none()) {
            let generation = format!("{:032x}", rand::random::<u128>());
            let staging = self.root.join(format!(".engine-{generation}"));
            fs::create_dir(&staging)?;
            let result = async {
                local.browser_etag = Some(
                    self.download_and_extract(&self.spec.browser, &staging, &remote.sha256)
                        .await?,
                );
                if let Some(wv) = &self.spec.widevine {
                    local.widevine_etag = Some(
                        self.download_and_extract(wv, &staging, &remote.sha256)
                            .await?,
                    );
                    self.place_widevine(&staging)?;
                }
                let binary = self
                    .spec
                    .binary_subpath
                    .iter()
                    .fold(staging.clone(), |p, s| p.join(s));
                anyhow::ensure!(binary.is_file(), "engine archive is missing its executable");
                #[cfg(unix)]
                fix_unix_exec_bits(&staging);
                let published = self.root.join("engines").join(&generation);
                fs::create_dir_all(published.parent().unwrap())?;
                publish_engine(&staging, &published).await?;
                local.engine_generation = Some(generation);
                local.installed_chromium_version = None; // it named the engine before
                if remote.engine_build.is_some() {
                    local.installed_engine_build = remote.engine_build.clone();
                }
                Ok::<(), anyhow::Error>(())
            }
            .await;
            let _ = fs::remove_dir_all(&staging);
            result?;
        }
        // Record the version alongside the generation and commit both now: a failed
        // fingerprint download below must not cost the engine a second time.
        // Offline, the engine on disk is still the one recorded.
        let version = remote
            .chromium_version
            .clone()
            .or_else(|| local.installed_chromium_version.clone())
            .unwrap_or_else(|| CHROMIUM_VERSION.to_string());
        local.installed_chromium_version = Some(version.clone());
        if remote.android_chromium_version.is_some() {
            local.installed_android_chromium_version = remote.android_chromium_version.clone();
        }
        if remote.desktop_chromium_versions.is_some() {
            local.installed_desktop_chromium_versions = remote.desktop_chromium_versions.clone();
        }

        self.save_manifest(&local)?;
        let remote_fp = remote.archives.get(FINGERPRINTS_KEY);
        let fp_has_json = fs::read_dir(self.fingerprints_dir())
            .map(|it| {
                it.flatten()
                    .any(|e| e.path().extension().and_then(|s| s.to_str()) == Some("json"))
            })
            .unwrap_or(false);
        let need_fp = force
            || !fp_has_json
            || remote_fp
                .map(|rf| local.fingerprints_etag.as_deref() != Some(rf.as_str()))
                .unwrap_or(false);
        if need_fp {
            self.install_fingerprints(&remote.sha256).await?;
            if let Some(rf) = remote_fp {
                local.fingerprints_etag = Some(rf.clone());
            }
        }

        self.save_manifest(&local)?;
        // Remember the engine version + grease so launch can normalise profiles.
        *self.engine_version.lock().unwrap() = version;
        *self.grease.lock().unwrap() = (remote.grease_brand.clone(), remote.grease_version.clone());
        *self.tls.lock().unwrap() = remote.tls.clone();
        *self.android_version.lock().unwrap() = remote
            .android_chromium_version
            .clone()
            .or_else(|| local.installed_android_chromium_version.clone());
        *self.desktop_versions.lock().unwrap() = remote
            .desktop_chromium_versions
            .clone()
            .or_else(|| local.installed_desktop_chromium_versions.clone());

        *self.engine_root.lock().unwrap() = generation_root(&self.root, &local)?;

        *self.installed_manifest.lock().unwrap() = local;
        self.checked.store(true, Ordering::Relaxed);
        Ok(())
    }

    async fn download_and_extract(
        &self,
        archive: &Archive,
        dest: &Path,
        hashes: &std::collections::HashMap<String, String>,
    ) -> Result<String> {
        use sha2::Digest;
        let url = format!("{}/{}", self.archive_base, archive.key);
        fs::create_dir_all(dest)?;
        let tmp = dest.join(format!(
            ".{}.{:032x}.tmp",
            archive.key,
            rand::random::<u128>()
        ));
        let mut resp = reqwest::Client::new()
            .get(&url)
            .send()
            .await?
            .error_for_status()
            .with_context(|| format!("download {}", archive.key))?;
        let total = resp.content_length().unwrap_or(0);
        let etag = resp
            .headers()
            .get("etag")
            .and_then(|v| v.to_str().ok())
            .map(|s| s.trim_matches('"').to_string())
            .unwrap_or_default();

        let mut hasher = sha2::Sha256::new();
        {
            let mut out = tokio::fs::File::create(&tmp).await?;
            let mut received: u64 = 0;
            while let Some(chunk) = resp.chunk().await? {
                out.write_all(&chunk).await?;
                hasher.update(&chunk);
                received += chunk.len() as u64;
                if let Some(cb) = &self.progress {
                    cb(&archive.label, received, total);
                }
            }
            out.flush().await?;
        }
        let actual = format!("{:x}", hasher.finalize());
        if let Err(e) = check_sha256(&archive.key, hashes.get(&archive.key), &actual) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }

        let zip_path = tmp.clone();
        let dest = dest.to_path_buf();
        tokio::task::spawn_blocking(move || extract_zip(&zip_path, &dest)).await??;
        let _ = fs::remove_file(&tmp);
        Ok(etag)
    }

    async fn install_fingerprints(
        &self,
        hashes: &std::collections::HashMap<String, String>,
    ) -> Result<()> {
        let dir = self.fingerprints_dir();
        let staging = dir.join(format!(".staging-{:032x}", rand::random::<u128>()));
        fs::create_dir_all(&staging)?;
        let archive = Archive {
            key: FINGERPRINTS_KEY.into(),
            label: "Fingerprint library".into(),
        };
        self.download_and_extract(&archive, &staging, hashes)
            .await?;

        let src = staging.join(FINGERPRINTS_TOP_DIR);
        let walk = if src.exists() { src } else { staging.clone() };
        for ent in fs::read_dir(&walk)? {
            let ent = ent?;
            let p = ent.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            // Always overwrite bundled templates so engine-version bumps reach
            // existing libraries; user-added files (other names) are untouched.
            let dst = dir.join(p.file_name().unwrap());
            fs::copy(&p, &dst)?;
        }
        let _ = fs::remove_dir_all(&staging);
        Ok(())
    }

    fn place_widevine(&self, root: &Path) -> Result<()> {
        let Some(wv) = &self.spec.widevine else {
            return Ok(());
        };
        let wrapper = wv.key.trim_end_matches(".zip");
        let src = root.join(wrapper).join("WidevineCdm");
        anyhow::ensure!(src.is_dir(), "Widevine archive is missing WidevineCdm");
        #[allow(unused_mut)]
        let mut parts = self.spec.widevine_subpath.clone();
        #[cfg(target_os = "macos")]
        {
            let versions = root
                .join(&self.spec.binary_subpath[0])
                .join("ShardX.app/Contents/Frameworks/ShardX Framework.framework/Versions");
            let version = fs::read_dir(versions)?
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .find(|v| v.starts_with(|c: char| c.is_ascii_digit()))
                .context("engine archive is missing its framework version")?;
            for part in &mut parts {
                if part == CHROMIUM_VERSION {
                    *part = version.clone();
                }
            }
        }
        let dst = parts.iter().fold(root.to_path_buf(), |p, s| p.join(s));
        if dst.exists() {
            fs::remove_dir_all(&dst)?;
        }
        fs::create_dir_all(dst.parent().unwrap())?;
        fs::rename(src, dst)?;
        fs::remove_dir_all(root.join(wrapper))?;
        Ok(())
    }
}

#[derive(Default)]
struct RemoteManifest {
    archives: std::collections::HashMap<String, String>,
    /// SHA-256 of each archive, hex: the archives sit in a bucket the manifest's
    /// owner does not control.
    sha256: std::collections::HashMap<String, String>,
    chromium_version: Option<String>,
    /// GREASE brand/version (rotates per release; travels in the manifest as
    /// data since it can't be derived from the version number).
    grease_brand: Option<String>,
    grease_version: Option<String>,
    /// TLS overrides; only the keys present here are applied to a profile.
    tls: Option<serde_json::Value>,
    /// The Chrome for Android build of the same major, for phone profiles.
    android_chromium_version: Option<String>,
    /// The build each desktop OS reports, when it is not `chromium_version`.
    desktop_chromium_versions: Option<DesktopVersions>,
    /// Which build of the engine archive this is, apart from its Chromium
    /// version. Not the manifest-wide `revision`, which also moves for a TLS
    /// or GREASE edit.
    engine_build: Option<String>,
    /// Lowest SDK version this engine build can be driven by.
    min_sdk_version: Option<String>,
}

/// Only the bytes the manifest names are extracted. An archive the manifest has
/// no hash for (or no manifest at all) is refused too: the bucket is not the
/// manifest owner's, and the engine runs with every profile's cookies.
fn generation_root(root: &Path, manifest: &Manifest) -> Result<PathBuf> {
    match manifest.engine_generation.as_deref() {
        None => Ok(root.to_path_buf()),
        Some(id)
            if id.len() == 32
                && id
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) =>
        {
            Ok(root.join("engines").join(id))
        }
        Some(_) => anyhow::bail!("invalid engine generation in manifest.json"),
    }
}

#[cfg(not(windows))]
fn replace_manifest(source: &Path, target: &Path) -> Result<()> {
    fs::rename(source, target)?;
    Ok(())
}

#[cfg(windows)]
fn replace_manifest(source: &Path, target: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(source: *const u16, target: *const u16, flags: u32) -> i32;
    }
    let source: Vec<_> = source.as_os_str().encode_wide().chain(Some(0)).collect();
    let target: Vec<_> = target.as_os_str().encode_wide().chain(Some(0)).collect();
    // Both paths are owned, null-terminated UTF-16 buffers alive for this call.
    if unsafe { MoveFileExW(source.as_ptr(), target.as_ptr(), 1 | 8) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}

/// Rename a complete engine folder into place. On Windows that fails with error 5 or 32 while a
/// virus scanner has a file in it open, so it is tried for ten seconds before the download is lost.
async fn publish_engine(staging: &Path, published: &Path) -> std::io::Result<()> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        match fs::rename(staging, published) {
            Err(error)
                if cfg!(windows)
                    && matches!(error.raw_os_error(), Some(5 | 32))
                    && std::time::Instant::now() < deadline => {}
            result => return result,
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// Persistent cache-scoped OS lock; flock on Unix, LockFileEx on Windows.
/// Never unlink the file: waiters must keep locking the same inode.
struct InstallLock {
    _file: fs::File,
}

impl InstallLock {
    async fn acquire(root: &Path) -> Result<Self> {
        // The holder may be downloading the engine. The OS frees the lock if the holder dies.
        Self::acquire_with(root, std::time::Duration::from_secs(600)).await
    }

    async fn acquire_with(root: &Path, timeout: std::time::Duration) -> Result<Self> {
        fs::create_dir_all(root)?;
        let path = root.canonicalize()?.join(".install.lock");
        let mut options = fs::OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path)?;
        let deadline = std::time::Instant::now() + timeout;
        loop {
            match fs2::FileExt::try_lock_exclusive(&file) {
                Ok(()) => return Ok(Self { _file: file }),
                // Windows reports a held lock as error 33, which has no ErrorKind of its own.
                Err(error)
                    if error.raw_os_error() == fs2::lock_contended_error().raw_os_error() =>
                {
                    if std::time::Instant::now() >= deadline {
                        anyhow::bail!(
                            "another process is installing the engine ({})",
                            path.display()
                        );
                    }
                }
                Err(error) => return Err(error.into()),
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
    }
}

fn check_sha256(key: &str, expected: Option<&String>, actual: &str) -> Result<()> {
    match expected {
        Some(e) if e.eq_ignore_ascii_case(actual) => Ok(()),
        Some(_) => {
            anyhow::bail!("{key} does not match the SHA-256 in the engine manifest; not installed")
        }
        None => anyhow::bail!("the engine manifest has no SHA-256 for {key}; not installed"),
    }
}

/// Dotted-numeric compare; non-numeric parts count as 0.
fn version_lt(a: &str, b: &str) -> bool {
    let parts = |s: &str| -> Vec<u32> {
        s.split(['.', '-', '+'])
            .map(|p| p.parse::<u32>().unwrap_or(0))
            .collect()
    };
    let (va, vb) = (parts(a), parts(b));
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

/// Fetch the version manifest (GitHub raw) — one request that yields every
/// archive's current etag + the chromium version, replacing per-archive HEADs
/// against R2/S3. Empty/None when unreachable.
async fn fetch_manifest() -> RemoteManifest {
    async fn inner() -> Option<RemoteManifest> {
        let resp = reqwest::Client::new().get(MANIFEST_URL).send().await.ok()?;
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
            tls: v.get("tls").filter(|t| t.is_object()).cloned(),
            // Written as a number or a string; both mean the same thing.
            engine_build: v.get("engine_build").and_then(|b| match b {
                serde_json::Value::String(s) => Some(s.clone()),
                serde_json::Value::Number(n) => Some(n.to_string()),
                _ => None,
            }),
            min_sdk_version: str_field("min_sdk_version"),
        })
    }
    inner().await.unwrap_or_default()
}

/// Extract `zip_path` into `dest`. On Unix shell out to system `unzip`
/// (preserves symlinks + exec bits the `zip` crate drops); on Windows use
/// the `zip` crate (no symlinks/exec bits to preserve there).
fn extract_zip(zip_path: &Path, dest: &Path) -> Result<()> {
    fs::create_dir_all(dest)?;
    #[cfg(unix)]
    {
        use std::process::Command;
        let out = Command::new("unzip")
            .arg("-q")
            .arg("-o")
            .arg(zip_path)
            .arg("-d")
            .arg(dest)
            .output()
            .map_err(|e| {
                anyhow!("system `unzip` not found ({e}); install via `apt install unzip` / `brew install unzip`")
            })?;
        let code = out.status.code().unwrap_or(-1);
        if code > 1 {
            anyhow::bail!(
                "unzip failed for {} (exit {}): {}",
                zip_path.display(),
                code,
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let f = fs::File::open(zip_path)?;
        let mut archive = zip::ZipArchive::new(f)?;
        archive.extract(dest)?;
        Ok(())
    }
}

/// Add +x to every ELF/Mach-O file under `root` (Windows zip producers drop
/// Unix exec bits, so chrome + its helpers come out non-executable).
#[cfg(unix)]
fn fix_unix_exec_bits(root: &Path) {
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;
    const MAGIC: &[[u8; 4]] = &[
        [0x7f, b'E', b'L', b'F'],
        [0xfe, 0xed, 0xfa, 0xcf],
        [0xcf, 0xfa, 0xed, 0xfe],
        [0xfe, 0xed, 0xfa, 0xce],
        [0xce, 0xfa, 0xed, 0xfe],
        [0xca, 0xfe, 0xba, 0xbe],
        [0xbe, 0xba, 0xfe, 0xca],
    ];
    fn walk(dir: &Path) {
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
                walk(&p);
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
            if !MAGIC.contains(&head) {
                continue;
            }
            if let Ok(meta) = fs::metadata(&p) {
                let mut perm = meta.permissions();
                perm.set_mode(perm.mode() | 0o111);
                let _ = fs::set_permissions(&p, perm);
            }
        }
    }
    walk(root);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_archive_is_extracted_only_with_the_checksum_the_manifest_names() {
        let hash = "44fb1a3afd884d650904b88637eef8cede162ea5d302292a7b8813deafb751dc".to_string();
        check_sha256("a.zip", Some(&hash), &hash).unwrap();
        check_sha256("a.zip", Some(&hash.to_uppercase()), &hash).unwrap();
        let wrong = check_sha256("a.zip", Some(&hash), &"0".repeat(64)).unwrap_err();
        assert!(wrong.to_string().contains("does not match"), "{wrong}");
        let none = check_sha256("a.zip", None, &hash).unwrap_err();
        assert!(none.to_string().contains("no SHA-256"), "{none}");
    }

    #[tokio::test]
    async fn the_install_lock_is_exclusive_and_released_on_drop() {
        let root = std::env::temp_dir().join(format!("shardx-lock-{:x}", rand::random::<u64>()));
        let first = InstallLock::acquire_with(&root, std::time::Duration::from_secs(2))
            .await
            .unwrap();
        assert!(
            InstallLock::acquire_with(&root, std::time::Duration::from_millis(100))
                .await
                .is_err()
        );
        drop(first);
        let _next = InstallLock::acquire_with(&root, std::time::Duration::from_secs(2))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn a_second_installer_waits_for_the_first() {
        let root = std::env::temp_dir().join(format!("shardx-wait-{:x}", rand::random::<u64>()));
        let first = InstallLock::acquire(&root).await.unwrap();
        let (second, ()) = tokio::join!(InstallLock::acquire(&root), async {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            drop(first);
        });
        drop(second.expect("the second installer waits instead of failing"));
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    async fn an_engine_folder_a_scanner_holds_open_is_published_later() {
        let root = std::env::temp_dir().join(format!("shardx-publish-{:x}", rand::random::<u64>()));
        let staging = root.join("staging");
        fs::create_dir_all(&staging).unwrap();
        fs::write(staging.join("chrome.exe"), "engine").unwrap();
        let scanner = fs::File::open(staging.join("chrome.exe")).unwrap();
        let engine = root.join("engine");
        let (published, ()) = tokio::join!(publish_engine(&staging, &engine), async {
            tokio::time::sleep(std::time::Duration::from_millis(400)).await;
            drop(scanner);
        });
        published.unwrap();
        assert!(engine.join("chrome.exe").is_file() && !staging.exists());
        assert!(publish_engine(&staging, &root.join("none")).await.is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn update_detection_uses_the_candidate_generation_build() {
        let root =
            std::env::temp_dir().join(format!("shardx-candidate-{:x}", rand::random::<u64>()));
        let runtime = Runtime::new(Some(root.clone()), None, None).unwrap();
        let candidate = root.join("candidate");
        let engine = candidate.join(&runtime.spec.binary_subpath[0]);
        fs::create_dir_all(&engine).unwrap();
        fs::write(engine.join("shardx-build"), "2").unwrap();
        let local = Manifest {
            installed_engine_build: Some("1".into()),
            ..Default::default()
        };
        let remote = RemoteManifest {
            engine_build: Some("2".into()),
            ..Default::default()
        };
        assert!(!runtime.engine_outdated_at(&local, &remote, &candidate));
        fs::remove_dir_all(root).unwrap();
    }

    #[tokio::test]
    #[ignore = "subprocess helper for scripts/test-sdk-install-lock.py"]
    async fn install_lock_subprocess_probe() {
        let mode = std::env::var("SHARDX_LOCK_PROBE").unwrap();
        let root = PathBuf::from(std::env::var("SHARDX_LOCK_ROOT").unwrap());
        let lock = InstallLock::acquire_with(&root, std::time::Duration::from_millis(200)).await;
        if mode == "hold" {
            let _held = lock.unwrap();
            fs::write(std::env::var("SHARDX_LOCK_READY").unwrap(), b"ready").unwrap();
            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
        } else {
            println!(
                "SHARDX_LOCK_{}",
                if lock.is_ok() { "ACQUIRED" } else { "BLOCKED" }
            );
        }
    }

    #[tokio::test]
    async fn failed_extraction_or_manifest_publication_keeps_the_old_generation() {
        let root =
            std::env::temp_dir().join(format!("shardx-generation-{:x}", rand::random::<u64>()));
        fs::create_dir_all(&root).unwrap();
        let runtime = Runtime::new(Some(root.clone()), None, None).unwrap();
        let generation = "1".repeat(32);
        let local = Manifest {
            engine_generation: Some(generation.clone()),
            ..Default::default()
        };
        let old_root = generation_root(&root, &local).unwrap();
        let old_binary = runtime
            .spec
            .binary_subpath
            .iter()
            .fold(old_root.clone(), |p, s| p.join(s));
        fs::create_dir_all(old_binary.parent().unwrap()).unwrap();
        fs::write(&old_binary, b"working engine").unwrap();
        runtime.save_manifest(&local).unwrap();
        let before = fs::read(runtime.manifest_path()).unwrap();
        let reader = Runtime::new(Some(root.clone()), None, None).unwrap();
        let staging = root.join(".engine-failed");
        fs::create_dir(&staging).unwrap();
        let archive = root.join("broken.zip");
        fs::write(&archive, b"not a zip").unwrap();
        assert!(extract_zip(&archive, &staging).is_err());
        assert_eq!(fs::read(runtime.manifest_path()).unwrap(), before);
        assert_eq!(fs::read(&old_binary).unwrap(), b"working engine");

        // A refused atomic commit must leave the previous pointer intact.
        assert!(replace_manifest(&root.join("missing.tmp"), &runtime.manifest_path()).is_err());
        assert_eq!(fs::read(runtime.manifest_path()).unwrap(), before);
        let next = Manifest {
            engine_generation: Some("2".repeat(32)),
            ..Default::default()
        };
        runtime.save_manifest(&next).unwrap();
        assert_eq!(reader.binary_path(), old_binary);
        assert_eq!(fs::read(&old_binary).unwrap(), b"working engine");
        fs::remove_dir_all(root).unwrap();
    }

    /// Serves `zip` for every path, 503 for the first fingerprint request, and
    /// lists the paths asked for.
    async fn bucket(zip: Vec<u8>) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let asked = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let log = asked.clone();
        tokio::spawn(async move {
            while let Ok((mut c, _)) = listener.accept().await {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(c.read_u8().await.unwrap());
                }
                let head = String::from_utf8(head).unwrap();
                let path = head.split(' ').nth(1).unwrap()[1..].to_string();
                let refused = path == FINGERPRINTS_KEY && !log.lock().unwrap().contains(&path);
                log.lock().unwrap().push(path);
                let (status, body) = if refused {
                    ("503 Busy", &[][..])
                } else {
                    ("200 OK", &zip[..])
                };
                let head = format!(
                    "HTTP/1.1 {status}\r\ncontent-length: {}\r\netag: \"etag\"\r\nconnection: close\r\n\r\n",
                    body.len()
                );
                c.write_all(head.as_bytes()).await.unwrap();
                c.write_all(body).await.unwrap();
            }
        });
        (base, asked)
    }

    #[tokio::test]
    async fn a_failed_fingerprint_download_does_not_cost_the_engine_again() {
        use sha2::Digest;
        use std::io::Write;
        let root = std::env::temp_dir().join(format!("shardx-keep-{:x}", rand::random::<u64>()));
        let runtime = || {
            let mut r = Runtime::new(Some(root.clone()), None, None).unwrap();
            r.spec.widevine = None;
            r
        };
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for name in [runtime().spec.binary_subpath.join("/"), "a.json".into()] {
            zip.start_file(name, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(b"{}").unwrap();
        }
        let zip = zip.finish().unwrap().into_inner();
        let engine = runtime().spec.browser.key.clone();
        let hash = format!("{:x}", sha2::Sha256::digest(&zip));
        let keys = [engine.clone(), FINGERPRINTS_KEY.to_string()];
        let (base, asked) = bucket(zip).await;
        let online = || RemoteManifest {
            archives: keys.iter().map(|k| (k.clone(), "etag".into())).collect(),
            sha256: keys.iter().map(|k| (k.clone(), hash.clone())).collect(),
            chromium_version: Some("999.0.1.2".into()),
            ..Default::default()
        };

        for remote in [online(), online(), RemoteManifest::default()] {
            let mut r = runtime();
            r.archive_base = base.clone();
            let first = asked.lock().unwrap().is_empty();
            let result = r.install_locked(false, remote).await;
            assert_eq!(result.is_err(), first, "{result:?}");
            // Also offline: the recorded version stays.
            assert_eq!(
                r.load_manifest().installed_chromium_version.as_deref(),
                Some("999.0.1.2")
            );
        }
        let fingerprints = FINGERPRINTS_KEY.to_string();
        assert_eq!(
            *asked.lock().unwrap(),
            [engine, fingerprints.clone(), fingerprints]
        );
        fs::remove_dir_all(root).unwrap();
    }

    // host_spec() is the per-platform archive/layout table. Each runner must
    // get its own entry, so assert the contract that holds for the host we
    // are compiled for rather than a lowest common denominator.
    #[test]
    fn host_spec_describes_this_platform() {
        let spec = host_spec().expect("host_spec must support the CI runners");

        assert!(!spec.browser.key.is_empty());
        assert!(spec.browser.key.ends_with(".zip"));
        assert!(!spec.binary_subpath.is_empty());

        #[cfg(all(target_os = "windows", target_arch = "x86_64"))]
        {
            assert_eq!(spec.browser.key, "ShardX-Windows.zip");
            // The launcher joins these parts, so the executable name matters.
            assert_eq!(spec.binary_subpath.last().unwrap(), "chrome.exe");
            assert!(spec.widevine.is_some(), "Windows ships a Widevine CDM");
        }

        #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
        {
            assert_eq!(spec.browser.key, "ShardX-Mac-arm64.zip");
            assert!(spec.binary_subpath.contains(&"ShardX.app".to_string()));
            assert!(spec.widevine.is_some(), "macOS ships a Widevine CDM");
        }

        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        {
            assert_eq!(spec.browser.key, "ShardX-Linux.zip");
        }
    }

    // A Widevine archive without a destination (or the reverse) would extract
    // into the wrong place, so the pair must always agree.
    #[test]
    fn widevine_archive_and_subpath_agree() {
        let spec = host_spec().expect("host_spec must support the CI runners");
        if spec.widevine.is_some() {
            assert!(
                !spec.widevine_subpath.is_empty(),
                "a Widevine archive needs a destination subpath"
            );
        }
    }

    // Path components are joined by the caller; an embedded separator would
    // silently escape the extraction root.
    #[test]
    fn subpath_components_are_single_segments() {
        let spec = host_spec().expect("host_spec must support the CI runners");
        for part in spec
            .binary_subpath
            .iter()
            .chain(spec.widevine_subpath.iter())
        {
            assert!(!part.is_empty(), "empty path component");
            assert!(
                !part.contains('/') && !part.contains('\\'),
                "component {part:?} must not embed a separator"
            );
            assert_ne!(part, "..", "component must not traverse upwards");
        }
    }

    // default_cache_dir() picks a different root per OS; all we can assert
    // everywhere is that it is absolute and namespaced to this SDK.
    #[test]
    fn default_cache_dir_is_absolute_and_namespaced() {
        let dir = default_cache_dir();
        assert!(dir.is_absolute(), "cache dir {dir:?} must be absolute");
        assert_eq!(dir.file_name().unwrap(), "shardx-sdk");

        #[cfg(target_os = "windows")]
        if let Some(local) = std::env::var_os("LOCALAPPDATA") {
            assert!(dir.starts_with(std::path::PathBuf::from(local)));
        }

        #[cfg(target_os = "macos")]
        assert!(dir.to_string_lossy().contains("Application Support"));
    }

    #[test]
    fn a_linux_claim_behind_a_proxy_is_refused_only_on_the_crashing_engines() {
        for version in ["159.0.8154.58", "159.0.8154.59"] {
            assert!(linux_proxy_crashes(version, Some("1")));
            assert!(linux_proxy_crashes(version, None), "unknown build");
            assert!(!linux_proxy_crashes(version, Some("2")), "a rebuild");
        }
        assert!(!linux_proxy_crashes("158.0.8127.36", Some("4")));
        assert!(!linux_proxy_crashes("159.0.8154.60", Some("1")));

        // The engine is read from what the install recorded, not from the constant.
        let dir = std::env::temp_dir().join(format!("shardx-lp-{}", std::process::id()));
        let rt = Runtime::new(Some(dir.clone()), None, None).unwrap();
        std::fs::write(
            rt.manifest_path(),
            r#"{"installed_chromium_version":"159.0.8154.58","installed_engine_build":"1"}"#,
        )
        .unwrap();
        assert_eq!(
            rt.installed_engine(),
            Some(("159.0.8154.58".to_string(), Some("1".to_string())))
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn each_desktop_os_takes_the_build_it_is_shipped_and_a_phone_its_android_one() {
        let dir = std::env::temp_dir().join(format!("shardx-dv-{}", std::process::id()));
        let rt = Runtime::new(Some(dir.clone()), None, None).unwrap();
        *rt.android_version.lock().unwrap() = Some("158.0.8127.42".into());
        *rt.desktop_versions.lock().unwrap() = Some(
            [
                ("macOS", "158.0.8127.37"),
                ("Windows", "158.0.8127.37"),
                ("Linux", "158.0.8127.36"),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
        );
        assert_eq!(
            rt.claimed_chromium_version("macOS", false).as_deref(),
            Some("158.0.8127.37")
        );
        assert_eq!(
            rt.claimed_chromium_version("Windows", false).as_deref(),
            Some("158.0.8127.37")
        );
        assert_eq!(
            rt.claimed_chromium_version("Linux", false).as_deref(),
            Some("158.0.8127.36")
        );
        assert_eq!(
            rt.claimed_chromium_version("Android", true).as_deref(),
            Some("158.0.8127.42")
        );
        assert_eq!(rt.claimed_chromium_version("ChromeOS", false), None);
        let _ = std::fs::remove_dir_all(dir);
    }
}

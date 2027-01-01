//! Profile = a fingerprint JSON + a per-launch working dir. Wraps the
//! bundled fingerprint library and lets callers override fields before
//! launch.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use anyhow::{anyhow, Context, Result};
use serde_json::{Map, Value};

use crate::runtime::Runtime;

#[derive(Clone, Debug)]
pub struct Profile {
    pub id: String,
    pub config: Value,
}

/// Whether a config claims a phone: the engine's three signals, in its order.
pub(crate) fn config_claims_mobile(config: &Value) -> bool {
    let s = |path: [&str; 2]| {
        config
            .get(path[0])
            .and_then(|v| v.get(path[1]))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_ascii_lowercase()
    };
    if config
        .get("client_hints")
        .and_then(|c| c.get("mobile"))
        .and_then(|v| v.as_bool())
        .unwrap_or(false)
    {
        return true;
    }
    s(["client_hints", "platform"]).starts_with("android")
        || s(["navigator", "user_agent"]).contains("android")
}

impl Profile {
    /// Wrap a config object. `id` defaults to `config.name` or `"anonymous"`.
    pub fn new(config: Value, id: Option<String>) -> Self {
        let id = id
            .or_else(|| {
                config
                    .get("name")
                    .and_then(|v| v.as_str())
                    .map(String::from)
            })
            .unwrap_or_else(|| "anonymous".to_string());
        Self { config, id }
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).with_context(|| format!("read {path:?}"))?;
        let cfg: Value = serde_json::from_str(&text).with_context(|| format!("parse {path:?}"))?;
        let id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("anonymous")
            .to_string();
        Ok(Self::new(cfg, Some(id)))
    }

    /// Shallow merge: object values merge one level deep, scalars replace.
    pub fn with_override(&self, overrides: Value) -> Profile {
        let mut out = self.config.clone();
        if let (Some(out_obj), Some(ov)) = (out.as_object_mut(), overrides.as_object()) {
            for (k, v) in ov {
                match (out_obj.get_mut(k), v) {
                    (Some(Value::Object(dst)), Value::Object(src)) => {
                        for (sk, sv) in src {
                            dst.insert(sk.clone(), sv.clone());
                        }
                    }
                    _ => {
                        out_obj.insert(k.clone(), v.clone());
                    }
                }
            }
        }
        let id = overrides
            .get("name")
            .and_then(|v| v.as_str())
            .map(String::from)
            .unwrap_or_else(|| self.id.clone());
        Profile::new(out, Some(id))
    }

    /// Enable exactly the named noise vectors (with soft defaults) and disable
    /// the rest. Declarative — re-calling replaces the selection, so a dropped
    /// vector is turned off. Seeds are derived per-profile at launch. Panics on
    /// an unknown vector name.
    ///
    /// Vectors: `canvas`, `webgl`, `audio`, `client_rects`, `sensors`, `fonts`.
    ///
    /// ```ignore
    /// p.set_noise(&["canvas", "audio"]); // only these two on
    /// p.set_noise(&["canvas"]);          // audio now off again
    /// ```
    pub fn set_noise(&mut self, vectors: &[&str]) -> &mut Self {
        const NOISE_VECTORS: [&str; 6] = [
            "canvas",
            "webgl",
            "audio",
            "client_rects",
            "sensors",
            "fonts",
        ];
        for &v in vectors {
            assert!(NOISE_VECTORS.contains(&v), "unknown noise vector: {v}");
        }
        let obj = self
            .config
            .as_object_mut()
            .expect("profile config must be a JSON object");
        let noise = obj
            .entry("noise")
            .or_insert_with(|| Value::Object(Map::new()))
            .as_object_mut()
            .expect("noise must be a JSON object");
        for v in NOISE_VECTORS {
            let on = vectors.contains(&v);
            let block = noise
                .entry(v)
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
                .expect("noise vector must be a JSON object");
            block.insert("enabled".into(), Value::Bool(on));
            block.entry("seed").or_insert_with(|| Value::from(0));
            if on {
                match v {
                    "webgl" => {
                        block
                            .entry("intensity")
                            .or_insert_with(|| Value::from(0.0005));
                    }
                    "client_rects" => {
                        block.entry("max_offset").or_insert_with(|| Value::from(1));
                    }
                    _ => {}
                }
            }
        }
        self
    }

    pub fn platform(&self) -> String {
        self.config
            .get("navigator")
            .and_then(|n| n.get("platform"))
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string()
    }

    /// Whether the profile claims a device whose primary input is a finger.
    pub fn claims_mobile(&self) -> bool {
        config_claims_mobile(&self.config)
    }

    /// Whether the profile claims a DESKTOP Linux machine. Android is excluded:
    /// its platform string is Linux too, and a phone does have WebGPU.
    pub fn claims_linux_desktop(&self) -> bool {
        if self.claims_mobile() {
            return false;
        }
        let platform = self.platform().to_ascii_lowercase();
        platform.starts_with("linux") || platform.starts_with("x11")
    }

    pub fn has_webgpu(&self) -> bool {
        self.config
            .get("webgpu")
            .and_then(|w| w.get("limits"))
            .and_then(|l| l.as_object())
            .map(|m: &Map<String, Value>| !m.is_empty())
            .unwrap_or(false)
    }
}

/// The bundled fingerprint library (JSON files under the cache dir).
pub struct FingerprintLibrary {
    runtime: Arc<Runtime>,
}

impl FingerprintLibrary {
    pub fn new(runtime: Arc<Runtime>) -> Self {
        Self { runtime }
    }

    pub fn ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = fs::read_dir(self.runtime.fingerprints_dir())
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.extension().and_then(|s| s.to_str()) == Some("json") {
                    p.file_stem().and_then(|s| s.to_str()).map(String::from)
                } else {
                    None
                }
            })
            .collect();
        ids.sort();
        ids
    }

    /// Ids whose `navigator.platform` contains `platform` (case-insensitive).
    pub fn filter(&self, platform: Option<&str>) -> Vec<String> {
        let needle = platform.map(|p| p.to_lowercase());
        self.ids()
            .into_iter()
            .filter(|id| match &needle {
                None => true,
                Some(n) => self
                    .load(id)
                    .map(|p| p.platform().to_lowercase().contains(n))
                    .unwrap_or(false),
            })
            .collect()
    }

    pub fn load(&self, fingerprint_id: &str) -> Result<Profile> {
        let path = self
            .runtime
            .fingerprints_dir()
            .join(format!("{fingerprint_id}.json"));
        if !path.exists() {
            let sample = self
                .ids()
                .into_iter()
                .take(10)
                .collect::<Vec<_>>()
                .join(", ");
            return Err(anyhow!(
                "Fingerprint '{fingerprint_id}' not found. Available: {sample}…"
            ));
        }
        Profile::from_file(&path)
    }
}

/// Normalise a profile config's spoofed Chrome version to `chromium_version`
/// (e.g. "156.0.8078.48") so it always matches the running engine — bumps
/// `navigator.user_agent` (Chrome/<major>.0.0.0) and the version fields in
/// `client_hints`: brand_version / brand_full_version / chrome_build /
/// chrome_patch (derived from the version) plus, when supplied, grease_brand /
/// grease_version / grease_full_version (GREASE rotates per release, so it can't
/// be derived — it comes from the manifest). Leaves platform_version,
/// architecture, etc. intact. SDK equivalent of the launcher's post-update
/// profile migration.
///
/// `tls` carries the manifest's TLS block. Only the keys it actually contains
/// are overwritten, so a profile's own `shuffle_extensions` (or any field the
/// manifest does not ship) survives, and a profile with no `tls` block is left
/// alone — absent means "use the engine default", not "stale". Without this the
/// profile keeps the previous release's signature_algorithms while the engine
/// advertises the new ones, and the JA4 hash no longer matches the Chrome
/// version the profile claims: 152 added the ML-DSA schemes 0x0904-0x0906, so a
/// 149-era profile is eleven entries short and reads as a mismatch.
pub fn apply_engine_version(
    config: &mut Value,
    chromium_version: &str,
    grease_brand: Option<&str>,
    grease_version: Option<&str>,
    tls: Option<&Value>,
) {
    let parts: Vec<&str> = chromium_version.split('.').collect();
    if parts.len() != 4 {
        return;
    }
    let major = parts[0];
    let build = parts[2].parse::<i64>().ok();
    let patch = parts[3].parse::<i64>().ok();

    if let Some(ua) = config
        .pointer("/navigator/user_agent")
        .and_then(|v| v.as_str())
        .map(String::from)
    {
        if let Some(idx) = ua.find("Chrome/") {
            let rest = &ua[idx + 7..];
            let end = rest.find(' ').unwrap_or(rest.len());
            let new_ua = format!("{}Chrome/{}.0.0.0{}", &ua[..idx], major, &rest[end..]);
            if let Some(slot) = config.pointer_mut("/navigator/user_agent") {
                *slot = Value::String(new_ua);
            }
        }
    }
    if let Some(ch) = config
        .get_mut("client_hints")
        .and_then(|v| v.as_object_mut())
    {
        ch.insert("brand_version".into(), serde_json::json!(major));
        ch.insert(
            "brand_full_version".into(),
            serde_json::json!(chromium_version),
        );
        if let Some(b) = build {
            ch.insert("chrome_build".into(), serde_json::json!(b));
        }
        if let Some(p) = patch {
            ch.insert("chrome_patch".into(), serde_json::json!(p));
        }
        if let Some(gb) = grease_brand {
            ch.insert("grease_brand".into(), serde_json::json!(gb));
        }
        if let Some(gv) = grease_version {
            ch.insert("grease_version".into(), serde_json::json!(gv));
            ch.insert(
                "grease_full_version".into(),
                serde_json::json!(format!("{gv}.0.0.0")),
            );
        }
    }

    if let (Some(want), Some(cfg_tls)) = (
        tls.and_then(|t| t.as_object()),
        config.get_mut("tls").and_then(|v| v.as_object_mut()),
    ) {
        for (k, v) in want {
            cfg_tls.insert(k.clone(), v.clone());
        }
    }
}

/// The build a profile reports: `claimed` (the build its OS is shipped) when the manifest names
/// one of the engine's major: the Chrome for Android build for a phone, since a phone reporting a
/// desktop one claims a build no phone has, or the desktop OS's build (158 went out as .37 for
/// macOS and Windows and .36 for Linux); otherwise the engine's `chromium` build.
pub(crate) fn reported_build<'a>(chromium: &'a str, claimed: Option<&'a str>) -> &'a str {
    let major = chromium.split('.').next();
    claimed
        .filter(|v| v.split('.').count() == 4 && v.split('.').next() == major)
        .unwrap_or(chromium)
}

/// The brand Chrome lists in `userAgentData.brands` and `Sec-CH-UA`, Android included.
const CHROME_BRAND: &str = "Google Chrome";

/// Names a profile that has no name: the engine refuses the whole fingerprint without
/// one, says nothing, and shows pages this computer's own values.
pub(crate) fn ensure_name(config: &mut Value, id: &str) {
    let named = config
        .get("name")
        .and_then(Value::as_str)
        .is_some_and(|name| !name.is_empty());
    if let (false, Some(config)) = (named, config.as_object_mut()) {
        let id = if id.is_empty() { "anonymous" } else { id };
        config.insert("name".into(), id.into());
    }
}

/// Names the brand on a profile that names none, so the brand list is Chrome's and
/// not only "Chromium" and GREASE; a brand the profile names stays. Launch calls it
/// for phone profiles, whose library templates lacked the field.
pub(crate) fn apply_chrome_brand(config: &mut Value) {
    let Some(ch) = config
        .get_mut("client_hints")
        .and_then(|v| v.as_object_mut())
    else {
        return;
    };
    if ch
        .get("brand")
        .and_then(|v| v.as_str())
        .is_some_and(|b| !b.is_empty())
    {
        return;
    }
    ch.insert("brand".into(), Value::String(CHROME_BRAND.into()));
}

/// WebGPU features Chrome 156 reports on Apple M-series that older templates lack.
const APPLE_WEBGPU_ADDED: &[&str] = &["texture-compression-unaligned"];
/// Chrome 157 adds these from M2 on (Dawn: Apple8 with Mac2, or Apple9); M1 has none.
const APPLE_M2_WEBGPU_ADDED: &[&str] = &["atomic-vec2u-min-max"];

/// Adds the Apple M-series WebGPU features to a profile's `webgpu.features`, in sorted
/// place; touches nothing else. An absent or empty list means "the host's own" and
/// stays as it is.
pub(crate) fn apply_apple_webgpu_features(config: &mut Value) {
    let generation: Option<u32> = config
        .pointer("/webgl/renderer")
        .and_then(|v| v.as_str())
        .and_then(|r| r.find("Apple M").map(|i| &r[i + 7..]))
        .and_then(|rest| {
            rest.split(|c: char| !c.is_ascii_digit())
                .next()?
                .parse()
                .ok()
        });
    let apple_adapter = config.pointer("/webgpu/vendor").and_then(|v| v.as_str()) == Some("apple");
    let Some(generation) = generation.filter(|_| apple_adapter) else {
        return;
    };
    let Some(list) = config
        .pointer_mut("/webgpu/features")
        .and_then(|v| v.as_array_mut())
    else {
        return;
    };
    if list.is_empty() {
        return;
    }
    let m2: &[&str] = if generation >= 2 {
        APPLE_M2_WEBGPU_ADDED
    } else {
        &[]
    };
    for &feat in APPLE_WEBGPU_ADDED.iter().chain(m2) {
        if list.iter().any(|v| v.as_str() == Some(feat)) {
            continue;
        }
        let at = list
            .iter()
            .position(|v| v.as_str().is_some_and(|s| s > feat))
            .unwrap_or(list.len());
        list.insert(at, Value::String(feat.to_string()));
    }
}

/// Per-profile state dir (cookies / IndexedDB / cache), preserved across
/// launches. Defaults to `<profiles_root>/<id>/`.
pub fn user_data_dir(runtime: &Runtime, profile_id: &str, base: Option<&Path>) -> Result<PathBuf> {
    let root = base
        .map(PathBuf::from)
        .unwrap_or_else(|| runtime.profiles_root());
    let d = root.join(profile_id);
    fs::create_dir_all(&d)?;
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::{
        apply_apple_webgpu_features, apply_chrome_brand, apply_engine_version, ensure_name,
        reported_build, Profile,
    };
    use serde_json::json;

    fn profile(config: serde_json::Value) -> Profile {
        Profile::new(config, Some("t".into()))
    }

    #[test]
    fn desktop_linux_is_claimed_by_its_platform() {
        let p = profile(json!({ "navigator": { "platform": "Linux x86_64" } }));
        assert!(p.claims_linux_desktop());
        assert!(!p.claims_mobile());
        let p = profile(json!({ "navigator": { "platform": "Win32" } }));
        assert!(!p.claims_linux_desktop());
    }

    #[test]
    fn android_is_mobile_not_desktop_linux() {
        for cfg in [
            json!({ "navigator": { "platform": "Linux armv81" }, "client_hints": { "mobile": true } }),
            json!({ "navigator": { "platform": "Linux armv81" }, "client_hints": { "platform": "Android" } }),
            json!({ "navigator": { "platform": "Linux armv81", "user_agent": "Mozilla/5.0 (Linux; Android 14)" } }),
        ] {
            let p = profile(cfg);
            assert!(p.claims_mobile());
            assert!(!p.claims_linux_desktop());
        }
    }

    fn phone() -> serde_json::Value {
        json!({
            "navigator": { "user_agent": "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Mobile Safari/537.36" },
            "client_hints": { "mobile": true, "brand_full_version": "156.0.8078.48" }
        })
    }

    #[test]
    fn a_phone_gets_the_android_build_with_build_and_patch_from_it() {
        let mut cfg = phone();
        let build = reported_build("157.0.8103.39", Some("157.0.8103.38"));
        apply_engine_version(&mut cfg, build, None, None, None);
        let ch = &cfg["client_hints"];
        assert_eq!(ch["brand_version"], "157");
        assert_eq!(ch["brand_full_version"], "157.0.8103.38");
        assert_eq!(ch["chrome_patch"], 38);
        assert!(cfg["navigator"]["user_agent"]
            .as_str()
            .unwrap()
            .contains("Chrome/157.0.0.0 Mobile"));
    }

    #[test]
    fn no_android_build_or_one_of_another_major_keeps_the_engines() {
        for android in [None, Some("156.0.8078.81"), Some("157.0.8103"), Some("")] {
            assert_eq!(
                reported_build("157.0.8103.39", android),
                "157.0.8103.39",
                "{android:?}"
            );
        }
    }

    #[test]
    fn a_profile_without_a_name_gets_one() {
        for name in [json!(null), json!(""), json!(5)] {
            let mut config = json!({ "name": name });
            ensure_name(&mut config, "shop");
            assert_eq!(config["name"], "shop");
        }
        let mut config = json!({});
        ensure_name(&mut config, "");
        assert_eq!(config["name"], "anonymous");
        let mut named = json!({ "name": "Mine" });
        ensure_name(&mut named, "shop");
        assert_eq!(named["name"], "Mine");
    }

    #[test]
    fn a_missing_brand_becomes_google_chrome_and_a_named_one_stays() {
        let mut bare = phone();
        apply_chrome_brand(&mut bare);
        assert_eq!(bare["client_hints"]["brand"], "Google Chrome");
        let mut named = json!({ "client_hints": { "brand": "Chromium" } });
        apply_chrome_brand(&mut named);
        assert_eq!(named["client_hints"]["brand"], "Chromium");
        let mut none = json!({});
        apply_chrome_brand(&mut none);
        assert_eq!(none, json!({}));
    }

    const M1: &str = "ANGLE (Apple, ANGLE Metal Renderer: Apple M1, Unspecified Version)";

    fn mac(renderer: &str, vendor: &str, features: serde_json::Value) -> serde_json::Value {
        json!({ "webgl": { "renderer": renderer }, "webgpu": { "vendor": vendor, "features": features } })
    }

    #[test]
    fn an_apple_m_list_gains_the_feature_in_sorted_place_once() {
        let mut cfg = mac(
            M1,
            "apple",
            json!([
                "shader-f16",
                "texture-compression-etc2",
                "texture-formats-tier1"
            ]),
        );
        apply_apple_webgpu_features(&mut cfg);
        apply_apple_webgpu_features(&mut cfg);
        assert_eq!(
            cfg["webgpu"]["features"],
            json!([
                "shader-f16",
                "texture-compression-etc2",
                "texture-compression-unaligned",
                "texture-formats-tier1"
            ])
        );
    }

    #[test]
    fn m2_and_later_also_gain_the_chrome_157_feature_m1_does_not() {
        let mut m3 = mac(
            "ANGLE (Apple, ANGLE Metal Renderer: Apple M3 Max, Unspecified Version)",
            "apple",
            json!(["shader-f16", "texture-compression-unaligned"]),
        );
        apply_apple_webgpu_features(&mut m3);
        assert_eq!(
            m3["webgpu"]["features"],
            json!([
                "atomic-vec2u-min-max",
                "shader-f16",
                "texture-compression-unaligned"
            ])
        );
        let mut m1 = mac(
            M1,
            "apple",
            json!(["shader-f16", "texture-compression-unaligned"]),
        );
        apply_apple_webgpu_features(&mut m1);
        assert_eq!(
            m1["webgpu"]["features"],
            json!(["shader-f16", "texture-compression-unaligned"])
        );
    }

    #[test]
    fn other_gpus_and_an_empty_list_are_left_alone() {
        for mut cfg in [
            mac(
                "ANGLE (Intel, Intel(R) Iris(TM) Plus Graphics)",
                "intel",
                json!(["shader-f16"]),
            ),
            mac(M1, "intel", json!(["shader-f16"])),
            mac(M1, "apple", json!([])),
        ] {
            let before = cfg.clone();
            apply_apple_webgpu_features(&mut cfg);
            assert_eq!(cfg, before);
        }
    }
}

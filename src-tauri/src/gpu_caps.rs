// What the machine's GPU can actually do, and which library fingerprints it
// can wear without contradicting itself.
//
// Why this exists
// ---------------
// The core replaces the WebGL extension list with the profile's — that is the
// point of the profile. What it cannot do is make an extension WORK. So a
// profile listing WEBGL_compressed_texture_astc on a machine whose driver has
// no ASTC produces a page that reads:
//
//     gl.getSupportedExtensions()          -> [... "WEBGL_compressed_texture_astc" ...]
//     gl.getExtension("WEBGL_compressed_texture_astc")  -> null
//
// The list says yes and the object says no. That is not a weak spoof, it is a
// self-contradiction, and it costs a detector two calls with no permission, no
// timing and no baseline. Anti-fraud vendors check exactly this pair because
// it is the cheapest way to catch a rewritten list.
//
// Hence: find out what the host really supports, once, and keep profiles that
// need more than that away from the user — silently when a profile is picked
// for them, loudly when they pick one themselves.
//
// How the answer is obtained
// --------------------------
// From the core itself, over DevTools, on a throwaway user data dir. Not from
// this launcher's own webview: on macOS that is WebKit and on Linux WebKitGTK,
// and their extension names and coverage differ from ANGLE's. The only
// authoritative answer is the engine that will actually run the profile.
//
// The result is cached against the engine version, because a Chromium bump can
// change ANGLE and with it the list.

use crate::{runtime, store};
use anyhow::{anyhow, Context, Result};
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::future::Future;
use std::sync::OnceLock;
use std::time::Duration;

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HostGlCaps {
    /// UNMASKED_RENDERER_WEBGL of the host, for display in the warning.
    pub renderer: String,
    pub vendor: String,
    pub webgl1: Vec<String>,
    pub webgl2: Vec<String>,
    /// GPUAdapter.features of the host. `None` means NEVER PROBED — a cache
    /// written before this field existed — and must not be read as "this
    /// machine supports nothing": that turned every profile that names a
    /// feature into a red incompatibility notice at once. `Some([])` is a
    /// machine that was asked and has no adapter, which is a real answer.
    #[serde(default)]
    pub webgpu: Option<Vec<String>>,
    /// GPUAdapterInfo.subgroupMinSize/MaxSize of the host. `None` means never
    /// probed (a cache from before this field); `[0, 0]` means the engine did
    /// not say. Either way it is no evidence, and nothing is judged on it.
    #[serde(default)]
    pub subgroup_sizes: Option<[u32; 2]>,
    /// Engine version the probe ran against; a mismatch re-probes.
    pub engine_version: String,
    /// Build stamp of that engine: a rebuild of the same Chromium can move
    /// ANGLE too. Empty in a cache from before this field.
    #[serde(default)]
    pub engine_build: String,
}

/// What a fingerprint would ask of this machine that the machine cannot give.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Compat {
    pub compatible: bool,
    /// Extensions the profile declares for WebGL1 that the host lacks.
    pub missing_webgl1: Vec<String>,
    pub missing_webgl2: Vec<String>,
    /// WebGPU features the profile claims that the host adapter lacks. The
    /// engine narrows the reported set to what is really there, so the profile
    /// runs — it just reports a shorter list than the device it names would.
    #[serde(default)]
    pub missing_webgpu: Vec<String>,
    /// The profile's declared subgroup size range, when it does not cover this
    /// GPU's real one. Unlike a feature, the engine cannot narrow this: WGSL
    /// `@builtin(subgroup_size)` reads the real size, outside the range the
    /// adapter claims (upstream #236).
    #[serde(default)]
    pub subgroup_mismatch: Option<[u32; 2]>,
    /// The profile's own GPU string, so the UI can say "this is a Mali profile
    /// on an Apple GPU" without a second lookup.
    pub profile_renderer: String,
}

fn cache_path() -> Result<std::path::PathBuf> {
    Ok(store::settings_path()?
        .parent()
        .ok_or_else(|| anyhow!(crate::errcode::code("gpu.noConfigDir")))?
        .join("host-gl-caps.json"))
}

pub fn cached() -> Option<HostGlCaps> {
    let text = std::fs::read_to_string(cache_path().ok()?).ok()?;
    let caps: HostGlCaps = serde_json::from_str(&text).ok()?;
    if caps.webgl1.is_empty() {
        return None;
    }
    // Written before the WebGPU probe existed: re-ask rather than treat the
    // silence as an answer.  An EMPTY list counts as silence too — a machine
    // with a working GPU does not report zero adapter features, so that is a
    // probe that could not ask, and caching it hid every preset behind a GPU
    // mismatch until the engine version happened to change.
    match caps.webgpu.as_ref() {
        None => return None,
        Some(v) if v.is_empty() => return None,
        Some(v) if v.iter().any(|f| f == "subgroups") && caps.subgroup_sizes.is_none() => {
            // Written before the subgroup probe: ask once more.
            return None;
        }
        Some(_) => {}
    }
    // A bump can move ANGLE under us; a stale list would start rejecting
    // profiles that became fine, or accepting ones that stopped being.
    if (caps.engine_version.clone(), caps.engine_build.clone()) != installed_engine() {
        return None;
    }
    Some(caps)
}

/// Version and build stamp of the engine on disk.
fn installed_engine() -> (String, String) {
    (
        runtime::engine_version().unwrap_or_default(),
        runtime::engine_build().unwrap_or_default(),
    )
}

/// The JS the probe runs. Kept here rather than in a file so there is nothing
/// to ship and nothing to get out of step with the struct above.
const PROBE_JS: &str = r#"(async () => {
  const c1 = document.createElement('canvas').getContext('webgl');
  const c2 = document.createElement('canvas').getContext('webgl2');
  const name = (g) => {
    if (!g) return '';
    const d = g.getExtension('WEBGL_debug_renderer_info');
    return d ? String(g.getParameter(d.UNMASKED_RENDERER_WEBGL)) : '';
  };
  const vend = (g) => {
    if (!g) return '';
    const d = g.getExtension('WEBGL_debug_renderer_info');
    return d ? String(g.getParameter(d.UNMASKED_VENDOR_WEBGL)) : '';
  };
  // WebGPU asks asynchronously and may not be there at all; an absent adapter
  // is an empty list, which reads as "warn about nothing" rather than as
  // "warn about everything".
  let webgpu = [];
  let subgroups = [0, 0];
  try {
    const a = navigator.gpu ? await navigator.gpu.requestAdapter() : null;
    if (a) {
      webgpu = [...a.features].sort();
      const i = a.info || {};
      subgroups = [i.subgroupMinSize | 0, i.subgroupMaxSize | 0];
    }
  } catch (e) {}
  return JSON.stringify({
    renderer: name(c2) || name(c1),
    vendor: vend(c2) || vend(c1),
    webgl1: c1 ? c1.getSupportedExtensions() : [],
    webgl2: c2 ? c2.getSupportedExtensions() : [],
    webgpu,
    subgroups,
  });
})()"#;

async fn evaluate_in_core(port: u16) -> Result<String> {
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()?;
    // The browser needs a moment to open its port; poll rather than sleep a
    // fixed amount, so a slow machine is not a failure and a fast one is not a
    // wait.
    let mut ws_url = None;
    for _ in 0..120 {
        if let Ok(resp) = http
            .get(format!("http://127.0.0.1:{port}/json/list"))
            .send()
            .await
        {
            if let Ok(list) = resp.json::<Value>().await {
                if let Some(t) = list
                    .as_array()
                    .and_then(|a| a.iter().find(|t| t["type"] == "page"))
                {
                    if let Some(u) = t["webSocketDebuggerUrl"].as_str() {
                        ws_url = Some(u.to_string());
                        break;
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    let ws_url = ws_url.ok_or_else(|| anyhow!(crate::errcode::code("gpu.noDebuggingPort")))?;

    let (mut socket, _) = tokio_tungstenite::connect_async(&ws_url)
        .await
        .context(crate::errcode::code("gpu.cannotConnectDebugPort"))?;
    let msg = json!({
        "id": 1,
        "method": "Runtime.evaluate",
        "params": {
            "expression": PROBE_JS,
            "returnByValue": true,
            // The probe is async now: WebGPU only answers through a promise.
            "awaitPromise": true,
        },
    });
    socket
        .send(tokio_tungstenite::tungstenite::Message::Text(
            msg.to_string(),
        ))
        .await?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while tokio::time::Instant::now() < deadline {
        let next = match tokio::time::timeout_at(deadline, socket.next()).await {
            Ok(Some(message)) => message?,
            // The engine is gone; asking a closed socket again answers at once, forever.
            Ok(None) => anyhow::bail!(crate::errcode::code("gpu.probeReturnedNothing")),
            Err(_) => break,
        };
        let tokio_tungstenite::tungstenite::Message::Text(text) = next else {
            continue;
        };
        let v: Value = serde_json::from_str(&text)?;
        if v["id"] == 1 {
            return v["result"]["result"]["value"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| anyhow!(crate::errcode::code("gpu.probeReturnedNothing")));
        }
    }
    Err(anyhow!(crate::errcode::code("gpu.probeTimedOut")))
}

/// Version and build stamp of an engine, and what it answered.
type Asked = ((String, String), Result<HostGlCaps, String>);

/// The answer of this run, for the engine it was asked of. The lock is held
/// through a probe, so a second caller waits for the first one's answer
/// instead of starting another engine.
#[derive(Default)]
struct Answer(tokio::sync::Mutex<Option<Asked>>);

impl Answer {
    async fn get<F: Future<Output = Result<HostGlCaps>>>(
        &self,
        force: bool,
        engine: (String, String),
        disk: impl Fn() -> Option<HostGlCaps>,
        ask: impl FnOnce() -> F,
    ) -> Result<HostGlCaps> {
        let mut memo = self.0.lock().await;
        let known = memo.as_ref().filter(|(of, _)| *of == engine);
        if !force {
            if let Some((_, answer)) = known {
                return answer.clone().map_err(|why| anyhow!(why));
            }
            if let Some(hit) = disk() {
                *memo = Some((engine, Ok(hit.clone())));
                return Ok(hit);
            }
        }
        let had_good = known.is_some_and(|(_, answer)| answer.is_ok());
        let got = ask().await;
        // A failed re-check keeps the good answer it was meant to refresh.
        if got.is_ok() || !had_good {
            let answer = match &got {
                Ok(caps) => Ok(caps.clone()),
                Err(e) => disk().ok_or_else(|| e.to_string()),
            };
            *memo = Some((engine, answer));
        }
        got
    }
}

/// Ask the engine what this machine supports. Caches, a failure for this run
/// only; pass force to re-ask.
pub async fn probe(force: bool) -> Result<HostGlCaps> {
    static ANSWER: OnceLock<Answer> = OnceLock::new();
    let binary = runtime::binary_path()?;
    if !binary.exists() {
        // Not remembered: the engine may be installed later in this run.
        return cached()
            .filter(|_| !force)
            .ok_or_else(|| anyhow!(crate::errcode::code("gpu.engineNotInstalled")));
    }
    ANSWER
        .get_or_init(Answer::default)
        .get(force, installed_engine(), cached, || ask_engine(binary))
        .await
}

async fn ask_engine(binary: std::path::PathBuf) -> Result<HostGlCaps> {
    let (engine_version, engine_build) = installed_engine();
    // A free port from the OS rather than a fixed one: the user may well have
    // profiles running, and a collision here would read their browser instead
    // of ours.
    let port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        l.local_addr()?.port()
    };
    let scratch = std::env::temp_dir().join(format!("shardx-glcaps-{}-{port}", std::process::id()));
    let _ = std::fs::remove_dir_all(&scratch);
    std::fs::create_dir_all(&scratch)?;

    // A page, not about:blank.  WebGPU is [SecureContext] and about:blank is
    // an opaque origin, so navigator.gpu is simply not there and the probe
    // recorded "this machine has no WebGPU adapter" -- which then stuck in the
    // cache and made every preset show a GPU mismatch.  A file:// URL is
    // potentially trustworthy, so the same probe answers with the real
    // adapter.  WebGL never needed this; it has no secure-context rule.
    let probe_page = scratch.join("probe.html");
    std::fs::write(&probe_page, "<!doctype html><title>gl</title>")?;

    let mut cmd = tokio::process::Command::new(&binary);
    cmd.arg(format!("--remote-debugging-port={port}"))
        .arg(format!("--user-data-dir={}", scratch.display()))
        .arg("--no-first-run")
        .arg("--no-default-browser-check")
        // Off-screen rather than headless: headless can fall back to a
        // software rasteriser, and a software rasteriser's extension list is
        // not the one the user's profiles will run against.
        .arg("--window-position=-32000,-32000")
        .arg("--window-size=200,200")
        .arg(format!("file://{}", probe_page.display()));
    #[cfg(target_os = "windows")]
    {
        // tokio's Command exposes creation_flags inherently on Windows; no
        // std::os::windows::process::CommandExt import is needed here.
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let mut child = cmd
        .spawn()
        .context(crate::errcode::code("gpu.cannotStartEngineProbe"))?;

    // The caller holds a lock through this, so nothing in it may wait forever.
    let raw = tokio::time::timeout(Duration::from_secs(60), evaluate_in_core(port))
        .await
        .unwrap_or_else(|_| Err(anyhow!(crate::errcode::code("gpu.probeTimedOut"))));
    let _ = child.kill().await;
    let _ = std::fs::remove_dir_all(&scratch);
    let raw = raw?;

    let parsed: Value = serde_json::from_str(&raw)?;
    let list = |k: &str| -> Vec<String> {
        parsed[k]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let caps = HostGlCaps {
        renderer: parsed["renderer"].as_str().unwrap_or_default().to_string(),
        vendor: parsed["vendor"].as_str().unwrap_or_default().to_string(),
        webgl1: list("webgl1"),
        webgl2: list("webgl2"),
        webgpu: Some(list("webgpu")),
        subgroup_sizes: Some([0, 1].map(|i| parsed["subgroups"][i].as_u64().unwrap_or(0) as u32)),
        engine_version,
        engine_build,
    };
    if caps.webgl1.is_empty() {
        anyhow::bail!(crate::errcode::code("gpu.engineReportedNoWebgl"));
    }
    let _ = std::fs::write(cache_path()?, serde_json::to_string_pretty(&caps)?);
    Ok(caps)
}

/// Which of a fingerprint's declared extensions this machine cannot back.
///
/// Only the direction that matters is checked. A profile that declares FEWER
/// extensions than the host has is fine — the core hides the rest, and a page
/// asking for a hidden one gets null from both the list and getExtension,
/// which is what a device without it looks like. The reverse is the
/// contradiction.
pub fn compat(payload: &Value, caps: &HostGlCaps) -> Compat {
    let host1: BTreeSet<&str> = caps.webgl1.iter().map(String::as_str).collect();
    let host2: BTreeSet<&str> = caps.webgl2.iter().map(String::as_str).collect();
    let declared = |key: &str| -> Vec<String> {
        payload["webgl"][key]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };
    let missing_webgl1: Vec<String> = declared("extensions")
        .into_iter()
        .filter(|e| !host1.contains(e.as_str()))
        .collect();
    let missing_webgl2: Vec<String> = declared("extensions_v2")
        .into_iter()
        .filter(|e| !host2.contains(e.as_str()))
        .collect();
    // An unprobed host answers nothing here: it is not evidence about the
    // machine, and treating it as one flags every profile in the library.
    let missing_webgpu: Vec<String> = match caps.webgpu.as_ref() {
        None => Vec::new(),
        Some(host) => {
            let host_gpu: BTreeSet<&str> = host.iter().map(String::as_str).collect();
            payload["webgpu"]["features"]
                .as_array()
                .map(|a| {
                    a.iter()
                        .filter_map(|x| x.as_str())
                        .filter(|f| !host_gpu.contains(f))
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default()
        }
    };
    // Only a profile that exposes `subgroups`, on a host that has it, lets a
    // shader read the size; an unknown or inverted size is no evidence.
    let declares_subgroups = payload["webgpu"]["features"]
        .as_array()
        .is_some_and(|a| a.iter().any(|f| f == "subgroups"))
        && caps
            .webgpu
            .as_ref()
            .is_some_and(|w| w.iter().any(|f| f == "subgroups"));
    let declared_size = |key: &str| payload["webgpu"][key].as_f64().unwrap_or(0.0) as u32;
    let subgroup_mismatch = match caps.subgroup_sizes {
        Some([host_min, host_max]) if declares_subgroups && host_min > 0 && host_max > 0 => {
            let range = [
                declared_size("subgroupMinSize"),
                declared_size("subgroupMaxSize"),
            ];
            (range[0] > 0
                && range[0] <= range[1]
                && !(range[0] <= host_min && host_max <= range[1]))
                .then_some(range)
        }
        _ => None,
    };
    Compat {
        compatible: missing_webgl1.is_empty()
            && missing_webgl2.is_empty()
            && missing_webgpu.is_empty()
            && subgroup_mismatch.is_none(),
        missing_webgl1,
        missing_webgl2,
        missing_webgpu,
        subgroup_mismatch,
        profile_renderer: payload["webgl"]["renderer"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    fn caps() -> HostGlCaps {
        HostGlCaps {
            renderer: "Apple M3".into(),
            vendor: "Apple".into(),
            webgl1: vec!["EXT_float_blend".into()],
            webgl2: vec!["EXT_float_blend".into()],
            webgpu: Some(vec![
                "texture-compression-astc".into(),
                "texture-compression-bc".into(),
                "shader-f16".into(),
            ]),
            subgroup_sizes: Some([32, 32]),
            engine_version: String::new(),
            engine_build: String::new(),
        }
    }

    fn engine(build: &str) -> (String, String) {
        ("159".into(), build.into())
    }

    /// The UI asks for the caps and the verdicts at the same moment.
    #[tokio::test]
    async fn callers_at_the_same_moment_share_one_probe() {
        let (answer, asked) = (Answer::default(), AtomicU32::new(0));
        let ask = || async {
            asked.fetch_add(1, Ordering::SeqCst);
            tokio::task::yield_now().await;
            Ok(caps())
        };
        let (a, b) = tokio::join!(
            answer.get(false, engine("a"), || None, ask),
            answer.get(false, engine("a"), || None, ask)
        );
        assert!(a.is_ok() && b.is_ok());
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        // A rebuilt engine and a forced re-check are asked again.
        answer.get(false, engine("b"), || None, ask).await.unwrap();
        answer.get(true, engine("b"), || None, ask).await.unwrap();
        assert_eq!(asked.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn a_failed_probe_is_kept_for_the_run_but_never_replaces_a_good_answer() {
        let answer = Answer::default();
        let fail = || async { Err(anyhow!("no port")) };
        let never = || async { panic!("asked again") };
        assert!(answer.get(false, engine("a"), || None, fail).await.is_err());
        let again = answer.get(false, engine("a"), || None, never).await;
        assert_eq!(again.unwrap_err().to_string(), "no port");
        // Asked on demand, it can recover; a later failure keeps that answer.
        let good = || async { Ok(caps()) };
        assert!(answer.get(true, engine("a"), || None, good).await.is_ok());
        assert!(answer.get(true, engine("a"), || None, fail).await.is_err());
        assert!(answer.get(false, engine("a"), || None, never).await.is_ok());
        // So does one saved by an earlier run.
        let saved = || Some(caps());
        assert!(answer.get(true, engine("b"), saved, fail).await.is_err());
        assert!(answer.get(false, engine("b"), || None, never).await.is_ok());
    }

    /// Only the direction that matters is reported: a profile claiming FEWER
    /// features than the host has is not a problem — the engine narrows to the
    /// profile's list and a page sees a shorter one, which is what the claimed
    /// device would report anyway.
    #[test]
    fn only_features_the_host_lacks_are_reported() {
        let payload = serde_json::json!({
            "webgpu": { "features": ["texture-compression-astc", "shader-f16"] }
        });
        let c = compat(&payload, &caps());
        assert!(c.missing_webgpu.is_empty());
        assert!(c.compatible);
    }

    #[test]
    fn a_feature_this_machine_cannot_back_is_named() {
        let payload = serde_json::json!({
            "webgpu": { "features": ["texture-compression-etc2", "subgroups", "shader-f16"] }
        });
        let c = compat(&payload, &caps());
        assert_eq!(
            c.missing_webgpu,
            vec!["texture-compression-etc2", "subgroups"]
        );
        assert!(
            !c.compatible,
            "the profile asks for what the machine has not got"
        );
    }

    /// A profile with no list at all keeps the old behaviour — the host's own
    /// features, and nothing to warn about.
    #[test]
    fn a_profile_that_declares_nothing_warns_about_nothing() {
        let c = compat(&serde_json::json!({ "webgpu": {} }), &caps());
        assert!(c.missing_webgpu.is_empty());
    }

    /// A machine with no WebGPU adapter reports an empty list, which must not
    /// read as "supports nothing" and warn about every feature a profile names.
    #[test]
    fn a_machine_without_webgpu_is_not_a_machine_that_supports_nothing() {
        let mut c = caps();
        c.webgpu = Some(Vec::new());
        let payload = serde_json::json!({ "webgpu": { "features": ["shader-f16"] } });
        let out = compat(&payload, &c);
        // It IS reported — the profile claims something this machine cannot
        // show — but the warning names one feature, not the whole list.
        assert_eq!(out.missing_webgpu, vec!["shader-f16"]);
    }

    /// A cache written before the WebGPU probe existed says nothing about the
    /// machine. Reading that silence as "has no features" turned every profile
    /// in the library red at once, on desktop and mobile alike, the day the
    /// library gained feature lists.
    #[test]
    fn an_unprobed_host_warns_about_nothing() {
        let mut c = caps();
        c.webgpu = None;
        let payload = serde_json::json!({
            "webgpu": { "features": ["shader-f16", "texture-compression-etc2"] }
        });
        let out = compat(&payload, &c);
        assert!(out.missing_webgpu.is_empty());
        assert!(out.compatible);
    }

    /// The test host with `subgroups` too, sized like an RTX 2060 (32..32).
    fn subgroup_host() -> HostGlCaps {
        let mut c = caps();
        c.webgpu.as_mut().unwrap().push("subgroups".into());
        c
    }

    fn subgroup_profile(min: u32, max: u32) -> Value {
        serde_json::json!({
            "webgpu": {
                "features": ["subgroups", "shader-f16"],
                "subgroupMinSize": min,
                "subgroupMaxSize": max,
            }
        })
    }

    /// A range that covers the host's real subgroup size (32 here) is fine: a
    /// shader reads a size the adapter says can happen.
    #[test]
    fn a_subgroup_range_that_covers_the_host_passes() {
        for (min, max) in [(32, 32), (32, 64), (4, 128)] {
            let c = compat(&subgroup_profile(min, max), &subgroup_host());
            assert_eq!(c.subgroup_mismatch, None, "{min}..{max}");
            assert!(c.compatible, "{min}..{max}");
        }
    }

    /// A range that leaves the host's size out is caught (upstream #236): the
    /// shader would read 32 from an adapter claiming 64..64 or 8..16.
    #[test]
    fn a_subgroup_range_without_the_host_size_is_named() {
        for (min, max) in [(64, 64), (8, 16), (16, 16)] {
            let c = compat(&subgroup_profile(min, max), &subgroup_host());
            assert_eq!(c.subgroup_mismatch, Some([min, max]));
            assert!(!c.compatible, "{min}..{max}");
            assert!(c.missing_webgpu.is_empty(), "the features themselves fit");
        }
        // A host whose own size varies must fit inside the profile's range whole.
        let mut wide = subgroup_host();
        wide.subgroup_sizes = Some([16, 32]);
        assert_eq!(
            compat(&subgroup_profile(32, 64), &wide).subgroup_mismatch,
            Some([32, 64])
        );
    }

    /// No verdict without evidence: an unknown host size (an old cache, or an
    /// engine that did not say), an undeclared range, or a profile that does
    /// not expose `subgroups` at all changes nothing.
    #[test]
    fn an_unknown_subgroup_size_changes_nothing() {
        for host in [None, Some([0, 0])] {
            let mut c = subgroup_host();
            c.subgroup_sizes = host;
            let out = compat(&subgroup_profile(64, 64), &c);
            assert_eq!(out.subgroup_mismatch, None, "{host:?}");
            assert!(out.compatible, "{host:?}");
        }
        for (min, max) in [(0, 0), (64, 32)] {
            let c = compat(&subgroup_profile(min, max), &subgroup_host());
            assert_eq!(c.subgroup_mismatch, None, "{min}..{max}");
        }
        // A host without `subgroups` already gets a missing feature, not a size.
        let c = compat(&subgroup_profile(64, 64), &caps());
        assert_eq!(c.subgroup_mismatch, None);
        assert_eq!(c.missing_webgpu, vec!["subgroups"]);
        let no_feature = serde_json::json!({
            "webgpu": { "features": ["shader-f16"], "subgroupMinSize": 64, "subgroupMaxSize": 64 }
        });
        let c = compat(&no_feature, &subgroup_host());
        assert_eq!(c.subgroup_mismatch, None);
        assert!(c.compatible);
    }

    /// And such a cache is not used at all: the launcher re-asks rather than
    /// keep answering from a record that predates the question.
    #[test]
    fn an_unprobed_cache_is_not_a_cache_hit() {
        let mut c = caps();
        c.webgpu = None;
        let json = serde_json::to_string(&c).unwrap();
        let back: HostGlCaps = serde_json::from_str(&json).unwrap();
        assert!(
            back.webgpu.is_none(),
            "the field must survive the round trip"
        );
    }
}

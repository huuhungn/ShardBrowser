//! Browser launch + lifecycle. Spawns the ShardX engine with the same
//! spoofing flags the desktop launcher uses, plus pre-launch auto-resolve,
//! screen strategy, and UDP probe.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;

use crate::auto_resolve::{has_auto_fields, resolve_auto_fields};
use crate::geo::{geo_check_via, GeoInfo};
use crate::profile::{user_data_dir, Profile};
use crate::proxy::{parse_proxy, probe_udp, proxy_to_arg, ParsedProxy, ProxyScheme};
use crate::runtime::Runtime;
use crate::screen::{apply_screen_strategy, default_screen_mode_for, ScreenStrategy};

/// Deterministic non-zero 32-bit FNV-1a of `<id>::<slot>`.
fn noise_seed(id: &str, slot: &str) -> u32 {
    let mut h: u32 = 2166136261;
    for b in format!("{id}::{slot}").bytes() {
        h = (h ^ b as u32).wrapping_mul(16777619);
    }
    if h == 0 {
        1
    } else {
        h
    }
}

/// Add the default noise block when absent, then fill any seed-0 vector with a
/// stable per-profile value — without it every profile shares seed 0 and gets
/// an identical canvas/audio/WebGL fingerprint.
fn apply_noise_seeds(config: &mut serde_json::Value, id: &str) {
    let Some(obj) = config.as_object_mut() else {
        return;
    };
    obj.entry("noise").or_insert_with(|| {
        serde_json::json!({
            "canvas":       { "enabled": false, "seed": 0 },
            "webgl":        { "enabled": false, "seed": 0, "intensity": 0 },
            "audio":        { "enabled": false, "seed": 0 },
            "client_rects": { "enabled": false, "seed": 0, "max_offset": 0 },
            "sensors":      { "enabled": false, "seed": 0 },
            "fonts":        { "enabled": false, "seed": 0 }
        })
    });
    if let Some(noise) = obj.get_mut("noise").and_then(|n| n.as_object_mut()) {
        for (slot, block) in noise.iter_mut() {
            if let Some(b) = block.as_object_mut() {
                let needs = b
                    .get("seed")
                    .and_then(|v| v.as_u64())
                    .map(|n| n == 0)
                    .unwrap_or(true);
                if needs {
                    b.insert("seed".into(), serde_json::Value::from(noise_seed(id, slot)));
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum WebRtcMode {
    #[default]
    Auto,
    Block,
    TcpOnly,
}

#[derive(Default)]
pub struct LaunchOptions {
    pub proxy: Option<String>,
    pub cdp: bool,
    pub headless: bool,
    pub extra_args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub webrtc: Option<WebRtcMode>,
    pub webrtc_public_ip: Option<String>,
    /// Override the UDP-probe auto-decision for QUIC.
    pub quic: Option<bool>,
    /// Defaults to `CapToHost` on macOS, `UseHost` on Win/Linux.
    pub screen_mode: Option<ScreenStrategy>,
    pub probe_timeout_ms: Option<u64>,
    /// Custom user-data-dir root. Defaults to `<profiles_root>/<id>/`.
    pub user_data_dir: Option<PathBuf>,
    /// When picking a random profile, filter by `navigator.platform` substring.
    pub platform: Option<String>,
    /// Re-pick hardware_concurrency / device_memory / platform_version.
    pub randomize: bool,
}

/// A running engine process + the decisions made at launch.
pub struct BrowserSession {
    pub pid: u32,
    pub user_data_dir: PathBuf,
    pub cdp_url: Option<String>,
    pub proxy_udp_ms: Option<u128>,
    pub quic_enabled: bool,
    pub webrtc_mode: WebRtcMode,
    pub geo: Option<GeoInfo>,
    child: Option<Child>,
    stopped: bool,
}

impl BrowserSession {
    /// Close the engine. Idempotent. A session with CDP is closed the way the launcher
    /// closes it, with `Browser.close`, which lets the browser write out what pages saved;
    /// a kill follows only when it has not exited within five seconds, or there is no CDP.
    pub async fn stop(&mut self) -> Result<()> {
        if self.stopped {
            return Ok(());
        }
        self.stopped = true;
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        let gone = match &self.cdp_url {
            Some(ws) => {
                close_over_cdp(ws).await && exits_within(&mut child, Duration::from_secs(5)).await
            }
            None => false,
        };
        if !gone {
            let _ = child.kill();
        }
        // Reap so we don't leave a zombie.
        tokio::task::spawn_blocking(move || {
            let _ = child.wait();
        })
        .await
        .ok();
        Ok(())
    }
}

/// Asks the browser to quit with CDP `Browser.close`: it writes out what pages saved and
/// exits, where a kill can lose the last of it. One masked text frame over a plain
/// socket. True when the request went out.
pub(crate) async fn close_over_cdp(ws_url: &str) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Some(rest) = ws_url.strip_prefix("ws://") else {
        return false;
    };
    let (host, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let talk = async {
        let mut sock = tokio::net::TcpStream::connect(host).await.ok()?;
        // A fixed handshake nonce (RFC 6455 only asks for 16 base64 bytes), not a secret.
        let nonce = "c2hhcmR4LXNkay1jbG9zZQ=="; // gitleaks:allow
        let hello = format!(
            "GET {path} HTTP/1.1\r\nHost: {host}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: {nonce}\r\nSec-WebSocket-Version: 13\r\n\r\n"
        );
        sock.write_all(hello.as_bytes()).await.ok()?;
        let mut buf = [0u8; 1024];
        let n = sock.read(&mut buf).await.ok()?;
        if !buf[..n].starts_with(b"HTTP/1.1 101") {
            return None;
        }
        let payload = br#"{"id":1,"method":"Browser.close"}"#;
        let mask = [0x5a, 0x17, 0xc3, 0x8e];
        let mut frame = vec![0x81, 0x80 | payload.len() as u8];
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
        sock.write_all(&frame).await.ok()
    };
    matches!(
        tokio::time::timeout(Duration::from_secs(2), talk).await,
        Ok(Some(()))
    )
}

/// Whether `child` exits within `limit`, polled rather than waited on, so it is still ours.
async fn exits_within(child: &mut Child, limit: Duration) -> bool {
    let until = std::time::Instant::now() + limit;
    loop {
        if matches!(child.try_wait(), Ok(Some(_))) {
            return true;
        }
        if std::time::Instant::now() >= until {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

impl Drop for BrowserSession {
    fn drop(&mut self) {
        if !self.stopped {
            if let Some(mut child) = self.child.take() {
                let _ = child.kill();
            }
        }
    }
}

/// Autofill checks that end in a Windows password test: on a new user data folder the
/// browser tries an empty password on the account it runs under, so every new folder is
/// one failed Windows sign-in (event 4625), and ten in ten minutes lock the account.
/// Found by aliasmode/aliasmode#351 (Apache-2.0); confirmed on engine 159.0.8154.58.
const WINDOWS_SIGN_IN_CHECKS: [&str; 2] =
    ["AutofillAiWalletPrivatePasses", "AutofillAmbientAutofill"];

/// `argv` with every `--disable-features` switch joined into one, `features` first.
/// Chromium reads only the last switch of that name.
fn with_disabled_features(argv: Vec<String>, features: &[&str]) -> Vec<String> {
    const SWITCH: &str = "--disable-features=";
    let mut names: Vec<String> = features.iter().map(|f| f.to_string()).collect();
    let mut rest = Vec::with_capacity(argv.len() + 1);
    for arg in argv {
        match arg.strip_prefix(SWITCH) {
            Some(named) => {
                names.extend(named.split(',').filter(|f| !f.is_empty()).map(String::from))
            }
            None => rest.push(arg),
        }
    }
    if !names.is_empty() {
        rest.push(format!("{SWITCH}{}", names.join(",")));
    }
    rest
}

pub struct Browser {
    runtime: Arc<Runtime>,
}

impl Browser {
    pub fn new(runtime: Arc<Runtime>) -> Self {
        Self { runtime }
    }

    pub async fn launch(
        &self,
        mut profile: Profile,
        opts: LaunchOptions,
    ) -> Result<BrowserSession> {
        self.runtime.install(false).await?;
        let selection = self.runtime.engine_selection.read().await;
        let binary_path = self.runtime.binary_path();
        let (grease_brand, grease_version) = self.runtime.grease();
        let engine = self.runtime.chromium_version();
        let claimed = self
            .runtime
            .claimed_chromium_version(&profile.platform(), profile.claims_mobile());
        let tls = self.runtime.tls();

        let parsed: Option<ParsedProxy> = match &opts.proxy {
            Some(u) => Some(parse_proxy(u)?),
            None => None,
        };

        // ProxyShard/ShardBrowser#234: these engines crash on a Linux claim behind a proxy.
        if parsed.is_some() && profile.claims_linux_desktop() {
            if let Some((version, build)) = self.runtime.installed_engine() {
                if crate::runtime::linux_proxy_crashes(&version, build.as_deref()) {
                    anyhow::bail!(
                        "engine {version} crashes when a profile claims Linux and uses a proxy (ProxyShard/ShardBrowser#234); \
                         use a Windows or macOS fingerprint, or remove the proxy"
                    );
                }
            }
        }

        // ---- pre-launch: auto-resolve, screen strategy, UDP probe ----
        let mut geo: Option<GeoInfo> = None;
        if has_auto_fields(&profile.config) {
            geo = resolve_auto_fields(&mut profile.config, parsed.as_ref()).await;
        }

        let mode = opts
            .screen_mode
            .unwrap_or_else(|| default_screen_mode_for(&profile.platform()));
        apply_screen_strategy(&mut profile.config, mode);

        let mut proxy_udp_ms: Option<u128> = None;
        if let Some(p) = &parsed {
            if p.scheme == ProxyScheme::Socks5 {
                proxy_udp_ms = probe_udp(p, opts.probe_timeout_ms.unwrap_or(6000))
                    .await
                    .ok();
            }
        }
        let udp_ok = proxy_udp_ms.is_some();
        let quic_enabled = opts.quic.unwrap_or(parsed.is_some() && udp_ok);
        let mut webrtc_mode = opts.webrtc.unwrap_or(WebRtcMode::Auto);
        if webrtc_mode == WebRtcMode::Auto && parsed.is_some() && !udp_ok {
            webrtc_mode = WebRtcMode::TcpOnly;
        }

        // ---- profile + udd ----
        let udd = user_data_dir(&self.runtime, &profile.id, opts.user_data_dir.as_deref())?;
        eprintln!("[shardx] profile '{}' → {}", profile.id, udd.display());
        // Keep the spoofed Chrome version coherent with the installed engine,
        // regardless of where the profile config came from (library / file / value).
        crate::profile::apply_engine_version(
            &mut profile.config,
            crate::profile::reported_build(&engine, claimed.as_deref()),
            grease_brand.as_deref(),
            grease_version.as_deref(),
            tls.as_ref(),
        );
        crate::profile::apply_apple_webgpu_features(&mut profile.config);
        if profile.claims_mobile() {
            crate::profile::apply_chrome_brand(&mut profile.config);
        }
        apply_noise_seeds(&mut profile.config, &profile.id);
        crate::profile::ensure_name(&mut profile.config, &profile.id);
        crate::voices::settle_voices(&mut profile.config);
        let fp_file = udd.join("fingerprint.json");
        std::fs::write(&fp_file, serde_json::to_string(&profile.config)?)?;

        let mut argv: Vec<String> = vec![
            format!("--fingerprint-profile={}", fp_file.display()),
            format!("--user-data-dir={}", udd.display()),
            "--no-first-run".into(),
        ];
        if !opts.headless && !opts.cdp {
            argv.push("--restore-last-session".into());
            argv.push("--hide-crash-restore-bubble".into());
        }
        if mode == ScreenStrategy::UseHost {
            argv.push("--shardx-real-screen".into());
        }
        if let Some(p) = &parsed {
            argv.push(format!("--proxy-server={}", proxy_to_arg(p)));
            argv.push(
                if quic_enabled {
                    "--enable-quic"
                } else {
                    "--disable-quic"
                }
                .into(),
            );
        }
        match webrtc_mode {
            WebRtcMode::Block => {
                argv.push("--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into());
                argv.push("--shardx-webrtc-policy=block".into());
            }
            WebRtcMode::TcpOnly => {
                argv.push("--force-webrtc-ip-handling-policy=disable_non_proxied_udp".into());
                argv.push("--shardx-webrtc-policy=tcp_only".into());
                // Engine spoofs the public side of ICE candidates with this IP.
                let mut ip = opts
                    .webrtc_public_ip
                    .clone()
                    .or_else(|| geo.as_ref().map(|g| g.ip.clone()).filter(|s| !s.is_empty()));
                if ip.is_none() {
                    if let Some(p) = &parsed {
                        if let Ok(g) = geo_check_via(Some(p), "ip-api.com").await {
                            if !g.ip.is_empty() {
                                ip = Some(g.ip);
                            }
                        }
                    }
                }
                if let Some(ip) = ip {
                    argv.push(format!("--shardx-webrtc-public-ip={ip}"));
                }
            }
            WebRtcMode::Auto => {}
        }
        if opts.cdp {
            let marker = udd.join("DevToolsActivePort");
            let _ = std::fs::remove_file(&marker);
            argv.push("--remote-debugging-port=0".into());
            argv.push("--remote-allow-origins=*".into());
            // Gates the Motion domain, which every synthesised click and
            // keystroke goes through. Without it `Motion.createPointer` comes
            // back as "wasn't found": the domain is absent from
            // Schema.getDomains and /json/protocol rather than merely
            // disabled, which is what keeps it free when nobody uses it. The
            // launcher passes the same flag.
            argv.push("--shardx-automation".into());
            // Keep a covered or minimized page answering on a busy computer.
            argv.push("--disable-renderer-backgrounding".into());
            argv.push("--disable-backgrounding-occluded-windows".into());
        }
        if opts.headless {
            argv.push("--headless=new".into());
        }
        argv.extend(opts.extra_args.iter().cloned());
        let mut disabled = Vec::new();
        // A profile claiming desktop Linux keeps navigator.gpu and answers the
        // adapter request with nothing, which is what Chrome on Linux does;
        // disabling the feature would remove the object as well.
        if !profile.has_webgpu() && !profile.claims_linux_desktop() {
            disabled.push("WebGPU");
        }
        if cfg!(windows) {
            disabled.extend(WINDOWS_SIGN_IN_CHECKS);
        }
        let argv = with_disabled_features(argv, &disabled);

        let mut cmd = Command::new(binary_path);
        cmd.args(&argv)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        for (k, v) in &opts.env {
            cmd.env(k, v);
        }
        let child = cmd.spawn()?;
        drop(selection);
        let pid = child.id();

        let cdp_url = if opts.cdp {
            read_cdp_endpoint(&udd, 15_000).await
        } else {
            None
        };

        Ok(BrowserSession {
            pid,
            user_data_dir: udd,
            cdp_url,
            proxy_udp_ms,
            quic_enabled,
            webrtc_mode,
            geo,
            child: Some(child),
            stopped: false,
        })
    }
}

async fn read_cdp_endpoint(udd: &std::path::Path, timeout_ms: u64) -> Option<String> {
    let marker = udd.join("DevToolsActivePort");
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout_ms);
    let client = reqwest::Client::new();
    while tokio::time::Instant::now() < deadline {
        if let Ok(text) = std::fs::read_to_string(&marker) {
            if let Some(first) = text.lines().next() {
                if let Ok(port) = first.trim().parse::<u16>() {
                    if let Ok(resp) = client
                        .get(format!("http://127.0.0.1:{port}/json/version"))
                        .send()
                        .await
                    {
                        if resp.status().is_success() {
                            if let Ok(v) = resp.json::<serde_json::Value>().await {
                                if let Some(ws) =
                                    v.get("webSocketDebuggerUrl").and_then(|x| x.as_str())
                                {
                                    return Some(ws.to_string());
                                }
                            }
                        }
                    }
                }
            }
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    None
}

#[cfg(test)]
mod close_over_cdp_tests {
    use super::{close_over_cdp, exits_within};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A CDP session is stopped with Browser.close, the way the launcher closes a profile.
    #[tokio::test]
    async fn browser_close_goes_out_as_one_masked_frame_after_the_upgrade() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut c, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let n = c.read(&mut buf).await.unwrap();
            assert!(buf[..n].starts_with(b"GET /devtools/browser/x HTTP/1.1\r\n"));
            c.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await.unwrap();
            let n = c.read(&mut buf).await.unwrap();
            let (len, mask) = ((buf[1] & 0x7f) as usize, [buf[2], buf[3], buf[4], buf[5]]);
            assert_eq!(n, 6 + len);
            buf[6..6 + len]
                .iter()
                .enumerate()
                .map(|(i, b)| b ^ mask[i % 4])
                .collect::<Vec<u8>>()
        });
        assert!(close_over_cdp(&format!("ws://127.0.0.1:{port}/devtools/browser/x")).await);
        let payload: serde_json::Value = serde_json::from_slice(&server.await.unwrap()).unwrap();
        assert_eq!(
            payload,
            serde_json::json!({ "id": 1, "method": "Browser.close" })
        );
    }

    #[tokio::test]
    async fn nothing_listening_is_a_no() {
        assert!(!close_over_cdp("ws://127.0.0.1:1/devtools/browser/x").await);
    }

    #[tokio::test]
    async fn waiting_for_an_exit_is_bounded() {
        let (prog, args): (&str, &[&str]) = if cfg!(windows) {
            ("cmd", &["/C", "ping -n 30 127.0.0.1 > NUL"])
        } else {
            ("sleep", &["30"])
        };
        let mut child = std::process::Command::new(prog).args(args).spawn().unwrap();
        assert!(!exits_within(&mut child, std::time::Duration::from_millis(300)).await);
        child.kill().unwrap();
        assert!(exits_within(&mut child, std::time::Duration::from_secs(5)).await);
    }
}

#[cfg(test)]
mod tests {
    use super::with_disabled_features;

    #[test]
    fn disabled_features_travel_in_one_switch() {
        let argv = ["--a", "--disable-features=Foo,Bar", "--b"].map(String::from);
        assert_eq!(
            with_disabled_features(argv.to_vec(), &["WebGPU"]),
            ["--a", "--b", "--disable-features=WebGPU,Foo,Bar"]
        );
        assert_eq!(
            with_disabled_features(vec!["--a".into()], &[]),
            ["--a"]
        );
    }
}

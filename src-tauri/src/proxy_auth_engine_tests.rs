//! Opt-in, real-engine regressions: upstream #100, Stop and Cancel, and what a
//! page can learn about this computer. Never uses operator profiles.
//! Run with SHARDX_TEST_ENGINE and SHARDX_TEST_SCRATCH set to absolute paths:
//! cargo test --lib proxy_auth_engine_tests -- --ignored --test-threads=1
//! With SHARDX_TEST_HEADED set, the Stop and Cancel test opens windows.
//! Credentials are generated per run and assertions report only counters.

use crate::proxy::{self, ProxyKind};
use crate::proxy_relay::tests::forwarding_proxy;
use crate::{cdp, launch, process::Tracker, settings, store};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde_json::json;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

const BODY: &str = "issue100-via-authenticated-proxy";

#[derive(Default)]
struct Counts {
    accepted: AtomicUsize,
    target_hits: AtomicUsize,
    rejected: AtomicUsize,
    direct: AtomicUsize,
}

struct ListenerTask(JoinHandle<()>);
impl Drop for ListenerTask {
    fn drop(&mut self) {
        self.0.abort();
    }
}

struct Roots;
impl Drop for Roots {
    fn drop(&mut self) {
        store::set_data_root(None);
        store::set_config_root(None);
    }
}

async fn read_header(stream: &mut TcpStream) -> std::io::Result<String> {
    let mut bytes = Vec::new();
    while bytes.len() < 16 * 1024 {
        bytes.push(stream.read_u8().await?);
        if bytes.ends_with(b"\r\n\r\n") {
            return String::from_utf8(bytes)
                .map_err(|_| std::io::Error::from(std::io::ErrorKind::InvalidData));
        }
    }
    Err(std::io::ErrorKind::InvalidData.into())
}

async fn serve(expected: Option<String>, counts: Arc<Counts>) -> (u16, ListenerTask) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
        let mut peers = JoinSet::new();
        loop {
            tokio::select! {
                incoming = listener.accept() => {
                    let Ok((mut stream, _)) = incoming else { break };
                    let expected = expected.clone();
                    let counts = counts.clone();
                    peers.spawn(async move {
                        let Ok(Ok(header)) = tokio::time::timeout(
                            Duration::from_secs(5), read_header(&mut stream),
                        ).await else { return };
                        let response = if let Some(expected) = expected {
                            let authorized = header.lines().filter_map(|line| line.split_once(':'))
                                .any(|(key, value)| key.eq_ignore_ascii_case("proxy-authorization")
                                    && value.trim() == expected);
                            if !authorized {
                                counts.rejected.fetch_add(1, Ordering::SeqCst);
                                "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"issue100\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string()
                            } else {
                                counts.accepted.fetch_add(1, Ordering::SeqCst);
                                // Launcher geo checks also use this proxy; only the page target proves the engine path.
                                if header.lines().next().is_some_and(|line| line.contains("/issue100-target")) {
                                    counts.target_hits.fetch_add(1, Ordering::SeqCst);
                                }
                                // No public request is forwarded, including launcher geo checks.
                                format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}", BODY.len())
                            }
                        } else {
                            counts.direct.fetch_add(1, Ordering::SeqCst);
                            "HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndirect".to_string()
                        };
                        let _ = stream.write_all(response.as_bytes()).await;
                    });
                }
                _ = peers.join_next(), if !peers.is_empty() => {}
            }
        }
    });
    (port, ListenerTask(task))
}

const NAV_ATTEMPTS: usize = 3;

async fn navigate_and_read(id: &str, target: u16, body: &str) -> anyhow::Result<bool> {
    load_and_read(id, &format!("127.0.0.1:{target}"), body).await
}

async fn load_and_read(id: &str, host: &str, body: &str) -> anyhow::Result<bool> {
    let navigation = cdp::page_call(
        id,
        "Page.navigate",
        json!({ "url": format!("http://{host}/issue100-target") }),
    )
    .await?;
    if navigation.get("errorText").is_some() {
        tokio::time::sleep(Duration::from_millis(500)).await;
        return Ok(false);
    }
    for _ in 0..50 {
        let value = cdp::page_call(
            id,
            "Runtime.evaluate",
            json!({
                "expression": "document.body ? document.body.innerText : ''",
                "returnByValue": true
            }),
        )
        .await?;
        if value["result"]["value"].as_str() == Some(body) {
            return Ok(true);
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    Ok(false)
}

async fn run_case(label: &str, comma: bool) -> anyhow::Result<()> {
    let counts = Arc::new(Counts::default());
    let mut username = uuid::Uuid::new_v4().simple().to_string();
    if comma {
        username.insert(8, ',');
    }
    let password = uuid::Uuid::new_v4().simple().to_string();
    let expected = format!(
        "Basic {}",
        STANDARD.encode(format!("{username}:{password}"))
    );
    let (port, _proxy) = serve(Some(expected), counts.clone()).await;
    let (target, _direct) = serve(None, counts.clone()).await;
    let id = format!("issue100-{}", uuid::Uuid::new_v4().simple());
    let profile_path = store::profiles_dir()?.join(format!("{id}.json"));
    let profile = json!({
        "name": "Issue 100 isolated regression", "webrtc": "block",
        "_meta": {
            "id": id, "temporary": true,
            "inline_proxy": {
                "id": "", "name": "isolated-loopback", "kind": "http",
                "host": "127.0.0.1", "port": port,
                "username": username, "password": password
            }
        }
    });
    std::fs::write(&profile_path, serde_json::to_vec(&profile)?)?;
    let outcome = launch::launch_profile(&id, true, true, false).await?;
    let result: anyhow::Result<bool> = async {
        let ws = outcome
            .cdp
            .as_ref()
            .map(|c| c.web_socket_debugger_url.clone())
            .ok_or_else(|| anyhow::anyhow!("CDP did not start"))?;
        cdp::attach(id.clone(), ws).await?;
        // The engine can fail its first proxy challenge while its own startup
        // requests race the navigation (seen with plain credentials too), so
        // retry a few times. A credential the proxy rejects fails every try.
        for attempt in 1..=NAV_ATTEMPTS {
            if navigate_and_read(&id, target, BODY).await? {
                eprintln!("issue100 {label}: loaded on attempt {attempt}");
                return Ok(true);
            }
        }
        Ok(false)
    }
    .await;
    cdp::detach(&id);
    Tracker::shared()
        .kill_if_instance(&id, outcome.pid, &outcome.launch_instance_token)
        .await?;
    gone_after(&id).await;
    let accepted = counts.accepted.load(Ordering::SeqCst);
    let target_hits = counts.target_hits.load(Ordering::SeqCst);
    let rejected = counts.rejected.load(Ordering::SeqCst);
    let direct = counts.direct.load(Ordering::SeqCst);
    let loaded = result?;
    eprintln!("issue100 {label}: accepted={accepted} target_hits={target_hits} rejected={rejected} direct={direct} loaded={loaded}");
    anyhow::ensure!(direct == 0, "{label}: direct fallback detected");
    anyhow::ensure!(
        loaded && target_hits > 0,
        "{label}: engine failed proxy authentication/page load"
    );
    anyhow::ensure!(!profile_path.exists(), "temporary profile was not removed");
    Ok(())
}

/// Run `case` against the test engine, with stores of its own.
fn with_test_engine(extra_args: &str, case: impl std::future::Future<Output = ()>) {
    let engine = std::env::var("SHARDX_TEST_ENGINE").expect("set explicit test engine path");
    assert!(
        std::path::Path::new(&engine).is_file(),
        "test engine missing"
    );
    let scratch = std::env::var("SHARDX_TEST_SCRATCH").expect("set explicit scratch directory");
    let _lock = store::config_root_test_lock().lock().unwrap();
    let temp = tempfile::Builder::new()
        .prefix("issue100-")
        .tempdir_in(scratch)
        .unwrap();
    store::set_config_root(Some(temp.path().join("config")));
    store::set_data_root(Some(temp.path().join("data")));
    let _roots = Roots;
    settings::save(&settings::Settings {
        browser_path: Some(engine),
        extra_args: format!(
            "{extra_args} --disable-background-networking --disable-component-update --disable-gpu"
        ),
        ..Default::default()
    })
    .unwrap();
    tokio::runtime::Runtime::new().unwrap().block_on(case);
}

#[test]
#[ignore = "requires explicit SHARDX_TEST_ENGINE and SHARDX_TEST_SCRATCH; launches isolated headless engines"]
fn launcher_http_comma_credentials_reach_authenticated_proxy() {
    with_test_engine("--proxy-bypass-list=<-loopback>", async {
        run_case("control", false).await.unwrap();
        run_case("comma-username", true).await.unwrap();
    });
}

/// The address the fake proxy below says the traffic leaves from.
const EXIT_IP: [u8; 4] = [203, 0, 113, 7];

/// A STUN answer that names [`EXIT_IP`], in the SOCKS5 UDP header it came in.
fn stun_answer(datagram: &[u8]) -> Option<Vec<u8>> {
    let (header, request) = datagram.split_at_checked(10)?;
    if header[3] != 1 || request.len() < 20 || request[..2] != [0, 1] {
        return None;
    }
    let mut out = header.to_vec();
    out.extend([0x01, 0x01, 0, 12]);
    out.extend(&request[4..20]);
    out.extend([0, 0x20, 0, 8, 0, 1]);
    out.extend((40_000u16 ^ 0x2112).to_be_bytes());
    out.extend((u32::from_be_bytes(EXIT_IP) ^ 0x2112_A442).to_be_bytes());
    Some(out)
}

/// A SOCKS5 proxy with a UDP relay. It forwards nothing: a connection gets one
/// page, a STUN request an answer. Counts the STUN requests.
async fn serve_socks5() -> (u16, Arc<AtomicUsize>, ListenerTask) {
    async fn peer(mut tcp: TcpStream, stuns: Arc<AtomicUsize>) -> std::io::Result<()> {
        let mut hello = [0u8; 2];
        tcp.read_exact(&mut hello).await?;
        tcp.read_exact(&mut vec![0; hello[1] as usize]).await?;
        tcp.write_all(&[5, 0]).await?;
        let mut request = [0u8; 4];
        tcp.read_exact(&mut request).await?;
        let address = match request[3] {
            1 => 4,
            4 => 16,
            _ => tcp.read_u8().await? as usize,
        };
        tcp.read_exact(&mut vec![0; address + 2]).await?;
        if request[1] != 3 {
            tcp.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            read_header(&mut tcp).await?;
            let page = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{BODY}",
                BODY.len()
            );
            return tcp.write_all(page.as_bytes()).await;
        }
        let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let mut reply = vec![5, 0, 0, 1, 127, 0, 0, 1];
        reply.extend(udp.local_addr()?.port().to_be_bytes());
        tcp.write_all(&reply).await?;
        let mut buf = [0u8; 2048];
        loop {
            tokio::select! {
                got = udp.recv_from(&mut buf) => {
                    let Ok((n, from)) = got else { continue };
                    if let Some(answer) = stun_answer(&buf[..n]) {
                        stuns.fetch_add(1, Ordering::SeqCst);
                        udp.send_to(&answer, from).await?;
                    }
                }
                // The relay lives as long as the connection that asked for it.
                _ = tcp.read_u8() => return Ok(()),
            }
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let stuns = Arc::new(AtomicUsize::new(0));
    let counted = stuns.clone();
    let task = tokio::spawn(async move {
        let mut peers = JoinSet::new();
        while let Ok((tcp, _)) = listener.accept().await {
            peers.spawn(peer(tcp, counted.clone()));
        }
    });
    (port, stuns, ListenerTask(task))
}

/// What the page and a worker say about the same computer.
const IDENTITY: &str = r#"(async () => {
  const read = `(() => {
    const at = (m) => new Date(2026, m, 15).getTimezoneOffset();
    const gl = new OffscreenCanvas(8, 8).getContext("webgl");
    const info = gl && gl.getExtension("WEBGL_debug_renderer_info");
    return JSON.stringify({
      ua: navigator.userAgent, platform: navigator.platform, languages: navigator.languages,
      cores: navigator.hardwareConcurrency, memory: navigator.deviceMemory,
      zone: Intl.DateTimeFormat().resolvedOptions().timeZone, offsets: [at(0), at(6)],
      brands: navigator.userAgentData && navigator.userAgentData.toJSON(),
      gpu: info && gl.getParameter(info.UNMASKED_RENDERER_WEBGL),
    });
  })()`;
  const url = URL.createObjectURL(new Blob([`postMessage(${read})`]));
  const worker = await new Promise((done, fail) => {
    const w = new Worker(url);
    w.onmessage = (e) => done(e.data);
    w.onerror = () => fail(new Error("worker failed"));
  });
  return { page: (0, eval)(read), worker, webdriver: navigator.webdriver };
})()"#;

/// Everything WebRTC tells a page about addresses: candidates, SDP and stats.
const WEBRTC: &str = r#"(async () => {
  const pc = new RTCPeerConnection({ iceServers: [{ urls: "stun:198.51.100.1:3478" }] });
  const seen = [];
  pc.onicecandidate = (e) => e.candidate && seen.push(e.candidate.candidate);
  pc.createDataChannel("x");
  await pc.setLocalDescription(await pc.createOffer());
  const until = Date.now() + 8000;
  while (pc.iceGatheringState !== "complete" && Date.now() < until)
    await new Promise((r) => setTimeout(r, 100));
  const stats = [...(await pc.getStats()).values()].filter((s) => /candidate|transport/.test(s.type));
  const sdp = pc.localDescription.sdp;
  pc.close();
  return { candidates: seen, sdp, stats };
})()"#;

async fn ask_page(id: &str, script: &str) -> anyhow::Result<serde_json::Value> {
    let reply = cdp::page_call(
        id,
        "Runtime.evaluate",
        json!({ "expression": script, "awaitPromise": true, "returnByValue": true }),
    )
    .await?;
    anyhow::ensure!(reply.get("exceptionDetails").is_none(), "{reply}");
    Ok(reply["result"]["value"].clone())
}

/// The addresses in a text, as words of their own: one can start with another.
fn addresses_in(text: &str) -> std::collections::HashSet<std::net::IpAddr> {
    text.split(|c: char| !(c.is_ascii_hexdigit() || c == '.' || c == ':'))
        .filter_map(|word| word.parse().ok())
        .filter(|ip: &std::net::IpAddr| {
            !ip.is_loopback() && !ip.is_unspecified() && !ip.to_string().starts_with("255.")
        })
        .collect()
}

/// The addresses of every network adapter of this computer, and its gateways.
fn own_addresses() -> std::collections::HashSet<std::net::IpAddr> {
    let mut list = if cfg!(windows) {
        std::process::Command::new("ipconfig")
    } else {
        let mut hostname = std::process::Command::new("hostname");
        hostname.arg("-I");
        hostname
    };
    let own = addresses_in(&String::from_utf8_lossy(&list.output().unwrap().stdout));
    assert!(!own.is_empty(), "this computer has no address to look for");
    own
}

async fn leak_case(webrtc: &str) -> anyhow::Result<()> {
    let (port, stuns, _proxy) = serve_socks5().await;
    let id = format!("leaks-{}", uuid::Uuid::new_v4().simple());
    let profile = json!({
        "name": "Isolated leak check", "webrtc": webrtc, "timezone": "America/New_York",
        "_meta": {
            "id": id, "temporary": true,
            "inline_proxy": {
                "id": "", "name": "isolated-loopback", "kind": "socks5",
                "host": "127.0.0.1", "port": port, "username": "", "password": ""
            }
        }
    });
    std::fs::write(
        store::profiles_dir()?.join(format!("{id}.json")),
        serde_json::to_vec(&profile)?,
    )?;
    let outcome = launch::launch_profile(&id, true, true, false).await?;
    let probed = stuns.load(Ordering::SeqCst);
    let result: anyhow::Result<_> = async {
        let ws = outcome
            .cdp
            .as_ref()
            .map(|c| c.web_socket_debugger_url.clone())
            .ok_or_else(|| anyhow::anyhow!("CDP did not start"))?;
        cdp::attach(id.clone(), ws).await?;
        let mut loaded = false;
        for _ in 0..NAV_ATTEMPTS {
            loaded = loaded || navigate_and_read(&id, 80, BODY).await?;
        }
        anyhow::ensure!(loaded, "the page did not load through the proxy");
        Ok((ask_page(&id, IDENTITY).await?, ask_page(&id, WEBRTC).await?))
    }
    .await;
    cdp::detach(&id);
    Tracker::shared()
        .kill_if_instance(&id, outcome.pid, &outcome.launch_instance_token)
        .await?;
    gone_after(&id).await;
    let (identity, rtc) = result?;

    let read = |who: &str| -> serde_json::Value {
        serde_json::from_str(identity[who].as_str().unwrap_or_default()).unwrap_or_default()
    };
    let (page, worker) = (read("page"), read("worker"));
    anyhow::ensure!(page == worker, "page {page}\nworker {worker}");
    anyhow::ensure!(page["zone"] == "America/New_York", "{page}");
    anyhow::ensure!(
        page["offsets"] == json!([300, 240]),
        "winter/summer: {page}"
    );
    anyhow::ensure!(identity["webdriver"] != true, "navigator.webdriver is set");

    let told = rtc.to_string();
    let relayed = stuns.load(Ordering::SeqCst) - probed;
    eprintln!(
        "leaks {webrtc}: candidates={} relayed_stun={relayed} exit_shown={}",
        rtc["candidates"].as_array().map_or(0, Vec::len),
        told.contains("203.0.113.7")
    );
    // Not printed: the addresses stay out of the log. The engine makes up a LAN
    // address of its own for a host candidate.
    anyhow::ensure!(
        addresses_in(&told).is_disjoint(&own_addresses()),
        "{webrtc}: WebRTC shows this computer's address"
    );
    anyhow::ensure!(
        webrtc != "block" || rtc["candidates"] == json!([]),
        "block: WebRTC still gave a candidate"
    );
    anyhow::ensure!(
        webrtc != "auto" || relayed > 0,
        "auto: no STUN request went through the proxy's UDP relay"
    );
    Ok(())
}

/// The control of [`leak_case`]: without a proxy the same script does find this
/// computer's address, so finding none behind one means something.
async fn address_shows_without_a_proxy() -> anyhow::Result<()> {
    let (target, _direct) = serve(None, Arc::default()).await;
    let id = format!("leaks-{}", uuid::Uuid::new_v4().simple());
    let profile = json!({ "name": "Isolated leak control", "webrtc": "auto",
        "_meta": { "id": id, "temporary": true } });
    std::fs::write(
        store::profiles_dir()?.join(format!("{id}.json")),
        serde_json::to_vec(&profile)?,
    )?;
    let outcome = launch::launch_profile(&id, true, true, false).await?;
    let told = async {
        let ws = outcome
            .cdp
            .as_ref()
            .map(|c| c.web_socket_debugger_url.clone())
            .ok_or_else(|| anyhow::anyhow!("CDP did not start"))?;
        cdp::attach(id.clone(), ws).await?;
        navigate_and_read(&id, target, "direct").await?;
        ask_page(&id, WEBRTC).await
    }
    .await;
    cdp::detach(&id);
    Tracker::shared()
        .kill_if_instance(&id, outcome.pid, &outcome.launch_instance_token)
        .await?;
    gone_after(&id).await;
    let told = told?.to_string();
    anyhow::ensure!(
        !addresses_in(&told).is_disjoint(&own_addresses()),
        "the script cannot see an address that is there"
    );
    Ok(())
}

#[test]
#[ignore = "requires explicit SHARDX_TEST_ENGINE and SHARDX_TEST_SCRATCH; launches isolated headless engines"]
fn a_page_learns_neither_the_real_address_nor_the_real_clock() {
    // Without mDNS names a leaked address shows as itself.
    with_test_engine(
        "--proxy-bypass-list=<-loopback> --disable-features=WebRtcHideLocalIpsWithMdns",
        async {
            address_shows_without_a_proxy().await.unwrap();
            for webrtc in ["auto", "tcp_only", "block"] {
                leak_case(webrtc).await.unwrap();
            }
        },
    );
}

/// What the engine looked up itself, from its network log; `page` is a name the
/// log must hold somewhere. A request answered from the resolver's cache, as the
/// network quality estimate makes for every site, starts no job and asks nobody.
fn lookups(log: &std::path::Path, page: &str) -> Vec<String> {
    let text = std::fs::read_to_string(log).unwrap();
    assert!(text.contains(page), "the network log misses the page");
    let mut lines = text.lines();
    let constants = lines.next().unwrap().trim_end_matches(',');
    let constants: serde_json::Value = serde_json::from_str(&format!("{constants}}}")).unwrap();
    let asks: Vec<i64> = constants["constants"]["logEventTypes"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(name, _)| {
            [
                "HOST_RESOLVER_MANAGER_JOB",
                "HOST_RESOLVER_SYSTEM",
                "DNS_TRANSACTION",
            ]
            .iter()
            .any(|kind| name.starts_with(kind))
        })
        .filter_map(|(_, number)| number.as_i64())
        .collect();
    lines
        .filter_map(|line| serde_json::from_str(line.trim_end_matches(',')).ok())
        .filter(|event: &serde_json::Value| {
            event["type"]
                .as_i64()
                .is_some_and(|kind| asks.contains(&kind))
        })
        .map(|event| event["params"].to_string())
        .collect()
}

fn chain_log() -> std::path::PathBuf {
    let scratch = std::env::var("SHARDX_TEST_SCRATCH").expect("set explicit scratch directory");
    std::path::Path::new(&scratch).join("chain-net-log.json")
}

/// The control of [`chain_case`]: without a proxy the log does show the lookup.
async fn lookup_shows_without_a_proxy() -> anyhow::Result<()> {
    let id = format!("chain-{}", uuid::Uuid::new_v4().simple());
    let profile = json!({ "name": "Isolated lookup control",
        "_meta": { "id": id, "temporary": true } });
    std::fs::write(
        store::profiles_dir()?.join(format!("{id}.json")),
        serde_json::to_vec(&profile)?,
    )?;
    let outcome = launch::launch_profile(&id, true, true, false).await?;
    let site = format!("{id}.test");
    let visited: anyhow::Result<bool> = async {
        let cdp = outcome.cdp.ok_or_else(|| anyhow::anyhow!("no CDP"))?;
        cdp::attach(id.clone(), cdp.web_socket_debugger_url).await?;
        load_and_read(&id, &site, BODY).await
    }
    .await;
    cdp::detach(&id);
    Tracker::shared().kill(&id).await?;
    gone_after(&id).await;
    visited?;
    anyhow::ensure!(
        lookups(&chain_log(), &site)
            .iter()
            .any(|l| l.contains(&site)),
        "the log cannot show a lookup that was made"
    );
    Ok(())
}

/// A profile behind two proxies: the page loads through both, and when one of
/// them dies nothing goes around it: no connection, no lookup, no UDP.
async fn chain_case(
    first_kind: ProxyKind,
    second_kind: ProxyKind,
    first_dies: bool,
) -> anyhow::Result<()> {
    let label = format!("{first_kind:?} then {second_kind:?}, first_dies={first_dies}");
    let counts = Arc::new(Counts::default());
    let (second, stuns, second_task) = if second_kind == ProxyKind::Socks5 {
        serve_socks5().await
    } else {
        let login = STANDARD.encode("user:pass");
        let (port, task) = serve(Some(format!("Basic {login}")), counts.clone()).await;
        (port, Arc::default(), task)
    };
    let (first, hops, first_task) = forwarding_proxy(first_kind.clone(), second).await;
    let (canary, _direct) = serve(None, counts.clone()).await;
    let stored = |kind: ProxyKind, host: &str, port: u16, login: bool, via: &str| {
        proxy::upsert(serde_json::from_value(json!({
            "name": host, "kind": kind, "host": host, "port": port, "via": via,
            "username": if login { "user" } else { "" },
            "password": if login { "pass" } else { "" },
        }))?)
    };
    let first = stored(first_kind, "127.0.0.1", first, true, "")?;
    // Only the first proxy knows this name, and the engine only knows the relay.
    let login = second_kind == ProxyKind::Http;
    let second = stored(second_kind, "second.invalid", 4321, login, &first.id)?;
    let id = format!("chain-{}", uuid::Uuid::new_v4().simple());
    // Not a public name: the engine would try https first.
    let site = format!("{id}.test");
    let profile = json!({
        "name": "Isolated chain check", "webrtc": "auto", "timezone": "America/New_York",
        "_meta": { "id": id, "temporary": true, "proxy_id": second.id }
    });
    std::fs::write(
        store::profiles_dir()?.join(format!("{id}.json")),
        serde_json::to_vec(&profile)?,
    )?;
    let outcome = launch::launch_profile(&id, true, true, false).await?;
    let result: anyhow::Result<_> = async {
        let ws = outcome
            .cdp
            .as_ref()
            .map(|c| c.web_socket_debugger_url.clone())
            .ok_or_else(|| anyhow::anyhow!("CDP did not start"))?;
        cdp::attach(id.clone(), ws).await?;
        let mut loaded = false;
        for _ in 0..NAV_ATTEMPTS {
            loaded = loaded || load_and_read(&id, &site, BODY).await?;
        }
        anyhow::ensure!(loaded, "the page did not load through both proxies");
        let rtc = ask_page(&id, WEBRTC).await?.to_string();
        if first_dies {
            drop(first_task);
        } else {
            drop(second_task);
        }
        // Kept-alive connections end with the proxy; give the engine the news.
        tokio::time::sleep(Duration::from_millis(300)).await;
        for host in [format!("dead.{site}"), format!("127.0.0.1:{canary}")] {
            for body in [BODY, "direct"] {
                anyhow::ensure!(
                    !load_and_read(&id, &host, body).await?,
                    "a page loaded past a dead proxy"
                );
            }
        }
        Ok((rtc, ask_page(&id, WEBRTC).await?.to_string()))
    }
    .await;
    cdp::detach(&id);
    Tracker::shared()
        .kill_if_instance(&id, outcome.pid, &outcome.launch_instance_token)
        .await?;
    gone_after(&id).await;
    let (alive, dead) = result?;
    for told in [alive, dead] {
        anyhow::ensure!(
            addresses_in(&told).is_disjoint(&own_addresses()),
            "{label}: WebRTC shows this computer's address"
        );
    }
    anyhow::ensure!(
        counts.direct.load(Ordering::SeqCst) == 0,
        "{label}: a direct connection"
    );
    anyhow::ensure!(
        stuns.load(Ordering::SeqCst) == 0,
        "{label}: UDP went straight to the second proxy"
    );
    let asked = hops.lock().unwrap().clone();
    anyhow::ensure!(
        !asked.is_empty() && asked.iter().all(|(_, to)| to == "second.invalid:4321"),
        "{label}: the first proxy was asked for {asked:?}"
    );
    let asked_here = lookups(&chain_log(), &site);
    eprintln!(
        "chain {label}: tunnels={} lookups={}",
        asked.len(),
        asked_here.len()
    );
    anyhow::ensure!(
        !asked_here
            .iter()
            .any(|l| l.contains(&site) || l.contains(".invalid")),
        "{label}: looked up here: {asked_here:?}"
    );
    Ok(())
}

#[test]
#[ignore = "requires explicit SHARDX_TEST_ENGINE and SHARDX_TEST_SCRATCH; launches isolated headless engines"]
fn a_chain_with_a_dead_proxy_leaks_neither_address_nor_names() {
    let log = chain_log();
    with_test_engine(
        &format!(
            "--proxy-bypass-list=<-loopback> --disable-features=WebRtcHideLocalIpsWithMdns --log-net-log={}",
            log.display().to_string().replace('\\', "/")
        ),
        async {
            use ProxyKind::{Http, Socks5};
            lookup_shows_without_a_proxy().await.unwrap();
            for (first, second, first_dies) in [
                (Socks5, Http, true),
                (Http, Socks5, false),
                (Http, Socks5, true),
                (Socks5, Http, false),
            ] {
                chain_case(first, second, first_dies).await.unwrap();
            }
        },
    );
    let _ = std::fs::remove_file(log);
}

/// Seconds until the profile's browser is gone.
async fn gone_after(id: &str) -> f32 {
    let from = std::time::Instant::now();
    while Tracker::shared().is_running(id) {
        // A busy Windows takes this long to end even a killed browser.
        assert!(from.elapsed().as_secs() < 90, "the browser never closed");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let udd = crate::profile::user_data_dir(id).unwrap();
    assert!(!crate::process::lock_is_live(&udd), "a browser was left");
    from.elapsed().as_secs_f32()
}

/// Run `script` on the loopback page of a new browser, then Stop it.
async fn visit(id: &str, headless: bool, target: u16, script: &str) -> String {
    let opened = launch::launch_profile(id, true, headless, false)
        .await
        .unwrap();
    let answer: anyhow::Result<serde_json::Value> = async {
        let cdp = opened.cdp.ok_or_else(|| anyhow::anyhow!("no CDP"))?;
        cdp::attach(id.to_string(), cdp.web_socket_debugger_url).await?;
        let loaded = navigate_and_read(id, target, "direct").await?;
        anyhow::ensure!(loaded, "the page did not load");
        let ask = json!({ "expression": script, "returnByValue": true });
        cdp::page_call(id, "Runtime.evaluate", ask).await
    }
    .await;
    cdp::detach(id);
    assert!(Tracker::shared().kill(id).await.unwrap());
    eprintln!("closed {:.1} s after Stop", gone_after(id).await);
    answer.unwrap()["result"]["value"]
        .as_str()
        .unwrap_or("")
        .to_string()
}

#[test]
#[ignore = "requires explicit SHARDX_TEST_ENGINE and SHARDX_TEST_SCRATCH; launches isolated engines"]
fn stop_keeps_new_cookies_and_cancel_leaves_no_browser() {
    let headless = std::env::var_os("SHARDX_TEST_HEADED").is_none();
    with_test_engine("", async {
        let id = format!("stop-{}", uuid::Uuid::new_v4().simple());
        let path = store::profiles_dir().unwrap().join(format!("{id}.json"));
        let profile = json!({ "name": "Stop and Cancel", "_meta": { "id": id } });
        std::fs::write(path, serde_json::to_vec(&profile).unwrap()).unwrap();
        // Deep folders once kept no cookies at all.
        let udd = crate::profile::user_data_dir(&id).unwrap();
        eprintln!("profile folder: {} characters", udd.as_os_str().len());
        let (target, _server) = serve(None, Arc::new(Counts::default())).await;

        let login = "document.cookie = 'login=kept; max-age=86400'; document.cookie";
        assert_eq!(visit(&id, headless, target, login).await, "login=kept");
        let cookies = visit(&id, headless, target, "document.cookie").await;
        assert_eq!(cookies, "login=kept", "Stop lost a cookie set just before");

        let mut cancelled = 0;
        for delay in [0, 5, 20, 40, 80, 160] {
            // From a thread of its own, as the window's Cancel comes. The first
            // one keeps at it: a launch can be over in under ten milliseconds.
            let presses = if delay == 0 { 200 } else { 1 };
            let cancel = std::thread::spawn({
                let id = id.clone();
                move || {
                    std::thread::sleep(Duration::from_millis(delay));
                    for _ in 0..presses {
                        launch::cancel(&id);
                        std::thread::sleep(Duration::from_millis(1));
                    }
                }
            });
            let from = std::time::Instant::now();
            let started = launch::launch_profile(&id, headless, headless, false).await;
            let took = from.elapsed().as_millis();
            cancel.join().unwrap();
            let outcome = match started {
                // Up before the cancel came: Stop is what closes it.
                Ok(_) => {
                    assert!(Tracker::shared().kill(&id).await.unwrap());
                    "started".to_string()
                }
                Err(error) => {
                    cancelled += 1;
                    error.to_string()
                }
            };
            let gone = gone_after(&id).await;
            eprintln!("cancel after {delay} ms: {outcome} in {took} ms, gone after {gone:.1} s");
        }
        assert!(cancelled > 0, "no cancel came in time");

        // Stop ends an API start that is still waiting for the debugging port.
        let stop = tokio::spawn({
            let id = id.clone();
            async move {
                while !Tracker::shared().kill(&id).await.unwrap() {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            }
        });
        let from = std::time::Instant::now();
        let started = launch::launch_profile(&id, true, headless, false).await;
        eprintln!(
            "stopped start answered in {:.1} s",
            from.elapsed().as_secs_f32()
        );
        stop.await.unwrap();
        gone_after(&id).await;
        assert!(started.unwrap().cdp.is_none());
        // A cancel is for the launch it met, not the next one.
        let cookies = visit(&id, headless, target, "document.cookie").await;
        assert_eq!(cookies, "login=kept");
    });
}

/// A `type` step that enters a two-factor code types it, and the report never holds it, even
/// when the page throws it back.
async fn typed_code_case() -> anyhow::Result<()> {
    let (target, _direct) = serve(None, Arc::default()).await;
    let id = format!("code-{}", uuid::Uuid::new_v4().simple());
    let profile = json!({ "name": "Typed code", "_meta": { "id": id } });
    std::fs::write(
        store::profiles_dir()?.join(format!("{id}.json")),
        serde_json::to_vec(&profile)?,
    )?;
    crate::two_factor::set(&id, "JBSWY3DPEHPK3PXP")?;
    let project = serde_json::from_value(json!({
        "id": "typed-code", "name": "Typed code", "created_at": 0, "updated_at": 0,
        "blocks": [{ "id": "b1", "kind": "type",
            "params": { "selector": "#code", "text": "{{2fa_code}}" } }]
    }))?;
    let outcome = launch::launch_profile(&id, true, true, false).await?;
    let result: anyhow::Result<()> = async {
        let ws = outcome
            .cdp
            .as_ref()
            .map(|c| c.web_socket_debugger_url.clone())
            .ok_or_else(|| anyhow::anyhow!("CDP did not start"))?;
        cdp::attach(id.clone(), ws).await?;
        anyhow::ensure!(
            navigate_and_read(&id, target, "direct").await?,
            "the page did not load"
        );
        let is_code = |v: &str| v.len() == 6 && v.bytes().all(|b| b.is_ascii_digit());

        ask_page(&id, "document.body.innerHTML = '<input id=code>'").await?;
        let report = crate::runner::run(&project, &id, Default::default()).await?;
        let typed = ask_page(&id, "document.querySelector('#code').value").await?;
        let typed = typed.as_str().unwrap_or_default();
        anyhow::ensure!(report.ok && is_code(typed), "the code was not typed");
        anyhow::ensure!(!serde_json::to_string(&report)?.contains(typed));

        ask_page(
            &id,
            "Object.defineProperty(HTMLInputElement.prototype, 'value', \
             { set(v) { window.taken = v; throw new Error('got ' + v); } }); 1",
        )
        .await?;
        let report = crate::runner::run(&project, &id, Default::default()).await?;
        let taken = ask_page(&id, "window.taken").await?;
        let taken = taken.as_str().unwrap_or_default();
        anyhow::ensure!(
            !report.ok && is_code(taken),
            "the page did not throw the code"
        );
        let told = serde_json::to_string(&report)?;
        anyhow::ensure!(!told.contains(taken), "the report holds the code");
        anyhow::ensure!(told.contains("runner.typeCodeFailed"), "{told}");
        Ok(())
    }
    .await;
    cdp::detach(&id);
    Tracker::shared()
        .kill_if_instance(&id, outcome.pid, &outcome.launch_instance_token)
        .await?;
    gone_after(&id).await;
    result
}

#[test]
#[ignore = "requires explicit SHARDX_TEST_ENGINE and SHARDX_TEST_SCRATCH; launches isolated headless engines"]
fn a_typed_two_factor_code_stays_out_of_the_report() {
    with_test_engine("", async { typed_code_case().await.unwrap() });
}

#[test]
#[ignore = "requires explicit SHARDX_TEST_ENGINE and SHARDX_TEST_SCRATCH; launches isolated headless engines"]
fn a_login_survives_a_backup_and_a_new_profile() {
    with_test_engine("", async {
        let id = format!("backup-{}", uuid::Uuid::new_v4().simple());
        let path = store::profiles_dir().unwrap().join(format!("{id}.json"));
        let profile = json!({ "name": "Backed up", "_meta": { "id": id } });
        std::fs::write(path, serde_json::to_vec(&profile).unwrap()).unwrap();
        let (target, _server) = serve(None, Arc::default()).await;
        let login = "document.cookie = 'login=kept; max-age=86400'; \
                     localStorage.setItem('cart', 'full'); document.cookie";
        assert_eq!(visit(&id, true, target, login).await, "login=kept");

        let file = store::config_root().unwrap().join("one.shxbak");
        let passphrase = "correct horse".to_string();
        let to = file.display().to_string();
        crate::backup_cmd::profile_backup_create(id.clone(), to, passphrase.clone())
            .await
            .unwrap();
        crate::profile::delete(&id).unwrap();
        crate::backup_cmd::restore_new(&file, &passphrase).unwrap();

        let made = crate::profile::list_all().unwrap().remove(0);
        assert!(made.name == "Backed up" && made.id != id);
        let read = "document.cookie + ' ' + localStorage.getItem('cart')";
        assert_eq!(visit(&made.id, true, target, read).await, "login=kept full");
    });
}

#[test]
#[ignore = "requires explicit SHARDX_TEST_ENGINE and SHARDX_TEST_SCRATCH; launches isolated headless engines"]
fn imported_cookies_are_there_when_the_profile_first_opens() {
    with_test_engine("", async {
        let print = json!({
            "name": "fixture",
            "navigator": { "platform": "Windows" },
            "screen": { "width": 1920, "height": 1080 }
        });
        let library = store::fingerprints_dir().unwrap();
        std::fs::write(library.join("fixture.json"), print.to_string()).unwrap();
        let file = store::config_root().unwrap().join("shops.csv");
        std::fs::write(
            &file,
            "name;proxytype;cookie\nShop;noproxy;\"[{\"\"name\"\":\"\"login\"\",\"\"value\"\":\"\"kept\"\",\
             \"\"domain\"\":\"\"127.0.0.1\"\",\"\"expirationDate\"\":4102444800}]\"\n",
        )
        .unwrap();
        let preview = crate::profile_import::preview(&file).unwrap();
        let preview = serde_json::to_value(preview).unwrap();
        let (digest, row) = (preview["digest"].as_str().unwrap(), &preview["rows"][0]);
        assert_eq!((&row["ticked"], &row["cookies"]), (&json!(true), &json!(1)));
        let chosen = [row["row"].as_u64().unwrap() as usize];
        crate::profile_import::create(&file, digest, &chosen, None, |_| {}).unwrap();

        let id = crate::profile::list_all().unwrap().remove(0).id;
        let (target, _server) = serve(None, Arc::default()).await;
        let seen = visit(&id, true, target, "document.cookie").await;
        assert_eq!(seen, "login=kept");
    });
}

/// Also needs the network: the package, the search and the update are the
/// Chrome Web Store's own, so this is what tells when the store changes them.
#[test]
#[ignore = "requires explicit SHARDX_TEST_ENGINE and SHARDX_TEST_SCRATCH; reads the Chrome Web Store and launches an isolated headless engine"]
fn a_web_store_extension_runs_under_its_own_id_and_updates() {
    use crate::extensions::{self, market, updates};
    const COOKIE_EDITOR: &str = "hlkenndednhfkekhgcdicdfddnkalmdm";
    with_test_engine("", async {
        let found = market::search("cookie editor", "en").await.unwrap();
        let shown = found
            .iter()
            .find(|i| i.id == COOKIE_EDITOR)
            .expect("the store lists it");
        assert!(shown.users > 0 && shown.access.is_some());
        let one = market::search(COOKIE_EDITOR, "vi").await.unwrap();
        assert_eq!(one.len(), 1);
        let none = market::search("qzxvkjwpfhgm", "en").await.unwrap();
        assert!(none.is_empty(), "{none:?}");
        let icons = market::icons(vec![shown.icon_url.clone()]).await.unwrap();
        assert!(icons[&shown.icon_url].starts_with("data:image/"));

        let added = extensions::import_url(COOKIE_EDITOR).await.unwrap();
        assert_eq!(added.store_id, COOKIE_EDITOR);
        let again = extensions::import_url(COOKIE_EDITOR).await.unwrap();
        assert_eq!(again.id, added.id);
        assert!(updates::check().await.unwrap().is_empty());

        // As if the library held an older version.
        let manifest = std::path::Path::new(&added.path).join("manifest.json");
        let text = std::fs::read_to_string(&manifest).unwrap();
        let now = format!("\"{}\"", added.version);
        assert!(text.contains(&now));
        std::fs::write(&manifest, text.replace(&now, "\"0.0.1\"")).unwrap();
        let offered = updates::check().await.unwrap();
        assert_eq!(offered[0].version, added.version);
        let updated = updates::update(&added.id, None).await.unwrap();
        assert_eq!(updated.entry.unwrap().version, added.version);

        extensions::set_everywhere(&added.id, true).unwrap();
        let print = json!({
            "name": "fixture",
            "navigator": { "platform": "Windows" },
            "screen": { "width": 1920, "height": 1080 }
        });
        let library = store::fingerprints_dir().unwrap();
        std::fs::write(library.join("fixture.json"), print.to_string()).unwrap();
        let mut stored = crate::profile::StoredProfile::default();
        stored.config.insert("name".into(), json!("Shop"));
        crate::profile::save_raw(&mut stored).unwrap();
        let id = stored.meta.id;

        let opened = launch::launch_profile(&id, true, true, false)
            .await
            .unwrap();
        let answer: anyhow::Result<serde_json::Value> = async {
            let cdp = opened.cdp.ok_or_else(|| anyhow::anyhow!("no CDP"))?;
            cdp::attach(id.clone(), cdp.web_socket_debugger_url).await?;
            let url = format!("chrome-extension://{COOKIE_EDITOR}/manifest.json");
            cdp::page_call(&id, "Page.navigate", json!({ "url": url })).await?;
            tokio::time::sleep(Duration::from_secs(2)).await;
            ask_page(&id, "location.href + ' ' + document.body.innerText").await
        }
        .await;
        // Its files are being read now, so an update waits.
        let busy = updates::update(&added.id, Some("9")).await;
        cdp::detach(&id);
        assert!(Tracker::shared().kill(&id).await.unwrap());
        gone_after(&id).await;
        let answer = answer.unwrap();
        let answer = answer.as_str().unwrap();
        assert!(
            answer.contains(COOKIE_EDITOR) && answer.contains("manifest_version"),
            "{answer}"
        );
        let busy = format!("{:#}", busy.unwrap_err());
        assert!(
            crate::errcode::has_code(&busy, "extensions.inUse"),
            "{busy}"
        );
    });
}

//! Opt-in, real-engine regressions: upstream #100, and Stop and Cancel. Never
//! uses operator profiles.
//! Run with SHARDX_TEST_ENGINE and SHARDX_TEST_SCRATCH set to absolute paths:
//! cargo test --lib proxy_auth_engine_tests -- --ignored --test-threads=1
//! With SHARDX_TEST_HEADED set, the Stop and Cancel test opens windows.
//! Credentials are generated per run and assertions report only counters.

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
    let navigation = cdp::page_call(
        id,
        "Page.navigate",
        json!({ "url": format!("http://127.0.0.1:{target}/issue100-target") }),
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

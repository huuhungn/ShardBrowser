//! Own CDP client for the browser tools (plan PR-B1): no `Runtime.enable`, `Console.enable`,
//! `Log.enable` or `Runtime.addBinding` on page targets; selectors and evaluation run in an
//! isolated world through patchright-core 1.66.0's injected and utility scripts (vendored).
//! `goto`, `history` and `reload` port Playwright's `frames.ts`/`crPage.ts` navigation waits,
//! `wait_for_load_state`/`wait_for_url` its client `frame.ts` and `waiter.ts` (Apache-2.0,
//! Copyright Microsoft Corporation; see vendor/playwright/NOTICE).

pub mod action;
pub mod browser;
pub mod conn;
pub mod cookies;
pub mod eval;
pub mod glob;
pub mod input;
pub mod media;
pub mod motion;
pub mod net;
pub mod selector;

use crate::tools::Api;
use browser::{Browser, subtree_fired};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;

type Slot = Arc<tokio::sync::Mutex<Option<Arc<Browser>>>>;

/// One connection per profile; concurrent calls share the connect in flight.
static BROWSERS: LazyLock<Mutex<HashMap<String, Slot>>> = LazyLock::new(Mutex::default);

/// `browserFor` in index.js: the profile's connected browser, connecting (and with `autostart`
/// starting the profile) when there is none. A new connection starts from a clean state: the
/// old one's active page and handlers went with it.
pub async fn browser_for(
    api: &Api,
    profile: &str,
    autostart: bool,
    headless: bool,
) -> Result<Arc<Browser>, String> {
    let slot = BROWSERS
        .lock()
        .unwrap()
        .entry(profile.to_owned())
        .or_default()
        .clone();
    let mut held = slot.lock().await;
    if let Some(b) = held.as_ref().filter(|b| b.connected()) {
        return Ok(b.clone());
    }
    if held.is_some() {
        eprintln!("[shardx-mcp] CDP connection lost: reconnecting");
    }
    let cdp = api.cdp_endpoint(profile, autostart, headless).await?;
    let http_url = cdp["http_url"].as_str().unwrap_or_default();
    let b = Browser::connect(http_url).await?;
    *held = Some(b.clone());
    Ok(b)
}

/// The profile's browser when this process is connected to it, without connecting (index.js
/// reads `activePage` and `browsers` without `browserFor`).
pub fn existing(profile: &str) -> Option<Arc<Browser>> {
    let slot = BROWSERS.lock().unwrap().get(profile)?.clone();
    let held = slot.try_lock().ok()?;
    held.as_ref().filter(|b| b.connected()).cloned()
}

/// `browsers.delete(id)` + `activePage.delete(id)` in `stopStartedProfile`: the next call
/// connects again; the old connection is left to end with the browser, as in index.js.
pub fn forget(profile: &str) {
    BROWSERS.lock().unwrap().remove(profile);
}

/// `stop_profile`'s `browsers.get(id)?.close()` + `browsers.delete(id)`: patchright closes only
/// its CDP socket of a browser it connected to.
pub async fn close(profile: &str) {
    let slot = BROWSERS.lock().unwrap().remove(profile);
    if let Some(slot) = slot
        && let Some(b) = slot.lock().await.take()
    {
        b.conn.close();
    }
}

/// What a navigation leaves: the main resource's response headers, when it had one.
pub type Headers = Option<Value>;

/// `frame.goto(url, { waitUntil: "domcontentloaded", timeout })` on the page's main frame;
/// errors are what follows `page.goto: `.
pub async fn goto(b: &Browser, page: &str, url: &str, timeout: u64) -> Result<Headers, String> {
    let log = vec![format!(
        "navigating to \"{url}\", waiting until \"domcontentloaded\""
    )];
    let fail = |e: String| format!("{e}{}", selector::format_call_log(&log));
    let completed = if url.starts_with("localhost") || url.starts_with("127.0.0.1") {
        format!("http://{url}")
    } else {
        url.to_owned()
    };
    // One deadline for the command and the wait: a server that never answers holds the
    // Page.navigate reply itself.
    let deadline = tokio::time::Instant::now() + Duration::from_millis(timeout);
    let timed_out = || fail(format!("Timeout {timeout}ms exceeded."));
    let (frame, session) = b.main_frame(page)?;
    let navigate = b.conn.send(
        Some(&session),
        "Page.navigate",
        json!({ "url": completed, "frameId": frame, "referrerPolicy": "unsafeUrl" }),
    );
    let r = tokio::time::timeout_at(deadline, navigate)
        .await
        .map_err(|_| timed_out())?
        .map_err(fail)?;
    if r["isDownload"].as_bool() == Some(true) {
        return Err(fail("Download is starting".to_owned()));
    }
    if let Some(e) = r["errorText"].as_str().filter(|e| !e.is_empty()) {
        return Err(fail(format!("{e} at {completed}")));
    }
    let Some(loader) = r["loaderId"].as_str().map(str::to_owned) else {
        return Ok(None);
    };
    let done = b
        .wait(
            deadline.saturating_duration_since(tokio::time::Instant::now()),
            |s| {
                let p = s.pages.iter().find(|p| p.target_id == page)?;
                if p.closed {
                    return Some(Err(conn::CLOSED.to_owned()));
                }
                let f = p.frame(&frame)?;
                (f.loader == loader && subtree_fired(p, &frame, "domcontentloaded")).then(|| {
                    Ok(f.response
                        .as_ref()
                        .filter(|(l, _)| *l == loader)
                        .map(|(_, h)| h.clone()))
                })
            },
        )
        .await;
    match done {
        Some(r) => r.map_err(fail),
        None => Err(timed_out()),
    }
}

/// `page.goBack/goForward({ waitUntil: "domcontentloaded" })`; index.js ignores their errors.
pub async fn history(b: &Browser, page: &str, delta: i64) {
    let Ok((frame, session)) = b.main_frame(page) else {
        return;
    };
    let Ok(h) = b
        .conn
        .send(Some(&session), "Page.getNavigationHistory", json!({}))
        .await
    else {
        return;
    };
    let index = h["currentIndex"].as_i64().unwrap_or(0) + delta;
    let Some(entry) = h["entries"]
        .as_array()
        .and_then(|e| usize::try_from(index).ok().and_then(|i| e.get(i)))
    else {
        return;
    };
    let before = nav_seq(b, page, &frame);
    let _ = b
        .conn
        .send(
            Some(&session),
            "Page.navigateToHistoryEntry",
            json!({ "entryId": entry["id"] }),
        )
        .await;
    wait_navigation(b, page, &frame, before, 30000).await;
}

/// `page.reload({ waitUntil: "domcontentloaded" })`; errors follow `page.reload: `.
pub async fn reload(b: &Browser, page: &str) -> Result<(), String> {
    let (frame, session) = b.main_frame(page)?;
    let before = nav_seq(b, page, &frame);
    b.conn
        .send(Some(&session), "Page.reload", json!({}))
        .await?;
    if wait_navigation(b, page, &frame, before, 30000).await {
        Ok(())
    } else {
        Err(format!(
            "Timeout 30000ms exceeded.{}",
            selector::format_call_log(&[
                "waiting for navigation until \"domcontentloaded\"".to_owned()
            ])
        ))
    }
}

/// How long Node's `setTimeout(f, ms)` waits: anything outside 1..=2^31-1 ms (a huge or
/// negative timeout) fires after 1 ms, so Playwright reports such a timeout at once.
pub fn node_delay(ms: f64) -> Duration {
    if (1.0..=2147483647.0).contains(&ms) {
        Duration::from_secs_f64(ms / 1000.0)
    } else {
        Duration::from_millis(1)
    }
}

/// The client-side `Waiter` of `page.waitForLoadState`/`waitForURL`: its timeout and its log,
/// which Playwright appends to the error.
struct Waiter {
    timeout: f64,
    deadline: Option<tokio::time::Instant>,
    log: Vec<String>,
}

impl Waiter {
    /// Playwright's timeout 0 waits forever.
    fn new(timeout: f64) -> Waiter {
        let deadline = (timeout != 0.0).then(|| tokio::time::Instant::now() + node_delay(timeout));
        Waiter {
            timeout,
            deadline,
            log: Vec::new(),
        }
    }

    /// No deadline: a year, which `Browser::wait` can still add to now.
    fn left(&self) -> Duration {
        self.deadline.map_or(Duration::from_secs(365 * 86400), |d| {
            d.saturating_duration_since(tokio::time::Instant::now())
        })
    }

    /// `formatLogRecording`.
    fn fail(&self, message: &str) -> String {
        if self.log.is_empty() {
            return message.to_owned();
        }
        let rule = "=".repeat(27);
        format!(
            "{message}\n{rule} logs {rule}\n{}\n{}",
            self.log.join("\n"),
            "=".repeat(60)
        )
    }

    fn timed_out(&self) -> String {
        self.fail(&format!(
            "Timeout {}ms exceeded.",
            crate::js::string(Some(&json!(self.timeout)))
        ))
    }

    /// `_setupNavigationWaiter`'s rejections: the page's close error, or its crash.
    fn gone(&self, seen: &Seen) -> String {
        match seen {
            Seen::Crashed => self.fail("Navigation failed because page crashed!"),
            _ => self.fail(conn::CLOSED),
        }
    }
}

/// What a waiter sees of the page's main frame.
enum Seen {
    Closed,
    Crashed,
    Frame {
        url: String,
        nav_seq: u64,
        fired: Vec<&'static str>,
    },
}

fn seen(s: &browser::State, page: &str) -> Seen {
    let Some(p) = s.pages.iter().find(|p| p.target_id == page) else {
        return Seen::Closed;
    };
    match p.main() {
        _ if p.closed => Seen::Crashed,
        None => Seen::Closed,
        Some(f) => Seen::Frame {
            url: f.url.clone(),
            nav_seq: f.nav_seq,
            fired: f.fired.clone(),
        },
    }
}

/// Client `frame.waitForLoadState(state, { timeout })`: the main frame's own lifecycle event,
/// logging the others that fire meanwhile.
async fn wait_load(b: &Browser, page: &str, state: &str, w: &mut Waiter) -> Result<(), String> {
    let mut fired = match b.with(|s| seen(s, page)) {
        Seen::Frame { fired, .. } => fired,
        other => return Err(w.gone(&other)),
    };
    if fired.contains(&state) {
        return Ok(());
    }
    loop {
        let now = b
            .wait(w.left(), |s| match seen(s, page) {
                Seen::Frame { fired: f, .. } if f == fired => None,
                other => Some(other),
            })
            .await;
        match now {
            None if !b.connected() => return Err(w.gone(&Seen::Closed)),
            None => return Err(w.timed_out()),
            Some(Seen::Frame { fired: f, .. }) => {
                for event in f.iter().filter(|e| !fired.contains(e)) {
                    w.log.push(format!("  \"{event}\" event fired"));
                }
                if f.contains(&state) {
                    return Ok(());
                }
                fired = f;
            }
            Some(other) => return Err(w.gone(&other)),
        }
    }
}

/// `page.waitForLoadState(state)` with Playwright's default 30000 ms; errors follow
/// `page.waitForLoadState: `.
pub async fn wait_for_load_state(b: &Browser, page: &str, state: &str) -> Result<(), String> {
    wait_load(b, page, state, &mut Waiter::new(30000.0)).await
}

/// Client `frame.waitForURL(url, { timeout })`: the current URL when it matches, else the
/// next main-frame navigation to one, then its `load`. Errors follow `page.waitForURL: `.
pub async fn wait_for_url(b: &Browser, page: &str, glob: &str, timeout: f64) -> Result<(), String> {
    let mut w = Waiter::new(timeout);
    let (url, mut nav_seq) = match b.with(|s| seen(s, page)) {
        Seen::Frame { url, nav_seq, .. } => (url, nav_seq),
        other => return Err(w.gone(&other)),
    };
    if glob::url_matches(&url, glob)? {
        return wait_load(b, page, "load", &mut w).await;
    }
    w.log.push(format!(
        "waiting for navigation to \"{glob}\" until \"load\""
    ));
    loop {
        let now = b
            .wait(w.left(), |s| match seen(s, page) {
                Seen::Frame { nav_seq: n, .. } if n == nav_seq => None,
                other => Some(other),
            })
            .await;
        match now {
            None if !b.connected() => return Err(w.gone(&Seen::Closed)),
            None => return Err(w.timed_out()),
            Some(Seen::Frame {
                url, nav_seq: n, ..
            }) => {
                nav_seq = n;
                w.log.push(format!("  navigated to \"{url}\""));
                if glob::url_matches(&url, glob)? {
                    return wait_load(b, page, "load", &mut w).await;
                }
            }
            Some(other) => return Err(w.gone(&other)),
        }
    }
}

fn nav_seq(b: &Browser, page: &str, frame: &str) -> (u64, u64) {
    b.with(|s| {
        s.pages
            .iter()
            .find(|p| p.target_id == page)
            .and_then(|p| p.frame(frame))
            .map_or((0, 0), |f| (f.nav_seq, f.doc_seq))
    })
}

/// Playwright's `waitForNavigation`: the next navigation of the frame, then, for a new
/// document, its `domcontentloaded`.
async fn wait_navigation(
    b: &Browser,
    page: &str,
    frame: &str,
    (nav, doc): (u64, u64),
    timeout: u64,
) -> bool {
    b.wait(Duration::from_millis(timeout), |s| {
        let p = s.pages.iter().find(|p| p.target_id == page)?;
        let f = p.frame(frame)?;
        if p.closed {
            return Some(());
        }
        let same_document = f.nav_seq > nav && f.doc_seq == doc;
        let new_document = f.doc_seq > doc && subtree_fired(p, frame, "domcontentloaded");
        (same_document || new_document).then_some(())
    })
    .await
    .is_some()
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::{SinkExt, StreamExt};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::Notify;
    use tokio_tungstenite::tungstenite::Message;

    /// A launcher API that hands out a fake browser, which answers every command with `{}`
    /// and drops its sockets when `drop_all` is notified.
    async fn fake(drop_all: Arc<Notify>) -> (Api, Arc<AtomicUsize>, Arc<AtomicUsize>) {
        let (http, ws) = (
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
            tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap(),
        );
        let (http_port, ws_port) = (
            http.local_addr().unwrap().port(),
            ws.local_addr().unwrap().port(),
        );
        let (running, sockets) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let count = running.clone();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = http.accept().await.unwrap();
                let mut buf = [0; 4096];
                let n = conn.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let body = if head.starts_with("GET /running") {
                    count.fetch_add(1, Ordering::SeqCst);
                    format!(
                        r#"[{{"profile_id":"p","cdp":{{"http_url":"http://127.0.0.1:{http_port}"}}}},{{"profile_id":"hang","cdp":{{"http_url":"http://127.0.0.1:{http_port}"}}}}]"#
                    )
                } else {
                    format!(
                        r#"{{"webSocketDebuggerUrl":"ws://127.0.0.1:{ws_port}/devtools/browser/x"}}"#
                    )
                };
                let reply = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = conn.write_all(reply.as_bytes()).await;
            }
        });
        let opened = sockets.clone();
        tokio::spawn(async move {
            loop {
                let (conn, _) = ws.accept().await.unwrap();
                opened.fetch_add(1, Ordering::SeqCst);
                let drop_all = drop_all.clone();
                tokio::spawn(async move {
                    let mut socket = tokio_tungstenite::accept_async(conn).await.unwrap();
                    loop {
                        tokio::select! {
                            _ = drop_all.notified() => return,
                            msg = socket.next() => {
                                let Some(Ok(Message::Text(text))) = msg else { return };
                                let msg: Value = serde_json::from_str(&text).unwrap();
                                let session = msg["sessionId"].clone();
                                let result = match msg["method"].as_str() {
                                    // A server that never answers: neither does Chromium.
                                    Some("Page.navigate") => continue,
                                    Some("Page.getFrameTree") => json!({ "frameTree": { "frame": { "id": "f1", "loaderId": "l1", "url": "about:blank" } } }),
                                    Some("Target.setAutoAttach") if session.is_null() => {
                                        let attached = json!({ "method": "Target.attachedToTarget", "params": { "sessionId": "s1", "targetInfo": { "targetId": "t1", "type": "page", "url": "about:blank" }, "waitingForDebugger": false } });
                                        let _ = socket.send(Message::text(attached.to_string())).await;
                                        json!({})
                                    }
                                    _ => json!({}),
                                };
                                let mut reply = json!({ "id": msg["id"], "result": result });
                                if !session.is_null() {
                                    reply["sessionId"] = session;
                                }
                                let _ = socket.send(Message::text(reply.to_string())).await;
                            }
                        }
                    }
                });
            }
        });
        let api = Api {
            base: format!("http://127.0.0.1:{http_port}"),
            token: Default::default(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            lifecycles: Arc::default(),
        };
        (api, running, sockets)
    }

    #[tokio::test]
    async fn waiters_report_closed_and_crashed_pages_and_node_timer_limits() {
        let (api, ..) = fake(Arc::new(Notify::new())).await;
        // Its own connection: the profile cache is shared with the other tests.
        let b = Browser::connect(&api.base).await.unwrap();
        let closed = wait_for_url(&b, "gone", "**/x", 1000.0).await.unwrap_err();
        assert_eq!(closed, conn::CLOSED);
        b.with(|s| {
            s.pages.push(browser::Page {
                target_id: "crashed".into(),
                session: "s".into(),
                closed: true,
                ready: true,
                frames: Vec::new(),
                input: Default::default(),
                requested: 0,
                drag_intercepted: None,
                net: Default::default(),
                viewport: None,
                opener: None,
            })
        });
        let crashed = wait_for_load_state(&b, "crashed", "load")
            .await
            .unwrap_err();
        assert_eq!(crashed, "Navigation failed because page crashed!");
        // setTimeout fires after 1 ms outside 1..=2^31-1 ms.
        for ms in [1e23, 2147483648.0, -5.0, 0.0] {
            assert_eq!(node_delay(ms), Duration::from_millis(1), "{ms}");
        }
        assert_eq!(node_delay(2500.0), Duration::from_millis(2500));
        let w = Waiter::new(1e23);
        assert!(w.left() <= Duration::from_millis(1));
        assert_eq!(w.timed_out(), "Timeout 1e+23ms exceeded.");
    }

    #[tokio::test]
    async fn one_connect_per_profile_and_a_fresh_state_after_reconnect() {
        let drop_all = Arc::new(Notify::new());
        let (api, running, sockets) = fake(drop_all.clone()).await;
        let (a, b, c) = tokio::join!(
            browser_for(&api, "p", true, false),
            browser_for(&api, "p", true, false),
            browser_for(&api, "p", true, false)
        );
        let (a, b, c) = (a.unwrap(), b.unwrap(), c.unwrap());
        assert!(Arc::ptr_eq(&a, &b) && Arc::ptr_eq(&b, &c));
        assert_eq!(
            (
                running.load(Ordering::SeqCst),
                sockets.load(Ordering::SeqCst)
            ),
            (1, 1)
        );
        a.with(|s| s.active = Some("old-page".into()));

        drop_all.notify_waiters();
        for _ in 0..100 {
            if !a.connected() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(!a.connected());
        let again = browser_for(&api, "p", true, false).await.unwrap();
        assert!(!Arc::ptr_eq(&a, &again));
        assert_eq!(
            (
                running.load(Ordering::SeqCst),
                sockets.load(Ordering::SeqCst)
            ),
            (2, 2)
        );
        assert_eq!(again.with(|s| s.active.clone()), None);
    }

    #[tokio::test]
    async fn goto_times_out_when_page_navigate_never_answers() {
        let (api, ..) = fake(Arc::new(Notify::new())).await;
        let b = browser_for(&api, "hang", true, false).await.unwrap();
        let page = b.page().await.unwrap();
        let started = tokio::time::Instant::now();
        let e = goto(&b, &page, "http://127.0.0.1:9/never", 300)
            .await
            .unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(
            e,
            format!(
                "Timeout 300ms exceeded.{}",
                selector::format_call_log(&[
                    "navigating to \"http://127.0.0.1:9/never\", waiting until \"domcontentloaded\""
                        .into()
                ])
            )
        );
    }
}

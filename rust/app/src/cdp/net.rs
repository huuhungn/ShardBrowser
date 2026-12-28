//! A page's network, dialog and download side for the tab/network/media tools (plan PR-C3):
//! `page.route` handlers over the Fetch domain, the `requestfinished` and `response` events,
//! `dialog` listeners and the `download` event, as patchright-core 1.61.1's
//! `crNetworkManager.ts`, `network.ts`, `crPage.ts` and `crBrowser.ts` run them (Apache-2.0,
//! Copyright Microsoft Corporation; see vendor/playwright/NOTICE).

use super::Waiter;
use super::browser::{Browser, State};
use super::conn::{CLOSED, Conn};
use super::glob::url_matches;
use base64::Engine;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

static IDS: AtomicU64 = AtomicU64::new(1);

/// A fresh listener id (Node compares listener functions; these stand in for them).
pub fn next_id() -> u64 {
    IDS.fetch_add(1, Ordering::Relaxed)
}

/// What one of index.js's `page.route` handlers does with a request.
pub enum Handler {
    /// browser_block_resources: abort these resource types, continue the others.
    Block(Vec<String>),
    /// browser_mock: `route.fulfill({ status, contentType, body })`.
    Fulfill {
        status: Value,
        content_type: String,
        body: String,
    },
    /// browser_intercept: `route.abort()`, or `route.continue({ headers, postData })`.
    Intercept {
        headers: Option<Map<String, Value>>,
        post_data: Option<String>,
        abort: bool,
    },
}

pub struct Route {
    pub pattern: String,
    /// The pattern compiled once (`None` matches every URL).
    pub re: Option<regex_lite::Regex>,
    pub handler: Arc<Handler>,
}

struct Request {
    method: String,
    url: String,
    kind: &'static str,
    status: Option<Value>,
    /// Playwright keeps favicon requests out of the page's network events.
    favicon: bool,
}

/// A `requestfinished` listener's log: (when the request finished, the entry), in finish order.
pub type Log = Arc<Mutex<Vec<(f64, Value)>>>;

#[derive(Default)]
pub struct Net {
    /// `page.route` handlers, the last one added first (`_routes.unshift`).
    pub routes: Vec<Route>,
    /// Whether `Fetch` is enabled on the page's session.
    pub intercepting: bool,
    /// `dialog` listeners in the order added: (id, accept, prompt text).
    pub dialogs: Vec<(u64, bool, Option<String>)>,
    /// `requestfinished` listeners.
    pub captures: Vec<(u64, Log)>,
    /// `waitForResponse` waiters: (id, glob, the first response that matched).
    pub responses: Vec<(u64, String, Option<Value>)>,
    requests: HashMap<String, Request>,
    /// The headers a route continued a request with, by network id, for its redirects
    /// (`_alreadyContinuedParams.headers`).
    continued: HashMap<String, Vec<(String, String)>>,
    /// `page.setExtraHTTPHeaders`, merged; every session of the page gets them.
    pub extra_headers: Map<String, Value>,
}

/// A download Chromium announced while `browser_wait_for_download` waited.
pub struct Download {
    pub guid: String,
    /// The page it belongs to: the frame's page, or that page's opener while the page is not
    /// initialized yet (`_onDownloadWillBegin`).
    pub page: String,
    pub url: String,
    pub name: String,
    /// `completed` or `canceled` once it ended.
    pub state: Option<String>,
}

/// `toResourceType`.
fn resource_type(t: &str) -> &'static str {
    match t {
        "Document" => "document",
        "Stylesheet" => "stylesheet",
        "Image" => "image",
        "Media" => "media",
        "Font" => "font",
        "Script" => "script",
        "TextTrack" => "texttrack",
        "XHR" => "xhr",
        "Fetch" => "fetch",
        "EventSource" => "eventsource",
        "WebSocket" => "websocket",
        "Manifest" => "manifest",
        "Ping" => "ping",
        "CSPViolationReport" => "cspreport",
        _ => "other",
    }
}

impl Net {
    fn respond(&mut self, url: &str, status: &Value) {
        for (_, glob, got) in &mut self.responses {
            if got.is_none() && url_matches(url, glob).unwrap_or(false) {
                *got = Some(json!({ "url": url, "status": status }));
            }
        }
    }

    /// `requestfinished` at Chromium's `timestamp` of the finish. A navigation's
    /// `Network.loadingFinished` comes from the browser process and can reach us after the events
    /// of the subresources it started (a busy machine). The original logs in delivery order, which
    /// is finish order except then; each log is kept in timestamp order so it stays the order the
    /// requests finished in (an entry without a timestamp goes last).
    fn finish(&mut self, r: &Request, at: Option<f64>) {
        if r.favicon {
            return;
        }
        let entry = json!({
            "method": r.method,
            "url": r.url,
            "status": r.status.clone().unwrap_or(Value::Null),
            "type": r.kind,
        });
        for (_, log) in &self.captures {
            let mut log = log.lock().unwrap();
            let t = at.unwrap_or_else(|| log.last().map_or(f64::NEG_INFINITY, |(u, _)| *u));
            let i = log.partition_point(|(u, _)| *u <= t);
            log.insert(i, (t, entry.clone()));
        }
    }

    /// `Network.requestWillBeSent`: a new request, or the next hop of a redirect, whose
    /// response is reported and finished first (`_handleRequestRedirect`).
    pub fn request_will_be_sent(&mut self, p: &Value) {
        let request = &p["request"];
        let url = request["url"].as_str().unwrap_or("");
        if url.starts_with("data:") {
            return;
        }
        let id = p["requestId"].as_str().unwrap_or("").to_owned();
        let mut favicon = url.ends_with("/favicon.ico");
        if let Some(redirect) = p.get("redirectResponse")
            && let Some(mut old) = self.requests.remove(&id)
        {
            favicon |= old.favicon;
            old.status = Some(redirect["status"].clone());
            if !old.favicon {
                self.respond(&old.url.clone(), &redirect["status"]);
            }
            self.finish(&old, p["timestamp"].as_f64());
        }
        self.requests.insert(
            id,
            Request {
                method: request["method"].as_str().unwrap_or("").to_owned(),
                url: url.to_owned(),
                kind: resource_type(p["type"].as_str().unwrap_or("Other")),
                status: None,
                favicon,
            },
        );
    }

    /// `Network.responseReceived`: the page's `response` event.
    pub fn response_received(&mut self, p: &Value) {
        let id = p["requestId"].as_str().unwrap_or("");
        let Some(r) = self.requests.get_mut(id) else {
            return;
        };
        let status = p["response"]["status"].clone();
        r.status = Some(status.clone());
        if !r.favicon {
            let url = r.url.clone();
            self.respond(&url, &status);
        }
    }

    /// `Network.loadingFinished` (`requestfinished`) or `Network.loadingFailed`.
    pub fn loading_done(&mut self, p: &Value, finished: bool) {
        let id = p["requestId"].as_str().unwrap_or("");
        self.continued.remove(id);
        if let Some(r) = self.requests.remove(id)
            && finished
        {
            self.finish(&r, p["timestamp"].as_f64());
        }
    }

    /// The main frame committed a new document: requests of the old one that never ended go.
    pub fn new_document(&mut self, loader: &str) {
        self.requests.retain(|id, _| id == loader);
        self.continued.retain(|id, _| id == loader);
    }

    /// `Fetch.requestPaused` as `_onRequest` handles it.
    pub fn request_paused(&mut self, conn: &Arc<Conn>, session: Option<&str>, p: &Value) {
        let (method, params) = self.paused_action(p);
        conn.spawn_send(session, method, params);
    }

    /// What a paused request gets: a CORS preflight is answered at once, a redirect goes on
    /// with the headers its route set, and otherwise the newest matching route handles it,
    /// else it goes on.
    fn paused_action(&mut self, p: &Value) -> (&'static str, Value) {
        let id = p["requestId"].clone();
        let request = &p["request"];
        let url = request["url"].as_str().unwrap_or("");
        let original = request["headers"].as_object().cloned().unwrap_or_default();
        let go_on = json!({ "requestId": id });
        let fail = json!({ "requestId": id, "errorReason": "Failed" });
        // Mirrors patchright `_onRequest` (coreBundle.js ~36969-36997): with any route on the
        // page it answers every CORS preflight itself, credentials allowed; kept for parity, and
        // it only happens while browser_mock/intercept/block_resources routes are set (a late
        // out-of-process iframe can still pause requests after the last route went away).
        // Only a preflight carries Access-Control-Request-Method: scripts may not set it.
        let raw = |name: &str| original.get(name).and_then(Value::as_str);
        if !self.routes.is_empty()
            && request["method"] == "OPTIONS"
            && let Some(method) = raw("Access-Control-Request-Method")
        {
            let method = if method.is_empty() {
                "GET, POST, OPTIONS, DELETE"
            } else {
                method
            };
            let origin = raw("Origin").filter(|o| !o.is_empty()).unwrap_or("*");
            let mut headers = vec![
                json!({ "name": "Access-Control-Allow-Origin", "value": origin }),
                json!({ "name": "Access-Control-Allow-Methods", "value": method }),
                json!({ "name": "Access-Control-Allow-Credentials", "value": "true" }),
            ];
            if let Some(allow) = raw("Access-Control-Request-Headers").filter(|h| !h.is_empty()) {
                headers.push(json!({ "name": "Access-Control-Allow-Headers", "value": allow }));
            }
            let params = json!({ "requestId": id, "responseCode": 204, "responsePhrase": status_text("204"), "responseHeaders": headers, "body": "" });
            return ("Fetch.fulfillRequest", params);
        }
        let network = p["networkId"].as_str().unwrap_or("").to_owned();
        // Mirrors patchright (coreBundle.js ~37006-37012): a redirect hop, cross-origin too, is
        // not routed again but keeps the headers its route continued with; kept for parity, and
        // only while a browser_intercept route is set.
        if p["redirectedRequestId"]
            .as_str()
            .is_some_and(|r| !r.is_empty())
        {
            let mut params = go_on;
            if let Some(saved) = self.continued.get(&network) {
                params["headers"] =
                    Value::Array(header_values(&apply_overrides(&original, saved.clone())));
            }
            return ("Fetch.continueRequest", params);
        }
        if url.ends_with("/favicon.ico") {
            return (
                "Fetch.failRequest",
                json!({ "requestId": id, "errorReason": "Aborted" }),
            );
        }
        let route = self
            .routes
            .iter()
            .find(|r| r.re.as_ref().is_none_or(|re| re.is_match(url)));
        let Some(route) = route else {
            return ("Fetch.continueRequest", go_on);
        };
        match &*route.handler {
            Handler::Block(types) => {
                let kind = resource_type(p["resourceType"].as_str().unwrap_or("Other"));
                if types.iter().any(|t| t == kind) {
                    ("Fetch.failRequest", fail)
                } else {
                    ("Fetch.continueRequest", go_on)
                }
            }
            Handler::Fulfill {
                status,
                content_type,
                body,
            } => (
                "Fetch.fulfillRequest",
                fulfill_params(&id, request, status, content_type, body),
            ),
            Handler::Intercept { abort: true, .. } => ("Fetch.failRequest", fail),
            Handler::Intercept {
                headers, post_data, ..
            } => {
                let mut params = go_on;
                if let Some(headers) = headers {
                    let sent = continue_headers(&original, headers);
                    params["headers"] = Value::Array(header_values(&sent));
                    self.continued.insert(network, sent);
                }
                if let Some(post) = post_data {
                    params["postData"] = json!(b64(post.as_bytes()));
                }
                ("Fetch.continueRequest", params)
            }
        }
    }
}

pub fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

fn header<'a>(headers: &'a Value, name: &str) -> Option<&'a str> {
    headers
        .as_object()?
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .and_then(|(_, v)| v.as_str())
}

/// Client `route.fulfill` + server `Route.fulfill` (`_maybeAddCorsHeaders`) + CRNetworkManager's
/// `Fetch.fulfillRequest`.
fn fulfill_params(id: &Value, request: &Value, status: &Value, ct: &str, body: &str) -> Value {
    let status = if crate::js::truthy(Some(status)) {
        status.clone()
    } else {
        json!(200)
    };
    let mut headers: Vec<(&str, String)> = Vec::new();
    if !ct.is_empty() {
        headers.push(("content-type", ct.to_owned()));
    }
    if !body.is_empty() {
        headers.push(("content-length", body.len().to_string()));
    }
    let url = request["url"].as_str().unwrap_or("");
    if let Some(origin) = header(&request["headers"], "origin")
        && let Ok(u) = reqwest::Url::parse(url)
        && u.scheme().starts_with("http")
        && u.origin().ascii_serialization() != origin.trim()
    {
        headers.push(("access-control-allow-origin", origin.to_owned()));
        headers.push(("access-control-allow-credentials", "true".to_owned()));
        headers.push(("vary", "Origin".to_owned()));
    }
    let headers: Vec<Value> = headers
        .into_iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect();
    json!({
        "requestId": id,
        "responseCode": status,
        "responsePhrase": status_text(&crate::js::string(Some(&status))),
        "responseHeaders": headers,
        "body": b64(body.as_bytes()),
    })
}

/// `isForbiddenHeader`.
fn forbidden(name: &str, value: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    const NAMES: &[&str] = &[
        "accept-charset",
        "accept-encoding",
        "access-control-request-headers",
        "access-control-request-method",
        "connection",
        "content-length",
        "cookie",
        "date",
        "dnt",
        "expect",
        "host",
        "keep-alive",
        "origin",
        "referer",
        "set-cookie",
        "te",
        "trailer",
        "transfer-encoding",
        "upgrade",
        "via",
    ];
    NAMES.contains(&lower.as_str())
        || lower.starts_with("proxy-")
        || lower.starts_with("sec-")
        || (matches!(
            lower.as_str(),
            "x-http-method" | "x-http-method-override" | "x-method-override"
        ) && matches!(
            value.to_ascii_uppercase().as_str(),
            "CONNECT" | "TRACE" | "TRACK"
        ))
}

/// The headers `route.continue({ headers: { ...request.headers(), ...headers } })` sends:
/// the client's lower-cased request headers with the overrides on top, then the server's
/// `applyHeadersOverrides` (forbidden ones stay as the browser had them) and `mergeHeaders`.
fn continue_headers(
    original: &Map<String, Value>,
    overrides: &Map<String, Value>,
) -> Vec<(String, String)> {
    let text = |v: &Value| crate::js::string(Some(v));
    let mut spread: Vec<(String, String)> = Vec::new();
    let mut set = |k: String, v: String| match spread.iter_mut().find(|(n, _)| *n == k) {
        Some(e) => e.1 = v,
        None => spread.push((k, v)),
    };
    for (k, v) in original {
        set(k.to_lowercase(), text(v));
    }
    for (k, v) in overrides {
        set(k.clone(), text(v));
    }
    apply_overrides(original, spread)
}

fn header_values(headers: &[(String, String)]) -> Vec<Value> {
    headers
        .iter()
        .map(|(name, value)| json!({ "name": name, "value": value }))
        .collect()
}

/// `applyHeadersOverrides` + `mergeHeaders`: the overrides that are not forbidden, then the
/// forbidden ones as the browser had them; one entry per lower-cased name, the last wins.
fn apply_overrides(
    original: &Map<String, Value>,
    overrides: Vec<(String, String)>,
) -> Vec<(String, String)> {
    let text = |v: &Value| crate::js::string(Some(v));
    let allowed = overrides.into_iter().filter(|(n, v)| !forbidden(n, v));
    let kept = original
        .iter()
        .map(|(n, v)| (n.clone(), text(v)))
        .filter(|(n, v)| forbidden(n, v));
    // mergeHeaders: one entry per lower-cased name, the last value and spelling win.
    let mut merged: Vec<(String, String, String)> = Vec::new();
    for (name, value) in allowed.chain(kept) {
        let lower = name.to_lowercase();
        match merged.iter_mut().find(|(l, _, _)| *l == lower) {
            Some(e) => (e.1, e.2) = (name, value),
            None => merged.push((lower, name, value)),
        }
    }
    merged
        .into_iter()
        .map(|(_, name, value)| (name, value))
        .collect()
}

/// `statusText`.
fn status_text(status: &str) -> &'static str {
    match status {
        "100" => "Continue",
        "101" => "Switching Protocols",
        "102" => "Processing",
        "103" => "Early Hints",
        "200" => "OK",
        "201" => "Created",
        "202" => "Accepted",
        "203" => "Non-Authoritative Information",
        "204" => "No Content",
        "205" => "Reset Content",
        "206" => "Partial Content",
        "207" => "Multi-Status",
        "208" => "Already Reported",
        "226" => "IM Used",
        "300" => "Multiple Choices",
        "301" => "Moved Permanently",
        "302" => "Found",
        "303" => "See Other",
        "304" => "Not Modified",
        "305" => "Use Proxy",
        "306" => "Switch Proxy",
        "307" => "Temporary Redirect",
        "308" => "Permanent Redirect",
        "400" => "Bad Request",
        "401" => "Unauthorized",
        "402" => "Payment Required",
        "403" => "Forbidden",
        "404" => "Not Found",
        "405" => "Method Not Allowed",
        "406" => "Not Acceptable",
        "407" => "Proxy Authentication Required",
        "408" => "Request Timeout",
        "409" => "Conflict",
        "410" => "Gone",
        "411" => "Length Required",
        "412" => "Precondition Failed",
        "413" => "Payload Too Large",
        "414" => "URI Too Long",
        "415" => "Unsupported Media Type",
        "416" => "Range Not Satisfiable",
        "417" => "Expectation Failed",
        "418" => "I'm a teapot",
        "421" => "Misdirected Request",
        "422" => "Unprocessable Entity",
        "423" => "Locked",
        "424" => "Failed Dependency",
        "425" => "Too Early",
        "426" => "Upgrade Required",
        "428" => "Precondition Required",
        "429" => "Too Many Requests",
        "431" => "Request Header Fields Too Large",
        "451" => "Unavailable For Legal Reasons",
        "500" => "Internal Server Error",
        "501" => "Not Implemented",
        "502" => "Bad Gateway",
        "503" => "Service Unavailable",
        "504" => "Gateway Timeout",
        "505" => "HTTP Version Not Supported",
        "506" => "Variant Also Negotiates",
        "507" => "Insufficient Storage",
        "508" => "Loop Detected",
        "510" => "Not Extended",
        "511" => "Network Authentication Required",
        _ => "Unknown",
    }
}

fn net_of<'a>(s: &'a mut State, page: &str) -> Option<&'a mut Net> {
    s.pages
        .iter_mut()
        .find(|p| p.target_id == page)
        .map(|p| &mut p.net)
}

/// Changes the page's routes, then turns Fetch interception on or off as `setRequestInterception`
/// does: `Fetch.enable`/`Fetch.disable` when that flips, `Network.setCacheDisabled` every time.
pub async fn update_routes(
    b: &Browser,
    page: &str,
    change: impl FnOnce(&mut Vec<Route>),
) -> Result<(), String> {
    let (sessions, flip, needs) = b
        .with(|s| {
            let sessions = s.sessions_of(page);
            let net = net_of(s, page)?;
            change(&mut net.routes);
            let needs = !net.routes.is_empty();
            let flip = net.intercepting != needs;
            net.intercepting = needs;
            Some((sessions, flip, needs))
        })
        .filter(|(sessions, ..)| !sessions.is_empty())
        .ok_or_else(|| CLOSED.to_owned())?;
    let conn = &b.conn;
    if flip {
        let flips = sessions.iter().map(|session| async move {
            let s = Some(session.as_str());
            let cache = conn.send(
                s,
                "Network.setCacheDisabled",
                json!({ "cacheDisabled": needs }),
            );
            let fetch = if needs {
                conn.send(s, "Fetch.enable", fetch_patterns())
            } else {
                conn.send(s, "Fetch.disable", json!({}))
            };
            let (a, f) = tokio::join!(cache, fetch);
            a.and(f)
        });
        on_every_session(futures_util::future::join_all(flips).await)?;
    }
    let caches = sessions.iter().map(|session| {
        conn.send(
            Some(session),
            "Network.setCacheDisabled",
            json!({ "cacheDisabled": needs }),
        )
    });
    on_every_session(futures_util::future::join_all(caches).await)
}

pub fn fetch_patterns() -> Value {
    json!({ "handleAuthRequests": true, "patterns": [{ "urlPattern": "*", "requestStage": "Request" }] })
}

/// `_forEachSession`: the page's own session (first) fails the call; an iframe's that went
/// away does not.
pub fn on_every_session<T>(results: Vec<Result<T, String>>) -> Result<(), String> {
    let mut results = results.into_iter();
    if let Some(main) = results.next() {
        main?;
    }
    for r in results {
        if let Err(e) = r
            && e != CLOSED
        {
            return Err(e);
        }
    }
    Ok(())
}

/// Runs `f` on the page's state; `None` when the page is gone.
pub fn with_net<T>(b: &Browser, page: &str, f: impl FnOnce(&mut Net) -> T) -> Option<T> {
    b.with(|s| net_of(s, page).map(f))
}

/// `trimStringWithEllipsis(s, 50)` in quotes (`trimUrl`).
fn trim_url(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    if crate::js::utf16_len(s) <= 50 || chars.len() <= 50 {
        return format!("\"{s}\"");
    }
    format!("\"{}\u{2026}\"", chars[..49].iter().collect::<String>())
}

/// What a page waiter sees: the page gone or crashed, or what `found` picks.
fn page_gone(s: &State, page: &str) -> Option<&'static str> {
    match s.pages.iter().find(|p| p.target_id == page) {
        None => Some(CLOSED),
        Some(p) if p.closed => Some("Page crashed"),
        Some(_) => None,
    }
}

/// `page.waitForResponse(glob, { timeout })`; errors follow `page.waitForResponse: `.
pub async fn wait_for_response(
    b: &Browser,
    page: &str,
    glob: &str,
    timeout: f64,
) -> Result<Value, String> {
    let id = next_id();
    let mut w = Waiter::new(timeout);
    w.log
        .push(format!("waiting for response {}", trim_url(glob)));
    with_net(b, page, |n| n.responses.push((id, glob.to_owned(), None)));
    let got = b
        .wait(w.left(), |s| {
            if let Some(gone) = page_gone(s, page) {
                return Some(Err(gone));
            }
            let net = &s.pages.iter().find(|p| p.target_id == page)?.net;
            let (_, _, got) = net.responses.iter().find(|(i, _, _)| *i == id)?;
            got.clone().map(Ok)
        })
        .await;
    with_net(b, page, |n| n.responses.retain(|(i, _, _)| *i != id));
    match got {
        Some(Ok(v)) => Ok(v),
        Some(Err(e)) => Err(w.fail(e)),
        None if !b.connected() => Err(w.fail(CLOSED)),
        None => Err(w.fail(&format!(
            "Timeout {}ms exceeded while waiting for event \"response\"",
            crate::js::string(Some(&json!(timeout)))
        ))),
    }
}

/// The `playwright-artifacts-*` directory downloads go to while a wait runs (patchright makes
/// one per connection).
fn artifacts_dir(b: &Browser) -> Result<PathBuf, String> {
    if let Some(dir) = b.with(|s| s.artifacts.clone()) {
        return Ok(dir);
    }
    let id = uuid::Uuid::new_v4().simple().to_string();
    let dir = std::env::temp_dir().join(format!("playwright-artifacts-{}", &id[..6]));
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Ok(b.with(|s| s.artifacts.get_or_insert(dir).clone()))
}

/// `page.waitForEvent("download", { timeout })` + `download.saveAs(<dir>/<suggested name>)`.
/// Owner decision QO2: downloads are named into the artifacts directory only while this waits;
/// the browser's own behaviour comes back after. `start` (a click) runs once the wait is on; its
/// error ends the wait. Such calls go one at a time until their download starts, so that each gets
/// the file of its own click.
pub async fn wait_for_download(
    b: &Browser,
    page: &str,
    dir: &str,
    timeout: f64,
    start: Option<impl Future<Output = Result<(), String>>>,
) -> Result<Value, String> {
    let artifacts = artifacts_dir(b).map_err(|e| format!("page.waitForEvent: {e}"))?;
    let w = Waiter::new(timeout);
    let turn = match start {
        Some(_) => Some(
            tokio::time::timeout(w.left(), b.downloading.lock())
                .await
                .map_err(|_| "page.waitForEvent: another browser_wait_for_download call is still waiting for its download to start")?,
        ),
        None => None,
    };
    let since = b.with(|s| {
        s.download_waits += 1;
        s.downloads.len()
    });
    let named = b
        .conn
        .send(
            None,
            "Browser.setDownloadBehavior",
            json!({ "behavior": "allowAndName", "downloadPath": artifacts.to_string_lossy(), "eventsEnabled": true }),
        )
        .await
        .map_err(|e| format!("page.waitForEvent: {e}"));
    let found = async {
        named?;
        if let Some(start) = start {
            let clicked = start.await;
            // A click can fail after it did its work, as when it closes the page.
            if !b.with(|s| s.downloads[since..].iter().any(|d| d.page == page)) {
                clicked?;
            }
        }
        find_download(b, page, w, since).await
    }
    .await;
    // After a failure the next call waits until the browser has its own behaviour back.
    if found.is_ok() {
        drop(turn);
    }
    let r = match found {
        Ok(i) => save_download(b, dir, i, &artifacts).await,
        Err(e) => Err(e),
    };
    // Only the last wait to end gives the browser its own behaviour back: another one still
    // waiting would miss its download.
    if b.with(State::download_wait_ended) {
        let _ = b
            .conn
            .send(
                None,
                "Browser.setDownloadBehavior",
                json!({ "behavior": "default" }),
            )
            .await;
    }
    r
}

/// The first download of the page from `since` on, as its place in `State::downloads`.
async fn find_download(
    b: &Browser,
    page: &str,
    mut w: Waiter,
    since: usize,
) -> Result<usize, String> {
    w.log.push("waiting for event \"download\"".to_owned());
    let found = b
        .wait(w.left(), |s| {
            // First: the click may have closed the page once the download started.
            s.downloads[since..]
                .iter()
                .position(|d| d.page == page)
                .map(|i| Ok(since + i))
                .or_else(|| page_gone(s, page).map(Err))
        })
        .await;
    let why = match found {
        Some(Ok(i)) => return Ok(i),
        Some(Err(gone)) => gone.to_owned(),
        None if !b.connected() => CLOSED.to_owned(),
        None => format!(
            "Timeout {}ms exceeded while waiting for event \"download\"",
            crate::js::string(Some(&json!(w.timeout)))
        ),
    };
    Err(format!("page.waitForEvent: {}", w.fail(&why)))
}

async fn save_download(
    b: &Browser,
    dir: &str,
    i: usize,
    artifacts: &std::path::Path,
) -> Result<Value, String> {
    // saveAs waits for the download to end, with no timeout.
    let ended = b
        .wait(Duration::from_secs(365 * 86400), |s| {
            s.downloads[i].state.clone()
        })
        .await;
    let (guid, name, url) = b.with(|s| {
        let d = &s.downloads[i];
        (d.guid.clone(), d.name.clone(), d.url.clone())
    });
    match ended.as_deref() {
        Some("completed") => {}
        Some(reason) => return Err(format!("download.saveAs: {reason}")),
        None => return Err(format!("download.saveAs: {CLOSED}")),
    }
    let out = format!("{}/{name}", dir.trim_end_matches(['/', '\\']));
    let copy = || -> std::io::Result<()> {
        if let Some(parent) = std::path::Path::new(&out).parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(artifacts.join(&guid), &out).map(|_| ())
    };
    copy().map_err(|e| format!("download.saveAs: {e}"))?;
    Ok(json!({ "path": out, "url": url }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_capture_lists_requests_in_finish_order_when_events_arrive_late() {
        let mut net = Net::default();
        let log = Log::default();
        net.captures.push((1, log.clone()));
        let sent = |id: &str, url: &str, kind: &str| json!({ "requestId": id, "type": kind, "request": { "method": "GET", "url": url } });
        let finished = |id: &str, at: f64| json!({ "requestId": id, "timestamp": at });
        net.request_will_be_sent(&sent("doc", "http://f/go", "Document"));
        let mut hop = sent("doc", "http://f/img.html", "Document");
        hop["redirectResponse"] = json!({ "status": 302 });
        hop["timestamp"] = json!(0.5);
        net.request_will_be_sent(&hop);
        net.request_will_be_sent(&sent("css", "http://f/style.css", "Stylesheet"));
        net.request_will_be_sent(&sent("png", "http://f/pixel.png", "Image"));
        // Delivered as a loaded CI runner did: the document's finish after the stylesheet's.
        net.loading_done(&finished("css", 2.0), true);
        net.loading_done(&finished("doc", 1.0), true);
        net.loading_done(&finished("png", 3.0), true);
        let got: Vec<_> = log
            .lock()
            .unwrap()
            .iter()
            .map(|(_, e)| e["url"].clone())
            .collect();
        let want = [
            "http://f/go",
            "http://f/img.html",
            "http://f/style.css",
            "http://f/pixel.png",
        ];
        assert_eq!(got, want.map(|u| json!(u)));
    }

    #[test]
    fn continue_headers_follow_apply_headers_overrides() {
        let original = json!({ "Accept": "*/*", "Cookie": "a=1", "X-Old": "o" });
        let overrides = json!({ "X-Intercepted": "1", "cookie": "evil", "x-old": "n" });
        let got = continue_headers(
            original.as_object().unwrap(),
            overrides.as_object().unwrap(),
        );
        assert_eq!(
            Value::Array(header_values(&got)),
            json!([
                { "name": "accept", "value": "*/*" },
                { "name": "x-old", "value": "n" },
                { "name": "X-Intercepted", "value": "1" },
                { "name": "Cookie", "value": "a=1" },
            ])
        );
    }

    #[test]
    fn a_redirect_keeps_the_headers_its_route_continued_with() {
        let first = json!({ "Accept": "*/*", "Cookie": "a=1" });
        let sent = continue_headers(
            first.as_object().unwrap(),
            json!({ "X-Intercepted": "1" }).as_object().unwrap(),
        );
        let hop = json!({ "Accept": "text/html", "Cookie": "b=2" });
        assert_eq!(
            Value::Array(header_values(&apply_overrides(
                hop.as_object().unwrap(),
                sent
            ))),
            json!([
                { "name": "accept", "value": "*/*" },
                { "name": "X-Intercepted", "value": "1" },
                { "name": "Cookie", "value": "b=2" },
            ])
        );
    }

    #[test]
    fn a_preflight_is_answered_only_under_routes_and_a_redirect_is_not_routed_again() {
        let mut net = Net::default();
        net.routes.push(Route {
            pattern: "**/*".into(),
            re: crate::cdp::glob::compile("**/*").unwrap(),
            handler: Arc::new(Handler::Fulfill {
                status: json!(200),
                content_type: String::new(),
                body: "mocked".into(),
            }),
        });
        let preflight = json!({ "requestId": "i1", "networkId": "n1", "request": {
            "url": "http://b.test/api", "method": "OPTIONS",
            "headers": { "Origin": "http://a.test", "Access-Control-Request-Method": "POST", "Access-Control-Request-Headers": "content-type" } } });
        assert_eq!(net.paused_action(&preflight).0, "Fetch.fulfillRequest");
        let params = net.paused_action(&preflight).1;
        assert_eq!(params["responseCode"], json!(204));
        assert_eq!(
            params["responseHeaders"][0]["value"],
            json!("http://a.test")
        );
        assert_eq!(params["responseHeaders"][3]["value"], json!("content-type"));
        let hop = json!({ "requestId": "i2", "networkId": "n2", "redirectedRequestId": "i0",
            "request": { "url": "http://a.test/next", "method": "GET", "headers": {} } });
        assert_eq!(
            net.paused_action(&hop),
            ("Fetch.continueRequest", json!({ "requestId": "i2" }))
        );
        let options = json!({ "requestId": "i3", "networkId": "n3",
            "request": { "url": "http://a.test/api", "method": "OPTIONS", "headers": {} } });
        assert_eq!(net.paused_action(&options).0, "Fetch.fulfillRequest");
        assert_eq!(net.paused_action(&options).1["responseCode"], json!(200));
        net.routes.clear();
        assert_eq!(
            net.paused_action(&preflight),
            ("Fetch.continueRequest", json!({ "requestId": "i1" }))
        );
    }

    #[test]
    fn fulfill_adds_cors_headers_for_other_origins_only() {
        let req = json!({ "url": "http://a.test/api", "headers": { "Origin": "http://b.test" } });
        let p = fulfill_params(&json!("1"), &req, &json!(0), "text/plain", "hé");
        assert_eq!(p["responseCode"], json!(200));
        assert_eq!(p["responsePhrase"], json!("OK"));
        assert_eq!(p["body"], json!("aMOp"));
        assert_eq!(
            p["responseHeaders"][1],
            json!({ "name": "content-length", "value": "3" })
        );
        assert_eq!(p["responseHeaders"].as_array().unwrap().len(), 5);
        let same = json!({ "url": "http://a.test/api", "headers": { "origin": "http://a.test" } });
        let p = fulfill_params(&json!("1"), &same, &json!(503), "", "");
        assert_eq!(p["responseHeaders"], json!([]));
        assert_eq!(p["responsePhrase"], json!("Service Unavailable"));
    }

    #[test]
    fn trims_long_urls_like_trim_url() {
        assert_eq!(trim_url("**/x"), "\"**/x\"");
        let long = "a".repeat(60);
        assert_eq!(trim_url(&long), format!("\"{}\u{2026}\"", "a".repeat(49)));
    }
}

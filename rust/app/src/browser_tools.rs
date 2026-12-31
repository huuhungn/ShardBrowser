//! The 76 browser tools, ported from the Node server's mcp/index.js (removed in v2.14.0),
//! with `pageFor`, `challengeStatusForPage` and `updateChallengeStatus`. Each tool returns what
//! index.js passes to `text()`; errors carry Playwright's `<api>: ` prefix as the client adds it. The page functions
//! for `content`, `innerText` and `inputValue` are Playwright's `frames.ts` (Apache-2.0,
//! Copyright Microsoft Corporation; see vendor/playwright/NOTICE).

use crate::cdp::action::{Pointer, Progress};
use crate::cdp::input::Pad;
use crate::cdp::motion::{self, Motion};
use crate::cdp::net::{self, Handler, Log, Route};
use crate::cdp::selector::Resolved;
use crate::cdp::{self, browser::Browser, conn::CLOSED, eval::Target, media, selector::Search};
use crate::js::{self, prop, truthy};
use crate::lifecycle::{find_running, opt};
use crate::tools::{Api, encode, profile_summary};
use crate::{checkpoint, limit, redact, snapshot};
use base64::Engine;
use regex::RegexBuilder;
use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::Duration;
use tokio::time::Instant;

/// The MCP result of a tool call: the screenshot tools' PNG as an image block, as index.js
/// returns it, anything else as `text()`.
pub fn content(tool: &str, result: Result<Value, String>) -> Value {
    match result {
        // A JPEG: the image and its type travel together.
        Ok(Value::Object(image))
            if tool == "browser_screenshot" && image.contains_key("mimeType") =>
        {
            json!({ "content": [{ "type": "image", "data": image["data"], "mimeType": image["mimeType"] }] })
        }
        Ok(Value::String(data))
            if matches!(tool, "browser_screenshot" | "browser_element_screenshot") =>
        {
            json!({ "content": [{ "type": "image", "data": data, "mimeType": "image/png" }] })
        }
        r => crate::tool_result(r),
    }
}

// index.js's per-profile maps: dialogHandlers, captures and mocks (pattern → handler; the
// handlers themselves sit on the page they were added to).
static DIALOGS: LazyLock<Mutex<HashMap<String, u64>>> = LazyLock::new(Mutex::default);
static CAPTURES: LazyLock<Mutex<HashMap<String, (u64, Log)>>> = LazyLock::new(Mutex::default);
static MOCKS: LazyLock<Mutex<HashMap<String, Vec<String>>>> = LazyLock::new(Mutex::default);

const TIMEOUT: u64 = 15000;
/// Playwright's default timeout for actions that take none.
const DEFAULT_TIMEOUT: u64 = 30000;

// The functions index.js and Playwright evaluate, as their source text.
const TITLE: &str = "() => document.title";
const CONTENT: &str = "() => {\n            let retVal = \"\";\n            if (document.doctype)\n              retVal = new XMLSerializer().serializeToString(document.doctype);\n            if (document.documentElement)\n              retVal += document.documentElement.outerHTML;\n            return retVal;\n          }";
/// Selects everything in the focused field (the triple click of a multi-line field selects one line).
const SELECT_FOCUSED: &str = "() => {\n        const e = document.activeElement;\n        if (e?.select) e.select();\n        else if (e?.isContentEditable) getSelection().selectAllChildren(e);\n    }";
const BODY_TEXT: &str = "() => document.body?.innerText ?? \"\"";
const LINKS: &str = "() =>\n        Array.from(document.querySelectorAll(\"a[href]\"))\n          .map((a) => ({ text: a.innerText.trim().slice(0, 120), href: a.href }))\n          .filter((l) => l.href)";
const SCROLL_BOTTOM: &str = "() => window.scrollTo(0, document.body.scrollHeight)";
const INNER_TEXT: &str = r#"(injectedScript, elements) => {
  const element = elements[0];
  if (element.namespaceURI !== "http://www.w3.org/1999/xhtml")
    throw injectedScript.createStacklessError("Node is not an HTMLElement");
  return element.innerText;
}"#;
const INPUT_VALUE: &str = r#"(injectedScript, elements) => {
  const element = injectedScript.retarget(elements[0], "follow-label");
  if (!element || element.nodeName !== "INPUT" && element.nodeName !== "TEXTAREA" && element.nodeName !== "SELECT")
    throw injectedScript.createStacklessError("Node is not an <input>, <textarea> or <select> element");
  return element.value;
}"#;
/// `locator.isVisible()` on `first()`: no waiting, false without a match.
const IS_VISIBLE: &str = "(injected, elements) => !!elements[0] && injected.elementState(elements[0], 'visible', true).matches";
/// `_elementState` for `isEnabled`/`isChecked`: throws where Playwright does (index.js turns
/// any error into false).
const ELEMENT_STATE: &str = r#"(injected, elements, state) => {
  const r = injected.elementState(elements[0], state, true);
  if (r.received === "error:notconnected") throw injected.createStacklessError("Element is not attached to the DOM");
  return r.matches;
}"#;

const LOCAL_STORAGE: &str = r#"({ action, key, value }) => {
        if (action === "get") {
          if (key) return localStorage.getItem(key);
          return Object.fromEntries(Object.keys(localStorage).map((k) => [k, localStorage.getItem(k)]));
        }
        if (action === "set") { localStorage.setItem(key, value ?? ""); return "ok"; }
        if (action === "remove") { localStorage.removeItem(key); return "ok"; }
        localStorage.clear();
        return "ok";
      }"#;
const CHECK_VISIBLE_STABLE: &str =
    r#"function(node) { return this.checkElementStates(node, ["visible", "stable"], true); }"#;
const ARIA_SNAPSHOT: &str = r#"(injected, elements, depth) => injected.ariaSnapshot(elements[0], depth ? { mode: "default", depth } : { mode: "default" })"#;
/// The same in `ai` mode: `[ref=eN]` on the elements a client can act on.
const ARIA_SNAPSHOT_AI: &str = r#"(injected, elements, depth) => injected.ariaSnapshot(elements[0], depth ? { mode: "ai", depth } : { mode: "ai" })"#;

#[derive(Clone)]
struct Ctx {
    profile: String,
    browser: Arc<Browser>,
    page: String,
}

impl Ctx {
    /// Where the page's AI snapshot is remembered.
    fn key(&self) -> (String, String) {
        (self.profile.clone(), self.page.clone())
    }

    fn main(&self) -> Result<String, String> {
        Ok(self.browser.main_frame(&self.page)?.0)
    }

    async fn evaluate(
        &self,
        frame: &str,
        expression: &str,
        is_function: bool,
    ) -> Result<Option<Value>, String> {
        Target {
            browser: &self.browser,
            page: &self.page,
            frame,
        }
        .evaluate(expression, is_function)
        .await
    }

    async fn page_evaluate(&self, expression: &str, is_function: bool) -> Result<Value, String> {
        let frame = self.main().map_err(|e| format!("page.evaluate: {e}"))?;
        let r = self
            .evaluate(&frame, expression, is_function)
            .await
            .map_err(|e| format!("page.evaluate: {e}"))?;
        eval_text(r.as_ref())
    }

    async fn title(&self) -> Result<String, String> {
        let frame = self.main()?;
        let r = self.evaluate(&frame, TITLE, true).await?;
        Ok(js::string(r.as_ref()))
    }

    async fn content(&self) -> Result<Value, String> {
        let frame = self.main().map_err(|e| format!("page.content: {e}"))?;
        let r = self
            .evaluate(&frame, CONTENT, true)
            .await
            .map_err(|e| format!("page.content: {e}"))?;
        Ok(r.unwrap_or_default())
    }

    async fn locate(
        &self,
        api: &str,
        selector: &str,
        search: Search,
        action: &str,
        arg: Value,
    ) -> Result<Option<Value>, String> {
        let frame = self.main().map_err(|e| format!("{api}: {e}"))?;
        Target {
            browser: &self.browser,
            page: &self.page,
            frame: &frame,
        }
        .locate(selector, search, action, arg)
        .await
        .map_err(|e| format!("{api}: {e}"))
    }

    fn pad(&self) -> Pad<'_> {
        Pad {
            browser: &self.browser,
            page: &self.page,
        }
    }

    fn target<'a>(&'a self, frame: &'a str) -> Target<'a> {
        Target {
            browser: &self.browser,
            page: &self.page,
            frame,
        }
    }

    async fn count(&self, selector: &str) -> Result<usize, String> {
        let r = self
            .locate(
                "locator.count",
                selector,
                Search::Custom,
                "(injected, elements) => elements.length",
                Value::Null,
            )
            .await?;
        Ok(r.and_then(|v| v.as_u64()).unwrap_or(0) as usize)
    }
}

/// `text(...)` of an evaluation result, or the error `JSON.stringify` would throw.
fn eval_text(r: Option<&Value>) -> Result<Value, String> {
    cdp::eval::text_of(r).map(Value::String)
}

/// `pageFor(profileId, { headless })`.
async fn page_for(api: &Api, profile: &str, headless: bool) -> Result<Ctx, String> {
    let browser = cdp::browser_for(api, profile, true, headless).await?;
    let page = browser.page().await?;
    Ok(Ctx {
        profile: profile.to_owned(),
        browser,
        page,
    })
}

const INTERSTITIAL_TITLE: &[&str] = &[
    "just a moment",
    "attention required",
    "chờ một chút",
    "chờ một chut",
    "cho một chút",
    "cho một chut",
    "thực hiện xác minh bảo mật",
];
const INTERSTITIAL_BODY: &[&str] = &[
    "verify you are human",
    "verifying you are human",
    "xác minh bạn là con người",
    "thực hiện xác minh bảo mật",
];

/// `classifyCloudflareChallenge` from mcp/challenge.js.
pub fn classify(headers: Option<&Value>, title: &str, body: &str, turnstile: bool) -> Value {
    let mitigated = headers
        .and_then(Value::as_object)
        .and_then(|h| {
            h.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("cf-mitigated"))
        })
        .map(|(_, v)| v)
        .filter(|v| truthy(Some(v)))
        .map(|v| js::string(Some(v)).to_lowercase());
    if mitigated.as_deref() == Some("challenge") {
        return json!({ "detected": true, "provider": "cloudflare", "kind": "interstitial", "confidence": "high", "signal": "cf-mitigated" });
    }
    let has = |text: &str, any: &[&str]| {
        let text = text.to_lowercase();
        any.iter().any(|p| text.contains(p))
    };
    let interstitial = has(title, INTERSTITIAL_TITLE) || has(body, INTERSTITIAL_BODY);
    if interstitial && has(body, &["cloudflare"]) {
        return json!({ "detected": true, "provider": "cloudflare", "kind": "interstitial", "confidence": "medium", "signal": "page_content" });
    }
    if turnstile {
        return json!({ "detected": true, "provider": "cloudflare", "kind": "turnstile", "confidence": "medium", "signal": "visible_widget" });
    }
    json!({ "detected": false, "provider": null, "kind": null, "confidence": null, "signal": null })
}

async fn challenge_status(c: &Ctx, headers: Option<&Value>) -> Value {
    // One world and injected script for the three reads, which run together as index.js's
    // `Promise.all`.
    if let Ok(frame) = c.main() {
        let _ = c.target(&frame).injected().await;
    }
    let (title, body, turnstile) = tokio::join!(
        c.title(),
        c.locate(
            "locator.innerText",
            "body",
            Search::Wait(2000),
            INNER_TEXT,
            Value::Null,
        ),
        c.locate(
            "locator.isVisible",
            "iframe[src*=\"challenges.cloudflare.com\"], .cf-turnstile >> nth=0",
            Search::Custom,
            "(injected, elements) => !!elements[0] && injected.elementState(elements[0], 'visible', true).matches",
            Value::Null,
        )
    );
    let title = title.unwrap_or_default();
    let body = body
        .ok()
        .flatten()
        .map(|v| js::string(Some(&v)))
        .unwrap_or_default();
    let turnstile = turnstile.ok().flatten().is_some_and(|v| v == json!(true));
    let mut status = classify(headers, &title, &body, turnstile);
    let o = status.as_object_mut().expect("classify returns an object");
    let url = if c.browser.is_closed(&c.page) {
        String::new()
    } else {
        c.browser.page_url(&c.page)
    };
    o.insert("url".into(), json!(url));
    o.insert("title".into(), json!(title));
    o.insert("manual_action_required".into(), json!(false));
    status
}

/// `updateChallengeStatus(profileId, page, response, operation)`.
async fn update_challenge_status(
    api: &Api,
    c: &Ctx,
    headers: Option<&Value>,
    operation: &str,
) -> Value {
    let mut status = challenge_status(c, headers).await;
    let detected = status["detected"] == json!(true);
    let saved = if detected {
        checkpoint::save(&c.profile, &status, operation)
            .map(|(cp, created)| (cp, created && checkpoint::notify()))
    } else {
        checkpoint::clear(&c.profile).map(|()| (Value::Null, false))
    };
    let (cp, notified) = saved.unwrap_or((Value::Null, false));
    let body = json!({ "required": detected, "kind": status["kind"] });
    let reported = api
        .post(
            &format!("/profiles/{}/verification-status", encode(&c.profile)),
            body,
        )
        .await
        .is_ok();
    let o = status.as_object_mut().expect("status is an object");
    o.insert("manual_action_required".into(), json!(detected));
    o.insert("checkpoint".into(), cp);
    o.insert("windows_notification_dispatched".into(), json!(notified));
    o.insert("launcher_status_reported".into(), json!(reported));
    status
}

/// `existingPageFor(profileId, { autostart: false })`: the page to inspect, never a new one.
async fn existing_page_for(api: &Api, profile: &str) -> Result<Option<Ctx>, String> {
    let browser = cdp::browser_for(api, profile, false, false).await?;
    Ok(browser.existing_page().map(|page| Ctx {
        profile: profile.to_owned(),
        browser,
        page,
    }))
}

/// What `waitForChallengeClear` returns.
struct Cleared {
    challenge: Value,
    waited: bool,
    timed_out: bool,
    elapsed_ms: f64,
}

/// `waitForChallengeClear` from mcp/challenge.js: `check` again every `interval_ms` while a
/// challenge is detected, the page is open and time is left.
async fn wait_for_challenge_clear<C, S>(
    initial: Value,
    timeout_ms: f64,
    interval_ms: f64,
    now: impl Fn() -> f64,
    sleep: impl Fn(f64) -> S,
    mut check: impl FnMut() -> C,
    is_closed: impl Fn() -> bool,
) -> Cleared
where
    C: Future<Output = Value>,
    S: Future<Output = ()>,
{
    let started = now();
    let deadline = started + timeout_ms;
    let detected = |c: &Value| truthy(opt(Some(c), "detected"));
    let mut challenge = initial;
    let waited = detected(&challenge);
    while detected(&challenge) && !is_closed() && now() < deadline {
        sleep(interval_ms.min((deadline - now()).max(1.0))).await;
        challenge = check().await;
    }
    Cleared {
        timed_out: detected(&challenge) && now() >= deadline,
        elapsed_ms: now() - started,
        challenge,
        waited,
    }
}

/// What `waitForVerification` returns.
struct Verification {
    cleared: Cleared,
    page_closed: bool,
    resumed: bool,
}

/// `waitForVerification(profileId, page, initialChallenge, timeoutMs, operation)`.
async fn wait_for_verification(
    api: &Api,
    c: &Ctx,
    initial: Value,
    timeout_ms: f64,
    operation: &str,
) -> Verification {
    if let Ok((_, session)) = c.browser.main_frame(&c.page) {
        let _ = c
            .browser
            .conn
            .send(Some(&session), "Page.bringToFront", json!({}))
            .await;
    }
    let base = Instant::now();
    let closed = || !c.browser.connected() || c.browser.is_closed(&c.page);
    let mut cleared = wait_for_challenge_clear(
        initial,
        timeout_ms,
        1000.0,
        || base.elapsed().as_millis() as f64,
        |ms| tokio::time::sleep(Duration::from_secs_f64(ms / 1000.0)),
        || challenge_status(c, None),
        closed,
    )
    .await;
    if closed() {
        cleared.timed_out = false;
        return Verification {
            cleared,
            page_closed: true,
            resumed: false,
        };
    }
    cleared.challenge = update_challenge_status(api, c, None, operation).await;
    let detected = cleared.challenge["detected"] == json!(true);
    cleared.timed_out = detected && cleared.timed_out;
    let resumed = cleared.waited && !detected;
    Verification {
        cleared,
        page_closed: false,
        resumed,
    }
}

/// `timeout_ms ?? 30000` as Playwright takes it: 0 waits forever.
fn wait_timeout(a: &Map<String, Value>) -> Option<f64> {
    let t = a
        .get("timeout_ms")
        .and_then(Value::as_f64)
        .unwrap_or(30000.0);
    (t != 0.0).then_some(t)
}

/// The profile tools that look at a running profile without `pageFor`.
async fn run_profile_tool(api: &Api, tool: &str, a: Map<String, Value>) -> Result<Value, String> {
    match tool {
        "safe_open_url" => safe_open_url(api, a).await,
        "challenge_status" | "wait_for_human_verification" => human_check(api, tool, &a).await,
        "devtools_context" => devtools_context(api, &a).await,
        _ => {
            // stop_profile
            let id = js::string(a.get("id"));
            cdp::close(&id).await;
            motion::forget(&id);
            snapshot::forget(&id);
            api.call(
                reqwest::Method::POST,
                &format!("/profiles/{}/stop", encode(&id)),
                None,
            )
            .await
        }
    }
}

/// `challenge_status` and `wait_for_human_verification`: read-only, never start the profile.
async fn human_check(api: &Api, tool: &str, a: &Map<String, Value>) -> Result<Value, String> {
    let wait = tool == "wait_for_human_verification";
    let profile = api.resolve_profile(a).await?;
    let id = prop(&profile, "id")?.cloned();
    let summary = profile_summary(&profile, None)?;
    let running = api.get("/running").await?;
    let entry = find_running(&running, id.as_ref(), "running")?;
    let cdp_ready = truthy(opt(opt(entry, "cdp"), "http_url"));
    let not_ready = |reason: &str, running: bool, cdp_ready: bool| {
        if wait {
            let next = if cdp_ready {
                "Open the target page in the visible browser, then call this tool again."
            } else {
                "Start a visible CDP-enabled profile with ensure_profile_started, then open the target page again."
            };
            json!({ "profile": summary, "running": running, "cdp_ready": cdp_ready, "challenge_cleared": false, "waited": false, "reason": reason, "next_step": next })
        } else {
            json!({ "profile": summary, "running": running, "cdp_ready": cdp_ready, "checked": false, "reason": reason, "challenge": null })
        }
    };
    if entry.is_none() {
        return Ok(not_ready("profile_not_running", false, false));
    }
    if !cdp_ready {
        return Ok(not_ready("cdp_unavailable", true, false));
    }
    let Some(c) = existing_page_for(api, &js::string(id.as_ref())).await? else {
        return Ok(not_ready("no_page", true, true));
    };
    if !wait {
        let challenge = update_challenge_status(api, &c, None, tool).await;
        return Ok(
            json!({ "profile": summary, "running": true, "cdp_ready": true, "checked": true, "challenge": challenge }),
        );
    }
    let initial = update_challenge_status(api, &c, None, tool).await;
    let timeout = a
        .get("timeout_ms")
        .and_then(Value::as_f64)
        .unwrap_or(120000.0);
    let w = wait_for_verification(api, &c, initial, timeout, tool).await;
    let r = &w.cleared;
    if w.page_closed {
        return Ok(
            json!({ "profile": summary, "running": true, "cdp_ready": true, "challenge_cleared": false, "waited": r.waited, "timed_out": false, "elapsed_ms": r.elapsed_ms, "reason": "page_closed", "challenge": r.challenge }),
        );
    }
    let detected = r.challenge["detected"] == json!(true);
    let mut out = json!({ "profile": summary, "running": true, "cdp_ready": true, "challenge_cleared": !detected, "waited": r.waited, "timed_out": r.timed_out, "elapsed_ms": r.elapsed_ms, "challenge": r.challenge });
    if detected {
        out["next_step"] = json!(
            "Complete verification manually in the visible browser, then call this tool again."
        );
    }
    Ok(out)
}

/// `safe_open_url`: the URL check comes before any profile is resolved or started.
async fn safe_open_url(api: &Api, a: Map<String, Value>) -> Result<Value, String> {
    let url = reqwest::Url::parse(&js::string(a.get("url"))).map_err(|_| "Invalid URL")?;
    if !matches!(url.scheme(), "http" | "https") {
        return Err("safe_open_url only supports http(s) URLs".to_owned());
    }
    let profile = api.resolve_profile(&a).await?;
    let id = prop(&profile, "id")?.cloned();
    let headless = truthy(a.get("headless"));
    let timeout = a
        .get("verification_timeout_ms")
        .and_then(Value::as_f64)
        .unwrap_or(if headless { 0.0 } else { 120000.0 });
    let (api2, name, url) = (api.clone(), js::string(id.as_ref()), url.to_string());
    let open = async move { safe_open(&api2, &name, &url, headless, timeout).await };
    let (r, lifecycle) = api.run_lifecycle(&a, id, open).await?;
    Ok(json!({
        "profile": profile_summary(&profile, None)?,
        "url": r["url"],
        "title": r["title"],
        "challenge": r["challenge"],
        "verification": r["verification"],
        "self_healed": null,
        "lifecycle": lifecycle,
    }))
}

/// The `open` step of `safe_open_url`: `navigateActivePage`, the challenge check and the wait
/// for a person to clear it.
async fn safe_open(
    api: &Api,
    profile: &str,
    url: &str,
    headless: bool,
    timeout: f64,
) -> Result<Value, String> {
    let browser = cdp::browser_for(api, profile, false, headless).await?;
    let page = browser.page().await?;
    let c = Ctx {
        profile: profile.to_owned(),
        browser,
        page,
    };
    let headers = cdp::goto(&c.browser, &c.page, url, 60000)
        .await
        .map_err(|e| format!("page.goto: {e}"))?;
    let (_, session) = c
        .browser
        .main_frame(&c.page)
        .map_err(|e| format!("page.bringToFront: {e}"))?;
    c.browser
        .conn
        .send(Some(&session), "Page.bringToFront", json!({}))
        .await
        .map_err(|e| format!("page.bringToFront: {e}"))?;
    c.browser.with(|s| s.active = Some(c.page.clone()));
    let mut challenge = update_challenge_status(api, &c, headers.as_ref(), "safe_open_url").await;
    let mut verification = Value::Null;
    if challenge["detected"] == json!(true) && timeout > 0.0 {
        let w = wait_for_verification(api, &c, challenge, timeout, "safe_open_url").await;
        if w.page_closed {
            return Err("verification page closed while waiting".to_owned());
        }
        let r = w.cleared;
        challenge = r.challenge;
        verification = json!({ "paused": r.waited, "resumed": w.resumed, "timed_out": r.timed_out, "elapsed_ms": r.elapsed_ms });
    }
    let url = c.browser.page_url(&c.page);
    let title = c.title().await.map_err(|e| format!("page.title: {e}"))?;
    Ok(json!({ "url": url, "title": title, "challenge": challenge, "verification": verification }))
}

/// `targetSummary(cdp, target)`.
fn target_summary(base: Option<&reqwest::Url>, t: &Value) -> Value {
    let or = |k: &str, default: Value| {
        t.get(k)
            .filter(|v| truthy(Some(v)))
            .cloned()
            .unwrap_or(default)
    };
    let frontend = t
        .get("devtoolsFrontendUrl")
        .filter(|v| truthy(Some(v)))
        .map(|rel| {
            base.and_then(|b| b.join(&js::string(Some(rel))).ok())
                .map_or(Value::Null, |u| json!(u.to_string()))
        });
    js::object([
        ("id", t.get("id").cloned()),
        ("type", t.get("type").cloned()),
        ("title", Some(or("title", json!("")))),
        ("url", Some(or("url", json!("")))),
        ("attached", Some(json!(truthy(t.get("attached"))))),
        (
            "web_socket_debugger_url",
            Some(or("webSocketDebuggerUrl", Value::Null)),
        ),
        (
            "devtools_frontend_url",
            Some(frontend.unwrap_or(Value::Null)),
        ),
    ])
}

/// `devtools_context`: the CDP endpoint (starting the profile when needed) and its page targets,
/// without connecting to the browser.
async fn devtools_context(api: &Api, a: &Map<String, Value>) -> Result<Value, String> {
    let profile = api.resolve_profile(a).await?;
    let id = js::string(prop(&profile, "id")?);
    let cdp = api
        .cdp_endpoint(&id, true, truthy(a.get("headless")))
        .await?;
    let base = reqwest::Url::parse(&js::string(cdp.get("http_url"))).ok();
    let list = base
        .as_ref()
        .and_then(|b| b.join("/json/list").ok())
        .ok_or("Invalid URL")?;
    let res = api
        .http
        .get(list)
        .send()
        .await
        .map_err(|_| "fetch failed")?;
    let status = res.status();
    let raw = res.bytes().await.map_err(|_| "terminated")?;
    if !status.is_success() {
        return Err(format!("CDP /json/list → HTTP {}", status.as_u16()));
    }
    let raw: Value = serde_json::from_slice(&raw).unwrap_or(Value::Null);
    let targets: Vec<Value> = raw
        .as_array()
        .into_iter()
        .flatten()
        .filter(|t| t.get("type") == Some(&json!("page")))
        .map(|t| target_summary(base.as_ref(), t))
        .collect();
    let mut current = targets
        .iter()
        .find(|t| {
            let url = js::string(t.get("url"));
            !url.is_empty() && !url.starts_with("devtools://")
        })
        .cloned()
        .unwrap_or(Value::Null);
    let active = cdp::existing(&id).and_then(|browser| {
        let page = browser.with(|s| s.active.clone())?;
        (!browser.is_closed(&page)).then(|| Ctx {
            profile: id.clone(),
            browser,
            page,
        })
    });
    if let Some(c) = active {
        let url = c.browser.page_url(&c.page);
        let target = targets.iter().find(|t| js::string(t.get("url")) == url);
        let mut entry = target.cloned().unwrap_or_else(|| json!({}));
        let fallback = target.map_or(json!(""), |t| {
            t.get("title")
                .filter(|v| truthy(Some(v)))
                .cloned()
                .unwrap_or(json!(""))
        });
        entry["url"] = json!(url);
        entry["title"] = c.title().await.map_or(fallback, |t| json!(t));
        current = entry;
    }
    Ok(json!({
        "profile": js::object([
            ("id", profile.get("id").cloned()),
            ("name", profile.get("name").cloned()),
            ("running", Some(json!(true))),
        ]),
        "cdp": cdp,
        "targets": targets,
        "current": current,
    }))
}

/// Runs a validated call of a ported browser tool.
pub async fn run(api: &Api, tool: &str, mut a: Map<String, Value>) -> Result<Value, String> {
    if matches!(
        tool,
        "safe_open_url"
            | "challenge_status"
            | "wait_for_human_verification"
            | "devtools_context"
            | "stop_profile"
    ) {
        return run_profile_tool(api, tool, a).await;
    }
    let profile = js::string(a.get("profile_id"));
    if matches!(
        tool,
        "browser_list_tabs"
            | "browser_open_tab"
            | "browser_switch_tab"
            | "browser_close_tab"
            | "browser_get_cookies"
            | "browser_set_cookies"
            | "browser_clear_cookies"
    ) {
        let b = cdp::browser_for(api, &profile, true, false).await?;
        return context_tool(&b, &profile, tool, &a).await;
    }
    if tool == "human_release_pointer" {
        // No pageFor: only a pointer this process made is dropped.
        motion::release(&profile).await;
        return Ok(json!("pointer released"));
    }
    let headless = tool == "browser_navigate" && truthy(a.get("headless"));
    let c = page_for(api, &profile, headless).await?;
    resolve_refs(&c, tool, &mut a).await?;
    let after = a
        .get("snapshot_after")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let s = |k: &str| js::string(a.get(k));
    let first = |selector: &str| format!("{selector} >> nth=0");
    let result = match tool {
        "browser_navigate" => {
            let headers = cdp::goto(&c.browser, &c.page, &s("url"), 60000)
                .await
                .map_err(|e| format!("page.goto: {e}"))?;
            let url = c.browser.page_url(&c.page);
            let title = c.title().await.map_err(|e| format!("page.title: {e}"))?;
            let challenge =
                update_challenge_status(api, &c, headers.as_ref(), "browser_navigate").await;
            Ok(json!({ "url": url, "title": title, "challenge": challenge }))
        }
        "browser_current_url" => {
            let url = c.browser.page_url(&c.page);
            let title = c.title().await.map_err(|e| format!("page.title: {e}"))?;
            Ok(json!({ "url": url, "title": title }))
        }
        "browser_back" | "browser_forward" => {
            cdp::history(
                &c.browser,
                &c.page,
                if tool == "browser_back" { -1 } else { 1 },
            )
            .await;
            Ok(json!({ "url": c.browser.page_url(&c.page) }))
        }
        "browser_reload" => {
            cdp::reload(&c.browser, &c.page)
                .await
                .map_err(|e| format!("page.reload: {e}"))?;
            Ok(json!({ "url": c.browser.page_url(&c.page) }))
        }
        "browser_content" => c.content().await,
        "browser_text" => c.page_evaluate(BODY_TEXT, true).await,
        "browser_links" => c.page_evaluate(LINKS, true).await,
        "browser_evaluate" => c.page_evaluate(&s("expression"), false).await,
        "browser_scroll_to_bottom" => {
            c.page_evaluate(SCROLL_BOTTOM, true).await?;
            Ok(json!("scrolled to bottom"))
        }
        "browser_get_html" => {
            let selector = a.get("selector").filter(|v| truthy(Some(v)));
            let Some(selector) = selector else {
                return c.content().await;
            };
            let selector = first(&js::string(Some(selector)));
            let r = c
                .locate(
                    "locator.evaluate",
                    &selector,
                    Search::Wait(DEFAULT_TIMEOUT),
                    "(injected, elements) => elements[0].outerHTML",
                    Value::Null,
                )
                .await?;
            eval_text(r.as_ref())
        }
        "browser_get_text" => {
            let r = c
                .locate(
                    "locator.innerText",
                    &first(&s("selector")),
                    Search::Wait(TIMEOUT),
                    INNER_TEXT,
                    Value::Null,
                )
                .await?;
            Ok(r.unwrap_or_default())
        }
        "browser_get_texts" => {
            let r = c
                .locate(
                    "locator.allInnerTexts",
                    &s("selector"),
                    Search::Plain,
                    "(injected, elements) => elements.map((e) => e.innerText)",
                    Value::Null,
                )
                .await?;
            Ok(r.unwrap_or_else(|| json!([])))
        }
        "browser_get_attribute" => {
            let r = c
                .locate(
                    "locator.getAttribute",
                    &first(&s("selector")),
                    Search::Wait(TIMEOUT),
                    "(injected, elements, name) => elements[0].getAttribute(name)",
                    json!(s("name")),
                )
                .await?;
            Ok(r.filter(|v| !v.is_null()).unwrap_or_else(|| json!("null")))
        }
        "browser_input_value" => {
            let r = c
                .locate(
                    "locator.inputValue",
                    &first(&s("selector")),
                    Search::Wait(TIMEOUT),
                    INPUT_VALUE,
                    Value::Null,
                )
                .await?;
            Ok(r.unwrap_or_default())
        }
        "browser_exists" => Ok(json!({ "exists": c.count(&s("selector")).await? > 0 })),
        "browser_count" => Ok(json!({ "count": c.count(&s("selector")).await? })),
        "browser_element_state" => {
            // index.js: count, then isVisible/isEnabled/isChecked on first(), each error false.
            let selector = s("selector");
            let count = c.count(&selector).await?;
            if count == 0 {
                return Ok(
                    json!({ "count": 0, "visible": false, "enabled": false, "checked": false }),
                );
            }
            let first = first(&selector);
            let visible = c
                .locate(
                    "locator.isVisible",
                    &first,
                    Search::Custom,
                    IS_VISIBLE,
                    Value::Null,
                )
                .await;
            let state = |name: &'static str| {
                let (c, first) = (&c, first.clone());
                async move {
                    c.locate(
                        "locator.state",
                        &first,
                        Search::Wait(DEFAULT_TIMEOUT),
                        ELEMENT_STATE,
                        json!(name),
                    )
                    .await
                    .ok()
                    .flatten()
                    .is_some_and(|v| v == json!(true))
                }
            };
            let enabled = state("enabled").await;
            let checked = state("checked").await;
            let visible = visible.ok().flatten().is_some_and(|v| v == json!(true));
            Ok(
                json!({ "count": count, "visible": visible, "enabled": enabled, "checked": checked }),
            )
        }
        "browser_bounding_box" => bounding_box(&c, &first(&s("selector")), DEFAULT_TIMEOUT)
            .await
            .map_err(|e| format!("locator.boundingBox: {e}")),
        "browser_frames" => Ok(c.browser.with(|st| {
            let p = st.pages.iter().find(|p| p.target_id == c.page);
            let frames = p.map(|p| p.frame_order()).unwrap_or_default();
            let list: Vec<Value> = frames
                .iter()
                .enumerate()
                .map(|(i, f)| json!({ "index": i, "name": f.name, "url": f.url }))
                .collect();
            Value::Array(list)
        })),
        "browser_frame_evaluate" => {
            let wanted = s("frame");
            let frame = c.browser.with(|st| {
                let p = st.pages.iter().find(|p| p.target_id == c.page)?;
                p.frame_order()
                    .into_iter()
                    .find(|f| f.url.contains(&wanted) || f.name == wanted)
                    .map(|f| f.id.clone())
            });
            let Some(frame) = frame else {
                return Err(format!("no frame matching \"{wanted}\""));
            };
            let r = c
                .evaluate(&frame, &s("expression"), false)
                .await
                .map_err(|e| format!("frame.evaluate: {e}"))?;
            eval_text(r.as_ref())
        }
        "browser_wait" => {
            let ms = a.get("ms").and_then(Value::as_f64).unwrap_or(0.0);
            tokio::time::sleep(cdp::node_delay(ms)).await;
            Ok(json!(format!("waited {}ms", s("ms"))))
        }
        "browser_wait_for_selector" => {
            let state = a.get("state").and_then(Value::as_str).unwrap_or("visible");
            let frame = c.main().map_err(|e| format!("page.waitForSelector: {e}"))?;
            c.target(&frame)
                .wait_for_state(&s("selector"), state, wait_timeout(&a))
                .await
                .map_err(|e| format!("page.waitForSelector: {e}"))?;
            Ok(json!(format!("ready: {}", s("selector"))))
        }
        "browser_wait_for_load" => {
            let state = a.get("state").and_then(Value::as_str).unwrap_or("load");
            cdp::wait_for_load_state(&c.browser, &c.page, state)
                .await
                .map_err(|e| format!("page.waitForLoadState: {e}"))?;
            Ok(json!(format!("load state: {state}")))
        }
        "browser_wait_for_url" => {
            let timeout = a
                .get("timeout_ms")
                .and_then(Value::as_f64)
                .unwrap_or(30000.0);
            cdp::wait_for_url(&c.browser, &c.page, &s("url"), timeout)
                .await
                .map_err(|e| format!("page.waitForURL: {e}"))?;
            Ok(json!({ "url": c.browser.page_url(&c.page) }))
        }
        "browser_wait_for_function" => {
            let timeout = wait_timeout(&a);
            let frame = c.main().map_err(|e| format!("page.waitForFunction: {e}"))?;
            let met = c
                .target(&frame)
                .wait_for_function(
                    &s("expression"),
                    timeout.map(|t| Instant::now() + cdp::node_delay(t)),
                )
                .await
                .map_err(|e| format!("page.waitForFunction: {e}"))?;
            if !met {
                let t = js::string(timeout.map(|t| json!(t)).as_ref());
                return Err(format!("page.waitForFunction: Timeout {t}ms exceeded."));
            }
            Ok(json!("condition met"))
        }
        "browser_aria_snapshot" => aria_snapshot(&c, &a).await,
        "browser_click" | "browser_double_click" | "browser_right_click" | "browser_hover" => {
            let sel = s("selector");
            let (api, selector, what, wait_after, done) = match tool {
                "browser_click" => (
                    "page.click",
                    sel.clone(),
                    Pointer::Click("left", 1),
                    true,
                    "clicked",
                ),
                "browser_double_click" => (
                    "locator.dblclick",
                    first(&sel),
                    Pointer::Click("left", 2),
                    false,
                    "double-clicked",
                ),
                "browser_right_click" => (
                    "locator.click",
                    first(&sel),
                    Pointer::Click("right", 1),
                    true,
                    "right-clicked",
                ),
                _ => (
                    "locator.hover",
                    first(&sel),
                    Pointer::Hover,
                    false,
                    "hovered",
                ),
            };
            act(&c, api, async |t, p| {
                t.act(p, &selector, async |el| {
                    t.pointer(p, &el, what, wait_after).await
                })
                .await
            })
            .await?;
            Ok(json!(format!("{done} {sel}")))
        }
        "browser_fill" => {
            let (sel, text) = (s("selector"), s("text"));
            act(&c, "page.fill", async |t, p| {
                t.act(p, &sel, async |el| t.fill(p, &el, &text).await).await
            })
            .await?;
            Ok(json!(format!("filled {sel}")))
        }
        "browser_type" => {
            let (sel, text) = (s("selector"), s("text"));
            let delay = a.get("delay_ms").and_then(Value::as_f64).unwrap_or(20.0);
            act(&c, "locator.pressSequentially", async |t, p| {
                t.act(p, &first(&sel), async |el| {
                    t.type_into(p, &el, &text, Some(delay)).await
                })
                .await
            })
            .await?;
            Ok(json!(format!("typed into {sel}")))
        }
        "browser_press" => {
            let key = s("key");
            c.pad()
                .press(&key, None)
                .await
                .map_err(|e| format!("keyboard.press: {e}"))?;
            Ok(json!(format!("pressed {key}")))
        }
        "browser_press_on" => {
            let (sel, key) = (s("selector"), s("key"));
            act(&c, "locator.press", async |t, p| {
                t.act(p, &first(&sel), async |el| t.press_on(p, &el, &key).await)
                    .await
            })
            .await?;
            Ok(json!(format!("pressed {key} on {sel}")))
        }
        "browser_insert_text" => {
            c.pad()
                .insert_text(&s("text"))
                .await
                .map_err(|e| format!("keyboard.insertText: {e}"))?;
            Ok(json!("inserted"))
        }
        "browser_focus" => {
            let sel = s("selector");
            act(&c, "locator.focus", async |t, p| {
                t.act(p, &first(&sel), async |el| t.focus(&el, false).await)
                    .await
            })
            .await?;
            Ok(json!(format!("focused {sel}")))
        }
        "browser_select_option" => {
            let key = if s("by") == "label" { "label" } else { "value" };
            let options = json!([{ key: s("value") }]);
            let picked = act(&c, "locator.selectOption", async |t, p| {
                t.act(p, &first(&s("selector")), async |el| {
                    t.select(p, &el, &options).await
                })
                .await
            })
            .await?;
            Ok(json!({ "selected": picked }))
        }
        "browser_set_checkbox" => {
            let sel = s("selector");
            let checked = truthy(a.get("checked"));
            act(&c, "locator.setChecked", async |t, p| {
                t.act(p, &first(&sel), async |el| {
                    t.set_checked(p, &el, checked).await
                })
                .await
            })
            .await?;
            let done = if checked { "checked" } else { "unchecked" };
            Ok(json!(format!("{done} {sel}")))
        }
        "browser_scroll" => {
            if let Some(sel) = a.get("selector").filter(|v| truthy(Some(v))) {
                let sel = js::string(Some(sel));
                scroll_into_view(&c, &first(&sel)).await?;
                return Ok(json!(format!("scrolled to {sel}")));
            }
            let num = |k: &str, d: f64| a.get(k).and_then(Value::as_f64).unwrap_or(d);
            let (dx, dy) = (num("dx", 0.0), num("dy", 600.0));
            c.pad()
                .wheel(dx, dy)
                .await
                .map_err(|e| format!("mouse.wheel: {e}"))?;
            let show = |v: f64| js::string(Some(&json!(v)));
            Ok(json!(format!("scrolled by ({}, {})", show(dx), show(dy))))
        }
        "browser_mouse_click" => {
            let (x, y) = (a.get("x"), a.get("y"));
            let num = |v: Option<&Value>| v.and_then(Value::as_f64).unwrap_or(0.0);
            c.pad()
                .click(num(x), num(y), "left", 1)
                .await
                .map_err(|e| format!("mouse.click: {e}"))?;
            Ok(json!(format!(
                "clicked at ({}, {})",
                js::string(x),
                js::string(y)
            )))
        }
        "browser_drag" => {
            let (from, to) = (s("from"), s("to"));
            act(&c, "locator.dragTo", async |t, p| {
                t.act(p, &first(&from), async |el| {
                    t.pointer(p, &el, Pointer::MoveAndDown, false).await
                })
                .await?;
                t.act(p, &first(&to), async |el| {
                    t.pointer(p, &el, Pointer::MoveAndUp, false).await
                })
                .await
            })
            .await?;
            Ok(json!(format!("dragged {from} → {to}")))
        }
        "browser_set_files" => {
            let sel = s("selector");
            let paths: Vec<String> = a
                .get("paths")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|v| js::string(Some(v)))
                .collect();
            let (files, dir) = input_files(&paths)?;
            act(&c, "locator.setInputFiles", async |t, p| {
                t.act(p, &first(&sel), async |el| {
                    t.set_files(p, &el, &files, dir.as_deref()).await
                })
                .await
            })
            .await?;
            Ok(json!(format!("set {} file(s) on {sel}", paths.len())))
        }
        "browser_local_storage" => {
            let mut arg = Map::new();
            for k in ["action", "key", "value"] {
                if let Some(v) = a.get(k) {
                    arg.insert(k.to_owned(), v.clone());
                }
            }
            let call = format!("({LOCAL_STORAGE})({})", Value::Object(arg));
            c.page_evaluate(&call, false).await
        }
        "browser_set_extra_headers" => {
            let headers = js::js_order(a.get("headers").cloned().unwrap_or_default());
            let headers = headers.as_object().cloned().unwrap_or_default();
            set_extra_headers(&c, &headers)
                .await
                .map_err(|e| format!("page.setExtraHTTPHeaders: {e}"))?;
            Ok(json!({ "headers": headers.keys().collect::<Vec<_>>() }))
        }
        "browser_dialog" => {
            let action = s("action");
            if let Some(id) = DIALOGS.lock().unwrap().remove(&profile) {
                net::with_net(&c.browser, &c.page, |n| n.dialogs.retain(|d| d.0 != id));
            }
            if action != "off" {
                let id = net::next_id();
                let text = a.get("prompt_text").map(|v| js::string(Some(v)));
                net::with_net(&c.browser, &c.page, |n| {
                    n.dialogs.push((id, action == "accept", text))
                });
                DIALOGS.lock().unwrap().insert(profile, id);
            }
            Ok(json!(format!("dialog handling: {action}")))
        }
        "browser_block_resources" => {
            let types: Vec<String> = a
                .get("types")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|t| js::string(Some(t)))
                .collect();
            let _ = unroute(&c, "**/*").await;
            let joined = types.join(", ");
            if !types.is_empty() {
                route(&c, "**/*", Handler::Block(types)).await?;
            }
            Ok(json!(format!(
                "blocking: {}",
                if joined.is_empty() { "none" } else { &joined }
            )))
        }
        "browser_wait_for_response" => {
            let timeout = a
                .get("timeout_ms")
                .and_then(Value::as_f64)
                .unwrap_or(30000.0);
            let (b, page, glob) = (c.browser.clone(), c.page.clone(), s("url_pattern"));
            detached(async move { net::wait_for_response(&b, &page, &glob, timeout).await })
                .await
                .map_err(|e| format!("page.waitForResponse: {e}"))
        }
        "browser_capture_start" => {
            let prev = CAPTURES.lock().unwrap().get(&profile).map(|(id, _)| *id);
            if let Some(id) = prev {
                net::with_net(&c.browser, &c.page, |n| {
                    n.captures.retain(|(i, _)| *i != id)
                });
            }
            let (id, log) = (net::next_id(), Log::default());
            net::with_net(&c.browser, &c.page, |n| n.captures.push((id, log.clone())));
            CAPTURES.lock().unwrap().insert(profile, (id, log));
            Ok(json!("capturing network"))
        }
        "browser_capture_stop" => {
            let Some((id, log)) = CAPTURES.lock().unwrap().remove(&profile) else {
                return Ok(json!([]));
            };
            net::with_net(&c.browser, &c.page, |n| {
                n.captures.retain(|(i, _)| *i != id)
            });
            let log = log.lock().unwrap();
            Ok(Value::Array(log.iter().map(|(_, e)| e.clone()).collect()))
        }
        "browser_mock" => {
            let pattern = s("url_pattern");
            let handler = Handler::Fulfill {
                status: a.get("status").cloned().unwrap_or(json!(200)),
                content_type: a
                    .get("content_type")
                    .map_or("application/json".to_owned(), |v| js::string(Some(v))),
                body: a
                    .get("body")
                    .map(|v| js::string(Some(v)))
                    .unwrap_or_default(),
            };
            route(&c, &pattern, handler).await?;
            remember_mock(&profile, &pattern);
            Ok(json!(format!("mocking {pattern}")))
        }
        "browser_intercept" => {
            let pattern = s("url_pattern");
            let handler = Handler::Intercept {
                headers: a.get("headers").and_then(Value::as_object).cloned(),
                post_data: a.get("post_data").map(|v| js::string(Some(v))),
                abort: truthy(a.get("abort")),
            };
            route(&c, &pattern, handler).await?;
            remember_mock(&profile, &pattern);
            Ok(json!(format!("intercepting {pattern}")))
        }
        "browser_unmock" => {
            match a.get("url_pattern").filter(|v| truthy(Some(v))) {
                Some(p) => {
                    let p = js::string(Some(p));
                    let _ = unroute(&c, &p).await;
                    if let Some(m) = MOCKS.lock().unwrap().get_mut(&profile) {
                        m.retain(|k| *k != p);
                    }
                }
                None => {
                    let keys = MOCKS.lock().unwrap().remove(&profile).unwrap_or_default();
                    for k in keys {
                        let _ = unroute(&c, &k).await;
                    }
                }
            }
            Ok(json!("unmocked"))
        }
        "browser_wait_for_download" => {
            let timeout = a
                .get("timeout_ms")
                .and_then(Value::as_f64)
                .unwrap_or(60000.0);
            let dir = s("dir");
            let click = a
                .get("selector")
                .filter(|v| !v.is_null())
                .map(|v| js::string(Some(v)));
            if click.as_deref().is_some_and(|s| s.trim().is_empty()) {
                return Err("selector is empty: leave it out to only wait".to_owned());
            }
            let c = c.clone();
            detached(async move {
                let limit = match timeout {
                    0.0 => TIMEOUT,
                    ms => TIMEOUT.min(ms as u64),
                };
                let c = &c;
                let start = click.map(|selector| async move {
                    act_within(c, "locator.click", limit, async |t, p| {
                        t.act(p, &first(&selector), async |el| {
                            t.pointer(p, &el, Pointer::Click("left", 1), false).await
                        })
                        .await
                    })
                    .await
                });
                net::wait_for_download(&c.browser, &c.page, &dir, timeout, start).await
            })
            .await
        }
        "browser_set_network_conditions" => {
            // Owner decision QO3: on the page's own session, so it lasts until reset.
            let offline = truthy(a.get("offline"));
            let given = |k: &str| a.get(k).cloned().unwrap_or(json!(0));
            let throughput = |k: &str| match a.get(k).and_then(Value::as_f64) {
                Some(kbps) if kbps != 0.0 => json!((kbps * 1024.0 / 8.0 + 0.5).floor()),
                _ => json!(-1),
            };
            let (_, session) = c.browser.main_frame(&c.page)?;
            c.browser
                .conn
                .send(
                    Some(&session),
                    "Network.emulateNetworkConditions",
                    json!({
                        "offline": offline,
                        "latency": given("latency_ms"),
                        "downloadThroughput": throughput("download_kbps"),
                        "uploadThroughput": throughput("upload_kbps"),
                    }),
                )
                .await
                .map_err(|e| format!("cDPSession.send: {e}"))?;
            Ok(json!({
                "offline": offline,
                "latency_ms": given("latency_ms"),
                "download_kbps": given("download_kbps"),
                "upload_kbps": given("upload_kbps"),
            }))
        }
        "browser_screenshot" => {
            let format = image_format(&a)?;
            let full = truthy(a.get("full_page"));
            let element = a
                .get("selector")
                .filter(|v| truthy(Some(v)))
                .map(|v| first(&js::string(Some(v))));
            let shot = match element {
                Some(_) if full => {
                    return Err(
                        "page.screenshot: full_page does not apply to an element (selector or ref)"
                            .to_owned(),
                    );
                }
                Some(selector) => {
                    let c = c.clone();
                    detached(async move { element_screenshot(&c, &selector, format).await })
                        .await
                        .map_err(|e| format!("locator.screenshot: {e}"))?
                }
                None => {
                    let (b, page) = (c.browser.clone(), c.page.clone());
                    detached(async move { media::screenshot(&b, &page, full, format).await })
                        .await
                        .map_err(|e| format!("page.screenshot: {e}"))?
                }
            };
            picture(shot, format, a.get("filename").and_then(Value::as_str))
        }
        "browser_element_screenshot" => {
            let selector = first(&s("selector"));
            let c = c.clone();
            detached(async move { element_screenshot(&c, &selector, media::Format::PNG).await })
                .await
                .map(Value::String)
                .map_err(|e| format!("locator.screenshot: {e}"))
        }
        "browser_set_viewport" => {
            let (w, h) = (a["width"].clone(), a["height"].clone());
            media::set_viewport(&c.browser, &c.page, &w, &h)
                .await
                .map_err(|e| format!("page.setViewportSize: {e}"))?;
            Ok(json!({ "width": w, "height": h }))
        }
        "browser_pdf" => {
            let pdf = media::pdf(&c.browser, &c.page)
                .await
                .map_err(|e| format!("page.pdf: {e}"))?;
            match a.get("filename").and_then(Value::as_str) {
                Some(name) => save_base64(&pdf, name, "pdf"),
                // A PDF cut short is a corrupt file: it comes whole, or not at all.
                None if pdf.len() > limit::max_chars(&a) => Err(format!(
                    "browser_pdf: the PDF is about {} bytes ({} characters of base64), over max_chars {}; pass filename to save it under the output folder, or a larger max_chars",
                    pdf.len() / 4 * 3,
                    pdf.len(),
                    limit::max_chars(&a)
                )),
                None => Ok(Value::String(pdf)),
            }
        }
        "browser_find" => find(&c, &a).await,
        "browser_fill_form" => {
            // Nothing is filled unless every field is valid.
            let calls = form_calls(&profile, &a)?;
            fill_form(api, calls).await
        }
        "human_move" | "human_click" => {
            let m = motion::motion_for(&profile, &c.browser, &c.page).await?;
            let t = point_of(&c, &a).await?;
            let ms = glide(&c, &m, &t).await?;
            if tool == "human_move" {
                return Ok(json!({ "x": t.x, "y": t.y, "duration_ms": ms }));
            }
            let button = a.get("button").and_then(Value::as_str).unwrap_or("left");
            let count = a.get("click_count").and_then(Value::as_f64).unwrap_or(1.0);
            let tap = json!({ "button": button, "clickCount": js::num(count) });
            m.send(&c.browser, "Motion.tap", tap).await?;
            let clicked = match a.get("selector") {
                Some(sel) => js::string(Some(sel)),
                None => t.at(),
            };
            Ok(json!({ "clicked": clicked, "duration_ms": ms }))
        }
        "human_type" => {
            let m = motion::motion_for(&profile, &c.browser, &c.page).await?;
            ensure_pointer(&c, &m).await?;
            let value = s("text");
            let r = enter_text(&c, &m, &value, &a).await?;
            Ok(json!({ "typed": js::utf16_len(&value), "duration_ms": duration(&r) }))
        }
        "human_fill" => {
            let m = motion::motion_for(&profile, &c.browser, &c.page).await?;
            let sel = s("selector");
            let t = target_of(&c, &sel, None, None).await?;
            let moved = glide(&c, &m, &t).await?;
            let clicks = if truthy(a.get("clear")) { 3 } else { 1 };
            let tap = json!({ "button": "left", "clickCount": clicks });
            m.send(&c.browser, "Motion.tap", tap).await?;
            if truthy(a.get("clear")) {
                c.page_evaluate(SELECT_FOCUSED, true).await?;
                c.pad()
                    .press("Delete", None)
                    .await
                    .map_err(|e| format!("keyboard.press: {e}"))?;
            }
            let r = enter_text(&c, &m, &s("text"), &a).await?;
            Ok(json!({ "filled": sel, "at": t.at(), "move_ms": moved, "type_ms": duration(&r) }))
        }
        _ => Err(format!("MCP error -32602: Tool {tool} not found")),
    };
    match (after, result) {
        (Some(kind), Ok(done)) => Ok(append_snapshot(&c, &kind, done).await),
        // The fields done before the failure changed the page: show it as it is.
        (Some(kind), Err(why)) if tool == "browser_fill_form" => Err(js::string(Some(
            &append_snapshot(&c, &kind, json!(why)).await,
        ))),
        (_, result) => result,
    }
}

/// `type` and `quality` of `browser_screenshot`.
fn image_format(a: &Map<String, Value>) -> Result<media::Format, String> {
    let jpeg = a.get("type").and_then(Value::as_str) == Some("jpeg");
    let quality = a.get("quality").and_then(Value::as_f64).map(|q| q as u32);
    if quality.is_some() && !jpeg {
        return Err("page.screenshot: quality only applies to type \"jpeg\"".to_owned());
    }
    Ok(media::Format { jpeg, quality })
}

/// `data` (base64) saved as `name` under the output folder: its path and size.
fn save_base64(data: &str, name: &str, kind: &str) -> Result<Value, String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(data)
        .map_err(|e| format!("{kind}: cannot decode the data: {e}"))?;
    let mut saved = limit::save(name, &bytes)?;
    saved["type"] = json!(kind);
    Ok(saved)
}

/// A screenshot as the tool answers it: the PNG base64 as it always was, a JPEG with its type,
/// or with `filename` the saved file's path and size instead of the image.
fn picture(shot: String, format: media::Format, filename: Option<&str>) -> Result<Value, String> {
    if let Some(name) = filename {
        return save_base64(&shot, name, if format.jpeg { "jpeg" } else { "png" });
    }
    Ok(if format.jpeg {
        json!({ "mimeType": format.mime(), "data": shot })
    } else {
        Value::String(shot)
    })
}

/// The longest `query` of `browser_find`, and the compiled size a regex may have.
const FIND_QUERY_MAX: usize = 500;
const FIND_REGEX_SIZE: usize = 1 << 16;

type LineMatcher = Box<dyn Fn(&str) -> bool + Send>;

/// What tells a matching line for `browser_find`: a regex (Unicode case folding when `ignore_case`),
/// or the text as it is, through the same engine so that both fold case alike. The compiled size
/// is capped: without it a pattern like `(?:.?){1,1000}x` costs seconds on a big snapshot.
fn matcher(query: &str, regex: bool, ignore_case: bool) -> Result<LineMatcher, String> {
    if query.is_empty() {
        return Err("browser_find: query is empty".to_owned());
    }
    if query.chars().count() > FIND_QUERY_MAX {
        return Err(format!(
            "browser_find: query is longer than {FIND_QUERY_MAX} characters"
        ));
    }
    let pattern = if regex {
        query.to_owned()
    } else {
        regex::escape(query)
    };
    let re = RegexBuilder::new(&pattern)
        .case_insensitive(ignore_case)
        .size_limit(FIND_REGEX_SIZE)
        .build()
        .map_err(|e| format!("browser_find: {query:?} is not a valid regex: {e}"))?;
    Ok(Box::new(move |line| re.is_match(line)))
}

/// `browser_find`: the lines of the page's AI snapshot that match `query`, with their refs. The
/// snapshot is the page's latest one while its refs are good (`fresh` takes a new one).
async fn find(c: &Ctx, a: &Map<String, Value>) -> Result<Value, String> {
    let query = js::string(a.get("query"));
    let ignore_case = a.get("ignore_case") != Some(&json!(false));
    let is_match = matcher(&query, truthy(a.get("regex")), ignore_case)?;
    let context = a
        .get("context")
        .and_then(Value::as_f64)
        .map_or(2, |n| n as usize);
    let cached = (!truthy(a.get("fresh")))
        .then(|| snapshot::latest(&c.key(), &c.browser.doc_key(&c.page)))
        .flatten();
    let (text, source) = match cached {
        Some(text) => (text, "latest snapshot"),
        None => (
            ai_snapshot(c, "", "body", Value::Null).await?.0,
            "new snapshot",
        ),
    };
    // A regex over a big snapshot is CPU work: not on the async worker.
    let (text, count, lines) = tokio::task::spawn_blocking(move || {
        let (count, lines) = snapshot::find(&text, is_match, context);
        (text, count, lines)
    })
    .await
    .map_err(|e| format!("browser_find: {e}"))?;
    let total = text.lines().count();
    let head = if count == 0 {
        format!("No line of the AI snapshot ({total} lines, {source}) matches {query:?}.")
    } else {
        format!(
            "{count} matching lines of {total} ({source}); N: is a match, N- its context.\n{lines}"
        )
    };
    Ok(json!(redact::urls_in(&head)))
}

type FieldCall = (&'static str, Map<String, Value>);

/// `browser_fill_form`'s calls, one per field, each validated: an error names the first bad field.
fn form_calls(profile: &str, a: &Map<String, Value>) -> Result<Vec<FieldCall>, String> {
    let fields = a
        .get("fields")
        .and_then(Value::as_array)
        .map_or(&[][..], |f| f);
    if fields.is_empty() {
        return Err("browser_fill_form: fields is empty".to_owned());
    }
    let human = truthy(a.get("human"));
    fields
        .iter()
        .enumerate()
        .map(|(i, field)| {
            field_call(profile, field, human).map_err(|why| {
                format!(
                    "browser_fill_form: field {} is invalid: {why} (nothing was filled)",
                    i + 1
                )
            })
        })
        .collect()
}

/// `browser_fill_form`: each field through the tool that does it alone, in order, stopping at
/// the first one that fails.
async fn fill_form(api: &Api, calls: Vec<FieldCall>) -> Result<Value, String> {
    let total = calls.len();
    for (i, (tool, call)) in calls.into_iter().enumerate() {
        Box::pin(run(api, tool, call)).await.map_err(|why| {
            format!(
                "browser_fill_form: field {} failed: {why} ({i} earlier field(s) done, none after it tried)",
                i + 1
            )
        })?;
    }
    Ok(json!({ "filled": total }))
}

/// The tool that fills a field of `kind`, and the argument that holds its value.
fn tool_for(kind: &str, human: bool) -> Result<(&'static str, &'static str), String> {
    match (kind, human) {
        ("text", false) => Ok(("browser_fill", "text")),
        ("text", true) => Ok(("human_fill", "text")),
        ("checkbox", _) => Ok(("browser_set_checkbox", "checked")),
        ("select", _) => Ok(("browser_select_option", "value")),
        _ => Err(format!("type {kind:?} is not text, checkbox or select")),
    }
}

/// The tools `browser_fill_form` would call for `a`: each must be offered to the client too.
pub fn fill_form_tools(a: &Map<String, Value>) -> Vec<&'static str> {
    let human = truthy(a.get("human"));
    let mut tools = Vec::new();
    for field in a
        .get("fields")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let kind = field.get("type").and_then(Value::as_str).unwrap_or("text");
        if let Ok((tool, _)) = tool_for(kind, human)
            && !tools.contains(&tool)
        {
            tools.push(tool);
        }
    }
    tools
}

/// The call of the tool that fills one field: `browser_fill` for text (`human_fill` with
/// `human`), `browser_set_checkbox` or `browser_select_option`, its arguments validated.
fn field_call(profile: &str, field: &Value, human: bool) -> Result<FieldCall, String> {
    let Some(field) = field.as_object() else {
        return Err("it is not an object".to_owned());
    };
    let kind = field.get("type").and_then(Value::as_str).unwrap_or("text");
    let (tool, key) = tool_for(kind, human)?;
    let value = match (kind, field.get("value")) {
        ("checkbox", Some(Value::Bool(b))) => json!(b),
        ("checkbox", Some(Value::String(s))) if s == "true" || s == "false" => json!(s == "true"),
        ("checkbox", _) => return Err("a checkbox value is true or false".to_owned()),
        (_, Some(Value::String(s))) => json!(s),
        _ => return Err("value is not a string".to_owned()),
    };
    let mut call = Map::new();
    call.insert("profile_id".to_owned(), json!(profile));
    for k in ["selector", "ref"] {
        if let Some(v) = field.get(k) {
            call.insert(k.to_owned(), v.clone());
        }
    }
    call.insert(key.to_owned(), value);
    if kind == "select"
        && let Some(by) = field.get("by")
    {
        call.insert("by".to_owned(), by.clone());
    }
    if tool == "human_fill" {
        // fill replaces what the field holds.
        call.insert("clear".to_owned(), json!(true));
    }
    Ok((tool, crate::tools::validate(tool, &call)?))
}

/// `ref` of a call (`from_ref` and `to_ref` of a drag) as the `aria-ref=` selector in its place,
/// once the server knows the ref: a ref of the page's latest `mode: "ai"` snapshot, of its
/// current document, and still on the page. The checks that follow from the page changing are
/// not made where an element going away is a fine answer (`browser_exists`, `browser_count`,
/// `browser_element_state`, waiting for a selector to go).
async fn resolve_refs(c: &Ctx, tool: &str, a: &mut Map<String, Value>) -> Result<(), String> {
    for (selector, by_ref) in [("selector", "ref"), ("from", "from_ref"), ("to", "to_ref")] {
        let Some(r) = a.remove(by_ref) else {
            continue;
        };
        let r = js::string(Some(&r));
        let waits_for_it_to_go = tool == "browser_wait_for_selector"
            && matches!(
                a.get("state").and_then(Value::as_str),
                Some("detached" | "hidden")
            );
        if !waits_for_it_to_go {
            snapshot::check_ref(&c.key(), &c.browser.doc_key(&c.page), &r)?;
        }
        let selector_of = format!("aria-ref={r}");
        let may_be_gone = waits_for_it_to_go
            || matches!(
                tool,
                "browser_exists"
                    | "browser_count"
                    | "browser_element_state"
                    | "browser_wait_for_selector"
            );
        if !may_be_gone && c.count(&selector_of).await? == 0 {
            return Err(snapshot::gone(&r));
        }
        a.insert(selector.to_owned(), json!(selector_of));
    }
    Ok(())
}

/// A `mode: "ai"` snapshot of `locator` (`body` for the page), remembered as the page's latest.
/// With it, the text of the snapshot it replaces when that was of the same document and scope.
async fn ai_snapshot(
    c: &Ctx,
    scope: &str,
    locator: &str,
    depth: Value,
) -> Result<(String, Option<String>), String> {
    let doc = c.browser.doc_key(&c.page);
    let r = c
        .locate(
            "locator.ariaSnapshot",
            locator,
            Search::Wait(DEFAULT_TIMEOUT),
            ARIA_SNAPSHOT_AI,
            depth,
        )
        .await?;
    let text = js::string(r.as_ref());
    // A document that changed meanwhile may be the one the tree was read from: none of its refs
    // can be trusted.
    let moved = c.browser.doc_key(&c.page) != doc;
    let before = snapshot::record(c.key(), doc, scope.to_owned(), &text);
    if moved {
        snapshot::drop_refs(&c.key());
    }
    snapshot::prune(&c.profile, |page| !c.browser.is_closed(page));
    Ok((text, before))
}

/// `browser_aria_snapshot`: the tree as it always was, or with `mode: "ai"` (`diff` implies it)
/// one with refs, or only what changed since the page's previous one.
async fn aria_snapshot(c: &Ctx, a: &Map<String, Value>) -> Result<Value, String> {
    let scope = a
        .get("selector")
        .filter(|v| truthy(Some(v)))
        .map(|v| js::string(Some(v)));
    let locator = scope
        .as_ref()
        .map_or("body".to_owned(), |sel| format!("{sel} >> nth=0"));
    let depth = a.get("depth").cloned().unwrap_or(Value::Null);
    let diff = truthy(a.get("diff"));
    if !diff && a.get("mode").and_then(Value::as_str) != Some("ai") {
        let r = c
            .locate(
                "locator.ariaSnapshot",
                &locator,
                Search::Wait(DEFAULT_TIMEOUT),
                ARIA_SNAPSHOT,
                depth,
            )
            .await?;
        // This tree has no refs and takes the page's place of the last one that had.
        snapshot::drop_refs(&c.key());
        return Ok(r.unwrap_or_default());
    }
    // The refs are looked up in the main frame, so a tree of a frame's elements has none to give.
    if scope
        .as_deref()
        .is_some_and(|sel| sel.contains("enter-frame"))
    {
        return Err(
            "mode \"ai\" refs cover the main frame only: the selector enters a frame. Snapshot the frame element in the main frame instead."
                .to_owned(),
        );
    }
    let (text, before) = ai_snapshot(c, scope.as_deref().unwrap_or(""), &locator, depth).await?;
    let shown = match (diff, before) {
        (true, Some(before)) => snapshot::diff(&before, &text),
        (true, None) => format!(
            "[no earlier snapshot of this page and scope to compare with: the whole snapshot follows]\n{text}"
        ),
        (false, _) => text,
    };
    Ok(json!(redact::urls_in(&shown)))
}

/// `snapshot_after`: what the action returned, and the page as it is now (`kind` `diff`: what
/// changed since the page's previous snapshot, the whole of it when there is none). Page text
/// has its URLs masked and is cut as `max_chars` cuts by default. The action is done: a
/// snapshot that can not be taken is reported, not raised.
async fn append_snapshot(c: &Ctx, kind: &str, done: Value) -> Value {
    let taken = ai_snapshot(c, "", "body", Value::Null).await;
    let (label, body) = match taken {
        Ok((text, Some(before))) if kind == "diff" => ("diff", snapshot::diff(&before, &text)),
        Ok((text, _)) => ("full", text),
        Err(e) => {
            return match done {
                Value::String(text) => json!(format!("{text}\n\nSnapshot after unavailable: {e}")),
                Value::Object(mut fields) => {
                    fields.insert("snapshot_error".to_owned(), json!(e));
                    Value::Object(fields)
                }
                other => other,
            };
        }
    };
    let body = limit::cap(&redact::urls_in(&body));
    match done {
        Value::String(text) => json!(format!("{text}\n\nSnapshot after ({label}):\n{body}")),
        Value::Object(mut fields) => {
            fields.insert("snapshot_kind".to_owned(), json!(label));
            fields.insert("snapshot".to_owned(), json!(body));
            Value::Object(fields)
        }
        other => other,
    }
}

/// One server-side element action in the main frame (`frame.click(selector)` and the like):
/// its own progress, errors prefixed with the client API's name.
async fn act<T>(
    c: &Ctx,
    api: &str,
    body: impl AsyncFnOnce(&Target<'_>, &Progress) -> Result<T, String>,
) -> Result<T, String> {
    act_within(c, api, TIMEOUT, body).await
}

async fn act_within<T>(
    c: &Ctx,
    api: &str,
    timeout: u64,
    body: impl AsyncFnOnce(&Target<'_>, &Progress) -> Result<T, String>,
) -> Result<T, String> {
    let frame = c.main().map_err(|e| format!("{api}: {e}"))?;
    let t = c.target(&frame);
    let p = Progress::new(timeout);
    p.run(body(&t, &p)).await.map_err(|e| format!("{api}: {e}"))
}

/// `locator.scrollIntoViewIfNeeded({ timeout: 15000 })`.
async fn scroll_into_view(c: &Ctx, locator: &str) -> Result<(), String> {
    let api = "locator.scrollIntoViewIfNeeded";
    let frame = c.main().map_err(|e| format!("{api}: {e}"))?;
    let t = c.target(&frame);
    let p = Progress::new(TIMEOUT);
    let el = p
        .run(t.attached(&p, locator))
        .await
        .map_err(|e| format!("{api}: {e}"))?;
    let r = t.scroll_to(&el, p.deadline()).await;
    t.release(&el.session, &el.object).await;
    r.map_err(|e| format!("{api}: {e}"))
}

/// Where a `human_*` tool aims (`targetOf`/`pointOf` in index.js), rounded as `Math.round`;
/// `width` feeds Fitts's law in the engine.
struct Point {
    x: Value,
    y: Value,
    width: Value,
}

impl Point {
    /// `${x},${y}`.
    fn at(&self) -> String {
        format!(
            "{},{}",
            js::string(Some(&self.x)),
            js::string(Some(&self.y))
        )
    }
}

/// `pointOf`: a selector, else both x and y.
async fn point_of(c: &Ctx, a: &Map<String, Value>) -> Result<Point, String> {
    let n = |k: &str| a.get(k).and_then(Value::as_f64);
    if truthy(a.get("selector")) {
        let sel = js::string(a.get("selector"));
        return target_of(c, &sel, n("offset_x"), n("offset_y")).await;
    }
    let (Some(x), Some(y)) = (n("x"), n("y")) else {
        return Err("give either a selector or both x and y".to_owned());
    };
    Ok(Point {
        x: js::num(js::round(x)),
        y: js::num(js::round(y)),
        width: js::num(32.0),
    })
}

/// `targetOf`: the first match once visible and scrolled into view (each step its own 15 s),
/// at `dx`/`dy` from its top left corner or else at its centre.
async fn target_of(
    c: &Ctx,
    selector: &str,
    dx: Option<f64>,
    dy: Option<f64>,
) -> Result<Point, String> {
    let locator = format!("{selector} >> nth=0");
    let api = "locator.waitFor";
    let frame = c.main().map_err(|e| format!("{api}: {e}"))?;
    c.target(&frame)
        .wait_for_state(&locator, "visible", Some(TIMEOUT as f64))
        .await
        .map_err(|e| format!("{api}: {e}"))?;
    scroll_into_view(c, &locator).await?;
    let found = bounding_box(c, &locator, TIMEOUT)
        .await
        .map_err(|e| format!("locator.boundingBox: {e}"))?;
    if found.is_null() {
        return Err(format!(
            "element is not rendered, so it has no coordinates: {selector}"
        ));
    }
    let f = |k: &str| found[k].as_f64().unwrap_or(0.0);
    Ok(Point {
        x: js::num(js::round(f("x") + dx.unwrap_or(f("width") / 2.0))),
        y: js::num(js::round(f("y") + dy.unwrap_or(f("height") / 2.0))),
        width: js::num(js::round(f("width"))),
    })
}

const VIEWPORT: &str = "() => [window.innerWidth, window.innerHeight]";

/// Width and height from a serialized `VIEWPORT` result.
fn viewport_wh(v: &Value) -> Option<(f64, f64)> {
    let v = cdp::eval::to_json(v).ok()??;
    Some((v.get(0)?.as_f64()?, v.get(1)?.as_f64()?))
}

/// `ensurePointer`: a pointer resting away from any target (a glide that starts on what it
/// aims at has no trajectory), placed from the viewport size or 1280x800 when unreadable.
async fn ensure_pointer(c: &Ctx, m: &Motion) -> Result<(), String> {
    if m.has_pointer() {
        return Ok(());
    }
    let size = match c.main() {
        Ok(frame) => c.evaluate(&frame, VIEWPORT, true).await.ok().flatten(),
        Err(_) => None,
    };
    let (w, h) = size
        .as_ref()
        .and_then(viewport_wh)
        .unwrap_or((1280.0, 800.0));
    let rest = json!({ "x": js::num(js::round(w * 0.15)), "y": js::num(js::round(h * 0.8)) });
    m.send(&c.browser, "Motion.createPointer", rest).await?;
    m.set_pointer(true);
    Ok(())
}

/// `glide`: the pointer moves onto `t`; the engine's `durationMs`.
async fn glide(c: &Ctx, m: &Motion, t: &Point) -> Result<Value, String> {
    ensure_pointer(c, m).await?;
    let to = json!({ "x": t.x, "y": t.y, "targetWidth": t.width });
    let r = m.send(&c.browser, "Motion.glideTo", to).await?;
    Ok(duration(&r))
}

async fn enter_text(
    c: &Ctx,
    m: &Motion,
    text: &str,
    a: &Map<String, Value>,
) -> Result<Value, String> {
    let params = json!({ "text": text, "allowTypos": truthy(a.get("allow_typos")) });
    m.send(&c.browser, "Motion.enterText", params).await
}

/// `r?.durationMs ?? 0`.
fn duration(r: &Value) -> Value {
    r.get("durationMs")
        .filter(|v| !v.is_null())
        .cloned()
        .unwrap_or(json!(0))
}

/// The client's `resolvePathsAndDirectoryForInputFiles`: absolute file paths, or one directory.
fn input_files(paths: &[String]) -> Result<(Vec<String>, Option<String>), String> {
    let (mut files, mut dir) = (Vec::new(), None);
    for item in paths {
        let meta = std::fs::metadata(item).map_err(|e| stat_error(item, &e))?;
        let full = std::path::absolute(item)
            .map_err(|e| e.to_string())?
            .to_string_lossy()
            .into_owned();
        if meta.is_dir() {
            if dir.is_some() {
                return Err("Multiple directories are not supported".to_owned());
            }
            dir = Some(full);
        } else {
            files.push(full);
        }
    }
    if !files.is_empty() && dir.is_some() {
        return Err("File paths must be all files or a single directory".to_owned());
    }
    Ok((files, dir))
}

/// Node's `fs.stat` error for `path`.
fn stat_error(path: &str, e: &std::io::Error) -> String {
    // shortcut: Node on Windows shows the path with backslashes; other errors than a missing
    // file keep Rust's wording, upgrade if a case records one.
    let shown = if cfg!(windows) {
        path.replace('/', "\\")
    } else {
        path.to_owned()
    };
    match e.kind() {
        std::io::ErrorKind::NotFound => {
            format!("ENOENT: no such file or directory, stat '{shown}'")
        }
        _ => format!("{e}, stat '{shown}'"),
    }
}

/// The tab and cookie tools, which index.js runs on `contextFor` without touching the active
/// page.
async fn context_tool(
    b: &Arc<Browser>,
    profile: &str,
    tool: &str,
    a: &Map<String, Value>,
) -> Result<Value, String> {
    // `context.pages()`: every initialized tab in attach order.
    let pages = || {
        b.with(|s| {
            s.pages
                .iter()
                .filter(|p| p.ready)
                .map(|p| p.target_id.clone())
                .collect::<Vec<_>>()
        })
    };
    let at = |index: Option<&Value>| {
        let i = index.and_then(Value::as_f64)?;
        (i >= 0.0 && i.fract() == 0.0)
            .then(|| pages().get(i as usize).cloned())
            .flatten()
    };
    let ctx = |page: &str| Ctx {
        profile: profile.to_owned(),
        browser: b.clone(),
        page: page.to_owned(),
    };
    let summary = |page: String| async move {
        let title = ctx(&page)
            .title()
            .await
            .map_err(|e| format!("page.title: {e}"))?;
        Ok::<Value, String>(json!({ "url": b.page_url(&page), "title": title }))
    };
    match tool {
        "browser_list_tabs" => {
            let active = b.with(|s| s.active.clone());
            let mut out = Vec::new();
            for (i, page) in pages().into_iter().enumerate() {
                let url = b.page_url(&page);
                let title = ctx(&page).title().await.unwrap_or_default();
                let active = active.as_ref() == Some(&page);
                out.push(json!({ "index": i, "url": url, "title": title, "active": active }));
            }
            Ok(Value::Array(out))
        }
        "browser_open_tab" => {
            let page = b
                .new_page()
                .await
                .map_err(|e| format!("browserContext.newPage: {e}"))?;
            if let Some(url) = a.get("url").filter(|v| truthy(Some(v))) {
                cdp::goto(b, &page, &js::string(Some(url)), 60000)
                    .await
                    .map_err(|e| format!("page.goto: {e}"))?;
            }
            b.with(|s| s.active = Some(page.clone()));
            summary(page).await
        }
        "browser_switch_tab" => {
            let Some(page) = at(a.get("index")) else {
                return Err(format!("no tab at index {}", js::string(a.get("index"))));
            };
            if let Ok((_, session)) = b.main_frame(&page) {
                let _ = b
                    .conn
                    .send(Some(&session), "Page.bringToFront", json!({}))
                    .await;
            }
            b.with(|s| s.active = Some(page.clone()));
            summary(page).await
        }
        "browser_close_tab" => {
            let page = match a.get("index") {
                None => b.with(|s| s.active.clone()),
                index => at(index),
            };
            let Some(page) = page else {
                return Err("no tab to close".to_owned());
            };
            if !b.is_closed(&page) {
                b.conn
                    .send(None, "Target.closeTarget", json!({ "targetId": page }))
                    .await
                    .map_err(|e| format!("page.close: {e}"))?;
                b.wait(Duration::from_secs(30), |s| {
                    (!s.pages.iter().any(|p| p.target_id == page)).then_some(())
                })
                .await;
            }
            snapshot::forget_page(&(profile.to_owned(), page));
            b.with(|s| s.active = None);
            Ok(json!("closed tab"))
        }
        "browser_get_cookies" => cdp::cookies::get(b)
            .await
            .map_err(|e| format!("browserContext.cookies: {e}")),
        "browser_set_cookies" => {
            let cookies = a
                .get("cookies")
                .and_then(Value::as_array)
                .cloned()
                .unwrap_or_default();
            cdp::cookies::add(b, &cookies)
                .await
                .map_err(|e| format!("browserContext.addCookies: {e}"))?;
            Ok(json!(format!("added {} cookie(s)", cookies.len())))
        }
        _ => {
            b.conn
                .send(None, "Storage.clearCookies", json!({}))
                .await
                .map_err(|e| format!("browserContext.clearCookies: {e}"))?;
            Ok(json!("cookies cleared"))
        }
    }
}

/// Runs a call's work on a task of its own, so a call the client cancels (which aborts the
/// caller) still ends it and undoes what it set (download behaviour, waiters, screenshot
/// styles), as Node's handler runs on after `notifications/cancelled`.
async fn detached<T: Send + 'static>(
    work: impl Future<Output = Result<T, String>> + Send + 'static,
) -> Result<T, String> {
    tokio::spawn(work).await.map_err(|e| e.to_string())?
}

/// `page.setExtraHTTPHeaders(headers)`: `mergeHeaders` (one entry per lower-cased name, the
/// last spelling and value win), sent to every session of the page unless both the old and
/// the new list are empty.
async fn set_extra_headers(c: &Ctx, headers: &Map<String, Value>) -> Result<(), String> {
    let mut merged: Vec<(String, String, Value)> = Vec::new();
    for (name, value) in headers {
        let lower = name.to_lowercase();
        match merged.iter_mut().find(|e| e.0 == lower) {
            Some(e) => (e.1, e.2) = (name.clone(), value.clone()),
            None => merged.push((lower, name.clone(), value.clone())),
        }
    }
    let headers: Map<String, Value> = merged.into_iter().map(|(_, k, v)| (k, v)).collect();
    let was = net::with_net(&c.browser, &c.page, |n| {
        std::mem::replace(&mut n.extra_headers, headers.clone())
    })
    .ok_or_else(|| CLOSED.to_owned())?;
    if was.is_empty() && headers.is_empty() {
        return Ok(());
    }
    let sessions = c.browser.with(|s| s.sessions_of(&c.page));
    if sessions.is_empty() {
        return Err(CLOSED.to_owned());
    }
    let sends = sessions.iter().map(|session| {
        c.browser.conn.send(
            Some(session),
            "Network.setExtraHTTPHeaders",
            json!({ "headers": headers }),
        )
    });
    net::on_every_session(futures_util::future::join_all(sends).await)
}

/// `page.route(pattern, handler)`: the newest handler is tried first.
async fn route(c: &Ctx, pattern: &str, handler: Handler) -> Result<(), String> {
    let re = cdp::glob::compile(pattern).map_err(|e| format!("page.route: {e}"))?;
    let route = Route {
        pattern: pattern.to_owned(),
        re,
        handler: Arc::new(handler),
    };
    net::update_routes(&c.browser, &c.page, |routes| routes.insert(0, route))
        .await
        .map_err(|e| format!("page.route: {e}"))
}

/// `page.unroute(pattern)`: every handler of that pattern.
async fn unroute(c: &Ctx, pattern: &str) -> Result<(), String> {
    net::update_routes(&c.browser, &c.page, |routes| {
        routes.retain(|r| r.pattern != pattern)
    })
    .await
    .map_err(|e| format!("page.unroute: {e}"))
}

/// `mocks.get(profile).set(pattern, handler)`: a pattern keeps its first place.
fn remember_mock(profile: &str, pattern: &str) {
    let mut mocks = MOCKS.lock().unwrap();
    let m = mocks.entry(profile.to_owned()).or_default();
    if !m.iter().any(|k| k == pattern) {
        m.push(pattern.to_owned());
    }
}

/// `locator.screenshot({ timeout: 15000 })`: the element waited for, then Screenshotter's
/// `screenshotElement`.
async fn element_screenshot(
    c: &Ctx,
    selector: &str,
    format: media::Format,
) -> Result<String, String> {
    let started = Instant::now();
    let frame = c.main()?;
    let (element, to) = c.target(&frame).first_handle(selector, TIMEOUT).await?;
    let (vw, vh) = media::viewport_size(&c.browser, &c.page).await?;
    media::prepare(&c.browser, &c.page, &to.frame).await;
    let shot = shoot_element(c, &element, &to, started, (vw, vh), format).await;
    media::restore(&c.browser, &c.page).await;
    if shot.is_err()
        && let Ok((session, _)) = c.target(&to.frame).world().await
    {
        let _ = c
            .browser
            .conn
            .send(
                Some(&session),
                "Runtime.releaseObject",
                json!({ "objectId": element }),
            )
            .await;
    }
    shot
}

async fn shoot_element(
    c: &Ctx,
    element: &str,
    to: &Resolved,
    started: Instant,
    (vw, vh): (f64, f64),
    format: media::Format,
) -> Result<String, String> {
    let there = c.target(&to.frame);
    let (session, _) = there.world().await?;
    // _waitAndScrollIntoViewIfNeeded(waitForVisible): checkElementStates, then
    // DOM.scrollIntoViewIfNeeded, retried while the element is not ready.
    let mut delays = [0u64, 20, 100, 100, 500].into_iter();
    loop {
        let state = there
            .call_injected(CHECK_VISIBLE_STABLE, &[json!({ "objectId": element })])
            .await?
            .filter(|v| !v.is_null());
        let outcome = match state {
            Some(v) => js::string(Some(&v)),
            None => match c
                .browser
                .conn
                .send(
                    Some(&session),
                    "DOM.scrollIntoViewIfNeeded",
                    json!({ "objectId": element }),
                )
                .await
            {
                Ok(_) => "done".to_owned(),
                Err(e) if e.contains("Node does not have a layout object") => {
                    "error:notvisible".to_owned()
                }
                Err(e) if e.contains("Node is detached from document") => {
                    "error:notconnected".to_owned()
                }
                Err(e) => return Err(e),
            },
        };
        match outcome.as_str() {
            "done" => break,
            "error:notconnected" => return Err("Element is not attached to the DOM".to_owned()),
            _ => {}
        }
        // shortcut: the timeout error carries no call log; add it if a case needs one.
        let left = Duration::from_millis(TIMEOUT).saturating_sub(started.elapsed());
        if left.is_zero() {
            return Err(format!("Timeout {TIMEOUT}ms exceeded."));
        }
        let delay = Duration::from_millis(delays.next().unwrap_or(500));
        tokio::time::sleep(delay.min(left)).await;
    }
    let Some([x, y, w, h]) = element_box(c, element, to).await? else {
        return Err("Node is either not visible or not an HTMLElement".to_owned());
    };
    if w == 0.0 {
        return Err("Node has 0 width.".to_owned());
    }
    if h == 0.0 {
        return Err("Node has 0 height.".to_owned());
    }
    let scroll = c
        .page_evaluate("() => ({ x: window.scrollX, y: window.scrollY })", true)
        .await?;
    let scroll: Value = serde_json::from_str(scroll.as_str().unwrap_or("{}")).unwrap_or_default();
    let (sx, sy) = (
        scroll["x"].as_f64().unwrap_or(0.0),
        scroll["y"].as_f64().unwrap_or(0.0),
    );
    let rect = media::enclosing_int_rect([x + sx, y + sy, w, h]);
    media::capture(
        &c.browser,
        &c.page,
        Some(rect),
        None,
        w <= vw && h <= vh,
        format,
    )
    .await
}

/// `locator.boundingBox()`: CRPage `getBoundingBox` on the first match, moved by the border box
/// of every iframe on the way (`_framePosition`).
async fn bounding_box(c: &Ctx, selector: &str, timeout: u64) -> Result<Value, String> {
    let frame = c.main()?;
    let target = Target {
        browser: &c.browser,
        page: &c.page,
        frame: &frame,
    };
    let (element, to) = target.first_handle(selector, timeout).await?;
    let Some([x, y, width, height]) = element_box(c, &element, &to).await? else {
        return Ok(Value::Null);
    };
    Ok(json!({ "x": x, "y": y, "width": width, "height": height }))
}

/// CRPage `getBoundingBox` of an element: its border box moved by every out-of-process iframe
/// on the way; `None` without a layout box. Releases the element.
async fn element_box(c: &Ctx, element: &str, to: &Resolved) -> Result<Option<[f64; 4]>, String> {
    let (session, _) = c.target(&to.frame).world().await?;
    let Some(mut box_) = border_box(c, &session, element).await? else {
        return Ok(None);
    };
    for (session, iframe) in &to.iframes {
        let Some(outer) = border_box(c, session, iframe).await? else {
            return Ok(None);
        };
        box_[0] += outer[0];
        box_[1] += outer[1];
    }
    Ok(Some(box_))
}

/// DOM.getBoxModel's border quad as [x, y, width, height]; `None` without a layout box.
async fn border_box(c: &Ctx, session: &str, element: &str) -> Result<Option<[f64; 4]>, String> {
    let conn = &c.browser.conn;
    let model = conn
        .send(
            Some(session),
            "DOM.getBoxModel",
            json!({ "objectId": element }),
        )
        .await;
    let _ = conn
        .send(
            Some(session),
            "Runtime.releaseObject",
            json!({ "objectId": element }),
        )
        .await;
    let model = match model {
        Ok(m) => m,
        Err(e) if e.contains("Could not compute box model") => return Ok(None),
        Err(e) => return Err(e),
    };
    let quad: Vec<f64> = model["model"]["border"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_f64)
        .collect();
    if quad.len() < 8 {
        return Ok(None);
    }
    let xs = [quad[0], quad[2], quad[4], quad[6]];
    let ys = [quad[1], quad[3], quad[5], quad[7]];
    let min = |v: &[f64]| v.iter().copied().fold(f64::INFINITY, f64::min);
    let max = |v: &[f64]| v.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let (x, y) = (min(&xs), min(&ys));
    Ok(Some([x, y, max(&xs) - x, max(&ys) - y]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_form_field_goes_to_the_tool_that_does_it() {
        let call = |field: Value, human| field_call("p", &field, human);
        let (tool, args) = call(json!({"selector": "#a", "value": "x"}), false).unwrap();
        assert_eq!((tool, args["text"].clone()), ("browser_fill", json!("x")));
        let (tool, args) = call(json!({"ref": "e3", "value": "x"}), true).unwrap();
        assert_eq!((tool, args["clear"].clone()), ("human_fill", json!(true)));
        assert_eq!(args["ref"], "e3");
        let (tool, args) = call(
            json!({"selector": "#c", "type": "checkbox", "value": "false"}),
            true,
        )
        .unwrap();
        assert_eq!(
            (tool, args["checked"].clone()),
            ("browser_set_checkbox", json!(false))
        );
        let (tool, args) = call(
            json!({"ref": "e9", "type": "select", "value": "Hue", "by": "label"}),
            false,
        )
        .unwrap();
        assert_eq!(
            (tool, args["by"].clone()),
            ("browser_select_option", json!("label"))
        );
        // Not an object, an unknown type, a value of the wrong kind, no element, both elements.
        for bad in [
            json!("x"),
            json!({"selector": "#a", "type": "radio", "value": "x"}),
            json!({"selector": "#a", "value": true}),
            json!({"selector": "#a", "type": "checkbox", "value": "yes"}),
            json!({"value": "x"}),
            json!({"selector": "#a", "ref": "e1", "value": "x"}),
        ] {
            assert!(call(bad.clone(), false).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_screenshot_is_a_png_string_a_typed_jpeg_or_a_saved_file() {
        let args = |v: Value| v.as_object().unwrap().clone();
        assert!(image_format(&args(json!({}))).is_ok());
        assert!(image_format(&args(json!({"quality": 50}))).is_err());
        let jpeg = image_format(&args(json!({"type": "jpeg", "quality": 50}))).unwrap();
        assert!(jpeg.jpeg && jpeg.quality == Some(50));
        assert_eq!(
            picture("QUJD".into(), media::Format::PNG, None).unwrap(),
            json!("QUJD")
        );
        let typed = picture("QUJD".into(), jpeg, None).unwrap();
        assert_eq!(typed, json!({"mimeType": "image/jpeg", "data": "QUJD"}));
        let image = content("browser_screenshot", Ok(typed));
        assert_eq!(image["content"][0]["type"], "image");
        assert_eq!(image["content"][0]["mimeType"], "image/jpeg");
        let png = content("browser_screenshot", Ok(json!("QUJD")));
        assert_eq!(png["content"][0]["mimeType"], "image/png");
        let name = format!("unit-{}/shot.jpg", uuid::Uuid::new_v4());
        let saved = picture("QUJD".into(), jpeg, Some(&name)).unwrap();
        assert_eq!(
            (saved["bytes"].clone(), saved["type"].clone()),
            (json!(3), json!("jpeg"))
        );
        let path = std::path::PathBuf::from(saved["path"].as_str().unwrap());
        assert_eq!(std::fs::read(&path).unwrap(), b"ABC");
        std::fs::remove_dir_all(path.parent().unwrap()).unwrap();
        assert!(picture("not base64!".into(), jpeg, Some("x.jpg")).is_err());
    }

    #[test]
    fn viewport_reads_the_tagged_array_the_utility_script_returns() {
        assert_eq!(viewport_wh(&json!(["a", 800, 600])), Some((800.0, 600.0)));
        assert_eq!(viewport_wh(&json!({"v": "undefined"})), None);
    }

    #[tokio::test]
    async fn detached_work_ends_after_its_call_is_cancelled() {
        let (tx, rx) = tokio::sync::oneshot::channel();
        let call = tokio::spawn(detached(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = tx.send("cleaned up");
            Ok(())
        }));
        tokio::time::sleep(Duration::from_millis(10)).await;
        call.abort();
        let done = tokio::time::timeout(Duration::from_secs(5), rx).await;
        assert_eq!(done.unwrap().unwrap(), "cleaned up");
    }

    #[test]
    fn classify_matches_challenge_js() {
        let h = json!({ "CF-Mitigated": "Challenge" });
        assert_eq!(classify(Some(&h), "", "", false)["signal"], "cf-mitigated");
        let page = classify(
            None,
            "Just a moment...",
            "Verifying you are human. Cloudflare",
            false,
        );
        assert_eq!(page["signal"], "page_content");
        assert_eq!(
            classify(None, "Chờ một chút", "cloudflare", false)["confidence"],
            "medium"
        );
        assert_eq!(
            classify(None, "Just a moment", "no marker", false)["detected"],
            false
        );
        assert_eq!(classify(None, "", "", true)["kind"], "turnstile");
        assert_eq!(
            js::stringify(&classify(None, "", "", false), false),
            r#"{"detected":false,"provider":null,"kind":null,"confidence":null,"signal":null}"#
        );
    }

    #[tokio::test]
    async fn challenge_waits_follow_challenge_js() {
        let clock = std::cell::Cell::new(0.0);
        let run = |timeout: f64, after: Value| {
            clock.set(0.0);
            wait_for_challenge_clear(
                json!({ "detected": true, "kind": "interstitial" }),
                timeout,
                1000.0,
                || clock.get(),
                |ms| {
                    clock.set(clock.get() + ms);
                    std::future::ready(())
                },
                move || std::future::ready(after.clone()),
                || false,
            )
        };
        let cleared = run(5000.0, json!({ "detected": false, "kind": null })).await;
        assert!(cleared.waited && !cleared.timed_out);
        assert_eq!(cleared.challenge["detected"], false);
        assert_eq!(cleared.elapsed_ms, 1000.0);
        let stuck = run(1000.0, json!({ "detected": true, "kind": "turnstile" })).await;
        assert!(stuck.waited && stuck.timed_out);
        assert_eq!(stuck.challenge["kind"], "turnstile");
        let clear = wait_for_challenge_clear(
            json!({ "detected": false }),
            1000.0,
            1000.0,
            || 0.0,
            |_| std::future::ready(()),
            || std::future::ready(Value::Null),
            || false,
        )
        .await;
        assert!(!clear.waited && !clear.timed_out && clear.elapsed_ms == 0.0);
    }

    /// A launcher on loopback: `routes` are "METHOD /path" with a status and a body, else 404.
    async fn launcher(
        routes: &'static [(&'static str, u16, &'static str)],
    ) -> (Api, Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let calls = Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = calls.clone();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                let mut buf = [0; 4096];
                let n = conn.read(&mut buf).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                let call: Vec<_> = head.split(' ').take(2).collect();
                let call = call.join(" ");
                log.lock().unwrap().push(call.clone());
                let (status, body) = routes
                    .iter()
                    .find(|(c, ..)| *c == call)
                    .map_or((404, "{}"), |(_, s, b)| (*s, *b));
                let reply = format!(
                    "HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = conn.write_all(reply.as_bytes()).await;
            }
        });
        let api = Api {
            base,
            token: Default::default(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            lifecycles: Arc::default(),
        };
        (api, calls)
    }

    #[tokio::test]
    async fn safe_open_url_checks_the_url_first_and_reports_failed_restores() {
        let call = |api: Api, args: Value| async move {
            let a = crate::tools::validate("safe_open_url", args.as_object().unwrap()).unwrap();
            run(&api, "safe_open_url", a).await
        };
        let (api, calls) = launcher(&[]).await;
        let bad = json!({ "profile_id": "so", "url": "file:///etc/hosts" });
        assert_eq!(
            call(api.clone(), bad).await.unwrap_err(),
            "safe_open_url only supports http(s) URLs"
        );
        let bad = json!({ "profile_id": "so", "url": "not a url" });
        assert_eq!(call(api, bad).await.unwrap_err(), "Invalid URL");
        assert!(calls.lock().unwrap().is_empty());

        const HEALTH: (&str, u16, &str) = (
            "GET /health",
            200,
            r#"{"capabilities":["launch-instance-ownership-v1"]}"#,
        );
        const REFUSED: (&str, u16, &str) = (
            "POST /profiles/so/stop-if-launch-instance",
            409,
            r#"{"error":"launch instance changed"}"#,
        );
        // Its own profile id: the CDP cache is shared with the other tests.
        let url = json!({ "profile_id": "so", "url": "http://127.0.0.1:9/" });
        // Started, but the open fails and the stop is refused: both are reported.
        let (api, _) = launcher(&[
            ("GET /running", 200, "[]"),
            HEALTH,
            (
                "POST /profiles/so/start",
                200,
                r#"{"pid":5,"launch_instance_token":"t","cdp":{"http_url":"http://127.0.0.1:9"}}"#,
            ),
            REFUSED,
        ])
        .await;
        assert_eq!(
            call(api, url.clone()).await.unwrap_err(),
            "profile so is not running with CDP (stop/restart it through MCP or the Automation API to enable DevTools); \
             restoration failed: POST /profiles/so/stop-if-launch-instance → launch instance changed"
        );
        // Started without CDP, and the cleanup stop is refused.
        let (api, _) = launcher(&[
            ("GET /running", 200, "[]"),
            HEALTH,
            (
                "POST /profiles/so/start",
                200,
                r#"{"pid":5,"launch_instance_token":"t"}"#,
            ),
            REFUSED,
        ])
        .await;
        assert_eq!(
            call(api, url).await.unwrap_err(),
            "profile so did not start with CDP; startup cleanup failed: \
             POST /profiles/so/stop-if-launch-instance → launch instance changed"
        );
    }

    #[test]
    fn find_ignores_case_in_every_script() {
        let plain = matcher("\u{111}\u{103}ng nh\u{1ead}p", false, true).unwrap();
        assert!(plain("button \"\u{110}\u{102}NG NH\u{1eac}P\""));
        assert!(plain("button \"\u{110}\u{103}ng nh\u{1ead}p\""));
        // Plain text folds like a regex does: final sigma, and the long s.
        let sigma = matcher("\u{3c3}", false, true).unwrap();
        assert!(sigma("\u{3c2}") && sigma("\u{3a3}"));
        assert!(matcher("s", false, true).unwrap()("\u{17f}"));
        let sharp = matcher("Gr\u{f6}\u{df}e", false, true).unwrap();
        assert!(sharp("gr\u{d6}\u{df}e"));
        let re = matcher("^\\s*- button \"\u{111}\u{103}ng", true, true).unwrap();
        assert!(re("  - button \"\u{110}\u{103}ng nh\u{1ead}p\" [ref=e1]"));
        let exact = matcher("Sign", false, false).unwrap();
        assert!(exact("Sign in") && !exact("sign in"));
    }

    #[test]
    fn find_refuses_an_empty_a_long_or_a_huge_query() {
        assert!(matcher("", false, true).err().unwrap().contains("empty"));
        // Compiled size: this one took ~33 s on a big snapshot before the size cap.
        let slow = matcher("(?:.?){1,1000}zz", true, true).err().unwrap();
        assert!(slow.contains("not a valid regex"), "{slow}");
        // 500 characters of plain text, the longest query, still compile.
        assert!(matcher(&"\u{110}".repeat(FIND_QUERY_MAX), false, true).is_ok());
        assert!(matcher(&"a".repeat(FIND_QUERY_MAX), true, true).is_ok());
        let long = "a".repeat(FIND_QUERY_MAX + 1);
        assert!(
            matcher(&long, false, true)
                .err()
                .unwrap()
                .contains("longer")
        );
        assert!(
            matcher("(a|", true, true)
                .err()
                .unwrap()
                .contains("not a valid regex")
        );
        let huge = matcher("(\\w{100}){100}", true, true).err().unwrap();
        assert!(huge.contains("not a valid regex"), "{huge}");
    }
}

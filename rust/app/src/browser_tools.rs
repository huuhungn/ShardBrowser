//! The browser tools ported from mcp/index.js (the list is rust/app/ported-browser-tools.json),
//! with `pageFor`, `challengeStatusForPage` and `updateChallengeStatus`. Each tool returns what
//! index.js passes to `text()`; errors carry Playwright's `<api>: ` prefix as the client adds it. The page functions
//! for `content`, `innerText` and `inputValue` are Playwright's `frames.ts` (Apache-2.0,
//! Copyright Microsoft Corporation; see vendor/playwright/NOTICE).

use crate::cdp::action::{Pointer, Progress};
use crate::cdp::input::Pad;
use crate::cdp::{self, browser::Browser, eval::Target, selector::Search};
use crate::checkpoint;
use crate::js::{self, prop, truthy};
use crate::lifecycle::{find_running, opt};
use crate::tools::{Api, profile_summary};
use serde_json::{Map, Value, json};
use std::sync::{Arc, LazyLock};
use std::time::Duration;
use tokio::time::Instant;

/// The browser tools this binary serves when `SHARDX_MCP_BROWSER=rust`.
pub static PORTED: LazyLock<Vec<String>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../ported-browser-tools.json"))
        .expect("ported-browser-tools.json is a JSON array of tool names")
});

/// `SHARDX_MCP_BROWSER=rust`: the ported browser tools run here and the others are refused;
/// anything else (default `node`) leaves every browser tool to mcp/index.js.
pub fn rust_mode() -> bool {
    std::env::var("SHARDX_MCP_BROWSER").is_ok_and(|v| v == "rust")
}

const TIMEOUT: u64 = 15000;
/// Playwright's default timeout for actions that take none.
const DEFAULT_TIMEOUT: u64 = 30000;

// The functions index.js and Playwright evaluate, as their source text.
const TITLE: &str = "() => document.title";
const CONTENT: &str = "() => {\n            let retVal = \"\";\n            if (document.doctype)\n              retVal = new XMLSerializer().serializeToString(document.doctype);\n            if (document.documentElement)\n              retVal += document.documentElement.outerHTML;\n            return retVal;\n          }";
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
const IS_VISIBLE: &str = "(injected, elements) => !!elements[0] && injected.elementState(elements[0], 'visible').matches";
/// `_elementState` for `isEnabled`/`isChecked`: throws where Playwright does (index.js turns
/// any error into false).
const ELEMENT_STATE: &str = r#"(injected, elements, state) => {
  const r = injected.elementState(elements[0], state);
  if (r.received === "error:notconnected") throw injected.createStacklessError("Element is not attached to the DOM");
  return r.matches;
}"#;

const ARIA_SNAPSHOT: &str =
    r#"(injected, elements) => injected.ariaSnapshot(elements[0], { mode: "default" })"#;

struct Ctx {
    profile: String,
    browser: Arc<Browser>,
    page: String,
}

impl Ctx {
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
            "(injected, elements) => !!elements[0] && injected.elementState(elements[0], 'visible').matches",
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
            &format!("/profiles/{}/verification-status", c.profile),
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
            api.call(reqwest::Method::POST, &format!("/profiles/{id}/stop"), None)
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
pub async fn run(api: &Api, tool: &str, a: Map<String, Value>) -> Result<Value, String> {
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
    let s = |k: &str| js::string(a.get(k));
    let profile = s("profile_id");
    let headless = tool == "browser_navigate" && truthy(a.get("headless"));
    let c = page_for(api, &profile, headless).await?;
    let first = |selector: &str| format!("{selector} >> nth=0");
    match tool {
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
        "browser_bounding_box" => bounding_box(&c, &first(&s("selector")))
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
        "browser_aria_snapshot" => {
            let selector = match a.get("selector").filter(|v| truthy(Some(v))) {
                Some(sel) => first(&js::string(Some(sel))),
                None => "body".to_owned(),
            };
            let r = c
                .locate(
                    "locator.ariaSnapshot",
                    &selector,
                    Search::Wait(DEFAULT_TIMEOUT),
                    ARIA_SNAPSHOT,
                    Value::Null,
                )
                .await?;
            Ok(r.unwrap_or_default())
        }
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
                let api = "locator.scrollIntoViewIfNeeded";
                let frame = c.main().map_err(|e| format!("{api}: {e}"))?;
                let t = c.target(&frame);
                let p = Progress::new(TIMEOUT);
                let el = p
                    .run(t.attached(&p, &first(&sel)))
                    .await
                    .map_err(|e| format!("{api}: {e}"))?;
                let r = t.scroll_to(&el, p.deadline()).await;
                c.browser.conn.spawn_send(
                    Some(&el.session),
                    "Runtime.releaseObject",
                    json!({ "objectId": el.object }),
                );
                r.map_err(|e| format!("{api}: {e}"))?;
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
                    t.set_files(&el, &files, dir.as_deref()).await
                })
                .await
            })
            .await?;
            Ok(json!(format!("set {} file(s) on {sel}", paths.len())))
        }
        _ => Err(format!("browser tool {tool} is not ported to Rust yet")),
    }
}

/// One server-side element action in the main frame (`frame.click(selector)` and the like):
/// its own progress, errors prefixed with the client API's name.
async fn act<T>(
    c: &Ctx,
    api: &str,
    body: impl AsyncFnOnce(&Target<'_>, &Progress) -> Result<T, String>,
) -> Result<T, String> {
    let frame = c.main().map_err(|e| format!("{api}: {e}"))?;
    let t = c.target(&frame);
    let p = Progress::new(TIMEOUT);
    p.run(body(&t, &p)).await.map_err(|e| format!("{api}: {e}"))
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

/// `locator.boundingBox()`: CRPage `getBoundingBox` on the first match, moved by the border box
/// of every iframe on the way (`_framePosition`).
async fn bounding_box(c: &Ctx, selector: &str) -> Result<Value, String> {
    let frame = c.main()?;
    let target = Target {
        browser: &c.browser,
        page: &c.page,
        frame: &frame,
    };
    let (element, to) = target.first_handle(selector, DEFAULT_TIMEOUT).await?;
    let there = Target {
        browser: &c.browser,
        page: &c.page,
        frame: &to.frame,
    };
    let (session, _) = there.world().await?;
    let Some(mut box_) = border_box(c, &session, &element).await? else {
        return Ok(Value::Null);
    };
    for (session, iframe) in &to.iframes {
        let Some(outer) = border_box(c, session, iframe).await? else {
            return Ok(Value::Null);
        };
        box_[0] += outer[0];
        box_[1] += outer[1];
    }
    let [x, y, width, height] = box_;
    Ok(json!({ "x": x, "y": y, "width": width, "height": height }))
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
            token: String::new(),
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
    fn ported_tools_are_browser_tools() {
        assert_eq!(PORTED.len(), 48);
        for tool in PORTED.iter() {
            assert!(!crate::tools::RUST_TOOLS.contains(&tool.as_str()), "{tool}");
        }
    }
}

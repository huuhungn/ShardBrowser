//! The browser tools ported from mcp/index.js (the list is rust/app/ported-browser-tools.json),
//! with `pageFor`, `challengeStatusForPage` and `updateChallengeStatus`. Each tool returns what
//! index.js passes to `text()`; errors carry Playwright's `<api>: ` prefix as the client adds it. The page functions
//! for `content`, `innerText` and `inputValue` are Playwright's `frames.ts` (Apache-2.0,
//! Copyright Microsoft Corporation; see vendor/playwright/NOTICE).

use crate::cdp::{self, browser::Browser, eval::Target, selector::Search};
use crate::checkpoint;
use crate::js::{self, truthy};
use crate::tools::Api;
use serde_json::{Map, Value, json};
use std::sync::{Arc, LazyLock};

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
    let title = c.title().await.unwrap_or_default();
    let body = c
        .locate(
            "locator.innerText",
            "body",
            Search::Wait(2000),
            INNER_TEXT,
            Value::Null,
        )
        .await
        .ok()
        .flatten()
        .map(|v| js::string(Some(&v)))
        .unwrap_or_default();
    let turnstile = c
        .locate(
            "locator.isVisible",
            "iframe[src*=\"challenges.cloudflare.com\"], .cf-turnstile >> nth=0",
            Search::Custom,
            "(injected, elements) => !!elements[0] && injected.elementState(elements[0], 'visible').matches",
            Value::Null,
        )
        .await
        .ok()
        .flatten()
        .is_some_and(|v| v == json!(true));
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

/// Runs a validated call of a ported browser tool.
pub async fn run(api: &Api, tool: &str, a: Map<String, Value>) -> Result<Value, String> {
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
        _ => Err(format!("browser tool {tool} is not ported to Rust yet")),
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

    #[test]
    fn ported_tools_are_browser_tools() {
        assert_eq!(PORTED.len(), 21);
        for tool in PORTED.iter() {
            assert!(!crate::tools::RUST_TOOLS.contains(&tool.as_str()), "{tool}");
        }
    }
}

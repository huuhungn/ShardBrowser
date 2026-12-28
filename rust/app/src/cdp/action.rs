//! Element actions as patchright-core 1.61.1 runs them: `Frame._retryWithProgressIfNotConnected`
//! (with patchright's closed-shadow fallback), `ElementHandle._retryAction`,
//! `_retryPointerAction`/`_performPointerAction` (actionability, scrolling, the clickable point,
//! the hit-target interceptor), `_fill`, `_selectOption`, `_setChecked`, `_setInputFiles`,
//! `_type`, `_press` and `FrameManager.waitForSignalsCreatedBy` (Apache-2.0, Copyright Microsoft
//! Corporation; see vendor/playwright/NOTICE). Every step is logged as Playwright logs it, for
//! the "Call log:" of an error.

use super::conn::Conn;
use super::eval::Target;
use super::input::Pad;
use super::selector::{format_call_log, retriable};
use serde_json::{Value, json};
use std::sync::Mutex;
use std::time::Duration;
use tokio::time::Instant;

/// A server-side `Progress`: the deadline of one API call and what it logged.
pub struct Progress {
    log: Mutex<Vec<String>>,
    deadline: Instant,
    timeout: u64,
}

impl Progress {
    pub fn new(timeout: u64) -> Progress {
        Progress::until(timeout, Instant::now() + Duration::from_millis(timeout))
    }

    fn until(timeout: u64, deadline: Instant) -> Progress {
        Progress {
            log: Mutex::default(),
            deadline,
            timeout,
        }
    }

    pub fn deadline(&self) -> Instant {
        self.deadline
    }

    pub fn log(&self, line: impl Into<String>) {
        self.log.lock().unwrap().push(line.into());
    }

    /// Runs `body` within the deadline; an error, or the timeout, gets the call log.
    pub async fn run<T>(&self, body: impl Future<Output = Result<T, String>>) -> Result<T, String> {
        let r = tokio::time::timeout_at(self.deadline, body).await;
        let log = || format_call_log(&self.log.lock().unwrap());
        match r {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => Err(format!("{e}{}", log())),
            Err(_) => Err(format!("Timeout {}ms exceeded.{}", self.timeout, log())),
        }
    }
}

/// Runs its closure when dropped unless disarmed: the clean-up Node does in `finally`, which must
/// also happen when the progress times out halfway through an action.
pub struct Defer<F: FnOnce()>(pub Option<F>);

impl<F: FnOnce()> Defer<F> {
    pub fn disarm(&mut self) {
        self.0 = None;
    }
}

impl<F: FnOnce()> Drop for Defer<F> {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

/// An element a selector resolved to: its frame, the session that owns it, its remote object,
/// and the out-of-process iframes on the way (session, iframe element), outermost first.
pub struct Element {
    pub frame: String,
    pub session: String,
    pub object: String,
    pub iframes: Vec<(String, String)>,
}

/// What a pointer action does once the element is ready, at the point it picked.
#[derive(Clone, Copy, PartialEq)]
pub enum Pointer {
    Click(&'static str, u32),
    Hover,
    MoveAndDown,
    MoveAndUp,
}

impl Pointer {
    fn name(self) -> &'static str {
        match self {
            Pointer::Click(_, 2) => "dblclick",
            Pointer::Click(..) => "click",
            Pointer::Hover => "hover",
            Pointer::MoveAndDown => "move and down",
            Pointer::MoveAndUp => "move and up",
        }
    }

    /// The interceptor's action type.
    fn hit(self) -> &'static str {
        match self {
            Pointer::Hover => "hover",
            Pointer::MoveAndUp => "drag",
            _ => "mouse",
        }
    }
}

/// The attempts `_retryAction` repeats.
enum Attempt<'a> {
    /// (what, wait for enabled, wait for navigations after it)
    Pointer(Pointer, bool, bool),
    Fill(&'a str),
    Select(&'a Value),
    ScrollIntoView,
}

const CHECK_STATES: &str =
    "async (injected, node, states) => injected.checkElementStates(node, states, true)";
const FILL: &str = r#"async (injected, node, value) => {
  const checkResult = await injected.checkElementStates(node, ["visible", "enabled", "editable"], true);
  if (checkResult) return checkResult;
  return injected.fill(node, value);
}"#;
const SELECT: &str = r#"async (injected, node, optionsToSelect) => {
  const checkResult = await injected.checkElementStates(node, ["visible", "enabled"], true);
  if (checkResult) return checkResult;
  return injected.selectOptions(node, optionsToSelect);
}"#;
const SCROLL_INTO_VIEW: &str = r#"(injected, node, options) => {
  if (node.nodeType === 1) node.scrollIntoView(options);
  return "done";
}"#;
const SETUP_HIT: &str = r#"(injected, node, { actionType, hitPoint, trial }) => injected.setupHitTargetInterceptor(node, actionType, hitPoint, trial)"#;
const FOCUS: &str = "(injected, node, reset) => injected.focusNode(node, reset)";
const CHECKED: &str = r#"(injected, node) => injected.elementState(node, "checked")"#;
const INPUT_FOR_FILES: &str = r#"(injected, node, { multiple, directoryUpload }) => {
  const element = injected.retarget(node, "follow-label");
  if (!element) return;
  if (element.tagName !== "INPUT") throw injected.createStacklessError("Node is not an HTMLInputElement");
  const inputElement = element;
  if (multiple && !inputElement.multiple && !inputElement.webkitdirectory) throw injected.createStacklessError("Non-multiple file input can only accept single file");
  if (directoryUpload && !inputElement.webkitdirectory) throw injected.createStacklessError("File input does not support directories, pass individual files instead");
  if (!directoryUpload && inputElement.webkitdirectory) throw injected.createStacklessError("[webkitdirectory] input requires passing a path to a directory");
  return inputElement;
}"#;
/// Whether `INPUT_FOR_FILES` lands on a file input; anything else has to be clicked for its picker.
const IS_FILE_INPUT: &str = r#"(injected, node) => {
  const element = injected.retarget(node, "follow-label");
  return !!element && element.tagName === "INPUT" && element.type === "file";
}"#;
/// How long a click may take to open the file picker: Chromium lets a page open one only within
/// 5 seconds of the click.
const CHOOSER_WAIT: Duration = Duration::from_secs(5);
/// How long the frames of a page get to answer that the picker is intercepted, or no longer is: one
/// that hangs must not hold up the upload or the calls after it.
const INTERCEPT_WAIT: Duration = Duration::from_secs(2);
/// The first match of the injected script's own search, logged as patchright logs it.
const PLAIN_LOG: &str = r#"function (selector) {
  let parsed;
  try {
    parsed = typeof selector === "string" ? this.parseSelector(selector) : selector;
  } catch (e) {
    return { parseError: e.message };
  }
  const elements = this.querySelectorAll(parsed, document);
  let log = "";
  if (elements.length > 1)
    log = "  locator resolved to " + elements.length + " elements. Proceeding with the first one: " + this.previewNode(elements[0]);
  else if (elements[0])
    log = "  locator resolved to " + this.previewNode(elements[0]);
  return { log, found: elements.length > 0 };
}"#;
const PLAIN_FIRST: &str = r#"function (selector) {
  const parsed = typeof selector === "string" ? this.parseSelector(selector) : selector;
  return this.querySelectorAll(parsed, document)[0] ?? null;
}"#;
const CUSTOM_LOG: &str = "(injected, elements) => ({ count: elements.length, preview: elements.length ? injected.previewNode(elements[0]) : '' })";

/// `_retryAction`'s waits between attempts.
const RETRY_WAITS: [u64; 5] = [0, 20, 100, 100, 500];

/// The result of an attempt that `_retryAction` retries, with the line it logs.
fn retry_reason(r: &Value) -> Option<String> {
    match r.as_str() {
        Some("error:notvisible") => return Some("  element is not visible".into()),
        Some("error:notinviewport") => return Some("  element is outside of the viewport".into()),
        Some("error:optionsnotfound") => return Some("  did not find some options".into()),
        Some("error:optionnotenabled") => {
            return Some("  option being selected is not enabled".into());
        }
        _ => {}
    }
    if let Some(d) = r.get("hitTargetDescription").and_then(Value::as_str) {
        return Some(format!("  {d} intercepts pointer events"));
    }
    r.get("missingState")
        .and_then(Value::as_str)
        .map(|s| format!("  element is not {s}"))
}

fn done(r: &Value) -> bool {
    r == "done"
}

impl Target<'_> {
    fn pad(&self) -> Pad<'_> {
        Pad {
            browser: self.browser,
            page: self.page,
        }
    }

    fn at<'b>(&'b self, frame: &'b str) -> Target<'b> {
        Target {
            browser: self.browser,
            page: self.page,
            frame,
        }
    }

    /// One `resolveInjectedForSelector` + search, the injected script's own first and then
    /// patchright's closed-shadow search: `None` while nothing matches.
    async fn find(&self, p: &Progress, selector: &str) -> Result<Option<Element>, String> {
        let Some(to) = self.resolve(selector).await? else {
            return Ok(None);
        };
        let there = self.at(&to.frame);
        let arg = [json!({ "value": to.selector })];
        let r = there
            .call_injected(PLAIN_LOG, &arg)
            .await?
            .unwrap_or_default();
        if let Some(e) = r.get("parseError") {
            return Err(e.as_str().unwrap_or_default().to_owned());
        }
        let object = if r["found"] == json!(true) {
            if let Some(line) = r["log"].as_str().filter(|l| !l.is_empty()) {
                p.log(line);
            }
            let h = there.call_injected_handle(PLAIN_FIRST, &arg).await?;
            h["objectId"]
                .as_str()
                .filter(|_| h["subtype"] == "node")
                .map(str::to_owned)
        } else {
            let found = there
                .search(&to.selector, true, false, CUSTOM_LOG, &Value::Null)
                .await?;
            let found = &found["value"];
            let count = found["count"].as_u64().unwrap_or(0);
            if count == 0 {
                return Ok(None);
            }
            let preview = found["preview"].as_str().unwrap_or_default();
            p.log(if count > 1 {
                format!(
                    "  locator resolved to {count} elements. Proceeding with the first one: JSHandle@{preview}"
                )
            } else {
                format!("  locator resolved to {preview}")
            });
            there.first_in(&to.selector).await?
        };
        let Some(object) = object else {
            return Ok(None);
        };
        let (session, _) = there.world().await?;
        Ok(Some(Element {
            frame: to.frame,
            session,
            object,
            iframes: to.iframes,
        }))
    }

    /// `JSHandle.dispose()`, sent before the call returns as Node writes it at once: a release
    /// sent later would land in the next tool call's CDP traffic.
    pub async fn release(&self, session: &str, object: &str) {
        let _ = self
            .browser
            .conn
            .send(
                Some(session),
                "Runtime.releaseObject",
                json!({ "objectId": object }),
            )
            .await;
    }

    /// `retryWithProgressAndTimeouts` around `find` until something matches.
    async fn wait_found(
        &self,
        p: &Progress,
        selector: &str,
        polls: &mut impl Iterator<Item = u64>,
    ) -> Result<Element, String> {
        loop {
            let wait = polls.next().unwrap_or(500);
            if wait > 0 {
                tokio::time::sleep(Duration::from_millis(wait)).await;
            }
            match self.find(p, selector).await {
                Ok(Some(el)) => return Ok(el),
                Ok(None) => {}
                Err(e) if retriable(&e) => {
                    if super::eval::context_lost(&e) {
                        self.forget_world();
                    }
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// `_retryWithProgressIfNotConnected(selector, action)`: `action` answers `None` for
    /// "error:notconnected", and the element is looked up again.
    pub async fn act<T, F, Fut>(&self, p: &Progress, selector: &str, action: F) -> Result<T, String>
    where
        F: Fn(Element) -> Fut,
        Fut: Future<Output = Result<Option<T>, String>>,
    {
        p.log(format!("waiting for {}", self.locator(selector).await));
        let mut polls = [0u64, 0, 20, 50, 100, 100, 500].into_iter();
        loop {
            let el = self.wait_found(p, selector, &mut polls).await?;
            let (conn, session, object) = (
                self.browser.conn.clone(),
                el.session.clone(),
                el.object.clone(),
            );
            let mut release = Defer(Some(move || {
                conn.spawn_send(
                    Some(&session),
                    "Runtime.releaseObject",
                    json!({ "objectId": object }),
                )
            }));
            let (session, object) = (el.session.clone(), el.object.clone());
            let r = action(el).await;
            release.disarm();
            self.release(&session, &object).await;
            match r {
                Ok(Some(v)) => return Ok(v),
                Ok(None) => p.log("element was detached from the DOM, retrying"),
                Err(e) if retriable(&e) || e == NOT_ATTACHED => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// The `locator._withElement` half of `scrollIntoViewIfNeeded`: waiting for an attached
    /// element.
    pub async fn attached(&self, p: &Progress, selector: &str) -> Result<Element, String> {
        p.log(format!("waiting for {}", self.locator(selector).await));
        let mut polls = [0u64, 0, 20, 50, 100, 100, 500].into_iter();
        self.wait_found(p, selector, &mut polls).await
    }

    /// `evaluateInUtility(fn, arg)` on an element: errors other than a script's own are
    /// "error:notconnected".
    async fn on(&self, el: &Element, function: &str, arg: Value) -> Result<Value, String> {
        let call = format!("function (node, arg) {{ return ({function})(this, node, arg); }}");
        let r = self
            .at(&el.frame)
            .call_injected(
                &call,
                &[json!({ "objectId": el.object }), json!({ "value": arg })],
            )
            .await;
        match r {
            Ok(v) => Ok(v.unwrap_or(Value::Null)),
            Err(e) if retriable(&e) || e.contains("belong to the same JavaScript world") => {
                Ok(json!("error:notconnected"))
            }
            Err(e) => Err(e),
        }
    }

    /// `_retryAction`.
    async fn retry_action(
        &self,
        p: &Progress,
        el: &Element,
        name: &str,
        attempt: Attempt<'_>,
    ) -> Result<Value, String> {
        let mut retry = 0;
        loop {
            if retry > 0 {
                p.log(format!("retrying {name} action"));
                let wait = RETRY_WAITS[(retry - 1).min(RETRY_WAITS.len() - 1)];
                if wait > 0 {
                    p.log(format!("  waiting {wait}ms"));
                    tokio::time::sleep(Duration::from_millis(wait)).await;
                }
            } else {
                p.log(format!("attempting {name} action"));
            }
            // shortcut: performActionPreChecks (waiting for a main-frame navigation in flight and
            // locator handlers) is not run; index.js registers no locator handlers.
            let r = match attempt {
                Attempt::Pointer(what, enabled, wait_after) => {
                    self.perform_pointer(p, el, what, enabled, wait_after, retry)
                        .await?
                }
                Attempt::Fill(value) => {
                    p.log("  waiting for element to be visible, enabled and editable");
                    let r = self.on(el, FILL, json!(value)).await?;
                    if r == "needsinput" {
                        if value.is_empty() {
                            self.pad().press("Delete", None).await?;
                        } else {
                            self.pad().insert_text(value).await?;
                        }
                        json!("done")
                    } else {
                        r
                    }
                }
                Attempt::Select(options) => {
                    p.log("  waiting for element to be visible and enabled");
                    let r = self.on(el, SELECT, options.clone()).await?;
                    if r.is_array() {
                        p.log("  selected specified option(s)");
                    }
                    r
                }
                Attempt::ScrollIntoView => {
                    p.log("  waiting for element to be stable");
                    let r = self.on(el, CHECK_STATES, json!(["stable"])).await?;
                    if r.is_null() {
                        self.scroll_into_view(el, None).await?
                    } else {
                        r
                    }
                }
            };
            retry += 1;
            match retry_reason(&r) {
                Some(line) => p.log(line),
                None => return Ok(r),
            }
        }
    }

    /// `node.scrollIntoView(options)` for the forced alignments, else
    /// `DOM.scrollIntoViewIfNeeded`.
    async fn scroll_into_view(
        &self,
        el: &Element,
        options: Option<Value>,
    ) -> Result<Value, String> {
        if let Some(options) = options {
            return self.on(el, SCROLL_INTO_VIEW, options).await;
        }
        let r = self
            .browser
            .conn
            .send(
                Some(&el.session),
                "DOM.scrollIntoViewIfNeeded",
                json!({ "objectId": el.object }),
            )
            .await;
        match r {
            Ok(_) => Ok(json!("done")),
            Err(e) if e.contains("Node does not have a layout object") => {
                Ok(json!("error:notvisible"))
            }
            Err(e) if e.contains("Node is detached from document") => {
                Ok(json!("error:notconnected"))
            }
            Err(e) => Err(e),
        }
    }

    /// `_performPointerAction` for attempt `retry`.
    async fn perform_pointer(
        &self,
        p: &Progress,
        el: &Element,
        what: Pointer,
        enabled: bool,
        wait_after: bool,
        retry: usize,
    ) -> Result<Value, String> {
        let forced = [
            None,
            Some(json!({ "block": "end", "inline": "end" })),
            Some(json!({ "block": "center", "inline": "center" })),
            Some(json!({ "block": "start", "inline": "start" })),
        ][retry % 4]
            .clone();
        let main = el.frame == self.frame;
        if !main {
            let _ = self.scroll_into_view(el, forced.clone()).await;
        }
        let states = if enabled {
            "visible, enabled and stable"
        } else {
            "visible and stable"
        };
        p.log(format!("  waiting for element to be {states}"));
        let list = if enabled {
            json!(["visible", "enabled", "stable"])
        } else {
            json!(["visible", "stable"])
        };
        let r = self.on(el, CHECK_STATES, list).await?;
        if !r.is_null() {
            return Ok(r);
        }
        p.log(format!("  element is {states}"));
        p.log("  scrolling into view if needed");
        let scrolled = self.scroll_into_view(el, forced).await?;
        if !done(&scrolled) {
            return Ok(scrolled);
        }
        p.log("  done scrolling");
        let (x, y) = match self.clickable_point(el).await? {
            Ok(point) => point,
            Err(e) => return Ok(json!(e)),
        };
        // roundPoint: two decimals, truncated as `(v * 100 | 0) / 100`.
        let round = |v: f64| f64::from((v * 100.0) as i32) / 100.0;
        let (x, y) = (round(x), round(y));
        // shortcut: in a child frame the hit point is not translated into the frame
        // (`_checkFrameIsHitTarget`); the interceptor still checks each event there.
        let hit_point = if main {
            json!({ "x": x, "y": y })
        } else {
            Value::Null
        };
        let there = self.at(&el.frame);
        let call = format!("function (node, arg) {{ return ({SETUP_HIT})(this, node, arg); }}");
        let handle = there
            .call_injected_handle(
                &call,
                &[
                    json!({ "objectId": el.object }),
                    json!({ "value": { "actionType": what.hit(), "hitPoint": hit_point, "trial": false } }),
                ],
            )
            .await;
        let handle = match handle {
            Ok(h) => h,
            Err(e) if retriable(&e) => return Ok(json!("error:notconnected")),
            Err(e) => return Err(e),
        };
        let Some(interceptor) = handle["objectId"].as_str().map(str::to_owned) else {
            return Ok(match handle["value"].as_str() {
                Some("error:notconnected") => json!("error:notconnected"),
                d => json!({ "hitTargetDescription": d.unwrap_or_default() }),
            });
        };
        let (conn, session, object) = (
            self.browser.conn.clone(),
            el.session.clone(),
            interceptor.clone(),
        );
        let mut cancel = Defer(Some(move || {
            conn.spawn_send(
                Some(&session),
                "Runtime.callFunctionOn",
                json!({ "functionDeclaration": "function () { this.stop(); }", "objectId": object }),
            );
            conn.spawn_send(
                Some(&session),
                "Runtime.releaseObject",
                json!({ "objectId": object }),
            );
        }));
        let before = self.signals();
        p.log(format!("  performing {} action", what.name()));
        let pad = self.pad();
        let acted = match what {
            Pointer::Click(button, count) => pad.click(x, y, button, count).await,
            Pointer::Hover => pad.move_to(x, y, 1, false).await,
            Pointer::MoveAndDown => match pad.move_to(x, y, 1, false).await {
                Ok(()) => pad.mouse_down("left", 1).await,
                e => e,
            },
            Pointer::MoveAndUp => match pad.move_to(x, y, 1, false).await {
                Ok(()) => pad.mouse_up("left", 1).await,
                e => e,
            },
        };
        let stopped = self
            .browser
            .conn
            .send(
                Some(&el.session),
                "Runtime.callFunctionOn",
                json!({ "functionDeclaration": "function () { return this.stop(); }", "objectId": interceptor, "returnByValue": true }),
            )
            .await;
        cancel.disarm();
        self.release(&el.session, &interceptor).await;
        acted?;
        let stopped = stopped
            .ok()
            .and_then(|r| r["result"].get("value").cloned())
            .unwrap_or_else(|| json!("done"));
        if !done(&stopped) {
            return Ok(stopped);
        }
        p.log(format!("  {} action done", what.name()));
        p.log("  waiting for scheduled navigations to finish");
        if wait_after {
            self.settle(p, before).await;
        }
        p.log("  navigations have finished");
        Ok(json!("done"))
    }

    /// `_clickablePoint`: the middle of the first content quad that is inside the viewport.
    async fn clickable_point(
        &self,
        el: &Element,
    ) -> Result<Result<(f64, f64), &'static str>, String> {
        let quads = self
            .browser
            .conn
            .send(
                Some(&el.session),
                "DOM.getContentQuads",
                json!({ "objectId": el.object }),
            )
            .await;
        let metrics = self
            .call_injected(
                "function () { return { width: innerWidth, height: innerHeight }; }",
                &[],
            )
            .await?
            .unwrap_or_default();
        let Ok(quads) = quads else {
            return Ok(Err("error:notvisible"));
        };
        let (mut dx, mut dy) = (0.0, 0.0);
        for (session, iframe) in &el.iframes {
            let Some([x, y]) = self.border_origin(session, iframe).await else {
                return Ok(Err("error:notvisible"));
            };
            (dx, dy) = (dx + x, dy + y);
        }
        let (w, h) = (
            metrics["width"].as_f64().unwrap_or(0.0),
            metrics["height"].as_f64().unwrap_or(0.0),
        );
        let quads: Vec<Vec<(f64, f64)>> = quads["quads"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|q| {
                let n: Vec<f64> = q
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_f64)
                    .collect();
                n.chunks(2).map(|c| (c[0] + dx, c[1] + dy)).collect()
            })
            .collect();
        if quads.is_empty() {
            return Ok(Err("error:notvisible"));
        }
        let area = |q: &[(f64, f64)]| {
            let mut a = 0.0;
            for i in 0..q.len() {
                let (p1, p2) = (q[i], q[(i + 1) % q.len()]);
                a += (p1.0 * p2.1 - p2.0 * p1.1) / 2.0;
            }
            f64::abs(a)
        };
        let inside = quads
            .iter()
            .map(|q| {
                q.iter()
                    .map(|&(x, y)| (x.max(0.0).min(w), y.max(0.0).min(h)))
                    .collect::<Vec<_>>()
            })
            .find(|q| area(q) > 0.99);
        let Some(quad) = inside else {
            return Ok(Err("error:notinviewport"));
        };
        let (mut x, mut y) = (0.0, 0.0);
        for (px, py) in &quad {
            x += px / 4.0;
            y += py / 4.0;
        }
        Ok(Ok((x, y)))
    }

    /// The top left of an iframe element's border box (`_framePosition`).
    async fn border_origin(&self, session: &str, iframe: &str) -> Option<[f64; 2]> {
        let model = self
            .browser
            .conn
            .send(
                Some(session),
                "DOM.getBoxModel",
                json!({ "objectId": iframe }),
            )
            .await
            .ok()?;
        let quad: Vec<f64> = model["model"]["border"]
            .as_array()?
            .iter()
            .filter_map(Value::as_f64)
            .collect();
        (quad.len() >= 8).then(|| {
            [
                quad[0].min(quad[2]).min(quad[4]).min(quad[6]),
                quad[1].min(quad[3]).min(quad[5]).min(quad[7]),
            ]
        })
    }

    /// What `waitForSignalsCreatedBy` watches: (navigations the main frame asked for, its
    /// navigations, its stopped loads).
    fn signals(&self) -> (u64, u64, u64) {
        self.browser.with(|s| {
            let p = s.pages.iter().find(|p| p.target_id == self.page);
            let main = p.and_then(|p| p.main());
            (
                p.map_or(0, |p| p.requested),
                main.map_or(0, |f| f.nav_seq),
                main.map_or(0, |f| f.stopped),
            )
        })
    }

    /// `inputActionEpilogue` and the signal barrier: a main-frame navigation the action asked
    /// for has committed, or its load stopped (cancelled, a download, no content).
    async fn settle(&self, p: &Progress, (requested, nav, stopped): (u64, u64, u64)) {
        let session = self.browser.with(|s| {
            s.pages
                .iter()
                .find(|p| p.target_id == self.page)
                .map(|p| p.session.clone())
        });
        if let Some(session) = session {
            let _ = self
                .browser
                .conn
                .send(Some(&session), "Page.enable", json!({}))
                .await;
        }
        if self.signals().0 == requested {
            return;
        }
        let url = self
            .browser
            .wait(Duration::from_secs(365 * 86400), |s| {
                let page = s.pages.iter().find(|p| p.target_id == self.page);
                let Some(main) = page.filter(|p| !p.closed).and_then(|p| p.main()) else {
                    return Some(None);
                };
                if main.nav_seq > nav {
                    return Some(Some(main.url.clone()));
                }
                (main.stopped > stopped).then_some(None)
            })
            .await
            .flatten();
        if let Some(url) = url {
            p.log(format!("  navigated to \"{url}\""));
        }
    }

    /// `frame.click/dblclick/hover(selector)` and the pointer half of `check`/`dragTo`.
    pub async fn pointer(
        &self,
        p: &Progress,
        el: &Element,
        what: Pointer,
        wait_after: bool,
    ) -> Result<Option<()>, String> {
        let enabled = matches!(what, Pointer::Click(..));
        let r = self
            .retry_action(
                p,
                el,
                what.name(),
                Attempt::Pointer(what, enabled, wait_after),
            )
            .await?;
        Ok(done(&r).then_some(()))
    }

    /// `_fill`.
    pub async fn fill(
        &self,
        p: &Progress,
        el: &Element,
        value: &str,
    ) -> Result<Option<()>, String> {
        p.log(format!("  fill(\"{value}\")"));
        let r = self
            .retry_action(p, el, "fill", Attempt::Fill(value))
            .await?;
        Ok(done(&r).then_some(()))
    }

    /// `_selectOption`: the values of the options it selected.
    pub async fn select(
        &self,
        p: &Progress,
        el: &Element,
        options: &Value,
    ) -> Result<Option<Value>, String> {
        let r = self
            .retry_action(p, el, "select option", Attempt::Select(options))
            .await?;
        Ok(r.is_array().then_some(r))
    }

    /// `ElementHandle.scrollIntoViewIfNeeded`: its own progress, as the client calls it with
    /// the time left.
    pub async fn scroll_to(&self, el: &Element, deadline: Instant) -> Result<(), String> {
        let left = deadline
            .saturating_duration_since(Instant::now())
            .as_millis() as u64;
        let p = Progress::until(left, deadline);
        p.run(async {
            let r = self
                .retry_action(&p, el, "scroll into view", Attempt::ScrollIntoView)
                .await?;
            if done(&r) {
                Ok(())
            } else {
                Err(NOT_ATTACHED.to_owned())
            }
        })
        .await
    }

    /// `_focus(resetSelectionIfNotFocused)`.
    pub async fn focus(&self, el: &Element, reset: bool) -> Result<Option<()>, String> {
        let reset = if reset { json!(true) } else { Value::Null };
        let r = self.on(el, FOCUS, reset).await?;
        Ok(done(&r).then_some(()))
    }

    /// `_type`.
    pub async fn type_into(
        &self,
        p: &Progress,
        el: &Element,
        text: &str,
        delay: Option<f64>,
    ) -> Result<Option<()>, String> {
        p.log(format!("elementHandle.type(\"{text}\")"));
        if self.focus(el, true).await?.is_none() {
            return Ok(None);
        }
        self.pad().type_text(text, delay).await?;
        Ok(Some(()))
    }

    /// `_press`, waiting for the navigations it starts.
    pub async fn press_on(
        &self,
        p: &Progress,
        el: &Element,
        key: &str,
    ) -> Result<Option<()>, String> {
        p.log(format!("elementHandle.press(\"{key}\")"));
        let before = self.signals();
        if self.focus(el, true).await?.is_none() {
            return Ok(None);
        }
        self.pad().press(key, None).await?;
        self.settle(p, before).await;
        Ok(Some(()))
    }

    /// `_setChecked(state)`.
    pub async fn set_checked(
        &self,
        p: &Progress,
        el: &Element,
        state: bool,
    ) -> Result<Option<()>, String> {
        let checked = async || {
            let r = self.on(el, CHECKED, Value::Null).await?;
            if r == "error:notconnected" || r["received"] == "error:notconnected" {
                return Err(NOT_ATTACHED.to_owned());
            }
            Ok::<_, String>((r["matches"] == json!(true), r["isRadio"] == json!(true)))
        };
        let (matches, radio) = checked().await?;
        if matches == state {
            return Ok(Some(()));
        }
        if !state && radio {
            return Err("Cannot uncheck radio button. Radio buttons can only be unchecked by selecting another radio button in the same group.".to_owned());
        }
        if self
            .pointer(p, el, Pointer::Click("left", 1), false)
            .await?
            .is_none()
        {
            return Ok(None);
        }
        if checked().await?.0 != state {
            return Err("Clicking the checkbox did not change its state".to_owned());
        }
        Ok(Some(()))
    }

    /// `_setInputFiles` on a file input. Any other element (an "Upload" button) is clicked, and the
    /// file picker it opens is answered with the files instead of showing.
    pub async fn set_files(
        &self,
        p: &Progress,
        el: &Element,
        paths: &[String],
        directory: Option<&str>,
    ) -> Result<Option<()>, String> {
        if paths.is_empty() && directory.is_none() {
            return self.set_input_files(el, paths, directory).await;
        }
        match self.on(el, IS_FILE_INPUT, Value::Null).await?.as_bool() {
            Some(true) => self.set_input_files(el, paths, directory).await,
            Some(false) => self.choose_files(p, el, paths, directory).await,
            None => Ok(None),
        }
    }

    /// `waitForEvent('filechooser')` around a click, then `fileChooser.setFiles`.
    async fn choose_files(
        &self,
        p: &Progress,
        el: &Element,
        paths: &[String],
        directory: Option<&str>,
    ) -> Result<Option<()>, String> {
        p.log("  not a file input, clicking it to open its file picker");
        // One call at a time: another one's picker must not get these files.
        let turn = self.browser.choosing.clone().lock_owned().await;
        // A button in an iframe can have a frame of another process open the picker.
        let mut sessions = self.browser.with(|s| s.sessions_of(self.page));
        if !sessions.contains(&el.session) {
            sessions.push(el.session.clone());
        }
        let (conn, on) = (self.browser.conn.clone(), sessions.clone());
        // Runs on a timeout too: left on, the picker would never open for the person using the
        // profile. The next call gets its turn once this is done.
        let _off = Defer(Some(move || {
            tokio::spawn(async move {
                intercept_picker(&conn, &on, false).await;
                drop(turn);
            });
        }));
        self.browser.with(|s| s.file_choosers.clear());
        intercept_picker(&self.browser.conn, &sessions, true).await;
        if self
            .pointer(p, el, Pointer::Click("left", 1), false)
            .await?
            .is_none()
        {
            return Ok(None);
        }
        let chooser = self
            .browser
            .wait(CHOOSER_WAIT, |s| {
                let page = s.pages.iter().find(|p| p.target_id == self.page)?;
                let ours = |c: &&Value| {
                    let frame = c["frameId"].as_str().unwrap_or_default();
                    page.click_reaches(&el.frame, frame)
                };
                s.file_choosers.iter().find(ours).cloned()
            })
            .await
            .ok_or("Clicking the element opened no file picker; point at the file input itself (input[type=file], hidden ones work too) or at the button that opens the picker")?;
        // `act` retries a lost element, which here would click the button again.
        match self.answer_chooser(&chooser, paths, directory).await {
            Ok(Some(())) => Ok(Some(())),
            Err(e) if !retriable(&e) && e != NOT_ATTACHED => Err(e),
            _ => Err("The page dropped its file input before the files were set; take a new snapshot and check whether the upload started".to_owned()),
        }
    }

    /// Sets the files on the input a `Page.fileChooserOpened` names.
    async fn answer_chooser(
        &self,
        chooser: &Value,
        paths: &[String],
        directory: Option<&str>,
    ) -> Result<Option<()>, String> {
        let Some(node) = chooser["backendNodeId"].as_i64() else {
            return Err("The page opened its picker with showOpenFilePicker, which cannot be answered with files; look for an input[type=file] on the page".to_owned());
        };
        let frame = chooser["frameId"].as_str().unwrap_or_default().to_owned();
        let (session, world) = self.at(&frame).world().await?;
        let resolved = self
            .browser
            .conn
            .send(
                Some(&session),
                "DOM.resolveNode",
                json!({ "backendNodeId": node, "executionContextId": world.context }),
            )
            .await?;
        let object = resolved["object"]["objectId"].as_str().unwrap_or_default();
        let (conn, s, o) = (
            self.browser.conn.clone(),
            session.clone(),
            object.to_owned(),
        );
        let _release = Defer(Some(move || {
            conn.spawn_send(Some(&s), "Runtime.releaseObject", json!({ "objectId": o }))
        }));
        let input = Element {
            frame,
            session,
            object: object.to_owned(),
            iframes: Vec::new(),
        };
        self.set_input_files(&input, paths, directory).await
    }

    /// `_setInputFiles` with local paths (`DOM.setFileInputFiles`) or, for none, an empty file
    /// list set in the page.
    async fn set_input_files(
        &self,
        el: &Element,
        paths: &[String],
        directory: Option<&str>,
    ) -> Result<Option<()>, String> {
        let there = self.at(&el.frame);
        let call =
            format!("function (node, arg) {{ return ({INPUT_FOR_FILES})(this, node, arg); }}");
        let input = there
            .call_injected_handle(
                &call,
                &[
                    json!({ "objectId": el.object }),
                    json!({ "value": { "multiple": paths.len() > 1, "directoryUpload": directory.is_some() } }),
                ],
            )
            .await;
        let input = match input {
            Ok(h) => h,
            Err(e) if retriable(&e) => return Ok(None),
            Err(e) => return Err(e),
        };
        let Some(input) = input["objectId"].as_str().map(str::to_owned) else {
            return Ok(None);
        };
        let input_el = Element {
            frame: el.frame.clone(),
            session: el.session.clone(),
            object: input.clone(),
            iframes: Vec::new(),
        };
        let r = if paths.is_empty() && directory.is_none() {
            self.on(
                &input_el,
                "(injected, node, files) => injected.setInputFiles(node, files)",
                json!([]),
            )
            .await
            .map(|_| ())
        } else {
            let files: Vec<&str> =
                directory.map_or_else(|| paths.iter().map(String::as_str).collect(), |d| vec![d]);
            let sent = self.browser.conn.send(
                Some(&el.session),
                "DOM.setFileInputFiles",
                json!({ "objectId": input, "files": files }),
            );
            if directory.is_some() {
                let input_event = self.on(
                    &input_el,
                    "(injected, node) => new Promise((fulfill) => node.addEventListener('input', fulfill, { once: true }))",
                    Value::Null,
                );
                // The listener goes out first, as in Node.
                let (_, sent) = tokio::join!(input_event, sent);
                sent.map(|_| ())
            } else {
                sent.await.map(|_| ())
            }
        };
        self.release(&el.session, &input).await;
        r.map(Some)
    }
}

/// `Page.setInterceptFileChooserDialog` on every session at once.
async fn intercept_picker(conn: &Conn, sessions: &[String], enabled: bool) {
    let sent = sessions.iter().map(|session| {
        conn.send(
            Some(session),
            "Page.setInterceptFileChooserDialog",
            json!({ "enabled": enabled }),
        )
    });
    let _ = tokio::time::timeout(INTERCEPT_WAIT, futures_util::future::join_all(sent)).await;
}

/// `throwElementIsNotAttached`, which `retryWithProgressAndTimeouts` retries.
const NOT_ATTACHED: &str = "Element is not attached to the DOM";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_reasons_follow_retry_action() {
        assert_eq!(
            retry_reason(&json!("error:notvisible")).unwrap(),
            "  element is not visible"
        );
        assert_eq!(
            retry_reason(&json!({ "missingState": "enabled" })).unwrap(),
            "  element is not enabled"
        );
        assert_eq!(
            retry_reason(&json!({ "hitTargetDescription": "<div id=\"cover\"></div>" })).unwrap(),
            "  <div id=\"cover\"></div> intercepts pointer events"
        );
        assert!(retry_reason(&json!("done")).is_none());
        assert!(retry_reason(&json!("error:notconnected")).is_none());
        assert!(retry_reason(&json!(["g"])).is_none());
    }

    #[tokio::test]
    async fn progress_appends_the_call_log() {
        let p = Progress::new(50);
        p.log("waiting for locator('#x')");
        let e = p
            .run(async { Err::<(), _>("Error: boom".to_owned()) })
            .await
            .unwrap_err();
        assert!(e.starts_with("Error: boom\nCall log:\n"), "{e}");
        let p = Progress::new(20);
        let e = p
            .run(std::future::pending::<Result<(), String>>())
            .await
            .unwrap_err();
        assert_eq!(e, "Timeout 20ms exceeded.");
    }
}

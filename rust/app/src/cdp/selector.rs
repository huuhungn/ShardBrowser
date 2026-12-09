//! Locators: Playwright selectors run by the vendored injected script in the isolated world.
//! The element search ports patchright 1.61.1's `_customFindElementsByParsed` (each selector
//! part queried from every scope element and from the closed shadow roots CDP reveals, then
//! sorted by tree position); the waiting loop ports Playwright's `_retryWithProgressIfNotConnected`
//! (Apache-2.0, Copyright Microsoft Corporation; see vendor/playwright/NOTICE).

use super::eval::{Target, context_lost};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::time::Instant;

/// patchright's search, run in the page with `this` = the InjectedScript.
pub(super) const FIND: &str = r#"
  const injected = this;
  const contains = (scope, node) => {
    for (let n = node; n; n = n.nodeType === 11 ? n.host : n.parentNode)
      if (n === scope) return true;
    return false;
  };
  const kids = (n) => Array.from(n.childNodes).filter((c) => !(c.nodeType === 3 && !c.data.trim()));
  const position = (el) => {
    const path = [];
    let n = el;
    while (n && n !== document) {
      let parent = n.parentNode;
      if (!parent) return [];
      const list = kids(parent);
      if (parent.nodeType === 11 && parent.host) parent = parent.host;
      path.unshift(list.indexOf(n));
      n = parent;
    }
    return path;
  };
  const customFind = (parsed) => {
    let scopes = [document];
    for (const part of parsed.parts) {
      const single = { parts: [part] };
      let elements = [];
      if (part.name === "nth") {
        const nth = Number(part.body);
        if (scopes.length == 0) return [];
        if (nth > scopes.length - 1 || nth < -(scopes.length - 1)) {
          if (parsed.capture !== void 0) throw new Error("Can't query n-th element in a request with the capture.");
          return [];
        }
        scopes = [scopes.at(nth)];
        continue;
      } else if (part.name === "internal:or") {
        elements = [...scopes, ...customFind(part.body.parsed)];
      } else if (part.name == "internal:and") {
        const anded = new Set(customFind(part.body.parsed));
        elements = scopes.filter((e) => anded.has(e));
      } else {
        for (const scope of scopes) {
          for (const root of closedRoots)
            if (contains(scope, root.host)) elements.push(...injected.querySelectorAll(single, root));
          elements.push(...injected.querySelectorAll(single, scope));
        }
      }
      const placed = elements.map((e) => ({ e, p: position(e) }));
      placed.sort((a, b) => {
        for (let i = 0; i < Math.max(a.p.length, b.p.length); i++) {
          const d = (a.p[i] ?? -1) - (b.p[i] ?? -1);
          if (d !== 0) return d;
        }
        return 0;
      });
      scopes = [...new Set(placed.map((x) => x.e))];
    }
    return scopes;
  };
  let parsed;
  try {
    parsed = typeof selector === "string" ? injected.parseSelector(selector) : selector;
  } catch (e) {
    return { parseError: e.message };
  }
  const elements = custom ? customFind(parsed) : injected.querySelectorAll(parsed, document);
"#;

/// Splits a selector at `internal:control=enter-frame` (Playwright's `splitSelectorByFrame`).
const SPLIT: &str = r#"function (selector) {
  let parsed;
  try {
    parsed = this.parseSelector(selector);
  } catch (e) {
    return { parseError: e.message };
  }
  const chunks = [];
  let parts = [];
  for (const part of parsed.parts) {
    if (part.name === "internal:control" && part.body === "enter-frame") {
      if (!parts.length) return { parseError: "Selector cannot start with entering frame, select the iframe first" };
      chunks.push({ parts });
      parts = [];
    } else parts.push(part);
  }
  if (!parts.length) return { parseError: "Selector cannot end with entering frame" };
  chunks.push({ parts });
  return { chunks };
}"#;

/// Where the last part of a selector runs: the frame its `enter-frame` steps lead to, and the
/// out-of-process iframe elements on the way there (session, object id), outermost first.
pub struct Resolved {
    pub frame: String,
    pub selector: Value,
    pub iframes: Vec<(String, String)>,
}

/// The state check of patchright's `waitForSelector`, with the line it logs. Run on the
/// injected script's own search first; `fallback` asks for a run on patchright's
/// closed-shadow search, whose `elements` then serve when the first finds nothing to attach to.
const WAIT_STATE: &str = r#"(injected, elements, { selector, state }) => {
  const parsed = typeof selector === "string" ? injected.parseSelector(selector) : selector;
  const found = injected.querySelectorAll(parsed, document);
  const element = found[0];
  const visible = element ? injected.utils.isElementVisible(element) : false;
  let log = "";
  if (found.length > 1)
    log = "  locator resolved to " + found.length + " elements. Proceeding with the first one: " + injected.previewNode(found[0]);
  else if (element)
    log = "  locator resolved to " + (visible ? "visible" : "hidden") + " " + injected.previewNode(element);
  if ({ attached: !!element, detached: !element, visible, hidden: !visible }[state]) return { done: true, log };
  if (element || state === "hidden" || state === "detached") return { done: false, log };
  const fallback = elements[0];
  if (!fallback) return { done: false, log, fallback: true };
  return { done: state !== "visible" || injected.utils.isElementVisible(fallback), log };
}"#;

/// What an action needs from the search.
#[derive(Clone, Copy, PartialEq)]
pub enum Search {
    /// `Frame.queryCount` / `_retryWithoutProgress`: patchright's search, no waiting.
    Custom,
    /// Waiting until something matches (`locator.first()` actions).
    Wait(u64),
    /// `evalOnSelectorAll`: the injected script's own `querySelectorAll`.
    Plain,
}

impl Target<'_> {
    /// Closed shadow roots in the document, as remote objects in the world (DOM.describeNode
    /// with `pierce`, as patchright does: page scripts never see this).
    async fn closed_roots(&self) -> Result<Vec<Value>, String> {
        let (session, world, document) = self.document().await?;
        let conn = &self.browser.conn;
        let described = conn
            .send(
                Some(&session),
                "DOM.describeNode",
                json!({ "objectId": document, "depth": -1, "pierce": true }),
            )
            .await?;
        fn collect(node: &Value, out: &mut Vec<i64>) {
            for root in node["shadowRoots"].as_array().into_iter().flatten() {
                if root["shadowRootType"] == "closed"
                    && let Some(id) = root["backendNodeId"].as_i64()
                {
                    out.push(id);
                }
                collect(root, out);
            }
            if node["nodeName"] != "IFRAME" {
                for child in node["children"].as_array().into_iter().flatten() {
                    collect(child, out);
                }
            }
        }
        let mut ids = Vec::new();
        collect(&described["node"], &mut ids);
        let mut roots = Vec::new();
        for id in ids {
            let r = conn
                .send(
                    Some(&session),
                    "DOM.resolveNode",
                    json!({ "backendNodeId": id, "executionContextId": world.context }),
                )
                .await?;
            if let Some(object) = r["object"]["objectId"].as_str() {
                roots.push(json!({ "objectId": object }));
            }
        }
        Ok(roots)
    }

    /// patchright's `resolveFrameForSelector`: `None` while a frame on the way is missing.
    pub async fn resolve(&self, selector: &str) -> Result<Option<Resolved>, String> {
        if !selector.contains("enter-frame") {
            return Ok(Some(Resolved {
                frame: self.frame.to_owned(),
                selector: json!(selector),
                iframes: Vec::new(),
            }));
        }
        let split = self
            .call_injected(SPLIT, &[json!({ "value": selector })])
            .await?
            .unwrap_or_default();
        if let Some(e) = split.get("parseError") {
            return Err(e.as_str().unwrap_or_default().to_owned());
        }
        let chunks = split["chunks"].as_array().cloned().unwrap_or_default();
        let Some((last, hops)) = chunks.split_last() else {
            return Ok(None);
        };
        let mut frame = self.frame.to_owned();
        let mut iframes = Vec::new();
        for hop in hops {
            let here = Target {
                browser: self.browser,
                page: self.page,
                frame: &frame,
            };
            let Some(element) = here.first_in(hop).await? else {
                return Ok(None);
            };
            let (session, _) = here.world().await?;
            let node = self
                .browser
                .conn
                .send(
                    Some(&session),
                    "DOM.describeNode",
                    json!({ "objectId": element }),
                )
                .await?;
            let child = node["node"]["frameId"].as_str().map(str::to_owned);
            let child_session = child.as_ref().and_then(|id| {
                self.browser.with(|s| {
                    s.pages
                        .iter()
                        .find(|p| p.target_id == self.page)
                        .and_then(|p| p.frame(id))
                        .map(|f| f.session.clone())
                })
            });
            match child {
                Some(child)
                    if child_session.is_some()
                        && matches!(
                            node["node"]["nodeName"].as_str(),
                            Some("IFRAME" | "FRAME")
                        ) =>
                {
                    // Box models of a same-process frame are already in its parent's viewport.
                    if child_session.as_deref() != Some(session.as_str()) {
                        iframes.push((session, element));
                    }
                    frame = child;
                }
                _ => return Ok(None),
            }
        }
        Ok(Some(Resolved {
            frame,
            selector: last.clone(),
            iframes,
        }))
    }

    /// The first element patchright's search finds, as a remote object.
    pub(super) async fn first_in(&self, selector: &Value) -> Result<Option<String>, String> {
        let roots = self.closed_roots().await?;
        let function = format!(
            "function (selector, custom, need, arg, ...closedRoots) {{{FIND}  return elements.length ? elements[0] : null;\n}}"
        );
        let mut args = vec![
            json!({ "value": selector }),
            json!({ "value": true }),
            json!({ "value": true }),
            json!({ "value": null }),
        ];
        args.extend(roots);
        let r = self.call_injected_handle(&function, &args).await?;
        match (r["objectId"].as_str(), r["subtype"].as_str()) {
            (Some(id), Some("node")) => Ok(Some(id.to_owned())),
            (Some(_), _) => {
                // `{ parseError }` comes back as an object: read it by value.
                let e = self
                    .call_injected(
                        &format!(
                            "function (selector, custom, need, arg) {{{FIND}  return null;\n}}"
                        ),
                        &[
                            json!({ "value": selector }),
                            json!({ "value": false }),
                            json!({ "value": false }),
                            json!({ "value": null }),
                        ],
                    )
                    .await?;
                Err(js_message(e.as_ref()))
            }
            _ => Ok(None),
        }
    }

    /// One search plus `action` = `(injected, elements, arg) => value` on what it found. A
    /// `Search::Wait` uses the injected script's own search first and patchright's only when
    /// that finds nothing, as `_retryWithProgressIfNotConnected` falls back to
    /// `_retryWithoutProgress`.
    async fn attempt(
        &self,
        selector: &Value,
        search: Search,
        action: &str,
        arg: &Value,
    ) -> Result<Value, String> {
        let need = matches!(search, Search::Wait(_));
        if need {
            let r = self.search(selector, false, true, action, arg).await?;
            if r.get("notFound").is_none() {
                return Ok(r);
            }
        }
        self.search(selector, search != Search::Plain, need, action, arg)
            .await
    }

    pub(super) async fn search(
        &self,
        selector: &Value,
        custom: bool,
        need: bool,
        action: &str,
        arg: &Value,
    ) -> Result<Value, String> {
        let roots = if custom {
            self.closed_roots().await?
        } else {
            Vec::new()
        };
        let function = format!(
            "function (selector, custom, need, arg, ...closedRoots) {{{FIND}  if (need && !elements.length) return {{ notFound: true }};\n  return {{ value: ({action})(injected, elements, arg) }};\n}}"
        );
        let mut args = vec![
            json!({ "value": selector }),
            json!({ "value": custom }),
            json!({ "value": need }),
            json!({ "value": arg }),
        ];
        args.extend(roots);
        Ok(self
            .call_injected(&function, &args)
            .await?
            .unwrap_or(Value::Null))
    }

    /// Runs `action` on the elements `selector` matches, waiting for one with `Search::Wait`.
    /// Errors are what Playwright puts after `<api>: `.
    pub async fn locate(
        &self,
        selector: &str,
        search: Search,
        action: &str,
        arg: Value,
    ) -> Result<Option<Value>, String> {
        let started = Instant::now();
        // Playwright's polling backoff between attempts.
        let mut delays = [0u64, 20, 50, 100, 100, 500].into_iter();
        let mut lost = 0;
        loop {
            // A navigation can take the world away mid-search: search again in the new document,
            // within the timeout (a few times for the searches that do not wait).
            let r = match self.search_once(selector, search, action, &arg).await {
                Err(e) if context_lost(&e) && (matches!(search, Search::Wait(_)) || lost < 5) => {
                    lost += 1;
                    self.forget_world();
                    json!({ "notFound": true, "lost": true })
                }
                r => r?,
            };
            if let Some(e) = r.get("parseError") {
                return Err(e.as_str().unwrap_or_default().to_owned());
            }
            if r.get("notFound").is_none() {
                return Ok(r.get("value").cloned());
            }
            let timeout = match search {
                Search::Wait(timeout) => timeout,
                _ if r.get("lost").is_some() => u64::MAX,
                _ => return Ok(None),
            };
            let delay = delays.next().unwrap_or(500);
            let left = Duration::from_millis(timeout).saturating_sub(started.elapsed());
            if left.is_zero() {
                return Err(format!(
                    "Timeout {timeout}ms exceeded.{}",
                    self.call_log(selector, "").await
                ));
            }
            tokio::time::sleep(Duration::from_millis(delay).min(left)).await;
        }
    }

    /// One frame resolution and search, `{ notFound }` when a frame on the way is missing.
    async fn search_once(
        &self,
        selector: &str,
        search: Search,
        action: &str,
        arg: &Value,
    ) -> Result<Value, String> {
        {
            let r = match self.resolve(selector).await? {
                Some(to) => {
                    let there = Target {
                        browser: self.browser,
                        page: self.page,
                        frame: &to.frame,
                    };
                    let r = there.attempt(&to.selector, search, action, arg).await;
                    if r.as_ref().is_err_and(|e| context_lost(e)) {
                        there.forget_world();
                    }
                    r?
                }
                // A frame on the way is missing: nothing matches.
                None if matches!(search, Search::Wait(_)) => json!({ "notFound": true }),
                None => {
                    let none = format!(
                        "function (arg) {{ return {{ value: ({action})(this, [], arg) }}; }}"
                    );
                    let value = self
                        .call_injected(&none, &[json!({ "value": arg })])
                        .await?;
                    value.unwrap_or_default()
                }
            };
            Ok(r)
        }
    }

    /// The first element (`ElementHandle` for CDP calls) with the frames it sits in, waiting
    /// for it.
    pub async fn first_handle(
        &self,
        selector: &str,
        timeout: u64,
    ) -> Result<(String, Resolved), String> {
        let started = Instant::now();
        let mut delays = [0u64, 20, 50, 100, 100, 500].into_iter();
        loop {
            let found = async {
                let Some(to) = self.resolve(selector).await? else {
                    return Ok::<Option<(String, Resolved)>, String>(None);
                };
                let there = Target {
                    browser: self.browser,
                    page: self.page,
                    frame: &to.frame,
                };
                let element = there.first_in(&to.selector).await;
                if element.as_ref().is_err_and(|e| context_lost(e)) {
                    there.forget_world();
                }
                Ok(element?.map(|e| (e, to)))
            };
            match found.await {
                Ok(Some(found)) => return Ok(found),
                Ok(None) => {}
                // Navigated mid-search: search again in the new document.
                Err(e) if context_lost(&e) => self.forget_world(),
                Err(e) => return Err(e),
            }
            let delay = delays.next().unwrap_or(500);
            let left = Duration::from_millis(timeout).saturating_sub(started.elapsed());
            if left.is_zero() {
                return Err(format!(
                    "Timeout {timeout}ms exceeded.{}",
                    self.call_log(selector, "").await
                ));
            }
            tokio::time::sleep(Duration::from_millis(delay).min(left)).await;
        }
    }

    /// `frame.waitForSelector(selector, { state, timeout })` as patchright runs it: the injected
    /// script's own search first, then, for `attached`/`visible`, its closed-shadow search
    /// (`__patchrightWaitForSelector`). Any error but a script's own, a closed page or a bad
    /// selector means "not yet" (`retryWithProgressAndBackoff`). `timeout` `None` waits forever
    /// (Playwright's 0).
    pub async fn wait_for_state(
        &self,
        selector: &str,
        state: &str,
        timeout: Option<f64>,
    ) -> Result<(), String> {
        let deadline = timeout.map(|t| Instant::now() + super::node_delay(t));
        let mut log = Vec::new();
        // `retryWithProgressAndBackoff`: steps over a fifth of the timeout are dropped.
        let mut scale = vec![20u64, 50, 100, 100, 500];
        while let (Some(&last), Some(t)) = (scale.last(), timeout)
            && last as f64 > t / 5.0
        {
            scale.pop();
        }
        let repeat = scale.last().copied().unwrap_or(0);
        // The first attempt runs at once; these are the waits after each.
        let mut delays = scale.into_iter();
        loop {
            let r = async {
                let Some(to) = self.resolve(selector).await? else {
                    // A frame on the way is missing: nothing there to be visible or attached.
                    let done = matches!(state, "hidden" | "detached");
                    return Ok(json!({ "value": { "done": done, "log": "" } }));
                };
                let there = Target {
                    browser: self.browser,
                    page: self.page,
                    frame: &to.frame,
                };
                let arg = json!({ "selector": to.selector, "state": state });
                let mut r = there
                    .attempt(&to.selector, Search::Plain, WAIT_STATE, &arg)
                    .await;
                if r.as_ref()
                    .is_ok_and(|r| r["value"]["fallback"] == json!(true))
                {
                    r = there
                        .attempt(&to.selector, Search::Custom, WAIT_STATE, &arg)
                        .await;
                }
                if r.as_ref().is_err_and(|e| context_lost(e)) {
                    there.forget_world();
                }
                r
            }
            .await;
            let timed_out = deadline.is_some_and(|d| Instant::now() >= d);
            match r {
                Ok(r) if !timed_out => {
                    if let Some(e) = r.get("parseError") {
                        return Err(e.as_str().unwrap_or_default().to_owned());
                    }
                    let v = &r["value"];
                    if let Some(line) = v["log"].as_str().filter(|l| !l.is_empty()) {
                        log.push(line.to_owned());
                    }
                    if v["done"] == json!(true) {
                        return Ok(());
                    }
                }
                Err(e) if !retriable(&e) => return Err(e),
                Err(e) if context_lost(&e) => self.forget_world(),
                _ => {}
            }
            let next = Instant::now() + Duration::from_millis(delays.next().unwrap_or(repeat));
            if let (Some(deadline), Some(t)) = (deadline, timeout)
                && deadline <= next
            {
                tokio::time::sleep_until(deadline).await;
                let suffix = if state == "attached" {
                    String::new()
                } else {
                    format!(" to be {state}")
                };
                let mut lines = vec![format!(
                    "waiting for {}{suffix}",
                    self.locator(selector).await
                )];
                lines.extend(log);
                return Err(format!(
                    "Timeout {}ms exceeded.{}",
                    crate::js::string(Some(&json!(t))),
                    format_call_log(&lines)
                ));
            }
            tokio::time::sleep_until(next).await;
        }
    }

    /// The selector as Playwright prints it in a call log.
    pub(super) async fn locator(&self, selector: &str) -> String {
        let locator = self
            .call_injected(
                "function (selector) { try { return this.utils.asLocator('javascript', selector); } catch { return selector; } }",
                &[json!({ "value": selector })],
            )
            .await
            .ok()
            .flatten();
        locator
            .as_ref()
            .and_then(Value::as_str)
            .unwrap_or(selector)
            .to_owned()
    }

    /// The "Call log:" Playwright appends to a timeout: the locator it waited for.
    async fn call_log(&self, selector: &str, suffix: &str) -> String {
        format_call_log(&[format!(
            "waiting for {}{suffix}",
            self.locator(selector).await
        )])
    }
}

/// Errors `retryWithProgressAndBackoff` polls through: not a script's own exception, a closed
/// page or connection, or a bad selector (those come back as values).
pub(super) fn retriable(e: &str) -> bool {
    context_lost(e) || e.starts_with("Protocol error") || e == "Frame was detached"
}

fn js_message(v: Option<&Value>) -> String {
    v.and_then(|v| v.get("parseError"))
        .and_then(Value::as_str)
        .unwrap_or("Element not found")
        .to_owned()
}

/// Playwright's `compressCallLog` (with `findRepeatedSubsequences`) and the client's
/// `formatCallLog`: the lines after an error message, repeats folded into `N × `, each dimmed
/// when Node's `colors` package would colour them.
pub fn format_call_log(lines: &[String]) -> String {
    static COLORS: std::sync::LazyLock<bool> =
        std::sync::LazyLock::new(|| node_colors(|k| std::env::var(k).ok()));
    call_log(lines, *COLORS)
}

fn call_log(lines: &[String], colors: bool) -> String {
    if lines.iter().all(String::is_empty) {
        return String::new();
    }
    let mut out = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let (mut count, mut len) = (1, 1);
        for p in 1..=lines.len() - i {
            let mut k = 1;
            while i + p * k <= lines.len() && lines[i + p * (k - 1)..i + p * k] == lines[i..i + p] {
                k += 1;
            }
            k -= 1;
            if k > 1 && k * p > count * len {
                (count, len) = (k, p);
            }
        }
        let count_prefix = format!("{count} \u{d7} ");
        for (j, line) in lines[i..i + len].iter().enumerate() {
            let indent = &line[..line.len() - line.trim_start().len()];
            let prefix = format!("  {indent}");
            out.push(if count > 1 && j == 0 {
                format!("{prefix}{count_prefix}{}", line.trim())
            } else if count > 1 {
                let pad = " ".repeat(count_prefix.chars().count() - 2);
                format!("{prefix}{pad}- {}", line.trim())
            } else {
                format!("{prefix}- {}", line.trim())
            });
        }
        i += len * count;
    }
    let out: Vec<String> = if colors {
        out.iter().map(|l| format!("[2m{l}[22m")).collect()
    } else {
        out
    };
    format!(
        "
Call log:
{}
",
        out.join(
            "
"
        )
    )
}

/// `colors.supportsColor()` of the `colors` package patchright bundles, called without a stream:
/// only the environment decides, never whether stdout is a terminal.
// shortcut: Node command-line flags such as --no-color are not read; the server never gets them.
fn node_colors(env: impl Fn(&str) -> Option<String>) -> bool {
    let force = env("FORCE_COLOR").map(|v| v.is_empty() || v.trim().parse::<i64>() != Ok(0));
    if force == Some(false) {
        return false;
    }
    // Windows 10 1511 or later, which every supported Windows is.
    if cfg!(windows) {
        return true;
    }
    let forced = force == Some(true);
    if env("CI").is_some() {
        return ["TRAVIS", "CIRCLECI", "APPVEYOR", "GITLAB_CI"]
            .iter()
            .any(|k| env(k).is_some())
            || env("CI_NAME").as_deref() == Some("codeship")
            || forced;
    }
    if let Some(v) = env("TEAMCITY_VERSION") {
        let mut parts = v.split('.');
        let major = parts.next().unwrap_or("");
        let nine = major == "9"
            && parts.next().is_some_and(|m| {
                let m = m.trim_start_matches('0');
                !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit())
            });
        return nine || (major.len() >= 2 && major.bytes().all(|b| b.is_ascii_digit()));
    }
    if matches!(
        env("TERM_PROGRAM").as_deref(),
        Some("iTerm.app" | "Hyper" | "Apple_Terminal")
    ) {
        return true;
    }
    let term = env("TERM").unwrap_or_default().to_ascii_lowercase();
    if term.ends_with("-256")
        || term.ends_with("-256color")
        || ["screen", "xterm", "vt100", "rxvt"]
            .iter()
            .any(|p| term.starts_with(p))
        || ["color", "ansi", "cygwin", "linux"]
            .iter()
            .any(|p| term.contains(p))
    {
        return true;
    }
    env("COLORTERM").is_some() || forced
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn call_log_matches_playwright() {
        let line = ["waiting for locator('#missing').first()".to_owned()];
        assert_eq!(
            call_log(&line, true),
            "\nCall log:\n\u{1b}[2m  - waiting for locator('#missing').first()\u{1b}[22m\n"
        );
        assert_eq!(
            call_log(&line, false),
            "\nCall log:\n  - waiting for locator('#missing').first()\n"
        );
        assert_eq!(format_call_log(&[]), "");
        let hidden = "  locator resolved to hidden <div id=\"h\">x</div>";
        let mut lines = vec!["waiting for locator('#h') to be visible".to_owned()];
        lines.extend(std::iter::repeat_n(hidden.to_owned(), 5));
        assert_eq!(
            call_log(&lines, true),
            "\nCall log:\n\u{1b}[2m  - waiting for locator('#h') to be visible\u{1b}[22m\n\u{1b}[2m    5 \u{d7} locator resolved to hidden <div id=\"h\">x</div>\u{1b}[22m\n"
        );
        let pair = ["a", "  b", "a", "  b"].map(str::to_owned);
        assert_eq!(
            call_log(&pair, true),
            "\nCall log:\n\u{1b}[2m  2 \u{d7} a\u{1b}[22m\n\u{1b}[2m      - b\u{1b}[22m\n"
        );
    }

    #[test]
    fn colors_follow_the_colors_package() {
        let with = |vars: &[(&str, &str)]| {
            let vars: Vec<(String, String)> = vars
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect();
            node_colors(move |k| vars.iter().find(|(n, _)| n == k).map(|(_, v)| v.clone()))
        };
        assert!(!with(&[("FORCE_COLOR", "0"), ("TERM", "xterm")]));
        if cfg!(windows) {
            assert!(with(&[("CI", "true")]));
            return;
        }
        assert!(!with(&[("CI", "true"), ("TERM", "xterm")]));
        assert!(with(&[("CI", "true"), ("FORCE_COLOR", "1")]));
        assert!(with(&[("CI", "1"), ("GITLAB_CI", "1")]));
        assert!(with(&[("TERM", "xterm-256color")]));
        assert!(with(&[("COLORTERM", "truecolor")]));
        assert!(!with(&[("TERM", "dumb")]));
        assert!(!with(&[]));
    }
}

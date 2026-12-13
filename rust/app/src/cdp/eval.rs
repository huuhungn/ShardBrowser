//! Evaluation in a frame's isolated world through Playwright's utility script, and the
//! injected script that runs selectors there. Ported from Playwright's `javascript.ts`,
//! `crExecutionContext.ts` and `frames.ts` as patchright 1.66.0 ships them (Apache-2.0,
//! Copyright Microsoft Corporation; see vendor/playwright/NOTICE and SOURCE.md).

use super::browser::{self, Browser, World};
use crate::js;
use base64::Engine;
use serde_json::{Map, Value, json};
use std::sync::LazyLock;
use std::time::Duration;
use tokio::time::Instant;

const UTILITY_SOURCE: &str = include_str!("../../vendor/playwright/utilityScriptSource.js");
const INJECTED_SOURCE: &str = include_str!("../../vendor/playwright/injectedScriptSource.js");

/// `ExecutionContext._utilityScript()`, byte for byte: error stacks point into it.
static UTILITY_WRAPPER: LazyLock<String> = LazyLock::new(|| {
    format!(
        "\n      (() => {{\n        \n        const module = {{}};\n        {UTILITY_SOURCE}\n        return new (module.exports.UtilityScript())(this, false);\n      }})();"
    )
});

/// `FrameExecutionContext.injectedScript()` with the options CRPage gives it.
static INJECTED_WRAPPER: LazyLock<String> = LazyLock::new(|| {
    let options = r#"{"isUnderTest":false,"sdkLanguage":"javascript","testIdAttributeName":"data-testid","stableRafCount":1,"browserName":"chromium","shouldPrependErrorPrefix":false,"isUtilityWorld":true,"customEngines":[]}"#;
    format!(
        "\n        (() => {{\n        \n        const module = {{}};\n        {INJECTED_SOURCE}\n        return new (module.exports.InjectedScript())(globalThis, {options});\n        }})();\n      "
    )
});

/// A frame's isolated world, created on first use per document.
pub struct Target<'a> {
    pub browser: &'a Browser,
    pub page: &'a str,
    pub frame: &'a str,
}

/// Errors that mean the world went away with its document: make a new one and retry.
pub fn context_lost(e: &str) -> bool {
    e.contains("Cannot find context with specified id")
        || e.contains("Execution context was destroyed")
        || e.contains("Cannot find object with id")
        || e.contains("Inspected target navigated or closed")
        || e.contains("Could not find node with given id")
        || e.contains("No frame with given id found")
}

/// `getExceptionMessage` from crProtocolHelper.ts.
pub fn exception_message(details: &Value) -> String {
    if let Some(ex) = details.get("exception") {
        if let Some(d) = ex.get("description").and_then(Value::as_str) {
            return d.to_owned();
        }
        return js::string(ex.get("value"));
    }
    let mut message = details["text"].as_str().unwrap_or_default().to_owned();
    for cf in details["stackTrace"]["callFrames"]
        .as_array()
        .into_iter()
        .flatten()
    {
        let name = cf["functionName"].as_str().filter(|n| !n.is_empty());
        message += &format!(
            "\n    at {} ({}:{}:{})",
            name.unwrap_or("<anonymous>"),
            cf["url"].as_str().unwrap_or_default(),
            cf["lineNumber"],
            cf["columnNumber"]
        );
    }
    message
}

impl Target<'_> {
    fn session(&self) -> Result<(String, u64, Option<World>), String> {
        self.browser.with(|s| {
            let page = s
                .pages
                .iter()
                .find(|p| p.target_id == self.page && !p.closed)
                .ok_or_else(|| super::conn::CLOSED.to_owned())?;
            let frame = page
                .frame(self.frame)
                .ok_or_else(|| "Frame was detached".to_owned())?;
            Ok((frame.session.clone(), frame.doc_seq, frame.world.clone()))
        })
    }

    /// The world's context id and utility script, created when missing.
    pub async fn world(&self) -> Result<(String, World), String> {
        let (session, doc_seq, world) = self.session()?;
        if let Some(world) = world {
            return Ok((session, world));
        }
        let conn = &self.browser.conn;
        let created = conn
            .send(
                Some(&session),
                "Page.createIsolatedWorld",
                json!({ "frameId": self.frame, "grantUniveralAccess": true, "worldName": self.browser.world_name() }),
            )
            .await?;
        let context = created["executionContextId"].as_i64().unwrap_or_default();
        let utility = self.raw_handle(&session, context, &UTILITY_WRAPPER).await?;
        let world = World {
            context,
            utility,
            injected: None,
        };
        self.browser
            .with(|s| browser::set_world(s, self.page, self.frame, doc_seq, world.clone()));
        Ok((session, world))
    }

    /// Drops the frame's world, whatever its context: the next use makes a new one.
    pub fn forget_world(&self) {
        self.browser
            .with(|s| browser::forget_world(s, self.page, self.frame));
    }

    /// The world's InjectedScript object.
    pub async fn injected(&self) -> Result<(String, World, String), String> {
        let (session, mut world) = self.world().await?;
        if let Some(injected) = world.injected.clone() {
            return Ok((session, world, injected));
        }
        let injected = self
            .raw_handle(&session, world.context, &INJECTED_WRAPPER)
            .await?;
        world.injected = Some(injected.clone());
        let doc_seq = self.session()?.1;
        self.browser
            .with(|s| browser::set_world(s, self.page, self.frame, doc_seq, world.clone()));
        Ok((session, world, injected))
    }

    async fn raw_handle(
        &self,
        session: &str,
        context: i64,
        source: &str,
    ) -> Result<String, String> {
        let r = self
            .browser
            .conn
            .send(
                Some(session),
                "Runtime.evaluate",
                json!({ "expression": source, "contextId": context }),
            )
            .await?;
        if let Some(details) = r.get("exceptionDetails") {
            return Err(exception_message(details));
        }
        Ok(r["result"]["objectId"]
            .as_str()
            .unwrap_or_default()
            .to_owned())
    }

    /// Runs `f` against the world, again in a fresh world when the old one went away.
    async fn retry<T, F, Fut>(&self, f: F) -> Result<T, String>
    where
        F: Fn() -> Fut,
        Fut: std::future::Future<Output = Result<T, (String, Option<i64>)>>,
    {
        let mut last = String::new();
        for _ in 0..3 {
            match f().await {
                Ok(v) => return Ok(v),
                Err((e, Some(context))) if context_lost(&e) => {
                    self.browser
                        .with(|s| browser::drop_world(s, self.page, self.frame, context));
                    last = e;
                }
                Err((e, _)) => return Err(e),
            }
        }
        Err(last)
    }

    /// `evaluateExpression(context, expression, { returnByValue: true, isFunction })` with the
    /// argument list a client call with no argument has: the serialized result, `None` for
    /// `undefined`.
    pub async fn evaluate(
        &self,
        expression: &str,
        is_function: bool,
    ) -> Result<Option<Value>, String> {
        let expression = normalize(expression);
        self.retry(|| async {
            let (session, world) = self.world().await.map_err(|e| (e, None))?;
            let r = self
                .browser
                .conn
                .send(
                    Some(&session),
                    "Runtime.callFunctionOn",
                    json!({
                        "functionDeclaration": format!(
                            r#"(utilityScript, ...handles) => utilityScript.evaluate({is_function}, true, {}, [{{"v":"undefined"}}], handles)"#,
                            json!(expression)
                        ),
                        "objectId": world.utility,
                        "arguments": [{ "objectId": world.utility }],
                        "returnByValue": true,
                        "awaitPromise": true,
                        "userGesture": true,
                    }),
                )
                .await
                .map_err(|e| (e, Some(world.context)))?;
            if let Some(details) = r.get("exceptionDetails") {
                return Err((exception_message(details), None));
            }
            Ok(r["result"].get("value").cloned())
        })
        .await
    }

    /// Calls `function` with `this` = the InjectedScript and the given arguments (CDP
    /// `CallArgument`s), returning its value.
    pub async fn call_injected(
        &self,
        function: &str,
        args: &[Value],
    ) -> Result<Option<Value>, String> {
        self.retry(|| async {
            let (session, world, injected) = self.injected().await.map_err(|e| (e, None))?;
            let r = self
                .browser
                .conn
                .send(
                    Some(&session),
                    "Runtime.callFunctionOn",
                    json!({
                        "functionDeclaration": function,
                        "objectId": injected,
                        "arguments": args,
                        "returnByValue": true,
                        "awaitPromise": true,
                    }),
                )
                .await
                .map_err(|e| (e, Some(world.context)))?;
            if let Some(details) = r.get("exceptionDetails") {
                return Err((exception_message(details), None));
            }
            Ok(r["result"].get("value").cloned())
        })
        .await
    }

    /// `call_injected` returning the RemoteObject itself (`returnByValue: false`).
    pub async fn call_injected_handle(
        &self,
        function: &str,
        args: &[Value],
    ) -> Result<Value, String> {
        self.retry(|| async {
            let (session, world, injected) = self.injected().await.map_err(|e| (e, None))?;
            let r = self
                .browser
                .conn
                .send(
                    Some(&session),
                    "Runtime.callFunctionOn",
                    json!({ "functionDeclaration": function, "objectId": injected, "arguments": args, "awaitPromise": true }),
                )
                .await
                .map_err(|e| (e, Some(world.context)))?;
            if let Some(details) = r.get("exceptionDetails") {
                return Err((exception_message(details), None));
            }
            Ok(r["result"].clone())
        })
        .await
    }

    /// `document` in the world as a remote object id (patchright's initial selector scope).
    pub async fn document(&self) -> Result<(String, World, String), String> {
        let (session, world) = self.world().await?;
        let r = self
            .browser
            .conn
            .send(
                Some(&session),
                "Runtime.evaluate",
                json!({ "expression": "document", "serializationOptions": { "serialization": "idOnly" }, "contextId": world.context }),
            )
            .await?;
        let id = r["result"]["objectId"]
            .as_str()
            .unwrap_or_default()
            .to_owned();
        Ok((session, world, id))
    }
}

/// `page.waitForFunction`'s poller (Playwright's `_waitForFunctionExpression` with
/// `isFunction: false` and rAF polling) without the injected script: it runs in the main world,
/// where the page could see a script Playwright adds there. `abort` also settles `result`, so
/// the call that awaits it returns.
const POLL_RAF: &str = r#"function (expression) {
  const raf = globalThis.requestAnimationFrame;
  let fulfill, reject, aborted = false;
  const result = new Promise((f, r) => { fulfill = f; reject = r; });
  const next = () => {
    if (aborted) return;
    try {
      const success = globalThis.eval(expression);
      if (success) { fulfill(); return; }
      raf.call(globalThis, next);
    } catch (e) { reject(e); }
  };
  next();
  return { result, abort: () => { aborted = true; fulfill(); } };
}"#;

impl Target<'_> {
    /// `page.waitForFunction(expression, undefined, { timeout })` on the main frame: `Ok(true)`
    /// once the expression is truthy, `Ok(false)` on timeout (`None` = no timeout). A world
    /// lost to a navigation is polled again 100 ms later, as `retryWithProgressAndTimeouts([100])`.
    pub async fn wait_for_function(
        &self,
        expression: &str,
        deadline: Option<Instant>,
    ) -> Result<bool, String> {
        let expression = normalize(expression);
        let conn = &self.browser.conn;
        loop {
            let (session, ..) = self.session()?;
            let global = conn
                .send(
                    Some(&session),
                    "Runtime.evaluate",
                    json!({ "expression": "globalThis", "serializationOptions": { "serialization": "idOnly" } }),
                )
                .await;
            let attempt = async {
                let global = global?;
                let global = global["result"]["objectId"].as_str().unwrap_or_default();
                let handle = conn
                    .send(
                        Some(&session),
                        "Runtime.callFunctionOn",
                        json!({ "functionDeclaration": POLL_RAF, "objectId": global, "arguments": [{ "value": expression }] }),
                    )
                    .await?;
                if let Some(details) = handle.get("exceptionDetails") {
                    return Err(exception_message(details));
                }
                let handle = handle["result"]["objectId"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                let settled = conn.send(
                    Some(&session),
                    "Runtime.callFunctionOn",
                    json!({ "functionDeclaration": "function () { return this.result; }", "objectId": handle, "awaitPromise": true, "returnByValue": true }),
                );
                let r = match deadline {
                    None => Some(settled.await),
                    Some(d) => tokio::time::timeout_at(d, settled).await.ok(),
                };
                let Some(r) = r else {
                    conn.spawn_send(
                        Some(&session),
                        "Runtime.callFunctionOn",
                        json!({ "functionDeclaration": "function () { this.abort(); }", "objectId": handle }),
                    );
                    conn.spawn_send(
                        Some(&session),
                        "Runtime.releaseObject",
                        json!({ "objectId": handle }),
                    );
                    return Ok(false);
                };
                conn.spawn_send(
                    Some(&session),
                    "Runtime.releaseObject",
                    json!({ "objectId": handle }),
                );
                let r = r?;
                match r.get("exceptionDetails") {
                    Some(details) => Err(exception_message(details)),
                    None => Ok(true),
                }
            };
            match attempt.await {
                Err(e) if context_lost(&e) => {
                    let wait = Instant::now() + Duration::from_millis(100);
                    if deadline.is_some_and(|d| d <= wait) {
                        tokio::time::sleep_until(deadline.unwrap_or(wait)).await;
                        return Ok(false);
                    }
                    tokio::time::sleep_until(wait).await;
                }
                r => return r,
            }
        }
    }
}

/// `normalizeEvaluationExpression` for what index.js passes: a string, or a function's source.
fn normalize(expression: &str) -> String {
    let e = js::trim(expression);
    let is_function = e.starts_with("function") && e[8..].starts_with([' ', '(', '\t', '\n'])
        || e.starts_with("async")
            && js::trim(&e[5..]).starts_with("function")
            && js::trim(&e[5..])[8..].starts_with([' ', '(', '\t', '\n']);
    if is_function {
        format!("({e})")
    } else {
        e.to_owned()
    }
}

/// index.js `text(result === undefined ? "undefined" : result)` for an evaluation result.
pub fn text_of(serialized: Option<&Value>) -> Result<String, String> {
    match serialized {
        Some(Value::String(s)) => Ok(s.clone()),
        Some(v) => match to_json(v)? {
            Some(v) => Ok(js::stringify(&js::js_order(v), true)),
            None => Ok("undefined".to_owned()),
        },
        None => Ok("undefined".to_owned()),
    }
}

/// `JSON.stringify` of what `parseEvaluationResultValue` makes of a serialized value: `None`
/// is `undefined`. A `ref` is an object seen before (the serializer numbers arrays and objects
/// from 1 in the order it enters them): shared objects print again, and only a cycle fails, with
/// V8's message.
pub fn to_json(v: &Value) -> Result<Option<Value>, String> {
    let mut json = Json::default();
    json.number(v);
    json.walk(v, String::new())
}

#[derive(Default)]
struct Json<'a> {
    /// The arrays and objects in the order the serializer numbered them.
    refs: Vec<&'a Value>,
    /// The objects being written: (object, constructor, how its parent reached it).
    path: Vec<(&'a Value, &'static str, String)>,
}

/// An array index key, which V8 orders first.
fn index_key(k: &str) -> Option<u32> {
    k.parse::<u32>()
        .ok()
        .filter(|n| *n != u32::MAX && n.to_string() == k)
}

// shortcut: only arrays and objects are numbered and walked; `m`/`s` (Map/Set, sent only with
// `extendedSerialization`) are not handled. Add them with the first caller that turns that option on.
/// A serialized array (`["a", item...]`) or object (`["o", key, value, ...]`): its tag and the rest.
fn tagged(v: &Value) -> Option<(&str, &[Value])> {
    let Value::Array(items) = v else { return None };
    match items.split_first()? {
        (Value::String(tag), rest) if tag == "a" || tag == "o" => Some((tag, rest)),
        _ => None,
    }
}

impl<'a> Json<'a> {
    fn number(&mut self, v: &'a Value) {
        if let Some((_, rest)) = tagged(v) {
            self.refs.push(v);
            rest.iter().for_each(|item| self.number(item));
        }
    }

    fn walk(&mut self, v: &'a Value, via: String) -> Result<Option<Value>, String> {
        if let Some((tag, rest)) = tagged(v) {
            if tag == "a" {
                self.path.push((v, "Array", via));
                let mut out = Vec::with_capacity(rest.len());
                for (i, item) in rest.iter().enumerate() {
                    out.push(
                        self.walk(item, format!("index {i}"))?
                            .unwrap_or(Value::Null),
                    );
                }
                self.path.pop();
                return Ok(Some(Value::Array(out)));
            }
            self.path.push((v, "Object", via));
            let mut order: Vec<(&str, &Value)> = Vec::new();
            for pair in rest.as_chunks::<2>().0 {
                let key = pair[0].as_str().unwrap_or_default();
                if key == "__proto__" {
                    continue;
                }
                // Later duplicates of a key overwrite it in place, as assignment does.
                match order.iter().position(|(k, _)| *k == key) {
                    Some(i) => order[i] = (key, &pair[1]),
                    None => order.push((key, &pair[1])),
                }
            }
            order.sort_by_key(|(k, _)| index_key(k).map_or(u64::MAX, u64::from));
            let mut out = Map::new();
            for (key, value) in order {
                // V8 names element keys by index.
                let via = index_key(key)
                    .map_or_else(|| format!("property '{key}'"), |i| format!("index {i}"));
                if let Some(v) = self.walk(value, via)? {
                    out.insert(key.to_owned(), v);
                }
            }
            self.path.pop();
            return Ok(Some(Value::Object(out)));
        }
        let Value::Object(o) = v else {
            return Ok(Some(v.clone()));
        };
        let field = |k: &str| o.get(k);
        if let Some(v) = field("v") {
            return Ok(match v.as_str() {
                Some("null" | "NaN" | "Infinity" | "-Infinity") => Some(Value::Null),
                Some("-0") => Some(json!(0)),
                _ => None,
            });
        }
        if let Some(id) = field("ref").and_then(Value::as_u64) {
            let Some(target) = usize::try_from(id)
                .ok()
                .and_then(|id| self.refs.get(id.wrapping_sub(1)))
                .copied()
            else {
                return Ok(None);
            };
            if let Some(at) = self
                .path
                .iter()
                .position(|(p, ..)| std::ptr::eq(*p, target))
            {
                return Err(self.circular(at, &via));
            }
            return self.walk(target, via);
        }
        if let Some(d) = field("d") {
            // `new Date(null)` is the epoch.
            return Ok(Some(
                d.as_str()
                    .map_or_else(|| json!("1970-01-01T00:00:00.000Z"), |d| json!(d)),
            ));
        }
        if let Some(u) = field("u") {
            return Ok(Some(u.clone()));
        }
        if field("bi").is_some() {
            return Err("Do not know how to serialize a BigInt".to_owned());
        }
        if field("e").is_some() || field("r").is_some() || field("ab").is_some() {
            return Ok(Some(json!({})));
        }
        if let Some(ta) = field("ta") {
            return typed_array(ta).map(Some);
        }
        // An exposed binding's function: `JSON.stringify` skips it.
        if field("fn").is_some() {
            return Ok(None);
        }
        Ok(Some(v.clone()))
    }

    /// V8's `CircularStructureMessageBuilder` text, for the cycle from `path[at]` back to it.
    fn circular(&self, at: usize, closing: &str) -> String {
        let mut m = format!(
            "Converting circular structure to JSON\n    --> starting at object with constructor '{}'",
            self.path[at].1
        );
        let line = |(_, ctor, via): &(&Value, &str, String)| {
            format!("\n    |     {via} -> object with constructor '{ctor}'")
        };
        let middle = &self.path[at + 1..];
        if middle.len() > 3 {
            for step in &middle[..2] {
                m += &line(step);
            }
            m += "\n    |     ...";
            m += &line(&middle[middle.len() - 1]);
        } else {
            for step in middle {
                m += &line(step);
            }
        }
        m + &format!("\n    --- {closing} closes the circle")
    }
}

fn typed_array(ta: &Value) -> Result<Value, String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(ta["b"].as_str().unwrap_or_default())
        .unwrap_or_default();
    fn le<const N: usize>(bytes: &[u8], f: impl Fn([u8; N]) -> f64) -> Vec<f64> {
        bytes.as_chunks::<N>().0.iter().map(|c| f(*c)).collect()
    }
    let numbers: Vec<f64> = match ta["k"].as_str().unwrap_or_default() {
        "i8" => bytes.iter().map(|&b| b as i8 as f64).collect(),
        "ui8" | "ui8c" => bytes.iter().map(|&b| b as f64).collect(),
        "i16" => le(&bytes, |c| i16::from_le_bytes(c) as f64),
        "ui16" => le(&bytes, |c| u16::from_le_bytes(c) as f64),
        "i32" => le(&bytes, |c| i32::from_le_bytes(c) as f64),
        "ui32" => le(&bytes, |c| u32::from_le_bytes(c) as f64),
        "f32" => le(&bytes, |c| f32::from_le_bytes(c) as f64),
        "f64" => le(&bytes, f64::from_le_bytes),
        _ => return Err("Do not know how to serialize a BigInt".to_owned()),
    };
    let mut out = Map::new();
    for (i, n) in numbers.into_iter().enumerate() {
        let v = if n.is_finite() { json!(n) } else { Value::Null };
        out.insert(i.to_string(), v);
    }
    Ok(Value::Object(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn results_read_as_index_js_prints_them() {
        let t = |v: Value| text_of(Some(&v)).unwrap();
        assert_eq!(text_of(None).unwrap(), "undefined");
        assert_eq!(t(json!(3)), "3");
        assert_eq!(t(json!("later")), "later");
        assert_eq!(t(json!({"v": "NaN"})), "null");
        assert_eq!(t(json!({"v": "-0"})), "0");
        assert_eq!(t(json!({"v": "undefined"})), "undefined");
        assert_eq!(
            t(json!({"d": "2020-01-02T03:04:05.000Z"})),
            "\"2020-01-02T03:04:05.000Z\""
        );
        let obj =
            json!(["o", "b", {"v": "undefined"}, "2", 1, "a", ["a", {"v": "undefined"}, true]]);
        assert_eq!(
            t(obj),
            "{\n  \"2\": 1,\n  \"a\": [\n    null,\n    true\n  ]\n}"
        );
        assert_eq!(
            text_of(Some(&json!({"bi": "1"}))).unwrap_err(),
            "Do not know how to serialize a BigInt"
        );
        assert_eq!(
            t(json!({"ta": {"b": "AQI=", "k": "ui8"}})),
            "{\n  \"0\": 1,\n  \"1\": 2\n}"
        );
        // `const x = {a: 1}; [x, x]`: shared, not circular.
        let shared = json!(["a", ["o", "a", 1], {"ref": 2}]);
        assert_eq!(
            js::stringify(&to_json(&shared).unwrap().unwrap(), false),
            r#"[{"a":1},{"a":1}]"#
        );
        // `const o = {a: {}}; o.a.b = o`.
        let cycle = json!(["o", "a", ["o", "b", {"ref": 1}]]);
        assert_eq!(
            text_of(Some(&cycle)).unwrap_err(),
            "Converting circular structure to JSON\n    --> starting at object with constructor 'Object'\n    |     property 'a' -> object with constructor 'Object'\n    --- property 'b' closes the circle"
        );
        // An exposed binding's function has no JSON form.
        assert_eq!(
            t(json!({"fn": "f00000000000000000000000000000000"})),
            "undefined"
        );
        // Numbers run in pre-order over every array and object, the empty object standing for a
        // toJSON function included: 1 outer, 2 and 3 the first sibling, 4 and 5 the toJSON one.
        let sibling = json!(["a", ["o", "x", ["o"]], ["o", "toJSON", ["o"]], {"ref": 3}, {"ref": 4}, {"ref": 5}]);
        assert_eq!(
            js::stringify(&to_json(&sibling).unwrap().unwrap(), false),
            r#"[{"x":{}},{"toJSON":{}},{},{"toJSON":{}},{}]"#
        );
        let selfref = json!(["a", {"ref": 1}]);
        assert_eq!(
            text_of(Some(&selfref)).unwrap_err(),
            "Converting circular structure to JSON\n    --> starting at object with constructor 'Array'\n    --- index 0 closes the circle"
        );
    }

    #[test]
    fn wrappers_keep_the_line_numbers_stacks_show() {
        // `this.global.eval(expression)` is line 412 of the utility wrapper, as in Node's stacks.
        let line = UTILITY_WRAPPER
            .lines()
            .position(|l| l.contains("let result = this.global.eval(expression);"))
            .unwrap();
        assert_eq!(line + 1, 412);
        assert_eq!(
            normalize(" function () { return 1 } "),
            "(function () { return 1 })"
        );
        assert_eq!(normalize("() => 1"), "() => 1");
        assert_eq!(normalize("1 + 2"), "1 + 2");
    }
}

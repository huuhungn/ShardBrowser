//! Evaluation in a frame's isolated world through Playwright's utility script, and the
//! injected script that runs selectors there. Ported from Playwright's `javascript.ts`,
//! `crExecutionContext.ts` and `frames.ts` as patchright 1.61.1 ships them (Apache-2.0,
//! Copyright Microsoft Corporation; see vendor/playwright/NOTICE and SOURCE.md).

use super::browser::{self, Browser, World};
use crate::js;
use base64::Engine;
use serde_json::{Map, Value, json};
use std::sync::LazyLock;

const UTILITY_SOURCE: &str = include_str!("../../vendor/playwright/utilityScriptSource.js");
const INJECTED_SOURCE: &str = include_str!("../../vendor/playwright/injectedScriptSource.js");

/// `ExecutionContext._utilityScript()`, byte for byte: error stacks point into it.
static UTILITY_WRAPPER: LazyLock<String> = LazyLock::new(|| {
    format!(
        "\n      (() => {{\n        \n        const module = {{}};\n        {UTILITY_SOURCE}\n        return new (module.exports.UtilityScript())(globalThis, false);\n      }})();"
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
fn context_lost(e: &str) -> bool {
    e.contains("Cannot find context with specified id")
        || e.contains("Execution context was destroyed")
        || e.contains("Cannot find object with id")
        || e.contains("Inspected target navigated or closed")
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
                        "functionDeclaration": "(utilityScript, ...args) => utilityScript.evaluate(...args)",
                        "objectId": world.utility,
                        "arguments": [
                            { "objectId": world.utility },
                            { "value": is_function },
                            { "value": true },
                            { "value": expression },
                            { "value": 1 },
                            { "value": { "v": "undefined" } },
                        ],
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
/// is `undefined`.
pub fn to_json(v: &Value) -> Result<Option<Value>, String> {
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
    if field("ref").is_some() {
        return Err("Converting circular structure to JSON".to_owned());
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
    if let Some(Value::Array(items)) = field("a") {
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            out.push(to_json(item)?.unwrap_or(Value::Null));
        }
        return Ok(Some(Value::Array(out)));
    }
    if let Some(Value::Array(entries)) = field("o") {
        let mut out = Map::new();
        for entry in entries {
            let key = entry["k"].as_str().unwrap_or_default();
            if key == "__proto__" {
                continue;
            }
            if let Some(v) = to_json(&entry["v"])? {
                out.insert(key.to_owned(), v);
            }
        }
        return Ok(Some(Value::Object(out)));
    }
    Ok(Some(v.clone()))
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
        let obj = json!({"o": [{"k": "b", "v": {"v": "undefined"}}, {"k": "2", "v": 1}, {"k": "a", "v": {"a": [{"v": "undefined"}, true], "id": 2}}], "id": 1});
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
    }

    #[test]
    fn wrappers_keep_the_line_numbers_stacks_show() {
        // `this.global.eval(expression)` is line 303 of the utility wrapper, as in Node's stacks.
        let line = UTILITY_WRAPPER
            .lines()
            .position(|l| l.contains("let result = this.global.eval(expression);"))
            .unwrap();
        assert_eq!(line + 1, 303);
        assert_eq!(
            normalize(" function () { return 1 } "),
            "(function () { return 1 })"
        );
        assert_eq!(normalize("() => 1"), "() => 1");
        assert_eq!(normalize("1 + 2"), "1 + 2");
    }
}

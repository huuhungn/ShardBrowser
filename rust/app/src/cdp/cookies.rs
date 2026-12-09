//! `browserContext.cookies/addCookies/clearCookies` of the default context: the client's
//! `SetNetworkCookie` validator, `rewriteCookies` and CRBrowserContext's `Storage.*` calls from
//! patchright-core 1.61.1 (Apache-2.0, Copyright Microsoft Corporation; see
//! vendor/playwright/NOTICE).

use super::browser::Browser;
use crate::js::{self, truthy};
use serde_json::{Map, Value, json};

/// `ctx.cookies()`.
pub async fn get(b: &Browser) -> Result<Value, String> {
    let r = b.conn.send(None, "Storage.getCookies", json!({})).await?;
    let list = r["cookies"].as_array().cloned().unwrap_or_default();
    let cookies = list.iter().map(|c| {
        let mut copy = json!({
            "name": c["name"],
            "value": c["value"],
            "domain": c["domain"],
            "path": c["path"],
            "expires": c["expires"],
            "httpOnly": c["httpOnly"],
            "secure": c["secure"],
            "sameSite": c.get("sameSite").cloned().unwrap_or(json!("Lax")),
        });
        if let Some(pk) = c.get("partitionKey").filter(|v| truthy(Some(v))) {
            copy["_crHasCrossSiteAncestor"] = pk["hasCrossSiteAncestor"].clone();
            copy["partitionKey"] = pk["topLevelSite"].clone();
        }
        copy
    });
    Ok(Value::Array(cookies.collect()))
}

/// `typeof` as the validator reports it.
fn type_of(v: &Value) -> &'static str {
    match v {
        Value::String(_) => "string",
        Value::Number(_) => "number",
        Value::Bool(_) => "boolean",
        _ => "object",
    }
}

/// `scheme.SetNetworkCookie` at `path`: the known keys that are not `undefined`, in order.
fn validate(c: &Value, path: &str) -> Result<Map<String, Value>, String> {
    let Some(obj) = c.as_object().or(c.as_array().map(|_| &*EMPTY)) else {
        return Err(match c {
            Value::Null => format!("{path}: expected object, got null"),
            v => format!("{path}: expected object, got {}", type_of(v)),
        });
    };
    let mut out = Map::new();
    let fields: [(&str, &str, bool); 11] = [
        ("name", "string", false),
        ("value", "string", false),
        ("url", "string", true),
        ("domain", "string", true),
        ("path", "string", true),
        ("expires", "float", true),
        ("httpOnly", "boolean", true),
        ("secure", "boolean", true),
        ("sameSite", "enum", true),
        ("partitionKey", "string", true),
        ("_crHasCrossSiteAncestor", "boolean", true),
    ];
    for (key, kind, optional) in fields {
        let at = format!("{path}.{key}");
        let Some(v) = obj.get(key) else {
            if optional {
                continue;
            }
            return Err(format!("{at}: expected {kind}, got undefined"));
        };
        let ok = match kind {
            "string" => v.is_string(),
            "float" => v.is_number(),
            "boolean" => v.is_boolean(),
            _ => matches!(v.as_str(), Some("Strict" | "Lax" | "None")),
        };
        if !ok {
            return Err(if kind == "enum" {
                format!("{at}: expected one of (Strict|Lax|None)")
            } else {
                format!("{at}: expected {kind}, got {}", type_of(v))
            });
        }
        out.insert(key.to_owned(), v.clone());
    }
    Ok(out)
}

static EMPTY: std::sync::LazyLock<Map<String, Value>> = std::sync::LazyLock::new(Map::new);

/// `rewriteCookies` + `toChromiumCookie`.
fn rewrite(mut c: Map<String, Value>) -> Result<Value, String> {
    let has = |c: &Map<String, Value>, k: &str| truthy(c.get(k));
    let name = js::string(c.get("name"));
    if !(has(&c, "url") || has(&c, "domain") && has(&c, "path")) {
        return Err("Cookie should have a url or a domain/path pair".into());
    }
    if has(&c, "url") && has(&c, "domain") {
        return Err("Cookie should have either url or domain".into());
    }
    if has(&c, "url") && has(&c, "path") {
        return Err("Cookie should have either url or path".into());
    }
    let expires = c.get("expires").and_then(Value::as_f64).unwrap_or(0.0);
    if expires != 0.0 && (expires < 0.0 && expires != -1.0 || expires > 253402300799.0) {
        return Err("Cookie should have a valid expires, only -1 or a positive number for the unix timestamp in seconds is allowed".into());
    }
    if has(&c, "url") {
        let url = js::string(c.get("url"));
        if url == "about:blank" {
            return Err(format!("Blank page can not have cookie \"{name}\""));
        }
        if url.starts_with("data:") {
            return Err(format!("Data URL page can not have cookie \"{name}\""));
        }
        let u = reqwest::Url::parse(&url).map_err(|_| "Invalid URL".to_owned())?;
        let path = u.path();
        c.insert("domain".into(), json!(u.host_str().unwrap_or("")));
        c.insert(
            "path".into(),
            json!(&path[..path.rfind('/').map_or(0, |i| i + 1)]),
        );
        c.insert("secure".into(), json!(u.scheme() == "https"));
    }
    let mut out = Map::new();
    for key in [
        "name", "value", "url", "domain", "path", "expires", "httpOnly", "secure", "sameSite",
    ] {
        if let Some(v) = c.get(key) {
            out.insert(key.to_owned(), v.clone());
        }
    }
    if has(&c, "partitionKey") {
        let cross = c.get("_crHasCrossSiteAncestor").cloned();
        out.insert(
            "partitionKey".into(),
            json!({ "topLevelSite": c["partitionKey"], "hasCrossSiteAncestor": cross.unwrap_or(json!(true)) }),
        );
    }
    Ok(Value::Object(out))
}

/// The `Storage.setCookies` list for `ctx.addCookies(cookies)`; errors follow
/// `browserContext.addCookies: `.
pub fn to_set(cookies: &[Value]) -> Result<Vec<Value>, String> {
    let checked = cookies
        .iter()
        .enumerate()
        .map(|(i, c)| validate(c, &format!("cookies[{i}]")))
        .collect::<Result<Vec<_>, _>>()?;
    checked.into_iter().map(rewrite).collect()
}

/// `ctx.addCookies(cookies)`.
pub async fn add(b: &Browser, cookies: &[Value]) -> Result<(), String> {
    let list = to_set(cookies)?;
    b.conn
        .send(None, "Storage.setCookies", json!({ "cookies": list }))
        .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn add_cookies_validates_and_rewrites_like_playwright() {
        let got = to_set(&[
            json!({ "name": "a", "value": "1", "url": "https://h.test/p/q?x", "extra": 1 }),
            json!({ "name": "b", "value": "2", "domain": "h", "path": "/", "partitionKey": "https://t" }),
        ])
        .unwrap();
        assert_eq!(
            got[0],
            json!({ "name": "a", "value": "1", "url": "https://h.test/p/q?x", "domain": "h.test", "path": "/p/", "secure": true })
        );
        assert_eq!(
            got[1]["partitionKey"],
            json!({ "topLevelSite": "https://t", "hasCrossSiteAncestor": true })
        );
        let err = |c: Value| to_set(&[c]).unwrap_err();
        assert_eq!(
            err(json!({ "name": "a", "value": "1" })),
            "Cookie should have a url or a domain/path pair"
        );
        assert_eq!(
            err(json!({ "value": "1" })),
            "cookies[0].name: expected string, got undefined"
        );
        assert_eq!(err(json!(null)), "cookies[0]: expected object, got null");
        assert_eq!(
            err(json!({ "name": "a", "value": "1", "sameSite": "lax", "url": "http://h/" })),
            "cookies[0].sameSite: expected one of (Strict|Lax|None)"
        );
        assert_eq!(
            err(json!({ "name": "a", "value": "1", "url": "about:blank" })),
            "Blank page can not have cookie \"a\""
        );
        assert_eq!(
            err(json!({ "name": "a", "value": "1", "url": "http://h/", "expires": -5 })),
            "Cookie should have a valid expires, only -1 or a positive number for the unix timestamp in seconds is allowed"
        );
    }
}

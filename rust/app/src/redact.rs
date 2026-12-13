//! Masks secrets in the URLs a tool result echoes to the client. Only the returned text changes:
//! the URLs sent to the browser are never touched.

use regex_lite::Regex;
use serde_json::Value;
use std::sync::LazyLock;

/// The tools whose results carry page, request or tab URLs.
const URL_TOOLS: &[&str] = &[
    "safe_open_url",
    "challenge_status",
    "wait_for_human_verification",
    "devtools_context",
    "record_profile_traffic",
    "browser_navigate",
    "browser_current_url",
    "browser_back",
    "browser_forward",
    "browser_reload",
    "browser_links",
    "browser_frames",
    "browser_wait_for_url",
    "browser_wait_for_response",
    "browser_wait_for_download",
    "browser_list_tabs",
    "browser_open_tab",
    "browser_switch_tab",
    "browser_capture_stop",
];

/// Query and fragment parameter names whose values are masked (compared case-insensitively).
const SENSITIVE: &[&str] = &[
    "access_token",
    "id_token",
    "refresh_token",
    "code",
    "state",
    "token",
    "auth",
    "sig",
    "signature",
    "password",
    "passwd",
    "key",
    "api_key",
    "apikey",
    "secret",
    "session",
    "sessionid",
];

static URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"[A-Za-z][A-Za-z0-9+.\-]*://[^\s"'<>\\]+"#).expect("valid regex")
});

/// `result` with the URLs in it masked, when `tool` returns URLs; any other tool's is unchanged.
pub fn result(tool: &str, result: Result<Value, String>) -> Result<Value, String> {
    if !URL_TOOLS.contains(&tool) {
        return result;
    }
    match result {
        Ok(v) => Ok(value(v)),
        Err(e) => Err(text(&e)),
    }
}

fn value(v: Value) -> Value {
    match v {
        Value::String(s) => Value::String(text(&s)),
        Value::Array(items) => Value::Array(items.into_iter().map(value).collect()),
        Value::Object(map) => Value::Object(map.into_iter().map(|(k, v)| (k, value(v))).collect()),
        other => other,
    }
}

/// Masks every URL in `text`, which may be a bare URL, JSON or a sentence.
fn text(text: &str) -> String {
    URL.replace_all(text, |m: &regex_lite::Captures| url(&m[0]))
        .into_owned()
}

/// Masks the values of the sensitive parameters in a URL's query and fragment, keeping every
/// other byte as it was. A fragment is read as parameters only when it has an `=`
/// (`#access_token=...`).
fn url(url: &str) -> String {
    let (rest, fragment) = match url.split_once('#') {
        Some((rest, fragment)) => (rest, Some(fragment)),
        None => (url, None),
    };
    let mut out = String::with_capacity(url.len());
    match rest.split_once('?') {
        Some((path, query)) => {
            out.push_str(path);
            out.push('?');
            out.push_str(&params(query));
        }
        None => out.push_str(rest),
    }
    if let Some(fragment) = fragment {
        out.push('#');
        if fragment.contains('=') {
            out.push_str(&params(fragment));
        } else {
            out.push_str(fragment);
        }
    }
    out
}

fn params(list: &str) -> String {
    list.split('&')
        .map(|pair| match pair.split_once('=') {
            Some((name, _)) if sensitive(name) => format!("{name}=REDACTED"),
            _ => pair.to_owned(),
        })
        .collect::<Vec<_>>()
        .join("&")
}

fn sensitive(name: &str) -> bool {
    let decoded = percent_encoding::percent_decode_str(name).decode_utf8_lossy();
    SENSITIVE.iter().any(|s| decoded.eq_ignore_ascii_case(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn masks_query_values_and_keeps_the_rest() {
        assert_eq!(
            url("https://a.test/cb?code=abc&x=1&State=zz&api_key=k#top"),
            "https://a.test/cb?code=REDACTED&x=1&State=REDACTED&api_key=REDACTED#top"
        );
        assert_eq!(url("https://a.test/p?x=1&y=2"), "https://a.test/p?x=1&y=2");
        assert_eq!(url("https://a.test/code=1"), "https://a.test/code=1");
        assert_eq!(
            url("https://a.test/?tok%65n=1&flag&token"),
            "https://a.test/?tok%65n=REDACTED&flag&token"
        );
    }

    #[test]
    fn masks_a_fragment_that_carries_parameters() {
        assert_eq!(
            url("https://a.test/#access_token=abc&token_type=bearer&session=s"),
            "https://a.test/#access_token=REDACTED&token_type=bearer&session=REDACTED"
        );
        assert_eq!(
            url("https://a.test/#section-key"),
            "https://a.test/#section-key"
        );
    }

    #[test]
    fn masks_urls_inside_json_and_sentences() {
        let tabs =
            json!([{ "index": 0, "url": "https://a.test/?token=t1", "title": "token=keep" }]);
        let out = result("browser_list_tabs", Ok(tabs)).unwrap();
        assert_eq!(out[0]["url"], "https://a.test/?token=REDACTED");
        assert_eq!(out[0]["title"], "token=keep");

        let links = json!("[\n  { \"text\": \"in\", \"href\": \"https://a.test/?sig=1&a=2\" }\n]");
        assert_eq!(
            result("browser_links", Ok(links)).unwrap(),
            json!("[\n  { \"text\": \"in\", \"href\": \"https://a.test/?sig=REDACTED&a=2\" }\n]")
        );

        let err = result(
            "browser_navigate",
            Err("page.goto: net::ERR_FAILED at https://a.test/?password=p".to_owned()),
        );
        assert_eq!(
            err.unwrap_err(),
            "page.goto: net::ERR_FAILED at https://a.test/?password=REDACTED"
        );
    }

    #[test]
    fn leaves_other_tools_alone() {
        let page = json!("https://a.test/?token=t1");
        assert_eq!(result("browser_evaluate", Ok(page.clone())).unwrap(), page);
        assert_eq!(result("browser_content", Ok(page.clone())).unwrap(), page);
    }
}

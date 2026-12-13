//! Masks secrets in the URLs a tool result echoes to the client. Only the returned text changes:
//! the URLs sent to the browser are never touched. `SHARDX_MCP_REDACT_URLS=0` turns it off.

use regex_lite::{Captures, Regex};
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

/// A parameter is masked when its normalised name (percent-decoded, lower-cased, without `-`
/// and `_`) contains one of these, starts with `xamz` (AWS signed URLs), or is one of `EXACT`.
/// Generic names such as `code`, `state`, `key` and `session` are left alone so an agent can
/// still reuse a URL.
const CONTAINS: &[&str] = &[
    "token",
    "secret",
    "signature",
    "password",
    "passwd",
    "apikey",
    "credential",
    "sessionid",
    "jsessionid",
];
const EXACT: &[&str] = &["sig", "jwt", "auth", "authorization"];

static URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"[A-Za-z][A-Za-z0-9+.\-]*://[^\s"'<>\\]+"#).expect("valid regex")
});
/// `user:password@` at the start of a URL's authority.
static USERINFO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^([A-Za-z][A-Za-z0-9+.\-]*://[^/?#:@]*):[^/?#]*@").expect("valid regex")
});
/// `name=value` in a query or in a fragment's parameters.
static PAIR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([^&;=]+)=([^&;]*)").expect("valid regex"));
/// `;name=value` in a path.
static PATH_PAIR: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(;[^;=/]+)=([^;/]*)").expect("valid regex"));

/// Off only when `SHARDX_MCP_REDACT_URLS` is `0`.
fn enabled(setting: Option<&str>) -> bool {
    setting != Some("0")
}

/// `result` with the URLs in it masked, when `tool` returns URLs; any other tool's is unchanged.
pub fn result(tool: &str, result: Result<Value, String>) -> Result<Value, String> {
    if !URL_TOOLS.contains(&tool)
        || !enabled(std::env::var("SHARDX_MCP_REDACT_URLS").ok().as_deref())
    {
        return result;
    }
    match result {
        Ok(v) => Ok(value(v)),
        Err(e) => Err(text(&e)),
    }
}

/// `snapshot` with the URLs in it masked, for page text that rides along with a tool's result.
pub fn urls_in(snapshot: &str) -> String {
    if enabled(std::env::var("SHARDX_MCP_REDACT_URLS").ok().as_deref()) {
        text(snapshot)
    } else {
        snapshot.to_owned()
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
    URL.replace_all(text, |m: &Captures| url(&m[0]))
        .into_owned()
}

/// Masks a URL's userinfo password and the sensitive parameters of its path (`;name=value`),
/// query and fragment, keeping every other byte as it was. A fragment's parameters are those
/// after its last `?` (`#/cb?a=b`), or all of it when it has an `=` and no `?`
/// (`#access_token=...`).
fn url(url: &str) -> String {
    let (rest, fragment) = match url.split_once('#') {
        Some((rest, fragment)) => (rest, Some(fragment)),
        None => (url, None),
    };
    let rest = USERINFO.replace(rest, "${1}:REDACTED@");
    let mut out = match rest.split_once('?') {
        Some((path, query)) => format!("{}?{}", path_params(path), params(query)),
        None => path_params(&rest),
    };
    if let Some(fragment) = fragment {
        out.push('#');
        match fragment.rsplit_once('?') {
            Some((head, tail)) => {
                out.push_str(head);
                out.push('?');
                out.push_str(&params(tail));
            }
            None => out.push_str(&params(fragment)),
        }
    }
    out
}

/// `list` with the value of every sensitive `name=value` replaced.
fn params(list: &str) -> String {
    mask(&PAIR, list, 0)
}

/// `path` with the value of every sensitive `;name=value` replaced.
fn path_params(path: &str) -> String {
    mask(&PATH_PAIR, path, 1)
}

/// Replaces the value of each match of `pair` whose name (group 1, minus its first `skip` bytes)
/// is sensitive.
fn mask(pair: &Regex, text: &str, skip: usize) -> String {
    pair.replace_all(text, |m: &Captures| {
        if sensitive(&m[1][skip..]) {
            format!("{}=REDACTED", &m[1])
        } else {
            m[0].to_owned()
        }
    })
    .into_owned()
}

fn sensitive(name: &str) -> bool {
    let decoded = percent_encoding::percent_decode_str(name).decode_utf8_lossy();
    let name: String = decoded
        .chars()
        .filter(|c| !matches!(c, '-' | '_'))
        .flat_map(char::to_lowercase)
        .collect();
    name.starts_with("xamz")
        || EXACT.contains(&name.as_str())
        || CONTAINS.iter().any(|s| name.contains(s))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn masks_names_that_say_they_are_secrets() {
        assert_eq!(
            url(
                "https://a.test/cb?access_token=a&x=1&Refresh-Token=b&client_secret=c&sig=d&JWT=e&auth=f&api_key=g&apiKey=h#top"
            ),
            "https://a.test/cb?access_token=REDACTED&x=1&Refresh-Token=REDACTED&client_secret=REDACTED&sig=REDACTED&JWT=REDACTED&auth=REDACTED&api_key=REDACTED&apiKey=REDACTED#top"
        );
        assert_eq!(
            url(
                "https://a.test/?password=p&passwd=q&Signature=s&credential=c&jsessionid=j&sessionId=k&tok%65n=1&flag&token"
            ),
            "https://a.test/?password=REDACTED&passwd=REDACTED&Signature=REDACTED&credential=REDACTED&jsessionid=REDACTED&sessionId=REDACTED&tok%65n=REDACTED&flag&token"
        );
        assert_eq!(
            url(
                "https://b.s3.test/o?X-Amz-Algorithm=A&X-Amz-Credential=c&X-Amz-Signature=s&X-Amz-Security-Token=t&Expires=9"
            ),
            "https://b.s3.test/o?X-Amz-Algorithm=REDACTED&X-Amz-Credential=REDACTED&X-Amz-Signature=REDACTED&X-Amz-Security-Token=REDACTED&Expires=9"
        );
    }

    #[test]
    fn leaves_generic_names_so_urls_stay_reusable() {
        for u in [
            "https://a.test/p?state=CA&code=123&key=abc",
            "https://a.test/p?session=1&page=2&sort=asc#section-key",
            "https://a.test/code=1/state=2",
            "https://a.test:8080/p",
        ] {
            assert_eq!(url(u), u);
        }
    }

    #[test]
    fn masks_a_password_in_the_userinfo() {
        assert_eq!(
            url("https://user:s3cr@t@host.test:8443/p?x=1"),
            "https://user:REDACTED@host.test:8443/p?x=1"
        );
        assert_eq!(url("ftp://user@host.test/p"), "ftp://user@host.test/p");
        assert_eq!(url("https://host.test/a@b:c"), "https://host.test/a@b:c");
    }

    #[test]
    fn masks_fragments_of_both_kinds() {
        assert_eq!(
            url("https://a.test/#access_token=abc&token_type=bearer&state=s"),
            "https://a.test/#access_token=REDACTED&token_type=REDACTED&state=s"
        );
        assert_eq!(
            url("https://a.test/app#/cb?id_token=t&a=b&c=d"),
            "https://a.test/app#/cb?id_token=REDACTED&a=b&c=d"
        );
        assert_eq!(
            url("https://a.test/?x=1#/cb?a=b&secret=c"),
            "https://a.test/?x=1#/cb?a=b&secret=REDACTED"
        );
        assert_eq!(
            url("https://a.test/#/route/token"),
            "https://a.test/#/route/token"
        );
    }

    #[test]
    fn masks_semicolon_parameters() {
        assert_eq!(
            url("https://a.test/app;jsessionid=ABC123/next?x=1"),
            "https://a.test/app;jsessionid=REDACTED/next?x=1"
        );
        assert_eq!(
            url("https://a.test/p?a=1;token=t;b=2"),
            "https://a.test/p?a=1;token=REDACTED;b=2"
        );
        assert_eq!(url("https://a.test/p;v=2?x=1"), "https://a.test/p;v=2?x=1");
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
    fn leaves_other_tools_alone_and_can_be_turned_off() {
        let page = json!("https://a.test/?token=t1");
        assert_eq!(result("browser_evaluate", Ok(page.clone())).unwrap(), page);
        assert_eq!(result("browser_content", Ok(page.clone())).unwrap(), page);
        assert!(enabled(None));
        assert!(enabled(Some("1")));
        assert!(!enabled(Some("0")));
    }
}

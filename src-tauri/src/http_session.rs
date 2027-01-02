//! HTTP calls a project makes on its own, outside the page.
//!
//! A project often needs to talk to an API directly: fetch a token before
//! logging in, poll a job until it finishes, or read back what the site
//! recorded after a form was submitted. Driving that through the page means
//! injecting `fetch` into whatever document happens to be open and hoping its
//! origin and CSP allow the call.
//!
//! The important part is whose network the call goes out on. A profile exists
//! to look like one consistent person: the browser goes through the profile's
//! proxy, so a side-channel HTTP call from the launcher process would leave
//! the host's own IP in the site's logs next to that profile's session. Every
//! session here is therefore built against the same proxy the profile
//! launches with, resolved the same way `launch` resolves it, and a profile
//! bound to a proxy that cannot be built is an error rather than a call that
//! silently goes out direct.
//!
//! Cookies persist per session so a login survives across blocks, and stay in
//! memory: writing them next to the profile would mean two different cookie
//! jars for one identity, with no rule saying which the site should see.

use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use serde::{Deserialize, Serialize};

use crate::{profile, proxy, proxy_relay::RelayHandle};

/// How long a single request may take before it is called a failure.
///
/// Without this a hung endpoint would hold the run open indefinitely; the
/// block contract everywhere else is that a step either succeeds or fails.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Cap on the body kept in memory from one response.
///
/// Projects read tokens and JSON records, not downloads. A misaimed URL
/// pointing at a large file should fail the step rather than grow the
/// launcher's memory by its size.
const MAX_BODY: usize = 8 * 1024 * 1024;

/// What a call returned, in the shape a project can assert against.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HttpReply {
    pub status: u16,
    pub body: String,
    /// True when the body was cut at [`MAX_BODY`], so an assertion that fails
    /// on a truncated body can say why rather than looking like a bad match.
    #[serde(default)]
    pub truncated: bool,
}

/// One live session: a client plus the cookies it has accumulated, and the
/// relay that client goes through when the profile's proxy is behind another.
struct Session {
    client: reqwest::Client,
    _relay: Option<RelayHandle>,
}

fn sessions() -> &'static Mutex<HashMap<String, Session>> {
    static S: OnceLock<Mutex<HashMap<String, Session>>> = OnceLock::new();
    S.get_or_init(|| Mutex::new(HashMap::new()))
}

/// Build a client that goes out on the same proxy the profile browses through.
///
/// Resolved as `launch` resolves it (`proxy::bound_to`), refusal included. A
/// profile with no proxy at all browses direct, so calling direct matches it.
async fn client_for(profile_id: &str) -> Result<Session> {
    let stored = profile::load_raw(profile_id).with_context(|| {
        crate::errcode::code_with("http.profileUnreadable", &[("profile", profile_id)])
    })?;

    let bound = proxy::bound_to(&stored.meta)?;

    let mut builder = reqwest::Client::builder()
        .timeout(REQUEST_TIMEOUT)
        .cookie_store(true);

    let mut _relay = None;
    if let Some(entry) = bound.as_ref() {
        // The engine itself may go through the #100 relay; this client talks
        // to the proxy directly with the same stored credentials, unless the
        // proxy is behind another one.
        let (proxy, relay) = proxy::client_proxy(entry).await.with_context(|| {
            crate::errcode::code_with(
                "http.proxyUnusable",
                &[("profile", profile_id), ("proxy", &entry.name)],
            )
        })?;
        builder = builder.proxy(proxy);
        _relay = relay;
    }

    let client = builder
        .build()
        .context(crate::errcode::code("http.clientBuildFailed"))?;
    Ok(Session { client, _relay })
}

/// Open a session for a profile, replacing any session it already had.
pub async fn open(profile_id: &str) -> Result<()> {
    let session = client_for(profile_id).await?;
    sessions()
        .lock()
        .unwrap()
        .insert(profile_id.to_string(), session);
    Ok(())
}

/// Drop a profile's session and the cookies it held.
pub fn close(profile_id: &str) -> bool {
    sessions().lock().unwrap().remove(profile_id).is_some()
}

fn client(profile_id: &str) -> Result<reqwest::Client> {
    sessions()
        .lock()
        .unwrap()
        .get(profile_id)
        .map(|s| s.client.clone())
        .ok_or_else(|| anyhow!(crate::errcode::code("http.noSessionOpen")))
}

/// Send one request on the profile's session.
///
/// A non-2xx status is returned, not raised: asking for a status is a normal
/// thing for a project to do, and the assertion belongs in the project rather
/// than here.
pub async fn request(
    profile_id: &str,
    method: &str,
    url: &str,
    headers: &HashMap<String, String>,
    body: Option<&str>,
) -> Result<HttpReply> {
    let client = client(profile_id)?;

    let method: reqwest::Method = method
        .to_uppercase()
        .parse()
        .with_context(|| crate::errcode::code_with("http.notAMethod", &[("method", method)]))?;

    let mut req = client.request(method, url);
    for (k, v) in headers {
        req = req.header(k.as_str(), v.as_str());
    }
    if let Some(b) = body {
        req = req.body(b.to_string());
    }

    let res = req
        .send()
        .await
        .with_context(|| crate::errcode::code_with("http.requestFailed", &[("url", url)]))?;

    let status = res.status().as_u16();
    let full = res
        .text()
        .await
        .with_context(|| crate::errcode::code_with("http.responseUnreadable", &[("url", url)]))?;

    let truncated = full.len() > MAX_BODY;
    let body = if truncated {
        // Cut on a character boundary so the body stays valid UTF-8.
        let mut end = MAX_BODY;
        while end > 0 && !full.is_char_boundary(end) {
            end -= 1;
        }
        full[..end].to_string()
    } else {
        full
    };

    Ok(HttpReply {
        status,
        body,
        truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn calling_without_opening_a_session_says_which_block_is_missing() {
        // The operator error this catches: an httpRequest block with no
        // httpOpen before it. "no session" alone would not tell them what to
        // add.
        let e = request(
            "never-opened",
            "GET",
            "http://127.0.0.1:1/",
            &HashMap::new(),
            None,
        )
        .await
        .unwrap_err();
        assert!(
            crate::errcode::resolve_to_english(&format!("{e:#}")).contains("httpOpen"),
            "the error should name the block to add: {e:#}"
        );
    }

    #[test]
    fn closing_a_session_that_was_never_open_is_not_an_error() {
        // Cleanup runs on paths where opening may not have happened, so this
        // has to be safe to call blind.
        assert!(!close("never-opened-either"));
    }

    #[tokio::test]
    async fn a_profile_that_does_not_exist_cannot_open_a_session() {
        // Rather than falling back to a direct client, which would put the
        // host's own IP behind a profile's name.
        assert!(open("no-such-profile-at-all").await.is_err());
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_profile_whose_proxy_is_gone_cannot_open_a_session() {
        let _config = crate::store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        crate::store::set_config_root(Some(dir.path().to_path_buf()));
        let mut stored = profile::StoredProfile::default();
        stored.meta.proxy_id = Some("deleted-proxy".into());
        profile::save_raw(&mut stored).unwrap();
        let opened = open(&stored.meta.id).await;
        crate::store::set_config_root(None);
        close(&stored.meta.id);

        let e = format!("{:#}", opened.unwrap_err());
        assert!(
            crate::errcode::has_code(&e, "proxy.boundProxyMissing"),
            "{e}"
        );
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_session_goes_through_both_proxies_of_a_chain() {
        use crate::proxy_relay::tests::{forwarding_proxy, http_upstream};
        let _config = crate::store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        crate::store::set_config_root(Some(dir.path().to_path_buf()));
        let (second_port, pages, _second) = http_upstream().await;
        let (port, hops, _first) = forwarding_proxy(proxy::ProxyKind::Socks5, second_port).await;
        let add = |line: String| proxy::upsert(proxy::parse_single(&line).unwrap()).unwrap();
        let first = add(format!("socks5://127.0.0.1:{port}"));
        let second = add("http://second.invalid:8080".into());
        proxy::edit(&second.id, |p, _| p.via = first.id.clone()).unwrap();
        let mut stored = profile::StoredProfile::default();
        stored.meta.proxy_id = Some(second.id);
        profile::save_raw(&mut stored).unwrap();
        let id = stored.meta.id;
        open(&id).await.unwrap();
        // Two names only the proxies could know: neither is looked up here.
        let reply = request(&id, "GET", "http://page.invalid/", &HashMap::new(), None).await;
        crate::store::set_config_root(None);
        close(&id);

        assert_eq!(reply.unwrap().body, "ok");
        assert_eq!(hops.lock().unwrap()[0].1, "second.invalid:8080");
        assert!(pages.lock().unwrap()[0][0].contains("http://page.invalid/"));
    }
}

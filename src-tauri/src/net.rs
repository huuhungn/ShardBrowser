//! The network path of the Launcher's own requests.
//!
//! Settings > Launcher network picks one saved proxy for everything the
//! Launcher fetches for itself: update checks, engine and fingerprint
//! downloads, the MCP package, extension imports and the billing API. With no
//! choice, clients are built exactly as before, so `HTTPS_PROXY` and
//! `HTTP_PROXY` in the environment still apply.
//!
//! Never use this for traffic that has its own proxy rule: a profile's geo
//! lookup without a proxy must show the real location, a proxy test must go
//! through the proxy under test, and loopback calls (local API, CDP) stay local.

use crate::{proxy, settings};
use std::sync::Mutex;

/// The id last reported as gone, so the log gets one line per missing proxy
/// rather than one per request.
static REPORTED_MISSING: Mutex<Option<String>> = Mutex::new(None);

/// URL of the proxy chosen in Settings, or None for a direct connection.
///
/// A choice whose proxy was deleted falls back to direct and is logged once.
pub fn proxy_url() -> Option<String> {
    let id = settings::load().ok()?.launcher_proxy_id?;
    if id.is_empty() {
        return None;
    }
    let url = proxy::get(&id)
        .ok()
        .flatten()
        // socks5h: the proxy resolves names, so no lookup leaves this machine.
        .map(|entry| entry.reqwest_proxy_url("socks5h"));
    let mut reported = REPORTED_MISSING.lock().unwrap_or_else(|p| p.into_inner());
    if url.is_some() {
        *reported = None;
    } else if reported.as_deref() != Some(id.as_str()) {
        eprintln!("[launcher] the proxy chosen for Launcher network ({id}) no longer exists, going direct");
        *reported = Some(id);
    }
    url
}

/// A client builder that follows the Launcher network setting.
pub fn client_builder() -> reqwest::ClientBuilder {
    with_proxy(reqwest::Client::builder(), proxy_url().as_deref())
}

fn with_proxy(builder: reqwest::ClientBuilder, url: Option<&str>) -> reqwest::ClientBuilder {
    let Some(url) = url else { return builder };
    match reqwest::Proxy::all(url) {
        Ok(proxy) => builder.proxy(proxy),
        // The URL carries the credentials, so it is not printed.
        Err(_) => {
            eprintln!("[launcher] the proxy chosen for Launcher network is unusable, going direct");
            builder
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{ProxyEntry, ProxyKind};
    use crate::store;
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn entry(kind: ProxyKind, port: u16, user: &str, pass: &str) -> ProxyEntry {
        ProxyEntry {
            id: String::new(),
            name: "test".into(),
            kind,
            host: "203.0.113.7".into(),
            port,
            username: user.into(),
            password: pass.into(),
            country: String::new(),
            notes: String::new(),
        }
    }

    /// A scratch config root holding `entry` (if any) and a settings file that
    /// picks `choose(saved id)`.
    fn url_for(
        entry: Option<ProxyEntry>,
        choose: impl Fn(&str) -> Option<String>,
    ) -> Option<String> {
        let _guard = store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        store::set_config_root(Some(dir.path().to_path_buf()));
        let id = entry
            .map(|e| proxy::upsert(e).unwrap().id)
            .unwrap_or_default();
        let mut s = settings::defaults();
        s.launcher_proxy_id = choose(&id);
        settings::save(&s).unwrap();
        let url = proxy_url();
        store::set_config_root(None);
        url
    }

    #[test]
    fn no_choice_means_direct() {
        assert_eq!(url_for(None, |_| None), None);
        let saved = Some(entry(ProxyKind::Http, 8080, "", ""));
        assert_eq!(url_for(saved, |_| None), None);
        assert_eq!(url_for(None, |_| Some(String::new())), None);
    }

    #[test]
    fn a_saved_http_proxy_keeps_its_login() {
        let saved = entry(ProxyKind::Http, 8080, "user", "p@ss word");
        assert_eq!(
            url_for(Some(saved), |id| Some(id.into())).as_deref(),
            Some("http://user:p%40ss%20word@203.0.113.7:8080")
        );
    }

    #[test]
    fn a_saved_socks5_proxy_resolves_names_remotely() {
        let saved = entry(ProxyKind::Socks5, 1080, "u", "p");
        assert_eq!(
            url_for(Some(saved), |id| Some(id.into())).as_deref(),
            Some("socks5h://u:p@203.0.113.7:1080")
        );
        let open = entry(ProxyKind::Socks5, 1080, "", "");
        assert_eq!(
            url_for(Some(open), |id| Some(id.into())).as_deref(),
            Some("socks5h://203.0.113.7:1080")
        );
    }

    #[test]
    fn a_deleted_proxy_falls_back_to_direct() {
        let saved = Some(entry(ProxyKind::Http, 8080, "", ""));
        assert_eq!(url_for(saved, |_| Some("gone".into())), None);
    }

    #[tokio::test]
    async fn requests_go_through_the_proxy_with_its_login() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = vec![0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                .await
                .unwrap();
            String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase()
        });

        let url = entry(ProxyKind::Http, port, "user", "pw").reqwest_proxy_url("socks5h");
        let url = url.replace("203.0.113.7", "127.0.0.1");
        let client = with_proxy(reqwest::Client::builder(), Some(&url))
            .build()
            .unwrap();
        let body = client
            .get("http://example.invalid/engine")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "ok");

        let request = seen.await.unwrap();
        assert!(request.starts_with("get http://example.invalid/engine http/1.1"));
        let login = base64::engine::general_purpose::STANDARD.encode("user:pw");
        assert!(request.contains(&format!(
            "proxy-authorization: basic {}",
            login.to_ascii_lowercase()
        )));
    }
}

//! The network path of the Launcher's own requests.
//!
//! Settings > Launcher network picks one saved proxy for everything the
//! Launcher fetches for itself: update checks, engine and fingerprint
//! downloads, the MCP package, extension imports and the billing API. With no
//! choice, clients are built exactly as before, so `HTTPS_PROXY` and
//! `HTTP_PROXY` in the environment still apply.
//!
//! A choice that cannot be honoured fails closed: the proxy was deleted, the
//! settings or proxy list cannot be read, or the proxy has no usable address.
//! The request is refused instead of going out on this machine's own address.
//!
//! Never use this for traffic that has its own proxy rule: a profile's geo
//! lookup without a proxy must show the real location, a proxy test must go
//! through the proxy under test, and loopback calls (local API, CDP) stay local.

use crate::{errcode, proxy, settings};
use anyhow::Result;
use std::sync::Mutex;

/// The reason last written to the log, so a refusal that repeats on every
/// request leaves one line rather than a page of them.
static LAST_REPORTED: Mutex<Option<String>> = Mutex::new(None);

/// Why the chosen proxy cannot be used. Only logged, never shown: the error a
/// caller gets is the same code whatever the reason, and no credentials are in it.
enum Why {
    SettingsUnreadable,
    ProxyListUnreadable,
    ProxyGone(String),
    NoUsableAddress(String),
    BadProxyUrl,
}

fn unavailable(why: Why) -> anyhow::Error {
    let reason = match why {
        Why::SettingsUnreadable => "settings-unreadable".to_string(),
        Why::ProxyListUnreadable => "proxy-list-unreadable".to_string(),
        Why::ProxyGone(id) => format!("proxy-gone:{id}"),
        Why::NoUsableAddress(id) => format!("proxy-address:{id}"),
        Why::BadProxyUrl => "proxy-url".to_string(),
    };
    let mut last = LAST_REPORTED.lock().unwrap_or_else(|p| p.into_inner());
    if last.as_deref() != Some(reason.as_str()) {
        eprintln!("[launcher] Launcher network proxy unavailable, requests blocked: {reason}");
        *last = Some(reason);
    }
    anyhow::anyhow!(errcode::code("net.launcherProxyUnavailable"))
}

/// The address of a saved proxy as a URL, built from parts so no field can
/// reshape another: a host holding `@`, `/`, `?`, `#`, `\` or whitespace would
/// move the connection somewhere else. IPv6 hosts get their brackets;
/// credentials are percent-encoded by `url`. SOCKS5 is `socks5h`, so the proxy
/// resolves names and no lookup leaves this machine.
fn url_of(entry: &proxy::ProxyEntry) -> Option<url::Url> {
    // These clients dial the proxy themselves, past the one it is behind.
    if !entry.via.is_empty() {
        return None;
    }
    let host = entry.host.trim_matches(['[', ']']);
    if host.is_empty()
        || host
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '@' | '/' | '?' | '#' | '\\' | '[' | ']'))
    {
        return None;
    }
    let scheme = match entry.kind {
        proxy::ProxyKind::Socks5 => "socks5h",
        proxy::ProxyKind::Http => "http",
        proxy::ProxyKind::Https => "https",
    };
    let host = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let mut url = url::Url::parse(&format!("{scheme}://{host}")).ok()?;
    url.set_port(Some(entry.port)).ok()?;
    if !entry.username.is_empty() || !entry.password.is_empty() {
        url.set_username(&entry.username).ok()?;
        url.set_password(Some(&entry.password)).ok()?;
    }
    Some(url)
}

/// The proxy chosen in Settings: `Ok(None)` for a direct connection, an error
/// when a proxy is chosen but cannot be used.
pub fn proxy_url() -> Result<Option<url::Url>> {
    let current = settings::load().map_err(|_| unavailable(Why::SettingsUnreadable))?;
    if settings::load_error().is_some() {
        return Err(unavailable(Why::SettingsUnreadable));
    }
    let Some(id) = current.launcher_proxy_id.filter(|id| !id.is_empty()) else {
        return Ok(None);
    };
    let entry = proxy::get(&id)
        .map_err(|_| unavailable(Why::ProxyListUnreadable))?
        .ok_or_else(|| unavailable(Why::ProxyGone(id.clone())))?;
    url_of(&entry)
        .map(Some)
        .ok_or_else(|| unavailable(Why::NoUsableAddress(id)))
}

/// A client builder that follows the Launcher network setting.
pub fn client_builder() -> Result<reqwest::ClientBuilder> {
    with_proxy(reqwest::Client::builder(), proxy_url()?.as_ref())
}

fn with_proxy(
    builder: reqwest::ClientBuilder,
    url: Option<&url::Url>,
) -> Result<reqwest::ClientBuilder> {
    let Some(url) = url else { return Ok(builder) };
    let proxy = reqwest::Proxy::all(url.as_str()).map_err(|_| unavailable(Why::BadProxyUrl))?;
    Ok(builder.proxy(proxy))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proxy::{ProxyEntry, ProxyKind};
    use crate::store;
    use base64::Engine;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn entry(kind: ProxyKind, host: &str, port: u16, user: &str, pass: &str) -> ProxyEntry {
        ProxyEntry {
            id: String::new(),
            name: "test".into(),
            kind,
            host: host.into(),
            port,
            username: user.into(),
            password: pass.into(),
            country: String::new(),
            notes: String::new(),
            via: String::new(),
        }
    }

    fn plain(kind: ProxyKind, port: u16, user: &str, pass: &str) -> ProxyEntry {
        entry(kind, "203.0.113.7", port, user, pass)
    }

    /// What `proxy_url` answers with a scratch config root holding `entry` (if
    /// any) and a settings file whose choice is `choose(saved id)`.
    fn resolve(
        entry: Option<ProxyEntry>,
        choose: impl Fn(&str) -> Option<String>,
    ) -> Result<Option<String>> {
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
        url.map(|u| u.map(|u| u.to_string()))
    }

    fn refused(r: Result<Option<String>>) -> bool {
        r.is_err_and(|e| errcode::has_code(&e.to_string(), "net.launcherProxyUnavailable"))
    }

    #[test]
    fn no_choice_means_direct() {
        assert_eq!(resolve(None, |_| None).unwrap(), None);
        let saved = Some(plain(ProxyKind::Http, 8080, "", ""));
        assert_eq!(resolve(saved, |_| None).unwrap(), None);
        assert_eq!(resolve(None, |_| Some(String::new())).unwrap(), None);
    }

    #[test]
    fn a_saved_http_proxy_keeps_its_login() {
        let saved = plain(ProxyKind::Http, 8080, "user", "p@ss word");
        assert_eq!(
            resolve(Some(saved), |id| Some(id.into()))
                .unwrap()
                .as_deref(),
            Some("http://user:p%40ss%20word@203.0.113.7:8080/")
        );
    }

    #[test]
    fn a_saved_socks5_proxy_resolves_names_remotely() {
        let saved = plain(ProxyKind::Socks5, 1080, "u", "p");
        assert_eq!(
            resolve(Some(saved), |id| Some(id.into()))
                .unwrap()
                .as_deref(),
            Some("socks5h://u:p@203.0.113.7:1080")
        );
        let open = plain(ProxyKind::Socks5, 1080, "", "");
        assert_eq!(
            resolve(Some(open), |id| Some(id.into()))
                .unwrap()
                .as_deref(),
            Some("socks5h://203.0.113.7:1080")
        );
    }

    #[test]
    fn a_choice_that_cannot_be_honoured_is_refused_not_sent_direct() {
        // Deleted proxy, and a choice with no proxy list at all.
        let saved = Some(plain(ProxyKind::Http, 8080, "", ""));
        assert!(refused(resolve(saved, |_| Some("gone".into()))));
        assert!(refused(resolve(None, |_| Some("gone".into()))));
    }

    #[test]
    fn an_unreadable_proxy_list_or_settings_file_is_refused() {
        let _guard = store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let dir = tempfile::tempdir().unwrap();
        store::set_config_root(Some(dir.path().to_path_buf()));
        let mut s = settings::defaults();
        s.launcher_proxy_id = Some("p-1".into());
        settings::save(&s).unwrap();
        // proxies.json is a directory: reading it fails.
        std::fs::create_dir(store::proxies_path().unwrap()).unwrap();
        assert!(refused(proxy_url().map(|u| u.map(|u| u.to_string()))));
        // settings.json holds garbage: the choice is unknown.
        std::fs::write(store::settings_path().unwrap(), "{").unwrap();
        assert!(refused(proxy_url().map(|u| u.map(|u| u.to_string()))));
        // Readable again, so the unreadable-file flag does not leak into other tests.
        std::fs::write(store::settings_path().unwrap(), "{}").unwrap();
        settings::load().unwrap();
        store::set_config_root(None);
    }

    #[test]
    fn a_host_that_could_redirect_the_connection_is_refused() {
        for host in ["a@b", "a/b", "a?b", "a#b", "a\\b", "a b", "a\tb", "", "[]"] {
            // Straight to the builder: the proxy list's own checks may already
            // turn some of these away, and a hand-edited proxies.json skips them.
            let saved = entry(ProxyKind::Http, host, 8080, "", "");
            assert!(url_of(&saved).is_none(), "host {host:?}");
        }
    }

    /// Dialled from here, it would see this computer and not its first proxy.
    #[test]
    fn a_proxy_behind_another_one_is_refused() {
        let chained = ProxyEntry {
            via: "first".into(),
            ..entry(ProxyKind::Http, "203.0.113.7", 8080, "", "")
        };
        assert!(url_of(&chained).is_none());
    }

    #[test]
    fn an_ipv6_host_gets_its_brackets() {
        for host in ["2001:db8::1", "[2001:db8::1]"] {
            let saved = entry(ProxyKind::Socks5, host, 1080, "u", "p");
            assert_eq!(
                resolve(Some(saved), |id| Some(id.into()))
                    .unwrap()
                    .as_deref(),
                Some("socks5h://u:p@[2001:db8::1]:1080")
            );
        }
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

        let saved = entry(ProxyKind::Http, "127.0.0.1", port, "user", "pw");
        let url = url_of(&saved).unwrap();
        let client = with_proxy(reqwest::Client::builder(), Some(&url))
            .unwrap()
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

    /// The updater plugin builds its client with reqwest 0.13, which speaks SOCKS
    /// only when its `socks` feature is on; nothing but the `reqwest013` line in
    /// Cargo.toml turns it on. Without it a `socks5h://` proxy gets an HTTP
    /// request (or CONNECT) and the update check fails.
    #[tokio::test]
    async fn the_updater_http_client_speaks_socks5_to_the_proxy() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let proxy_side = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            // Greeting: version 5, offering username/password among the methods.
            let n = sock.read(&mut buf).await.unwrap();
            let greeting = buf[..n].to_vec();
            assert_eq!(
                greeting.first(),
                Some(&5),
                "not a SOCKS5 greeting: {greeting:?}"
            );
            sock.write_all(&[5, 2]).await.unwrap();
            // Login: 1, len, user, len, password.
            let n = sock.read(&mut buf).await.unwrap();
            let login = buf[..n].to_vec();
            sock.write_all(&[1, 0]).await.unwrap();
            // Request: the name is sent, not an address resolved here (socks5h).
            let n = sock.read(&mut buf).await.unwrap();
            (login, buf[..n].to_vec())
        });

        let saved = entry(ProxyKind::Socks5, "127.0.0.1", port, "user", "pw");
        let url = url_of(&saved).unwrap();
        // The updater plugin installs a crypto provider of its own at startup.
        let _ = tokio_rustls::rustls::crypto::ring::default_provider().install_default();
        let client = reqwest013::Client::builder()
            .proxy(reqwest013::Proxy::all(url.as_str()).unwrap())
            .build()
            .unwrap();
        // Bounded: a client that does not speak SOCKS would wait for a reply that never comes.
        let sent = client.get("http://example.invalid/latest.json").send();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), sent).await;

        let (login, request) = tokio::time::timeout(std::time::Duration::from_secs(5), proxy_side)
            .await
            .expect("the client never reached the SOCKS5 proxy")
            .unwrap();
        assert_eq!(login, [&[1, 4][..], b"user", &[2][..], b"pw"].concat());
        assert_eq!(&request[..4], &[5, 1, 0, 3], "CONNECT to a domain name");
        assert_eq!(&request[5..5 + 15], b"example.invalid");
    }
}

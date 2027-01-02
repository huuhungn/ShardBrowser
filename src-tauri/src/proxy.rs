use crate::errcode;
use crate::{proxy_relay, settings, store};
use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKind {
    Socks5,
    Http,
    Https,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyEntry {
    #[serde(default)]
    pub id: String,
    pub name: String,
    pub kind: ProxyKind,
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    /// "PL", "US", …
    #[serde(default)]
    pub country: String,
    /// Free-form note.
    #[serde(default)]
    pub notes: String,
    /// Id of the stored proxy to go through first; empty for none. Sites see
    /// this proxy's address, and only the first one sees this computer's.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub via: String,
}

impl ProxyEntry {
    /// Two entries are the same proxy only when the whole connection tuple
    /// matches. The password is part of it: with some providers it carries the
    /// session or the routing, so the same host/port/user with a different
    /// password is a different exit. So is the proxy it is reached through.
    pub(crate) fn same_connection(&self, other: &ProxyEntry) -> bool {
        self.same_login(other) && self.password == other.password && self.via == other.via
    }

    /// Whether the stored `other` serves for this entry when it is added. An
    /// entry that names no first proxy (a pasted line cannot) is served by the
    /// chained copy too: a second one would show this computer to that proxy.
    /// That holds however the line writes its type or the case of its host.
    fn served_by(&self, other: &ProxyEntry) -> bool {
        self.same_connection(other)
            || (self.via.is_empty() && !other.via.is_empty() && self.exit_key() == other.exit_key())
    }

    /// Same endpoint and the same login; the password may differ.
    fn same_login(&self, other: &ProxyEntry) -> bool {
        self.kind == other.kind
            && self.host == other.host
            && self.port == other.port
            && self.username == other.username
    }

    /// Entries with one key leave from one exit. As `same_connection`, but the
    /// protocol does not count: a provider may serve SOCKS5 and HTTP on one port.
    pub(crate) fn exit_key(&self) -> (String, u16, &str, &str) {
        let host = self.host.to_ascii_lowercase();
        (host, self.port, &self.username, &self.password)
    }

    /// `host:port` for a URL or a lookup. An IPv6 host may be stored without its
    /// brackets, and `::1:1080` is not an address anything can read back.
    pub(crate) fn host_port(&self) -> String {
        if self.host.parse::<std::net::Ipv6Addr>().is_ok() {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Build `--proxy-server=<scheme>://[user:pass@]host:port` for ShardX.
    pub fn to_proxy_server_arg(&self) -> String {
        let scheme = match self.kind {
            ProxyKind::Socks5 => "socks5",
            ProxyKind::Http => "http",
            ProxyKind::Https => "https",
        };
        let host_port = self.host_port();
        if self.username.is_empty() && self.password.is_empty() {
            format!("{scheme}://{host_port}")
        } else {
            let user =
                url::form_urlencoded::byte_serialize(self.username.as_bytes()).collect::<String>();
            let pass =
                url::form_urlencoded::byte_serialize(self.password.as_bytes()).collect::<String>();
            format!("{scheme}://{user}:{pass}@{host_port}")
        }
    }

    /// Proxy URL for the launcher's own `reqwest` clients. `reqwest`
    /// percent-decodes the userinfo, so every byte outside the unreserved set
    /// is written as `%XX` — `form_urlencoded` turns a space into `+`, which
    /// `reqwest` would then send literally. `socks_scheme` picks `socks5` or
    /// `socks5h` for SOCKS5 entries.
    pub fn reqwest_proxy_url(&self, socks_scheme: &str) -> String {
        let scheme = match self.kind {
            ProxyKind::Socks5 => socks_scheme,
            ProxyKind::Http => "http",
            ProxyKind::Https => "https",
        };
        let host_port = self.host_port();
        if self.username.is_empty() && self.password.is_empty() {
            return format!("{scheme}://{host_port}");
        }
        let encode = |s: &str| {
            s.bytes()
                .map(|b| {
                    if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
                        (b as char).to_string()
                    } else {
                        format!("%{b:02X}")
                    }
                })
                .collect::<String>()
        };
        format!(
            "{scheme}://{}:{}@{host_port}",
            encode(&self.username),
            encode(&self.password)
        )
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProxyStore {
    #[serde(default)]
    pub proxies: Vec<ProxyEntry>,
}

/// Held around every read and every read-change-write of `proxies.json` and
/// `proxies-history.json`: a bulk test finishes several proxies at once, and
/// without it one result overwrites another. Not reentrant.
fn lock_stores() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn load() -> Result<ProxyStore> {
    let _stores = lock_stores();
    read()
}

/// `load` for a caller that already holds `lock_stores`.
fn read() -> Result<ProxyStore> {
    store::read_json_or_default(&store::proxies_path()?)
}

fn save(s: &ProxyStore) -> Result<()> {
    let body = serde_json::to_string_pretty(s)?;
    crate::profile::atomic_write(&store::proxies_path()?, body.as_bytes())?;
    Ok(())
}

pub fn list() -> Result<Vec<ProxyEntry>> {
    Ok(load()?.proxies)
}

pub fn upsert(mut entry: ProxyEntry) -> Result<ProxyEntry> {
    if entry.id.is_empty() {
        entry.id = uuid::Uuid::new_v4().to_string();
    }
    let _stores = lock_stores();
    let mut s = read()?;
    check_via(&s.proxies, &entry)?;
    let moved = changed_since(&s.proxies, &entry);
    if let Some(slot) = s.proxies.iter_mut().find(|p| p.id == entry.id) {
        *slot = entry.clone();
    } else {
        s.proxies.push(entry.clone());
    }
    save(&s)?;
    if moved {
        forget_route_tests(&s.proxies, &entry.id);
    }
    Ok(entry)
}

/// Changes one stored proxy under the store lock, so a test that ends meanwhile
/// does not lose its country. `None` when there is no such proxy. Tests of
/// another address or login say nothing about the new one, so they go. `change`
/// also gets every stored proxy, as they are under the same lock.
pub fn edit(
    id: &str,
    change: impl FnOnce(&mut ProxyEntry, &[ProxyEntry]),
) -> Result<Option<ProxyEntry>> {
    let _stores = lock_stores();
    let mut s = read()?;
    let Some(slot) = s.proxies.iter().find(|p| p.id == id) else {
        return Ok(None);
    };
    let before = slot.clone();
    let mut edited = before.clone();
    change(&mut edited, &s.proxies);
    check_via(&s.proxies, &edited)?;
    if let Some(slot) = s.proxies.iter_mut().find(|p| p.id == id) {
        *slot = edited.clone();
    }
    save(&s)?;
    if !edited.same_connection(&before) {
        forget_route_tests(&s.proxies, id);
    }
    Ok(Some(edited))
}

/// The stored proxy that serves for `entry`, an exact copy first.
pub(crate) fn stored_copy<'a>(
    stored: &'a [ProxyEntry],
    entry: &ProxyEntry,
) -> Option<&'a ProxyEntry> {
    stored
        .iter()
        .find(|p| entry.same_connection(p))
        .or_else(|| stored.iter().find(|p| entry.served_by(p)))
}

/// `entry`, a proxy that is not in the store, behind the first proxy its stored
/// copy has: the same line from a request or a test must not go there straight
/// from this computer either.
pub fn with_stored_chain(mut entry: ProxyEntry) -> Result<ProxyEntry> {
    if entry.via.is_empty() {
        let stored = load()?.proxies;
        if !stored.iter().any(|p| p.id == entry.id) {
            if let Some(copy) = stored_copy(&stored, &entry) {
                entry.via = copy.via.clone();
            }
        }
    }
    Ok(entry)
}

/// The proxy `entry` is reached through, or why that one cannot be used. A
/// profile is then refused, never sent to `entry` straight from this computer.
pub fn first_hop(entry: &ProxyEntry) -> Result<Option<ProxyEntry>> {
    if entry.via.is_empty() {
        return Ok(None);
    }
    first_hop_in(&load()?.proxies, entry).map(|first| Some(first.clone()))
}

fn first_hop_in<'a>(stored: &'a [ProxyEntry], entry: &ProxyEntry) -> Result<&'a ProxyEntry> {
    if entry.via == entry.id {
        anyhow::bail!(errcode::code("proxy.viaSelf"));
    }
    let Some(first) = stored.iter().find(|p| p.id == entry.via) else {
        anyhow::bail!(errcode::code("proxy.viaMissing"));
    };
    // Two proxies in a row, no more: a longer chain would be cut short unseen.
    if !first.via.is_empty() {
        anyhow::bail!(errcode::code("proxy.viaNested"));
    }
    Ok(first)
}

/// Refuses a change that gives `entry` a first proxy it cannot go through. An
/// entry whose first proxy was deleted can still be renamed or unchained.
fn check_via(stored: &[ProxyEntry], entry: &ProxyEntry) -> Result<()> {
    let unchanged = stored
        .iter()
        .any(|p| p.id == entry.id && p.via == entry.via);
    if entry.via.is_empty() || unchanged {
        return Ok(());
    }
    first_hop_in(stored, entry)?;
    if stored.iter().any(|p| p.via == entry.id) {
        anyhow::bail!(errcode::code("proxy.viaNested"));
    }
    // The launcher's own requests take one proxy; behind a chain they would stop.
    let launcher = crate::settings::load()
        .ok()
        .and_then(|s| s.launcher_proxy_id);
    if launcher.is_some_and(|id| id == entry.id) {
        anyhow::bail!(errcode::code("proxy.viaLauncher"));
    }
    Ok(())
}

/// Adds a proxy of a backup, unless this exact one is stored; answers its id
/// and whether it is new. A first proxy that is gone is no reason to lose the
/// profile: such a proxy comes back as it was, and is refused when it is used.
pub(crate) fn add_restored(mut entry: ProxyEntry) -> Result<(String, bool)> {
    let _stores = lock_stores();
    let mut s = read()?;
    if let Some(same) = s.proxies.iter().find(|p| entry.same_connection(p)) {
        return Ok((same.id.clone(), false));
    }
    entry.id = uuid::Uuid::new_v4().to_string();
    let id = entry.id.clone();
    s.proxies.push(entry);
    save(&s)?;
    Ok((id, true))
}

/// Upsert that reuses an entry with the same connection tuple.
pub fn upsert_dedup(mut entry: ProxyEntry) -> Result<ProxyEntry> {
    let _stores = lock_stores();
    let mut s = read()?;
    if let Some(existing) = stored_copy(&s.proxies, &entry) {
        return Ok(existing.clone());
    }
    if entry.id.is_empty() {
        entry.id = uuid::Uuid::new_v4().to_string();
    }
    check_via(&s.proxies, &entry)?;
    s.proxies.push(entry.clone());
    save(&s)?;
    Ok(entry)
}

/// Where `entry` lands when a profile already bound to `bound_id` is given it.
///
/// An exact copy already in the store is reused, as in `upsert_dedup`. Failing
/// that, when the bound entry is the same endpoint and login with another
/// password, the new password is a change to that proxy rather than a second
/// one: the bound entry takes it and keeps its id, name, country and notes, so
/// the profile stays bound and nothing is left behind with the old password.
/// Anything else is a different proxy and is added. Returns the entry the
/// profile should be bound to and whether the store changed.
fn place_for_binding(
    store: &mut Vec<ProxyEntry>,
    mut entry: ProxyEntry,
    bound_id: Option<&str>,
) -> (ProxyEntry, bool) {
    if let Some(existing) = stored_copy(store, &entry) {
        return (existing.clone(), false);
    }
    let bound = bound_id
        .filter(|id| !id.is_empty())
        .and_then(|id| store.iter_mut().find(|p| p.id == id));
    if let Some(bound) = bound.filter(|p| p.same_login(&entry)) {
        bound.password = entry.password;
        return (bound.clone(), true);
    }
    if entry.id.is_empty() {
        entry.id = uuid::Uuid::new_v4().to_string();
    }
    store.push(entry.clone());
    (entry, true)
}

/// `upsert_dedup` for a profile that may already be bound to a proxy; a new
/// password for the bound endpoint and login updates that proxy in place.
pub fn upsert_for_binding(entry: ProxyEntry, bound_id: Option<&str>) -> Result<ProxyEntry> {
    let _stores = lock_stores();
    let mut s = read()?;
    let (placed, changed) = place_for_binding(&mut s.proxies, entry, bound_id);
    if changed {
        save(&s)?;
        // A bound proxy that took a new password; a new proxy has no tests.
        forget_route_tests(&s.proxies, &placed.id);
    }
    Ok(placed)
}

pub fn delete(id: &str) -> Result<()> {
    let _stores = lock_stores();
    let mut s = read()?;
    s.proxies.retain(|p| p.id != id);
    save(&s)?;
    forget_route_tests(&s.proxies, id);
    Ok(())
}

/// `forget_tests` for a proxy that changed or went, and for those behind it:
/// what was measured through it says nothing about their new way.
fn forget_route_tests(stored: &[ProxyEntry], id: &str) {
    forget_tests(id);
    for behind in stored.iter().filter(|p| p.via == id) {
        forget_tests(&behind.id);
    }
}

/// Wipes the test history of a proxy, for a caller that holds `lock_stores` and
/// has saved its change: a history that cannot be written is no reason to
/// report that change as failed.
fn forget_tests(id: &str) {
    let wiped = read_history().and_then(|mut hs| match hs.by_proxy.remove(id) {
        Some(_) => save_history(&hs),
        None => Ok(()),
    });
    if let Err(e) = wiped {
        eprintln!("[proxy] test history of {id} kept: {e:#}");
    }
}

pub fn get(id: &str) -> Result<Option<ProxyEntry>> {
    Ok(load()?.proxies.into_iter().find(|p| p.id == id))
}

/// The proxy a profile goes out through: its stored proxy by id, else the
/// inline one a temporary profile carries. A profile bound to a proxy that is
/// gone (deleted, or `proxies.json` unreadable) is refused, since going on
/// would use this machine's own IP. An empty id means no proxy, as the API
/// writes it.
pub fn bound_to(meta: &crate::profile::StoredMeta) -> Result<Option<ProxyEntry>> {
    let id = meta.proxy_id.as_deref().filter(|id| !id.is_empty());
    // A store that cannot be read refuses the launch with its own error.
    let bound = match (id.map(get).transpose()?.flatten(), &meta.inline_proxy) {
        (None, Some(inline)) => Some(with_stored_chain(inline.clone())?),
        (stored, _) => stored,
    };
    match &bound {
        None if id.is_some() => anyhow::bail!(errcode::code("proxy.boundProxyMissing")),
        // Refused here, before anything is started or looked up.
        Some(entry) => first_hop(entry).map(|_| bound),
        None => Ok(None),
    }
}

/// SOCKS5/HTTP CONNECT probe; returns RTT in ms on success.
/// The whole test, greeting to reply: a proxy that accepts and then stalls must
/// fail rather than hold the Test button forever.
const TEST_DEADLINE: std::time::Duration = std::time::Duration::from_secs(20);

pub async fn probe(entry: &ProxyEntry) -> Result<u128> {
    tokio::time::timeout(TEST_DEADLINE, probe_inner(entry))
        .await
        .context(errcode::code("proxy.readTimeout"))?
}

async fn probe_inner(entry: &ProxyEntry) -> Result<u128> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::{timeout, Duration, Instant};

    let started = Instant::now();
    let mut stream: Box<dyn proxy_relay::Io> = if let Some(first) = first_hop(entry)? {
        proxy_relay::dial(entry, Some(&first)).await?.0
    } else {
        let addr = entry.host_port();
        // Resolve apart from connecting so a name that does not resolve is told
        // from a host that refuses.
        let tcp = timeout(Duration::from_secs(8), async {
            let addrs: Vec<SocketAddr> = tokio::net::lookup_host(addr.as_str())
                .await
                .context(errcode::code("proxy.dnsFailed"))?
                .collect();
            if addrs.is_empty() {
                anyhow::bail!("{}", errcode::code("proxy.dnsFailed"));
            }
            Ok(TcpStream::connect(&addrs[..]).await?)
        })
        .await
        .context(errcode::code("proxy.connectTimeout"))??;
        proxy_relay::secure(entry, Box::new(tcp)).await?
    };

    match entry.kind {
        ProxyKind::Socks5 => {
            // RFC 1928 §3 greeting
            let auth_method: u8 = if entry.username.is_empty() {
                0x00
            } else {
                0x02
            };
            stream.write_all(&[0x05, 0x01, auth_method]).await?;
            let mut resp = [0u8; 2];
            stream.read_exact(&mut resp).await?;
            if resp[0] != 0x05 {
                anyhow::bail!("{}", errcode::code("proxy.notSocks5"));
            }
            if resp[1] == 0xFF {
                anyhow::bail!("{}", errcode::code("proxy.authRefused"));
            }
            if auth_method == 0x02 {
                // RFC 1929 user/pass sub-negotiation
                let mut buf = vec![0x01u8];
                buf.push(entry.username.len() as u8);
                buf.extend_from_slice(entry.username.as_bytes());
                buf.push(entry.password.len() as u8);
                buf.extend_from_slice(entry.password.as_bytes());
                stream.write_all(&buf).await?;
                let mut auth_resp = [0u8; 2];
                stream.read_exact(&mut auth_resp).await?;
                if auth_resp[1] != 0x00 {
                    anyhow::bail!("{}", errcode::code("proxy.authRefused"));
                }
            }
            // A greeting proves only that something speaks SOCKS5 on the port.
            // Ask it to reach a real host, as the browser will; a proxy whose
            // upstream is dead used to pass here (upstream 081770c,
            // "proxy-checker").
            let host = b"example.com";
            let mut req = vec![0x05, 0x01, 0x00, 0x03, host.len() as u8];
            req.extend_from_slice(host);
            req.extend_from_slice(&443u16.to_be_bytes());
            stream.write_all(&req).await?;
            let mut reply = [0u8; 2];
            stream.read_exact(&mut reply).await?;
            if reply[1] != 0x00 {
                anyhow::bail!(
                    "{}",
                    errcode::code_with("proxy.socksRefused", &[("code", &reply[1].to_string())])
                );
            }
        }
        ProxyKind::Http | ProxyKind::Https => {
            // CONNECT with Basic auth; read until CRLFCRLF to avoid clipping headers.
            use base64::{engine::general_purpose::STANDARD, Engine as _};
            let mut req = String::from(
                "CONNECT example.com:443 HTTP/1.1\r\n\
                 Host: example.com:443\r\n",
            );
            if !entry.username.is_empty() || !entry.password.is_empty() {
                let creds = format!("{}:{}", entry.username, entry.password);
                let encoded = STANDARD.encode(creds.as_bytes());
                req.push_str(&format!("Proxy-Authorization: Basic {encoded}\r\n"));
            }
            req.push_str("Proxy-Connection: keep-alive\r\n\r\n");
            stream.write_all(req.as_bytes()).await?;

            // Read until CRLFCRLF or 4 KB cap.
            let mut buf = Vec::with_capacity(512);
            let mut tmp = [0u8; 256];
            let head: String = loop {
                let n = timeout(Duration::from_secs(8), stream.read(&mut tmp))
                    .await
                    .context(errcode::code("proxy.readTimeout"))??;
                if n == 0 {
                    break String::from_utf8_lossy(&buf).to_string();
                }
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 4096 {
                    break String::from_utf8_lossy(&buf).to_string();
                }
            };
            let first_line = head.lines().next().unwrap_or("");
            if !first_line.starts_with("HTTP/1.1 200") && !first_line.starts_with("HTTP/1.0 200") {
                anyhow::bail!(
                    "{}",
                    errcode::code_with("proxy.connectFailed", &[("first_line", first_line)])
                );
            }
        }
    }
    Ok(started.elapsed().as_millis())
}

// ---- Bulk import ----
//
// Accepted: socks5://user:pass@host:port, user:pass@host:port, host:port:user:pass,
//           host:port@user:pass, host:port. A trailing `#` is the proxy's name
//           (`#facebook`); `country=X` and `note=Y` there are still read, for
//           lines exported by older builds, but the country a proxy reports is
//           filled in by its test. Whole-line `#` comments are skipped.
//           SOCKS5 when no scheme given.

/// Parse a single proxy line for inline (unsaved) use by the API.
pub fn parse_single(line: &str) -> Option<ProxyEntry> {
    parse_single_as(line, ProxyKind::Socks5)
}

/// `parse_single`, with the protocol of a proxy that names none.
pub fn parse_single_as(line: &str, default_kind: ProxyKind) -> Option<ProxyEntry> {
    let (entry, last_port) = parse_one(line.trim(), &default_kind)?;
    (last_port == entry.port).then_some(entry)
}

/// The most proxies the `host:10001-10010` lines of one paste may add up to.
const MAX_PORT_RANGE: usize = 1000;

/// The proxies of a pasted text, and the numbers of the lines that gave none.
pub fn parse_bulk(text: &str, default_kind: ProxyKind) -> (Vec<ProxyEntry>, Vec<usize>) {
    let mut out = Vec::new();
    let mut skipped = Vec::new();
    let mut from_ranges = 0;
    let mut lines = text.lines().zip(1..);
    while let Some((raw, number)) = lines.next() {
        let mut line = raw.trim().to_string();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Test commands span several lines: `\` in bash, `^` in cmd, a backtick in PowerShell.
        while is_curl(&line) && line.ends_with(['\\', '^', '`']) {
            line.pop();
            let Some((next, _)) = lines.next() else {
                break;
            };
            // The indent stays: it parts the words.
            line.push_str(next.trim_end());
        }
        let Some((first, last_port)) = parse_one(&line, &default_kind) else {
            skipped.push(number);
            continue;
        };
        if last_port == first.port {
            out.push(first);
            continue;
        }
        let ports = first.port..=last_port;
        if from_ranges + ports.len() > MAX_PORT_RANGE {
            skipped.push(number);
            continue;
        }
        from_ranges += ports.len();
        let unnamed = first.name == format!("{}:{}", first.host, first.port);
        out.extend(ports.map(|port| ProxyEntry {
            id: uuid::Uuid::new_v4().to_string(),
            name: if unnamed {
                format!("{}:{port}", first.host)
            } else {
                format!("{} {port}", first.name)
            },
            port,
            ..first.clone()
        }));
    }
    (out, skipped)
}

fn is_curl(line: &str) -> bool {
    matches!(line.split_whitespace().next(), Some("curl" | "curl.exe"))
}

/// Split a command line into words the way a shell does.
fn shell_words(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                word.get_or_insert_default();
            }
            None if c.is_whitespace() => words.extend(word.take()),
            // Before any other character bash keeps the backslash, and so does Windows.
            _ if c == '\\' && quote != Some('\'') => {
                let escaped = chars.next_if(|next| matches!(next, '$' | '`' | '"' | '\\'));
                word.get_or_insert_default().push(escaped.unwrap_or(c));
            }
            _ => word.get_or_insert_default().push(c),
        }
    }
    words.extend(word);
    words
}

/// curl's one-letter options that take a value, as `-U login` or `-Ulogin`.
const CURL_SHORT_WITH_VALUE: &str = "AbcCdDeEFhHKmoPQrtTuUwxXyYz";

/// Read the proxy out of the `curl` test command providers hand out:
/// `curl -x host:port -U "user:pass" https://...`.
fn parse_curl(line: &str) -> Option<(ProxyEntry, u16)> {
    let (mut address, mut login) = (None, None);
    // curl reads a proxy without a scheme as HTTP.
    let mut kind = ProxyKind::Http;
    let mut words = shell_words(line).into_iter();
    while let Some(word) = words.next() {
        if word.starts_with("--") {
            let (flag, value) = match word.split_once('=') {
                Some((flag, value)) => (flag, Some(value.to_string())),
                None => (word.as_str(), None),
            };
            match flag {
                "--proxy" => address = value.or_else(|| words.next()),
                "--socks5" | "--socks5-hostname" => {
                    kind = ProxyKind::Socks5;
                    address = value.or_else(|| words.next());
                }
                "--proxy-user" => login = value.or_else(|| words.next()),
                _ => {}
            }
        } else if let Some(letters) = word.strip_prefix('-') {
            // `-sU login`: letters without a value may stand before the one that has it.
            let Some(at) = letters.find(|c| CURL_SHORT_WITH_VALUE.contains(c)) else {
                continue;
            };
            let (flag, value) = letters[at..].split_at(1);
            let value = if value.is_empty() {
                words.next()
            } else {
                Some(value.to_string())
            };
            match flag {
                "x" => address = value,
                "U" => login = value,
                _ => {}
            }
        }
    }
    let (mut entry, last_port) = parse_one(&address?, &kind)?;
    // curl reads the login inside the proxy address as part of a URL.
    for text in [&mut entry.username, &mut entry.password] {
        *text = percent_encoding::percent_decode_str(text)
            .decode_utf8()
            .ok()?
            .into_owned();
    }
    if let Some(login) = login {
        let (user, pass) = login.split_once(':').unwrap_or((&login, ""));
        entry.username = user.to_string();
        entry.password = pass.to_string();
    }
    Some((entry, last_port))
}

/// `8080` is one port, `10001-10010` a range: its first and last port.
fn parse_ports(text: &str) -> Option<(u16, u16)> {
    let (first, last) = text.split_once('-').unwrap_or((text, text));
    let (first, last) = (first.parse().ok()?, last.parse().ok()?);
    (first <= last).then_some((first, last))
}

/// `host:port`, or `host:first-last` for a range of ports.
fn parse_address(text: &str) -> Option<(String, (u16, u16))> {
    let (host, ports) = text.trim_end_matches('/').rsplit_once(':')?;
    let ipv6 = (host.starts_with('[') && host.ends_with(']'))
        || host.parse::<std::net::Ipv6Addr>().is_ok();
    if host.is_empty() || host.contains('@') || (host.contains(':') && !ipv6) {
        return None;
    }
    Some((host.to_string(), parse_ports(ports)?))
}

/// Tells an address from a login that ends in digits.
fn looks_like_host(host: &str) -> bool {
    host.contains(['.', ':']) || host == "localhost"
}

/// Where the comment of a pasted line starts. A password may hold a `#`, so it
/// counts only at the start, after a space, or, as in share links, right after
/// the address that ends the proxy.
fn comment_start(line: &str) -> Option<usize> {
    line.match_indices('#').map(|(i, _)| i).find(|&i| {
        let (before, after) = (&line[..i], &line[i + 1..]);
        if before.is_empty() || before.ends_with(char::is_whitespace) {
            return true;
        }
        let address_follows = after
            .rsplit_once('@')
            .is_some_and(|(_, end)| parse_address(end).is_some());
        let (has_scheme, rest) = match before.split_once("://") {
            Some((_, rest)) => (true, rest),
            None => (false, before),
        };
        let (login, end) = match rest.rsplit_once('@') {
            Some((login, end)) => (login, end),
            None => ("", rest),
        };
        // `user:123` before an `@` and `host:port@user:123` end in digits, not in an address.
        !(login.is_empty() && address_follows)
            && parse_address(end).is_some_and(|(host, _)| {
                has_scheme
                    || looks_like_host(&host)
                    || parse_address(login).is_none_or(|(first, _)| !looks_like_host(&first))
            })
    })
}

/// One pasted line, and the last port when the line names a range of them.
fn parse_one(line: &str, default_kind: &ProxyKind) -> Option<(ProxyEntry, u16)> {
    if is_curl(line) {
        return parse_curl(line);
    }
    // Optional trailing `# country=US name=foo note=bar`.
    let (main, comment) = match comment_start(line) {
        Some(i) => (line[..i].trim(), Some(line[i + 1..].trim())),
        None => (line, None),
    };
    let is_scheme = |text: &str| {
        text.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    };
    let mut has_scheme = false;
    let (kind, rest) = match main.split_once("://") {
        Some((scheme, rest)) if is_scheme(scheme) => {
            let kind = match scheme.to_ascii_lowercase().as_str() {
                "socks5" | "socks5h" => ProxyKind::Socks5,
                "https" => ProxyKind::Https,
                "http" => ProxyKind::Http,
                _ => return None,
            };
            has_scheme = true;
            (kind, rest)
        }
        _ => (default_kind.clone(), main),
    };

    let login = |text: &str| {
        let (user, pass) = text.split_once(':').unwrap_or((text, ""));
        (user.to_string(), pass.to_string())
    };
    // user:pass@host:port, where the password may hold an `@`.
    let usual = rest
        .rsplit_once('@')
        .and_then(|(left, right)| Some((parse_address(right)?, login(left))));
    // host:port@user:pass
    let swapped = rest
        .split_once('@')
        .and_then(|(left, right)| Some((parse_address(left)?, login(right))));
    // host:port or host:port:user:pass
    let login_last = || {
        // The colons inside `[...]` belong to an IPv6 address.
        let bracket = if rest.starts_with('[') {
            rest.find(']')?
        } else {
            0
        };
        let host = bracket + rest[bracket..].find(':')?;
        let fields: Vec<&str> = rest[host + 1..].splitn(3, ':').collect();
        match fields.as_slice() {
            [_] => Some((parse_address(rest)?, Default::default())),
            // One more `:` may as well be a bare IPv6 address, or a second proxy after a
            // space: not a guess to save.
            [_, _, pass]
                if pass.contains(':')
                    && (!rest[..host].contains([':', '.'])
                        || pass.contains(char::is_whitespace)) =>
            {
                None
            }
            [port, user, pass] => Some((
                parse_address(&rest[..host + 1 + port.len()])?,
                (user.to_string(), pass.to_string()),
            )),
            _ => None,
        }
    };
    let ((host, (port, last_port)), (user, pass)) = match (usual, swapped.or_else(login_last)) {
        // A password that ends in digits reads as a port. A URL has one order; without a
        // scheme the side whose host looks like one is the address.
        (Some(usual), Some(other)) => {
            if !has_scheme && looks_like_host(&other.0 .0) && !looks_like_host(&usual.0 .0) {
                other
            } else {
                usual
            }
        }
        (Some(found), None) | (None, Some(found)) => found,
        (None, None) => return None,
    };
    let mut country = String::new();
    let mut name = String::new();
    let mut notes = String::new();
    // The comment is the name; `key=value` is only for lines older builds wrote.
    let mut name_parts: Vec<&str> = Vec::new();
    if let Some(c) = comment {
        for kv in c.split_whitespace() {
            if let Some(v) = kv.strip_prefix("country=") {
                country = v.to_string();
            } else if let Some(v) = kv.strip_prefix("name=") {
                name = v.to_string();
            } else if let Some(v) = kv.strip_prefix("note=") {
                notes = v.to_string();
            } else {
                name_parts.push(kv.trim_start_matches('#'));
            }
        }
    }
    // A bare comment is the name; fall back to a legacy `name=` when the line
    // carried only `key=value` fields.
    let name = if name_parts.is_empty() {
        name
    } else {
        name_parts.join(" ")
    };
    let entry = ProxyEntry {
        // ID assigned now so pre-save test snapshots key under the kept uuid.
        id: uuid::Uuid::new_v4().to_string(),
        name: if name.is_empty() {
            format!("{host}:{port}")
        } else {
            name
        },
        kind,
        host,
        port,
        username: user,
        password: pass,
        country,
        notes,
        via: String::new(),
    };
    Some((entry, last_port))
}

/// Append the entries that are not already present; returns how many landed.
/// Split out of `bulk_save` so the rule can be tested without a store on disk.
fn append_new(existing: &mut Vec<ProxyEntry>, incoming: Vec<ProxyEntry>) -> usize {
    let mut added = 0usize;
    for mut e in incoming {
        if stored_copy(existing, &e).is_some() {
            continue;
        }
        if e.id.is_empty() {
            e.id = uuid::Uuid::new_v4().to_string();
        }
        existing.push(e);
        added += 1;
    }
    added
}

/// Save many entries; returns count actually persisted. Same duplicate rule as
/// `upsert_dedup`, so a bulk import and an API add agree about what is a copy.
pub fn bulk_save(entries: Vec<ProxyEntry>) -> Result<usize> {
    let _stores = lock_stores();
    let mut store_data = read()?;
    let added = append_new(&mut store_data.proxies, entries);
    save(&store_data)?;
    Ok(added)
}

// ---- UDP probe (SOCKS5 UDP_ASSOCIATE; RFC 1928 §7) ----

/// Resolve a public STUN server to IPv4 (probe target for the UDP relay).
async fn resolve_stun_ipv4() -> Result<(std::net::Ipv4Addr, u16)> {
    const HOSTS: &[&str] = &[
        "stun.l.google.com:19302",
        "stun1.l.google.com:19302",
        "stun.cloudflare.com:3478",
    ];
    for h in HOSTS {
        if let Ok(addrs) = tokio::net::lookup_host(*h).await {
            for a in addrs {
                if let std::net::IpAddr::V4(v4) = a.ip() {
                    return Ok((v4, a.port()));
                }
            }
        }
    }
    anyhow::bail!("{}", errcode::code("proxy.stunNoIpv4"))
}

pub async fn probe_udp(entry: &ProxyEntry) -> Result<u128> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::{timeout, Duration, Instant};

    if !matches!(entry.kind, ProxyKind::Socks5) {
        anyhow::bail!("{}", errcode::code("proxy.udpOnlySocks5"));
    }
    // The datagrams would leave this computer for the second proxy directly.
    if !entry.via.is_empty() {
        anyhow::bail!("{}", errcode::code("proxy.udpNoChain"));
    }
    let started = Instant::now();
    let mut tcp = timeout(
        Duration::from_secs(8),
        TcpStream::connect(entry.host_port()),
    )
    .await
    .context(errcode::code("proxy.connectTimeout"))??;

    let auth_method: u8 = if entry.username.is_empty() {
        0x00
    } else {
        0x02
    };
    tcp.write_all(&[0x05, 0x01, auth_method]).await?;
    let mut greet = [0u8; 2];
    tcp.read_exact(&mut greet).await?;
    if greet[1] == 0xFF {
        anyhow::bail!("{}", errcode::code("proxy.authRefused"));
    }
    if auth_method == 0x02 {
        let mut buf = vec![0x01u8];
        buf.push(entry.username.len() as u8);
        buf.extend_from_slice(entry.username.as_bytes());
        buf.push(entry.password.len() as u8);
        buf.extend_from_slice(entry.password.as_bytes());
        tcp.write_all(&buf).await?;
        let mut ar = [0u8; 2];
        tcp.read_exact(&mut ar).await?;
        if ar[1] != 0x00 {
            anyhow::bail!("auth failed");
        }
    }
    // UDP_ASSOCIATE: cmd=0x03, ATYP=IPv4, addr=0.0.0.0, port=0
    tcp.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .await?;
    let mut hdr = [0u8; 4];
    tcp.read_exact(&mut hdr).await?;
    if hdr[1] != 0x00 {
        anyhow::bail!(
            "{}",
            errcode::code_with("proxy.udpRefused", &[("rep", &format!("{:#x}", hdr[1]))])
        );
    }
    let bind_addr: SocketAddr = match hdr[3] {
        0x01 => {
            // IPv4
            let mut ip = [0u8; 4];
            tcp.read_exact(&mut ip).await?;
            let mut p = [0u8; 2];
            tcp.read_exact(&mut p).await?;
            let port = u16::from_be_bytes(p);
            let v4 = std::net::Ipv4Addr::from(ip);
            // 0.0.0.0 → fall back to TCP peer (where the relay lives).
            if v4.is_unspecified() {
                let peer = tcp.peer_addr()?;
                SocketAddr::new(peer.ip(), port)
            } else {
                SocketAddr::new(std::net::IpAddr::V4(v4), port)
            }
        }
        0x04 => {
            let mut ip = [0u8; 16];
            tcp.read_exact(&mut ip).await?;
            let mut p = [0u8; 2];
            tcp.read_exact(&mut p).await?;
            SocketAddr::new(
                std::net::IpAddr::V6(std::net::Ipv6Addr::from(ip)),
                u16::from_be_bytes(p),
            )
        }
        _ => anyhow::bail!("{}", errcode::code("proxy.udpReplyBadAtyp")),
    };

    // Probe with STUN binding request (DNS-port-53 often blocked, STUN passes).
    let (stun_ip, stun_port) = resolve_stun_ipv4()
        .await
        .context(errcode::code("proxy.stunUnresolved"))?;

    stun_via_relay(
        bind_addr,
        SocketAddr::new(stun_ip.into(), stun_port),
        UDP_PROBE_RESEND,
        UDP_PROBE_WAIT,
    )
    .await?;
    // RFC 1928: dropping TCP control tears down the relay; keep it alive.
    drop(tcp);
    Ok(started.elapsed().as_millis())
}

/// How long the UDP probe waits for its STUN answer in all.
const UDP_PROBE_WAIT: std::time::Duration = std::time::Duration::from_secs(6);
/// When the probe sends its request once more: one lost datagram is not "no UDP".
const UDP_PROBE_RESEND: std::time::Duration = std::time::Duration::from_millis(1500);

/// Sends a STUN Binding Request to `stun` through the SOCKS5 UDP relay at
/// `relay`, sends it again after `resend` if nothing answered, and waits up to
/// `wait` for a Binding Success carrying its own transaction id.
async fn stun_via_relay(
    relay: SocketAddr,
    stun: SocketAddr,
    resend: std::time::Duration,
    wait: std::time::Duration,
) -> Result<()> {
    use tokio::net::UdpSocket;
    use tokio::time::{timeout_at, Instant};

    let local = if relay.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let udp = UdpSocket::bind(local).await?;
    let mut txid = [0u8; 12];
    txid.copy_from_slice(&uuid::Uuid::new_v4().as_bytes()[..12]);
    let pkt = socks5_udp_stun(stun, &txid);
    let end = Instant::now() + wait;
    let mut resend_at = Some(Instant::now() + resend);
    // Not connected: some relays answer from another address than the one
    // they associated, and the random txid is what tells our answer apart.
    udp.send_to(&pkt, relay).await?;
    let mut stray = false;
    // The largest datagram: a smaller buffer is an error on Windows, not a cut.
    let mut buf = vec![0u8; 65536];
    loop {
        // Checked every time round, so a socket that never stops delivering
        // cannot keep the probe past its deadline.
        if Instant::now() >= end {
            let code = if stray {
                "proxy.udpReplyNotStun"
            } else {
                "proxy.udpTimeout"
            };
            anyhow::bail!("{}", errcode::code(code));
        }
        let wake = resend_at.map_or(end, |r| r.min(end));
        let Ok(got) = timeout_at(wake, udp.recv_from(&mut buf)).await else {
            if resend_at.take().is_some() {
                udp.send_to(&pkt, relay).await?;
            }
            continue;
        };
        let (n, from) = match got {
            // Windows reports an ICMP "port unreachable" on the next read;
            // the answer may still come before the deadline.
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionRefused
                ) =>
            {
                continue
            }
            got => got?,
        };
        if stun_success(&buf[..n], &txid) {
            return Ok(());
        }
        // Only the relay's own noise says "UDP came back, but wrong"; a stray
        // packet from elsewhere on the network says nothing about the proxy.
        stray |= from.ip() == relay.ip();
    }
}

/// A STUN Binding Request (RFC 5389) to `dst`, in a SOCKS5 UDP header of its
/// family (ATYP 1 or 4).
fn socks5_udp_stun(dst: SocketAddr, txid: &[u8; 12]) -> Vec<u8> {
    let mut pkt = vec![0u8, 0, 0];
    match dst.ip() {
        std::net::IpAddr::V4(ip) => {
            pkt.push(0x01);
            pkt.extend_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            pkt.push(0x04);
            pkt.extend_from_slice(&ip.octets());
        }
    }
    pkt.extend_from_slice(&dst.port().to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42]);
    pkt.extend_from_slice(txid);
    pkt
}

/// A STUN Binding Success for `txid` anywhere in a relayed datagram: the
/// cookie and our random txid decide, not the SOCKS5 wrapper, which some
/// relays fill in their own way.
fn stun_success(d: &[u8], txid: &[u8; 12]) -> bool {
    d.windows(20).any(|w| {
        w[..2] == [0x01, 0x01] && w[4..8] == [0x21, 0x12, 0xA4, 0x42] && w[8..] == txid[..]
    })
}

// ---- Geo lookup ----

#[derive(Debug, Clone, Serialize)]
pub struct GeoInfo {
    pub ip: String,
    pub country: String,
    /// ISO 3166-1 alpha-2.
    pub country_code: String,
    pub region: String,
    pub city: String,
    pub isp: String,
    pub timezone: String,
    pub latitude: f64,
    pub longitude: f64,
    pub provider: String,
}

/// Probe IP/country the world sees when traffic exits the proxy.
pub async fn geo_check(entry: &ProxyEntry, provider_override: Option<String>) -> Result<GeoInfo> {
    geo_check_via(Some(entry), provider_override).await
}

/// Probe geo through `entry` if Some, else direct; provider default ipwho.is.
pub async fn geo_check_via(
    entry: Option<&ProxyEntry>,
    provider_override: Option<String>,
) -> Result<GeoInfo> {
    geo_lookup(entry, provider_override, None).await
}

/// This computer's own address as one IP family sees it: the direct lookup with
/// the socket bound to that family's unspecified address, so a dual-stack host
/// is asked over IPv4 and over IPv6 separately.
pub async fn geo_check_direct_from(local: std::net::IpAddr) -> Result<GeoInfo> {
    geo_lookup(None, None, Some(local)).await
}

/// Providers, all over TLS. Plain HTTP is never used: a proxy on the path could
/// answer an HTTP lookup with any exit IP, and these answers feed the real-IP
/// guard and the launch values. (ip-api.com's free tier is HTTP only, so it is
/// not a provider here; a saved choice of it counts as the default.)
const GEO_PROVIDERS: [&str; 2] = ["ipwho.is", "ipapi.co"];
const GEO_DEFAULT_PROVIDER: &str = "ipwho.is";
/// A provider that has not answered by now gets the next one started beside it.
const GEO_HEDGE_AFTER: std::time::Duration = std::time::Duration::from_millis(1250);

fn geo_url(provider: &str) -> &'static str {
    match provider {
        "ipapi.co" => "https://ipapi.co/json/",
        _ => "https://ipwho.is/",
    }
}

/// The chosen provider first (an unknown or retired name counts as the
/// default), then the other one.
fn geo_order(chosen: &str) -> Vec<&'static str> {
    let first = GEO_PROVIDERS
        .iter()
        .copied()
        .find(|p| *p == chosen)
        .unwrap_or(GEO_DEFAULT_PROVIDER);
    std::iter::once(first)
        .chain(GEO_PROVIDERS.iter().copied().filter(|p| *p != first))
        .collect()
}

/// One provider's JSON as a `GeoInfo`. A body with no usable IP is an error,
/// not an empty answer: the real-IP guard reads "no IP" as "cannot tell", and a
/// provider that answered nothing must let the next one try.
fn parse_geo(provider: &str, body: &serde_json::Value) -> Result<GeoInfo> {
    let s = |v: &serde_json::Value, k: &str| {
        v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string()
    };
    let f = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_f64()).unwrap_or(0.0);
    let nested = |outer: &str, inner: &str| {
        body.get(outer)
            .and_then(|c| c.get(inner))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string()
    };
    let provider = provider.to_string();
    let info = match provider.as_str() {
        "ipapi.co" => {
            if body.get("error").and_then(|e| e.as_bool()) == Some(true) {
                anyhow::bail!("ipapi.co: {}", s(body, "reason"));
            }
            GeoInfo {
                ip: s(body, "ip"),
                country: s(body, "country_name"),
                country_code: s(body, "country_code"),
                region: s(body, "region"),
                city: s(body, "city"),
                isp: s(body, "org"),
                timezone: s(body, "timezone"),
                latitude: f(body, "latitude"),
                longitude: f(body, "longitude"),
                provider,
            }
        }
        _ => {
            if body.get("success").and_then(|e| e.as_bool()) == Some(false) {
                anyhow::bail!("ipwho.is: {}", s(body, "message"));
            }
            GeoInfo {
                ip: s(body, "ip"),
                country: s(body, "country"),
                country_code: s(body, "country_code"),
                region: s(body, "region"),
                city: s(body, "city"),
                isp: nested("connection", "isp"),
                timezone: nested("timezone", "id"),
                latitude: f(body, "latitude"),
                longitude: f(body, "longitude"),
                provider,
            }
        }
    };
    if info.ip.parse::<std::net::IpAddr>().is_err() {
        anyhow::bail!("{}", errcode::code("proxy.geoNoAnswer"));
    }
    Ok(info)
}

/// Ask `order` in turn: the next provider starts when the one in flight fails,
/// or has not answered after `hedge_after` (then both run and the first good
/// answer wins). Errors only when every provider has failed, with the last error.
async fn hedged_geo<F, Fut>(
    order: &[&'static str],
    hedge_after: std::time::Duration,
    lookup: F,
) -> Result<GeoInfo>
where
    F: Fn(&'static str) -> Fut,
    Fut: std::future::Future<Output = Result<GeoInfo>>,
{
    use futures_util::stream::{FuturesUnordered, StreamExt};
    let mut running = FuturesUnordered::new();
    let mut queue = order.iter().copied();
    let mut last = anyhow::anyhow!("{}", errcode::code("proxy.geoNoAnswer"));
    loop {
        if running.is_empty() {
            match queue.next() {
                Some(p) => running.push(lookup(p)),
                None => return Err(last),
            }
        }
        tokio::select! {
            Some(res) = running.next() => match res {
                Ok(info) => return Ok(info),
                Err(e) => last = e,
            },
            _ = tokio::time::sleep(hedge_after) => {
                if let Some(p) = queue.next() {
                    running.push(lookup(p));
                }
            }
        }
    }
}

/// `entry` for a `reqwest` client of the launcher, names looked up by the
/// proxy. A chained proxy is reached through a relay, which must live as long
/// as the client.
pub async fn client_proxy(
    entry: &ProxyEntry,
) -> Result<(reqwest::Proxy, Option<proxy_relay::RelayHandle>)> {
    let relay = if entry.via.is_empty() {
        None
    } else {
        Some(proxy_relay::start(entry.clone()).await?)
    };
    let url = match &relay {
        Some(relay) => relay.reqwest_proxy_url(),
        None => entry.reqwest_proxy_url("socks5h"),
    };
    let proxy = reqwest::Proxy::all(&url).context(errcode::code("proxy.badUrl"))?;
    Ok((proxy, relay))
}

async fn geo_lookup(
    entry: Option<&ProxyEntry>,
    provider_override: Option<String>,
    local_address: Option<std::net::IpAddr>,
) -> Result<GeoInfo> {
    let chosen = provider_override
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| {
            settings::load()
                .ok()
                .and_then(|s| s.geo_checker)
                .unwrap_or_else(|| GEO_DEFAULT_PROVIDER.into())
        });

    let mut builder = reqwest::Client::builder().timeout(std::time::Duration::from_secs(8));
    // Lives until the lookup is over.
    let mut _relay = None;
    if let Some(entry) = entry {
        let (proxy, relay) = client_proxy(entry).await?;
        _relay = relay;
        builder = builder.proxy(proxy);
    } else {
        // Direct check: bypass any system proxy.
        builder = builder.no_proxy();
        if let Some(local) = local_address {
            builder = builder.local_address(local);
        }
    }
    // One client, so every provider is asked through the same proxy.
    let client = builder.build()?;

    hedged_geo(&geo_order(&chosen), GEO_HEDGE_AFTER, |provider| {
        let client = client.clone();
        async move {
            let body: serde_json::Value = client
                .get(geo_url(provider))
                .send()
                .await?
                .error_for_status()?
                .json()
                .await?;
            parse_geo(provider, &body)
        }
    })
    .await
}

/// Map ISO-3166 alpha-2 to BCP-47 locale (coarse).
pub fn country_to_locale(cc: &str) -> &'static str {
    match cc.to_ascii_uppercase().as_str() {
        "US" => "en-US",
        "GB" | "UK" => "en-GB",
        "CA" => "en-CA",
        "AU" => "en-AU",
        "NZ" => "en-NZ",
        "IE" => "en-IE",
        "ZA" => "en-ZA",
        "IN" => "en-IN",
        "DE" => "de-DE",
        "AT" => "de-AT",
        "CH" => "de-CH",
        "FR" => "fr-FR",
        "BE" => "fr-BE",
        "ES" => "es-ES",
        "MX" => "es-MX",
        "AR" => "es-AR",
        "CO" => "es-CO",
        "CL" => "es-CL",
        "IT" => "it-IT",
        "NL" => "nl-NL",
        "PL" => "pl-PL",
        "BR" => "pt-BR",
        "PT" => "pt-PT",
        "RO" => "ro-RO",
        "RU" => "ru-RU",
        "BY" => "be-BY",
        "UA" => "uk-UA",
        "TR" => "tr-TR",
        "GR" => "el-GR",
        "CZ" => "cs-CZ",
        "SK" => "sk-SK",
        "HU" => "hu-HU",
        "SE" => "sv-SE",
        "FI" => "fi-FI",
        "NO" => "nb-NO",
        "DK" => "da-DK",
        "BG" => "bg-BG",
        "HR" => "hr-HR",
        "SI" => "sl-SI",
        "RS" => "sr-RS",
        "IL" => "he-IL",
        "SA" | "AE" | "EG" => "ar-SA",
        "ID" => "id-ID",
        "MY" => "ms-MY",
        "PH" => "fil-PH",
        "VN" => "vi-VN",
        "TH" => "th-TH",
        "CN" => "zh-CN",
        "HK" => "zh-HK",
        "TW" => "zh-TW",
        "JP" => "ja-JP",
        "KR" => "ko-KR",
        _ => "en-US",
    }
}

// ---- Test history ----

/// One observation of a proxy's exit state; same-IP consecutive entries collapse.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TestSnapshot {
    pub first_seen: String,
    pub last_seen: String,
    pub ip: String,
    pub country_code: String,
    pub country: String,
    pub region: String,
    pub city: String,
    pub isp: String,
    pub timezone: String,
    pub latitude: f64,
    pub longitude: f64,
    pub tcp_ms: Option<u128>,
    pub udp_ms: Option<u128>,
    pub udp_error: Option<String>,
    pub provider: String,
    /// `None` for snapshots written before retries existed.
    #[serde(default)]
    pub status: Option<TestStatus>,
    #[serde(default)]
    pub failure_reason: Option<FailureReason>,
    /// TCP attempts made; 0 for snapshots written before retries existed.
    #[serde(default)]
    pub attempts: u8,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TestStatus {
    Working,
    /// Connected, but only after at least one failed attempt.
    Unstable,
    Failed,
}

// `proxy_bypassed` (exit IP equals this machine's direct IP) is not a reason
// yet: a test never looks up the direct IP, and a second geo call per test is
// not cheap.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureReason {
    AuthenticationFailed,
    Timeout,
    DnsFailed,
    Unreachable,
    ProtocolError,
    /// The first proxy of a chain failed, so this one was never reached.
    FirstProxyFailed,
}

/// Whether a chain is set up wrong, which no second try can change.
fn chain_broken(text: &str) -> bool {
    ["proxy.viaMissing", "proxy.viaNested", "proxy.viaSelf"]
        .iter()
        .any(|code| errcode::has_code(text, code))
}

/// Derive why an attempt failed from the error kinds it carried.
fn classify_failure(err: &anyhow::Error) -> FailureReason {
    use std::io::ErrorKind::{ConnectionRefused, HostUnreachable, NetworkUnreachable, TimedOut};
    let text = format!("{err:#}");
    if errcode::has_code(&text, "proxy.viaFailed") || chain_broken(&text) {
        return FailureReason::FirstProxyFailed;
    }
    if errcode::has_code(&text, "proxy.viaRefused") {
        return FailureReason::Unreachable;
    }
    if errcode::has_code(&text, "proxy.authRefused")
        || ["1.0", "1.1"]
            .iter()
            .any(|v| text.contains(&format!("proxy.connectFailed|first_line=HTTP/{v} 407")))
    {
        return FailureReason::AuthenticationFailed;
    }
    if errcode::has_code(&text, "proxy.dnsFailed") {
        return FailureReason::DnsFailed;
    }
    if errcode::has_code(&text, "proxy.connectTimeout")
        || errcode::has_code(&text, "proxy.readTimeout")
    {
        return FailureReason::Timeout;
    }
    // SOCKS5 replies 3, 4, 5: network unreachable, host unreachable, refused.
    if ["3", "4", "5"]
        .iter()
        .any(|c| text.contains(&format!("proxy.socksRefused|code={c}]]")))
    {
        return FailureReason::Unreachable;
    }
    match err
        .chain()
        .find_map(|e| e.downcast_ref::<std::io::Error>())
        .map(|e| e.kind())
    {
        Some(ConnectionRefused | HostUnreachable | NetworkUnreachable) => {
            FailureReason::Unreachable
        }
        Some(TimedOut) => FailureReason::Timeout,
        _ => FailureReason::ProtocolError,
    }
}

struct TcpOutcome {
    ms: Option<u128>,
    attempts: u8,
    status: TestStatus,
    reason: Option<FailureReason>,
}

const MAX_ATTEMPTS: u8 = 3;
const RETRY_BACKOFF: std::time::Duration = std::time::Duration::from_millis(250);

/// Up to `MAX_ATTEMPTS` TCP probes, stopping at the first success or at an
/// authentication failure (retrying a wrong password only risks a lockout).
/// All attempts share `budget`, so a dead proxy is no slower than one probe.
async fn probe_with_retries(entry: &ProxyEntry, budget: std::time::Duration) -> TcpOutcome {
    let started = tokio::time::Instant::now();
    let mut attempts = 0u8;
    let mut earlier = None;
    loop {
        attempts += 1;
        let remaining = budget.saturating_sub(started.elapsed());
        let res = tokio::time::timeout(remaining, probe_inner(entry)).await;
        let cut = res.is_err();
        let res = res.unwrap_or_else(|_| Err(anyhow::anyhow!(errcode::code("proxy.readTimeout"))));
        let err = match res {
            Ok(ms) => {
                let status = if attempts == 1 {
                    TestStatus::Working
                } else {
                    TestStatus::Unstable
                };
                return TcpOutcome {
                    ms: Some(ms),
                    attempts,
                    status,
                    reason: None,
                };
            }
            Err(e) => e,
        };
        // A try the budget cut short says less than the one before it.
        let reason = match earlier {
            Some(earlier) if cut => earlier,
            _ => classify_failure(&err),
        };
        earlier = Some(reason);
        let text = format!("{err:#}");
        let backoff = RETRY_BACKOFF * u32::from(attempts);
        if attempts == MAX_ATTEMPTS
            || reason == FailureReason::AuthenticationFailed
            || errcode::has_code(&text, "proxy.authRefused")
            || chain_broken(&text)
            || started.elapsed() + backoff >= budget
        {
            return TcpOutcome {
                ms: None,
                attempts,
                status: TestStatus::Failed,
                reason: Some(reason),
            };
        }
        tokio::time::sleep(backoff).await;
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct HistoryStore {
    #[serde(default)]
    by_proxy: HashMap<String, Vec<TestSnapshot>>,
}

fn history_path() -> Result<PathBuf> {
    Ok(store::config_root()?.join("proxies-history.json"))
}

fn load_history() -> Result<HistoryStore> {
    let _stores = lock_stores();
    read_history()
}

/// `load_history` for a caller that already holds `lock_stores`.
fn read_history() -> Result<HistoryStore> {
    store::read_json_or_default(&history_path()?)
}

fn save_history(s: &HistoryStore) -> Result<()> {
    let body = serde_json::to_string_pretty(s)?;
    crate::profile::atomic_write(&history_path()?, body.as_bytes())?;
    Ok(())
}

/// `record_test`, but a history that cannot be written does not turn a
/// finished test into a failed one.
fn keep_test(tested: &ProxyEntry, mut snap: TestSnapshot) -> TestSnapshot {
    match record_test(tested, snap.clone()) {
        Ok(recorded) => recorded,
        Err(e) => {
            eprintln!("[proxy] test result of {} not saved: {e:#}", tested.id);
            snap.first_seen = snap.last_seen.clone();
            snap
        }
    }
}

/// Whether the stored proxy got another address or login since `tested` was
/// read. One that is not stored has not: the paste dialog tests before it saves.
fn changed_since(stored: &[ProxyEntry], tested: &ProxyEntry) -> bool {
    stored
        .iter()
        .any(|p| p.id == tested.id && !p.same_connection(tested))
}

/// Persist a test result; same-IP entries collapse, capped at 50 per proxy.
/// A result of an address or login the proxy no longer has is not kept.
fn record_test(tested: &ProxyEntry, mut snap: TestSnapshot) -> Result<TestSnapshot> {
    let _stores = lock_stores();
    if tested.id.is_empty() || changed_since(&read()?.proxies, tested) {
        if snap.first_seen.is_empty() {
            snap.first_seen = snap.last_seen.clone();
        }
        return Ok(snap);
    }
    let mut hs = read_history()?;
    let entries = hs.by_proxy.entry(tested.id.clone()).or_default();
    if let Some(last) = entries.last_mut() {
        if !snap.ip.is_empty() && last.ip == snap.ip {
            last.last_seen = snap.last_seen.clone();
            last.tcp_ms = snap.tcp_ms;
            last.udp_ms = snap.udp_ms;
            last.udp_error = snap.udp_error.clone();
            last.status = snap.status;
            last.failure_reason = snap.failure_reason;
            last.attempts = snap.attempts;
            let out = last.clone();
            save_history(&hs)?;
            return Ok(out);
        }
    }
    if snap.first_seen.is_empty() {
        snap.first_seen = snap.last_seen.clone();
    }
    entries.push(snap.clone());
    if entries.len() > 50 {
        let drop = entries.len() - 50;
        entries.drain(..drop);
    }
    save_history(&hs)?;
    Ok(snap)
}

pub fn history(proxy_id: &str) -> Result<Vec<TestSnapshot>> {
    let hs = load_history()?;
    Ok(hs.by_proxy.get(proxy_id).cloned().unwrap_or_default())
}

/// Where a proxy exited when it was last tested, and when (unix seconds).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LatestExit {
    pub ip: String,
    /// ISO 3166-1 alpha-2, upper case; empty when unknown.
    pub country: String,
    pub at: u64,
}

/// Proxy id -> the exit of its latest test that connected, one history read for
/// all of them. A failed test after a good one does not erase the good exit.
pub fn latest_exits() -> std::collections::HashMap<String, LatestExit> {
    let Ok(hs) = load_history() else {
        return Default::default();
    };
    hs.by_proxy
        .into_iter()
        .filter_map(|(id, snaps)| {
            let last = snaps.into_iter().rev().find(|s| {
                let connected = match s.status {
                    Some(status) => status != TestStatus::Failed,
                    None => s.tcp_ms.is_some(),
                };
                connected && !s.ip.is_empty()
            })?;
            Some((
                id,
                LatestExit {
                    ip: last.ip,
                    country: last.country_code.to_ascii_uppercase(),
                    at: crate::last_launch::stamp(&last.last_seen),
                },
            ))
        })
        .collect()
}

/// Proxy id -> its latest test, one history read for all of them.
pub fn latest_tests() -> HashMap<String, TestSnapshot> {
    let by_proxy = load_history().map(|hs| hs.by_proxy).unwrap_or_default();
    by_proxy
        .into_iter()
        .filter_map(|(id, mut snaps)| Some((id, snaps.pop()?)))
        .collect()
}

pub fn latest_test(proxy_id: &str) -> Option<TestSnapshot> {
    load_history()
        .ok()
        .and_then(|hs| hs.by_proxy.get(proxy_id).and_then(|v| v.last().cloned()))
}

fn unix_now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("@{s}")
}

/// Run TCP + UDP + geo, persist into history, auto-fill country tag.
pub async fn full_test(entry: &ProxyEntry) -> Result<TestSnapshot> {
    let now = unix_now();

    let tcp = probe_with_retries(entry, TEST_DEADLINE).await;
    let udp_res = if matches!(entry.kind, ProxyKind::Socks5) {
        Some(probe_udp(entry).await)
    } else {
        None
    };
    let geo_res = geo_check(entry, None).await;

    // TCP failure → zero geo so snapshot reads "Failed, no IP".
    let tcp_failed = tcp.ms.is_none();
    let (ip, country_code, country, region, city, isp, tz, lat, lng, provider) =
        match (&geo_res, tcp_failed) {
            (Ok(g), false) => (
                g.ip.clone(),
                g.country_code.clone(),
                g.country.clone(),
                g.region.clone(),
                g.city.clone(),
                g.isp.clone(),
                g.timezone.clone(),
                g.latitude,
                g.longitude,
                g.provider.clone(),
            ),
            _ => (
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                String::new(),
                0.0,
                0.0,
                String::new(),
            ),
        };

    let snap = TestSnapshot {
        first_seen: String::new(),
        last_seen: now,
        ip,
        country_code,
        country,
        region,
        city,
        isp,
        timezone: tz,
        latitude: lat,
        longitude: lng,
        tcp_ms: tcp.ms,
        udp_ms: udp_res.as_ref().and_then(|r| r.as_ref().ok().copied()),
        udp_error: udp_res
            .as_ref()
            .and_then(|r| r.as_ref().err().map(|e| e.to_string())),
        provider,
        status: Some(tcp.status),
        failure_reason: tcp.reason,
        attempts: tcp.attempts,
    };

    let recorded = keep_test(entry, snap);

    // Backfill empty country tag on the stored entry.
    if !recorded.country_code.is_empty() {
        if let Err(e) = fill_country(entry, &recorded.country_code) {
            eprintln!("[proxy] country of {} not saved: {e:#}", entry.id);
        }
    }

    Ok(recorded)
}

fn fill_country(tested: &ProxyEntry, country: &str) -> Result<()> {
    let _stores = lock_stores();
    let mut s = read()?;
    if changed_since(&s.proxies, tested) {
        return Ok(());
    }
    if let Some(p) = s.proxies.iter_mut().find(|p| p.id == tested.id) {
        if p.country.is_empty() || p.country == "—" {
            p.country = country.into();
            save(&s)?;
        }
    }
    Ok(())
}

/// Fallback country → IANA timezone for providers that omit timezone.
pub fn country_to_timezone(cc: &str) -> &'static str {
    match cc.to_ascii_uppercase().as_str() {
        "US" => "America/New_York",
        "CA" => "America/Toronto",
        "GB" | "UK" => "Europe/London",
        "DE" => "Europe/Berlin",
        "FR" => "Europe/Paris",
        "ES" => "Europe/Madrid",
        "IT" => "Europe/Rome",
        "NL" => "Europe/Amsterdam",
        "PL" => "Europe/Warsaw",
        "PT" => "Europe/Lisbon",
        "RO" => "Europe/Bucharest",
        "RU" => "Europe/Moscow",
        "UA" => "Europe/Kyiv",
        "TR" => "Europe/Istanbul",
        "GR" => "Europe/Athens",
        "CZ" => "Europe/Prague",
        "HU" => "Europe/Budapest",
        "SE" => "Europe/Stockholm",
        "FI" => "Europe/Helsinki",
        "NO" => "Europe/Oslo",
        "DK" => "Europe/Copenhagen",
        "CH" => "Europe/Zurich",
        "AT" => "Europe/Vienna",
        "BR" => "America/Sao_Paulo",
        "AR" => "America/Argentina/Buenos_Aires",
        "MX" => "America/Mexico_City",
        "AU" => "Australia/Sydney",
        "NZ" => "Pacific/Auckland",
        "IN" => "Asia/Kolkata",
        "ID" => "Asia/Jakarta",
        "MY" => "Asia/Kuala_Lumpur",
        "SG" => "Asia/Singapore",
        "TH" => "Asia/Bangkok",
        "VN" => "Asia/Ho_Chi_Minh",
        "CN" => "Asia/Shanghai",
        "HK" => "Asia/Hong_Kong",
        "TW" => "Asia/Taipei",
        "JP" => "Asia/Tokyo",
        "KR" => "Asia/Seoul",
        "IL" => "Asia/Jerusalem",
        "SA" => "Asia/Riyadh",
        "AE" => "Asia/Dubai",
        _ => "UTC",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(user: &str, pass: &str) -> ProxyEntry {
        ProxyEntry {
            id: String::new(),
            name: format!("{user}@proxy.example.com"),
            kind: ProxyKind::Socks5,
            host: "proxy.example.com".into(),
            port: 1080,
            username: user.into(),
            password: pass.into(),
            country: String::new(),
            notes: String::new(),
            via: String::new(),
        }
    }

    /// What a fake SOCKS5 UDP relay does with each request it receives.
    #[derive(Clone, Copy)]
    enum Relay {
        /// A Binding Success for the request's own txid.
        Answers,
        /// Datagrams of 20+ bytes that are not our answer: noise, and a
        /// Binding Success for someone else's transaction.
        Garbage,
        Silent,
        /// Loses the first request, answers the second.
        AnswersTheResend,
    }

    /// A relay on localhost; returns its address and how many requests it saw.
    async fn fake_relay(
        mode: Relay,
    ) -> (SocketAddr, std::sync::Arc<std::sync::atomic::AtomicUsize>) {
        use std::sync::atomic::Ordering;
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = sock.local_addr().unwrap();
        let seen = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = seen.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 1500];
            while let Ok((n, from)) = sock.recv_from(&mut buf).await {
                let nth = count.fetch_add(1, Ordering::SeqCst);
                let txid = &buf[n - 12..n];
                let mut answer = vec![0, 0, 0, 0x01, 192, 0, 2, 1, 0x0d, 0x96];
                answer.extend_from_slice(&[0x01, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42]);
                let reply = match mode {
                    Relay::Silent => continue,
                    Relay::AnswersTheResend if nth == 0 => continue,
                    Relay::Answers | Relay::AnswersTheResend => {
                        answer.extend_from_slice(txid);
                        answer
                    }
                    Relay::Garbage => {
                        sock.send_to(&[0xAB; 32], from).await.unwrap();
                        answer.extend_from_slice(&[0x5A; 12]);
                        answer
                    }
                };
                sock.send_to(&reply, from).await.unwrap();
            }
        });
        (addr, seen)
    }

    const STUN: &str = "192.0.2.1:3478";
    const RESEND: std::time::Duration = std::time::Duration::from_millis(100);
    const WAIT: std::time::Duration = std::time::Duration::from_millis(600);

    #[tokio::test]
    async fn udp_works_when_the_relay_answers_our_stun_request() {
        let (relay, seen) = fake_relay(Relay::Answers).await;
        stun_via_relay(relay, STUN.parse().unwrap(), RESEND, WAIT)
            .await
            .unwrap();
        // One, unless a slow CI runner let the 100 ms resend fire first.
        assert!(seen.load(std::sync::atomic::Ordering::SeqCst) >= 1);
    }

    #[tokio::test]
    async fn a_reply_that_is_not_our_stun_answer_is_not_udp() {
        let (relay, _) = fake_relay(Relay::Garbage).await;
        let err = stun_via_relay(relay, STUN.parse().unwrap(), RESEND, WAIT)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("proxy.udpReplyNotStun"), "{err}");
    }

    #[tokio::test]
    async fn a_silent_relay_is_no_udp_after_one_resend() {
        let (relay, seen) = fake_relay(Relay::Silent).await;
        let err = stun_via_relay(relay, STUN.parse().unwrap(), RESEND, WAIT)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("proxy.udpTimeout"), "{err}");
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn one_lost_datagram_is_not_no_udp() {
        let (relay, seen) = fake_relay(Relay::AnswersTheResend).await;
        stun_via_relay(relay, STUN.parse().unwrap(), RESEND, WAIT)
            .await
            .unwrap();
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 2);
    }

    /// Windows turns the ICMP "port unreachable" for a closed relay port into
    /// an error on the next read; that must not end the wait early.
    #[tokio::test]
    async fn an_icmp_reset_does_not_end_the_wait() {
        let closed = {
            let s = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            s.local_addr().unwrap()
        };
        let began = std::time::Instant::now();
        let err = stun_via_relay(closed, STUN.parse().unwrap(), RESEND, WAIT)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("proxy.udpTimeout"), "{err}");
        assert!(
            began.elapsed() >= WAIT,
            "gave up after {:?}",
            began.elapsed()
        );
    }

    #[test]
    fn a_stun_answer_counts_only_for_its_own_transaction() {
        let txid = [7u8; 12];
        let mut answer = vec![0x01, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42];
        answer.extend_from_slice(&txid);
        assert!(stun_success(&answer, &txid));
        assert!(!stun_success(&answer, &[8u8; 12]));
        // A request echoed back is not an answer.
        assert!(!stun_success(
            &socks5_udp_stun(STUN.parse().unwrap(), &txid),
            &txid
        ));
    }

    #[test]
    fn a_profile_proxy_that_is_gone_is_refused_and_an_empty_id_means_none() {
        let _config = store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        store::set_config_root(Some(dir.path().to_path_buf()));
        let kept = upsert(entry("kept", "secret")).unwrap();
        let meta = |id: &str| crate::profile::StoredMeta {
            proxy_id: Some(id.into()),
            ..Default::default()
        };
        let gone = bound_to(&meta("deleted"));
        let empty = bound_to(&meta(""));
        let found = bound_to(&meta(&kept.id));
        let inline = bound_to(&crate::profile::StoredMeta {
            inline_proxy: Some(entry("inline", "secret")),
            ..meta("deleted")
        });
        store::set_config_root(None);

        let gone = format!("{:#}", gone.unwrap_err());
        assert!(
            errcode::has_code(&gone, "proxy.boundProxyMissing"),
            "{gone}"
        );
        assert!(empty.unwrap().is_none(), "an empty id is no proxy");
        assert_eq!(found.unwrap().unwrap().id, kept.id);
        assert_eq!(inline.unwrap().unwrap().username, "inline");
    }

    fn behind(first: &ProxyEntry, host: &str) -> ProxyEntry {
        ProxyEntry {
            host: host.into(),
            via: first.id.clone(),
            ..entry("second", "secret")
        }
    }

    #[test]
    fn a_proxy_goes_through_one_other_and_never_falls_back_to_none() {
        let _config = store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        store::set_config_root(Some(dir.path().to_path_buf()));
        let outcome = std::panic::catch_unwind(|| {
            let refused = |result: Result<ProxyEntry>, code: &str| {
                let error = format!("{:#}", result.unwrap_err());
                assert!(errcode::has_code(&error, code), "{error}");
            };
            let first = upsert(entry("first", "secret")).unwrap();
            let second = upsert(behind(&first, "second.example.com")).unwrap();
            keep_test(&second, snap("1.1.1.1"));
            edit(&first.id, |p, _| p.name = "renamed".into()).unwrap();
            assert_eq!(latest_exits().len(), 1);
            edit(&first.id, |p, _| p.port += 1).unwrap();
            assert!(latest_exits().is_empty(), "a test of the old way");
            keep_test(&second, snap("1.1.1.1"));
            assert_eq!(first_hop(&second).unwrap().unwrap().id, first.id);

            // Three in a row, from either end, and a proxy behind itself.
            refused(
                upsert(behind(&second, "third.example.com")),
                "proxy.viaNested",
            );
            let other = upsert(entry("other", "secret")).unwrap();
            let chained = ProxyEntry {
                via: other.id.clone(),
                ..first.clone()
            };
            refused(upsert(chained), "proxy.viaNested");
            let itself = edit(&other.id, |p, _| p.via = p.id.clone()).map(Option::unwrap);
            refused(itself, "proxy.viaSelf");
            assert!(get(&other.id).unwrap().unwrap().via.is_empty());
            let launcher = crate::settings::Settings {
                launcher_proxy_id: Some(other.id.clone()),
                ..crate::settings::defaults()
            };
            crate::settings::save(&launcher).unwrap();
            let launcher = edit(&other.id, |p, _| p.via = first.id.clone()).map(Option::unwrap);
            refused(launcher, "proxy.viaLauncher");

            // The same proxy carried by a temporary profile, or tested from a
            // pasted list, goes through the first one as well.
            let line = ProxyEntry {
                id: String::new(),
                via: String::new(),
                kind: ProxyKind::Http,
                host: "Second.example.com".into(),
                ..second.clone()
            };
            let inline = crate::profile::StoredMeta {
                inline_proxy: Some(line.clone()),
                ..Default::default()
            };
            assert_eq!(bound_to(&inline).unwrap().unwrap().via, first.id);
            assert_eq!(upsert_dedup(line).unwrap().id, second.id);
            // The stored one without its chain is what the editor tests.
            let unchained = ProxyEntry {
                via: String::new(),
                ..second.clone()
            };
            assert!(with_stored_chain(unchained).unwrap().via.is_empty());

            // Without its first proxy it is refused, not used directly, and can
            // still be renamed.
            delete(&first.id).unwrap();
            let meta = crate::profile::StoredMeta {
                proxy_id: Some(second.id.clone()),
                ..Default::default()
            };
            refused(bound_to(&meta).map(Option::unwrap), "proxy.viaMissing");
            assert!(latest_exits().is_empty(), "a test of the whole chain");
            let renamed = edit(&second.id, |p, _| p.name = "renamed".into());
            assert_eq!(renamed.unwrap().unwrap().via, first.id);
            edit(&second.id, |p, _| p.via.clear()).unwrap();
            assert!(bound_to(&meta).unwrap().is_some());
        });
        store::set_config_root(None);
        outcome.unwrap();
    }

    /// A pasted line cannot say that its proxy is behind another one. Added as a
    /// copy, it would show this computer's address to a proxy that is chained.
    #[test]
    fn a_line_without_a_chain_reuses_the_chained_proxy() {
        let first = ProxyEntry {
            id: "first".into(),
            ..entry("first", "secret")
        };
        let chained = ProxyEntry {
            id: "chained".into(),
            ..behind(&first, "second.example.com")
        };
        let line = ProxyEntry {
            via: String::new(),
            id: String::new(),
            ..chained.clone()
        };
        let mut stored = vec![first, chained.clone()];
        assert_eq!(append_new(&mut stored, vec![line.clone()]), 0);
        let (placed, changed) = place_for_binding(&mut stored, line.clone(), None);
        assert_eq!((placed.id.as_str(), changed), ("chained", false));
        // The other way round it is another proxy.
        assert!(!chained.served_by(&line));
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_test_tells_the_first_proxy_from_this_one_and_no_udp_leaves() {
        let _config = store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        store::set_config_root(Some(dir.path().to_path_buf()));
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap()
            .port();
        let dead = upsert(ProxyEntry {
            host: "127.0.0.1".into(),
            port,
            ..entry("first", "secret")
        })
        .unwrap();
        let second = behind(&dead, "second.invalid");
        let budget = std::time::Duration::from_secs(20);
        let dead_first = probe_with_retries(&second, budget).await;
        let udp = probe_udp(&second).await;
        let geo = geo_check(&second, None).await;
        let gone = ProxyEntry {
            via: "gone".into(),
            ..second.clone()
        };
        let gone = probe_with_retries(&gone, budget).await;

        let (port, hops, _task) =
            proxy_relay::tests::forwarding_proxy(ProxyKind::Socks5, port).await;
        edit(&dead.id, |p, _| p.port = port).unwrap();
        let dead_second = probe_with_retries(&second, budget).await;
        store::set_config_root(None);

        assert_eq!(dead_first.reason, Some(FailureReason::FirstProxyFailed));
        assert_eq!(
            (gone.reason, gone.attempts),
            (Some(FailureReason::FirstProxyFailed), 1)
        );
        let udp = udp.unwrap_err().to_string();
        assert!(errcode::has_code(&udp, "proxy.udpNoChain"), "{udp}");
        assert!(geo.is_err());
        assert_eq!(dead_second.reason, Some(FailureReason::Unreachable));
        assert!(hops
            .lock()
            .unwrap()
            .iter()
            .all(|(_, target)| target == "second.invalid:1080"));
    }

    /// A lookup that skipped the first proxy would show the second one, and the
    /// lookup service behind it, this computer's address.
    #[tokio::test]
    #[allow(clippy::await_holding_lock)]
    async fn a_lookup_reaches_the_second_proxy_only_through_the_first() {
        let _config = store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        store::set_config_root(Some(dir.path().to_path_buf()));
        // Where the second proxy listens: nobody may come here.
        let second_port = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = second_port.local_addr().unwrap().port();
        let dead = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap()
            .port();
        let (first, hops, _task) =
            proxy_relay::tests::forwarding_proxy(ProxyKind::Http, dead).await;
        let first = upsert(ProxyEntry {
            kind: ProxyKind::Http,
            host: "127.0.0.1".into(),
            port: first,
            ..entry("first", "secret")
        })
        .unwrap();
        let second = ProxyEntry {
            port,
            ..behind(&first, "127.0.0.1")
        };
        let geo = geo_check(&second, None).await;
        let client = client_proxy(&second).await;
        let direct =
            tokio::time::timeout(std::time::Duration::from_millis(200), second_port.accept()).await;
        store::set_config_root(None);

        assert!(geo.is_err());
        assert!(client.unwrap().1.is_some(), "requests go through the relay");
        assert!(direct.is_err(), "the second proxy was dialled directly");
        let hops = hops.lock().unwrap();
        assert!(!hops.is_empty());
        assert!(hops.iter().all(|(_, t)| *t == format!("127.0.0.1:{port}")));
    }

    #[test]
    fn a_corrupt_proxy_store_is_kept_and_reported_not_read_as_empty() {
        let _config = store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        store::set_config_root(Some(dir.path().to_path_buf()));
        let path = store::proxies_path().unwrap();
        std::fs::write(&path, br#"{"proxies":[{"id":"a""#).unwrap();
        // The launch path reports the damaged store, not a merely missing proxy.
        let bound = bound_to(&crate::profile::StoredMeta {
            proxy_id: Some("a".into()),
            ..Default::default()
        });
        let added = upsert(entry("new", "secret"));
        store::set_config_root(None);

        let error = format!("{:#}", bound.unwrap_err());
        assert!(errcode::has_code(&error, "store.corrupt"), "{error}");
        assert!(
            added.is_err(),
            "every mutation must refuse the damaged store"
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            br#"{"proxies":[{"id":"a""#,
            "the damaged bytes must survive"
        );
    }

    fn snap(ip: &str) -> TestSnapshot {
        serde_json::from_value(serde_json::json!({
            "ip": ip, "country_code": "VN", "country": "", "region": "", "city": "",
            "isp": "", "timezone": "", "latitude": 0.0, "longitude": 0.0, "tcp_ms": 1,
            "udp_ms": null, "udp_error": null, "provider": "",
            "first_seen": "", "last_seen": "@1"
        }))
        .unwrap()
    }

    /// A bulk proxy test runs five at once: each reads and rewrites both files.
    #[test]
    fn proxies_tested_side_by_side_all_keep_their_result() {
        let _config = store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        store::set_config_root(Some(dir.path().to_path_buf()));
        let errors: Vec<String> = std::thread::scope(|s| {
            let runs: Vec<_> = (0..5)
                .map(|t| {
                    s.spawn(move || {
                        let mut errors = vec![];
                        for i in 0..15 {
                            let mut e = entry(&format!("u{t}-{i}"), "secret");
                            e.id = format!("{t}-{i}");
                            errors.extend(upsert(e.clone()).err().map(|e| format!("{e:#}")));
                            errors.extend(list().err().map(|e| format!("{e:#}")));
                            errors.extend(
                                record_test(&e, snap("1.1.1.1"))
                                    .err()
                                    .map(|e| format!("{e:#}")),
                            );
                        }
                        errors
                    })
                })
                .collect();
            runs.into_iter().flat_map(|r| r.join().unwrap()).collect()
        });
        let (stored, tested) = (list().unwrap().len(), latest_exits().len());
        store::set_config_root(None);
        assert_eq!(errors, Vec::<String>::new());
        assert_eq!((stored, tested), (75, 75));
    }

    #[test]
    fn a_test_that_ends_after_an_edit_leaves_the_new_address_untested() {
        let _config = store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        store::set_config_root(Some(dir.path().to_path_buf()));
        let old = upsert(entry("user", "secret")).unwrap();
        let new = edit(&old.id, |p, _| p.host = "other.example.com".into())
            .unwrap()
            .unwrap();
        let shown = keep_test(&old, snap("1.1.1.1"));
        fill_country(&old, "VN").unwrap();
        let (exits, country) = (latest_exits().len(), list().unwrap()[0].country.clone());
        keep_test(&new, snap("2.2.2.2"));
        fill_country(&new, "VN").unwrap();
        let after = (latest_exits().len(), list().unwrap()[0].country.clone());
        store::set_config_root(None);

        assert_eq!(shown.ip, "1.1.1.1");
        assert_eq!((exits, country.as_str()), (0, ""));
        assert_eq!((after.0, after.1.as_str()), (1, "VN"));
    }

    #[test]
    fn a_new_password_from_the_editor_or_a_profile_drops_the_old_tests() {
        let _config = store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        store::set_config_root(Some(dir.path().to_path_buf()));
        let mut p = upsert(entry("user", "one")).unwrap();
        keep_test(&p, snap("1.1.1.1"));
        p.name = "renamed".into();
        upsert(p.clone()).unwrap();
        let renamed = latest_exits().len();
        p.password = "two".into();
        upsert(p.clone()).unwrap();
        let edited = latest_exits().len();
        keep_test(&p, snap("1.1.1.1"));
        let bound = upsert_for_binding(entry("user", "three"), Some(&p.id)).unwrap();
        let rebound = latest_exits().len();
        store::set_config_root(None);

        assert_eq!(bound.id, p.id);
        assert_eq!((renamed, edited, rebound), (1, 0, 0));
    }

    #[test]
    fn a_hash_inside_a_password_is_not_a_comment() {
        for line in [
            "socks5://u:pa#ss@h.example:1080",
            "h.example:1080:u:pa#ss",
            "h.example:1080:u:pa#ss # country=US name=box",
            "h.example:1080@u:pa#ss",
            "socks5://u:pa#ss@h.example:1080#shop",
        ] {
            assert_eq!(parse_single(line).unwrap().password, "pa#ss", "{line}");
        }
        let noted = parse_single("h.example:1080:u:p\t#country=US").unwrap();
        assert_eq!(
            (noted.password.as_str(), noted.country.as_str()),
            ("p", "US")
        );
        assert_eq!(
            parse_single("h.example:1080@u:12#34").unwrap().password,
            "12#34"
        );
        assert_eq!(
            parse_single("socks5://u:12#34@h.example:1080")
                .unwrap()
                .password,
            "12#34"
        );
    }

    #[test]
    fn a_name_right_after_the_address_is_a_comment() {
        for (line, pass) in [
            // Digits that would read as a port, were the name part of the address.
            ("socks5://u:12345@h.example:1080#shop", "12345"),
            ("socks5://u:12345@h.example:1080#shop@home", "12345"),
            ("socks5://u:12345@h.example:1080#shop@home:99", "12345"),
            ("socks5://u:12345@h.example:1080#shop @ 10:30", "12345"),
            ("u:12345@h.example:1080#shop", "12345"),
            ("u:12345@box:1080#shop", "12345"),
            ("http://u:secret@box:1080/#shop", "secret"),
            ("h.example:1080#shop", ""),
            ("[2001:db8::1]:1080#shop", ""),
        ] {
            let found = parse_single(line).unwrap_or_else(|| panic!("{line}"));
            assert_eq!(
                (found.port, found.password.as_str()),
                (1080, pass),
                "{line}"
            );
            assert!(found.name.starts_with("shop"), "{line}: {}", found.name);
        }
    }

    #[test]
    fn a_damaged_test_history_blocks_neither_a_test_nor_a_delete() {
        let _config = store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        store::set_config_root(Some(dir.path().to_path_buf()));
        let kept = upsert(entry("user", "secret")).unwrap();
        std::fs::write(history_path().unwrap(), b"{broken").unwrap();
        let tested = keep_test(&kept, snap("1.1.1.1"));
        let deleted = delete(&kept.id);
        let left = list().unwrap().len();
        let bytes = std::fs::read(history_path().unwrap()).unwrap();
        store::set_config_root(None);

        assert_eq!(
            (tested.ip.as_str(), tested.first_seen.as_str()),
            ("1.1.1.1", "@1")
        );
        deleted.unwrap();
        assert_eq!(left, 0);
        assert_eq!(bytes, b"{broken", "the damaged bytes must survive");
    }

    #[test]
    fn a_proxy_store_that_is_not_utf8_is_kept_and_reported_too() {
        let _config = store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let dir = tempfile::tempdir().unwrap();
        store::set_config_root(Some(dir.path().to_path_buf()));
        std::fs::write(store::proxies_path().unwrap(), b"\xEF\xBB\xBF{\xFF\xFE").unwrap();
        let loaded = load();
        store::set_config_root(None);

        let error = format!("{:#}", loaded.unwrap_err());
        assert!(errcode::has_code(&error, "store.corrupt"), "{error}");
    }

    /// A one-connection SOCKS5 server on loopback: no-auth greeting, then
    /// answers the CONNECT with `reply` (0x00 = succeeded, 0x05 = refused),
    /// or never answers it when `reply` is None.
    async fn socks5_server(reply: Option<u8>) -> ProxyEntry {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).await.unwrap();
            s.write_all(&[0x05, 0x00]).await.unwrap();
            let mut req = [0u8; 256];
            let _ = s.read(&mut req).await;
            match reply {
                Some(rep) => {
                    let _ = s
                        .write_all(&[0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                }
                None => tokio::time::sleep(std::time::Duration::from_secs(120)).await,
            }
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        });
        ProxyEntry {
            host: "127.0.0.1".into(),
            port,
            ..entry("", "")
        }
    }

    /// A SOCKS5 proxy that takes the sign-in but cannot reach anything used to
    /// test as working: the probe stopped after the greeting.
    #[tokio::test]
    async fn a_socks5_proxy_that_refuses_the_connect_fails_its_test() {
        let p = socks5_server(Some(0x05)).await;
        let err = probe(&p)
            .await
            .expect_err("a refused CONNECT is a dead proxy");
        assert!(format!("{err:#}").contains("proxy.socksRefused"), "{err:#}");
    }

    #[tokio::test]
    async fn a_socks5_proxy_that_connects_passes_its_test() {
        let p = socks5_server(Some(0x00)).await;
        probe(&p).await.expect("CONNECT succeeded");
    }

    #[tokio::test]
    async fn a_socks5_proxy_that_never_answers_the_connect_times_out() {
        let p = socks5_server(None).await;
        let started = std::time::Instant::now();
        assert!(probe(&p).await.is_err());
        assert!(started.elapsed() < std::time::Duration::from_secs(30));
    }

    #[derive(Clone, Copy)]
    enum Conn {
        Ok,
        /// SOCKS5 "no acceptable method" reply.
        AuthRefused,
        /// Hang up straight after the greeting.
        Close,
        /// Never answer the CONNECT.
        Hang,
    }

    /// A SOCKS5 server on loopback whose n-th connection behaves as `script[n]`
    /// (the last entry repeats).
    async fn scripted_socks5(script: Vec<Conn>) -> ProxyEntry {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            for n in 0.. {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                let conn = script[n.min(script.len() - 1)];
                tokio::spawn(async move {
                    let mut greet = [0u8; 3];
                    let _ = s.read_exact(&mut greet).await;
                    match conn {
                        Conn::AuthRefused => {
                            let _ = s.write_all(&[0x05, 0xFF]).await;
                        }
                        Conn::Close => {}
                        Conn::Ok | Conn::Hang => {
                            let _ = s.write_all(&[0x05, 0x00]).await;
                            let mut req = [0u8; 256];
                            let _ = s.read(&mut req).await;
                            if matches!(conn, Conn::Ok) {
                                let _ = s
                                    .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                                    .await;
                            }
                            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                        }
                    }
                });
            }
        });
        ProxyEntry {
            host: "127.0.0.1".into(),
            port,
            ..entry("", "")
        }
    }

    const BUDGET: std::time::Duration = std::time::Duration::from_secs(5);

    #[tokio::test]
    async fn a_first_try_success_is_working() {
        let p = scripted_socks5(vec![Conn::Ok]).await;
        let o = probe_with_retries(&p, BUDGET).await;
        assert_eq!(
            (o.status, o.attempts, o.reason),
            (TestStatus::Working, 1, None)
        );
        assert!(o.ms.is_some());
    }

    #[tokio::test]
    async fn a_success_after_a_failed_attempt_is_unstable() {
        let p = scripted_socks5(vec![Conn::Close, Conn::Ok]).await;
        let o = probe_with_retries(&p, BUDGET).await;
        assert_eq!(
            (o.status, o.attempts, o.reason),
            (TestStatus::Unstable, 2, None)
        );
        assert!(o.ms.is_some());
    }

    #[tokio::test]
    async fn every_attempt_failing_is_failed_with_a_reason() {
        let p = scripted_socks5(vec![Conn::Close]).await;
        let o = probe_with_retries(&p, BUDGET).await;
        assert_eq!(o.status, TestStatus::Failed);
        assert_eq!(o.attempts, MAX_ATTEMPTS);
        assert_eq!(o.reason, Some(FailureReason::ProtocolError));
        assert!(o.ms.is_none());
    }

    /// A wrong password is not retried: it only risks a lockout.
    #[tokio::test]
    async fn an_authentication_failure_stops_after_one_attempt() {
        let p = scripted_socks5(vec![Conn::AuthRefused, Conn::Ok]).await;
        let o = probe_with_retries(&p, BUDGET).await;
        assert_eq!(o.status, TestStatus::Failed);
        assert_eq!(o.attempts, 1);
        assert_eq!(o.reason, Some(FailureReason::AuthenticationFailed));
    }

    /// A proxy that goes quiet spends the budget once, not once per attempt.
    #[tokio::test]
    async fn a_silent_proxy_times_out_within_the_budget() {
        let p = scripted_socks5(vec![Conn::Hang]).await;
        let started = std::time::Instant::now();
        let o = probe_with_retries(&p, std::time::Duration::from_secs(1)).await;
        assert_eq!(o.reason, Some(FailureReason::Timeout));
        assert!(started.elapsed() < std::time::Duration::from_millis(1500));
    }

    #[tokio::test]
    async fn a_retry_cut_short_keeps_the_reason_of_the_try_before() {
        let p = scripted_socks5(vec![Conn::Close, Conn::Hang]).await;
        let o = probe_with_retries(&p, std::time::Duration::from_secs(1)).await;
        assert_eq!(
            (o.attempts, o.reason),
            (2, Some(FailureReason::ProtocolError))
        );
    }

    /// The Test button used to send the login of an https proxy unencrypted.
    #[tokio::test]
    async fn an_https_proxy_is_tested_over_tls() {
        use tokio::io::AsyncReadExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut first = [0u8; 1];
            s.read_exact(&mut first).await.unwrap();
            first[0]
        });
        let p = ProxyEntry {
            kind: ProxyKind::Https,
            host: "127.0.0.1".into(),
            port,
            ..entry("u", "secret")
        };
        assert!(probe_inner(&p).await.is_err());
        assert_eq!(seen.await.unwrap(), 0x16, "a TLS handshake record");
    }

    #[tokio::test]
    async fn an_http_407_is_an_authentication_failure() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut req = [0u8; 512];
            let _ = s.read(&mut req).await;
            let _ = s
                .write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
                .await;
        });
        let p = ProxyEntry {
            kind: ProxyKind::Http,
            host: "127.0.0.1".into(),
            port,
            ..entry("u", "wrong")
        };
        let o = probe_with_retries(&p, BUDGET).await;
        assert_eq!(o.reason, Some(FailureReason::AuthenticationFailed));
        assert_eq!(o.attempts, 1);
    }

    #[tokio::test]
    async fn a_closed_port_is_unreachable() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        drop(l);
        let p = ProxyEntry {
            host: "127.0.0.1".into(),
            port,
            ..entry("", "")
        };
        let err = probe_inner(&p).await.expect_err("nothing listens there");
        assert_eq!(classify_failure(&err), FailureReason::Unreachable);
    }

    /// `.invalid` is reserved (RFC 6761) and never resolves.
    #[tokio::test]
    async fn an_unresolvable_host_is_a_dns_failure() {
        let p = ProxyEntry {
            host: "proxy.invalid".into(),
            ..entry("", "")
        };
        let err = probe_inner(&p).await.expect_err("cannot resolve");
        assert_eq!(classify_failure(&err), FailureReason::DnsFailed);
    }

    #[test]
    fn a_socks_refusal_splits_into_unreachable_and_protocol_error() {
        let refusal = |code: &str| {
            anyhow::anyhow!(errcode::code_with("proxy.socksRefused", &[("code", code)]))
        };
        assert_eq!(classify_failure(&refusal("5")), FailureReason::Unreachable);
        assert_eq!(
            classify_failure(&refusal("1")),
            FailureReason::ProtocolError
        );
    }

    /// `proxies-history.json` written before retries existed has none of the
    /// new fields and must still load.
    #[test]
    fn an_old_snapshot_still_loads() {
        let old = r#"{"by_proxy":{"p1":[{"first_seen":"@1","last_seen":"@2","ip":"1.2.3.4",
            "country_code":"PL","country":"Poland","region":"","city":"","isp":"",
            "timezone":"UTC","latitude":0.0,"longitude":0.0,"tcp_ms":42,"udp_ms":null,
            "udp_error":null,"provider":"ip-api.com"}]}}"#;
        let hs: HistoryStore = serde_json::from_str(old).unwrap();
        let snap = &hs.by_proxy["p1"][0];
        assert_eq!(snap.tcp_ms, Some(42));
        assert_eq!(
            (snap.status, snap.failure_reason, snap.attempts),
            (None, None, 0)
        );
    }

    /// #72: the password carries the session with some providers, so two
    /// entries that differ only there are two proxies, not one.
    #[test]
    fn a_different_password_is_a_different_proxy() {
        let mut store = Vec::new();
        let added = append_new(
            &mut store,
            vec![entry("user", "pass-a"), entry("user", "pass-b")],
        );
        assert_eq!(added, 2);
        assert_eq!(store.len(), 2);
        assert_ne!(store[0].id, store[1].id);
    }

    /// The other half: an exact copy is still skipped.
    #[test]
    fn an_identical_entry_is_still_skipped() {
        let mut store = Vec::new();
        assert_eq!(append_new(&mut store, vec![entry("user", "pass")]), 1);
        assert_eq!(append_new(&mut store, vec![entry("user", "pass")]), 0);
        assert_eq!(store.len(), 1);
    }

    fn stored(id: &str, user: &str, pass: &str) -> ProxyEntry {
        ProxyEntry {
            id: id.into(),
            name: "kept name".into(),
            country: "PL".into(),
            notes: "kept note".into(),
            ..entry(user, pass)
        }
    }

    /// A new password for the bound endpoint and login is a change to that
    /// proxy: same id, same metadata, new password, nothing added.
    #[test]
    fn a_new_password_updates_the_bound_entry() {
        let mut store = vec![stored("bound", "user", "old")];
        let (placed, changed) = place_for_binding(&mut store, entry("user", "new"), Some("bound"));
        assert!(changed);
        assert_eq!(store.len(), 1);
        assert_eq!(placed.id, "bound");
        assert_eq!(store[0].password, "new");
        assert_eq!(
            (
                store[0].name.as_str(),
                store[0].country.as_str(),
                store[0].notes.as_str()
            ),
            ("kept name", "PL", "kept note")
        );
    }

    /// An exact copy elsewhere in the store wins: rebinding to it creates
    /// nothing, and the bound entry is not turned into a second copy of it.
    #[test]
    fn an_exact_copy_is_reused_before_the_bound_entry_is_touched() {
        let mut store = vec![
            stored("bound", "user", "old"),
            stored("other", "user", "new"),
        ];
        let (placed, changed) = place_for_binding(&mut store, entry("user", "new"), Some("bound"));
        assert!(!changed);
        assert_eq!(placed.id, "other");
        assert_eq!(store.len(), 2);
        assert_eq!(store[0].password, "old");
    }

    /// Only the password is a change in place. Another login, another scheme,
    /// or no bound entry at all is a different proxy and is added.
    #[test]
    fn anything_but_the_password_is_still_a_new_proxy() {
        let mut other_user = vec![stored("bound", "user", "old")];
        let (placed, _) =
            place_for_binding(&mut other_user, entry("someone", "new"), Some("bound"));
        assert_ne!(placed.id, "bound");
        assert_eq!(other_user.len(), 2);
        assert_eq!(other_user[0].password, "old");

        let mut other_scheme = vec![stored("bound", "user", "old")];
        let http = ProxyEntry {
            kind: ProxyKind::Http,
            ..entry("user", "new")
        };
        place_for_binding(&mut other_scheme, http, Some("bound"));
        assert_eq!(other_scheme.len(), 2);
        assert_eq!(other_scheme[0].password, "old");

        let mut unbound = vec![stored("kept", "user", "old")];
        place_for_binding(&mut unbound, entry("user", "new"), None);
        assert_eq!(unbound.len(), 2, "with no binding, #72 still applies");
        assert_eq!(unbound[0].password, "old");
    }

    /// `bulk_save` used to ignore `kind`, so an HTTP and a SOCKS5 entry on one
    /// endpoint collapsed into whichever was imported first.
    #[test]
    fn the_scheme_is_part_of_the_identity() {
        let socks = entry("user", "pass");
        let mut http = entry("user", "pass");
        http.kind = ProxyKind::Http;
        assert!(!socks.same_connection(&http));

        let mut store = Vec::new();
        assert_eq!(append_new(&mut store, vec![socks.clone(), http]), 2);
        assert_eq!(append_new(&mut store, vec![socks]), 0);
    }

    #[test]
    fn bulk_import_accepts_name_tag() {
        let (parsed, _) = parse_bulk(
            "host.example:1080:user:pass # name=proxy-PL-1 country=PL note=keep",
            ProxyKind::Socks5,
        );

        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].name, "proxy-PL-1");
        assert_eq!(parsed[0].country, "PL");
        assert_eq!(parsed[0].notes, "keep");
    }

    /// kind, host, port, user, password of every proxy the text gives.
    fn pasted(text: &str) -> Vec<(ProxyKind, String, u16, String, String)> {
        parse_bulk(text, ProxyKind::Socks5)
            .0
            .into_iter()
            .map(|p| (p.kind, p.host, p.port, p.username, p.password))
            .collect()
    }

    #[test]
    fn a_pasted_scheme_is_read_whatever_its_case() {
        let want = |kind| vec![(kind, "h.example".into(), 1080, "u".into(), "p".into())];
        assert_eq!(
            pasted("socks5h://u:p@h.example:1080"),
            want(ProxyKind::Socks5)
        );
        assert_eq!(
            pasted("SOCKS5://u:p@h.example:1080"),
            want(ProxyKind::Socks5)
        );
        assert_eq!(pasted("HTTP://u:p@h.example:1080/"), want(ProxyKind::Http));
        assert_eq!(
            pasted("socks5h://h.example:1080:u:p"),
            want(ProxyKind::Socks5)
        );
        // Not a kind the engine speaks: no entry beats one with a broken login.
        assert!(pasted("socks4://u:p@h.example:1080").is_empty());
    }

    #[test]
    fn a_pasted_login_may_come_last_or_hold_an_at_sign() {
        let want = |pass: &str| {
            let user = "u".to_string();
            vec![(
                ProxyKind::Socks5,
                "h.example".into(),
                1080,
                user,
                pass.to_string(),
            )]
        };
        assert_eq!(pasted("h.example:1080@u:p"), want("p"));
        assert_eq!(pasted("u:p@ss@h.example:1080"), want("p@ss"));
        assert_eq!(pasted("h.example:1080:u:p@ss"), want("p@ss"));
        // Digits after the login's `:` are a password here, not a port.
        assert_eq!(pasted("h.example:1080@u:12345"), want("12345"));
        assert_eq!(pasted("h.example:1080:u:12@x"), want("12@x"));
        assert_eq!(pasted("u:12@h.example:1080"), want("12"));
        // The launcher exports this form, so it must come back as it left.
        for host in ["localhost", "proxy-gw", "[2001:db8::1]", "2001:db8::1"] {
            let read = pasted(&format!("socks5://user.name:12345@{host}:1080"));
            let (user, pass) = ("user.name".to_string(), "12345".to_string());
            assert_eq!(read, [(ProxyKind::Socks5, host.into(), 1080, user, pass)]);
        }
        assert_eq!(pasted("user.name:12345@localhost:1080")[0].1, "localhost");
        // What reads like the end or the start of a URL is still the password.
        assert_eq!(pasted("socks5://h.example:1080:u:p/"), want("p/"));
        assert_eq!(pasted("u:a://b@h.example:1080"), want("a://b"));
    }

    #[test]
    fn a_password_with_an_at_sign_may_end_in_digits() {
        for host in ["192.0.2.1", "h.example", "[2001:db8::1]"] {
            for pass in ["p@ss:99", "p:1", "p:1@x"] {
                let want = ("u".to_string(), pass.to_string());
                let read = pasted(&format!("{host}:3128:u:{pass}"));
                assert_eq!(
                    read,
                    [(ProxyKind::Socks5, host.into(), 3128, want.0, want.1)]
                );
            }
        }
        // The address after the `@` still wins when it looks like one.
        let read = &pasted("u.x:12:ab@h.example:1080")[0];
        assert_eq!(
            (&*read.1, &*read.3, &*read.4),
            ("h.example", "u.x", "12:ab")
        );
        let read = &pasted("user.name@proxy-gw:1080")[0];
        assert_eq!((&*read.1, &*read.3), ("proxy-gw", "user.name"));
    }

    #[test]
    fn a_paste_names_the_lines_it_could_not_read() {
        let text = "h.example:1:u:p\n\n# note\nnonsense\ncurl -x h.example:2 \\\n  -U u:p\n\
                    curl https://ip.example\nh.example:1-65535\nh.example:3\n\
                    h.example:4:u:p h.example:5:u:p";
        let (read, skipped) = parse_bulk(text, ProxyKind::Socks5);
        assert_eq!(read.iter().map(|p| p.port).collect::<Vec<_>>(), [1, 2, 3]);
        assert_eq!(skipped, [4, 7, 8, 10]);
    }

    #[test]
    fn a_pasted_ipv6_address_in_brackets_needs_no_login() {
        let want = |kind, user: &str, pass: &str| {
            [(
                kind,
                "[2001:db8::1]".to_string(),
                3128,
                user.to_string(),
                pass.to_string(),
            )]
        };
        let (http, socks5) = (ProxyKind::Http, ProxyKind::Socks5);
        assert_eq!(pasted("[2001:db8::1]:3128"), want(socks5.clone(), "", ""));
        assert_eq!(
            pasted("http://[2001:db8::1]:3128/"),
            want(http.clone(), "", "")
        );
        assert_eq!(pasted("[2001:db8::1]:3128:u:p:1"), want(socks5, "u", "p:1"));
        assert_eq!(
            pasted("curl -x '[2001:db8::1]:3128' -U u:p https://ip.example"),
            want(http, "u", "p")
        );
        assert_eq!(pasted("[2001:db8::1]:10001-10003").len(), 3);
        for line in [
            "[2001:db8::1]",
            "[2001:db8::1",
            "[2001:db8::1]3128",
            "[2001:db8::1]:u:p",
        ] {
            assert!(pasted(line).is_empty(), "{line}");
        }
        // Without brackets the last group and the port look the same.
        assert!(pasted("2001:db8::1:3128").is_empty());
    }

    #[test]
    fn an_ipv6_proxy_gives_a_readable_url_with_or_without_brackets() {
        for host in ["2001:db8::1", "[2001:db8::1]"] {
            let entry = &parse_bulk(&format!("http://u:p@{host}:1080"), ProxyKind::Socks5).0[0];
            for url in [
                entry.to_proxy_server_arg(),
                entry.reqwest_proxy_url("socks5h"),
            ] {
                assert_eq!(url, "http://u:p@[2001:db8::1]:1080");
            }
        }
    }

    #[test]
    fn a_pasted_curl_command_gives_its_proxy() {
        let want = |kind| {
            vec![(
                kind,
                "gate.example".into(),
                10001,
                "u-1".into(),
                "p:#2".into(),
            )]
        };
        assert_eq!(
            pasted(r#"curl -U "u-1:p:#2" -x "gate.example:10001" "https://ip.example/json?a=b""#),
            want(ProxyKind::Http)
        );
        assert_eq!(
            pasted("curl --proxy socks5h://gate.example:10001 \\\n  --proxy-user 'u-1:p:#2' \\\n  https://ip.example"),
            want(ProxyKind::Socks5)
        );
        assert_eq!(
            pasted("curl --socks5-hostname gate.example:10001 -U 'u-1:p:#2' https://ip.example"),
            want(ProxyKind::Socks5)
        );
        for command in [
            "curl.exe -x gate.example:10001 ^\n -U u-1:p:#2 ^\n https://ip.example",
            "curl.exe -x gate.example:10001 `\n -U u-1:p:#2 `\n https://ip.example",
            "curl -x gate.example:10001 -Uu-1:p:#2 https://ip.example",
            "curl -x gate.example:10001 -U u-1:p:#2\\\n  https://ip.example",
            "curl -sU u-1:p:#2 -xgate.example:10001 https://ip.example",
            "curl --proxy=gate.example:10001 --proxy-user=u-1:p:#2 https://ip.example",
            "curl -x http://u-1:p:%232@gate.example:10001 https://ip.example",
        ] {
            assert_eq!(pasted(command), want(ProxyKind::Http), "{command}");
        }
        assert_eq!(
            pasted(r#"curl -U "u:a\$b\c" -x h.example:1"#)[0].4,
            r"a$b\c"
        );
        assert!(pasted("curl https://ip.example").is_empty());
    }

    #[test]
    fn a_pasted_port_range_gives_one_proxy_per_port() {
        let ports = |text: &str| -> Vec<u16> { pasted(text).iter().map(|p| p.2).collect() };
        assert_eq!(ports("h.example:10001-10003:u:p"), [10001, 10002, 10003]);
        assert_eq!(ports("http://u:p@h.example:65534-65535"), [65534, 65535]);
        assert!(ports("h.example:10003-10001").is_empty());
        assert!(ports("h.example:1-65535").is_empty());
        assert_eq!(ports(&"h.example:1-600:u:p\n".repeat(50)).len(), 600);

        let named = parse_bulk("h.example:1-2:u:p # shop", ProxyKind::Http).0;
        assert_eq!([&named[0].name, &named[1].name], ["shop 1", "shop 2"]);
        assert_ne!(named[0].id, named[1].id);
        // The API takes one proxy, so a range there is an error, not its first port.
        assert!(parse_single("h.example:1-2:u:p").is_none());
    }

    // ---- Geo providers ----

    use serde_json::json;

    #[test]
    fn each_provider_parses_into_the_same_shape() {
        let ipwho = json!({"success": true, "ip": "203.0.113.9", "country": "Germany",
            "country_code": "DE", "region": "Hesse", "city": "Frankfurt",
            "latitude": 50.1, "longitude": 8.6,
            "connection": {"isp": "Example GmbH"}, "timezone": {"id": "Europe/Berlin"}});
        let g = parse_geo("ipwho.is", &ipwho).unwrap();
        assert_eq!(
            (
                g.ip.as_str(),
                g.country_code.as_str(),
                g.isp.as_str(),
                g.timezone.as_str()
            ),
            ("203.0.113.9", "DE", "Example GmbH", "Europe/Berlin")
        );
        assert_eq!((g.provider.as_str(), g.latitude), ("ipwho.is", 50.1));

        let ipapi = json!({"ip": "2001:db8::1", "country_name": "France", "country_code": "FR",
            "region": "IDF", "city": "Paris", "org": "Example SAS", "timezone": "Europe/Paris",
            "latitude": 48.8, "longitude": 2.3});
        let g = parse_geo("ipapi.co", &ipapi).unwrap();
        assert_eq!(
            (
                g.ip.as_str(),
                g.country.as_str(),
                g.isp.as_str(),
                g.timezone.as_str()
            ),
            ("2001:db8::1", "France", "Example SAS", "Europe/Paris")
        );
    }

    #[test]
    fn a_failed_or_empty_answer_is_an_error_not_an_empty_geo() {
        for (provider, body) in [
            (
                "ipwho.is",
                json!({"success": false, "message": "Invalid IP address"}),
            ),
            ("ipapi.co", json!({"error": true, "reason": "RateLimited"})),
            // Answered, but with nothing the guard could compare.
            ("ipwho.is", json!({})),
            ("ipapi.co", json!({"ip": "not an ip"})),
        ] {
            assert!(parse_geo(provider, &body).is_err(), "{provider}: {body}");
        }
    }

    #[test]
    fn the_geo_order_is_tls_only_whatever_is_chosen() {
        assert_eq!(geo_order("ipwho.is"), ["ipwho.is", "ipapi.co"]);
        assert_eq!(geo_order("ipapi.co"), ["ipapi.co", "ipwho.is"]);
        // A name from an old or hand-edited settings file, ip-api.com (plain
        // HTTP, retired as a provider) included, falls back to the default.
        for retired in ["ip-api.com", "nope", ""] {
            assert_eq!(geo_order(retired), ["ipwho.is", "ipapi.co"], "{retired}");
        }
        for chosen in ["ipwho.is", "ipapi.co", "ip-api.com", "nope"] {
            for p in geo_order(chosen) {
                assert!(geo_url(p).starts_with("https://"), "{chosen} -> {p}");
            }
        }
    }

    /// What a plain-HTTP provider returns can no longer become a `GeoInfo`, so
    /// it cannot satisfy the real-IP guard or a launch value: the body of the
    /// retired ip-api.com has no `ip` for the parser to find.
    #[test]
    fn an_ip_api_com_answer_never_becomes_a_geo() {
        let body = json!({"status": "success", "query": "198.51.100.4", "country": "Japan",
            "countryCode": "JP", "timezone": "Asia/Tokyo", "lat": 35.6, "lon": 139.7});
        assert!(parse_geo("ip-api.com", &body).is_err());
        assert!(parse_geo("ipwho.is", &body).is_err());
        assert!(parse_geo("ipapi.co", &body).is_err());
    }

    fn geo_of(provider: &str) -> GeoInfo {
        GeoInfo {
            ip: "203.0.113.9".into(),
            country: String::new(),
            country_code: "DE".into(),
            region: String::new(),
            city: String::new(),
            isp: String::new(),
            timezone: String::new(),
            latitude: 0.0,
            longitude: 0.0,
            provider: provider.into(),
        }
    }

    const FAST: std::time::Duration = std::time::Duration::from_millis(40);

    #[tokio::test]
    async fn a_failing_provider_falls_through_to_the_next() {
        let asked = std::sync::Mutex::new(Vec::new());
        let got = hedged_geo(&["ipwho.is", "ipapi.co"], FAST, |p| {
            asked.lock().unwrap().push(p);
            async move {
                if p == "ipapi.co" {
                    Ok(geo_of(p))
                } else {
                    Err(anyhow::anyhow!("{p}: down"))
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(got.provider, "ipapi.co");
        assert_eq!(*asked.lock().unwrap(), ["ipwho.is", "ipapi.co"]);
    }

    #[tokio::test]
    async fn a_slow_provider_is_hedged_by_the_next_one() {
        let started = std::time::Instant::now();
        let got = hedged_geo(&["ipwho.is", "ipapi.co"], FAST, |p| async move {
            if p == "ipwho.is" {
                tokio::time::sleep(std::time::Duration::from_secs(5)).await;
            }
            Ok(geo_of(p))
        })
        .await
        .unwrap();
        assert_eq!(got.provider, "ipapi.co");
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
    }

    #[tokio::test]
    async fn a_prompt_first_answer_never_starts_the_second() {
        let asked = std::sync::Mutex::new(Vec::new());
        let got = hedged_geo(
            &["ipwho.is", "ipapi.co"],
            std::time::Duration::from_secs(5),
            |p| {
                asked.lock().unwrap().push(p);
                async move { Ok(geo_of(p)) }
            },
        )
        .await
        .unwrap();
        assert_eq!(got.provider, "ipwho.is");
        assert_eq!(*asked.lock().unwrap(), ["ipwho.is"]);
    }

    #[tokio::test]
    async fn every_provider_failing_reports_the_last_error() {
        let err = hedged_geo(&["ipwho.is", "ipapi.co"], FAST, |p| async move {
            Err::<GeoInfo, _>(anyhow::anyhow!("{p}: down"))
        })
        .await
        .unwrap_err();
        assert_eq!(err.to_string(), "ipapi.co: down");
    }
}

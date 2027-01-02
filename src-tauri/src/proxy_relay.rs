//! Local relay for proxy credentials the engine cannot carry inline (#100).
//!
//! The engine takes its proxy as `--proxy-server=scheme://user:pass@host:port`
//! and sends the userinfo exactly as written: it does not percent-decode it,
//! and it cannot carry `,` `;` `=` `:` or non-ASCII there at all. So when the
//! stored credentials hold anything beyond the bytes in [`needs_relay`], the
//! engine is pointed at a relay on 127.0.0.1 instead.
//!
//! The engine authenticates to the relay with a per-launch alphanumeric token,
//! which it can carry inline. The relay authenticates upstream with the stored
//! credentials as raw bytes, so they never reach the engine's command line.
//! The relay speaks the upstream's own protocol family to the engine (HTTP for
//! HTTP/HTTPS proxies, SOCKS5 for SOCKS5), so plain HTTP still goes upstream as
//! an absolute-form request and SOCKS commands pass through untouched.
//!
//! A proxy that is reached through another one (`ProxyEntry::via`) also gets a
//! relay: it opens every connection to the second proxy inside a tunnel of the
//! first. The idea is fanyong07/ShardBrowser's two-stage routing (MIT); this is
//! a separate implementation. The second proxy's name is looked up by the first
//! one, and only CONNECT goes through: SOCKS5 UDP would leave this computer for
//! the second proxy directly.
//!
//! There is no direct path: when an upstream is unreachable or refuses, the
//! request fails. The relay lives exactly as long as its [`RelayHandle`].

use crate::errcode;
use crate::proxy::{self, ProxyEntry, ProxyKind};
use anyhow::{Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

const HEAD_LIMIT: usize = 64 * 1024;
/// The engine keeps preconnected sockets idle for a while before using them.
const CLIENT_IDLE: Duration = Duration::from_secs(120);
const UPSTREAM_TIMEOUT: Duration = Duration::from_secs(15);
/// The upstream answers a SOCKS CONNECT only after reaching the target.
const UPSTREAM_REPLY: Duration = Duration::from_secs(60);
/// How long a closing connection waits for the client to finish sending.
const DRAIN_LIMIT: Duration = Duration::from_secs(2);

/// Bytes the engine carries inline unchanged. They are also exactly the bytes
/// `form_urlencoded` leaves alone, so for credentials made only of these the
/// inline argument is byte-for-byte what it has always been.
fn inline_safe(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'*' | b'-' | b'.' | b'_')
}

/// Whether the engine cannot be given `entry` itself: its credentials do not
/// survive inline, or it is reached through another proxy.
pub fn needs_relay(entry: &ProxyEntry) -> bool {
    !entry.via.is_empty()
        || entry
            .username
            .bytes()
            .chain(entry.password.bytes())
            .any(|b| !inline_safe(b))
}

/// A running relay. Dropping it closes the port and every open connection.
pub struct RelayHandle {
    port: u16,
    scheme: &'static str,
    user: String,
    pass: String,
    task: JoinHandle<()>,
}

impl RelayHandle {
    /// The engine's `--proxy-server` value: loopback plus the launch token.
    pub fn proxy_server_arg(&self) -> String {
        format!(
            "{}://{}:{}@127.0.0.1:{}",
            self.scheme, self.user, self.pass, self.port
        )
    }

    /// The same for a `reqwest` client, which leaves names to the proxy only
    /// under `socks5h`.
    pub fn reqwest_proxy_url(&self) -> String {
        self.proxy_server_arg().replacen("socks5:", "socks5h:", 1)
    }
}

impl Drop for RelayHandle {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Relay {
    upstream: ProxyEntry,
    /// The proxy `upstream` is reached through.
    via: Option<ProxyEntry>,
    user: String,
    pass: String,
}

pub(crate) trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

/// Start a relay to `upstream` on an ephemeral loopback port, through its first
/// proxy when it has one.
pub async fn start(upstream: ProxyEntry) -> Result<RelayHandle> {
    let via = proxy::first_hop(&upstream)?;
    start_through(upstream, via).await
}

async fn start_through(upstream: ProxyEntry, via: Option<ProxyEntry>) -> Result<RelayHandle> {
    for hop in via.iter().chain([&upstream]) {
        if matches!(hop.kind, ProxyKind::Socks5)
            && (hop.username.len() > 255 || hop.password.len() > 255)
        {
            // RFC 1929 carries each in a one-byte length.
            anyhow::bail!("{}", errcode::code("proxy.credentialsTooLong"));
        }
    }
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .context(errcode::code("launch.proxyRelayFailed"))?;
    let port = listener
        .local_addr()
        .context(errcode::code("launch.proxyRelayFailed"))?
        .port();
    let scheme = match upstream.kind {
        ProxyKind::Socks5 => "socks5",
        ProxyKind::Http | ProxyKind::Https => "http",
    };
    let user = uuid::Uuid::new_v4().simple().to_string();
    let pass = uuid::Uuid::new_v4().simple().to_string();
    let relay = Arc::new(Relay {
        upstream,
        via,
        user: user.clone(),
        pass: pass.clone(),
    });
    let task = tokio::spawn(accept_loop(listener, relay));
    Ok(RelayHandle {
        port,
        scheme,
        user,
        pass,
        task,
    })
}

async fn accept_loop(listener: TcpListener, relay: Arc<Relay>) {
    // Owned by this task, so aborting it drops (and aborts) every connection.
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    let relay = relay.clone();
                    connections.spawn(async move {
                        let _ = stream.set_nodelay(true);
                        let mut client = BufReader::new(stream);
                        let _ = match relay.upstream.kind {
                            ProxyKind::Socks5 => relay.serve_socks(&mut client).await,
                            ProxyKind::Http | ProxyKind::Https => {
                                relay.serve_http(&mut client).await
                            }
                        };
                        close_gracefully(client).await;
                    });
                }
                Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
            },
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
}

/// Ends a client connection so the last reply survives. Closing a socket
/// while client bytes sit unread in its receive buffer makes the OS send RST
/// instead of FIN, and the client then loses the 502/407 or SOCKS refusal it
/// has not read yet (Windows error 10054). So: half-close, read what is left
/// until the client closes too or `DRAIN_LIMIT` passes, then close.
async fn close_gracefully(mut client: BufReader<TcpStream>) {
    let _ = client.get_mut().shutdown().await;
    let mut sink = [0u8; 4096];
    let _ = timeout(DRAIN_LIMIT, async {
        while matches!(client.get_mut().read(&mut sink).await, Ok(n) if n > 0) {}
    })
    .await;
}

/// Opens a connection to `entry`, through `via` when there is one, ready for
/// the proxy's own protocol. Also returns the address that was dialled.
pub(crate) async fn dial(
    entry: &ProxyEntry,
    via: Option<&ProxyEntry>,
) -> Result<(Box<dyn Io>, IpAddr)> {
    let (stream, peer) = match via {
        None => connect(entry).await?,
        Some(first) => {
            let (stream, peer) = async {
                let (stream, peer) = connect(first).await?;
                anyhow::Ok((secure(first, stream).await?, peer))
            }
            .await
            .context(errcode::code("proxy.viaFailed"))?;
            (tunnel(stream, first, entry).await?, peer)
        }
    };
    Ok((secure(entry, stream).await?, peer))
}

/// A lookup and a TLS name take an IPv6 address without its brackets.
fn bare_host(entry: &ProxyEntry) -> &str {
    entry.host.trim_matches(['[', ']'])
}

async fn connect(entry: &ProxyEntry) -> Result<(Box<dyn Io>, IpAddr)> {
    let addr = (bare_host(entry), entry.port);
    let tcp = timeout(UPSTREAM_TIMEOUT, TcpStream::connect(addr))
        .await
        .context("upstream connect timed out")??;
    let _ = tcp.set_nodelay(true);
    let peer = tcp.peer_addr()?.ip();
    Ok((Box::new(tcp), peer))
}

/// TLS to an HTTPS proxy; every other kind takes the stream as it is.
pub(crate) async fn secure(entry: &ProxyEntry, stream: Box<dyn Io>) -> Result<Box<dyn Io>> {
    if entry.kind != ProxyKind::Https {
        return Ok(stream);
    }
    let name = tokio_rustls::rustls::pki_types::ServerName::try_from(bare_host(entry).to_string())?;
    let stream = timeout(UPSTREAM_TIMEOUT, tls_connector()?.connect(name, stream))
        .await
        .context(errcode::code("proxy.connectTimeout"))??;
    Ok(Box::new(stream))
}

/// Asks the proxy `first`, connected on `stream`, for a tunnel to `second`.
async fn tunnel(
    mut stream: Box<dyn Io>,
    first: &ProxyEntry,
    second: &ProxyEntry,
) -> Result<Box<dyn Io>> {
    let first_failed = || errcode::code("proxy.viaFailed");
    let refused = |code: &str| errcode::code_with("proxy.viaRefused", &[("code", code)]);
    if first.kind == ProxyKind::Socks5 {
        socks_login(&mut stream, first)
            .await
            .with_context(first_failed)?;
        let host = bare_host(second);
        let target = match host.parse::<IpAddr>() {
            Ok(ip) => socks_addr(ip, second.port),
            Err(_) => {
                let len = u8::try_from(host.len()).context("the proxy host is too long")?;
                let mut target = vec![0x03, len];
                target.extend_from_slice(host.as_bytes());
                target.extend_from_slice(&second.port.to_be_bytes());
                target
            }
        };
        let reply = timeout(UPSTREAM_TIMEOUT, async {
            stream
                .write_all(&[&[0x05, 0x01, 0x00][..], &target].concat())
                .await?;
            let mut reply = [0u8; 3];
            stream.read_exact(&mut reply).await?;
            // A refusal is not always followed by an address.
            if reply[1] == 0x00 {
                read_socks_addr(&mut stream).await?;
            }
            anyhow::Ok(reply[1])
        })
        .await
        .context(errcode::code("proxy.connectTimeout"))?
        .with_context(first_failed)?;
        anyhow::ensure!(reply == 0x00, refused(&reply.to_string()));
        return Ok(stream);
    }
    let target = second.host_port();
    // It is written into a request head, where a line break is another header.
    anyhow::ensure!(
        !target.bytes().any(|b| b <= b' ' || b == 0x7F),
        "the proxy host has a space or a control character"
    );
    let mut head = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(basic) = basic(first) {
        head.push_str(&format!("Proxy-Authorization: {basic}\r\n"));
    }
    head.push_str("\r\n");
    // Kept as the stream: it may already hold bytes of the second proxy.
    let mut stream = BufReader::new(stream);
    let answer = timeout(UPSTREAM_TIMEOUT, async {
        stream.write_all(head.as_bytes()).await?;
        read_head(&mut stream).await
    })
    .await
    .context(errcode::code("proxy.connectTimeout"))?
    .with_context(first_failed)?;
    let status = String::from_utf8_lossy(&answer[0]).into_owned();
    match status.split(' ').nth(1).unwrap_or_default() {
        "200" if status.starts_with("HTTP/1.") => Ok(Box::new(stream)),
        "407" => {
            Err(anyhow::anyhow!(errcode::code("proxy.authRefused"))).with_context(first_failed)
        }
        code => anyhow::bail!(refused(code)),
    }
}

/// The `Proxy-Authorization` value of a proxy that has a login.
fn basic(entry: &ProxyEntry) -> Option<String> {
    let (user, pass) = (&entry.username, &entry.password);
    (!user.is_empty() || !pass.is_empty())
        .then(|| format!("Basic {}", STANDARD.encode(format!("{user}:{pass}"))))
}

/// The SOCKS5 greeting, and the login of a proxy that has one.
async fn socks_login(stream: &mut Box<dyn Io>, entry: &ProxyEntry) -> Result<()> {
    let user = entry.username.as_bytes();
    let pass = entry.password.as_bytes();
    let method = if user.is_empty() && pass.is_empty() {
        0x00
    } else {
        0x02
    };
    stream.write_all(&[0x05, 0x01, method]).await?;
    let mut reply = [0u8; 2];
    timeout(UPSTREAM_TIMEOUT, stream.read_exact(&mut reply)).await??;
    anyhow::ensure!(reply == [0x05, method], errcode::code("proxy.authRefused"));
    if method == 0x00 {
        return Ok(());
    }
    let mut auth = Vec::with_capacity(3 + user.len() + pass.len());
    auth.push(0x01);
    auth.push(user.len() as u8);
    auth.extend_from_slice(user);
    auth.push(pass.len() as u8);
    auth.extend_from_slice(pass);
    stream.write_all(&auth).await?;
    timeout(UPSTREAM_TIMEOUT, stream.read_exact(&mut reply)).await??;
    anyhow::ensure!(reply[1] == 0x00, errcode::code("proxy.authRefused"));
    Ok(())
}

/// One for all connections: it keeps the sessions that make the next handshake
/// short.
fn tls_connector() -> Result<tokio_rustls::TlsConnector> {
    use tokio_rustls::rustls;
    static CONNECTOR: std::sync::OnceLock<tokio_rustls::TlsConnector> = std::sync::OnceLock::new();
    if let Some(connector) = CONNECTOR.get() {
        return Ok(connector.clone());
    }
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    Ok(CONNECTOR.get_or_init(|| connector).clone())
}

/// Constant-time byte comparison for the launch token.
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn header_name_is(line: &[u8], name: &str) -> bool {
    line.iter()
        .position(|&b| b == b':')
        .is_some_and(|i| line[..i].trim_ascii().eq_ignore_ascii_case(name.as_bytes()))
}

fn header_value(line: &[u8]) -> &[u8] {
    line.iter()
        .position(|&b| b == b':')
        .map(|i| line[i + 1..].trim_ascii())
        .unwrap_or_default()
}

/// Read an HTTP request head; lines come back without their line endings.
async fn read_head<R: AsyncBufRead + Unpin>(reader: &mut R) -> Result<Vec<Vec<u8>>> {
    let mut lines = Vec::new();
    let mut total = 0usize;
    loop {
        let mut line = Vec::new();
        let n = (&mut *reader)
            .take((HEAD_LIMIT - total) as u64)
            .read_until(b'\n', &mut line)
            .await?;
        anyhow::ensure!(n > 0 && line.ends_with(b"\n"), "incomplete request head");
        total += n;
        while matches!(line.last(), Some(b'\n' | b'\r')) {
            line.pop();
        }
        if line.is_empty() {
            if lines.is_empty() {
                continue;
            }
            return Ok(lines);
        }
        lines.push(line);
    }
}

impl Relay {
    async fn serve_http(&self, client: &mut BufReader<TcpStream>) -> Result<()> {
        let lines = timeout(CLIENT_IDLE, read_head(client)).await??;
        let (request_line, headers) = lines.split_first().context("empty request head")?;
        let expected = format!(
            "Basic {}",
            STANDARD.encode(format!("{}:{}", self.user, self.pass))
        );
        let authorized = headers.iter().any(|h| {
            header_name_is(h, "proxy-authorization") && same(header_value(h), expected.as_bytes())
        });
        if !authorized {
            client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n\
                      Proxy-Authenticate: Basic realm=\"ShardX\"\r\n\
                      Content-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await?;
            return Ok(());
        }

        // Upstream proxies authenticate each request, so anything but a
        // tunnel is one request per connection: the relay only touches the
        // first head it sees on a connection.
        let tunnel = request_line.starts_with(b"CONNECT ");
        let mut head = Vec::with_capacity(lines.iter().map(|l| l.len() + 2).sum::<usize>() + 128);
        head.extend_from_slice(request_line);
        head.extend_from_slice(b"\r\n");
        for h in headers {
            let hop = header_name_is(h, "proxy-authorization")
                || header_name_is(h, "proxy-connection")
                || (!tunnel && header_name_is(h, "connection"));
            if !hop {
                head.extend_from_slice(h);
                head.extend_from_slice(b"\r\n");
            }
        }
        if let Some(basic) = basic(&self.upstream) {
            head.extend_from_slice(format!("Proxy-Authorization: {basic}\r\n").as_bytes());
        }
        if !tunnel {
            head.extend_from_slice(b"Connection: close\r\n");
        }
        head.extend_from_slice(b"\r\n");

        let mut upstream = match dial(&self.upstream, self.via.as_ref()).await {
            Ok((upstream, _)) => upstream,
            Err(_) => {
                client
                    .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await?;
                return Ok(());
            }
        };
        upstream.write_all(&head).await?;
        tokio::io::copy_bidirectional(client, &mut upstream).await?;
        Ok(())
    }

    async fn socks_upstream(&self) -> Result<(Box<dyn Io>, IpAddr)> {
        let (mut upstream, peer) = dial(&self.upstream, self.via.as_ref()).await?;
        socks_login(&mut upstream, &self.upstream).await?;
        Ok((upstream, peer))
    }

    async fn serve_socks(&self, client: &mut BufReader<TcpStream>) -> Result<()> {
        let mut greeting = [0u8; 2];
        timeout(CLIENT_IDLE, client.read_exact(&mut greeting)).await??;
        anyhow::ensure!(greeting[0] == 0x05, "not SOCKS5");
        let mut methods = vec![0u8; greeting[1] as usize];
        client.read_exact(&mut methods).await?;
        if !methods.contains(&0x02) {
            client.write_all(&[0x05, 0xFF]).await?;
            return Ok(());
        }
        client.write_all(&[0x05, 0x02]).await?;
        let mut version_len = [0u8; 2];
        client.read_exact(&mut version_len).await?;
        let mut user = vec![0u8; version_len[1] as usize];
        client.read_exact(&mut user).await?;
        let mut pass = vec![0u8; client.read_u8().await? as usize];
        client.read_exact(&mut pass).await?;
        let token_ok = same(&user, self.user.as_bytes()) & same(&pass, self.pass.as_bytes());
        if version_len[0] != 0x01 || !token_ok {
            client.write_all(&[0x01, 0x01]).await?;
            return Ok(());
        }
        client.write_all(&[0x01, 0x00]).await?;

        // The engine's request (CONNECT, or UDP ASSOCIATE when the upstream
        // relays UDP) goes upstream verbatim, and so does the reply.
        let mut request = [0u8; 3];
        timeout(CLIENT_IDLE, client.read_exact(&mut request)).await??;
        anyhow::ensure!(request[0] == 0x05, "not SOCKS5");
        let target = read_socks_addr(client).await?;
        if self.via.is_some() && request[1] != 0x01 {
            // Command not supported.
            client
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
        let (mut upstream, peer) = match self.socks_upstream().await {
            Ok(upstream) => upstream,
            Err(_) => {
                // General SOCKS server failure.
                client
                    .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                    .await?;
                return Ok(());
            }
        };
        upstream.write_all(&request).await?;
        upstream.write_all(&target).await?;
        let mut reply = [0u8; 3];
        timeout(UPSTREAM_REPLY, upstream.read_exact(&mut reply)).await??;
        let mut bound = timeout(UPSTREAM_TIMEOUT, read_socks_addr(&mut upstream)).await??;
        // An unspecified UDP relay address means "the address you dialled",
        // which for the engine is 127.0.0.1; name the upstream instead.
        if request[1] == 0x03 && reply[1] == 0x00 && is_unspecified(&bound) {
            bound = socks_addr(
                peer,
                u16::from_be_bytes([bound[bound.len() - 2], bound[bound.len() - 1]]),
            );
        }
        client.write_all(&reply).await?;
        client.write_all(&bound).await?;
        if reply[1] != 0x00 {
            return Ok(());
        }
        tokio::io::copy_bidirectional(client, &mut upstream).await?;
        Ok(())
    }
}

/// Read a SOCKS5 `ATYP ADDR PORT` block, returned as it was on the wire.
async fn read_socks_addr<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Vec<u8>> {
    let atyp = reader.read_u8().await?;
    let mut out = vec![atyp];
    let len = match atyp {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let len = reader.read_u8().await?;
            out.push(len);
            len as usize
        }
        _ => anyhow::bail!("unknown SOCKS address type"),
    };
    let start = out.len();
    out.resize(start + len + 2, 0);
    reader.read_exact(&mut out[start..]).await?;
    Ok(out)
}

fn is_unspecified(addr: &[u8]) -> bool {
    match addr.first() {
        Some(0x01) => addr[1..5] == [0; 4],
        Some(0x04) => addr[1..17] == [0; 16],
        _ => false,
    }
}

fn socks_addr(ip: IpAddr, port: u16) -> Vec<u8> {
    let mut out = match ip {
        IpAddr::V4(v4) => [&[0x01][..], &v4.octets()].concat(),
        IpAddr::V6(v6) => [&[0x04][..], &v6.octets()].concat(),
    };
    out.extend_from_slice(&port.to_be_bytes());
    out
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;

    const USER: &str = "user,country-GB;session=ab é+đ";
    const PASS: &str = "p a+s%2C;s=é,đ:x";
    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

    fn entry(kind: ProxyKind, port: u16) -> ProxyEntry {
        ProxyEntry {
            id: String::new(),
            name: "relay-test".into(),
            kind,
            host: "127.0.0.1".into(),
            port,
            username: USER.into(),
            password: PASS.into(),
            country: String::new(),
            notes: String::new(),
            via: String::new(),
        }
    }

    fn token_basic(relay: &RelayHandle) -> String {
        format!(
            "Basic {}",
            STANDARD.encode(format!("{}:{}", relay.user, relay.pass))
        )
    }

    pub(crate) struct Task(JoinHandle<()>);
    impl Drop for Task {
        fn drop(&mut self) {
            self.0.abort();
        }
    }

    /// HTTP proxy that records each request head and answers or tunnels.
    pub(crate) async fn http_upstream() -> (u16, Arc<Mutex<Vec<Vec<String>>>>, Task) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let log = log.clone();
                tokio::spawn(async move {
                    let mut s = BufReader::new(stream);
                    let Ok(head) = read_head(&mut s).await else {
                        return;
                    };
                    let head: Vec<String> = head
                        .iter()
                        .map(|l| String::from_utf8_lossy(l).into_owned())
                        .collect();
                    let tunnel = head[0].starts_with("CONNECT ");
                    log.lock().unwrap().push(head);
                    if tunnel {
                        let _ = s
                            .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                            .await;
                        let mut buf = [0u8; 5];
                        if s.read_exact(&mut buf).await.is_ok() {
                            let _ = s.write_all(&buf).await;
                        }
                    } else {
                        let _ = s.write_all(OK).await;
                    }
                });
            }
        });
        (port, seen, Task(task))
    }

    type SocksLog = Arc<Mutex<Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>>>;

    /// SOCKS5 proxy that records credentials and the CONNECT target, then
    /// answers one HTTP request.
    async fn socks_upstream() -> (u16, SocksLog, Task) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen: SocksLog = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let log = log.clone();
                tokio::spawn(async move {
                    let _ = async {
                        let mut s = BufReader::new(stream);
                        let mut g = [0u8; 2];
                        s.read_exact(&mut g).await?;
                        let mut methods = vec![0u8; g[1] as usize];
                        s.read_exact(&mut methods).await?;
                        s.write_all(&[5, 2]).await?;
                        let mut v = [0u8; 2];
                        s.read_exact(&mut v).await?;
                        let mut user = vec![0u8; v[1] as usize];
                        s.read_exact(&mut user).await?;
                        let mut pass = vec![0u8; s.read_u8().await? as usize];
                        s.read_exact(&mut pass).await?;
                        s.write_all(&[1, 0]).await?;
                        let mut req = [0u8; 4];
                        s.read_exact(&mut req).await?;
                        let mut target = match req[3] {
                            1 => vec![0u8; 6],
                            4 => vec![0u8; 18],
                            _ => vec![0u8; s.read_u8().await? as usize + 2],
                        };
                        s.read_exact(&mut target).await?;
                        log.lock().unwrap().push((user, pass, target));
                        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
                        read_head(&mut s).await?;
                        s.write_all(OK).await?;
                        anyhow::Ok(())
                    }
                    .await;
                });
            }
        });
        (port, seen, Task(task))
    }

    /// A first proxy that forwards: every tunnel goes to `to` on this computer,
    /// whatever name was asked for. So a made-up name of the second proxy is
    /// known here and nowhere else. Logs each login and name.
    pub(crate) async fn forwarding_proxy(
        kind: ProxyKind,
        to: u16,
    ) -> (u16, Arc<Mutex<Vec<(String, String)>>>, Task) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let log = seen.clone();
        let task = tokio::spawn(async move {
            let mut peers = JoinSet::new();
            while let Ok((stream, _)) = listener.accept().await {
                let (log, kind) = (log.clone(), kind.clone());
                peers.spawn(async move {
                    let mut s = BufReader::new(stream);
                    let (login, target) = if kind == ProxyKind::Socks5 {
                        let mut greeting = [0u8; 3];
                        s.read_exact(&mut greeting).await?;
                        s.write_all(&[5, greeting[2]]).await?;
                        let mut login = String::new();
                        if greeting[2] == 2 {
                            s.read_u8().await?;
                            for end in [":", ""] {
                                let mut part = vec![0u8; s.read_u8().await? as usize];
                                s.read_exact(&mut part).await?;
                                login += &(String::from_utf8(part)? + end);
                            }
                            s.write_all(&[1, 0]).await?;
                        }
                        let mut request = [0u8; 3];
                        s.read_exact(&mut request).await?;
                        anyhow::ensure!(request == [5, 1, 0], "not a CONNECT");
                        let address = read_socks_addr(&mut s).await?;
                        let (name, port) = address.split_at(address.len() - 2);
                        let name = match name[0] {
                            3 => String::from_utf8(name[2..].to_vec())?,
                            _ => format!("{:?}", &name[1..]),
                        };
                        let port = u16::from_be_bytes([port[0], port[1]]);
                        (login, format!("{name}:{port}"))
                    } else {
                        let head = read_head(&mut s).await?;
                        let line = String::from_utf8(head[0].clone())?;
                        let target = line.split(' ').nth(1).unwrap_or_default().to_string();
                        anyhow::ensure!(line.starts_with("CONNECT "), "not a CONNECT");
                        let login = head[1..]
                            .iter()
                            .find(|h| header_name_is(h, "proxy-authorization"))
                            .map_or(Ok(vec![]), |h| {
                                STANDARD.decode(header_value(h).strip_prefix(b"Basic ").unwrap())
                            })?;
                        (String::from_utf8(login)?, target)
                    };
                    log.lock().unwrap().push((login, target));
                    let (yes, no): (&[u8], &[u8]) = if kind == ProxyKind::Socks5 {
                        (
                            &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0],
                            &[5, 5, 0, 1, 0, 0, 0, 0, 0, 0],
                        )
                    } else {
                        (
                            b"HTTP/1.1 200 Connection established\r\n\r\n",
                            b"HTTP/1.1 502 Bad Gateway\r\n\r\n",
                        )
                    };
                    let Ok(mut second) = TcpStream::connect(("127.0.0.1", to)).await else {
                        s.write_all(no).await?;
                        return Ok(());
                    };
                    s.write_all(yes).await?;
                    tokio::io::copy_bidirectional(&mut s, &mut second).await?;
                    anyhow::Ok(())
                });
            }
        });
        (port, seen, Task(task))
    }

    /// A destination that counts connections; the relay must never dial it.
    async fn destination() -> (u16, Arc<AtomicUsize>, Task) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let count = hits.clone();
        let task = tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                count.fetch_add(1, Ordering::SeqCst);
            }
        });
        (port, hits, Task(task))
    }

    async fn closed_port() -> u16 {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap().port()
    }

    async fn read_all(stream: &mut TcpStream) -> Vec<u8> {
        let mut out = Vec::new();
        timeout(Duration::from_secs(10), stream.read_to_end(&mut out))
            .await
            .expect("relay answered in time")
            .expect("read");
        out
    }

    async fn socks_client(
        relay: &RelayHandle,
        user: &str,
        pass: &str,
        dst: u16,
    ) -> (TcpStream, u8) {
        let mut c = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        c.write_all(&[5, 1, 2]).await.unwrap();
        let mut r = [0u8; 2];
        c.read_exact(&mut r).await.unwrap();
        assert_eq!(r, [5, 2]);
        let mut auth = vec![1, user.len() as u8];
        auth.extend_from_slice(user.as_bytes());
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass.as_bytes());
        c.write_all(&auth).await.unwrap();
        c.read_exact(&mut r).await.unwrap();
        if r[1] != 0 {
            return (c, r[1]);
        }
        let mut req = vec![5, 1, 0, 1, 127, 0, 0, 1];
        req.extend_from_slice(&dst.to_be_bytes());
        c.write_all(&req).await.unwrap();
        let mut reply = [0u8; 10];
        c.read_exact(&mut reply).await.unwrap();
        (c, reply[1])
    }

    #[test]
    fn relay_only_for_credentials_the_engine_cannot_carry() {
        let mut e = entry(ProxyKind::Http, 1);
        e.username = "Abc-1.2_x*".into();
        e.password = "S3cret".into();
        assert!(!needs_relay(&e));
        for bad in [",", ";", "=", ":", " ", "+", "%", "@", "é", "đ", "~"] {
            e.password = format!("a{bad}b");
            assert!(needs_relay(&e), "{bad:?} must go through the relay");
        }
        e.username.clear();
        e.password.clear();
        assert!(!needs_relay(&e));
    }

    /// The engine is spawned while relays run; an inheritable socket would keep a
    /// relay's port open in the browser after the relay stops. Mio before 1.2.1
    /// created inheritable sockets on Windows.
    #[cfg(windows)]
    #[tokio::test]
    async fn relay_sockets_are_not_inherited_by_child_processes() {
        use std::os::windows::io::AsRawSocket;
        use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT};

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted, outbound) = tokio::join!(listener.accept(), TcpStream::connect(addr));
        let (accepted, _) = accepted.unwrap();
        let outbound = outbound.unwrap();
        for (kind, socket) in [
            ("listener", listener.as_raw_socket()),
            ("accepted", accepted.as_raw_socket()),
            ("outbound", outbound.as_raw_socket()),
        ] {
            let mut flags = 0;
            assert_ne!(unsafe { GetHandleInformation(socket as _, &mut flags) }, 0);
            assert_eq!(
                flags & HANDLE_FLAG_INHERIT,
                0,
                "{kind} socket is inheritable"
            );
        }
    }

    #[tokio::test]
    async fn http_request_gets_raw_upstream_credentials_and_one_request_per_connection() {
        let (port, seen, _up) = http_upstream().await;
        let relay = start(entry(ProxyKind::Http, port)).await.unwrap();
        assert!(relay.proxy_server_arg().starts_with("http://"));
        assert!(!relay.proxy_server_arg().contains("ab é"));
        let mut c = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let request = format!(
            "GET http://example.test/x HTTP/1.1\r\nHost: example.test\r\n\
             Proxy-Connection: keep-alive\r\nProxy-Authorization: {}\r\n\r\n",
            token_basic(&relay)
        );
        c.write_all(request.as_bytes()).await.unwrap();
        assert!(read_all(&mut c).await.ends_with(b"\r\n\r\nok"));

        let heads = seen.lock().unwrap().clone();
        assert_eq!(heads.len(), 1);
        let head = &heads[0];
        assert_eq!(head[0], "GET http://example.test/x HTTP/1.1");
        let auth: Vec<&String> = head
            .iter()
            .filter(|l| l.to_ascii_lowercase().starts_with("proxy-authorization:"))
            .collect();
        let expected = format!(
            "Proxy-Authorization: Basic {}",
            STANDARD.encode(format!("{USER}:{PASS}"))
        );
        assert_eq!(auth, vec![&expected]);
        assert!(head.contains(&"Connection: close".to_string()));
        assert!(!head
            .iter()
            .any(|l| l.to_ascii_lowercase().starts_with("proxy-connection")));
    }

    #[tokio::test]
    async fn http_connect_tunnels_after_authenticating_upstream() {
        let (port, seen, _up) = http_upstream().await;
        let relay = start(entry(ProxyKind::Http, port)).await.unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let request = format!(
            "CONNECT example.test:443 HTTP/1.1\r\nHost: example.test:443\r\nProxy-Authorization: {}\r\n\r\n",
            token_basic(&relay)
        );
        c.write_all(request.as_bytes()).await.unwrap();
        let mut reader = BufReader::new(c);
        let head = read_head(&mut reader).await.unwrap();
        assert!(head[0].starts_with(b"HTTP/1.1 200"));
        reader.write_all(b"hello").await.unwrap();
        let mut echo = [0u8; 5];
        reader.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"hello");
        let heads = seen.lock().unwrap().clone();
        let expected = format!(
            "Proxy-Authorization: Basic {}",
            STANDARD.encode(format!("{USER}:{PASS}"))
        );
        assert!(heads[0].contains(&expected));
        assert!(!heads[0].contains(&"Connection: close".to_string()));
    }

    #[tokio::test]
    async fn http_without_the_launch_token_is_challenged_and_goes_nowhere() {
        let (port, seen, _up) = http_upstream().await;
        let relay = start(entry(ProxyKind::Http, port)).await.unwrap();
        for auth in ["", "Proxy-Authorization: Basic d3Jvbmc6dG9rZW4=\r\n"] {
            let mut c = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
            let request =
                format!("GET http://example.test/ HTTP/1.1\r\nHost: example.test\r\n{auth}\r\n");
            c.write_all(request.as_bytes()).await.unwrap();
            let reply = read_all(&mut c).await;
            assert!(reply.starts_with(b"HTTP/1.1 407"));
        }
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn socks_passes_raw_credentials_and_forwards_the_request_verbatim() {
        let (port, seen, _up) = socks_upstream().await;
        let relay = start(entry(ProxyKind::Socks5, port)).await.unwrap();
        assert!(relay.proxy_server_arg().starts_with("socks5://"));
        let (user, pass) = (relay.user.clone(), relay.pass.clone());
        let (mut c, status) = socks_client(&relay, &user, &pass, 8080).await;
        assert_eq!(status, 0);
        c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
            .await
            .unwrap();
        assert!(read_all(&mut c).await.ends_with(b"\r\n\r\nok"));
        let log = seen.lock().unwrap().clone();
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].0, USER.as_bytes());
        assert_eq!(log[0].1, PASS.as_bytes());
        assert_eq!(log[0].2, [127, 0, 0, 1, 0x1F, 0x90]);
    }

    #[tokio::test]
    async fn socks_with_a_wrong_token_never_reaches_upstream() {
        let (port, seen, _up) = socks_upstream().await;
        let relay = start(entry(ProxyKind::Socks5, port)).await.unwrap();
        let (_c, status) = socks_client(&relay, "wrong", "token", 80).await;
        assert_eq!(status, 1);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(seen.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unreachable_upstream_fails_closed_without_dialling_the_destination() {
        let (dst, hits, _dst) = destination().await;
        let relay = start(entry(ProxyKind::Http, closed_port().await))
            .await
            .unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let request = format!(
            "GET http://127.0.0.1:{dst}/ HTTP/1.1\r\nHost: 127.0.0.1:{dst}\r\nProxy-Authorization: {}\r\n\r\n",
            token_basic(&relay)
        );
        c.write_all(request.as_bytes()).await.unwrap();
        assert!(read_all(&mut c).await.starts_with(b"HTTP/1.1 502"));

        let relay = start(entry(ProxyKind::Socks5, closed_port().await))
            .await
            .unwrap();
        let (user, pass) = (relay.user.clone(), relay.pass.clone());
        let (_c, status) = socks_client(&relay, &user, &pass, dst).await;
        assert_eq!(status, 1);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    /// A refusal survives client bytes the relay never reads: closing with
    /// them unread used to send RST, which threw the 502 away (10054).
    #[tokio::test]
    async fn a_refusal_reaches_a_client_that_is_still_sending() {
        let relay = start(entry(ProxyKind::Http, closed_port().await))
            .await
            .unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let request = format!(
            "POST http://127.0.0.1:9/ HTTP/1.1\r\nHost: x\r\nProxy-Authorization: {}\r\nContent-Length: 64\r\n\r\n",
            token_basic(&relay)
        );
        c.write_all(request.as_bytes()).await.unwrap();
        // The relay has read the head and is dialling the upstream; the body
        // lands in its receive buffer and is never read.
        tokio::time::sleep(Duration::from_millis(300)).await;
        c.write_all(&[b'x'; 64]).await.unwrap();
        assert!(read_all(&mut c).await.starts_with(b"HTTP/1.1 502"));
    }

    #[tokio::test]
    async fn dropping_the_handle_closes_the_port() {
        let (port, _seen, _up) = http_upstream().await;
        let relay = start(entry(ProxyKind::Http, port)).await.unwrap();
        let relay_port = relay.port;
        assert!(TcpStream::connect(("127.0.0.1", relay_port)).await.is_ok());
        drop(relay);
        tokio::time::sleep(Duration::from_millis(200)).await;
        let probe = timeout(
            Duration::from_secs(10),
            TcpStream::connect(("127.0.0.1", relay_port)),
        )
        .await
        .expect("connect attempt finished");
        assert!(probe.is_err(), "relay port still accepts after drop");
    }

    #[tokio::test]
    async fn socks_credentials_over_255_bytes_are_refused_up_front() {
        let mut e = entry(ProxyKind::Socks5, 1);
        e.password = "é".repeat(128);
        let err = start(e).await.err().expect("must refuse");
        assert!(err.to_string().contains("proxy.credentialsTooLong"));
    }

    /// A second proxy only the first one can find.
    fn behind(kind: ProxyKind) -> ProxyEntry {
        ProxyEntry {
            host: "second.invalid".into(),
            ..entry(kind, 4321)
        }
    }

    async fn ask_http(relay: &RelayHandle, url: &str) -> Vec<u8> {
        let mut c = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let request = format!(
            "GET {url} HTTP/1.1\r\nHost: x\r\nProxy-Authorization: {}\r\n\r\n",
            token_basic(relay)
        );
        c.write_all(request.as_bytes()).await.unwrap();
        read_all(&mut c).await
    }

    #[tokio::test]
    async fn a_chain_reaches_the_second_proxy_only_inside_the_first() {
        for first_kind in [ProxyKind::Http, ProxyKind::Socks5] {
            for login in [USER, ""] {
                let (http, seen_http, _h) = http_upstream().await;
                let (first, hops, _f) = forwarding_proxy(first_kind.clone(), http).await;
                let mut first = entry(first_kind.clone(), first);
                first.username = login.into();
                first.password = if login.is_empty() { "" } else { PASS }.into();
                let asked = vec![(
                    if login.is_empty() {
                        String::new()
                    } else {
                        format!("{USER}:{PASS}")
                    },
                    "second.invalid:4321".to_string(),
                )];
                let relay = start_through(behind(ProxyKind::Http), Some(first.clone()))
                    .await
                    .unwrap();
                let reply = ask_http(&relay, "http://example.test/x").await;
                assert!(reply.ends_with(b"\r\n\r\nok"), "{first_kind:?}");
                assert_eq!(*hops.lock().unwrap(), asked);
                let heads = seen_http.lock().unwrap().clone();
                assert_eq!(heads.len(), 1);
                assert_eq!(heads[0][0], "GET http://example.test/x HTTP/1.1");
                let basic = STANDARD.encode(format!("{USER}:{PASS}"));
                assert!(heads[0].contains(&format!("Proxy-Authorization: Basic {basic}")));

                let (socks, seen_socks, _s) = socks_upstream().await;
                let (port, hops, _f) = forwarding_proxy(first_kind.clone(), socks).await;
                first.port = port;
                let relay = start_through(behind(ProxyKind::Socks5), Some(first))
                    .await
                    .unwrap();
                let (user, pass) = (relay.user.clone(), relay.pass.clone());
                let (mut c, status) = socks_client(&relay, &user, &pass, 8080).await;
                assert_eq!(status, 0, "{first_kind:?}");
                c.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
                    .await
                    .unwrap();
                assert!(read_all(&mut c).await.ends_with(b"\r\n\r\nok"));
                assert_eq!(*hops.lock().unwrap(), asked);
                let log = seen_socks.lock().unwrap().clone();
                assert_eq!(log.len(), 1);
                assert_eq!(log[0].0, USER.as_bytes());
                assert_eq!(log[0].2, [127, 0, 0, 1, 0x1F, 0x90]);
            }
        }
    }

    /// Whichever proxy is dead, the request fails: the destination, and the
    /// second proxy when the first is dead, see no connection.
    #[tokio::test]
    async fn a_chain_with_a_dead_proxy_fails_closed() {
        let (dst, hits, _dst) = destination().await;
        for first_kind in [ProxyKind::Http, ProxyKind::Socks5] {
            for second_kind in [ProxyKind::Http, ProxyKind::Socks5] {
                // A second proxy this computer could reach by itself.
                let (second, second_hits, _second) = destination().await;
                let dead = closed_port().await;
                let (to_dead, hops, _first) = forwarding_proxy(first_kind.clone(), dead).await;
                for (first, second) in [(dead, second), (to_dead, dead)] {
                    let relay = start_through(
                        entry(second_kind.clone(), second),
                        Some(entry(first_kind.clone(), first)),
                    )
                    .await
                    .unwrap();
                    if second_kind == ProxyKind::Http {
                        let reply = ask_http(&relay, &format!("http://127.0.0.1:{dst}/")).await;
                        assert!(reply.starts_with(b"HTTP/1.1 502"));
                    } else {
                        let (user, pass) = (relay.user.clone(), relay.pass.clone());
                        let (_c, status) = socks_client(&relay, &user, &pass, dst).await;
                        assert_eq!(status, 1);
                    }
                }
                assert_eq!(hops.lock().unwrap().len(), 1);
                assert_eq!(second_hits.load(Ordering::SeqCst), 0);
            }
        }
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    /// The datagrams of a UDP ASSOCIATE would go from this computer straight to
    /// the second proxy.
    #[tokio::test]
    async fn a_chain_refuses_udp_before_anything_is_dialled() {
        let (first, hits, _first) = destination().await;
        let relay = start_through(
            behind(ProxyKind::Socks5),
            Some(entry(ProxyKind::Socks5, first)),
        )
        .await
        .unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", relay.port)).await.unwrap();
        let mut hello = vec![5, 1, 2, 1, 32];
        hello.extend_from_slice(relay.user.as_bytes());
        hello.push(32);
        hello.extend_from_slice(relay.pass.as_bytes());
        hello.extend_from_slice(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]);
        c.write_all(&hello).await.unwrap();
        let reply = read_all(&mut c).await;
        assert_eq!(reply[..4], [5, 2, 1, 0]);
        assert_eq!(reply[4..], [5, 7, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(hits.load(Ordering::SeqCst), 0);
    }

    /// An HTTPS proxy gets its login inside TLS, in either place of a chain.
    #[tokio::test]
    async fn an_https_proxy_of_a_chain_is_never_spoken_to_in_the_clear() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let first_bytes = Arc::new(Mutex::new(Vec::new()));
        let log = first_bytes.clone();
        let _plain = Task(tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                let mut buf = vec![0u8; 4096];
                let n = s.read(&mut buf).await.unwrap_or(0);
                log.lock().unwrap().push(buf[..n].to_vec());
            }
        }));
        let (forwarder, _hops, _f) = forwarding_proxy(ProxyKind::Http, port).await;
        for (first, second) in [
            (entry(ProxyKind::Https, port), behind(ProxyKind::Http)),
            (entry(ProxyKind::Http, forwarder), behind(ProxyKind::Https)),
        ] {
            let relay = start_through(second, Some(first)).await.unwrap();
            let reply = ask_http(&relay, "http://example.test/").await;
            assert!(reply.starts_with(b"HTTP/1.1 502"));
        }
        let got = first_bytes.lock().unwrap().clone();
        assert_eq!(got.len(), 2);
        // 0x16 opens a TLS handshake.
        assert!(got.iter().all(|bytes| bytes.first() == Some(&0x16)));
    }

    #[tokio::test]
    async fn the_second_proxy_of_a_chain_cannot_write_headers_for_the_first() {
        let (first, hops, _first) = forwarding_proxy(ProxyKind::Http, 9).await;
        let mut second = behind(ProxyKind::Http);
        second.host = "a:1 HTTP/1.1\r\nX-Evil: 1\r\n".into();
        assert!(dial(&second, Some(&entry(ProxyKind::Http, first)))
            .await
            .is_err());
        assert!(hops.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_chain_says_which_proxy_failed() {
        let says = |code: &'static str, first: ProxyEntry| async move {
            let error = dial(&behind(ProxyKind::Http), Some(&first)).await;
            let error = format!("{:#}", error.err().expect("must fail"));
            assert!(errcode::has_code(&error, code), "{error}");
        };
        let dead = closed_port().await;
        for kind in [ProxyKind::Http, ProxyKind::Socks5] {
            says("proxy.viaFailed", entry(kind.clone(), dead)).await;
            let (first, _hops, _f) = forwarding_proxy(kind.clone(), dead).await;
            says("proxy.viaRefused", entry(kind, first)).await;
        }
    }

    #[tokio::test]
    async fn reqwest_decodes_the_launcher_proxy_url_back_to_raw_credentials() {
        let (port, seen, _up) = http_upstream().await;
        let client = reqwest::Client::builder()
            .proxy(
                reqwest::Proxy::all(entry(ProxyKind::Http, port).reqwest_proxy_url("socks5h"))
                    .unwrap(),
            )
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let body = client
            .get("http://example.test/")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "ok");
        let expected = format!(
            "proxy-authorization: Basic {}",
            STANDARD.encode(format!("{USER}:{PASS}"))
        );
        assert!(seen.lock().unwrap()[0]
            .iter()
            .any(|l| l.eq_ignore_ascii_case(&expected)
                && l.ends_with(&expected["proxy-authorization: ".len()..])));

        let (port, seen, _up) = socks_upstream().await;
        let client = reqwest::Client::builder()
            .proxy(
                reqwest::Proxy::all(entry(ProxyKind::Socks5, port).reqwest_proxy_url("socks5h"))
                    .unwrap(),
            )
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();
        let body = client
            .get("http://example.test/")
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert_eq!(body, "ok");
        let log = seen.lock().unwrap().clone();
        assert_eq!(log[0].0, USER.as_bytes());
        assert_eq!(log[0].1, PASS.as_bytes());
    }
}

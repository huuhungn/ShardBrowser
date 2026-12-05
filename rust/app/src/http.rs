//! Streamable HTTP (`MCP_HTTP_PORT`), as mcp/index.js serves it through the MCP SDK's
//! transport: one session on `127.0.0.1:<port>`, every request carrying
//! `Authorization: Bearer <SHARDX_TOKEN>` (compared in constant time) and a loopback Host
//! header. Client messages go to the same router as stdio; replies come back by request id.

use crate::js;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{AUTHORIZATION, HeaderMap};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

type Body = BoxBody<Bytes, Infallible>;

pub const SUPPORTED_PROTOCOL_VERSIONS: [&str; 5] = [
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
    "2024-10-07",
];
const MAX_BATCH_SIZE: usize = 100;
const MAX_REQUEST_BODY_SIZE: f64 = 4.0 * 1024.0 * 1024.0;
const KEEP_ALIVE: Duration = Duration::from_secs(15);
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_CONNECTIONS: usize = 256;
/// V8's longest string, about 512 MiB: index.js cannot read a longer body either.
const MAX_BODY_TEXT: usize = (1 << 29) - 24;

/// Serves until the process ends. `inbox` takes client messages, one JSON line each;
/// `outgoing` gives back what the router answers.
pub async fn serve(
    listener: TcpListener,
    port: u16,
    token: &str,
    inbox: mpsc::UnboundedSender<Vec<u8>>,
    mut outgoing: mpsc::UnboundedReceiver<String>,
) {
    eprintln!("[shardx-mcp] HTTP transport on http://127.0.0.1:{port}/mcp");
    let server = Arc::new(Server {
        expected: digest(format!("Bearer {token}").as_bytes()),
        allowed_hosts: [format!("127.0.0.1:{port}"), format!("localhost:{port}")],
        session: Arc::default(),
        inbox,
    });
    let session = server.session.clone();
    tokio::spawn(async move {
        while let Some(line) = outgoing.recv().await {
            session.lock().unwrap().deliver(&line);
        }
    });
    // Unauthenticated clients can hold connections open: cap them, and close a connection
    // that sends no complete header within 60 s (Node's `headersTimeout`).
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    loop {
        let Ok(slot) = slots.clone().acquire_owned().await else {
            return;
        };
        let Ok((stream, _)) = listener.accept().await else {
            // Out of sockets or similar: wait instead of spinning.
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let server = server.clone();
        tokio::spawn(async move {
            let _slot = slot;
            let service = service_fn(move |req| {
                let server = server.clone();
                async move { Ok::<_, Infallible>(server.handle(req).await) }
            });
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(HEADER_READ_TIMEOUT)
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
    }
}

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

struct Server {
    expected: [u8; 32],
    allowed_hosts: [String; 2],
    session: Arc<Mutex<Session>>,
    inbox: mpsc::UnboundedSender<Vec<u8>>,
}

impl Server {
    async fn handle(&self, req: Request<Incoming>) -> Response<Body> {
        if !self.authorized(req.headers()) {
            return reply(
                StatusCode::UNAUTHORIZED,
                &[
                    ("content-type", "application/json"),
                    ("www-authenticate", "Bearer"),
                ],
                r#"{"error":"unauthorized"}"#,
            );
        }
        let (parts, body) = req.into_parts();
        // index.js: `raw ? JSON.parse(raw) : undefined`, with a parse failure as undefined. A body
        // beyond V8's longest string fails there too; one the client abandoned gets no reader.
        let parsed = match Limited::new(body, MAX_BODY_TEXT).collect().await {
            Ok(body) => js::parse(&String::from_utf8_lossy(&body.to_bytes())),
            Err(_) => None,
        };
        let mut session = self.session.lock().unwrap();
        session.request(self, &parts.method, &parts.headers, parsed)
    }

    /// SHA-256 digests make the comparison constant-time whatever the header's length.
    fn authorized(&self, headers: &HeaderMap) -> bool {
        let given = headers.get(AUTHORIZATION).map_or(&[][..], |v| v.as_bytes());
        digest(given).ct_eq(&self.expected).into()
    }

    fn forward(&self, msg: &Value) {
        let _ = self
            .inbox
            .send(format!("{}\n", js::stringify(msg, false)).into_bytes());
    }
}

/// The SDK transport's state for its one session.
#[derive(Default)]
struct Session {
    id: Option<String>,
    closed: bool,
    next_stream: u64,
    /// Open SSE streams by stream id.
    streams: HashMap<u64, mpsc::UnboundedSender<String>>,
    /// The GET stream, which carries messages that answer no request.
    standalone: Option<u64>,
    /// Request id key → the stream its response goes to.
    requests: HashMap<String, u64>,
    answered: HashSet<String>,
}

impl Session {
    fn request(
        &mut self,
        server: &Server,
        method: &Method,
        headers: &HeaderMap,
        parsed: Option<Value>,
    ) -> Response<Body> {
        if self.closed {
            return json_error(StatusCode::NOT_FOUND, -32001, "Session not found");
        }
        let host = header(headers, "host");
        if !host
            .as_ref()
            .is_some_and(|h| server.allowed_hosts.contains(h))
        {
            let host = host.as_deref().unwrap_or("null");
            return json_error(
                StatusCode::FORBIDDEN,
                -32000,
                &format!("Invalid Host header: {host}"),
            );
        }
        match *method {
            Method::POST => self.post(server, headers, parsed),
            Method::GET => self.get(server, headers),
            Method::DELETE => self.delete(headers),
            _ => reply(
                StatusCode::METHOD_NOT_ALLOWED,
                &[
                    ("allow", "GET, POST, DELETE"),
                    ("content-type", "application/json"),
                ],
                &error_body(-32000, "Method not allowed."),
            ),
        }
    }

    fn post(
        &mut self,
        server: &Server,
        headers: &HeaderMap,
        parsed: Option<Value>,
    ) -> Response<Body> {
        let accept = header(headers, "accept").unwrap_or_default();
        if !accept.contains("application/json") || !accept.contains("text/event-stream") {
            return json_error(
                StatusCode::NOT_ACCEPTABLE,
                -32000,
                "Not Acceptable: Client must accept both application/json and text/event-stream",
            );
        }
        if !is_json_content_type(header(headers, "content-type").as_deref()) {
            return json_error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                -32000,
                "Unsupported Media Type: Content-Type must be application/json",
            );
        }
        let Some(raw) = parsed else {
            // The SDK reads the body again, which index.js already consumed.
            let length = header(headers, "content-length").and_then(|v| v.parse::<f64>().ok());
            if length.is_some_and(|n| n > MAX_REQUEST_BODY_SIZE) {
                return json_error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    -32000,
                    "Payload Too Large: Request body must not exceed 4194304 bytes",
                );
            }
            return json_error(StatusCode::BAD_REQUEST, -32700, "Parse error: Invalid JSON");
        };
        if raw.as_array().is_some_and(|a| a.len() > MAX_BATCH_SIZE) {
            return json_error(
                StatusCode::BAD_REQUEST,
                -32600,
                "Invalid Request: Batch must not exceed 100 messages",
            );
        }
        let messages = match raw {
            Value::Array(a) => a,
            m => vec![m],
        };
        let Some(kinds) = messages.iter().map(kind).collect::<Option<Vec<_>>>() else {
            return json_error(
                StatusCode::BAD_REQUEST,
                -32700,
                "Parse error: Invalid JSON-RPC message",
            );
        };
        if messages.iter().any(is_initialize) {
            if self.id.is_some() {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    -32600,
                    "Invalid Request: Server already initialized",
                );
            }
            if messages.len() > 1 {
                return json_error(
                    StatusCode::BAD_REQUEST,
                    -32600,
                    "Invalid Request: Only one initialization request is allowed",
                );
            }
            self.id = Some(uuid::Uuid::new_v4().to_string());
        } else if let Some(error) = self.validate(headers) {
            return error;
        }
        let requests: Vec<String> = messages
            .iter()
            .zip(&kinds)
            .filter(|(_, k)| **k == Kind::Request)
            .map(|(m, _)| id_key(&m["id"]))
            .collect();
        if requests.is_empty() {
            messages.iter().for_each(|m| server.forward(m));
            return reply(StatusCode::ACCEPTED, &[], "");
        }
        let stream = self.open_stream(server);
        for key in requests {
            self.requests.insert(key, stream.sid);
        }
        messages.iter().for_each(|m| server.forward(m));
        self.sse(stream)
    }

    fn get(&mut self, server: &Server, headers: &HeaderMap) -> Response<Body> {
        let accept = header(headers, "accept").unwrap_or_default();
        if !accept.contains("text/event-stream") {
            return json_error(
                StatusCode::NOT_ACCEPTABLE,
                -32000,
                "Not Acceptable: Client must accept text/event-stream",
            );
        }
        if let Some(error) = self.validate(headers) {
            return error;
        }
        if self.standalone.is_some() {
            return json_error(
                StatusCode::CONFLICT,
                -32000,
                "Conflict: Only one SSE stream is allowed per session",
            );
        }
        let stream = self.open_stream(server);
        self.standalone = Some(stream.sid);
        self.sse(stream)
    }

    fn delete(&mut self, headers: &HeaderMap) -> Response<Body> {
        if let Some(error) = self.validate(headers) {
            return error;
        }
        // Closing ends every stream; from here on each request is "Session not found".
        self.closed = true;
        self.streams.clear();
        self.standalone = None;
        self.requests.clear();
        self.answered.clear();
        reply(StatusCode::OK, &[], "")
    }

    /// The SDK's `validateSession` then `validateProtocolVersion`.
    fn validate(&self, headers: &HeaderMap) -> Option<Response<Body>> {
        let Some(id) = &self.id else {
            return Some(json_error(
                StatusCode::BAD_REQUEST,
                -32000,
                "Bad Request: Server not initialized",
            ));
        };
        match header(headers, "mcp-session-id").as_deref() {
            None | Some("") => {
                return Some(json_error(
                    StatusCode::BAD_REQUEST,
                    -32000,
                    "Bad Request: Mcp-Session-Id header is required",
                ));
            }
            Some(given) if given != id => {
                return Some(json_error(
                    StatusCode::NOT_FOUND,
                    -32001,
                    "Session not found",
                ));
            }
            _ => {}
        }
        let version = header(headers, "mcp-protocol-version")?;
        (!SUPPORTED_PROTOCOL_VERSIONS.contains(&version.as_str())).then(|| {
            json_error(
                StatusCode::BAD_REQUEST,
                -32000,
                &format!(
                    "Bad Request: Unsupported protocol version: {version} (supported versions: {})",
                    SUPPORTED_PROTOCOL_VERSIONS.join(", ")
                ),
            )
        })
    }

    fn open_stream(&mut self, server: &Server) -> Sse {
        let (tx, rx) = mpsc::unbounded_channel();
        self.next_stream += 1;
        self.streams.insert(self.next_stream, tx);
        let start = tokio::time::Instant::now() + KEEP_ALIVE;
        let mut keep_alive = tokio::time::interval_at(start, KEEP_ALIVE);
        keep_alive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Sse {
            rx,
            keep_alive,
            sid: self.next_stream,
            session: server.session.clone(),
        }
    }

    fn sse(&self, stream: Sse) -> Response<Body> {
        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header("content-type", "text/event-stream")
            .header("cache-control", "no-cache, no-transform")
            .header("connection", "keep-alive")
            .header("x-accel-buffering", "no");
        if let Some(id) = &self.id {
            builder = builder.header("mcp-session-id", id.as_str());
        }
        builder
            .body(BoxBody::new(stream))
            .expect("static headers and a session id are valid")
    }

    /// Sends a message from the router to the stream waiting for it, like the SDK's `send`:
    /// a response to the stream of its request, which closes once all its requests are
    /// answered; anything else to the GET stream, or nowhere.
    fn deliver(&mut self, line: &str) {
        let event = format!("event: message\ndata: {line}\n\n");
        let response_to = js::parse(line)
            .filter(|m| m.get("method").is_none())
            .and_then(|m| m.get("id").map(id_key));
        let Some(key) = response_to else {
            if let Some(tx) = self.standalone.and_then(|sid| self.streams.get(&sid)) {
                let _ = tx.send(event);
            }
            return;
        };
        let Some(&sid) = self.requests.get(&key) else {
            return;
        };
        if let Some(tx) = self.streams.get(&sid) {
            let _ = tx.send(event);
        }
        self.answered.insert(key);
        let related: Vec<String> = self
            .requests
            .iter()
            .filter(|(_, s)| **s == sid)
            .map(|(k, _)| k.clone())
            .collect();
        if related.iter().all(|k| self.answered.contains(k)) {
            for k in &related {
                self.requests.remove(k);
                self.answered.remove(k);
            }
            self.streams.remove(&sid);
        }
    }
}

fn id_key(id: &Value) -> String {
    js::stringify(id, false)
}

/// A header as the web `Headers.get` gives it: every value joined, bytes read as Latin-1.
fn header(headers: &HeaderMap, name: &str) -> Option<String> {
    let values: Vec<String> = headers
        .get_all(name)
        .iter()
        .map(|v| v.as_bytes().iter().map(|&b| b as char).collect())
        .collect();
    (!values.is_empty()).then(|| values.join(", "))
}

/// The SDK's `isJsonContentType`: the media type before any parameters, unless a comma
/// outside quotes says duplicate headers were joined.
fn is_json_content_type(header: Option<&str>) -> bool {
    let Some(header) = header else {
        return false;
    };
    let (essence, params) = header.split_once(';').unwrap_or((header, ""));
    let mut quoted = false;
    let joined = params.chars().any(|c| {
        if c == '"' {
            quoted = !quoted;
        }
        c == ',' && !quoted
    });
    js::trim(essence).eq_ignore_ascii_case("application/json") && !joined
}

fn reply(status: StatusCode, headers: &[(&str, &str)], body: &str) -> Response<Body> {
    let mut builder = Response::builder().status(status);
    for (name, value) in headers {
        builder = builder.header(*name, *value);
    }
    builder
        .body(Full::new(Bytes::from(body.to_owned())).boxed())
        .expect("static headers are valid")
}

fn error_body(code: i64, message: &str) -> String {
    js::stringify(
        &json!({ "jsonrpc": "2.0", "error": { "code": code, "message": message }, "id": null }),
        false,
    )
}

/// The SDK's `createJsonErrorResponse`.
fn json_error(status: StatusCode, code: i64, message: &str) -> Response<Body> {
    reply(
        status,
        &[("content-type", "application/json")],
        &error_body(code, message),
    )
}

/// An SSE response body: router messages as they come, and a keep-alive comment every 15 s.
/// Dropped when the response ends or the client goes away, which closes the stream.
struct Sse {
    rx: mpsc::UnboundedReceiver<String>,
    keep_alive: tokio::time::Interval,
    sid: u64,
    session: Arc<Mutex<Session>>,
}

impl hyper::body::Body for Sse {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let this = self.get_mut();
        match this.rx.poll_recv(cx) {
            Poll::Ready(Some(event)) => return Poll::Ready(Some(Ok(Frame::data(event.into())))),
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Pending => {}
        }
        match this.keep_alive.poll_tick(cx) {
            Poll::Ready(_) => Poll::Ready(Some(Ok(Frame::data(": keepalive\n\n".into())))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl Drop for Sse {
    fn drop(&mut self) {
        if let Ok(mut session) = self.session.lock() {
            session.streams.remove(&self.sid);
            if session.standalone == Some(self.sid) {
                session.standalone = None;
            }
        }
    }
}

// ---------- the SDK's message schemas (zod), as far as the transport checks them ----------

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Request,
    Notification,
    Response,
}

/// `JSONRPCMessageSchema`: which of its strict object shapes a message has.
fn kind(m: &Value) -> Option<Kind> {
    let o = m.as_object()?;
    if o.get("jsonrpc") != Some(&json!("2.0")) {
        return None;
    }
    let only = |keys: &[&str]| o.keys().all(|k| keys.contains(&k.as_str()));
    let method = o.get("method").is_some_and(Value::is_string);
    let params_ok = o.get("params").is_none_or(params);
    let id = o.get("id").is_some_and(request_id);
    if only(&["jsonrpc", "id", "method", "params"]) && id && method && params_ok {
        Some(Kind::Request)
    } else if only(&["jsonrpc", "method", "params"]) && method && params_ok {
        Some(Kind::Notification)
    } else if (only(&["jsonrpc", "id", "result"]) && id && o.get("result").is_some_and(params))
        || (only(&["jsonrpc", "id", "error"])
            && o.get("id").is_none_or(request_id)
            && o.get("error").and_then(Value::as_object).is_some_and(|e| {
                e.get("code").is_some_and(safe_int)
                    && e.get("message").is_some_and(Value::is_string)
            }))
    {
        Some(Kind::Response)
    } else {
        None
    }
}

/// zod's `z.number().int()`: a safe integer.
fn safe_int(v: &Value) -> bool {
    v.as_f64()
        .is_some_and(|n| n.fract() == 0.0 && n.abs() <= 9_007_199_254_740_991.0)
}

fn request_id(v: &Value) -> bool {
    v.is_string() || safe_int(v)
}

/// Request and notification params, and results: an object with a valid `_meta`.
fn params(v: &Value) -> bool {
    fields(v, &[("_meta", meta)])
}

fn meta(v: &Value) -> bool {
    fields(
        v,
        &[
            ("progressToken", request_id),
            ("io.modelcontextprotocol/related-task", |t| {
                t.get("taskId").is_some_and(Value::is_string) && t.is_object()
            }),
        ],
    )
}

/// A key and the check its value must pass.
type Check = (&'static str, fn(&Value) -> bool);

/// A zod object (not an array) whose listed keys, where present, pass their check.
fn fields(v: &Value, checks: &[Check]) -> bool {
    v.as_object()
        .is_some_and(|o| checks.iter().all(|(k, f)| o.get(*k).is_none_or(f)))
}

fn has(v: &Value, keys: &[&str], f: fn(&Value) -> bool) -> bool {
    keys.iter().all(|k| v.get(*k).is_some_and(f))
}

/// The SDK's `AssertObjectSchema`: anything `typeof` calls an object but null.
fn assert_object(v: &Value) -> bool {
    v.is_object() || v.is_array()
}

fn record_of_objects(v: &Value) -> bool {
    v.as_object().is_some_and(|o| o.values().all(assert_object))
}

fn string_array(v: &Value) -> bool {
    v.as_array().is_some_and(|a| a.iter().all(Value::is_string))
}

/// `isInitializeRequest`: `InitializeRequestSchema`, which is not strict and needs no id.
fn is_initialize(m: &Value) -> bool {
    let Some(p) = m.get("params") else {
        return false;
    };
    m.is_object()
        && m.get("method") == Some(&json!("initialize"))
        && fields(p, &[("_meta", meta)])
        && has(p, &["protocolVersion"], Value::is_string)
        && has(p, &["capabilities"], client_capabilities)
        && has(p, &["clientInfo"], implementation)
}

fn implementation(v: &Value) -> bool {
    has(v, &["name", "version"], Value::is_string)
        && fields(
            v,
            &[
                ("title", Value::is_string),
                ("websiteUrl", Value::is_string),
                ("description", Value::is_string),
                ("icons", |icons| {
                    icons.as_array().is_some_and(|a| {
                        a.iter().all(|icon| {
                            has(icon, &["src"], Value::is_string)
                                && fields(
                                    icon,
                                    &[
                                        ("mimeType", Value::is_string),
                                        ("sizes", string_array),
                                        ("theme", |t| *t == "light" || *t == "dark"),
                                    ],
                                )
                        })
                    })
                }),
            ],
        )
}

fn client_capabilities(v: &Value) -> bool {
    fields(
        v,
        &[
            ("experimental", record_of_objects),
            ("extensions", record_of_objects),
            ("sampling", |s| {
                fields(s, &[("context", assert_object), ("tools", assert_object)])
            }),
            ("elicitation", |e| {
                fields(
                    e,
                    &[
                        ("form", |f| {
                            fields(f, &[("applyDefaults", Value::is_boolean)])
                        }),
                        ("url", assert_object),
                    ],
                )
            }),
            ("roots", |r| {
                fields(r, &[("listChanged", Value::is_boolean)])
            }),
            ("tasks", |t| {
                fields(
                    t,
                    &[
                        ("list", assert_object),
                        ("cancel", assert_object),
                        ("requests", |r| {
                            fields(
                                r,
                                &[
                                    ("sampling", |s| {
                                        fields(s, &[("createMessage", assert_object)])
                                    }),
                                    ("elicitation", |e| fields(e, &[("create", assert_object)])),
                                ],
                            )
                        }),
                    ],
                )
            }),
        ],
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(*k, v.parse().unwrap());
        }
        h
    }

    fn server() -> Server {
        let (inbox, _) = mpsc::unbounded_channel();
        Server {
            expected: digest(b"Bearer secret"),
            allowed_hosts: ["127.0.0.1:9".into(), "localhost:9".into()],
            session: Arc::default(),
            inbox,
        }
    }

    #[test]
    fn bearer_must_match_exactly() {
        let s = server();
        assert!(s.authorized(&headers(&[("authorization", "Bearer secret")])));
        for wrong in [
            "bearer secret",
            "Bearer secret ",
            "secret",
            "Bearer secre",
            "",
        ] {
            assert!(
                !s.authorized(&headers(&[("authorization", wrong)])),
                "{wrong:?}"
            );
        }
        assert!(!s.authorized(&HeaderMap::new()));
    }

    #[tokio::test]
    async fn only_loopback_hosts_with_the_port_pass() {
        let s = server();
        let status = |host: &'static str| {
            let h = headers(&[("host", host)]);
            let mut session = s.session.lock().unwrap();
            session.request(&s, &Method::PUT, &h, None).status()
        };
        assert_eq!(status("127.0.0.1:9"), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(status("localhost:9"), StatusCode::METHOD_NOT_ALLOWED);
        for foreign in [
            "evil.example",
            "127.0.0.1",
            "127.0.0.1:10",
            "LOCALHOST:9",
            "[::1]:9",
        ] {
            assert_eq!(status(foreign), StatusCode::FORBIDDEN, "{foreign}");
        }
        let mut session = s.session.lock().unwrap();
        let none = session.request(&s, &Method::PUT, &HeaderMap::new(), None);
        assert_eq!(none.status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn content_type_essence() {
        assert!(is_json_content_type(Some("application/json")));
        assert!(is_json_content_type(Some(
            " Application/JSON ; charset=utf-8"
        )));
        assert!(is_json_content_type(Some(r#"application/json; a="x,y""#)));
        assert!(!is_json_content_type(Some("application/json, text/plain")));
        assert!(!is_json_content_type(Some("application/json;a=1,b")));
        assert!(!is_json_content_type(Some("text/plain")));
        assert!(!is_json_content_type(None));
    }

    #[test]
    fn message_shapes() {
        let k = |s: &str| kind(&js::parse(s).unwrap());
        assert_eq!(
            k(r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#),
            Some(Kind::Request)
        );
        assert_eq!(k(r#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#), None);
        assert_eq!(
            k(r#"{"jsonrpc":"2.0","id":9007199254740992,"method":"ping"}"#),
            None
        );
        assert_eq!(k(r#"{"jsonrpc":"2.0","method":"x","params":[]}"#), None);
        assert_eq!(k(r#"{"jsonrpc":"2.0","method":"x","extra":1}"#), None);
        assert_eq!(
            k(r#"{"jsonrpc":"2.0","method":"x"}"#),
            Some(Kind::Notification)
        );
        assert_eq!(
            k(r#"{"jsonrpc":"2.0","id":"a","result":{}}"#),
            Some(Kind::Response)
        );
        assert_eq!(
            k(r#"{"jsonrpc":"2.0","error":{"code":1,"message":"m"}}"#),
            Some(Kind::Response)
        );
        assert_eq!(
            k(r#"{"jsonrpc":"2.0","id":1,"method":"x","params":{"_meta":{"progressToken":null}}}"#),
            None
        );
        let init = |p: &str| {
            is_initialize(
                &js::parse(&format!(r#"{{"method":"initialize","params":{p}}}"#)).unwrap(),
            )
        };
        assert!(init(
            r#"{"protocolVersion":"1","capabilities":{},"clientInfo":{"name":"a","version":"1"}}"#
        ));
        assert!(!init(
            r#"{"protocolVersion":"1","capabilities":{"roots":5},"clientInfo":{"name":"a","version":"1"}}"#
        ));
        assert!(!init(
            r#"{"protocolVersion":"1","capabilities":{},"clientInfo":{"name":"a"}}"#
        ));
    }

    #[test]
    fn a_stream_closes_once_all_its_requests_are_answered() {
        let mut session = Session::default();
        let (tx, mut rx) = mpsc::unbounded_channel();
        session.streams.insert(1, tx);
        session.requests.insert("1".into(), 1);
        session.requests.insert("\"b\"".into(), 1);
        session.deliver(r#"{"result":{},"jsonrpc":"2.0","id":1}"#);
        assert!(session.streams.contains_key(&1));
        session.deliver(r#"{"result":{},"jsonrpc":"2.0","id":"b"}"#);
        assert!(session.streams.is_empty() && session.requests.is_empty());
        assert_eq!(
            rx.try_recv().unwrap(),
            "event: message\ndata: {\"result\":{},\"jsonrpc\":\"2.0\",\"id\":1}\n\n"
        );
    }
}

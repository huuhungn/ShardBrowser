//! `shardx-mcp`: the MCP server for the ShardX Launcher, on stdio or, with `MCP_HTTP_PORT`,
//! Streamable HTTP.
//!
//! The tools that need no browser connection (`tools::RUST_TOOLS`) run here, and unless
//! `SHARDX_MCP_BROWSER=node` the browser tools too (those not ported yet are refused); every
//! other message goes to `node mcp/index.js` running underneath on stdio, whose replies pass
//! through unchanged. Without Node the Rust tools still work.

mod browser_tools;
mod cdp;
mod checkpoint;
mod http;
mod js;
mod lifecycle;
mod procs;
mod tools;

use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::{mpsc, watch};
use tokio::task::{AbortHandle, JoinHandle, JoinSet};

/// Node's whole tools/list, each tool with its index there (regenerate with
/// `node rust/app/freeze-tools.mjs`).
static FROZEN_TOOLS: LazyLock<Vec<(usize, Value)>> = LazyLock::new(|| {
    let list: Vec<Value> =
        serde_json::from_str(include_str!("../tools.json")).expect("tools.json is valid JSON");
    list.into_iter()
        .map(|t| {
            (
                t["index"].as_u64().unwrap_or(0) as usize,
                js::js_order(t["tool"].clone()),
            )
        })
        .collect()
});

static VERSION: LazyLock<String> = LazyLock::new(|| {
    let package: Value = serde_json::from_str(include_str!("../../../mcp/package.json"))
        .expect("package.json is valid JSON");
    package["version"].as_str().unwrap_or_default().to_owned()
});

fn node_entry() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("SHARDX_MCP_NODE_ENTRY") {
        return Some(PathBuf::from(path)).filter(|p| p.is_file());
    }
    // Next to the binary in a package; `<repo>/mcp/index.js` above `rust/app/target/[<triple>/]<profile>`.
    // Six levels reach the repository and never a drive root, where any local user may plant `mcp/`.
    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    std::iter::once(exe_dir.join("index.js"))
        .chain(
            exe_dir
                .ancestors()
                .take_while(|dir| dir.parent().is_some())
                .take(6)
                .map(|dir| dir.join("mcp").join("index.js")),
        )
        .find(|p| p.is_file())
}

/// The Node server underneath and the requests forwarded to it that it has not answered.
#[derive(Default)]
struct Node {
    alive: bool,
    /// The client is gone and Node was told to stop.
    closing: bool,
    /// id key → (method, id, params)
    pending: HashMap<String, (String, Value, Option<Value>)>,
}

/// `MCP_HTTP_PORT` as index.js reads it: `Number(...)`, serving HTTP when that is truthy.
fn http_port() -> Option<f64> {
    let port = js_number(&std::env::var("MCP_HTTP_PORT").ok()?)?;
    (port.is_finite() && port != 0.0).then_some(port)
}

/// `Number(text)` for the forms a port takes: decimal, or `0x`/`0o`/`0b` integers.
fn js_number(text: &str) -> Option<f64> {
    let text = js::trim(text);
    let radix = |prefix: &[&str], radix| {
        prefix
            .iter()
            .find_map(|p| text.strip_prefix(p))
            .and_then(|digits| u64::from_str_radix(digits, radix).ok())
            .map(|n| n as f64)
    };
    radix(&["0x", "0X"], 16)
        .or_else(|| radix(&["0o", "0O"], 8))
        .or_else(|| radix(&["0b", "0B"], 2))
        .or_else(|| text.parse().ok())
}

#[tokio::main]
async fn main() {
    let entry = node_entry();
    let api = Arc::new(tools::Api::from_env());
    let (out, mut lines_out) = mpsc::unbounded_channel::<String>();
    if let Some(port) = http_port() {
        if api.token.is_empty() {
            eprintln!(
                "[shardx-mcp] HTTP mode needs SHARDX_TOKEN: clients send it as their Bearer token"
            );
            std::process::exit(1);
        }
        let Some(port) =
            (port.fract() == 0.0 && (1.0..=65535.0).contains(&port)).then_some(port as u16)
        else {
            eprintln!("[shardx-mcp] MCP_HTTP_PORT must be a port number, got {port}");
            std::process::exit(1);
        };
        let listener = match tokio::net::TcpListener::bind(("127.0.0.1", port)).await {
            Ok(listener) => listener,
            Err(e) => {
                eprintln!("[shardx-mcp] cannot listen on 127.0.0.1:{port}: {e}");
                std::process::exit(1);
            }
        };
        let (inbox, mut messages) = mpsc::unbounded_channel::<Vec<u8>>();
        let mut router = Router::start(entry, api.clone(), out);
        tokio::spawn(async move {
            while let Some(raw) = messages.recv().await {
                router.handle(&raw).await;
            }
        });
        http::serve(listener, port, &api.token, inbox, lines_out).await;
        return;
    }

    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(line) = lines_out.recv().await {
            let written = stdout.write_all(format!("{line}\n").as_bytes()).await;
            if written.is_err() || stdout.flush().await.is_err() {
                break;
            }
        }
    });
    let mut router = Router::start(entry, api, out);
    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut raw = Vec::new();
    loop {
        raw.clear();
        match stdin.read_until(b'\n', &mut raw).await {
            Ok(0) | Err(_) => break,
            Ok(_) => router.handle(&raw).await,
        }
    }
    router.finish().await;
    let _ = writer.await;
}

/// Routes client messages: the Rust tools run here, everything else goes to Node.
struct Router {
    out: mpsc::UnboundedSender<String>,
    /// Closed while Node has not answered `initialize`: Rust replies wait, as clients do.
    initialized: Arc<watch::Sender<bool>>,
    node: Arc<Mutex<Node>>,
    /// Rust tool calls in flight, by id key, so `notifications/cancelled` can stop them.
    rust_calls: Arc<Mutex<HashMap<String, AbortHandle>>>,
    api: Arc<tools::Api>,
    child: Option<Child>,
    child_stdin: Option<ChildStdin>,
    child_reader: Option<JoinHandle<()>>,
    tasks: JoinSet<()>,
}

impl Router {
    /// Starts Node underneath, always on stdio, when its entry point is there.
    fn start(
        entry: Option<PathBuf>,
        api: Arc<tools::Api>,
        out: mpsc::UnboundedSender<String>,
    ) -> Self {
        let initialized = Arc::new(watch::channel(true).0);
        let node: Arc<Mutex<Node>> = Arc::default();
        let mut child = entry.and_then(|entry| {
            let mut command = Command::new("node");
            command
                .arg(entry)
                .env_remove("MCP_HTTP_PORT")
                // index.js warns when it runs without this: its API tools live here.
                .env("SHARDX_MCP_FRONT_DOOR", "1")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                // Copied below: a child without a console cannot write to ours.
                .stderr(std::process::Stdio::piped());
            #[cfg(windows)]
            command.creation_flags(CREATE_NO_WINDOW);
            command.spawn().ok()
        });
        if let Some(child) = &child {
            bind_lifetime(child);
        }
        if let Some(mut stderr) = child.as_mut().and_then(|c| c.stderr.take()) {
            tokio::spawn(async move {
                let _ = tokio::io::copy(&mut stderr, &mut tokio::io::stderr()).await;
            });
        }
        let child_stdin = child.as_mut().and_then(|c| c.stdin.take());
        let child_reader = child.as_mut().and_then(|c| c.stdout.take()).map(|stdout| {
            node.lock().unwrap().alive = true;
            let (out, initialized, node) = (out.clone(), initialized.clone(), node.clone());
            tokio::spawn(async move {
                let mut lines = BufReader::new(stdout).lines();
                while let Ok(Some(line)) = lines.next_line().await {
                    let answered = js::parse(&line)
                        .filter(|m| m.get("method").is_none())
                        .and_then(|m| m.get("id").map(id_key))
                        .and_then(|key| node.lock().unwrap().pending.remove(&key))
                        .map(|(method, ..)| method);
                    let _ = out.send(line);
                    if answered.as_deref() == Some("initialize") {
                        initialized.send_replace(true);
                    }
                }
                // Node is gone: answer what it left open, and serve alone from here on.
                let left = {
                    let mut node = node.lock().unwrap();
                    node.alive = false;
                    if !node.closing {
                        eprintln!("[shardx-mcp] mcp/index.js exited: serving the Rust tools only");
                    }
                    std::mem::take(&mut node.pending)
                };
                for (method, id, params) in left.into_values() {
                    let _ = out.send(match method.as_str() {
                        "initialize" | "ping" | "tools/list" => {
                            fallback(&method, &id, params.as_ref())
                        }
                        _ => error_response(
                            &id,
                            json!({ "code": -32000, "message": "Connection closed" }),
                        ),
                    });
                }
                initialized.send_replace(true);
            })
        });
        Router {
            out,
            initialized,
            node,
            rust_calls: Arc::default(),
            api,
            child,
            child_stdin,
            child_reader,
            tasks: JoinSet::new(),
        }
    }

    /// One client message, as a line with its `\n`.
    async fn handle(&mut self, raw: &[u8]) {
        while self.tasks.try_join_next().is_some() {}
        let complete = raw.ends_with(b"\n");
        let msg = complete
            .then(|| std::str::from_utf8(raw).ok())
            .flatten()
            .and_then(|text| js::parse(text.trim_end_matches('\n').trim_end_matches('\r')))
            // The SDK drops what `JSONRPCMessageSchema` rejects: Node gets it as it came.
            .filter(|m| http::kind(m).is_some());
        let method = msg
            .as_ref()
            .and_then(|m| m.get("method"))
            .and_then(Value::as_str);
        let id = msg
            .as_ref()
            .and_then(|m| m.get("id"))
            .filter(|id| id.is_string() || id.is_number());
        let params = msg.as_ref().and_then(|m| m.get("params"));
        let name = params
            .and_then(|p| p.get("name"))
            .and_then(Value::as_str)
            .unwrap_or_default();
        let args = match params.and_then(|p| p.get("arguments")) {
            None => Some(Map::new()),
            Some(Value::Object(args)) => Some(args.clone()),
            Some(_) => None,
        };
        let has_task = params
            .and_then(Value::as_object)
            .is_some_and(|p| p.contains_key("task"));
        let route = call_route(name, has_task, *RUST_BROWSER);
        match (method, id) {
            (Some("tools/call"), Some(id)) if route == Route::TaskRefused => {
                // What the SDK answers: this server declares no task support.
                let (out, mut ready, id) =
                    (self.out.clone(), self.initialized.subscribe(), id.clone());
                self.tasks.spawn(async move {
                    let _ = ready.wait_for(|done| *done).await;
                    let error = json!({ "code": -32603, "message": "Server does not support task creation (required for tools/call)" });
                    let _ = out.send(error_response(&id, error));
                });
            }
            (Some("tools/call"), Some(id)) if route == Route::Rust && args.is_none() => {
                let _ = self.out.send(fallback("tools/call", id, params));
            }
            (Some("tools/call"), Some(id)) if route == Route::Rust => {
                let (api, out, mut ready, calls) = (
                    self.api.clone(),
                    self.out.clone(),
                    self.initialized.subscribe(),
                    self.rust_calls.clone(),
                );
                let (key, id, name, args) = (
                    id_key(id),
                    id.clone(),
                    name.to_owned(),
                    args.unwrap_or_default(),
                );
                let mut in_flight = self.rust_calls.lock().unwrap();
                let task = self.tasks.spawn({
                    let key = key.clone();
                    async move {
                        let result = if !tools::RUST_TOOLS.contains(&name.as_str())
                            && !browser_tools::PORTED.contains(&name)
                        {
                            Err(format!("browser tool {name} is not ported to Rust yet"))
                        } else {
                            match tools::validate(&name, &args) {
                                Ok(args) if tools::RUST_TOOLS.contains(&name.as_str()) => {
                                    api.run(&name, args).await
                                }
                                Ok(args) => browser_tools::run(&api, &name, args).await,
                                Err(e) => Err(e),
                            }
                        };
                        let _ = ready.wait_for(|done| *done).await;
                        calls.lock().unwrap().remove(&key);
                        let _ = out.send(response(
                            &id,
                            "result",
                            browser_tools::content(&name, result),
                        ));
                    }
                });
                in_flight.insert(key, task);
            }
            (Some("notifications/cancelled"), None) => {
                let request_id = params.and_then(|p| p.get("requestId"));
                if !rust_calls_cancel(&self.rust_calls, request_id) {
                    // Node sends nothing for a request it cancelled: stop waiting for it.
                    let cancelled = request_id
                        .and_then(|id| self.node.lock().unwrap().pending.remove(&id_key(id)));
                    if cancelled.is_some_and(|(method, ..)| method == "initialize") {
                        self.initialized.send_replace(true);
                    }
                    forward(&mut self.child_stdin, raw).await;
                }
            }
            (Some("tools/list"), Some(id)) if self.node.lock().unwrap().alive => {
                // Node's list as frozen: every tool, in its order, whoever serves it.
                let (out, mut ready, id) =
                    (self.out.clone(), self.initialized.subscribe(), id.clone());
                self.tasks.spawn(async move {
                    let _ = ready.wait_for(|done| *done).await;
                    let tools: Vec<_> = FROZEN_TOOLS.iter().map(|(_, t)| t.clone()).collect();
                    let _ = out.send(response(&id, "result", json!({ "tools": tools })));
                });
            }
            (Some(method), Some(id)) => {
                let forwarded = {
                    let mut node = self.node.lock().unwrap();
                    if node.alive {
                        node.pending
                            .insert(id_key(id), (method.to_owned(), id.clone(), params.cloned()));
                        if method == "initialize" {
                            self.initialized.send_replace(false);
                        }
                    }
                    node.alive
                };
                if forwarded {
                    forward(&mut self.child_stdin, raw).await;
                } else {
                    let _ = self.out.send(fallback(method, id, params));
                }
            }
            _ => forward(&mut self.child_stdin, raw).await,
        }
    }

    /// The client is gone: Node finishes what it has and exits, as the Rust tools do.
    async fn finish(mut self) {
        self.node.lock().unwrap().closing = true;
        drop(self.child_stdin.take());
        while self.tasks.join_next().await.is_some() {}
        self.api.lifecycles_done().await;
        if let Some(reader) = self.child_reader.take() {
            let _ = reader.await;
        }
        if let Some(mut child) = self.child.take() {
            let _ = child.wait().await;
        }
    }
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Node must not outlive this process, even when it is killed: a pending fetch or a CDP
/// connection keeps Node running after its stdin closes.
#[cfg(windows)]
fn bind_lifetime(child: &Child) {
    // A job whose last handle closes, at this process's exit however it ends, kills Node.
    let mut limits = win32job::ExtendedLimitInfo::new();
    limits.limit_kill_on_job_close();
    let assigned = win32job::Job::create_with_limit_info(&limits).and_then(|job| {
        job.assign_process(child.raw_handle().map_or(0, |h| h as isize))?;
        Ok(job.into_handle())
    });
    if let Err(e) = assigned {
        eprintln!("[shardx-mcp] cannot tie mcp/index.js to this process: {e}");
    }
}

/// Unix: SIGTERM, SIGINT and SIGHUP stop Node too. SIGKILL cannot be caught.
#[cfg(unix)]
fn bind_lifetime(child: &Child) {
    use tokio::signal::unix::{SignalKind, signal};
    let Some(pid) = child.id() else { return };
    tokio::spawn(async move {
        let (Ok(mut term), Ok(mut int), Ok(mut hup)) = (
            signal(SignalKind::terminate()),
            signal(SignalKind::interrupt()),
            signal(SignalKind::hangup()),
        ) else {
            return;
        };
        tokio::select! { _ = term.recv() => {}, _ = int.recv() => {}, _ = hup.recv() => {} }
        let _ = std::process::Command::new("kill")
            .arg(pid.to_string())
            .status();
        std::process::exit(143);
    });
}

/// Stops a Rust tool call the client cancelled: like the SDK, it then sends no response.
fn rust_calls_cancel(
    calls: &Mutex<HashMap<String, AbortHandle>>,
    request_id: Option<&Value>,
) -> bool {
    let task = request_id.and_then(|id| calls.lock().unwrap().remove(&id_key(id)));
    task.map(|task| task.abort()).is_some()
}

/// What the server answers without Node: enough for an MCP client to reach the Rust tools.
fn fallback(method: &str, id: &Value, params: Option<&Value>) -> String {
    let param = |key: &str| params.and_then(|p| p.get(key));
    match method {
        "initialize" => {
            // The SDK keeps a version it supports and offers its latest otherwise.
            let version = param("protocolVersion")
                .and_then(Value::as_str)
                .filter(|v| http::SUPPORTED_PROTOCOL_VERSIONS.contains(v))
                .unwrap_or(http::SUPPORTED_PROTOCOL_VERSIONS[0]);
            let result = json!({
                "protocolVersion": version,
                "capabilities": { "tools": { "listChanged": true } },
                "serverInfo": { "name": "shardx", "version": *VERSION },
            });
            response(id, "result", result)
        }
        "ping" => response(id, "result", json!({})),
        "tools/list" => {
            // Without Node: only the tools this process can serve.
            let tools: Vec<_> = FROZEN_TOOLS
                .iter()
                .map(|(_, t)| t)
                .filter(|t| {
                    let name = t["name"].as_str().unwrap_or_default();
                    tools::RUST_TOOLS.contains(&name)
                        || *RUST_BROWSER && browser_tools::PORTED.iter().any(|p| p == name)
                })
                .cloned()
                .collect();
            response(id, "result", json!({ "tools": tools }))
        }
        "tools/call" => match param("arguments") {
            Some(args) if !args.is_object() => {
                let issue = json!([{
                    "expected": "record", "code": "invalid_type", "path": ["params", "arguments"],
                    "message": format!("Invalid input: expected record, received {}", js::type_name(Some(args))),
                }]);
                error_response(
                    id,
                    json!({ "code": -32603, "message": js::stringify(&issue, true) }),
                )
            }
            _ => {
                let name = js::string(param("name"));
                response(
                    id,
                    "result",
                    tool_result(Err(format!("MCP error -32602: Tool {name} not found"))),
                )
            }
        },
        _ => error_response(id, json!({ "code": -32601, "message": "Method not found" })),
    }
}

async fn forward(child_stdin: &mut Option<ChildStdin>, raw: &[u8]) {
    if let Some(stdin) = child_stdin
        && stdin.write_all(raw).await.is_err()
    {
        *child_stdin = None;
    }
}

fn id_key(id: &Value) -> String {
    js::stringify(id, false)
}

fn response(id: &Value, key: &str, value: Value) -> String {
    let mut m = Map::new();
    m.insert(key.to_owned(), value);
    m.insert("jsonrpc".to_owned(), json!("2.0"));
    m.insert("id".to_owned(), id.clone());
    js::stringify(&Value::Object(m), false)
}

fn error_response(id: &Value, error: Value) -> String {
    js::stringify(
        &json!({ "jsonrpc": "2.0", "id": id, "error": error }),
        false,
    )
}

/// The tool's `text()` result, or the SDK's `createToolError`.
fn tool_result(result: Result<Value, String>) -> Value {
    match result {
        Ok(Value::String(text)) => json!({ "content": [{ "type": "text", "text": text }] }),
        Ok(v) => json!({ "content": [{ "type": "text", "text": js::stringify(&v, true) }] }),
        Err(text) => json!({ "content": [{ "type": "text", "text": text }], "isError": true }),
    }
}

/// Browser tools in Rust (`SHARDX_MCP_BROWSER` is not `node`), read once.
static RUST_BROWSER: LazyLock<bool> = LazyLock::new(browser_tools::rust_mode);

#[derive(Debug, PartialEq)]
enum Route {
    Rust,
    TaskRefused,
    Node,
}

/// Where a `tools/call` goes. `task` carries SDK semantics: Node keeps it for the API tools,
/// while in `rust` mode a browser tool never reaches Node, so it is refused as the SDK would.
fn call_route(name: &str, has_task: bool, rust_browser: bool) -> Route {
    let api_tool = tools::RUST_TOOLS.contains(&name);
    let browser_tool = !api_tool && FROZEN_TOOLS.iter().any(|(_, t)| t["name"] == name);
    match (api_tool, browser_tool && rust_browser, has_task) {
        (_, true, true) => Route::TaskRefused,
        (true, _, false) | (_, true, false) => Route::Rust,
        _ => Route::Node,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_tools_are_nodes_118_in_order_and_cover_the_rust_tools() {
        let names: Vec<_> = FROZEN_TOOLS
            .iter()
            .map(|(_, t)| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.len(), 118);
        let unique: std::collections::HashSet<_> = names.iter().collect();
        assert_eq!(unique.len(), 118);
        assert!(
            FROZEN_TOOLS
                .iter()
                .enumerate()
                .all(|(i, (index, _))| i == *index)
        );
        for tool in tools::RUST_TOOLS.iter().chain(
            browser_tools::PORTED
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>()
                .iter(),
        ) {
            assert!(names.contains(tool), "{tool}");
        }
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn calls_route_by_mode_and_task() {
        assert_eq!(call_route("get_profile", false, false), Route::Rust);
        assert_eq!(call_route("get_profile", true, true), Route::Node);
        assert_eq!(call_route("browser_current_url", false, false), Route::Node);
        assert_eq!(call_route("browser_current_url", true, false), Route::Node);
        assert_eq!(call_route("browser_current_url", false, true), Route::Rust);
        // A browser tool with `task` never reaches Node in rust mode, ported or not.
        assert_eq!(
            call_route("browser_current_url", true, true),
            Route::TaskRefused
        );
        assert_eq!(call_route("browser_wait", true, true), Route::TaskRefused);
        assert_eq!(call_route("browser_click", false, true), Route::Rust);
        assert_eq!(call_route("no_such_tool", false, true), Route::Node);
    }

    #[test]
    fn responses_keep_the_sdk_key_order() {
        let r = response(&json!(7.0), "result", tool_result(Err("boom".into())));
        assert_eq!(
            r,
            r#"{"result":{"content":[{"type":"text","text":"boom"}],"isError":true},"jsonrpc":"2.0","id":7}"#
        );
        let e = error_response(
            &json!("a"),
            json!({"code": -32601, "message": "Method not found"}),
        );
        assert_eq!(
            e,
            r#"{"jsonrpc":"2.0","id":"a","error":{"code":-32601,"message":"Method not found"}}"#
        );
    }

    #[test]
    fn fallback_answers_without_node() {
        let id = json!(1);
        let call = |params: Value| fallback("tools/call", &id, Some(&params));
        assert!(call(json!({"name": "browser_click"})).contains("Tool browser_click not found"));
        let list = fallback("tools/list", &id, None);
        assert!(list.contains("\"get_profile\""));
        // The browser tools are listed when this process serves them (the default).
        assert_eq!(list.contains("\"browser_click\""), *RUST_BROWSER);
        let bad = call(json!({"name": "get_profile", "arguments": [1]}));
        assert!(bad.contains("-32603") && bad.contains("expected record, received array"));
        let init = fallback(
            "initialize",
            &id,
            Some(&json!({"protocolVersion": "2025-03-26"})),
        );
        assert!(init.contains(r#""protocolVersion":"2025-03-26""#));
        assert!(fallback("resources/list", &id, None).contains("-32601"));
    }

    #[test]
    fn cancelling_a_rust_call_forgets_it() {
        let calls = Mutex::new(HashMap::new());
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let task = rt.spawn(std::future::pending::<()>()).abort_handle();
        calls.lock().unwrap().insert(id_key(&json!(5)), task);
        assert!(!rust_calls_cancel(&calls, Some(&json!(6))));
        assert!(rust_calls_cancel(&calls, Some(&json!(5.0))));
        assert!(calls.lock().unwrap().is_empty());
    }
}

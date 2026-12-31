//! `shardx-mcp`: the MCP server for the ShardX Launcher, on stdio or, with `MCP_HTTP_PORT`,
//! Streamable HTTP. Every tool runs here: the API tools (`tools::RUST_TOOLS`) and the browser
//! tools over CDP (`browser_tools`).

mod browser_tools;
mod cdp;
mod checkpoint;
mod http;
mod js;
mod launcher_cli;
mod lifecycle;
mod limit;
mod procs;
mod redact;
mod snapshot;
mod tool_cli;
mod tools;
mod toolsets;

use serde_json::{Map, Value, json};
use std::collections::HashMap;
use std::io::IsTerminal;
use std::sync::{Arc, LazyLock, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, JoinSet};
use toolsets::Selection;

/// The whole tools/list as the Node server answered it, each tool with its index there
/// (edited by hand since the Node server went: annotations, new arguments).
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

/// What the client shows the model once, at initialize: what the per-tool texts leave out.
const INSTRUCTIONS: &str = include_str!("../instructions.txt");

/// `MCP_HTTP_PORT` as index.js read it: `Number(...)`, serving HTTP when that is truthy.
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
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    if let Some((command, rest)) = args.split_first() {
        let code = match command.as_str() {
            "launcher" => Some(launcher_cli::run(rest).await),
            "tools" => Some(tool_cli::tools(rest)),
            "call" => Some(tool_cli::call(rest).await),
            "help" | "--help" | "-h" => {
                println!("{}", tool_cli::HELP);
                Some(0)
            }
            "--version" => {
                println!("shardx-mcp {}", *VERSION);
                Some(0)
            }
            // An MCP client may start the server with a flag of its own, such as --stdio.
            other if !other.starts_with('-') || std::io::stdin().is_terminal() => {
                eprintln!(
                    "unknown command: {}\n\n{}",
                    launcher_cli::clean(other),
                    tool_cli::HELP
                );
                Some(2)
            }
            _ => None,
        };
        if let Some(code) = code {
            std::process::exit(code);
        }
    }
    let known: Vec<&str> = FROZEN_TOOLS
        .iter()
        .filter_map(|(_, t)| t["name"].as_str())
        .collect();
    let selection = match Selection::from_env(&known) {
        Ok(selection) => Arc::new(selection),
        Err(e) => {
            eprintln!("[shardx-mcp] {e}");
            std::process::exit(1);
        }
    };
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
        let mut router = Router::new(api.clone(), selection, out);
        tokio::spawn(async move {
            while let Some(raw) = messages.recv().await {
                router.handle(&raw);
            }
        });
        http::serve(listener, port, &api.token.bearer(), inbox, lines_out).await;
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
    let mut router = Router::new(api, selection, out);
    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut raw = Vec::new();
    loop {
        raw.clear();
        match stdin.read_until(b'\n', &mut raw).await {
            Ok(0) | Err(_) => break,
            Ok(_) => router.handle(&raw),
        }
    }
    router.finish().await;
    let _ = writer.await;
}

/// Answers client messages: tool calls run as tasks, everything else is answered at once.
struct Router {
    out: mpsc::UnboundedSender<String>,
    /// Tool calls in flight, by id key, so `notifications/cancelled` can stop them.
    calls: Arc<Mutex<HashMap<String, AbortHandle>>>,
    api: Arc<tools::Api>,
    selection: Arc<Selection>,
    tasks: JoinSet<()>,
}

impl Router {
    fn new(
        api: Arc<tools::Api>,
        selection: Arc<Selection>,
        out: mpsc::UnboundedSender<String>,
    ) -> Self {
        Router {
            out,
            calls: Arc::default(),
            api,
            selection,
            tasks: JoinSet::new(),
        }
    }

    /// One client message, as a line with its `\n`.
    fn handle(&mut self, raw: &[u8]) {
        while self.tasks.try_join_next().is_some() {}
        // The SDK drops a line without its `\n` and what `JSONRPCMessageSchema` rejects.
        let Some(msg) = raw
            .ends_with(b"\n")
            .then(|| std::str::from_utf8(raw).ok())
            .flatten()
            .and_then(|text| js::parse(text.trim_end_matches('\n').trim_end_matches('\r')))
            .filter(|m| http::kind(m).is_some())
        else {
            return;
        };
        let method = msg.get("method").and_then(Value::as_str);
        let id = msg.get("id").filter(|id| id.is_string() || id.is_number());
        let params = msg.get("params");
        match (method, id) {
            (Some("tools/call"), Some(id)) => match refusal(&self.selection, id, params) {
                Some(answer) => {
                    let _ = self.out.send(answer);
                }
                None => self.call(id, params),
            },
            (Some("notifications/cancelled"), None) => {
                calls_cancel(&self.calls, params.and_then(|p| p.get("requestId")));
            }
            (Some(method), Some(id)) => {
                let _ = self.out.send(reply(&self.selection, method, id, params));
            }
            _ => {}
        }
    }

    /// Runs a `tools/call` that `refusal` let through: its tool exists and its params are valid.
    fn call(&mut self, id: &Value, params: Option<&Value>) {
        let name = js::string(params.and_then(|p| p.get("name")));
        let args = match params.and_then(|p| p.get("arguments")) {
            Some(Value::Object(args)) => args.clone(),
            _ => Map::new(),
        };
        let (api, out, calls) = (self.api.clone(), self.out.clone(), self.calls.clone());
        let selection = self.selection.clone();
        let (key, id) = (id_key(id), id.clone());
        let mut in_flight = self.calls.lock().unwrap();
        let task = self.tasks.spawn({
            let key = key.clone();
            async move {
                let result = run_tool(&api, &selection, &name, &args).await;
                calls.lock().unwrap().remove(&key);
                let _ = out.send(response(&id, "result", result));
            }
        });
        in_flight.insert(key, task);
    }

    /// The client is gone: the calls in flight finish, then any lifecycle cleanup.
    async fn finish(mut self) {
        while self.tasks.join_next().await.is_some() {}
        self.api.lifecycles_done().await;
    }
}

/// Checks the arguments of one tool, runs it and returns its MCP result.
async fn run_tool(
    api: &Arc<tools::Api>,
    selection: &Selection,
    name: &str,
    args: &Map<String, Value>,
) -> Value {
    let validated =
        tools::validate(name, args).and_then(|args| match nested_refusal(selection, name, &args) {
            Some(text) => Err(text),
            None => Ok(args),
        });
    let result = match validated {
        Ok(args) => {
            let limit = limit::Limit::of(name, &args);
            let result = if tools::RUST_TOOLS.contains(&name) {
                api.run(name, args).await
            } else {
                browser_tools::run(api, name, args).await
            };
            let result = redact::result(name, result);
            match limit {
                Some(limit) => limit.apply(result),
                None => result,
            }
        }
        Err(e) => Err(e),
    };
    browser_tools::content(name, result)
}

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Stops a tool call the client cancelled: like the SDK, it then sends no response.
fn calls_cancel(calls: &Mutex<HashMap<String, AbortHandle>>, request_id: Option<&Value>) -> bool {
    let task = request_id.and_then(|id| calls.lock().unwrap().remove(&id_key(id)));
    task.map(|task| task.abort()).is_some()
}

/// What the SDK answers a `tools/call` before any tool runs: params its schema rejects
/// (`arguments` a record, `task` an object), a task (this server declares no task support),
/// or a tool it does not know.
fn refusal(selection: &Selection, id: &Value, params: Option<&Value>) -> Option<String> {
    let param = |key: &str| params.and_then(|p| p.get(key));
    let issue = |key: &str, expected: &str, got: &Value| {
        json!({
            "expected": expected, "code": "invalid_type", "path": ["params", key],
            "message": format!("Invalid input: expected {expected}, received {}", js::type_name(Some(got))),
        })
    };
    // In the SDK schema's key order: `name` is required, the other two optional.
    let name_issue = Some(param("name"))
        .filter(|v| !v.is_some_and(Value::is_string))
        .map(|v| {
            json!({
                "expected": "string", "code": "invalid_type", "path": ["params", "name"],
                "message": format!("Invalid input: expected string, received {}", js::type_name(v)),
            })
        });
    let issues: Vec<Value> = name_issue
        .into_iter()
        .chain(
            [("arguments", "record"), ("task", "object")]
                .into_iter()
                .filter_map(|(key, expected)| {
                    param(key)
                        .filter(|v| !v.is_object())
                        .map(|v| issue(key, expected, v))
                }),
        )
        .collect();
    if !issues.is_empty() {
        let message = js::stringify(&Value::Array(issues), true);
        return Some(error_response(
            id,
            json!({ "code": -32603, "message": message }),
        ));
    }
    if param("task").is_some() {
        let message = "Server does not support task creation (required for tools/call)";
        return Some(error_response(
            id,
            json!({ "code": -32603, "message": message }),
        ));
    }
    let name = param("name");
    if FROZEN_TOOLS.iter().any(|(_, t)| Some(&t["name"]) == name) {
        let tool = js::string(name);
        if selection.allows(&tool) {
            return None;
        }
        let toolset = toolsets::toolset_of(&tool).unwrap_or("none");
        let text = format!(
            "MCP error -32602: Tool {tool} is disabled by SHARDX_MCP_TOOLSETS or SHARDX_MCP_TOOLS \
             (it is in toolset {toolset}); change them on the server to enable it"
        );
        return Some(response(id, "result", tool_result(Err(text))));
    }
    let text = format!("MCP error -32602: Tool {} not found", js::string(name));
    Some(response(id, "result", tool_result(Err(text))))
}

/// `browser_fill_form` calls other tools: one of them being disabled refuses the call, naming it.
fn nested_refusal(selection: &Selection, tool: &str, args: &Map<String, Value>) -> Option<String> {
    if tool != "browser_fill_form" {
        return None;
    }
    let nested = browser_tools::fill_form_tools(args)
        .into_iter()
        .find(|t| !selection.allows(t))?;
    let toolset = toolsets::toolset_of(nested).unwrap_or("none");
    Some(format!(
        "MCP error -32602: browser_fill_form needs {nested} for one of its fields, and {nested} is disabled by \
         SHARDX_MCP_TOOLSETS or SHARDX_MCP_TOOLS (it is in toolset {toolset}); change them on the server to enable it"
    ))
}

fn offers_browser_tools(selection: &Selection) -> bool {
    FROZEN_TOOLS
        .iter()
        .filter_map(|(_, t)| t["name"].as_str())
        .any(|name| name.starts_with("browser_") && selection.allows(name))
}

/// The answer to any request but `tools/call`.
fn reply(selection: &Selection, method: &str, id: &Value, params: Option<&Value>) -> String {
    match method {
        "initialize" => {
            // The SDK keeps a version it supports and offers its latest otherwise.
            let version = params
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .filter(|v| http::SUPPORTED_PROTOCOL_VERSIONS.contains(v))
                .unwrap_or(http::SUPPORTED_PROTOCOL_VERSIONS[0]);
            let mut result = json!({
                "protocolVersion": version,
                "capabilities": { "tools": { "listChanged": true } },
                "serverInfo": { "name": "shardx", "version": *VERSION },
            });
            // The instructions are about browser_* tools: not worth the context without one.
            if offers_browser_tools(selection) {
                result["instructions"] = json!(INSTRUCTIONS);
            }
            response(id, "result", result)
        }
        "ping" => response(id, "result", json!({})),
        "tools/list" => {
            let tools: Vec<_> = FROZEN_TOOLS
                .iter()
                .filter(|(_, t)| selection.allows(t["name"].as_str().unwrap_or_default()))
                .map(|(_, t)| t.clone())
                .collect();
            response(id, "result", json!({ "tools": tools }))
        }
        _ => error_response(id, json!({ "code": -32601, "message": "Method not found" })),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_tools_are_the_124_in_order_and_cover_the_api_tools() {
        let names: Vec<_> = FROZEN_TOOLS
            .iter()
            .map(|(_, t)| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(names.len(), 124);
        let unique: std::collections::HashSet<_> = names.iter().collect();
        assert_eq!(unique.len(), 124);
        assert!(
            FROZEN_TOOLS
                .iter()
                .enumerate()
                .all(|(i, (index, _))| i == *index)
        );
        for tool in tools::RUST_TOOLS {
            assert!(names.contains(&tool), "{tool}");
        }
        // The other 78 are the browser tools.
        assert_eq!(names.len() - tools::RUST_TOOLS.len(), 78);
        assert!(!VERSION.is_empty());
    }

    fn annotations(name: &str) -> Value {
        let (_, tool) = FROZEN_TOOLS
            .iter()
            .find(|(_, t)| t["name"] == name)
            .unwrap_or_else(|| panic!("no tool {name}"));
        tool["annotations"].clone()
    }

    #[test]
    fn every_tool_is_annotated_honestly() {
        for (_, tool) in FROZEN_TOOLS.iter() {
            let name = tool["name"].as_str().unwrap();
            let a = &tool["annotations"];
            assert!(
                a["title"].as_str().is_some_and(|t| !t.is_empty()),
                "{name}: title"
            );
            for hint in [
                "readOnlyHint",
                "destructiveHint",
                "idempotentHint",
                "openWorldHint",
            ] {
                assert!(a[hint].is_boolean(), "{name}: {hint}");
            }
            // A read-only tool destroys nothing; whatever deletes or purges is destructive.
            if a["readOnlyHint"] == true {
                assert_eq!(a["destructiveHint"], false, "{name}");
            }
            if name.contains("delete") || name.contains("purge") {
                assert_eq!(a["destructiveHint"], true, "{name}");
            }
        }
    }

    #[test]
    fn known_reads_are_read_only_and_known_deletes_are_destructive() {
        let reads = [
            "health_check",
            "startup_status",
            "list_profiles",
            "find_profile_by_name",
            "get_profile",
            "list_running",
            "list_tags",
            "list_folders",
            "list_proxies",
            "list_extensions",
            "list_bookmarks",
            "list_trash",
            "export_cookies",
            "list_automation_projects",
            "get_automation_project",
            "verification_checkpoint",
            "browser_content",
            "browser_text",
            "browser_get_html",
            "browser_get_text",
            "browser_get_texts",
            "browser_links",
            "browser_current_url",
            "browser_list_tabs",
            "browser_aria_snapshot",
            "browser_screenshot",
            "browser_count",
            "browser_exists",
        ];
        for name in reads {
            assert_eq!(annotations(name)["readOnlyHint"], true, "{name}");
        }
        let writes = [
            "configure_startup",
            "create_profile",
            "edit_profile",
            "start_profile",
            "stop_profile",
            "add_proxy",
            "edit_proxy",
            "test_proxy",
            "import_proxies",
            "clone_profile",
            "save_tag",
            "import_cookies",
            "safe_open_url",
            "run_automation_project",
            "browser_navigate",
            "browser_click",
            "browser_fill",
            "browser_evaluate",
            "browser_set_cookies",
            "browser_wait_for_download",
            // They write and delete verification checkpoint files.
            "challenge_status",
            "wait_for_human_verification",
        ];
        for name in writes {
            assert_eq!(annotations(name)["readOnlyHint"], false, "{name}");
        }
        let deletes = [
            "delete_profile",
            "delete_tag",
            "delete_folder",
            "delete_proxy",
            "delete_extension",
            "delete_bookmark",
            "purge_profile",
            "browser_clear_cookies",
            // Overwrites a cookie of the same name.
            "browser_set_cookies",
        ];
        for name in deletes {
            assert_eq!(annotations(name)["destructiveHint"], true, "{name}");
        }
        // Fetching a page and talking to the launcher are told apart.
        assert_eq!(annotations("browser_content")["openWorldHint"], true);
        assert_eq!(annotations("list_profiles")["openWorldHint"], false);
    }

    #[test]
    fn the_content_tools_advertise_their_caps() {
        for name in [
            "browser_content",
            "browser_text",
            "browser_links",
            "browser_get_html",
            "browser_get_texts",
            "browser_aria_snapshot",
        ] {
            let (_, tool) = FROZEN_TOOLS
                .iter()
                .find(|(_, t)| t["name"] == name)
                .unwrap();
            let props = &tool["inputSchema"]["properties"];
            assert_eq!(props["max_chars"]["type"], "integer", "{name}");
            assert_eq!(props["filename"]["type"], "string", "{name}");
            let required = tool["inputSchema"]["required"].as_array().unwrap();
            assert!(!required.iter().any(|r| r == "max_chars" || r == "filename"));
        }
        let (_, aria) = FROZEN_TOOLS
            .iter()
            .find(|(_, t)| t["name"] == "browser_aria_snapshot")
            .unwrap();
        assert_eq!(
            aria["inputSchema"]["properties"]["depth"]["type"],
            "integer"
        );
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
    fn calls_are_refused_as_the_sdk_refuses_them() {
        let id = json!(1);
        let refuse = |params: Value| refusal(&Selection::all(), &id, Some(&params));
        // Known tools, API or browser, with valid params run.
        assert_eq!(
            refuse(json!({"name": "get_profile", "arguments": {}})),
            None
        );
        assert_eq!(refuse(json!({"name": "browser_click"})), None);
        let unknown = refuse(json!({"name": "no_such_tool"})).unwrap();
        assert!(unknown.contains("MCP error -32602: Tool no_such_tool not found"));
        assert!(unknown.contains(r#""isError":true"#));
        let bad = refuse(json!({"name": "get_profile", "arguments": [1]})).unwrap();
        assert!(bad.contains("-32603") && bad.contains("expected record, received array"));
        // A task: refused whatever the tool once it is an object, a schema error otherwise.
        for name in ["delete_profile", "browser_click", "no_such_tool"] {
            let task = refuse(json!({"name": name, "task": {"ttl": 1}})).unwrap();
            assert!(
                task.contains("Server does not support task creation"),
                "{name}"
            );
        }
        let task = refuse(json!({"name": "delete_profile", "task": "invalid"})).unwrap();
        assert!(task.contains("expected object, received string") && task.contains(r#"\"task\""#));
        // A name that is missing or no string is a schema error, listed before the others.
        let missing = refuse(json!({"arguments": [1]})).unwrap();
        assert!(missing.contains("-32603") && !missing.contains("isError"));
        let (name_at, arguments_at) = (
            missing.find("received undefined"),
            missing.find("received array"),
        );
        assert!(name_at.is_some() && name_at < arguments_at, "{missing}");
        let number = refuse(json!({"name": 5})).unwrap();
        assert!(number.contains("expected string, received number"));
    }

    #[test]
    fn other_requests_are_answered_here() {
        let id = json!(1);
        let all = Selection::all();
        let list = reply(&all, "tools/list", &id, None);
        assert!(list.contains("\"get_profile\"") && list.contains("\"browser_click\""));
        let init = reply(
            &all,
            "initialize",
            &id,
            Some(&json!({"protocolVersion": "2025-03-26"})),
        );
        assert!(init.contains(r#""protocolVersion":"2025-03-26""#));
        assert!(init.contains(r#""instructions":"The browser_* tools"#));
        assert_eq!(
            reply(&all, "ping", &id, None),
            r#"{"result":{},"jsonrpc":"2.0","id":1}"#
        );
        assert!(reply(&all, "resources/list", &id, None).contains("-32601"));
    }

    #[test]
    fn every_tool_is_in_a_toolset() {
        for (_, tool) in FROZEN_TOOLS.iter() {
            let name = tool["name"].as_str().unwrap();
            assert!(toolsets::toolset_of(name).is_some(), "{name}");
        }
    }

    #[test]
    fn a_form_needs_the_tools_of_its_fields() {
        let known: Vec<&str> = FROZEN_TOOLS
            .iter()
            .map(|(_, t)| t["name"].as_str().unwrap())
            .collect();
        let only_fill = Selection::parse("", "browser_fill_form,browser_fill", &known).unwrap();
        let form = |fields: Value| match json!({ "fields": fields }) {
            Value::Object(m) => m,
            _ => unreachable!(),
        };
        let text = form(json!([{ "selector": "#a", "value": "x" }]));
        assert_eq!(nested_refusal(&only_fill, "browser_fill_form", &text), None);
        let both = form(
            json!([{ "selector": "#a", "value": "x" }, { "type": "checkbox", "selector": "#b", "value": true }]),
        );
        let refused = nested_refusal(&only_fill, "browser_fill_form", &both).unwrap();
        assert!(
            refused.contains("browser_set_checkbox") && refused.contains("SHARDX_MCP_TOOLS"),
            "{refused}"
        );
        let human = Map::from_iter([
            ("human".to_owned(), json!(true)),
            ("fields".to_owned(), text["fields"].clone()),
        ]);
        let refused = nested_refusal(&only_fill, "browser_fill_form", &human).unwrap();
        assert!(refused.contains("human_fill"), "{refused}");
        assert_eq!(nested_refusal(&only_fill, "browser_click", &both), None);
    }

    #[test]
    fn the_browser_instructions_come_only_with_a_browser_tool() {
        let known: Vec<&str> = FROZEN_TOOLS
            .iter()
            .map(|(_, t)| t["name"].as_str().unwrap())
            .collect();
        let init = |toolsets: &str| {
            let selection = Selection::parse(toolsets, "", &known).unwrap();
            let r: Value = js::parse(&reply(&selection, "initialize", &json!(1), None)).unwrap();
            r["result"].clone()
        };
        assert!(
            init("")["instructions"]
                .as_str()
                .unwrap()
                .contains("browser_navigate")
        );
        assert!(init("tabs")["instructions"].is_string());
        assert!(init("profiles").get("instructions").is_none());
    }

    #[test]
    fn a_filtered_list_and_a_refused_call_agree() {
        let known: Vec<&str> = FROZEN_TOOLS
            .iter()
            .map(|(_, t)| t["name"].as_str().unwrap())
            .collect();
        let id = json!(1);
        let only_tabs = Selection::parse("tabs", "", &known).unwrap();
        let list: Value = js::parse(&reply(&only_tabs, "tools/list", &id, None)).unwrap();
        let names: Vec<_> = list["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].as_str().unwrap())
            .collect();
        assert_eq!(
            names,
            [
                "browser_list_tabs",
                "browser_open_tab",
                "browser_switch_tab",
                "browser_close_tab"
            ]
        );
        for name in &known {
            let refused = refusal(&only_tabs, &id, Some(&json!({ "name": name })));
            assert_eq!(refused.is_some(), !names.contains(name), "{name}");
        }
        let text = refusal(&only_tabs, &id, Some(&json!({ "name": "browser_click" }))).unwrap();
        assert!(text.contains("SHARDX_MCP_TOOLSETS") && text.contains("toolset core"));
        assert!(text.contains(r#""isError":true"#));
        // The default offers all 124.
        let all: Value = js::parse(&reply(&Selection::all(), "tools/list", &id, None)).unwrap();
        assert_eq!(all["result"]["tools"].as_array().unwrap().len(), 124);
    }

    #[test]
    fn cancelling_a_call_forgets_it() {
        let calls = Mutex::new(HashMap::new());
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap();
        let task = rt.spawn(std::future::pending::<()>()).abort_handle();
        calls.lock().unwrap().insert(id_key(&json!(5)), task);
        assert!(!calls_cancel(&calls, Some(&json!(6))));
        assert!(calls_cancel(&calls, Some(&json!(5.0))));
        assert!(calls.lock().unwrap().is_empty());
    }
}

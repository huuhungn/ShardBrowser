//! `shardx-mcp`: the MCP stdio server for the ShardX Launcher.
//!
//! The tools that only call the launcher API (`tools::RUST_TOOLS`) run here; every other
//! message goes to `node mcp/index.js` running underneath, whose replies pass through
//! unchanged. Without Node the Rust tools still work. `RUST_ANYTHING_UNIT_MCP_API=original`
//! runs the Node server alone, as before this front door.

mod js;
mod tools;

use serde_json::{Map, Value, json};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, LazyLock, Mutex};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{ChildStdin, Command};
use tokio::sync::{mpsc, watch};

/// The Rust tools' definitions from Node's tools/list, each with its index there
/// (regenerate with `node rust/app/freeze-tools.mjs`).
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
    // Next to the binary in a package; `<repo>/mcp/index.js` above `rust/app/target/<profile>`.
    let exe = std::env::current_exe().ok()?;
    let exe_dir = exe.parent()?;
    std::iter::once(exe_dir.join("index.js"))
        .chain(
            exe_dir
                .ancestors()
                .map(|dir| dir.join("mcp").join("index.js")),
        )
        .find(|p| p.is_file())
}

#[tokio::main]
async fn main() {
    let entry = node_entry();
    if std::env::var("RUST_ANYTHING_UNIT_MCP_API").as_deref() == Ok("original") {
        let status = std::process::Command::new("node")
            .arg(entry.unwrap_or_else(|| "mcp/index.js".into()))
            .status();
        std::process::exit(status.ok().and_then(|s| s.code()).unwrap_or(1));
    }

    let (out, mut lines_out) = mpsc::unbounded_channel::<String>();
    let writer = tokio::spawn(async move {
        let mut stdout = tokio::io::stdout();
        while let Some(line) = lines_out.recv().await {
            let written = stdout.write_all(format!("{line}\n").as_bytes()).await;
            if written.is_err() || stdout.flush().await.is_err() {
                break;
            }
        }
    });

    // Closed while Node has not answered `initialize`: Rust replies wait, as clients do.
    let (initialized, _) = watch::channel(true);
    let initialized = Arc::new(initialized);
    let init_id: Arc<Mutex<Option<String>>> = Arc::default();
    let tools_list_ids: Arc<Mutex<HashSet<String>>> = Arc::default();

    let mut child = entry.and_then(|entry| {
        Command::new("node")
            .arg(entry)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .ok()
    });
    let mut child_stdin = child.as_mut().and_then(|c| c.stdin.take());
    let child_reader = child.as_mut().and_then(|c| c.stdout.take()).map(|stdout| {
        let (out, initialized, init_id, tools_list_ids) = (
            out.clone(),
            initialized.clone(),
            init_id.clone(),
            tools_list_ids.clone(),
        );
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                let id = js::parse(&line)
                    .filter(|m| m.get("method").is_none())
                    .and_then(|m| m.get("id").map(id_key));
                let is_tools_list = id
                    .as_ref()
                    .is_some_and(|id| tools_list_ids.lock().unwrap().remove(id));
                let is_init = id.is_some() && *init_id.lock().unwrap() == id;
                let _ = out.send(if is_tools_list {
                    merge_tools(&line).unwrap_or(line)
                } else {
                    line
                });
                if is_init {
                    initialized.send_replace(true);
                }
            }
            initialized.send_replace(true);
        })
    });

    let api = Arc::new(tools::Api::from_env());
    let mut tasks = Vec::new();
    let mut stdin = BufReader::new(tokio::io::stdin());
    let mut raw = Vec::new();
    loop {
        raw.clear();
        match stdin.read_until(b'\n', &mut raw).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let complete = raw.ends_with(b"\n");
        let msg = complete
            .then(|| std::str::from_utf8(&raw).ok())
            .flatten()
            .and_then(|text| js::parse(text.trim_end_matches('\n').trim_end_matches('\r')))
            .filter(|m| m.get("jsonrpc").and_then(Value::as_str) == Some("2.0"));
        let method = msg
            .as_ref()
            .and_then(|m| m.get("method"))
            .and_then(Value::as_str);
        let id = msg
            .as_ref()
            .and_then(|m| m.get("id"))
            .filter(|id| id.is_string() || id.is_number());
        let (Some(method), Some(id)) = (method, id) else {
            forward(&mut child_stdin, &raw).await;
            continue;
        };
        let params = msg.as_ref().and_then(|m| m.get("params"));
        match method {
            "tools/call" => {
                let name = params
                    .and_then(|p| p.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or_default();
                let args = match params.and_then(|p| p.get("arguments")) {
                    None => Some(Map::new()),
                    Some(Value::Object(args)) => Some(args.clone()),
                    Some(_) => None,
                };
                match args {
                    Some(args)
                        if params.is_some_and(Value::is_object)
                            && tools::RUST_TOOLS.contains(&name) =>
                    {
                        let (api, out, mut ready, id, name) = (
                            api.clone(),
                            out.clone(),
                            initialized.subscribe(),
                            id.clone(),
                            name.to_owned(),
                        );
                        tasks.push(tokio::spawn(async move {
                            let result = match tools::validate(&name, &args) {
                                Ok(args) => api.run(&name, args).await,
                                Err(e) => Err(e),
                            };
                            let _ = ready.wait_for(|done| *done).await;
                            let _ = out.send(response(&id, "result", tool_result(result)));
                        }));
                    }
                    _ if child_stdin.is_some() => forward(&mut child_stdin, &raw).await,
                    None => {
                        let issue = json!([{
                            "expected": "record", "code": "invalid_type", "path": ["params", "arguments"],
                            "message": format!("Invalid input: expected record, received {}",
                                js::type_name(params.and_then(|p| p.get("arguments")))),
                        }]);
                        let error =
                            json!({ "code": -32603, "message": js::stringify(&issue, true) });
                        let _ = out.send(error_response(id, error));
                    }
                    Some(_) => {
                        let text = format!("MCP error -32602: Tool {name} not found");
                        let _ = out.send(response(id, "result", tool_result(Err(text))));
                    }
                }
            }
            _ if child_stdin.is_some() => {
                if method == "tools/list" {
                    tools_list_ids.lock().unwrap().insert(id_key(id));
                } else if method == "initialize" {
                    *init_id.lock().unwrap() = Some(id_key(id));
                    initialized.send_replace(false);
                }
                forward(&mut child_stdin, &raw).await;
            }
            // No Node: answer what an MCP client needs to reach the Rust tools.
            "initialize" => {
                let version = params
                    .and_then(|p| p.get("protocolVersion"))
                    .cloned()
                    .unwrap_or(json!("2025-06-18"));
                let result = json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": { "listChanged": true } },
                    "serverInfo": { "name": "shardx", "version": *VERSION },
                });
                let _ = out.send(response(id, "result", result));
            }
            "ping" => {
                let _ = out.send(response(id, "result", json!({})));
            }
            "tools/list" => {
                let tools: Vec<_> = FROZEN_TOOLS.iter().map(|(_, t)| t.clone()).collect();
                let _ = out.send(response(id, "result", json!({ "tools": tools })));
            }
            _ => {
                let _ = out.send(error_response(
                    id,
                    json!({ "code": -32601, "message": "Method not found" }),
                ));
            }
        }
    }

    // stdin closed: Node finishes what it has and exits, as the Rust tools do.
    drop(child_stdin);
    for task in tasks {
        let _ = task.await;
    }
    if let Some(reader) = child_reader {
        let _ = reader.await;
    }
    if let Some(mut child) = child {
        let _ = child.wait().await;
    }
    drop(out);
    let _ = writer.await;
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

/// Adds the Rust tools Node no longer lists, at their place in its list.
/// `None` leaves Node's line as it is.
fn merge_tools(line: &str) -> Option<String> {
    let mut msg = js::parse(line)?;
    let tools = msg.get_mut("result")?.get_mut("tools")?.as_array_mut()?;
    let before = tools.len();
    for (index, tool) in FROZEN_TOOLS.iter() {
        if !tools.iter().any(|t| t.get("name") == tool.get("name")) {
            tools.insert((*index).min(tools.len()), tool.clone());
        }
    }
    (tools.len() != before).then(|| js::stringify(&msg, false))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frozen_tools_are_the_rust_tools_in_node_order() {
        let names: Vec<_> = FROZEN_TOOLS
            .iter()
            .map(|(_, t)| t["name"].as_str().unwrap())
            .collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        let mut expected = tools::RUST_TOOLS.to_vec();
        expected.sort_unstable();
        assert_eq!(sorted, expected);
        assert!(FROZEN_TOOLS.windows(2).all(|w| w[0].0 < w[1].0));
        assert!(!VERSION.is_empty());
    }

    #[test]
    fn merge_restores_missing_tools_in_place() {
        let all: Vec<_> = FROZEN_TOOLS.iter().map(|(_, t)| t.clone()).collect();
        let full = js::stringify(
            &json!({"result": {"tools": all}, "jsonrpc": "2.0", "id": 1}),
            false,
        );
        assert_eq!(merge_tools(&full), None);
        let without = json!({"result": {"tools": [all[0].clone(), {"name": "browser_x"}]}, "jsonrpc": "2.0", "id": 1});
        let merged = js::parse(&merge_tools(&js::stringify(&without, false)).unwrap()).unwrap();
        let names: Vec<_> = merged["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t["name"].clone())
            .collect();
        assert_eq!(names.len(), tools::RUST_TOOLS.len() + 1);
        assert!(names.contains(&json!("browser_x")));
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
}

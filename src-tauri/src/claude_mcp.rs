use serde_json::Value;
use std::time::Duration;

use crate::{api, cli_probe, mcp_setup, settings};

fn normalize_cli_path(path: &str) -> String {
    let trimmed = path.trim().trim_matches('"').trim_matches('\'');
    let normalized = trimmed
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string();
    #[cfg(windows)]
    {
        normalized.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        normalized
    }
}

fn normalize_api_url(url: &str) -> String {
    url.trim().trim_end_matches('/').to_string()
}

// Clients run the shardx-mcp front door. The status keeps its "index_path" keys for the UI.
fn expected_mcp_index_path(settings: &settings::Settings) -> Option<String> {
    let resolved = settings
        .mcp_path
        .as_deref()
        .and_then(|path| mcp_setup::resolve_mcp_dir(std::path::Path::new(path)))
        .or_else(mcp_setup::find_existing_mcp)?;
    Some(
        resolved
            .join(mcp_setup::SERVER_BINARY)
            .display()
            .to_string(),
    )
}

fn expected_api_url(settings: &settings::Settings) -> String {
    let runtime = api::runtime_status();
    let port = runtime.port.unwrap_or(settings.api_port);
    format!("http://127.0.0.1:{port}")
}

/// Map the human `Scope:` line to the token `claude mcp remove -s` expects, so a
/// repair removes the entry from the scope it actually lives in.
fn scope_flag(scope_line: &str) -> String {
    // The first word names the scope ("Local config (private to you in this
    // project)" says local, not project), so match the word, not the sentence.
    let first = scope_line
        .split_whitespace()
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    match first.as_str() {
        "user" => "user",
        "project" => "project",
        "dynamic" => "dynamic",
        _ => "local",
    }
    .to_string()
}

/// `claude mcp get <name>` prints a human-readable block, not JSON (there is no
/// `--json`). Only the handful of fields this entry needs are read:
///
/// ```text
/// shardbrowser:
///   Scope: Local config (private to you in this project)
///   Status: ✔ Connected
///   Type: stdio
///   Command: C:/path/to/mcp/shardx-mcp.exe
///   Args: ...                 (only when the entry carries args)
///   Environment:
///     SHARDX_API=http://127.0.0.1:40325
///     SHARDX_TOKEN=[REDACTED]
/// ```
///
/// An http/sse entry prints `URL:` in place of `Command:`, so a `Type:` line is
/// what proves an entry exists. A missing entry prints nothing here (the caller
/// decides from the exit code and stderr).
fn parse_mcp_get_output(text: &str) -> Option<Value> {
    let mut transport_type: Option<String> = None;
    let mut command: Option<String> = None;
    let mut status_line: Option<String> = None;
    let mut scope: Option<String> = None;
    let mut env = serde_json::Map::new();
    let mut in_env = false;

    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }

        if let Some(rest) = line.strip_prefix("Scope:") {
            scope = Some(scope_flag(rest.trim()));
            in_env = false;
        } else if let Some(rest) = line.strip_prefix("Status:") {
            status_line = Some(rest.trim().to_string());
            in_env = false;
        } else if let Some(rest) = line.strip_prefix("Type:") {
            transport_type = Some(rest.trim().to_string());
            in_env = false;
        } else if let Some(rest) = line.strip_prefix("Command:") {
            command = Some(rest.trim().to_string());
            in_env = false;
        } else if line.starts_with("URL:") || line.starts_with("Args:") {
            // An http/sse entry has a URL instead of a command; neither feeds
            // the path check, but both mark the line as not an env var.
            in_env = false;
        } else if line == "Environment:" {
            in_env = true;
        } else if line.starts_with("To remove this server") {
            in_env = false;
        } else if in_env {
            // Each env var prints as `KEY=value`; the value may be `[REDACTED]`.
            if let Some((key, value)) = line.split_once('=') {
                env.insert(
                    key.trim().to_string(),
                    Value::String(value.trim().to_string()),
                );
            }
        }
    }

    // A `Type:` or a `Command:` proves there is an entry to inspect.
    if transport_type.is_none() && command.is_none() {
        return None;
    }

    // Claude health-checks the entry, so the Status line can read "Failed to
    // connect" while the entry is still enabled. Only an explicit "Disabled"
    // counts as switched off, so a down server is not mistaken for one.
    // shortcut: "disabled" is matched in the Status wording; revisit if a
    // future `claude mcp get` prints a disabled entry differently.
    let enabled = status_line
        .as_deref()
        .map(|status| !status.to_ascii_lowercase().contains("disabled"))
        .unwrap_or(true);

    Some(serde_json::json!({
        "enabled": enabled,
        "transport_type": transport_type,
        "command": command,
        "scope": scope,
        "env": Value::Object(env),
    }))
}

fn claude_mcp_status_from_entry(
    entry: &Value,
    expected_index_path: Option<String>,
    expected_api: String,
) -> Value {
    let enabled = entry
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let transport_type = entry
        .get("transport_type")
        .and_then(Value::as_str)
        .map(str::to_string);
    let command = entry
        .get("command")
        .and_then(Value::as_str)
        .map(str::to_string);
    let scope = entry
        .get("scope")
        .and_then(Value::as_str)
        .map(str::to_string);
    // The command is the server: an entry that still runs node index.js needs repair.
    let index_path = command.clone();
    let env = entry.get("env").and_then(Value::as_object);
    let configured_api = env
        .and_then(|env| env.get("SHARDX_API"))
        .and_then(Value::as_str)
        .map(str::to_string);
    let token_in_config = env
        .and_then(|env| env.get("SHARDX_TOKEN"))
        .and_then(Value::as_str)
        .map(|value| !value.is_empty())
        .unwrap_or(false);

    let path_matches = expected_index_path.as_ref().and_then(|expected| {
        index_path
            .as_ref()
            .map(|actual| normalize_cli_path(actual) == normalize_cli_path(expected))
    });
    let api_matches = configured_api
        .as_ref()
        .map(|actual| normalize_api_url(actual) == normalize_api_url(&expected_api));

    let mut issues = Vec::new();
    if !enabled {
        issues.push("entry is disabled");
    }
    if transport_type.as_deref() != Some("stdio") {
        issues.push("transport is not stdio");
    }
    if path_matches == Some(false) {
        issues.push("shardx-mcp path does not match the selected MCP folder");
    }
    if path_matches.is_none() {
        issues.push("shardx-mcp path could not be verified");
    }
    if api_matches == Some(false) {
        issues.push("SHARDX_API does not match the current Automation API URL");
    }
    if api_matches.is_none() {
        issues.push("SHARDX_API is not configured");
    }
    if token_in_config {
        issues.push("SHARDX_TOKEN is stored in Claude config");
    }

    let ready = issues.is_empty();
    let (state, message) = if ready {
        (
            "registered",
            "Claude Code has a matching shardbrowser MCP entry. Restart Claude Code, then run health_check.",
        )
    } else if !enabled {
        (
            "disabled",
            "Claude Code has shardbrowser, but it is disabled. Repair or re-add the entry.",
        )
    } else if transport_type.as_deref() != Some("stdio") {
        (
            "unsupported_transport",
            "Claude Code shardbrowser exists, but it is not a stdio MCP entry.",
        )
    } else {
        (
            "needs_repair",
            "Claude Code shardbrowser exists but should be repaired: path/API/token placement needs attention.",
        )
    };

    serde_json::json!({
        "available": true,
        "registered": true,
        "enabled": enabled,
        "transport_type": transport_type,
        "command": command,
        "index_path": index_path,
        "expected_index_path": expected_index_path,
        "path_matches": path_matches,
        "api": configured_api,
        "expected_api": expected_api,
        "api_matches": api_matches,
        "token_in_config": token_in_config,
        "scope": scope,
        "ready": ready,
        "state": state,
        "message": message,
        "issues": issues,
    })
}

/// A status for every case that is not a readable entry: no registration, the
/// CLI missing, a timeout, or a launch/other failure.
fn claude_absent_status(
    available: bool,
    state: &str,
    message: &str,
    issue: &str,
    expected_index_path: Option<String>,
    expected_api: String,
) -> Value {
    serde_json::json!({
        "available": available,
        "registered": false,
        "enabled": false,
        "transport_type": null,
        "command": null,
        "index_path": null,
        "expected_index_path": expected_index_path,
        "path_matches": null,
        "api": null,
        "expected_api": expected_api,
        "api_matches": null,
        "token_in_config": false,
        "scope": null,
        "ready": false,
        "state": state,
        "message": message,
        "issues": [issue],
    })
}

pub async fn status() -> Result<Value, String> {
    let s = settings::load().map_err(|e| e.to_string())?;
    let expected_index_path = expected_mcp_index_path(&s);
    let expected_api = expected_api_url(&s);

    match cli_probe::run("claude", &["mcp", "get", "shardbrowser"], Duration::from_secs(10), 0).await {
        cli_probe::Probe::NotFound => Ok(claude_absent_status(
            false,
            "claude_not_found",
            "The Claude Code CLI was not found on PATH. Install/open Claude Code, then run the add command.",
            "claude command not found",
            expected_index_path,
            expected_api,
        )),
        cli_probe::Probe::Failed => Ok(claude_absent_status(
            false,
            "error",
            "Could not run the Claude Code CLI to inspect MCP registration.",
            "claude mcp get failed",
            expected_index_path,
            expected_api,
        )),
        cli_probe::Probe::TimedOut => Ok(claude_absent_status(
            true,
            "timeout",
            "The Claude Code CLI did not answer within 10 seconds.",
            "claude mcp get timed out",
            expected_index_path,
            expected_api,
        )),
        cli_probe::Probe::Ran(output) => {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let stderr = String::from_utf8_lossy(&output.stderr);
            if output.status.success() {
                // A matching entry prints its block on stdout; anything else on
                // a zero exit means there is nothing to inspect.
                match parse_mcp_get_output(&stdout) {
                    Some(entry) => Ok(claude_mcp_status_from_entry(
                        &entry,
                        expected_index_path,
                        expected_api,
                    )),
                    None => Ok(claude_absent_status(
                        true,
                        "not_registered",
                        "Claude Code is installed, but no shardbrowser MCP entry was found.",
                        "shardbrowser is not registered with Claude Code",
                        expected_index_path,
                        expected_api,
                    )),
                }
            } else if stderr.contains("No MCP server named") || stdout.contains("No MCP server named")
            {
                // A missing entry exits non-zero with this message on stderr.
                Ok(claude_absent_status(
                    true,
                    "not_registered",
                    "Claude Code is installed, but no shardbrowser MCP entry was found.",
                    "shardbrowser is not registered with Claude Code",
                    expected_index_path,
                    expected_api,
                ))
            } else {
                Ok(claude_absent_status(
                    true,
                    "error",
                    "Could not read the Claude Code MCP registration.",
                    "claude mcp get failed",
                    expected_index_path,
                    expected_api,
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{claude_mcp_status_from_entry, parse_mcp_get_output};

    const SAMPLE: &str = "shardbrowser:\n  Scope: User config (available in all your projects)\n  Status: \u{2714} Connected\n  Type: stdio\n  Command: C:/Users/Administrator/Documents/MCP/ShardBrowser/mcp/shardx-mcp.exe\n  Environment:\n    SHARDX_API=http://127.0.0.1:40325\n\nTo remove this server, run: claude mcp remove shardbrowser -s user\n";

    #[test]
    fn parses_the_real_mcp_get_shape() {
        let entry = parse_mcp_get_output(SAMPLE).expect("entry parses");
        assert_eq!(entry["transport_type"].as_str(), Some("stdio"));
        assert_eq!(
            entry["command"].as_str(),
            Some("C:/Users/Administrator/Documents/MCP/ShardBrowser/mcp/shardx-mcp.exe")
        );
        assert_eq!(
            entry["env"]["SHARDX_API"].as_str(),
            Some("http://127.0.0.1:40325")
        );
        assert_eq!(entry["enabled"].as_bool(), Some(true));
        assert_eq!(entry["scope"].as_str(), Some("user"));
    }

    #[test]
    fn missing_entry_is_not_parsed() {
        // The missing-entry message never reaches this parser (the caller reads
        // it from stderr), but an empty or header-only block is not an entry.
        assert!(parse_mcp_get_output("").is_none());
        assert!(parse_mcp_get_output("   ").is_none());
        assert!(parse_mcp_get_output("shardbrowser:\n  Scope: Local config\n").is_none());
    }

    #[test]
    fn matching_entry_is_registered_without_token_leak() {
        let entry = parse_mcp_get_output(SAMPLE).expect("entry parses");
        let status = claude_mcp_status_from_entry(
            &entry,
            Some("C:/Users/Administrator/Documents/MCP/ShardBrowser/mcp/shardx-mcp.exe".into()),
            "http://127.0.0.1:40325".into(),
        );

        assert_eq!(status["state"].as_str(), Some("registered"));
        assert_eq!(status["ready"].as_bool(), Some(true));
        assert_eq!(status["token_in_config"].as_bool(), Some(false));
        assert_eq!(status["scope"].as_str(), Some("user"));
    }

    #[test]
    fn token_or_path_mismatch_needs_repair() {
        // An entry from before the front door: node running index.js, with a
        // token stored in the config that loopback + HKCU make unnecessary.
        let entry = parse_mcp_get_output(
            "shardbrowser:\n  Scope: Local config (private to you in this project)\n  Status: \u{2714} Connected\n  Type: stdio\n  Command: node\n  Args: C:\\old\\mcp\\index.js\n  Environment:\n    SHARDX_API=http://127.0.0.1:12345\n    SHARDX_TOKEN=[REDACTED]\n",
        )
        .expect("entry parses");
        let status = claude_mcp_status_from_entry(
            &entry,
            Some("C:\\new\\mcp\\shardx-mcp.exe".into()),
            "http://127.0.0.1:40325".into(),
        );

        assert_eq!(status["state"].as_str(), Some("needs_repair"));
        assert_eq!(status["ready"].as_bool(), Some(false));
        assert_eq!(status["path_matches"].as_bool(), Some(false));
        assert_eq!(status["api_matches"].as_bool(), Some(false));
        assert_eq!(status["token_in_config"].as_bool(), Some(true));
        assert_eq!(status["scope"].as_str(), Some("local"));
    }

    #[test]
    fn http_entry_with_url_is_unsupported_transport() {
        // An http/sse entry prints a URL, not a Command, yet it is still an entry.
        let entry = parse_mcp_get_output(
            "shardbrowser:\n  Scope: User config\n  Status: \u{2714} Connected\n  Type: http\n  URL: https://example.invalid/mcp\n",
        )
        .expect("entry parses");
        let status = claude_mcp_status_from_entry(
            &entry,
            Some("C:\\new\\mcp\\shardx-mcp.exe".into()),
            "http://127.0.0.1:40325".into(),
        );

        assert_eq!(status["state"].as_str(), Some("unsupported_transport"));
        assert_eq!(status["command"].as_str(), None);
    }
}

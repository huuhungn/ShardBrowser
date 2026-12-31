//! `shardx-mcp launcher <health|profiles|running|start <id>|stop <id>>`: the `shardx launcher`
//! command of the Node SDK (`sdks/node/src/launcher.ts`) for a computer without Node. Same output,
//! same exit codes (0 done, 1 refused or failed, 2 wrong usage), same rules: the port and secret
//! come from the launcher's settings.json, the bearer only ever goes to this computer, and neither
//! the secret nor the token is printed. Unlike the MCP server it reads no `SHARDX_*` value from the
//! user's registry environment, only its own process environment.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use reqwest::Method;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const USAGE: &str = "usage: shardx-mcp launcher <health|profiles|running|start <id>|stop <id>> [--json] [--allow-real-ip]";
const HELP: &str = "
Control a running ShardX Launcher over its local Automation API.

Commands:
  health            check the Launcher is up (no auth)
  profiles          list profiles as \"<id>\\t<name>\"
  running           list running profiles as \"<id>\\tpid=<pid>\"
  start <id>        launch a profile (prints its pid)
  stop  <id>        stop a profile

Options:
  --json            print the raw JSON response instead of a summary
  --allow-real-ip   (start only) allow launch when the exit IP is the real IP
  -h, --help        show this help

Environment (same as the MCP server):
  SHARDX_API        base URL override (http://127.0.0.1 or http://localhost only)
  SHARDX_TOKEN      bearer token to send as-is instead of minting one";

const DEFAULT_API_PORT: u16 = 40325;

struct Settings {
    enabled: bool,
    port: u16,
    secret: String,
}

/// Runs one command and returns the process exit code. `args` is what follows `launcher`.
pub async fn run(args: &[String]) -> i32 {
    let flag = |name: &str| args.iter().any(|a| a == name);
    if flag("-h") || flag("--help") {
        println!("{USAGE}\n{HELP}");
        return 0;
    }
    let mut words = args
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str);
    let command = words.next().unwrap_or_default();
    let id = words.next().unwrap_or_default();
    if !["health", "profiles", "running", "start", "stop"].contains(&command) {
        eprintln!("{USAGE}");
        return 2;
    }
    if matches!(command, "start" | "stop") && id.is_empty() {
        eprintln!("usage: shardx-mcp launcher {command} <id>");
        return 2;
    }
    match request(command, id, flag("--allow-real-ip")).await {
        Ok(reply) => {
            let text = if flag("--json") {
                crate::js::stringify(&reply, false)
            } else {
                summary(command, id, &reply)
            };
            if !text.is_empty() {
                println!("{text}");
            }
            0
        }
        Err(why) => {
            eprintln!("{why}");
            1
        }
    }
}

/// What proves a request to the launcher.
#[derive(Clone)]
pub enum Credential {
    /// Sent as it is; empty is none.
    Token(String),
    /// The launcher's API secret: each request gets a token of its own.
    Secret(String),
}

impl Default for Credential {
    fn default() -> Self {
        Credential::Token(String::new())
    }
}

impl Credential {
    pub fn is_empty(&self) -> bool {
        matches!(self, Credential::Token(token) if token.is_empty())
    }

    pub fn bearer(&self) -> String {
        match self {
            Credential::Token(token) => token.clone(),
            Credential::Secret(secret) => mint(secret, now()),
        }
    }
}

/// Where the launcher listens, and the credential for it when `auth` asks for one: from the
/// environment, else from the launcher's settings.json.
pub fn connection(auth: bool) -> Result<(String, Credential), String> {
    let env = |name| std::env::var(name).ok().filter(|v| !v.is_empty());
    let (api, env_token) = (env("SHARDX_API"), env("SHARDX_TOKEN"));
    // settings.json is read only for what the environment does not already give.
    let settings = if api.is_none() || (auth && env_token.is_none()) {
        let path = format!(
            "{}/shardx-launcher/settings.json",
            crate::procs::launcher_config_dir()
        );
        let settings = std::fs::read(&path)
            .map_err(|e| e.to_string())
            .and_then(|bytes| parse_settings(&bytes))
            .map_err(|why| {
                format!("ShardX Launcher is not running, or settings.json could not be read: {why} ({path})")
            })?;
        // The switch governs the launcher's own port, not an explicit SHARDX_API.
        if api.is_none() && !settings.enabled {
            return Err(
                "Automation API is disabled in Settings (enable it, then restart the Launcher)"
                    .to_owned(),
            );
        }
        Some(settings)
    } else {
        None
    };
    let port = settings.as_ref().map_or(DEFAULT_API_PORT, |s| s.port);
    let base = match &api {
        Some(raw) => loopback_base(raw)?,
        None => format!("http://127.0.0.1:{port}"),
    };
    let token = match (auth, env_token, &settings) {
        (false, ..) => Credential::default(),
        (true, Some(token), _) => Credential::Token(token),
        (true, None, Some(s)) if !s.secret.is_empty() => Credential::Secret(s.secret.clone()),
        _ => {
            return Err("settings.json has no api_secret yet (start the Launcher once so it generates one, or set SHARDX_TOKEN)".to_owned());
        }
    };

    Ok((base, token))
}

async fn request(command: &str, id: &str, allow_real_ip: bool) -> Result<Value, String> {
    let (base, token) = connection(command != "health")?;

    // URL parsing resolves an id of "." or ".." away, which would name another route.
    if matches!(id, "." | "..") {
        return Err(format!("not a profile id: {id}"));
    }
    let encoded = crate::tools::encode(id);
    let (method, path, seconds) = match command {
        "start" => {
            let query = if allow_real_ip {
                "?allow_real_ip=true"
            } else {
                ""
            };
            (
                Method::POST,
                format!("/profiles/{encoded}/start{query}"),
                120,
            )
        }
        "stop" => (Method::POST, format!("/profiles/{encoded}/stop"), 10),
        other => (Method::GET, format!("/{other}"), 10),
    };

    let host = base.trim_start_matches("http://");
    let failed = |e: reqwest::Error| {
        if e.is_timeout() {
            format!("Launcher did not answer within {seconds}s")
        } else if e.is_connect() {
            format!("Launcher not listening on {host} (changed the port? restart the Launcher)")
        } else {
            format!("request to {host} failed: {}", clean(&e.to_string()))
        }
    };
    // No proxy and no redirect: the bearer must not leave this computer.
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(seconds))
        .build()
        .map_err(|e| e.to_string())?;
    let mut req = client.request(method, format!("{base}{path}"));
    if !token.is_empty() {
        req = req.header("Authorization", format!("Bearer {}", token.bearer()));
    }
    let res = req.send().await.map_err(failed)?;
    let status = res.status();
    let body = res.bytes().await.map_err(failed)?;
    if status == 401 {
        return Err("token rejected: secret rotated or settings unreadable; restart the Launcher or set SHARDX_TOKEN".to_owned());
    }
    let data = serde_json::from_slice(&body).unwrap_or(Value::Null);
    if !status.is_success() {
        return Err(data["error"]
            .as_str()
            .map_or_else(|| format!("HTTP {}", status.as_u16()), clean));
    }
    // Another service on this port answers something else: no list is not an empty list.
    let (ok, shape) = match command {
        "profiles" | "running" => (data.is_array(), "a list"),
        _ => (data.is_object(), "a JSON object"),
    };
    if !ok {
        return Err(format!(
            "{host} did not answer with {shape}: is it the Launcher?"
        ));
    }
    Ok(data)
}

fn summary(command: &str, id: &str, reply: &Value) -> String {
    let text = |v: &Value| match v {
        Value::Null => "?".to_owned(),
        Value::String(s) => clean(s),
        other => clean(&other.to_string()),
    };
    let lines = |line: &dyn Fn(&Value) -> String| {
        let rows = reply.as_array().map(Vec::as_slice).unwrap_or_default();
        rows.iter().map(line).collect::<Vec<_>>().join("\n")
    };
    let profile = || clean(reply["profile_id"].as_str().unwrap_or(id));
    match command {
        "health" => format!(
            "{} {} ({})",
            clean(reply["name"].as_str().unwrap_or("shardx-launcher")),
            text(&reply["version"]),
            if reply["ok"] == true { "ok" } else { "not ok" }
        ),
        "profiles" => lines(&|p| format!("{}\t{}", text(&p["id"]), text(&p["name"]))),
        "running" => lines(&|r| format!("{}\tpid={}", text(&r["profile_id"]), text(&r["pid"]))),
        "start" => format!("started {} pid={}", profile(), text(&reply["pid"])),
        _ => {
            let done = if reply["stopped"] == true {
                "stopped"
            } else {
                "not running"
            };
            format!("{done} {}", profile())
        }
    }
}

/// Control characters out, so a crafted profile name cannot drive the terminal.
pub fn clean(text: &str) -> String {
    text.replace(char::is_control, "?")
}

/// `SHARDX_API` as a base URL, refused unless it is plain HTTP on this computer.
fn loopback_base(raw: &str) -> Result<String, String> {
    let url = reqwest::Url::parse(raw)
        .map_err(|_| format!("SHARDX_API is not a valid URL: {}", clean(raw)))?;
    if url.scheme() != "http" || !matches!(url.host_str(), Some("127.0.0.1" | "localhost")) {
        return Err(format!(
            "SHARDX_API must be http://127.0.0.1 or http://localhost, got {}",
            clean(raw)
        ));
    }
    Ok(url.origin().ascii_serialization())
}

/// The launcher's own reading of settings.json: UTF-16 with a byte-order mark or UTF-8, and its
/// defaults (API on, port 40325).
fn parse_settings(bytes: &[u8]) -> Result<Settings, String> {
    let utf16 = |rest: &[u8], unit: fn([u8; 2]) -> u16| {
        let units: Vec<u16> = rest.as_chunks().0.iter().map(|p| unit(*p)).collect();
        String::from_utf16_lossy(&units)
    };
    let text = match bytes {
        [0xff, 0xfe, rest @ ..] => utf16(rest, u16::from_le_bytes),
        [0xfe, 0xff, rest @ ..] => utf16(rest, u16::from_be_bytes),
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8_lossy(rest).into_owned(),
        _ => String::from_utf8_lossy(bytes).into_owned(),
    };
    let v: Value = serde_json::from_str(&text).map_err(|e| e.to_string())?;
    Ok(Settings {
        enabled: v["api_enabled"] != false,
        port: v["api_port"]
            .as_u64()
            .and_then(|p| u16::try_from(p).ok())
            .filter(|p| *p > 0)
            .unwrap_or(DEFAULT_API_PORT),
        secret: v["api_secret"].as_str().unwrap_or_default().to_owned(),
    })
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The launcher's HS256 token, good for one minute: one token per request.
fn mint(secret: &str, now: u64) -> String {
    let part = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
    let signed = format!(
        "{}.{}",
        part(json!({ "alg": "HS256", "typ": "JWT" })),
        part(json!({ "sub": "shardx-api", "iat": now, "exp": now + 60 }))
    );
    let signature = hmac_sha256(secret.as_bytes(), signed.as_bytes());
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// RFC 2104 over the SHA-256 this binary already has.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > block.len() {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let inner = Sha256::new()
        .chain_update(block.map(|b| b ^ 0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(block.map(|b| b ^ 0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hmac_matches_rfc_4231() {
        let hex = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            hex(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // A key longer than one block is hashed first.
        assert_eq!(
            hex(hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }
}

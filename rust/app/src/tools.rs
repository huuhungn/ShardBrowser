//! The 37 tools that only call the launcher API, ported from mcp/index.js with the same
//! argument validation (zod, as the MCP SDK words it), requests and output.

use crate::js::{self, prop, truthy};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::Method;
use serde_json::{Map, Value, json};

pub const RUST_TOOLS: [&str; 37] = [
    "health_check",
    "startup_status",
    "configure_startup",
    "list_profiles",
    "find_profile_by_name",
    "ensure_profile_started",
    "get_profile",
    "new_fingerprint",
    "create_profile",
    "create_temporary_profile",
    "edit_profile",
    "delete_profile",
    "start_profile",
    "list_running",
    "list_fingerprints",
    "list_tags",
    "save_tag",
    "delete_tag",
    "set_profile_tags",
    "list_folders",
    "rename_folder",
    "delete_folder",
    "list_proxies",
    "add_proxy",
    "delete_proxy",
    "list_extensions",
    "add_extension",
    "delete_extension",
    "list_bookmarks",
    "save_bookmark",
    "delete_bookmark",
    "list_trash",
    "restore_profile",
    "purge_profile",
    "export_cookies",
    "list_automation_projects",
    "get_automation_project",
];

// ---------- argument validation ----------

#[derive(Clone, Copy)]
enum Ty {
    Str,
    Bool,
    Num,
    /// `z.number().int().positive().max(50)`
    Limit,
    Platform,
    ProxyKind,
    Strings,
    /// `z.record(z.string(), z.any())`
    Record,
    Any,
    Noise,
}
use Ty::*;

const OPT: bool = true;
const REQ: bool = false;

/// Each tool's zod shape, in declaration order (the order parsed arguments come out in).
fn shape(tool: &str) -> &'static [(&'static str, Ty, bool)] {
    match tool {
        "configure_startup" => &[("enabled", Bool, REQ), ("start_minimized", Bool, OPT)],
        "find_profile_by_name" => &[
            ("query", Str, REQ),
            ("exact", Bool, OPT),
            ("limit", Limit, OPT),
        ],
        "ensure_profile_started" => &[
            ("profile_id", Str, OPT),
            ("profile_query", Str, OPT),
            ("exact", Bool, OPT),
            ("headless", Bool, OPT),
        ],
        "get_profile" | "delete_profile" | "delete_proxy" | "delete_extension"
        | "delete_bookmark" | "restore_profile" | "purge_profile" | "export_cookies" => {
            &[("id", Str, REQ)]
        }
        "new_fingerprint" => &[("platform", Platform, OPT)],
        "create_profile" => &[
            ("name", Str, OPT),
            ("notes", Str, OPT),
            ("folder", Str, OPT),
            ("proxy", Str, OPT),
            ("proxy_id", Str, OPT),
            ("platform", Platform, OPT),
            ("color", Str, OPT),
            ("extensions", Strings, OPT),
            ("fingerprint", Any, OPT),
            ("launch", Record, OPT),
        ],
        "create_temporary_profile" => &[
            ("fingerprint_id", Str, OPT),
            ("platform", Platform, OPT),
            ("proxy", Str, OPT),
            ("launch", Record, OPT),
            ("name", Str, OPT),
            ("folder", Str, OPT),
            ("noise", Noise, OPT),
        ],
        "edit_profile" => &[
            ("id", Str, REQ),
            ("name", Str, OPT),
            ("notes", Str, OPT),
            ("folder", Str, OPT),
            ("proxy_id", Str, OPT),
            ("proxy", Str, OPT),
            ("color", Str, OPT),
            ("extensions", Strings, OPT),
            ("fingerprint", Any, OPT),
        ],
        "start_profile" => &[("id", Str, REQ), ("headless", Bool, OPT)],
        "save_tag" => &[("name", Str, REQ), ("color", Str, REQ)],
        "delete_tag" => &[("name", Str, REQ)],
        "set_profile_tags" => &[("id", Str, REQ), ("tags", Strings, REQ)],
        "rename_folder" => &[("folder", Str, REQ), ("name", Str, REQ)],
        "delete_folder" => &[("folder", Str, REQ), ("delete_profiles", Bool, OPT)],
        "add_proxy" => &[
            ("proxy", Str, OPT),
            ("kind", ProxyKind, OPT),
            ("host", Str, OPT),
            ("port", Num, OPT),
            ("username", Str, OPT),
            ("password", Str, OPT),
            ("name", Str, OPT),
            ("country", Str, OPT),
            ("notes", Str, OPT),
        ],
        "add_extension" => &[("url", Str, OPT), ("path", Str, OPT)],
        "save_bookmark" => &[
            ("id", Str, OPT),
            ("url", Str, REQ),
            ("title", Str, OPT),
            ("folder", Str, OPT),
        ],
        "get_automation_project" => &[("project_id", Str, REQ)],
        _ => &[],
    }
}

const PLATFORMS: &[&str] = &["Windows", "macOS", "Linux"];
const PROXY_KINDS: &[&str] = &["socks5", "http", "https"];
const NOISE_VECTORS: &[&str] = &[
    "canvas",
    "webgl",
    "audio",
    "client_rects",
    "sensors",
    "fonts",
];

fn invalid_type(expected: &str, v: Option<&Value>) -> String {
    format!(
        "Invalid input: expected {expected}, received {}",
        js::type_name(v)
    )
}

fn one_of(values: &[&str]) -> String {
    let quoted: Vec<_> = values.iter().map(|v| js::quote(v)).collect();
    format!("Invalid option: expected one of {}", quoted.join("|"))
}

/// Parses `args` as the tool's zod object does: unknown keys dropped, shape order kept.
pub fn validate(tool: &str, args: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    let mut issues = Vec::new();
    let mut out = Map::new();
    for &(key, ty, optional) in shape(tool) {
        match args.get(key) {
            None if optional => {}
            None => {
                let expected = match ty {
                    Bool => "boolean",
                    Strings => "array",
                    _ => "string",
                };
                issues.push(format!("{} at {key}", invalid_type(expected, None)));
            }
            Some(v) => {
                out.insert(key.to_owned(), check(ty, v, key, &mut issues));
            }
        }
    }
    if issues.is_empty() {
        Ok(out)
    } else {
        Err(format!(
            "MCP error -32602: Input validation error: Invalid arguments for tool {tool}: {}",
            issues.join("\n")
        ))
    }
}

fn check(ty: Ty, v: &Value, path: &str, issues: &mut Vec<String>) -> Value {
    let message = match ty {
        Str if !v.is_string() => Some(invalid_type("string", Some(v))),
        Bool if !v.is_boolean() => Some(invalid_type("boolean", Some(v))),
        Num if !v.is_number() => Some(invalid_type("number", Some(v))),
        Limit => match v.as_f64() {
            None => Some(invalid_type("number", Some(v))),
            Some(n) if n.fract() != 0.0 => Some(invalid_type("int", Some(v))),
            Some(n) => {
                // zod runs every check of `.int().positive().max(50)`: both may fail.
                let bound = match n {
                    n if n <= 0.0 => Some("Too small: expected number to be >0"),
                    n if n > 50.0 => Some("Too big: expected number to be <=50"),
                    _ => None,
                };
                for message in safe_int_range(n)
                    .into_iter()
                    .chain(bound.map(str::to_owned))
                {
                    issues.push(format!("{message} at {path}"));
                }
                None
            }
        },
        Platform if !v.as_str().is_some_and(|s| PLATFORMS.contains(&s)) => Some(one_of(PLATFORMS)),
        ProxyKind if !v.as_str().is_some_and(|s| PROXY_KINDS.contains(&s)) => {
            Some(one_of(PROXY_KINDS))
        }
        Strings => match v.as_array() {
            None => Some(invalid_type("array", Some(v))),
            Some(items) => {
                for (i, item) in items
                    .iter()
                    .enumerate()
                    .filter(|(_, item)| !item.is_string())
                {
                    issues.push(format!(
                        "{} at {path}[{i}]",
                        invalid_type("string", Some(item))
                    ));
                }
                None
            }
        },
        Record if !v.is_object() => Some(invalid_type("record", Some(v))),
        Noise => return noise(v, path, issues),
        _ => None,
    };
    if let Some(message) = message {
        issues.push(format!("{message} at {path}"));
    }
    v.clone()
}

/// `z.partialRecord(enum, z.union([z.boolean(), z.object({...})]))`: input key order is kept.
fn noise(v: &Value, path: &str, issues: &mut Vec<String>) -> Value {
    let Some(input) = v.as_object() else {
        issues.push(format!("{} at {path}", invalid_type("record", Some(v))));
        return Value::Null;
    };
    let mut out = Map::new();
    let mut unknown = Vec::new();
    for (key, value) in input {
        if !NOISE_VECTORS.contains(&key.as_str()) {
            unknown.push(js::quote(key));
            continue;
        }
        let parsed = match value {
            Value::Bool(_) => Some(value.clone()),
            Value::Object(block) => noise_block(block, &format!("{path}.{key}"), issues),
            _ => None,
        };
        match parsed {
            Some(parsed) => {
                out.insert(key.clone(), parsed);
            }
            None => issues.push(format!("Invalid input at {path}.{key}")),
        }
    }
    if !unknown.is_empty() {
        let s = if unknown.len() > 1 { "s" } else { "" };
        issues.push(format!(
            "Unrecognized key{s}: {} at {path}",
            unknown.join(", ")
        ));
    }
    Value::Object(out)
}

/// `None` for a type error, which fails both union options ("Invalid input"). A seed outside
/// the safe integers fails only the object option, so zod reports that issue itself.
fn noise_block(block: &Map<String, Value>, path: &str, issues: &mut Vec<String>) -> Option<Value> {
    let mut out = Map::new();
    let mut range = None;
    for key in ["enabled", "seed", "intensity", "max_offset"] {
        let Some(v) = block.get(key) else { continue };
        let ok = match key {
            "enabled" => v.is_boolean(),
            "seed" => v.as_f64().is_some_and(|n| {
                range = safe_int_range(n);
                n.fract() == 0.0
            }),
            _ => v.is_number(),
        };
        if !ok {
            return None;
        }
        out.insert(key.to_owned(), v.clone());
    }
    if let Some(message) = range {
        issues.push(format!("{message} at {path}.seed"));
    }
    Some(Value::Object(out))
}

/// zod's `.int()` accepts safe integers only.
fn safe_int_range(n: f64) -> Option<String> {
    const MAX: f64 = 9_007_199_254_740_991.0;
    if n > MAX {
        Some("Too big: expected int to be <=9007199254740991".to_owned())
    } else if n < -MAX {
        Some("Too small: expected int to be >=-9007199254740991".to_owned())
    } else {
        None
    }
}

// ---------- the launcher API ----------

const URI_COMPONENT: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'!')
    .remove(b'~')
    .remove(b'*')
    .remove(b'\'')
    .remove(b'(')
    .remove(b')');

fn encode(s: &str) -> String {
    utf8_percent_encode(s, URI_COMPONENT).to_string()
}

pub struct Api {
    pub base: String,
    pub token: String,
    pub http: reqwest::Client,
}

impl Api {
    pub fn from_env() -> Self {
        let base = env_or_user("SHARDX_API");
        let base = if base.is_empty() {
            "http://127.0.0.1:40325"
        } else {
            &base
        };
        Api {
            base: base.trim_end_matches('/').to_owned(),
            token: env_or_user("SHARDX_TOKEN"),
            // Node's fetch ignores HTTP_PROXY; so must this client.
            http: reqwest::Client::builder()
                .no_proxy()
                .build()
                .expect("an HTTP client without TLS always builds"),
        }
    }

    async fn call(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value, String> {
        let url = format!("{}{path}", self.base);
        let parsed =
            reqwest::Url::parse(&url).map_err(|_| format!("Failed to parse URL from {url}"))?;
        let mut req = self.http.request(method.clone(), parsed);
        if !self.token.is_empty() {
            req = req.header("Authorization", format!("Bearer {}", self.token));
        }
        if let Some(body) = &body {
            req = req
                .header("Content-Type", "application/json")
                .body(js::stringify(body, false));
        }
        let res = req.send().await.map_err(|_| "fetch failed".to_owned())?;
        let status = res.status().as_u16();
        let bytes = res.bytes().await.map_err(|_| "terminated".to_owned())?;
        let text = String::from_utf8_lossy(&bytes);
        let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
        let data = if text.is_empty() {
            Value::Null
        } else {
            js::parse(text).unwrap_or_else(|| Value::String(text.to_owned()))
        };
        if !(200..300).contains(&status) {
            let error = data
                .as_object()
                .and_then(|o| o.get("error"))
                .filter(|e| truthy(Some(e)));
            let msg = error.map_or_else(|| format!("HTTP {status}"), |e| js::string(Some(e)));
            return Err(format!("{method} {path} → {msg}"));
        }
        Ok(data)
    }

    async fn get(&self, path: &str) -> Result<Value, String> {
        self.call(Method::GET, path, None).await
    }

    /// Runs a validated tool call; `Ok` is what the Node tool passed to `text()`.
    pub async fn run(&self, tool: &str, a: Map<String, Value>) -> Result<Value, String> {
        let s = |k: &str| js::string(a.get(k));
        let pick = |keys: &[&'static str]| js::object(keys.iter().map(|&k| (k, a.get(k).cloned())));
        let body = Some(Value::Object(a.clone()));
        match tool {
            "health_check" => self.health().await,
            "startup_status" => self.get("/startup").await,
            "configure_startup" => {
                self.call(
                    Method::PUT,
                    "/startup",
                    Some(pick(&["enabled", "start_minimized"])),
                )
                .await
            }
            "list_profiles" => self.get("/profiles").await,
            "find_profile_by_name" => {
                let limit = a
                    .get("limit")
                    .and_then(Value::as_f64)
                    .map_or(10, |n| n as usize);
                self.find_profiles(&s("query"), truthy(a.get("exact")), limit)
                    .await
                    .map(Value::Array)
            }
            "ensure_profile_started" => self.ensure_started(&a).await,
            "get_profile" => self.get(&format!("/profiles/{}", s("id"))).await,
            "new_fingerprint" => self.get(&fingerprint_path(a.get("platform"))).await,
            "create_profile" => self.create_profile(&a).await,
            "create_temporary_profile" => {
                self.call(Method::POST, "/profiles/temporary", body).await
            }
            "edit_profile" => {
                let fields = a
                    .iter()
                    .filter(|(k, _)| *k != "id")
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                self.call(
                    Method::PATCH,
                    &format!("/profiles/{}", s("id")),
                    Some(Value::Object(fields)),
                )
                .await
            }
            "delete_profile" => {
                self.call(Method::DELETE, &format!("/profiles/{}", s("id")), None)
                    .await
            }
            "start_profile" => {
                let body = json!({ "headless": truthy(a.get("headless")) });
                let started = self
                    .call(
                        Method::POST,
                        &format!("/profiles/{}/start", s("id")),
                        Some(body),
                    )
                    .await?;
                Ok(redact_launch_instance_token(started))
            }
            "list_running" => self.get("/running").await,
            "list_fingerprints" => self.get("/fingerprints").await,
            "list_tags" => self.get("/tags").await,
            "save_tag" => self.call(Method::POST, "/tags", body).await,
            "delete_tag" => {
                self.call(
                    Method::DELETE,
                    &format!("/tags/{}", encode(&s("name"))),
                    None,
                )
                .await
            }
            "set_profile_tags" => {
                let path = format!("/profiles/{}/tags", encode(&s("id")));
                self.call(Method::PUT, &path, Some(pick(&["tags"]))).await
            }
            "list_folders" => self.get("/folders").await,
            "rename_folder" => {
                let path = format!("/folders/{}", encode(&s("folder")));
                self.call(Method::PATCH, &path, Some(pick(&["name"]))).await
            }
            "delete_folder" => {
                let delete = truthy(a.get("delete_profiles"));
                let path = format!("/folders/{}?delete_profiles={delete}", encode(&s("folder")));
                self.call(Method::DELETE, &path, None).await
            }
            "list_proxies" => self.get("/proxies").await,
            "add_proxy" => self.call(Method::POST, "/proxies", body).await,
            "delete_proxy" => {
                self.call(Method::DELETE, &format!("/proxies/{}", s("id")), None)
                    .await
            }
            "list_extensions" => self.get("/extensions").await,
            "add_extension" => self.call(Method::POST, "/extensions", body).await,
            "delete_extension" => {
                self.call(Method::DELETE, &format!("/extensions/{}", s("id")), None)
                    .await
            }
            "list_bookmarks" => self.get("/bookmarks").await,
            "save_bookmark" => self.call(Method::POST, "/bookmarks", body).await,
            "delete_bookmark" => {
                self.call(Method::DELETE, &format!("/bookmarks/{}", s("id")), None)
                    .await
            }
            "list_trash" => self.get("/trash").await,
            "restore_profile" => {
                self.call(Method::POST, &format!("/trash/{}/restore", s("id")), None)
                    .await
            }
            "purge_profile" => {
                self.call(Method::DELETE, &format!("/trash/{}", s("id")), None)
                    .await
            }
            "export_cookies" => self.get(&format!("/profiles/{}/cookies", s("id"))).await,
            "list_automation_projects" => self.get("/automation/projects").await,
            "get_automation_project" => {
                self.get(&format!(
                    "/automation/projects/{}",
                    encode(&s("project_id"))
                ))
                .await
            }
            _ => Err(format!("MCP error -32602: Tool {tool} not found")),
        }
    }

    async fn health(&self) -> Result<Value, String> {
        let health = self.get("/health").await?;
        let api = Value::String(self.base.clone());
        if self.token.is_empty() {
            return Ok(json!({
                "ok": false, "api": api, "launcher": health, "token_present": false, "authenticated": false,
            }));
        }
        // Node's Promise.all sends these concurrently, so the launcher sees them in any order.
        // Here they go one after another in the order index.js lists them; all three are sent
        // even when one fails, and the first failure in that order wins.
        let profiles = self.get("/profiles").await;
        let running = self.get("/running").await;
        let startup = self
            .get("/startup")
            .await
            .unwrap_or_else(|e| json!({ "available": false, "error": e }));
        let counted = profiles
            .and_then(|profiles| Ok((profiles, running?)))
            .and_then(|(profiles, running)| {
                Ok((js_length(&profiles)?, js_length(&running)?, startup))
            });
        Ok(match counted {
            Ok((profiles, running, startup)) => js::object([
                ("ok", Some(json!(true))),
                ("api", Some(api)),
                ("launcher", Some(health)),
                ("token_present", Some(json!(true))),
                ("authenticated", Some(json!(true))),
                ("profiles_count", profiles),
                ("running_count", running),
                ("startup", Some(startup)),
            ]),
            Err(error) => json!({
                "ok": false, "api": api, "launcher": health, "token_present": true, "authenticated": false,
                "error": error,
            }),
        })
    }

    async fn find_profiles(
        &self,
        query: &str,
        exact: bool,
        limit: usize,
    ) -> Result<Vec<Value>, String> {
        let profiles = match self.get("/profiles").await? {
            Value::Array(items) => items,
            Value::String(s) => s.chars().map(|c| Value::String(c.to_string())).collect(),
            _ => return Err("profiles is not iterable".to_owned()),
        };
        let mut matches = Vec::new();
        for profile in &profiles {
            if let Some(m) = match_profile(profile, query, exact)? {
                matches.push(profile_summary(profile, Some(m))?);
            }
            if matches.len() >= limit {
                break;
            }
        }
        Ok(matches)
    }

    async fn resolve_profile(&self, a: &Map<String, Value>) -> Result<Value, String> {
        if let Some(id) = a.get("profile_id").filter(|v| truthy(Some(v))) {
            return Ok(json!({ "id": id, "match": "id" }));
        }
        let query = a.get("profile_query").and_then(Value::as_str).unwrap_or("");
        let mut matches = self.find_profiles(query, truthy(a.get("exact")), 2).await?;
        if matches.len() != 1 {
            return Err(format!(
                "expected exactly 1 profile match, got {}",
                matches.len()
            ));
        }
        Ok(matches.remove(0))
    }

    async fn ensure_started(&self, a: &Map<String, Value>) -> Result<Value, String> {
        let profile = self.resolve_profile(a).await?;
        let id = prop(&profile, "id")?;
        let running = self.get("/running").await?;
        let items = match &running {
            Value::Array(items) => items,
            Value::Null => return Err("Cannot read properties of null (reading 'find')".to_owned()),
            _ => return Err("running.find is not a function".to_owned()),
        };
        let mut entry = None;
        for r in items {
            if js::strict_eq(prop(r, "profile_id")?, id) {
                entry = Some(r);
                break;
            }
        }
        let entry_cdp = entry.map(|e| prop(e, "cdp")).transpose()?.flatten();
        let (cdp, started) = if truthy(entry_cdp) {
            (
                entry_cdp.cloned(),
                truthy(entry.map(|e| prop(e, "started")).transpose()?.flatten()),
            )
        } else {
            let body = json!({ "headless": truthy(a.get("headless")) });
            let path = format!("/profiles/{}/start", js::string(id));
            let started = self.call(Method::POST, &path, Some(body)).await?;
            (prop(&started, "cdp")?.cloned(), true)
        };
        Ok(js::object([
            ("profile", Some(profile_summary(&profile, None)?)),
            ("running", Some(json!(true))),
            ("started", Some(json!(started))),
            ("cdp", cdp),
        ]))
    }

    async fn create_profile(&self, a: &Map<String, Value>) -> Result<Value, String> {
        let mut fingerprint = a.get("fingerprint").cloned();
        if !truthy(fingerprint.as_ref()) {
            let fp = self.get(&fingerprint_path(a.get("platform"))).await?;
            fingerprint = prop(&fp, "fingerprint")?.cloned();
        }
        if let Some(launch) = a.get("launch") {
            set_launch(&mut fingerprint, launch.clone())?;
        }
        let path = if truthy(a.get("folder")) {
            format!("/folders/{}/profiles", encode(&js::string(a.get("folder"))))
        } else {
            "/profiles".to_owned()
        };
        let mut body: Vec<_> = ["name", "notes", "proxy", "proxy_id", "color", "extensions"]
            .into_iter()
            .map(|k| (k, a.get(k).cloned()))
            .collect();
        body.push(("fingerprint", fingerprint));
        self.call(Method::POST, &path, Some(js::object(body))).await
    }
}

fn fingerprint_path(platform: Option<&Value>) -> String {
    match platform.and_then(Value::as_str) {
        Some(p) => format!("/fingerprint/new/{p}"),
        None => "/fingerprint/new".to_owned(),
    }
}

/// `fingerprint.launch = launch` in strict mode.
fn set_launch(fingerprint: &mut Option<Value>, launch: Value) -> Result<(), String> {
    let on = |kind: &str, v: &Value| {
        Err(format!(
            "Cannot create property 'launch' on {kind} '{}'",
            js::string(Some(v))
        ))
    };
    match fingerprint {
        None => Err("Cannot set properties of undefined (setting 'launch')".to_owned()),
        Some(Value::Null) => Err("Cannot set properties of null (setting 'launch')".to_owned()),
        Some(v @ Value::String(_)) => on("string", v),
        Some(v @ Value::Number(_)) => on("number", v),
        Some(v @ Value::Bool(_)) => on("boolean", v),
        // An array takes the property, and JSON.stringify leaves it out.
        Some(Value::Array(_)) => Ok(()),
        Some(Value::Object(o)) => {
            o.insert("launch".to_owned(), launch);
            Ok(())
        }
    }
}

/// `.length` as `profiles.length` reads it; `None` is `undefined`.
fn js_length(v: &Value) -> Result<Option<Value>, String> {
    match v {
        Value::Array(a) => Ok(Some(json!(a.len()))),
        Value::String(s) => Ok(Some(json!(js::utf16_len(s)))),
        Value::Null => Err("Cannot read properties of null (reading 'length')".to_owned()),
        _ => Ok(None),
    }
}

fn match_profile(
    profile: &Value,
    query: &str,
    exact: bool,
) -> Result<Option<&'static str>, String> {
    let q = js::trim(query).to_lowercase();
    if q.is_empty() {
        return Ok(None);
    }
    let field = |k| -> Result<String, String> {
        Ok(prop(profile, k)?
            .filter(|v| truthy(Some(v)))
            .map(|v| js::string(Some(v)))
            .unwrap_or_default())
    };
    let id = field("id")?;
    let lower = field("name")?.to_lowercase();
    Ok(if id == query {
        Some("id")
    } else if exact && lower == q {
        Some("name_exact")
    } else if !exact && lower.contains(&q) {
        Some("name")
    } else {
        None
    })
}

fn profile_summary(profile: &Value, m: Option<&'static str>) -> Result<Value, String> {
    let field = |k| prop(profile, k).map(|v| v.cloned());
    Ok(js::object([
        ("id", field("id")?),
        ("name", field("name")?),
        ("folder", field("folder")?),
        ("running", Some(json!(truthy(field("running")?.as_ref())))),
        ("cdp", field("cdp")?),
        ("match", m.map(|m| json!(m))),
    ]))
}

fn redact_launch_instance_token(started: Value) -> Value {
    match started {
        Value::Object(o) => Value::Object(
            o.into_iter()
                .filter(|(k, _)| k != "launch_instance_token")
                .collect(),
        ),
        v => v,
    }
}

/// `process.env[name] || <HKCU\Environment value>`, as mcp/index.js reads its settings.
fn env_or_user(name: &str) -> String {
    match std::env::var(name) {
        Ok(v) if !v.is_empty() => v,
        _ => user_env(name),
    }
}

#[cfg(windows)]
fn user_env(name: &str) -> String {
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let out = Command::new("reg")
        .args(["query", r"HKCU\Environment", "/v", name])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    match out {
        Ok(out) if out.status.success() => reg_value(&String::from_utf8_lossy(&out.stdout), name),
        _ => String::new(),
    }
}

#[cfg(not(windows))]
fn user_env(_name: &str) -> String {
    String::new()
}

/// The value column of `reg query` output: fields are separated by two or more spaces.
#[cfg_attr(
    all(not(windows), not(test)),
    expect(dead_code, reason = "only Windows reads the registry")
)]
fn reg_value(output: &str, name: &str) -> String {
    let Some(line) = output.lines().find(|l| l.trim().starts_with(name)) else {
        return String::new();
    };
    let line = line.trim();
    let mut fields = Vec::new();
    let mut start = 0;
    let mut chars = line.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if !c.is_whitespace() {
            continue;
        }
        let mut end = i + c.len_utf8();
        let mut run = 1;
        while let Some(&(j, d)) = chars.peek().filter(|(_, d)| d.is_whitespace()) {
            end = j + d.len_utf8();
            run += 1;
            chars.next();
        }
        if run >= 2 {
            fields.push(&line[start..i]);
            start = end;
        }
    }
    fields.push(&line[start..]);
    fields
        .get(2..)
        .map(|f| f.join(" "))
        .unwrap_or_default()
        .trim()
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(v: Value) -> Map<String, Value> {
        v.as_object().cloned().unwrap()
    }

    #[test]
    fn validation_words_issues_like_the_sdk() {
        let err = validate(
            "find_profile_by_name",
            &args(json!({"limit": 51, "exact": "y"})),
        )
        .unwrap_err();
        assert_eq!(
            err,
            "MCP error -32602: Input validation error: Invalid arguments for tool find_profile_by_name: \
             Invalid input: expected string, received undefined at query\n\
             Invalid input: expected boolean, received string at exact\n\
             Too big: expected number to be <=50 at limit"
        );
        let err = validate(
            "create_profile",
            &args(json!({"extensions": ["a", 3], "platform": 1})),
        )
        .unwrap_err();
        assert!(err.ends_with(
            "Invalid option: expected one of \"Windows\"|\"macOS\"|\"Linux\" at platform\n\
             Invalid input: expected string, received number at extensions[1]"
        ));
    }

    #[test]
    fn validation_keeps_shape_order_and_drops_unknown_keys() {
        let out = validate(
            "edit_profile",
            &args(json!({"notes": "n", "x": 1, "id": "p", "name": "m"})),
        )
        .unwrap();
        assert_eq!(
            Value::Object(out),
            json!({"id": "p", "name": "m", "notes": "n"})
        );
        let noise =
            json!({"noise": {"webgl": {"seed": 3, "x": 1, "enabled": true}, "canvas": true}});
        let out = validate("create_temporary_profile", &args(noise)).unwrap();
        assert_eq!(
            js::stringify(&Value::Object(out), false),
            r#"{"noise":{"webgl":{"enabled":true,"seed":3},"canvas":true}}"#
        );
        let err = validate(
            "create_temporary_profile",
            &args(json!({"noise": {"a": 1, "audio": {"seed": 0.5}, "b": 2}})),
        );
        assert!(
            err.unwrap_err().ends_with(
                "Invalid input at noise.audio\nUnrecognized keys: \"a\", \"b\" at noise"
            )
        );
    }

    #[test]
    fn matching_follows_index_js() {
        let p = json!({"id": 42, "name": "Ñandú ΣΟΦΟΣ"});
        assert_eq!(match_profile(&p, "42", false), Ok(Some("id")));
        assert_eq!(match_profile(&p, " σοφος\u{feff}", false), Ok(Some("name")));
        assert_eq!(
            match_profile(&p, "ñandú σοφος", true),
            Ok(Some("name_exact"))
        );
        assert_eq!(match_profile(&p, " \t", false), Ok(None));
        assert!(match_profile(&Value::Null, "a", false).is_err());
        assert_eq!(match_profile(&Value::Null, "  ", false), Ok(None));
    }

    #[test]
    fn launch_on_primitives_throws_like_strict_mode() {
        let set = |fp: Option<Value>| set_launch(&mut fp.clone(), json!({}));
        assert_eq!(
            set(Some(json!("abc"))),
            Err("Cannot create property 'launch' on string 'abc'".into())
        );
        assert_eq!(
            set(Some(json!(1.0))),
            Err("Cannot create property 'launch' on number '1'".into())
        );
        assert_eq!(
            set(None),
            Err("Cannot set properties of undefined (setting 'launch')".into())
        );
        assert_eq!(set(Some(json!([1]))), Ok(()));
    }

    #[test]
    fn helpers() {
        assert_eq!(encode("a/b c&d?é!*'()~"), "a%2Fb%20c%26d%3F%C3%A9!*'()~");
        assert_eq!(
            reg_value(
                "\r\nHKEY_CURRENT_USER\\Environment\r\n    SHARDX_TOKEN    REG_SZ    abc  def\r\n",
                "SHARDX_TOKEN"
            ),
            "abc def"
        );
        assert_eq!(reg_value("nothing", "X"), "");
        assert_eq!(js_length(&json!("a😀")), Ok(Some(json!(3))));
        assert!(js_length(&Value::Null).is_err());
    }
}

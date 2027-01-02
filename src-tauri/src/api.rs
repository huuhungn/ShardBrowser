// Local automation HTTP API (axum) for ShardX Launcher.
// 127.0.0.1:<api_port>; every endpoint except /health requires Bearer JWT (HS256).

use std::sync::{OnceLock, RwLock};

use axum::{
    extract::{DefaultBodyLimit, Path, Query, Request},
    http::{header::AUTHORIZATION, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{delete, get, patch, post, put},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

// ---- API listener status (actual runtime state, not just saved settings) ----

#[derive(Debug, Clone, Default, Serialize)]
pub struct ApiRuntimeStatus {
    /// Whether this process attempted to start the API from startup settings.
    pub enabled: bool,
    /// Port this process attempted to bind, when enabled.
    pub port: Option<u16>,
    /// True only after TcpListener::bind has succeeded and until serve exits.
    pub running: bool,
    /// Last bind/serve failure, safe to show in Settings.
    pub error: Option<String>,
}

fn runtime_status_cell() -> &'static RwLock<ApiRuntimeStatus> {
    static STATUS: OnceLock<RwLock<ApiRuntimeStatus>> = OnceLock::new();
    STATUS.get_or_init(|| RwLock::new(ApiRuntimeStatus::default()))
}

fn publish_runtime_status(status: ApiRuntimeStatus) {
    if let Ok(mut current) = runtime_status_cell().write() {
        *current = status;
    }
    crate::notify_store_changed("settings");
}

pub fn runtime_status() -> ApiRuntimeStatus {
    runtime_status_cell()
        .read()
        .map(|status| status.clone())
        .unwrap_or_default()
}

pub fn mark_disabled() {
    publish_runtime_status(ApiRuntimeStatus::default());
}

// ---- HS256 secret (process-global so live rotation invalidates old tokens) ----

fn secret_cell() -> &'static RwLock<String> {
    static SECRET: OnceLock<RwLock<String>> = OnceLock::new();
    SECRET.get_or_init(|| RwLock::new(String::new()))
}

/// Install/replace the signing secret.
pub fn set_secret(s: &str) {
    if let Ok(mut g) = secret_cell().write() {
        *g = s.to_string();
    }
}

fn read_secret() -> String {
    secret_cell().read().map(|g| g.clone()).unwrap_or_default()
}

// ---- JWT ----

#[derive(serde::Serialize, serde::Deserialize)]
struct Claims {
    sub: String,
    iat: u64,
    exp: u64,
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn mint(secret: &str, ttl_secs: u64) -> Result<String, String> {
    use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
    let now = unix_now();
    let claims = Claims {
        sub: "shardx-api".into(),
        iat: now,
        exp: now.saturating_add(ttl_secs),
    };
    encode(
        &Header::new(Algorithm::HS256),
        &claims,
        &EncodingKey::from_secret(secret.as_bytes()),
    )
    .map_err(|e| e.to_string())
}

fn verify(secret: &str, token: &str) -> bool {
    use jsonwebtoken::{decode, Algorithm, DecodingKey, Validation};
    decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret.as_bytes()),
        &Validation::new(Algorithm::HS256),
    )
    .is_ok()
}

/// 10-year token shown in Settings UI.
pub fn long_lived_token(secret: &str) -> Result<String, String> {
    mint(secret, 60 * 60 * 24 * 365 * 10)
}

// ---- error type ----

#[derive(Debug)]
struct ApiError(StatusCode, String);

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        // Commands shared with the interface answer in error codes, because a
        // toast has to be translated. A script author reading this JSON has no
        // dictionary, so resolve the marker back to the English this API has
        // always returned.
        let message = crate::errcode::resolve_to_english(&self.1);
        // The one refusal a script can act on by retrying with a flag.
        if crate::errcode::has_code(&self.1, "launch.exitIpIsRealIp") {
            return (
                self.0,
                Json(json!({ "error": message, "code": "launch.exitIpIsRealIp" })),
            )
                .into_response();
        }
        (self.0, Json(json!({ "error": message }))).into_response()
    }
}

fn err(code: StatusCode, msg: impl Into<String>) -> ApiError {
    ApiError(code, msg.into())
}

/// The answer does not repeat the text: it may hold a password.
fn read_proxy(text: &str) -> Result<crate::proxy::ProxyEntry, ApiError> {
    crate::proxy::parse_single(text).ok_or_else(|| {
        err(
            StatusCode::BAD_REQUEST,
            "unparseable proxy: expected scheme://user:pass@host:port or host:port:user:pass",
        )
    })
}

fn profile_api_error(error: anyhow::Error, fallback: StatusCode) -> ApiError {
    let status = match crate::profile::profile_error_kind(&error) {
        Some(
            crate::profile::ProfileErrorKind::Running | crate::profile::ProfileErrorKind::Busy,
        ) => StatusCode::CONFLICT,
        Some(
            crate::profile::ProfileErrorKind::InvalidName
            | crate::profile::ProfileErrorKind::NameConflict,
        ) => StatusCode::BAD_REQUEST,
        // The profile is fine; this engine cannot start it, which is a state to change, not a bad request.
        None if crate::errcode::has_code(&format!("{error:#}"), "launch.linuxProxyEngineCrash")
            || crate::errcode::has_code(&format!("{error:#}"), "launch.exitIpIsRealIp") =>
        {
            StatusCode::CONFLICT
        }
        None => fallback,
    };
    err(status, error.to_string())
}

type ApiResult = Result<Json<Value>, ApiError>;

// ---- auth middleware ----

async fn auth(req: Request, next: Next) -> Result<Response, StatusCode> {
    let secret = read_secret();
    let ok = req
        .headers()
        .get(AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| {
            h.strip_prefix("Bearer ")
                .or_else(|| h.strip_prefix("bearer "))
        })
        .map(|t| verify(&secret, t.trim()))
        .unwrap_or(false);
    if ok {
        // A move of the data root deletes the old root when it ends, so a
        // write landing there meanwhile is lost.
        if !req.method().is_safe() && crate::migrate::in_progress() {
            return Ok(err(
                StatusCode::CONFLICT,
                crate::errcode::code("profile.beingMovedRetry"),
            )
            .into_response());
        }
        Ok(next.run(req).await)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

// ---- handlers ----

async fn health() -> Json<Value> {
    Json(json!({
        "ok": true,
        "name": "shardx-launcher",
        "version": env!("CARGO_PKG_VERSION"),
        "capabilities": ["launch-instance-ownership-v1"],
    }))
}

#[derive(Debug, Deserialize)]
struct StartupConfigReq {
    enabled: bool,
    start_minimized: Option<bool>,
}

fn startup_app() -> Result<&'static tauri::AppHandle, ApiError> {
    crate::app_handle().ok_or_else(|| {
        err(
            StatusCode::SERVICE_UNAVAILABLE,
            "launcher startup manager is not initialized",
        )
    })
}

async fn get_startup() -> ApiResult {
    let status = crate::startup::status(startup_app()?)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(serde_json::to_value(status).unwrap_or(Value::Null)))
}

async fn configure_startup(Json(body): Json<StartupConfigReq>) -> ApiResult {
    let app = startup_app()?;
    let mut configured = crate::settings::load()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    configured.launch_at_login = body.enabled;
    if let Some(start_minimized) = body.start_minimized {
        configured.start_minimized = start_minimized;
    }
    crate::startup::configure(app, &configured)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    crate::notify_store_changed("settings");

    let status =
        crate::startup::status(app).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e))?;
    Ok(Json(serde_json::to_value(status).unwrap_or(Value::Null)))
}

async fn list_profiles() -> ApiResult {
    let metas = crate::profile::list_all()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let running = crate::process::Tracker::shared().running();
    let by_id: std::collections::HashMap<String, crate::process::RunningProfile> = running
        .into_iter()
        .map(|r| (r.profile_id.clone(), r))
        .collect();
    let out: Vec<Value> = metas
        .into_iter()
        .map(|m| {
            let r = by_id.get(&m.id);
            json!({
                "id": m.id,
                "name": m.name,
                "notes": m.notes,
                "proxy_id": m.proxy_id,
                "last_launched_at": m.last_launched_at,
                "created_at": m.created_at,
                "pinned": m.pinned,
                "folder": m.folder,
                "tags": m.tags,
                "color": m.color,
                "extensions": m.extensions,
                "running": r.is_some(),
                "pid": r.map(|x| x.pid),
                "cdp": r.and_then(|x| x.cdp.clone()),
                "verification": r.and_then(|x| x.verification.clone()),
            })
        })
        .collect();
    Ok(Json(json!(out)))
}

/// The stored profile as the API shows it: what the last launch resolved sits
/// beside the config as `last_launch` (null before the first launch), not
/// inside `_meta`.
fn stored_view(mut stored: crate::profile::StoredProfile) -> Result<Value, serde_json::Error> {
    let last_launch = stored.meta.last_launch.take();
    let mut val = serde_json::to_value(stored)?;
    if let Some(obj) = val.as_object_mut() {
        obj.insert("last_launch".into(), serde_json::to_value(last_launch)?);
    }
    Ok(val)
}

async fn get_profile(Path(id): Path<String>) -> ApiResult {
    let stored =
        crate::profile::load_raw(&id).map_err(|e| err(StatusCode::NOT_FOUND, e.to_string()))?;
    let mut val =
        stored_view(stored).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    if let Some(cdp) = crate::process::Tracker::shared().cdp(&id) {
        if let Some(obj) = val.as_object_mut() {
            obj.insert("running".into(), json!(true));
            obj.insert(
                "cdp".into(),
                serde_json::to_value(cdp).unwrap_or(Value::Null),
            );
        }
    }
    Ok(Json(val))
}

// ---- get-new-fingerprint ----

/// Uniquified fingerprint without persisting; create-profile stores verbatim.
async fn new_fingerprint() -> ApiResult {
    new_fingerprint_impl(None).await
}

async fn new_fingerprint_for(Path(platform): Path<String>) -> ApiResult {
    new_fingerprint_impl(Some(platform)).await
}

async fn new_fingerprint_impl(platform: Option<String>) -> ApiResult {
    let fid = random_fingerprint_for(platform.as_deref())?;
    let mut cfg = crate::build_fingerprint_config(crate::main_window().as_ref(), &fid)
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    cfg.remove("_meta");
    Ok(Json(json!({ "fingerprint": cfg })))
}

// ---- create-profile ----

#[derive(Deserialize)]
struct CreateReq {
    name: Option<String>,
    notes: Option<String>,
    proxy_id: Option<String>,
    /// Proxy string: added to store + full-tested, bound by id.
    proxy: Option<String>,
    folder: Option<String>,
    /// Icon and omnibox-pill accent, `#rrggbb`. Omitted = derived from the name.
    color: Option<String>,
    /// Extension-library ids to load at launch (`GET /extensions`).
    extensions: Option<Vec<String>>,
    /// Tag names; normalized and matched to existing tags case-insensitively.
    tags: Option<Vec<String>>,
    fingerprint: Value,
    launch: Option<Value>,
    /// Reserved for backward-compatible error reporting; not implemented.
    custom_fonts: Option<Value>,
}

fn reject_unavailable_custom_fonts(
    cfg: &Map<String, Value>,
    custom_fonts: &Option<Value>,
) -> Result<(), String> {
    if custom_fonts.is_some() || cfg.contains_key("custom_fonts") {
        return Err(
            "custom fonts are not available: browser-engine coherence has not been verified".into(),
        );
    }
    Ok(())
}

fn validated_api_fingerprint(
    fingerprint: &Value,
    custom_fonts: &Option<Value>,
) -> Result<Map<String, Value>, String> {
    let mut cfg = fingerprint
        .as_object()
        .cloned()
        .ok_or_else(|| "`fingerprint` must be an object".to_string())?;
    cfg.remove("_meta");
    reject_unavailable_custom_fonts(&cfg, custom_fonts)?;
    Ok(cfg)
}

/// Persist verbatim (enrich=false); proxy_id binds, proxy string upserts+tests.
async fn persist_created(folder_override: Option<String>, body: CreateReq) -> ApiResult {
    let _claim = crate::profile::begin_profile_creation(&crate::errcode::code(
        "profile.actionCreateProfile",
    ))
    .map_err(|error| profile_api_error(error, StatusCode::INTERNAL_SERVER_ERROR))?;
    let mut cfg = validated_api_fingerprint(&body.fingerprint, &body.custom_fonts)
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    if let Some(n) = body.name.as_ref() {
        cfg.insert("name".into(), json!(n));
    }
    if let Some(n) = body.notes.as_ref() {
        cfg.insert("notes".into(), json!(n));
    }
    let normalized_name = crate::profile::validate_profile_name_for_mutation(
        cfg.get("name").and_then(Value::as_str).unwrap_or_default(),
        None,
    )
    .map_err(|error| profile_api_error(error, StatusCode::BAD_REQUEST))?;
    cfg.insert("name".into(), json!(normalized_name));
    apply_temp_object_override(&mut cfg, "launch", body.launch)
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;

    let folder = folder_override.or(body.folder).unwrap_or_default();
    let mut meta = json!({ "id": "", "folder": folder });
    if let Some(c) = body.color.as_ref().filter(|c| !c.is_empty()) {
        meta["color"] = json!(c);
    }
    if let Some(ids) = body.extensions.as_ref() {
        validate_extension_ids(ids)?;
        meta["extensions"] = json!(ids);
    }
    // save_raw normalizes a new profile's tags.
    if let Some(tags) = body.tags.as_ref() {
        meta["tags"] = json!(tags);
    }
    if let Some(pid) = body.proxy_id.as_ref() {
        meta["proxy_id"] = json!(pid);
    } else if let Some(pstr) = body.proxy.as_ref() {
        let entry = read_proxy(pstr)?;
        let stored = crate::proxy::upsert_dedup(entry)
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        // Best-effort full test (UDP + geo); launch re-probes UDP live anyway.
        let _ = crate::proxy::full_test(&stored).await;
        meta["proxy_id"] = json!(stored.id);
        crate::notify_store_changed("proxies");
    }
    crate::ensure_default_noise(&mut cfg);
    cfg.insert("_meta".into(), meta);

    let pm = crate::persist_profile_core_claimed(
        crate::main_window().as_ref(),
        Value::Object(cfg),
        false,
    )
    .map_err(|error| profile_api_error(error, StatusCode::BAD_REQUEST))?;
    crate::notify_store_changed("profiles");
    Ok(Json(serde_json::to_value(pm).unwrap_or(Value::Null)))
}

async fn create_profile(Json(body): Json<CreateReq>) -> ApiResult {
    persist_created(None, body).await
}

async fn create_profile_in_folder(
    Path(folder): Path<String>,
    Json(body): Json<CreateReq>,
) -> ApiResult {
    persist_created(Some(folder), body).await
}

// ---- temporary profiles ----

#[derive(Deserialize)]
struct TempReq {
    fingerprint_id: Option<String>,
    platform: Option<String>,
    /// Inline proxy (not stored).
    proxy: Option<String>,
    /// Optional per-vector noise override, e.g.
    /// `{ "canvas": { "enabled": true, "seed": 0 } }`.
    noise: Option<Value>,
    /// Optional safe launch customizations, e.g.
    /// `{ "args": ["--mute-audio"], "extension_dirs": ["C:\\ext"] }`.
    launch: Option<Value>,
    /// Reserved for backward-compatible error reporting; not implemented.
    custom_fonts: Option<Value>,
    name: Option<String>,
    folder: Option<String>,
}

fn apply_temp_object_override(
    cfg: &mut Map<String, Value>,
    key: &str,
    value: Option<Value>,
) -> Result<(), String> {
    let Some(value) = value else {
        return Ok(());
    };
    if !value.is_object() {
        return Err(format!("`{key}` must be an object"));
    }
    cfg.insert(key.into(), value);
    Ok(())
}

fn apply_temp_noise_override(
    cfg: &mut Map<String, Value>,
    noise: Option<Value>,
) -> Result<(), String> {
    apply_temp_object_override(cfg, "noise", noise)
}

#[cfg(test)]
mod temp_profile_tests {
    use super::{apply_temp_noise_override, apply_temp_object_override};
    use serde_json::{json, Map, Value};

    #[test]
    fn temporary_profile_accepts_noise_override() {
        let mut cfg = Map::<String, Value>::new();

        apply_temp_noise_override(
            &mut cfg,
            Some(json!({ "canvas": { "enabled": true, "seed": 0 } })),
        )
        .unwrap();

        assert_eq!(cfg["noise"]["canvas"]["enabled"].as_bool(), Some(true));
    }

    #[test]
    fn temporary_profile_rejects_non_object_noise() {
        let mut cfg = Map::<String, Value>::new();

        assert!(apply_temp_noise_override(&mut cfg, Some(json!(true))).is_err());
    }

    #[test]
    fn temporary_profile_accepts_launch_object() {
        let mut cfg = Map::<String, Value>::new();

        apply_temp_object_override(
            &mut cfg,
            "launch",
            Some(json!({ "args": ["--mute-audio"] })),
        )
        .unwrap();

        assert_eq!(cfg["launch"]["args"][0].as_str(), Some("--mute-audio"));
    }

    #[test]
    fn profile_creation_rejects_unverified_custom_fonts() {
        let mut cfg = Map::<String, Value>::new();
        cfg.insert("custom_fonts".into(), json!({ "mode": "append" }));

        assert!(super::reject_unavailable_custom_fonts(&cfg, &None).is_err());
        assert!(super::reject_unavailable_custom_fonts(
            &Map::new(),
            &Some(json!({ "mode": "append" })),
        )
        .is_err());
    }

    #[test]
    fn api_fingerprint_validation_rejects_custom_fonts_on_edit() {
        let fingerprint = json!({
            "_meta": { "id": "fixture" },
            "custom_fonts": { "mode": "append" }
        });

        assert!(super::validated_api_fingerprint(&fingerprint, &None).is_err());
        let accepted =
            super::validated_api_fingerprint(&json!({ "name": "fixture" }), &None).unwrap();
        assert!(!accepted.contains_key("_meta"));
    }

    #[test]
    fn profile_validation_errors_map_to_actionable_http_statuses() {
        // Takes the process-wide lifecycle claim; serialize with the other
        // tests that do the same or the Busy assertion below races.
        let _lifecycle = crate::profile::lifecycle_test_guard();
        let invalid = crate::profile::normalize_profile_name("bad/name").unwrap_err();
        assert_eq!(
            super::profile_api_error(invalid, axum::http::StatusCode::INTERNAL_SERVER_ERROR).0,
            axum::http::StatusCode::BAD_REQUEST
        );

        let claim = crate::profile::begin_user_mutation(
            ["api-profile-busy-status-test"],
            &crate::errcode::code("profile.actionEditProfile"),
        )
        .unwrap();
        let busy = crate::profile::begin_user_mutation(
            ["api-profile-busy-status-test"],
            &crate::errcode::code("profile.actionEditProfile"),
        )
        .unwrap_err();
        assert_eq!(
            super::profile_api_error(busy, axum::http::StatusCode::INTERNAL_SERVER_ERROR).0,
            axum::http::StatusCode::CONFLICT
        );
        drop(claim);
    }

    #[test]
    fn the_linux_proxy_engine_block_answers_conflict() {
        let blocked = anyhow::anyhow!(crate::errcode::code("launch.linuxProxyEngineCrash"));
        assert_eq!(
            super::profile_api_error(blocked, axum::http::StatusCode::INTERNAL_SERVER_ERROR).0,
            axum::http::StatusCode::CONFLICT
        );
    }

    #[test]
    fn allow_real_ip_accepts_the_usual_spellings() {
        let query = |v: &str| {
            axum::extract::Query::<super::StartQuery>::try_from_uri(
                &format!("http://x/?allow_real_ip={v}").parse().unwrap(),
            )
            .map(|q| q.0.allow_real_ip)
        };
        for yes in ["true", "TRUE", "1", "yes", "Yes"] {
            assert!(query(yes).unwrap(), "{yes}");
        }
        for no in ["false", "False", "0", "no", "NO"] {
            assert!(!query(no).unwrap(), "{no}");
        }
        assert!(query("maybe").is_err());
        let body: super::StartReq = serde_json::from_str(r#"{"allow_real_ip": true}"#).unwrap();
        assert!(body.allow_real_ip);
        let body: super::StartReq = serde_json::from_str(r#"{"allow_real_ip": "yes"}"#).unwrap();
        assert!(body.allow_real_ip);
        let body: super::StartReq = serde_json::from_str(r#"{"allow_real_ip": 0}"#).unwrap();
        assert!(!body.allow_real_ip);
    }

    #[test]
    fn the_exit_ip_guard_answers_conflict_and_the_spec_names_the_override() {
        let blocked = anyhow::anyhow!(crate::errcode::code_with(
            "launch.exitIpIsRealIp",
            &[("ip", "203.0.113.9")]
        ));
        assert_eq!(
            super::profile_api_error(blocked, axum::http::StatusCode::INTERNAL_SERVER_ERROR).0,
            axum::http::StatusCode::CONFLICT
        );
        let spec = include_str!("../../openapi.yaml").replace("\r\n", "\n");
        let start = operation_block(
            &spec,
            "  /profiles/{id}/start:\n",
            "  /profiles/{id}/stop:\n",
        );
        assert!(start.contains("allow_real_ip"));
        assert!(start.contains("launch.exitIpIsRealIp"));
    }

    fn operation_block<'a>(spec: &'a str, start: &str, end: &str) -> &'a str {
        let start_index = spec.find(start).expect("OpenAPI operation start");
        let rest = &spec[start_index..];
        let end_index = rest.find(end).expect("OpenAPI operation end");
        &rest[..end_index]
    }

    #[test]
    fn openapi_documents_profile_validation_and_lifecycle_conflicts() {
        let spec = include_str!("../../openapi.yaml").replace("\r\n", "\n");
        for (start, end) in [
            ("  /profiles:\n", "  /profiles/temporary:\n"),
            ("  /profiles/temporary:\n", "  /profiles/{id}:\n"),
            ("  /profiles/{id}:\n", "  /profiles/{id}/start:\n"),
            ("  /profiles/{id}/start:\n", "  /profiles/{id}/stop:\n"),
            ("  /folders/{folder}:\n", "  /folders/{folder}/profiles:\n"),
            ("  /folders/{folder}/profiles:\n", "  /fingerprints:\n"),
        ] {
            let operation = operation_block(&spec, start, end);
            assert!(operation.contains("\"409\":"), "missing 409 for {start}");
        }

        for (start, end) in [
            ("  /profiles:\n", "  /profiles/temporary:\n"),
            ("  /profiles/temporary:\n", "  /profiles/{id}:\n"),
            ("  /profiles/{id}:\n", "  /profiles/{id}/start:\n"),
            ("  /folders/{folder}/profiles:\n", "  /fingerprints:\n"),
        ] {
            let operation = operation_block(&spec, start, end);
            assert!(operation.contains("\"400\":"), "missing 400 for {start}");
        }
    }

    #[test]
    fn openapi_documents_the_last_launch_of_a_profile() {
        let spec = include_str!("../../openapi.yaml").replace("\r\n", "\n");
        let get = operation_block(&spec, "  /profiles/{id}:\n", "  /profiles/{id}/start:\n");
        assert!(get.contains("last_launch"));
        let schema = operation_block(&spec, "    LastLaunch:\n", "    CdpInfo:\n");
        for field in [
            "resolved_at",
            "source",
            "timezone",
            "locale",
            "icu_locale",
            "languages",
            "voices",
            "latitude",
            "longitude",
            "exit_ip",
            "exit_country",
            "proxy_id",
        ] {
            assert!(
                schema.contains(&format!("{field}:")),
                "LastLaunch lacks {field}"
            );
        }
    }

    #[test]
    fn openapi_documents_exact_launch_instance_ownership_without_exposing_running_tokens() {
        let spec = include_str!("../../openapi.yaml").replace("\r\n", "\n");
        let start = operation_block(
            &spec,
            "  /profiles/{id}/start:\n",
            "  /profiles/{id}/stop:\n",
        );
        assert!(start.contains("launch_instance_token:"));

        let health = operation_block(&spec, "  /health:\n", "  /startup:\n");
        assert!(health.contains("capabilities:"));
        assert!(health.contains("launch-instance-ownership-v1"));

        let pid_guard = operation_block(
            &spec,
            "  /profiles/{id}/stop-if-pid/{expected_pid}:\n",
            "  /profiles/{id}/stop-if-launch-instance:\n",
        );
        assert!(pid_guard.contains("legacy PID guard"));
        assert!(pid_guard.contains("cannot distinguish a"));
        assert!(pid_guard.contains("deprecated: true"));
        assert!(pid_guard.contains("\"410\":"));

        let launch_guard = operation_block(
            &spec,
            "  /profiles/{id}/stop-if-launch-instance:\n",
            "  /profiles/{id}/cookies:\n",
        );
        assert!(launch_guard.contains("requestBody:"));
        assert!(launch_guard.contains("required: [expected_pid, launch_instance_token]"));
        assert!(launch_guard.contains("\"400\":"));
        assert!(launch_guard.contains("\"409\":"));

        let running = operation_block(&spec, "    RunningProfile:\n", "    LibraryEntry:\n");
        assert!(!running.contains("launch_instance_token"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn legacy_pid_stop_is_fail_closed() {
        let error = super::stop_profile_if_pid(axum::extract::Path(("profile-1".into(), 111)))
            .await
            .expect_err("legacy PID-only ownership must be disabled");

        assert_eq!(error.0, axum::http::StatusCode::GONE);
    }
}

/// Temporary profile (hidden, auto-deleted on close); pair with /start.
async fn create_temporary(Json(body): Json<TempReq>) -> ApiResult {
    let _claim = crate::profile::begin_profile_creation(&crate::errcode::code(
        "profile.actionCreateTempProfile",
    ))
    .map_err(|error| profile_api_error(error, StatusCode::INTERNAL_SERVER_ERROR))?;
    let fid = match body.fingerprint_id {
        Some(f) => f,
        None => random_fingerprint_for(body.platform.as_deref())?,
    };
    let mut cfg = crate::build_fingerprint_config(crate::main_window().as_ref(), &fid)
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    cfg.remove("_meta");
    reject_unavailable_custom_fonts(&cfg, &body.custom_fonts)
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    if let Some(n) = body.name.as_ref() {
        cfg.insert("name".into(), json!(n));
    }
    let normalized_name = crate::profile::validate_profile_name_for_mutation(
        cfg.get("name").and_then(Value::as_str).unwrap_or_default(),
        None,
    )
    .map_err(|error| profile_api_error(error, StatusCode::BAD_REQUEST))?;
    cfg.insert("name".into(), json!(normalized_name));
    crate::ensure_default_noise(&mut cfg);
    apply_temp_noise_override(&mut cfg, body.noise).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    apply_temp_object_override(&mut cfg, "launch", body.launch)
        .map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
    let mut meta =
        json!({ "id": "", "folder": body.folder.unwrap_or_default(), "temporary": true });
    if let Some(pstr) = body.proxy.as_ref() {
        let entry = read_proxy(pstr)?;
        meta["inline_proxy"] = serde_json::to_value(entry).unwrap_or(Value::Null);
    }
    cfg.insert("_meta".into(), meta);

    let pm = crate::persist_profile_core_claimed(
        crate::main_window().as_ref(),
        Value::Object(cfg),
        false,
    )
    .map_err(|error| profile_api_error(error, StatusCode::BAD_REQUEST))?;
    Ok(Json(json!({
        "id": pm.id,
        "name": pm.name,
        "fingerprint_id": fid,
        "temporary": true,
        "proxy_inline": body.proxy.is_some(),
    })))
}

/// Into the trash, like the UI's delete. Temporary profiles are torn down by
/// the Tracker and never reach it.
async fn delete_profile(Path(id): Path<String>) -> ApiResult {
    let _claim = crate::profile::begin_user_mutation(
        [&id],
        &crate::errcode::code("profile.actionDeleteProfile"),
    )
    .map_err(|error| profile_api_error(error, StatusCode::INTERNAL_SERVER_ERROR))?;
    crate::trash::move_to_trash(&id)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::notify_store_changed("profiles");
    Ok(Json(json!({ "deleted": true, "id": id, "trashed": true })))
}

/// The most copies one request makes, as in the "Make several copies" dialog.
const MAX_COPIES: usize = 100;

#[derive(Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
struct CloneReq {
    /// One copy per name; none makes one copy named "<name> (copy)".
    names: Vec<String>,
    /// The proxy of each copy, in the order of `names`; "" is no proxy.
    /// Left out, every copy keeps the proxy of the original.
    proxy_ids: Option<Vec<String>>,
}

/// Copies a profile. Each copy draws its own hardware and noise seeds, and
/// starts without the cookies and the data of the original.
async fn clone_profile_ep(Path(id): Path<String>, body: axum::body::Bytes) -> ApiResult {
    let bad = |msg: String| err(StatusCode::BAD_REQUEST, msg);
    // The body is optional, but a wrong one must not count as none.
    let CloneReq { names, proxy_ids } = if body.is_empty() {
        CloneReq::default()
    } else {
        serde_json::from_slice(&body).map_err(|e| bad(format!("invalid body: {e}")))?
    };
    if names.len() > MAX_COPIES {
        return Err(bad(format!(
            "at most {MAX_COPIES} copies in one request, got {}",
            names.len()
        )));
    }
    if proxy_ids.as_ref().is_some_and(|p| p.len() != names.len()) {
        return Err(bad("`proxy_ids` needs one id per name".into()));
    }
    // Each copy is a write to disk.
    let made = tokio::task::spawn_blocking(move || {
        let source =
            crate::profile::load_raw(&id).map_err(|e| err(StatusCode::NOT_FOUND, e.to_string()))?;
        let _claim = crate::profile::begin_clone_mutation(&id)
            .map_err(|e| profile_api_error(e, StatusCode::INTERNAL_SERVER_ERROR))?;
        // Its copies would be hidden and deleted with their browser, as it is.
        if source.meta.temporary {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "a temporary profile cannot be copied",
            ));
        }
        if names.is_empty() {
            return crate::profile::clone_profile(&id)
                .map(|copy| vec![copy])
                .map_err(|e| profile_api_error(e, StatusCode::INTERNAL_SERVER_ERROR));
        }
        if let Some(wanted) = &proxy_ids {
            let known = crate::proxy::list()
                .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
            let missing = wanted
                .iter()
                .find(|w| !w.is_empty() && !known.iter().any(|p| p.id == **w));
            if let Some(id) = missing {
                return Err(err(StatusCode::BAD_REQUEST, format!("no such proxy: {id}")));
            }
        }
        let own = source.meta.proxy_id.unwrap_or_default();
        let proxies = proxy_ids.unwrap_or_else(|| vec![own; names.len()]);
        let targets = names
            .into_iter()
            .zip(proxies)
            .map(|(name, proxy)| crate::profile::CloneTarget {
                name,
                proxy_id: (!proxy.is_empty()).then_some(proxy),
            })
            .collect();
        crate::profile::clone_many(&id, targets).map_err(|e| {
            let taken = crate::errcode::has_code(&e.to_string(), "profile.copiesProxyTaken");
            let fallback = if taken {
                StatusCode::CONFLICT
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            profile_api_error(e, fallback)
        })
    })
    .await
    .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))??;
    crate::notify_store_changed("profiles");
    let copies: Vec<Value> = made
        .into_iter()
        .map(|c| json!({ "id": c.id, "name": c.name, "proxy_id": c.proxy_id }))
        .collect();
    Ok(Json(json!({ "copies": copies })))
}

#[derive(Deserialize)]
struct EditReq {
    name: Option<String>,
    notes: Option<String>,
    /// "" unfiles.
    folder: Option<String>,
    /// "" unbinds.
    proxy_id: Option<String>,
    /// Proxy string: stored + tested, then bound. A new password for the
    /// endpoint and login already bound updates that proxy in place.
    proxy: Option<String>,
    /// `#rrggbb`; "" goes back to the name-derived colour.
    color: Option<String>,
    /// Replaces the whole list; `[]` loads none.
    extensions: Option<Vec<String>>,
    /// Replaces the whole list; `[]` clears it.
    tags: Option<Vec<String>>,
    /// Replace stored fingerprint verbatim.
    fingerprint: Option<Value>,
}

/// Reject unknown ids rather than writing a profile that launches without them.
fn validate_extension_ids(ids: &[String]) -> Result<(), ApiError> {
    let known: std::collections::HashSet<String> = crate::extensions::list()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .into_iter()
        .map(|e| e.id)
        .collect();
    let missing: Vec<&str> = ids
        .iter()
        .filter(|id| !known.contains(*id))
        .map(|s| s.as_str())
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(err(
            StatusCode::BAD_REQUEST,
            format!("no such extension: {}", missing.join(", ")),
        ))
    }
}

/// Edit profile; only provided fields change. Returns the updated profile.
async fn edit_profile(Path(id): Path<String>, Json(body): Json<EditReq>) -> ApiResult {
    let _claim = crate::profile::begin_user_mutation(
        [&id],
        &crate::errcode::code("profile.actionModifyProfile"),
    )
    .map_err(|error| profile_api_error(error, StatusCode::INTERNAL_SERVER_ERROR))?;
    let mut stored =
        crate::profile::load_raw(&id).map_err(|e| err(StatusCode::NOT_FOUND, e.to_string()))?;

    if let Some(fp) = body.fingerprint {
        let mut cfg =
            validated_api_fingerprint(&fp, &None).map_err(|e| err(StatusCode::BAD_REQUEST, e))?;
        crate::launch::language_edit_carries_locale(&stored.config, &mut cfg);
        stored.config = cfg;
    }
    if let Some(n) = body.name.as_ref() {
        stored.config.insert("name".into(), json!(n));
    }
    if let Some(n) = body.notes.as_ref() {
        stored.config.insert("notes".into(), json!(n));
    }
    crate::profile::prepare_profile_name_for_save(&mut stored)
        .map_err(|error| profile_api_error(error, StatusCode::INTERNAL_SERVER_ERROR))?;
    if let Some(pid) = body.proxy_id.as_ref() {
        stored.meta.proxy_id = if pid.is_empty() {
            None
        } else {
            Some(pid.clone())
        };
        stored.meta.inline_proxy = None;
    } else if let Some(pstr) = body.proxy.as_ref() {
        let entry = read_proxy(pstr)?;
        // A new password for the proxy this profile already uses updates that
        // proxy; it does not leave the old one behind with a stale password.
        let s = crate::proxy::upsert_for_binding(entry, stored.meta.proxy_id.as_deref())
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
        let _ = crate::proxy::full_test(&s).await;
        stored.meta.proxy_id = Some(s.id);
        stored.meta.inline_proxy = None;
        crate::notify_store_changed("proxies");
    }
    if let Some(c) = body.color.as_ref() {
        // "" is how a caller asks for the derived colour back.
        stored.meta.color = (!c.is_empty()).then(|| c.clone());
    }
    if let Some(ids) = body.extensions.as_ref() {
        validate_extension_ids(ids)?;
        stored.meta.extensions = ids.clone();
    }

    // First, so a refused tag list writes nothing; save_raw then carries the
    // new tags from disk.
    if let Some(tags) = body.tags.as_ref() {
        crate::profile::set_tags(&id, tags)
            .map_err(|error| profile_api_error(error, StatusCode::INTERNAL_SERVER_ERROR))?;
    }
    crate::profile::save_raw(&mut stored)
        .map_err(|error| profile_api_error(error, StatusCode::INTERNAL_SERVER_ERROR))?;
    // set_folder handles unfile; save_raw keeps the existing folder when empty.
    if let Some(f) = body.folder.as_ref() {
        crate::profile::set_folder(&id, f)
            .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    }

    let updated = crate::profile::load_raw(&id)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::notify_store_changed("profiles");
    Ok(Json(serde_json::to_value(updated).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
struct RenameFolderReq {
    name: String,
}

async fn rename_folder_ep(
    Path(folder): Path<String>,
    Json(body): Json<RenameFolderReq>,
) -> ApiResult {
    let n = crate::profile::rename_folder(&folder, &body.name)
        .map_err(|error| profile_api_error(error, StatusCode::INTERNAL_SERVER_ERROR))?;
    crate::notify_store_changed("profiles");
    Ok(Json(json!({ "renamed_to": body.name, "profiles": n })))
}

#[derive(Deserialize)]
struct DeleteFolderQuery {
    /// true → delete profiles; false (default) → unfile.
    #[serde(default)]
    delete_profiles: bool,
}

async fn delete_folder_ep(
    Path(folder): Path<String>,
    Query(q): Query<DeleteFolderQuery>,
) -> ApiResult {
    let n = crate::profile::delete_folder(&folder, q.delete_profiles)
        .map_err(|error| profile_api_error(error, StatusCode::INTERNAL_SERVER_ERROR))?;
    crate::notify_store_changed("profiles");
    Ok(Json(json!({
        "deleted_folder": folder,
        "delete_profiles": q.delete_profiles,
        "profiles": n,
    })))
}

#[derive(Deserialize, Default)]
struct StartReq {
    #[serde(default)]
    headless: bool,
    #[serde(default, deserialize_with = "lenient_flag")]
    allow_real_ip: bool,
}

#[derive(Deserialize, Default)]
struct StartQuery {
    #[serde(default, deserialize_with = "lenient_flag")]
    allow_real_ip: bool,
}

/// `true`/`false`, `1`/`0`, `yes`/`no`, in any case: a script writing
/// `?allow_real_ip=1` is not sent away with a 400.
fn parse_flag(text: &str) -> Option<bool> {
    match text.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" => Some(true),
        "false" | "0" | "no" => Some(false),
        _ => None,
    }
}

fn lenient_flag<'de, D: serde::Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Bool(bool),
        Int(i64),
        Text(String),
    }
    match Raw::deserialize(d)? {
        Raw::Bool(b) => Some(b),
        Raw::Int(n) => parse_flag(&n.to_string()),
        Raw::Text(s) => parse_flag(&s),
    }
    .ok_or_else(|| serde::de::Error::custom("expected true, false, 1, 0, yes or no"))
}

/// Launch with CDP; body `{ "headless": true }` opt-in. `allow_real_ip=true`,
/// as a query parameter or a body field, launches this once even if the proxy
/// exits from this computer's own IP.
async fn start_profile(
    Path(id): Path<String>,
    Query(q): Query<StartQuery>,
    body: Option<Json<StartReq>>,
) -> ApiResult {
    let (headless, body_allows) = body
        .map(|Json(b)| (b.headless, b.allow_real_ip))
        .unwrap_or_default();
    let outcome =
        crate::launch::launch_profile(&id, true, headless, q.allow_real_ip || body_allows)
            .await
            .map_err(|error| profile_api_error(error, StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok(Json(json!({
        "profile_id": id,
        "pid": outcome.pid,
        "launch_instance_token": outcome.launch_instance_token,
        "headless": headless,
        "cdp": outcome.cdp,
    })))
}

// ---- automation ----

async fn list_automation_projects() -> ApiResult {
    let projects = crate::automation::list()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "projects": projects })))
}

async fn get_automation_project(Path(id): Path<String>) -> ApiResult {
    let project =
        crate::automation::get(&id).map_err(|e| err(StatusCode::NOT_FOUND, e.to_string()))?;
    Ok(Json(json!(project)))
}

#[derive(Deserialize)]
struct NewProjectReq {
    name: String,
}

async fn create_automation_project(Json(body): Json<NewProjectReq>) -> ApiResult {
    let project = crate::automation::create(&body.name)
        .map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(json!(project)))
}

async fn save_automation_project(
    Path(id): Path<String>,
    Json(mut project): Json<crate::automation::Project>,
) -> ApiResult {
    // The path is the authority on which project this is: a body naming a
    // different id would otherwise overwrite something the caller did not ask
    // for.
    project.id = id;
    let saved = crate::automation::save(project)
        .map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
    Ok(Json(json!(saved)))
}

async fn delete_automation_project(Path(id): Path<String>) -> ApiResult {
    crate::automation::delete(&id).map_err(|e| err(StatusCode::NOT_FOUND, e.to_string()))?;
    Ok(Json(json!({ "id": id, "deleted": true })))
}

#[derive(Deserialize)]
struct RunReq {
    /// Which profile to drive. Must already be running.
    profile_id: String,
    /// Values the project's placeholders expand to, for parameters the author
    /// marked secret and anything else the caller wants to vary per run.
    #[serde(default)]
    variables: std::collections::HashMap<String, String>,
}

#[derive(Deserialize)]
struct RunUnsavedReq {
    profile_id: String,
    /// The project to run, supplied whole rather than by id.
    project: crate::automation::Project,
    #[serde(default)]
    variables: std::collections::HashMap<String, String>,
}

/// Run a project the caller supplied instead of one that was saved.
///
/// Exists for callers that build a project to answer a question asked once --
/// "what did this page request?" -- which would otherwise have to save a
/// single-use project and delete it again.
async fn run_automation_unsaved(Json(body): Json<RunUnsavedReq>) -> ApiResult {
    if let Some((block_id, kind)) = crate::runner::unsupported_blocks(&body.project).first() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("block {block_id} has unknown kind \"{kind}\""),
        ));
    }

    let report = crate::runner::run_unsaved(&body.project, &body.profile_id, body.variables)
        .await
        .map_err(|e| {
            let text = e.to_string();
            // Ask why rather than reading the message: the text is an error
            // code now, translated for whoever reads it, so there is no
            // English left to match on.
            let code = if crate::runner::run_refusal(&e).is_some() {
                StatusCode::CONFLICT
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            err(code, text)
        })?;
    Ok(Json(json!(report)))
}

async fn run_automation_project(Path(id): Path<String>, Json(body): Json<RunReq>) -> ApiResult {
    // Every guard lives in the runner so the UI and the API cannot drift:
    // the profile must already be running, and it must expose a debugging
    // port the launcher itself recorded.
    let report = crate::runner::run_saved(&id, &body.profile_id, body.variables)
        .await
        .map_err(|e| {
            let text = e.to_string();
            let code = if crate::errcode::has_code(&text, "automation.noSuchProject") {
                StatusCode::NOT_FOUND
            } else if crate::runner::run_refusal(&e).is_some() {
                StatusCode::CONFLICT
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            err(code, text)
        })?;
    Ok(Json(json!(report)))
}

async fn stop_profile(Path(id): Path<String>) -> ApiResult {
    let stopped = crate::process::Tracker::shared()
        .kill(&id)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    // Answered once the browser is gone, so that a start, clone or edit sent next
    // is not refused. Older command lines give this call ten seconds in all.
    crate::runner::wait_until_closed(&id, std::time::Duration::from_secs(8)).await;
    let closing = crate::process::Tracker::shared().is_closing(&id);
    Ok(Json(
        json!({ "profile_id": id, "stopped": stopped, "closing": closing }),
    ))
}

async fn stop_profile_if_pid(Path((_id, _expected_pid)): Path<(String, u32)>) -> ApiResult {
    Err(err(
        StatusCode::GONE,
        "legacy PID-only conditional stop is disabled; use stop-if-launch-instance",
    ))
}

#[derive(Deserialize)]
struct StopIfInstanceReq {
    expected_pid: u32,
    launch_instance_token: String,
}

async fn stop_profile_if_instance(
    Path(id): Path<String>,
    Json(body): Json<StopIfInstanceReq>,
) -> ApiResult {
    if body.expected_pid == 0 {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "expected_pid must be positive",
        ));
    }
    if uuid::Uuid::parse_str(&body.launch_instance_token).is_err() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "launch_instance_token must be a UUID",
        ));
    }

    let outcome = crate::process::Tracker::shared()
        .kill_if_instance(&id, body.expected_pid, &body.launch_instance_token)
        .await
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    match outcome {
        crate::process::KillOutcome::Stopped { pid } => {
            Ok(Json(json!({ "profile_id": id, "stopped": true, "pid": pid })))
        }
        crate::process::KillOutcome::NotRunning => {
            Ok(Json(json!({ "profile_id": id, "stopped": false })))
        }
        crate::process::KillOutcome::PidMismatch {
            expected_pid,
            actual_pid,
        } => Err(err(
            StatusCode::CONFLICT,
            format!(
                "profile {id} process changed: expected pid {expected_pid}, running pid {actual_pid}"
            ),
        )),
        crate::process::KillOutcome::LaunchInstanceMismatch { pid } => Err(err(
            StatusCode::CONFLICT,
            format!("profile {id} launch instance changed while pid {pid} was reused"),
        )),
    }
}

#[derive(Deserialize)]
struct VerificationStatusReq {
    required: bool,
    kind: Option<String>,
}

fn verification_from_request(
    body: VerificationStatusReq,
) -> Result<Option<crate::process::VerificationStatus>, ApiError> {
    if !body.required {
        return Ok(None);
    }
    let kind = match body.kind.as_deref() {
        Some("interstitial") => "interstitial",
        Some("turnstile") => "turnstile",
        _ => {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "kind must be interstitial or turnstile when verification is required",
            ));
        }
    };
    Ok(Some(crate::process::VerificationStatus {
        required: true,
        provider: "cloudflare".into(),
        kind: kind.into(),
        updated_at: unix_now(),
    }))
}

async fn report_verification_status(
    Path(id): Path<String>,
    Json(body): Json<VerificationStatusReq>,
) -> ApiResult {
    let verification = verification_from_request(body)?;

    if !crate::process::Tracker::shared().set_verification(&id, verification.clone()) {
        return Err(err(StatusCode::CONFLICT, "profile is not running"));
    }
    Ok(Json(json!({
        "profile_id": id,
        "verification": verification,
    })))
}

#[cfg(test)]
mod verification_status_tests {
    use super::{verification_from_request, VerificationStatusReq};
    use axum::http::StatusCode;

    #[test]
    fn clear_report_ignores_kind_and_returns_no_status() {
        let status = verification_from_request(VerificationStatusReq {
            required: false,
            kind: Some("unexpected".into()),
        })
        .unwrap();
        assert!(status.is_none());
    }

    #[test]
    fn required_report_accepts_only_known_cloudflare_kinds() {
        let status = verification_from_request(VerificationStatusReq {
            required: true,
            kind: Some("interstitial".into()),
        })
        .unwrap()
        .unwrap();
        assert!(status.required);
        assert_eq!(status.provider, "cloudflare");
        assert_eq!(status.kind, "interstitial");

        let error = verification_from_request(VerificationStatusReq {
            required: true,
            kind: Some("other".into()),
        })
        .unwrap_err();
        assert_eq!(error.0, StatusCode::BAD_REQUEST);
    }
}

async fn export_cookies(Path(id): Path<String>) -> ApiResult {
    let cookies = crate::cookies::export(&id)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!({ "cookies": cookies })))
}

/// `cookies` is a JSON array in any supported export shape; `text` is the raw
/// content of a cookies.txt or JSON export. One of the two is required.
#[derive(Deserialize)]
struct ImportCookiesReq {
    cookies: Option<Value>,
    text: Option<String>,
}

async fn import_cookies(Path(id): Path<String>, Json(body): Json<ImportCookiesReq>) -> ApiResult {
    let _claim = crate::profile::begin_user_mutation(
        [&id],
        &crate::errcode::code("profile.actionImportCookies"),
    )
    .map_err(|error| profile_api_error(error, StatusCode::INTERNAL_SERVER_ERROR))?;
    let parsed = match (&body.cookies, &body.text) {
        (Some(cookies), None) => crate::cookie_import::parse_value(cookies),
        (None, Some(text)) => crate::cookie_import::parse(text),
        _ => {
            return Err(err(
                StatusCode::BAD_REQUEST,
                "send exactly one of `cookies` or `text`",
            ))
        }
    }
    .map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
    let n = crate::cookies::import(&id, &parsed.cookies)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!(parsed.into_report(n))))
}

async fn list_running() -> Json<Value> {
    Json(json!(crate::process::Tracker::shared().running()))
}

async fn list_fingerprints() -> ApiResult {
    let all = crate::fingerprints::list_all()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let out: Vec<Value> = all
        .into_iter()
        .map(|e| {
            json!({
                "id": e.id,
                "label": e.label,
                "platform": e.platform,
                "chrome": e.chrome,
                "gpu": e.gpu,
                "builtin": e.builtin,
            })
        })
        .collect();
    Ok(Json(json!(out)))
}

#[derive(Deserialize)]
struct AddProxyReq {
    /// "scheme://user:pass@host:port" or "host:port:user:pass"; wins over fields.
    proxy: Option<String>,
    /// socks5 | http | https (default socks5).
    kind: Option<String>,
    host: Option<String>,
    port: Option<u16>,
    username: Option<String>,
    password: Option<String>,
    name: Option<String>,
    country: Option<String>,
    notes: Option<String>,
    /// Id of the stored proxy to go through first.
    via: Option<String>,
}

/// Add proxy (deduped by endpoint); returns summary.
async fn add_proxy(Json(body): Json<AddProxyReq>) -> ApiResult {
    let mut entry = if let Some(s) = body.proxy.as_ref() {
        read_proxy(s)?
    } else {
        let host = body.host.clone().ok_or_else(|| {
            err(
                StatusCode::BAD_REQUEST,
                "`proxy` string or host+port required",
            )
        })?;
        let port = body
            .port
            .ok_or_else(|| err(StatusCode::BAD_REQUEST, "`port` required"))?;
        let kind = match body.kind.as_deref() {
            Some("http") => crate::proxy::ProxyKind::Http,
            Some("https") => crate::proxy::ProxyKind::Https,
            _ => crate::proxy::ProxyKind::Socks5,
        };
        crate::proxy::ProxyEntry {
            id: String::new(),
            name: String::new(),
            kind,
            host,
            port,
            username: body.username.clone().unwrap_or_default(),
            password: body.password.clone().unwrap_or_default(),
            country: String::new(),
            notes: String::new(),
            via: String::new(),
        }
    };
    // metadata overrides (applied to parsed entries too).
    if let Some(n) = body.name.filter(|s| !s.is_empty()) {
        entry.name = n;
    }
    if let Some(c) = body.country {
        entry.country = c;
    }
    if let Some(nt) = body.notes {
        entry.notes = nt;
    }
    entry.via = body.via.unwrap_or_default();
    let stored = crate::proxy::upsert_dedup(entry).map_err(proxy_not_saved)?;
    crate::notify_store_changed("proxies");
    Ok(Json(proxy_summary(&stored)))
}

/// A `via` that cannot be used is the caller's mistake, not this launcher's.
fn proxy_not_saved(e: anyhow::Error) -> ApiError {
    let text = e.to_string();
    let bad_via = [
        "proxy.viaSelf",
        "proxy.viaMissing",
        "proxy.viaNested",
        "proxy.viaLauncher",
    ]
    .iter()
    .any(|code| crate::errcode::has_code(&text, code));
    let status = if bad_via {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    err(status, text)
}

/// A stored proxy as this API shows it: never its login.
fn proxy_summary(p: &crate::proxy::ProxyEntry) -> Value {
    json!({
        "id": p.id,
        "name": p.name,
        "kind": p.kind,
        "host": p.host,
        "port": p.port,
        "country": p.country,
        "via": (!p.via.is_empty()).then_some(&p.via),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EditProxyReq {
    kind: Option<crate::proxy::ProxyKind>,
    host: Option<String>,
    port: Option<u16>,
    username: Option<String>,
    password: Option<String>,
    name: Option<String>,
    country: Option<String>,
    notes: Option<String>,
    /// Id of the stored proxy to go through first; empty for none.
    via: Option<String>,
}

/// Edit proxy; only provided fields change. Profiles bound to it stay bound.
async fn edit_proxy(Path(id): Path<String>, Json(body): Json<EditProxyReq>) -> ApiResult {
    if body.host.as_ref().is_some_and(|h| h.trim().is_empty()) || body.port == Some(0) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "`host` and `port` cannot be empty",
        ));
    }
    let https = crate::proxy::ProxyKind::Https;
    let has_login = |p: &crate::proxy::ProxyEntry| !p.username.is_empty() || !p.password.is_empty();
    let mut carrier_moved = false;
    let mut login_needed = false;
    let edited = crate::proxy::edit(&id, |p, stored| {
        // This API never shows a stored login, so it must not send one to a
        // host of the caller's choice either, nor in the clear when it was
        // encrypted. Another port of the same host is how providers rotate.
        let host = body.host.map(|h| h.trim().to_owned());
        let new_host = host.as_ref().is_some_and(|h| *h != p.host);
        let stays_https = body.kind.as_ref().unwrap_or(&p.kind) == &https;
        let exposed = new_host || (p.kind == https && !stays_https);
        // A first proxy reads the login of any proxy behind it but an https one.
        let carries_logins = || {
            let mut behind = stored.iter().filter(|b| b.via == p.id);
            behind.any(|b| b.kind != https && has_login(b))
        };
        if exposed && carries_logins() {
            carrier_moved = true;
            return;
        }
        let new_first = body
            .via
            .as_ref()
            .is_some_and(|via| !via.is_empty() && *via != p.via);
        let moved = exposed || (!stays_https && new_first);
        if moved && has_login(p) && (body.username.is_none() || body.password.is_none()) {
            login_needed = true;
            return;
        }
        let before = p.clone();
        let set = |slot: &mut String, new: Option<String>| {
            if let Some(new) = new {
                *slot = new;
            }
        };
        p.kind = body.kind.unwrap_or(p.kind.clone());
        p.port = body.port.unwrap_or(p.port);
        set(&mut p.host, host);
        set(&mut p.username, body.username);
        set(&mut p.password, body.password);
        set(&mut p.via, body.via);
        set(&mut p.name, body.name);
        if !p.same_connection(&before) {
            // The next test fills it in again.
            p.country.clear();
        }
        set(&mut p.country, body.country);
        set(&mut p.notes, body.notes);
    })
    .map_err(proxy_not_saved)?
    .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no such proxy: {id}")))?;
    if login_needed {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "a new `host`, leaving https, or a new `via` needs `username` and `password` too: the stored login is not sent there",
        ));
    }
    if carrier_moved {
        return Err(err(
            StatusCode::BAD_REQUEST,
            "other proxies go through this one, and a new `host` or leaving https would show their logins: set their `via` to \"\" first",
        ));
    }
    crate::notify_store_changed("proxies");
    Ok(Json(proxy_summary(&edited)))
}

/// Test a stored proxy (TCP, UDP for SOCKS5, exit location) and keep the result
/// in its history, like the Test button. A proxy that fails is a 200 whose
/// `status` is `failed`.
async fn test_proxy(Path(id): Path<String>) -> ApiResult {
    let internal = |e: anyhow::Error| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    let entry = crate::proxy::get(&id)
        .map_err(internal)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no such proxy: {id}")))?;
    let mut tested = crate::proxy::full_test(&entry).await.map_err(internal)?;
    tested.udp_error = tested
        .udp_error
        .map(|e| crate::errcode::resolve_to_english(&e));
    crate::notify_store_changed("proxies");
    Ok(Json(serde_json::to_value(tested).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportProxiesReq {
    /// What a provider hands out: one proxy per line in any format the paste
    /// dialog reads.
    text: String,
    /// The type of the lines that name none (default socks5).
    kind: Option<crate::proxy::ProxyKind>,
}

/// Add every proxy of a pasted list; one already stored is not added again.
async fn import_proxies(Json(body): Json<ImportProxiesReq>) -> ApiResult {
    let internal = |e: anyhow::Error| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string());
    let kind = body.kind.unwrap_or(crate::proxy::ProxyKind::Socks5);
    let (parsed, skipped) = crate::proxy::parse_bulk(&body.text, kind);
    let added = crate::proxy::bulk_save(parsed.clone()).map_err(internal)?;
    let stored = crate::proxy::list().map_err(internal)?;
    let mut shown = std::collections::HashSet::new();
    let proxies: Vec<Value> = parsed
        .iter()
        .filter_map(|p| crate::proxy::stored_copy(&stored, p))
        .filter(|p| shown.insert(&p.id))
        .map(proxy_summary)
        .collect();
    crate::notify_store_changed("proxies");
    Ok(Json(json!({
        "added": added,
        "skipped_lines": skipped,
        "proxies": proxies,
    })))
}

async fn delete_proxy(Path(id): Path<String>) -> ApiResult {
    crate::proxy::delete(&id).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::notify_store_changed("proxies");
    Ok(Json(json!({ "deleted": true, "id": id })))
}

async fn list_proxies() -> ApiResult {
    let list =
        crate::proxy::list().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let tests = crate::proxy::latest_tests();
    let out: Vec<Value> = list
        .iter()
        .map(|p| {
            let mut summary = proxy_summary(p);
            summary["last_test"] = tests.get(&p.id).map_or(Value::Null, |t| {
                json!({
                    "status": t.status,
                    "ip": t.ip,
                    "country_code": t.country_code,
                    "tcp_ms": t.tcp_ms,
                    "udp_ms": t.udp_ms,
                    "failure_reason": t.failure_reason,
                    "tested_at": crate::last_launch::stamp(&t.last_seen),
                })
            });
            summary
        })
        .collect();
    Ok(Json(json!(out)))
}

// ---- extensions ----

fn extension_json(e: &crate::extensions::ExtensionEntry, with_icon: bool) -> Value {
    json!({
        "id": e.id,
        "name": e.name,
        "version": e.version,
        "description": e.description,
        "size_bytes": e.size_bytes,
        "added_at": e.added_at,
        "store_id": e.store_id,
        "everywhere": e.everywhere,
        "folders": e.folders,
        "access": e.access,
        // Data URLs run to hundreds of kilobytes each; a listing of thirty
        // extensions is not the place for them.
        "icon": with_icon.then(|| e.icon.clone()),
    })
}

async fn list_extensions() -> ApiResult {
    let list = crate::extensions::list()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let out: Vec<Value> = list.iter().map(|e| extension_json(e, false)).collect();
    Ok(Json(json!(out)))
}

#[derive(Deserialize)]
struct AddExtensionReq {
    /// Web Store page, a bare extension id, or a direct .crx / .zip link.
    url: Option<String>,
    /// Local .crx / .zip file, or an unpacked folder, on this machine.
    path: Option<String>,
}

/// Add to the library. The response carries the icon, since the caller has
/// just asked for exactly this one.
async fn add_extension(Json(body): Json<AddExtensionReq>) -> ApiResult {
    let entry = match (body.url.as_deref(), body.path.as_deref()) {
        (Some(u), _) if !u.is_empty() => crate::extensions::import_url(u)
            .await
            .map_err(|e| err(StatusCode::BAD_REQUEST, format!("{e:#}")))?,
        (_, Some(p)) if !p.is_empty() => crate::extensions::import(std::path::Path::new(p))
            .map_err(|e| err(StatusCode::BAD_REQUEST, format!("{e:#}")))?,
        _ => return Err(err(StatusCode::BAD_REQUEST, "`url` or `path` required")),
    };
    crate::notify_store_changed("extensions");
    Ok(Json(extension_json(&entry, true)))
}

async fn delete_extension(Path(id): Path<String>) -> ApiResult {
    crate::extensions::delete(&id)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::notify_store_changed("extensions");
    Ok(Json(json!({ "deleted": true, "id": id })))
}

// ---- bookmarks ----

async fn list_bookmarks() -> ApiResult {
    let list = crate::bookmarks::list()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::to_value(list).unwrap_or(Value::Null)))
}

#[derive(Deserialize)]
struct BookmarkReq {
    /// Present = update that bookmark; absent = a new one.
    id: Option<String>,
    url: String,
    /// Blank uses the address itself.
    title: Option<String>,
    /// Launcher folder; "" (or absent) means every profile.
    folder: Option<String>,
}

/// Upsert. Profiles pick the change up on their next launch, not immediately —
/// the bookmarks file is written just before the browser reads it.
async fn save_bookmark(Json(body): Json<BookmarkReq>) -> ApiResult {
    let saved = crate::bookmarks::save(crate::bookmarks::Bookmark {
        id: body.id.unwrap_or_default(),
        title: body.title.unwrap_or_default(),
        url: body.url,
        folder: body.folder.unwrap_or_default(),
    })
    .map_err(|e| err(StatusCode::BAD_REQUEST, e.to_string()))?;
    crate::notify_store_changed("bookmarks");
    Ok(Json(serde_json::to_value(saved).unwrap_or(Value::Null)))
}

async fn delete_bookmark(Path(id): Path<String>) -> ApiResult {
    crate::bookmarks::delete(&id)
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::notify_store_changed("bookmarks");
    Ok(Json(json!({ "deleted": true, "id": id })))
}

// ---- trash ----

async fn list_trash() -> ApiResult {
    let list =
        crate::trash::list().map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(serde_json::to_value(list).unwrap_or(Value::Null)))
}

/// Puts the profile back under its own id, so anything that referenced it
/// still points at it.
async fn restore_trash(Path(id): Path<String>) -> ApiResult {
    let meta = crate::trash::restore(&id).map_err(|e| err(StatusCode::NOT_FOUND, e.to_string()))?;
    crate::notify_store_changed("profiles");
    Ok(Json(serde_json::to_value(meta).unwrap_or(Value::Null)))
}

/// Deletes the archive for good. There is nothing after this.
async fn purge_trash(Path(id): Path<String>) -> ApiResult {
    crate::trash::purge(&id).map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::notify_store_changed("trash");
    Ok(Json(json!({ "purged": true, "id": id })))
}

async fn list_tags() -> ApiResult {
    let tags = crate::profile::list_tags()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(Json(json!(tags)))
}

/// A tag as `GET /tags` lists it, by name (case aside).
fn find_tag(name: &str) -> Result<Option<crate::profile::TagInfo>, ApiError> {
    let name = crate::profile::normalize_tag(name)
        .unwrap_or_default()
        .to_lowercase();
    let tags = crate::profile::list_tags()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    Ok(tags.into_iter().find(|t| t.name.to_lowercase() == name))
}

#[derive(Deserialize)]
struct TagReq {
    name: String,
    color: String,
}

/// Adds a tag, or recolors the one of that name (case aside); answers it as
/// `GET /tags` lists it. A tag with no profile and no color is nothing on
/// disk, so the color is required.
async fn save_tag_ep(Json(body): Json<TagReq>) -> ApiResult {
    if crate::profile::normalize_tag(&body.name).is_none() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            crate::errcode::code("profile.tagNameEmpty"),
        ));
    }
    if !crate::profile::valid_tag_color(&body.color) {
        return Err(err(
            StatusCode::BAD_REQUEST,
            crate::errcode::code("profile.tagColorInvalid"),
        ));
    }
    crate::profile::recolor_tag(&body.name, Some(&body.color))
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::notify_store_changed("tags");
    Ok(Json(json!(find_tag(&body.name)?)))
}

/// Takes the tag off every profile that carries it and forgets its color.
async fn delete_tag_ep(Path(name): Path<String>) -> ApiResult {
    let tag = find_tag(&name)?
        .ok_or_else(|| err(StatusCode::NOT_FOUND, format!("no such tag: {name}")))?;
    let n = crate::profile::delete_tag(&tag.name)
        .map_err(|error| profile_api_error(error, StatusCode::INTERNAL_SERVER_ERROR))?;
    crate::notify_store_changed("tags");
    Ok(Json(
        json!({ "deleted": true, "name": tag.name, "profiles": n }),
    ))
}

#[derive(Deserialize)]
struct ProfileTagsReq {
    /// Names from `GET /tags`, case aside; `[]` clears.
    tags: Vec<String>,
}

/// Gives one profile exactly these tags. A name no tag has is refused with 400
/// and nothing changes: `POST /tags` makes the tag first, so a typo makes none.
async fn set_profile_tags_ep(
    Path(id): Path<String>,
    Json(body): Json<ProfileTagsReq>,
) -> ApiResult {
    crate::profile::load_raw(&id).map_err(|e| err(StatusCode::NOT_FOUND, e.to_string()))?;
    let mut missing = Vec::new();
    for name in &body.tags {
        if crate::profile::normalize_tag(name).is_some() && find_tag(name)?.is_none() {
            missing.push(name.trim().to_string());
        }
    }
    if !missing.is_empty() {
        return Err(err(
            StatusCode::BAD_REQUEST,
            format!("no such tag: {} (POST /tags makes one)", missing.join(", ")),
        ));
    }
    let _claim = crate::profile::begin_user_mutation(
        [&id],
        &crate::errcode::code("profile.actionChangeTags"),
    )
    .map_err(|error| profile_api_error(error, StatusCode::INTERNAL_SERVER_ERROR))?;
    let tags = crate::profile::set_tags(&id, &body.tags)
        .map_err(|error| profile_api_error(error, StatusCode::INTERNAL_SERVER_ERROR))?;
    crate::notify_store_changed("profiles");
    Ok(Json(json!({ "id": id, "tags": tags })))
}

async fn list_folders() -> ApiResult {
    let metas = crate::profile::list_all()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    let mut set = std::collections::BTreeSet::new();
    for m in metas {
        if !m.folder.is_empty() {
            set.insert(m.folder);
        }
    }
    Ok(Json(json!(set.into_iter().collect::<Vec<_>>())))
}

/// Normalize platform string to library tag vocabulary.
fn normalize_platform(p: &str) -> String {
    match p.trim().to_lowercase().as_str() {
        "windows" | "win" => "Windows".into(),
        "linux" => "Linux".into(),
        "mac" | "macos" | "osx" | "darwin" => "macOS".into(),
        other => other.to_string(),
    }
}

/// Random fingerprint id for platform (host OS when None); falls back to all.
fn random_fingerprint_for(platform: Option<&str>) -> Result<String, ApiError> {
    let want = platform
        .map(normalize_platform)
        .unwrap_or_else(crate::host_platform);
    let all = crate::fingerprints::list_all()
        .map_err(|e| err(StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    crate::fingerprints::pick(&all, &want)
        .map(|e| e.id.clone())
        .ok_or_else(|| err(StatusCode::NOT_FOUND, "fingerprint library is empty"))
}

// ---- server ----

#[cfg(windows)]
fn disable_listener_inheritance(listener: &tokio::net::TcpListener) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Foundation::{SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT};

    let result =
        unsafe { SetHandleInformation(listener.as_raw_socket() as HANDLE, HANDLE_FLAG_INHERIT, 0) };
    if result == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub async fn serve(secret: String, port: u16) {
    set_secret(&secret);
    publish_runtime_status(ApiRuntimeStatus {
        enabled: true,
        port: Some(port),
        running: false,
        error: None,
    });

    serve_router(router(), port).await
}

/// The largest project body the automation save and run routes accept.
const AUTOMATION_BODY_LIMIT: usize = 16 * 1024 * 1024;

/// The API's routes, exactly as [`serve`] mounts them.
///
/// Split out so tests exercise the real routing table -- including which
/// routes sit behind the auth layer -- instead of a copy that can drift.
fn router() -> Router {
    let protected = Router::new()
        .route("/profiles", get(list_profiles).post(create_profile))
        .route("/profiles/temporary", post(create_temporary))
        .route(
            "/profiles/:id",
            get(get_profile).patch(edit_profile).delete(delete_profile),
        )
        .route("/profiles/:id/clone", post(clone_profile_ep))
        .route("/profiles/:id/start", post(start_profile))
        .route("/profiles/:id/stop", post(stop_profile))
        .route(
            "/profiles/:id/stop-if-pid/:expected_pid",
            post(stop_profile_if_pid),
        )
        .route(
            "/profiles/:id/stop-if-launch-instance",
            post(stop_profile_if_instance),
        )
        .route(
            "/profiles/:id/verification-status",
            post(report_verification_status),
        )
        .route(
            "/profiles/:id/cookies",
            get(export_cookies).post(import_cookies),
        )
        .route("/folders", get(list_folders))
        .route("/tags", get(list_tags).post(save_tag_ep))
        .route("/tags/:name", delete(delete_tag_ep))
        .route("/profiles/:id/tags", put(set_profile_tags_ep))
        .route(
            "/folders/:folder",
            patch(rename_folder_ep).delete(delete_folder_ep),
        )
        .route("/folders/:folder/profiles", post(create_profile_in_folder))
        .route("/fingerprint/new", get(new_fingerprint))
        .route("/fingerprint/new/:platform", get(new_fingerprint_for))
        .route("/fingerprints", get(list_fingerprints))
        .route("/running", get(list_running))
        .route("/startup", get(get_startup).put(configure_startup))
        .route("/proxies", get(list_proxies).post(add_proxy))
        .route("/proxies/import", post(import_proxies))
        .route("/proxies/:id", patch(edit_proxy).delete(delete_proxy))
        .route("/proxies/:id/test", post(test_proxy))
        .route("/extensions", get(list_extensions).post(add_extension))
        .route("/extensions/:id", delete(delete_extension))
        .route("/bookmarks", get(list_bookmarks).post(save_bookmark))
        .route("/bookmarks/:id", delete(delete_bookmark))
        .route("/trash", get(list_trash))
        .route("/trash/:id", delete(purge_trash))
        .route("/trash/:id/restore", post(restore_trash))
        .route(
            "/automation/projects",
            get(list_automation_projects).post(create_automation_project),
        )
        // A whole project travels in these bodies, and a large one passes
        // axum's 2 MB default (ProxyShard/ShardBrowser#240).
        .route(
            "/automation/projects/:id",
            get(get_automation_project)
                .put(save_automation_project)
                .delete(delete_automation_project)
                .layer(DefaultBodyLimit::max(AUTOMATION_BODY_LIMIT)),
        )
        .route("/automation/projects/:id/run", post(run_automation_project))
        .route(
            "/automation/run",
            post(run_automation_unsaved).layer(DefaultBodyLimit::max(AUTOMATION_BODY_LIMIT)),
        )
        .route_layer(middleware::from_fn(auth));

    Router::new().route("/health", get(health)).merge(protected)
}

/// Bind `port` and serve `app`, publishing runtime status as it goes.
///
/// Split out of [`serve`] so tests can exercise the same router this
/// function serves, rather than a copy of it that could drift.
async fn serve_router(app: Router, port: u16) {
    let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
    match tokio::net::TcpListener::bind(addr).await {
        Ok(listener) => {
            #[cfg(windows)]
            if let Err(e) = disable_listener_inheritance(&listener) {
                let message = format!("Could not disable API listener inheritance: {e}");
                publish_runtime_status(ApiRuntimeStatus {
                    enabled: true,
                    port: Some(port),
                    running: false,
                    error: Some(message.clone()),
                });
                eprintln!("[launcher] {message}");
                return;
            }
            publish_runtime_status(ApiRuntimeStatus {
                enabled: true,
                port: Some(port),
                running: true,
                error: None,
            });
            eprintln!("[launcher] automation API listening on http://{addr}");
            if let Err(e) = axum::serve(listener, app).await {
                let message = format!("API server stopped: {e}");
                publish_runtime_status(ApiRuntimeStatus {
                    enabled: true,
                    port: Some(port),
                    running: false,
                    error: Some(message.clone()),
                });
                eprintln!("[launcher] API server error: {e}");
            }
        }
        Err(e) => {
            let message = format!("Could not bind {addr}: {e}");
            publish_runtime_status(ApiRuntimeStatus {
                enabled: true,
                port: Some(port),
                running: false,
                error: Some(message),
            });
            eprintln!("[launcher] API bind {addr} failed: {e}");
        }
    }
}

#[cfg(all(test, windows))]
mod listener_handle_tests {
    use super::disable_listener_inheritance;
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Foundation::{
        GetHandleInformation, SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT,
    };

    #[tokio::test]
    async fn listener_handle_is_not_inheritable() {
        let listener = tokio::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind test listener");
        let handle = listener.as_raw_socket() as HANDLE;

        let marked =
            unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) };
        assert_ne!(marked, 0, "mark listener inheritable for regression test");

        disable_listener_inheritance(&listener).expect("disable listener inheritance");

        let mut flags = 0;
        let read = unsafe { GetHandleInformation(handle, &mut flags) };
        assert_ne!(read, 0, "read listener handle flags");
        assert_eq!(flags & HANDLE_FLAG_INHERIT, 0);
    }
}

#[cfg(test)]
mod automation_endpoint_tests {
    //! The automation endpoints, driven through the real routing table.
    //!
    //! The storage and runner unit tests say nothing about whether these
    //! endpoints are mounted, or whether the auth layer covers them. A route
    //! mounted outside `route_layer(auth)` would leave every one of those
    //! tests green while handing any local process the ability to drive the
    //! operator's logged-in browsers -- so that is what this checks.
    //!
    //! Requests go through `tower`'s `oneshot` rather than a socket: same
    //! router, same middleware, no port to race over.

    // The scratch store is shared, so a std Mutex serialises these tests and
    // the guard is held across their awaits on purpose. An async-aware lock
    // would let them interleave over the same store, which is the race this
    // guard exists to prevent.
    #![allow(clippy::await_holding_lock)]

    use super::router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use serde_json::{json, Value};
    use tower::ServiceExt;

    const SECRET: &str = "test-secret-not-a-real-one";

    /// Point the store at a scratch dir and mint a token for it.
    ///
    /// Never the operator's real store: these tests create and delete
    /// projects, and this machine's launcher runs against the real one.
    ///
    /// The store root is process-global, so these tests hold a lock for the
    /// duration: without it, two tests racing on the same root see each
    /// other's projects and the failure looks like a routing bug.
    pub(super) fn scratch_store() -> (tempfile::TempDir, String, ScratchLocks) {
        let config = crate::store::config_root_test_lock()
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        // Creating, editing or running a profile takes lifecycle claims, which
        // the claim tests assert are free; without this they race.
        let lifecycle = crate::profile::lifecycle_test_guard();
        let dir = tempfile::tempdir().expect("a scratch config root");
        crate::store::set_config_root(Some(dir.path().to_path_buf()));
        super::set_secret(SECRET);
        let token = super::long_lived_token(SECRET).expect("mint a token");
        (dir, token, ScratchLocks(config, lifecycle))
    }

    /// Held for a test's duration; see `scratch_store`.
    pub(super) struct ScratchLocks(
        #[allow(dead_code)] std::sync::MutexGuard<'static, ()>,
        #[allow(dead_code)] std::sync::MutexGuard<'static, ()>,
    );

    pub(super) async fn send(request: Request<Body>) -> (StatusCode, Value) {
        let response = router().oneshot(request).await.expect("route the request");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("read the body");
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, body)
    }

    pub(super) fn authed(method: &str, path: &str, token: &str, body: Value) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(path)
            .header("authorization", format!("Bearer {token}"))
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .expect("build the request")
    }

    /// A language changed over the API used to keep the old icu_locale, so Intl and the
    /// browser's menus answered in another language than navigator (ProxyShard/ShardBrowser#214).
    #[tokio::test]
    async fn a_language_edit_carries_the_locale_and_the_language_list() {
        let (_dir, token, _locks) = scratch_store();
        let mut stored: crate::profile::StoredProfile = serde_json::from_value(json!({
            "_meta": { "id": "lang" },
            "name": "Language",
            "icu_locale": "ru-RU",
            "navigator": {
                "language": "ru-RU",
                "languages": ["ru-RU", "ru"],
                "accept_language": "ru-RU,ru;q=0.9"
            }
        }))
        .expect("a stored profile");
        crate::profile::save_raw(&mut stored).expect("save the profile");
        let edit = |config: Value| {
            let request = authed(
                "PATCH",
                "/profiles/lang",
                &token,
                json!({ "fingerprint": config }),
            );
            async {
                let (status, body) = send(request).await;
                assert_eq!(status, StatusCode::OK, "{body}");
                body
            }
        };

        let mut config = Value::Object(stored.config.clone());
        config["navigator"]["language"] = json!("de-DE");
        let german = edit(config).await;
        assert_eq!(german["icu_locale"], "de-DE");
        assert_eq!(german["navigator"]["languages"][0], "de-DE");
        let accept = german["navigator"]["accept_language"].as_str().unwrap();
        assert!(accept.starts_with("de-DE,de;q=0.9"), "{accept}");

        // What the edit sets itself is kept.
        let mut config = german.clone();
        config["navigator"]["language"] = json!("fr-FR");
        config["icu_locale"] = json!("fr-CA");
        config["navigator"]["languages"] = json!(["fr-FR"]);
        let french = edit(config).await;
        assert_eq!(french["icu_locale"], "fr-CA");
        assert_eq!(french["navigator"]["languages"], json!(["fr-FR"]));

        // A short tag becomes the one Chrome reports, first in its own list; what the edit
        // leaves out is derived too.
        let short = edit(json!({ "name": "Language", "navigator": { "language": "de" } })).await;
        assert_eq!(short["navigator"]["language"], "de-DE");
        assert_eq!(short["navigator"]["languages"][0], "de-DE");
        assert!(short["navigator"]["accept_language"].is_string());
        assert_eq!(short["icu_locale"], "de-DE");

        // Sent twice, the same edit gives the same profile.
        edit(french.clone()).await;
        let own_locale = json!({
            "name": "Language",
            "icu_locale": "en-US",
            "navigator": { "language": "de" }
        });
        let first = edit(own_locale.clone()).await;
        assert_eq!(first["icu_locale"], "en-US");
        assert_eq!(edit(own_locale).await, first);
        // So does the short tag over a list the caller read back.
        let mut config = first.clone();
        config["navigator"]["language"] = json!("de");
        assert_eq!(edit(config).await, first);
        // And a whole configuration read before the first of two edits.
        for language in ["fr", "fr-FR"] {
            let mut config = first.clone();
            config["navigator"]["language"] = json!(language);
            config["icu_locale"] = json!("de-DE");
            edit(config.clone()).await;
            let again = edit(config).await;
            assert_eq!(again["navigator"]["language"], "fr-FR");
            assert_eq!(again["navigator"]["languages"][0], "fr-FR");
            assert_eq!(again["icu_locale"], "fr-FR");
            edit(first.clone()).await;
        }
        // A locale chosen in such an edit is kept, the first time and the second.
        let mut config = first.clone();
        config["navigator"]["language"] = json!("fr-FR");
        config["icu_locale"] = json!("en-GB");
        for _ in 0..2 {
            let chosen = edit(config.clone()).await;
            assert_eq!(chosen["navigator"]["languages"][0], "fr-FR");
            assert_eq!(chosen["icu_locale"], "en-GB");
        }
        // The same from an English start, where the chosen locale shares the old language.
        let english = json!({
            "name": "Language",
            "icu_locale": "en-US",
            "navigator": {
                "language": "en-US",
                "languages": ["en-US", "en"],
                "accept_language": "en-US,en;q=0.9"
            }
        });
        edit(english.clone()).await;
        let mut config = english;
        config["navigator"]["language"] = json!("fr-FR");
        config["icu_locale"] = json!("en-GB");
        for _ in 0..2 {
            let chosen = edit(config.clone()).await;
            assert_eq!(chosen["navigator"]["languages"][0], "fr-FR");
            assert_eq!(chosen["icu_locale"], "en-GB");
        }
        // A list no Chrome builds by itself is a choice, whatever it starts with.
        edit(first.clone()).await;
        let mut config = first.clone();
        config["navigator"]["languages"] = json!(["en-US", "de"]);
        config["navigator"]["accept_language"] = json!("en-US,de;q=0.9");
        let chosen = edit(config.clone()).await;
        assert_eq!(chosen["navigator"], config["navigator"]);
        assert_eq!(chosen["icu_locale"], first["icu_locale"]);
        // A profile with an unusual list of its own is left alone when sent back.
        stored = crate::profile::load_raw("lang").expect("the profile");
        stored.config = serde_json::from_value(json!({
            "name": "Language",
            "icu_locale": "en-GB",
            "navigator": {
                "language": "de-DE",
                "languages": ["en-US", "de"],
                "accept_language": "en-US,de;q=0.9"
            }
        }))
        .expect("a configuration");
        crate::profile::save_raw(&mut stored).expect("save the profile");
        let mut config = Value::Object(stored.config.clone());
        config["notes"] = json!("other");
        let same = edit(config.clone()).await;
        assert_eq!(same["navigator"], config["navigator"]);
        assert_eq!(same["icu_locale"], "en-GB");
        // A header left out follows the list the edit chose.
        let own_list = edit(json!({
            "name": "Language",
            "navigator": { "language": "de-DE", "languages": ["de-DE", "fr"] }
        }))
        .await;
        assert_eq!(own_list["navigator"]["languages"], json!(["de-DE", "fr"]));
        let mut config = own_list.clone();
        config["navigator"] = json!({ "language": "de", "languages": ["de-DE", "fr"] });
        let accept = edit(config).await["navigator"]["accept_language"].clone();
        assert_eq!(accept, "de-DE,de;q=0.9,fr;q=0.8");
        edit(french.clone()).await;

        // An edit of something else leaves a fixed language as it is.
        let mut config = french.clone();
        config["notes"] = json!("other");
        assert_eq!(edit(config).await["icu_locale"], "fr-CA");

        // Auto is resolved at launch: nothing of the old language stays.
        let mut config = french;
        config["navigator"]["language"] = json!("auto");
        let auto = edit(config).await;
        assert!(auto["icu_locale"].is_null());
        assert!(auto["navigator"]["languages"].is_null());
    }

    /// Most library templates name the locale of the machine they were taken from (pl-PL).
    #[tokio::test]
    async fn a_new_fingerprint_does_not_carry_the_locale_of_its_template() {
        let (_dir, token, _locks) = scratch_store();
        let template = json!({
            "icu_locale": "pl-PL",
            "navigator": { "platform": "Windows", "language": "pl-PL", "languages": ["pl-PL"] },
            "screen": { "width": 1920, "height": 1080 }
        });
        crate::fingerprints::import(&template.to_string(), Some("polish".into()))
            .expect("import a template");
        let (status, body) =
            send(authed("GET", "/fingerprint/new/Windows", &token, json!({}))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["fingerprint"]["navigator"]["language"], "auto");
        assert!(body["fingerprint"]["icu_locale"].is_null(), "{body}");
    }

    /// A large project saves and runs over the API instead of failing with
    /// axum's 2 MB default (ProxyShard/ShardBrowser#240); the raised limit
    /// still has a ceiling and stays on those routes only.
    #[tokio::test]
    async fn a_large_automation_project_is_accepted_up_to_the_limit() {
        let (_store, token, _lock) = scratch_store();
        let (status, mut project) = send(authed(
            "POST",
            "/automation/projects",
            &token,
            json!({ "name": "Big" }),
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "{project}");
        let path = format!("/automation/projects/{}", project["id"].as_str().unwrap());
        let status_of = |method: &str, path: &str, body: Value| {
            let request = authed(method, path, &token, body);
            async move { router().oneshot(request).await.unwrap().status() }
        };

        project["notes"] = json!("x".repeat(3 * 1024 * 1024));
        assert_eq!(
            status_of("PUT", &path, project.clone()).await,
            StatusCode::OK
        );
        // An empty project needs no browser, so it runs to the end.
        let unsaved = json!({ "profile_id": "no-such-profile", "project": project.clone() });
        assert_eq!(
            status_of("POST", "/automation/run", unsaved).await,
            StatusCode::OK
        );
        // Auth still answers first: no token, no 16 MiB read.
        let anonymous = Request::builder()
            .method("PUT")
            .uri(&path)
            .header("content-type", "application/json")
            .body(Body::from(project.to_string()))
            .unwrap();
        assert_eq!(
            router().oneshot(anonymous).await.unwrap().status(),
            StatusCode::UNAUTHORIZED
        );
        // Past the ceiling the body is refused before it is parsed.
        project["notes"] = json!("x".repeat(super::AUTOMATION_BODY_LIMIT + 1));
        let unsaved = json!({ "profile_id": "no-such-profile", "project": project.clone() });
        assert_eq!(
            status_of("POST", "/automation/run", unsaved).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        assert_eq!(
            status_of("PUT", &path, project).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
        // Only the routes that carry a project take the larger limit.
        let three_mb = json!({ "profile_id": "x".repeat(3 * 1024 * 1024) });
        assert_eq!(
            status_of("POST", &format!("{path}/run"), three_mb).await,
            StatusCode::PAYLOAD_TOO_LARGE
        );
    }

    /// Every automation endpoint sits behind the same auth as the rest of the
    /// API. This is the check that matters most: they drive real browsers.
    #[tokio::test]
    async fn the_automation_endpoints_refuse_an_unauthenticated_caller() {
        let (_store, _token, _lock) = scratch_store();

        let unauthenticated = [
            ("GET", "/automation/projects"),
            ("GET", "/automation/projects/anything"),
            ("POST", "/automation/projects"),
            ("PUT", "/automation/projects/anything"),
            ("POST", "/automation/projects/anything/run"),
            ("POST", "/automation/run"),
            ("DELETE", "/automation/projects/anything"),
        ];

        for (method, path) in unauthenticated {
            let request = Request::builder()
                .method(method)
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from("{}"))
                .expect("build the request");
            let (status, _) = send(request).await;
            assert_eq!(
                status,
                StatusCode::UNAUTHORIZED,
                "{method} {path} answered an unauthenticated caller"
            );
        }

        // A wrong token is no better than no token.
        let (status, _) = send(authed(
            "GET",
            "/automation/projects",
            "not-the-token",
            json!({}),
        ))
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    /// The full lifecycle through the API: create, edit, read back, list, delete.
    #[tokio::test]
    async fn a_project_survives_the_round_trip_through_the_api() {
        let (_store, token, _lock) = scratch_store();

        let (status, created) = send(authed(
            "POST",
            "/automation/projects",
            &token,
            json!({ "name": "API round trip" }),
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "create failed: {created}");
        let id = created["id"].as_str().expect("a new id").to_string();
        assert_eq!(created["name"], "API round trip");

        let mut project = created.clone();
        project["blocks"] = json!([{
            "id": "one",
            "kind": "navigate",
            "params": { "url": "https://example.invalid/" },
            "enabled": true,
            "on_done": "next",
            "on_fail": "stop",
        }]);

        let (status, saved) = send(authed(
            "PUT",
            &format!("/automation/projects/{id}"),
            &token,
            project,
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "save failed: {saved}");
        assert_eq!(saved["blocks"].as_array().map(Vec::len), Some(1));

        // Read it back from storage, not from the save's own reply.
        let (status, fetched) = send(authed(
            "GET",
            &format!("/automation/projects/{id}"),
            &token,
            json!({}),
        ))
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(fetched["blocks"][0]["kind"], "navigate");
        assert_eq!(
            fetched["blocks"][0]["params"]["url"],
            "https://example.invalid/"
        );

        let (status, listed) = send(authed("GET", "/automation/projects", &token, json!({}))).await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            listed["projects"]
                .as_array()
                .expect("an array of projects")
                .iter()
                .any(|p| p["id"] == id.as_str()),
            "the new project should appear in the list"
        );

        let (status, _) = send(authed(
            "DELETE",
            &format!("/automation/projects/{id}"),
            &token,
            json!({}),
        ))
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _) = send(authed(
            "GET",
            &format!("/automation/projects/{id}"),
            &token,
            json!({}),
        ))
        .await;
        assert_eq!(
            status,
            StatusCode::NOT_FOUND,
            "a deleted project should be gone"
        );
    }

    /// A body naming a different id must not overwrite another project: the
    /// path is the authority, so a confused client cannot redirect a save.
    #[tokio::test]
    async fn a_save_cannot_overwrite_a_project_the_path_did_not_name() {
        let (_store, token, _lock) = scratch_store();

        let mut created = Vec::new();
        for name in ["Target", "Other"] {
            let (status, project) = send(authed(
                "POST",
                "/automation/projects",
                &token,
                json!({ "name": name }),
            ))
            .await;
            assert_eq!(status, StatusCode::OK);
            created.push(project);
        }
        let target_id = created[0]["id"].as_str().expect("an id").to_string();
        let other_id = created[1]["id"].as_str().expect("an id").to_string();

        // Save to the target's path while claiming to be the other in the body.
        let mut body = created[1].clone();
        body["name"] = json!("Rewritten");
        send(authed(
            "PUT",
            &format!("/automation/projects/{target_id}"),
            &token,
            body,
        ))
        .await;

        let (_, untouched) = send(authed(
            "GET",
            &format!("/automation/projects/{other_id}"),
            &token,
            json!({}),
        ))
        .await;
        assert_eq!(
            untouched["name"], "Other",
            "a save must not rewrite the project its path did not name"
        );
    }

    /// Running against a profile that is not running is refused, rather than
    /// launching a browser nobody asked for.
    #[tokio::test]
    async fn running_against_a_stopped_profile_is_refused() {
        let (_store, token, _lock) = scratch_store();

        let (_, created) = send(authed(
            "POST",
            "/automation/projects",
            &token,
            json!({ "name": "Needs a browser" }),
        ))
        .await;
        let id = created["id"].as_str().expect("an id").to_string();

        // Creation only takes a name, so the block that needs a browser goes
        // in with a save. Without it the project is empty, needs no browser,
        // and would run happily against a profile that is not there.
        let mut project = created.clone();
        project["blocks"] = json!([
            { "id": "a", "kind": "navigate", "params": { "url": "https://example.com" } }
        ]);
        let (status, _) = send(authed(
            "PUT",
            &format!("/automation/projects/{id}"),
            &token,
            project,
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "the project should have saved");

        let (status, body) = send(authed(
            "POST",
            &format!("/automation/projects/{id}/run"),
            &token,
            json!({ "profile_id": "no-such-profile-is-running" }),
        ))
        .await;

        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "a run against a stopped profile should be refused"
        );
        assert!(
            body.to_string().contains("not running"),
            "the refusal should say why: {body}"
        );
    }

    /// Running a project that does not exist is a 404, not a 500.
    #[tokio::test]
    async fn running_an_unknown_project_is_not_found() {
        let (_store, token, _lock) = scratch_store();

        let (status, _) = send(authed(
            "POST",
            "/automation/projects/no-such-project/run",
            &token,
            json!({ "profile_id": "anything" }),
        ))
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// The guarantee that lets the rest of the backend move to error codes.
    ///
    /// A command shared between the interface and this API answers with a
    /// marker so the toast can be translated. A script author has no
    /// dictionary, so `ApiError` resolves it first. If that ever regresses,
    /// scripts start seeing `[[shardx:profile.nameTaken]]` where a sentence
    /// used to be, and only this test would notice.
    #[tokio::test]
    async fn an_error_code_reaches_the_caller_as_english_not_a_marker() {
        let (_store, token, _lock) = scratch_store();

        // An invalid name is the cheapest error that travels the shared
        // profile path, so it exercises the real conversion rather than a
        // hand-built ApiError.
        let (status, body) = send(authed(
            "POST",
            "/profiles",
            &token,
            json!({ "name": "   ", "fingerprint": {} }),
        ))
        .await;

        assert_eq!(status, StatusCode::BAD_REQUEST, "body was {body}");
        let message = body
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or_default();
        assert!(!message.is_empty(), "no error text at all: {body}");
        assert!(
            !message.contains("[[shardx:"),
            "a marker leaked to a script author: {message}"
        );
    }

    /// A restore takes no profile claim, so only the API's own check keeps it
    /// out of a data root that is being moved.
    #[test]
    fn api_writes_wait_for_a_data_root_move() {
        let (_store, token, _lock) = scratch_store();
        let mut profile = crate::profile::StoredProfile::default();
        crate::profile::save_raw(&mut profile).unwrap();
        let id = profile.meta.id;
        crate::trash::move_to_trash(&id).unwrap();

        let (status, body) = crate::migrate::guarded(|| {
            Ok(tokio::runtime::Runtime::new()?.block_on(send(authed(
                "POST",
                &format!("/trash/{id}/restore"),
                &token,
                Value::Null,
            ))))
        })
        .unwrap();
        let still_trashed = crate::profile::load_raw(&id).is_err();
        crate::store::set_config_root(None);
        assert_eq!(status, StatusCode::CONFLICT, "body was {body}");
        assert!(
            body["error"]
                .as_str()
                .unwrap_or_default()
                .contains("being moved"),
            "{body}"
        );
        assert!(still_trashed, "the restore did not run");
    }
}

#[cfg(test)]
mod profile_proxy_password_tests {
    //! Changing the password of a profile's proxy, through the API.
    //!
    //! The duplicate check keys on the whole connection tuple (#72), so a new
    //! password no longer matches the stored entry. For a profile that is
    //! already bound to that endpoint and login, the new password is a change
    //! to the proxy it uses, not a second proxy: the bound entry is updated and
    //! keeps its id, and no new entry appears in the list.

    // Same reason as the automation tests: the store root is process-global
    // and the guard is held across the awaits on purpose.
    #![allow(clippy::await_holding_lock)]

    use super::automation_endpoint_tests::{authed, scratch_store, send};
    use axum::http::StatusCode;
    use serde_json::{json, Value};

    // Port 9 on loopback refuses at once, so the best-effort test the API runs
    // after storing a proxy fails fast instead of waiting on the network.
    const OLD: &str = "http://rebind-user:old-pass@127.0.0.1:9";
    const NEW: &str = "http://rebind-user:new-pass@127.0.0.1:9";

    async fn profile_bound_to(token: &str, proxy: &str) -> (String, String) {
        let (status, body) = send(authed(
            "POST",
            "/profiles",
            token,
            json!({ "name": "proxy password change", "fingerprint": {}, "proxy": proxy }),
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "body was {body}");
        let id = body["id"].as_str().expect("a profile id").to_string();
        let proxy_id = body["proxy_id"]
            .as_str()
            .expect("a bound proxy")
            .to_string();
        (id, proxy_id)
    }

    #[tokio::test]
    async fn a_new_password_updates_the_bound_proxy_instead_of_adding_one() {
        let (_store, token, _lock) = scratch_store();
        let (profile, bound) = profile_bound_to(&token, OLD).await;

        let (status, body) = send(authed(
            "PATCH",
            &format!("/profiles/{profile}"),
            &token,
            json!({ "proxy": NEW }),
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "body was {body}");

        let proxies = crate::proxy::list().expect("read the proxy store");
        assert_eq!(proxies.len(), 1, "the password change added a proxy");
        assert_eq!(proxies[0].id, bound, "the bound proxy was replaced");
        assert_eq!(
            proxies[0].password, "new-pass",
            "the new password was dropped"
        );
        let (_, profile_now) = send(authed(
            "GET",
            &format!("/profiles/{profile}"),
            &token,
            Value::Null,
        ))
        .await;
        assert_eq!(profile_now["_meta"]["proxy_id"], json!(bound));
    }

    #[tokio::test]
    async fn the_profile_list_carries_each_profiles_tags() {
        let (_store, token, _lock) = scratch_store();
        let (status, created) = send(authed(
            "POST",
            "/profiles",
            &token,
            json!({ "name": "tagged", "fingerprint": {} }),
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "body was {created}");
        let id = created["id"].as_str().expect("a profile id").to_string();

        let (_, before) = send(authed("GET", "/profiles", &token, Value::Null)).await;
        assert_eq!(before[0]["tags"], json!([]));

        crate::profile::set_tags(&id, &["Client A".to_string()]).expect("tag the profile");
        let (status, after) = send(authed("GET", "/profiles", &token, Value::Null)).await;
        assert_eq!(status, StatusCode::OK, "body was {after}");
        assert_eq!(after[0]["id"], json!(id));
        assert_eq!(after[0]["tags"], json!(["Client A"]));
    }

    #[tokio::test]
    async fn a_profile_shows_what_its_last_launch_resolved_and_an_edit_keeps_it() {
        let (_store, token, _lock) = scratch_store();
        let (status, created) = send(authed(
            "POST",
            "/profiles",
            &token,
            json!({ "name": "resolved at launch", "fingerprint": {} }),
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "body was {created}");
        let id = created["id"].as_str().expect("a profile id").to_string();
        let path = format!("/profiles/{id}");

        // Before any launch: the key is there, empty, and an old record loads.
        let (_, before) = send(authed("GET", &path, &token, Value::Null)).await;
        assert_eq!(before["last_launch"], Value::Null);

        let resolved = crate::last_launch::LastLaunch {
            source: "proxy-live".into(),
            timezone: "Pacific/Honolulu".into(),
            locale: "en-US".into(),
            exit_ip: "203.0.113.9".into(),
            exit_country: "US".into(),
            ..Default::default()
        };
        crate::profile::touch_launched(&id, None, resolved).expect("record the launch");
        let (_, after) = send(authed("GET", &path, &token, Value::Null)).await;
        assert_eq!(after["last_launch"]["timezone"], json!("Pacific/Honolulu"));
        assert_eq!(after["last_launch"]["exit_ip"], json!("203.0.113.9"));
        assert!(after["last_launch"]["resolved_at"]
            .as_str()
            .is_some_and(|at| at.starts_with('@')));
        assert!(
            after["_meta"].get("last_launch").is_none(),
            "not duplicated in _meta"
        );

        // An edit, even one that brings a record of its own, never replaces it.
        let (status, _) = send(authed("PATCH", &path, &token, json!({ "notes": "edited" }))).await;
        assert_eq!(status, StatusCode::OK);
        let mut forged = crate::profile::load_raw(&id).unwrap();
        forged.meta.last_launch = Some(crate::last_launch::LastLaunch {
            timezone: "Mars/Olympus".into(),
            ..Default::default()
        });
        crate::profile::save_raw(&mut forged).unwrap();
        let (_, kept) = send(authed("GET", &path, &token, Value::Null)).await;
        assert_eq!(kept["notes"], json!("edited"));
        assert_eq!(kept["last_launch"]["timezone"], json!("Pacific/Honolulu"));
    }

    #[tokio::test]
    async fn tags_go_in_on_create_change_on_edit_and_list_with_counts() {
        let (_store, token, _lock) = scratch_store();
        let (status, created) = send(authed(
            "POST",
            "/profiles",
            &token,
            json!({ "name": "tagged on create", "fingerprint": {}, "tags": ["  Client   A ", "client a", "VIP"] }),
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "body was {created}");
        assert_eq!(created["tags"], json!(["Client A", "VIP"]));
        let id = created["id"].as_str().expect("a profile id").to_string();

        let (status, edited) = send(authed(
            "PATCH",
            &format!("/profiles/{id}"),
            &token,
            json!({ "notes": "kept", "tags": ["vip", "New"] }),
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "body was {edited}");
        assert_eq!(edited["_meta"]["tags"], json!(["VIP", "New"]));
        assert_eq!(edited["notes"], json!("kept"));

        // An edit that does not mention tags leaves them alone.
        let (_, untouched) = send(authed(
            "PATCH",
            &format!("/profiles/{id}"),
            &token,
            json!({ "notes": "again" }),
        ))
        .await;
        assert_eq!(untouched["_meta"]["tags"], json!(["VIP", "New"]));

        // Past the cap the whole edit is refused, notes included.
        let many: Vec<String> = (0..=crate::profile::MAX_TAGS_PER_PROFILE)
            .map(|i| format!("t{i}"))
            .collect();
        let (status, _) = send(authed(
            "PATCH",
            &format!("/profiles/{id}"),
            &token,
            json!({ "notes": "not saved", "tags": many }),
        ))
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (_, after) = send(authed(
            "GET",
            &format!("/profiles/{id}"),
            &token,
            Value::Null,
        ))
        .await;
        assert_eq!(after["notes"], json!("again"));
        assert_eq!(after["_meta"]["tags"], json!(["VIP", "New"]));

        let (status, tags) = send(authed("GET", "/tags", &token, Value::Null)).await;
        assert_eq!(status, StatusCode::OK, "body was {tags}");
        assert_eq!(
            tags,
            json!([
                { "name": "New", "color": null, "count": 1 },
                { "name": "VIP", "color": null, "count": 1 },
            ])
        );

        let (status, _) = send(
            axum::http::Request::builder()
                .method("GET")
                .uri("/tags")
                .body(axum::body::Body::empty())
                .expect("build the request"),
        )
        .await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn tags_are_made_recolored_assigned_and_deleted_over_the_api() {
        let (_store, token, _lock) = scratch_store();
        let (_, created) = send(authed(
            "POST",
            "/profiles",
            &token,
            json!({ "name": "to tag", "fingerprint": {}, "tags": ["Old"] }),
        ))
        .await;
        let id = created["id"].as_str().expect("a profile id").to_string();

        // A tag nobody carries yet exists once it has a color.
        let (status, made) = send(authed(
            "POST",
            "/tags",
            &token,
            json!({ "name": "  Client   A ", "color": "teal" }),
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "body was {made}");
        assert_eq!(
            made,
            json!({ "name": "Client A", "color": "teal", "count": 0 })
        );

        // The same name, case aside, is that tag: recolored, not duplicated.
        let (_, recolored) = send(authed(
            "POST",
            "/tags",
            &token,
            json!({ "name": "client a", "color": "red" }),
        ))
        .await;
        assert_eq!(
            recolored,
            json!({ "name": "Client A", "color": "red", "count": 0 })
        );

        for bad in [
            json!({ "name": "   ", "color": "red" }),
            json!({ "name": "X", "color": "Not A Color" }),
        ] {
            let (status, body) = send(authed("POST", "/tags", &token, bad)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "body was {body}");
        }
        // The color is required: a tag with neither profile nor color is nothing.
        let (status, _) = send(authed("POST", "/tags", &token, json!({ "name": "X" }))).await;
        assert!(status.is_client_error());

        // Assigning replaces the profile's tags, in the spelling the tag has.
        let (status, set) = send(authed(
            "PUT",
            &format!("/profiles/{id}/tags"),
            &token,
            json!({ "tags": ["CLIENT a", "old", "client A"] }),
        ))
        .await;
        assert_eq!(status, StatusCode::OK, "body was {set}");
        assert_eq!(set, json!({ "id": id, "tags": ["Client A", "Old"] }));

        // An unknown tag changes nothing.
        let (status, refused) = send(authed(
            "PUT",
            &format!("/profiles/{id}/tags"),
            &token,
            json!({ "tags": ["Client A", "Typo"] }),
        ))
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "body was {refused}");
        assert!(refused["error"]
            .as_str()
            .unwrap_or_default()
            .contains("Typo"));
        let (_, unchanged) = send(authed(
            "GET",
            &format!("/profiles/{id}"),
            &token,
            Value::Null,
        ))
        .await;
        assert_eq!(unchanged["_meta"]["tags"], json!(["Client A", "Old"]));

        let (status, _) = send(authed(
            "PUT",
            "/profiles/nope/tags",
            &token,
            json!({ "tags": [] }),
        ))
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // Deleting takes the tag off the profile and forgets its color.
        let (status, deleted) =
            send(authed("DELETE", "/tags/client%20a", &token, Value::Null)).await;
        assert_eq!(status, StatusCode::OK, "body was {deleted}");
        assert_eq!(
            deleted,
            json!({ "deleted": true, "name": "Client A", "profiles": 1 })
        );
        let (_, after) = send(authed(
            "GET",
            &format!("/profiles/{id}"),
            &token,
            Value::Null,
        ))
        .await;
        assert_eq!(after["_meta"]["tags"], json!(["Old"]));
        let (_, listed) = send(authed("GET", "/tags", &token, Value::Null)).await;
        assert_eq!(
            listed,
            json!([{ "name": "Old", "color": null, "count": 1 }])
        );
        let (status, _) = send(authed("DELETE", "/tags/client%20a", &token, Value::Null)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // [] takes every tag off.
        let (_, cleared) = send(authed(
            "PUT",
            &format!("/profiles/{id}/tags"),
            &token,
            json!({ "tags": [] }),
        ))
        .await;
        assert_eq!(cleared, json!({ "id": id, "tags": [] }));
    }

    #[tokio::test]
    async fn the_tag_writes_need_the_token() {
        let (_store, _token, _lock) = scratch_store();
        for (method, uri) in [
            ("POST", "/tags"),
            ("DELETE", "/tags/x"),
            ("PUT", "/profiles/x/tags"),
        ] {
            let (status, _) = send(
                axum::http::Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("content-type", "application/json")
                    .body(axum::body::Body::from("{}"))
                    .expect("build the request"),
            )
            .await;
            assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {uri}");
        }
    }
}

#[cfg(test)]
mod clone_and_proxy_endpoint_tests {
    #![allow(clippy::await_holding_lock)]

    use super::automation_endpoint_tests::{authed, scratch_store, send};
    use axum::http::StatusCode;
    use serde_json::{json, Value};

    #[tokio::test]
    async fn a_pasted_list_is_imported_once_and_names_the_lines_it_left_out() {
        let (_store, token, _lock) = scratch_store();
        let text = "gate.example:1080:user:pass\nnot a proxy\nhttp://u:p@other.example:8080";
        let import = |text: &str| {
            let body = json!({ "text": text });
            send(authed("POST", "/proxies/import", &token, body))
        };
        let (status, first) = import(text).await;
        assert_eq!(status, StatusCode::OK, "{first}");
        assert_eq!(first["added"], 2);
        assert_eq!(first["skipped_lines"], json!([2]));
        assert_eq!(first["proxies"].as_array().unwrap().len(), 2);
        assert!(!first.to_string().contains("pass"), "{first}");

        // The second time nothing is added, and the ids still come back.
        let (_, again) = import(text).await;
        assert_eq!(again["added"], 0);
        assert_eq!(again["proxies"], first["proxies"]);
    }

    #[tokio::test]
    async fn a_proxy_edit_changes_only_what_it_names() {
        let (_store, token, _lock) = scratch_store();
        let line = json!({ "proxy": "socks5://user:old@gate.example:1080", "name": "Gate" });
        let (_, added) = send(authed("POST", "/proxies", &token, line)).await;
        let path = format!("/proxies/{}", added["id"].as_str().unwrap());

        let change = json!({ "password": "new", "port": 1081 });
        let (status, edited) = send(authed("PATCH", &path, &token, change)).await;
        assert_eq!(status, StatusCode::OK, "{edited}");
        assert_eq!(edited["port"], 1081);
        assert_eq!(edited["name"], "Gate");
        assert!(edited.get("password").is_none());
        let stored = crate::proxy::list().unwrap();
        assert_eq!(stored.len(), 1);
        assert_eq!(
            (stored[0].username.as_str(), stored[0].password.as_str()),
            ("user", "new")
        );

        for refused in [
            json!({ "host": " " }),
            json!({ "port": 0 }),
            // The stored login would go to a host the caller picked.
            json!({ "host": "evil.example" }),
            json!({ "host": "evil.example", "username": "user" }),
        ] {
            let (status, body) = send(authed("PATCH", &path, &token, refused)).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
        assert_eq!(crate::proxy::list().unwrap()[0].host, "gate.example");
        let (_, _) = send(authed("PATCH", &path, &token, json!({ "kind": "https" }))).await;
        let (status, body) = send(authed("PATCH", &path, &token, json!({ "kind": "http" }))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let moved = json!({ "host": "new.example", "username": "u", "password": "p" });
        let (status, body) = send(authed("PATCH", &path, &token, moved)).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        // A type the launcher cannot use, and a field it does not have.
        for refused in [json!({ "kind": "socks4" }), json!({ "pasword": "x" })] {
            let (status, body) = send(authed("PATCH", &path, &token, refused)).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
        }
        let (status, _) = send(authed("PATCH", "/proxies/gone", &token, json!({}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _) = send(authed("POST", "/proxies/gone/test", &token, json!({}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn a_chain_is_set_over_the_api_and_sends_no_stored_login_elsewhere() {
        let (_store, token, _lock) = scratch_store();
        let add = |body: Value| send(authed("POST", "/proxies", &token, body));
        let edit = |id: &Value, body: Value| {
            let path = format!("/proxies/{}", id.as_str().unwrap());
            send(authed("PATCH", &path, &token, body))
        };
        let (_, first) = add(json!({ "proxy": "http://first.example:8080" })).await;
        assert_eq!(first["via"], Value::Null);
        let line = "http://user:pass@second.example:8080";
        let (status, second) = add(json!({ "proxy": line, "via": first["id"] })).await;
        assert_eq!(status, StatusCode::OK, "{second}");
        assert_eq!(second["via"], first["id"]);

        // The second login would pass through a host the caller picked.
        let (status, body) = edit(&first["id"], json!({ "host": "evil.example" })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        // Nor may it start to pass in the clear.
        let (status, body) = edit(&first["id"], json!({ "kind": "https" })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, body) = edit(&first["id"], json!({ "kind": "http" })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, body) = edit(&first["id"], json!({ "port": 8081 })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (_, third) = add(json!({ "proxy": "http://third.example:8080" })).await;
        let (status, body) = edit(&second["id"], json!({ "via": third["id"] })).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let login = json!({ "via": third["id"], "username": "user", "password": "pass" });
        let (status, body) = edit(&second["id"], login).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["via"], third["id"]);

        for via in [&json!("gone"), &second["id"], &third["id"]] {
            let (status, body) = edit(&third["id"], json!({ "via": via })).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        }
        let (status, body) = edit(&second["id"], json!({ "via": "" })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(body["via"], Value::Null);
    }

    #[tokio::test]
    async fn a_failed_proxy_test_is_an_answer_and_shows_in_the_list() {
        let (_store, token, _lock) = scratch_store();
        // A port that was free a moment ago refuses the connection.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .unwrap()
            .port();
        let proxy = json!({ "proxy": format!("http://127.0.0.1:{port}") });
        let (_, added) = send(authed("POST", "/proxies", &token, proxy)).await;
        let (_, list) = send(authed("GET", "/proxies", &token, Value::Null)).await;
        assert_eq!(list[0]["last_test"], Value::Null);

        let path = format!("/proxies/{}/test", added["id"].as_str().unwrap());
        let (status, tested) = send(authed("POST", &path, &token, Value::Null)).await;
        assert_eq!(status, StatusCode::OK, "{tested}");
        assert_eq!(tested["status"], "failed");
        let (_, list) = send(authed("GET", "/proxies", &token, Value::Null)).await;
        assert_eq!(list[0]["last_test"]["status"], "failed");
        assert!(list[0]["last_test"]["tested_at"].as_u64().unwrap() > 0);

        // The result stays through a new name, not through a new address.
        let edit = path.trim_end_matches("/test");
        for (change, kept) in [
            (json!({ "name": "Gate" }), true),
            (json!({ "port": 9 }), false),
        ] {
            let (status, _) = send(authed("PATCH", edit, &token, change)).await;
            assert_eq!(status, StatusCode::OK);
            let (_, list) = send(authed("GET", "/proxies", &token, Value::Null)).await;
            assert_eq!(list[0]["last_test"].is_object(), kept);
        }
    }

    #[tokio::test]
    async fn a_profile_is_copied_once_or_once_per_name() {
        let (_store, token, _lock) = scratch_store();
        let mut stored: crate::profile::StoredProfile =
            serde_json::from_value(json!({ "name": "Shop" })).unwrap();
        crate::profile::save_raw(&mut stored).unwrap();
        let path = format!("/profiles/{}/clone", stored.meta.id);
        let (_, proxy) = send(authed(
            "POST",
            "/proxies",
            &token,
            json!({ "proxy": "gate.example:1080" }),
        ))
        .await;
        let proxy = proxy["id"].as_str().unwrap();

        let bare = axum::http::Request::builder()
            .method("POST")
            .uri(&path)
            .header("authorization", format!("Bearer {token}"))
            .body(axum::body::Body::empty())
            .unwrap();
        let (status, one) = send(bare).await;
        assert_eq!(status, StatusCode::OK, "{one}");
        assert_eq!(one["copies"][0]["name"], "Shop (copy)");

        let two = json!({ "names": ["Shop 1", "Shop 2"], "proxy_ids": [proxy, ""] });
        let (status, two) = send(authed("POST", &path, &token, two)).await;
        assert_eq!(status, StatusCode::OK, "{two}");
        assert_eq!(two["copies"][0]["proxy_id"], proxy);
        assert_eq!(two["copies"][1]["proxy_id"], Value::Null);

        let many: Vec<String> = (0..101).map(|n| format!("Many {n}")).collect();
        for (body, expected) in [
            (json!({ "names": ["Shop 1"] }), StatusCode::BAD_REQUEST),
            (json!({ "names": "Shop 3" }), StatusCode::BAD_REQUEST),
            (json!({ "names": many }), StatusCode::BAD_REQUEST),
            (
                json!({ "names": ["Shop 3"], "proxy_ids": [] }),
                StatusCode::BAD_REQUEST,
            ),
            (
                json!({ "names": ["Shop 3"], "proxy_ids": ["gone"] }),
                StatusCode::BAD_REQUEST,
            ),
            // Shop 1 has that proxy already.
            (
                json!({ "names": ["Shop 3"], "proxy_ids": [proxy] }),
                StatusCode::CONFLICT,
            ),
        ] {
            let (status, answer) = send(authed("POST", &path, &token, body)).await;
            assert_eq!(status, expected, "{answer}");
        }
        assert_eq!(crate::profile::list_all().unwrap().len(), 4);
        stored.meta.temporary = true;
        crate::profile::save_raw(&mut stored).unwrap();
        let (status, body) = send(authed("POST", &path, &token, json!({}))).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
        let (status, _) = send(authed("POST", "/profiles/gone/clone", &token, json!({}))).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// Every route of `router()` is in openapi.yaml with its methods, and the other way round.
    #[test]
    fn the_openapi_file_lists_exactly_the_mounted_routes() {
        use std::collections::BTreeSet;
        const METHODS: [&str; 5] = ["get", "post", "put", "patch", "delete"];
        let source = include_str!("api.rs").replace("\r\n", "\n");
        let start = source.find("fn router() -> Router {").unwrap();
        let body = &source[start..start + source[start..].find("\n}\n").unwrap()];
        let mut mounted = BTreeSet::new();
        for route in body.split(".route(").skip(1) {
            let path = route.split('"').nth(1).unwrap();
            let path: Vec<String> = path
                .split('/')
                .map(|seg| match seg.strip_prefix(':') {
                    Some(name) => format!("{{{name}}}"),
                    None => seg.to_owned(),
                })
                .collect();
            for method in METHODS {
                if route.contains(&format!("{method}(")) {
                    mounted.insert(format!("{method} {}", path.join("/")));
                }
            }
        }
        let mut documented = BTreeSet::new();
        let mut path = "";
        for line in include_str!("../../openapi.yaml").lines() {
            if let Some(p) = line.strip_prefix("  /") {
                path = p.trim_end_matches(':');
            } else if !line.starts_with(' ') && !line.is_empty() {
                path = "";
            } else if let Some(method) = line
                .strip_prefix("    ")
                .and_then(|l| l.strip_suffix(':'))
                .filter(|m| METHODS.contains(m) && !path.is_empty())
            {
                documented.insert(format!("{method} /{path}"));
            }
        }
        assert!(mounted.len() > 40, "{mounted:?}");
        assert_eq!(mounted, documented);
    }
}

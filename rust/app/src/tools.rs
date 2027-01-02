//! The tools that need no browser connection, ported from mcp/index.js with the same
//! argument validation (zod, as the MCP SDK words it), requests and output.

use crate::js::{self, prop, truthy};
use crate::launcher_cli::Credential;
use crate::lifecycle::{self, Launcher, opt};
use crate::{checkpoint, procs};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::Method;
use serde_json::{Map, Value, json};

pub const RUST_TOOLS: [&str; 46] = [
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
    "verification_checkpoint",
    "cleanup_stale_profile_processes",
    "import_cookies",
    "run_automation_project",
    "record_profile_traffic",
    "clone_profile",
    "edit_proxy",
    "test_proxy",
    "import_proxies",
];

// ---------- argument validation ----------

#[derive(Clone, Copy)]
enum Ty {
    Str,
    Bool,
    Num,
    /// `z.number().int().positive().max(50)`
    Limit,
    /// `z.number().int().min(0).max(60000)`
    SettleMs,
    /// `z.number().int().min(min).max(max)`
    IntIn(u32, u32),
    /// `z.enum([...])`
    OneOf(&'static [&'static str]),
    Platform,
    ProxyKind,
    Strings,
    /// `z.array(z.any())`
    Array,
    /// `z.record(z.string(), z.any())`
    Record,
    /// `z.record(z.string(), z.string())`
    StrRecord,
    Any,
    Noise,
}
use Ty::*;

/// `max_chars` of the page-content tools: `z.number().int().min(1).max(100000000)`.
const MAX_CHARS: Ty = IntIn(1, 100_000_000);
/// `snapshot_after` of the tools that act on the page.
const AFTER: Ty = OneOf(&["diff", "full"]);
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
        "clone_profile" => &[
            ("id", Str, REQ),
            ("names", Strings, OPT),
            ("proxy_ids", Strings, OPT),
        ],
        "edit_proxy" => &[
            ("id", Str, REQ),
            ("kind", ProxyKind, OPT),
            ("host", Str, OPT),
            ("port", Num, OPT),
            ("username", Str, OPT),
            ("password", Str, OPT),
            ("name", Str, OPT),
            ("country", Str, OPT),
            ("notes", Str, OPT),
            ("via", Str, OPT),
        ],
        "import_proxies" => &[("text", Str, REQ), ("kind", ProxyKind, OPT)],
        "test_proxy" | "get_profile" | "delete_profile" | "delete_proxy" | "delete_extension"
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
            ("via", Str, OPT),
        ],
        "add_extension" => &[("url", Str, OPT), ("path", Str, OPT)],
        "save_bookmark" => &[
            ("id", Str, OPT),
            ("url", Str, REQ),
            ("title", Str, OPT),
            ("folder", Str, OPT),
        ],
        "get_automation_project" => &[("project_id", Str, REQ)],
        "verification_checkpoint" => &[
            ("profile_id", Str, OPT),
            ("profile_query", Str, OPT),
            ("exact", Bool, OPT),
        ],
        "cleanup_stale_profile_processes" => &[
            ("profile_id", Str, OPT),
            ("profile_query", Str, OPT),
            ("exact", Bool, OPT),
            ("dry_run", Bool, OPT),
        ],
        "import_cookies" => &[
            ("id", Str, REQ),
            ("cookies", Array, OPT),
            ("text", Str, OPT),
        ],
        "run_automation_project" => &[
            ("project_id", Str, REQ),
            ("profile_id", Str, OPT),
            ("profile_query", Str, OPT),
            ("exact", Bool, OPT),
            ("headless", Bool, OPT),
            ("keep_running", Bool, OPT),
            ("variables", StrRecord, OPT),
        ],
        "record_profile_traffic" => &[
            ("url", Str, REQ),
            ("profile_id", Str, OPT),
            ("profile_query", Str, OPT),
            ("exact", Bool, OPT),
            ("headless", Bool, OPT),
            ("keep_running", Bool, OPT),
            ("settle_ms", SettleMs, OPT),
            ("url_contains", Str, OPT),
        ],
        // The browser tools.
        "browser_navigate" => &[
            ("profile_id", Str, REQ),
            ("url", Str, REQ),
            ("headless", Bool, OPT),
            ("snapshot_after", AFTER, OPT),
        ],
        "browser_current_url"
        | "browser_back"
        | "browser_forward"
        | "browser_reload"
        | "browser_frames"
        | "browser_scroll_to_bottom" => &[("profile_id", Str, REQ)],
        "browser_content" | "browser_text" | "browser_links" => &[
            ("profile_id", Str, REQ),
            ("max_chars", MAX_CHARS, OPT),
            ("filename", Str, OPT),
        ],
        "browser_get_html" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, OPT),
            ("max_chars", MAX_CHARS, OPT),
            ("filename", Str, OPT),
        ],
        "browser_get_texts" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, REQ),
            ("max_chars", MAX_CHARS, OPT),
            ("filename", Str, OPT),
        ],
        "browser_get_text"
        | "browser_input_value"
        | "browser_exists"
        | "browser_count"
        | "browser_element_state"
        | "browser_bounding_box" => &[("profile_id", Str, REQ), ("selector", Str, REQ)],
        "browser_get_attribute" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, REQ),
            ("name", Str, REQ),
        ],
        "browser_evaluate" => &[
            ("profile_id", Str, REQ),
            ("expression", Str, REQ),
            ("max_chars", MAX_CHARS, OPT),
            ("filename", Str, OPT),
        ],
        "browser_pdf" => &[
            ("profile_id", Str, REQ),
            ("max_chars", MAX_CHARS, OPT),
            ("filename", Str, OPT),
        ],
        "browser_find" => &[
            ("profile_id", Str, REQ),
            ("query", Str, REQ),
            ("regex", Bool, OPT),
            ("ignore_case", Bool, OPT),
            ("context", IntIn(0, 20), OPT),
            ("fresh", Bool, OPT),
            ("max_chars", MAX_CHARS, OPT),
            ("filename", Str, OPT),
        ],
        "browser_fill_form" => &[
            ("profile_id", Str, REQ),
            ("fields", Array, REQ),
            ("human", Bool, OPT),
            ("snapshot_after", AFTER, OPT),
        ],
        "browser_frame_evaluate" => &[
            ("profile_id", Str, REQ),
            ("frame", Str, REQ),
            ("expression", Str, REQ),
        ],
        "safe_open_url" => &[
            ("profile_id", Str, OPT),
            ("profile_query", Str, OPT),
            ("exact", Bool, OPT),
            ("url", Str, REQ),
            ("headless", Bool, OPT),
            ("keep_running", Bool, OPT),
            ("verification_timeout_ms", IntIn(0, 600000), OPT),
        ],
        "challenge_status" => &[
            ("profile_id", Str, OPT),
            ("profile_query", Str, OPT),
            ("exact", Bool, OPT),
        ],
        "wait_for_human_verification" => &[
            ("profile_id", Str, OPT),
            ("profile_query", Str, OPT),
            ("exact", Bool, OPT),
            ("timeout_ms", IntIn(1000, 600000), OPT),
        ],
        "devtools_context" => &[
            ("profile_id", Str, OPT),
            ("profile_query", Str, OPT),
            ("exact", Bool, OPT),
            ("headless", Bool, OPT),
        ],
        "stop_profile" => &[("id", Str, REQ)],
        "browser_wait_for_selector" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, REQ),
            (
                "state",
                OneOf(&["attached", "detached", "visible", "hidden"]),
                OPT,
            ),
            ("timeout_ms", Num, OPT),
        ],
        "browser_wait_for_load" => &[
            ("profile_id", Str, REQ),
            (
                "state",
                OneOf(&["load", "domcontentloaded", "networkidle"]),
                OPT,
            ),
        ],
        "browser_wait" => &[("profile_id", Str, REQ), ("ms", Num, REQ)],
        "browser_wait_for_url" => &[
            ("profile_id", Str, REQ),
            ("url", Str, REQ),
            ("timeout_ms", Num, OPT),
        ],
        "browser_wait_for_function" => &[
            ("profile_id", Str, REQ),
            ("expression", Str, REQ),
            ("timeout_ms", Num, OPT),
        ],
        "browser_aria_snapshot" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, OPT),
            ("depth", IntIn(1, 100), OPT),
            ("max_chars", MAX_CHARS, OPT),
            ("filename", Str, OPT),
            ("mode", OneOf(&["default", "ai"]), OPT),
            ("diff", Bool, OPT),
        ],
        "browser_click" | "browser_double_click" | "browser_right_click" | "browser_hover" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, REQ),
            ("snapshot_after", AFTER, OPT),
        ],
        "browser_focus" => &[("profile_id", Str, REQ), ("selector", Str, REQ)],
        "browser_fill" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, REQ),
            ("text", Str, REQ),
            ("snapshot_after", AFTER, OPT),
        ],
        "browser_type" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, REQ),
            ("text", Str, REQ),
            ("delay_ms", Num, OPT),
            ("snapshot_after", AFTER, OPT),
        ],
        "browser_press" => &[
            ("profile_id", Str, REQ),
            ("key", Str, REQ),
            ("snapshot_after", AFTER, OPT),
        ],
        "browser_press_on" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, REQ),
            ("key", Str, REQ),
            ("snapshot_after", AFTER, OPT),
        ],
        "browser_insert_text" => &[("profile_id", Str, REQ), ("text", Str, REQ)],
        "browser_select_option" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, REQ),
            ("value", Str, REQ),
            ("by", OneOf(&["value", "label"]), OPT),
            ("snapshot_after", AFTER, OPT),
        ],
        "browser_set_checkbox" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, REQ),
            ("checked", Bool, REQ),
            ("snapshot_after", AFTER, OPT),
        ],
        "browser_scroll" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, OPT),
            ("dy", Num, OPT),
            ("dx", Num, OPT),
        ],
        "browser_mouse_click" => &[("profile_id", Str, REQ), ("x", Num, REQ), ("y", Num, REQ)],
        "browser_drag" => &[
            ("profile_id", Str, REQ),
            ("from", Str, REQ),
            ("to", Str, REQ),
        ],
        "browser_set_files" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, REQ),
            ("paths", Strings, REQ),
        ],
        "browser_list_tabs"
        | "browser_get_cookies"
        | "browser_clear_cookies"
        | "browser_capture_start"
        | "browser_capture_stop" => &[("profile_id", Str, REQ)],
        "browser_open_tab" => &[("profile_id", Str, REQ), ("url", Str, OPT)],
        "browser_switch_tab" => &[("profile_id", Str, REQ), ("index", Num, REQ)],
        "browser_close_tab" => &[("profile_id", Str, REQ), ("index", Num, OPT)],
        "browser_set_cookies" => &[("profile_id", Str, REQ), ("cookies", Array, REQ)],
        "browser_local_storage" => &[
            ("profile_id", Str, REQ),
            ("action", OneOf(&["get", "set", "remove", "clear"]), REQ),
            ("key", Str, OPT),
            ("value", Str, OPT),
        ],
        "browser_set_extra_headers" => &[("profile_id", Str, REQ), ("headers", StrRecord, REQ)],
        "browser_dialog" => &[
            ("profile_id", Str, REQ),
            ("action", OneOf(&["accept", "dismiss", "off"]), REQ),
            ("prompt_text", Str, OPT),
        ],
        "browser_block_resources" => &[("profile_id", Str, REQ), ("types", Strings, REQ)],
        "browser_wait_for_response" => &[
            ("profile_id", Str, REQ),
            ("url_pattern", Str, REQ),
            ("timeout_ms", Num, OPT),
        ],
        "browser_mock" => &[
            ("profile_id", Str, REQ),
            ("url_pattern", Str, REQ),
            ("status", Num, OPT),
            ("body", Str, OPT),
            ("content_type", Str, OPT),
        ],
        "browser_unmock" => &[("profile_id", Str, REQ), ("url_pattern", Str, OPT)],
        "browser_wait_for_download" => &[
            ("profile_id", Str, REQ),
            ("dir", Str, REQ),
            ("timeout_ms", Num, OPT),
            ("selector", Str, OPT),
        ],
        "browser_intercept" => &[
            ("profile_id", Str, REQ),
            ("url_pattern", Str, REQ),
            ("headers", StrRecord, OPT),
            ("post_data", Str, OPT),
            ("abort", Bool, OPT),
        ],
        "browser_set_network_conditions" => &[
            ("profile_id", Str, REQ),
            ("offline", Bool, OPT),
            ("latency_ms", Num, OPT),
            ("download_kbps", Num, OPT),
            ("upload_kbps", Num, OPT),
        ],
        "browser_screenshot" => &[
            ("profile_id", Str, REQ),
            ("full_page", Bool, OPT),
            ("selector", Str, OPT),
            ("filename", Str, OPT),
            ("type", OneOf(&["png", "jpeg"]), OPT),
            ("quality", IntIn(0, 100), OPT),
        ],
        "browser_element_screenshot" => &[("profile_id", Str, REQ), ("selector", Str, REQ)],
        "browser_set_viewport" => &[
            ("profile_id", Str, REQ),
            ("width", Num, REQ),
            ("height", Num, REQ),
        ],
        "human_move" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, OPT),
            ("x", Num, OPT),
            ("y", Num, OPT),
            ("offset_x", Num, OPT),
            ("offset_y", Num, OPT),
        ],
        "human_click" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, OPT),
            ("x", Num, OPT),
            ("y", Num, OPT),
            ("offset_x", Num, OPT),
            ("offset_y", Num, OPT),
            ("button", OneOf(&["left", "middle", "right"]), OPT),
            ("click_count", IntIn(1, 3), OPT),
        ],
        "human_type" => &[
            ("profile_id", Str, REQ),
            ("text", Str, REQ),
            ("allow_typos", Bool, OPT),
        ],
        "human_fill" => &[
            ("profile_id", Str, REQ),
            ("selector", Str, REQ),
            ("text", Str, REQ),
            ("clear", Bool, OPT),
            ("allow_typos", Bool, OPT),
        ],
        "human_release_pointer" => &[("profile_id", Str, REQ)],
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

/// The argument that names the same element as `key` by the ref of a `mode: "ai"` snapshot.
fn ref_of(key: &str) -> Option<&'static str> {
    match key {
        "selector" => Some("ref"),
        "from" => Some("from_ref"),
        "to" => Some("to_ref"),
        _ => None,
    }
}

/// Parses `args` as the tool's zod object does: unknown keys dropped, shape order kept. An
/// element argument may be given as its ref instead: not both, and (as before) not neither.
pub fn validate(tool: &str, args: &Map<String, Value>) -> Result<Map<String, Value>, String> {
    let mut issues = Vec::new();
    let mut out = Map::new();
    for &(key, ty, optional) in shape(tool) {
        let by_ref = ref_of(key);
        let given = by_ref.and_then(|r| args.get(r));
        if let (Some(r), Some(v)) = (by_ref, given) {
            out.insert(r.to_owned(), check(Str, v, r, &mut issues));
            if v.as_str().is_some_and(|v| !crate::snapshot::valid_ref(v)) {
                issues.push(crate::snapshot::bad_ref(v.as_str().unwrap_or_default()));
            }
            if args.contains_key(key) {
                issues.push(format!("Provide exactly one of {key} or {r}, got both"));
            }
        }
        match args.get(key) {
            None if optional || given.is_some() => {}
            None => {
                let message = match ty {
                    Bool => invalid_type("boolean", None),
                    Strings | Array => invalid_type("array", None),
                    Record | StrRecord => invalid_type("record", None),
                    Num | Limit | SettleMs | IntIn(..) => invalid_type("number", None),
                    OneOf(values) => one_of(values),
                    Platform => one_of(PLATFORMS),
                    ProxyKind => one_of(PROXY_KINDS),
                    _ => invalid_type("string", None),
                };
                issues.push(format!("{message} at {key}"));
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
        Limit | SettleMs | IntIn(..) => match v.as_f64() {
            None => Some(invalid_type("number", Some(v))),
            Some(n) if n.fract() != 0.0 => Some(invalid_type("int", Some(v))),
            Some(n) => {
                // zod runs every check of `.int().positive().max(50)`: both may fail.
                let bound = match (ty, n) {
                    (Limit, n) if n <= 0.0 => Some("Too small: expected number to be >0"),
                    (Limit, n) if n > 50.0 => Some("Too big: expected number to be <=50"),
                    (SettleMs, n) if n < 0.0 => Some("Too small: expected number to be >=0"),
                    (SettleMs, n) if n > 60000.0 => Some("Too big: expected number to be <=60000"),
                    _ => None,
                };
                let range = match ty {
                    IntIn(min, _) if n < f64::from(min) => {
                        Some(format!("Too small: expected number to be >={min}"))
                    }
                    IntIn(_, max) if n > f64::from(max) => {
                        Some(format!("Too big: expected number to be <={max}"))
                    }
                    _ => None,
                };
                for message in safe_int_range(n)
                    .into_iter()
                    .chain(bound.map(str::to_owned))
                    .chain(range)
                {
                    issues.push(format!("{message} at {path}"));
                }
                None
            }
        },
        Platform if !v.as_str().is_some_and(|s| PLATFORMS.contains(&s)) => Some(one_of(PLATFORMS)),
        OneOf(values) if !v.as_str().is_some_and(|s| values.contains(&s)) => Some(one_of(values)),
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
        Array if !v.is_array() => Some(invalid_type("array", Some(v))),
        Record if !v.is_object() => Some(invalid_type("record", Some(v))),
        StrRecord => match v.as_object() {
            None => Some(invalid_type("record", Some(v))),
            Some(entries) => {
                for (k, item) in entries.iter().filter(|(_, item)| !item.is_string()) {
                    issues.push(format!(
                        "{} at {path}.{k}",
                        invalid_type("string", Some(item))
                    ));
                }
                None
            }
        },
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

pub(crate) fn encode(s: &str) -> String {
    utf8_percent_encode(s, URI_COMPONENT).to_string()
}

#[derive(Clone)]
pub struct Api {
    pub base: String,
    pub token: Credential,
    pub http: reqwest::Client,
    /// Lifecycle tasks still running, shared by every clone.
    pub lifecycles: std::sync::Arc<tokio::sync::watch::Sender<usize>>,
}

/// undici's default headersTimeout and bodyTimeout: Node's fetch gives up on a launcher that
/// stops answering after this long, so a hung launcher cannot hold this process open.
const NODE_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(300);

/// Node's fetch ignores HTTP_PROXY; so must this client.
fn client(read_timeout: std::time::Duration) -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .read_timeout(read_timeout)
        .build()
        .expect("an HTTP client without TLS always builds")
}

/// Counts one lifecycle task while it lives.
struct Running(std::sync::Arc<tokio::sync::watch::Sender<usize>>);

impl Drop for Running {
    fn drop(&mut self) {
        self.0.send_modify(|n| *n -= 1);
    }
}

impl Api {
    pub fn from_env() -> Self {
        let base = env_or_user("SHARDX_API");
        let base = if base.is_empty() {
            "http://127.0.0.1:40325"
        } else {
            &base
        };
        Self::new(base, Credential::Token(env_or_user("SHARDX_TOKEN")))
    }

    pub fn new(base: &str, token: Credential) -> Self {
        Api {
            base: base.trim_end_matches('/').to_owned(),
            token,
            http: client(NODE_FETCH_TIMEOUT),
            lifecycles: std::sync::Arc::default(),
        }
    }

    /// Waits for the lifecycle tasks that outlived their requests: a closed client must not
    /// skip stopping a profile, as Node finishes its handlers before it exits.
    pub async fn lifecycles_done(&self) {
        let _ = self.lifecycles.subscribe().wait_for(|n| *n == 0).await;
    }

    pub(crate) async fn call(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, String> {
        self.request(method, path, body).await.map_err(|(_, e)| e)
    }

    /// `call` with the HTTP status of a failed response (0 when there was none).
    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Result<Value, (u16, String)> {
        // `encode` cannot hide an id of "." or "..": URL parsing resolves it, and %2E too, as a
        // dot segment.
        let route = path.split(['?', '#']).next().unwrap_or_default();
        let dots = |seg: &str| {
            matches!(
                seg.to_ascii_lowercase().replace("%2e", ".").as_str(),
                "." | ".."
            )
        };
        // http URLs read `\` as `/`.
        if route.split(['/', '\\']).any(dots) {
            return Err((0, format!("{method} {path} → refused: dot path segment")));
        }
        let url = format!("{}{path}", self.base);
        let parsed = reqwest::Url::parse(&url)
            .map_err(|_| (0, format!("Failed to parse URL from {url}")))?;
        let mut req = self.http.request(method.clone(), parsed);
        if !self.token.is_empty() {
            req = req.header("Authorization", format!("Bearer {}", self.token.bearer()));
        }
        if let Some(body) = &body {
            req = req
                .header("Content-Type", "application/json")
                .body(js::stringify(body, false));
        }
        let res = req
            .send()
            .await
            .map_err(|_| (0, "fetch failed".to_owned()))?;
        let status = res.status().as_u16();
        let bytes = res
            .bytes()
            .await
            .map_err(|_| (0, "terminated".to_owned()))?;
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
            let msg = match (error, &data) {
                (Some(e), _) => js::string(Some(e)),
                // A body the launcher could not read: its answer is plain text.
                (None, Value::String(why))
                    if matches!(status, 400 | 413 | 415 | 422) && !why.is_empty() =>
                {
                    let why: String = why.chars().take(300).collect();
                    format!("HTTP {status}: {why}")
                }
                _ => format!("HTTP {status}"),
            };
            return Err((status, format!("{method} {path} → {msg}")));
        }
        Ok(data)
    }

    pub async fn post(&self, path: &str, body: Value) -> Result<Value, String> {
        self.call(Method::POST, path, Some(body)).await
    }

    /// `cdpEndpoint(profileId, { autostart, headless })` in index.js: the running profile's
    /// `cdp`, starting the profile first when allowed.
    pub async fn cdp_endpoint(
        &self,
        profile: &str,
        autostart: bool,
        headless: bool,
    ) -> Result<Value, String> {
        let running = self.get("/running").await?;
        let Some(list) = running.as_array() else {
            return Err("running.find is not a function".to_owned());
        };
        let entry = list
            .iter()
            .find(|r| r.get("profile_id") == Some(&json!(profile)));
        let mut cdp = entry
            .and_then(|e| e.get("cdp"))
            .filter(|c| truthy(Some(c)))
            .cloned();
        if cdp.is_none() && autostart {
            let started = self
                .post(
                    &format!("/profiles/{}/start", encode(profile)),
                    json!({ "headless": headless }),
                )
                .await?;
            cdp = started.get("cdp").cloned();
        }
        match cdp {
            Some(cdp) if truthy(cdp.get("http_url")) => Ok(cdp),
            _ => Err(format!(
                "profile {profile} is not running with CDP (stop/restart it through MCP or the Automation API to enable DevTools)"
            )),
        }
    }

    pub(crate) async fn get(&self, path: &str) -> Result<Value, String> {
        self.call(Method::GET, path, None).await
    }

    /// Runs a validated tool call; `Ok` is what the Node tool passed to `text()`.
    pub async fn run(&self, tool: &str, a: Map<String, Value>) -> Result<Value, String> {
        let s = |k: &str| js::string(a.get(k));
        let pick = |keys: &[&'static str]| js::object(keys.iter().map(|&k| (k, a.get(k).cloned())));
        let body = Some(Value::Object(a.clone()));
        // The body of the tools whose `id` goes into the path.
        let without_id = || {
            let fields = a.iter().filter(|(k, _)| *k != "id");
            Some(Value::Object(
                fields.map(|(k, v)| (k.clone(), v.clone())).collect(),
            ))
        };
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
            "get_profile" => self.get(&format!("/profiles/{}", encode(&s("id")))).await,
            "new_fingerprint" => self.get(&fingerprint_path(a.get("platform"))).await,
            "create_profile" => self.create_profile(&a).await,
            "create_temporary_profile" => {
                self.call(Method::POST, "/profiles/temporary", body).await
            }
            "edit_profile" => {
                let path = format!("/profiles/{}", encode(&s("id")));
                self.call(Method::PATCH, &path, without_id()).await
            }
            "clone_profile" => {
                let path = format!("/profiles/{}/clone", encode(&s("id")));
                self.call(Method::POST, &path, without_id()).await
            }
            "delete_profile" => {
                self.call(
                    Method::DELETE,
                    &format!("/profiles/{}", encode(&s("id"))),
                    None,
                )
                .await
            }
            "start_profile" => {
                let body = json!({ "headless": truthy(a.get("headless")) });
                let started = self
                    .call(
                        Method::POST,
                        &format!("/profiles/{}/start", encode(&s("id"))),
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
            "import_proxies" => self.call(Method::POST, "/proxies/import", body).await,
            "edit_proxy" => {
                let path = format!("/proxies/{}", encode(&s("id")));
                self.call(Method::PATCH, &path, without_id()).await
            }
            "test_proxy" => {
                let path = format!("/proxies/{}/test", encode(&s("id")));
                self.call(Method::POST, &path, None).await
            }
            "delete_proxy" => {
                self.call(
                    Method::DELETE,
                    &format!("/proxies/{}", encode(&s("id"))),
                    None,
                )
                .await
            }
            "list_extensions" => self.get("/extensions").await,
            "add_extension" => self.call(Method::POST, "/extensions", body).await,
            "delete_extension" => {
                self.call(
                    Method::DELETE,
                    &format!("/extensions/{}", encode(&s("id"))),
                    None,
                )
                .await
            }
            "list_bookmarks" => self.get("/bookmarks").await,
            "save_bookmark" => self.call(Method::POST, "/bookmarks", body).await,
            "delete_bookmark" => {
                self.call(
                    Method::DELETE,
                    &format!("/bookmarks/{}", encode(&s("id"))),
                    None,
                )
                .await
            }
            "list_trash" => self.get("/trash").await,
            "restore_profile" => {
                self.call(
                    Method::POST,
                    &format!("/trash/{}/restore", encode(&s("id"))),
                    None,
                )
                .await
            }
            "purge_profile" => {
                self.call(
                    Method::DELETE,
                    &format!("/trash/{}", encode(&s("id"))),
                    None,
                )
                .await
            }
            "export_cookies" => {
                self.get(&format!("/profiles/{}/cookies", encode(&s("id"))))
                    .await
            }
            "list_automation_projects" => self.get("/automation/projects").await,
            "get_automation_project" => {
                self.get(&format!(
                    "/automation/projects/{}",
                    encode(&s("project_id"))
                ))
                .await
            }
            "verification_checkpoint" => {
                let profile = self.resolve_profile(&a).await?;
                let checkpoint = checkpoint::read(prop(&profile, "id")?)?;
                let next = "Bring the visible verification tab to front and call wait_for_human_verification.";
                Ok(js::object([
                    ("profile", Some(profile_summary(&profile, None)?)),
                    ("pending", Some(json!(checkpoint.is_some()))),
                    (
                        "checkpoint",
                        Some(checkpoint.clone().unwrap_or(Value::Null)),
                    ),
                    ("next_step", checkpoint.is_some().then(|| json!(next))),
                ]))
            }
            "cleanup_stale_profile_processes" => self.stale_processes(&a).await,
            "import_cookies" => {
                let path = format!("/profiles/{}/cookies", encode(&s("id")));
                self.call(Method::POST, &path, Some(pick(&["cookies", "text"])))
                    .await
            }
            "run_automation_project" => {
                let profile = self.resolve_profile(&a).await?;
                let id = prop(&profile, "id")?.cloned();
                let path = format!("/automation/projects/{}/run", encode(&s("project_id")));
                let body = js::object([
                    ("profile_id", id.clone()),
                    (
                        "variables",
                        Some(a.get("variables").cloned().unwrap_or(json!({}))),
                    ),
                ]);
                let (result, lifecycle) = self.lifecycle(&a, id, path, body).await?;
                Ok(js::object([
                    ("profile", Some(profile_summary(&profile, None)?)),
                    ("run", Some(result)),
                    ("lifecycle", Some(lifecycle)),
                ]))
            }
            "record_profile_traffic" => self.record_traffic(&a).await,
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

    pub(crate) async fn resolve_profile(&self, a: &Map<String, Value>) -> Result<Value, String> {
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
            let path = format!("/profiles/{}/start", encode(&js::string(id)));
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

    /// POSTs `body` to `path` inside the safe-open lifecycle for the resolved profile `id`.
    ///
    /// The lifecycle runs in its own task: a cancelled request drops only the wait for it, so
    /// a profile this call started is still stopped, as Node's handler runs on after a cancel.
    async fn lifecycle(
        &self,
        a: &Map<String, Value>,
        id: Option<Value>,
        path: String,
        body: Value,
    ) -> Result<(Value, Value), String> {
        let api = self.clone();
        let open = async move { api.call(Method::POST, &path, Some(body)).await };
        self.run_lifecycle(a, id, open).await
    }

    /// Runs `open` inside the safe-open lifecycle for the resolved profile `id`, in a task of
    /// its own (see `lifecycle`).
    pub(crate) async fn run_lifecycle(
        &self,
        a: &Map<String, Value>,
        id: Option<Value>,
        open: impl Future<Output = Result<Value, String>> + Send + 'static,
    ) -> Result<(Value, Value), String> {
        let profile = Owned {
            api: self.clone(),
            id,
        };
        let (headless, keep) = (truthy(a.get("headless")), truthy(a.get("keep_running")));
        self.lifecycles.send_modify(|n| *n += 1);
        let running = Running(self.lifecycles.clone());
        tokio::spawn(async move {
            let _running = running;
            lifecycle::run(&profile, profile.id.as_ref(), headless, keep, open).await
        })
        .await
        .map_err(|e| e.to_string())?
    }

    async fn stale_processes(&self, a: &Map<String, Value>) -> Result<Value, String> {
        let profile = self.resolve_profile(a).await?;
        let id = prop(&profile, "id")?;
        let running = self.get("/running").await?;
        let (tracked, tracked_pids, stale) = procs::inspect(&running, id).await?;
        Ok(js::object([
            (
                "profile",
                Some(js::object([
                    ("id", id.cloned()),
                    ("name", prop(&profile, "name")?.cloned()),
                ])),
            ),
            ("running_tracked", Some(json!(tracked))),
            ("tracked_pids", Some(json!(tracked_pids))),
            ("dry_run", Some(json!(true))),
            (
                "requested_dry_run",
                Some(a.get("dry_run").cloned().unwrap_or(json!(true))),
            ),
            ("termination_supported", Some(json!(false))),
            ("stale_count", Some(json!(stale.len()))),
            ("stale_pids", Some(json!(stale))),
            ("killed_pids", Some(json!([]))),
            ("errors", Some(json!([]))),
            (
                "note",
                Some(json!(
                    "PID-only termination is disabled; stop a tracked profile through Launcher ownership APIs."
                )),
            ),
        ]))
    }

    async fn record_traffic(&self, a: &Map<String, Value>) -> Result<Value, String> {
        let url = js::string(a.get("url"));
        let scheme = url.get(..8).unwrap_or(&url).to_ascii_lowercase();
        if !(scheme.starts_with("http://") || scheme.starts_with("https://")) {
            return Err("url must be an explicit http:// or https:// address".to_owned());
        }
        let profile = self.resolve_profile(a).await?;
        let id = prop(&profile, "id")?.cloned();
        let settle = a.get("settle_ms").cloned().unwrap_or(json!(2000));
        let mut blocks = vec![
            json!({ "id": "rec", "kind": "recordTraffic", "params": {} }),
            json!({ "id": "nav", "kind": "navigate", "params": { "url": url.clone() } }),
            json!({ "id": "settle", "kind": "wait", "params": { "ms": settle } }),
        ];
        if truthy(a.get("url_contains")) {
            blocks.push(json!({
                "id": "seen",
                "kind": "assertRequest",
                "params": { "urlContains": a.get("url_contains"), "into": "matched" },
            }));
        }
        blocks
            .push(json!({ "id": "stop", "kind": "stopTraffic", "params": { "into": "requests" } }));
        let project = json!({
            "id": "mcp-traffic",
            "name": "Traffic recording",
            "notes": "",
            "blocks": blocks,
            "run": { "loops": 1, "hours": 0, "start": "" },
            "created_at": 0,
            "updated_at": 0,
        });
        let body = js::object([
            ("profile_id", id.clone()),
            ("project", Some(project)),
            ("variables", Some(json!({}))),
        ]);
        let path = "/automation/run".to_owned();
        let (result, lifecycle) = self.lifecycle(a, id, path, body).await?;
        let r = Some(&result);
        let vars = opt(r, "variables");
        let or = |v: Option<&Value>, default: Value| {
            v.filter(|v| !v.is_null()).cloned().unwrap_or(default)
        };
        Ok(js::object([
            ("profile", Some(profile_summary(&profile, None)?)),
            ("url", Some(json!(url))),
            ("requests", Some(or(opt(r, "requests"), json!([])))),
            ("recorded", Some(or(opt(vars, "requests"), json!("0")))),
            ("matched", opt(vars, "matched").cloned()),
            ("dropped", opt(vars, "traffic_dropped").cloned()),
            ("ok", opt(r, "ok").cloned()),
            ("steps", opt(r, "steps").cloned()),
            ("lifecycle", Some(lifecycle)),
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

/// The launcher API for one profile, as the safe-open lifecycle calls it.
struct Owned {
    api: Api,
    id: Option<Value>,
}

impl Launcher for Owned {
    async fn running(&self) -> Result<Value, String> {
        self.api.get("/running").await
    }

    async fn health(&self) -> Result<Value, String> {
        self.api.get("/health").await
    }

    async fn start(&self, headless: bool) -> Result<Value, String> {
        let path = format!("/profiles/{}/start", encode(&js::string(self.id.as_ref())));
        let body = json!({ "headless": headless });
        self.api.call(Method::POST, &path, Some(body)).await
    }

    async fn stop_if_launch_instance(&self, pid: f64, token: &str) -> Result<(), (u16, String)> {
        let path = format!(
            "/profiles/{}/stop-if-launch-instance",
            encode(&js::string(self.id.as_ref()))
        );
        let body = json!({ "expected_pid": pid, "launch_instance_token": token });
        let stopped = self.api.request(Method::POST, &path, Some(body)).await;
        // `stopStartedProfile` drops the cached connection unless the stop was refused (409).
        if !matches!(stopped, Err((409, _))) {
            crate::cdp::forget(&js::string(self.id.as_ref()));
        }
        stopped.map(drop)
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

pub(crate) fn profile_summary(profile: &Value, m: Option<&'static str>) -> Result<Value, String> {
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
    fn every_limited_tool_has_max_chars_and_filename_in_its_shape() {
        for tool in crate::limit::TOOLS {
            let keys: Vec<_> = shape(tool).iter().map(|(k, ..)| *k).collect();
            assert!(keys.contains(&"max_chars"), "{tool}");
            assert!(keys.contains(&"filename"), "{tool}");
        }
    }

    #[test]
    fn the_heavy_output_tools_take_their_arguments() {
        let ok = |tool: &str, v: Value| validate(tool, &args(v));
        let shot = ok(
            "browser_screenshot",
            json!({"profile_id": "p", "ref": "e4", "type": "jpeg", "quality": 60, "filename": "a.jpg"}),
        )
        .unwrap();
        assert_eq!(
            (shot["ref"].clone(), shot["quality"].clone()),
            (json!("e4"), json!(60))
        );
        for bad in [
            json!({"profile_id": "p", "type": "gif"}),
            json!({"profile_id": "p", "quality": 101}),
            json!({"profile_id": "p", "selector": "a", "ref": "e1"}),
        ] {
            assert!(ok("browser_screenshot", bad.clone()).is_err(), "{bad}");
        }
        let pdf = json!({"profile_id": "p", "max_chars": 10, "filename": "a.pdf"});
        assert_eq!(ok("browser_pdf", pdf).unwrap().len(), 3);
        let eval = json!({"profile_id": "p", "expression": "1", "max_chars": 10});
        assert_eq!(ok("browser_evaluate", eval).unwrap()["max_chars"], 10);
        let find = ok(
            "browser_find",
            json!({"profile_id": "p", "query": "x", "context": 3}),
        );
        assert_eq!(find.unwrap()["context"], 3);
        assert!(ok("browser_find", json!({"profile_id": "p"})).is_err());
        assert!(
            ok(
                "browser_find",
                json!({"profile_id": "p", "query": "x", "context": 21})
            )
            .is_err()
        );
        let form = json!({"profile_id": "p", "fields": [{"value": "x"}], "human": true, "snapshot_after": "diff"});
        assert_eq!(ok("browser_fill_form", form).unwrap().len(), 4);
        assert!(
            ok(
                "browser_fill_form",
                json!({"profile_id": "p", "fields": "x"})
            )
            .is_err()
        );
    }

    #[test]
    fn the_content_tools_take_max_chars_filename_and_depth() {
        let ok = validate(
            "browser_aria_snapshot",
            &args(json!({"profile_id": "p", "depth": 2, "max_chars": 10, "filename": "a.txt", "x": 1})),
        )
        .unwrap();
        assert_eq!(
            Value::Object(ok),
            json!({"profile_id": "p", "depth": 2, "max_chars": 10, "filename": "a.txt"})
        );
        assert!(validate("browser_content", &args(json!({"profile_id": "p"}))).is_ok());
        let err = validate(
            "browser_get_texts",
            &args(json!({"profile_id": "p", "selector": "a", "max_chars": 0})),
        )
        .unwrap_err();
        assert!(err.ends_with("Too small: expected number to be >=1 at max_chars"));
        // Other tools still drop what they do not know.
        let other = validate(
            "browser_get_text",
            &args(json!({"profile_id": "p", "selector": "a", "max_chars": 5})),
        )
        .unwrap();
        assert!(!other.contains_key("max_chars"));
    }

    #[test]
    fn browser_tool_shapes_word_issues_like_zod() {
        let issue = |tool: &str, v: Value| {
            let e = validate(tool, &args(v)).unwrap_err();
            e.split_once(&format!("tool {tool}: "))
                .unwrap()
                .1
                .to_owned()
        };
        assert_eq!(
            issue("browser_wait", json!({"profile_id": "p"})),
            "Invalid input: expected number, received undefined at ms"
        );
        assert_eq!(
            issue(
                "browser_wait_for_selector",
                json!({"profile_id": "p", "selector": "a", "state": "gone"})
            ),
            "Invalid option: expected one of \"attached\"|\"detached\"|\"visible\"|\"hidden\" at state"
        );
        assert_eq!(
            issue("wait_for_human_verification", json!({"timeout_ms": 5})),
            "Too small: expected number to be >=1000 at timeout_ms"
        );
        assert_eq!(
            issue(
                "safe_open_url",
                json!({"url": "x", "verification_timeout_ms": 600001})
            ),
            "Too big: expected number to be <=600000 at verification_timeout_ms"
        );
        assert_eq!(
            issue(
                "browser_select_option",
                json!({"profile_id": "p", "selector": "s", "value": "v", "by": "index"})
            ),
            "Invalid option: expected one of \"value\"|\"label\" at by"
        );
        assert_eq!(
            issue(
                "browser_set_checkbox",
                json!({"profile_id": "p", "selector": "s"})
            ),
            "Invalid input: expected boolean, received undefined at checked"
        );
        assert_eq!(
            issue(
                "browser_set_files",
                json!({"profile_id": "p", "selector": "s", "paths": "a.txt"})
            ),
            "Invalid input: expected array, received string at paths"
        );
        // Missing required keys, as zod v4 words them (recorded from the original).
        assert_eq!(
            issue("browser_set_cookies", json!({"profile_id": "p"})),
            "Invalid input: expected array, received undefined at cookies"
        );
        assert_eq!(
            issue("browser_set_extra_headers", json!({"profile_id": "p"})),
            "Invalid input: expected record, received undefined at headers"
        );
        assert_eq!(
            issue("browser_local_storage", json!({"profile_id": "p"})),
            "Invalid option: expected one of \"get\"|\"set\"|\"remove\"|\"clear\" at action"
        );
        assert_eq!(
            issue("human_click", json!({"profile_id": "p", "click_count": 4})),
            "Too big: expected number to be <=3 at click_count"
        );
        assert_eq!(
            issue("human_click", json!({"profile_id": "p", "button": "back"})),
            "Invalid option: expected one of \"left\"|\"middle\"|\"right\" at button"
        );
        assert_eq!(
            issue("human_fill", json!({"profile_id": "p", "text": "t"})),
            "Invalid input: expected string, received undefined at selector"
        );
    }

    #[test]
    fn an_element_is_named_by_selector_or_ref_not_both() {
        let ok = |tool: &str, v: Value| validate(tool, &args(v));
        let err = |tool: &str, v: Value| ok(tool, v).unwrap_err();
        let by_ref = ok("browser_click", json!({"profile_id": "p", "ref": "e12"})).unwrap();
        assert_eq!(by_ref["ref"], "e12");
        assert!(!by_ref.contains_key("selector"));
        assert!(ok("browser_click", json!({"profile_id": "p", "selector": "a"})).is_ok());
        let both = err(
            "browser_click",
            json!({"profile_id": "p", "selector": "a", "ref": "e1"}),
        );
        assert!(
            both.ends_with("Provide exactly one of selector or ref, got both"),
            "{both}"
        );
        let neither = err("browser_fill", json!({"profile_id": "p", "text": "t"}));
        // The message the recorded goldens hold.
        assert!(
            neither.ends_with("expected string, received undefined at selector"),
            "{neither}"
        );
        // Where the selector is optional, neither is the old behavior and both is still refused.
        assert!(ok("browser_scroll", json!({"profile_id": "p"})).is_ok());
        assert!(ok("browser_scroll", json!({"profile_id": "p", "ref": "e3"})).is_ok());
        assert!(ok("human_click", json!({"profile_id": "p", "x": 1, "y": 2})).is_ok());
        let both = err(
            "browser_scroll",
            json!({"profile_id": "p", "selector": "a", "ref": "e3"}),
        );
        assert!(both.contains("got both"), "{both}");
        // A ref is a plain token, never a selector.
        let bad = err(
            "browser_click",
            json!({"profile_id": "p", "ref": "e1 >> nth=1"}),
        );
        assert!(bad.contains("is not a ref"), "{bad}");
        let empty = err("browser_click", json!({"profile_id": "p", "ref": ""}));
        assert!(empty.contains("is not a ref"), "{empty}");
        let number = err("browser_click", json!({"profile_id": "p", "ref": 5}));
        assert!(
            number.contains("expected string, received number at ref"),
            "{number}"
        );
        // Drag names two elements.
        let drag = ok(
            "browser_drag",
            json!({"profile_id": "p", "from_ref": "e1", "to": "#b"}),
        );
        assert!(drag.is_ok());
        let drag = err("browser_drag", json!({"profile_id": "p", "from_ref": "e1"}));
        assert!(
            drag.ends_with("expected string, received undefined at to"),
            "{drag}"
        );
    }

    #[test]
    fn the_snapshot_arguments_are_checked() {
        let ok = |tool: &str, v: Value| validate(tool, &args(v));
        let click = json!({"profile_id": "p", "ref": "e1", "snapshot_after": "diff"});
        assert!(ok("browser_click", click).is_ok());
        let bad = ok(
            "browser_click",
            json!({"profile_id": "p", "ref": "e1", "snapshot_after": "yes"}),
        );
        assert!(
            bad.unwrap_err()
                .contains("expected one of \"diff\"|\"full\" at snapshot_after")
        );
        let aria = json!({"profile_id": "p", "mode": "ai", "diff": true});
        assert!(ok("browser_aria_snapshot", aria).is_ok());
        assert!(
            ok(
                "browser_aria_snapshot",
                json!({"profile_id": "p", "mode": "x"})
            )
            .is_err()
        );
        // A tool that does not act on the page does not take it.
        let out = ok(
            "browser_get_text",
            json!({"profile_id": "p", "ref": "e1", "snapshot_after": "diff"}),
        )
        .unwrap();
        assert!(!out.contains_key("snapshot_after"));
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

    /// A launcher on loopback that logs each request and holds the project run until `release`.
    async fn held_run_launcher(
        release: std::sync::Arc<tokio::sync::Notify>,
    ) -> (String, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let log = seen.clone();
        tokio::spawn(async move {
            loop {
                let (mut conn, _) = listener.accept().await.unwrap();
                let (log, release) = (log.clone(), release.clone());
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    loop {
                        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                            let mut chunk = [0; 4096];
                            match conn.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                            continue;
                        };
                        let head = String::from_utf8_lossy(&buf[..end]).to_string();
                        let len: usize = head
                            .lines()
                            .find_map(|l| {
                                l.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().parse().unwrap())
                            })
                            .unwrap_or(0);
                        while buf.len() < end + 4 + len {
                            let mut chunk = [0; 4096];
                            let n = conn.read(&mut chunk).await.unwrap();
                            buf.extend_from_slice(&chunk[..n]);
                        }
                        buf.drain(..end + 4 + len);
                        let line: Vec<_> =
                            head.lines().next().unwrap().split(' ').take(2).collect();
                        let call = line.join(" ");
                        log.lock().unwrap().push(call.clone());
                        let body = match call.as_str() {
                            "GET /running" => "[]",
                            "GET /health" => r#"{"capabilities":["launch-instance-ownership-v1"]}"#,
                            "POST /profiles/p/start" => {
                                r#"{"pid":5,"launch_instance_token":"t","cdp":{"http_url":"http://x"}}"#
                            }
                            "POST /automation/projects/demo/run" => {
                                release.notified().await;
                                r#"{"ok":true}"#
                            }
                            _ => "{}",
                        };
                        let reply = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                            body.len()
                        );
                        conn.write_all(reply.as_bytes()).await.unwrap();
                    }
                });
            }
        });
        (base, seen)
    }

    #[tokio::test]
    async fn a_cancelled_run_still_stops_the_profile_it_started() {
        let release = std::sync::Arc::new(tokio::sync::Notify::new());
        let (base, seen) = held_run_launcher(release.clone()).await;
        let api = Api {
            base,
            token: Default::default(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            lifecycles: std::sync::Arc::default(),
        };
        let a = validate(
            "run_automation_project",
            &args(json!({"project_id": "demo", "profile_id": "p"})),
        )
        .unwrap();
        let has = |call: &str| seen.lock().unwrap().iter().any(|c| c == call);
        let wait_for = |call: &'static str| {
            let has = &has;
            async move {
                for _ in 0..500 {
                    if has(call) {
                        return true;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                false
            }
        };
        let api_done = std::sync::Arc::new(api.clone());
        let request = tokio::spawn(async move { api.run("run_automation_project", a).await });
        assert!(wait_for("POST /automation/projects/demo/run").await);
        // What main.rs does on notifications/cancelled.
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        // The client closes now: shutdown (Router::finish) waits for the stop, not just the reply.
        let done = tokio::spawn({
            let api = api_done.clone();
            async move { api.lifecycles_done().await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(!done.is_finished());
        release.notify_one();
        tokio::time::timeout(std::time::Duration::from_secs(5), done)
            .await
            .unwrap()
            .unwrap();
        assert!(has("POST /profiles/p/stop-if-launch-instance"));
    }

    #[tokio::test]
    async fn profile_ids_stay_one_path_segment() {
        let (base, seen) = held_run_launcher(std::sync::Arc::default()).await;
        let api = Api {
            base,
            token: Default::default(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            lifecycles: std::sync::Arc::default(),
        };
        let id = "a/b?c#d%e f";
        for tool in [
            "get_profile",
            "delete_profile",
            "start_profile",
            "export_cookies",
            "delete_bookmark",
            "restore_profile",
        ] {
            let a = validate(tool, &args(json!({ "id": id }))).unwrap();
            api.run(tool, a).await.unwrap();
        }
        assert_eq!(
            *seen.lock().unwrap(),
            [
                "GET /profiles/a%2Fb%3Fc%23d%25e%20f",
                "DELETE /profiles/a%2Fb%3Fc%23d%25e%20f",
                "POST /profiles/a%2Fb%3Fc%23d%25e%20f/start",
                "GET /profiles/a%2Fb%3Fc%23d%25e%20f/cookies",
                "DELETE /bookmarks/a%2Fb%3Fc%23d%25e%20f",
                "POST /trash/a%2Fb%3Fc%23d%25e%20f/restore",
            ]
        );
        for id in [".", ".."] {
            let a = validate("delete_profile", &args(json!({ "id": id }))).unwrap();
            let err = api.run("delete_profile", a).await.unwrap_err();
            assert_eq!(
                err,
                format!("DELETE /profiles/{id} → refused: dot path segment")
            );
        }
        // Built by hand, a %2E segment is a dot segment too.
        let err = api
            .call(Method::GET, "/x/.%2E/y#z", None)
            .await
            .unwrap_err();
        assert_eq!(err, "GET /x/.%2E/y#z → refused: dot path segment");
        assert_eq!(seen.lock().unwrap().len(), 6, "a dot segment sends nothing");
    }

    #[tokio::test]
    async fn a_launcher_that_never_answers_fails_like_node_fetch() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        // Accepts, reads nothing back, and keeps the connection open.
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((conn, _)) = listener.accept().await {
                held.push(conn);
            }
        });
        let api = Api {
            base,
            token: Default::default(),
            http: client(std::time::Duration::from_millis(200)),
            lifecycles: std::sync::Arc::default(),
        };
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            api.call(Method::GET, "/health", None),
        )
        .await
        .expect("the call ends at the read timeout");
        assert_eq!(reply, Err("fetch failed".to_owned()));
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

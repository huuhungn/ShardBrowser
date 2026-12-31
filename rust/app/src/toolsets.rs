//! Which tools a server instance offers: `SHARDX_MCP_TOOLSETS` picks groups of tools,
//! `SHARDX_MCP_TOOLS` adds single tools and drops others (`-name`). Without either, all tools.

use std::collections::HashSet;

/// Every tool in exactly one toolset (a test holds this table to tools.json).
const TOOLSETS: &[(&str, &[&str])] = &[
    (
        "profiles",
        &[
            "health_check",
            "startup_status",
            "configure_startup",
            "list_profiles",
            "find_profile_by_name",
            "ensure_profile_started",
            "safe_open_url",
            "devtools_context",
            "get_profile",
            "new_fingerprint",
            "create_profile",
            "create_temporary_profile",
            "edit_profile",
            "clone_profile",
            "delete_profile",
            "start_profile",
            "stop_profile",
            "list_running",
            "cleanup_stale_profile_processes",
            "list_fingerprints",
            "list_trash",
            "restore_profile",
            "purge_profile",
        ],
    ),
    (
        "verification",
        &[
            "challenge_status",
            "verification_checkpoint",
            "wait_for_human_verification",
        ],
    ),
    (
        "resources",
        &[
            "list_tags",
            "save_tag",
            "delete_tag",
            "set_profile_tags",
            "list_folders",
            "rename_folder",
            "delete_folder",
            "list_proxies",
            "add_proxy",
            "import_proxies",
            "edit_proxy",
            "test_proxy",
            "delete_proxy",
            "list_extensions",
            "add_extension",
            "delete_extension",
            "list_bookmarks",
            "save_bookmark",
            "delete_bookmark",
        ],
    ),
    (
        "core",
        &[
            "browser_navigate",
            "browser_back",
            "browser_forward",
            "browser_reload",
            "browser_current_url",
            "browser_evaluate",
            "browser_content",
            "browser_text",
            "browser_aria_snapshot",
            "browser_click",
            "browser_fill",
            "browser_type",
            "browser_press",
            "browser_hover",
            "browser_select_option",
            "browser_set_checkbox",
            "browser_scroll",
            "browser_scroll_to_bottom",
            "browser_wait",
            "browser_wait_for_selector",
            "browser_wait_for_load",
            "browser_wait_for_url",
            "browser_wait_for_function",
            "browser_dialog",
            "browser_find",
            "browser_fill_form",
        ],
    ),
    (
        "dom",
        &[
            "browser_get_text",
            "browser_get_texts",
            "browser_get_attribute",
            "browser_get_html",
            "browser_exists",
            "browser_count",
            "browser_links",
            "browser_element_state",
            "browser_bounding_box",
            "browser_input_value",
            "browser_frames",
            "browser_frame_evaluate",
        ],
    ),
    (
        "input",
        &[
            "browser_double_click",
            "browser_right_click",
            "browser_drag",
            "browser_mouse_click",
            "browser_press_on",
            "browser_focus",
            "browser_insert_text",
            "browser_set_files",
        ],
    ),
    (
        "tabs",
        &[
            "browser_list_tabs",
            "browser_open_tab",
            "browser_switch_tab",
            "browser_close_tab",
        ],
    ),
    (
        "media",
        &[
            "browser_screenshot",
            "browser_element_screenshot",
            "browser_pdf",
            "browser_set_viewport",
        ],
    ),
    (
        "network",
        &[
            "browser_wait_for_response",
            "browser_capture_start",
            "browser_capture_stop",
            "browser_mock",
            "browser_unmock",
            "browser_wait_for_download",
            "browser_intercept",
            "browser_set_network_conditions",
            "browser_set_extra_headers",
            "browser_block_resources",
            "record_profile_traffic",
        ],
    ),
    (
        "storage",
        &[
            "export_cookies",
            "import_cookies",
            "browser_get_cookies",
            "browser_set_cookies",
            "browser_clear_cookies",
            "browser_local_storage",
        ],
    ),
    (
        "human",
        &[
            "human_move",
            "human_click",
            "human_type",
            "human_fill",
            "human_release_pointer",
        ],
    ),
    (
        "automation",
        &[
            "list_automation_projects",
            "get_automation_project",
            "run_automation_project",
        ],
    ),
];

/// The toolset a tool belongs to.
pub fn toolset_of(tool: &str) -> Option<&'static str> {
    TOOLSETS
        .iter()
        .find(|(_, tools)| tools.contains(&tool))
        .map(|(name, _)| *name)
}

/// The tools a server instance offers; `None` is all of them.
pub struct Selection(Option<HashSet<String>>);

impl Selection {
    pub fn all() -> Self {
        Selection(None)
    }

    /// `SHARDX_MCP_TOOLSETS` and `SHARDX_MCP_TOOLS`, both comma lists. `toolsets` names groups
    /// (or `all`, the default), `tools` names single tools to add and `-name` to drop. Naming
    /// only tools to add, with no toolsets, offers just those. `known` lists every tool.
    pub fn parse(toolsets: &str, tools: &str, known: &[&str]) -> Result<Self, String> {
        let words = |list: &str| -> Vec<String> {
            list.split(',')
                .map(|w| w.trim().to_owned())
                .filter(|w| !w.is_empty())
                .collect()
        };
        let (sets, tools) = (words(toolsets), words(tools));
        if sets.is_empty() && tools.is_empty() {
            return Ok(Selection::all());
        }
        let adds = tools.iter().any(|t| !t.starts_with('-'));
        let mut picked: HashSet<String> = HashSet::new();
        if (sets.is_empty() && !adds) || sets.iter().any(|s| s == "all") {
            picked.extend(known.iter().map(|t| (*t).to_owned()));
        }
        for set in sets.iter().filter(|s| *s != "all") {
            let Some((_, members)) = TOOLSETS.iter().find(|(name, _)| name == set) else {
                let names: Vec<_> = TOOLSETS.iter().map(|(name, _)| *name).collect();
                return Err(format!(
                    "SHARDX_MCP_TOOLSETS: unknown toolset {set:?}; use all or any of {}",
                    names.join(", ")
                ));
            };
            picked.extend(members.iter().map(|t| (*t).to_owned()));
        }
        for tool in &tools {
            let (name, add) = match tool.strip_prefix('-') {
                Some(name) => (name, false),
                None => (tool.as_str(), true),
            };
            if !known.contains(&name) {
                return Err(format!("SHARDX_MCP_TOOLS: unknown tool {name:?}"));
            }
            if add {
                picked.insert(name.to_owned());
            } else {
                picked.remove(name);
            }
        }
        Ok(Selection(Some(picked)))
    }

    pub fn from_env(known: &[&str]) -> Result<Self, String> {
        let var = |name| std::env::var(name).unwrap_or_default();
        Self::parse(&var("SHARDX_MCP_TOOLSETS"), &var("SHARDX_MCP_TOOLS"), known)
    }

    pub fn allows(&self, tool: &str) -> bool {
        self.0.as_ref().is_none_or(|set| set.contains(tool))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KNOWN: &[&str] = &["health_check", "list_tags", "browser_click", "browser_pdf"];

    fn offered(toolsets: &str, tools: &str) -> Vec<&'static str> {
        let selection = Selection::parse(toolsets, tools, KNOWN).unwrap();
        KNOWN
            .iter()
            .copied()
            .filter(|t| selection.allows(t))
            .collect()
    }

    #[test]
    fn nothing_set_offers_everything() {
        assert_eq!(offered("", ""), KNOWN);
        assert_eq!(offered(" , ", ""), KNOWN);
        assert_eq!(offered("all", ""), KNOWN);
        assert!(Selection::all().allows("anything"));
    }

    #[test]
    fn toolsets_pick_whole_groups() {
        assert_eq!(offered("profiles", ""), ["health_check"]);
        assert_eq!(
            offered(" profiles , resources", ""),
            ["health_check", "list_tags"]
        );
        assert_eq!(offered("all,profiles", ""), KNOWN);
    }

    #[test]
    fn tools_add_and_drop_single_tools() {
        // Only tools named, no toolsets: just those.
        assert_eq!(
            offered("", "browser_click,list_tags"),
            ["list_tags", "browser_click"]
        );
        // With a toolset they join it.
        assert_eq!(
            offered("profiles", "browser_pdf"),
            ["health_check", "browser_pdf"]
        );
        // Only drops: all the rest.
        assert_eq!(
            offered("", "-browser_pdf"),
            ["health_check", "list_tags", "browser_click"]
        );
        assert_eq!(offered("profiles", "-health_check"), Vec::<&str>::new());
        // A later entry wins.
        assert_eq!(offered("", "list_tags,-list_tags"), Vec::<&str>::new());
    }

    #[test]
    fn unknown_names_fail_naming_the_variable() {
        let toolsets = Selection::parse("nope", "", KNOWN).err().unwrap();
        assert!(toolsets.contains("SHARDX_MCP_TOOLSETS") && toolsets.contains("profiles"));
        let tools = Selection::parse("", "list_tag", KNOWN).err().unwrap();
        assert!(tools.contains("SHARDX_MCP_TOOLS") && tools.contains("list_tag"));
        let dropped = Selection::parse("", "-nope", KNOWN).err().unwrap();
        assert!(dropped.contains("nope"));
    }

    #[test]
    fn a_tool_is_in_one_toolset() {
        assert_eq!(toolset_of("browser_click"), Some("core"));
        assert_eq!(toolset_of("no_such_tool"), None);
        let all: Vec<_> = TOOLSETS
            .iter()
            .flat_map(|(_, tools)| tools.iter())
            .collect();
        let unique: HashSet<_> = all.iter().collect();
        assert_eq!(all.len(), unique.len());
    }
}

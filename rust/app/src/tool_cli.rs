//! `shardx-mcp tools [word|tool]` and `shardx-mcp call <tool> [key=value ...]`: every MCP tool from
//! a command line, with the checks, limits and URL masking an MCP client gets. The port and the
//! token come from the launcher's settings.json, as for `shardx-mcp launcher`.

use crate::launcher_cli::{self, clean};
use crate::{FROZEN_TOOLS, js, run_tool, tools, toolsets};
use base64::Engine;
use serde_json::{Map, Value};
use std::io::{IsTerminal, Read, Write};
use std::sync::Arc;

pub const HELP: &str = "\
shardx-mcp: the ShardX MCP server, and its tools from a command line

usage:
  shardx-mcp                                 serve MCP on stdio (HTTP with MCP_HTTP_PORT)
  shardx-mcp tools [word]                    list the tools, or those that mention a word
  shardx-mcp tools <tool>                    show what one tool does and takes
  shardx-mcp call <tool> [key=value ...]     run one tool and print its result
  shardx-mcp launcher <command>              health, profiles, running, start, stop
  shardx-mcp --version

call options:
  --json <object|->   the arguments as JSON, - reads them from stdin; key=value goes on top
  --out <file>        write the result to a file (a screenshot or PDF needs this)

A list is key=a,b or key='[\"a, b\"]'. Each call is a session of its own: name an element by
selector, not by the ref of an earlier snapshot. It works on the first tab, and tools that only
set something for the session (mocks, captures, the viewport...) are refused.
Exit code: 0 done, 1 refused or failed, 2 wrong usage.

examples:
  shardx-mcp call find_profile_by_name query=shop
  shardx-mcp call clone_profile id=<profile> names='Shop 1,Shop 2'
  shardx-mcp call browser_navigate profile_id=<profile> url=https://example.com
  shardx-mcp call browser_screenshot profile_id=<profile> --out page.png";

/// What these set lives in the server or on its connection to the browser, so it would be gone
/// when the call ends.
const SESSION_TOOLS: [&str; 11] = [
    "browser_block_resources",
    "browser_capture_start",
    "browser_capture_stop",
    "browser_dialog",
    "browser_intercept",
    "browser_mock",
    "browser_set_extra_headers",
    "browser_set_network_conditions",
    "browser_set_viewport",
    "browser_switch_tab",
    "browser_unmock",
];
/// The tools that answer with a file: base64 in the tool's own result.
const FILE_TOOLS: [&str; 3] = [
    "browser_screenshot",
    "browser_element_screenshot",
    "browser_pdf",
];

fn text(v: &Value) -> &str {
    v.as_str().unwrap_or_default()
}

fn find_tool(name: &str) -> Option<&'static Value> {
    let tool = FROZEN_TOOLS.iter().find(|(_, t)| t["name"] == name);
    tool.map(|(_, t)| t)
}

/// Runs `tools` and returns the exit code. `args` is what follows it.
pub fn tools(args: &[String]) -> i32 {
    let listing = match args {
        [] => list(""),
        [word] if !word.starts_with('-') => match find_tool(word) {
            Some(tool) => describe(tool),
            None => list(word),
        },
        _ => {
            eprintln!("usage: shardx-mcp tools [word|tool]");
            return 2;
        }
    };
    if listing.is_empty() {
        eprintln!("no tool mentions {}", clean(&args[0]));
        return 1;
    }
    match writeln!(std::io::stdout(), "{listing}") {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("stdout: {e}");
            1
        }
    }
}

/// One line per tool that mentions `word`: its toolset, name and first sentence.
fn list(word: &str) -> String {
    let word = word.to_lowercase();
    // "proxy" also finds import_proxies, and "proxies" edit_proxy.
    let word = word
        .strip_suffix("ies")
        .or(word.strip_suffix('y'))
        .unwrap_or(&word);
    let lines = FROZEN_TOOLS.iter().filter_map(|(_, t)| {
        let (name, about) = (text(&t["name"]), text(&t["description"]));
        let set = toolsets::toolset_of(name).unwrap_or_default();
        let found = [name, about, set]
            .iter()
            .any(|s| s.to_lowercase().contains(word));
        let first = about.split_once(". ").map_or(about, |(first, _)| first);
        found.then(|| format!("{set:<12} {name:<32} {}", first.trim_end_matches('.')))
    });
    lines.collect::<Vec<_>>().join("\n")
}

fn describe(tool: &Value) -> String {
    let schema = &tool["inputSchema"];
    let mut out = format!(
        "{}\n\n{}\n",
        text(&tool["name"]),
        text(&tool["description"])
    );
    for (key, prop) in schema["properties"].as_object().into_iter().flatten() {
        let kind = match prop["enum"].as_array() {
            Some(values) => values.iter().map(text).collect::<Vec<_>>().join("|"),
            None => match text(&prop["type"]) {
                "" => "any".to_owned(),
                kind => kind.to_owned(),
            },
        };
        let required = schema["required"]
            .as_array()
            .is_some_and(|r| r.iter().any(|k| k == key));
        let mark = if required { "required" } else { "" };
        let line = format!(
            "  {key:<20} {kind:<10} {mark:<9} {}",
            text(&prop["description"])
        );
        out.push('\n');
        out.push_str(line.trim_end());
    }
    out
}

struct Call {
    tool: &'static Value,
    args: Map<String, Value>,
    out: Option<String>,
}

/// Reads the words after `call`. `stdin` gives the text of `--json -`.
fn parse(words: &[String], stdin: impl Fn() -> Result<String, String>) -> Result<Call, String> {
    let mut words = words.iter().enumerate();
    let (_, name) = words.next().ok_or(
        "usage: shardx-mcp call <tool> [key=value ...] [--json <object|->] [--out <file>]",
    )?;
    let tool = find_tool(name).ok_or_else(|| {
        format!(
            "no tool {}: `shardx-mcp tools` lists them all, `shardx-mcp tools <word>` searches",
            clean(name)
        )
    })?;
    let (mut args, mut pairs, mut out) = (Map::new(), Map::new(), None);
    if SESSION_TOOLS.contains(&name.as_str()) {
        return Err(format!(
            "{name} lasts only as long as its session, and each call is a session of its own: \
             use it through an MCP client"
        ));
    }
    while let Some((at, word)) = words.next() {
        let mut value = |what: &str| {
            let next = words.next().map(|(_, word)| word);
            next.ok_or(format!("{word} needs {what}"))
        };
        match word.as_str() {
            "--json" => {
                let given = value("a JSON object, or - for stdin")?;
                let json = if given == "-" {
                    stdin()?
                } else {
                    given.clone()
                };
                args = match js::parse(json.trim_start_matches('\u{feff}').trim()) {
                    Some(Value::Object(args)) => args,
                    _ => return Err("--json needs a JSON object".to_owned()),
                };
            }
            "--out" => out = Some(value("a file")?.clone()),
            _ => {
                let (key, given) = word
                    .split_once('=')
                    .filter(|(key, _)| key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
                    // Not shown: it may be a proxy with its password.
                    .ok_or_else(|| format!("word {at} after `call {name}` is not key=value"))?;
                let prop = &tool["inputSchema"]["properties"][key];
                pairs.insert(key.to_owned(), typed(prop, given));
            }
        }
    }
    args.extend(pairs);
    // The server drops an unknown argument without a word; here it is a typing error.
    let known = tool["inputSchema"]["properties"].as_object();
    if let Some(key) = args
        .keys()
        .find(|k| !known.is_some_and(|p| p.contains_key(*k)))
    {
        let known: Vec<_> = known.into_iter().flat_map(Map::keys).cloned().collect();
        return Err(format!(
            "{name} takes no {}, only: {}",
            clean(key),
            known.join(", ")
        ));
    }
    if FILE_TOOLS.contains(&name.as_str()) && out.is_none() && !args.contains_key("filename") {
        return Err(format!("{name} returns a file: add --out <file>"));
    }
    if out.is_some() && known.is_some_and(|k| k.contains_key("max_chars")) {
        // The cap is for a model's context, not for a file.
        args.entry("max_chars")
            .or_insert_with(|| 100_000_000.into());
    }
    Ok(Call { tool, args, out })
}

/// `given` as the type its schema names. What does not read as that type stays a string, for the
/// tool's own check to refuse by name.
fn typed(prop: &Value, given: &str) -> Value {
    let string = || Value::String(given.to_owned());
    match text(&prop["type"]) {
        "string" => string(),
        "array" if given.trim().is_empty() => Value::Array(Vec::new()),
        "array" if !given.trim_start().starts_with('[') => given
            .split(',')
            .map(|item| item.trim().to_owned())
            .collect::<Vec<_>>()
            .into(),
        _ => js::parse(given).unwrap_or_else(string),
    }
}

/// Runs `call` and returns the exit code. `args` is what follows it.
pub async fn call(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        println!("{HELP}");
        return 0;
    }
    let stdin = || {
        let mut json = String::new();
        let read = std::io::stdin().read_to_string(&mut json);
        read.map(|_| json).map_err(|e| format!("stdin: {e}"))
    };
    let Call { tool, args, out } = match parse(args, stdin) {
        Ok(call) => call,
        Err(why) => {
            eprintln!("{why}");
            return 2;
        }
    };
    let (base, token) = match launcher_cli::connection(true) {
        Ok(connection) => connection,
        Err(why) => {
            eprintln!("{why}");
            return 1;
        }
    };
    // `--out` and `filename` together: the answer is then the path, not the file.
    let is_file = FILE_TOOLS.contains(&text(&tool["name"])) && !args.contains_key("filename");
    let api = Arc::new(tools::Api::new(&base, token));
    let all = toolsets::Selection::all();
    let result = run_tool(&api, &all, text(&tool["name"]), &args).await;
    api.lifecycles_done().await;
    let content = &result["content"][0];
    if result["isError"] == true {
        eprintln!("{}", printable(text(&content["text"])));
        return 1;
    }
    let answer = content["data"].as_str().unwrap_or(text(&content["text"]));
    let bytes = if is_file {
        match base64::engine::general_purpose::STANDARD.decode(answer) {
            Ok(bytes) => bytes,
            Err(e) => {
                eprintln!("the answer is not a file: {e}");
                return 1;
            }
        }
    } else {
        answer.as_bytes().to_vec()
    };
    let written = match &out {
        Some(file) => std::fs::write(file, &bytes).map_err(|e| format!("{file}: {e}")),
        None => {
            let shown = String::from_utf8_lossy(&bytes);
            let shown = if std::io::stdout().is_terminal() {
                printable(&shown)
            } else {
                shown.into_owned()
            };
            writeln!(std::io::stdout(), "{shown}").map_err(|e| format!("stdout: {e}"))
        }
    };
    match written {
        Ok(()) => 0,
        Err(why) => {
            eprintln!("{why}");
            1
        }
    }
}

/// `text` without the control characters a page could drive the terminal with.
fn printable(text: &str) -> String {
    text.replace(
        |c: char| c.is_control() && !matches!(c, '\n' | '\r' | '\t'),
        "?",
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn parsed(words: &[&str]) -> Result<Call, String> {
        let words: Vec<String> = words.iter().map(|w| (*w).to_owned()).collect();
        parse(&words, || Ok(r#"{ "id": "from stdin" }"#.to_owned()))
    }

    #[test]
    fn values_take_the_type_their_schema_names() {
        let call = parsed(&[
            "edit_proxy",
            "id=7",
            "port=1081",
            "password=a=b,c",
            "notes=true",
        ]);
        let args = json!({ "id": "7", "port": 1081, "password": "a=b,c", "notes": "true" });
        assert_eq!(Value::Object(call.unwrap().args), args);

        let names = |given: &str| parsed(&["clone_profile", "id=x", given]).unwrap().args;
        assert_eq!(
            names("names=Shop 1, Shop 2")["names"],
            json!(["Shop 1", "Shop 2"])
        );
        assert_eq!(names(r#"names=["a, b"]"#)["names"], json!(["a, b"]));
        assert_eq!(names("names=")["names"], json!([]));
        // Not a number: the tool's own check names the argument.
        let wrong = parsed(&["edit_proxy", "id=7", "port=x"]).unwrap().args;
        let refused = tools::validate("edit_proxy", &wrong).unwrap_err();
        assert!(refused.contains("port"), "{refused}");
    }

    #[test]
    fn json_comes_from_a_word_or_stdin_and_pairs_go_on_top() {
        let call = parsed(&["edit_proxy", "name=b", "--json", r#"{"id":"1","name":"a"}"#]);
        assert_eq!(
            Value::Object(call.unwrap().args),
            json!({ "id": "1", "name": "b" })
        );
        let piped = parsed(&["test_proxy", "--json", "-"]).unwrap();
        assert_eq!(piped.args["id"], "from stdin");
    }

    #[test]
    fn wrong_usage_is_refused_before_anything_runs() {
        for (words, why) in [
            (&[][..], "usage"),
            (&["no_such_tool"], "no tool no_such_tool"),
            (&["edit_proxy", "pasword=x"], "takes no pasword"),
            (&["edit_proxy", "--port", "1"], "key=value"),
            (&["edit_proxy", "--json", "[1]"], "JSON object"),
            (&["edit_proxy", "--out"], "needs a file"),
            (&["browser_screenshot", "profile_id=x"], "--out"),
            (&["browser_pdf", "profile_id=x"], "--out"),
            (&["browser_mock", "profile_id=x"], "session"),
        ] {
            let error = parsed(words).err().unwrap_or_default();
            assert!(error.contains(why), "{words:?}: {error}");
        }
        // A file takes the whole output, unless the caller sets a cap.
        for tool in crate::limit::TOOLS {
            let call = parsed(&[tool, "profile_id=x", "--out", "f"]).unwrap();
            assert_eq!(crate::limit::max_chars(&call.args), 100_000_000, "{tool}");
        }
        let capped = ["browser_text", "profile_id=x", "max_chars=9", "--out", "f"];
        assert_eq!(parsed(&capped).unwrap().args["max_chars"], 9);
        assert!(
            !parsed(&["browser_text"])
                .unwrap()
                .args
                .contains_key("max_chars")
        );
        // A forgotten `proxy=` must not put the password into a log.
        for proxy in ["socks5://u:secret@h:1", "socks5://u:secret=@h:1"] {
            let error = parsed(&["add_proxy", proxy]).err().unwrap();
            assert!(!error.contains("secret"), "{error}");
        }
        for name in SESSION_TOOLS.iter().chain(&FILE_TOOLS) {
            assert!(find_tool(name).is_some(), "{name}");
        }
    }

    #[test]
    fn the_list_searches_and_a_tool_shows_its_arguments() {
        assert_eq!(list("").lines().count(), FROZEN_TOOLS.len());
        let proxies = list("PROXY");
        assert!(proxies.contains("import_proxies") && !proxies.contains("delete_tag"));
        assert_eq!(list("no such word"), "");
        let shown = describe(find_tool("edit_proxy").unwrap());
        assert!(shown.contains("socks5|http|https"), "{shown}");
        let id = shown.lines().find(|l| l.starts_with("  id ")).unwrap();
        assert!(id.contains("required"), "{shown}");
    }

    #[test]
    fn a_page_cannot_drive_the_terminal() {
        assert_eq!(printable("a\u{1b}[2J\tb\n"), "a?[2J\tb\n");
    }
}

# shardx-mcp

The ShardX MCP server (stdio and Streamable HTTP). `tools.json` is the `tools/list` answer, in a frozen
order, and is edited by hand: tool descriptions, input schemas and MCP annotations live there, and the
argument parsing is the `shape` table in `src/tools.rs`.

`instructions.txt` is the `instructions` of the initialize reply: what the per-tool texts leave out
(the AI snapshot flow, `ref` against `selector`, `snapshot_after`, the output caps). It is not in
`tools.json`; after editing it, rebuild and put its text into the initialize replies of
`rust/app-cases-http/{guards,session,streams}.json` (the `instructions` after `serverInfo`), which the HTTP
replay compares. A server whose `SHARDX_MCP_TOOLSETS`/`SHARDX_MCP_TOOLS` offer no `browser_*` tool leaves them out.

Environment: `SHARDX_MCP_TOOLSETS` (comma list of toolsets, default all) and `SHARDX_MCP_TOOLS` (tools to add,
`-name` to drop) choose the tools of `tools/list` and `tools/call`. The toolsets are the table in
`src/toolsets.rs`, which holds every tool in exactly one set: a new tool in `tools.json` needs a line there
(`every_tool_is_in_a_toolset` fails without it). The command line (below) offers every tool, whatever they say.
Codex: `enabled_tools` in its config does the same from the client side (see `mcp/README.md`).

`shardx-mcp launcher <health|profiles|running|start <id>|stop <id>>` is not MCP: it runs one launcher
command and exits (`src/launcher_cli.rs`), as `shardx launcher` of the Node SDK does. A change to either must
keep both equal, which CI checks:

```
npm ci --prefix sdks/node && npm run build --prefix sdks/node
node rust/mcp-record/launcher-cli-parity.mjs rust/app/target/release/shardx-mcp sdks/node/dist/cli.js
```

`shardx-mcp tools [word|tool]` and `shardx-mcp call <tool> [key=value ...]` (`src/tool_cli.rs`) run any
tool from a terminal through `run_tool`, the same path a `tools/call` takes. They read `tools.json`, so a new
tool needs nothing there.

After changing `tools.json`, re-record the `tools/list` goldens from the built binary (the Node server
that recorded them is gone):

```
cargo build --release --manifest-path rust/app/Cargo.toml
node rust/mcp-record/regen-tools-list.mjs rust/app/target/release/shardx-mcp
```

This rewrites the `tools/list` reply in `rust/app-cases/tools-list.stdout` and the copy of it in
`rust/app-cases-http/session.json`; review that diff by hand, then check with
`node rust/mcp-record/http-harness.mjs replay rust/app/target/release/shardx-mcp`.

The AI snapshot arguments (`ref`, `diff`, `snapshot_after`) have no recording, since the Node server
never had them. `node rust/mcp-record/browser-harness.mjs check rust/app/target/release/shardx-mcp`
runs the cases of `rust/mcp-record/ai-snapshot-cases.mjs` against the fixture page `ai.html`: each one
drives the tools itself and asserts on the answers.

# shardx-mcp

The ShardX MCP server (stdio and Streamable HTTP). `tools.json` is the `tools/list` answer, in a frozen
order, and is edited by hand: tool descriptions, input schemas and MCP annotations live there, and the
argument parsing is the `shape` table in `src/tools.rs`.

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

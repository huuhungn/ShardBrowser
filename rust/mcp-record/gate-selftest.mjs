#!/usr/bin/env node
// Checks that the stealth gate can fail (browser-harness.mjs gate):
//   1. a server that sends a forbidden CDP method while the MCP client is still initializing,
//      before any tool call, fails S1;
//   2. --write-baseline refuses --only/--shard, which would drop the tools left out.
//
//   node rust/mcp-record/gate-selftest.mjs
//
// With --candidate <index.js> this file is that server: it sends Log.enable to the profile's
// browser, then runs the original index.js on the same stdio.

import { spawn, spawnSync } from "node:child_process";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const harness = path.join(here, "browser-harness.mjs");

if (process.argv[2] === "--candidate") {
  const api = process.env.SHARDX_API;
  const [running] = await (await fetch(`${api}/running`, { headers: { authorization: `Bearer ${process.env.SHARDX_TOKEN}` } })).json();
  const { webSocketDebuggerUrl } = await (await fetch(`${running.cdp.http_url}/json/version`)).json();
  const sock = new WebSocket(webSocketDebuggerUrl);
  await new Promise((r) => (sock.onopen = r));
  sock.send(JSON.stringify({ id: 1, method: "Log.enable" }));
  await new Promise((r) => (sock.onmessage = r));
  sock.close();
  const child = spawn(process.execPath, [process.argv[3]], { stdio: "inherit" });
  child.on("exit", (code) => process.exit(code ?? 1));
} else {
  const run = (args) => spawnSync(process.execPath, [harness, ...args], { encoding: "utf8" });
  let failed = 0;
  const check = (name, ok, out) => {
    console.log(`${ok ? "ok  " : "FAIL"} ${name}`);
    if (!ok) {
      failed++;
      console.log(out);
    }
  };

  const partial = run(["gate", "original", "--write-baseline", "--only", "^browser_current_url$"]);
  check("--write-baseline refuses a filtered run", partial.status === 2 && /needs every tool/.test(partial.stderr), partial.stderr);

  // The harness prepares this tree on its first run (above); the candidate wraps it.
  const original = path.join(os.tmpdir(), "shardx-browser-harness", "src-5c991411", "index.js");
  const gate = run(["gate", process.execPath, fileURLToPath(import.meta.url), "--candidate", original, "--only", "^browser_current_url$"]);
  const out = gate.stdout + gate.stderr;
  check("Log.enable during MCP initialization fails S1", gate.status === 1 && /S1 forbidden browser:Log\.enable/.test(out), out);

  process.exit(failed ? 1 : 0);
}

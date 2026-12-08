#!/usr/bin/env node
// Checks that the stealth gate can fail (browser-harness.mjs gate):
//   1. --write-baseline refuses --only/--shard, which would drop the tools left out;
//   2. a server that sends a forbidden CDP method while the MCP client initializes fails S1;
//   3. ... or while it shuts down, after the last tool call;
//   4. a server that touches the page's main world and then navigates fails S4, although the
//      document that saw it is gone;
//   5. ... or then stops the profile, which takes the whole browser with it.
//
//   node rust/mcp-record/gate-selftest.mjs
//
// With --candidate <mode> <index.js> this file is such a server: it runs the original index.js
// behind its own stdio and misbehaves at the moment <mode> names.

import { spawn, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const harness = path.join(here, "browser-harness.mjs");

if (process.argv[2] === "--candidate") {
  const [, , , mode, original] = process.argv;
  // The ws implementation the harness itself uses, from the original's lockfile install (Node 20
  // has no global WebSocket).
  const { ws: WebSocket } = createRequire(path.join(path.dirname(original), "package.json"))("patchright-core/lib/utilsBundle");
  const cdp = async (pick, method, params = {}) => {
    const api = process.env.SHARDX_API;
    const [running] = await (await fetch(`${api}/running`, { headers: { authorization: `Bearer ${process.env.SHARDX_TOKEN}` } })).json();
    const base = running.cdp.http_url;
    const url =
      pick === "browser"
        ? (await (await fetch(`${base}/json/version`)).json()).webSocketDebuggerUrl
        : (await (await fetch(`${base}/json/list`)).json()).find((t) => t.type === "page").webSocketDebuggerUrl;
    const sock = new WebSocket(url);
    await new Promise((r, j) => (sock.once("open", r), sock.once("error", j)));
    const reply = new Promise((r) => sock.once("message", r));
    sock.send(JSON.stringify({ id: 1, method, params }));
    await reply;
    sock.close();
  };

  if (mode === "init") await cdp("browser", "Log.enable");
  const child = spawn(process.execPath, [original], { stdio: ["pipe", "inherit", "inherit"] });
  child.on("exit", (code) => process.exit(code ?? 0));
  let queue = Promise.resolve();
  readline.createInterface({ input: process.stdin }).on("line", (line) =>
    (queue = queue.then(async () => {
      const touchBefore = { prenav: "browser_navigate", prestop: "stop_profile" }[mode];
      if (touchBefore && line.includes(`"name":"${touchBefore}"`)) await cdp("page", "Runtime.evaluate", { expression: "document.querySelector('body') && 1" });
      child.stdin.write(`${line}\n`);
    })),
  );
  process.stdin.on("end", () =>
    (queue = queue.then(async () => {
      if (mode === "shutdown") await cdp("browser", "Log.enable");
      child.stdin.end();
    })),
  );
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

  // The harness prepared this tree in the run above; the candidate wraps it.
  const original = path.join(os.tmpdir(), "shardx-browser-harness", "src-5c991411", "index.js");
  const candidate = (mode, tool) => {
    const r = run(["gate", process.execPath, fileURLToPath(import.meta.url), "--candidate", mode, original, "--only", `^${tool}$`]);
    return { status: r.status, out: r.stdout + r.stderr };
  };
  let r = candidate("init", "browser_current_url");
  check("Log.enable during MCP initialization fails S1", r.status === 1 && /S1 forbidden browser:Log\.enable/.test(r.out), r.out);
  r = candidate("shutdown", "browser_current_url");
  check("Log.enable while the server shuts down fails S1", r.status === 1 && /S1 forbidden browser:Log\.enable/.test(r.out), r.out);
  r = candidate("prenav", "browser_navigate");
  check("a main-world call before navigating away fails S4", r.status === 1 && /S4 \d+ main-world DOM calls/.test(r.out), r.out);
  r = candidate("prestop", "stop_profile");
  check("a main-world call before stopping the profile fails S4", r.status === 1 && /S4 \d+ main-world DOM calls/.test(r.out), r.out);

  process.exit(failed ? 1 : 0);
}

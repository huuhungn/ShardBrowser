#!/usr/bin/env node
// Day-1 Motion measurement (plan PR-B0, owner decision QO6=A): does the engine's
// Motion domain answer over a browser-level CDP session (what mcp/index.js does
// through patchright's newBrowserCDPSession) or only over a page session (what
// sdks/rust/src/motion.rs does)?
//
// Runs the installed ShardX engine named by SHARDX_TEST_ENGINE with a throwaway
// --user-data-dir that is deleted after every run. Never a real profile, never
// the Launcher app or its API.
//
//   SHARDX_TEST_ENGINE=<chrome> node rust/mcp-record/motion-measure.mjs [--json out.json]

import { spawn, execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";

const engine = process.env.SHARDX_TEST_ENGINE;
if (!engine || !fs.existsSync(engine)) {
  console.error("SHARDX_TEST_ENGINE must name an existing engine binary");
  process.exit(2);
}
// patchright from the original Node server's lockfile (5c991411, as browser-harness.mjs takes it):
// the tree's mcp/ has no Node dependencies any more.
const ORIGINAL = "5c991411";
const repo = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");
const deps = path.join(repo, "rust", "mcp-record", ".cache", `motion-${ORIGINAL}`); // ignored, user-owned: not a shared temp dir
if (!fs.existsSync(path.join(deps, "node_modules", "patchright", "package.json"))) {
  fs.mkdirSync(deps, { recursive: true });
  for (const f of ["package.json", "package-lock.json"]) {
    fs.writeFileSync(path.join(deps, f), execFileSync("git", ["show", `${ORIGINAL}:mcp/${f}`], { cwd: repo }));
  }
  execFileSync("npm ci --no-audit --no-fund --loglevel=error", {
    cwd: deps,
    stdio: ["ignore", "ignore", "inherit"],
    shell: true,
    env: { ...process.env, PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD: "1", PATCHRIGHT_SKIP_BROWSER_DOWNLOAD: "1" },
  });
}
const require = createRequire(path.join(deps, "package.json"));
const { chromium } = require("patchright");

// src-tauri/src/launch.rs CDP_ARGS.
const CDP_ARGS = ["--remote-debugging-port=0", "--remote-allow-origins=*", "--shardx-automation"];
const INPUT = { x: 300, y: 215, width: 200 }; // centre of #f below

const PAGE = `<!doctype html><title>motion</title>
<input id="f" style="position:absolute;left:200px;top:200px;width:200px;height:30px">
<script>
window.__ev = { mousemove: 0, mousedown: 0, click: 0, keydown: 0, trusted: true };
for (const t of ["mousemove", "mousedown", "click", "keydown"])
  addEventListener(t, (e) => { __ev[t]++; if (!e.isTrusted) __ev.trusted = false; }, true);
</script>`;

const server = http.createServer((_, res) => res.end(PAGE));
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const url = `http://127.0.0.1:${server.address().port}/`;

async function launch() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "shardx-motion-measure-"));
  const child = spawn(
    engine,
    [`--user-data-dir=${dir}`, ...CDP_ARGS, "--no-first-run", "--no-default-browser-check", url],
    { stdio: ["ignore", "ignore", "pipe"], windowsHide: false },
  );
  const ws = await new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error("engine printed no DevTools URL in 60 s")), 60000);
    let buf = "";
    child.stderr.on("data", (d) => {
      buf += d;
      const m = buf.match(/DevTools listening on (ws:\/\/\S+)/);
      if (m) {
        clearTimeout(t);
        resolve(m[1]);
      }
    });
    child.once("exit", (c) => reject(new Error(`engine exited ${c}`)));
  });
  const stop = async () => {
    const exited = new Promise((r) => (child.exitCode !== null ? r() : child.once("exit", r)));
    if (process.platform === "win32") {
      try {
        execFileSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
      } catch {}
    } else child.kill("SIGKILL");
    await exited;
    for (let i = 0; i < 20; i++) {
      try {
        fs.rmSync(dir, { recursive: true, force: true });
        break;
      } catch {
        await new Promise((r) => setTimeout(r, 250));
      }
    }
    if (fs.existsSync(dir)) throw new Error(`could not delete temp profile ${dir}`);
  };
  return { ws, stop };
}

// Minimal flat-session CDP client.
async function connect(wsUrl) {
  const sock = new WebSocket(wsUrl);
  await new Promise((r, j) => {
    sock.onopen = r;
    sock.onerror = j;
  });
  let id = 0;
  const pending = new Map();
  sock.onmessage = (e) => {
    const m = JSON.parse(e.data);
    if (m.id && pending.has(m.id)) {
      pending.get(m.id)(m);
      pending.delete(m.id);
    }
  };
  const send = (method, params = {}, sessionId) =>
    new Promise((resolve) => {
      const i = ++id;
      const t = setTimeout(() => {
        pending.delete(i);
        resolve({ error: { message: "no reply in 20 s" } });
      }, 20000);
      pending.set(i, (m) => {
        clearTimeout(t);
        resolve(m);
      });
      sock.send(JSON.stringify({ id: i, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  return { send, close: () => sock.close() };
}

const STEPS = [
  ["Motion.createPointer", { x: 60, y: 400 }],
  ["Motion.glideTo", { x: INPUT.x, y: INPUT.y, targetWidth: INPUT.width }],
  ["Motion.tap", { button: "left", clickCount: 1 }],
  ["Motion.enterText", { text: "hello", allowTypos: false }],
  ["Motion.destroyPointer", {}],
];

const verdict = (r) =>
  r.error ? { accepted: false, error: `${r.error.code ?? ""} ${r.error.message}`.trim() } : { accepted: true, result: r.result };

async function pageSession(c) {
  const { result } = await c.send("Target.getTargets");
  const page = result.targetInfos.find((t) => t.type === "page" && t.url.startsWith(url));
  if (!page) throw new Error("fixture page not found");
  const a = await c.send("Target.attachToTarget", { targetId: page.targetId, flatten: true });
  return a.result.sessionId;
}

async function pageState(c) {
  const s = await pageSession(c);
  const r = await c.send(
    "Runtime.evaluate",
    { expression: "({ ...__ev, value: document.getElementById('f').value })", returnByValue: true },
    s,
  );
  return r.result?.result?.value ?? r.error;
}

async function raw(mode) {
  const { ws, stop } = await launch();
  try {
    const c = await connect(ws);
    await new Promise((r) => setTimeout(r, 1500)); // let the fixture finish loading
    let sid;
    if (mode === "browser-session") sid = (await c.send("Target.attachToBrowserTarget")).result.sessionId;
    if (mode === "page-session") sid = await pageSession(c);
    const steps = [];
    for (const [m, p] of STEPS) steps.push({ method: m, ...verdict(await c.send(m, p, sid)) });
    const page = await pageState(c);
    c.close();
    return { mode, steps, page };
  } finally {
    await stop();
  }
}

// The real code paths: patchright as mcp/index.js uses it.
async function viaPatchright(mode) {
  const { ws, stop } = await launch();
  try {
    const httpUrl = ws.replace(/^ws:\/\/([^/]+)\/.*/, "http://$1");
    const b = await chromium.connectOverCDP(httpUrl);
    const ctx = b.contexts()[0];
    let page = ctx.pages().find((p) => p.url().startsWith(url));
    for (let i = 0; !page && i < 40; i++) {
      await new Promise((r) => setTimeout(r, 250));
      page = ctx.pages().find((p) => p.url().startsWith(url));
    }
    if (!page) throw new Error("fixture page not found via patchright");
    const session = mode === "patchright-browser-session" ? await b.newBrowserCDPSession() : await ctx.newCDPSession(page);
    const steps = [];
    for (const [m, p] of STEPS) {
      try {
        steps.push({ method: m, accepted: true, result: await session.send(m, p) });
      } catch (e) {
        steps.push({ method: m, accepted: false, error: String(e.message).split("\n")[0] });
      }
    }
    const pageResult = await page.evaluate(() => ({ ...window.__ev, value: document.getElementById("f").value }));
    await b.close().catch(() => {});
    return { mode, steps, page: pageResult };
  } finally {
    await stop();
  }
}

const out = { engine_version: null, date: new Date().toISOString(), runs: [] };
{
  const { ws, stop } = await launch();
  const c = await connect(ws);
  out.engine_version = (await c.send("Browser.getVersion")).result?.product ?? null;
  c.close();
  await stop();
}
for (const m of ["browser-socket", "browser-session", "page-session"]) out.runs.push(await raw(m));
for (const m of ["patchright-browser-session", "patchright-page-session"]) out.runs.push(await viaPatchright(m));
server.close();

const jsonAt = process.argv.indexOf("--json");
if (jsonAt > 0) fs.writeFileSync(process.argv[jsonAt + 1], JSON.stringify(out, null, 2) + "\n");
console.log(JSON.stringify(out, null, 2));

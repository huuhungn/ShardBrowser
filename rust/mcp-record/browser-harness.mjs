#!/usr/bin/env node
// Records how the original MCP server's 76 browser tools behave against an isolated Chromium and
// checks another server against that recording (plan PR-B0). rust-anything's app cases are one
// stdio run each with static effects; a browser case needs a live Chromium per case.
//
//   node rust/mcp-record/browser-harness.mjs record                      # original -> rust/app-cases-browser/<os>/
//   node rust/mcp-record/browser-harness.mjs replay  <cmd> [args]        # <cmd> against this OS's goldens
//   node rust/mcp-record/browser-harness.mjs compare <cmd> [args]        # original and <cmd> in the same run
//   node rust/mcp-record/browser-harness.mjs gate    <cmd> [--engine]    # stealth gate (plan section 6)
//   node rust/mcp-record/browser-harness.mjs gate original --write-baseline   # stealth-baseline.json + cdp-allowlist.json
//
// A <cmd> other than `original` counts as the shardx-mcp binary, which serves the browser tools in
// Rust unless SHARDX_MCP_BROWSER=node (set it for any other <cmd>). Then replay, compare and gate cover
// only the tools in rust/app/ported-browser-tools.json (every tool once that file is gone): a case
// that needs a tool not ported yet is listed as blocked, and every other browser tool must answer
// "browser tool <name> is not ported to Rust yet". Accepted differences of a port are in
// rust/app-cases-browser/known-diffs.jsonl: such a step (or with `field`, such a fact of the case,
// e.g. "downloads"; with `platform`, on that OS only) passes only with exactly the result noted
// there, and an entry the port no longer needs fails the run.
//
// <cmd> may be `original`: mcp/index.js and friends as of ORIGINAL (or TOOL_SOURCE per tool), taken
// with `git show` into a temp dir and installed from that commit's lockfile, so this keeps working
// after the Node server is gone from the tree.
//
// Options: --shard i/n, --only <regex on case name>, --jobs n, --source <tool>=<commit>.
//
// CDP method sets are evidence for the stealth baseline, not part of the comparison: messages a
// client sends in reaction to Chromium's own events (a target attaching) land in whichever call is
// running, so a golden keeps the union of both recordings and `gate` checks a port against the
// allowlist instead.
//
// Every case: a fresh Chromium (revision in chromium-revision.txt, --headless=new, own
// --user-data-dir), a mock launcher API on a free port whose /running hands out a CDP proxy, the
// fixture server, and the server under test over stdio. The proxy records CDP method names per
// session type (never params) and answers Motion.* the way the ShardX engine does (see
// MOTION-MEASUREMENT.md), since test Chromium has no Motion domain.

import { execFileSync, spawn } from "node:child_process";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import { createRequire } from "node:module";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { cases as allCases, stealth } from "./browser-cases.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "../..");
const ORIGINAL = "5c991411";
// Tools whose recording comes from a later commit than ORIGINAL. PR-M moved Motion onto a page
// session, so human_* record from PR_M: the PR-M commit that changes mcp/index.js (#346 was
// merged with a merge commit, so it stays in main's history). A one-off run can override
// with --source <tool>=<commit or ref>, e.g. HEAD.
const PR_M = "5fd1c89a";
const TOOL_SOURCE = Object.fromEntries(["human_move", "human_click", "human_type", "human_fill", "human_release_pointer"].map((t) => [t, PR_M]));
const SOURCE_FILES = ["index.js", "challenge.js", "safe-open-lifecycle.js", "verification-checkpoint.js", "package.json", "package-lock.json"];
const TOKEN = "fake-token-for-browser-harness";
const PROFILE = { id: "p1", name: "Harness Profile", folder: null };
const FAKE_PID = 4242;
const LAUNCH_TOKEN = "harness-launch-instance-token";
const CDP_ARGS = ["--remote-debugging-port=0", "--remote-allow-origins=*", "--shardx-automation"]; // src-tauri/src/launch.rs
const casesRoot = path.join(repo, "rust", "app-cases-browser");
const osKey = { win32: "windows", darwin: "macos" }[process.platform] ?? "linux";
const goldenDir = path.join(casesRoot, osKey);
const revision = fs.readFileSync(path.join(here, "chromium-revision.txt"), "utf8").trim();
const FORBIDDEN = [
  "Runtime.enable",
  "Console.enable",
  "Debugger.enable",
  "Profiler.enable",
  "HeapProfiler.enable",
  "Log.enable",
  "Runtime.addBinding",
  "Page.setBypassCSP",
  "Page.addScriptToEvaluateOnNewDocument[source]",
];
// Methods named by owner decisions (plan section 10) that a port may send although patchright does
// not send them in the same place: QO2 resets the download behaviour once browser_wait_for_download
// ends, QO3 keeps network conditions on the page's long-lived session.
const OWNER_ADDITIONS = {
  browser_wait_for_download: { browser: ["Browser.setDownloadBehavior"] },
  browser_set_network_conditions: { page: ["Network.emulateNetworkConditions", "Network.enable"] },
};

// ---------- options ----------

const argv = process.argv.slice(2);
const mode = argv.shift();
const opts = { shard: null, only: null, jobs: 1, engine: false, writeBaseline: false, sources: { ...TOOL_SOURCE } };
const command = [];
while (argv.length) {
  const a = argv.shift();
  if (a === "--shard") {
    const [i, n] = argv.shift().split("/").map(Number);
    opts.shard = { i, n };
  } else if (a === "--only") opts.only = new RegExp(argv.shift());
  else if (a === "--jobs") opts.jobs = Number(argv.shift());
  else if (a === "--engine") opts.engine = true;
  else if (a === "--write-baseline") opts.writeBaseline = true;
  else if (a === "--source") {
    const [tool, commit] = argv.shift().split("=");
    opts.sources[tool] = commit;
  } else command.push(a);
}
if (!["record", "replay", "compare", "gate"].includes(mode) || (mode !== "record" && !command.length)) {
  console.error("usage: browser-harness.mjs record | replay <cmd> | compare <cmd> | gate <cmd> [--engine] [--write-baseline]");
  process.exit(2);
}
const isOriginal = (cmd) => cmd.length === 1 && cmd[0] === "original";

// An empty SHARDX_TOKEN falls back to HKCU\Environment in index.js; never run next to a real token.
if (process.platform === "win32") {
  try {
    execFileSync("reg", ["query", "HKCU\\Environment", "/v", "SHARDX_TOKEN"], { stdio: "ignore" });
    console.error("SHARDX_TOKEN is set in HKCU\\Environment: refusing to run next to a real token.");
    process.exit(2);
  } catch {}
}

// ---------- original sources ----------

function prepareSource(ref) {
  // The dir keeps the ref's name (it shows up in recorded stack traces); .ready holds the commit it
  // resolved to, so a moving ref like HEAD never reuses an older checkout.
  const commit = execFileSync("git", ["rev-parse", "--verify", `${ref}^{commit}`], { cwd: repo, encoding: "utf8" }).trim();
  const dir = path.join(os.tmpdir(), "shardx-browser-harness", `src-${ref}`);
  const ready = path.join(dir, ".ready");
  if (fs.existsSync(ready) && fs.readFileSync(ready, "utf8") === commit) return dir;
  fs.rmSync(dir, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  for (const f of SOURCE_FILES) fs.writeFileSync(path.join(dir, f), execFileSync("git", ["show", `${commit}:mcp/${f}`], { cwd: repo }));
  execFileSync(process.platform === "win32" ? "npm.cmd ci --no-audit --no-fund --loglevel=error" : "npm", process.platform === "win32" ? [] : ["ci", "--no-audit", "--no-fund", "--loglevel=error"], {
    cwd: dir,
    stdio: ["ignore", "ignore", "inherit"],
    shell: process.platform === "win32",
    env: { ...process.env, PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD: "1", PATCHRIGHT_SKIP_BROWSER_DOWNLOAD: "1" },
  });
  fs.writeFileSync(ready, commit);
  return dir;
}

// The harness's own client libraries come from the original's lockfile too (MCP SDK client,
// patchright's bundled ws and pngjs), so it needs nothing from the current tree's mcp/.
const baseSource = prepareSource(ORIGINAL);
const sdk = (p) => import(pathToFileURL(path.join(baseSource, "node_modules", "@modelcontextprotocol", "sdk", "dist", "esm", p)).href);
const { Client } = await sdk("client/index.js");
const { StdioClientTransport } = await sdk("client/stdio.js");
const baseRequire = createRequire(path.join(baseSource, "package.json"));
const { ws: WebSocket, wsServer: WebSocketServer, PNG } = baseRequire("patchright-core/lib/utilsBundle");
const { z } = baseRequire("zod");

function serverCommand(cmd, tool) {
  if (!isOriginal(cmd)) return cmd;
  return ["node", path.join(prepareSource(opts.sources[tool] ?? ORIGINAL), "index.js")];
}

// ---------- browser binary ----------

function findBrowser() {
  if (opts.engine) {
    const engine = process.env.SHARDX_TEST_ENGINE;
    if (!engine || !fs.existsSync(engine)) {
      console.error("--engine needs SHARDX_TEST_ENGINE naming an existing engine binary (see MOTION-MEASUREMENT.md)");
      process.exit(2);
    }
    return engine;
  }
  const base =
    process.env.PLAYWRIGHT_BROWSERS_PATH ||
    (process.platform === "win32"
      ? fs.existsSync("D:\\dev-cache\\ms-playwright")
        ? "D:\\dev-cache\\ms-playwright"
        : path.join(process.env.LOCALAPPDATA ?? "", "ms-playwright")
      : process.platform === "darwin"
        ? path.join(os.homedir(), "Library", "Caches", "ms-playwright")
        : path.join(os.homedir(), ".cache", "ms-playwright"));
  const dir = path.join(base, `chromium-${revision}`);
  const exe = {
    win32: ["chrome-win64", "chrome.exe"],
    darwin: ["chrome-mac-arm64", "Google Chrome for Testing.app", "Contents", "MacOS", "Google Chrome for Testing"],
  }[process.platform] ?? ["chrome-linux64", "chrome"];
  const bin = path.join(dir, ...exe);
  if (!fs.existsSync(bin)) {
    console.error(`Chromium ${revision} (chromium-revision.txt) not found at ${bin}`);
    process.exit(2);
  }
  return bin;
}
const browserBin = findBrowser();

// ---------- fixture server (shared, stateless) ----------

const fixturesDir = path.join(here, "browser-fixtures");
const TYPES = { ".html": "text/html; charset=utf-8", ".js": "text/javascript", ".css": "text/css", ".json": "application/json", ".txt": "text/plain" };
const pixel = (() => {
  const png = new PNG({ width: 2, height: 2 });
  png.data.fill(200);
  return PNG.sync.write(png);
})();

// The probe reports of the stealth documents a gate run unloaded (a tool navigated away), per run.
const stealthReports = new Map();
const fixture = http.createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  const send = (status, type, body, headers = {}) => {
    res.writeHead(status, { "content-type": type, "cache-control": "no-store", ...headers });
    res.end(body);
  };
  const body = [];
  req.on("data", (c) => body.push(c));
  req.on("end", () => {
    const delay = Number(url.searchParams.get("delay") ?? url.searchParams.get("ms") ?? 0);
    const reply = () => {
      if (url.pathname === "/delay") return send(200, "text/plain", `ok:${delay}`);
      if (url.pathname === "/download/hello.txt")
        return send(200, "text/plain", "hello download\n", { "content-disposition": 'attachment; filename="hello.txt"' });
      if (url.pathname === "/challenge")
        return send(403, TYPES[".html"], fs.readFileSync(path.join(fixturesDir, "challenge-content.html")), { "cf-mitigated": "challenge" });
      if (url.pathname === "/set-cookie")
        return send(200, TYPES[".html"], "<!doctype html><title>Cookie set</title><p>cookie set</p>", {
          "set-cookie": ["srv=1; Path=/; HttpOnly", "srv2=two; Path=/; SameSite=Lax"],
        });
      if (url.pathname === "/echo-headers") {
        const seen = Object.fromEntries(Object.entries(req.headers).filter(([k]) => k.startsWith("x-") || k === "authorization").sort());
        return send(200, TYPES[".html"], `<!doctype html><title>Echo</title><pre id="h">${JSON.stringify(seen)}</pre>`);
      }
      // Readable cross-origin, so a route's answer to a CORS preflight decides the fetch.
      if (url.pathname === "/echo-post") return send(200, "text/plain", `got:${Buffer.concat(body).toString("utf8")}`, { "access-control-allow-origin": "*" });
      if (url.pathname === "/redirect-to-echo") return send(302, "text/plain", "", { location: "/echo-headers" });
      if (url.pathname === "/api/data.json") return send(200, "application/json", '{"real":true}');
      if (url.pathname === "/pixel.png") return send(200, "image/png", pixel);
      if (url.pathname === "/style.css") return send(200, "text/css", ".styled{color:#c00}");
      if (url.pathname === "/favicon.ico") return send(404, "text/plain", "");
      if (url.pathname === "/stealth/report") {
        const run = url.searchParams.get("run");
        stealthReports.set(run, [...(stealthReports.get(run) ?? []), JSON.parse(Buffer.concat(body).toString("utf8"))]);
        return send(204, "text/plain", "");
      }
      const file = path.join(fixturesDir, path.normalize(decodeURIComponent(url.pathname)).replace(/^[/\\]+/, ""));
      if (file.startsWith(fixturesDir + path.sep) && fs.existsSync(file) && fs.statSync(file).isFile())
        return send(200, TYPES[path.extname(file)] ?? "application/octet-stream", fs.readFileSync(file));
      send(404, TYPES[".html"], "<!doctype html><title>Not found</title><p>no such fixture</p>");
    };
    delay > 0 ? setTimeout(reply, delay) : reply();
  });
});
await new Promise((r) => fixture.listen(0, "127.0.0.1", r));
const FIXTURE_PORT = fixture.address().port;
const F = `http://127.0.0.1:${FIXTURE_PORT}`;
const X = `http://localhost:${FIXTURE_PORT}`;

// ---------- browser + CDP proxy ----------

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const alive = (pid) => {
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
};

async function removeDir(dir) {
  for (let i = 0; i < 40 && fs.existsSync(dir); i++) {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {
      await sleep(250);
    }
  }
}

function sessionKind(type) {
  return type === "browser" ? "browser" : type === "page" ? "page" : "child";
}

// One proxy per browser: rewrites /json/* to itself and records each client message's method.
async function startProxy(realPort, rec) {
  const targets = new Map(); // targetId -> type
  const sessions = new Map(); // sessionId -> browser | page | child
  const pointers = new Set(); // sessions with a Motion pointer
  const wss = new WebSocketServer({ noServer: true, perMessageDeflate: false, maxPayload: 512 * 1024 * 1024 });
  const server = http.createServer(async (req, res) => {
    try {
      const up = await fetch(`http://127.0.0.1:${realPort}${req.url}`, { method: req.method });
      let text = await up.text();
      text = text.replaceAll(`127.0.0.1:${realPort}`, `127.0.0.1:${port}`).replaceAll(`localhost:${realPort}`, `127.0.0.1:${port}`);
      res.writeHead(up.status, { "content-type": up.headers.get("content-type") ?? "application/json" });
      res.end(text);
    } catch (e) {
      res.writeHead(502);
      res.end(String(e));
    }
  });
  server.on("upgrade", (req, socket, head) => {
    wss.handleUpgrade(req, socket, head, (client) => {
      const upstream = new WebSocket(`ws://127.0.0.1:${realPort}${req.url}`, { perMessageDeflate: false, maxPayload: 512 * 1024 * 1024 });
      const queue = [];
      const pending = new Map(); // id -> { method, params }
      upstream.on("open", () => queue.splice(0).forEach((m) => upstream.send(m)));
      upstream.on("message", (data) => {
        const text = data.toString();
        try {
          const m = JSON.parse(text);
          const info = m.params?.targetInfo;
          if (info) targets.set(info.targetId, info.type);
          if (m.method === "Target.attachedToTarget") sessions.set(m.params.sessionId, sessionKind(m.params.targetInfo.type));
          if (m.method === "Target.detachedFromTarget") sessions.delete(m.params.sessionId);
          if (m.id !== undefined && pending.has(m.id)) {
            const p = pending.get(m.id);
            pending.delete(m.id);
            if (m.result?.sessionId && p.method === "Target.attachToBrowserTarget") sessions.set(m.result.sessionId, "browser");
            if (m.result?.sessionId && p.method === "Target.attachToTarget")
              sessions.set(m.result.sessionId, sessionKind(targets.get(p.params?.targetId) ?? "page"));
          }
        } catch {}
        if (client.readyState === 1) client.send(text);
      });
      const closeBoth = () => {
        if (client.readyState <= 1) client.close();
        if (upstream.readyState <= 1) upstream.close();
      };
      upstream.on("close", closeBoth);
      upstream.on("error", closeBoth);
      client.on("close", closeBoth);
      client.on("error", closeBoth);
      client.on("message", (data) => {
        const text = data.toString();
        let m;
        try {
          m = JSON.parse(text);
        } catch {
          return;
        }
        const kind = m.sessionId ? (sessions.get(m.sessionId) ?? "child") : "browser";
        let method = m.method;
        if (method === "Page.addScriptToEvaluateOnNewDocument") method += m.params?.source ? "[source]" : '[source=""]';
        rec.methods.push({ step: rec.step, kind, method });
        if (m.method?.startsWith("Motion.") && rec.fakeMotion) {
          client.send(JSON.stringify({ id: m.id, ...(m.sessionId ? { sessionId: m.sessionId } : {}), ...fakeMotion(m, kind, pointers) }));
          return;
        }
        if (m.method?.startsWith("Target.attach")) pending.set(m.id, { method: m.method, params: m.params });
        upstream.readyState === 1 ? upstream.send(text) : queue.push(text);
      });
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const port = server.address().port;
  return {
    port,
    // Resolves once every client connection has closed, or after `ms`.
    async drained(ms) {
      for (let i = 0; i < ms / 50 && wss.clients.size; i++) await sleep(50);
    },
    close: () => {
      for (const c of wss.clients) c.terminate();
      server.closeAllConnections?.();
      server.close();
    },
  };
}

// The engine's answers, as measured in MOTION-MEASUREMENT.md: only a page session has a frame.
function fakeMotion(m, kind, pointers) {
  const key = m.sessionId ?? "<root>";
  const err = (message) => ({ error: { code: -32000, message } });
  const ms = { "Motion.glideTo": 100, "Motion.tap": 50, "Motion.enterText": 80 };
  if (m.method === "Motion.destroyPointer") {
    pointers.delete(key);
    return { result: {} };
  }
  if (kind !== "page") {
    if (m.method === "Motion.createPointer" || m.method === "Motion.enterText") return err("no live frame");
    return err("createPointer first");
  }
  if (m.method === "Motion.createPointer") {
    pointers.add(key);
    return { result: {} };
  }
  if (m.method in ms) {
    if (m.method !== "Motion.enterText" && !pointers.has(key)) return err("createPointer first");
    return { result: { durationMs: ms[m.method] } };
  }
  return err(`'${m.method}' wasn't found`);
}

async function startBrowser(scratch, url, rec) {
  const udd = path.join(scratch, "user-data");
  fs.mkdirSync(path.join(udd, "Default"), { recursive: true });
  const downloads = path.join(scratch, "profile-downloads");
  fs.writeFileSync(
    path.join(udd, "Default", "Preferences"),
    JSON.stringify({ download: { default_directory: downloads, prompt_for_download: false, directory_upgrade: true }, savefile: { default_directory: downloads } }),
  );
  const args = opts.engine
    ? [`--user-data-dir=${udd}`, ...CDP_ARGS, "--no-first-run", "--no-default-browser-check", "--window-position=-32000,-32000", "about:blank"]
    : [
        "--headless=new",
        "--remote-debugging-port=0",
        `--user-data-dir=${udd}`,
        "--no-first-run",
        "--no-default-browser-check",
        "--hide-scrollbars",
        "--force-device-scale-factor=1",
        "--window-size=1280,800",
        "about:blank",
      ];
  const child = spawn(browserBin, args, { stdio: "ignore", windowsHide: true });
  const portFile = path.join(udd, "DevToolsActivePort");
  for (let i = 0; i < 400 && !fs.existsSync(portFile); i++) await sleep(50);
  let realPort = 0;
  for (let i = 0; i < 100 && !realPort; i++) {
    try {
      realPort = Number(fs.readFileSync(portFile, "utf8").split("\n")[0]) || 0;
    } catch {} // Windows: still being written (EBUSY)
    if (!realPort) await sleep(50);
  }
  if (!realPort) throw new Error("browser wrote no DevToolsActivePort");
  // Hand the browser out once its first tab has loaded, as a launched profile's would have. A URL
  // on the command line is not reliable here (headless Windows Chromium sometimes never requests
  // it), so another start page is opened over the harness's own, unrecorded connection. While
  // loading, a tab's title is its URL without the scheme.
  const settled = (t) => t.type === "page" && t.title && (url === "about:blank" || (t.url === url && !url.includes(t.title)));
  let navigated = url === "about:blank";
  for (let i = 0; i < 200; i++) {
    const tabs = await (await fetch(`http://127.0.0.1:${realPort}/json/list`)).json().catch(() => []);
    if (tabs.some(settled)) break;
    const tab = tabs.find((t) => t.type === "page");
    if (!navigated && tab) {
      // A busy machine can take a while to answer; a failed attempt is retried on the next pass.
      const r = await cdpOnce(tab.webSocketDebuggerUrl, "Page.navigate", { url }, 30000).catch(() => null);
      navigated = !!r && !r.error;
    }
    await sleep(50);
  }
  const proxy = await startProxy(realPort, rec);
  const version = await (await fetch(`http://127.0.0.1:${proxy.port}/json/version`)).json();
  return {
    child,
    udd,
    realPort,
    proxy,
    cdp: { http_url: `http://127.0.0.1:${proxy.port}`, web_socket_debugger_url: version.webSocketDebuggerUrl },
    async stop() {
      proxy.close();
      if (child.exitCode === null && child.signalCode === null) {
        const exited = new Promise((r) => child.once("exit", r));
        if (process.platform === "win32") {
          try {
            execFileSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
          } catch {}
        } else child.kill("SIGKILL");
        await Promise.race([exited, sleep(5000)]);
      }
      await removeDir(udd);
    },
  };
}

// ---------- mock launcher API ----------

async function startApi(scratch, rec, firstUrl) {
  const state = { instance: null, calls: [] };
  const launch = async () => {
    state.instance = await startBrowser(scratch, firstUrl, rec);
    return state.instance;
  };
  const stopInstance = async () => {
    const it = state.instance;
    state.instance = null;
    if (it) {
      await state.beforeStop?.(it);
      await it.stop();
    }
  };
  const running = () => (state.instance ? [{ profile_id: PROFILE.id, pid: FAKE_PID, cdp: state.instance.cdp }] : []);
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", async () => {
      const body = Buffer.concat(chunks).toString("utf8");
      state.calls.push({ method: req.method, path: req.url, body: body ? JSON.parse(body) : null, auth: req.headers.authorization === `Bearer ${TOKEN}` });
      const json = (status, v) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(v));
      };
      const p = `/profiles/${PROFILE.id}`;
      try {
        if (req.method === "GET" && req.url === "/health") return json(200, { ok: true, version: "0.0.0-harness", capabilities: ["launch-instance-ownership-v1"] });
        if (req.method === "GET" && req.url === "/profiles")
          return json(200, [{ ...PROFILE, running: !!state.instance, cdp: state.instance?.cdp ?? null }]);
        if (req.method === "GET" && req.url === "/running") return json(200, running());
        if (req.method === "POST" && req.url === `${p}/start`) {
          if (!state.instance) await launch();
          return json(200, { pid: FAKE_PID, cdp: state.instance.cdp, launch_instance_token: LAUNCH_TOKEN, headless: !!JSON.parse(body || "{}").headless });
        }
        if (req.method === "POST" && req.url === `${p}/stop-if-launch-instance`) {
          const b = JSON.parse(body || "{}");
          if (!state.instance || b.expected_pid !== FAKE_PID || b.launch_instance_token !== LAUNCH_TOKEN) return json(409, { error: "launch instance changed" });
          await stopInstance();
          return json(200, { stopped: true });
        }
        if (req.method === "POST" && req.url === `${p}/stop`) {
          const was = !!state.instance;
          await stopInstance();
          return json(200, { id: PROFILE.id, stopped: was });
        }
        if (req.method === "POST" && req.url === `${p}/verification-status`) return json(200, { ok: true });
        json(404, { error: "not found" });
      } catch (e) {
        json(500, { error: String(e.message) });
      }
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  return { state, port: server.address().port, launch, stopInstance, close: () => server.close() };
}

// ---------- normalization ----------

function makeNormalizer(ctx) {
  const tmpForms = (p) => [p, p.replaceAll("\\", "/"), p.replaceAll("\\", "\\\\")];
  const pairs = [
    ...tmpForms(ctx.scratch).map((p) => [p, "<tmp>"]),
    ...tmpForms(fs.realpathSync.native(os.tmpdir())).map((p) => [p, "<systmp>"]),
    ...tmpForms(os.tmpdir()).map((p) => [p, "<systmp>"]),
  ];
  const ports = () => [
    ...(ctx.proxyPorts ?? []).map((p) => [`127.0.0.1:${p}`, "<cdp>"]),
    ...(ctx.realPorts ?? []).map((p) => [`127.0.0.1:${p}`, "<chrome>"]),
    [`127.0.0.1:${ctx.apiPort}`, "<api>"],
    [`127.0.0.1:${FIXTURE_PORT}`, "<fixture>"],
    [`localhost:${FIXTURE_PORT}`, "<fixture-x>"],
  ];
  const str = (s) => {
    for (const [a, b] of pairs) if (a) s = s.split(a).join(b);
    // A port may be a prefix of another (5123, 51234): only whole numbers.
    for (const [a, b] of ports()) s = s.replace(new RegExp(`${a.replaceAll(".", "\\.")}(?!\\d)`, "g"), b);
    return s
      .replace(/\b[0-9A-F]{32}\b/g, "<target>")
      .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi, "<guid>")
      .replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z/g, "<time>")
      .replace(/playwright-artifacts-[A-Za-z0-9]+/g, "playwright-artifacts-<id>")
      .replace(/\r\n/g, "\n");
  };
  const MS = new Set(["duration_ms", "elapsed_ms", "move_ms", "type_ms", "durationMs"]);
  const walk = (v, key) => {
    if (typeof v === "string") return str(v);
    if (typeof v === "number" && MS.has(key)) return v >= 0 ? "<ms>" : v;
    // Chromium caps a cookie's lifetime at 400 days from now; a session cookie stays -1.
    if (typeof v === "number" && key === "expires" && v > 0) return "<expires>";
    if (Array.isArray(v)) return v.map((x) => walk(x));
    if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, walk(x, k)]));
    return v;
  };
  const content = (item) => {
    if (item.type === "image" && item.mimeType === "image/png") {
      const png = PNG.sync.read(Buffer.from(item.data, "base64"));
      return { type: "image", mimeType: item.mimeType, png: { width: png.width, height: png.height, pixels: sha(png.data) } };
    }
    if (item.type === "text" && item.text.startsWith("JVBERi0")) {
      const pdf = Buffer.from(item.text, "base64").toString("latin1");
      // Links on the page carry the fixture's port.
      const stable = str(pdf)
        .replace(/\/(CreationDate|ModDate)\s*\([^)]*\)/g, "").replace(/\/ID\s*\[[^\]]*\]/g, "");
      return { type: "text", pdf: { bytes: pdf.length, stable: sha(Buffer.from(stable, "latin1")) } };
    }
    if (item.type === "text") {
      try {
        const parsed = JSON.parse(item.text);
        if (parsed && typeof parsed === "object") return { type: "text", json: walk(parsed) };
      } catch {}
      return { type: "text", text: str(item.text) };
    }
    return walk(item);
  };
  return { str, walk, content };
}
const sha = (buf) => crypto.createHash("sha256").update(buf).digest("hex").slice(0, 24);

// ---------- running one case ----------

const fill = (v, scratch) =>
  typeof v === "string"
    ? v.replaceAll("{F}", F).replaceAll("{X}", X).replaceAll("{TMP}", scratch)
    : Array.isArray(v)
      ? v.map((x) => fill(x, scratch))
      : v && typeof v === "object"
        ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, fill(x, scratch)]))
        : v;

function withProfile(tool, args) {
  if (tool === "stop_profile") return { id: PROFILE.id, ...args };
  if ("profile_id" in args || "profile_query" in args) return args;
  return { profile_id: PROFILE.id, ...args };
}

const toolsOf = (step) => (step.parallel ? step.parallel.map((s) => s.call) : [step.call ?? step.raw?.params?.name ?? "raw"]);

async function runCase(...a) {
  try {
    return await runCaseOnce(...a);
  } catch (e) {
    return { name: a[1].name, harness_error: String(e.stack ?? e) };
  }
}

async function runCaseOnce(cmd, kase, { firstUrl = "about:blank", stealthRead = false } = {}) {
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "shardx-bh-"));
  const rec = { step: "setup", methods: [], fakeMotion: !opts.engine };
  for (const [name, text] of Object.entries(kase.files ?? {})) fs.writeFileSync(path.join(scratch, name), text);
  const api = await startApi(scratch, rec, fill(firstUrl, scratch));
  const run = stealthRead ? new URL(firstUrl).searchParams.get("run") : null;
  // A tool that stops the profile (stop_profile) takes the stealth page with it, and a killed
  // browser sends no unload report: read the page as the launcher stops it.
  if (stealthRead)
    api.state.beforeStop = async (it) => {
      const value = await readLive(it.realPort).catch(() => null);
      if (value) stealthReports.set(run, [...(stealthReports.get(run) ?? []), value]);
    };
  const ctx = { scratch, apiPort: api.port, proxyPorts: [], realPorts: [] };
  const norm = makeNormalizer(ctx);
  const track = () => {
    if (api.state.instance) {
      ctx.proxyPorts = [...new Set([...ctx.proxyPorts, api.state.instance.proxy.port])];
      ctx.realPorts = [...new Set([...ctx.realPorts, api.state.instance.realPort])];
    }
  };
  let client;
  const result = { name: kase.name, steps: [] };
  try {
    if (kase.running !== false) await api.launch();
    track();
    const [exe, ...args] = serverCommand(cmd, kase.tool);
    const env = {
      ...process.env,
      SHARDX_TOKEN: TOKEN,
      SHARDX_API: `http://127.0.0.1:${api.port}`,
      SHARDX_MCP_FRONT_DOOR: "1",
      TEMP: scratch,
      TMP: scratch,
      TMPDIR: scratch,
      PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD: "1",
    };
    // Keeps index.js from popping a real Windows toast when a challenge is detected: the toast is
    // spawned from %SystemRoot%, so it fails to start and the reply is unchanged.
    if (process.platform === "win32") env.SystemRoot = path.join(scratch, "no-windows");
    const transport = new StdioClientTransport({ command: exe, args, env, stderr: "pipe", cwd: repo });
    let stderr = "";
    transport.stderr?.on("data", (d) => (stderr += d));
    client = new Client({ name: "browser-harness", version: "1.0.0" });
    await client.connect(transport);
    const call = async (step) => {
      if (step.raw) {
        try {
          const r = await client.request({ method: step.raw.method, params: fill(step.raw.params, scratch) }, z.object({}).passthrough(), { timeout: 120000 });
          return { raw: step.raw, result: norm.walk(r) };
        } catch (e) {
          return { raw: step.raw, rpcError: { code: e.code ?? null, message: norm.str(String(e.message)) } };
        }
      }
      const args = withProfile(step.call, step.args);
      const out = { call: step.call, args };
      try {
        const r = await client.callTool({ name: step.call, arguments: fill(args, scratch) }, undefined, { timeout: 120000 });
        track();
        out.result = { ...(r.isError ? { isError: true } : {}), content: (r.content ?? []).map(norm.content) };
      } catch (e) {
        out.rpcError = { code: e.code ?? null, message: norm.str(String(e.message)) };
      }
      return out;
    };
    for (const step of kase.steps) {
      rec.step = toolsOf(step).join("+");
      if (step.parallel) {
        const outs = [];
        await Promise.all(
          step.parallel.map(async (s, i) => {
            // Calls start in order; the server's delayed replies, not this gap, decide what races.
            await sleep(i * 100);
            outs[i] = await call(s);
          }),
        );
        result.steps.push({ parallel: outs });
      } else result.steps.push(await call(step));
    }
    rec.step = "teardown";
    track();
    if (kase.observe?.includes("downloads")) result.downloads = await downloads(scratch, norm);
    if (kase.observe?.includes("alive")) {
      const it = api.state.instance;
      if (it) for (let i = 0; i < 40 && it.child.exitCode === null; i++) await sleep(50);
      result.browser_alive = !!it && it.child.exitCode === null && alive(it.child.pid);
    }
    if (stealthRead) result.stealth = await readStealth(api.state.instance?.realPort, run);
    if (process.env.BROWSER_HARNESS_DEBUG && stderr) console.error(stderr);
  } finally {
    await client?.close().catch(() => {});
    // The server's last CDP messages (sent while it shuts down) count too: its sockets close
    // only after them.
    await api.state.instance?.proxy.drained(5000);
    result.api = api.state.calls.map((c) => norm.walk(c)).map((c) => JSON.stringify(c)).sort().map((c) => JSON.parse(c));
    result.cdp = methodSets(rec.methods, kase.tool);
    await api.stopInstance();
    api.close();
    await removeDir(scratch);
  }
  return result;
}

// Everything that reaches the proxy comes from the server under test (the harness's own
// connections go to the browser's real port), so traffic before the first call (MCP
// initialization) and after the last one counts too: it belongs to the case's own tool.
function methodSets(methods, owner) {
  const by = {};
  for (const { step, kind, method } of methods) {
    const tools = step === "setup" || step === "teardown" ? [owner] : step.split("+");
    for (const tool of tools) ((by[tool] ??= {})[kind] ??= new Set()).add(method);
  }
  return Object.fromEntries(
    Object.keys(by)
      .sort()
      .map((t) => [t, Object.fromEntries(Object.keys(by[t]).sort().map((k) => [k, [...by[t][k]].sort()]))]),
  );
}

async function downloads(scratch, norm) {
  const roots = [path.join(scratch, "dl"), path.join(scratch, "profile-downloads")];
  for (const d of fs.readdirSync(scratch)) if (d.startsWith("playwright-artifacts-")) roots.push(path.join(scratch, d));
  const list = () =>
    roots.flatMap((r) =>
      fs.existsSync(r)
        ? fs
            .readdirSync(r)
            .filter((f) => !/\.(crdownload|tmp)$/.test(f))
            .map((f) => path.join(r, f))
        : [],
    );
  // The file lands when Chromium finishes writing it, which the fixture server's reply decides.
  for (let i = 0; i < 40 && !list().length; i++) await sleep(50);
  return list()
    .map((f) => ({ path: norm.str(`<tmp>/${path.relative(scratch, f).split(path.sep).join("/")}`), sha256: sha(fs.readFileSync(f)) }))
    .sort((a, b) => a.path.localeCompare(b.path));
}

async function cdpOnce(wsUrl, method, params, timeoutMs = 5000) {
  const sock = new WebSocket(wsUrl, { perMessageDeflate: false });
  try {
    await new Promise((r, j) => (sock.once("open", r), sock.once("error", j)));
    return await new Promise((r, j) => {
      setTimeout(() => j(new Error(`${method}: no reply in ${timeoutMs} ms`)), timeoutMs);
      sock.on("message", (d) => {
        const m = JSON.parse(d.toString());
        if (m.id === 1) r(m);
      });
      sock.send(JSON.stringify({ id: 1, method, params }));
    });
  } finally {
    sock.close();
  }
}

// Reads the stealth page's probes over the harness's own connection to the real port (never the proxy).
async function readLive(realPort) {
  const list = await (await fetch(`http://127.0.0.1:${realPort}/json/list`)).json();
  const page = list.find((t) => t.type === "page" && t.url.includes("/stealth/index.html"));
  if (!page) throw new Error(`no stealth page among ${JSON.stringify(list.map((t) => [t.type, t.url, t.title]))}`);
  const reply = await cdpOnce(page.webSocketDebuggerUrl, "Runtime.evaluate", { expression: "__stealthReport()", returnByValue: true });
  const value = reply.result?.result?.value;
  if (!value) throw new Error(JSON.stringify(reply).slice(0, 300));
  return value;
}

// The live page's report combined with every report of a document the run left behind.
// No report at all is a harness error, never a pass.
async function readStealth(realPort, run) {
  let last = "browser stopped";
  // A tab can be mid-navigation (reload, back) when the steps end: retry briefly.
  for (let attempt = 0; realPort && attempt < 20; attempt++) {
    if (attempt) await sleep(100);
    try {
      return worstReport([...(stealthReports.get(run) ?? []), await readLive(realPort)]);
    } catch (e) {
      last = String(e.message);
    }
  }
  // No stealth tab left (back to the start page, a closed tab, a stopped browser): what the pages
  // left behind is all there is.
  if (stealthReports.get(run)?.length) return worstReport(stealthReports.get(run));
  throw new Error(`stealth probes unreadable: ${last}`);
}

// One report for every stealth document of a run (pages unloaded by navigation, then the live
// one): a leak in any of them counts. S6 describes the browser as the last document saw it.
function worstReport(reports) {
  const any = (pick) => reports.some((r) => pick(r) === true);
  const flag = (pick) => (reports.some((r) => pick(r) === false) ? false : any(pick) ? true : null);
  const s3s = reports.map((r) => r.s3).filter(Boolean);
  const s5s = reports.map((r) => r.s5).filter(Boolean);
  const s7s = reports.map((r) => r.s7).filter((v) => v !== null);
  return {
    s2: any((r) => r.s2),
    s3: s3s.length ? { count: Math.max(...s3s.map((s) => s.count)), marker: s3s.some((s) => s.marker) } : null,
    s4: Math.max(...reports.map((r) => r.s4 ?? 0)),
    s5: s5s.length ? Object.fromEntries(["trusted", "moveBeforeDown", "downInBox", "keysConsistent"].map((k) => [k, flag((r) => r.s5?.[k])])) : null,
    s6: reports[reports.length - 1].s6,
    s7: s7s.length ? s7s.some(Boolean) : null,
  };
}

// ---------- comparison ----------

function firstDifference(a, b, at = "") {
  if (JSON.stringify(a) === JSON.stringify(b)) return null;
  if (a && b && typeof a === "object" && typeof b === "object") {
    for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
      const d = firstDifference(a[k], b[k], `${at}.${k}`);
      if (d) return d;
    }
  }
  const show = (v) => (v === undefined ? "undefined" : JSON.stringify(v).slice(0, 400));
  return `${at || "."}: expected ${show(a)}, got ${show(b)}`;
}

// A timeout's call log folds repeated attempts into "N × ...". Playwright polls 0, 20, 50, 100,
// 100, then 500 ms apart until the deadline, so N is a function of wall time and drops by one when
// a loaded machine delays the last attempt past it. QO4's call-log family: N is not compared; the
// message's first line and every call-log line's text still are. A line starts after "\n", dimmed
// with "\u001b[2m" when Node prints colours (Windows goldens) and plain otherwise (Linux).
const comparable = ({ cdp, ...rest }) =>
  JSON.parse(JSON.stringify(rest).replace(/((?:\\n|\\u001b\[2m) {2,})\d+ × /g, "$1N × "));

function unionSets(a, b) {
  const out = structuredClone(a);
  for (const [tool, kinds] of Object.entries(b))
    for (const [k, ms] of Object.entries(kinds)) ((out[tool] ??= {})[k] = [...new Set([...(out[tool]?.[k] ?? []), ...ms])].sort());
  return out;
}

// ---------- selection ----------

function select(list, nameOf, isSlow = () => false) {
  let out = list.filter((x) => !opts.only || opts.only.test(nameOf(x)));
  if (opts.shard) {
    const { i, n } = opts.shard;
    const fast = out.filter((x) => !isSlow(x));
    out = [...fast.filter((_, j) => j % n === i - 1), ...(i === n ? out.filter(isSlow) : [])];
  }
  return out;
}

async function pool(items, fn) {
  const results = new Array(items.length);
  let next = 0;
  await Promise.all(
    Array.from({ length: Math.max(1, opts.jobs) }, async () => {
      while (next < items.length) {
        const i = next++;
        results[i] = await fn(items[i], i);
      }
    }),
  );
  return results;
}

const goldenFile = (tool) => path.join(goldenDir, `${tool}.json`);
const sortedJson = (v) => `${JSON.stringify(v, null, 2)}\n`;

// ---------- ported tools (plan PR-B1) ----------

const portedFile = path.join(repo, "rust", "app", "ported-browser-tools.json");
// After the cut-over the file is gone and every tool counts as ported.
const ported = fs.existsSync(portedFile) ? new Set(JSON.parse(fs.readFileSync(portedFile, "utf8"))) : null;
// The binary serves the browser tools itself unless SHARDX_MCP_BROWSER=node (as rust_mode_for reads it).
const nodeKillSwitch = process.env.SHARDX_MCP_BROWSER?.trim().toLowerCase() === "node";
const rustMode = mode !== "record" && !nodeKillSwitch && !isOriginal(command);
const browserTools = Object.keys(stealth);
const isPorted = (tool) => !ported || ported.has(tool);
// The tools a case is about: its own, or the matrix's three.
const caseTools = (k) => (k.tool === "selector-matrix" ? ["browser_count", "browser_exists", "browser_get_texts"] : k.tool === "tools-call-task" ? [] : [k.tool]);
// Raw requests check routing (tools-call-task), which holds for every tool.
const blockedBy = (k) => [...new Set(k.steps.filter((s) => !s.raw).flatMap(toolsOf).filter((t) => browserTools.includes(t) && !isPorted(t)))];
const knownDiffs = (() => {
  const file = path.join(casesRoot, "known-diffs.jsonl");
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, "utf8").split(/\r?\n/).filter((l) => l.trim()).map((l) => JSON.parse(l));
})();

// ---------- modes ----------

const inScope = (k) => !rustMode || caseTools(k).every(isPorted);
const cases = select(allCases.filter(inScope), (k) => k.name, (k) => !!k.timeout);
let exit = 0;

if (mode === "record") {
  fs.mkdirSync(goldenDir, { recursive: true });
  const cmd = ["original"];
  const recorded = await pool(cases, async (kase) => {
    const a = await runCase(cmd, kase);
    const b = await runCase(cmd, kase);
    const d = firstDifference(comparable(a), comparable(b));
    a.cdp = unionSets(a.cdp, b.cdp);
    console.log(`${d ? "UNSTABLE" : "recorded"} ${kase.name}${d ? ` ${d}` : ""}`);
    if (d) exit = 1;
    return [kase, a];
  });
  const byTool = new Map();
  for (const [kase, r] of recorded) (byTool.get(kase.tool) ?? byTool.set(kase.tool, []).get(kase.tool)).push(r);
  for (const [tool, results] of byTool) {
    const file = goldenFile(tool);
    const old = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")).cases : [];
    const order = allCases.filter((k) => k.tool === tool).map((k) => k.name);
    const merged = order.map((n) => results.find((r) => r.name === n) ?? old.find((r) => r.name === n)).filter(Boolean);
    fs.writeFileSync(
      file,
      sortedJson({ tool, source: opts.sources[tool] ?? ORIGINAL, chromium: revision, platform: osKey, cases: merged }),
    );
  }
  console.log(`${recorded.length} cases recorded into ${path.relative(repo, goldenDir)}${exit ? " (some unstable)" : ""}`);
} else if (mode === "replay" || mode === "compare") {
  const want = (kase) => {
    if (mode === "compare") return null;
    const file = goldenFile(kase.tool);
    return fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, "utf8")).cases.find((r) => r.name === kase.name) : undefined;
  };
  let ok = 0;
  let flaky = 0;
  const blocked = rustMode ? cases.filter((k) => blockedBy(k).length) : [];
  const run = cases.filter((k) => !blocked.includes(k));
  const results = await pool(run, async (kase) => {
    let expected = want(kase);
    if (expected === undefined) return `MISSING ${kase.name}: no golden on ${osKey}`;
    if (expected === null) expected = await runCase(["original"], kase);
    const applies = (d) => d.case === kase.name && (d.step !== undefined || d.field) && (!d.platform || d.platform === osKey);
    const diffs = rustMode ? knownDiffs.filter(applies) : [];
    const check = async () => {
      const got = await runCase(command, kase);
      if (got.harness_error) return `harness error: ${got.harness_error.split(/\r?\n/).slice(0, 2).join(" | ")}`;
      const want = comparable(expected);
      for (const d of diffs) {
        const [w, g, k] = d.field ? [want, got, d.field] : [want.steps, got.steps, d.step];
        if (JSON.stringify(w[k]) === JSON.stringify(g[k]))
          return `stale known-diff ${kase.name} ${d.field ?? `step ${d.step}`}: the port now matches the original`;
        w[k] = d.rust;
      }
      const d = firstDifference(want, comparable(got));
      // The whole result of the differing step: a leaf path alone hides an error text.
      const step = d && /^\.steps\.(\d+)\./.exec(d)?.[1];
      return step ? `${d} (got step ${step}: ${JSON.stringify(got.steps?.[step]?.result).slice(0, 600)})` : d;
    };
    const d1 = await check();
    if (!d1) return null;
    const d2 = await check();
    return d2 ? `MISMATCH ${kase.name} ${d1}` : `FLAKY ${kase.name} ${d1}`;
  });
  for (const r of results) {
    if (!r) ok++;
    else {
      if (r.startsWith("FLAKY")) flaky++;
      console.log(r);
    }
  }
  for (const k of blocked) console.log(`BLOCKED ${k.name}: needs ${blockedBy(k).join(", ")}, not ported yet`);
  let refused = true;
  if (rustMode && ported && !opts.only && (!opts.shard || opts.shard.i === 1)) {
    // Every browser tool not ported yet refuses, and never reaches Node.
    const pending = browserTools.filter((t) => !isPorted(t));
    const got = await runCase(command, { name: "not-yet-ported", tool: "not-yet-ported", steps: pending.map((t) => ({ call: t, args: {} })) });
    const bad = pending.filter((t, i) => {
      const want = { isError: true, content: [{ type: "text", text: `browser tool ${t} is not ported to Rust yet` }] };
      return JSON.stringify(got.steps?.[i]?.result) !== JSON.stringify(want);
    });
    refused = !got.harness_error && !bad.length;
    console.log(refused ? `${pending.length}/${pending.length} unported browser tools refuse` : `NOT REFUSED ${got.harness_error ?? bad.join(", ")}`);
  }
  const note = blocked.length ? `; ${blocked.length} blocked by unported tools` : "";
  console.log(`${ok}/${run.length} browser cases match (${mode}; ${flaky} flaky${note})`);
  exit = ok === run.length && refused ? 0 : 1;
} else if (mode === "gate") {
  const tools = select(Object.keys(stealth).filter((t) => !rustMode || isPorted(t)), (t) => t);
  const S = `${F}/stealth/index.html`;
  let runs = 0;
  const run = (cmd, tool) => runCase(cmd, { name: `gate-${tool}`, tool, steps: stealth[tool] }, { firstUrl: `${S}?run=${tool}-${++runs}`, stealthRead: true });
  // A filtered or sharded run measures only some tools; writing it would drop the others.
  if (opts.writeBaseline && (opts.only || opts.shard)) {
    console.error("--write-baseline needs every tool: drop --only and --shard");
    process.exit(2);
  }
  const measured = await pool(tools, async (tool) => [tool, await run(command, tool), opts.engine ? await run(["original"], tool) : null]);
  for (const [tool, ...rs] of measured)
    for (const r of rs)
      if (r?.harness_error) {
        console.error(`harness error in gate-${tool}: ${r.harness_error}`);
        exit = 1;
      }
  if (exit) process.exit(exit);
  if (opts.writeBaseline) {
    if (!isOriginal(command) || opts.engine) {
      console.error("--write-baseline records the original on test Chromium only");
      process.exit(2);
    }
    const baseline = { chromium: revision, platform: osKey, source: ORIGINAL, tools: {} };
    // Each tool's method set: what it sent in every gate run (its own, and as a helper step in
    // another tool's) and in every golden case.
    let sets = {};
    for (const [, r] of measured) sets = unionSets(sets, r.cdp ?? {});
    for (const g of allGoldenCases()) sets = unionSets(sets, g.cdp ?? {});
    for (const [tool, r] of measured) baseline.tools[tool] = { cdp: sets[tool] ?? {}, ...stealthValues(r.stealth) };
    const allow = { generated_from: "stealth-baseline.json minus forbidden, plus owner decisions QO2/QO3", forbidden: FORBIDDEN, tools: {} };
    for (const [tool, b] of Object.entries(baseline.tools)) {
      const t = {};
      for (const [k, ms] of Object.entries(b.cdp)) t[k] = ms.filter((m) => !FORBIDDEN.includes(m));
      for (const [k, ms] of Object.entries(OWNER_ADDITIONS[tool] ?? {})) t[k] = [...new Set([...(t[k] ?? []), ...ms])].sort();
      allow.tools[tool] = t;
    }
    fs.mkdirSync(casesRoot, { recursive: true });
    fs.writeFileSync(path.join(casesRoot, "stealth-baseline.json"), sortedJson(baseline));
    fs.writeFileSync(path.join(casesRoot, "cdp-allowlist.json"), sortedJson(allow));
    console.log(`baseline + allowlist written for ${measured.length} tools`);
  } else {
    const baseline = JSON.parse(fs.readFileSync(path.join(casesRoot, "stealth-baseline.json"), "utf8")).tools;
    const allow = JSON.parse(fs.readFileSync(path.join(casesRoot, "cdp-allowlist.json"), "utf8"));
    let failed = 0;
    for (const [tool, r, engineBase] of measured) {
      const problems = [];
      // Every call of the run, its helper steps and the server's initialization included.
      for (const [t, sets] of Object.entries(r.cdp ?? {}))
        for (const [k, ms] of Object.entries(sets))
          for (const m of ms) {
            const where = t === tool ? `${k}:${m}` : `${t} ${k}:${m}`;
            if (FORBIDDEN.includes(m)) problems.push(`S1 forbidden ${where}`);
            else if (!(allow.tools[t]?.[k] ?? []).includes(m)) problems.push(`S1 not allowed ${where}`);
          }
      // The original sends what patchright sends; S1 only binds a port.
      if (isOriginal(command)) problems.splice(0);
      const base = engineBase ? stealthValues(engineBase.stealth) : baseline[tool];
      problems.push(...stealthLeaks(base, stealthValues(r.stealth)));
      if (problems.length) {
        failed++;
        console.log(`FAIL ${tool}: ${problems.join("; ")}`);
      }
    }
    console.log(`${measured.length - failed}/${measured.length} tools pass the stealth gate (${opts.engine ? "ShardX engine" : `Chromium ${revision}`})`);
    exit = failed ? 1 : 0;
  }
}

function allGoldenCases() {
  if (!fs.existsSync(goldenDir)) return [];
  return fs.readdirSync(goldenDir).flatMap((f) => JSON.parse(fs.readFileSync(path.join(goldenDir, f), "utf8")).cases);
}

function stealthValues(s) {
  if (!s) return { s2: null, s3: null, s4: null, s5: null, s6: null, s7: null };
  return { s2: s.s2, s3: s.s3, s4: s.s4, s5: s.s5, s6: s.s6, s7: s.s7 };
}

// leak(candidate) <= leak(baseline) for every probe; plan section 6.
function stealthLeaks(base, got) {
  const out = [];
  if (!base) return ["no baseline"];
  if (got.s2 && !base.s2) out.push("S2 console getter ran");
  if (got.s3 && base.s3) {
    if (got.s3.count > base.s3.count) out.push(`S3 ${got.s3.count} new globals > ${base.s3.count}`);
    if (got.s3.marker && !base.s3.marker) out.push("S3 automation marker");
  }
  if ((got.s4 ?? 0) > (base.s4 ?? 0)) out.push(`S4 ${got.s4} main-world DOM calls > ${base.s4}`);
  for (const k of ["trusted", "moveBeforeDown", "downInBox", "keysConsistent"])
    if (base.s5?.[k] === true && got.s5?.[k] === false) out.push(`S5 ${k} lost`);
  if (JSON.stringify(got.s6) !== JSON.stringify(base.s6)) out.push(`S6 ${JSON.stringify(got.s6)} != ${JSON.stringify(base.s6)}`);
  if (got.s7 && !base.s7) out.push("S7 stack leaks the evaluator");
  return out;
}

fixture.close();
process.exit(exit);

#!/usr/bin/env node
// End-to-end check that the Rust lifecycle and Node's browser cache get along:
//   1. run_automation_project (Rust) starts the profile and holds in its run,
//   2. browser_navigate (Node) connects to that browser meanwhile and caches the connection,
//   3. the run returns and Rust stops the profile it started,
//   4. browser_navigate (Node) again: its cached browser is gone, so it must reconnect
//      (index.js browserFor/pageFor) to a fresh start instead of failing.
// The launcher is a mock on a free port that starts a throwaway Chromium (its own
// --user-data-dir, headless); no Launcher profile and no :40325 is touched.
//
//   node rust/mcp-record/e2e-reconnect.mjs [path/to/shardx-mcp] [path/to/chrome]

import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "../..");
const sdk = (p) => import(new URL(`../../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/${p}`, import.meta.url));
const { Client } = await sdk("client/index.js");
const { StdioClientTransport } = await sdk("client/stdio.js");

const exe = process.platform === "win32" ? "shardx-mcp.exe" : "shardx-mcp";
const server = path.resolve(process.argv[2] ?? path.join(repo, "rust", "app", "target", "release", exe));
const revision = "1243";
const chrome =
  process.argv[3] ??
  process.env.SHARDX_E2E_CHROME ??
  (process.platform === "win32"
    ? `D:\\dev-cache\\ms-playwright\\chromium-${revision}\\chrome-win64\\chrome.exe`
    : path.join(os.homedir(), ".cache", "ms-playwright", `chromium-${revision}`, "chrome-linux64", "chrome"));
for (const p of [server, chrome]) if (!fs.existsSync(p)) throw new Error(`missing ${p}`);

const PROFILE = "e2e-reconnect";
const TOKEN = "fake-token-for-e2e";
const log = [];
let instance = null; // { child, pid, token, http_url, dir }
let starts = 0;
let releaseRun;
const runHeld = new Promise((resolve) => (releaseRun = resolve));
let runEntered;
const runStarted = new Promise((resolve) => (runEntered = resolve));

async function startChromium() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "shardx-e2e-"));
  const child = spawn(
    chrome,
    ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${dir}`, "--no-first-run", "--no-default-browser-check", "about:blank"],
    { stdio: "ignore", windowsHide: true },
  );
  const portFile = path.join(dir, "DevToolsActivePort");
  for (let i = 0; i < 200 && !fs.existsSync(portFile); i++) await new Promise((r) => setTimeout(r, 50));
  const [port, wsPath] = fs.readFileSync(portFile, "utf8").split("\n");
  starts++;
  return {
    child,
    dir,
    pid: child.pid,
    token: `launch-${starts}`,
    http_url: `http://127.0.0.1:${port.trim()}`,
    ws: `ws://127.0.0.1:${port.trim()}${wsPath.trim()}`,
  };
}

async function stopChromium() {
  const it = instance;
  instance = null;
  if (!it) return;
  const exited = new Promise((r) => (it.child.exitCode !== null ? r() : it.child.once("exit", r)));
  if (process.platform === "win32") {
    try {
      execFileSync("taskkill", ["/pid", String(it.pid), "/T", "/F"], { stdio: "ignore" });
    } catch {}
  } else {
    it.child.kill("SIGKILL");
  }
  await exited;
  fs.rmSync(it.dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
}

const running = () =>
  instance ? [{ profile_id: PROFILE, pid: instance.pid, cdp: { http_url: instance.http_url, web_socket_debugger_url: instance.ws } }] : [];

const api = http.createServer((req, res) => {
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", async () => {
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString("utf8")) : null;
    log.push(`${req.method} ${req.url}`);
    const reply = (status, data) => {
      res.writeHead(status, { "Content-Type": "application/json" });
      res.end(JSON.stringify(data));
    };
    if (req.headers.authorization !== `Bearer ${TOKEN}` && !req.url.startsWith("/page")) return reply(401, { error: "unauthorized" });
    if (req.method === "GET" && req.url.startsWith("/page")) {
      res.writeHead(200, { "Content-Type": "text/html" });
      return res.end("<!doctype html><title>e2e page</title><p>ok</p>");
    }
    if (req.method === "GET" && req.url === "/health") return reply(200, { ok: true, capabilities: ["launch-instance-ownership-v1"] });
    if (req.method === "GET" && req.url === "/running") return reply(200, running());
    if (req.method === "POST" && req.url === `/profiles/${PROFILE}/start`) {
      if (!instance) instance = await startChromium();
      return reply(200, { pid: instance.pid, launch_instance_token: instance.token, cdp: { http_url: instance.http_url, web_socket_debugger_url: instance.ws } });
    }
    if (req.method === "POST" && req.url === "/automation/projects/e2e/run") {
      runEntered();
      await runHeld;
      return reply(200, { ok: true, steps: [{ id: "b1", ok: true }], variables: {} });
    }
    if (req.method === "POST" && req.url === `/profiles/${PROFILE}/stop-if-launch-instance`) {
      if (!instance || body?.expected_pid !== instance.pid || body?.launch_instance_token !== instance.token) {
        return reply(409, { error: "launch instance changed" });
      }
      await stopChromium();
      return reply(200, { stopped: true });
    }
    if (req.method === "POST" && req.url === `/profiles/${PROFILE}/stop`) {
      await stopChromium();
      return reply(200, { stopped: true });
    }
    if (req.method === "POST" && req.url === `/profiles/${PROFILE}/verification-status`) return reply(200, {});
    reply(404, { error: "no route" });
  });
});
await new Promise((r) => api.listen(0, "127.0.0.1", r));
const apiUrl = `http://127.0.0.1:${api.address().port}`;

// The Node browser path is what this checks: the binary serves browser tools in Rust by default.
const env = { ...process.env, SHARDX_API: apiUrl, SHARDX_TOKEN: TOKEN, SHARDX_MCP_BROWSER: "node" };
delete env.MCP_HTTP_PORT;
const client = new Client({ name: "shardx-e2e", version: "1.0.0" });
await client.connect(new StdioClientTransport({ command: server, args: [], env, cwd: repo, stderr: "inherit" }));
const call = async (name, args) => {
  const r = await client.callTool({ name, arguments: args }, undefined, { timeout: 120000 });
  const text = r.content?.[0]?.text ?? "";
  if (r.isError) throw new Error(`${name}: ${text}`);
  return JSON.parse(text);
};

const pageUrl = `${apiUrl}/page`;
let failed = false;
const check = (label, ok, detail) => {
  console.log(`${ok ? "ok  " : "FAIL"} ${label}${detail ? `: ${detail}` : ""}`);
  if (!ok) failed = true;
};
try {
  const run = call("run_automation_project", { project_id: "e2e", profile_id: PROFILE, headless: true });
  await runStarted;
  const first = await call("browser_navigate", { profile_id: PROFILE, url: pageUrl });
  check("Node navigates the profile Rust started", first.title === "e2e page" && starts === 1, `${first.url} "${first.title}", starts=${starts}`);
  releaseRun();
  const result = await run;
  check(
    "Rust stops the profile it started",
    result.lifecycle?.started_by_helper && result.lifecycle?.stopped_by_helper && result.lifecycle?.restoration_confirmed && !instance,
    JSON.stringify(result.lifecycle),
  );
  const second = await call("browser_navigate", { profile_id: PROFILE, url: `${pageUrl}?again=1` });
  check("Node reconnects after Rust stopped it", second.title === "e2e page" && starts === 2 && !!instance, `${second.url} "${second.title}", starts=${starts}`);
  await call("stop_profile", { id: PROFILE });
  check("stop_profile cleans up", !instance);
} catch (e) {
  check("e2e", false, e.message);
} finally {
  await client.close().catch(() => {});
  await stopChromium();
  api.close();
}
console.log(log.filter((l) => !l.endsWith("/page") && !l.includes("/page?")).join("\n"));
process.exit(failed ? 1 : 0);

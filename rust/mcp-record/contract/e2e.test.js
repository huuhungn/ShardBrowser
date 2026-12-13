// End-to-end test of the shardx-mcp binary (SHARDX_MCP_BIN, as in contract.test.js) through the
// MCP SDK client: one browser scenario over stdio, then the same scenario over Streamable HTTP
// (MCP_HTTP_PORT) split across two clients of the one HTTP session the server offers. The
// launcher API is a mock whose only profile is a fresh headless Chromium (chromium-revision.txt)
// with its own user-data dir, so no real profile, token or ShardX API is touched.
//
//   npm ci --prefix rust/mcp-record/contract && npm run e2e --prefix rust/mcp-record/contract
import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";

import { chromiumPath, revision } from "../chromium.mjs";

const dir = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(dir, "..", "..", "..");
const exe = process.platform === "win32" ? "shardx-mcp.exe" : "shardx-mcp";
const server = path.resolve(process.env.SHARDX_MCP_BIN ?? path.join(repo, "rust", "app", "target", "release", exe));
if (!existsSync(server)) {
  throw new Error(`no ${server}: cargo build --release --manifest-path rust/app/Cargo.toml, or set SHARDX_MCP_BIN`);
}
const chrome = chromiumPath();
if (!existsSync(chrome)) throw new Error(`Chromium ${revision} (chromium-revision.txt) not found at ${chrome}`);

const TOKEN = "fake-token-for-e2e";
const PROFILE = { id: "p1", name: "E2E Profile", folder: null };
const FAKE_PID = 4242; // as browser-harness.mjs: the launcher's pid, never signalled by the server here
const LAUNCH_TOKEN = "e2e-launch-instance-token";
const TEXT = "hello e2e";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Every process and client a test starts, also ended in test.after: a test that times out skips
// its own finally blocks, and a live Chromium, server or client would keep `node --test` running.
const cleanups = new Set();
function track(child) {
  const exited = new Promise((r) => child.once("exit", r));
  child.once("exit", () => cleanups.delete(kill));
  async function kill() {
    cleanups.delete(kill);
    if (child.exitCode !== null || child.signalCode !== null) return;
    if (process.platform === "win32") {
      try {
        execFileSync("taskkill", ["/pid", String(child.pid), "/T", "/F"], { stdio: "ignore" });
      } catch {}
    } else child.kill("SIGKILL");
    await Promise.race([exited, sleep(5000)]);
  }
  cleanups.add(kill);
  return { exited, kill };
}

// ---------- fixture site: a form whose submit navigates to /done ----------

const site = http.createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  const page = (title, body) => {
    res.writeHead(200, { "content-type": "text/html; charset=utf-8", "cache-control": "no-store" });
    res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${title}</title></head><body>${body}</body></html>`);
  };
  if (url.pathname === "/form")
    return page("E2E Form", '<form action="/done" method="get"><label for="q">Query</label><input id="q" name="q"><button id="go" type="submit">Send</button></form>');
  if (url.pathname === "/done") return page("E2E Done", '<p id="got"></p><script>got.textContent = new URLSearchParams(location.search).get("q")</script>');
  res.writeHead(404);
  res.end();
});
await new Promise((r) => site.listen(0, "127.0.0.1", r));
const F = `http://127.0.0.1:${site.address().port}`;

// ---------- mock launcher API: browser-harness.mjs's routes, without its recording CDP proxy ----------

async function launchChromium(scratch) {
  const udd = path.join(scratch, "user-data");
  const args = ["--headless=new", "--remote-debugging-port=0", `--user-data-dir=${udd}`, "--no-first-run", "--no-default-browser-check", "--window-size=1280,800", "about:blank"];
  const { exited, kill } = track(spawn(chrome, args, { stdio: "ignore", windowsHide: true }));
  let port = 0;
  for (let i = 0; i < 400 && !port; i++) {
    try {
      port = Number(readFileSync(path.join(udd, "DevToolsActivePort"), "utf8").split("\n")[0]) || 0;
    } catch {} // not written yet (or EBUSY on Windows)
    if (!port) await sleep(50);
  }
  if (!port) throw new Error("Chromium wrote no DevToolsActivePort");
  const base = `http://127.0.0.1:${port}`;
  // Hand it out once its first tab exists, as a launched profile's would.
  for (let i = 0; i < 200; i++) {
    const tabs = await (await fetch(`${base}/json/list`)).json().catch(() => []);
    if (tabs.some((t) => t.type === "page")) break;
    await sleep(50);
  }
  const { webSocketDebuggerUrl } = await (await fetch(`${base}/json/version`)).json();
  return {
    cdp: { http_url: base, web_socket_debugger_url: webSocketDebuggerUrl },
    exited,
    stop: kill,
  };
}

async function startLauncher(scratch) {
  const state = { instance: null, calls: [] };
  const stop = async () => {
    const it = state.instance;
    state.instance = null;
    await it?.stop();
  };
  const srv = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", async () => {
      state.calls.push(`${req.method} ${req.url}`);
      const json = (status, v) => {
        res.writeHead(status, { "content-type": "application/json" });
        res.end(JSON.stringify(v));
      };
      if (req.headers.authorization !== `Bearer ${TOKEN}`) return json(401, { error: "unauthorized" });
      const p = `/profiles/${PROFILE.id}`;
      try {
        const body = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}");
        if (req.method === "GET" && req.url === "/health") return json(200, { ok: true, version: "0.0.0-e2e", capabilities: ["launch-instance-ownership-v1"] });
        if (req.method === "GET" && req.url === "/profiles") return json(200, [{ ...PROFILE, running: !!state.instance, cdp: state.instance?.cdp ?? null }]);
        if (req.method === "GET" && req.url === "/running")
          return json(200, state.instance ? [{ profile_id: PROFILE.id, pid: FAKE_PID, cdp: state.instance.cdp }] : []);
        if (req.method === "POST" && req.url === `${p}/start`) {
          state.instance ??= await launchChromium(scratch);
          return json(200, { pid: FAKE_PID, cdp: state.instance.cdp, launch_instance_token: LAUNCH_TOKEN, headless: !!body.headless });
        }
        if (req.method === "POST" && req.url === `${p}/stop-if-launch-instance`) {
          if (!state.instance || body.expected_pid !== FAKE_PID || body.launch_instance_token !== LAUNCH_TOKEN) return json(409, { error: "launch instance changed" });
          await stop();
          return json(200, { stopped: true });
        }
        if (req.method === "POST" && req.url === `${p}/stop`) {
          const was = !!state.instance;
          await stop();
          return json(200, { id: PROFILE.id, stopped: was });
        }
        if (req.method === "POST" && req.url === `${p}/verification-status`) return json(200, { ok: true });
        json(404, { error: "not found" });
      } catch (e) {
        json(500, { error: String(e.message) });
      }
    });
  });
  await new Promise((r) => srv.listen(0, "127.0.0.1", r));
  return {
    state,
    env: { SHARDX_TOKEN: TOKEN, SHARDX_API: `http://127.0.0.1:${srv.address().port}` },
    async close() {
      await stop();
      srv.close();
    },
  };
}

// A test's own temp dir and launcher; Chromium may hold the profile dir open briefly after it exits.
async function withLauncher(fn) {
  const scratch = mkdtempSync(path.join(os.tmpdir(), "shardx-e2e-"));
  const launcher = await startLauncher(scratch);
  try {
    await fn(launcher, { ...process.env, ...launcher.env, TEMP: scratch, TMP: scratch, TMPDIR: scratch });
  } finally {
    await launcher.close();
    for (let i = 0; i < 40 && existsSync(scratch); i++) {
      try {
        rmSync(scratch, { recursive: true, force: true });
      } catch {
        await sleep(250);
      }
    }
  }
}

// ---------- the scenario ----------

async function call(client, name, args) {
  // stop_profile names the profile `id`, as browser-harness.mjs's withProfile.
  const named = name === "stop_profile" ? { id: PROFILE.id } : { profile_id: PROFILE.id };
  const r = await client.callTool({ name, arguments: { ...named, ...args } }, undefined, { timeout: 60000 });
  assert(!r.isError, `${name} failed: ${JSON.stringify(r.content)}`);
  return r;
}
const text = (r) => {
  assert.equal(r.content[0]?.type, "text");
  return r.content[0].text;
};
const json = (r) => JSON.parse(text(r));

async function openFillHalf(client, launcher) {
  const open = json(await call(client, "safe_open_url", { url: `${F}/form`, keep_running: true }));
  assert.equal(open.url, `${F}/form`);
  assert.equal(open.title, "E2E Form");
  assert.equal(open.challenge.detected, false);
  assert.deepEqual(
    [open.lifecycle.started_by_helper, open.lifecycle.keep_running_requested, open.lifecycle.running_after, open.lifecycle.stopped_by_helper],
    [true, true, true, false],
  );
  assert(launcher.state.instance, "keep_running left no browser running");
  assert(launcher.state.calls.includes(`POST /profiles/${PROFILE.id}/start`), "the launcher was never asked to start the profile");

  const snapshot = text(await call(client, "browser_aria_snapshot", {}));
  assert.match(snapshot, /- textbox "Query"/);
  assert.match(snapshot, /- button "Send"/);

  assert.equal(text(await call(client, "browser_fill", { selector: "#q", text: TEXT })), "filled #q");
}

async function submitStopHalf(client, launcher) {
  assert.equal(text(await call(client, "browser_click", { selector: "#go" })), "clicked #go");

  // The query string carries what browser_fill typed: the submit happened in the filled form.
  const done = `${F}/done?${new URLSearchParams({ q: TEXT })}`;
  assert.deepEqual(json(await call(client, "browser_wait_for_url", { url: "**/done*", timeout_ms: 10000 })), { url: done });
  assert.deepEqual(json(await call(client, "browser_current_url", {})), { url: done, title: "E2E Done" });

  const shot = await call(client, "browser_screenshot", {});
  assert.equal(shot.content.length, 1);
  const [image] = shot.content;
  assert.equal(image.type, "image");
  assert.equal(image.mimeType, "image/png");
  const png = Buffer.from(image.data, "base64");
  assert(png.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])), "not a PNG");
  assert.equal(png.toString("latin1", 12, 16), "IHDR");
  assert(png.readUInt32BE(16) > 0 && png.readUInt32BE(20) > 0, "empty PNG");

  const browser = launcher.state.instance;
  assert.deepEqual(json(await call(client, "stop_profile", {})), { id: PROFILE.id, stopped: true });
  assert.equal(launcher.state.instance, null);
  // The Chromium process is gone, not just forgotten.
  await Promise.race([browser.exited, sleep(10000).then(() => assert.fail("Chromium still running after stop_profile"))]);
}

test("stdio: open, snapshot, fill, click, wait for URL, screenshot, stop", { timeout: 180000 }, async () => {
  await withLauncher(async (launcher, env) => {
    const client = new Client({ name: "shardx-e2e", version: "1.0.0" });
    cleanups.add(() => client.close());
    const transport = new StdioClientTransport({ command: server, env, cwd: path.dirname(server), stderr: "pipe" });
    let stderr = "";
    transport.stderr?.on("data", (d) => (stderr += d));
    try {
      await client.connect(transport);
      await openFillHalf(client, launcher);
      await submitStopHalf(client, launcher);
    } catch (e) {
      e.message += `\nserver stderr:\n${stderr}`;
      throw e;
    } finally {
      await client.close();
    }
  });
});

test("HTTP: a second client takes over the one session mid-scenario", { timeout: 180000 }, async () => {
  await withLauncher(async (launcher, env) => {
    const port = await new Promise((resolve, reject) => {
      const s = net.createServer().once("error", reject);
      s.listen(0, "127.0.0.1", () => {
        const { port } = s.address();
        s.close(() => resolve(port));
      });
    });
    const proc = spawn(server, [], { env: { ...env, MCP_HTTP_PORT: String(port) }, cwd: path.dirname(server), stdio: ["ignore", "ignore", "pipe"] });
    const { kill } = track(proc);
    let stderr = "";
    const listening = new Promise((resolve, reject) => {
      proc.stderr.on("data", (d) => {
        stderr += d;
        if (stderr.includes("HTTP transport on")) resolve();
      });
      proc.once("exit", (code) => reject(new Error(`server exited (${code}) before listening:\n${stderr}`)));
    });
    const url = new URL(`http://127.0.0.1:${port}/mcp`);
    // Every request each client sends: HTTP method and JSON-RPC method.
    const sent = { one: [], two: [] };
    const transport = (log, sessionId) =>
      new StreamableHTTPClientTransport(url, {
        sessionId,
        requestInit: { headers: { authorization: `Bearer ${TOKEN}` } },
        fetch: (u, init = {}) => {
          log.push(`${init.method ?? "GET"} ${typeof init.body === "string" ? (JSON.parse(init.body).method ?? "response") : ""}`.trim());
          return fetch(u, init);
        },
      });
    const one = new Client({ name: "shardx-e2e-one", version: "1.0.0" });
    const two = new Client({ name: "shardx-e2e-two", version: "1.0.0" });
    cleanups.add(() => one.close()).add(() => two.close());
    try {
      await listening;
      const t1 = transport(sent.one);
      await one.connect(t1);
      const sessionId = t1.sessionId;
      assert.match(sessionId ?? "", /\S/, "the server gave no mcp-session-id");
      await openFillHalf(one, launcher);
      // Close without DELETE: a terminated session answers 404 to every later request.
      await one.close();
      assert(!sent.one.some((s) => s.startsWith("DELETE")), `client one ended the session: ${sent.one}`);

      // The server checks the id (so client two below is on client one's session), and a second
      // initialize would be refused ("Server already initialized"): attach by id instead.
      const headers = { authorization: `Bearer ${TOKEN}`, "content-type": "application/json", accept: "application/json, text/event-stream" };
      const ping = JSON.stringify({ jsonrpc: "2.0", id: 1, method: "ping" });
      const other = await fetch(url, { method: "POST", headers: { ...headers, "mcp-session-id": "not-the-session" }, body: ping });
      assert.equal(other.status, 404);
      await two.connect(transport(sent.two, sessionId));
      assert.deepEqual(json(await call(two, "browser_current_url", {})), { url: `${F}/form`, title: "E2E Form" });
      await submitStopHalf(two, launcher);
      assert.equal(sent.two.filter((s) => s.endsWith(" initialize")).length, 0, `client two initialized again: ${sent.two}`);
    } catch (e) {
      e.message += `\nserver stderr:\n${stderr}`;
      throw e;
    } finally {
      await two.close();
      await kill();
    }
  });
});

test.after(async () => {
  await Promise.all([...cleanups].map((end) => end().catch(() => {})));
  site.close();
});

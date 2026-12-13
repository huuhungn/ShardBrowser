#!/usr/bin/env node
// Records how the MCP server behaves over Streamable HTTP (MCP_HTTP_PORT) and checks another
// server against that recording. rust-anything's app cases are one stdio run each; HTTP needs
// a session (mcp-session-id) across requests, so this drives whole sessions instead.
//
//   node rust/mcp-record/http-harness.mjs record              # original mcp/index.js (from git) -> rust/app-cases-http/
//   node rust/mcp-record/http-harness.mjs replay <cmd> [args] # compare <cmd> with the recording
//
// Each scenario starts the server once with a fake token against a mock launcher API that
// answers like rust-anything's sink in record.sh (same routes, same fixtures).

import assert from "node:assert/strict";
import { execFileSync, spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "../..");
const casesDir = path.join(repo, "rust", "app-cases-http");
const ORIGINAL_COMMIT = "c9bb73ef";
const TOKEN = "fake-token-for-recording";
const AUTH = `Bearer ${TOKEN}`;
const UNKNOWN_SESSION = "00000000-0000-4000-8000-000000000000";

// An empty SHARDX_TOKEN falls back to HKCU\Environment on Windows (index.js and Rust alike),
// so the no-token cases would test the authenticated branch: refuse instead.
if (process.platform === "win32") {
  try {
    execFileSync("reg", ["query", "HKCU\\Environment", "/v", "SHARDX_TOKEN"], { stdio: "ignore" });
    console.error("SHARDX_TOKEN is set in HKCU\\Environment: the no-token cases cannot run here. Use a machine or user without it.");
    process.exit(2);
  } catch {}
}
const KEPT_HEADERS = [
  "content-type",
  "cache-control",
  "x-accel-buffering",
  "mcp-session-id",
  "www-authenticate",
  "allow",
];

// ---------- mock launcher API (routes from record.sh) ----------

const routes = [...fs.readFileSync(path.join(here, "record.sh"), "utf8").matchAll(/--effect-response '([^']*)'/g)].map(
  ([, spec]) => {
    const m = /^(\S+) (\S+?)=(\d+)(?: (.*))?$/s.exec(spec);
    if (!m) throw new Error(`bad route ${spec}`);
    const [, method, pattern, status, body = ""] = m;
    const glob = pattern.split("*").map((s) => s.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*");
    return {
      method,
      re: new RegExp(`^${glob}$`),
      status: Number(status),
      body: body.startsWith("@") ? fs.readFileSync(path.join(repo, body.slice(1))) : Buffer.from(body),
    };
  },
);

function startApi() {
  const seen = [];
  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      const auth = req.headers.authorization;
      seen.push({
        method: req.method,
        path: req.url,
        auth: auth === undefined ? null : auth === AUTH ? "Bearer <token>" : "<other>",
        contentType: req.headers["content-type"] ?? null,
        body: Buffer.concat(chunks).toString("utf8"),
      });
      const route = routes.find((r) => r.method === req.method && r.re.test(req.url));
      if (!route) {
        // rust-anything's sink answers unrouted calls with an empty object.
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end("{}");
        return;
      }
      res.writeHead(route.status, { "Content-Type": "application/json" });
      res.end(route.status === 204 ? undefined : route.body);
    });
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve({ server, seen, port: server.address().port })),
  );
}

// ---------- scenarios ----------

const stdioInputs = fs
  .readFileSync(path.join(here, "inputs.jsonl"), "utf8")
  .trim()
  .split("\n")
  .map((l) => JSON.parse(l));
const INIT = stdioInputs[0].stdin.split("\n")[0];
const INITIALIZED = '{"jsonrpc":"2.0","method":"notifications/initialized"}';
const ping = (id) => `{"jsonrpc":"2.0","id":${JSON.stringify(id)},"method":"ping"}`;
const RUST_TOOL = (id) => `{"jsonrpc":"2.0","id":${id},"method":"tools/call","params":{"name":"list_folders","arguments":{}}}`;
// HTTP mode needs a token, so the stdio cases without one have no HTTP counterpart; nor do the
// cases with their own files, which exist only in that case's stdio run.
const toolCases = stdioInputs.filter((c) => c.env.SHARDX_TOKEN === TOKEN && !c.files);

const SESSIONLESS = { "mcp-session-id": null, "mcp-protocol-version": null };

const scenarios = [
  { name: "no-token", env: { SHARDX_TOKEN: "" }, exits: true, steps: [] },
  {
    name: "guards",
    steps: [
      { name: "post-no-authorization", headers: { authorization: null }, body: ping(1) },
      { name: "post-wrong-token", headers: { authorization: "Bearer wrong" }, body: ping(1) },
      { name: "post-lowercase-scheme", headers: { authorization: `bearer ${TOKEN}` }, body: ping(1) },
      { name: "post-token-without-scheme", headers: { authorization: TOKEN }, body: ping(1) },
      { name: "get-other-path-no-authorization", method: "GET", path: "/health", headers: { authorization: null } },
      { name: "foreign-host", host: "evil.example", body: ping(1) },
      { name: "host-without-port", host: "127.0.0.1", body: ping(1) },
      { name: "foreign-host-no-authorization", host: "evil.example", headers: { authorization: null }, body: ping(1) },
      { name: "localhost-host-not-initialized", host: "localhost:<port>", body: ping(1) },
      { name: "not-initialized", body: ping(1) },
      { name: "notification-not-initialized", body: INITIALIZED },
      { name: "accept-json-only", headers: { accept: "application/json" }, body: INIT },
      { name: "no-accept", headers: { accept: null }, body: INIT },
      { name: "content-type-text", headers: { "content-type": "text/plain" }, body: INIT },
      { name: "no-content-type", headers: { "content-type": null }, body: INIT },
      { name: "content-type-charset", headers: { "content-type": "application/json; charset=utf-8" }, body: ping(1) },
      { name: "invalid-json", body: "{not json" },
      { name: "empty-body", body: "" },
      { name: "json-null", body: "null" },
      { name: "not-jsonrpc", body: '{"hello":1}' },
      { name: "wrong-jsonrpc-version", body: '{"jsonrpc":"1.0","id":1,"method":"ping"}' },
      { name: "empty-batch", body: "[]" },
      { name: "batch-over-limit", body: JSON.stringify(Array.from({ length: 101 }, (_, i) => JSON.parse(ping(i)))) },
      { name: "batch-with-two-initialize", body: `[${INIT},${ping(1)}]` },
      { name: "get-not-initialized", method: "GET" },
      { name: "get-wrong-accept", method: "GET", headers: { accept: "application/json" } },
      { name: "delete-not-initialized", method: "DELETE" },
      { name: "put", method: "PUT", body: ping(1) },
      { name: "options", method: "OPTIONS" },
      { name: "initialize-on-other-path", path: "/anything?x=1", body: INIT, captureSession: true },
      { name: "ping-on-root-path", path: "/", body: ping(2) },
    ].map((s) => ({ ...s, headers: { ...SESSIONLESS, ...s.headers } })),
  },
  {
    name: "session",
    steps: [
      { name: "initialize", headers: SESSIONLESS, body: INIT, captureSession: true },
      { name: "initialize-again", body: INIT },
      { name: "initialize-again-without-session", headers: SESSIONLESS, body: INIT },
      { name: "no-session-header", headers: { "mcp-session-id": null }, body: ping(1) },
      { name: "unknown-session", headers: { "mcp-session-id": UNKNOWN_SESSION }, body: ping(1) },
      { name: "unsupported-protocol-version", headers: { "mcp-protocol-version": "1999-01-01" }, body: ping(1) },
      { name: "initialized", body: INITIALIZED },
      { name: "no-protocol-version-header", headers: { "mcp-protocol-version": null }, body: ping(1) },
      { name: "protocol-version-2024", headers: { "mcp-protocol-version": "2024-11-05" }, body: ping(1) },
      { name: "localhost-host", host: "localhost:<port>", body: ping("localhost") },
      { name: "client-response-only", body: '{"jsonrpc":"2.0","id":"from-client","result":{}}' },
      { name: "batch-two-pings", body: `[${ping(101)},${ping(102)}]` },
      { name: "batch-notifications-only", body: `[${INITIALIZED}]` },
      { name: "batch-ping-and-rust-tool", body: `[${ping(103)},{"jsonrpc":"2.0","id":104,"method":"tools/call","params":{"name":"list_folders","arguments":{}}}]` },
      // Duplicate ids: the SDK answers the first and drops the second ("No connection established").
      { name: "batch-duplicate-ping-ids", body: `[${ping(105)},${ping(105)}]` },
      // The dropped duplicate still calls the API, possibly after the reply: wait for it.
      { name: "batch-duplicate-rust-tool-ids", body: `[${RUST_TOOL(106)},${RUST_TOOL(106)}]`, settle: 300 },
      // Not recorded: two different methods under one id, where whichever reply comes first
      // wins (Node: the ping; Rust: either). A race only a client breaking JSON-RPC can start.
      { name: "ping-after-duplicates", body: ping(108) },
      ...toolCases.map((c) => ({
        name: `stdio:${c.name}`,
        stdio: c.name,
        body: c.stdin.split("\n").filter(Boolean).slice(2).join("\n"),
      })),
    ],
  },
  {
    name: "streams",
    steps: [
      { name: "initialize", headers: SESSIONLESS, body: INIT, captureSession: true },
      { name: "initialized", body: INITIALIZED },
      { name: "get-stream", method: "GET", headers: { accept: "text/event-stream" }, keepOpen: "standalone" },
      { name: "get-second-stream", method: "GET", headers: { accept: "text/event-stream" } },
      { name: "ping-while-stream-open", body: ping(1) },
      // One backend only: with Node's pings and the front door's tools in one batch, which
      // duplicate reply lands before the stream closes is a race.
      { name: "duplicate-ids-while-stream-open", body: `[${RUST_TOOL(4)},${RUST_TOOL(4)}]`, settle: 300 },
      { name: "close-stream", close: "standalone" },
      { name: "get-unknown-session", method: "GET", headers: { accept: "text/event-stream", "mcp-session-id": UNKNOWN_SESSION } },
      { name: "delete-without-session", method: "DELETE", headers: { "mcp-session-id": null } },
      { name: "delete-unknown-session", method: "DELETE", headers: { "mcp-session-id": UNKNOWN_SESSION } },
      { name: "delete-unsupported-protocol-version", method: "DELETE", headers: { "mcp-protocol-version": "1999-01-01" } },
      { name: "delete", method: "DELETE" },
      { name: "ping-after-delete", body: ping(2) },
      { name: "get-after-delete", method: "GET", headers: { accept: "text/event-stream" } },
      { name: "initialize-after-delete", headers: SESSIONLESS, body: INIT },
    ],
  },
];

// ---------- driving a server ----------

// The replies of one batch share an SSE stream in the order they finish: Node answers a ping
// before a tool that waits on the API, the front door either first. Clients match them by id.
function sortEvents(body) {
  const events = body.split(/(?<=\n\n)/);
  return events.length > 1 && events.every((e) => e.startsWith("event: message\n"))
    ? [...events].sort().join("")
    : body;
}

// SSE comment lines (": keepalive") carry nothing a client reads, and the keepalive can land
// before a slow tool's event, so replay compares SSE bodies without them.
function dropSseComments(body) {
  return body
    .split(/(?<=\n\n)/)
    .map((e) => e.split("\n").filter((l) => !l.startsWith(":")).join("\n"))
    .filter((e) => e.trim() !== "")
    .join("");
}
const EVENTS = "event: message\ndata: 1\n\nevent: message\ndata: 2\n\n";
assert.equal(sortEvents(dropSseComments(`: keepalive\n\nevent: message\ndata: 2\n\n: keepalive\n\nevent: message\ndata: 1\n\n`)), EVENTS);
assert.equal(dropSseComments(EVENTS), EVENTS);

function comparable(step) {
  if (!step?.response?.headers?.["content-type"]?.startsWith("text/event-stream")) return step;
  return { ...step, response: { ...step.response, body: sortEvents(dropSseComments(step.response.body)) } };
}

function freePort() {
  return new Promise((resolve) => {
    const s = net.createServer();
    s.listen(0, "127.0.0.1", () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
}

function waitForPort(port, child, deadline = Date.now() + 20000) {
  return new Promise((resolve, reject) => {
    const attempt = () => {
      if (child.exitCode !== null) return reject(new Error(`server exited with ${child.exitCode}`));
      const sock = net.connect(port, "127.0.0.1");
      sock.once("connect", () => {
        sock.destroy();
        resolve();
      });
      sock.once("error", () => {
        sock.destroy();
        if (Date.now() > deadline) reject(new Error("server did not listen"));
        else setTimeout(attempt, 50);
      });
    };
    attempt();
  });
}

function send(port, { method = "POST", path: p = "/mcp", host, headers, body }, keepOpen) {
  return new Promise((resolve, reject) => {
    const h = { host: (host ?? "127.0.0.1:<port>").replace("<port>", port) };
    for (const [k, v] of Object.entries(headers)) if (v !== null) h[k] = v;
    if (body !== undefined) h["content-length"] = Buffer.byteLength(body);
    const req = http.request({ host: "127.0.0.1", port, method, path: p, headers: h, agent: false });
    req.on("error", reject);
    req.on("response", (res) => {
      const out = { status: res.statusCode, headers: {}, body: "" };
      for (const k of KEPT_HEADERS) if (res.headers[k] !== undefined) out.headers[k] = res.headers[k];
      res.setEncoding("utf8");
      res.on("data", (c) => (out.body += c));
      if (keepOpen) {
        // A standalone stream never ends: take what arrives soon, keep the connection.
        setTimeout(() => resolve({ ...out, body: out.body, req }), 300);
      } else {
        res.on("end", () => resolve(out));
      }
    });
    req.end(body);
  });
}

async function runScenario(command, scenario) {
  const api = await startApi();
  const port = await freePort();
  const child = spawn(command[0], command.slice(1), {
    cwd: repo,
    env: {
      ...process.env,
      SHARDX_TOKEN: TOKEN,
      SHARDX_API: `http://127.0.0.1:${api.port}`,
      MCP_HTTP_PORT: String(port),
      ...scenario.env,
    },
    stdio: ["ignore", "pipe", "pipe"],
    windowsHide: true,
  });
  let stderr = "";
  let stdout = "";
  child.stderr.setEncoding("utf8").on("data", (c) => (stderr += c));
  child.stdout.setEncoding("utf8").on("data", (c) => (stdout += c));
  const exited = new Promise((resolve) => child.on("exit", (code) => resolve(code)));

  let session = null;
  const normalize = (s) => {
    // The session id first: the port's digits may occur inside it.
    let out = session ? s.replaceAll(session, "<session>") : s;
    // The server version follows package.json, so a release bump must not change the recording.
    out = out.replace(/("serverInfo":\{"name":"shardx","version":")[^"]+"/g, "$1<version>\"");
    return out.replaceAll(`127.0.0.1:${api.port}`, "<api>").replaceAll(String(port), "<port>");
  };
  const result = { scenario: scenario.name, steps: [] };
  try {
    if (scenario.exits) {
      const code = await Promise.race([exited, new Promise((r) => setTimeout(() => r("timeout"), 20000))]);
      result.exit = code;
    } else {
      await waitForPort(port, child);
      const open = {};
      for (const step of scenario.steps) {
        if (step.close) {
          open[step.close].destroy();
          await new Promise((r) => setTimeout(r, 200));
          result.steps.push({ name: step.name });
          continue;
        }
        const headers = {
          authorization: AUTH,
          accept: "application/json, text/event-stream",
          ...(step.method && step.method !== "POST" ? {} : { "content-type": "application/json" }),
          "mcp-session-id": session ?? UNKNOWN_SESSION,
          "mcp-protocol-version": "2025-06-18",
          ...step.headers,
        };
        const from = api.seen.length;
        const res = await send(port, { ...step, headers }, step.keepOpen);
        if (step.keepOpen) open[step.keepOpen] = res.req;
        if (step.captureSession) session = res.headers["mcp-session-id"] ?? null;
        if (step.settle) await new Promise((r) => setTimeout(r, step.settle));
        // Concurrent API calls (health_check's Promise.all) arrive in any order.
        const calls = api.seen.slice(from).map((c) => normalize(JSON.stringify(c))).sort();
        result.steps.push({
          name: step.name,
          request: {
            method: step.method ?? "POST",
            path: step.path ?? "/mcp",
            headers: Object.fromEntries(
              Object.entries({ host: step.host ?? "127.0.0.1:<port>", ...headers })
                .filter(([, v]) => v !== null)
                .map(([k, v]) => [k, normalize(k === "authorization" ? v.replace(TOKEN, "<token>") : v)]),
            ),
            body: step.body,
          },
          response: {
            status: res.status,
            headers: Object.fromEntries(Object.entries(res.headers).map(([k, v]) => [k, normalize(v)])),
            body: sortEvents(normalize(res.body)),
          },
          api: calls.map((c) => JSON.parse(c)),
        });
      }
      for (const req of Object.values(open)) req.destroy();
    }
  } finally {
    if (child.exitCode === null) child.kill();
    await exited;
    api.server.close();
  }
  result.stdout = normalize(stdout);
  result.stderr = normalize(stderr).replace(/\r\n/g, "\n");
  return result;
}

// The tool results over HTTP must be the stdio recording's, or the mock API differs from the sink.
function checkAgainstStdio(result) {
  const problems = [];
  for (const step of result.steps) {
    const c = stdioInputs.find((i) => `stdio:${i.name}` === step.name);
    if (!c) continue;
    const stdout = fs.readFileSync(path.join(repo, "rust", "app-cases", `${c.name.replaceAll("_", "-")}.stdout`), "utf8");
    // record.sh's --normalize also hid the fixtures' CDP URLs and the server version; the
    // initialize reply is no step.
    const want = stdout
      .trim()
      .split("\n")
      .filter((l) => !(l.includes('"protocolVersion"') && l.endsWith('"id":0}')))
      .join("\n");
    const got = step.response.body
      .split("\n")
      .filter((l) => l.startsWith("data: "))
      .map((l) => l.slice(6).replace(/http:\/\/(127\.0\.0\.1:\d+|<api>)/g, "[..]"))
      .join("\n");
    if (got !== want) problems.push(step.name);
  }
  return problems;
}

function firstDifference(a, b, at = "") {
  if (JSON.stringify(a) === JSON.stringify(b)) return null;
  if (a && b && typeof a === "object" && typeof b === "object") {
    for (const k of new Set([...Object.keys(a), ...Object.keys(b)])) {
      const d = firstDifference(a[k], b[k], `${at}.${k}`);
      if (d) return d;
    }
  }
  const show = (v) => (v === undefined ? "undefined" : JSON.stringify(v).slice(0, 300));
  return `${at || "."}: expected ${show(a)}, got ${show(b)}`;
}

const [mode, ...command] = process.argv.slice(2);
if (mode === "record") {
  fs.mkdirSync(casesDir, { recursive: true });
  // The recording is the original's: mcp/ as of the last commit with the API tools in JS (as in
  // record.sh), taken from git into a temp dir and installed from its own lockfile, since the Node
  // server is gone from the tree.
  const original = path.join(repo, "rust", "mcp-record", ".cache", `http-${ORIGINAL_COMMIT}`); // ignored, user-owned: not a shared temp dir
  fs.rmSync(original, { recursive: true, force: true });
  fs.mkdirSync(original, { recursive: true });
  for (const f of ["index.js", "challenge.js", "safe-open-lifecycle.js", "verification-checkpoint.js", "package.json", "package-lock.json"]) {
    fs.writeFileSync(path.join(original, f), execFileSync("git", ["show", `${ORIGINAL_COMMIT}:mcp/${f}`], { cwd: repo }));
  }
  execFileSync("npm", ["ci", "--no-audit", "--no-fund", "--loglevel=error"], {
    cwd: original,
    stdio: ["ignore", "ignore", "inherit"],
    shell: process.platform === "win32",
    env: { ...process.env, PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD: "1", PATCHRIGHT_SKIP_BROWSER_DOWNLOAD: "1" },
  });
  let bad = 0;
  for (const scenario of scenarios) {
    const result = await runScenario(["node", path.join(original, "index.js")], scenario);
    const problems = checkAgainstStdio(result);
    if (problems.length) {
      bad += problems.length;
      console.error(`${scenario.name}: differs from the stdio recording: ${problems.join(", ")}`);
    }
    fs.writeFileSync(path.join(casesDir, `${scenario.name}.json`), `${JSON.stringify(result, null, 2)}\n`);
    console.log(`${scenario.name}: ${result.steps.length} steps recorded`);
  }
  process.exit(bad ? 1 : 0);
} else if (mode === "replay" && command.length) {
  let total = 0;
  let failed = 0;
  const only = process.env.HTTP_HARNESS_ONLY;
  for (const scenario of scenarios.filter((s) => !only || s.name === only)) {
    const want = JSON.parse(fs.readFileSync(path.join(casesDir, `${scenario.name}.json`), "utf8"));
    const got = await runScenario(command, scenario);
    const units = [
      ...want.steps.map((s, i) => [`${scenario.name}/${s.name}`, comparable(s), comparable(got.steps[i])]),
      [`${scenario.name}/exit`, want.exit, got.exit],
      [`${scenario.name}/stderr`, want.stderr, got.stderr],
      [`${scenario.name}/stdout`, want.stdout, got.stdout],
      [`${scenario.name}/step-count`, want.steps.length, got.steps.length],
    ];
    for (const [name, a, b] of units) {
      total++;
      const d = firstDifference(a, b);
      if (d) {
        failed++;
        console.log(`MISMATCH ${name} ${d}`);
      }
    }
  }
  console.log(`${total - failed}/${total} HTTP checks match`);
  process.exit(failed ? 1 : 0);
} else {
  console.error("usage: http-harness.mjs record | replay <command> [args...]");
  process.exit(2);
}

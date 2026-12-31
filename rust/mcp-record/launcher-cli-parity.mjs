// node launcher-cli-parity.mjs <shardx-mcp binary> <sdks/node/dist/cli.js>
//
// Runs `shardx launcher ...` (Node SDK) and `shardx-mcp launcher ...` (Rust) on the same cases
// against a fake launcher API, and compares exit code, stdout, stderr and the request sent.
// `binaryCases` are commands only `shardx-mcp` has.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHmac } from "node:crypto";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";

const [binary, cli] = process.argv.slice(2).map((p) => resolve(p));
assert.ok(cli, "usage: launcher-cli-parity.mjs <shardx-mcp binary> <sdks/node/dist/cli.js>");

const SECRET = "parity-secret-that-must-never-be-printed";
const home = mkdtempSync(join(tmpdir(), "shardx-cli-parity-"));
const configDir =
  process.platform === "darwin" ? join(home, "Library", "Application Support") : join(home, "config");
const settingsFile = join(configDir, "shardx-launcher", "settings.json");
mkdirSync(join(configDir, "shardx-launcher"), { recursive: true });

let reply;
let request;
const server = createServer((req, res) => {
  request = { method: req.method, url: req.url, auth: req.headers.authorization ?? null };
  res.writeHead(reply.status, reply.headers ?? { "content-type": "application/json" });
  res.end(reply.body);
});
await new Promise((ok) => server.listen(0, "127.0.0.1", ok));
const { port } = server.address();
const closed = await new Promise((ok) => {
  const s = createServer();
  s.listen(0, "127.0.0.1", () => {
    const p = s.address().port;
    s.close(() => ok(p));
  });
});

const utf16 = (text, big) => {
  const body = Buffer.from("\ufeff" + text, "utf16le");
  return big ? body.swap16() : body;
};
const settings = (over = {}) => JSON.stringify({ api_port: port, api_secret: SECRET, ...over });
const ok = (value) => ({ status: 200, body: JSON.stringify(value) });

const profiles = [
  { id: "a", name: "Trình duyệt 1" },
  { id: "b", name: "evil\u001b]0;x\u0007\u009b31m" },
];
const cases = {
  "health, no secret": { args: ["health"], file: settings({ api_secret: "" }), reply: ok({ ok: true, name: "ShardX", version: "2.15.6" }) },
  "health, empty reply": { args: ["health"], reply: ok({}) },
  profiles: { args: ["profiles"], reply: ok(profiles) },
  "no profile": { args: ["profiles"], reply: ok([]), noOutput: true },
  "profiles --json": { args: ["profiles", "--json"], reply: ok(profiles) },
  "--json keeps key order and number forms": { args: ["--json", "health"], reply: { status: 200, body: '{ "z": 1.0, "a": 1e21, "n": null, "s": "\\u00e9\\/" }' } },
  // Node fails on the first loop over it; only the exit code is a contract.
  "an object instead of the list": { args: ["profiles"], reply: ok({}), codeOnly: true },
  // Node read a web page as an empty list and exited 0.
  "a web page instead of the list": { args: ["profiles"], reply: { status: 200, body: "<html></html>" }, rustOnly: "did not answer with a list" },
  "a web page instead of a started profile": { args: ["start", "a"], reply: { status: 200, body: "<html></html>" }, rustOnly: "did not answer with a JSON object" },
  running: { args: ["running"], reply: ok([{ profile_id: "a", pid: 42 }, { profile_id: "b", pid: 7 }]) },
  start: { args: ["start", "a b/ü"], reply: ok({ profile_id: "a b/ü", pid: 42 }) },
  "start --allow-real-ip": { args: ["start", "--allow-real-ip", "a"], reply: ok({ pid: 42 }) },
  stop: { args: ["stop", "a"], reply: ok({ profile_id: "a", stopped: true }) },
  "stop, not running": { args: ["stop", "a"], reply: ok({ stopped: false }) },
  "404 with a reason": { args: ["start", "x"], reply: { status: 404, body: '{"error":"no profile \\u001b[31mx"}' } },
  "409 with a reason": { args: ["start", "x"], reply: { status: 409, body: '{"error":"exit IP is the real IP"}' } },
  "500 without JSON": { args: ["stop", "x"], reply: { status: 500, body: "boom" } },
  "a redirect is not followed": { args: ["profiles"], reply: { status: 302, headers: { location: "http://127.0.0.1:1/x" }, body: "" } },
  "401": { args: ["profiles"], reply: { status: 401, body: "" } },
  "UTF-8 with a byte-order mark": { args: ["running"], file: "\ufeff" + settings(), reply: ok([]), noOutput: true },
  "UTF-16 LE settings": { args: ["running"], file: utf16(settings()), reply: ok([]), noOutput: true },
  "UTF-16 BE settings": { args: ["running"], file: utf16(settings(), true), reply: ok([]), noOutput: true },
  "SHARDX_TOKEN as it is": { args: ["profiles"], file: null, env: { SHARDX_API: `http://localhost:${port}/`, SHARDX_TOKEN: "sentinel" }, reply: ok([]), noOutput: true },
  "SHARDX_API off this computer": { args: ["profiles"], env: { SHARDX_API: "http://169.254.169.254", SHARDX_TOKEN: "t" } },
  "SHARDX_API over https": { args: ["profiles"], env: { SHARDX_API: "https://127.0.0.1", SHARDX_TOKEN: "t" } },
  "SHARDX_API not a URL": { args: ["profiles"], env: { SHARDX_API: "nope", SHARDX_TOKEN: "t" } },
  "API switched off": { args: ["profiles"], file: settings({ api_enabled: false }) },
  "SHARDX_API beats the switch": { args: ["profiles"], file: settings({ api_enabled: false }), env: { SHARDX_API: `http://127.0.0.1:${port}` }, reply: ok(profiles) },
  "no secret yet": { args: ["profiles"], file: settings({ api_secret: "" }) },
  "nothing listens": { args: ["profiles"], file: settings({ api_port: closed }) },
  // Each runtime words the read and parse errors its own way: only the start is compared.
  "no settings.json": { args: ["profiles"], file: null, stderrUpTo: "could not be read:" },
  "broken settings.json": { args: ["profiles"], file: "{", stderrUpTo: "could not be read:" },
  "no command": { args: [] },
  "unknown command": { args: ["delete", "a"] },
  "start without id": { args: ["start"] },
  "--help": { args: ["profiles", "--help"] },
};

const run = (command, args, env) =>
  new Promise((done, fail) => {
    const base = { ...process.env };
    for (const k of ["SHARDX_API", "SHARDX_TOKEN"]) delete base[k];
    const child = spawn(command, args, {
      timeout: 30_000,
      env: {
        ...base,
        HOME: home,
        USERPROFILE: home,
        APPDATA: configDir,
        XDG_CONFIG_HOME: configDir,
        HTTP_PROXY: "http://127.0.0.1:1", // a proxy variable must not carry the bearer away
        http_proxy: "http://127.0.0.1:1",
        ...env,
      },
    });
    let out = "";
    let err = "";
    child.stdout.setEncoding("utf8").on("data", (d) => (out += d));
    child.stderr.setEncoding("utf8").on("data", (d) => (err += d));
    child.on("error", fail);
    child.on("close", (code) => done({ code, out, err }));
  });

/** The bearer with its time checked and taken out, so two tokens minted apart compare equal. */
const bearer = (auth) => {
  const token = auth?.replace("Bearer ", "");
  if (!token?.includes(".")) return auth;
  const [h, p, sig] = token.split(".");
  assert.equal(sig, createHmac("sha256", SECRET).update(`${h}.${p}`).digest("base64url"), "signature");
  const claims = JSON.parse(Buffer.from(p, "base64url"));
  assert.ok(Math.abs(claims.iat - Date.now() / 1000) < 120, "iat is now");
  return { header: JSON.parse(Buffer.from(h, "base64url")), sub: claims.sub, ttl: claims.exp - claims.iat };
};

let failed = 0;
for (const [name, c] of Object.entries(cases)) {
  const file = c.file === undefined ? settings() : c.file;
  if (file === null) rmSync(settingsFile, { force: true });
  else writeFileSync(settingsFile, file);
  const results = [];
  try {
    for (const [command, prefix] of [
      [process.execPath, [cli, "launcher"]],
      [binary, ["launcher"]],
    ]) {
      reply = c.reply ?? ok(null);
      request = undefined;
      const r = await run(command, [...prefix, ...c.args], c.env);
      assert.ok(!(r.out + r.err).includes(SECRET), "the secret was printed");
      const cut = c.stderrUpTo ? r.err.indexOf(c.stderrUpTo) + c.stderrUpTo.length : undefined;
      results.push({
        code: r.code,
        out: r.out.replaceAll("shardx-mcp launcher", "shardx launcher"),
        err: r.err.slice(0, cut).replaceAll("shardx-mcp launcher", "shardx launcher"),
        request: request && { ...request, auth: bearer(request.auth) },
      });
    }
    if (c.codeOnly) for (const r of results) r.out = r.err = "";
    const [node, rust] = results;
    if (c.rustOnly) {
      assert.deepEqual([node.code, rust.code, rust.err.includes(c.rustOnly)], [0, 1, true]);
      assert.deepEqual(rust.request, node.request);
      console.log(`ok   ${name} (known difference)`);
      continue;
    }
    assert.deepEqual(rust, node);
    // Guards the harness itself: a case that expects a reply must have reached the API and spoken.
    if (c.reply) assert.ok(node.request, "no request was sent");
    if (!c.noOutput && !c.codeOnly) assert.ok(node.out + node.err, "nothing was printed");
    console.log(`ok   ${name}`);
  } catch (e) {
    failed++;
    console.log(`FAIL ${name}\n${e.message}`);
  }
}

const direct = { SHARDX_API: `http://127.0.0.1:${port}`, SHARDX_TOKEN: "t" };
const binaryCases = {
  "a mistyped command does not start the server": { args: ["lancher"], code: 2, err: "unknown command: lancher" },
  "a plain-text refusal is shown": {
    args: ["call", "import_proxies", "text=x"],
    reply: { status: 422, body: "Failed to deserialize the JSON body" },
    code: 1,
    err: "HTTP 422: Failed to deserialize the JSON body",
  },
};
for (const [name, c] of Object.entries(binaryCases)) {
  reply = c.reply ?? ok(null);
  const r = await run(binary, c.args, direct);
  const good = r.code === c.code && r.err.includes(c.err) && !r.out;
  if (!good) failed++;
  console.log(good ? `ok   ${name}` : `FAIL ${name}\n${JSON.stringify(r)}`);
}
const total = Object.keys(cases).length + Object.keys(binaryCases).length;
server.close();
rmSync(home, { recursive: true, force: true });
console.log(`${total - failed}/${total} cases good`);
process.exitCode = failed ? 1 : 0;

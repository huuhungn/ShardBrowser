// `shardx launcher`: JWT minting, settings.json decode/parse, and the live
// command group driven against a loopback HTTP server. The server runs in this
// process, so the commands are exercised in-process (async) rather than via a
// blocking child — a synchronous child would freeze the loop the server needs.
import { test, before, after, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { createHmac, timingSafeEqual } from "node:crypto";
import { createServer } from "node:http";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { tmpdir, platform as osPlatform } from "node:os";
import { join, sep } from "node:path";

import {
  launcherCommand,
  mintToken,
  readSettingsFrom,
  decodeSettings,
  settingsPath,
} from "../dist/launcher.js";

const b64urlJson = (s) => Buffer.from(s, "base64url").toString("utf8");

// ---- JWT minting ----

test("mintToken produces an HS256 JWT with the Launcher's claims and a verifiable signature", () => {
  const secret = "known-test-secret";
  const start = Math.floor(Date.now() / 1000);
  const token = mintToken(secret, 3600);
  const [h, p, sig] = token.split(".");
  assert.equal(token.split(".").length, 3);

  const header = JSON.parse(b64urlJson(h));
  assert.equal(header.alg, "HS256");
  assert.equal(header.typ, "JWT");

  const payload = JSON.parse(b64urlJson(p));
  assert.equal(payload.sub, "shardx-api");
  assert.ok(payload.iat >= start && payload.iat <= start + 5, "iat is ~now");
  assert.equal(payload.exp, payload.iat + 3600);

  const expected = createHmac("sha256", secret).update(`${h}.${p}`).digest("base64url");
  assert.equal(sig, expected);
  const wrong = createHmac("sha256", "other").update(`${h}.${p}`).digest("base64url");
  assert.notEqual(sig, wrong);
});

test("mintToken defaults to a 60-second TTL", () => {
  const p = JSON.parse(b64urlJson(mintToken("s").split(".")[1]));
  assert.equal(p.exp - p.iat, 60);
});

test("fixed HMAC vector guards the base64url signing", () => {
  // header {alg:HS256,typ:JWT} . payload {sub:shardx-api,iat:1000,exp:1060}
  const signingInput =
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
    "eyJzdWIiOiJzaGFyZHgtYXBpIiwiaWF0IjoxMDAwLCJleHAiOjEwNjB9";
  const sig = createHmac("sha256", "known-test-secret").update(signingInput).digest("base64url");
  assert.equal(sig, "GMskS8VjpY7t2xfIHVLPZDTzKQJ0isjeJxH5qJGDX-c");
});

// ---- settings.json decode + parse ----

test("readSettingsFrom parses api_enabled/api_port/api_secret, with Rust serde defaults", () => {
  const dir = mkdtempSync(join(tmpdir(), "shardx-launcher-"));
  const file = join(dir, "settings.json");
  writeFileSync(file, JSON.stringify({ api_port: 40325, api_secret: "disk-secret", other: 1 }));
  const s = readSettingsFrom(file);
  assert.equal(s.apiPort, 40325);
  assert.equal(s.apiSecret, "disk-secret");
  assert.equal(s.apiEnabled, true); // default when absent

  const defs = join(dir, "defaults.json");
  writeFileSync(defs, JSON.stringify({ api_enabled: false }));
  const d = readSettingsFrom(defs);
  assert.equal(d.apiPort, 40325); // serde default
  assert.equal(d.apiSecret, "");
  assert.equal(d.apiEnabled, false);
});

test("readSettingsFrom throws on a missing or unparseable file", () => {
  assert.throws(() => readSettingsFrom(join(tmpdir(), "no-such-shardx-settings.json")));
  const dir = mkdtempSync(join(tmpdir(), "shardx-launcher-"));
  const bad = join(dir, "bad.json");
  writeFileSync(bad, "{ not json");
  assert.throws(() => readSettingsFrom(bad));
});

test("decodeSettings matches the Rust decode_text for UTF-8, BOMs and UTF-16", () => {
  assert.equal(decodeSettings(Buffer.from('{"a":1}', "utf8")), '{"a":1}');
  // UTF-8 BOM (what PowerShell `Set-Content -Encoding UTF8` writes)
  assert.equal(decodeSettings(Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from('{"a":1}')])), '{"a":1}');
  // UTF-16 LE BOM
  assert.equal(decodeSettings(Buffer.concat([Buffer.from([0xff, 0xfe]), Buffer.from('{"a":1}', "utf16le")])), '{"a":1}');
  // UTF-16 BE BOM
  const be = Buffer.from('{"a":1}', "utf16le").swap16();
  assert.equal(decodeSettings(Buffer.concat([Buffer.from([0xfe, 0xff]), be])), '{"a":1}');
});

test("a UTF-8-BOM settings.json parses (regression: it used to read as 'not running')", () => {
  const dir = mkdtempSync(join(tmpdir(), "shardx-launcher-"));
  const file = join(dir, "bom.json");
  writeFileSync(file, Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), Buffer.from(JSON.stringify({ api_port: 1234, api_secret: "x" }))]));
  const s = readSettingsFrom(file);
  assert.equal(s.apiPort, 1234);
  assert.equal(s.apiSecret, "x");
});

test("settingsPath points at <config>/shardx-launcher/settings.json for this OS", () => {
  const path = settingsPath();
  assert.ok(path.endsWith(join("shardx-launcher", "settings.json")), path);
  assert.ok(path.includes(`${sep}shardx-launcher${sep}`));
});

// ---- live command group over a loopback HTTP server (in-process) ----

const SECRET = "fixture-secret-123";
let server;
let port;
let handler; // (req, res) => void, set per test
let lastReq; // { method, url, auth }

function verifyBearer(authHeader) {
  if (!authHeader || !authHeader.startsWith("Bearer ")) return false;
  const [h, p, sig] = authHeader.slice(7).split(".");
  if (!h || !p || !sig) return false;
  const expected = createHmac("sha256", SECRET).update(`${h}.${p}`).digest("base64url");
  const a = Buffer.from(sig);
  const b = Buffer.from(expected);
  if (a.length !== b.length || !timingSafeEqual(a, b)) return false;
  const claims = JSON.parse(b64urlJson(p));
  return claims.sub === "shardx-api" && claims.exp > Math.floor(Date.now() / 1000);
}

const json = (res, obj, status = 200) => {
  res.writeHead(status, { "content-type": "application/json" });
  res.end(JSON.stringify(obj));
};

before(async () => {
  server = createServer((req, res) => {
    lastReq = { method: req.method, url: req.url, auth: req.headers.authorization };
    handler(req, res);
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  port = server.address().port;
});

after(() => server?.close());

// Capture console output and isolate env across each live test.
const origLog = console.log;
const origErr = console.error;
let out, err, savedEnv;
const CONFIG_KEYS = ["SHARDX_API", "SHARDX_TOKEN", "APPDATA", "XDG_CONFIG_HOME", "HOME", "USERPROFILE"];

beforeEach(() => {
  out = [];
  err = [];
  console.log = (...a) => out.push(a.join(" "));
  console.error = (...a) => err.push(a.join(" "));
  savedEnv = Object.fromEntries(CONFIG_KEYS.map((k) => [k, process.env[k]]));
  for (const k of ["SHARDX_API", "SHARDX_TOKEN"]) delete process.env[k];
});

afterEach(() => {
  console.log = origLog;
  console.error = origErr;
  for (const k of CONFIG_KEYS) {
    if (savedEnv[k] === undefined) delete process.env[k];
    else process.env[k] = savedEnv[k];
  }
});

/** Point the config dir at a fresh temp dir and (optionally) drop a fixture
 *  settings.json there, so no real settings file is ever read. */
function useConfig(settings = { api_enabled: true, api_port: port, api_secret: SECRET }) {
  const base = mkdtempSync(join(tmpdir(), "shardx-cfg-"));
  delete process.env.XDG_CONFIG_HOME;
  if (osPlatform() === "win32") {
    process.env.APPDATA = join(base, "Roaming");
  } else if (osPlatform() === "darwin") {
    process.env.HOME = base;
  } else {
    process.env.XDG_CONFIG_HOME = join(base, "cfg");
  }
  if (settings) {
    const p = join(settingsPath(), ".."); // <config>/shardx-launcher
    mkdirSync(p, { recursive: true });
    writeFileSync(settingsPath(), JSON.stringify(settings));
  }
}

test("profiles: GET /profiles with a verifiable bearer, listed as id\\tname", async () => {
  useConfig();
  handler = (req, res) => {
    assert.ok(verifyBearer(req.headers.authorization), "bearer verifies with the fixture secret");
    json(res, [{ id: "p1", name: "Alpha" }, { id: "p2", name: "Beta" }]);
  };
  const code = await launcherCommand(["profiles"]);
  assert.equal(lastReq.method, "GET");
  assert.equal(lastReq.url, "/profiles");
  assert.equal(code, 0);
  assert.deepEqual(out, ["p1\tAlpha", "p2\tBeta"]);
});

test("running: GET /running as id\\tpid", async () => {
  useConfig();
  handler = (req, res) => json(res, [{ profile_id: "p1", pid: 4242 }]);
  const code = await launcherCommand(["running"]);
  assert.equal(lastReq.url, "/running");
  assert.equal(code, 0);
  assert.deepEqual(out, ["p1\tpid=4242"]);
});

test("start: POST /profiles/<encoded id>/start, prints pid", async () => {
  useConfig();
  handler = (req, res) => json(res, { profile_id: "a b/c", pid: 999 });
  const code = await launcherCommand(["start", "a b/c"]);
  assert.equal(lastReq.method, "POST");
  assert.equal(lastReq.url, "/profiles/a%20b%2Fc/start");
  assert.equal(code, 0);
  assert.deepEqual(out, ["started a b/c pid=999"]);
});

test("start --allow-real-ip adds the query flag", async () => {
  useConfig();
  handler = (req, res) => json(res, { profile_id: "p1", pid: 1 });
  await launcherCommand(["start", "p1", "--allow-real-ip"]);
  assert.equal(lastReq.url, "/profiles/p1/start?allow_real_ip=true");
});

test("stop: POST /profiles/<id>/stop", async () => {
  useConfig();
  handler = (req, res) => json(res, { profile_id: "p1", stopped: true });
  const code = await launcherCommand(["stop", "p1"]);
  assert.equal(lastReq.method, "POST");
  assert.equal(lastReq.url, "/profiles/p1/stop");
  assert.equal(code, 0);
  assert.deepEqual(out, ["stopped p1"]);
});

test("health needs no auth and works with an empty secret", async () => {
  useConfig({ api_enabled: true, api_port: port, api_secret: "" });
  handler = (req, res) => {
    assert.equal(req.headers.authorization, undefined);
    json(res, { ok: true, name: "shardx-launcher", version: "2.15.1" });
  };
  const code = await launcherCommand(["health"]);
  assert.equal(lastReq.url, "/health");
  assert.equal(code, 0);
  assert.deepEqual(out, ["shardx-launcher 2.15.1 (ok)"]);
});

test("--json prints the raw response", async () => {
  useConfig();
  handler = (req, res) => json(res, [{ id: "p1", name: "Alpha" }]);
  const code = await launcherCommand(["profiles", "--json"]);
  assert.equal(code, 0);
  assert.deepEqual(JSON.parse(out.join("")), [{ id: "p1", name: "Alpha" }]);
});

test("404 with an {error} body exits 1 and prints the error", async () => {
  useConfig();
  handler = (req, res) => json(res, { error: "profile not found" }, 404);
  const code = await launcherCommand(["start", "ghost"]);
  assert.equal(code, 1);
  assert.match(err.join("\n"), /profile not found/);
});

test("409 (real IP) with an {error} body exits 1", async () => {
  useConfig();
  handler = (req, res) => json(res, { error: "exit IP is the real IP", code: "launch.exitIpIsRealIp" }, 409);
  const code = await launcherCommand(["start", "p1"]);
  assert.equal(code, 1);
  assert.match(err.join("\n"), /real IP/);
});

test("401 with an empty body prints the token-rejected hint and exits 1", async () => {
  useConfig();
  handler = (req, res) => {
    res.writeHead(401);
    res.end();
  };
  const code = await launcherCommand(["profiles"]);
  assert.equal(code, 1);
  assert.match(err.join("\n"), /token rejected/);
});

test("control chars in a returned name are stripped", async () => {
  useConfig();
  handler = (req, res) => json(res, [{ id: "p1", name: "ev\u001b[31mil" }]);
  const code = await launcherCommand(["profiles"]);
  assert.equal(code, 0);
  assert.doesNotMatch(out.join("\n"), /\u001b/);
  assert.match(out.join("\n"), /ev\?\[31mil/);
});

test("SHARDX_TOKEN is sent as-is (no settings read)", async () => {
  useConfig(null);
  process.env.SHARDX_API = `http://127.0.0.1:${port}`;
  process.env.SHARDX_TOKEN = "sentinel-token";
  handler = (req, res) => {
    assert.equal(req.headers.authorization, "Bearer sentinel-token");
    json(res, []);
  };
  const code = await launcherCommand(["profiles"]);
  assert.equal(code, 0);
});

test("SHARDX_API refuses a non-loopback host before sending anything", async () => {
  useConfig(null);
  process.env.SHARDX_API = "http://169.254.169.254";
  process.env.SHARDX_TOKEN = "t";
  let hit = false;
  handler = () => {
    hit = true;
  };
  const code = await launcherCommand(["profiles"]);
  assert.equal(code, 1);
  assert.match(err.join("\n"), /SHARDX_API must be/);
  assert.equal(hit, false);
});

test("api_enabled false (no override) reports the API is disabled", async () => {
  useConfig({ api_enabled: false, api_port: port, api_secret: SECRET });
  let hit = false;
  handler = () => {
    hit = true;
  };
  const code = await launcherCommand(["profiles"]);
  assert.equal(code, 1);
  assert.match(err.join("\n"), /disabled in Settings/);
  assert.equal(hit, false);
});

test("no sub exits 2, start without id exits 2, --help exits 0", async () => {
  useConfig(null);
  assert.equal(await launcherCommand([]), 2);
  assert.match(err.join("\n"), /usage: shardx launcher/);

  err = [];
  assert.equal(await launcherCommand(["start"]), 2);
  assert.match(err.join("\n"), /usage: shardx launcher start <id>/);

  assert.equal(await launcherCommand(["--help"]), 0);
  assert.match(out.join("\n"), /Control a running ShardX Launcher/);
});

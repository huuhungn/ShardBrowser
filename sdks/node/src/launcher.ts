// `shardx launcher` — control a RUNNING ShardX Launcher through its local
// Automation API (127.0.0.1:<api_port>). Kept separate from the rest of the
// SDK, which is independent of the desktop Launcher: this group only works
// when the Launcher process is up.
//
//   shardx launcher health            GET  /health   (no auth)
//   shardx launcher profiles          GET  /profiles
//   shardx launcher running           GET  /running
//   shardx launcher start <id>        POST /profiles/<id>/start
//   shardx launcher stop  <id>        POST /profiles/<id>/stop
//
// Flags: --json (print the raw API response), --allow-real-ip (start only),
//        -h/--help.
//
// It reads api_port + api_secret from the Launcher's settings.json (read-only)
// and mints a short-lived HS256 JWT with node:crypto. The api_secret and the
// minted token are NEVER printed — not in output, not in errors. HTTP goes
// through node:http, which ignores proxy env, so the bearer never leaves the
// loopback interface.
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { request } from "node:http";
import { homedir, platform as osPlatform } from "node:os";
import { isAbsolute, join } from "node:path";

export const USAGE =
  "usage: shardx launcher <health|profiles|running|start <id>|stop <id>> [--json] [--allow-real-ip]";

const HELP = `${USAGE}

Control a running ShardX Launcher over its local Automation API.

Commands:
  health            check the Launcher is up (no auth)
  profiles          list profiles as "<id>\\t<name>"
  running           list running profiles as "<id>\\tpid=<pid>"
  start <id>        launch a profile (prints its pid)
  stop  <id>        stop a profile

Options:
  --json            print the raw JSON response instead of a summary
  --allow-real-ip   (start only) allow launch when the exit IP is the real IP
  -h, --help        show this help

Environment (same as the MCP server):
  SHARDX_API        base URL override (http://127.0.0.1 or http://localhost only)
  SHARDX_TOKEN      bearer token to send as-is instead of minting one`;

/** OS config dir, matching the Rust \`dirs::config_dir()\` the Launcher uses. */
export function configDir(): string {
  const plat = osPlatform();
  if (plat === "win32") {
    const v = process.env.APPDATA;
    return v && isAbsolute(v) ? v : join(homedir(), "AppData", "Roaming");
  }
  if (plat === "darwin") return join(homedir(), "Library", "Application Support");
  const v = process.env.XDG_CONFIG_HOME;
  return v && isAbsolute(v) ? v : join(homedir(), ".config");
}

/** Absolute path to the Launcher's settings.json. */
export function settingsPath(): string {
  return join(configDir(), "shardx-launcher", "settings.json");
}

const DEFAULT_API_PORT = 40325;

export interface LauncherSettings {
  apiEnabled: boolean;
  apiPort: number;
  apiSecret: string;
}

/** Decode file bytes the way the Launcher's Rust `decode_text` does: honour a
 *  UTF-16 BOM, else UTF-8 with a stripped leading BOM. */
export function decodeSettings(bytes: Buffer): string {
  if (bytes.length >= 2 && bytes[0] === 0xff && bytes[1] === 0xfe) {
    return bytes.subarray(2).toString("utf16le");
  }
  if (bytes.length >= 2 && bytes[0] === 0xfe && bytes[1] === 0xff) {
    // Big-endian: swap each pair, then decode as little-endian.
    const be = bytes.subarray(2);
    const swapped = Buffer.allocUnsafe(be.length - (be.length % 2));
    for (let i = 0; i + 1 < be.length; i += 2) {
      swapped[i] = be[i + 1];
      swapped[i + 1] = be[i];
    }
    return swapped.toString("utf16le");
  }
  const body = bytes.toString("utf8");
  return body.charCodeAt(0) === 0xfeff ? body.slice(1) : body;
}

/** Parse the given settings.json. Throws if missing/unreadable/unparseable.
 *  Mirrors the Rust serde defaults: api_enabled true, api_port 40325. */
export function readSettingsFrom(path: string): LauncherSettings {
  const text = decodeSettings(readFileSync(path));
  const parsed = JSON.parse(text) as {
    api_enabled?: unknown;
    api_port?: unknown;
    api_secret?: unknown;
  };
  const apiPort =
    typeof parsed.api_port === "number" && Number.isInteger(parsed.api_port) && parsed.api_port > 0
      ? parsed.api_port
      : DEFAULT_API_PORT;
  return {
    apiEnabled: parsed.api_enabled !== false,
    apiPort,
    apiSecret: typeof parsed.api_secret === "string" ? parsed.api_secret : "",
  };
}

export function readSettings(): LauncherSettings {
  return readSettingsFrom(settingsPath());
}

const b64url = (s: string | Buffer): string => Buffer.from(s).toString("base64url");

/**
 * Mint an HS256 JWT matching the Launcher's contract: claims
 * {sub:"shardx-api", iat, exp}, header {alg:"HS256", typ:"JWT"}. Default TTL is
 * 60s (one token per request; the server's clock leeway is 60s), so a token
 * that leaks to a port squatter is worthless within a minute.
 * The returned token is a bearer credential — never log or print it.
 */
export function mintToken(secret: string, ttlSecs = 60): string {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64url(JSON.stringify({ sub: "shardx-api", iat: now, exp: now + ttlSecs }));
  const signingInput = `${header}.${payload}`;
  const signature = createHmac("sha256", secret).update(signingInput).digest("base64url");
  return `${signingInput}.${signature}`;
}

/** Strip control chars so a crafted profile name/id cannot inject ANSI/OSC. */
const clean = (s: unknown): string => String(s).replace(/[\x00-\x1f\x7f-\x9f]/g, "?");

/** Validate a SHARDX_API override: only http on loopback, so the bearer can
 *  never be sent off-host. Returns the normalised base URL or throws. */
function loopbackBaseUrl(raw: string): string {
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw new Error(`SHARDX_API is not a valid URL: ${clean(raw)}`);
  }
  if (u.protocol !== "http:" || !["127.0.0.1", "localhost"].includes(u.hostname)) {
    throw new Error(`SHARDX_API must be http://127.0.0.1 or http://localhost, got ${clean(raw)}`);
  }
  return u.origin;
}

interface HttpResult {
  status: number;
  body: string;
}

function httpCall(
  baseUrl: string,
  method: "GET" | "POST",
  path: string,
  token: string | undefined,
  timeoutMs: number,
): Promise<HttpResult> {
  return new Promise((resolve, reject) => {
    const url = new URL(path, baseUrl);
    const headers: Record<string, string> = {};
    if (token) headers["authorization"] = `Bearer ${token}`;
    // Own the timer so it is cleared on completion: AbortSignal.timeout keeps
    // a ref'd timer alive, which would stall the process after the response.
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(new Error("timeout")), timeoutMs);
    timer.unref?.();
    const done = <T>(fn: () => T): T => {
      clearTimeout(timer);
      return fn();
    };
    const req = request(url, { method, headers, signal: controller.signal }, (res) => {
      const chunks: Buffer[] = [];
      res.on("data", (c: Buffer) => chunks.push(c));
      res.on("end", () =>
        done(() =>
          resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }),
        ),
      );
      res.on("error", (e) => done(() => reject(e)));
    });
    req.on("error", (e) => done(() => reject(e)));
    req.end();
  });
}

const fail = (msg: string): number => {
  console.error(msg);
  return 1;
};

export async function launcherCommand(argv: string[]): Promise<number> {
  if (argv.includes("-h") || argv.includes("--help")) {
    console.log(HELP);
    return 0;
  }
  const asJson = argv.includes("--json");
  const allowRealIp = argv.includes("--allow-real-ip");
  const positional = argv.filter((a) => !a.startsWith("-"));
  const [sub, id] = positional;

  if (!sub || !["health", "profiles", "running", "start", "stop"].includes(sub)) {
    console.error(USAGE);
    return 2;
  }
  if ((sub === "start" || sub === "stop") && !id) {
    console.error(`usage: shardx launcher ${sub} <id>`);
    return 2;
  }

  const needAuth = sub !== "health";

  // Resolve the base URL and (for authed calls) the bearer token, reading
  // settings.json only when an env override does not already supply the value.
  let baseUrl: string;
  const apiEnv = process.env.SHARDX_API;
  const tokenEnv = process.env.SHARDX_TOKEN;
  const needSettings = !apiEnv || (needAuth && !tokenEnv);

  let settings: LauncherSettings | undefined;
  if (needSettings) {
    try {
      settings = readSettings();
    } catch (e) {
      const why = e instanceof Error ? e.message : String(e);
      return fail(
        `ShardX Launcher is not running, or settings.json could not be read: ${why} (${settingsPath()})`,
      );
    }
    // api_enabled only governs the Launcher's own port; respect an explicit
    // SHARDX_API override instead.
    if (!apiEnv && !settings.apiEnabled) {
      return fail("Automation API is disabled in Settings (enable it, then restart the Launcher)");
    }
  }

  try {
    baseUrl = apiEnv ? loopbackBaseUrl(apiEnv) : `http://127.0.0.1:${settings!.apiPort}`;
  } catch (e) {
    return fail(e instanceof Error ? e.message : String(e));
  }

  let token: string | undefined;
  if (needAuth) {
    if (tokenEnv) {
      token = tokenEnv;
    } else if (settings!.apiSecret) {
      token = mintToken(settings!.apiSecret);
    } else {
      return fail(
        "settings.json has no api_secret yet (start the Launcher once so it generates one, or set SHARDX_TOKEN)",
      );
    }
  }

  let path: string;
  let method: "GET" | "POST";
  switch (sub) {
    case "health":
      [method, path] = ["GET", "/health"];
      break;
    case "profiles":
      [method, path] = ["GET", "/profiles"];
      break;
    case "running":
      [method, path] = ["GET", "/running"];
      break;
    case "start":
      [method, path] = ["POST", `/profiles/${encodeURIComponent(id)}/start${allowRealIp ? "?allow_real_ip=true" : ""}`];
      break;
    default: // stop
      [method, path] = ["POST", `/profiles/${encodeURIComponent(id)}/stop`];
  }

  const timeoutMs = sub === "start" ? 120_000 : 10_000;
  const { host } = new URL(baseUrl);

  let res: HttpResult;
  try {
    res = await httpCall(baseUrl, method, path, token, timeoutMs);
  } catch (e) {
    const err = e as { code?: string; name?: string; message?: string; cause?: { code?: string } };
    const code = err.code ?? err.cause?.code;
    if (code === "ECONNREFUSED") {
      return fail(`Launcher not listening on ${host} (changed the port? restart the Launcher)`);
    }
    if (err.name === "AbortError" || err.name === "TimeoutError") {
      return fail(`Launcher did not answer within ${Math.round(timeoutMs / 1000)}s`);
    }
    return fail(`request to ${host} failed: ${clean(err.message ?? String(e))}`);
  }

  if (res.status === 401) {
    return fail(
      "token rejected: secret rotated or settings unreadable; restart the Launcher or set SHARDX_TOKEN",
    );
  }
  let data: unknown = null;
  if (res.body) {
    try {
      data = JSON.parse(res.body);
    } catch {
      /* non-JSON body handled below */
    }
  }
  if (res.status < 200 || res.status >= 300) {
    const msg =
      data && typeof (data as { error?: unknown }).error === "string"
        ? (data as { error: string }).error
        : `HTTP ${res.status}`;
    return fail(clean(msg));
  }

  if (asJson) {
    console.log(JSON.stringify(data));
    return 0;
  }

  switch (sub) {
    case "health": {
      const h = (data ?? {}) as { ok?: boolean; name?: string; version?: string };
      console.log(`${clean(h.name ?? "shardx-launcher")} ${clean(h.version ?? "?")} (${h.ok ? "ok" : "not ok"})`);
      break;
    }
    case "profiles": {
      for (const p of (data as Array<{ id: string; name: string }>) ?? []) {
        console.log(`${clean(p.id)}\t${clean(p.name)}`);
      }
      break;
    }
    case "running": {
      for (const r of (data as Array<{ profile_id: string; pid: number }>) ?? []) {
        console.log(`${clean(r.profile_id)}\tpid=${clean(r.pid)}`);
      }
      break;
    }
    case "start": {
      const r = (data ?? {}) as { profile_id?: string; pid?: number };
      console.log(`started ${clean(r.profile_id ?? id)} pid=${clean(r.pid)}`);
      break;
    }
    case "stop": {
      const r = (data ?? {}) as { profile_id?: string; stopped?: boolean };
      console.log(`${r.stopped ? "stopped" : "not running"} ${clean(r.profile_id ?? id)}`);
      break;
    }
  }
  return 0;
}

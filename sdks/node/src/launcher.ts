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
// It reads api_port + api_secret from the Launcher's settings.json (read-only)
// and mints a short-lived HS256 JWT with node:crypto. The api_secret and the
// minted token are never printed anywhere.
import { createHmac } from "node:crypto";
import { readFileSync } from "node:fs";
import { homedir, platform as osPlatform } from "node:os";
import { join } from "node:path";

export const USAGE =
  "usage: shardx launcher <health|profiles|running|start <id>|stop <id>>";

/** OS config dir, matching the Rust `dirs::config_dir()` the Launcher uses. */
export function configDir(): string {
  const plat = osPlatform();
  if (plat === "win32") return process.env.APPDATA ?? join(homedir(), "AppData", "Roaming");
  if (plat === "darwin") return join(homedir(), "Library", "Application Support");
  return process.env.XDG_CONFIG_HOME ?? join(homedir(), ".config");
}

/** Absolute path to the Launcher's settings.json. */
export function settingsPath(): string {
  return join(configDir(), "shardx-launcher", "settings.json");
}

export interface LauncherSettings {
  apiPort: number;
  apiSecret: string;
}

/** Parse the given settings.json. Throws if missing, unreadable, or lacking a usable api_port/api_secret. */
export function readSettingsFrom(path: string): LauncherSettings {
  const raw = readFileSync(path, "utf8");
  const parsed = JSON.parse(raw) as { api_port?: unknown; api_secret?: unknown };
  const apiPort = parsed.api_port;
  const apiSecret = parsed.api_secret;
  if (typeof apiPort !== "number" || !Number.isInteger(apiPort) || apiPort <= 0) {
    throw new Error("settings.json has no valid api_port");
  }
  if (typeof apiSecret !== "string" || apiSecret.length === 0) {
    throw new Error("settings.json has no api_secret (enable the Automation API in Settings)");
  }
  return { apiPort, apiSecret };
}

export function readSettings(): LauncherSettings {
  return readSettingsFrom(settingsPath());
}

const b64url = (s: string | Buffer): string => Buffer.from(s).toString("base64url");

/**
 * Mint an HS256 JWT matching the Launcher's contract: claims
 * {sub:"shardx-api", iat, exp}, header {alg:"HS256", typ:"JWT"}.
 * The returned token is a bearer credential — never log or print it.
 */
export function mintToken(secret: string, ttlSecs = 3600): string {
  const now = Math.floor(Date.now() / 1000);
  const header = b64url(JSON.stringify({ alg: "HS256", typ: "JWT" }));
  const payload = b64url(JSON.stringify({ sub: "shardx-api", iat: now, exp: now + ttlSecs }));
  const signingInput = `${header}.${payload}`;
  const signature = createHmac("sha256", secret).update(signingInput).digest("base64url");
  return `${signingInput}.${signature}`;
}

/** Error whose message is safe to show the user (no secret, no token). */
class LauncherDown extends Error {}

async function call(
  settings: LauncherSettings,
  method: "GET" | "POST",
  path: string,
  auth: boolean,
): Promise<unknown> {
  const url = `http://127.0.0.1:${settings.apiPort}${path}`;
  const headers: Record<string, string> = {};
  if (auth) headers["authorization"] = `Bearer ${mintToken(settings.apiSecret)}`;
  let res: Response;
  try {
    res = await fetch(url, { method, headers });
  } catch {
    // Connection refused / reset: the Launcher is not listening.
    throw new LauncherDown(
      `ShardX Launcher is not running, or settings.json was not found at ${settingsPath()}`,
    );
  }
  const body = await res.text();
  if (!res.ok) {
    let msg = `${res.status} ${res.statusText}`;
    try {
      const j = JSON.parse(body) as { error?: unknown };
      if (typeof j.error === "string") msg = j.error;
    } catch {
      /* non-JSON body: keep the status line */
    }
    throw new Error(msg);
  }
  return body ? JSON.parse(body) : null;
}

export async function launcherCommand(argv: string[]): Promise<number> {
  const [sub, ...rest] = argv;
  if (!sub || !["health", "profiles", "running", "start", "stop"].includes(sub)) {
    console.error(USAGE);
    return 2;
  }
  if ((sub === "start" || sub === "stop") && !rest[0]) {
    console.error(`usage: shardx launcher ${sub} <id>`);
    return 2;
  }

  // /health is public, so it only needs the port, not the secret.
  let settings: LauncherSettings;
  try {
    settings = readSettings();
  } catch {
    console.error(
      `ShardX Launcher is not running, or settings.json was not found at ${settingsPath()}`,
    );
    return 1;
  }

  try {
    switch (sub) {
      case "health": {
        const h = (await call(settings, "GET", "/health", false)) as {
          ok?: boolean;
          name?: string;
          version?: string;
        };
        console.log(`${h.name ?? "shardx-launcher"} ${h.version ?? "?"} (${h.ok ? "ok" : "not ok"})`);
        return 0;
      }
      case "profiles": {
        const list = (await call(settings, "GET", "/profiles", true)) as Array<{
          id: string;
          name: string;
        }>;
        for (const p of list) console.log(`${p.id}\t${p.name}`);
        return 0;
      }
      case "running": {
        const list = (await call(settings, "GET", "/running", true)) as Array<{
          profile_id: string;
          pid: number;
        }>;
        for (const r of list) console.log(`${r.profile_id}\tpid=${r.pid}`);
        return 0;
      }
      case "start": {
        const r = (await call(settings, "POST", `/profiles/${encodeURIComponent(rest[0])}/start`, true)) as {
          profile_id: string;
          pid: number;
        };
        console.log(`started ${r.profile_id} pid=${r.pid}`);
        return 0;
      }
      case "stop": {
        const r = (await call(settings, "POST", `/profiles/${encodeURIComponent(rest[0])}/stop`, true)) as {
          profile_id: string;
          stopped: boolean;
        };
        console.log(`${r.stopped ? "stopped" : "not running"} ${r.profile_id}`);
        return 0;
      }
    }
  } catch (e) {
    console.error(e instanceof Error ? e.message : String(e));
    return 1;
  }
  return 2;
}

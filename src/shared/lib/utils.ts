import { invoke } from "@tauri-apps/api/core";
import { t, useLang } from "../i18n";
import { acceptLanguageHeader, chromeLanguages } from "./chromeLanguages";

// Host OS of the launcher window (never spoofed) — drives default OS tab + titlebar.
export function detectHostOs(): "macOS" | "Windows" | "Linux" {
  // Node had no global navigator before v21, and the bundled tests import
  // this module outside a browser. Without a user agent, fall back.
  const ua = typeof navigator === "undefined" ? "" : navigator.userAgent;
  if (/Windows/i.test(ua)) return "Windows";
  if (/Macintosh|Mac OS X/i.test(ua)) return "macOS";
  if (/Linux|X11|CrOS/i.test(ua)) return "Linux";
  return "macOS";
}

export const HOST_OS = detectHostOs();

/// "@1700000000" → "May 26, 14:30" in the app's language; another year is named.
export function fmtTs(stamp: string): string {
  if (!stamp.startsWith("@")) return stamp;
  const n = parseInt(stamp.slice(1), 10);
  if (!Number.isFinite(n)) return stamp;
  const d = new Date(n * 1000);
  return d.toLocaleString(useLang.getState().lang, {
    year: d.getFullYear() === new Date().getFullYear() ? undefined : "numeric",
    month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  });
}

/// Text as a search compares it: no case, no accents, so "cai dat" finds "Cài đặt".
export const fold = (s: string): string =>
  s.normalize("NFD").replace(/\p{Mn}/gu, "").replace(/[đĐ]/g, "d").toLowerCase();

/// Format ms uptime as "1h 23m" / "12m 30s" / "45s".
export function fmtUptime(ms: number): string {
  const s = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const sec = s % 60;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${sec.toString().padStart(2, "0")}s`;
  return `${sec}s`;
}

/// Byte count as "4.2 MB". Base 1024, which is what a file manager shows.
export function fmtBytes(n: number): string {
  if (!Number.isFinite(n) || n <= 0) return "0 B";
  const units = ["B", "KB", "MB", "GB", "TB"];
  const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
  const v = n / 1024 ** i;
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${units[i]}`;
}

/// Whole days from now until a unix-second instant; 0 once it has passed.
export function daysUntil(unixSecs: number): number {
  return Math.max(0, Math.ceil((unixSecs * 1000 - Date.now()) / 86_400_000));
}

// Single UTM tag appended to every outbound proxyshard.com link.
export const UTM_QS = "utm_source=shardx&utm_medium=referral&utm_campaign=shardx-launcher";
export const withUtm = (url: string) => url + (url.includes("?") ? "&" : "?") + UTM_QS;

// ProxyShard dashboard (account, billing, API key).
export const DASHBOARD_URL = withUtm("https://dashboard.proxyshard.com/");

// Docs URL behind the proxy UDP/No-UDP pill.
export const UDP_DOCS_URL = withUtm("https://docs.proxyshard.com/eng/our-products/about-udp");

export const GH_REPO_URL = "https://github.com/ProxyShard/ShardBrowser";

/// The Accept-Language header Chrome sends for a language.
export function deriveAcceptLanguage(loc: string): string {
  return acceptLanguageHeader(deriveLanguagesArray(loc));
}

/// navigator.languages as Chrome builds it for a language: es-PE gives es-PE, es-419, es.
export function deriveLanguagesArray(loc: string): string[] {
  return chromeLanguages(loc || "en-US");
}

// 12-char lowercase alnum sticky-session id (matches ProxyShard's `sid` form).
export const randSid = () => {
  const a = "abcdefghijklmnopqrstuvwxyz0123456789";
  let s = "";
  for (let i = 0; i < 12; i++) s += a[Math.floor(Math.random() * a.length)];
  return s;
};

export const fmtCents = (c: number) => `$${(Number(c || 0) / 100).toFixed(2)}`;

export const fmtGB = (bytes: number) => {
  const gb = Number(bytes || 0) / 1024 ** 3;
  return `${gb >= 100 ? gb.toFixed(0) : gb.toFixed(2)} GB`;
};

export const isDcIsp = (name: string) => /datacenter|isp/i.test(name);

/// available-count product code for a base product name.
export const availCode = (name: string) => (/datacenter/i.test(name) ? "dc" : /isp/i.test(name) ? "isp" : "");

export const readTextFile = (path: string) => invoke<string>("read_text_file", { path });

/**
 * Turn a backend error code into interface language.
 *
 * Tauri commands answer with a plain `String`, so there is no room for a
 * structured error payload without changing every command signature and all
 * 113 call sites that catch one. Instead the backend emits a marker —
 * `[[shardx:launch.browserMissing]]`, optionally `|name=value` arguments —
 * and the lookup happens here, where the chosen language actually lives.
 *
 * Rust cannot do the translating itself: the language is a browser-side
 * setting in localStorage, and shipping a second copy of the dictionary into
 * the binary would leave two catalogues to keep in step.
 *
 * Unknown codes fall through to the English sentence the backend sent, so a
 * missing key degrades to today's behaviour rather than to an empty toast.
 */
export const localiseBackendError = (text: string, depth = 0): string =>
  text.replace(/\[\[shardx:([a-zA-Z0-9_.]+)((?:\|[a-zA-Z0-9_]+=[^\]|]*)*)\]\]/g, (_whole, key, rawArgs) => {
    const vars: Record<string, string> = {};
    for (const pair of String(rawArgs).split("|")) {
      if (!pair) continue;
      const eq = pair.indexOf("=");
      // Mirrors `unescape_value` in errcode.rs: `%25` last, so a literal
      // "%7C" in the value does not decode into a delimiter.
      if (eq > 0)
        vars[pair.slice(0, eq)] = pair
          .slice(eq + 1)
          .replace(/%7C/g, "|")
          .replace(/%5D/g, "]")
          .replace(/%25/g, "%");
    }
    const translated = t(key, vars);
    // `translate` echoes the key back when it is missing from every
    // dictionary. A stale or misspelled code must still read as a sentence:
    // showing "[[shardx:no.such.code]]" to an operator is the worst outcome,
    // so fall back to the marker's trailing prose when the Rust side supplied
    // any, and to a plain apology when it did not.
    if (translated !== key) {
      // An argument can itself be a marker — a label spliced into a sentence,
      // as `profile.rs` does with `{action}`. Substituting it introduces a
      // marker this pass has already scanned past, so translate the result
      // again. The depth ceiling mirrors MAX_MARKER_DEPTH in errcode.rs.
      return depth < 4 && translated.includes("[[shardx:")
        ? localiseBackendError(translated, depth + 1)
        : translated;
    }
    const englishFallback = String(vars.en ?? "").trim();
    return englishFallback || t("errors.unknownBackend");
  });

/**
 * Error text safe to show in the UI.
 *
 * Backend errors can quote the request that failed, and that request may carry
 * the API token. Toasts get screenshotted and pasted into chats, so scrub the
 * credential before it is ever rendered.
 */
export const safeUiError = (error: unknown) => {
  const text = error instanceof Error ? error.message : String(error);
  return (
    localiseBackendError(text)
      .replace(/Bearer\s+[^\s"']+/gi, "Bearer ***")
      .replace(/("SHARDX_TOKEN"\s*:\s*")[^"]*(")/gi, "$1***$2")
      .replace(/SHARDX_TOKEN\s*=\s*[^\s;]+/gi, "SHARDX_TOKEN=***")
      // Proxy URLs carry credentials inline; a failed connection would
      // otherwise print user:pass straight into a toast.
      .replace(/(\w+:\/\/)[^\s/@:]+:[^\s/@]+@/g, "$1***:***@")
      // Long hex runs are key material, tokens or device ids. Nothing the
      // user can act on, and the first two are secret.
      .replace(/\b[0-9a-f]{32,}\b/gi, (m) => `${m.slice(0, 8)}…[redacted]`)
      // Passphrases echoed back by a failing call.
      .replace(/(passphrase\s*[:=]\s*)\S+/gi, "$1***")
  );
};

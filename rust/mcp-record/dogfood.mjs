#!/usr/bin/env node
// PR-C5 scripted dogfood (plan QO7 phase 1): drives a real shardx-mcp binary with
// SHARDX_MCP_BROWSER=rust against ONE dedicated Launcher profile, `shardx-dogfood`, created on
// first run. Read-only or harmless actions on public sites; inputs and network tools only on a
// fixture page this script serves on 127.0.0.1. It never touches another profile: every call
// carrying a profile id or query is checked against the dogfood profile before it is sent.
// It writes per-tool call counts, pass/fail, redacted errors and a verdict per group to
// Documents/ops/reports/shardbrowser-dogfood-<date>.md (appended per run). It logs no page
// contents, cookie values, tokens or fingerprints; the binary reads SHARDX_TOKEN itself.
//
//   node rust/mcp-record/dogfood.mjs [--bin path/to/shardx-mcp] [--group B1,C1,C2,C3,C4]
//                                    [--browser rust|node] [--out report.md] [--dry-run]
//
// --dry-run starts nothing: it builds every group's planned calls and asserts the minimum
// counts, full tool coverage, the group lists against tools.json / ported-browser-tools.json,
// and the safety rules (dogfood profile only, shardx_dogfood_* cookies, fixture-only mocks).

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "../..");
const PROFILE_NAME = "shardx-dogfood";
const COOKIE_PREFIX = "shardx_dogfood_";

// Tool lists per group, as in the plan (PR-B1, PR-C1 ... PR-C4) and ported-browser-tools.json.
const GROUPS = {
  B1: {
    min: 40,
    tools: [
      "browser_navigate", "browser_current_url", "browser_back", "browser_forward", "browser_reload",
      "browser_content", "browser_text", "browser_get_html", "browser_get_text", "browser_get_texts",
      "browser_get_attribute", "browser_input_value", "browser_exists", "browser_count", "browser_links",
      "browser_element_state", "browser_bounding_box", "browser_evaluate", "browser_frame_evaluate",
      "browser_frames", "browser_scroll_to_bottom",
    ],
  },
  C1: {
    min: 20,
    tools: [
      "browser_wait", "browser_wait_for_selector", "browser_wait_for_load", "browser_wait_for_url",
      "browser_wait_for_function", "browser_aria_snapshot", "devtools_context", "challenge_status",
      "wait_for_human_verification", "safe_open_url", "stop_profile",
    ],
  },
  C2: {
    min: 30,
    tools: [
      "browser_click", "browser_double_click", "browser_right_click", "browser_hover", "browser_fill",
      "browser_type", "browser_press", "browser_press_on", "browser_insert_text", "browser_focus",
      "browser_select_option", "browser_set_checkbox", "browser_scroll", "browser_mouse_click",
      "browser_drag", "browser_set_files",
    ],
  },
  C3: {
    min: 30,
    tools: [
      "browser_list_tabs", "browser_open_tab", "browser_switch_tab", "browser_close_tab",
      "browser_get_cookies", "browser_set_cookies", "browser_clear_cookies", "browser_local_storage",
      "browser_set_extra_headers", "browser_dialog", "browser_block_resources", "browser_mock",
      "browser_unmock", "browser_intercept", "browser_capture_start", "browser_capture_stop",
      "browser_wait_for_response", "browser_wait_for_download", "browser_set_network_conditions",
      "browser_screenshot", "browser_element_screenshot", "browser_set_viewport", "browser_pdf",
    ],
  },
  C4: {
    min: 15,
    tools: ["human_move", "human_click", "human_type", "human_fill", "human_release_pointer"],
  },
};

// The element each site is probed with (example.com's current page has no <h1>).
const SITE_SEL = { "example.com": "a", "en.wikipedia.org": "h1", "developer.mozilla.org": "h1" };
const SITES = [
  "https://example.com/",
  "https://en.wikipedia.org/wiki/Web_browser",
  "https://developer.mozilla.org/en-US/docs/Web/HTML",
];
const WIKI_SEARCH = 'input[name="search"]:visible';

// ---- args ----
const argv = process.argv.slice(2);
const opt = (name) => {
  const i = argv.indexOf(name);
  return i >= 0 ? argv[i + 1] : undefined;
};
const dryRun = argv.includes("--dry-run");
// --browser node runs the same checklist on the Node kill switch, to tell a Rust bug from engine behaviour.
const browserMode = opt("--browser") ?? "rust";
if (!["rust", "node"].includes(browserMode)) throw new Error("--browser must be rust or node");
const groupNames = (opt("--group") ?? "B1,C1,C2,C3,C4").split(",").map((g) => g.trim().toUpperCase());
for (const g of groupNames) if (!GROUPS[g]) throw new Error(`unknown group ${g}`);
const exe = process.platform === "win32" ? "shardx-mcp.exe" : "shardx-mcp";
const bin = path.resolve(
  opt("--bin") ?? process.env.SHARDX_MCP_BIN ?? path.join(os.homedir(), "dev", "tools", "mcp", "ShardBrowser", "mcp", exe),
);
const day = new Date().toLocaleDateString("sv-SE"); // local YYYY-MM-DD
const out = path.resolve(
  opt("--out") ?? path.join(os.homedir(), "Documents", "ops", "reports", `shardbrowser-dogfood-${day}.md`),
);

// ---- redaction ----
export function redact(s) {
  return String(s)
    .replace(/\x1b\[[0-9;]*m/g, "")
    .replace(/\b((?:https?|wss?):\/\/[^\s?#"'`<>]*)[?#][^\s"'`<>]*/g, "$1?<redacted>")
    .replace(/\bbearer\s+[^\s"',}]+/gi, "Bearer <redacted>")
    .replace(/\b(token|authorization)(["'\s:=]+)(?!Bearer\b)[^\s"',}]+/gi, "$1$2<redacted>")
    .replace(/\s+/g, " ")
    .slice(0, 300);
}

// ---- fixture ----
const PNG = Buffer.from(
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
  "base64",
);
const FIXTURE_HTML = `<!doctype html><meta charset=utf-8><title>shardx dogfood fixture</title>
<style>#src{width:80px;height:30px;background:#ccc}#drop{width:160px;height:60px;border:1px solid #888}.tall{height:2400px}</style>
<h1 id=h>Dogfood fixture</h1>
<input id=q name=q placeholder=search> <textarea id=ta></textarea>
<select id=sel><option value=a>Alpha</option><option value=b>Beta</option></select>
<input type=checkbox id=cb>
<button id=btn onclick="this.dataset.n=(+this.dataset.n||0)+1">Click</button>
<div id=dbl ondblclick="this.textContent='double'">dbl</div>
<div id=ctx oncontextmenu="event.preventDefault();this.textContent='context'">ctx</div>
<div id=hov onmouseover="this.textContent='hovered'">hover</div>
<input type=file id=file>
<div id=src draggable=true>drag</div><div id=drop>drop</div>
<button id=alert onclick="alert('dogfood')">alert</button>
<a id=dl href=/download.txt download>download</a> <a id=p2 href=/page2>page2</a>
<img id=img src=/img.png alt=px>
<iframe name=fx src=/frame width=200 height=60></iframe>
<div class=tall></div><div id=bottom>bottom</div>
<script>
const s = document.getElementById('src'), d = document.getElementById('drop');
let down = false;
s.addEventListener('mousedown', () => (down = true));
document.addEventListener('mouseup', (e) => { if (down && d.contains(e.target)) d.textContent = 'dropped'; down = false; });
d.addEventListener('dragover', (e) => e.preventDefault());
d.addEventListener('drop', (e) => { e.preventDefault(); d.textContent = 'dropped'; });
</script>`;

const fixtureState = { header: null, imgHits: 0 };
function startFixture() {
  const server = http.createServer((req, res) => {
    const url = new URL(req.url, "http://x");
    if (req.headers["x-shardx-dogfood"]) fixtureState.header = req.headers["x-shardx-dogfood"];
    const send = (type, body, extra = {}) => {
      res.writeHead(200, { "content-type": type, "cache-control": "no-store", ...extra });
      res.end(body);
    };
    switch (url.pathname) {
      case "/": return send("text/html; charset=utf-8", FIXTURE_HTML);
      case "/page2": return send("text/html", "<!doctype html><title>page2</title><h1>page2</h1>");
      case "/frame": return send("text/html", "<!doctype html><p id=fp>frame</p>");
      case "/img.png": fixtureState.imgHits++; return send("image/png", PNG);
      case "/api/data": return send("application/json", JSON.stringify({ ok: true }));
      case "/api/echo":
        return send("application/json", JSON.stringify({ intercepted: req.headers["x-dogfood-intercept"] ?? null }));
      case "/download.txt":
        return send("text/plain", "shardx dogfood download\n", { "content-disposition": 'attachment; filename="dogfood.txt"' });
      default:
        res.writeHead(404).end();
    }
  });
  return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

// ---- plans ----
// A step: { tool, args: object | (ctx) => object, check?: (text, json) => true | string,
// expectError?: RegExp }. Calls to tools outside the group are helpers (not counted).
// { waitStopped: true } polls (uncounted) until the Launcher no longer lists the profile as running.
const has = (needle) => (t) => t.includes(needle) || `missing ${JSON.stringify(needle)}`;
const evalJson = (body) => `(() => { const v = (() => { ${body} })(); return JSON.stringify(v); })()`;

function plans(ctx) {
  const P = ctx.profileId;
  const FIX = ctx.fixture;
  const p = (extra = {}) => ({ profile_id: P, ...extra });
  const nav = (url, extra = {}) => ({ tool: "browser_navigate", args: p({ url }), ...extra });
  const ev = (expression, extra = {}) => ({ tool: "browser_evaluate", args: p({ expression }), ...extra });

  const B1 = [];
  for (const site of SITES) {
    const host = new URL(site).host;
    const sel = SITE_SEL[host];
    B1.push(
      nav(site),
      { tool: "browser_current_url", args: p(), check: has(host) },
      { tool: "browser_get_text", args: p({ selector: sel }) },
      { tool: "browser_exists", args: p({ selector: sel }), check: has("true") },
      { tool: "browser_count", args: p({ selector: "a" }) },
      { tool: "browser_get_attribute", args: p({ selector: "html", name: "lang" }) },
      { tool: "browser_get_html", args: p({ selector: sel }) },
      { tool: "browser_get_texts", args: p({ selector: "p" }) },
      { tool: "browser_element_state", args: p({ selector: sel }) },
      { tool: "browser_bounding_box", args: p({ selector: sel }) },
      { tool: "browser_evaluate", args: p({ expression: "document.title" }) },
      { tool: "browser_links", args: p() },
      { tool: "browser_frames", args: p() },
      { tool: "browser_text", args: p() },
      { tool: "browser_content", args: p() },
      { tool: "browser_scroll_to_bottom", args: p() },
    );
  }
  B1.push(
    { tool: "browser_back", args: p() },
    { tool: "browser_current_url", args: p(), check: has("wikipedia.org") },
    { tool: "browser_forward", args: p() },
    { tool: "browser_current_url", args: p(), check: has("developer.mozilla.org") },
    { tool: "browser_reload", args: p() },
    nav(`${FIX}/`),
    { tool: "browser_input_value", args: p({ selector: "#q" }) },
    { tool: "browser_frames", args: p(), check: has("/frame") },
    { tool: "browser_frame_evaluate", args: p({ frame: "fx", expression: "document.getElementById('fp').textContent" }), check: has("frame") },
    { tool: "browser_frame_evaluate", args: p({ frame: "/frame", expression: "location.pathname" }), check: has("/frame") },
  );

  const q = { profile_query: PROFILE_NAME, exact: true };
  const lifecycle = (runningAfter) => (_t, j) =>
    j?.lifecycle?.running_after === runningAfter || `lifecycle.running_after != ${runningAfter}`;
  const C1 = [
    { tool: "safe_open_url", args: p({ url: SITES[0], keep_running: true, verification_timeout_ms: 15000 }), check: lifecycle(true) },
    { tool: "stop_profile", args: { id: P } },
    { waitStopped: true },
    { tool: "safe_open_url", args: p({ url: SITES[0], verification_timeout_ms: 15000 }), check: lifecycle(false) },
    { tool: "safe_open_url", args: { ...q, url: SITES[2], verification_timeout_ms: 15000 }, check: lifecycle(false) },
    { tool: "wait_for_human_verification", args: p({ timeout_ms: 5000 }), check: has("profile_not_running") },
    { tool: "safe_open_url", args: { ...q, url: SITES[1], keep_running: true, verification_timeout_ms: 15000 }, check: lifecycle(true) },
    { tool: "challenge_status", args: p() },
    { tool: "wait_for_human_verification", args: { ...q, timeout_ms: 5000 } },
    { tool: "devtools_context", args: p() },
    { tool: "browser_wait", args: p({ ms: 300 }) },
    { tool: "browser_wait_for_load", args: p({ state: "load" }) },
    { tool: "browser_wait_for_load", args: p({ state: "domcontentloaded" }) },
    { tool: "browser_wait_for_load", args: p({ state: "networkidle" }) },
    { tool: "browser_wait_for_selector", args: p({ selector: "h1", state: "visible" }) },
    { tool: "browser_wait_for_selector", args: p({ selector: "#shardx-dogfood-absent", state: "detached", timeout_ms: 2000 }) },
    { tool: "browser_wait_for_url", args: p({ url: "**/wiki/**", timeout_ms: 10000 }) },
    { tool: "browser_wait_for_function", args: p({ expression: "document.readyState === 'complete'", timeout_ms: 10000 }) },
    { tool: "browser_aria_snapshot", args: p() },
    { tool: "browser_aria_snapshot", args: p({ selector: "h1" }) },
    nav(SITES[0]),
    { tool: "browser_wait_for_url", args: p({ url: "https://example.com/**", timeout_ms: 10000 }) },
    { tool: "challenge_status", args: { ...q } },
    { tool: "browser_wait_for_selector", args: p({ selector: "a" }) },
    { tool: "browser_wait_for_function", args: p({ expression: "!!document.querySelector('a')" }) },
    { tool: "browser_aria_snapshot", args: p({ selector: "body" }) },
    { tool: "browser_wait", args: p({ ms: 100 }) },
    { tool: "stop_profile", args: { id: P } },
    { waitStopped: true },
  ];

  const C2 = [
    nav(`${FIX}/`),
    { tool: "browser_click", args: p({ selector: "#btn" }) },
    { tool: "browser_click", args: p({ selector: "#btn" }) },
    { tool: "browser_double_click", args: p({ selector: "#dbl" }) },
    { tool: "browser_right_click", args: p({ selector: "#ctx" }) },
    { tool: "browser_hover", args: p({ selector: "#hov" }) },
    { tool: "browser_fill", args: p({ selector: "#q", text: "dogfood" }) },
    { tool: "browser_fill", args: p({ selector: "#ta", text: "text area" }) },
    { tool: "browser_type", args: p({ selector: "#q", text: " typed", delay_ms: 10 }) },
    { tool: "browser_focus", args: p({ selector: "#q" }) },
    { tool: "browser_press", args: p({ key: "End" }) },
    { tool: "browser_press", args: p({ key: "Control+A" }) },
    { tool: "browser_insert_text", args: p({ text: "inserted" }) },
    { tool: "browser_press_on", args: p({ selector: "#q", key: "Backspace" }) },
    { tool: "browser_press_on", args: p({ selector: "#ta", key: "End" }) },
    { tool: "browser_select_option", args: p({ selector: "#sel", value: "b" }) },
    { tool: "browser_select_option", args: p({ selector: "#sel", value: "Alpha", by: "label" }) },
    { tool: "browser_select_option", args: p({ selector: "#sel", value: "b" }) },
    { tool: "browser_set_checkbox", args: p({ selector: "#cb", checked: true }) },
    { tool: "browser_set_checkbox", args: p({ selector: "#cb", checked: false }) },
    { tool: "browser_set_checkbox", args: p({ selector: "#cb", checked: true }) },
    { tool: "browser_scroll", args: p({ dy: 400 }) },
    { tool: "browser_scroll", args: p({ selector: "#bottom" }) },
    { tool: "browser_scroll", args: p({ dy: -5000 }) },
    // A wheel scroll is smooth and returns before it ends (Node too); let it settle before measuring.
    { tool: "browser_wait", args: p({ ms: 1000 }) },
    { tool: "browser_bounding_box", args: p({ selector: "#btn" }), save: "btnBox" },
    {
      tool: "browser_mouse_click",
      args: (c) => p({ x: Math.round(c.btnBox.x + c.btnBox.width / 2), y: Math.round(c.btnBox.y + c.btnBox.height / 2) }),
    },
    { tool: "browser_drag", args: p({ from: "#src", to: "#drop" }) },
    { tool: "browser_set_files", args: p({ selector: "#file", paths: [ctx.uploadFile] }) },
    ev(
      evalJson(`const $ = (s) => document.querySelector(s); return { n: +$('#btn').dataset.n, dbl: $('#dbl').textContent,
        ctx: $('#ctx').textContent, hov: $('#hov').textContent, q: $('#q').value, sel: $('#sel').value,
        cb: $('#cb').checked, files: $('#file').files.length, drop: $('#drop').textContent };`),
      {
        check: (_t, j) => {
          const s = typeof j === "string" ? JSON.parse(j) : j;
          const want = { n: 3, dbl: "double", ctx: "context", hov: "hovered", q: "inserte", sel: "b", cb: true, files: 1, drop: "dropped" };
          const bad = Object.entries(want).filter(([k, v]) => s?.[k] !== v).map(([k]) => `${k}=${JSON.stringify(s?.[k])}`);
          return bad.length === 0 || `fixture state wrong: ${bad.join(", ")}`;
        },
      },
    ),
    nav(SITES[1]),
    { tool: "browser_focus", args: p({ selector: WIKI_SEARCH }) },
    { tool: "browser_fill", args: p({ selector: WIKI_SEARCH, text: "Chromium" }) },
    { tool: "browser_type", args: p({ selector: WIKI_SEARCH, text: " engine", delay_ms: 20 }) },
    { tool: "browser_press", args: p({ key: "Control+A" }) },
    { tool: "browser_insert_text", args: p({ text: "Firefox" }) },
    { tool: "browser_press_on", args: p({ selector: WIKI_SEARCH, key: "Escape" }) },
    { tool: "browser_hover", args: p({ selector: WIKI_SEARCH }) },
    { tool: "browser_click", args: p({ selector: WIKI_SEARCH }) },
    { tool: "browser_fill", args: p({ selector: WIKI_SEARCH, text: "" }) },
  ];

  const cookie = (n) => ({ name: `${COOKIE_PREFIX}${n}`, value: "1", url: `${FIX}/` });
  const noDogfoodCookie = (t) => !t.includes(COOKIE_PREFIX) || "dogfood cookie still present";
  const C3 = [
    nav(`${FIX}/`),
    { tool: "browser_list_tabs", args: p() },
    { tool: "browser_open_tab", args: p({ url: `${FIX}/page2` }) },
    { tool: "browser_list_tabs", args: p(), check: has("/page2") },
    { tool: "browser_switch_tab", args: p({ index: 0 }) },
    { tool: "browser_list_tabs", args: p() },
    { tool: "browser_close_tab", args: p({ index: 1 }) },
    { tool: "browser_list_tabs", args: p() },
    nav(`${FIX}/`),
    { tool: "browser_set_cookies", args: p({ cookies: [cookie("a"), cookie("b")] }) },
    { tool: "browser_get_cookies", args: p(), check: has(`${COOKIE_PREFIX}a`) },
    { tool: "browser_set_cookies", args: p({ cookies: [cookie("c")] }) },
    { tool: "browser_get_cookies", args: p(), check: has(`${COOKIE_PREFIX}c`) },
    // shortcut: clear_cookies wipes the whole (dedicated, throwaway) profile context, not just shardx_dogfood_*.
    { tool: "browser_clear_cookies", args: p() },
    { tool: "browser_get_cookies", args: p(), check: noDogfoodCookie },
    { tool: "browser_local_storage", args: p({ action: "set", key: `${COOKIE_PREFIX}k`, value: "v" }) },
    { tool: "browser_local_storage", args: p({ action: "get", key: `${COOKIE_PREFIX}k` }), check: has("v") },
    { tool: "browser_local_storage", args: p({ action: "remove", key: `${COOKIE_PREFIX}k` }) },
    { tool: "browser_local_storage", args: p({ action: "set", key: `${COOKIE_PREFIX}k2`, value: "w" }) },
    { tool: "browser_local_storage", args: p({ action: "clear" }) },
    { tool: "browser_local_storage", args: p({ action: "get", key: `${COOKIE_PREFIX}k2` }) },
    { tool: "browser_set_extra_headers", args: p({ headers: { "X-Shardx-Dogfood": "1" } }) },
    nav(`${FIX}/`, { check: () => fixtureState.header === "1" || "extra header not received" }),
    { tool: "browser_set_extra_headers", args: p({ headers: {} }) },
    { tool: "browser_dialog", args: p({ action: "accept" }) },
    { tool: "browser_click", args: p({ selector: "#alert" }) },
    { tool: "browser_dialog", args: p({ action: "dismiss" }) },
    { tool: "browser_click", args: p({ selector: "#alert" }) },
    { tool: "browser_dialog", args: p({ action: "off" }) },
    { tool: "browser_block_resources", args: p({ types: ["image"] }), before: () => (fixtureState.imgHits = 0) },
    nav(`${FIX}/`, { check: () => fixtureState.imgHits === 0 || "image not blocked" }),
    { tool: "browser_block_resources", args: p({ types: [] }) },
    { tool: "browser_mock", args: p({ url_pattern: `${FIX}/api/data`, status: 200, body: '{"mocked":true}', content_type: "application/json" }) },
    ev("fetch('/api/data').then((r) => r.text())", { check: has("mocked") }),
    { tool: "browser_unmock", args: p({ url_pattern: `${FIX}/api/data` }) },
    ev("fetch('/api/data').then((r) => r.text())", { check: (t) => !t.includes("mocked") || "mock not removed" }),
    { tool: "browser_intercept", args: p({ url_pattern: `${FIX}/api/echo`, headers: { "x-dogfood-intercept": "yes" } }) },
    ev("fetch('/api/echo').then((r) => r.text())", { check: has("yes") }),
    { tool: "browser_unmock", args: p() },
    { tool: "browser_intercept", args: p({ url_pattern: `${FIX}/api/data`, abort: true }) },
    ev("fetch('/api/data').then(() => 'loaded', () => 'aborted')", { check: has("aborted") }),
    { tool: "browser_unmock", args: p() },
    { tool: "browser_capture_start", args: p() },
    // The log takes a request once its body has loaded (Network.loadingFinished, Playwright's
    // requestfinished), which can land after fetch() resolves on the headers: read the body, then
    // give the event time to reach the server before stopping.
    ev("fetch('/api/data').then((r) => r.text()).then(() => new Promise((ok) => setTimeout(ok, 500, 'read')))"),
    { tool: "browser_capture_stop", args: p(), check: has("/api/data") },
    ev("setTimeout(() => fetch('/api/data'), 300); 'scheduled'"),
    { tool: "browser_wait_for_response", args: p({ url_pattern: "**/api/data", timeout_ms: 10000 }) },
    ev("setTimeout(() => fetch('/api/echo'), 300); 'scheduled'"),
    { tool: "browser_wait_for_response", args: p({ url_pattern: `${FIX}/api/echo`, timeout_ms: 10000 }) },
    ev("setTimeout(() => document.getElementById('dl').click(), 300); 'scheduled'"),
    { tool: "browser_wait_for_download", args: p({ dir: ctx.downloadDir, timeout_ms: 15000 }), check: has("dogfood") },
    { tool: "browser_set_network_conditions", args: p({ latency_ms: 20 }) },
    { tool: "browser_set_network_conditions", args: p({ offline: true }) },
    nav(`${FIX}/page2`, { expectError: /ERR_INTERNET_DISCONNECTED/ }),
    { tool: "browser_set_network_conditions", args: p({ offline: false, latency_ms: 0 }) },
    nav(`${FIX}/`),
    { tool: "browser_screenshot", args: p() },
    { tool: "browser_screenshot", args: p({ full_page: true }) },
    { tool: "browser_element_screenshot", args: p({ selector: "#h" }) },
    { tool: "browser_element_screenshot", args: p({ selector: "#btn" }) },
    { tool: "browser_set_viewport", args: p({ width: 1280, height: 800 }) },
    { tool: "browser_set_viewport", args: p({ width: 1366, height: 768 }) },
    { tool: "browser_pdf", args: p() },
  ];

  const C4 = [
    nav(`${FIX}/`),
    { tool: "human_move", args: p({ selector: "#btn" }) },
    { tool: "human_click", args: p({ selector: "#btn" }) },
    { tool: "human_move", args: p({ x: 120, y: 120 }) },
    { tool: "human_click", args: p({ selector: "#q" }) },
    { tool: "human_type", args: p({ text: "dogfood" }) },
    { tool: "human_fill", args: p({ selector: "#q", text: "human fill" }) },
    { tool: "human_fill", args: p({ selector: "#ta", text: "area", clear: true }) },
    { tool: "human_release_pointer", args: p() },
    { tool: "human_move", args: p({ selector: "#hov" }) },
    { tool: "human_click", args: p({ selector: "#cb" }) },
    { tool: "human_release_pointer", args: p() },
    { tool: "human_click", args: p({ selector: "#dbl", click_count: 2 }) },
    { tool: "human_click", args: p({ selector: "#q" }) },
    { tool: "human_type", args: p({ text: " x", allow_typos: false }) },
    { tool: "human_fill", args: p({ selector: "#q", text: "again", clear: true, allow_typos: false }) },
    { tool: "human_move", args: p({ selector: "#ctx", offset_x: 2, offset_y: 2 }) },
    { tool: "human_click", args: p({ selector: "#ctx", button: "right" }) },
    { tool: "human_release_pointer", args: p() },
    ev(
      evalJson(`const $ = (s) => document.querySelector(s); return { n: +$('#btn').dataset.n, q: $('#q').value,
        ta: $('#ta').value, cb: $('#cb').checked, hov: $('#hov').textContent, dbl: $('#dbl').textContent, ctx: $('#ctx').textContent };`),
      {
        check: (_t, j) => {
          const s = typeof j === "string" ? JSON.parse(j) : j;
          const want = { n: 1, q: "again", ta: "area", cb: true, hov: "hovered", dbl: "double", ctx: "context" };
          const bad = Object.entries(want).filter(([k, v]) => s?.[k] !== v).map(([k]) => `${k}=${JSON.stringify(s?.[k])}`);
          return bad.length === 0 || `fixture state wrong: ${bad.join(", ")}`;
        },
      },
    ),
  ];

  return { B1, C1, C2, C3, C4 };
}

// ---- self-check (dry run and before every real run) ----
function selfCheck(ctx) {
  const frozen = JSON.parse(fs.readFileSync(path.join(repo, "rust/app/tools.json"), "utf8")).map((t) => t.tool.name);
  const ported = new Set(JSON.parse(fs.readFileSync(path.join(repo, "rust/app/ported-browser-tools.json"), "utf8")));
  const all = Object.values(GROUPS).flatMap((g) => g.tools);
  assert.equal(new Set(all).size, all.length, "a tool is in two groups");
  assert.equal(all.length, 76, "76 browser tools across B1..C4");
  for (const t of all) assert.ok(frozen.includes(t), `${t} not in tools.json`);
  for (const t of ported) assert.ok(all.includes(t), `ported ${t} is in no group`);
  const built = plans(ctx);
  const rows = [];
  for (const [g, { min, tools }] of Object.entries(GROUPS)) {
    const steps = built[g];
    const counted = steps.filter((s) => tools.includes(s.tool));
    const missing = tools.filter((t) => !counted.some((s) => s.tool === t));
    assert.ok(counted.length >= min, `${g}: ${counted.length} calls < ${min}`);
    assert.deepEqual(missing, [], `${g}: tools not covered`);
    for (const s of steps) {
      if (!s.tool) continue;
      const a = typeof s.args === "function" ? s.args({ btnBox: { x: 0, y: 0, width: 0, height: 0 } }) : s.args;
      guard(ctx, s.tool, a);
    }
    rows.push({ g, counted: counted.length, min, helpers: steps.filter((s) => s.tool && !tools.includes(s.tool)).length, ported: tools.every((t) => ported.has(t)) });
  }
  for (const [input, want] of [
    ["GET https://a.example/x?token=abc#f failed", "GET https://a.example/x?<redacted> failed"],
    ["Authorization: Bearer abc.def", "Authorization: Bearer <redacted>"],
    ['{"token":"abc"}', '{"token":"<redacted>"}'],
    ["no url here", "no url here"],
  ])
    assert.equal(redact(input), want, `redact ${input}`);
  for (const [tool, a] of [
    ["browser_navigate", { profile_id: "other", url: "https://example.com/" }],
    ["stop_profile", { id: "other" }],
    ["safe_open_url", { profile_query: PROFILE_NAME, url: "https://example.com/" }],
    ["browser_set_cookies", { profile_id: ctx.profileId, cookies: [{ name: "sid", value: "1" }] }],
    ["browser_mock", { profile_id: ctx.profileId, url_pattern: "https://example.com/**" }],
    ["browser_navigate", { url: "https://example.com/" }],
  ])
    assert.throws(() => guard(ctx, tool, a), undefined, `guard lets ${tool} through`);
  return rows;
}

// Refuses any call that could reach a profile other than the dogfood one.
function guard(ctx, tool, a = {}) {
  if ("profile_id" in a && a.profile_id !== ctx.profileId) throw new Error(`${tool}: profile_id is not the dogfood profile`);
  if ("id" in a && a.id !== ctx.profileId) throw new Error(`${tool}: id is not the dogfood profile`);
  if ("profile_query" in a && !(a.profile_query === PROFILE_NAME && a.exact === true))
    throw new Error(`${tool}: profile_query must be "${PROFILE_NAME}" with exact:true`);
  if (["stop_profile", "start_profile"].includes(tool) && a.id !== ctx.profileId) throw new Error(`${tool}: needs the dogfood id`);
  const usesProfile = "profile_id" in a || "id" in a || "profile_query" in a;
  if (!usesProfile && !["find_profile_by_name", "create_profile", "list_running", "health_check"].includes(tool))
    throw new Error(`${tool}: call carries no dogfood profile`);
  for (const c of a.cookies ?? []) if (!c.name?.startsWith(COOKIE_PREFIX)) throw new Error(`${tool}: cookie ${c.name} not ${COOKIE_PREFIX}*`);
  for (const k of ["url_pattern"]) {
    if (a[k] && ["browser_mock", "browser_intercept"].includes(tool) && !a[k].startsWith(ctx.fixture))
      throw new Error(`${tool}: ${k} outside the fixture`);
  }
}

// ---- run ----
const dryCtx = { profileId: "<dogfood-id>", fixture: "http://127.0.0.1:1", uploadFile: "/tmp/upload.txt", downloadDir: "/tmp/dl" };
const rows = selfCheck(dryCtx);
if (dryRun) {
  const built = plans(dryCtx);
  for (const r of rows) {
    if (!groupNames.includes(r.g)) continue;
    const per = {};
    for (const s of built[r.g]) if (GROUPS[r.g].tools.includes(s.tool)) per[s.tool] = (per[s.tool] ?? 0) + 1;
    console.log(`${r.g}: ${r.counted} calls (min ${r.min}), ${r.helpers} helper calls, ${Object.keys(per).length}/${GROUPS[r.g].tools.length} tools, ported on this branch: ${r.ported ? "yes" : "no"}`);
    console.log(`  ${Object.entries(per).map(([t, n]) => `${t}=${n}`).join(" ")}`);
  }
  console.log("dry run: self-check passed");
  process.exit(0);
}

if (!fs.existsSync(bin)) throw new Error(`missing binary ${bin} (use --bin)`);
const sdk = (p) => import(new URL(`../../mcp/node_modules/@modelcontextprotocol/sdk/dist/esm/${p}`, import.meta.url));
const { Client } = await sdk("client/index.js");
const { StdioClientTransport } = await sdk("client/stdio.js");

const fixtureServer = await startFixture();
const scratch = fs.mkdtempSync(path.join(os.tmpdir(), "shardx-dogfood-"));
const uploadFile = path.join(scratch, "upload.txt");
fs.writeFileSync(uploadFile, "shardx dogfood upload\n");
const downloadDir = path.join(scratch, "downloads");
fs.mkdirSync(downloadDir);
const ctx = { profileId: null, fixture: `http://127.0.0.1:${fixtureServer.address().port}`, uploadFile, downloadDir };

const env = { ...process.env, SHARDX_MCP_BROWSER: browserMode };
const client = new Client({ name: "shardx-dogfood", version: "1.0.0" });
await client.connect(new StdioClientTransport({ command: bin, args: [], env, cwd: repo, stderr: "ignore" }));

async function call(tool, args) {
  guard(ctx, tool, args);
  const r = await client.callTool({ name: tool, arguments: args }, undefined, { timeout: 180000 });
  const text = r.content?.find((c) => c.type === "text")?.text ?? "";
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {}
  return { ok: !r.isError, text, json };
}

// Finds or creates the dogfood profile by exact name; never anything else.
async function resolveProfile() {
  const found = await call("find_profile_by_name", { query: PROFILE_NAME, exact: true, limit: 5 });
  if (!found.ok) throw new Error(`find_profile_by_name failed: ${redact(found.text)}`);
  const matches = (found.json ?? []).filter((x) => x.name === PROFILE_NAME);
  if (matches.length > 1) throw new Error(`${matches.length} profiles named ${PROFILE_NAME}; refusing`);
  let profile = matches[0];
  if (!profile) {
    const created = await call("create_profile", { name: PROFILE_NAME, notes: "ShardX MCP Rust port dogfood (PR-C5)" });
    if (!created.ok) throw new Error(`create_profile failed: ${redact(created.text)}`);
    profile = created.json?.profile ?? created.json;
    console.log(`created profile ${PROFILE_NAME}`);
  }
  if (profile?.name !== PROFILE_NAME || !profile.id) throw new Error("resolved profile is not shardx-dogfood; refusing");
  ctx.profileId = profile.id;
}

const started = new Date();
const results = {};
let interrupted = false;
process.on("SIGINT", () => (interrupted = true));
let built;
try {
  await resolveProfile();
  built = plans(ctx);
  for (const g of groupNames) {
    const tools = GROUPS[g].tools;
    const res = (results[g] = { perTool: Object.fromEntries(tools.map((t) => [t, { calls: 0, pass: 0, fail: 0 }])), helperFail: 0, errors: [] });
    const state = {};
    for (const [i, step] of built[g].entries()) {
      if (interrupted) throw new Error("interrupted");
      if (step.waitStopped) {
        // stop_profile answers before the engine exits; until then /running still lists the old CDP port.
        const t0 = Date.now();
        let stopped = false;
        while (!stopped && Date.now() - t0 < 30000) {
          const r = await call("wait_for_human_verification", { profile_id: ctx.profileId, timeout_ms: 1000 }).catch(() => null);
          stopped = r?.json?.running === false;
          if (!stopped) await new Promise((resolve) => setTimeout(resolve, 500));
        }
        if (!stopped) {
          res.helperFail++;
          res.errors.push({ step: i + 1, tool: "(wait for stop)", helper: true, error: "profile still running 30 s after stop_profile" });
        }
        console.log(`${g} ${String(i + 1).padStart(2)} ${stopped ? "ok  " : "FAIL"} (wait for stop, ${Date.now() - t0} ms)`);
        continue;
      }
      step.before?.();
      let ok;
      let why = "";
      try {
        const args = typeof step.args === "function" ? step.args(state) : step.args;
        const r = await call(step.tool, args);
        if (step.expectError) {
          ok = !r.ok && step.expectError.test(r.text);
          why = ok ? "" : `expected error ${step.expectError}, got ${r.ok ? "success" : r.text}`;
        } else if (!r.ok) {
          ok = false;
          why = r.text;
        } else {
          const c = step.check ? step.check(r.text, r.json) : true;
          ok = c === true;
          why = ok ? "" : `check: ${c}`;
          if (step.save) state[step.save] = r.json;
        }
      } catch (e) {
        ok = false;
        why = e.message;
      }
      const counted = tools.includes(step.tool);
      if (counted) {
        const t = res.perTool[step.tool];
        t.calls++;
        ok ? t.pass++ : t.fail++;
      } else if (!ok) res.helperFail++;
      if (!ok) res.errors.push({ step: i + 1, tool: step.tool, helper: !counted, error: redact(why) });
      console.log(`${g} ${String(i + 1).padStart(2)} ${ok ? "ok  " : "FAIL"} ${step.tool}${counted ? "" : " (helper)"}`);
    }
  }
} finally {
  // Only the dogfood profile, by id; it may already be stopped.
  if (ctx.profileId) {
    const stop = await call("stop_profile", { id: ctx.profileId }).catch((e) => ({ ok: false, text: e.message }));
    console.log(`cleanup stop_profile: ${stop.ok ? "ok" : redact(stop.text)}`);
  }
  await client.close().catch(() => {});
  fixtureServer.close();
  fs.rmSync(scratch, { recursive: true, force: true });
  writeReport();
}

function writeReport() {
  let head = "";
  try {
    head = execFileSync("git", ["-C", repo, "rev-parse", "--short", "HEAD"], { encoding: "utf8" }).trim();
  } catch {}
  const lines = [
    `## Run ${started.toLocaleString("sv-SE")} local (groups ${groupNames.join(",")})`,
    "",
    `- Binary: \`${path.basename(bin)}\` from \`${path.dirname(bin).replace(os.homedir(), "~")}\`, repo HEAD ${head || "?"}, SHARDX_MCP_BROWSER=${browserMode}`,
    `- Profile: \`${PROFILE_NAME}\` (id ${String(ctx.profileId).slice(0, 8)}...), fixture on 127.0.0.1, sites: ${SITES.map((s) => new URL(s).host).join(", ")}`,
    `- Duration: ${Math.round((Date.now() - started) / 1000)} s`,
    "",
  ];
  for (const g of groupNames) {
    const res = results[g];
    if (!res) {
      lines.push(`### ${g}: not run`, "");
      continue;
    }
    const per = Object.entries(res.perTool);
    const calls = per.reduce((n, [, t]) => n + t.calls, 0);
    const uncovered = per.filter(([, t]) => t.pass === 0).map(([n]) => n);
    const pass = calls >= GROUPS[g].min && uncovered.length === 0 && res.errors.length === 0;
    if (!pass) process.exitCode = 1;
    lines.push(
      `### ${g}: ${pass ? "PASS" : "FAIL"} (${calls} calls, min ${GROUPS[g].min}; ${res.errors.length} errors)`,
      "",
      "| Tool | Calls | Pass | Fail |",
      "|---|---:|---:|---:|",
      ...per.map(([n, t]) => `| ${n} | ${t.calls} | ${t.pass} | ${t.fail} |`),
      "",
    );
    if (uncovered.length) lines.push(`Tools without a passing call: ${uncovered.join(", ")}`, "");
    if (res.errors.length) {
      lines.push("Errors (unexplained until triaged):", "");
      for (const e of res.errors) lines.push(`- step ${e.step} \`${e.tool}\`${e.helper ? " (helper)" : ""}: ${e.error}`);
      lines.push("");
    }
  }
  const exists = fs.existsSync(out);
  fs.mkdirSync(path.dirname(out), { recursive: true });
  fs.appendFileSync(
    out,
    (exists ? "\n" : `# ShardBrowser MCP dogfood ${day}\n\nScripted dogfood (plan PR-C5, QO7 phase 1) by \`rust/mcp-record/dogfood.mjs\`. No page contents, cookies, tokens or fingerprints are logged; URL query strings are redacted.\n\n`) +
      lines.join("\n"),
  );
  console.log(`report: ${out}`);
}

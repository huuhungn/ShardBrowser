// Drives the built launcher in its real WebView2 window over CDP and fails when its content
// security policy breaks it. When connect-src is wrong, Tauri falls back to postMessage and the
// app still looks fine, so neither the build nor the browser tests notice.
// Usage (CI only, Windows): node scripts/check-real-webview.mjs <launcher.exe>
import { execFileSync, spawn } from "node:child_process";
import { basename } from "node:path";
import { setTimeout as sleep } from "node:timers/promises";
import { chromium } from "@playwright/test";

if (process.env.RUNNER_ENVIRONMENT !== "github-hosted") throw new Error("CI only: this writes a machine policy and creates profiles in the user's launcher data");

const [exe] = process.argv.slice(2);
// The runner is elevated, where WebView2 may ignore its environment variables; the policy always applies.
execFileSync("reg", ["add", String.raw`HKLM\SOFTWARE\Policies\Microsoft\Edge\WebView2\AdditionalBrowserArguments`,
  "/v", basename(exe), "/t", "REG_SZ", "/d", "--remote-debugging-port=9222", "/f"]);
const app = spawn(exe, [], { stdio: "inherit" });
app.on("exit", (code) => console.log(`launcher exited with ${code}`));

const until = async (what, seconds, probe) => {
  for (const end = Date.now() + seconds * 1000; Date.now() < end; await sleep(250)) {
    const value = await probe();
    if (value) return value;
  }
  throw new Error(`timed out after ${seconds} s: ${what}`);
};
const equal = (what, got, want) => {
  if (JSON.stringify(got) !== JSON.stringify(want)) throw new Error(`${what}: got ${JSON.stringify(got)}, want ${JSON.stringify(want)}`);
};

// Everything that must never happen, from every window, in order.
const events = [];
const note = (kind, url, text) => {
  events.push({ kind, text });
  console.log(`  ! ${kind} at ${url}: ${text.slice(0, 300)}`);
};
// Not Tauri's own "IPC custom protocol failed" warning: a reload that aborts a call logs it too.
const badText = (type, text) => type === "error" || /content security policy/i.test(text);

let failed = 0;
const check = async (name, run) => {
  const from = events.length;
  try {
    // Longer than the engine download may take. A page call has no timeout of its own.
    const detail = await Promise.race([run(), sleep(330_000).then(() => { throw new Error("no answer in 330 s"); })]);
    await sleep(400);
    equal("console errors and violations", events.slice(from).map((e) => `${e.kind}: ${e.text.slice(0, 160)}`), []);
    console.log(`PASS ${name}${detail ? ` (${detail})` : ""}`);
  } catch (error) {
    failed++;
    console.log(`FAIL ${name}: ${String(error.message ?? error).slice(0, 1200)}`);
  }
};

try {
  const version = await until("CDP endpoint", 60, () => fetch("http://127.0.0.1:9222/json/version").then((r) => r.json(), () => null));
  console.log(`webview: ${version.Browser}`);
  const browser = await chromium.connectOverCDP("http://127.0.0.1:9222");
  const context = browser.contexts()[0];
  const page = await until("main window", 30, () => context.pages().find((p) => /tauri/.test(p.url())));
  page.setDefaultTimeout(15_000);

  // The log domain replays what the first load printed before this script attached.
  const cdp = await context.newCDPSession(page);
  cdp.on("Log.entryAdded", ({ entry }) => {
    if (badText(entry.level, entry.text)) note("log", entry.url ?? "", entry.text);
  });
  await cdp.send("Log.enable");

  const painted = [];
  await context.exposeBinding("__violation", (_, url, text) => note("violation", url, text));
  await context.exposeBinding("__painted", (_, url) => void painted.push(url));
  await context.addInitScript(() => {
    if (location.hostname !== "tauri.localhost") return;
    localStorage.setItem("shardx-star-prompt", "done"); // its dialog covers the sidebar
    document.addEventListener("securitypolicyviolation", (e) =>
      window.__violation(location.href, `${e.violatedDirective} ${e.blockedURI}`));
    const observer = new MutationObserver(() => {
      if (!document.querySelector("#root > *")) return;
      observer.disconnect();
      window.__painted(location.href);
    });
    observer.observe(document, { childList: true, subtree: true });
  });
  context.on("console", (m) => { if (badText(m.type(), m.text())) note(`console.${m.type()}`, m.page()?.url() ?? "", m.text()); });
  context.on("weberror", (e) => note("exception", e.page()?.url() ?? "", String(e.error())));
  const answered = new Set();
  context.on("response", (r) => {
    const url = new URL(r.url());
    if (url.host === "ipc.localhost" && r.ok()) answered.add(url.pathname.slice(1));
  });

  const nav = page.locator("aside nav button");
  const heading = page.locator("main h1, main h2").first();
  const invoke = (command, args) => page.evaluate(([c, a]) => window.__TAURI_INTERNALS__.invoke(c, a), [command, args]);

  await check("first start: the engine installs and the app appears", async () => {
    await nav.first().waitFor({ timeout: 300_000 });
  });

  await check("the page paints on the origin of the app", async () => {
    const response = await page.reload();
    await heading.waitFor();
    console.log(`  policy: ${response.headers()["content-security-policy"]}`);
    equal("origin", new URL(page.url()).origin, "http://tauri.localhost");
    equal("window", await page.evaluate(() => document.visibilityState), "visible");
  });

  await check("commands answer over the ipc protocol, not the postMessage fallback", async () => {
    const commands = ["api_info", "host_platform", "settings_get", "profile_list", "fingerprint_list", "process_list"];
    answered.clear();
    for (const command of commands) {
      if (await invoke(command) == null) throw new Error(`${command} answered nothing`);
    }
    await sleep(400);
    equal("commands with no ipc.localhost response", commands.filter((c) => !answered.has(c)), []);
  });

  await check("every sidebar page opens", async () => {
    const count = await nav.count();
    if (!count) throw new Error("the sidebar is empty");
    for (let i = 0; i < count; i++) {
      await nav.nth(i).click();
      equal("current page", await nav.nth(i).getAttribute("aria-current"), "page");
      await heading.waitFor();
      await sleep(700);
    }
    return `${count} pages`;
  });

  // The addresses are reserved for documentation: nothing here connects to them.
  await check("pasted proxies are read and saved", async () => {
    await nav.filter({ hasText: "Proxies" }).click();
    await page.getByRole("button", { name: "New proxy" }).first().click();
    const dialog = page.getByRole("dialog", { name: "Bulk import proxies" });
    await dialog.getByRole("textbox", { name: "Paste one proxy per line" }).fill([
      "curl -x 192.0.2.1:8080 \\",
      "  -U \"user:p@ss:1\" https://example.com",
      "192.0.2.2:10001-10003:user:pass",
      "socks5h://user:pass@192.0.2.3:1080",
      "http://user:pass@[2001:db8::1]:3128",
      "[2001:db8::2]:3129",
      "not a proxy",
    ].join("\n"));
    await dialog.getByRole("button", { name: "Parse" }).click();
    equal("note on skipped lines", await dialog.getByRole("status").textContent(), "Lines left out: 7");
    await dialog.getByRole("button", { name: "Import 7" }).click();
    await dialog.waitFor({ state: "hidden" });
    const saved = (await invoke("proxy_list")).map((p) => [p.kind, p.host, p.port, p.username, p.password].join(" "));
    equal("saved proxies", saved.sort(), [
      "http 192.0.2.1 8080 user p@ss:1",
      "http [2001:db8::1] 3128 user pass",
      "socks5 192.0.2.2 10001 user pass",
      "socks5 192.0.2.2 10002 user pass",
      "socks5 192.0.2.2 10003 user pass",
      "socks5 192.0.2.3 1080 user pass",
      "socks5 [2001:db8::2] 3129  ",
    ]);
    return "7 proxies";
  });

  await check("the helper window loads", async () => {
    // It closes itself at once: no browser has a form to fill.
    await invoke("helper_show", { profile: "none" });
    return until("helper window paint", 20, () => painted.find((u) => u.includes("helperPanel=")));
  });

  await check("the sync window loads", async () => {
    const library = await invoke("fingerprint_list");
    const profileIds = [];
    for (const { id } of library.filter((entry) => /win/i.test(entry.platform)).slice(0, 2)) {
      profileIds.push((await invoke("profile_create_from_template", { templateId: id })).id);
    }
    await invoke("sync_launch", { profileIds, group: null });
    return until("sync window paint", 30, () => painted.find((u) => u.includes("syncPanel=")));
  });

  // Also covers what the first load logged before the first check began.
  await check("no error or violation in the whole run", async () => {
    equal("errors and violations", events.map((e) => `${e.kind}: ${e.text.slice(0, 160)}`), []);
  });

  // Last, because this one breaks the policy on purpose.
  const before = events.length;
  const ran = await page.evaluate(() => {
    const script = document.createElement("script");
    script.textContent = "window.ran = true";
    document.head.append(script);
    return window.ran === true;
  });
  await sleep(500);
  const refused = !ran && events.slice(before).some((e) => e.kind === "violation" && e.text.startsWith("script-src"));
  if (!refused) failed++;
  console.log(`${refused ? "PASS" : "FAIL"} an injected inline script is refused`);
} catch (error) {
  failed++;
  console.log(`FAIL the check itself: ${error.stack}`);
}
console.log(failed ? `${failed} checks failed` : "all checks passed");
app.kill();
process.exit(failed ? 1 : 0);

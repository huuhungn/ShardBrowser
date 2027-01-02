// A desktop profile never goes to the engine without Chrome's network voices.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Browser } from "../dist/browser.js";
import { Profile } from "../dist/profile.js";
import { CHROMIUM_VERSION } from "../dist/runtime.js";
import { settleVoices } from "../dist/voices.js";

test("a desktop profile always has the network voices", () => {
  for (const speech of [undefined, null, "x", {}, { voices: "x" }, { voices: [] }, { voices: ["x", null, {}, { name: "x" }] }]) {
    const config = { navigator: { platform: "Windows" }, speech };
    settleVoices(config);
    assert.equal(config.speech.voices.length, 19);
  }
  const own = [
    { name: "Samantha", lang: "en-US", local_service: true, is_default: true },
    { name: "Google polski", lang: "pl-PL", local_service: false, is_default: false },
  ];
  const config = { speech: { voices: own } };
  settleVoices(config);
  assert.equal(config.speech.voices.length, 20);
  assert.deepEqual(config.speech.voices.slice(0, 2), own);
});

test("a phone is left to the engine", () => {
  const phone = { client_hints: { mobile: true } };
  settleVoices(phone);
  assert.deepEqual(phone, { client_hints: { mobile: true } });
});

test("a launch hands the engine a name and the voices", async () => {
  const root = mkdtempSync(join(tmpdir(), "shardx-voices-"));
  // Node in the place of the engine: it refuses the switches and ends.
  const runtime = { install: async () => {}, binaryPath: process.execPath, chromiumVersion: "159.0.0.0",
    claimedChromiumVersion: () => undefined, profilesRoot: root };
  const session = await new Browser(runtime).launch(new Profile({ navigator: { platform: "Windows" } }));
  const sent = JSON.parse(readFileSync(join(root, "anonymous", "fingerprint.json"), "utf8"));
  await session.stop();
  rmSync(root, { recursive: true, force: true });
  assert.equal(sent.name, "anonymous");
  assert.equal(sent.speech.voices.length, 19);
});

const engine = process.env.SHARDX_TEST_ENGINE;
test("a page sees no voice of this computer", { skip: !engine && "needs SHARDX_TEST_ENGINE", timeout: 120_000 }, async () => {
  const root = mkdtempSync(join(tmpdir(), "shardx-voices-"));
  const page = readFileSync(new URL("../../test-data/voices.html", import.meta.url));
  let report;
  const seen = new Promise((resolve, reject) => {
    report = resolve;
    setTimeout(() => reject(new Error("no report from the page")), 90_000).unref();
  });
  const server = createServer((req, res) => {
    if (req.url.startsWith("/seen/")) report(decodeURIComponent(req.url));
    res.setHeader("content-type", "text/html");
    res.end(page);
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const runtime = { install: async () => {}, binaryPath: engine, chromiumVersion: CHROMIUM_VERSION,
    claimedChromiumVersion: () => undefined, profilesRoot: root };
  // No voice list and no name: the engine showed the voices of this computer, and its cores.
  const session = await new Browser(runtime).launch(
    new Profile({ navigator: { platform: "MacIntel", hardware_concurrency: 7 }, icu_locale: "en-US" }),
    { headless: true, extraArgs: [`http://127.0.0.1:${server.address().port}/`] },
  );
  try {
    assert.equal(await seen, "/seen/7/19/");
  } finally {
    await session.stop();
    server.closeAllConnections();
    server.close();
    // Windows may hold the files for a while after the exit: what is left is the temp folder's business.
    try { rmSync(root, { recursive: true, force: true }); } catch { /* as above */ }
  }
});

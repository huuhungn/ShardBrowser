// A desktop profile never goes to the engine without Chrome's network voices.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Browser } from "../dist/browser.js";
import { Profile } from "../dist/profile.js";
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

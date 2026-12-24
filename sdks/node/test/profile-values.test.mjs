import test from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { ShardX, randomizeDeviceClaims } from "../dist/index.js";
import { acceptLanguageHeader, chromeLanguages, chromePack } from "../dist/languages.js";

const vectors = JSON.parse(
  readFileSync(new URL("../../../src/shared/lib/chromeLanguages.vectors.json", import.meta.url), "utf8"),
);

test("languages, header and pack match the launcher's vectors", () => {
  for (const [tag, want] of Object.entries(vectors.languages)) assert.deepEqual(chromeLanguages(tag), want, tag);
  for (const [tag, want] of Object.entries(vectors.header)) {
    assert.equal(acceptLanguageHeader(chromeLanguages(tag)), want, tag);
  }
  for (const [tag, want] of Object.entries(vectors.pack)) assert.equal(chromePack(tag), want, tag);
});

test("a new desktop profile draws what its system can report, a phone keeps its values", () => {
  const rates = new Set();
  for (let i = 0; i < 200; i++) {
    const cfg = { navigator: { platform: "Windows" }, audio: { base_latency: 0.01 }, connection: { rtt_msec: 1 } };
    randomizeDeviceClaims(cfg);
    assert.equal(cfg.audio.base_latency, 0.01);
    assert.ok([50, 100, 150].includes(cfg.connection.rtt_msec));
    rates.add(cfg.audio.sample_rate);
    const linux = { navigator: { platform: "Linux" } };
    randomizeDeviceClaims(linux);
    assert.equal(linux.webauthn.uvpa, false);
    assert.ok(!("connection" in linux));
  }
  assert.deepEqual([...rates].sort(), [44100, 48000]);
  const phone = { navigator: { platform: "Linux" }, client_hints: { mobile: true }, webauthn: { uvpa: true } };
  const before = structuredClone(phone);
  randomizeDeviceClaims(phone);
  assert.deepEqual(phone, before);
});

test("deleteProfile takes only a folder below the profiles", () => {
  const root = mkdtempSync(join(tmpdir(), "shardx-delete-"));
  const profilesDir = join(root, "profiles");
  for (const id of ["keep", "gone"]) mkdirSync(join(profilesDir, id), { recursive: true });
  const sx = new ShardX({ profilesDir });
  for (const id of ["", ".", "..", "...", ".. ", "../profiles", "a\\b", "C:"]) {
    assert.throws(() => sx.deleteProfile(id), /invalid profile id/, JSON.stringify(id));
  }
  sx.deleteProfile("gone");
  assert.ok(existsSync(join(profilesDir, "keep")) && !existsSync(join(profilesDir, "gone")));
  rmSync(root, { recursive: true });
});

// JWT minting + settings.json resolution/parse for `shardx launcher`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHmac } from "node:crypto";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir, platform as osPlatform } from "node:os";
import { join, sep } from "node:path";

import { mintToken, readSettingsFrom, settingsPath } from "../dist/launcher.js";

const b64urlJson = (s) => Buffer.from(s, "base64url").toString("utf8");

test("mintToken produces an HS256 JWT with the Launcher's claims and a verifiable signature", () => {
  const secret = "known-test-secret";
  const before = Math.floor(Date.now() / 1000);
  const token = mintToken(secret, 3600);
  const [h, p, sig] = token.split(".");
  assert.equal(token.split(".").length, 3);

  const header = JSON.parse(b64urlJson(h));
  assert.equal(header.alg, "HS256");
  assert.equal(header.typ, "JWT");

  const payload = JSON.parse(b64urlJson(p));
  assert.equal(payload.sub, "shardx-api");
  assert.ok(payload.iat >= before && payload.iat <= before + 5, "iat is ~now");
  assert.equal(payload.exp, payload.iat + 3600);

  // Signature verifies against the known secret.
  const expected = createHmac("sha256", secret).update(`${h}.${p}`).digest("base64url");
  assert.equal(sig, expected);
  // And fails against a different secret.
  const wrong = createHmac("sha256", "other").update(`${h}.${p}`).digest("base64url");
  assert.notEqual(sig, wrong);
});

test("readSettingsFrom parses api_port + api_secret from a settings.json fixture", () => {
  const dir = mkdtempSync(join(tmpdir(), "shardx-launcher-"));
  const file = join(dir, "settings.json");
  writeFileSync(file, JSON.stringify({ api_port: 40325, api_secret: "disk-secret", other: 1 }));
  const s = readSettingsFrom(file);
  assert.equal(s.apiPort, 40325);
  assert.equal(s.apiSecret, "disk-secret");
});

test("readSettingsFrom rejects a missing file, bad port and empty secret", () => {
  assert.throws(() => readSettingsFrom(join(tmpdir(), "no-such-shardx-settings.json")));

  const dir = mkdtempSync(join(tmpdir(), "shardx-launcher-"));
  const noPort = join(dir, "noport.json");
  writeFileSync(noPort, JSON.stringify({ api_secret: "x" }));
  assert.throws(() => readSettingsFrom(noPort), /api_port/);

  const noSecret = join(dir, "nosecret.json");
  writeFileSync(noSecret, JSON.stringify({ api_port: 40325, api_secret: "" }));
  assert.throws(() => readSettingsFrom(noSecret), /api_secret/);
});

test("settingsPath points at <config>/shardx-launcher/settings.json for this OS", () => {
  const path = settingsPath();
  assert.ok(path.endsWith(join("shardx-launcher", "settings.json")), path);
  if (osPlatform() === "win32") {
    assert.ok(path.includes(`${sep}shardx-launcher${sep}`));
  }
});

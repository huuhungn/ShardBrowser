// Engines 159.0.8154.58 and .59 (build 1) crash on a Linux claim behind a proxy: ProxyShard/ShardBrowser#234.
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { linuxProxyCrashes, Runtime } from "../dist/runtime.js";
import { Browser } from "../dist/browser.js";
import { Profile } from "../dist/profile.js";

test("only the known crashing engines are listed, a rebuild is not", () => {
  for (const v of ["159.0.8154.58", "159.0.8154.59"]) {
    assert.equal(linuxProxyCrashes(v, "1"), true, v);
    assert.equal(linuxProxyCrashes(v), true, `${v} with no build`);
    assert.equal(linuxProxyCrashes(v, "2"), false, `${v} rebuilt`);
  }
  assert.equal(linuxProxyCrashes("158.0.8127.36", "4"), false);
  assert.equal(linuxProxyCrashes("159.0.8154.60", "1"), false);
});

test("a Linux profile with a proxy is refused on the installed crashing engine", async () => {
  const dir = mkdtempSync(join(tmpdir(), "shardx-lp-"));
  const rt = new Runtime({ cacheDir: dir });
  writeFileSync(rt.manifestPath, JSON.stringify({ installed_chromium_version: "159.0.8154.58", installed_engine_build: "1" }));
  assert.deepEqual(rt.installedEngine(), { version: "159.0.8154.58", build: "1" });
  rt.install = async () => {}; // nothing to download in a test
  const browser = new Browser(rt);
  const profile = (platform) => new Profile({ navigator: { platform } }, "p");
  await assert.rejects(browser.launch(profile("Linux x86_64"), { proxy: "http://127.0.0.1:9" }), /ProxyShard\/ShardBrowser#234/);
});

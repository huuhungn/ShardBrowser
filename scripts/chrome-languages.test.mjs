// The TypeScript mirror of src-tauri/src/chrome_languages.rs must give exactly what the Rust side
// gives. Both read src/shared/lib/chromeLanguages.vectors.json, so the profile editor and the
// launcher cannot drift apart on navigator.languages or Accept-Language.

import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";

import { build } from "esbuild";

const ROOT = path.resolve(import.meta.dirname, "..");
const LIB = path.join(ROOT, "src/shared/lib");

async function load() {
  const dir = await mkdtemp(path.join(os.tmpdir(), "shardx-langs-"));
  const outfile = path.join(dir, "chromeLanguages.mjs");
  await build({
    entryPoints: [path.join(LIB, "chromeLanguages.ts")],
    outfile,
    bundle: true,
    format: "esm",
    platform: "node",
    logLevel: "silent",
  });
  const mod = await import(pathToFileURL(outfile).href);
  const vectors = JSON.parse(await readFile(path.join(LIB, "chromeLanguages.vectors.json"), "utf8"));
  return { mod, vectors, cleanup: () => rm(dir, { recursive: true, force: true }) };
}

test("languages, headers and packs match the shared vectors", async (t) => {
  const { mod, vectors, cleanup } = await load();
  t.after(cleanup);
  for (const [tag, want] of Object.entries(vectors.languages)) {
    assert.deepEqual(mod.chromeLanguages(tag), want, tag);
  }
  for (const [tag, want] of Object.entries(vectors.header)) {
    assert.equal(mod.acceptLanguageHeader(mod.chromeLanguages(tag)), want, tag);
  }
  for (const { list, header } of vectors.headerFromList) {
    assert.equal(mod.acceptLanguageHeader(list), header);
  }
  for (const [tag, want] of Object.entries(vectors.pack)) {
    assert.equal(mod.chromePack(tag), want, tag);
  }
});

test("q never drops below 0.1", async (t) => {
  const { mod, cleanup } = await load();
  t.after(cleanup);
  const many = Array.from({ length: 12 }, (_, i) => `l${i}`);
  assert.ok(mod.acceptLanguageHeader(many).endsWith("l11;q=0.1"));
});

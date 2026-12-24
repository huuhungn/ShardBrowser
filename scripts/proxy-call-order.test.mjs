// Calls that change or list proxies reach the backend one at a time, in the
// order they were made: it runs them off its main thread, so two in flight
// could finish the other way round and an older edit would win.

import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { pathToFileURL } from "node:url";

import { build } from "esbuild";

const ROOT = path.resolve(import.meta.dirname, "..");

test("a slow save is done before the save, delete and list asked for after it", async () => {
  const dir = await mkdtemp(path.join(os.tmpdir(), "shardx-proxy-order-"));
  const outfile = path.join(dir, "api.mjs");
  await build({
    entryPoints: [path.join(ROOT, "src/entities/proxy/model/api.ts")],
    outfile, bundle: true, format: "esm", platform: "node", logLevel: "silent",
  });

  const stored = new Map();
  globalThis.window = { __TAURI_INTERNALS__: { invoke: async (cmd, args) => {
    if (cmd === "proxy_list") return [...stored.values()];
    if (args.entry?.name === "slow") await sleep(60);
    if (args.entry?.name === "refused") throw new Error("disk full");
    if (cmd === "proxy_save") stored.set(args.entry.id, args.entry.name);
    if (cmd === "proxy_delete") stored.delete(args.id);
  } } };

  try {
    const api = await import(pathToFileURL(outfile).href);
    const refused = assert.rejects(api.proxySave({ id: "a", name: "refused" }), /disk full/);
    const first = [
      api.proxySave({ id: "a", name: "slow" }),
      api.proxySave({ id: "a", name: "newer" }),
      api.proxySave({ id: "b", name: "slow" }),
      api.proxyDelete("b"),
    ];
    const list = await api.proxyList();
    await refused; // one failed call neither stops the ones behind it nor is lost
    await Promise.all(first);
    assert.deepEqual(list, ["newer"]);
    assert.deepEqual([...stored], [["a", "newer"]]);
  } finally {
    delete globalThis.window;
    await rm(dir, { recursive: true, force: true });
  }
});

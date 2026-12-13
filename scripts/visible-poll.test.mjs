// Polls must back off while the window is hidden, and catch up when it returns.
//
// The launcher hides to the tray on close but keeps its webview alive, and its
// 1-2 s pollers (running profiles, sync and helper panels, uptime labels) kept
// waking it for a UI nobody could see. The test drives the real module with a
// fake `document` and mock timers.

import assert from "node:assert/strict";
import { mkdtemp, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { pathToFileURL } from "node:url";

import { build } from "esbuild";

const ROOT = path.resolve(import.meta.dirname, "..");

async function loadModule() {
  const dir = await mkdtemp(path.join(os.tmpdir(), "shardx-visible-poll-"));
  const outfile = path.join(dir, "visiblePoll.mjs");
  await build({
    entryPoints: [path.join(ROOT, "src/shared/lib/visiblePoll.ts")],
    outfile,
    bundle: true,
    format: "esm",
    platform: "node",
    logLevel: "silent",
  });
  const mod = await import(pathToFileURL(outfile).href);
  return { mod, cleanup: () => rm(dir, { recursive: true, force: true }) };
}

function fakeDocument() {
  const listeners = new Set();
  const doc = {
    visibilityState: "visible",
    addEventListener: (type, fn) => type === "visibilitychange" && listeners.add(fn),
    removeEventListener: (type, fn) => type === "visibilitychange" && listeners.delete(fn),
    setVisibility(state) {
      doc.visibilityState = state;
      for (const fn of [...listeners]) fn();
    },
    listenerCount: () => listeners.size,
  };
  return doc;
}

async function withPoll(t, run) {
  const { mod, cleanup } = await loadModule();
  const realDocument = globalThis.document;
  const doc = fakeDocument();
  globalThis.document = doc;
  t.mock.timers.enable({ apis: ["setInterval"] });
  try {
    await run(mod, doc);
  } finally {
    t.mock.timers.reset();
    globalThis.document = realDocument;
    await cleanup();
  }
}

test("ticks at the visible rate while the window is visible", (t) =>
  withPoll(t, (mod, doc) => {
    let n = 0;
    const stop = mod.pollWhileVisible(() => n++, 1000, 15000);
    t.mock.timers.tick(3000);
    assert.equal(n, 3);
    stop();
  }));

test("slows to the hidden rate while hidden, and catches up on return", (t) =>
  withPoll(t, (mod, doc) => {
    let n = 0;
    const stop = mod.pollWhileVisible(() => n++, 1000, 15000);
    doc.setVisibility("hidden");
    t.mock.timers.tick(14000);
    assert.equal(n, 0, "no 1 s ticks while hidden");
    t.mock.timers.tick(1000);
    assert.equal(n, 1, "one slow tick after 15 s");
    doc.setVisibility("visible");
    assert.equal(n, 2, "an immediate tick when shown again");
    t.mock.timers.tick(2000);
    assert.equal(n, 4, "and back to the visible rate");
    stop();
  }));

test("a null hidden rate stops the poll until the window is shown", (t) =>
  withPoll(t, (mod, doc) => {
    let n = 0;
    const stop = mod.pollWhileVisible(() => n++, 1000, null);
    doc.setVisibility("hidden");
    t.mock.timers.tick(60_000);
    assert.equal(n, 0);
    doc.setVisibility("visible");
    assert.equal(n, 1);
    t.mock.timers.tick(1000);
    assert.equal(n, 2);
    stop();
  }));

test("starting while hidden uses the hidden rate, and stop removes everything", (t) =>
  withPoll(t, (mod, doc) => {
    doc.visibilityState = "hidden";
    let n = 0;
    const stop = mod.pollWhileVisible(() => n++, 1000, 5000);
    t.mock.timers.tick(5000);
    assert.equal(n, 1);
    stop();
    assert.equal(doc.listenerCount(), 0);
    t.mock.timers.tick(60_000);
    assert.equal(n, 1, "no tick after stop");
    doc.setVisibility("visible");
    assert.equal(n, 1, "no tick from a stopped poll on show");
  }));

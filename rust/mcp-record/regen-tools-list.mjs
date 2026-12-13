#!/usr/bin/env node
// Rewrites the recorded tools/list in rust/app-cases/tools-list.stdout and in the tools-list step of
// rust/app-cases-http/session.json from a built binary, after rust/app/tools.json changed (the Node
// server that recorded them is gone):
//
//   cargo build --release --manifest-path rust/app/Cargo.toml
//   node rust/mcp-record/regen-tools-list.mjs rust/app/target/release/shardx-mcp
//
// Only the tools/list reply is replaced; the initialize reply (it carries the server version) stays.
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const bin = process.argv[2];
if (!bin) {
  console.error("usage: node rust/mcp-record/regen-tools-list.mjs <shardx-mcp binary>");
  process.exit(2);
}
const cases = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "app-cases");
const stdoutFile = path.join(cases, "tools-list.stdout");
const sessionFile = path.join(cases, "..", "app-cases-http", "session.json");

const stdin = fs.readFileSync(path.join(cases, "tools-list.stdin"));
const run = spawnSync(path.resolve(bin), [], { input: stdin, env: { ...process.env, SHARDX_TOKEN: "fake-token-for-recording" }, encoding: "utf8" });
if (run.status !== 0) throw new Error(`${bin} exited ${run.status}: ${run.stderr}`);
const fresh = run.stdout.split("\n").filter((l) => l.trim())[1];
if (JSON.parse(fresh).id !== 1) throw new Error("the second reply is not the tools/list answer");

const lines = fs.readFileSync(stdoutFile, "utf8").split("\n");
const old = lines[1];
lines[1] = fresh;
fs.writeFileSync(stdoutFile, lines.join("\n"));

// The same line sits JSON-escaped in the session recording: replace it as text to keep its layout.
const session = fs.readFileSync(sessionFile, "utf8");
const escaped = (s) => JSON.stringify(s).slice(1, -1);
if (session.split(escaped(old)).length !== 2) throw new Error("the old tools/list line is not in session.json exactly once");
fs.writeFileSync(sessionFile, session.replace(escaped(old), () => escaped(fresh)));
console.log("tools/list regenerated in tools-list.stdout and session.json");

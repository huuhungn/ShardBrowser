// Regenerates tools.json (the 37 Rust tools' definitions, with their index in Node's tools/list)
// from the recorded tools-list case: node rust/app/freeze-tools.mjs
import { readFileSync, writeFileSync } from "node:fs";
const rust = readFileSync(new URL("./src/tools.rs", import.meta.url), "utf8").match(/RUST_TOOLS: \[&str; \d+\] = \[([^\]]+)\]/)[1].match(/"[a-z_]+"/g).map((s) => JSON.parse(s));
const lines = readFileSync(new URL("../app-cases/tools-list.stdout", import.meta.url), "utf8").trim().split("\n").map((l) => JSON.parse(l));
const tools = lines.find((l) => l.id === 1).result.tools;
const frozen = tools.map((tool, index) => ({ index, tool })).filter((t) => rust.includes(t.tool.name));
if (frozen.length !== rust.length) throw new Error(`found ${frozen.length} of ${rust.length} tools`);
writeFileSync(new URL("./tools.json", import.meta.url), JSON.stringify(frozen) + "\n");
console.log(`${frozen.length} tools of ${tools.length}`);

// Regenerates tools.json (Node's whole tools/list, each tool with its index there) from the
// recorded tools-list case: node rust/app/freeze-tools.mjs
import { readFileSync, writeFileSync } from "node:fs";
const lines = readFileSync(new URL("../app-cases/tools-list.stdout", import.meta.url), "utf8").trim().split("\n").map((l) => JSON.parse(l));
const tools = lines.find((l) => l.id === 1).result.tools;
if (new Set(tools.map((t) => t.name)).size !== tools.length) throw new Error("duplicate tool names");
writeFileSync(new URL("./tools.json", import.meta.url), JSON.stringify(tools.map((tool, index) => ({ index, tool }))) + "\n");
console.log(`${tools.length} tools`);

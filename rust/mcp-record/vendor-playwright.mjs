#!/usr/bin/env node
// The Playwright scripts the Rust browser tools inject, vendored from patchright-core (plan PR-B1).
//
//   node rust/mcp-record/vendor-playwright.mjs <patchright-core>/lib/coreBundle.js   # extract
//   node rust/mcp-record/vendor-playwright.mjs --check                              # sha256 vs SOURCE.md
//
// Extracting takes the generated `injectedScriptSource` and `utilityScriptSource` string literals
// out of the bundle as they are; see rust/app/vendor/playwright/SOURCE.md for the version.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const dir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../app/vendor/playwright");
const arg = process.argv[2];

if (arg === "--check") {
  const source = fs.readFileSync(path.join(dir, "SOURCE.md"), "utf8");
  const rows = [...source.matchAll(/^\| `([^`]+)` \| `([0-9a-f]{64})` \|$/gm)];
  if (!rows.length) throw new Error("no sha256 rows in SOURCE.md");
  let bad = 0;
  for (const [, file, want] of rows) {
    const got = crypto.createHash("sha256").update(fs.readFileSync(path.join(dir, file))).digest("hex");
    if (got !== want) {
      console.log(`MISMATCH ${file}: ${got}, SOURCE.md says ${want}`);
      bad++;
    }
  }
  console.log(`${rows.length - bad}/${rows.length} vendored files match SOURCE.md`);
  process.exit(bad ? 1 : 0);
}

if (!arg) {
  console.error("usage: vendor-playwright.mjs <coreBundle.js> | --check");
  process.exit(2);
}
const bundle = fs.readFileSync(arg, "utf8");
function literal(name, variable) {
  const marker = `"packages/playwright-core/src/generated/${name}.ts"() {\n    "use strict";\n    ${variable} = `;
  const start = bundle.indexOf(marker);
  if (start < 0) throw new Error(`${name} not found in the bundle`);
  const open = start + marker.length;
  let end = open + 1;
  while (bundle[end] !== bundle[open]) end += bundle[end] === "\\" ? 2 : 1;
  return (0, eval)(bundle.slice(open, end + 1));
}
const vars = Object.fromEntries([...bundle.matchAll(/generated\/(\w+ScriptSource)\.ts"\(\) \{\n {4}"use strict";\n {4}(source\d+) = /g)].map((m) => [m[1], m[2]]));
for (const name of ["injectedScriptSource", "utilityScriptSource"]) {
  const text = literal(name, vars[name]);
  fs.writeFileSync(path.join(dir, `${name}.js`), text);
  console.log(`${name}.js ${text.length} chars`);
}

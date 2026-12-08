// node --test rust/mcp-record/drift-guard.test.mjs
import assert from "node:assert/strict";
import test from "node:test";
import { check } from "./drift-guard.mjs";

// Removes the given 1-based lines from `original`, as git diff would report them.
const drop = (original, ...gone) => [
  original
    .split("\n")
    .filter((_, i) => !gone.includes(i + 1))
    .join("\n"),
  new Set(gone),
];
const run = (original, ...gone) => check(original, ...drop(original, ...gone));

test("an import whose binding is still passed as a value may not go", () => {
  const problems = run('import foo from "x";\nconsole.log(foo);\n', 1);
  assert.match(problems.join(), /foo still used/);
});

test("an aliased import is checked under its local name", () => {
  const problems = run('import { foo as bar } from "x";\nconsole.log(bar);\n', 1);
  assert.match(problems.join(), /bar still used/);
});

test("an unused import may go, also when a parameter shares its name", () => {
  assert.deepEqual(run('import path from "node:path";\nfunction api(path) {\n  return fetch(path);\n}\nconst d = "the saved path.";\n', 1), []);
  assert.deepEqual(run('import { foo as bar } from "x";\nconsole.log(foo);\n', 1), []);
});

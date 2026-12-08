// node --test rust/mcp-record/drift-guard.test.mjs
import assert from "node:assert/strict";
import test from "node:test";
import { check, sortHunks } from "./drift-guard.mjs";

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

test("a PR-M hunk passes only when it reads as in PR_M, and other hunks still count", () => {
  const h = (key, ...added) => ({ key, start: Number(key.split(",")[0]), count: Number(key.split(",")[1]), added });
  const prm = [h("10,2", "a", "b")];
  assert.deepEqual(sortHunks([h("10,2", "a", "b"), h("20,1")], ["10,2"], prm), { removed: new Set([20]), added: 0, problems: [] });
  assert.match(sortHunks([h("10,2", "a", "c")], ["10,2"], prm).problems.join(), /PR-M hunk at 10,2 differs/);
  assert.deepEqual(sortHunks([h("30,1", "x")], ["10,2"], prm).added, 1);
});

import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { expect, test } from "@playwright/test";

const files = (dir: string, end: RegExp): string[] =>
  readdirSync(dir, { recursive: true, encoding: "utf8" }).filter((f) => end.test(f)).map((f) => join(dir, f));

// Tailwind says nothing about a class whose token does not exist: the element
// just stays square, or takes its parent's color.
test("every radius and color class in the app has a rule in the built CSS", () => {
  const css = files("dist/assets", /\.css$/).map((f) => readFileSync(f, "utf8")).join("");
  const built = new Set([...css.matchAll(/\.((?:[\w-]|\\.)+)/g)].map((m) => m[1].replace(/\\(.)/g, "$1")));
  const used = [...files("src", /\.tsx?$/), ...files("ui-kit/src/components", /(?<!stories)\.tsx$/)].flatMap((f) =>
    [...readFileSync(f, "utf8").replace(/\/\*[\s\S]*?\*\/|(?<!:)\/\/.*/g, "").matchAll(/(?<=["'`\s])(?:[a-z-]+:)*(?:rounded|text|bg|border|ring|fill|stroke)-[a-z][a-z0-9-]*-?\d*(?:\/\d+)?(?=["'`\s])|(?<=["'`\s])rounded-\d+(?=["'`\s])/g)]
      .map((m) => m[0]));
  expect(used.length).toBeGreaterThan(500);
  expect([...new Set(used)].filter((c) => !built.has(c))).toEqual([]);
});

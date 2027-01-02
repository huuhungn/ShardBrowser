import { test } from "node:test";
import assert from "node:assert/strict";
import { problems } from "./check-engine-archives.mjs";

const answer = (etag, status = 200) => new Response(null, { status, headers: etag ? { etag } : {} });

test("only an archive that differs is named", async () => {
  const served = { "a.zip": answer('"1-2"'), "b.zip": answer('"new"'), "c.zip": answer('"3"', 404), "d.zip": answer(null, 503) };
  const get = async (url) => served[url.split("/").pop()];
  const found = await problems({ "a.zip": "1-2", "b.zip": "old", "c.zip": "3", "d.zip": "4" }, "https://x", get, 0);
  assert.deepEqual(found, [
    { line: "b.zip: the server has new, runtime.json names old", differs: true },
    { line: "c.zip: the server answered 404", differs: true },
    { line: "d.zip: the server answered 503", differs: false },
  ]);
});

test("one lost request is no problem, three are", async () => {
  let calls = 0;
  const flaky = async () => { if (calls++ === 0) throw new Error("reset"); return answer('"1"'); };
  assert.deepEqual(await problems({ "a.zip": "1" }, "https://x", flaky, 0), []);
  const dead = async () => { throw new Error("reset"); };
  assert.deepEqual(await problems({ "a.zip": "1" }, "https://x", dead, 0), [{ line: "a.zip: no answer (reset)", differs: false }]);
});

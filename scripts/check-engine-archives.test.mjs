import { test } from "node:test";
import assert from "node:assert/strict";
import { problems } from "./check-engine-archives.mjs";

const answer = (etag, status = 200) => new Response(null, { status, headers: { etag } });

test("only an archive that differs is named", async () => {
  const served = { "a.zip": answer('"1-2"'), "b.zip": answer('"new"'), "c.zip": answer('"3"', 404) };
  const get = async (url) => served[url.split("/").pop()];
  const found = await problems({ "a.zip": "1-2", "b.zip": "old", "c.zip": "3" }, "https://x", get, 0);
  assert.deepEqual(found, [
    "b.zip: the server has new, runtime.json names old",
    "c.zip: the server answered 404",
  ]);
});

test("one lost request is no problem, three are", async () => {
  let calls = 0;
  const flaky = async () => { if (calls++ === 0) throw new Error("reset"); return answer('"1"'); };
  assert.deepEqual(await problems({ "a.zip": "1" }, "https://x", flaky, 0), []);
  const dead = async () => { throw new Error("reset"); };
  assert.deepEqual(await problems({ "a.zip": "1" }, "https://x", dead, 0), ["a.zip: no answer (reset)"]);
});

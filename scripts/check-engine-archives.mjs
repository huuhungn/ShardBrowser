// The engine archives live in a bucket this fork does not own, and runtime.json names the exact files.
// The launcher and the SDKs refuse any other file, so once the bucket changes nobody can install an
// engine until runtime.json follows. Exits 1 when that is so.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

/** One line for every archive the server does not hold as runtime.json names it. */
export async function problems(archives, base, get = fetch, wait = 5000) {
  const check = async ([name, want]) => {
    let why;
    for (let attempt = 0; attempt < 3; attempt++) {
      if (attempt) await new Promise((resolve) => setTimeout(resolve, wait));
      try {
        const answer = await get(`${base}/${name}`, { method: "HEAD", signal: AbortSignal.timeout(30_000) });
        const etag = answer.headers.get("etag")?.replace(/^W\//, "").replaceAll('"', "");
        if (answer.ok && etag === want) return [];
        why = answer.ok ? `the server has ${etag}, runtime.json names ${want}` : `the server answered ${answer.status}`;
      } catch (error) {
        why = `no answer (${error.message})`;
      }
    }
    return [`${name}: ${why}`];
  };
  return (await Promise.all(Object.entries(archives).map(check))).flat();
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
  const { archives } = JSON.parse(read("runtime.json"));
  const base = read("sdks/node/src/runtime.ts").match(/PUB_BASE = "([^"]+)"/)[1];
  const found = await problems(archives, base);
  console.log(found.length ? found.map((line) => `- ${line}`).join("\n") : `All ${Object.keys(archives).length} archives match runtime.json.`);
  process.exitCode = found.length ? 1 : 0;
}

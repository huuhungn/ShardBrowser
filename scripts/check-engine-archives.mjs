// The engine archives live in a bucket this fork does not own, and runtime.json names the exact files.
// The launcher and the SDKs refuse any other file, so once the bucket changes nobody can install an
// engine until runtime.json follows. Exits 2 when that is so, 1 when the server did not say.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

/** What is wrong, one entry per archive. `differs`: the server answered, and does not hold the named file. */
export async function problems(archives, base, get = fetch, wait = 5000) {
  const check = async ([name, want]) => {
    let why;
    let differs;
    for (let attempt = 0; attempt < 3; attempt++) {
      if (attempt) await new Promise((resolve) => setTimeout(resolve, wait));
      try {
        const answer = await get(`${base}/${name}`, { method: "HEAD", signal: AbortSignal.timeout(30_000) });
        const etag = answer.headers.get("etag")?.replace(/^W\//, "").replaceAll('"', "");
        if (answer.ok && etag === want) return [];
        differs = answer.ok || answer.status === 404;
        why = answer.ok ? `the server has ${etag}, runtime.json names ${want}` : `the server answered ${answer.status}`;
      } catch (error) {
        differs = false;
        why = `no answer (${error.message})`;
      }
    }
    return [{ line: `${name}: ${why}`, differs }];
  };
  return (await Promise.all(Object.entries(archives).map(check))).flat();
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? "").href) {
  const read = (path) => readFileSync(new URL(`../${path}`, import.meta.url), "utf8");
  const { archives } = JSON.parse(read("runtime.json"));
  const base = read("sdks/node/src/runtime.ts").match(/PUB_BASE = "([^"]+)"/)[1];
  const found = await problems(archives, base);
  console.log(found.length ? found.map(({ line }) => `- ${line}`).join("\n") : `All ${Object.keys(archives).length} archives match runtime.json.`);
  process.exitCode = found.some((p) => p.differs) ? 2 : found.length ? 1 : 0;
}

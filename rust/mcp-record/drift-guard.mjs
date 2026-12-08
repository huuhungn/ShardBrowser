#!/usr/bin/env node
// Keeps the original Node server what the goldens recorded (plan section 3, "gac troi"): against
// ORIGINAL, the four Node files may only lose code, and only
//   - whole `server.tool("<name>", ...)` blocks of tools already served by Rust (PR-A's five and
//     rust/app/ported-browser-tools.json),
//   - whole module-level helpers (function/const/let/class) nothing left refers to,
//   - import lines whose bindings nothing left uses,
//   - comments right above something removed, and blank lines;
// except PR-M's hunks (PR_M_HUNKS), which must read exactly as in PR_M.
// Changing Node's behaviour on purpose means re-recording the goldens in the same PR.
//
//   node rust/mcp-record/drift-guard.mjs          # needs ORIGINAL in history (CI: fetch-depth 0)

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const repo = path.resolve(here, "../..");
const ORIGINAL = "5c991411";
const FILES = ["mcp/index.js", "mcp/challenge.js", "mcp/safe-open-lifecycle.js", "mcp/verification-checkpoint.js"];
const PR_A_TOOLS = ["import_cookies", "verification_checkpoint", "cleanup_stale_profile_processes", "run_automation_project", "record_profile_traffic"];
const portedFile = path.join(repo, "rust", "app", "ported-browser-tools.json");
const ported = new Set([...PR_A_TOOLS, ...(fs.existsSync(portedFile) ? JSON.parse(fs.readFileSync(portedFile, "utf8")) : [])]);
// PR-M moved Motion onto a page session and re-recorded human_*. These are its hunks as ORIGINAL
// line ranges of `git diff -U0 ORIGINAL PR_M`; a hunk at one of them must read exactly as in
// PR_M. PR_M is the same commit as in browser-harness.mjs: for now PR-M's branch commit, re-pinned
// to its merge commit in the next PR.
const PR_M = "5fd1c89a";
const PR_M_HUNKS = { "mcp/index.js": ["221,2", "224,1", "226,2", "229,2", "1708,1", "1730,1", "1751,1", "1774,1"] };

const git = (...args) => execFileSync("git", args, { cwd: repo, encoding: "utf8", maxBuffer: 64 * 1024 * 1024 });
const lines = (s) => s.replace(/\r\n/g, "\n").split("\n");

// Top-level statements start in column 0; closing `)`/`}`/`]` lines belong to the one above.
export function segments(src) {
  const out = [];
  lines(src).forEach((line, i) => {
    const n = i + 1;
    const top = /^[^\s)}\]]/.test(line);
    if (line.trim() === "") out.push({ kind: "blank", start: n, end: n });
    else if (top && line.startsWith("//")) out.push({ kind: "comment", start: n, end: n });
    else if (top) {
      let kind = "other";
      let name = null;
      let m;
      if (line.startsWith("import ")) kind = "import";
      else if ((m = /^server\.tool\(\s*"([^"]+)"/.exec(line))) [kind, name] = ["tool", m[1]];
      else if (/^server\.tool\(\s*$/.test(line)) kind = "tool";
      else if ((m = /^(?:export\s+)?(?:async\s+)?(?:function\*?|const|let|var|class)\s+([A-Za-z_$][\w$]*)/.exec(line))) [kind, name] = ["helper", m[1]];
      out.push({ kind, name, start: n, end: n });
    } else {
      // Indented or closing: part of the statement above, blank lines inside it included.
      while (out.length && (out[out.length - 1].kind === "blank" || out[out.length - 1].kind === "comment")) out.pop();
      const last = out[out.length - 1];
      if (!last) out.push({ kind: "other", start: n, end: n });
      else {
        last.end = n;
        if (last.kind === "tool" && !last.name) last.name = /^\s*"([^"]+)"/.exec(line)?.[1] ?? null;
      }
    }
  });
  return out;
}

// `git diff -U0 ORIGINAL [to]` as hunks keyed by their ORIGINAL range ("start,count").
function hunks(file, to) {
  const out = [];
  for (const l of lines(git("diff", "--no-color", "-U0", ORIGINAL, ...(to ? [to] : []), "--", file))) {
    const m = /^@@ -(\d+)(?:,(\d+))? \+\d+(?:,(\d+))? @@/.exec(l);
    if (m) out.push({ key: `${m[1]},${m[2] ?? 1}`, start: Number(m[1]), count: Number(m[2] ?? 1), added: [] });
    else if (out.length && l.startsWith("+") && !l.startsWith("+++")) out[out.length - 1].added.push(l.slice(1));
  }
  return out;
}

// Line numbers of ORIGINAL that the working tree no longer has, and how many lines were added.
// PR-M's hunks count as neither when they read as in PR_M; anything else there is a problem.
function removedLines(file) {
  const allowed = PR_M_HUNKS[file] ?? [];
  return sortHunks(hunks(file), allowed, allowed.length ? hunks(file, PR_M) : []);
}

export function sortHunks(current, allowed, prmHunks) {
  const prm = new Map(prmHunks.map((h) => [h.key, h.added.join("\n")]));
  const removed = new Set();
  const problems = [];
  let added = 0;
  for (const h of current) {
    if (allowed.includes(h.key)) {
      if (prm.get(h.key) !== h.added.join("\n")) problems.push(`PR-M hunk at ${h.key} differs from ${PR_M}`);
      continue;
    }
    for (let k = 0; k < h.count; k++) removed.add(h.start + k);
    added += h.added.length;
  }
  return { removed, added, problems };
}

const escape = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

export function check(original, current, removed, otherCurrent = "") {
  const problems = [];
  // Bindings are module-scoped; only an exported helper can be used from the other files.
  // Code only: no import statements, string literals or line comments (tool descriptions say "path").
  const code = (text) =>
    text
      .replace(/\r\n/g, "\n")
      .replace(/^import\b[\s\S]*?from\s*["'][^"']*["'];?|^import\s*["'][^"']*["'];?/gm, "")
      .replace(/"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'/g, '""')
      .replace(/\/\/.*$/gm, "");
  const used = (name, exported = false) => new RegExp(`\\b${escape(name)}\\b`).test(code(exported ? `${current}\n${otherCurrent}` : current));
  // An import binding is in use when its local name appears as a free identifier: not a property
  // (`.name`, `name:`). shortcut: a name the file also declares (a `path` parameter) is only taken
  // as used by `name.x` or `name(`; telling the two apart properly needs a JS parser.
  const bindingUsed = (name) => {
    const text = code(current);
    const e = escape(name);
    const params = [...text.matchAll(/\(([^()]*)\)\s*(?:=>|\{)/g)].map((m) => m[1]);
    const shadowed =
      new RegExp(`\\b(?:const|let|var|function|class)\\s+${e}\\b`).test(text) || params.some((p) => new RegExp(`(?<![.\\w$])${e}\\b`).test(p));
    return new RegExp(shadowed ? `(?<![.\\w$])${e}\\s*(?:\\.\\s*[A-Za-z_$]|\\()` : `(?<![.\\w$])${e}\\b(?!\\s*:(?!:))`).test(text);
  };
  // Local names an import line binds: `a`, `a as b` -> b, `* as ns` -> ns, a default import.
  const importedNames = (line) =>
    line
      .replace(/from\s+["'][^"']*["'];?/, "")
      .replace(/^\s*import\b/, "")
      .replace(/[{}]/g, ",")
      .split(",")
      .map((part) => part.trim().split(/\s+as\s+/).pop().trim())
      .filter((n) => /^[A-Za-z_$][\w$]*$/.test(n) && n !== "type");
  const segs = segments(original);
  const src = lines(original);
  const fully = (s) => {
    for (let n = s.start; n <= s.end; n++) if (!removed.has(n)) return false;
    return true;
  };
  const touched = (s) => {
    for (let n = s.start; n <= s.end; n++) if (removed.has(n)) return true;
    return false;
  };
  const ok = new Map();
  for (const s of segs) {
    if (!touched(s)) continue;
    const where = `lines ${s.start}-${s.end}`;
    if (s.kind === "blank") ok.set(s, true);
    else if (s.kind === "tool") {
      if (!fully(s)) problems.push(`${where}: tool ${s.name} only partly removed`);
      else if (!ported.has(s.name)) problems.push(`${where}: tool ${s.name} removed but not ported to Rust`);
      else ok.set(s, true);
    } else if (s.kind === "helper") {
      if (!fully(s)) problems.push(`${where}: helper ${s.name} only partly removed`);
      else if (used(s.name, src[s.start - 1].startsWith("export"))) problems.push(`${where}: helper ${s.name} removed while still referenced`);
      else ok.set(s, true);
    } else if (s.kind === "import") {
      const bad = [];
      for (let n = s.start; n <= s.end; n++) {
        if (!removed.has(n)) continue;
        const l = src[n - 1];
        const names = importedNames(l);
        if (!names.length && !fully(s)) bad.push(n);
        for (const name of names) if (bindingUsed(name)) bad.push(`${n} (${name} still used)`);
      }
      if (bad.length) problems.push(`${where}: import lines removed while still needed: ${bad.join(", ")}`);
      else ok.set(s, true);
    } else if (s.kind !== "comment") problems.push(`${where}: ${s.kind} statement changed`);
  }
  // Comments may go with what follows them.
  segs.forEach((s, i) => {
    if (s.kind !== "comment" || !touched(s)) return;
    let j = i + 1;
    while (j < segs.length && (segs[j].kind === "comment" || segs[j].kind === "blank")) j++;
    if (!fully(s) || !segs[j] || !ok.get(segs[j]) || !fully(segs[j])) problems.push(`line ${s.start}: comment removed without what it describes`);
  });
  return problems;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  for (const c of [ORIGINAL, PR_M]) {
    try {
      git("cat-file", "-e", `${c}^{commit}`);
    } catch {
      console.error(`${c} is not in this clone's history (CI: actions/checkout with fetch-depth: 0)`);
      process.exit(2);
    }
  }
  const current = Object.fromEntries(FILES.map((f) => [f, fs.existsSync(path.join(repo, f)) ? fs.readFileSync(path.join(repo, f), "utf8") : null]));
  let failed = 0;
  for (const file of FILES) {
    if (current[file] === null) {
      console.log(`FAIL ${file}: deleted`);
      failed++;
      continue;
    }
    const { removed, added, problems } = removedLines(file);
    const others = FILES.filter((f) => f !== file).map((f) => current[f] ?? "").join("\n");
    if (added) problems.push(`${added} line(s) added or changed`);
    problems.push(...check(git("show", `${ORIGINAL}:${file}`), current[file], removed, others));
    if (problems.length) {
      failed++;
      for (const p of problems) console.log(`FAIL ${file}: ${p}`);
    } else console.log(`ok   ${file}: ${removed.size} line(s) removed, all of them allowed`);
  }
  console.log(`drift guard: ${failed ? "FAIL" : "pass"} (${ported.size} tools count as ported)`);
  process.exit(failed ? 1 : 0);
}

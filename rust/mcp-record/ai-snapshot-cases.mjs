// Port-only cases for browser-harness.mjs `check`: the AI snapshot (`mode: "ai"` refs, `diff`,
// `snapshot_after`) exists in the Rust server only, so the original server cannot record a golden
// for it. Each case is a script that calls tools through `call(tool, args)` (answers
// `{ isError, text }`; `{F}` is the fixture origin, `{TMP}` the case's scratch folder, which the
// script gets as `tmp` of its second argument, the server's `<tmp>` in the paths it answers) and asserts.

import assert from "node:assert/strict";
import fs from "node:fs";

const AI = "{F}/ai.html";
const UPLOAD = "{F}/upload.html";
const DOWNLOAD = "{F}/download.html";
const lines = (text) => text.split("\n");
/** The ref on the first snapshot line that matches `pattern`. */
const refOf = (snapshot, pattern) => {
  const line = lines(snapshot).find((l) => pattern.test(l));
  assert.ok(line, `no snapshot line matches ${pattern}:\n${snapshot}`);
  const ref = /\[ref=([A-Za-z0-9]+)\]/.exec(line)?.[1];
  assert.ok(ref, `no ref on: ${line}\n${snapshot}`);
  return ref;
};
const ok = (r, what) => {
  assert.equal(r.isError, false, `${what}: ${r.text}`);
  return r.text;
};
const fails = (r, expected, what) => {
  assert.equal(r.isError, true, `${what} should fail, answered: ${r.text}`);
  assert.match(r.text, expected, what);
};
const open = async (call) => {
  ok(await call("browser_navigate", { url: AI }), "navigate");
};
const snapshot = async (call, args = {}) => ok(await call("browser_aria_snapshot", { mode: "ai", ...args }), "snapshot");

const t = (name, script, extra = {}) => ({ tool: "browser_aria_snapshot", name: `ai-${name}`, steps: [], script, ...extra });

export const cases = [
  t("refs-drive-the-element-tools", async (call) => {
    await open(call);
    const tree = await snapshot(call);
    const [who, add, agree, pick, upload, a, b] = [
      /textbox "Who"/,
      /button "Add item"/,
      /checkbox "Agree"/,
      /combobox "Pick"/,
      /button "Upload"/,
      /button "Drag A"/,
      /button "Drop B"/,
    ].map((p) => refOf(tree, p));

    assert.match(ok(await call("browser_fill", { ref: who, text: "Ann" }), "fill"), /^filled aria-ref=/);
    assert.equal(ok(await call("browser_input_value", { selector: "#who" }), "input_value"), "Ann");
    ok(await call("browser_type", { ref: who, text: "!" }), "type");
    assert.equal(ok(await call("browser_input_value", { ref: who }), "input_value by ref"), "Ann!");
    ok(await call("browser_press_on", { ref: who, key: "End" }), "press_on");
    ok(await call("browser_focus", { ref: who }), "focus");

    ok(await call("browser_click", { ref: add }), "click");
    assert.equal(ok(await call("browser_get_text", { selector: "#out" }), "status"), "added 1");
    ok(await call("browser_double_click", { ref: add }), "double_click");
    ok(await call("browser_right_click", { ref: add }), "right_click");
    ok(await call("browser_hover", { ref: add }), "hover");

    ok(await call("browser_set_checkbox", { ref: agree, checked: true }), "set_checkbox");
    assert.equal(ok(await call("browser_evaluate", { expression: "document.getElementById('ok').checked" }), "checked"), "true");
    ok(await call("browser_select_option", { ref: pick, value: "b" }), "select_option");
    assert.equal(ok(await call("browser_evaluate", { expression: "document.getElementById('pick').value" }), "picked"), "b");

    assert.equal(ok(await call("browser_get_text", { ref: add }), "get_text"), "Add item");
    assert.equal(ok(await call("browser_get_attribute", { ref: add, name: "id" }), "get_attribute"), "add");
    assert.match(ok(await call("browser_get_html", { ref: add }), "get_html"), /<button id="add"/);
    assert.match(ok(await call("browser_get_texts", { ref: add }), "get_texts"), /Add item/);
    assert.match(ok(await call("browser_exists", { ref: add }), "exists"), /"exists":\s*true/);
    assert.match(ok(await call("browser_count", { ref: add }), "count"), /"count":\s*1/);
    assert.match(ok(await call("browser_element_state", { ref: add }), "element_state"), /"visible":\s*true/);
    assert.match(ok(await call("browser_bounding_box", { ref: add }), "bounding_box"), /"width"/);
    assert.match(ok(await call("browser_wait_for_selector", { ref: add, state: "visible" }), "wait_for_selector"), /^ready: aria-ref=/);
    ok(await call("browser_scroll", { ref: add }), "scroll");
    ok(await call("browser_element_screenshot", { ref: add }), "element_screenshot");
    ok(await call("human_move", { ref: add }), "human_move");
    ok(await call("human_click", { ref: add }), "human_click");
    ok(await call("human_fill", { ref: who, text: "Bo" }), "human_fill");
    ok(await call("browser_drag", { from_ref: a, to_ref: b }), "drag by refs");
    ok(await call("browser_drag", { from_ref: a, to: "#db" }), "drag by a ref and a selector");

    // The ref of a file input comes from the same snapshot.
    ok(await call("browser_set_files", { ref: upload, paths: ["{TMP}/a.txt"] }), "set_files");
    assert.equal(ok(await call("browser_get_text", { selector: "#out" }), "status"), "file a.txt");

    // A snapshot of one element: its refs are the ones valid afterwards.
    const list = ok(await call("browser_aria_snapshot", { mode: "ai", ref: refOf(tree, /button "Add item"/) }), "snapshot of a ref");
    assert.match(list, /Add item/);
  }, { files: { "a.txt": "hello" } }),

  t("set-files-through-the-button", async (call) => {
    ok(await call("browser_navigate", { url: UPLOAD }), "navigate");
    const status = async () => ok(await call("browser_get_text", { selector: "#out" }), "status");
    // A hidden input behind a button and one made on the click, never attached.
    ok(await call("browser_set_files", { selector: "#hidden", paths: ["{TMP}/a.txt"] }), "button of a hidden input");
    assert.equal(await status(), "hidden a.txt:5");
    ok(await call("browser_set_files", { selector: "#made", paths: ["{TMP}/a.txt", "{TMP}/b.txt"] }), "button that makes its input");
    assert.equal(await status(), "made a.txt:5,b.txt:3");
    ok(await call("browser_set_files", { selector: "#late", paths: ["{TMP}/b.txt"] }), "button that opens the picker later");
    assert.equal(await status(), "late b.txt:3");
    const tree = await snapshot(call);
    ok(await call("browser_set_files", { ref: refOf(tree, /button "Hidden"/), paths: ["{TMP}/b.txt"] }), "button by ref");
    assert.equal(await status(), "hidden b.txt:3");

    fails(await call("browser_set_files", { selector: "#hidden", paths: ["{TMP}/a.txt", "{TMP}/b.txt"] }), /can only accept single file/, "two files for one");
    fails(await call("browser_set_files", { selector: "#none", paths: ["{TMP}/a.txt"] }), /opened no file picker/, "a button without a picker");
    // A failure leaves the tool usable, and calls sent together each answer their own picker.
    ok(await call("browser_set_files", { selector: "#made", paths: ["{TMP}/a.txt"] }), "after a failure");
    assert.equal(await status(), "made a.txt:5");
    const together = await Promise.all([
      call("browser_set_files", { selector: "#late", paths: ["{TMP}/b.txt"] }),
      call("browser_set_files", { selector: "#hidden", paths: ["{TMP}/a.txt"] }),
    ]);
    for (const r of together) ok(r, "calls sent together");
    const log = ok(await call("browser_get_text", { selector: "#log" }), "log").split(";").slice(-3).sort();
    assert.deepEqual(log, ["", "hidden a.txt:5", "late b.txt:3"]);
  }, { files: { "a.txt": "hello", "b.txt": "abc" } }),

  t("download-by-its-link", async (call) => {
    ok(await call("browser_navigate", { url: DOWNLOAD }), "navigate");
    const save = (args) => call("browser_wait_for_download", { dir: "{TMP}/dl", ...args });
    // One call clicks the link and saves the file, twice: by selector and by ref.
    assert.match(ok(await save({ selector: "#dl-fast" }), "by selector"), /hello\.txt/);
    const tree = await snapshot(call);
    assert.match(ok(await save({ ref: refOf(tree, /link "Download now"/) }), "by ref"), /hello\.txt/);
    // Sent together: each call saves the file of its own click.
    const both = await Promise.all(["#dl", "#dl-fast"].map((selector) => save({ selector })));
    assert.match(ok(both[0], "slow of two"), /hello\.txt\?delay=500/);
    assert.doesNotMatch(ok(both[1], "fast of two"), /delay/);
    // A link to a new tab: the tab never loads anything and closes.
    ok(await call("browser_evaluate", { expression: "document.querySelector('#dl-fast').target = '_blank'" }), "new tab link");
    assert.match(ok(await save({ selector: "#dl-fast" }), "through a new tab"), /hello\.txt/);
    const started = Date.now();
    fails(await save({ selector: "body", timeout_ms: 500 }), /Timeout 500ms exceeded/, "nothing to download");
    fails(await save({ selector: "#nope", timeout_ms: 500 }), /locator\.click: Timeout 500ms/, "a link that is not there");
    fails(await save({ selector: "" }), /selector is empty/, "an empty selector");
    fails(await save({ selector: "a[", timeout_ms: 60000 }), /locator\.click/, "a click that fails");
    assert.ok(Date.now() - started < 20000, "a failed click ends the wait");
  }),

  t("ref-errors-say-what-to-do", async (call) => {
    await open(call);
    const again = /take a new snapshot with browser_aria_snapshot \(mode "ai"\)/i;
    fails(await call("browser_click", { ref: "e1" }), /no mode "ai" snapshot of this page/, "no snapshot yet");
    const tree = await snapshot(call);
    fails(await call("browser_click", { ref: "e999" }), again, "unknown ref");
    fails(await call("browser_click", { ref: "e999" }), /not in the latest snapshot/, "unknown ref");
    fails(await call("browser_click", { selector: "#add", ref: "e1" }), /exactly one of selector or ref, got both/, "both");
    fails(await call("browser_click", {}), /expected string, received undefined at selector/, "neither");
    fails(await call("browser_click", { ref: "e1 >> nth=1" }), /is not a ref/, "a selector in a ref");
    fails(await call("browser_drag", { from_ref: "e1", from: "#a", to: "#b" }), /got both/, "drag both");

    // An element that went away.
    const remove = refOf(tree, /button "Remove me"/);
    ok(await call("browser_click", { ref: remove }), "click Remove me");
    fails(await call("browser_click", { ref: remove }), /no longer matches an element/, "removed element");
    assert.match(ok(await call("browser_exists", { ref: remove }), "exists"), /"exists":\s*false/);
    assert.match(ok(await call("browser_count", { ref: remove }), "count"), /"count":\s*0/);
    ok(await call("browser_wait_for_selector", { ref: remove, state: "detached", timeout_ms: 5000 }), "wait for it to go");
    // An unknown ref counts as gone; a malformed one is refused.
    ok(await call("browser_wait_for_selector", { ref: "e999", state: "detached", timeout_ms: 5000 }), "wait for an unknown ref to go");
    fails(await call("browser_wait_for_selector", { ref: "e1 >> nth=0", state: "detached" }), /is not a ref/, "malformed ref");

    // A snapshot of another kind takes the page's refs away.
    const add = refOf(tree, /button "Add item"/);
    ok(await call("browser_aria_snapshot"), "plain snapshot");
    fails(await call("browser_click", { ref: add }), /not in the latest snapshot/, "ref after a plain snapshot");
    const fresh = await snapshot(call);
    ok(await call("browser_click", { ref: refOf(fresh, /button "Add item"/) }), "click after a new snapshot");

    // A page that navigated.
    const link = refOf(fresh, /link "Go to form"/);
    ok(await call("browser_click", { ref: link }), "click the link");
    ok(await call("browser_wait_for_url", { url: "**/form.html" }), "wait for the form");
    fails(await call("browser_click", { ref: add }), /stale: the page navigated/, "ref after a navigation");
    fails(await call("browser_get_text", { ref: add }), /stale: the page navigated/, "get_text after a navigation");
    fails(await call("browser_wait_for_selector", { ref: add, state: "visible", timeout_ms: 1000 }), /stale/, "wait for a stale ref");
  }),

  t("diff-shows-only-what-changed", async (call) => {
    await open(call);
    const first = ok(await call("browser_aria_snapshot", { diff: true }), "first diff");
    assert.match(first, /no earlier snapshot of this page and scope/);
    assert.match(first, /\[ref=e\d+\]/, "diff implies mode ai");
    assert.equal(ok(await call("browser_aria_snapshot", { diff: true }), "second diff"), "no changes since the previous snapshot");

    ok(await call("browser_click", { selector: "#add" }), "click");
    const diff = ok(await call("browser_aria_snapshot", { diff: true }), "diff after a click");
    assert.match(diff, /^snapshot diff: \d+ lines added, \d+ removed/);
    assert.match(diff, /^\+ .*item 1/m);
    assert.doesNotMatch(diff, /row 20/, "unchanged rows stay out");
    assert.ok(diff.length < first.length / 2, `${diff.length} vs ${first.length}`);
    assert.equal(ok(await call("browser_aria_snapshot", { diff: true }), "diff again"), "no changes since the previous snapshot");

    // A plain snapshot is not the base: the AI one before it is.
    ok(await call("browser_click", { selector: "#add" }), "click");
    ok(await call("browser_aria_snapshot"), "plain snapshot");
    assert.match(ok(await call("browser_aria_snapshot", { diff: true }), "diff over a plain snapshot"), /^\+ .*item 2/m);

    // Another scope has no base.
    assert.match(ok(await call("browser_aria_snapshot", { selector: "#list", diff: true }), "scoped diff"), /no earlier snapshot/);

    // A new document starts over.
    ok(await call("browser_navigate", { url: "{F}/form.html" }), "navigate");
    ok(await call("browser_navigate", { url: AI }), "navigate back");
    assert.match(ok(await call("browser_aria_snapshot", { diff: true }), "diff after navigating"), /no earlier snapshot/);
    ok(await call("browser_reload"), "reload");
    assert.match(ok(await call("browser_aria_snapshot", { diff: true }), "diff after a reload"), /no earlier snapshot/);
  }),

  t("refs-cover-the-main-frame-only", async (call) => {
    ok(await call("browser_navigate", { url: "{F}/ai-frame.html" }), "navigate");
    const inFrame = "#kid >> internal:control=enter-frame >> body";
    // The plain tree of a frame still works.
    ok(await call("browser_aria_snapshot", { selector: inFrame }), "plain snapshot of the frame");
    // Refs of a frame's elements would resolve in the main frame: refused.
    fails(await call("browser_aria_snapshot", { mode: "ai", selector: inFrame }), /main frame only/, "ai snapshot of a frame");
    fails(await call("browser_aria_snapshot", { diff: true, selector: inFrame }), /main frame only/, "diff of a frame");
    // The main frame's own ref still works, and the iframe element is in it.
    const tree = await snapshot(call);
    ok(await call("browser_click", { ref: refOf(tree, /button "Top button"/) }), "click in the main frame");
    assert.equal(ok(await call("browser_get_text", { selector: "#out" }), "out"), "top clicked");
  }),

  t("each-tab-keeps-its-own-snapshot", async (call) => {
    await open(call);
    ok(await call("browser_aria_snapshot", { mode: "ai" }), "snapshot of tab 0");
    ok(await call("browser_open_tab", { url: AI }), "open a tab");
    assert.match(ok(await call("browser_aria_snapshot", { diff: true }), "diff of the new tab"), /no earlier snapshot/);
    ok(await call("browser_switch_tab", { index: 0 }), "back to tab 0");
    ok(await call("browser_click", { selector: "#add" }), "click");
    assert.match(ok(await call("browser_aria_snapshot", { diff: true }), "diff of tab 0"), /^\+ .*item 1/m);
  }),

  t("snapshot-after-appends-the-page", async (call) => {
    await open(call);
    // Nothing asked: nothing added.
    assert.equal(ok(await call("browser_click", { selector: "#add" }), "plain click"), "clicked #add");
    ok(await call("browser_aria_snapshot", { mode: "ai" }), "base snapshot");

    const diff = ok(await call("browser_click", { selector: "#add", snapshot_after: "diff" }), "click with a diff");
    assert.match(diff, /^clicked #add\n\nSnapshot after \(diff\):\nsnapshot diff: /);
    assert.match(diff, /^\+ .*item 2/m);
    assert.doesNotMatch(diff, /row 20/);

    const same = ok(await call("browser_hover", { selector: "#add", snapshot_after: "diff" }), "hover with a diff");
    assert.match(same, /Snapshot after \(diff\):\nno changes since the previous snapshot/);

    const full = ok(await call("browser_fill", { selector: "#who", text: "Ann", snapshot_after: "full" }), "fill with the page");
    assert.match(full, /^filled #who\n\nSnapshot after \(full\):\n/);
    assert.match(full, /textbox "Who"/);
    assert.match(full, /row 40/);

    // No earlier snapshot of this document: the whole page, whatever was asked.
    const nav = JSON.parse(ok(await call("browser_navigate", { url: AI, snapshot_after: "diff" }), "navigate with a diff"));
    assert.equal(nav.snapshot_kind, "full");
    assert.match(nav.snapshot, /heading "AI snapshot"/);
    assert.match(nav.url, /ai\.html$/);

    // The refs of that snapshot work.
    const ref = refOf(nav.snapshot, /button "Add item"/);
    const viaRef = ok(await call("browser_click", { ref, snapshot_after: "diff" }), "click by ref with a diff");
    assert.match(viaRef, /Snapshot after \(diff\):\nsnapshot diff: /);
    assert.match(viaRef, /^\+ .*item 1/m);

    ok(await call("browser_press", { key: "Tab", snapshot_after: "diff" }), "press");
    ok(await call("browser_press_on", { selector: "#who", key: "End", snapshot_after: "diff" }), "press_on");
    ok(await call("browser_type", { selector: "#who", text: "x", snapshot_after: "diff" }), "type");
    ok(await call("browser_select_option", { selector: "#pick", value: "b", snapshot_after: "diff" }), "select_option");
    ok(await call("browser_set_checkbox", { selector: "#ok", checked: true, snapshot_after: "diff" }), "set_checkbox");
    ok(await call("browser_double_click", { selector: "#add", snapshot_after: "diff" }), "double_click");
    ok(await call("browser_right_click", { selector: "#add", snapshot_after: "diff" }), "right_click");
    fails(await call("browser_click", { selector: "#add", snapshot_after: "nope" }), /expected one of "diff"\|"full"/, "bad snapshot_after");
  }),

  t("snapshot-after-is-capped-and-keeps-urls-safe", async (call) => {
    await open(call);
    // The action is done even when the page after it is too big to return whole.
    ok(await call("browser_evaluate", { expression: "for (let i = 0; i < 5000; i++) list.append(Object.assign(document.createElement('li'), { textContent: 'bulk row ' + i })); 1" }), "grow the page");
    const big = ok(await call("browser_click", { selector: "#add", snapshot_after: "full" }), "click with a big page");
    assert.match(big, /\[Output cut: showing the first 50000 of \d+ characters\./);
    assert.ok(big.length < 51000 + 600, `${big.length}`);

    // Absolute URLs in the snapshot have their secrets masked, as the URL tools do.
    const full = ok(await call("browser_aria_snapshot", { mode: "ai" }), "ai snapshot");
    assert.match(full, /token=REDACTED/);
    assert.doesNotMatch(full, /SECRET123/);
    const after = ok(await call("browser_hover", { selector: "#add", snapshot_after: "full" }), "hover with the page");
    assert.doesNotMatch(after, /SECRET123/);
  }),

  t("find-searches-the-snapshot-and-gives-refs", async (call, { tmp }) => {
    await open(call);
    // No snapshot yet: one is taken, and its refs work.
    const first = ok(await call("browser_find", { query: "add item" }), "find");
    assert.match(first, /^1 matching lines of \d+ \(new snapshot\)/);
    const ref = refOf(first, /button "Add item"/);
    ok(await call("browser_click", { ref }), "click the found ref");
    assert.equal(ok(await call("browser_get_text", { selector: "#out" }), "status"), "added 1");

    // The latest snapshot is searched again, even though the page moved on; fresh looks anew.
    const stale = ok(await call("browser_find", { query: "item 1" }), "find in the latest snapshot");
    assert.match(stale, /^No line of the AI snapshot \(\d+ lines, latest snapshot\) matches "item 1"\./);
    const fresh = ok(await call("browser_find", { query: "item 1", fresh: true }), "fresh find");
    assert.match(fresh, /\(new snapshot\)/);
    assert.match(fresh, /^\d+: .*item 1/m);

    // Context lines, a regex, case, and a line without a ref of its own.
    const near = ok(await call("browser_find", { query: "row 20", context: 1 }), "context");
    assert.equal(near.split("\n").filter((l) => /^\d+- /.test(l)).length, 2, near);
    assert.match(ok(await call("browser_find", { query: "row (3|4)$", regex: true, context: 0 }), "regex"), /^2 matching lines/);
    assert.match(ok(await call("browser_find", { query: "ADD ITEM", ignore_case: false }), "case"), /^No line/);
    assert.match(ok(await call("browser_find", { query: "row 7", context: 0 }), "row"), /\(inside \[ref=e\d+\]\)|\[ref=e\d+\]/);
    fails(await call("browser_find", { query: "(", regex: true }), /not a valid regex/, "bad regex");
    fails(await call("browser_find", { query: "" }), /query is empty/, "empty query");
    fails(await call("browser_find", { query: "x".repeat(501) }), /query is longer/, "long query");
    fails(await call("browser_find", { query: "(((a{100}){100}){100}){100}", regex: true }), /not a valid regex/, "huge regex");

    // A match that sits in the context of the one before it is still a match: N: and its own ref.
    for (const context of [1, 2]) {
      const pair = ok(await call("browser_find", { query: "row (20|21)$", regex: true, context }), "adjacent");
      assert.match(pair, /^2 matching lines/, pair);
      assert.equal(lines(pair).filter((l) => /^\d+: /.test(l)).length, 2, pair);
      assert.ok(lines(pair).filter((l) => /^\d+- /.test(l)).length >= 1, pair);
    }

    // Letter case is ignored in every script, in plain text and in a regex.
    const vi = "\u0111\u0103ng nh\u1eadp";
    assert.match(ok(await call("browser_find", { query: vi, context: 0 }), "Vietnamese"), /^1 matching lines?/m);
    assert.match(ok(await call("browser_find", { query: "^.*" + vi, regex: true, context: 0 }), "Vietnamese regex"), /^\d+: .*heading/m);
    assert.match(ok(await call("browser_find", { query: "GR\u00d6\u00dfE", context: 0 }), "German"), /Gr\u00f6\u00dfe/);
    assert.match(ok(await call("browser_find", { query: vi, ignore_case: false, context: 0 }), "exact case"), /^No line/);

    // The answer is capped like the other page text, or goes to a file.
    assert.match(ok(await call("browser_find", { query: "row", max_chars: 200 }), "cap"), /\[Output cut: showing the first 200 of \d+ characters\./);
    const saved = JSON.parse(ok(await call("browser_find", { query: "row", filename: "find/rows.txt" }), "file"));
    assert.match(fs.readFileSync(saved.path.replace("<tmp>", tmp), "utf8"), /row 40/);

    // After a plain snapshot the refs are gone, so find takes a new one instead of giving dead refs.
    ok(await call("browser_aria_snapshot"), "plain snapshot");
    assert.match(ok(await call("browser_find", { query: "add item" }), "find after plain"), /\(new snapshot\)/);
  }),

  t("fill-form-fills-fields-and-stops-at-the-first-error", async (call) => {
    await open(call);
    const tree = await snapshot(call);
    const [who, agree] = [/textbox "Who"/, /checkbox "Agree"/].map((p) => refOf(tree, p));
    const value = async (expression) => ok(await call("browser_evaluate", { expression }), expression);
    const state = async () => ({
      who: await value("document.getElementById('who').value"),
      ok: (await value("document.getElementById('ok').checked")) === "true",
      pick: await value("document.getElementById('pick').value"),
    });

    const done = ok(
      await call("browser_fill_form", {
        fields: [
          { ref: who, value: "Ann" },
          { ref: agree, type: "checkbox", value: true },
          { selector: "#pick", type: "select", value: "Beta", by: "label" },
        ],
      }),
      "fill_form",
    );
    assert.match(done, /"filled":\s*3/);
    assert.deepEqual(await state(), { who: "Ann", ok: true, pick: "b" });

    // Text, human timing, and the page after it.
    const human = ok(
      await call("browser_fill_form", {
        fields: [{ ref: who, value: "Cy" }, { selector: "#ok", type: "checkbox", value: "false" }],
        human: true,
        snapshot_after: "diff",
      }),
      "human fill_form",
    );
    assert.match(human, /"filled":\s*2/);
    assert.match(human, /"snapshot_kind":\s*"diff"/);
    // The harness's Chromium has no real Motion domain, so human typing does not reach the field.
    const afterHuman = await state();
    assert.deepEqual([afterHuman.ok, afterHuman.pick], [false, "b"]);

    // The first field that fails ends it, and is named; what came before stays, what came after is not tried.
    const failed = await call("browser_fill_form", {
      fields: [{ ref: who, value: "Dee" }, { ref: "e999", value: "x" }, { selector: "#pick", type: "select", value: "a" }],
    });
    fails(failed, /field 2 failed: .*not in the latest snapshot.*1 earlier field\(s\) done/, "second field");
    assert.deepEqual(await state(), { who: "Dee", ok: false, pick: "b" });

    fails(await call("browser_fill_form", { fields: [] }), /fields is empty/, "empty");
    fails(await call("browser_fill_form", { fields: [{ selector: "#who", type: "radio", value: "x" }] }), /field 1 is invalid: type "radio"/, "unknown type");
    fails(await call("browser_fill_form", { fields: [{ selector: "#who", ref: who, value: "x" }] }), /field 1 is invalid: .*got both/, "both");

    // Every field is checked before any is filled: a bad later field leaves the page as it was.
    const invalid = await call("browser_fill_form", {
      fields: [{ ref: who, value: "Eve" }, { selector: "#pick", type: "select", value: 7 }],
    });
    fails(invalid, /field 2 is invalid: .*nothing was filled/, "invalid second field");
    assert.deepEqual(await state(), { who: "Dee", ok: false, pick: "b" });

    // A field that fails after others were filled still reports the page as it is.
    const withPage = await call("browser_fill_form", {
      fields: [{ ref: who, value: "Fay" }, { ref: "e999", value: "x" }],
      snapshot_after: "full",
    });
    fails(withPage, /field 2 failed: [\s\S]*Snapshot after \(full\):[\s\S]*button "Add item"/, "failure with the page");
    assert.equal((await state()).who, "Fay");
  }),

  t("human-fill-with-clear-empties-a-multi-line-field", async (call) => {
    await open(call);
    const note = async () => ok(await call("browser_evaluate", { expression: "document.getElementById('note').value" }), "note");
    assert.match(await note(), /line one\nline two\nline three/);
    ok(await call("browser_focus", { selector: "#note" }), "focus");
    // The harness's Chromium has no real Motion typing, but the clearing is the page's own selection
    // and key: a triple click would only have selected one line.
    ok(await call("human_fill", { selector: "#note", text: "x", clear: true }), "human_fill clear");
    assert.doesNotMatch(await note(), /line/);
  }),

  t("screenshot-and-pdf-go-to-a-file-and-evaluate-is-capped", async (call, { tmp }) => {
    await open(call);
    const tree = await snapshot(call);
    const saved = async (tool, args) => {
      const out = JSON.parse(ok(await call(tool, args), tool));
      return { ...out, path: out.path.replace("<tmp>", tmp) };
    };
    const head = (path, n) => fs.readFileSync(path).subarray(0, n);

    // The default stays a PNG image; jpeg says so.
    assert.match(ok(await call("browser_screenshot"), "png"), /"mimeType":"image\/png"/);
    const jpeg = ok(await call("browser_screenshot", { type: "jpeg", quality: 40 }), "jpeg");
    assert.match(jpeg, /"mimeType":"image\/jpeg"/);

    // A file: path and size back, the bytes are the image, the name is held to the output folder rules.
    const png = await saved("browser_screenshot", { filename: "shots/page.png" });
    assert.deepEqual([...head(png.path, 4)], [0x89, 0x50, 0x4e, 0x47]);
    assert.equal(fs.statSync(png.path).size, png.bytes);
    assert.equal(png.type, "png");
    const small = await saved("browser_screenshot", { type: "jpeg", quality: 30, filename: "shots/page.jpg" });
    assert.deepEqual([...head(small.path, 3)], [0xff, 0xd8, 0xff]);
    assert.ok(small.bytes < png.bytes, `${small.bytes} vs ${png.bytes}`);
    const element = await saved("browser_screenshot", { ref: refOf(tree, /button "Add item"/), filename: "shots/add.png" });
    assert.ok(element.bytes < png.bytes, "an element is smaller than the page");
    fails(await call("browser_screenshot", { filename: "../escape.png" }), /filename/, "path outside the folder");
    fails(await call("browser_screenshot", { quality: 50 }), /quality only applies to type "jpeg"/, "quality of a png");
    fails(await call("browser_screenshot", { full_page: true, selector: "#add" }), /full_page does not apply/, "full page of an element");

    // The PDF: the file, or the whole base64 text; one over max_chars is an error, never a cut file.
    const pdf = await saved("browser_pdf", { filename: "shots/page.pdf" });
    assert.equal(head(pdf.path, 4).toString("latin1"), "%PDF");
    assert.equal(pdf.type, "pdf");
    // The harness shows a PDF's base64 as its decoded size: the whole text decodes to the file's size.
    const whole = JSON.parse(ok(await call("browser_pdf", { max_chars: 500000 }), "pdf whole"));
    assert.ok(Math.abs(whole.pdf.bytes - pdf.bytes) < pdf.bytes / 10, `${whole.pdf.bytes} vs ${pdf.bytes}`);
    fails(await call("browser_pdf", { max_chars: 100 }), /the PDF is about \d+ bytes.*over max_chars 100; pass filename/, "pdf over max_chars");

    // A long evaluate result is cut, or saved.
    assert.match(ok(await call("browser_evaluate", { expression: "'x'.repeat(1000)", max_chars: 10 }), "evaluate cap"), /\[Output cut: showing the first 10 of \d+ characters\./);
    assert.equal(ok(await call("browser_evaluate", { expression: "'x'.repeat(60)" }), "evaluate small"), "x".repeat(60));
    const long = await saved("browser_evaluate", { expression: "'y'.repeat(60000)", filename: "eval/long.txt" });
    assert.equal(fs.readFileSync(long.path, "utf8"), "y".repeat(60000));
    assert.match(ok(await call("browser_evaluate", { expression: "'y'.repeat(60000)" }), "evaluate default cap"), /\[Output cut: showing the first 50000 of 60000 characters\./);
  }),
];

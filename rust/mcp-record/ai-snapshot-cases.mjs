// Port-only cases for browser-harness.mjs `check`: the AI snapshot (`mode: "ai"` refs, `diff`,
// `snapshot_after`) exists in the Rust server only, so the original server cannot record a golden
// for it. Each case is a script that calls tools through `call(tool, args)` (answers
// `{ isError, text }`; `{F}` is the fixture origin, `{TMP}` the case's scratch folder) and asserts.

import assert from "node:assert/strict";

const AI = "{F}/ai.html";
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
];

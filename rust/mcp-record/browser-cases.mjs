// Cases for browser-harness.mjs: every browser tool of mcp/index.js at 5c991411, at least two
// cases each, plus the selector matrix and a tools/call carrying `task`.
//
// A case runs against a fresh Chromium, mock launcher and server. Placeholders in arguments:
// {F} fixture origin (http://127.0.0.1:<port>), {X} a cross-site origin for the same server
// (http://localhost:<port>), {TMP} the case's scratch directory. `profile_id: "p1"` is added to
// every call that names no profile itself.
//
//   running: false   the profile starts stopped (default: running, one about:blank tab)
//   timeout: true    waits out a fixed 15000 ms timeout; all of these run in the last shard
//   files            files written into {TMP} before the case
//   observe          extra facts recorded after the steps: "alive" (Chromium still running),
//                    "downloads" (name + sha256 of files under {TMP}/dl)

const c = (call, args = {}) => ({ call, args });
const go = (path) => c("browser_navigate", { url: `{F}/${path}` });
const evaluate = (expression) => c("browser_evaluate", { expression });
const par = (...steps) => ({ parallel: steps });
const out = c("browser_get_text", { selector: "#out" });
// Sends the page to form.html 1000 ms after this step, so the commit lands while the wait beside it
// polls: never during browser_navigate's reads, and at least ~1.1 s after the wait is sent (100 ms
// stagger plus the delay), so its first attempt normally runs first (patchright caches a world
// whose creation reply arrives after a commit, and every later attempt then fails). The
// wait's 10000 ms leaves a loaded machine room for the navigation itself.
const jump = evaluate('fetch("/delay?ms=1000").then(() => { location.href = "/form.html"; }), "jump scheduled"');

// A #late button whose click writes #out: `before` runs on it at once, `after` 300 ms later.
const late = (before, after) =>
  `const b = document.createElement('button'); b.id = 'late'; b.textContent = 'Late'; b.onclick = () => out.textContent = 'late'; ` +
  `const cover = document.createElement('div'); document.body.append(b); ${before}; setTimeout(() => { ${after}; }, 300); 1`;
const t = (tool, name, steps, extra = {}) => ({ tool, name: `${tool}-${name}`, steps, ...extra });
const timeoutCase = (tool, args, pre = go("form.html")) =>
  t(tool, "timeout", [pre, c(tool, { selector: "#missing", ...args })], { timeout: true });

export const cases = [
  // ---- lifecycle / challenge ----
  t("safe_open_url", "running", [c("safe_open_url", { url: "{F}/index.html" }), c("browser_current_url")]),
  t("safe_open_url", "starts-and-restores", [c("safe_open_url", { url: "{F}/index.html" })], { running: false, observe: ["alive"] }),
  t("safe_open_url", "keep-running", [c("safe_open_url", { url: "{F}/form.html", keep_running: true }), c("browser_current_url")], {
    running: false,
    observe: ["alive"],
  }),
  t("safe_open_url", "by-query", [c("safe_open_url", { profile_query: "harness", url: "{F}/index.html" })]),
  t("safe_open_url", "not-http", [c("safe_open_url", { url: "file:///etc/hosts" })]),
  t("safe_open_url", "challenge-no-wait", [c("safe_open_url", { url: "{F}/challenge", verification_timeout_ms: 0 })]),
  t("challenge_status", "clean", [go("index.html"), c("challenge_status")]),
  t("challenge_status", "header-challenge", [go("challenge"), c("challenge_status")]),
  t("challenge_status", "turnstile", [go("turnstile.html"), c("challenge_status")]),
  t("challenge_status", "not-running", [c("challenge_status")], { running: false }),
  t("wait_for_human_verification", "not-running", [c("wait_for_human_verification")], { running: false }),
  t("wait_for_human_verification", "clean", [go("index.html"), c("wait_for_human_verification", { timeout_ms: 5000 })]),
  t("wait_for_human_verification", "clears", [go("challenge-clears.html"), c("wait_for_human_verification", { timeout_ms: 10000 })]),
  t("wait_for_human_verification", "times-out", [go("challenge-content.html"), c("wait_for_human_verification", { timeout_ms: 1000 })]),
  t("devtools_context", "running", [go("index.html"), c("devtools_context")]),
  t("devtools_context", "autostart", [c("devtools_context")], { running: false, observe: ["alive"] }),
  t("stop_profile", "connected", [go("index.html"), c("stop_profile")], { observe: ["alive"] }),
  t("stop_profile", "not-connected", [c("stop_profile")], { observe: ["alive"] }),

  // ---- navigation / reading ----
  t("browser_navigate", "ok", [go("index.html")]),
  t("browser_navigate", "not-found", [go("missing-page.html")]),
  t("browser_navigate", "refused", [c("browser_navigate", { url: "http://127.0.0.1:9/" })]),
  t("browser_navigate", "autostart", [go("index.html")], { running: false }),
  t("browser_navigate", "challenge", [go("challenge-content.html")]),
  // Without a dialog handler Playwright accepts beforeunload, so the navigation goes through.
  t("browser_navigate", "beforeunload", [go("index.html"), evaluate("window.onbeforeunload = () => 'stay'; 1"), go("form.html"), c("browser_current_url")]),
  t("browser_evaluate", "values", [
    go("index.html"),
    evaluate("1 + 2"),
    evaluate("({ a: [1, 'x', null], b: { c: true } })"),
    evaluate("undefined"),
    evaluate("Promise.resolve('later')"),
    evaluate("document.title"),
    evaluate("typeof window.mainWorldVar"),
  ]),
  // A shared object prints twice; only a cycle fails, with V8's message.
  t("browser_evaluate", "shared-and-cycle", [go("index.html"), evaluate("(() => { const x = { a: 1 }; return [x, x]; })()"), evaluate("(() => { const o = { a: {} }; o.a.b = o; return o; })()")]),
  t("browser_evaluate", "errors", [go("index.html"), evaluate("nope.nope"), evaluate("throw new Error('boom')"), evaluate("NaN"), evaluate("-0")]),
  t("browser_content", "index", [go("index.html"), c("browser_content")]),
  t("browser_content", "blank", [c("browser_content")]),
  t("browser_current_url", "blank", [c("browser_current_url")]),
  t("browser_current_url", "after-navigate", [go("form.html"), c("browser_current_url")]),
  t("browser_back", "history", [go("index.html"), go("form.html"), c("browser_back"), c("browser_forward")]),
  t("browser_back", "no-history", [c("browser_back")]),
  t("browser_forward", "no-history", [go("index.html"), c("browser_forward")]),
  t("browser_forward", "after-back", [go("index.html"), go("frames.html"), c("browser_back"), c("browser_forward"), c("browser_current_url")]),
  t("browser_reload", "keeps-url", [go("index.html"), c("browser_click", { selector: "#btn" }), c("browser_reload"), out]),
  t("browser_reload", "blank", [c("browser_reload")]),
  t("browser_text", "index", [go("index.html"), c("browser_text")]),
  t("browser_text", "empty", [go("empty.html"), c("browser_text")]),
  t("browser_get_text", "element", [go("index.html"), c("browser_get_text", { selector: "#intro" })]),
  t("browser_get_text", "first-of-many", [go("index.html"), c("browser_get_text", { selector: "#items li" })]),
  timeoutCase("browser_get_text", {}),
  // The page navigates while the locator searches: the search starts again in the new document.
  t("browser_get_text", "navigates-meanwhile", [go("empty.html"), evaluate("setTimeout(() => { location.href = '/index.html'; }, 40); 1"), c("browser_get_text", { selector: "#intro" })]),
  t("browser_get_texts", "list", [go("index.html"), c("browser_get_texts", { selector: "#items li" })]),
  t("browser_get_texts", "none", [go("index.html"), c("browser_get_texts", { selector: ".nothing" })]),
  t("browser_get_attribute", "present", [go("index.html"), c("browser_get_attribute", { selector: "#box", name: "data-kind" })]),
  t("browser_get_attribute", "absent", [go("index.html"), c("browser_get_attribute", { selector: "#box", name: "data-none" })]),
  timeoutCase("browser_get_attribute", { name: "id" }),
  t("browser_get_html", "selector", [go("index.html"), c("browser_get_html", { selector: "#items" })]),
  t("browser_get_html", "document", [go("empty.html"), c("browser_get_html")]),
  t("browser_exists", "yes", [go("index.html"), c("browser_exists", { selector: "#intro" })]),
  t("browser_exists", "no", [go("index.html"), c("browser_exists", { selector: "#nothing" })]),
  t("browser_count", "many", [go("index.html"), c("browser_count", { selector: "li" })]),
  t("browser_count", "zero-and-invalid", [go("index.html"), c("browser_count", { selector: ".none" }), c("browser_count", { selector: "[[[" })]),
  t("browser_links", "index", [go("index.html"), c("browser_links")]),
  t("browser_links", "none", [go("empty.html"), c("browser_links")]),
  t("browser_input_value", "after-fill", [go("form.html"), c("browser_fill", { selector: "#name", text: "Ann" }), c("browser_input_value", { selector: "#name" })]),
  t("browser_input_value", "select-and-disabled", [go("form.html"), c("browser_input_value", { selector: "#color" }), c("browser_input_value", { selector: "#dis" })]),
  timeoutCase("browser_input_value", {}),
  t("browser_element_state", "states", [
    go("form.html"),
    c("browser_element_state", { selector: "#agree" }),
    c("browser_element_state", { selector: "#dis" }),
    c("browser_element_state", { selector: "#nothing" }),
  ]),
  t("browser_element_state", "hidden-and-text", [go("index.html"), c("browser_element_state", { selector: "#hidden" }), c("browser_element_state", { selector: "#intro" })]),
  // Several matches and elements that are no checkbox: index.js reads first() and turns errors into false.
  t("browser_element_state", "many-and-plain", [
    go("index.html"),
    c("browser_element_state", { selector: "#items li" }),
    c("browser_element_state", { selector: "a" }),
    c("browser_element_state", { selector: "h1" }),
  ]),
  t("browser_bounding_box", "fixed", [go("index.html"), c("browser_bounding_box", { selector: "#box" })]),
  t("browser_bounding_box", "navigates-meanwhile", [go("empty.html"), evaluate("setTimeout(() => { location.href = '/index.html'; }, 40); 1"), c("browser_bounding_box", { selector: "#box" })]),
  t("browser_bounding_box", "hidden", [go("index.html"), c("browser_bounding_box", { selector: "#hidden" })]),
  t("browser_frames", "nested", [go("frames.html"), c("browser_wait_for_load", { state: "load" }), c("browser_frames")]),
  t("browser_frames", "single", [go("index.html"), c("browser_frames")]),
  t("browser_frame_evaluate", "same-origin", [go("frames.html"), c("browser_wait_for_load"), c("browser_frame_evaluate", { frame: "same", expression: "document.getElementById('child').textContent" })]),
  t("browser_frame_evaluate", "cross-site", [go("frames.html"), c("browser_wait_for_load"), c("browser_frame_evaluate", { frame: "?cross", expression: "location.hostname + ':' + typeof window.childVar" })]),
  t("browser_frame_evaluate", "shared-and-cycle", [
    go("frames.html"),
    c("browser_frame_evaluate", { frame: "frames.html", expression: "(() => { const x = { a: 1 }; return { x, again: x }; })()" }),
    c("browser_frame_evaluate", { frame: "frames.html", expression: "(() => { const a = [1]; a.push(a); return a; })()" }),
  ]),
  t("browser_frame_evaluate", "no-match", [go("frames.html"), c("browser_frame_evaluate", { frame: "nope", expression: "1" })]),
  t("browser_aria_snapshot", "page", [go("form.html"), c("browser_aria_snapshot")]),
  t("browser_aria_snapshot", "selector", [go("index.html"), c("browser_aria_snapshot", { selector: "#items" })]),
  t("browser_scroll_to_bottom", "lazy", [go("lazy.html"), c("browser_scroll_to_bottom"), c("browser_wait_for_selector", { selector: "#loaded", timeout_ms: 2000 }), evaluate("scrollY > 0")]),
  t("browser_scroll_to_bottom", "short-page", [go("empty.html"), c("browser_scroll_to_bottom"), evaluate("scrollY")]),

  // ---- waiting ----
  t("browser_wait", "short", [c("browser_wait", { ms: 50 })]),
  t("browser_wait", "zero", [go("index.html"), c("browser_wait", { ms: 0 })]),
  t("browser_wait_for_selector", "appears", [go("wait.html"), c("browser_wait_for_selector", { selector: "#late", timeout_ms: 5000 })]),
  t("browser_wait_for_selector", "detached", [go("wait.html"), c("browser_wait_for_selector", { selector: "#gone", state: "detached", timeout_ms: 5000 })]),
  t("browser_wait_for_selector", "hidden-attached", [
    go("wait.html"),
    c("browser_wait_for_selector", { selector: "#vanish", state: "hidden", timeout_ms: 5000 }),
    c("browser_wait_for_selector", { selector: "#vanish", state: "attached", timeout_ms: 2000 }),
  ]),
  t("browser_wait_for_selector", "timeout", [go("index.html"), c("browser_wait_for_selector", { selector: "#never", timeout_ms: 500 })]),
  // Node runs a timer over 2^31-1 ms after 1 ms: such a timeout is reported at once.
  t("browser_wait_for_selector", "huge-timeout", [
    go("index.html"),
    c("browser_wait_for_selector", { selector: "#never", timeout_ms: 1e23 }),
    c("browser_wait_for_function", { expression: "window.neverSet === 1", timeout_ms: 1e23 }),
  ]),
  // The page navigates to form.html while the wait runs.
  t("browser_wait_for_selector", "across-navigation", [go("wait.html"), par(c("browser_wait_for_selector", { selector: "#submit", timeout_ms: 10000 }), jump)]),
  // Polls 0, 20, 50, 100, 100, then 500 ms apart: 9 fit in 2750 ms with room for 50 ms
  // attempts, the 10th falls after it, and the call log folds their lines.
  t("browser_wait_for_selector", "hidden-element", [go("index.html"), c("browser_wait_for_selector", { selector: "#hidden", timeout_ms: 2750 })]),
  t("browser_wait_for_load", "states", [go("index.html"), c("browser_wait_for_load"), c("browser_wait_for_load", { state: "domcontentloaded" })]),
  t("browser_wait_for_load", "networkidle", [go("wait.html"), c("browser_wait_for_load", { state: "networkidle" }), evaluate("window.readyFlag === true")]),
  t("browser_wait_for_url", "redirect", [go("wait.html"), par(c("browser_wait_for_url", { url: "**/form.html", timeout_ms: 10000 }), jump)]),
  t("browser_wait_for_url", "already", [go("index.html"), c("browser_wait_for_url", { url: "{F}/index.html", timeout_ms: 500 })]),
  t("browser_wait_for_url", "timeout", [go("index.html"), c("browser_wait_for_url", { url: "**/never.html", timeout_ms: 500 })]),
  t("browser_wait_for_function", "becomes-true", [go("wait.html"), c("browser_wait_for_function", { expression: "window.readyFlag === true", timeout_ms: 5000 })]),
  t("browser_wait_for_function", "timeout", [go("index.html"), c("browser_wait_for_function", { expression: "window.neverSet === 1", timeout_ms: 500 })]),
  t("browser_wait_for_function", "main-world", [go("index.html"), c("browser_wait_for_function", { expression: "window.mainWorldVar === 'main'", timeout_ms: 1000 })]),

  // ---- input ----
  t("browser_click", "button", [go("index.html"), c("browser_click", { selector: "#btn" }), c("browser_click", { selector: "#btn" }), out]),
  t("browser_click", "navigates", [go("index.html"), c("browser_click", { selector: "#to-form" }), c("browser_wait_for_url", { url: "**/form.html", timeout_ms: 5000 })]),
  t("browser_click", "shadow", [go("shadow.html"), c("browser_click", { selector: "#in-open" }), out, c("browser_click", { selector: "text=Closed button" }), out]),
  timeoutCase("browser_click", {}),
  t("browser_fill", "inputs", [go("form.html"), c("browser_fill", { selector: "#name", text: "Bob" }), c("browser_fill", { selector: "#bio", text: "line1\nline2" }), evaluate("[name.value, bio.value]")]),
  t("browser_fill", "not-fillable", [go("form.html"), c("browser_fill", { selector: "#out", text: "x" })]),
  t("browser_fill", "contenteditable", [go("form.html"), c("browser_fill", { selector: "#ce", text: "edit" }), c("browser_get_text", { selector: "#ce" })]),
  timeoutCase("browser_fill", { text: "x" }),
  t("browser_type", "keys", [go("form.html"), c("browser_type", { selector: "#keys", text: "ab1", delay_ms: 0 }), c("browser_get_text", { selector: "#keylog" }), c("browser_input_value", { selector: "#keys" })]),
  t("browser_type", "default-delay", [go("form.html"), c("browser_type", { selector: "#name", text: "Zoe" }), c("browser_input_value", { selector: "#name" })]),
  timeoutCase("browser_type", { text: "x" }),
  t("browser_press", "enter-submits", [go("form.html"), c("browser_focus", { selector: "#name" }), c("browser_press", { key: "Enter" }), out]),
  t("browser_press", "combo-and-bad", [go("form.html"), c("browser_fill", { selector: "#name", text: "abc" }), c("browser_press", { key: "Control+A" }), c("browser_press", { key: "Backspace" }), c("browser_input_value", { selector: "#name" }), c("browser_press", { key: "NoSuchKey" })]),
  t("browser_press_on", "enter", [go("form.html"), c("browser_press_on", { selector: "#name", key: "Enter" }), out]),
  t("browser_press_on", "letter", [go("form.html"), c("browser_press_on", { selector: "#keys", key: "q" }), c("browser_get_text", { selector: "#keylog" })]),
  timeoutCase("browser_press_on", { key: "Enter" }),
  t("browser_insert_text", "focused", [go("form.html"), c("browser_focus", { selector: "#name" }), c("browser_insert_text", { text: "inserted" }), c("browser_input_value", { selector: "#name" })]),
  t("browser_insert_text", "nothing-focused", [go("index.html"), c("browser_insert_text", { text: "x" })]),
  t("browser_hover", "mouseover", [go("index.html"), c("browser_hover", { selector: "#box" }), c("browser_get_attribute", { selector: "#box", name: "data-hovered" })]),
  t("browser_hover", "link", [go("index.html"), c("browser_hover", { selector: "#to-form" })]),
  timeoutCase("browser_hover", {}),
  t("browser_select_option", "by-value", [go("form.html"), c("browser_select_option", { selector: "#color", value: "g" }), c("browser_input_value", { selector: "#color" })]),
  t("browser_select_option", "by-label", [go("form.html"), c("browser_select_option", { selector: "#color", value: "Blue", by: "label" }), c("browser_input_value", { selector: "#color" })]),
  t("browser_select_option", "not-a-select", [go("form.html"), c("browser_select_option", { selector: "#name", value: "x" })]),
  timeoutCase("browser_select_option", { value: "x" }),
  t("browser_set_checkbox", "check-uncheck", [go("form.html"), c("browser_set_checkbox", { selector: "#agree", checked: true }), c("browser_element_state", { selector: "#agree" }), c("browser_set_checkbox", { selector: "#agree", checked: false }), c("browser_element_state", { selector: "#agree" })]),
  t("browser_set_checkbox", "radio", [go("form.html"), c("browser_set_checkbox", { selector: "#size-l", checked: true }), evaluate("document.querySelector('input[name=size]:checked').value"), c("browser_set_checkbox", { selector: "#size-l", checked: false })]),
  timeoutCase("browser_set_checkbox", { checked: true }),
  t("browser_focus", "input", [go("form.html"), c("browser_focus", { selector: "#email" }), evaluate("document.activeElement.id")]),
  t("browser_focus", "non-focusable", [go("form.html"), c("browser_focus", { selector: "#out" }), evaluate("document.activeElement.tagName")]),
  timeoutCase("browser_focus", {}),
  t("browser_scroll", "delta", [go("lazy.html"), c("browser_scroll", { dy: 700 }), c("browser_wait_for_function", { expression: "scrollY >= 700", timeout_ms: 2000 }), evaluate("scrollY")]),
  t("browser_scroll", "to-element", [go("lazy.html"), c("browser_scroll", { selector: "#bottom" }), evaluate("scrollY > 0")]),
  t("browser_scroll", "default-delta", [go("lazy.html"), c("browser_scroll"), c("browser_wait_for_function", { expression: "scrollY >= 600", timeout_ms: 2000 }), evaluate("scrollY")]),
  timeoutCase("browser_scroll", {}),
  t("browser_double_click", "handler", [go("form.html"), c("browser_double_click", { selector: "#dbl" }), out]),
  t("browser_double_click", "selects-word", [go("index.html"), c("browser_double_click", { selector: "#intro" }), evaluate("getSelection().toString()")]),
  timeoutCase("browser_double_click", {}),
  t("browser_right_click", "contextmenu", [go("form.html"), c("browser_right_click", { selector: "#ctx" }), out]),
  t("browser_right_click", "plain", [go("index.html"), c("browser_right_click", { selector: "#intro" })]),
  timeoutCase("browser_right_click", {}),
  t("browser_mouse_click", "fixed-button", [go("form.html"), c("browser_mouse_click", { x: 450, y: 40 }), out]),
  t("browser_mouse_click", "empty-spot", [go("index.html"), c("browser_mouse_click", { x: 5, y: 590 }), out]),
  t("browser_drag", "html5", [go("drag.html"), c("browser_drag", { from: "#src", to: "#dst" }), out]),
  t("browser_drag", "timeout", [go("drag.html"), c("browser_drag", { from: "#missing", to: "#dst" })], { timeout: true }),
  t("browser_drag", "onto-text", [go("index.html"), c("browser_drag", { from: "#box", to: "#intro" }), c("browser_get_attribute", { selector: "#box", name: "data-hovered" })]),
  t("browser_set_files", "one", [go("form.html"), c("browser_set_files", { selector: "#file", paths: ["{TMP}/upload.txt"] }), c("browser_get_text", { selector: "#files" })], {
    files: { "upload.txt": "harness upload\n" },
  }),
  t("browser_set_files", "missing-file", [go("form.html"), c("browser_set_files", { selector: "#file", paths: ["{TMP}/nope.txt"] })]),
  t("browser_set_files", "clear", [go("form.html"), c("browser_set_files", { selector: "#file", paths: [] }), c("browser_get_text", { selector: "#files" })]),
  timeoutCase("browser_set_files", { paths: [] }),
  // Actionability: the element turns ready 300 ms after it is made, so every action first meets it
  // not ready (only a failure prints the call log, whose retry count depends on timing).
  t("browser_click", "hidden-then-visible", [go("form.html"), evaluate(late("b.hidden = true", "b.hidden = false")), c("browser_click", { selector: "#late" }), out]),
  t("browser_click", "disabled-then-enabled", [go("form.html"), evaluate(late("b.disabled = true", "b.disabled = false")), c("browser_click", { selector: "#late" }), out]),
  t("browser_click", "covered-then-uncovered", [go("form.html"), evaluate(late("cover.id = 'cover'; cover.style.cssText = 'position:fixed;inset:0;z-index:9'; document.body.append(cover)", "cover.remove()")), c("browser_click", { selector: "#late" }), out]),
  t("browser_click", "detached-then-replaced", [go("form.html"), evaluate(late("b.hidden = true", "b.remove(); const n = b.cloneNode(true); n.hidden = false; n.onclick = b.onclick; document.body.append(n)")), c("browser_click", { selector: "#late" }), out]),
  t("browser_click", "first-of-many", [go("form.html"), c("browser_click", { selector: "#dbl, #ctx, #fixed" }), c("browser_double_click", { selector: "#dbl, #ctx" }), out]),
  t("browser_click", "bad-selector", [go("form.html"), c("browser_click", { selector: "nope=x" }), c("browser_fill", { selector: "#name >> nope=x", text: "x" })]),
  t("browser_click", "invalid-args", [go("form.html"), c("browser_click", {}), c("browser_mouse_click", { x: "1", y: 2 })]),
  t("browser_hover", "hidden-then-visible", [go("form.html"), evaluate(late("b.hidden = true; b.onmouseover = () => out.textContent = 'hovered'", "b.hidden = false")), c("browser_hover", { selector: "#late" }), out]),
  t("browser_fill", "disabled-then-enabled", [go("form.html"), evaluate("const i = document.createElement('input'); i.id = 'late-in'; i.disabled = true; document.body.append(i); setTimeout(() => i.disabled = false, 300); 1"), c("browser_fill", { selector: "#late-in", text: "late" }), c("browser_input_value", { selector: "#late-in" })]),
  t("browser_fill", "first-of-many-not-fillable", [go("form.html"), c("browser_fill", { selector: "#out, #keylog", text: "x" })]),
  // The click asks for a navigation that turns into a download: the wait for it must still end.
  t("browser_click", "starts-download", [go("download.html"), c("browser_click", { selector: "#dl" }), c("browser_current_url")]),
  t("browser_set_checkbox", "invalid-args", [go("form.html"), c("browser_set_checkbox", { selector: "#agree" }), c("browser_select_option", { selector: "#color", value: "g", by: "index" }), c("browser_set_files", { selector: "#file", paths: "a.txt" })]),

  // ---- tabs / storage / network / media ----
  t("browser_list_tabs", "one", [c("browser_list_tabs")]),
  t("browser_list_tabs", "two", [go("index.html"), c("browser_open_tab", { url: "{F}/form.html" }), c("browser_list_tabs")]),
  t("browser_open_tab", "with-url", [c("browser_open_tab", { url: "{F}/index.html" }), c("browser_current_url")]),
  t("browser_open_tab", "blank", [c("browser_open_tab"), c("browser_list_tabs")]),
  t("browser_open_tab", "bad-url", [c("browser_open_tab", { url: "http://127.0.0.1:9/" })]),
  t("browser_switch_tab", "valid", [go("index.html"), c("browser_open_tab", { url: "{F}/form.html" }), c("browser_switch_tab", { index: 0 }), c("browser_current_url")]),
  t("browser_switch_tab", "invalid", [c("browser_switch_tab", { index: 5 })]),
  t("browser_close_tab", "active", [c("browser_open_tab", { url: "{F}/form.html" }), c("browser_close_tab"), c("browser_list_tabs"), c("browser_current_url")]),
  t("browser_close_tab", "by-index", [c("browser_open_tab", { url: "{F}/form.html" }), c("browser_close_tab", { index: 0 }), c("browser_list_tabs")]),
  t("browser_close_tab", "none", [c("browser_close_tab", { index: 7 })]),
  t("browser_get_cookies", "server-set", [go("set-cookie"), c("browser_get_cookies")]),
  t("browser_get_cookies", "empty", [c("browser_get_cookies")]),
  t("browser_set_cookies", "url-and-domain", [
    c("browser_set_cookies", {
      cookies: [
        { name: "a", value: "1", url: "{F}/" },
        { name: "b", value: "2", domain: "127.0.0.1", path: "/", expires: 4102444800, httpOnly: true, sameSite: "Lax" },
      ],
    }),
    c("browser_get_cookies"),
  ]),
  t("browser_set_cookies", "invalid", [c("browser_set_cookies", { cookies: [{ name: "a", value: "1" }] })]),
  t("browser_clear_cookies", "after-set", [go("set-cookie"), c("browser_clear_cookies"), c("browser_get_cookies")]),
  t("browser_clear_cookies", "empty", [c("browser_clear_cookies")]),
  t("browser_local_storage", "set-get-remove", [
    go("index.html"),
    c("browser_local_storage", { action: "set", key: "k", value: "v" }),
    c("browser_local_storage", { action: "set", key: "k2" }),
    c("browser_local_storage", { action: "get", key: "k" }),
    c("browser_local_storage", { action: "get" }),
    c("browser_local_storage", { action: "remove", key: "k" }),
    c("browser_local_storage", { action: "get", key: "k" }),
  ]),
  t("browser_local_storage", "clear", [go("index.html"), c("browser_local_storage", { action: "set", key: "x", value: "1" }), c("browser_local_storage", { action: "clear" }), c("browser_local_storage", { action: "get" })]),
  t("browser_set_extra_headers", "sent", [c("browser_set_extra_headers", { headers: { "X-Harness": "yes" } }), go("echo-headers"), c("browser_text")]),
  t("browser_set_extra_headers", "cleared", [c("browser_set_extra_headers", { headers: { "X-Harness": "yes" } }), c("browser_set_extra_headers", { headers: {} }), go("echo-headers"), c("browser_text")]),
  t("browser_dialog", "accept-prompt", [go("dialog.html"), c("browser_dialog", { action: "accept", prompt_text: "Zed" }), c("browser_click", { selector: "#prompt" }), c("browser_get_text", { selector: "#result" })]),
  t("browser_dialog", "dismiss-confirm", [go("dialog.html"), c("browser_dialog", { action: "dismiss" }), c("browser_click", { selector: "#confirm" }), c("browser_get_text", { selector: "#result" })]),
  t("browser_dialog", "off-defaults", [go("dialog.html"), c("browser_dialog", { action: "accept" }), c("browser_dialog", { action: "off" }), c("browser_click", { selector: "#confirm" }), c("browser_get_text", { selector: "#result" })]),
  t("browser_dialog", "no-handler", [go("dialog.html"), c("browser_click", { selector: "#alert" }), c("browser_get_text", { selector: "#result" })]),
  t("browser_block_resources", "images", [c("browser_block_resources", { types: ["image"] }), go("img.html"), c("browser_wait_for_load"), evaluate("document.getElementById('pic').naturalWidth")]),
  t("browser_block_resources", "unblock", [c("browser_block_resources", { types: ["image", "stylesheet"] }), c("browser_block_resources", { types: [] }), go("img.html"), c("browser_wait_for_load"), evaluate("document.getElementById('pic').naturalWidth")]),
  t("browser_wait_for_response", "fetch", [go("net.html"), par(c("browser_wait_for_response", { url_pattern: "**/delay?ms=500", timeout_ms: 5000 }), c("browser_click", { selector: "#slow" }))]),
  t("browser_wait_for_response", "timeout", [go("net.html"), c("browser_wait_for_response", { url_pattern: "**/never", timeout_ms: 500 })]),
  t("browser_capture_start", "fetch", [
    go("net.html"),
    c("browser_capture_start"),
    c("browser_click", { selector: "#fetch" }),
    c("browser_wait_for_function", { expression: "document.getElementById('out').textContent !== 'idle'", timeout_ms: 5000 }),
    c("browser_capture_stop"),
  ]),
  t("browser_capture_start", "restart", [go("net.html"), c("browser_capture_start"), c("browser_capture_start"), c("browser_capture_stop")]),
  t("browser_capture_stop", "without-start", [c("browser_capture_stop")]),
  // The wait lets index.js's async requestfinished handler log the last request before the stop.
  t("browser_capture_stop", "navigation", [c("browser_capture_start"), go("img.html"), c("browser_wait_for_load"), c("browser_wait", { ms: 300 }), c("browser_capture_stop")]),
  t("browser_mock", "json", [
    go("net.html"),
    c("browser_mock", { url_pattern: "**/api/data.json", body: '{"mocked":true}' }),
    c("browser_click", { selector: "#fetch" }),
    c("browser_wait_for_function", { expression: "document.getElementById('out').textContent !== 'idle'", timeout_ms: 5000 }),
    out,
  ]),
  t("browser_mock", "status-and-type", [
    go("net.html"),
    c("browser_mock", { url_pattern: "**/api/*", status: 503, body: "down", content_type: "text/plain" }),
    c("browser_click", { selector: "#fetch" }),
    c("browser_wait_for_function", { expression: "document.getElementById('out').textContent !== 'idle'", timeout_ms: 5000 }),
    out,
  ]),
  t("browser_unmock", "one", [
    go("net.html"),
    c("browser_mock", { url_pattern: "**/api/data.json", body: "mocked" }),
    c("browser_unmock", { url_pattern: "**/api/data.json" }),
    c("browser_click", { selector: "#fetch" }),
    c("browser_wait_for_function", { expression: "document.getElementById('out').textContent !== 'idle'", timeout_ms: 5000 }),
    out,
  ]),
  t("browser_unmock", "all", [
    go("net.html"),
    c("browser_mock", { url_pattern: "**/api/data.json", body: "m1" }),
    c("browser_intercept", { url_pattern: "**/echo-post", post_data: "changed" }),
    c("browser_unmock"),
    c("browser_click", { selector: "#post" }),
    c("browser_wait_for_function", { expression: "document.getElementById('out').textContent !== 'idle'", timeout_ms: 5000 }),
    out,
  ]),
  t("browser_intercept", "headers", [c("browser_intercept", { url_pattern: "**/echo-headers", headers: { "X-Intercepted": "1" } }), go("echo-headers"), c("browser_text")]),
  t("browser_intercept", "post-data", [
    go("net.html"),
    c("browser_intercept", { url_pattern: "**/echo-post", post_data: "replaced" }),
    c("browser_click", { selector: "#post" }),
    c("browser_wait_for_function", { expression: "document.getElementById('out').textContent !== 'idle'", timeout_ms: 5000 }),
    out,
  ]),
  t("browser_intercept", "abort", [c("browser_intercept", { url_pattern: "**/form.html", abort: true }), go("form.html")]),
  t("browser_wait_for_download", "click", [go("download.html"), par(c("browser_wait_for_download", { dir: "{TMP}/dl", timeout_ms: 10000 }), c("browser_click", { selector: "#dl" }))], {
    observe: ["downloads"],
  }),
  t("browser_wait_for_download", "timeout", [go("download.html"), c("browser_wait_for_download", { dir: "{TMP}/dl", timeout_ms: 500 })]),
  t("browser_wait_for_download", "outside-wait", [go("download.html"), c("browser_click", { selector: "#dl-fast" }), c("browser_wait", { ms: 0 }), c("browser_current_url")], {
    observe: ["downloads"],
  }),
  t("browser_set_network_conditions", "offline", [
    go("index.html"),
    c("browser_set_network_conditions", { offline: true }),
    go("form.html"),
    c("browser_set_network_conditions"),
    go("form.html"),
  ]),
  t("browser_set_network_conditions", "throttle", [c("browser_set_network_conditions", { latency_ms: 20, download_kbps: 512, upload_kbps: 256 }), go("index.html")]),
  t("browser_screenshot", "viewport", [go("index.html"), c("browser_screenshot")]),
  t("browser_screenshot", "full-page", [go("lazy.html"), c("browser_screenshot", { full_page: true })]),
  t("browser_element_screenshot", "box", [go("index.html"), c("browser_element_screenshot", { selector: "#box" })]),
  t("browser_element_screenshot", "button", [go("form.html"), c("browser_element_screenshot", { selector: "#fixed" })]),
  timeoutCase("browser_element_screenshot", {}),
  t("browser_set_viewport", "resize", [go("index.html"), c("browser_set_viewport", { width: 800, height: 600 }), evaluate("[innerWidth, innerHeight]")]),
  t("browser_set_viewport", "small", [c("browser_set_viewport", { width: 320, height: 480 }), go("index.html"), evaluate("innerWidth")]),
  t("browser_pdf", "index", [go("index.html"), c("browser_pdf")]),
  t("browser_pdf", "blank", [c("browser_pdf")]),
  // The same flows driven by browser_evaluate, so a port can run them before browser_click is
  // ported; `click-first` sends the click before the wait (owner decision QO2's race).
  t("browser_dialog", "accept-prompt-eval", [go("dialog.html"), c("browser_dialog", { action: "accept", prompt_text: "Zed" }), evaluate("document.getElementById('prompt').click(); document.getElementById('result').textContent")]),
  t("browser_dialog", "dismiss-confirm-eval", [go("dialog.html"), c("browser_dialog", { action: "dismiss" }), evaluate("document.getElementById('confirm').click(); document.getElementById('result').textContent")]),
  t("browser_dialog", "off-defaults-eval", [go("dialog.html"), c("browser_dialog", { action: "accept" }), c("browser_dialog", { action: "off" }), evaluate("document.getElementById('confirm').click(); document.getElementById('result').textContent")]),
  t("browser_dialog", "no-handler-eval", [go("dialog.html"), evaluate("document.getElementById('alert').click(); document.getElementById('result').textContent")]),
  t("browser_wait_for_response", "fetch-eval", [go("net.html"), par(c("browser_wait_for_response", { url_pattern: "**/delay?ms=500", timeout_ms: 5000 }), evaluate("fetch('/delay?ms=500').then((r) => r.status)"))]),
  t("browser_capture_start", "fetch-eval", [go("net.html"), c("browser_capture_start"), evaluate("fetch('/api/data.json').then((r) => r.text())"), c("browser_wait", { ms: 300 }), c("browser_capture_stop")]),
  t("browser_mock", "json-eval", [go("net.html"), c("browser_mock", { url_pattern: "**/api/data.json", body: '{"mocked":true}' }), evaluate("fetch('/api/data.json').then(async (r) => r.status + ':' + (await r.text()))")]),
  t("browser_mock", "status-and-type-eval", [
    go("net.html"),
    c("browser_mock", { url_pattern: "**/api/*", status: 503, body: "down", content_type: "text/plain" }),
    evaluate("fetch('/api/data.json').then(async (r) => r.status + ':' + r.headers.get('content-type') + ':' + (await r.text()))"),
  ]),
  t("browser_unmock", "one-eval", [
    go("net.html"),
    c("browser_mock", { url_pattern: "**/api/data.json", body: "mocked" }),
    c("browser_unmock", { url_pattern: "**/api/data.json" }),
    evaluate("fetch('/api/data.json').then(async (r) => r.status + ':' + (await r.text()))"),
  ]),
  t("browser_unmock", "all-eval", [
    go("net.html"),
    c("browser_mock", { url_pattern: "**/api/data.json", body: "m1" }),
    c("browser_intercept", { url_pattern: "**/echo-post", post_data: "changed" }),
    c("browser_unmock"),
    evaluate("fetch('/echo-post', { method: 'POST', body: 'original' }).then((r) => r.text())"),
  ]),
  t("browser_intercept", "post-data-eval", [
    go("net.html"),
    c("browser_intercept", { url_pattern: "**/echo-post", post_data: "replaced" }),
    evaluate("fetch('/echo-post', { method: 'POST', body: 'original' }).then((r) => r.text())"),
  ]),
  t("browser_wait_for_download", "click-eval", [go("download.html"), par(c("browser_wait_for_download", { dir: "{TMP}/dl", timeout_ms: 10000 }), evaluate("document.getElementById('dl').click()"))], {
    observe: ["downloads"],
  }),
  t("browser_wait_for_download", "click-first-eval", [go("download.html"), par(evaluate("document.getElementById('dl').click()"), c("browser_wait_for_download", { dir: "{TMP}/dl", timeout_ms: 10000 }))], {
    observe: ["downloads"],
  }),
  // The wait lets the download's navigation end, which browser_click waits for itself.
  t("browser_wait_for_download", "outside-wait-eval", [go("download.html"), evaluate("document.getElementById('dl-fast').click()"), c("browser_wait", { ms: 500 }), c("browser_current_url")], {
    observe: ["downloads"],
  }),
  // Owner decision QO3: offline lasts until reset, so this navigation fails in the port.
  t("browser_set_network_conditions", "offline-blocks-navigation", [c("browser_set_network_conditions", { offline: true }), go("form.html"), c("browser_set_network_conditions")]),
  // A cross-origin fetch with a JSON body needs a CORS preflight, which patchright answers
  // itself while the page has routes.
  t("browser_mock", "cross-origin-eval", [go("net.html"), c("browser_mock", { url_pattern: "**/api/data.json", body: '{"mocked":true}' }), evaluate("fetch('{X}/api/data.json', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }).then(async (r) => r.status + ':' + (await r.text()), (e) => String(e))")]),
  t("browser_intercept", "cross-origin-eval", [
    go("net.html"),
    c("browser_intercept", { url_pattern: "**/echo-post", post_data: "replaced" }),
    evaluate("fetch('{X}/echo-post', { method: 'POST', headers: { 'content-type': 'application/json' }, body: 'original' }).then((r) => r.text(), (e) => String(e))"),
  ]),
  t("browser_capture_start", "cross-origin-eval", [
    go("net.html"),
    c("browser_mock", { url_pattern: "**/api/data.json", body: '{"mocked":true}' }),
    c("browser_capture_start"),
    evaluate("fetch('{X}/api/data.json', { method: 'POST', headers: { 'content-type': 'application/json' }, body: '{}' }).then(async (r) => r.status + ':' + (await r.text()), (e) => String(e))"),
    c("browser_wait", { ms: 300 }),
    c("browser_capture_stop"),
  ]),
  // A redirect is not routed again; it goes on with the headers its route continued with.
  t("browser_intercept", "redirect-headers-eval", [
    go("net.html"),
    c("browser_intercept", { url_pattern: "**/redirect-to-echo", headers: { "X-Intercepted": "1" } }),
    evaluate("fetch('/redirect-to-echo').then((r) => r.text())"),
  ]),
  // The cross-site frame of frames.html runs in its own process (session): routes and extra
  // headers reach it whether they were set before it attached or after.
  t("browser_mock", "oopif-after-eval", [
    go("frames.html"),
    c("browser_wait_for_load", { state: "load" }),
    c("browser_mock", { url_pattern: "**/api/data.json", body: "mocked" }),
    c("browser_frame_evaluate", { frame: "?cross", expression: "fetch('/api/data.json').then((r) => r.text())" }),
  ]),
  t("browser_mock", "oopif-before-eval", [
    c("browser_mock", { url_pattern: "**/api/data.json", body: "mocked" }),
    go("frames.html"),
    c("browser_wait_for_load", { state: "load" }),
    c("browser_frame_evaluate", { frame: "?cross", expression: "fetch('/api/data.json').then((r) => r.text())" }),
  ]),
  t("browser_set_extra_headers", "oopif-after-eval", [
    go("frames.html"),
    c("browser_wait_for_load", { state: "load" }),
    c("browser_set_extra_headers", { headers: { "X-Extra": "1" } }),
    c("browser_frame_evaluate", { frame: "?cross", expression: "fetch('/echo-headers').then((r) => r.text())" }),
  ]),
  t("browser_set_extra_headers", "oopif-before-eval", [
    c("browser_set_extra_headers", { headers: { "X-Extra": "1" } }),
    go("frames.html"),
    c("browser_wait_for_load", { state: "load" }),
    c("browser_frame_evaluate", { frame: "?cross", expression: "fetch('/echo-headers').then((r) => r.text())" }),
  ]),
  // Missing required arguments, worded by zod.
  t("browser_set_cookies", "missing-cookies", [c("browser_set_cookies")]),
  t("browser_set_extra_headers", "missing-headers", [c("browser_set_extra_headers")]),
  t("browser_local_storage", "missing-action", [c("browser_local_storage")]),

  // ---- human_* (Motion; the proxy answers Motion.* like the engine does, see MOTION-MEASUREMENT.md) ----
  t("human_move", "point", [go("form.html"), c("human_move", { x: 100, y: 100 })]),
  t("human_move", "selector", [go("form.html"), c("human_move", { selector: "#name", offset_x: 5, offset_y: 5 })]),
  t("human_move", "no-target", [go("form.html"), c("human_move")]),
  t("human_move", "timeout", [go("form.html"), c("human_move", { selector: "#missing" })], { timeout: true }),
  t("human_click", "selector", [go("form.html"), c("human_click", { selector: "#submit" })]),
  t("human_click", "point-right", [go("form.html"), c("human_click", { x: 450, y: 40, button: "right", click_count: 2 })]),
  t("human_click", "timeout", [go("form.html"), c("human_click", { selector: "#missing" })], { timeout: true }),
  t("human_click", "point-rounding", [go("form.html"), c("human_click", { x: 10.5, y: -0.5 })]),
  t("human_type", "text", [go("form.html"), c("human_type", { text: "hi there", allow_typos: true })]),
  t("human_type", "empty", [go("form.html"), c("human_type", { text: "" })]),
  t("human_type", "utf16", [go("form.html"), c("human_type", { text: "né\u{1F600}" })]),
  t("human_fill", "field", [go("form.html"), c("human_fill", { selector: "#name", text: "Kim", clear: true })]),
  t("human_fill", "timeout", [go("form.html"), c("human_fill", { selector: "#missing", text: "x" })], { timeout: true }),
  t("human_release_pointer", "never-created", [c("human_release_pointer")]),
  t("human_release_pointer", "after-move", [go("form.html"), c("human_move", { x: 10, y: 10 }), c("human_release_pointer")]),
  t("human_release_pointer", "then-move", [
    go("form.html"),
    c("human_move", { x: 10, y: 10 }),
    c("human_release_pointer"),
    c("human_move", { x: 20, y: 20 }),
  ]),

  // ---- the selector matrix (count + first text) ----
  ...[
    ["css", "#a span.x"],
    ["text", "text=Hello"],
    ["text-exact", 'text="Exact"'],
    ["text-regex", "text=/second\\s+span/i"],
    ["role", 'role=button[name="Save"]'],
    ["role-label", 'role=button[name="Cancel it"]'],
    ["xpath", 'xpath=//span[@class="x"]'],
    ["chain", "div.outer >> span"],
    ["has-text", 'li:has-text("two")'],
    ["nth", "li >> nth=1"],
    ["internal-text", 'internal:text="hello"i'],
    ["internal-role", 'internal:role=button[name="save"i]'],
    ["internal-testid", 'internal:testid=[data-testid="tid"s]'],
    ["internal-label", 'internal:label="Email"i'],
    ["internal-attr", 'internal:attr=[placeholder="you@example.com"i]'],
    ["internal-alt", 'internal:attr=[alt="Logo picture"i]'],
    ["id", "id=a"],
    ["data-testid", "data-testid=tid"],
    ["closed-shadow", "text=closed shadow text"],
    ["closed-shadow-css", "span.deep"],
    ["react", "_react=App"],
    ["vue", "_vue=App"],
  ].map(([name, selector]) => ({
    tool: "selector-matrix",
    name: `selector-${name}`,
    steps: [go("selectors.html"), c("browser_count", { selector }), c("browser_exists", { selector }), c("browser_get_texts", { selector })],
  })),

  // Selectors that enter an iframe (what frameLocator builds), same-origin and out-of-process.
  // get_text waits for the frame's element first, so the frame has loaded for the rest.
  ...[
    ["enter-frame-same", 'iframe[name="same"] >> internal:control=enter-frame >> #child'],
    ["enter-frame-cross", "#cross >> internal:control=enter-frame >> #child"],
  ].map(([name, selector]) => ({
    tool: "selector-matrix",
    name: `selector-${name}`,
    steps: [
      go("frames.html"),
      c("browser_get_text", { selector }),
      c("browser_count", { selector }),
      c("browser_exists", { selector }),
      c("browser_get_texts", { selector }),
      c("browser_bounding_box", { selector }),
    ],
  })),

  // ---- tools/call with an MCP task ----
  {
    tool: "tools-call-task",
    name: "tools-call-task",
    steps: [
      { raw: { method: "tools/call", params: { name: "browser_current_url", arguments: { profile_id: "p1" }, task: { ttl: 60000 } } } },
      { raw: { method: "tools/call", params: { name: "browser_wait", arguments: { profile_id: "p1", ms: 1 }, task: {} } } },
    ],
  },
];

// What each tool does on the stealth page (fixtures/stealth/index.html) for the gate. The page is
// already open in the only tab when the first call arrives, so every tool's connection set-up
// lands in its own method set.
const S = "{F}/stealth/index.html";
export const stealth = {
  safe_open_url: [c("safe_open_url", { url: `${S}?again` })],
  challenge_status: [c("challenge_status")],
  wait_for_human_verification: [c("wait_for_human_verification", { timeout_ms: 1000 })],
  devtools_context: [c("devtools_context")],
  stop_profile: [c("stop_profile")],
  browser_navigate: [c("browser_navigate", { url: `${S}?again` })],
  browser_evaluate: [evaluate("document.title")],
  browser_content: [c("browser_content")],
  browser_screenshot: [c("browser_screenshot")],
  browser_click: [c("browser_click", { selector: "#s-button" })],
  browser_fill: [c("browser_fill", { selector: "#s-input", text: "abc" })],
  browser_current_url: [c("browser_current_url")],
  // Back from a second stealth page, so the tab lands on a stealth page again and not on the start page.
  browser_back: [c("browser_navigate", { url: `${S}?again` }), c("browser_back")],
  browser_forward: [c("browser_forward")],
  browser_reload: [c("browser_reload")],
  browser_wait_for_selector: [c("browser_wait_for_selector", { selector: "#s-button", timeout_ms: 1000 })],
  browser_wait_for_load: [c("browser_wait_for_load")],
  browser_wait: [c("browser_wait", { ms: 10 })],
  browser_get_text: [c("browser_get_text", { selector: "#s-button" })],
  browser_get_attribute: [c("browser_get_attribute", { selector: "#s-link", name: "href" })],
  browser_get_html: [c("browser_get_html", { selector: "#s-list" })],
  browser_exists: [c("browser_exists", { selector: "#s-input" })],
  browser_count: [c("browser_count", { selector: "li" })],
  browser_links: [c("browser_links")],
  browser_type: [c("browser_type", { selector: "#s-input", text: "ab", delay_ms: 0 })],
  browser_press: [c("browser_focus", { selector: "#s-input" }), c("browser_press", { key: "a" })],
  browser_hover: [c("browser_hover", { selector: "#s-button" })],
  browser_select_option: [c("browser_select_option", { selector: "#s-select", value: "b" })],
  browser_set_checkbox: [c("browser_set_checkbox", { selector: "#s-check", checked: true })],
  browser_focus: [c("browser_focus", { selector: "#s-input" })],
  browser_scroll: [c("browser_scroll", { selector: "#s-list" })],
  browser_set_files: [c("browser_set_files", { selector: "#s-file", paths: [] })],
  browser_element_screenshot: [c("browser_element_screenshot", { selector: "#s-button" })],
  browser_set_viewport: [c("browser_set_viewport", { width: 900, height: 700 })],
  browser_pdf: [c("browser_pdf")],
  browser_get_cookies: [c("browser_get_cookies")],
  browser_list_tabs: [c("browser_list_tabs")],
  browser_open_tab: [c("browser_open_tab", { url: `${S}?tab` })],
  browser_switch_tab: [c("browser_switch_tab", { index: 0 })],
  browser_close_tab: [c("browser_close_tab", { index: 5 })],
  browser_text: [c("browser_text")],
  browser_element_state: [c("browser_element_state", { selector: "#s-check" })],
  browser_bounding_box: [c("browser_bounding_box", { selector: "#s-button" })],
  browser_wait_for_url: [c("browser_wait_for_url", { url: "**/stealth/index.html", timeout_ms: 1000 })],
  browser_wait_for_function: [c("browser_wait_for_function", { expression: "window.__s7probe === true", timeout_ms: 1000 })],
  browser_double_click: [c("browser_double_click", { selector: "#s-button" })],
  browser_right_click: [c("browser_right_click", { selector: "#s-button" })],
  browser_drag: [c("browser_drag", { from: "#s-button", to: "#s-drop" })],
  browser_mouse_click: [c("browser_mouse_click", { x: 100, y: 100 })],
  browser_scroll_to_bottom: [c("browser_scroll_to_bottom")],
  browser_set_cookies: [c("browser_set_cookies", { cookies: [{ name: "s", value: "1", url: "{F}/" }] })],
  browser_clear_cookies: [c("browser_clear_cookies")],
  browser_local_storage: [c("browser_local_storage", { action: "get" })],
  browser_set_extra_headers: [c("browser_set_extra_headers", { headers: { "X-Stealth": "1" } })],
  browser_dialog: [c("browser_dialog", { action: "accept" })],
  browser_block_resources: [c("browser_block_resources", { types: ["image"] })],
  browser_frames: [c("browser_frames")],
  browser_frame_evaluate: [c("browser_frame_evaluate", { frame: "stealth", expression: "1" })],
  browser_get_texts: [c("browser_get_texts", { selector: "#s-list li" })],
  browser_input_value: [c("browser_input_value", { selector: "#s-input" })],
  browser_insert_text: [c("browser_focus", { selector: "#s-input" }), c("browser_insert_text", { text: "x" })],
  browser_aria_snapshot: [c("browser_aria_snapshot")],
  browser_wait_for_response: [c("browser_wait_for_response", { url_pattern: "**/never", timeout_ms: 300 })],
  browser_capture_start: [c("browser_capture_start")],
  browser_capture_stop: [c("browser_capture_start"), c("browser_capture_stop")],
  browser_mock: [c("browser_mock", { url_pattern: "**/never" })],
  browser_unmock: [c("browser_mock", { url_pattern: "**/never" }), c("browser_unmock")],
  browser_wait_for_download: [c("browser_wait_for_download", { dir: "{TMP}/dl", timeout_ms: 300 })],
  browser_press_on: [c("browser_press_on", { selector: "#s-input", key: "Enter" })],
  browser_intercept: [c("browser_intercept", { url_pattern: "**/never", headers: { "X-Stealth": "1" } })],
  browser_set_network_conditions: [c("browser_set_network_conditions", { latency_ms: 5 })],
  human_move: [c("human_move", { selector: "#s-button" })],
  human_click: [c("human_click", { selector: "#s-button" })],
  human_type: [c("human_type", { text: "ab" })],
  human_fill: [c("human_fill", { selector: "#s-input", text: "ab" })],
  human_release_pointer: [c("human_move", { x: 50, y: 50 }), c("human_release_pointer")],
};

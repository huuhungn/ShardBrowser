# ShardX MCP server

An [MCP](https://modelcontextprotocol.io) server that lets an AI client
(Claude Desktop, Cursor, …) drive the **ShardX Launcher**:

- the local automation **HTTP API** — create/edit/launch/close profiles,
  manage proxies, fingerprints, folders and cookies;
- a launched profile's **browser over CDP**, with the injected scripts of
  [`patchright`](https://github.com/Kaliiiiiiiiii-Vinyzu/patchright-nodejs)
  (a stealth-patched Playwright) embedded so the automation stays undetected.

Clients run **`shardx-mcp`** (`shardx-mcp.exe` on Windows), a single Rust
binary that answers every tool itself. It needs no Node.js and no
`npm install`. The app itself does **not** run this server — it only
downloads it for you (**Settings → MCP server → Download MCP server**, pick a
folder). You then register it with your MCP client. An update may run while
clients are open; each keeps its old server until you restart that client.

### 1. Download

The release archive `ShardX-MCP.tar.gz` holds `package.json` (the version the
Launcher checks), this README, `THIRD_PARTY_NOTICES`, and the `shardx-mcp`
binaries for Linux and Windows. A folder downloaded before 2.14.0 keeps its
old `index.js`, `challenge.js`, `safe-open-lifecycle.js`,
`verification-checkpoint.js`, `node_modules` and `package-lock.json`: a
download never deletes them. That old Node server still starts if a client
runs `node index.js`, but it serves only the browser tools of v2.13 and none
of the API tools. Re-register every client with `shardx-mcp`, then delete
those files.

### 2. Register with your MCP client (stdio)

```json
{
  "mcpServers": {
    "shardx": {
      "command": "/ABSOLUTE/PATH/mcp/shardx-mcp",
      "env": {
        "SHARDX_API": "http://127.0.0.1:40325",
        "SHARDX_TOKEN": "<Bearer token from Settings → Automation API>"
      }
    }
  }
}
```

On Windows, if your MCP client strips custom environment variables, the server
also checks the current user's `HKCU\Environment` values for `SHARDX_API` and
`SHARDX_TOKEN`. This keeps Codex/Cursor-style stdio launches working without
copying the token into client config.

### Hermes Desktop (Windows)

First use the Settings button to store `SHARDX_TOKEN` in the Windows User
environment, then restart Hermes so it inherits the value. Register the
downloaded server without putting the token in Hermes config:

```powershell
hermes mcp add shardbrowser --env "SHARDX_API=http://127.0.0.1:40325" --command "C:\absolute\path\to\mcp\shardx-mcp.exe"
```

Inspect or repair the entry:

```powershell
hermes mcp list
hermes mcp test shardbrowser
hermes mcp remove shardbrowser
```

Note the flag shape: Hermes takes `--command`, where the Codex CLI below uses
a bare `--` separator. An entry that still runs `node index.js` starts the stale v2.13 Node
server, without the API tools: re-add it with `shardx-mcp.exe`. After adding or repairing, restart Hermes so
it reloads the MCP tools, then call `health_check` first; it reports API
reachability and authentication without printing the token.

### Codex CLI (Windows)

Still supported; use this if Codex is your MCP host instead of Hermes.

First use the Settings button to store `SHARDX_TOKEN` in the Windows User
environment, then restart Codex so it inherits the value. Register the
downloaded server without putting the token in Codex config:

```powershell
codex mcp add shardbrowser --env "SHARDX_API=http://127.0.0.1:40325" -- "C:\absolute\path\to\mcp\shardx-mcp.exe"
```

If that name already exists, inspect or repair the entry:

```powershell
codex mcp get shardbrowser
codex mcp remove shardbrowser; codex mcp add shardbrowser --env "SHARDX_API=http://127.0.0.1:40325" -- "C:\absolute\path\to\mcp\shardx-mcp.exe"
```

ShardX Settings can also run a local **Check Codex registration** inspection,
under **Advanced actions** since Hermes is the primary host.
It compares Codex's `shardbrowser` entry with the selected `shardx-mcp.exe` path and
`SHARDX_API`, and only reports whether `SHARDX_TOKEN` is present in config
without printing the token value. After adding or repairing, restart Codex so it
reloads the MCP tools. Call `health_check` first; it reports API reachability
and authentication without printing the token.

### HTTP mode (optional, self-hosted)

If you'd rather host it yourself and connect by URL, run it with
`MCP_HTTP_PORT` set — it then serves at `http://127.0.0.1:<port>/mcp`:

```bash
MCP_HTTP_PORT=40326 SHARDX_API=http://127.0.0.1:40325 SHARDX_TOKEN=… ./shardx-mcp
```

Clients must send the same token as `Authorization: Bearer <SHARDX_TOKEN>`
and connect through `127.0.0.1:<port>` or `localhost:<port>`; anything else is
refused (401 without the token, 403 for another `Host`). The server does not
start in this mode without `SHARDX_TOKEN`.

## Environment

| Var             | Default                  | Notes                                               |
| --------------- | ------------------------ | --------------------------------------------------- |
| `SHARDX_API`    | `http://127.0.0.1:40325` | Launcher API base URL.                              |
| `SHARDX_TOKEN`  | —                        | Bearer token (Settings). Required.                  |
| `MCP_HTTP_PORT` | — (stdio)                | When set, serve HTTP at `127.0.0.1:<port>/mcp` (Bearer `SHARDX_TOKEN`). |
| `SHARDX_MCP_TOOLSETS` | all             | Comma list of toolsets to offer (see below). |
| `SHARDX_MCP_TOOLS` | —                        | Comma list of single tools to add; `-name` drops one. |

### Offering fewer tools

All 124 tools cost about 18k tokens of tool descriptions in every conversation. A client that
needs a few of them can say so, and `tools/list` and `tools/call` then agree: a tool that is not
offered is not listed, and calling it fails with an error naming `SHARDX_MCP_TOOLSETS` /
`SHARDX_MCP_TOOLS`. With neither variable set, all tools are offered. An unknown toolset or tool name
stops the server at start with a message on stderr.

| Toolset        | Tools |
| -------------- | ----- |
| `profiles`     | health, startup, create/edit/clone/start/stop/delete profiles, `list_running`, `safe_open_url`, fingerprints, trash (23) |
| `verification` | `challenge_status`, `verification_checkpoint`, `wait_for_human_verification` (3) |
| `resources`    | tags, folders, proxies, extensions, bookmarks (19) |
| `core`         | navigate, back/forward/reload, snapshot, click, fill, type, press, hover, select, scroll, waits, `browser_evaluate`, `browser_content`, `browser_text`, `browser_find`, `browser_fill_form`, dialogs (26) |
| `dom`          | `browser_get_*`, exists, count, links, element state, bounding box, input value, frames (12) |
| `input`        | double/right click, drag, mouse click, press on, focus, insert text, set files (8) |
| `tabs`         | list, open, switch, close tab (4) |
| `media`        | screenshot, element screenshot, PDF, viewport (4) |
| `network`      | capture, mock, intercept, network conditions, headers, resource blocking, response and download waits, `record_profile_traffic` (11) |
| `storage`      | cookies and localStorage (6) |
| `human`        | `human_*` pointer and typing tools (5) |
| `automation`   | saved automation projects (3) |

`SHARDX_MCP_TOOLSETS` takes toolset names or `all`. `SHARDX_MCP_TOOLS` adds single tools to them,
and `-name` removes one. Naming only tools, with no toolsets, offers exactly those:

```bash
# Open a profile, read and act on pages, nothing else (69 tools)
SHARDX_MCP_TOOLSETS=profiles,core,dom,tabs,media
# Everything except the destructive cleanup tools
SHARDX_MCP_TOOLS=-purge_profile,-delete_profile
# Exactly these three
SHARDX_MCP_TOOLS=health_check,browser_navigate,browser_aria_snapshot
```

Claude Code: `claude mcp add -s user shardx -e SHARDX_API=http://127.0.0.1:40325 -e SHARDX_MCP_TOOLSETS=profiles,core,tabs -- /ABSOLUTE/PATH/mcp/shardx-mcp`

Hermes: `hermes mcp add shardbrowser --env "SHARDX_API=http://127.0.0.1:40325" "SHARDX_MCP_TOOLSETS=profiles,core,tabs" --command "C:\absolute\path\to\mcp\shardx-mcp.exe"`

Codex can also filter on its own side, in `~/.codex/config.toml`; `enabled_tools` keeps the
others out of the model's context without any server setting:

```toml
[mcp_servers.shardbrowser]
command = 'C:\absolute\path\to\mcp\shardx-mcp.exe'
env = { SHARDX_API = "http://127.0.0.1:40325", SHARDX_MCP_TOOLSETS = "profiles,core,tabs" }
# or, instead of the toolsets: a list of tool names
enabled_tools = ["health_check", "ensure_profile_started", "browser_navigate", "browser_aria_snapshot", "browser_click", "browser_fill"]
```

## Launcher commands without an MCP client

The same binary drives a running Launcher from a terminal or a script. It needs
no Node and no token: it reads the port and secret from the Launcher's
`settings.json`, and talks to this computer only.

```
shardx-mcp launcher health        # name and version
shardx-mcp launcher profiles      # "<id>\t<name>" per line
shardx-mcp launcher running       # "<id>\tpid=<pid>" per line
shardx-mcp launcher start <id>    # add --allow-real-ip to pass the real-IP check
shardx-mcp launcher stop <id>
```

`--json` prints the raw answer. Exit code: 0 done, 1 failed or refused, 2 wrong
usage. `SHARDX_API` and `SHARDX_TOKEN` override the settings.

Nearly every tool below runs from a terminal the same way:

```
shardx-mcp tools                  # all of them, one per line
shardx-mcp tools proxy            # those that mention a word
shardx-mcp tools clone_profile    # what one does and takes
shardx-mcp call import_proxies --json - < proxies.json
shardx-mcp call clone_profile id=<id> names="Shop 1,Shop 2"
shardx-mcp call browser_navigate profile_id=<id> url=https://example.com
shardx-mcp call browser_screenshot profile_id=<id> --out page.png
```

A call prints what an MCP client would get. `--json <object|->` takes the
arguments as JSON (`-` is stdin) and `--out <file>` writes the result to a file.
An argument the tool does not have is refused. Each call is a session of its
own on the first tab: name elements by `selector`, since a `ref` belongs to the
session whose snapshot gave it. Tools that only set something for the session
(mocks, captures, headers, the viewport, switching tabs...) are refused.

## Tools

**API**

- `health_check` → confirms the launcher is reachable and auth works
- `startup_status` → reports launch-at-login registration plus embedded-API and client-spawned MCP modes
- `configure_startup(enabled, start_minimized?)` → updates the current user's Launcher startup entry; the API starts with the Launcher while the MCP process is still spawned on demand by its client
- `find_profile_by_name(query, exact?, limit?)` → safe profile summaries only
- `ensure_profile_started(profile_id? | profile_query?, exact?, headless?)`
  → idempotently starts one resolved profile and returns its CDP endpoint
- `safe_open_url(profile_id? | profile_query?, exact?, url, headless?, keep_running?, verification_timeout_ms?)`
  → opens an `http(s)` URL in the MCP-active tab and returns title/url plus
  Cloudflare challenge status. A profile started by this call is restored to
  stopped by default; set `keep_running: true` to retain that same tab for
  follow-up tab, screenshot, ARIA, or network tools, then call `stop_profile`.
  Automatic restoration is guarded by an opaque per-launch token, so a
  replacement process is never stopped solely because Windows reused its PID.
  A stopped profile is started only after Launcher advertises exact
  launch-instance ownership support; mixed old-Launcher/new-MCP installs fail
  before spawning a browser.
  Visible runs pause for manual verification for up to 120 seconds by default,
  then resume automatically when it clears; set `verification_timeout_ms: 0`
  to return immediately. Stale untracked processes are reported read-only;
  PID-only termination is intentionally disabled.
- `challenge_status(profile_id? | profile_query?, exact?)`
  → read-only inspection of the current page in an already-running profile;
  reports a Cloudflare interstitial or visible Turnstile widget to Launcher,
  persists a privacy-minimal checkpoint, and sends one Windows notification
  when a new verification handoff begins
- `verification_checkpoint(profile_id? | profile_query?, exact?)`
  → reads the pending verification checkpoint without starting, inspecting, or
  changing the profile; checkpoints contain no URL, token, cookie, profile
  name, fingerprint, or proxy data and expire after 24 hours
- `wait_for_human_verification(profile_id? | profile_query?, exact?, timeout_ms?)`
  → focuses an already-running profile and waits for a person to complete the
  verification; never clicks, solves, or bypasses challenge controls
- `devtools_context(profile_id? | profile_query?, exact?, headless?)`
  → starts/resolves one profile and returns its CDP endpoint, `/json/list`
  page targets, and the current title/url for DevTools handoff
- `cleanup_stale_profile_processes(profile_id? | profile_query?, exact?, dry_run?)`
  → reports untracked ShardX browser processes still holding that profile's
  user-data-dir; termination is disabled because a numeric PID cannot prove
  process ownership safely
- `list_profiles`, `get_profile`, `create_profile`, `create_temporary_profile`,
  `edit_profile`, `delete_profile`
  - `create_profile` / `create_temporary_profile` accept optional `launch`
    (`args`, `extension_dirs`); Launcher validates paths and safe switches at
    browser launch time.
- `clone_profile(id, names?, proxy_ids?)` → one copy, or one per name (up to
  100, all or none), each with its own hardware and noise seeds and without
  the cookies of the original
- `new_fingerprint(platform?)`
- `start_profile(id, headless?)` → returns the CDP endpoint,
  `stop_profile(id)`, `list_running`
- `list_proxies` (with the last test of each), `add_proxy`, `edit_proxy`,
  `delete_proxy`. `via` is the id of a stored proxy to go through first
- `import_proxies(text, kind?)` → a pasted list in the formats of the paste
  dialog; returns the ids and the lines it left out
- `test_proxy(id)` → whether it works, its speed and where it exits
- `list_extensions`, `add_extension(url | path)`, `delete_extension` — a Web
  Store link or a bare extension id is enough; the launcher downloads the
  `.crx`. Pass the ids to `create_profile` / `edit_profile` as `extensions`.
- `list_bookmarks`, `save_bookmark(url, title?, folder?)`, `delete_bookmark` —
  bound to a folder they reach every profile in it on its next launch
- `list_trash`, `restore_profile(id)`, `purge_profile(id)` — `delete_profile`
  moves a profile here, restorable for 7 days
- `list_fingerprints`, `list_folders`, `rename_folder`, `delete_folder`
- `list_tags`, `save_tag(name, color)`, `delete_tag`, `set_profile_tags(id, tags)` —
  tags are names; make one with `save_tag` before assigning it, and `[]` clears
- `export_cookies`, `import_cookies(cookies | text)` — accepts Netscape
  `cookies.txt`, Cookie-Editor / EditThisCookie, Playwright / Puppeteer and
  ShardX cookies; entries that cannot be converted come back in `skipped`

**Browser (CDP)** — auto-starts the profile (CDP, optional
headless) if it isn't running; actions target the profile's *active* tab:

- Navigation: `browser_navigate(url, headless?)`, `browser_back`,
  `browser_forward`, `browser_reload`, `browser_current_url`
- Waiting: `browser_wait_for_selector(selector, state?, timeout_ms?)`,
  `browser_wait_for_load(state?)`, `browser_wait(ms)`,
  `browser_wait_for_url(url, timeout_ms?)`, `browser_wait_for_function(expression, timeout_ms?)`
- Read: `browser_content(max_chars?, filename?)`, `browser_text(max_chars?, filename?)`,
  `browser_get_html(selector?, max_chars?, filename?)`, `browser_get_text(selector)`, `browser_get_attribute(selector, name)`,
  `browser_exists(selector)`, `browser_count(selector)`,
  `browser_element_state(selector)`, `browser_bounding_box(selector)`,
  `browser_links(max_chars?, filename?)`, `browser_evaluate(expression, max_chars?, filename?)`, `browser_get_cookies`
- Interact: `browser_click(selector)`, `browser_double_click(selector)`,
  `browser_right_click(selector)`, `browser_fill(selector, text)`,
  `browser_type(selector, text, delay_ms?)`, `browser_press(key)`,
  `browser_hover(selector)`, `browser_select_option(selector, value, by?)`,
  `browser_set_checkbox(selector, checked)`, `browser_focus(selector)`,
  `browser_drag(from, to)`, `browser_mouse_click(x, y)`,
  `browser_scroll(selector? | dx/dy)`, `browser_scroll_to_bottom`,
  `browser_set_files(selector, paths)` (the file input, or the button that opens the file
  picker), `browser_fill_form(fields, human?)`
- Human input (patched `Motion` domain — real pointer trajectories and
  key-by-key typing, produced inside the browser process):
  `human_click(selector | x,y)`, `human_move(selector | x,y)`,
  `human_fill(selector, text, clear?)`, `human_type(text)`,
  `human_release_pointer`
- Capture: `browser_screenshot(full_page?, selector? | ref?, type?, quality?, filename?)`,
  `browser_element_screenshot(selector)`, `browser_pdf(max_chars?, filename?)` (headless),
  `browser_set_viewport(width, height)`
- Storage / network: `browser_set_cookies(cookies)`, `browser_clear_cookies`,
  `browser_local_storage(action, key?, value?)`,
  `browser_set_extra_headers(headers)`, `browser_dialog(action, prompt_text?)`,
  `browser_block_resources(types)`
- Tabs: `browser_list_tabs`, `browser_open_tab(url?)`,
  `browser_switch_tab(index)`, `browser_close_tab(index?)`
- Frames: `browser_frames`, `browser_frame_evaluate(frame, expression)`
- Scrape / a11y: `browser_get_texts(selector, max_chars?, filename?)`, `browser_input_value(selector)`,
  `browser_insert_text(text)`, `browser_aria_snapshot(selector?, mode?, diff?, depth?, max_chars?, filename?)`,
  `browser_find(query, regex?, ignore_case?, context?, fresh?, max_chars?, filename?)`
- Network: `browser_wait_for_response(url_pattern, timeout_ms?)`,
  `browser_capture_start` / `browser_capture_stop` (request log),
  `browser_mock(url_pattern, status?, body?, content_type?)` / `browser_unmock(url_pattern?)`,
  `browser_intercept(url_pattern, headers?, post_data?, abort?)` (modify in flight),
  `browser_set_network_conditions(offline?, latency_ms?, download_kbps?, upload_kbps?)`
- Keyboard: `browser_press_on(selector, key)`
- Downloads: `browser_wait_for_download(dir, selector?, timeout_ms?)` (clicks `selector`
  to start the download)

(All take `profile_id` as the first argument. Every tool above that takes a
`selector` also takes `ref`, and `browser_drag` takes `from_ref` and `to_ref`:
see "AI snapshots" below.)

**Big pages.** The tools that return page content (`browser_content`,
`browser_text`, `browser_get_html`, `browser_get_texts`, `browser_links`,
`browser_aria_snapshot`, `browser_find`, `browser_evaluate`) cut their output at `max_chars` characters (default
50000) and end it with a marker giving the total size; a list
(`browser_links`, `browser_get_texts`) keeps whole elements, stays valid JSON
and ends with a marker element. Raise `max_chars`, or pass `filename` to save
the whole output and get back its absolute `path`, `bytes` and `chars` instead
of the content. Files go under one folder, `shardx-mcp/output` in the OS temp
folder (`shardx-mcp-<uid>/output` on Linux and macOS, made private to the user), and `filename` must be a plain relative name or sub-path such as
`page.html` or `run1/page.html`: absolute paths, drive or share prefixes
(`C:x`, `\\host\share`), `..`, `:` (streams), device names such as `NUL` or
`COM1`, and any symlink on the way are refused. Missing sub-folders are
created and the named file is replaced. `browser_aria_snapshot` also takes
`depth` to render only the top levels of the tree.

**Images and PDFs.** `browser_screenshot` still answers with a PNG image. `type: "jpeg"`
(with `quality`, 0 to 100, default 80) makes it a JPEG, much smaller for a photo-like
page; `ref` or `selector` shoots one element (not with `full_page`); `filename` writes
the image to the output folder (same name rules as above) and answers with its `path`,
`bytes` and `type` instead of the image. `browser_pdf` takes `filename` the same
way; without it the PDF comes back whole as base64 when that is within `max_chars`, and otherwise as an error
asking for `filename` (a PDF is never cut, it would be corrupt). `browser_evaluate` takes
`max_chars` and `filename` like the page-content tools.

**AI snapshots: refs, diffs and `snapshot_after`.** `browser_aria_snapshot` with
`mode: "ai"` marks every element a client can act on with `[ref=e12]`.
Pass that `e12` as `ref` to any element tool (`browser_click`, `browser_fill`,
`browser_type`, `browser_hover`, `browser_select_option`, `browser_set_checkbox`,
`browser_get_text`, `browser_set_files`, `browser_scroll`, `browser_element_screenshot`,
`browser_wait_for_selector`, `human_click`, ...) instead of a `selector`; give exactly
one of the two, otherwise the call fails and says so. A ref belongs to the page's latest
`mode: "ai"` snapshot of its main frame (it does not reach into iframes) and works as the selector
`aria-ref=e12` there; refs are per tab, so after switching tabs take a new
snapshot, and a selector that enters a frame (`internal:control=enter-frame`) is refused
with `mode: "ai"`. It stops working, with an error that asks for a new snapshot,
once the page loaded another document, after a plain (`mode: "default"`) snapshot or a
snapshot of another element took its place, or when the element left the page
(`browser_exists`, `browser_count`, `browser_element_state` and waiting for a ref to go
`detached` or `hidden` just answer that it is gone, an unknown ref counting as gone). Refs of unchanged elements stay the
same from one snapshot to the next.

`diff: true` (it implies `mode: "ai"`) returns only what changed since the previous
`mode: "ai"` snapshot of the same tab and scope: `- ` lines that went, `+ ` lines that came, two
unchanged lines of context around each change (`...` where more are left out), or
`no changes since the previous snapshot`. The first one of a tab, a new document or
another `selector` has nothing to compare with and returns the whole snapshot, headed by a
note, as does a change too big to compare line by line. The server keeps the last
snapshot of each tab in memory only (at most 64 tabs, nothing over 2 MB as a diff base,
and a closed tab's is dropped).

`snapshot_after: "diff" | "full"` on `browser_navigate`, `browser_click`,
`browser_double_click`, `browser_right_click`, `browser_hover`, `browser_fill`,
`browser_type`, `browser_press`, `browser_press_on`, `browser_select_option` and
`browser_set_checkbox` appends the page's AI snapshot, taken as the action returns, to the
result: `diff` as `diff: true` would give it (the whole snapshot when there is none to compare with),
`full` the whole of it. A text result gets `Snapshot after (diff|full):` and the snapshot
below it; an object result (`browser_navigate`, `browser_select_option`) gets
`snapshot_kind` and `snapshot` fields. It is cut at 50000 characters like page content and
has the secrets in its URLs masked as below (the plain `mode: "default"` snapshot
does not mask URLs); when it can not be taken the action still
succeeds and the result says so. Without these arguments nothing changes.

**Finding and filling.** `browser_find(query)` searches the tab's latest AI snapshot
(taking one when there is none, or when the refs of the last one are gone) and returns
only the matching lines, each with its `[ref=eN]` (a line without one is followed by the ref of the
element it sits in) and `context` lines around it (default 2), grep style: `N: line` is a match,
`N- line` context. `regex: true` reads `query` as a regular expression (Rust syntax, at most 500 characters), `ignore_case: false`
matches case (by default letter case is ignored in every script, so a Vietnamese capital matches its small letter), `fresh: true` takes a new snapshot first. `browser_fill_form(fields)` fills
several fields in one call, in order: each field is `{ ref | selector, value, type?, by? }` with
`type` `text` (the default, `browser_fill`), `checkbox` (`value` true or false) or `select`
(`value`, `by` `value` or `label`). `human: true` types the text fields with `human_fill`.
The shape of every field is checked before any is filled (a `ref` or `selector` is resolved when its turn comes). It stops at the first field that fails, names it and says how many were filled before it;
those stay filled, and `snapshot_after` still shows the page as it is. With `SHARDX_MCP_TOOLSETS` or `SHARDX_MCP_TOOLS`, the tools of its fields
(`browser_fill` or `human_fill`, `browser_set_checkbox`, `browser_select_option`) must be offered too. `snapshot_after` works as on `browser_fill`.

**Secrets in URLs.** URLs in results (`browser_navigate`, `browser_current_url`,
`browser_list_tabs`, `browser_links`, `browser_capture_stop`, `safe_open_url`,
`devtools_context`, `record_profile_traffic` and the other tools that echo a
page or request URL) have the value of these query and fragment parameters
replaced by `REDACTED` when the name (case-insensitive, percent-decoded, `-`
and `_` ignored) contains `token`, `secret`, `signature`, `password`, `passwd`,
`apikey`, `credential` or `sessionid`, starts with `xamz` (AWS signed URLs), or
is `sig`, `jwt`, `auth` or `authorization`. This covers the query, `;name=value`
path parameters, a fragment such as `#access_token=...` or `#/cb?id_token=...`,
and the password in `user:password@host`. Generic names (`code`, `state`, `key`,
`session`) are left so an agent can still reuse a URL. Only what is returned to
the client changes; the browser still gets the real URL. Page content
(`browser_content`, `browser_evaluate`, ...) is returned as it is. Set
`SHARDX_MCP_REDACT_URLS=0` in the server's environment to turn this off.

**Annotations.** Every tool carries MCP `annotations` (`title`,
`readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`) so a
client can ask before a tool that writes, deletes, or acts on a page, and run
the read-only ones freely.

## Typical agent flow

1. `health_check` — fail fast when the launcher is closed or the token is stale.
2. `find_profile_by_name` or `create_profile` / `create_temporary_profile`.
3. `safe_open_url` for a one-shot smoke check (default restore),
   `safe_open_url(..., keep_running: true)` when follow-up tools must reuse its
   active tab, or
   `browser_navigate(profile_id, "https://…")` — starts the browser with
   CDP and opens the page.
3. `browser_evaluate` / `browser_screenshot` / `browser_click` / `browser_fill`.

### Human input

`browser_click` and `browser_fill` act the way Playwright does: instant, and
they look it. The `human_*` tools go through the patched core's `Motion`
domain instead — the pointer travels a real trajectory whose duration
obeys Fitts's law, and text is typed key by key with log-normal gaps,
digraph-dependent timing and key overlap. Nothing is injected into the
page to do it.

They take the same selectors as everything else; the wrapper resolves the
element, scrolls it into view, and hands the core the coordinates and the
element's real width (which is what makes a small target take longer to
reach than a large one). Give `x` and `y` instead of a selector when you
already know where to go.

```
human_fill(profile_id, "#email", "ada@example.com")
human_fill(profile_id, "#email", "new@example.com", clear: true)
human_click(profile_id, "button[type=submit]")
```

`clear: true` selects the current value with a triple click rather than a
keyboard shortcut, so the clearing is as human as the typing. `human_type`
types into whatever has focus, for the cases where the focus is already
where you want it.

These calls take **real time** — `human_fill` returns when the last key is
up, and reports how long the move and the typing took. Budget for it the
way you would for a person.
4. `stop_profile` when done (temporary profiles self-delete on close).
4. `devtools_context` when handing the live ShardX page to a DevTools client.
5. If navigation reports `challenge.detected`, ShardX records a checkpoint and
   sends one Windows notification. After an MCP/client restart, call
   `verification_checkpoint` to recover that handoff state. Complete
   verification manually in the visible browser, then use
   `wait_for_human_verification` before continuing automation.
6. `browser_evaluate` / `browser_screenshot` / `browser_click` / `browser_fill`.
7. `stop_profile` when done (temporary profiles self-delete on close).

For owner-side Cloudflare tuning and rollback guidance, see
[`docs/CLOUDFLARE_VERIFICATION.md`](../docs/CLOUDFLARE_VERIFICATION.md).
For an authorized, non-browser fallback for WordPress plugin administration,
see [`docs/WORDPRESS_WPCLI_FALLBACK.md`](../docs/WORDPRESS_WPCLI_FALLBACK.md).

## Troubleshooting Hermes registration

ShardX Settings can inspect the Hermes entry locally: **Check Hermes
registration** is the card primary action. It reads the resolved entry with
`hermes config get mcp_servers.shardbrowser` and compares it against the
selected `shardx-mcp.exe` path and the running Automation API URL. As with the Codex
check, it only reports whether `SHARDX_TOKEN` is present in config and never
prints the value.

| Reported state | What it means | What to do |
| --- | --- | --- |
| `registered` | Entry matches the selected folder and API | Restart Hermes, then call `health_check` |
| `not_registered` | Hermes has no `shardbrowser` entry | Run the add command above |
| `disabled` | Entry exists but is switched off | Re-add it, or set `enabled: true` |
| `needs_repair` | Path, API, or token placement is wrong | Use **Copy Hermes add command**, then run it |
| `hermes_not_found` | `hermes` is not on `PATH` | Install or open Hermes, reopen the shell |
| `timeout` | Hermes did not answer within 4 seconds | Retry once Hermes has finished starting |

The specific mismatches it can report are: the entry is disabled, the `shardx-mcp`
path does not match the selected MCP folder, the path could not be verified,
`SHARDX_API` does not match the current Automation API URL, `SHARDX_API` is not
configured, and `SHARDX_TOKEN` is stored in Hermes config.

That last one is a configuration problem even though the server still runs: keep
the token in the Windows User environment so it does not sit in a config file
that gets copied or shared. Remove it from the entry and re-add the server
without `SHARDX_TOKEN`.

A repaired entry does not take effect until Hermes restarts, because MCP tools
are loaded once at startup. If `health_check` still fails afterwards, the
problem is the Automation API rather than registration: confirm the Launcher is
running and that the port in `SHARDX_API` matches its current one.

## Chrome DevTools MCP handoff

`devtools_context` exposes the browser's `cdp.http_url` and
`web_socket_debugger_url` without returning tokens, cookies, fingerprints, or
proxy credentials. Use that URL to configure a DevTools MCP server that supports
connecting to an existing browser, for example:

```powershell
codex mcp add shardbrowser-devtools -- cmd /c npx -y chrome-devtools-mcp@1.5.0 --browserUrl http://127.0.0.1:<cdp-port> --no-usage-statistics --no-performance-crux --redactNetworkHeaders
```

Codex's built-in `chrome_devtools` tools do not expose a runtime attach/connect
call; the DevTools MCP server chooses the browser at MCP startup. If the CDP
port changes, update the MCP client entry and restart the MCP client.

If a profile is already running without CDP, `devtools_context` cannot retrofit
the debugging port into that process. Stop and restart the profile through MCP
or the Automation API, then call `devtools_context` again.

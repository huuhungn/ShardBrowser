# Motion domain: browser session vs page session

Measured 2026-12-06 on Windows 11 with the installed ShardX engine
(`Chrome/158.0.8127.36`), path from
`cargo test --manifest-path src-tauri/Cargo.toml print_engine_path -- --ignored --nocapture`:
`C:\Users\User\AppData\Roaming\shardx-launcher\runtime\ShardX-Windows\chrome.exe`.

Each run starts the engine with the launcher's `CDP_ARGS`
(`--remote-debugging-port=0 --remote-allow-origins=* --shardx-automation`), a
throwaway `--user-data-dir` (deleted after the run) and a local page holding one
`<input>`, then sends the sequence `mcp/index.js` sends for `human_fill`:
`Motion.createPointer {x:60,y:400}`, `Motion.glideTo {x,y,targetWidth}` onto the
input, `Motion.tap {button:"left",clickCount:1}`,
`Motion.enterText {text:"hello",allowTypos:false}`, `Motion.destroyPointer`.

Script: `SHARDX_TEST_ENGINE=<engine> node rust/mcp-record/motion-measure.mjs`.
Run twice, same result both times.

| Session | createPointer | glideTo | tap | enterText | destroyPointer | Input value after |
|---|---|---|---|---|---|---|
| Browser websocket, no session | rejected: `-32000 no live frame` | rejected: `-32000 createPointer first` | rejected: `-32000 createPointer first` | rejected: `-32000 no live frame` | accepted | `""` |
| Browser target session (`Target.attachToBrowserTarget`) | rejected: `-32000 no live frame` | rejected: `createPointer first` | rejected: `createPointer first` | rejected: `no live frame` | accepted | `""` |
| patchright `browser.newBrowserCDPSession()` (exactly `mcp/index.js` `motionFor`) | rejected: `Protocol error (Motion.createPointer): no live frame` | rejected: `createPointer first` | rejected: `createPointer first` | rejected: `no live frame` | accepted | `""` |
| Page session (`Target.attachToTarget {flatten:true}`) | accepted | accepted (`durationMs` 522) | accepted (`durationMs` 208) | accepted (`durationMs` 885) | accepted | `"hello"`; 80 `mousemove`, 1 `mousedown`, 1 `click`, 5 `keydown`, all `isTrusted` |
| patchright `context.newCDPSession(page)` | accepted | accepted (`durationMs` 587) | accepted (`durationMs` 218) | accepted (`durationMs` 753) | accepted | `"hello"` |

## Result

The browser-level session that `mcp/index.js` uses for every `human_*` tool is
rejected by the engine: `human_move`, `human_click`, `human_type` and
`human_fill` of the original Node server fail on a real ShardX profile with
"no live frame" (`human_release_pointer` only succeeds because it never sends
anything once `createPointer` has failed). Motion works only on a page session,
as `sdks/rust/src/motion.rs` says.

Per owner decision QO1=C this means **PR-M is needed**: fix the Node server
first (attach Motion to the active page's session), re-record the `human_*`
goldens, and only then port `human_*` to Rust.

Test Chromium has no Motion domain, so `browser-harness.mjs` answers `Motion.*` in its CDP
proxy exactly as measured above: on a page session it accepts (fixed `durationMs`), on the
browser connection or a browser target session it returns `no live frame` /
`createPointer first`. The `human_*` goldens therefore record what the original does on a real
ShardX profile, and PR-M only has to re-record them, not change the responder.

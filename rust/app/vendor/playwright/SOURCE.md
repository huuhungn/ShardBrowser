Vendored Playwright scripts
===========================

The Rust browser tools (`rust/app/src/cdp/`) run Playwright's injected script (selector engines,
element state) and utility script (evaluation and result serialization) in an isolated world of
the page, exactly as the Node MCP server's patchright does.

- Package: `patchright-core` **1.66.0**, the newest release when this was extracted (npm `latest`
  tag, 2026-12-13). The Node MCP server this port replaced resolved 1.61.1 and the goldens in
  `rust/app-cases-browser/` were recorded from it. Tarball `patchright-core-1.66.0.tgz`, sha256
  `8e3c85ed5897207e3727abc6803fcb0859de2ca727d0b6c9e43a1aa584fea5dd`, integrity
  `sha512-S5JdQ9Z/zsYtmR46cbW0LbDcr5xj/Tw5T/opek4vDofhjPZ3mswRInej4vdqbwUr7nHGUpRpHlhquTKn7m1B8w==`.
- Extraction: `npm pack patchright-core@1.66.0 --ignore-scripts` into an empty temp dir, unpack it, then
  `node rust/mcp-record/vendor-playwright.mjs <tmp>/package/lib/coreBundle.js`. The script copies
  the generated `injectedScriptSource` and `utilityScriptSource` string literals unchanged.
- Licences: Apache-2.0. The npm package carries neither LICENSE nor NOTICE, so `LICENSE` and
  `NOTICE` come from `microsoft/playwright` at tag `v1.66.0` (unchanged since 1.61.1), and `LICENSE.patchright` from
  `Kaliiiiiiiiii-Vinyzu/patchright` at commit `87ec3b8e9d94f2d9ec00d1f069df333fe9979e81` (tag `v1.66.0`, unchanged since 1.61.1).
- API changes from 1.61.1 the Rust side follows: `UtilityScript.evaluate(isFunction, returnByValue,
  expression, args, handles)` (was `argCount, ...argsAndHandles`) with the expression and arguments in the
  function text; results are tagged arrays (`["a", ...]`, `["o", key, value, ...]`) with 1-based `ref`s
  (were `{a, id}` / `{o: [{k, v}], id}`); `InjectedScript.elementState` and `checkElementStates` take a
  third `frameVisible` argument (`visible` is false without it; the Rust calls pass `true`, so an element
  in a hidden iframe still counts as visible, as in 1.61.1); the `InjectedScript` options gain `frameSeq`
  (only used for `mode: "ai"` refs, left out).
- Rust files that port Playwright or patchright logic (`cdp/browser.rs`, `cdp/eval.rs`,
  `cdp/selector.rs`) say so in their header.
- Updating: a new version is its own change: extract again, update this file, record the browser
  goldens again and review the diff. CI checks the hashes below with
  `node rust/mcp-record/vendor-playwright.mjs --check`.

| File | sha256 |
|---|---|
| `injectedScriptSource.js` | `f131b184d1d51008cb4a032a29e518d1c770433dff4c046aa21791d51e9907e8` |
| `utilityScriptSource.js` | `a074cb6bb9ee8fc57211a20717f385fcf141fe564768769c3bd3ab740f36862e` |
| `LICENSE` | `45873d00a0dd243596deb4aa23b2493b3d1f0671921bf2538ea431d7380220eb` |
| `NOTICE` | `6d602191187b35b9b01d2cffa01c8469c2c8d9de8a96f1bf868e0f264f51c81d` |
| `LICENSE.patchright` | `65beda85bd1b4a30c2681314352c8aeeafd772dcefd554a05322afcc1297368a` |

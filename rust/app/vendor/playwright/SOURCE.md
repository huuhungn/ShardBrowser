Vendored Playwright scripts
===========================

The Rust browser tools (`rust/app/src/cdp/`) run Playwright's injected script (selector engines,
element state) and utility script (evaluation and result serialization) in an isolated world of
the page, exactly as the Node MCP server's patchright does.

- Package: `patchright-core` **1.61.1**, the version `mcp/package-lock.json` resolves
  (`mcp/package.json` asks for `patchright` `^1.47.0`). Tarball
  `patchright-core-1.61.1.tgz`, sha256
  `2f6e9bfc4c0251c31450cc685d3a282a13eb70f5b66e9ac0b22258c85aad3a85`, integrity
  `sha512-d6Ju67DE6OzqlEX3WPvUX2SLEs6iMY1WERit//mpsrT98VHcztaUo0CBw2Lpxq25VdufVEiWEdcc0HnLwdiq6A==`.
- Extraction: `npm pack patchright-core@1.61.1` into an empty temp dir, unpack it, then
  `node rust/mcp-record/vendor-playwright.mjs <tmp>/package/lib/coreBundle.js`. The script copies
  the generated `injectedScriptSource` and `utilityScriptSource` string literals unchanged.
- Licences: Apache-2.0. The npm package carries neither LICENSE nor NOTICE, so `LICENSE` and
  `NOTICE` come from `microsoft/playwright` at tag `v1.61.1`, and `LICENSE.patchright` from
  `Kaliiiiiiiiii-Vinyzu/patchright` at commit `521ad98adbb35e09c135864058428b117bf47be8`.
- Rust files that port Playwright or patchright logic (`cdp/browser.rs`, `cdp/eval.rs`,
  `cdp/selector.rs`) say so in their header.
- Updating: a new version is its own change: extract again, update this file, record the browser
  goldens again and review the diff. CI checks the hashes below with
  `node rust/mcp-record/vendor-playwright.mjs --check`.

| File | sha256 |
|---|---|
| `injectedScriptSource.js` | `d670998fef3ad286294ce6359ef97e035d1e27e13a9259eea4dcf1db7f00d97d` |
| `utilityScriptSource.js` | `0f73f8c809bc8dcb5af4c57c30810cc3dedc7384777eff28899d0bb2fff541cb` |
| `LICENSE` | `45873d00a0dd243596deb4aa23b2493b3d1f0671921bf2538ea431d7380220eb` |
| `NOTICE` | `6d602191187b35b9b01d2cffa01c8469c2c8d9de8a96f1bf868e0f264f51c81d` |
| `LICENSE.patchright` | `65beda85bd1b4a30c2681314352c8aeeafd772dcefd554a05322afcc1297368a` |

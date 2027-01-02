# Hermes / ShardX local handoff

Last verified: 2026-09-19 (Hermes Desktop as the MCP host)

## Upstream and community fork review (2026-10-06)

Read-only review against `origin/main` (`8d07f0d`). Nothing below is ported yet.

- **Do not merge `upstream/main` wholesale.** The fork is 99 commits ahead and
  17 behind; `git cherry` finds none of the 17 patch-equivalent, and 606 files
  changed on both sides since the merge base. Port by feature, with tests.
- **Already covered or not applicable:** upstream `bdc94ca` (the fork has no
  fleet window and `helper_show` is already `async`); issue #83 (`fromStored`
  already reads `platform_version`); PR #89 (the Node SDK has no `adm-zip`).
- **Candidates, in order:**
  1. Issue #100: a comma in a proxy username fails auth. The Python SDK's
     `to_arg()` and the launcher's `to_proxy_server_arg()` emit `%2C`, and the
     launcher's `form_urlencoded` also turns a space into `+`. Whether the
     engine decodes either form is unverified; test against a real proxy first.
  2. Issue #95: Motion needs `--shardx-automation`, which neither SDK passes.
     Keep it opt-in; issue #96 reports runaway key repeat in headless mode.
  3. Mak4rX fork: bulk create, per-profile start pages, and remembered window
     size. Re-implement from the idea; the code base has diverged.
  4. Issue #101: a "bring window to front" action. `devtools_activate` covers
     only the verification tab today.
  5. PR #85: add the password to the proxy duplicate key. Decide first whether
     changing a password should update the entry or create a new one.
- **Skip:** CarterLeeAlt (layout polish), latondev account-registration
  automation, and the kumanode performance PRs (#88/#93, closed unmerged, 10k+
  lines). Measure before borrowing any of the kumanode performance ideas.

## Team/Fleet production gate check (2026-10-02 UTC)

The version/runtime inventory below is historical, not a fresh installation
attestation. The production completion check used source `8d07f0d` (v2.2.10)
on the local `team-custody-production` branch. Do not equate that launcher
release with completion of the encrypted Team/Fleet plan.

- **Fresh setup is blocked:** an isolated server with a new data directory and
  no SQL seed returned `200` for health and synthetic admin login, then `400`
  with `server identity is not initialised` for `/v2/server-identity`. The
  disposable process was stopped and its data removed. The server startup
  (`server/src/main.rs`) initializes the database and admin, but does not
  provision the v2 identity/tenant/fleet path. Seeded integration tests do not
  prove fresh production setup. Do not repair an operator's database by hand
  to claim this gate passed.
- **Local enrollment fix, not released:** `server/src/enrollment.rs` now derives
  HPKE key IDs using the HPKE domain rather than the signing-key domain.
  Duplicate detection also compares the HPKE public key, so historical rows
  with the old ID cannot permit a second enrollment of the same key. The
  regression test in `server/tests/v2_e2e.rs` failed with `201` on the legacy
  duplicate before the compatibility fix, then passed expecting `400`; it
  also checks that refusal inserts no device, consumes no challenge and
  rewrites no historical ID. Existing stored IDs/grants are not migrated by
  this patch; their broader compatibility remains a separate verification.
- **Observed verification:** all server tests passed (`103`, one ignored),
  shared tests passed (`139`, one ignored), and the two launcher fleet
  integration binaries passed (`4`). Ignored tests are not passed gates.
  Targeted rustfmt and `git diff --check` passed. UI-kit and application builds
  passed against existing dependencies using explicit `npm --ignore-scripts
  --prefix ui-kit run build:lib` then `npm --ignore-scripts run build`.
  The ordinary `npm run build` prebuild stopped at `npm ci` with
  `EALLOWSCRIPTS` from the host's allow-scripts setting; a fresh dependency
  install was therefore not verified. No global npm configuration was changed.
- **Release boundary:** canonical plan section 17.2 and the persisted design
  consensus require an independent G2 evidence verdict before production
  implementation, followed by G0-G7 and the separate named-operator P-OP
  drills. This run has not established G2 PASS. Independent gate/security
  review is pending. No commit, push, release, install, live data migration
  or real-profile modification was performed for these fixes.
- **G2 rerun is not a G2 verdict (2026-10-03):** the `.omx/spikes/g2-v0.2.x`
  harness reran 76 PASS / 0 FAIL and matches the stored report hash after
  removing one blank line. The harness does not link `server/` or `shared/`,
  so it does not verify the enrollment fix. The G2 evidence file contradicts
  itself (header: not independently verified, latest verdict FAIL; section 1:
  PASS). The plan's G2 row also requires external-epoch evidence, which the
  spike does not contain. Treat G2 as BLOCKED until a clean independent
  verdict covers every row.
- **Missing design, not just missing code:** the plan fixes the restore order
  for the external identity record but not its byte layout, how a fresh
  instance creates epoch 0, or how the first tenant and owner account are
  created. No server code writes `v2_server_state` or implements the
  `EPOCH_AUTHORITY_*` errors. Implemented v2 routes also differ from the
  plan's route list (for example tenant-scoped root generations, device
  revoke, root-grant ack/revoke, lease renew/force-expire and restore-epoch
  transitions). These need an Architect decision before implementation.

Session-local reproducibility records (ignored by Git):
`.hermes/plans/team-custody-production-checkpoint.md` and
`.hermes/evidence/team-production/fresh-server-probe.json`. The next owner must
resolve the G2 evidence gate and implement/test the fresh setup path without
bypassing custody, identity or restore-epoch contracts.

## Repository and runtime map

| Purpose | Path / branch |
| --- | --- |
| Development fork | `%USERPROFILE%\Documents\GitHub\ShardBrowser` |
| Fork remote | `origin = https://github.com/huuhungn/ShardBrowser.git` |
| Upstream remote | `upstream = https://github.com/ProxyShard/ShardBrowser.git` |
| Upstream push | Disabled intentionally |
| Custom integration branch | absorbed into `origin/main` (PR #37); do not recreate locally |
| Latest release source | tag `v2.2.7`, `origin/main`, commit `aaf4782` |
| Local MCP runtime clone | `%USERPROFILE%\Documents\MCP\ShardBrowser` |
| Hermes config | `%LOCALAPPDATA%\hermes\config.yaml` (`mcp_servers.shardbrowser`) |
| Active release source | fork `origin/main`, tag `v2.2.7`, commit `aaf4782` |
| Active MCP runtime branch | `codex-mcp-helpers-runtime`, merge commit `d73c1d9` |
| MCP runtime backup | `C:\Users\Administrator\AppData\Local\Temp\shardx-backups\mcp-runtime-pre-sync-2.2.5-20260919-102734.tar.gz` |

The development checkout and MCP runtime clone have different roles. Do not
move, delete, merge, or switch either clone casually. Development is backed up
to `origin`; upstream changes are proposed only through a scoped pull request.

## Current version state

- Launcher release `v2.2.7` is public at
  <https://github.com/huuhungn/ShardBrowser/releases/tag/v2.2.7>.
- The fork must stay at or above `2.0.1`, because the runtime manifest carries
  `min_launcher_version`.
- Release commit is `aaf4782`; the development fork's `origin/main` and tag
  `v2.2.7` point to that commit. The installed Launcher/API reports `2.2.7`
  on `http://127.0.0.1:40325`.
- The selected local MCP runtime is
  `%USERPROFILE%\Documents\MCP\ShardBrowser`, branch
  `codex-mcp-helpers-runtime`, merged through `d73c1d9`. Its root package,
  `mcp/package.json`, `mcp/package-lock.json`, and `src-tauri/tauri.conf.json`
  all report `2.2.7`.
- Hermes config launches `C:/Users/Administrator/Documents/MCP/ShardBrowser/mcp/index.js`
  with `SHARDX_API=http://127.0.0.1:40325`. Restart Hermes Desktop after a
  runtime replacement so it starts a fresh stdio process and reloads tools.
- From 2.14.0 there is no `mcp/index.js`: `shardx-mcp` serves every tool
  without Node. A git-checkout runtime builds it with
  `cargo build --release --manifest-path rust/app/Cargo.toml`; re-add Hermes
  with `--command` pointing at `rust/app/target/release/shardx-mcp.exe` (or
  the `shardx-mcp.exe` of a downloaded release folder).
- MCP runtime sync backup:
  `C:\Users\Administrator\AppData\Local\Temp\shardx-backups\mcp-runtime-pre-sync-2.2.5-20260919-102734.tar.gz`.
- MCP tool count is **114**: 110 after the 2.2.5 merge, plus the automation
  tools (`list_automation_projects`, `get_automation_project`,
  `run_automation_project`) and `record_profile_traffic`.
  `mcp/contract.test.js` asserts that count and fails on drift, which is how
  earlier changes were noticed. Verified live by driving the runtime's stdio
  server through `initialize` + `tools/list`, not by reading the source.
- Test profile: `VN Automation 001 - No Proxy`. It does not stay in the launcher:
  create it when a check needs it (new fingerprint, no proxy) and delete it
  afterwards. Every other profile is a real account. Destructive tests use
  disposable profiles and disposable servers only.

## Runtime-local backup and monitor inventory

These entries are intentionally outside Git's tracked source and were not
merged into the release runtime:

- `backup-hermes-safe-tools-20260828-133152/`: one 64 KB `index.js` snapshot;
  preserve as a rollback/reference copy, not as the active MCP source.
- `mcp-backup-20260716-211548/`: a 39 MB historical MCP tree including
  `node_modules`; preserve until the 2.2.7 runtime has completed its post-sync
  smoke check, then it is safe to archive or remove separately from source.
- `scripts/Run-ShardXStartMonitor-hidden.vbs`,
  `scripts/monitor-start-attribution.py`, and
  `scripts/test-monitor-start-attribution.py`: local Windows process-start
  attribution/monitor helpers. Preserve; they are not imported by `mcp/index.js`
  and are not part of the shipped MCP archive.
- `scripts/__pycache__/`: generated Python bytecode only. It is safe to remove
  after any monitor test is finished; never treat it as source.

The local `mcp/vet-*.mjs` scripts are tracked operator scripts restored after
sync; they are also not imported by `mcp/index.js` or included in the packaged
MCP archive. Do not delete them as part of routine runtime cleanup.

## Sync verification record (2026-09-19)

- Created branch `backup/pre-sync-2.2.7-20260919-102734` before merging.
- Archived `mcp/` before the merge and verified the archive contains the
  expected `index.js`, package manifests, lockfile, and README.
- Merged fork `origin/main` / `v2.2.7` into the runtime branch with no conflicts.
- Ran `PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 PATCHRIGHT_SKIP_BROWSER_DOWNLOAD=1
  npm ci --no-audit --no-fund` in `mcp/`, followed by `npm test`; all 29
  MCP tests passed (`29 passed, 0 failed`).
- The installed Launcher health endpoint reports `ok=true`, version `2.2.7`.
- The MCP process was not running during the source replacement. Restart Hermes
  Desktop before relying on the refreshed stdio tool schema.


`src-tauri/src/runtime.rs` fetches a runtime manifest at startup. It used to
point at `ProxyShard/ShardBrowser@main`, so upstream's v2 release retargeted
this fork's installed Launcher without any local change: it began fetching
Chromium 152 and recorded `applied_signature: 152.0.7977.65|Not?A_Brand|24`.

That is dangerous for an anti-detect tool. Upstream v2 pairs the engine bump
with a `tls` block that sets JA4 fingerprints, and the pre-merge fork had no
code reading it — the browser advertised a 152 user agent over an unchanged TLS
handshake, which is exactly the mismatch detection systems look for.

The manifest URL now points at this fork, so engine and TLS settings change
only when this repository changes. The merge also brought in upstream's TLS and
`min_launcher_version` handling, so the mismatch itself is fixed.

## Team, fleet and key custody

- Root key generations: `PREPARING -> ACTIVE -> RETIRED`, with the first grant
  of a generation required to be a unique `FirstRootSelfGrant`.
- Fleet key (FKEK) generations mirror that lifecycle and are anchored to the
  tenant's active root generation. Variants: `FirstFleetSelfGrant` and
  `DeviceHpkeGrant`, capability `fleet.key.receive`.
- The FKEK is not derived from the root key. The root key authorises custody;
  the FKEK wraps profile snapshots. They have separate lifecycles by design.
- Profile sync seals under the collected fleet key and asks for no passphrase.
  Pull tries every held generation, newest first. The passphrase path remains
  for devices that hold no grant yet.
- Collected keys live in `fleet-keys.json`, deliberately outside `team.json`,
  which the Settings page round-trips.
- The server stores ciphertext it cannot open, and holds no plaintext root key
  or fleet key at any point.

Not yet done, and not to be described as finished: recovery bundles, root and
fleet rotation, revocation, the custodian ceremony, and P-OP evidence with a
named operator and an independent verifier.

After a release is installed, keep Launcher, `mcp/package.json`, the selected
MCP folder, and `serverInfo.version` on the same version. Restart Hermes
Desktop after replacing MCP source so it starts a fresh stdio process and
reloads the tool schema.

## Secret and profile boundaries

- `SHARDX_TOKEN` lives in the Hermes `.env` (`%LOCALAPPDATA%\hermes\.env`), not
  in a Windows User environment variable. Hermes passes a stdio MCP server only
  a safe baseline plus that server's own `env:` block, so
  `mcp_servers.shardbrowser.env` in `config.yaml` must reference it as
  `SHARDX_TOKEN: ${SHARDX_TOKEN}`. Use the long-lived token from Settings →
  Automation API; never print or copy its value into logs or docs.
- Never expose cookies, proxy credentials, profile storage, profile notes, or
  full fingerprint payloads.
- Reuse the canonical profile for smoke tests and restore its prior running or
  stopped state afterward.
- Prefer read-only checks: `health_check`, `list_profiles`,
  `find_profile_by_name`, and `list_running`.
- Use `safe_open_url` only with an explicit `http(s)` URL.

## MCP install and registration

From 2.14.0 the `ShardX-MCP.tar.gz` release archive holds only `package.json`,
`README.md`, `THIRD_PARTY_NOTICES` and the `shardx-mcp` / `shardx-mcp.exe`
binaries. There is nothing to install: no Node.js, no `npm ci`. A folder
downloaded before 2.14.0 may keep `index.js`, `node_modules` and
`package-lock.json`. The launcher no longer reads them, but a client that
still runs `node index.js` starts that stale v2.13 server (browser tools
only): re-register it with `shardx-mcp`, then delete the old files.

Hermes Desktop launches the selected folder's `shardx-mcp.exe`, which serves
every tool itself. Settings can inspect the `shardbrowser` registration,
expected `shardx-mcp.exe`, and `SHARDX_API`; it reports only whether a token
is configured, never the token itself.

## Helper contract

The local package includes these small agent-oriented helpers:

- `health_check`: authenticated Launcher/API reachability and version.
- `startup_status` and `configure_startup`: inspect or reconcile the current
  user's Launcher sign-in entry. The Automation API is embedded in the
  Launcher; MCP remains a client-spawned stdio process.
- `find_profile_by_name`: resolves a profile using a minimal summary.
- `ensure_profile_started`: idempotent start and CDP handoff.
- `safe_open_url`: validated `http(s)` navigation with state-preserving smoke
  behavior and one stale-process self-heal retry.
- `devtools_context`: CDP HTTP/WebSocket context and current page targets.
- `cleanup_stale_profile_processes`: narrowly targets untracked processes still
  holding one ShardX user-data-dir.
- `challenge_status`, `wait_for_human_verification`, and
  `verification_checkpoint`: read-only Cloudflare detection, human handoff,
  Windows notification, and privacy-minimal checkpoint recovery.

From `v0.1.21`, helper profile summaries contain only identity, folder, running
state, CDP context, and match metadata. Profile notes remain in storage and the
Launcher UI but are not returned by those helper summaries.

## Custom integration history

The custom branch includes the upstream contribution set plus local integration
work. Notable changes since `v0.1.16`:

- `v0.1.17`: Launcher startup/search/responsive/Settings/accessibility polish.
- Process-tree stop handling prevents hidden/tray smoke tests from leaving a
  child browser tree behind.
- `v0.1.18`: Cloudflare challenge status and manual verification handoff.
- `v0.1.19`: Windows notification and persisted verification checkpoint;
  MCP `serverInfo.version` is read from `mcp/package.json`.
- `v0.1.20`: the Windows Automation API listener handle is non-inheritable,
  preventing child processes from keeping port 40325 alive after Launcher exit.
- `v0.1.21`: reproducible MCP archive/install and CI tests, reduced MCP summary
  data, Vite 6.4.3, and inline proxy entry during profile creation.
- `v0.1.22`: Tauri updater signing and in-app update UX, Launcher UI/E2E
  regression coverage, a fail-closed custom-font capability gate, normalized
  release asset names, and a self-tested MCP release archive.
- `v0.1.23`: fail-closed NSIS in-place upgrades wait for the installed Launcher
  process to release the executable, replace the exact install target, and
  verify the installed product version. A real NSIS fixture now blocks release
  publishing on file-lock, stale-executable, or version-mismatch regressions.
- `v0.1.24`: optional current-user sign-in startup keeps the Launcher and its
  embedded Automation API ready in the system tray. Settings, authenticated
  `GET/PUT /startup`, and MCP startup helpers share the same verified state;
  MCP remains client-spawned instead of adding a redundant background daemon.
- `v0.1.25`: the release MCP archive now includes `contract.test.js`, so the
  downloaded package can run its own nine-test stdio/tool-contract suite.
- `v0.1.26`: Windows Application Restart registrations relaunch the primary
  process with `--shardx-autostart`, so Windows session restore cannot win the
  single-instance race and reveal the main window before the normal sign-in
  entry runs. A separate dependency-only patch also resolves all reported npm
  advisories in both the Launcher and MCP package graphs.
- `v0.1.27`: all npm advisory graphs used by the release are clean, profile
  names are validated through one shared boundary, and profile/folder mutation
  fails closed when lifecycle state is active, malformed, concurrent, or only
  partially persisted. API lifecycle conflicts map to HTTP 409. SQLite/WAL is
  intentionally deferred to the `v0.2.x` Team/Fleet Sync and encrypted-backup
  milestone instead of being mixed into this patch release.

The Release workflow builds Windows x64, Linux x64, and macOS arm64; packages
the matching `ShardX-MCP.tar.gz`; creates SHA-256 checksums and provenance; and
signs updater artifacts with the Tauri updater key. Windows installers and the
portable executable intentionally do not use Authenticode, so Windows can show
`Unknown publisher`; this is expected and is separate from the cryptographic
signature that the in-app updater verifies before installation.

Custom-font release gate: do not expose, advertise, or claim custom-font support
until the bundled engine explicitly supports
`--shardx-custom-fonts-manifest` and temporary-profile coherence tests pass for
`document.fonts`, CSS/glyph rendering, canvas, WebGL-adjacent observations,
enumeration/probes, and per-profile isolation. Tests must use temporary fixture
profiles/fonts only and must not mutate real profiles.

## Upstream pull requests

Verified 2026-09-19: upstream `ProxyShard/ShardBrowser` still has open PRs
[#19](https://github.com/ProxyShard/ShardBrowser/pull/19) (conflicting),
[#23](https://github.com/ProxyShard/ShardBrowser/pull/23) (mergeable),
[#24](https://github.com/ProxyShard/ShardBrowser/pull/24) (mergeable), and
[#33](https://github.com/ProxyShard/ShardBrowser/pull/33) (mergeable, authored by
another contributor). These are not part of the v2.2.7 runtime sync; review
individually before accepting any of them. The fork's v2.2.7 release work is
already on `origin/main`.

Historical release notes below are retained as an audit trail; they are not the
current version or test state.

The v0.1.23 tag and release passed frontend build/E2E, eight MCP tests, Rust
check/tests, updater-signing verification, and the real Windows NSIS regression
fixture. A silent in-place upgrade from the running v0.1.22 release stopped the
old process, installed the executable byte-for-byte from the v0.1.23 release
payload, preserved `settings.json` byte-for-byte, retained the selected MCP path
and agent registration file, and exposed Launcher/API version `0.1.23` on port
40325. The selected MCP folder matches all eight packaged release files, passed
`npm ci` plus all eight tests, and a fresh standalone stdio probe reported
`serverInfo.version` `0.1.23` with 94 tools. Fully restart the MCP host after the
active task is idle because its existing stdio processes predate the v0.1.23 MCP
source replacement.

The v0.1.25 release supersedes v0.1.24 because the earlier MCP archive omitted
`contract.test.js`. The Launcher/runtime binaries were unaffected. The v0.1.25
archive includes all nine source/test files, passes `npm ci` plus all nine
tests, and its stdio contract reports `serverInfo.version` `0.1.25` with 96
tools. The installed Launcher/API and Windows file/product version are also
`0.1.25`; startup registration is enabled and an actual `--shardx-autostart`
launch kept the main Launcher window hidden while the API became ready. Fully
restart Hermes Desktop to replace stdio MCP processes that predate the source update.

The v0.1.26 release passed frontend build and 20 Playwright tests, nine MCP
tests, Rust check and 27 passing Rust tests, both npm audits at zero findings,
the updater-signed multi-platform Release workflow, and the Windows NSIS
upgrade regression. Its downloaded MCP archive contains exactly nine source
and test files, installs reproducibly with `npm ci`, and a fresh stdio probe
reports `serverInfo.version` `0.1.26` with 96 tools. The local silent upgrade
preserved `settings.json` and the sign-in registration byte-for-byte, installed
Launcher/API `0.1.26`, and replaced the selected MCP source with the exact
nine-file release payload. `npm ci`, both MCP checks, and a fresh authenticated
stdio probe passed with 96 tools. An explicit `--shardx-autostart` smoke kept
the real Tauri window hidden, retained the tray icon, and registered Windows
Application Restart with the expected argument and flags. A real reboot remains
the final proof for the Windows session-restore path.

The v0.1.27 release supersedes v0.1.26 for security and profile-lifecycle
safety. Release workflow run
<https://github.com/huuhungn/ShardBrowser/actions/runs/31711893861>
passed validation plus Windows x64, Linux x64, macOS arm64, and public publish.
All 16 entries in `SHA256SUMS.txt` match the downloaded assets; public NSIS and
MSI updater signatures verify against the Launcher key. The public MCP archive
contains exactly nine source/test files under one root folder, installs with
`npm ci`, reports zero advisories, passes all nine tests, and a fresh
authenticated stdio probe reports `serverInfo.version` `0.1.27` with 96 tools.
The public NSIS upgrade preserved `settings.json` and the canonical profile
byte-for-byte. Launcher/API health is authenticated at `0.1.27`; startup is
configured, registered, matching, and minimized, and the actual `ShardX
Launcher` window is hidden. A CAffiliate `-Now` dry-run observed the account as
already checked in, did not dispatch a click, closed its temporary page,
restored the canonical profile to stopped, and left `/running` empty.

## Fork parity work, September 2026

Four changes on top of `924d081`, each proven against the engine actually
installed (152.0.7977.65) rather than against the upstream source they came
from.

**GPU compatibility probe** (ported from upstream). A fingerprint may claim a
GPU whose WebGL extension set the host cannot produce; a site that asks for the
extension list then sees the claim contradicted. The probe runs the engine once
against a temporary profile, caches the host's real WebGL/WebGL2 extension
lists under `%APPDATA%\shardx-launcher\host-gl-caps.json` keyed by engine
version and OS, and the editor warns before a profile is saved with a claim the
machine cannot back. Measured on this host: 94 of the 220 bundled fingerprints
claim mobile GPU extensions (ASTC, ETC) an RTX 2060 does not expose. The warning
is advisory — the operator can keep the claim.

**Profile edit round trip (#83).** `fromStored()` did not read `platform_version`
back out of the stored profile, so opening a profile in the editor and saving it
silently dropped the OS version that `toStored()` had written. One line to read
the field, plus `scripts/profile-form-roundtrip.test.mjs`, which walks every
form field rather than the one that broke and fails if any is lost.

**UI locale (#81).** Chromium renders its own strings — validation bubbles,
context menus, built-in error pages — in the UI locale it takes from the host
OS. Spoofing `navigator.language` never touched that, so an en-US profile on
this machine showed Russian validation text. The launcher now passes
`--lang=<profile locale>`. Proven both ways against the installed engine: with
the flag the bubble is English, without it Russian.

**Speech voices (#80).** All 120 bundled `win-*` presets carried the same two
local SAPI voices, `Microsoft Irina` and `Microsoft Pavel`, both `ru-RU`,
captured from one donor machine. `speechSynthesis.getVoices()` needs no
permission, so any page could read that pair — identical across every profile
built from those presets, which links them to each other, and implausible on a
Windows box in any other language. `src-tauri/src/speech.rs` rewrites the local
voices of a Windows profile to the ones in the engine's own table for its
locale, none when the table has none, and gives every desktop profile the 19
network voices. The three SDKs do the latter, from a copy of the list that a
launcher test compares; local voices of other systems stay as they are. An en-US profile now reports David, Mark
and Zira.

### Motion domain: gated by `--shardx-automation` (corrected in 2.3.0)

Upstream ships Node, Python and Rust SDKs over a browser-level CDP domain called
`Motion` (human pointer curves, keystroke timing, finger gestures, orientation).
The domain is deliberately absent from `Schema.getDomains` and `/json/protocol`,
so the only honest test is to call it and read the error.

The September note here said the engine does not implement it. That was wrong:
the probe launched the engine without `--shardx-automation`, the switch the
engine has gated the domain behind since upstream 2.0.2, and it also guessed
method names. Every CDP launch from this launcher lacked the switch too, so the
MCP `human_click`/`human_type` tools could not reach `Motion.*` either.

Since 2.3.0 the launcher passes the switch on every CDP launch
(`launch::CDP_ARGS`), the SDKs do the same and carry upstream's Motion wrappers,
and `src-tauri/tests/motion_protocol_it.rs` launches the engine with exactly the
launcher's CDP switches. It asserts the 14 methods upstream's SDK calls exist,
that the same launch without the switch hides all of them, and that the domain
stays out of `Schema.getDomains`. Verified on 152.0.7977.65 build 4 and on
156.0.8078.48 build 1; removing the switch from `CDP_ARGS` fails the first test.
Run the probes against a candidate engine before it is installed with
`SHARDX_TEST_ENGINE=<path to chrome.exe>`.

### Variable provenance, and what it unblocks

A run now remembers where each variable's text came from. The distinction is
not "which block wrote it" but "who chose the characters": an operator writing
`setVariable` chose them, while a page, an HTTP reply, a file or a database row
did not — and once the value is sitting in a variable nothing can tell the
difference, because by then it is just text.

`Variables` therefore carries an `Origin` per name. `set` records the
operator's own text; `set_from_outside` records text from elsewhere, and is a
separate method so that adding a block which reads the outside world is a
decision someone makes rather than something that happens by calling the
obvious one. Marked today: `readText`, `httpRequest` bodies, `readFile`,
`dbQuery` rows and cells, and `evaluate` results. Counts and status codes the
runner computes itself stay operator-owned.

Copying carries the origin with it. Without that, one
`setVariable value="{{scraped}}"` launders a page's text into a name the guard
trusts and the whole thing becomes a formality.

Two sinks refuse outside text, both checking the **raw** parameter rather than
the expanded one — after substitution the value is indistinguishable from text
the operator typed, which is the confusion being guarded against:

- `evaluate` refuses a script that interpolates an outside name.
- `dbExecute`/`dbQuery` refuse SQL that builds the statement from one.

Each refusal names the variable and points at the alternative, because an
operator who cannot see the supported route reaches for a worse workaround:

- Scripts take `with`, which hands values to the page as real arguments via
  `Runtime.callFunctionOn` — quotes, newlines and `</script>` arrive as data.
  `with` accepts `["name"]` or `{"asName": "varName"}`.
- SQL already had `params`, which binds. `WHERE name = '{{who}}'` becomes
  `WHERE name = ?` with `who` in `params`.

Tests: `runner_it.rs` covers the refusal, the `with` path carrying the same
hostile text intact, the laundering attempt through `setVariable`, and an
operator's own value still interpolating. `db_it.rs` covers the SQL refusal and
the bound equivalent. Verified by mutation — removing either guard, dropping
either origin mark, un-propagating the copy, or checking the expanded string
instead of the raw one each turns a test red.

`javascript:` URLs were probed as a third sink and are not one: the engine
refuses to navigate to them, so `navigate` does not need the guard.

### WASM modules: the blocker is cleared, the port is not done

Upstream's `src-tauri/src/wasm.rs` (1,273 lines) lets an operator write blocks
in Rust compiled to WebAssembly. A module never touches the page: it receives
the step's parameters and the run's variables and answers with primitive
actions for the runner to perform. It imports only `crate::store` and names no
block kind, so our diverged block vocabulary (`navigate`/`click`/`type` against
their `goto`/`hover`/`press`) is not the obstacle it appeared to be.

The obstacle was that a module is a third party inside a run, and this runner
could not tell a module's text from the operator's. That is what the section
above fixes — a module's writes become `set_from_outside` and the existing
sinks refuse them, with `with` and `params` as the supported routes.

Still required before `wasm.rs` lands, and deliberately not started here:

- `wasmtime` as a dependency (large; needs a look at build time and binary size
  against the 90 MB the launcher ships today).
- Upstream's call-depth and action budgets (`MAX_CHAIN_ACTIONS`), which stop a
  module calling itself forever.
- The `Frame`/grant machinery deciding which modules and flows a module may
  call.
- A decision about where modules are stored and how they are reviewed before an
  operator runs someone else's.

## Automation blocks beyond the page, September 2026

The runner started out able to drive a page and nothing else. Five additions
since then let a project do the work around the page as well. Each is listed
with the boundary it enforces, because in every case the useful version and the
dangerous version look identical from the editor.

**Traffic (`recordTraffic`, `assertRequest`, `stopTraffic`).** A project can
assert on the requests a page really made, which is the only way to catch a
page that renders correctly while its XHR quietly fails. Recording is
*read-only*: it enables `Network`, not `Fetch`. Interception would let a run
block or rewrite requests, and a cancelled run would leave the page hanging on
a request nobody will answer. Capped at 5,000 entries with a drop counter, so a
long run cannot exhaust memory silently.

**Tabs (`openTab`, `waitForNewTab`, `switchTab`, `closeTab`).** Page blocks act
on one current tab, and these change which. `waitForNewTab` takes a tab that was
not open when the run began and that no step has taken yet; `switchTab` waits for
an address or a title, never a number, because the browser does not report tabs
in the order the operator sees. `closeTab` goes back to the tab the run left last
and refuses the only tab: closing it closes the browser. A click carries a user
gesture, or the popup blocker would stop the tab it opens. Recording follows the run into a
tab, but misses what a popup requested before `waitForNewTab` took it.

**Schedules (`run.schedule`).** `{enabled, profile_id, at: "HH:MM", days,
every_minutes}` in the computer's local time; `days` counts from Sunday = 0 and
an empty list means every day, `every_minutes: 0` means once a day and any other
value repeats until midnight. The launcher has to be running. A time that passed
more than five minutes ago is skipped, not caught up. A scheduled run waits for
its turn in a profile, and closes the browser only when it opened it. Copies,
exports and imports drop the schedule, so a project never starts running on
another computer unasked. `POST /automation/run` answers 409 while another run
has the profile.

**HTTP (`httpOpen`, `httpRequest`, `httpClose`).** Calls go out through the
profile's own proxy. This is the one to be careful with: a client built with a
proxy that silently failed to apply behaves identically in every unit test and
puts this host's IP in the site's logs next to that profile's session. The
integration test therefore runs a real CONNECT proxy in-process and asserts the
request arrived through it; a dead proxy must fail the run, never fall back to
a direct connection. The cookie jar is per-run and dropped at the end, so one
run cannot inherit another's session.

**Files (`readFile`, `writeFile`, `appendFile`, `fileExists`, `deleteFile`).**
Confined to the run's workspace under
`%APPDATA%\shardx-launcher\automation\<run>\`. Both the workspace root and
the requested path are canonicalised before comparison, which on Windows means
stripping the `\\?\` prefix: `canonicalize()` adds it for paths that exist and
omits it for paths that do not, so a naive `starts_with` check passes for reads
and fails for writes. Traversal, symlinks and absolute paths are refused; files
are capped at 10 MB.

**Database (`dbExecute`, `dbQuery`).** A SQLite database per run workspace, for
the structured notes a file cannot hold well — which accounts are done, what an
earlier query found. Parameters are *bound*, never interpolated: projects build
statements out of values scraped from pages, so `'); drop table t; --` arriving
in a variable has to land in a column as an ordinary string. Placeholders
expand into the parameter list, not into the statement; one statement per
block, so a stray semicolon cannot smuggle in a second. The database is named
rather than pathed, the name goes through the same containment check as files,
and the connection is given a limit of zero attached databases so `ATTACH`
cannot reach a second file from inside SQL. Queries stop at 5,000 rows.

Databases and files persist between runs on purpose — that is what makes
resuming work possible — and there is a test for it, because "persists" and
"leaks into the next run" are the same mechanism seen from two sides.

### What the tests are worth

The suite is 177 tests, but the number is not the point. Three of them were
written so that removing the protection fails them, and that has been checked
by removing it:

- dropping the SQL binding fails the two injection tests (unit and through the
  runner);
- the proxy test fails if the HTTP client is built without the profile's proxy.

The editor guard (`scripts/automation-editor-params.test.mjs`) compares the
params the editor writes against the ones the runner reads, in both directions.
It caught four real key mismatches when it was introduced. It knows about
helpers that read a key internally (`db_params` reads `params`); without that
it reports a false alarm, and a guard that cries wolf gets ignored.

### Running blocks without a browser

The runner attaches a browser only for projects that contain a block needing
one. HTTP, file and database projects run with no window open. This started as
a test annoyance and is a real property: a scheduled data job should not have
to launch a browser it never uses.

### MCP

`record_profile_traffic` runs an inline project against a live profile and
returns the traffic it saw. It goes through the same `runSafeOpenLifecycle`
guard as `automation_run`: a profile already running is left running, a profile
the tool started is stopped again. The contract test pins the tool count, so an
added or renamed tool has to be acknowledged rather than discovered later by a
caller.

### Shipping these blocks to the operator's launcher

The code is on `main`; the running launcher does not have it. Two facts decide
how it gets there, and both were measured rather than assumed.

**A second launcher cannot run alongside the first.** `tauri_plugin_single_instance`
forwards to the running process under the shared `com.shardx.launcher` identifier,
so the new binary exits within seconds. Pointing `APPDATA` at a scratch tree and
moving `api_port` to 40399 does not help: the guard fires before the settings are
read. There is no side-by-side smoke test; installing means replacing the binary
the operator is using.

**The old launcher answers the new tool with 404.** Measured against the running
2.2.7:

```
POST http://127.0.0.1:40325/automation/run  ->  404
```

So `record_profile_traffic` is reachable but cannot succeed until the launcher is
replaced. The MCP runtime at `%USERPROFILE%\Documents\MCP\ShardBrowser` was synced
from this repo and now lists **114 tools** including `record_profile_traffic`,
verified by driving its stdio server through `initialize` + `tools/list` rather
than by grepping the file. Its previous `mcp/index.js` is kept beside it as
`mcp/index.js.prephase3`.

**Verifying a build contains these blocks.** Grepping the binary for a block kind
is worthless: `dbQuery`, `httpRequest` and even the long-shipped `waitForSelector`
all return zero hits, because the kind strings are packed into a shared table
without separators. Grep for a distinctive error message instead — the presence of
`the statement could not be prepared` is what proves `db.rs` was linked in.

Backups taken before any of this, both verified by listing their contents:

- `%TEMP%\shardx-backups\shardx-config-pre-phase3-*.tar.gz` — 13 profiles, 220 fingerprints
- `%TEMP%\shardx-backups\mcp-runtime-pre-phase3-*.tar.gz` — the MCP runtime's `mcp/`

### Installed, and verified end to end

Installed over `%LOCALAPPDATA%\ShardX Launcher\shardx-launcher.exe`, with the
replaced 2.2.7 binary kept beside the config archives as
`shardx-launcher-2.2.7-installed-*.exe`. Rolling back is a copy in the other
direction.

Checked before replacing the binary: no profiles were running, and `migrate.rs`
moves `user-data` only from the `data_root_migrate` command, which the operator
invokes by hand and which refuses to start while any profile is open. Nothing
migrates on startup, so the 560 MB of browser sessions were never at risk — which
is why they are not in the config archive.

After the restart, `POST /automation/run` answers 401 rather than 404: the route
now exists and wants its token. `record_profile_traffic` then ran through the MCP
runtime's stdio server against `https://httpbin.org/html` and recorded 4 requests
— the document, a `Fetch` for `spec.json`, a data-URL image, and a 404 favicon.
Recording is read-only, so the 404 rides through untouched instead of being
cancelled. The profile went back to stopped with no Chrome processes left behind.

Note the tool's parameters are `profile_query` + `exact` (or `profile_id`), plus
`headless`, `settle_ms`, `keep_running` and `url_contains`. There is no `seconds`
or `name_or_id`.

## Start-of-task verification

```powershell
git -C $env:USERPROFILE\Documents\GitHub\ShardBrowser status --short --branch
hermes mcp test shardbrowser
```

Then call `health_check`, confirm the version and `authenticated: true`, and use
`list_running`. `hermes -z` runs through the gateway, which keeps its MCP
processes: after changing the token or the runtime, send `/reload-mcp` (in Git
Bash, set `MSYS_NO_PATHCONV=1` so the slash is not turned into a path) and
check that `token_present` is true. For a
navigation smoke test, call `safe_open_url` on `https://example.com/` and verify
`Example Domain`; restore the profile's prior state. For DevTools QA, read
`docs/CODEX_DEVTOOLS_QA.md` (kept under its original filename; the procedure is
host-agnostic).

If helper tools or their schema are stale, fully quit and reopen Hermes Desktop. Do
not replace the runtime clone from upstream `main` without checking PR #19 and
custom helper compatibility.

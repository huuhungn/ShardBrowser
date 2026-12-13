import { useRef, useState, type ReactNode } from "react";
import { Button } from "@proxyshard/shardx-ui-kit";
import { clip } from "../../../shared/lib/clipboard";
import { toast } from "../../../shared/lib/toast";
import type { ApiInfo, McpStatus, ClaudeMcpStatus, CodexMcpStatus, HermesMcpStatus } from "../../../entities/settings";
import { useT } from "../../../shared/i18n";
import { Rich } from "../../../shared/i18n/Rich";
import type { CardStatus } from "./SettingsCard";

// The backend names each problem in English for the API and the logs; the card
// shows the same problem in the interface language. An unknown sentence falls
// back to itself rather than disappearing.
const ISSUE_KEYS: Record<string, string> = {
  "entry-is-disabled": "mcp.issue.disabled",
  "transport-is-not-stdio": "mcp.issue.notStdio",
  "shardx-mcp-path-does-not-match-the-selected-mcp-folder": "mcp.issue.pathMismatch",
  "shardx-mcp-path-could-not-be-verified": "mcp.issue.pathUnverified",
  "shardx-api-does-not-match-the-current-automation-api-url": "mcp.issue.apiMismatch",
  "shardx-api-is-not-configured": "mcp.issue.apiMissing",
  "shardx-token-is-stored-in-hermes-config": "mcp.issue.tokenInHermes",
  "shardx-token-is-stored-in-codex-config": "mcp.issue.tokenInCodex",
  "shardx-token-is-stored-in-claude-config": "mcp.issue.tokenInClaude",
  "shardbrowser-is-not-registered-with-hermes": "mcp.issue.hermesNotRegistered",
  "hermes-command-not-found": "mcp.issue.hermesNotFound",
  "hermes-config-get-failed": "mcp.issue.hermesConfigFailed",
  "hermes-config-get-timed-out": "mcp.issue.hermesTimeout",
  "run-the-codex-add-command": "mcp.issue.codexNotRegistered",
  "codex-command-not-found": "mcp.issue.codexNotFound",
  "codex-command-failed-to-launch": "mcp.issue.codexLaunchFailed",
  "codex-mcp-get-timed-out": "mcp.issue.codexTimeout",
  "shardbrowser-is-not-registered-with-claude-code": "mcp.issue.claudeNotRegistered",
  "claude-command-not-found": "mcp.issue.claudeNotFound",
  "claude-mcp-get-failed": "mcp.issue.claudeGetFailed",
  "claude-mcp-get-timed-out": "mcp.issue.claudeTimeout",
};

/// The card's header chip: where the MCP server stands, in one word or two.
export function mcpChip(
  t: ReturnType<typeof useT>,
  status: McpStatus | null,
  statusError: string | null,
): CardStatus {
  if (statusError) return { tone: "error", label: t("mcp.statusUnavailable"), live: "alert" };
  if (!status) return { tone: "gray", label: t("mcp.checkingMCPStatus") };
  if (status.ready) return { tone: "success", label: t("mcp.mcpReady") };
  if (status.state === "update_available") return { tone: "warning", label: t("mcp.mcpUpdateAvailable") };
  if (status.state === "missing") return { tone: "error", label: t("mcp.mcpFolderMissing") };
  if (status.files_downloaded) return { tone: "warning", label: t("mcp.mcpSetupIncomplete") };
  return { tone: "gray", label: t("mcp.mcpServerNotDownloaded") };
}

const slug = (text: string) => text.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");

const CLAUDE_STATE_KEYS: Record<string, string> = {
  registered: "mcp.claude.registered",
  disabled: "mcp.claude.disabled",
  needs_repair: "mcp.claude.needsRepair",
  unsupported_transport: "mcp.claude.unsupportedTransport",
  not_registered: "mcp.claude.notRegistered",
  claude_not_found: "mcp.claude.notFound",
  timeout: "mcp.claude.timeout",
  error: "mcp.claude.error",
};

const CODEX_STATE_KEYS: Record<string, string> = {
  registered: "mcp.codex.registered",
  disabled: "mcp.codex.disabled",
  needs_repair: "mcp.codex.needsRepair",
  unsupported_transport: "mcp.codex.unsupportedTransport",
  not_registered: "mcp.codex.notRegistered",
  codex_not_found: "mcp.codex.notFound",
  timeout: "mcp.codex.timeout",
  error: "mcp.codex.error",
};

const HERMES_STATE_KEYS: Record<string, string> = {
  registered: "mcp.hermes.registered",
  disabled: "mcp.hermes.disabled",
  needs_repair: "mcp.hermes.needsRepair",
  not_registered: "mcp.hermes.notRegistered",
  hermes_not_found: "mcp.hermes.notFound",
  unavailable: "mcp.hermes.unavailable",
  timeout: "mcp.hermes.timeout",
};

/// MCP readiness, plus the single honest primary action for the current state.
///
/// Every prerequisite is listed separately: "not working" is not useful when
/// four different things can be missing.
///
/// Claude Code leads because it is what the owner uses; Hermes and Codex host
/// the same stdio server and stay available under Advanced. A problem in one
/// client must not read as a global failure.
export function McpCard({
  status,
  statusError,
  claude,
  claudeError,
  codex,
  codexError,
  hermes,
  hermesError,
  api,
  onRefresh,
  onCheckClaude,
  onCheckCodex,
  onCheckHermes,
  actions,
  footer,
}: {
  status: McpStatus | null;
  statusError: string | null;
  claude: ClaudeMcpStatus | null;
  claudeError: string | null;
  codex: CodexMcpStatus | null;
  codexError: string | null;
  hermes: HermesMcpStatus | null;
  hermesError: string | null;
  api: ApiInfo | null;
  onRefresh: () => Promise<void>;
  onCheckClaude: () => Promise<void>;
  onCheckCodex: () => Promise<void>;
  onCheckHermes: () => Promise<void>;
  /** Extra buttons that sit beside the primary one. */
  actions?: ReactNode;
  /** Help text under the card's own controls. */
  footer?: ReactNode;
}) {
  const t = useT();
  const [busy, setBusy] = useState(false);
  const [advanced, setAdvanced] = useState(false);
  // The secondary clients are inspected once, the first time Advanced opens, so
  // a fast toggle does not spawn duplicate `codex`/`hermes` processes.
  const advancedProbed = useRef(false);

  const filesDownloaded = !!status?.files_downloaded;
  const required = status?.required_version ?? "";
  const issueText = (issues: string[]) =>
    issues.map((issue) => (ISSUE_KEYS[slug(issue)] ? t(ISSUE_KEYS[slug(issue)]) : issue)).join("; ");
  // The backend's `message` is English; the card words each state itself.
  const statusMessage = !status
    ? t("busy.checkingMcp")
    : status.state === "ready" ? t("mcp.msg.ready")
    : status.state === "update_available"
      ? status.version
        ? t("mcp.msg.updateAvailable", { installed: status.version, required })
        : t("mcp.msg.updateUnknown", { required })
      : status.state === "missing" ? t("mcp.msg.missing")
      : status.state === "not_downloaded" ? t("mcp.msg.notDownloaded")
      : t("mcp.msg.apiUnavailable");
  const stateMessage = (
    map: Record<string, string>,
    entry: { state: string; message?: string } | null,
    pending: string,
  ) => (entry ? (map[entry.state] ? t(map[entry.state]) : (entry.message ?? "")) : pending);
  const claudeMessage = stateMessage(CLAUDE_STATE_KEYS, claude, t("busy.checkingClaude"));
  const codexMessage = stateMessage(CODEX_STATE_KEYS, codex, t("busy.checkingCodex"));
  const hermesMessage = stateMessage(HERMES_STATE_KEYS, hermes, t("busy.checkingHermes"));
  const runtimeApiUrl = api?.runtime_base_url ?? api?.base_url ?? "";
  const claudeChecked = !!claude || !!claudeError;
  const codexChecked = !!codex || !!codexError;
  const hermesChecked = !!hermes || !!hermesError;

  // The copied command and config are built from the exact server path the Rust
  // side expects. They never carry SHARDX_TOKEN: the server reaches the loopback
  // API with its HKCU token fallback, so a stored token is only a leak. Until the
  // expected path is known the copy actions are disabled — a config with a folder
  // or a stale path in place of the exe would not run.
  const expectedIndex =
    claude?.expected_index_path ?? hermes?.expected_index_path ?? codex?.expected_index_path ?? null;
  const expectedApi =
    claude?.expected_api ?? hermes?.expected_api ?? codex?.expected_api ?? runtimeApiUrl;
  const canCopy = !!expectedIndex;

  const claudeAddCommand = () => {
    const add = `claude mcp add -s user shardbrowser -e SHARDX_API=${expectedApi} -- "${expectedIndex}"`;
    // An existing entry must be removed first, from the scope it lives in, or
    // `claude mcp add` exits with "already exists".
    return claude?.registered
      ? `claude mcp remove shardbrowser -s ${claude.scope ?? "user"}; ${add}`
      : add;
  };
  const genericConfig = () =>
    JSON.stringify(
      { mcpServers: { shardbrowser: { command: expectedIndex, env: { SHARDX_API: expectedApi } } } },
      null,
      2,
    );
  const hermesAddCommand = () =>
    `hermes mcp remove shardbrowser; hermes mcp add shardbrowser --env "SHARDX_API=${hermes?.expected_api ?? expectedApi}" --command "${hermes?.expected_index_path ?? hermes?.index_path ?? expectedIndex ?? ""}"`;

  const copy = async (text: string) => {
    try { await clip.write(text); toast.ok(t("mcp.copied")); }
    catch { toast.err(t("mcp.copyFailed")); }
  };
  const copyClaudeAdd = async () => { await copy(claudeAddCommand()); };
  const copyConfig = async () => { await copy(genericConfig()); };
  const copyHermesAdd = async () => { await copy(hermesAddCommand()); };

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    try { await fn(); } finally { setBusy(false); }
  };

  // One primary action. Claude Code leads: its check runs first; once checked,
  // any not-ready state (missing, needs repair, CLI absent, timeout) offers the
  // add/repair command to copy; a ready entry settles on a plain refresh.
  const claudeNotReady = claudeChecked && !!claude && !claude.ready;
  const primary = !claudeChecked
    ? { label: busy ? t("busy.checkingClaude") : t("mcp.checkClaudeRegistration"), run: onCheckClaude, copy: false }
    : claudeNotReady
      ? { label: t("mcp.copyClaudeAddCommand"), run: copyClaudeAdd, copy: true }
      : { label: busy ? t("busy.refreshing") : t("mcp.refreshStatus"), run: onRefresh, copy: false };

  // A readiness mark the screen reader also announces: the glyph is decorative,
  // the word beside it carries the state.
  const statusGlyph = (ok: boolean) => (
    <>
      <span aria-hidden="true">{ok ? "✓" : "○"}</span>
      <span className="sr-only">{ok ? t("mcp.rowReady") : t("mcp.rowNotReady")}</span>
    </>
  );

  const items: [boolean, string, ReactNode][] = [
    [filesDownloaded, t("mcp.filesDownloaded"), filesDownloaded ? t("mcp.detected") : t("mcp.notDetected")],
    [
      !!status?.version_current,
      t("mcp.versionCurrent"),
      status?.version_current
        ? t("mcp.versionMatches", { version: status.version ?? required })
        : !filesDownloaded
          ? t("mcp.noFilesYet")
          : status?.version
            ? t("mcp.repairTo", { installed: status.version, required })
            : t("mcp.versionUnreadable", { required }),
    ],
    [
      !!status?.api_reachable,
      t("mcp.apiReachable"),
      status?.api_reachable ? runtimeApiUrl : api?.error ? t("mcp.bindFailed") : t("mcp.unavailable"),
    ],
    [
      !!claude?.ready,
      t("mcp.claudeRegistration"),
      claudeError ? claudeError : <Rich text={claudeMessage} />,
    ],
  ];

  return (
    <div className="flex flex-col gap-3">
      <p role={statusError ? "alert" : undefined} className="m-0 text-paragraph-xs text-text-sub-600">
        {statusError ?? statusMessage}
      </p>

      <div aria-label={t("settings.mcpSetupReadiness")} className="grid gap-2 sm:grid-cols-2">
        {items.map(([ok, label, detail]) => (
          <div key={label} className="flex flex-col gap-0.5 rounded-lg bg-bg-weak-50 px-3 py-2">
            <strong className="text-label-xs text-text-strong-950">{statusGlyph(ok)} {label}</strong>
            <span className="text-paragraph-xs text-text-sub-600">{detail}</span>
          </div>
        ))}
      </div>

      {!!claude?.issues?.length && (
        <p className="m-0 text-paragraph-xs text-text-sub-600">
          <Rich text={t("mcp.claudeIssueHint", { issues: issueText(claude.issues), action: t("mcp.copyClaudeAddCommand") })} />
        </p>
      )}

      {status?.path && (
        <p className="m-0 text-paragraph-xs text-text-sub-600">
          {t("settings.mcp.currentFolder")} <code>{status.path}</code>
        </p>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <Button size="xsmall" disabled={busy || (primary.copy && !canCopy)} onClick={() => void run(primary.run)}>
          {primary.label}
        </Button>
        <Button size="xsmall" variant="neutral" mode="stroke" onClick={copyConfig} disabled={!canCopy}>
          {t("mcp.copyConfig")}
        </Button>
        {actions}
      </div>

      <details
        open={advanced}
        onToggle={(e) => {
          const open = (e.target as HTMLDetailsElement).open;
          setAdvanced(open);
          // Inspect the secondary clients once, the first time this section
          // opens, so a Settings visit (or a fast toggle) spawns no process for
          // a client the operator does not use.
          if (open && !advancedProbed.current) {
            advancedProbed.current = true;
            if (!hermesChecked) void onCheckHermes();
            if (!codexChecked) void onCheckCodex();
          }
        }}
      >
        <summary className="cursor-pointer rounded-6 text-label-xs text-text-sub-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-primary-base">{t("mcp.advancedActions")}</summary>
        <div className="mt-2 flex flex-col gap-3">
          <p className="m-0 text-paragraph-xs text-text-sub-600">{t("mcp.configHint")}</p>

          <div className="flex flex-col gap-1.5 rounded-lg bg-bg-weak-50 px-3 py-2">
            <strong className="text-label-xs text-text-strong-950">{statusGlyph(!!hermes?.ready)} {t("mcp.hermesRegistration")}</strong>
            <span role={hermesError ? "alert" : undefined} className="text-paragraph-xs text-text-sub-600">{hermesError ? hermesError : <Rich text={hermesMessage} />}</span>
            {!!hermes?.issues?.length && (
              <p className="m-0 text-paragraph-xs text-text-sub-600">
                <Rich text={t("mcp.hermesIssueHint", { issues: issueText(hermes.issues), action: t("settings.copyHermesAddCommand") })} />
              </p>
            )}
            <div className="flex flex-wrap gap-2">
              <Button size="xsmall" variant="neutral" mode="stroke" disabled={busy} onClick={() => void run(onCheckHermes)}>
                {busy ? t("busy.checkingHermes") : t("mcp.checkHermesRegistration")}
              </Button>
              <Button size="xsmall" variant="neutral" mode="stroke" onClick={copyHermesAdd} disabled={!hermesChecked}>
                {t("settings.copyHermesAddCommand")}
              </Button>
            </div>
          </div>

          <div className="flex flex-col gap-1.5 rounded-lg bg-bg-weak-50 px-3 py-2">
            <strong className="text-label-xs text-text-strong-950">{statusGlyph(!!codex?.ready)} {t("mcp.codexRegistration")}</strong>
            <span role={codexError ? "alert" : undefined} className="text-paragraph-xs text-text-sub-600">{codexError ? codexError : <Rich text={codexMessage} />}</span>
            {!!codex?.issues?.length && (
              <p className="m-0 text-paragraph-xs text-text-sub-600">
                <Rich text={t("mcp.codexIssueHint", { issues: issueText(codex.issues) })} />
              </p>
            )}
            <div className="flex flex-wrap gap-2">
              <Button size="xsmall" variant="neutral" mode="stroke" disabled={busy} onClick={() => void run(onCheckCodex)}>
                {busy ? t("busy.checkingCodex") : t("mcp.checkCodexRegistration")}
              </Button>
            </div>
          </div>

          <p className="m-0 text-paragraph-xs text-text-sub-600">
            {t("settings.theCommandIsCopiedForYouToRunNoConfi")}
          </p>
        </div>
      </details>

      {footer}
    </div>
  );
}

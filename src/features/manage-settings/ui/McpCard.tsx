import { useState } from "react";
import { Button } from "@proxyshard/shardx-ui-kit";
import { clip } from "../../../shared/lib/clipboard";
import type { ApiInfo, McpStatus, CodexMcpStatus, HermesMcpStatus } from "../../../entities/settings";
import { useT } from "../../../shared/i18n";
import { Rich } from "../../../shared/i18n/Rich";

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
  "shardbrowser-is-not-registered-with-hermes": "mcp.issue.hermesNotRegistered",
  "hermes-command-not-found": "mcp.issue.hermesNotFound",
  "hermes-config-get-failed": "mcp.issue.hermesConfigFailed",
  "hermes-config-get-timed-out": "mcp.issue.hermesTimeout",
  "run-the-codex-add-command": "mcp.issue.codexNotRegistered",
  "codex-command-not-found": "mcp.issue.codexNotFound",
  "codex-command-failed-to-launch": "mcp.issue.codexLaunchFailed",
  "codex-mcp-get-timed-out": "mcp.issue.codexTimeout",
};

const slug = (text: string) => text.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");

const HERMES_STATE_KEYS: Record<string, string> = {
  registered: "mcp.hermes.registered",
  disabled: "mcp.hermes.disabled",
  needs_repair: "mcp.hermes.needsRepair",
  not_registered: "mcp.hermes.notRegistered",
  hermes_not_found: "mcp.hermes.notFound",
  unavailable: "mcp.hermes.unavailable",
  timeout: "mcp.hermes.timeout",
};

/// MCP readiness, plus the single honest Codex action for the current state.
///
/// Every prerequisite is listed separately: "not working" is not useful when
/// four different things can be missing.
///
/// Codex and Hermes are reported side by side: either can host this MCP
/// server, so a problem in one must not be drawn as a global failure.
export function McpCard({
  status,
  statusError,
  codex,
  codexError,
  hermes,
  hermesError,
  api,
  onRefresh,
  onCheckCodex,
  onCheckHermes,
}: {
  status: McpStatus | null;
  statusError: string | null;
  codex: CodexMcpStatus | null;
  codexError: string | null;
  hermes: HermesMcpStatus | null;
  hermesError: string | null;
  api: ApiInfo | null;
  onRefresh: () => Promise<void>;
  onCheckCodex: () => Promise<void>;
  onCheckHermes: () => Promise<void>;
}) {
  const t = useT();
  const [busy, setBusy] = useState(false);
  const [advanced, setAdvanced] = useState(false);

  const filesDownloaded = !!status?.files_downloaded;
  const ready = !!status?.ready;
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
  const hermesMessage = hermes
    ? (HERMES_STATE_KEYS[hermes.state] ? t(HERMES_STATE_KEYS[hermes.state]) : hermes.message)
    : t("busy.checkingHermes");
  const runtimeApiUrl = api?.runtime_base_url ?? api?.base_url ?? "";
  const hermesChecked = !!hermes || !!hermesError;

  const copyRepair = async () => {
    if (codex?.repair_command) await clip.write(codex.repair_command);
  };

  // Built from the same values the Rust side compares against, so the copied
  // command repairs exactly the mismatch that was reported.
  const hermesAddCommand = () => {
    const index = hermes?.expected_index_path ?? hermes?.index_path ?? "";
    const apiUrl = hermes?.expected_api ?? "";
    return `hermes mcp remove shardbrowser; hermes mcp add shardbrowser --env "SHARDX_API=${apiUrl}" --command "${index}"`;
  };

  const copyHermesAdd = async () => {
    await clip.write(hermesAddCommand());
  };

  const run = async (fn: () => Promise<void>) => {
    setBusy(true);
    try { await fn(); } finally { setBusy(false); }
  };

  const hermesNeedsRepair =
    hermes?.state === "needs_repair" || hermes?.state === "disabled";

  // One primary action, chosen by what is actually missing. Hermes is the
  // primary host, so its check leads; Codex stays available under Advanced.
  const primary = !hermesChecked
    ? { label: busy ? t("busy.checkingHermes") : t("mcp.checkHermesRegistration"), run: onCheckHermes }
    : hermesNeedsRepair || hermes?.state === "not_registered"
      ? { label: t("settings.copyHermesAddCommand"), run: copyHermesAdd }
      : { label: busy ? t("busy.refreshing") : t("mcp.refreshStatus"), run: onRefresh };

  const items: [boolean, string, string][] = [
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
  ];

  return (
    <div className="flex flex-col gap-3">
      <div role={statusError ? "alert" : "status"} className="flex flex-col gap-0.5">
        <strong className="text-label-xs text-text-strong-950">
          {!status
            ? t("mcp.checkingMCPStatus")
            : ready
              ? t("mcp.mcpReady")
              : status.state === "update_available"
                ? t("mcp.mcpUpdateAvailable")
                : status.state === "missing"
                  ? t("mcp.mcpFolderMissing")
                  : filesDownloaded
                    ? t("mcp.mcpSetupIncomplete")
                    : t("mcp.mcpServerNotDownloaded")}
        </strong>
        <span className="text-paragraph-xs text-text-sub-600">
          {statusError ?? statusMessage}
        </span>
      </div>

      <div aria-label={t("settings.mcpSetupReadiness")} className="grid gap-2 sm:grid-cols-2">
        {items.map(([ok, label, detail]) => (
          <div key={label} className="flex flex-col gap-0.5 rounded-lg bg-bg-weak-50 px-3 py-2">
            <strong className="text-label-xs text-text-strong-950">{ok ? "✓" : "○"} {label}</strong>
            <span className="text-paragraph-xs text-text-sub-600">{detail}</span>
          </div>
        ))}
      </div>

      {codex && codex.issues.length > 0 && (
        <p className="m-0 text-paragraph-xs text-text-sub-600">
          <Rich text={t("mcp.codexIssueHint", { issues: issueText(codex.issues), action: t("mcp.copyCodexRepairCommand") })} />
        </p>
      )}
      {codexError && (
        <p className="m-0 text-paragraph-xs text-text-sub-600">{codexError}</p>
      )}

      <div className="flex flex-col gap-0.5 rounded-lg bg-bg-weak-50 px-3 py-2">
        <strong className="text-label-xs text-text-strong-950">
          {t("mcp.hermesRegistrationRow", { mark: hermes?.ready ? "✓" : "○" })}
        </strong>
        <span className="text-paragraph-xs text-text-sub-600">
          {hermesError ? hermesError : <Rich text={hermesMessage} />}
        </span>
      </div>

      {hermes && hermes.issues.length > 0 && (
        <p className="m-0 text-paragraph-xs text-text-sub-600">
          <Rich text={t("mcp.hermesIssueHint", { issues: issueText(hermes.issues), action: t("mcp.copyHermesAddCommand") })} />
        </p>
      )}

      <div className="flex flex-wrap items-center gap-2">
        <Button size="xsmall" disabled={busy} onClick={() => void run(primary.run)}>
          {primary.label}
        </Button>
      </div>

      <details open={advanced} onToggle={(e) => setAdvanced((e.target as HTMLDetailsElement).open)}>
        <summary className="cursor-pointer text-label-xs text-text-sub-600">{t("mcp.advancedActions")}</summary>
        <div className="mt-2 flex flex-col gap-2">
          <Button size="xsmall" variant="neutral" mode="stroke" onClick={copyRepair} disabled={!codex?.repair_command}>
            {t("settings.copyCodexRepairCommand")}
          </Button>
          <Button size="xsmall" variant="neutral" mode="stroke" disabled={busy} onClick={() => void run(onCheckCodex)}>
            {busy ? t("busy.checkingCodex") : t("mcp.checkCodexRegistration")}
          </Button>
          {primary.label !== t("mcp.copyHermesAddCommand") && (
            <Button size="xsmall" variant="neutral" mode="stroke" onClick={copyHermesAdd} disabled={!hermesChecked}>
              {t("settings.copyHermesAddCommand")}
            </Button>
          )}
          <p className="m-0 text-paragraph-xs text-text-sub-600">
            {t("settings.theCommandIsCopiedForYouToRunNoConfi")}
          </p>
        </div>
      </details>
    </div>
  );
}

import { useEffect, useRef, useState } from "react";
import { Checkbox, cn } from "@proxyshard/shardx-ui-kit";
import Badge from "../../shared/ui/Badge";
import { PinIconApp } from "../../shared/icons";
import type { ContextItem } from "../../shared/types";
import { CountryFlag } from "../../shared/ui/CountryFlag";
import { fmtTs, fmtUptime } from "../../shared/lib/utils";
import { useProfile, type ProfileMeta } from "../../entities/profile";
import { ExtensionStack } from "../../entities/extension";
import { TagChip } from "../../entities/tag";
import { ProxyViaMark, type ProxyEntry } from "../../entities/proxy";
import { ProfileInlineEditor, ProfileRowActions } from "../../features/manage-profiles";
import { useT } from "../../shared/i18n";
import { pollWhileVisible } from "../../shared/lib/visiblePoll";

/// Total run time, ticking while the profile runs. Ticks by itself, so a
/// running browser does not redraw the whole table every second.
export function RunTime({ total, since }: { total: number; since?: number }) {
  const [, tick] = useState(0);
  useEffect(() => {
    if (!since) return;
    // Nobody reads the label while hidden; the first tick back catches it up.
    return pollWhileVisible(() => tick((n) => n + 1), 1000, null);
  }, [since]);
  const ms = total + (since ? Date.now() - since : 0);
  return (
    <span className={cn("text-paragraph-xs", since ? "text-text-strong-950" : "text-text-soft-400")}>
      {ms > 0 ? fmtUptime(ms) : "—"}
    </span>
  );
}

export function ProfileRow({ profile, proxy, sharedWith, onMenu }: {
  profile: ProfileMeta;
  proxy: ProxyEntry | null;
  /// Names of every profile on this profile's exit IP (itself included), when it shares one.
  sharedWith?: string;
  onMenu: (e: React.MouseEvent, items: ContextItem[]) => void;
}) {
  const t = useT();
  const p = profile;
  const isRunning = useProfile((s) => !!s.running[p.id]);
  const runningSince = useProfile((s) => s.running[p.id]);
  const proxies = useProfile((s) => s.proxies);
  const isSel = useProfile((s) => s.selected.has(p.id));
  const isExpanded = useProfile((s) => s.expanded === p.id);

  const startStop = useProfile((s) => s.startStop);
  const togglePin = useProfile((s) => s.togglePin);
  const setLeakCheck = useProfile((s) => s.setLeakCheck);
  const cloneProfile = useProfile((s) => s.cloneProfile);
  const remove = useProfile((s) => s.remove);
  const expand = useProfile((s) => s.expand);
  const toggleSelect = useProfile((s) => s.toggleSelect);
  const selectRangeTo = useProfile((s) => s.selectRangeTo);
  const setQuickEdit = useProfile((s) => s.setQuickEdit);
  const setCopiesOf = useProfile((s) => s.setCopiesOf);
  const setTwoFactorOf = useProfile((s) => s.setTwoFactorOf);
  const setFolderModal = useProfile((s) => s.setFolderModal);
  const setProfileFolder = useProfile((s) => s.setProfileFolder);
  const exportCookies = useProfile((s) => s.exportCookies);
  const backupProfile = useProfile((s) => s.backupProfile);
  const restoreProfile = useProfile((s) => s.restoreProfile);
  const importCookies = useProfile((s) => s.importCookies);
  const copyCdpHttpUrl = useProfile((s) => s.copyCdpHttpUrl);
  const copyDevToolsInspectUrl = useProfile((s) => s.copyDevToolsInspectUrl);
  const bringVerificationToFront = useProfile((s) => s.bringVerificationToFront);
  const launchError = useProfile((s) => s.launchError[p.id]);
  // Where the traffic really leaves: the last launch or proxy test, else the proxy's label.
  const exitCc = (p.exit?.country || proxy?.country || "").toUpperCase();

  // Shift-presses are handled in mousedown only: a click on the checkbox's
  // <label> reaches the row twice, and applying the range twice would undo it.
  const shiftPress = useRef(false);

  // Per-profile action menu shared by right-click and the ⋮ button.
  const menu = (): ContextItem[] => [
    { label: isRunning ? t("profileTable.stop") : t("profileTable.launch"), onClick: () => startStop(p) },
    { label: t("common.edit"), onClick: () => expand(p.id) },
    { label: t("common.clone"), onClick: () => cloneProfile(p.id) },
    {
      label: t("profile.copies.menu"),
      onClick: () => setCopiesOf(p),
      disabledReason: isRunning ? t("profileTable.stopTheProfileFirst") : undefined,
    },
    { label: p.pinned ? t("profileTable.unpin") : t("profileTable.pinToTop"), onClick: () => togglePin(p) },
    ...(p.proxy_id
      ? [{
          label: p.leak_check ? t("profileTable.realIpCheckOff") : t("profileTable.realIpCheckOn"),
          onClick: () => setLeakCheck(p, !p.leak_check),
        }]
      : []),
    { sep: true, label: "", onClick: () => {} },
    { label: t("profileTable.moveToFolder"), onClick: () => setFolderModal({ profileId: p.id }) },
    {
      label: t("tag.editTags"),
      onClick: () => setQuickEdit({ kind: "tags", profile: p }),
      disabledReason: isRunning ? t("profileTable.stopTheProfileFirst") : undefined,
    },
    ...(p.folder
      ? [{ label: t("profileTable.removeFromFolder"), onClick: () => setProfileFolder(p.id, "") }]
      : []),
    { sep: true, label: "", onClick: () => {} },
    { label: t("twoFactor.menu"), onClick: () => setTwoFactorOf(p) },
    { sep: true, label: "", onClick: () => {} },
    // These read or replace the whole profile directory, which Chromium holds
    // open while it runs. Showing them greyed with the reason beats letting
    // someone click and only then be told to stop the profile.
    {
      label: t("profileTable.backUpEncrypted"),
      onClick: () => backupProfile(p),
      disabledReason: isRunning ? t("profileTable.stopTheProfileFirst") : undefined,
    },
    {
      label: t("profileTable.restoreFromBackup"),
      onClick: () => restoreProfile(p),
      disabledReason: isRunning ? t("profileTable.stopTheProfileFirst") : undefined,
    },
    { sep: true, label: "", onClick: () => {} },
    // Only meaningful while the engine is up and exposing a debugger port.
    {
      label: t("profileTable.copyCdpHttpUrl"),
      onClick: () => { void copyCdpHttpUrl(p.id); },
      disabledReason: isRunning ? undefined : t("profileTable.startTheProfileFirst"),
    },
    {
      label: t("profileTable.copyDevtoolsInspectUrl"),
      onClick: () => { void copyDevToolsInspectUrl(p.id); },
      disabledReason: isRunning ? undefined : t("profileTable.startTheProfileFirst"),
    },
    {
      label: t("profileTable.bringVerificationTabToFront"),
      onClick: () => { void bringVerificationToFront(p.id); },
      disabledReason: isRunning ? undefined : t("profileTable.startTheProfileFirst"),
    },
    { sep: true, label: "", onClick: () => {} },
    { label: t("profileTable.exportCookies"), onClick: () => exportCookies(p) },
    { label: t("profileTable.importCookies"), onClick: () => importCookies(p) },
    { sep: true, label: "", onClick: () => {} },
    {
      label: t("common.delete"),
      onClick: () => remove(p.id),
      danger: true,
      disabledReason: isRunning ? t("profileTable.stopTheProfileFirst") : undefined,
    },
  ];

  return (
    <div
      className={cn(
        "relative border-t border-stroke-soft-200 first:border-t-0",
        isRunning && "row-running",
        isExpanded && "row-expanded",
        p.pinned && "bg-[linear-gradient(90deg,var(--color-primary-alpha-10)_0%,transparent_30%)]",
      )}
      onContextMenu={(e) => onMenu(e, menu())}
      // Buttons keep their own meaning; the expanded editor is text.
      onMouseDown={(e) => {
        const t = e.target as HTMLElement;
        shiftPress.current =
          e.button === 0 &&
          e.shiftKey &&
          !t.closest(".inline-editor") &&
          !t.closest("button, a");
        if (!shiftPress.current) return;
        // Stops the text selection a shift-drag would otherwise begin, and the
        // label activation that would reach the checkbox.
        e.preventDefault();
        selectRangeTo(p.id);
      }}
      // The press already did the work; the clicks it produces must not redo it.
      onClick={(e) => { if (shiftPress.current) e.preventDefault(); }}
      draggable={!isExpanded}
      onDragStart={(e) => {
        e.dataTransfer.effectAllowed = "move";
        // Set BOTH a custom MIME (so non-folder drop zones can ignore it) and
        // text/plain (Firefox refuses to start a drag without text/plain, and
        // some Chromium variants hide custom MIME values from
        // `dataTransfer.types` during dragover for cross-origin reasons).
        e.dataTransfer.setData("application/x-shardx-profile", p.id);
        e.dataTransfer.setData("text/plain", p.id);
        // Replace the default full-row ghost (it obscures the folder tabs and
        // stops the drop event firing on them) with a tiny chip near the cursor.
        const chip = document.createElement("div");
        chip.className = "drag-chip";
        chip.textContent = p.name || p.id.slice(0, 8);
        document.body.appendChild(chip);
        e.dataTransfer.setDragImage(chip, 12, 12);
        // The ghost is rasterised synchronously, so removing it next tick is safe.
        setTimeout(() => chip.remove(), 0);
      }}
    >
      <div className={cn("t-cols transition-colors hover:bg-bg-weak-50", isExpanded && "bg-bg-weak-50")}>
        <div className="flex items-center justify-center pl-1">
          <span
            className={cn(
              "inline-block h-[7px] w-[7px] shrink-0 rotate-45 transition-[background,box-shadow] duration-150",
              isRunning ? "shard-on" : "shard-off bg-bg-sub-300",
            )}
          />
        </div>
        <div>
          <Checkbox
            aria-label={t("profileTable.selectProfile", { name: p.name })}
            checked={isSel}
            onChange={() => { if (!shiftPress.current) toggleSelect(p.id); }}
          />
        </div>
        <div className="cell-name min-w-0 cursor-pointer overflow-hidden" title={p.name} onClick={() => { if (!shiftPress.current) expand(p.id); }}>
          <div className="overflow-hidden text-ellipsis whitespace-nowrap text-label-xs text-text-strong-950">
            {p.pinned && (
              <span className="mr-1.5 inline-flex items-center align-middle text-primary-base" title={t("common.pinned")}>
                <PinIconApp className="size-3" />
              </span>
            )}
            <span className="name-main">{p.name}</span>
          </div>
          {launchError && (
            <div className="launch-error-inline mt-0.5 overflow-hidden text-ellipsis whitespace-nowrap text-paragraph-xs text-error-base" title={launchError}>
              {launchError}
            </div>
          )}
          <div className="mt-0.5 flex min-w-0 items-center gap-1 overflow-hidden whitespace-nowrap">
            <span className="mono shrink-0 text-[11px] text-text-soft-400">{p.id.slice(0, 8)}</span>
            <ExtensionStack profile={p} />
            {p.tags.length > 0 && (
              <span
                className="row-tags flex min-w-0 items-center gap-1 overflow-hidden"
                data-testid="row-tags"
                title={p.tags.join(", ")}
                onClick={(e) => {
                  e.stopPropagation();
                  if (!shiftPress.current && !isRunning) setQuickEdit({ kind: "tags", profile: p });
                }}
              >
                {p.tags.slice(0, 3).map((name) => <TagChip key={name} name={name} />)}
                {p.tags.length > 3 && <span className="tag-chip" data-color="gray">+{p.tags.length - 3}</span>}
              </span>
            )}
          </div>
        </div>
        <div>
          <Badge color={isRunning ? "success" : "gray"} variant='filled' size="small" dot>
            {isRunning ? t("profileTable.running") : t("profileTable.idle")}
          </Badge>
        </div>
        <div
          className="cursor-pointer transition-colors hover:text-primary-base"
          onClick={() => { if (!shiftPress.current) setQuickEdit({ kind: "proxy", profile: p }); }}
          title={p.proxy_id && !proxy ? t("profileTable.proxyDeletedHint") : t("profileTable.changeProxy")}
        >
          {proxy ? (
            <div className="flex min-w-0 items-center gap-2 overflow-hidden">
              <Badge
                size="small"
                variant="filled"
                color={proxy.kind === "socks5" ? "primary" : proxy.kind === "https" ? "success" : "information"}
              >
                {proxy.kind.toUpperCase()}
              </Badge>
              {/* The badge drops to a second line before it may cut the address. */}
              <span className="flex min-w-0 flex-wrap items-center gap-x-1.5 gap-y-1 overflow-hidden">
                <span className="flex min-w-0 max-w-full items-center gap-1.5">
                  {exitCc && (
                    <span
                      className="flex items-center gap-1.5"
                      data-testid="row-exit-country"
                      title={p.exit ? t("profileTable.exitIp", { ip: p.exit.ip }) : undefined}
                    >
                      <CountryFlag cc={exitCc} />
                      <span className="inline-block rounded-4 bg-bg-weak-50 px-1.5 py-0.5 text-[10.5px] font-bold tracking-[0.5px] text-text-sub-600">{exitCc}</span>
                    </span>
                  )}
                  <span className="mono small min-w-0 truncate text-text-sub-600" title={`${proxy.host}:${proxy.port}`}>{proxy.host}:{proxy.port}</span>
                </span>
                <ProxyViaMark via={proxy.via} proxies={proxies} />
                {sharedWith && (
                  <Badge
                    color="warning"
                    variant="lighter"
                    size="small"
                    data-testid="row-shared-exit"
                    title={t("profileTable.sharedExitHint", { ip: p.shared_exit_key ?? "", names: sharedWith })}
                  >
                    {t("profileTable.sharedExit")}
                  </Badge>
                )}
              </span>
            </div>
          ) : p.proxy_id ? (
            // The launcher refuses to start it, so it must not read as a direct connection.
            <Badge color="error" variant="lighter" size="small">{t("profileTable.proxyDeleted")}</Badge>
          ) : <span className="text-paragraph-xs text-text-soft-400">{t("profileTable.direct")}</span>}
        </div>
        <div
          className="cell-notes min-w-0 cursor-pointer overflow-hidden text-ellipsis whitespace-nowrap text-paragraph-xs text-text-sub-600 transition-colors hover:text-primary-base"
          title={p.notes || t("profileTable.clickToEditNotes")}
          onClick={() => { if (!shiftPress.current) setQuickEdit({ kind: "notes", profile: p }); }}
        >
          {p.notes || <span className="text-text-soft-400">—</span>}
        </div>
        <div className="cell-time">
          <RunTime total={p.total_runtime_ms} since={runningSince} />
        </div>
        <div className="cell-lastrun"><span className="text-paragraph-xs text-text-soft-400">{p.last_launched_at ? fmtTs(p.last_launched_at) : t("profileTable.never")}</span></div>
        <ProfileRowActions
          profile={p}
          onMore={(e) => { e.stopPropagation(); onMenu(e, menu()); }}
        />
      </div>
      {isExpanded && <ProfileInlineEditor />}
    </div>
  );
}

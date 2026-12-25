import { useMemo, useState } from "react";
import { Checkbox, DialogModal, SegmentControl, cn } from "@proxyshard/shardx-ui-kit";
import { CSSelect } from "../../../shared/ui/CSSelect";
import { useProxy } from "../../../entities/proxy";
import { useT } from "../../../shared/i18n";

/** Spreads the selected proxies over the chosen profiles, paired by position —
 *  which is why both lists are shown rather than just their counts. */
export function ProxyDistributeModal({ onClose }: { onClose: () => void }) {
  const t = useT();
  const proxies = useProxy((s) => s.proxies);
  const proxySel = useProxy((s) => s.proxySel);
  const profiles = useProxy((s) => s.profiles);
  const distribute = useProxy((s) => s.distribute);

  const picked = useMemo(
    () => proxies.filter((p) => proxySel.has(p.id)),
    [proxies, proxySel],
  );

  const folders = useMemo(() => {
    const set = new Set<string>();
    for (const p of profiles) if (p.folder) set.add(p.folder);
    return [...set].sort();
  }, [profiles]);

  const [folder, setFolder] = useState("all");
  // Unbound profiles by default: distributing proxies over profiles that
  // already have one is how two of them end up behind the same IP without
  // anyone meaning it. "All profiles" is there for a deliberate re-shuffle.
  const [scope, setScope] = useState<"unbound" | "all">("unbound");
  // The unticked ones: the list reloads behind the dialog, and a reload must not
  // tick a profile again. Another folder or scope is a new list, all ticked;
  // picking the current one again, which the controls report too, is not.
  const [skipped, setSkipped] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);

  const candidates = useMemo(
    () =>
      profiles.filter(
        (p) =>
          (folder === "all" || p.folder === folder) &&
          (scope === "all" || !p.proxy_id),
      ),
    [profiles, folder, scope],
  );

  const targets = candidates.filter((p) => !skipped.has(p.id));
  // The number on a row is the proxy it gets, so a row that gets none has none.
  const place = new Map(targets.map((p, i) => [p.id, i + 1]));
  const boundCount = targets.filter((p) => p.proxy_id).length;
  const willBind = Math.min(targets.length, picked.length);

  const run = async () => {
    setBusy(true);
    try { await distribute(targets.map((p) => p.id)); onClose(); }
    finally { setBusy(false); }
  };

  return (
    <DialogModal
      open
      onClose={onClose}
      title={t(picked.length === 1 ? "proxy.distributeOne" : "proxy.distributeMany", { n: picked.length })}
      maxWidthClassName="max-w-[760px]"
      confirmLabel={willBind === 0 ? t("proxy.nothingToBind") : t("proxy.bindCount", { n: willBind })}
      onConfirm={run}
      isLoading={busy}
      isDisabled={busy || willBind === 0}
      cancelLabel={t("common.cancel")}
      onCancel={onClose}
    >
      <div className="flex flex-col gap-3.5 py-4">
        <div className="grid grid-cols-2 gap-3">
          <CSSelect
            title={t("proxy.profilesFrom")}
            value={folder}
            onChange={(v) => { if (v !== folder) { setFolder(v); setSkipped(new Set()); } }}
            isSearchable={folders.length > 8}
            options={[
              { value: "all", label: t("proxy.everyFolder") },
              ...folders.map((f) => ({ value: f, label: f })),
            ]}
          />
          {/* Not a label: that would pass a click on the caption to the first button. */}
          <div className="flex flex-col gap-1">
            <span className="text-label-base font-medium text-text-strong-900">{t("proxy.applyTo")}</span>
            <SegmentControl
              size="small"
              className="w-full *:flex-1"
              value={scope}
              items={[
                { value: "unbound", label: t("proxy.withoutAProxy") },
                { value: "all", label: t("proxy.allProfiles") },
              ]}
              onChange={(v) => { if (v !== scope) { setScope(v as "unbound" | "all"); setSkipped(new Set()); } }}
            />
          </div>
        </div>

        {scope === "all" && boundCount > 0 && (
          <p className="m-0 rounded-8 bg-warning-alpha-16 px-2.5 py-1.5 text-paragraph-xs text-text-sub-600 ring-1 ring-inset ring-warning-base/30">
            {t(boundCount === 1 ? "proxy.alreadyBoundOne" : "proxy.alreadyBoundMany", { n: boundCount })}
          </p>
        )}

        <div className="grid grid-cols-2 gap-3">
          <div className="flex flex-col gap-1.5">
            <span className="text-subheading-2xs text-text-soft-400">
              {t("proxy.listedProxies", { n: picked.length })}
            </span>
            <div className="max-h-[240px] overflow-auto rounded-8 ring-1 ring-inset ring-stroke-soft-200">
              {picked.map((p, i) => (
                <div
                  key={p.id}
                  className={cn(
                    "flex items-center gap-2 border-t border-stroke-soft-200 px-2.5 py-1.5 first:border-t-0",
                    i >= targets.length && "opacity-40",
                  )}
                >
                  <span className="mono w-5 shrink-0 text-[10.5px] text-text-disabled-300">{i + 1}</span>
                  <span className="min-w-0 flex-1 truncate text-paragraph-xs text-text-sub-600">
                    {p.name || `${p.host}:${p.port}`}
                  </span>
                  {p.country && (
                    <span className="shrink-0 text-[10.5px] font-bold tracking-[0.5px] text-text-soft-400">
                      {p.country}
                    </span>
                  )}
                </div>
              ))}
            </div>
          </div>

          <div className="flex flex-col gap-1.5">
            <span className="text-subheading-2xs text-text-soft-400">
              {t("proxy.listedProfiles", { n: targets.length, total: candidates.length })}
            </span>
            <div className="max-h-[240px] overflow-auto rounded-8 ring-1 ring-inset ring-stroke-soft-200">
              {candidates.map((p) => {
                const at = place.get(p.id);
                const on = at !== undefined;
                const beyond = on && at > picked.length;
                return (
                  <label
                    key={p.id}
                    className={cn(
                      "flex cursor-pointer items-center gap-2 border-t border-stroke-soft-200 px-2.5 py-1.5 first:border-t-0 hover:bg-bg-weak-50",
                      beyond && "opacity-40",
                    )}
                  >
                    <Checkbox
                      checked={on}
                      onChange={() => {
                        const next = new Set(skipped);
                        if (on) next.add(p.id); else next.delete(p.id);
                        setSkipped(next);
                      }}
                    />
                    <span className="mono w-5 shrink-0 text-[10.5px] text-text-disabled-300">{beyond ? "" : at}</span>
                    <span className="min-w-0 flex-1 truncate text-paragraph-xs text-text-sub-600">
                      {p.name}
                    </span>
                  </label>
                );
              })}
              {candidates.length === 0 && (
                <div className="px-2.5 py-4 text-center text-paragraph-xs text-text-soft-400">
                  {t("proxy.noProfilesMatchTryAnotherFolderOrUnt")}
                </div>
              )}
            </div>
          </div>
        </div>

        <p className="m-0 text-paragraph-xs text-text-soft-400">
          {t("proxy.pairsAreMadeInTheOrderShownOneProxyE")}
        </p>
      </div>
    </DialogModal>
  );
}

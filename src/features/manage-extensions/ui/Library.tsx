import { useMemo } from "react";
import { openUrl } from "@tauri-apps/plugin-opener";
import { Button, Switch, fold } from "@proxyshard/shardx-ui-kit";
import { EmptyState } from "../../../shared/ui/EmptyState";
import { DeleteIcon, FolderIcon, NavExtensionsIcon, RefreshIcon } from "../../../shared/icons";
import {
  ExtensionIcon, accessText, loadedBy, storePage, useExtensions, type ExtensionEntry,
} from "../../../entities/extension";
import { useProfile } from "../../../entities/profile";
import { fmtBytes } from "../../../shared/lib/utils";
import { useT } from "../../../shared/i18n";

function Card({ e, used }: { e: ExtensionEntry; used: number }) {
  const t = useT();
  const remove = useExtensions((s) => s.remove);
  const setEverywhere = useExtensions((s) => s.setEverywhere);
  const setAssigning = useExtensions((s) => s.setAssigning);
  const update = useExtensions((s) => s.update);
  const newer = useExtensions((s) => s.updates[e.id]);
  const updating = useExtensions((s) => s.updating);

  // The proxy has a warning of its own below.
  const can = accessText({
    ...e.access,
    permissions: e.access.permissions.filter((p) => !(p === "proxy" && e.controls_proxy)),
  });
  return (
    <article aria-label={e.name} className="flex flex-col gap-2.5 rounded-xl bg-bg-white-0 p-3.5 ring-1 ring-inset ring-stroke-soft-200">
      <div className="flex items-start gap-2.5">
        <ExtensionIcon src={e.icon} name={e.name} />
        <div className="min-w-0 flex-1">
          <h3 className="m-0 truncate text-label-xs text-text-strong-950" title={e.name}>{e.name}</h3>
          <div className="mt-0.5 truncate text-paragraph-xs text-text-sub-600">
            {[e.version && `v${e.version}`, fmtBytes(e.size_bytes)].filter(Boolean).join(" · ")}
            {" · "}
            {e.store_id ? (
              <button
                type="button"
                title={t("extensions.fromStoreHelp")}
                className="text-primary-base hover:underline"
                onClick={() => { openUrl(storePage(e.store_id)).catch(() => {}); }}
              >
                {t("extensions.fromStore")}
              </button>
            ) : (
              <span title={t("extensions.ownFileHelp")}>{t("extensions.ownFile")}</span>
            )}
          </div>
        </div>
      </div>
      <p className="m-0 line-clamp-2 min-h-[2.4em] text-paragraph-xs text-text-sub-600" title={e.description}>
        {e.description || <span className="text-text-soft-400">{t("extensions.noDescription")}</span>}
      </p>
      {can && (
        <p className="m-0 line-clamp-2 text-paragraph-xs text-text-sub-600" title={accessText(e.access, true)}>
          <span className="text-text-strong-950">{t("extensions.access.can")}</span> {can}
        </p>
      )}
      {e.controls_proxy && (
        <p className="m-0 rounded-8 bg-warning-background px-2.5 py-1.5 text-paragraph-xs text-text-sub-600 ring-1 ring-inset ring-warning-base/30">
          {t("extensions.controlsProxy")}
        </p>
      )}
      {e.folders.length > 0 && !e.everywhere && (
        <p className="m-0 flex items-center gap-1.5 text-paragraph-xs text-text-sub-600" title={e.folders.join(", ")}>
          <FolderIcon className="size-3.5 flex-none" />
          <span className="truncate">{t("extensions.inFolders", { names: e.folders.join(", ") })}</span>
        </p>
      )}
      {newer && (
        <Button
          variant="primary" mode="lighter" size="xsmall" isLoading={updating === e.id} disabled={updating !== null}
          onClick={() => { void update(e.id); }}
        >
          {t("extensions.updateTo", { v: newer })}
        </Button>
      )}
      <div className="mt-auto flex flex-wrap items-center justify-between gap-2 border-t border-stroke-soft-200 pt-2.5">
        <Switch
          label={<span className="text-paragraph-xs">{t("extensions.assign.every")}</span>}
          checked={e.everywhere}
          onChange={(on) => { void setEverywhere(e, on); }}
        />
        <div className="flex items-center gap-1">
          <Button variant="neutral" mode="stroke" size="2xsmall" onClick={() => setAssigning(e.id)}>
            {e.everywhere || used === 0 ? t("extensions.assign.open") : t("extensions.assign.used", { n: used })}
          </Button>
          <Button
            variant="error" mode="ghost" size="2xsmall"
            aria-label={t("extensions.removeNamed", { name: e.name })}
            title={t("extensions.remove")}
            onClick={() => remove(e)}
          >
            <DeleteIcon className="size-3.5" />
          </Button>
        </div>
      </div>
    </article>
  );
}

/** What is installed, who loads it, and what has a newer version. */
export function Library({ onBrowse }: { onBrowse: () => void }) {
  const t = useT();
  const items = useExtensions((s) => s.items);
  const search = useExtensions((s) => s.search);
  const updates = useExtensions((s) => s.updates);
  const updating = useExtensions((s) => s.updating !== null);
  const checking = useExtensions((s) => s.checking);
  const checkUpdates = useExtensions((s) => s.checkUpdates);
  const updateAll = useExtensions((s) => s.updateAll);
  const setFolderSet = useExtensions((s) => s.setFolderSet);
  const profiles = useProfile((s) => s.profiles);

  const shown = useMemo(() => {
    const q = fold(search.trim());
    return items.filter((e) => fold(e.name).includes(q) || fold(e.description).includes(q));
  }, [items, search]);
  const used = useMemo(() => {
    const n: Record<string, number> = {};
    for (const p of profiles) for (const e of loadedBy(items, p)) n[e.id] = (n[e.id] ?? 0) + 1;
    return n;
  }, [items, profiles]);
  const waiting = Object.keys(updates).length;

  if (shown.length === 0) {
    return (
      <EmptyState
        card
        icon={<NavExtensionsIcon className="size-6" />}
        title={items.length === 0 ? t("extensions.none.title") : t("extensions.none.noMatch")}
        body={items.length === 0 ? t("extensions.none.body") : undefined}
        actions={items.length === 0
          ? <Button size="small" onClick={onBrowse}>{t("extensions.none.browse")}</Button>
          : undefined}
      />
    );
  }
  return (
    <>
      <div className="mb-3 flex items-center justify-between gap-3">
        <p role="status" className="m-0 text-paragraph-xs text-text-sub-600">
          {checking ? t("extensions.checking") : waiting > 0 ? t("extensions.updatesWaiting", { n: waiting }) : ""}
        </p>
        <div className="flex flex-none items-center gap-2">
          <Button
            variant="neutral" mode="stroke" size="xsmall"
            leftIcon={<FolderIcon className="size-4" />}
            onClick={() => setFolderSet("")}
          >
            {t("extensions.folder.open")}
          </Button>
          {items.some((e) => e.store_id) && (
            <Button
              variant="neutral" mode="stroke" size="xsmall" disabled={checking || updating}
              leftIcon={<RefreshIcon className="size-4" />}
              onClick={() => { void checkUpdates(); }}
            >
              {t("extensions.checkUpdates")}
            </Button>
          )}
          {waiting > 0 && (
            <Button variant="primary" mode="stroke" size="xsmall" isLoading={updating} disabled={updating} onClick={() => { void updateAll(); }}>
              {t("extensions.updateAll")}
            </Button>
          )}
        </div>
      </div>
      <div className="grid grid-cols-[repeat(auto-fill,minmax(300px,1fr))] gap-2.5 pb-6">
        {shown.map((e) => <Card key={e.id} e={e} used={used[e.id] ?? 0} />)}
      </div>
    </>
  );
}

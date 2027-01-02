import { useMemo, useState } from "react";
import { Checkbox, DialogModal, Input, Switch, fold } from "@proxyshard/shardx-ui-kit";
import { CSSelect } from "../../../shared/ui/CSSelect";
import { ExtensionIcon, accessText, useExtensions, type ExtensionEntry } from "../../../entities/extension";
import { useFolders, useProfile } from "../../../entities/profile";
import { profileSetExtension } from "../../../entities/profile/model/api";
import { SearchIcon } from "../../../shared/icons";
import { toast } from "../../../shared/model/toast";
import { useT } from "../../../shared/i18n";
import { safeUiError } from "../../../shared/lib/utils";

/** Which profiles load one extension: every one, whole folders, or the ones ticked here. */
export function AssignDialog({ e, onClose }: { e: ExtensionEntry; onClose: () => void }) {
  const t = useT();
  const profiles = useProfile((s) => s.profiles);
  const running = useProfile((s) => s.running);
  const reloadProfiles = useProfile((s) => s.reload);
  const setEverywhere = useExtensions((s) => s.setEverywhere);
  const saveFolders = useExtensions((s) => s.saveFolders);

  const [every, setEvery] = useState(e.everywhere);
  // Only what was changed here, so a profile saved elsewhere meanwhile keeps its own.
  const [changed, setChanged] = useState<ReadonlyMap<string, boolean>>(new Map());
  const [folderChanged, setFolderChanged] = useState<ReadonlyMap<string, boolean>>(new Map());
  const [q, setQ] = useState("");
  const [folder, setFolder] = useState("");
  const [saving, setSaving] = useState(false);

  const folders = useFolders();
  // A set can outlive the last profile of its folder; it must stay possible to take off.
  const sets = [...new Set([...folders, ...e.folders])];
  const shown = useMemo(() => {
    const needle = fold(q.trim());
    return profiles.filter((p) => (!folder || p.folder === folder) && fold(p.name).includes(needle));
  }, [profiles, q, folder]);

  const whole = (f: string) => folderChanged.get(f) ?? e.folders.includes(f);
  const byFolder = (p: { folder: string }) => whole(p.folder);
  const has = (id: string, own: string[]) => changed.get(id) ?? own.includes(e.id);
  const free = shown.filter((p) => !(p.id in running) && !byFolder(p));
  const allOn = free.length > 0 && free.every((p) => has(p.id, p.extensions));
  const someOn = free.some((p) => has(p.id, p.extensions));
  const count = profiles.filter((p) => byFolder(p) || has(p.id, p.extensions)).length;

  const set = (ids: string[], on: boolean) =>
    setChanged((m) => new Map([...m, ...ids.map((id) => [id, on] as const)]));

  const save = async () => {
    setSaving(true);
    let failed = 0;
    let why: unknown;
    if (every !== e.everywhere && !(await setEverywhere(e, every))) return setSaving(false);
    const moved = sets
      .filter((f) => whole(f) !== e.folders.includes(f))
      .map((f) => ({ id: e.id, folder: f, on: whole(f) }));
    if (moved.length > 0 && !(await saveFolders(moved))) return setSaving(false);
    for (const p of profiles) {
      const on = changed.get(p.id);
      if (on === undefined || on === p.extensions.includes(e.id)) continue;
      try {
        await profileSetExtension(p.id, e.id, on);
      } catch (err) { failed += 1; why = err; }
    }
    await reloadProfiles();
    setSaving(false);
    if (failed > 0) {
      toast.err(t("extensions.assign.failed", { n: failed }) + safeUiError(why));
      return;
    }
    toast.ok(t("extensions.assign.saved"));
    onClose();
  };

  // Closed half way, the rest would still be saved.
  const close = () => { if (!saving) onClose(); };
  const can = accessText(e.access, true);
  return (
    <DialogModal
      open
      onClose={close}
      icon={<ExtensionIcon src={e.icon} name={e.name} small className="size-5" />}
      title={t("extensions.assign.title", { name: e.name })}
      subtitle={t("extensions.assign.subtitle")}
      confirmLabel={saving ? t("common.saving") : t("common.save")}
      onConfirm={save}
      isLoading={saving}
      isDisabled={saving}
      cancelLabel={t("common.cancel")}
      onCancel={close}
    >
      <div className="flex flex-col gap-3 py-4">
        {can && (
          <p className="m-0 max-h-24 overflow-y-auto break-words text-paragraph-xs text-text-sub-600 scrollbar">
            <span className="text-text-strong-950">{t("extensions.access.can")}</span> {can}
          </p>
        )}
        <Switch label={t("extensions.assign.every")} checked={every} onChange={setEvery} disabled={saving} />

        {every ? (
          <p className="m-0 text-paragraph-xs text-text-sub-600">{t("extensions.assign.everyHelp")}</p>
        ) : profiles.length === 0 ? (
          <p className="m-0 text-paragraph-xs text-text-sub-600">{t("extensions.assign.noProfiles")}</p>
        ) : (
          <>
            {sets.length > 0 && (
              <div role="group" aria-label={t("extensions.assign.folders")} className="flex flex-col gap-1.5">
                <span className="text-paragraph-xs text-text-strong-950">{t("extensions.assign.folders")}</span>
                <div className="flex max-h-24 flex-wrap gap-x-4 gap-y-1.5 overflow-y-auto scrollbar">
                  {sets.map((f) => (
                    <Checkbox
                      key={f}
                      label={f}
                      checked={whole(f)}
                      disabled={saving}
                      onChange={(ev) => {
                        const on = ev.target.checked;
                        setFolderChanged((m) => new Map(m).set(f, on));
                      }}
                    />
                  ))}
                </div>
                <p className="m-0 text-paragraph-xs text-text-sub-600">{t("extensions.assign.foldersHelp")}</p>
              </div>
            )}
            <div className="flex items-center gap-2">
              <div className="min-w-0 flex-1">
                <Input
                  type="search"
                  inputSize="small"
                  aria-label={t("extensions.assign.search")}
                  placeholder={t("extensions.assign.search")}
                  leftIcon={<SearchIcon className="size-4" />}
                  value={q}
                  onChange={(ev) => setQ(ev.target.value)}
                />
              </div>
              {folders.length > 0 && (
                <div className="w-44 flex-none">
                  <CSSelect
                    value={folder}
                    onChange={setFolder}
                    isSearchable={folders.length > 12}
                    options={[
                      { value: "", label: t("extensions.assign.allFolders") },
                      ...folders.map((f) => ({ value: f, label: f })),
                    ]}
                  />
                </div>
              )}
            </div>
            <div className="rounded-8 ring-1 ring-inset ring-stroke-soft-200">
              <div className="flex items-center justify-between gap-2 border-b border-stroke-soft-200 px-3 py-2">
                <Checkbox
                  label={t("extensions.assign.all")}
                  checked={allOn}
                  indeterminate={someOn && !allOn}
                  disabled={saving || free.length === 0}
                  onChange={() => set(free.map((p) => p.id), !allOn)}
                />
                <span className="text-paragraph-xs tabular-nums text-text-sub-600">
                  {t("extensions.assign.count", { n: count, total: profiles.length })}
                </span>
              </div>
              <ul className="m-0 flex max-h-64 list-none flex-col overflow-y-auto p-1 scrollbar">
                {shown.map((p) => {
                  const busy = p.id in running;
                  const why = byFolder(p) ? t("extensions.assign.byFolder", { f: p.folder }) : busy ? t("extensions.assign.running") : "";
                  return (
                    <li key={p.id} className="[contain-intrinsic-size:auto_32px] [content-visibility:auto]">
                      <label className="flex min-h-8 cursor-pointer items-center gap-2 rounded-6 px-2 py-1 hover:bg-bg-weak-50 has-[:disabled]:cursor-not-allowed">
                        <Checkbox
                          aria-label={why ? `${p.name}, ${why}` : p.name}
                          checked={byFolder(p) || has(p.id, p.extensions)}
                          disabled={saving || why !== ""}
                          onChange={(ev) => set([p.id], ev.target.checked)}
                        />
                        <span className="min-w-0 flex-1 truncate text-paragraph-xs text-text-strong-950" title={p.name}>{p.name}</span>
                        <span className="max-w-[40%] truncate text-paragraph-xs text-text-sub-600">
                          {why || p.folder}
                        </span>
                      </label>
                    </li>
                  );
                })}
                {shown.length === 0 && (
                  <li className="px-2 py-4 text-center text-paragraph-xs text-text-sub-600">{t("extensions.none.noMatch")}</li>
                )}
              </ul>
            </div>
          </>
        )}
      </div>
    </DialogModal>
  );
}

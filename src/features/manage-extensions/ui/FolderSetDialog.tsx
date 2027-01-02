import { useMemo, useState } from "react";
import { Checkbox, DialogModal, Input, fold } from "@proxyshard/shardx-ui-kit";
import { CSSelect } from "../../../shared/ui/CSSelect";
import { ExtensionIcon, useExtensions } from "../../../entities/extension";
import { useFolders, useProfile } from "../../../entities/profile";
import { SearchIcon } from "../../../shared/icons";
import { toast } from "../../../shared/model/toast";
import { useT } from "../../../shared/i18n";

/** The set of extensions every profile of a folder loads, later ones included. */
export function FolderSetDialog() {
  const first = useExtensions((s) => s.folderSet);
  return first === null ? null : <Dialog key={first} first={first} />;
}

function Dialog({ first }: { first: string }) {
  const t = useT();
  const profiles = useProfile((s) => s.profiles);
  const items = useExtensions((s) => s.items);
  const status = useExtensions((s) => s.status);
  // A set can outlive the last profile of its folder; it must stay possible to take off.
  const folders = [...new Set([...useFolders(), ...items.flatMap((e) => e.folders)])];
  const setFolderSet = useExtensions((s) => s.setFolderSet);
  const saveFolders = useExtensions((s) => s.saveFolders);

  const [folder, setFolder] = useState(first || folders[0] || "");
  const [q, setQ] = useState("");
  // By folder and then extension, so looking at another folder loses nothing.
  const [changed, setChanged] = useState<Record<string, Record<string, boolean>>>({});
  const [saving, setSaving] = useState(false);

  const shown = useMemo(() => {
    const needle = fold(q.trim());
    return items.filter((e) => fold(e.name).includes(needle));
  }, [items, q]);
  const empty = items.length === 0
    ? t(status === "ready" ? "extensions.none.title" : status === "error" ? "extensions.loadFailed" : "extensions.loading")
    : folder ? "" : t("extensions.folder.none");

  const save = async () => {
    setSaving(true);
    const ok = await saveFolders(Object.entries(changed).flatMap(([f, ids]) =>
      Object.entries(ids).map(([id, on]) => ({ id, folder: f, on }))));
    setSaving(false);
    if (!ok) return;
    toast.ok(t("extensions.assign.saved"));
    setFolderSet(null);
  };
  const close = () => { if (!saving) setFolderSet(null); };
  return (
    <DialogModal
      open
      onClose={close}
      title={t("extensions.folder.title")}
      subtitle={t("extensions.folder.subtitle")}
      confirmLabel={saving ? t("common.saving") : t("common.save")}
      onConfirm={save}
      isLoading={saving}
      isDisabled={saving || empty !== ""}
      cancelLabel={t("common.cancel")}
      onCancel={close}
    >
      {empty ? (
        <p className="m-0 py-4 text-paragraph-xs text-text-sub-600">{empty}</p>
      ) : (
        <div className="flex flex-col gap-3 py-4">
          <div className="flex items-end gap-2">
            <div className="min-w-0 flex-1">
              <CSSelect
                title={t("extensions.folder.pick")}
                value={folder}
                onChange={setFolder}
                isSearchable={folders.length > 12}
                options={folders.map((f) => ({ value: f, label: f }))}
              />
            </div>
            <span className="flex-none pb-2 text-paragraph-xs tabular-nums text-text-sub-600">
              {t("extensions.assign.used", { n: profiles.filter((p) => p.folder === folder).length })}
            </span>
          </div>
          {items.length > 8 && (
            <Input
              type="search"
              inputSize="small"
              aria-label={t("profile.searchExtensions")}
              placeholder={t("profile.searchExtensions")}
              leftIcon={<SearchIcon className="size-4" />}
              value={q}
              onChange={(ev) => setQ(ev.target.value)}
            />
          )}
          <ul className="m-0 flex max-h-72 list-none flex-col overflow-y-auto rounded-8 p-1 ring-1 ring-inset ring-stroke-soft-200 scrollbar">
            {shown.map((e) => (
              <li key={e.id}>
                <label className="flex min-h-9 cursor-pointer items-center gap-2.5 rounded-6 px-2 py-1 hover:bg-bg-weak-50 has-[:disabled]:cursor-not-allowed">
                  <Checkbox
                    aria-label={e.everywhere ? `${e.name}, ${t("extensions.assign.every")}` : e.name}
                    checked={e.everywhere || (changed[folder]?.[e.id] ?? e.folders.includes(folder))}
                    disabled={saving || e.everywhere}
                    onChange={(ev) => {
                      const on = ev.target.checked;
                      setChanged((c) => ({ ...c, [folder]: { ...c[folder], [e.id]: on } }));
                    }}
                  />
                  <ExtensionIcon src={e.icon} name={e.name} small className="size-6" />
                  <span className="min-w-0 flex-1 truncate text-paragraph-xs text-text-strong-950" title={e.name}>{e.name}</span>
                  {e.everywhere && (
                    <span className="flex-none text-paragraph-xs text-text-sub-600">{t("extensions.assign.every")}</span>
                  )}
                </label>
              </li>
            ))}
            {shown.length === 0 && (
              <li className="px-2 py-4 text-center text-paragraph-xs text-text-sub-600">{t("extensions.none.noMatch")}</li>
            )}
          </ul>
        </div>
      )}
    </DialogModal>
  );
}

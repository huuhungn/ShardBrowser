import { useEffect, useState } from "react";
import { Button, DialogModal, SegmentControl } from "@proxyshard/shardx-ui-kit";
import { Topbar } from "../../shared/ui/Topbar";
import { useStoreChanged } from "../../shared/hooks/useStoreChanged";
import { AddIcon, FolderIcon, GlobeIcon } from "../../shared/icons";
import { Field } from "../../shared/ui/Field";
import { useExtensions } from "../../entities/extension";
import { useProfile } from "../../entities/profile";
import { AssignDialog, FolderSetDialog, Library, Market } from "../../features/manage-extensions";
import { useT } from "../../shared/i18n";

/** Add by address: a Web Store page, a bare id, or a .crx / .zip link. */
function LinkDialog({ onClose }: { onClose: () => void }) {
  const [url, setUrl] = useState("");
  const t = useT();
  const busy = useExtensions((s) => s.busy);
  const importUrl = useExtensions((s) => s.importUrl);
  return (
    <DialogModal
      open
      onClose={onClose}
      title={t("extensions.link.title")}
      confirmLabel={busy ? t("extensions.link.downloading") : t("extensions.link.download")}
      onConfirm={() => importUrl(url)}
      isLoading={busy}
      isDisabled={busy || !url.trim()}
      cancelLabel={t("common.cancel")}
      onCancel={onClose}
    >
      <div className="flex w-[460px] flex-col gap-3 py-4">
        <Field
          label={t("extensions.link.field")}
          value={url}
          onChange={setUrl}
          placeholder="https://chromewebstore.google.com/detail/…"
          mono
        />
        <p className="m-0 text-paragraph-xs text-text-soft-400">
          {t("extensions.link.help")}
        </p>
      </div>
    </DialogModal>
  );
}

export function ExtensionsPage() {
  const init = useExtensions((s) => s.init);
  const items = useExtensions((s) => s.items);
  const busy = useExtensions((s) => s.busy);
  const search = useExtensions((s) => s.search);
  const setSearch = useExtensions((s) => s.setSearch);
  const importFiles = useExtensions((s) => s.importFiles);
  const importFolder = useExtensions((s) => s.importFolder);
  const linkOpen = useExtensions((s) => s.linkOpen);
  const setLinkOpen = useExtensions((s) => s.setLinkOpen);

  const t = useT();
  const reload = useExtensions((s) => s.reload);
  useEffect(() => { init(); }, [init]);
  // Pick up extensions added, and profiles changed, through the automation API.
  const reloadProfiles = useProfile((s) => s.reload);
  useStoreChanged(() => { void reload(); void reloadProfiles(); });

  const initProfiles = useProfile((s) => s.init);
  const startProcessPolling = useProfile((s) => s.startProcessPolling);
  useEffect(() => { void initProfiles(); }, [initProfiles]);
  // A running profile cannot change its extensions, so the dialog has to know.
  useEffect(() => startProcessPolling(), [startProcessPolling]);

  const checkUpdates = useExtensions((s) => s.checkUpdates);
  const loaded = useExtensions((s) => s.status === "ready");
  useEffect(() => { if (loaded) void checkUpdates(true); }, [loaded, checkUpdates]);

  const [tab, setTab] = useState("library");
  const assigning = useExtensions((s) => s.assigning);
  const setAssigning = useExtensions((s) => s.setAssigning);
  const assigned = items.find((e) => e.id === assigning);

  return (
    <section className="flex flex-col">
      <Topbar 
        crumbs={[t("nav.library"), t("extensions.title")]}
        // The market has a search of its own, for the store.
        {...(tab === "library" ? { search, onSearch: setSearch } : {})}
      />

      <div className="mb-3.5 flex items-end justify-between gap-4">
        <div>
          <h1 className="m-0 text-title-h5 text-text-strong-950">{t("extensions.title")}</h1>
          <p className="m-0 mt-1 max-w-[70ch] text-paragraph-xs text-text-soft-400">
            {t("extensions.intro")}
          </p>
        </div>
        <div className="flex flex-none items-center gap-2">
          <Button
            variant="neutral" mode="stroke" size="small" disabled={busy}
            leftIcon={<FolderIcon className="size-4" />}
            onClick={importFolder}
          >
            {t("extensions.unpacked")}
          </Button>
          <Button
            variant="neutral" mode="stroke" size="small" disabled={busy}
            leftIcon={<GlobeIcon className="size-4" />}
            onClick={() => setLinkOpen(true)}
          >
            {t("extensions.fromLink")}
          </Button>
          <Button
            variant="primary" mode="filled" size="small" disabled={busy} isLoading={busy}
            leftIcon={<AddIcon className="size-4" />}
            onClick={importFiles}
          >
            {t("extensions.addFile")}
          </Button>
        </div>
      </div>

      <div className="mb-3.5 w-[360px] max-w-full">
        <SegmentControl
          size="small"
          value={tab}
          onChange={setTab}
          items={[
            { value: "library", label: t("extensions.tab.library", { n: items.length }) },
            { value: "market", label: t("extensions.tab.market") },
          ]}
        />
      </div>

      {tab === "market" ? <Market /> : <Library onBrowse={() => setTab("market")} />}

      {linkOpen && <LinkDialog onClose={() => setLinkOpen(false)} />}
      <FolderSetDialog />
      {assigned && <AssignDialog key={assigned.id} e={assigned} onClose={() => setAssigning(null)} />}
    </section>
  );
}

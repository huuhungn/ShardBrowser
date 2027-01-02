import { create } from "zustand";
import { open } from "@tauri-apps/plugin-dialog";
import { toast } from "../../../shared/lib/toast";
import { confirmModal } from "../../../shared/lib/confirm";
import { storeBus } from "../../../shared/lib/storeBus";
import {
  extensionDelete, extensionImport, extensionImportUrl, extensionList, extensionSetEverywhere,
  extensionSetFolder, extensionUpdate, extensionUpdates,
} from "../model/api";
import { accessText } from "../model/access";
import type { ExtensionEntry } from "../model/types";
import { t } from "../../../shared/i18n";
import { safeUiError } from "../../../shared/lib/utils";

export type ExtensionStore = {
  status: "idle" | "loading" | "ready" | "error";
  items: ExtensionEntry[];
  busy: boolean;
  search: string;
  /// The "paste a link" dialog.
  linkOpen: boolean;
  /// Library id → the newer version the Web Store has.
  updates: Record<string, string>;
  checking: boolean;
  /// The one being updated. One at a time: each may have a question to ask.
  updating: string | null;
  /// The extension whose profiles are being picked.
  assigning: string | null;
  /// The folder whose set is being picked; "" lets the dialog take the first.
  folderSet: string | null;

  init: () => Promise<void>;
  reload: () => Promise<void>;
  setSearch: (q: string) => void;
  setLinkOpen: (open: boolean) => void;
  setAssigning: (id: string | null) => void;
  setFolderSet: (folder: string | null) => void;
  setEverywhere: (e: ExtensionEntry, on: boolean) => Promise<boolean>;
  saveFolders: (changes: { id: string; folder: string; on: boolean }[]) => Promise<boolean>;
  /// `quiet` is the check the page makes by itself: once a run, and it says nothing.
  checkUpdates: (quiet?: boolean) => Promise<void>;
  update: (id: string) => Promise<void>;
  updateAll: () => Promise<void>;
  importUrl: (url: string) => Promise<void>;
  /// Add from the market, then pick its profiles.
  addFromStore: (storeId: string) => Promise<void>;
  importFiles: () => Promise<void>;
  importFolder: () => Promise<void>;
  remove: (e: ExtensionEntry) => Promise<void>;
};

const without = (updates: Record<string, string>, id: string) =>
  Object.fromEntries(Object.entries(updates).filter(([k]) => k !== id));

let asked = 0;
/** The library from disk, or nothing when a later read was asked for meanwhile. */
const read = async () => {
  const mine = ++asked;
  const items = await extensionList();
  return mine === asked ? { items } : {};
};

/** The page's own check ran, or the person's did. */
let checked = false;

export const useExtensions = create<ExtensionStore>((set, get) => ({
  status: "idle",
  items: [],
  busy: false,
  search: "",
  linkOpen: false,
  updates: {},
  checking: false,
  updating: null,
  assigning: null,
  folderSet: null,

  init: async () => {
    if (get().status === "loading") return;
    // Changes made while the page was closed reached the disk only.
    if (get().status === "ready") return get().reload();
    set({ status: "loading" });
    try {
      set({ ...(await read()), status: "ready" });
    } catch (e) {
      set({ status: "error" });
      toast.err(safeUiError(e));
    }
  },
  reload: async () => {
    try {
      set(await read());
      storeBus.emit("extensions");
    } catch (e) { toast.err(safeUiError(e)); }
  },
  setSearch: (search) => set({ search }),
  setLinkOpen: (linkOpen) => set({ linkOpen }),
  setAssigning: (assigning) => set({ assigning }),
  setFolderSet: (folderSet) => set({ folderSet }),

  setEverywhere: async (e, on) => {
    let ok = true;
    try {
      await extensionSetEverywhere(e.id, on);
    } catch (err) { ok = false; toast.err(safeUiError(err)); }
    await get().reload();
    return ok;
  },

  saveFolders: async (changes) => {
    let ok = true;
    try {
      for (const c of changes) await extensionSetFolder(c.id, c.folder, c.on);
    } catch (err) { ok = false; toast.err(safeUiError(err)); }
    await get().reload();
    return ok;
  },

  checkUpdates: async (quiet = false) => {
    if (get().checking || (quiet && (checked || !get().items.some((e) => e.store_id)))) return;
    checked = true;
    set({ checking: true });
    try {
      const found = await extensionUpdates();
      set({ updates: Object.fromEntries(found.map((u) => [u.id, u.version])) });
      if (!quiet && found.length === 0) toast.ok(t("extensions.upToDate"));
    } catch (e) {
      if (!quiet) toast.err(t("extensions.checkFailed") + safeUiError(e));
    } finally { set({ checking: false }); }
  },

  update: async (id) => {
    const entry = get().items.find((e) => e.id === id);
    if (!entry || get().updating) return;
    set({ updating: id });
    try {
      let done = await extensionUpdate(id, null);
      // Asked again when the store has moved on to another version meanwhile.
      while (!done.entry) {
        const yes = await confirmModal({
          title: t("extensions.updateAsks.title", { name: entry.name, v: done.version }),
          message: t("extensions.updateAsks.body", {
            what: accessText(done.asks_for, true),
          }),
          buttons: [
            { label: t("extensions.updateAsks.keep"), value: false },
            { label: t("extensions.updateAsks.accept"), value: true, primary: true },
          ],
        });
        if (yes !== true) return;
        done = await extensionUpdate(id, done.version);
      }
      set((s) => ({ updates: without(s.updates, id) }));
      await get().reload();
      toast.ok(t("extensions.updated", { name: entry.name, v: done.version }));
    } catch (e) {
      toast.err(t("extensions.updateFailed", { name: entry.name }) + safeUiError(e));
    } finally { set({ updating: null }); }
  },

  updateAll: async () => {
    for (const id of Object.keys(get().updates)) await get().update(id);
  },

  importUrl: async (url) => {
    if (!url.trim()) return;
    set({ busy: true });
    try {
      const added = await extensionImportUrl(url.trim());
      await get().reload();
      set({ linkOpen: false });
      toast.ok(t("extensions.addedNamed", { name: added.name }));
    } catch (e) { toast.err(t("extensions.downloadFailed") + safeUiError(e)); }
    finally { set({ busy: false }); }
  },

  addFromStore: async (storeId) => {
    set({ busy: true });
    try {
      const added = await extensionImportUrl(storeId);
      await get().reload();
      set({ assigning: added.id });
    } catch (e) { toast.err(t("extensions.downloadFailed") + safeUiError(e)); }
    finally { set({ busy: false }); }
  },

  importFiles: async () => {
    const picked = await open({
      multiple: true,
      title: t("extensions.pickCrxOrZipExtensions"),
      filters: [{ name: t("extensions.extension"), extensions: ["crx", "zip"] }],
    });
    const paths = Array.isArray(picked) ? picked : picked ? [picked] : [];
    if (paths.length === 0) return;
    set({ busy: true });
    try {
      const added = await extensionImport(paths as string[]);
      await get().reload();
      toast.ok(
        t(added.length === 1 ? "extensions.addedOne" : "extensions.addedMany", {
          n: added.length,
        }),
      );
    } catch (e) { toast.err(t("extensions.importFailed") + safeUiError(e)); }
    finally { set({ busy: false }); }
  },

  importFolder: async () => {
    const dir = await open({ directory: true, title: t("extensions.pickAnUnpackedExtensionFolder") });
    if (typeof dir !== "string") return;
    set({ busy: true });
    try {
      const added = await extensionImport([dir]);
      await get().reload();
      toast.ok(
        added.length > 0
          ? t("extensions.addedNamed", { name: added[0].name })
          : t("extensions.nothingAdded"),
      );
    } catch (e) { toast.err(t("extensions.importFailed") + safeUiError(e)); }
    finally { set({ busy: false }); }
  },

  remove: async (e) => {
    const ok = await confirmModal({
      title: t("extensions.removeExtension"),
      message: t("extensions.removeAsk", { name: e.name }),
      danger: true,
    });
    if (ok !== true) return;
    try {
      await extensionDelete(e.id);
      set((s) => ({ updates: without(s.updates, e.id) }));
      await get().reload();
      toast.ok(t("extensions.extensionRemoved"));
    } catch (err) { toast.err(safeUiError(err)); }
  },
}));

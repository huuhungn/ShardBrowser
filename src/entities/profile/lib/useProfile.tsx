import { fold } from "@proxyshard/shardx-ui-kit";
import { create } from "zustand";
import { open, save as saveDialog } from "@tauri-apps/plugin-dialog";
import { openPath } from "@tauri-apps/plugin-opener";
import { toast } from "../../../shared/lib/toast";
import { confirmModal } from "../../../shared/lib/confirm";
import { passphraseModal } from "../../../shared/model/passphrase";
import { clip } from "../../../shared/lib/clipboard";
import { readTextFile, fmtBytes, safeUiError } from "../../../shared/lib/utils";
import { storeBus } from "../../../shared/lib/storeBus";
import { nextSort, sortRows, type ColumnSort } from "../../../shared/lib/sortRows";
import { proxyList, type ProxyEntry } from "../../proxy";
import { fingerprintList, type FingerprintEntry } from "../../fingerprint";
import { sameTag, useTags } from "../../tag";
import type { ProfileMeta, ProfileForm } from "../model/types";
import {
  profileList, profileGet, profileSave, profileValidateName, profileDelete, profileClone, profileCloneMany, type CloneTarget,
  profileSetPin, profileSetLeakCheck, profileSetFolder, profileSetTags, profileBindProxy, profileImport,
  profileCreateFromTemplate, processList, processKill, launch, launchCancel, syncLaunch,
  folderDelete, cookiesExportToFile, cookiesImport,
  profileBackupCreate, profileBackupInspect, profileBackupRestore,
  devtoolsContext, devtoolsActivate, type CdpInfo,
} from "../model/api";
import { defaultForm, fromStored, toStored } from "../model/form";
import { t } from "../../../shared/i18n";
import { pollWhileVisible } from "../../../shared/lib/visiblePoll";

const FOLDERS_KEY = "shardx-folders";

/** The bulk launch that may go on; a new one, Stop or Clear takes its place. */
let bulkRun = 0;

const loadFolderRegistry = (): string[] => {
  try { return JSON.parse(localStorage.getItem(FOLDERS_KEY) || "[]"); }
  catch { return []; }
};

export type QuickEditTarget = { kind: "proxy" | "notes" | "tags"; profile: ProfileMeta };
export type FolderModalTarget = { profileId: string | null };

/** Narrows the list beyond the folder tab and the search box. */
export type ProfileFilters = {
  status: "all" | "running" | "idle";
  /** Country code of the bound proxy, or "" for any. */
  country: string;
  /** "bound" = has a proxy, "direct" = none. */
  proxy: "all" | "bound" | "direct";
  /** Tag name, or "" for any. */
  tag: string;
};

export type ProfileSortKey = "name" | "status" | "proxy" | "notes" | "time" | "lastRun";
export type ProfileSort = ColumnSort<ProfileSortKey>;

export const emptyFilters = (): ProfileFilters => ({ status: "all", country: "", proxy: "all", tag: "" });

export type ProfileStore = {
  status: "idle" | "loading" | "ready" | "error";
  error: string | null;

  profiles: ProfileMeta[];
  proxies: ProxyEntry[];
  fingerprints: FingerprintEntry[];

  /// Value = epoch ms at which the engine was first observed running. Used both
  /// as a truthy flag (any number = running) and as the anchor for the ticking
  /// uptime display in the Status column.
  running: Record<string, number>;
  runningCdp: Record<string, CdpInfo>;
  /** Last launch failure per profile, kept on the row until the next attempt. */
  launchError: Record<string, string>;
  /// A browser that ended by itself right after its start.
  browserDied: (id: string, reason: string) => void;
  setTwoFactorOf: (p: ProfileMeta | null) => void;
  /// Profiles whose `launch()` call is in-flight (pre-flight probes can be slow).
  startBusy: Set<string>;
  /// Profiles whose activate call is in-flight, so repeat clicks no-op.
  verificationBusy: Set<string>;
  selected: Set<string>;

  // UI state lives in the store so feature buttons stay prop-free.
  search: string;
  folder: string;
  expanded: string | null;
  draft: ProfileForm | null;
  /// Why the open draft could not be saved, shown beside the form.
  draftError: string | null;
  /// Empty folders persist here until a profile lands in them.
  folderRegistry: string[];
  folderModal: FolderModalTarget | null;
  /// Folder name currently highlighted as a drag-and-drop target ("__all__"
  /// for the All tab). Cleared in dragleave/drop.
  dropTarget: string | null;
  templatePickerOpen: boolean;
  /// Profile the "make several copies" dialog is open for.
  copiesOf: ProfileMeta | null;
  twoFactorOf: ProfileMeta | null;
  quickEdit: QuickEditTarget | null;
  filters: ProfileFilters;
  /// Column the list is sorted by; null = the launcher's own order.
  sort: ProfileSort | null;
  /// Row the last plain click landed on; a shift-click selects the run from it.
  anchorId: string | null;

  init: () => Promise<void>;
  reload: () => Promise<void>;
  startProcessPolling: () => () => void;

  copyCdpHttpUrl: (id: string) => Promise<void>;
  copyDevToolsInspectUrl: (id: string) => Promise<void>;
  /** Raises the running profile's page so a verification prompt is visible. */
  bringVerificationToFront: (id: string) => Promise<void>;
  setSearch: (q: string) => void;
  setFolder: (f: string) => void;
  setDraft: (draft: ProfileForm | null) => void;
  setDropTarget: (target: string | null) => void;
  setTemplatePickerOpen: (open: boolean) => void;
  setQuickEdit: (target: QuickEditTarget | null) => void;
  setCopiesOf: (p: ProfileMeta | null) => void;
  setFolderModal: (target: FolderModalTarget | null) => void;
  setFilters: (f: Partial<ProfileFilters>) => void;
  clearFilters: () => void;
  /** Ascending, then descending, then back to the default order. */
  cycleSort: (key: ProfileSortKey) => void;

  rememberFolder: (f: string) => void;
  forgetFolder: (f: string) => void;

  selectProfiles: (isChecked: boolean, profiles: ProfileMeta[]) => void;
  toggleSelect: (id: string) => void;
  /** Shift-click: selects every row between the anchor and `id`. */
  selectRangeTo: (id: string) => void;
  clearSelected: () => void;

  expand: (id: string) => Promise<void>;
  /** Grows with each showEditor, so the table goes to an editor that was open already. */
  shown: number;
  showEditor: (id: string) => Promise<void>;
  newProfile: () => void;
  cancelEdit: () => void;
  saveDraft: () => Promise<void>;

  startStop: (p: ProfileMeta) => Promise<void>;
  remove: (id: string) => Promise<void>;
  cloneProfile: (id: string) => Promise<void>;
  /** Copies `id` once per target; false (and a toast) when none was made. */
  cloneMany: (id: string, targets: CloneTarget[]) => Promise<boolean>;
  togglePin: (p: ProfileMeta) => Promise<void>;
  setLeakCheck: (p: ProfileMeta, enabled: boolean) => Promise<void>;
  exportCookies: (p: ProfileMeta) => Promise<void>;
  backupProfile: (p: ProfileMeta) => Promise<void>;
  restoreProfile: (p: ProfileMeta) => Promise<void>;
  importCookies: (p: ProfileMeta) => Promise<void>;

  setProfileFolder: (id: string, f: string) => Promise<void>;
  /** Adds `tag` to the selection, or removes it when every selected profile has it. */
  bulkToggleTag: (tag: string) => Promise<void>;
  /// `note` is what else goes with the folder, said before the person decides.
  deleteFolder: (f: string, note?: string) => Promise<void>;
  createFromTemplate: (tplId: string) => Promise<void>;

  bulkLaunch: () => Promise<void>;
  /** Launches the selection as one synchronised group. */
  bulkLaunchSynced: () => Promise<void>;
  /** Group currently being synchronised, or null. */
  syncGroup: string | null;
  bulkStop: () => Promise<void>;
  bulkDelete: () => Promise<void>;
  bulkExport: () => Promise<void>;
  bulkImport: () => Promise<void>;
};

export const useProfile = create<ProfileStore>((set, get) => ({
  status: "idle",
  error: null,

  profiles: new Array<ProfileMeta>(),
  proxies: new Array<ProxyEntry>(),
  fingerprints: new Array<FingerprintEntry>(),

  running: {},
  runningCdp: {},
  launchError: {},
  startBusy: new Set<string>(),
  verificationBusy: new Set<string>(),
  selected: new Set<string>(),

  search: "",
  folder: "all",
  expanded: null,
  shown: 0,
  draftError: null,
  draft: null,
  folderRegistry: loadFolderRegistry(),
  folderModal: null,
  dropTarget: null,
  templatePickerOpen: false,
  copiesOf: null,
  twoFactorOf: null,
  quickEdit: null,
  filters: emptyFilters(),
  sort: null,
  anchorId: null,

  init: async () => {
    // A failed load must be retryable, so only an in-flight or successful
    // load short-circuits. Retrying clears the previous error first.
    if (get().status === "loading") return;
    // Changes made while the page was closed reached the disk only.
    if (get().status === "ready") {
      fingerprintList().then((fingerprints) => set({ fingerprints })).catch(() => {});
      return get().reload();
    }
    // Re-read the folder registry here rather than trusting the value captured
    // at module-eval time: the store module is imported before bootstrap runs,
    // so a registry written after that (another window, or the e2e fixture)
    // would otherwise stay invisible until a reload.
    set({ error: null, folderRegistry: loadFolderRegistry() });
    set({ status: "loading" });
    try {
      const [profiles, proxies, fingerprints] = await Promise.all([
        profileList(), proxyList(), fingerprintList(),
      ]);
      set({ profiles, proxies, fingerprints, status: "ready" });
      // A proxy added on the Proxies page has to reach the editor's select, and
      // a proxy bound there — by the distribute dialog — has to reach the table.
      storeBus.on("proxies", () => { void get().reload(); });
      storeBus.on("profiles", () => { void get().reload(); });
    } catch (e) {
      set({ status: "error", error: (e as Error).message });
      toast.err(safeUiError(e));
    }
  },

  reload: async () => {
    try {
      const [profiles, proxies] = await Promise.all([profileList(), proxyList()]);
      set({ profiles, proxies });
    } catch (e) { toast.err(safeUiError(e)); }
    // Tag counts follow the profiles, so they are re-read with them.
    void useTags.getState().reload();
  },

  // 2s poll for real child status; not optimistic UI state. Uptime is anchored
  // to the moment the engine actually started (now - uptime_ms), preserved
  // across polls so the displayed clock doesn't jitter. When a profile
  // transitions running → not-running, the backend has just bumped its persisted
  // total_runtime_ms — re-fetch so the Time column reflects the new total.
  startProcessPolling: () => {
    let cancelled = false;
    // A single failed poll is normal during a backend restart; a run of them
    // means the status on screen is frozen, and a frozen Running row with a
    // dead Stop button is worse than an empty list.
    let consecutiveFailures = 0;
    const tick = async () => {
      try {
        const list = await processList();
        if (cancelled) return;
        consecutiveFailures = 0;
        const now = Date.now();
        const prev = get().running;
        const next: Record<string, number> = {};
        for (const r of list) {
          next[r.profile_id] = prev[r.profile_id] ?? (now - r.uptime_ms);
        }
        const cdp: Record<string, CdpInfo> = {};
        for (const r of list) if (r.cdp) cdp[r.profile_id] = r.cdp;
        const justExited = Object.keys(prev).some((id) => !(id in next));
        // Most polls find nothing new; a fresh object would redraw the table anyway.
        if (JSON.stringify([next, cdp]) !== JSON.stringify([prev, get().runningCdp])) {
          set({ running: next, runningCdp: cdp });
        }
        if (justExited) get().reload();
      } catch (e) {
        if (cancelled) return;
        consecutiveFailures += 1;
        // Three strikes (~6s) before clearing, so a brief blip doesn't wipe
        // a legitimately running list out from under the user.
        if (consecutiveFailures === 3) {
          set({ running: {}, runningCdp: {} });
          toast.err(t("profile.lostTrack", { err: safeUiError(e) }));
        }
      }
    };
    tick();
    const stop = pollWhileVisible(tick, 2000);
    return () => { cancelled = true; stop(); };
  },

  // DevTools handoff: automation users copy these constantly, so they are
  // first-class actions rather than something to reconstruct by hand.
  copyCdpHttpUrl: async (id) => {
    const cdp = get().runningCdp[id];
    if (!cdp) { toast.err(t("profile.cdpIsNotEnabledForThisRunningProfile")); return; }
    try {
      await clip.write(cdp.http_url);
      toast.ok(t("profile.copiedCDPHTTPURL"));
    } catch (e) { toast.err(safeUiError(e)); }
  },

  copyDevToolsInspectUrl: async (id) => {
    try {
      const ctx = await devtoolsContext(id);
      const url = ctx.current?.devtools_frontend_url
        ?? ctx.targets[0]?.devtools_frontend_url
        ?? `${ctx.cdp.http_url}/json/list`;
      await clip.write(url);
      toast.ok(t("profile.copiedDevToolsInspectURL"));
    } catch (e) { toast.err(safeUiError(e)); }
  },

  // A site can park a CAPTCHA or 2FA prompt on a background tab, where the
  // operator never sees it. Raising the page is the whole point of the action,
  // so a failure has to say so rather than fail silently.
  bringVerificationToFront: async (id) => {
    if (get().verificationBusy.has(id)) return;
    set({ verificationBusy: new Set([...get().verificationBusy, id]) });
    try {
      await devtoolsActivate(id);
      toast.ok(t("profile.verificationTabBroughtToFront"));
    } catch (e) {
      toast.err(t("profile.couldNotFrontTab", { err: safeUiError(e) }));
    } finally {
      const n = new Set(get().verificationBusy);
      n.delete(id);
      set({ verificationBusy: n });
    }
  },

  setSearch: (search) => set({ search }),
  setFolder: (folder) => set({ folder }),
  setDraft: (draft) => set({ draft }),
  setDropTarget: (dropTarget) => set({ dropTarget }),
  setTemplatePickerOpen: (templatePickerOpen) => set({ templatePickerOpen }),
  setQuickEdit: (quickEdit) => set({ quickEdit }),
  setCopiesOf: (copiesOf) => set({ copiesOf }),
  setTwoFactorOf: (twoFactorOf) => set({ twoFactorOf }),
  browserDied: (id, reason) => {
    const name = get().profiles.find((p) => p.id === id)?.name ?? id;
    toast.err(`${name}: ${safeUiError(reason)}`);
    set({ launchError: { ...get().launchError, [id]: safeUiError(reason) } });
  },
  setFolderModal: (folderModal) => set({ folderModal }),
  setFilters: (f) => set({ filters: { ...get().filters, ...f } }),
  clearFilters: () => set({ filters: emptyFilters() }),
  cycleSort: (key) => set({ sort: nextSort(get().sort, key) }),

  rememberFolder: (f) => {
    const next = get().folderRegistry.includes(f)
      ? get().folderRegistry
      : [...get().folderRegistry, f];
    localStorage.setItem(FOLDERS_KEY, JSON.stringify(next));
    set({ folderRegistry: next });
  },
  forgetFolder: (f) => {
    const next = get().folderRegistry.filter((x) => x !== f);
    localStorage.setItem(FOLDERS_KEY, JSON.stringify(next));
    set({ folderRegistry: next });
  },

  selectProfiles: (isChecked, profiles) => {
    const next = new Set(get().selected);
    if (isChecked) {
      for (const p of profiles) next.add(p.id);
    } else {
      for (const p of profiles) next.delete(p.id);
    }
    set({ selected: next });
  },
  toggleSelect: (id) => {
    const next = new Set(get().selected);
    if (next.has(id)) next.delete(id); else next.add(id);
    set({ selected: next, anchorId: id });
  },
  // Ordered as the table paints it. The clicked row decides the direction: a
  // ticked one clears the run, an unticked one selects it.
  selectRangeTo: (id) => {
    const order = visibleProfiles(get()).map((p) => p.id);
    const to = order.indexOf(id);
    if (to < 0) return;
    const anchor = get().anchorId;
    // Only a still-ticked anchor has a run to extend; spanning back over a
    // cleared one would put its tick straight back.
    const from = anchor && get().selected.has(anchor) ? order.indexOf(anchor) : -1;
    if (from < 0) { get().toggleSelect(id); return; }
    const [lo, hi] = from <= to ? [from, to] : [to, from];
    const removing = get().selected.has(id);
    const next = new Set(get().selected);
    for (let i = lo; i <= hi; i++) {
      if (removing) next.delete(order[i]); else next.add(order[i]);
    }
    set({ selected: next });
  },
  clearSelected: () => {
    bulkRun++;
    set({ selected: new Set<string>(), anchorId: null });
  },

  expand: async (id) => {
    if (get().expanded === id) { set({ expanded: null, draft: null }); return; }
    try {
      const stored = await profileGet(id);
      set({ draft: fromStored(stored), expanded: id });
    } catch (e) { toast.err(safeUiError(e)); }
  },
  showEditor: async (id) => {
    if (get().expanded !== id) await get().expand(id);
    set({ shown: get().shown + 1 });
  },
  newProfile: () => set({ draft: defaultForm(), expanded: "__new__", draftError: null }),
  cancelEdit: () => set({ expanded: null, draft: null, draftError: null }),

  saveDraft: async () => {
    const { draft, fingerprints, folder } = get();
    if (!draft) return;
    try {
      // Validate before persisting: the backend owns the rule, and a rejected
      // name must not reach profile_save or the folder assignment below.
      set({ draftError: null });
      await profileValidateName(draft.name, draft.id || null);
      const fp = fingerprints.find((g) => g.id === draft.gpu_preset_id) ?? null;
      const saved = await profileSave(toStored(draft, fp));
      await profileBindProxy(saved.id, draft.proxy_id);
      // A profile created while a folder tab is active should land in that
      // folder (otherwise it pops into t("profile.all") and the user has to drag it back).
      // `!draft.id` scopes this to creations only — edits keep their folder.
      if (!draft.id && folder && folder !== "all") {
        try { await profileSetFolder(saved.id, folder); }
        catch (e) { console.warn("auto-assign folder failed:", e); }
      }
      set({ expanded: null, draft: null });
      get().reload();
      storeBus.emit("profiles");
      toast.ok(draft.id ? t("profile.profileSaved") : t("profile.createdNamed", { name: saved.name }));
    } catch (e) {
      // Shown beside the form, where the offending field is. A toast as well
      // would be the same message twice, and it would scroll away from it.
      set({ draftError: safeUiError(e) });
    }
  },

  // Block the Start button until launch() returns. The launch includes
  // pre-flight steps that can take real time (UDP probe, geo, Widevine
  // pre-warm); surfacing the busy state is what the user reads as "did it work?".
  startStop: async (p) => {
    if (get().running[p.id]) {
      try {
        // False means the backend has no child for this profile: the row is a
        // leftover from a process that already died. Drop it so the button
        // stops lying instead of leaving the user pressing a dead Stop.
        const stopping = await processKill(p.id);
        if (!stopping) {
          const next = { ...get().running };
          delete next[p.id];
          const cdp = { ...get().runningCdp };
          delete cdp[p.id];
          set({ running: next, runningCdp: cdp });
          toast.ok(t("profile.alreadyExitedCleared"));
          get().reload();
        }
      }
      catch (e) { toast.err(safeUiError(e)); }
      return;
    }
    // Pressed again while still starting: cancel. The pending launch() then
    // fails with launch.cancelled, which the catch below reads as a choice.
    if (get().startBusy.has(p.id)) {
      try { await launchCancel(p.id); } catch (e) { toast.err(safeUiError(e)); }
      return;
    }
    // A new attempt supersedes the previous failure.
    const cleared = { ...get().launchError };
    delete cleared[p.id];
    set({ startBusy: new Set([...get().startBusy, p.id]), launchError: cleared });
    try {
      try {
        await launch(p.id);
      } catch (e) {
        if (!String(e).includes("launch.exitIpIsRealIp")) throw e;
        // The proxy exits from this computer's own address: say so and let the
        // operator choose, rather than start a browser that shows the real IP.
        const choice = await confirmModal({
          title: t("exitGuard.title"),
          message: safeUiError(e),
          buttons: [
            { label: t("common.cancel"), value: false },
            { label: t("exitGuard.disable"), value: "disable" },
            { label: t("exitGuard.openOnce"), value: "once", danger: true },
          ],
        });
        if (choice === "once") {
          await launch(p.id, true);
        } else if (choice === "disable") {
          await profileSetLeakCheck(p.id, false);
          get().reload();
          await launch(p.id);
        } else {
          return;
        }
      }
      // Don't optimistically flip `running`; the 2s poll picks up the new child.
      // The launch recorded what it resolved: show it without waiting for an exit.
      get().reload();
    } catch (e) {
      if (String(e).includes("launch.cancelled")) {
        toast.ok(t("profile.startCancelled"));
        return;
      }
      // A toast disappears; a failed launch needs to stay readable on the row
      // that failed, next to the button the user just pressed.
      const message = safeUiError(e);
      toast.err(message);
      set({ launchError: { ...get().launchError, [p.id]: message } });
    } finally {
      const n = new Set(get().startBusy);
      n.delete(p.id);
      set({ startBusy: n });
    }
  },

  remove: async (id) => {
    if ((await confirmModal({
      title: t("profile.deleteProfile"),
      message: t("profile.trashAskThis"),
      danger: true,
    })) !== true) return;
    try {
      await profileDelete(id);
      get().reload();
      storeBus.emit("profiles");
    } catch (e) { toast.err(safeUiError(e)); }
  },

  setLeakCheck: async (p, enabled) => {
    try {
      await profileSetLeakCheck(p.id, enabled);
      get().reload();
      toast.ok(t(enabled ? "exitGuard.enabled" : "exitGuard.disabled"));
    } catch (e) { toast.err(safeUiError(e)); }
  },

  cloneProfile: async (id) => {
    try { await profileClone(id); get().reload(); }
    catch (e) { toast.err(safeUiError(e)); }
  },

  cloneMany: async (id, targets) => {
    try {
      const n = await profileCloneMany(id, targets);
      get().reload();
      storeBus.emit('profiles');
      toast.ok(t(n === 1 ? "profile.copiesMadeOne" : "profile.copiesMadeMany", { n }));
      return true;
    } catch (e) {
      // A copy that could not be taken back shows in the list.
      get().reload();
      toast.err(safeUiError(e));
      return false;
    }
  },

  togglePin: async (p) => {
    try { await profileSetPin(p.id, !p.pinned); get().reload(); }
    catch (e) { toast.err(safeUiError(e)); }
  },

  // Encrypted single-profile backup to a .shxbak file.
  backupProfile: async (p) => {
    if (get().running[p.id]) { toast.err(t("profile.stopTheProfileBeforeBackingItUp")); return; }
    try {
      const path = await saveDialog({
        defaultPath: `${(p.name || p.id).replace(/[^\w.-]+/g, "_")}.shxbak`,
        filters: [{ name: t("profile.shardxBackup"), extensions: ["shxbak"] }],
      });
      if (typeof path !== "string") return; // cancelled
      const passphrase = await passphraseModal({
        title: t("profile.encryptBackup"),
        message: t("profile.passphraseOnlyWay"),
        confirm: true,
      });
      if (passphrase === null) return;
      const res = await profileBackupCreate(p.id, path, passphrase);
      toast.ok(t("profile.backedUp", { size: fmtBytes(res.file_bytes), hash: res.sha256.slice(0, 12) }));
      const dir = path.replace(/[/\\][^/\\]*$/, "");
      try { await openPath(dir); } catch {}
    } catch (e) { toast.err(safeUiError(e)); }
  },

  restoreProfile: async (p) => {
    if (get().running[p.id]) { toast.err(t("profile.stopTheProfileBeforeRestoringIt")); return; }
    try {
      const path = await open({
        multiple: false, directory: false, title: t("profile.selectAShardxBackup"),
        filters: [{ name: t("profile.shardxBackup"), extensions: ["shxbak"] }],
      });
      if (typeof path !== "string") return;
      // Validate the file before asking for a passphrase, so a wrong pick is
      // caught without the user typing anything.
      await profileBackupInspect(path);
      if ((await confirmModal({
        title: t("profile.restoreProfile"),
        message:
          `${t("profile.restoreReplacesData")} ${t("profile.anythingNotInTheBackupIsLost")}`,
        danger: true,
        buttons: [{ label: t("common.cancel"), value: false }, { label: t("profile.restore"), value: true, danger: true }],
      })) !== true) return;
      const passphrase = await passphraseModal({
        title: t("profile.openBackup"),
        message: t("profile.enterThePassphraseThisBackupWasCrea"),
      });
      if (passphrase === null) return;
      await profileBackupRestore(p.id, path, passphrase);
      toast.ok(t("profile.profileRestored"));
      get().reload();
    } catch (e) { toast.err(safeUiError(e)); }
  },

  exportCookies: async (p) => {
    try {
      const path = await saveDialog({
        defaultPath: `${(p.name || p.id).replace(/[^\w.-]+/g, "_")}-cookies.json`,
        filters: [{ name: "JSON", extensions: ["json"] }],
      });
      if (typeof path !== "string") return; // cancelled
      const n = await cookiesExportToFile(p.id, path);
      toast.ok(t(n === 1 ? "profile.exportedCookieOne" : "profile.exportedCookieMany", { n }));
      // Open the containing folder so the user sees exactly where it went.
      const dir = path.replace(/[/\\][^/\\]*$/, "");
      try { await openPath(dir); } catch {}
    } catch (e) { toast.err(safeUiError(e)); }
  },

  importCookies: async (p) => {
    if (get().running[p.id]) { toast.err(t("profile.stopTheProfileBeforeImportingCookies")); return; }
    try {
      const path = await open({
        multiple: false, directory: false, title: t("profile.selectCookiesFile"),
        filters: [{ name: t("profile.cookiesFileFilter"), extensions: ["txt", "json"] }],
      });
      if (typeof path !== "string") return;
      // The backend detects the format and lists what it could not import.
      const { imported: n, skipped } = await cookiesImport(p.id, await readTextFile(path));
      if (n > 0) toast.ok(t(n === 1 ? "profile.importedCookieOne" : "profile.importedCookieMany", { n }));
      if (skipped.length) {
        const shown = skipped.slice(0, 10).map((s) => s.position).join(", ");
        const positions = skipped.length > 10 ? `${shown}, …` : shown;
        (n > 0 ? toast.info : toast.err)(t("profile.skippedCookieEntries", { n: skipped.length, positions }));
      }
    } catch (e) { toast.err(safeUiError(e)); }
  },

  setProfileFolder: async (id, f) => {
    // Dropping a profile onto the folder it already lives in is a no-op — tell
    // the user instead of silently doing nothing.
    const p = get().profiles.find((x) => x.id === id);
    if (p && p.folder === f) {
      const who = p.name || id.slice(0, 8);
      toast.info(
        f
          ? t("profile.alreadyInFolder", { who, folder: f })
          : t("profile.notInAnyFolder", { who }),
      );
      return;
    }
    try {
      await profileSetFolder(id, f);
      if (f) get().rememberFolder(f);
      get().reload();
      storeBus.emit("profiles");
    } catch (e) { toast.err(safeUiError(e)); }
  },

  bulkToggleTag: async (tag) => {
    const { selected, running, profiles } = get();
    const chosen = profiles.filter((p) => selected.has(p.id));
    const removing = chosen.length > 0 && chosen.every((p) => p.tags.some((x) => sameTag(x, tag)));
    // A running profile's file is locked against edits, as for folders.
    const skipped = chosen.filter((p) => running[p.id]).length;
    const failures: string[] = [];
    for (const p of chosen) {
      if (running[p.id]) continue;
      const next = removing ? p.tags.filter((x) => !sameTag(x, tag)) : [...p.tags, tag];
      try { await profileSetTags(p.id, next); }
      catch (e) { failures.push(safeUiError(e)); }
    }
    await get().reload();
    storeBus.emit("profiles");
    if (skipped) toast.info(t("tag.skippedRunning", { n: skipped }));
    if (failures.length) toast.err(t("tag.couldNotTag", { n: failures.length, err: failures[0] }));
  },

  deleteFolder: async (f, note) => {
    const count = get().profiles.filter((p) => p.folder === f).length;
    // Three outcomes: delete profiles, unfile, cancel.
    const choice = await confirmModal({
      title: t("profile.deleteFolderTitle", { f }),
      message: [
        count > 0
          ? t(count === 1 ? "profile.deleteFolderAskOne" : "profile.deleteFolderAskMany", {
              n: count,
              all: t("profile.all"),
            })
          : t("profile.deleteFolderEmpty", { f }),
        note,
      ].filter(Boolean).join(" "),
      buttons:
        count > 0
          ? [
              { label: t("common.cancel"), value: "cancel" },
              { label: t("profile.keepProfiles"), value: "keep" },
              { label: t("profile.deleteProfiles"), value: "delete", danger: true },
            ]
          : [
              { label: t("common.cancel"), value: "cancel" },
              { label: t("common.delete"), value: "keep", danger: true },
            ],
    });
    if (choice == null || choice === "cancel") return;
    const alsoDelete = choice === "delete";
    try {
      const n = await folderDelete(f, alsoDelete);
      // The folder lives in two places: profile tags (cleared by folder_delete)
      // and the localStorage registry of empty folders. Drop it from the
      // registry too, otherwise the tab lingers after every profile is gone.
      get().forgetFolder(f);
      if (get().folder === f) set({ folder: "all" });
      get().reload();
      toast.ok(
        alsoDelete
          ? t(n === 1 ? "profile.deletedFolderOne" : "profile.deletedFolderMany", { f, n })
          : t(n === 1 ? "profile.removedFolderOne" : "profile.removedFolderMany", { f, n }),
      );
    } catch (e) { toast.err(safeUiError(e)); }
  },

  createFromTemplate: async (tplId) => {
    try {
      const meta = await profileCreateFromTemplate(tplId);
      set({ templatePickerOpen: false });
      get().reload();
      toast.ok(t("profile.profileCreatedNamed", { name: meta.name }));
      // Auto-open the new profile in the editor.
      const stored = await profileGet(meta.id);
      set({ draft: fromStored(stored), expanded: meta.id });
    } catch (e) { toast.err(safeUiError(e)); }
  },

  syncGroup: null,

  bulkLaunchSynced: async () => {
    const ids = [...get().selected];
    if (ids.length < 2) return;
    // Per launch, not fixed: two fleets must not share session files.
    const group = `fleet-${Date.now().toString(36)}`;
    try {
      const name = await syncLaunch(ids, group);
      set({ syncGroup: name });
      get().clearSelected();
      toast.ok(t("profile.synchronisingProfiles", { n: ids.length }));
    } catch (e) {
      toast.err(safeUiError(e));
    }
  },

  bulkLaunch: async () => {
    const ids = [...get().selected];
    const n = ids.filter((id) => !get().running[id]).length;
    // More than a page of the table: one stray click would open them all.
    if (n > 20 && (await confirmModal({
      title: t("profile.launchProfiles"),
      message: t("profile.launchAskMany", { n }),
    })) !== true) return;
    const failures: string[] = [];
    const run = ++bulkRun;
    for (const id of ids) {
      if (run !== bulkRun) break;
      // An unticked row calls off its own launch.
      if (get().running[id] || get().startBusy.has(id) || !get().selected.has(id)) continue;
      set({ startBusy: new Set([...get().startBusy, id]) });
      try { await launch(id); }
      catch (e) {
        // Cancelled, or running already: the poll had not seen that browser yet.
        if (!/launch\.cancelled|profile\.stopRunningBrowser/.test(String(e))) failures.push(safeUiError(e));
      } finally {
        const busy = new Set(get().startBusy);
        busy.delete(id);
        set({ startBusy: busy });
      }
    }
    // Rows ticked while this ran stay ticked.
    if (run === bulkRun) {
      set({ selected: new Set([...get().selected].filter((id) => !ids.includes(id))) });
    }
    // Silence here means a user who selected ten profiles and got three
    // browsers has no idea the other seven failed, or why.
    if (failures.length) {
      toast.err(
        failures.length === 1
          ? t("profile.couldNotStartOne", { err: failures[0] })
          : t("profile.couldNotStartMany", { n: failures.length, err: failures[0] }),
      );
    }
  },

  bulkStop: async () => {
    const failures: string[] = [];
    const ids = get().selected;
    get().clearSelected();
    for (const id of ids) {
      try {
        if (get().startBusy.has(id)) await launchCancel(id);
        await processKill(id);
      }
      catch (e) { failures.push(safeUiError(e)); }
    }
    if (failures.length) {
      toast.err(
        failures.length === 1
          ? t("profile.couldNotStopOne", { err: failures[0] })
          : t("profile.couldNotStopMany", { n: failures.length, err: failures[0] }),
      );
    }
  },

  bulkDelete: async () => {
    const ids = [...get().selected];
    if (ids.length === 0) return;
    if ((await confirmModal({
      title: t("profile.deleteProfiles"),
      message: t(ids.length === 1 ? "profile.trashAskOne" : "profile.trashAskMany", { n: ids.length }),
      danger: true,
    })) !== true) return;
    for (const id of ids) {
      try { await profileDelete(id); } catch (e) { toast.err(safeUiError(e)); }
    }
    get().clearSelected();
    get().reload();
    storeBus.emit("profiles");
    toast.ok(t("profile.movedToTrashN", { n: ids.length }));
  },

  // Dump selected profile FingerprintConfigs as a JSON array to clipboard.
  bulkExport: async () => {
    const ids = [...get().selected];
    if (ids.length === 0) return;
    try {
      const payloads = await Promise.all(ids.map((id) => profileGet(id)));
      await clip.write(JSON.stringify(payloads, null, 2));
      toast.ok(t("common.copiedNToClipboard", { n: payloads.length }));
    } catch (e) { toast.err(safeUiError(e)); }
  },

  // Paste profile JSON from clipboard → fresh profiles.
  bulkImport: async () => {
    try {
      const text = await clip.read();
      if (!text.trim()) { toast.err(t("profile.clipboardIsEmpty")); return; }
      const data = JSON.parse(text);
      const arr = Array.isArray(data) ? data : [data];
      const n = await profileImport(arr);
      get().reload();
      toast.ok(t(n === 1 ? "profile.importedProfileOne" : "profile.importedProfileMany", { n }));
    } catch (e) { toast.err(t("profile.importFailed") + safeUiError(e)); }
  },
}));

let painted: { from: unknown[]; rows: ProfileMeta[] } | null = null;

/// The rows the table paints, in its order. Remembered until something they come
/// from changes, so a range covers exactly the rows on screen: the "Time" order
/// depends on the clock and would come out different at the click.
export function visibleProfiles(s: ProfileStore): ProfileMeta[] {
  const from = [s.profiles, s.proxies, s.search, s.folder, s.filters, s.running, s.sort];
  if (!painted || from.some((x, i) => x !== painted!.from[i])) {
    const rows = applyProfileFilters(s.profiles, s.proxies, s.search, s.folder, s.filters, s.running);
    painted = { from, rows: sortProfiles(rows, s.sort, s.proxies, s.running) };
  }
  return painted.rows;
}

/// Pinned profiles stay on top whatever the column, and a profile with nothing
/// in the column goes last in both directions.
function sortProfiles(
  profiles: ProfileMeta[],
  sort: ProfileSort | null,
  proxies: ProxyEntry[],
  running: Record<string, number>,
): ProfileMeta[] {
  if (!sort) return profiles;
  const byId = new Map(proxies.map((p) => [p.id, p]));
  const now = Date.now();
  const value = (p: ProfileMeta): string | number | null => {
    switch (sort.key) {
      case "name": return p.name;
      case "notes": return p.notes;
      case "proxy": return byId.get(p.proxy_id ?? "")?.host ?? null;
      case "status": return running[p.id] ? 1 : 2;
      case "time": return p.total_runtime_ms + (running[p.id] ? now - running[p.id] : 0) || null;
      case "lastRun": return p.last_launched_at;
    }
  };
  return sortRows(profiles, value, sort.desc, (p) => p.pinned);
}

function applyProfileFilters(
  profiles: ProfileMeta[],
  proxies: ProxyEntry[],
  search: string,
  folder: string,
  filters: ProfileFilters,
  running: Record<string, number> = {},
): ProfileMeta[] {
  const q = fold(search.trim());
  const byId = new Map(proxies.map((p) => [p.id, p]));
  return profiles.filter((p) => {
    if (folder !== "all" && p.folder !== folder) return false;
    const tags = p.tags;
    if (q && !fold(p.name).includes(q) && !fold(p.notes).includes(q)
      && !tags.some((x) => fold(x).includes(q))) return false;
    if (filters.tag && !tags.some((x) => sameTag(x, filters.tag))) return false;
    if (filters.proxy === "bound" && !p.proxy_id) return false;
    if (filters.proxy === "direct" && p.proxy_id) return false;
    if (filters.country) {
      const cc = p.proxy_id ? byId.get(p.proxy_id)?.country ?? "" : "";
      if (cc.toUpperCase() !== filters.country.toUpperCase()) return false;
    }
    if (filters.status !== "all") {
      const isRunning = !!running[p.id];
      if ((filters.status === "running") !== isRunning) return false;
    }
    return true;
  });
}

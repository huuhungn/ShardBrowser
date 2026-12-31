import { create } from "zustand";
import { toast } from "../../../shared/lib/toast";
import { confirmModal } from "../../../shared/lib/confirm";
import {
  automationDelete,
  automationLastRuns,
  automationList,
  automationRun,
  automationSave,
} from "../model/api";
import type { Block, LastRun, Project, RunReport } from "../model/types";
import { t } from "../../../shared/i18n";
import { safeUiError } from "../../../shared/lib/utils";

let seq = 0;

/** Ids only have to be unique inside one project, and the backend keeps them. */
export const newBlockId = () => `b${Date.now().toString(36)}${(seq++).toString(36)}`;

export const emptyBlock = (kind = "navigate"): Block => ({
  id: newBlockId(),
  kind,
  label: "",
  params: {},
  enabled: true,
  x: 0,
  y: 0,
  on_done: "next",
  secrets: [],
  // Stopping is the safe default: a run that carries on past a failed click
  // types into whatever page happens to be in front of it.
  on_fail: "stop",
});

export const emptyProject = (): Project => ({
  id: "",
  name: "",
  notes: "",
  blocks: [],
  run: { threads: 1, loops: 1, hours: 0, profiles: [], start: "" },
  created_at: 0,
  updated_at: 0,
});

/** One profile of a run over a folder or a tag. */
export type BatchRow = {
  id: string;
  name: string;
  state: "waiting" | "running" | "ok" | "failed";
  error?: string;
};

export type AutomationStore = {
  status: "idle" | "loading" | "ready" | "error";
  items: Project[];
  /** Project open in the editor, or null. Edited in place, saved on demand. */
  editing: Project | null;
  search: string;

  /** Profile id the run bar targets. */
  runProfile: string;
  /** True while a run is in flight; the run button stays disabled. */
  running: boolean;
  /** The last run's report, shown under the editor. */
  lastRun: RunReport | null;
  /** The run over many profiles, kept after it ends; null when there was none. */
  batch: BatchRow[] | null;
  /** The project `batch` ran. */
  batchOf: string;
  /** Asked to stop: the profile that runs now is the last one. */
  batchStopping: boolean;
  /** Scheduled runs, by project id. */
  lastRuns: Record<string, LastRun>;

  init: () => Promise<void>;
  reload: () => Promise<void>;
  setEditing: (p: Project | null) => void;
  patchEditing: (patch: Partial<Project>) => void;
  setSearch: (q: string) => void;
  setRunProfile: (id: string) => void;
  save: (p: Project) => Promise<void>;
  remove: (p: Project) => Promise<void>;
  run: (p: Project) => Promise<void>;
  /** Run `p` in each of `profiles`, one after the other. `again` keeps the
   *  other rows of the last batch beside them. */
  runMany: (p: Project, profiles: { id: string; name: string }[], again?: boolean) => Promise<void>;
  stopBatch: () => void;
};

export const useAutomation = create<AutomationStore>((set, get) => ({
  status: "idle",
  items: [],
  editing: null,
  search: "",
  runProfile: "",
  running: false,
  lastRun: null,
  batch: null,
  batchOf: "",
  batchStopping: false,
  lastRuns: {},

  init: async () => {
    if (get().status === "loading") return;
    // Changes made while the page was closed reached the disk only.
    if (get().status === "ready") return get().reload();
    set({ status: "loading" });
    try {
      const [items, lastRuns] = await Promise.all([automationList(), automationLastRuns()]);
      set({ items, lastRuns, status: "ready" });
    } catch (e) {
      set({ status: "error" });
      toast.err(safeUiError(e));
    }
  },
  reload: async () => {
    try {
      const [items, lastRuns] = await Promise.all([automationList(), automationLastRuns()]);
      set({ items, lastRuns });
    }
    catch (e) { toast.err(safeUiError(e)); }
  },
  setEditing: (editing) => set({ editing, lastRun: null }),
  patchEditing: (patch) => {
    const current = get().editing;
    if (current) set({ editing: { ...current, ...patch } });
  },
  setSearch: (search) => set({ search }),
  setRunProfile: (runProfile) => set({ runProfile }),

  save: async (p) => {
    try {
      const saved = await automationSave(p);
      // Keep the editor open on the saved copy: the backend assigns the id
      // and timestamps, and editing a stale copy would overwrite them.
      set({ editing: saved });
      await get().reload();
      toast.ok(p.id ? t("automation.projectSaved") : t("automation.projectCreated"));
    } catch (e) {
      toast.err(safeUiError(e));
    }
  },

  remove: async (p) => {
    const ok = await confirmModal({
      title: t("automation.deleteProject"),
      message: t("automation.deleteProjectAsk", { name: p.name || t("automation.thisProject") }),
      buttons: [
        { label: t("common.cancel"), value: false },
        { label: t("common.delete"), value: true, danger: true },
      ],
    });
    if (!ok) return;
    try {
      await automationDelete(p.id);
      if (get().editing?.id === p.id) set({ editing: null, lastRun: null });
      await get().reload();
      toast.ok(t("automation.projectDeleted"));
    } catch (e) {
      toast.err(safeUiError(e));
    }
  },

  run: async (p) => {
    const profileId = get().runProfile;
    if (!profileId) {
      toast.err(t("automation.pickAProfileFirst"));
      return;
    }
    if (!p.id) {
      toast.err(t("automation.saveTheProjectBeforeRunningIt"));
      return;
    }
    set({ running: true, lastRun: null, batch: null });
    try {
      const report = await automationRun(p.id, profileId);
      set({ lastRun: report });
      // A run that ends early is not a success, even though the call returned.
      if (report.ok) toast.ok(t("automation.runFinishedMs", { ms: report.ms }));
      else toast.err(report.stopped_because || t("automation.runFailed"));
    } catch (e) {
      toast.err(safeUiError(e));
    } finally {
      set({ running: false });
    }
  },

  runMany: async (p, profiles, again = false) => {
    if (get().running) return;
    if (!p.id) {
      toast.err(t("automation.saveTheProjectBeforeRunningIt"));
      return;
    }
    if (profiles.length === 0) {
      toast.err(t("automation.batch.empty"));
      return;
    }
    const ids = new Set(profiles.map((x) => x.id));
    const kept = again ? (get().batch ?? []).filter((r) => !ids.has(r.id)) : [];
    set({
      running: true,
      batchStopping: false,
      batchOf: p.id,
      lastRun: null,
      batch: [...kept, ...profiles.map((x) => ({ id: x.id, name: x.name, state: "waiting" as const }))],
    });
    const mark = (id: string, patch: Partial<BatchRow>) =>
      set({ batch: (get().batch ?? []).map((r) => (r.id === id ? { ...r, ...patch } : r)) });
    for (const { id } of profiles) {
      if (get().batchStopping) break;
      mark(id, { state: "running" });
      try {
        const report = await automationRun(p.id, id, true);
        // The last one: an earlier try of a step may have failed and recovered.
        const bad = report.steps.filter((s) => s.outcome === "failed" && s.error).pop();
        mark(id, report.ok
          ? { state: "ok" }
          : { state: "failed", error: safeUiError(bad?.error || report.stopped_because || t("automation.runFailed")) });
      } catch (e) {
        mark(id, { state: "failed", error: safeUiError(e) });
      }
    }
    const rows = get().batch ?? [];
    const bad = rows.filter((r) => r.state === "failed").length;
    const summary = t("automation.batch.summary", { ok: rows.filter((r) => r.state === "ok").length, bad });
    if (bad) toast.err(summary);
    else toast.ok(summary);
    set({ running: false, batchStopping: false });
  },
  stopBatch: () => set({ batchStopping: true }),
}));

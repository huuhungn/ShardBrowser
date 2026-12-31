import { invoke } from "@tauri-apps/api/core";
import type { LastRun, Project, RunReport } from "./types";

export const automationList = () => invoke<Project[]>("automation_list");
export const automationGet = (id: string) => invoke<Project>("automation_get", { id });
export const automationSave = (project: Project) =>
  invoke<Project>("automation_save", { project });
export const automationDelete = (id: string) => invoke("automation_delete", { id });

/** The last scheduled run of each project since the launcher opened. */
export const automationLastRuns = () =>
  invoke<Record<string, LastRun>>("automation_last_runs");

/**
 * Run a saved project; the launcher opens the profile when it is closed, and
 * with `closeAfter` closes the browser it opened.
 */
export const automationRun = (
  projectId: string,
  profileId: string,
  closeAfter = false,
  variables: Record<string, string> = {},
) => invoke<RunReport>("automation_run", { projectId, profileId, variables, closeAfter });

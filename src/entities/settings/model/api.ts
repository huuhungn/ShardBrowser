import { invoke } from "@tauri-apps/api/core";
import type { Settings, ApiInfo, BackupSchedule, DataRootInfo, StartupStatus, McpStatus, ClaudeMcpStatus, CodexMcpStatus, HermesMcpStatus } from "./types";

export const settingsGet = () => invoke<Settings>("settings_get");
/** Why settings.json could not be read; null while it reads fine. */
export const settingsLoadError = () => invoke<string | null>("settings_load_error");
export const settingsSave = (value: Settings) => invoke("settings_save", { value });
export const apiInfo = () => invoke<ApiInfo>("api_info");
export const apiRegenerateToken = () => invoke<ApiInfo>("api_regenerate_token");
/** `backup` is where files the download replaced were saved, or null. */
export const mcpDownload = (dir: string) =>
  invoke<{ path: string; backup: string | null }>("mcp_download", { dir });
/** Adopts an MCP server already on disk instead of downloading a second copy. */
export const mcpSetPath = (dir: string) => invoke<McpStatus>("mcp_set_path", { dir });

export const startupStatus = () => invoke<StartupStatus>("startup_status");
export const startupReregister = () => invoke<StartupStatus>("startup_reregister");
export const mcpStatus = () => invoke<McpStatus>("mcp_status");
export const claudeMcpStatus = () => invoke<ClaudeMcpStatus>("claude_mcp_status");
export const codexMcpStatus = () => invoke<CodexMcpStatus>("codex_mcp_status");
export const hermesMcpStatus = () => invoke<HermesMcpStatus>("hermes_mcp_status");

export const dataRootGet = () => invoke<DataRootInfo>("data_root_get");
/** Moves the data; progress arrives as `data-migration` events. */
export const dataRootMigrate = (path: string) => invoke<number>("data_root_migrate", { path });

export const backupScheduleGet = () => invoke<BackupSchedule>("backup_schedule_get");
/** `passphrase: null` keeps the one there is. */
export const backupScheduleSet = (
  change: Pick<BackupSchedule, "enabled" | "folder" | "at" | "days" | "keep"> & { passphrase: string | null },
) => invoke<BackupSchedule>("backup_schedule_set", { change });
export const backupScheduleRunNow = () => invoke<void>("backup_schedule_run_now");

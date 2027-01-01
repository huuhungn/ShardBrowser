import { invoke } from "@tauri-apps/api/core";
import type { ProfileMeta } from "./types";

export const profileList = () => invoke<ProfileMeta[]>("profile_list");
export const profileGet = (id: string) => invoke<any>("profile_get", { id });
export const profileSave = (payload: any) => invoke<ProfileMeta>("profile_save", { payload });
/// Rejects names the profile directory cannot hold, before anything persists.
export const profileValidateName = (name: string, id?: string | null) =>
  invoke<string>("profile_validate_name", { name, id: id || null });
export const profileDelete = (id: string) => invoke("profile_delete", { id });
export const profileClone = (id: string) => invoke<ProfileMeta>("profile_clone", { id });
export type CloneTarget = { name: string; proxy_id: string | null };
/** All names are checked first: a taken one creates nothing. */
export const profileCloneMany = (id: string, targets: CloneTarget[]) => invoke<number>("profile_clone_many", { id, targets });
export const profileSetPin = (id: string, pinned: boolean) => invoke("profile_set_pin", { id, pinned });
export const profileSetFolder = (id: string, folder: string) => invoke("profile_set_folder", { id, folder });
/** Returns the tags as stored: trimmed, deduplicated, spelled like existing tags. */
export const profileSetTags = (id: string, tags: string[]) => invoke<string[]>("profile_set_tags", { id, tags });
/** Put one library extension on a profile or take it off. */
export const profileSetExtension = (id: string, extension: string, on: boolean) =>
  invoke("profile_set_extension", { id, extension, on });
export const profileBindProxy = (profileId: string, proxyId: string | null) => invoke("profile_bind_proxy", { profileId, proxyId });
export const profileImport = (payloads: any[]) => invoke<number>("profile_import", { payloads });
export const profileCreateFromTemplate = (templateId: string) => invoke<ProfileMeta>("profile_create_from_template", { templateId });
export type CdpInfo = { port: number; http_url: string; ws_url: string | null };
export type DevtoolsTarget = { devtools_frontend_url: string | null };
export type DevtoolsContext = {
  cdp: CdpInfo;
  targets: DevtoolsTarget[];
  current: DevtoolsTarget | null;
};

export const processList = () =>
  invoke<{ profile_id: string; pid: number; uptime_ms: number; cdp?: CdpInfo }[]>("process_list");
export const devtoolsContext = (profileId: string) =>
  invoke<DevtoolsContext>("devtools_context", { profileId });
/** Raises the profile's current page — used to surface a verification prompt. */
export const devtoolsActivate = (profileId: string) =>
  invoke<DevtoolsTarget>("devtools_activate", { profileId });
/** What a running profile's window shows; `stamp` names a picture, so an unchanged one is not sent twice. */
export type LiveView =
  | { state: "picture"; stamp: string; url: string }
  | { state: "same" | "minimized" | "noWindow" };
export const profileLiveView = (profileId: string, seen: string | null) =>
  invoke<LiveView>("profile_live_view", { profileId, seen });
/** Brings a running profile's window to the front; false when it has none. */
export const profileShowWindow = (profileId: string) => invoke<boolean>("profile_show_window", { profileId });
export const processKill = (profileId: string) => invoke<boolean>("process_kill", { profileId });
/** `allowRealIp` lets this one launch through when the proxy exits from this computer's own IP. */
export const launch = (profileId: string, allowRealIp = false) =>
  invoke<number>("launch", { profileId, allowRealIp });
/** Turn the real-IP check of a proxied profile on or off; on is the default. */
export const profileSetLeakCheck = (id: string, enabled: boolean) =>
  invoke<void>("profile_set_leak_check", { id, enabled });
export type LocationWarning = { profile_id: string; name: string; from: string; to: string };
/** The proxy-location warnings the backend queued, each handed out once. */
export const locationWarningsTake = () => invoke<LocationWarning[]>("location_warnings_take");
/** The window gained focus: the backend looks at running profiles not seen for two minutes. */
export const locationRecheck = () => invoke<void>("location_recheck");
/** shardbrowser://open links the backend queued: a profile id or name each, null if malformed. */
export const openLinkTake = () => invoke<(string | null)[]>("open_link_take");
/** Stop a launch that has not started its browser yet. */
export const launchCancel = (profileId: string) => invoke("launch_cancel", { profileId });

/** A group of profiles that mirror each other's input. Returns the group name. */
export const syncLaunch = (profileIds: string[], group?: string) =>
  invoke<string>("sync_launch", { profileIds, group });

export type SyncMember = { profile: string; excluded: boolean; driving: boolean };
export type SyncStatus = { group: string; members: SyncMember[]; paused: boolean };
export type SyncLayout = "row" | "grid" | "cascade";

export const syncStatus = (group: string) => invoke<SyncStatus>("sync_status", { group });
export const syncSetPaused = (group: string, paused: boolean) =>
  invoke<void>("sync_set_paused", { group, paused });
export const syncArrange = (group: string, layout: SyncLayout) =>
  invoke<void>("sync_arrange", { group, layout });
export const syncStop = (group: string) => invoke<void>("sync_stop", { group });
export const syncSetExcluded = (group: string, profile: string, excluded: boolean) =>
  invoke<void>("sync_set_excluded", { group, profile, excluded });
export const syncClosePanel = () => invoke<void>("sync_close_panel");

export type HelperField = { kind: string; select: boolean; x: number; y: number };
export type HelperReport = { fields: HelperField[] } | null;

export const helperProfiles = () => invoke<string[]>("helper_profiles");
export const helperFields = (profile: string) => invoke<HelperReport>("helper_fields", { profile });
/** Returns how many windows were told to fill — the whole group, when in one. */
export const helperFill = (profile: string) => invoke<number>("helper_fill", { profile });
export const helperShow = (profile: string) => invoke<void>("helper_show", { profile });
export const helperClose = () => invoke<void>("helper_close");
/** The operator closed the panel — a refusal about this page only. */
export const helperDismiss = (profile: string) => invoke<void>("helper_dismiss", { profile });
export const folderDelete = (folder: string, deleteProfiles: boolean) => invoke<number>("folder_delete", { folder, deleteProfiles });
export const cookiesExportToFile = (profileId: string, path: string) => invoke<number>("cookies_export_to_file", { profileId, path });
export type CookieImportReport = {
  imported: number;
  format: string;
  /** `position` is a 1-based line (cookies.txt) or array index (JSON). */
  skipped: { position: number; reason: string }[];
};
export const cookiesImport = (profileId: string, text: string) => invoke<CookieImportReport>("cookies_import", { profileId, text });
export const enrichPicksForPreset = (presetId: string) => invoke<{ hardware_concurrency?: number; device_memory?: number; platform_version?: string }>("enrich_picks_for_preset", { presetId });
export const hostPlatform = () => invoke<string>("host_platform");

export type BackupResult = { file_bytes: number; sha256: string };

export const profileBackupCreate = (profileId: string, destPath: string, passphrase: string) =>
  invoke<BackupResult>("profile_backup_create", { profileId, destPath, passphrase });
/** Validates the container before a passphrase is asked for. */
export const profileBackupInspect = (srcPath: string) =>
  invoke<unknown>("profile_backup_inspect", { srcPath });
export const profileBackupRestore = (profileId: string, srcPath: string, passphrase: string) =>
  invoke<number>("profile_backup_restore", { profileId, srcPath, passphrase });
/** Makes a profile out of a backup; answers its name. */
export const profileBackupRestoreNew = (srcPath: string, passphrase: string) =>
  invoke<string>("profile_backup_restore_new", { srcPath, passphrase });

export type TwoFactorCode = {
  code: string;
  /** Seconds each code lasts. */
  period: number;
  left_ms: number;
  /** Who it signs in to, when the secret came from a QR code's address. */
  label: string;
};
/** Profiles that keep a two-factor secret. */
export const twoFactorProfiles = () => invoke<string[]>("two_factor_profiles");
export const twoFactorSet = (id: string, secret: string) =>
  invoke<TwoFactorCode>("two_factor_set", { id, secret });
export const twoFactorCode = (id: string) => invoke<TwoFactorCode>("two_factor_code", { id });
export const twoFactorRemove = (id: string) => invoke<void>("two_factor_remove", { id });

export type ProfileFileRow = {
  row: number;
  name: string;
  folder: string;
  tags: string[];
  notes: string;
  /** `socks5://host:port` without the login; null = no proxy. */
  proxy: string | null;
  cookies: number;
  two_factor: boolean;
  errors: string[];
  warnings: string[];
  /** Chosen from the start. */
  ticked: boolean;
};
export type ProfileFilePreview = { digest: string; unused: string[]; rows: ProfileFileRow[] };
export type ProfileFileReport = { created: number; failed: { row: number; name: string; error: string }[] };
/// Reads a CSV; writes nothing.
export const profileFilePreview = (path: string) => invoke<ProfileFilePreview>("profile_file_preview", { path });
export const profileFileImport = (path: string, digest: string, rows: number[]) =>
  invoke<ProfileFileReport>("profile_file_import", { path, digest, rows });

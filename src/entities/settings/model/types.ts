
/** The translate function, taken as an argument so a label is built when it
 *  is drawn rather than when this module is first imported. */
type Tr = (key: string, vars?: Record<string, string | number>) => string;

export type Settings = {
  browser_path: string | null;
  theme: string;
  geo_checker?: string | null;
  screen_resolution_mode?: string | null;
  api_enabled?: boolean;
  api_port?: number;
  /** Shard Helper: offer to fill forms a generated identity fits. */
  helper_enabled?: boolean;
  /** Start ShardX when the user signs in. */
  launch_at_login?: boolean;
  /** Start hidden in the tray rather than showing the window. */
  start_minimized?: boolean;
  /** Send-only: tells the backend this save carries the two startup fields
   *  above on purpose. Without it a save keeps what the login entry already is. */
  startup_fields_present?: boolean;
  /** Which field kinds it reacts to. Empty means all of them. */
  helper_triggers?: string[];
  /** Profile's camera is ShardX's rather than the machine's. */
  camera_enabled?: boolean;
  show_profile_name?: boolean;
  /** Start browser windows with the engine's lean switch: less memory per window. */
  lean_windows?: boolean;
  /** Hide to the tray on close instead of quitting. */
  minimize_to_tray?: boolean;
  /** Appended to every launch, one per line. Applied last, so a repeat wins. */
  extra_args?: string;
  /** Saved proxy the Launcher's own requests go through; empty or null = direct. */
  launcher_proxy_id?: string | null;
};

/** Where profiles, user-data, extensions and the trash live. */
/** Automatic backups, without their passphrase. */
export type BackupSchedule = {
  enabled: boolean;
  folder: string;
  /** Local time, `HH:MM`. */
  at: string;
  /** 0 = Sunday … 6 = Saturday; empty means every day. */
  days: number[];
  /** How many backups of one profile stay. */
  keep: number;
  has_passphrase: boolean;
  running: boolean;
  /** Why no profile at all can be backed up. */
  problem: string | null;
  /** Profiles that wait for their browser to close. */
  waiting: number;
  backed_up: number;
  /** When the newest backup was made, in unix seconds. */
  last_at: number | null;
  failed: { name: string; error: string }[];
};

export type DataRootInfo = {
  path: string;
  /** False while the data still sits in the config dir. */
  custom: boolean;
  migrating: boolean;
};

/** Progress of a data-root move, as `data-migration` events carry it. */
export type MigrationProgress = {
  phase: "scan" | "copy" | "verify" | "cleanup" | "done";
  done: number;
  total: number;
  percent: number;
  current: string;
};

/** The kinds the engine publishes, and what they are called to a person. */
export const helperKinds = (t: Tr): { value: string; label: string }[] => [
  { value: "first_name",  label: t("helper.firstName") },
  { value: "last_name",   label: t("helper.lastName") },
  { value: "full_name",   label: t("helper.fullName") },
  { value: "email",       label: t("helper.email") },
  { value: "username",    label: t("helper.username") },
  { value: "phone",       label: t("helper.phone") },
  { value: "country",     label: t("helper.country") },
  { value: "city",        label: t("helper.city") },
  { value: "postal_code", label: t("helper.postcode") },
  { value: "street",      label: t("helper.address") },
  { value: "birth_date",  label: t("helper.dateOfBirth") },
  { value: "birth_day",   label: t("helper.birthDay") },
  { value: "birth_month", label: t("helper.birthMonth") },
  { value: "birth_year",  label: t("helper.birthYear") },
  { value: "gender",      label: t("helper.gender") },
];

export type ApiInfo = {
  enabled: boolean;
  port: number;
  base_url: string;
  token: string;
  /** Where the API actually bound, which can differ from the requested port. */
  runtime_base_url?: string | null;
  /** Set when the listener failed to bind, so readiness can say why. */
  error?: string | null;
  /** The saved enable/port differ from what the running listener is bound to. */
  restart_required?: boolean;
};

/** Whether the OS runs the Launcher at sign-in for the current user. */
export type StartupStatus = {
  registered: boolean;
  /** What the saved settings ask for; differs from `registered` when the entry
   *  was disabled or removed in the OS's own startup list. */
  configured?: boolean;
  scope: string | null;
  detail: string | null;
};

/** Readiness of the on-demand MCP stdio server. */
export type McpStatus = {
  path: string | null;
  installed: boolean;
  files_downloaded: boolean;
  version: string | null;
  version_current: boolean;
  required_version: string | null;
  api_reachable: boolean;
  ready: boolean;
  state: "not_downloaded" | "update_available" | "api_unavailable" | "ready" | "missing";
  message: string | null;
};

/** Fields shared by every per-client MCP registration reader. */
type ClientMcpStatus = {
  available: boolean;
  registered: boolean;
  ready: boolean;
  index_path: string | null;
  expected_index_path: string | null;
  path_matches: boolean | null;
  api: string | null;
  expected_api: string;
  api_matches: boolean | null;
  token_in_config: boolean;
  /** The `claude mcp`/`codex`/`hermes` scope the entry lives in, when known, so
   *  a repair can remove it from the right scope. Null until parsed. */
  scope?: string | null;
  message: string;
  issues: string[];
};

/** How Claude Code registered this Launcher's MCP server, if at all. */
export type ClaudeMcpStatus = ClientMcpStatus & {
  state:
    | "registered"
    | "needs_repair"
    | "disabled"
    | "unsupported_transport"
    | "not_registered"
    | "claude_not_found"
    | "timeout"
    | "error";
};

/** How Codex registered this Launcher's MCP server, if at all. */
export type CodexMcpStatus = ClientMcpStatus & {
  state:
    | "registered"
    | "needs_repair"
    | "disabled"
    | "unsupported_transport"
    | "not_registered"
    | "codex_not_found"
    | "timeout"
    | "error";
};

/** How Hermes registered this Launcher's MCP server, if at all. */
export type HermesMcpStatus = ClientMcpStatus & {
  state:
    | "registered"
    | "needs_repair"
    | "disabled"
    | "not_registered"
    | "hermes_not_found"
    | "timeout"
    | "unavailable";
};

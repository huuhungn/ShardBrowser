import { emit } from "@tauri-apps/api/event";
import { mockIPC, mockWindows } from "@tauri-apps/api/mocks";
import type { InvokeArgs } from "@tauri-apps/api/core";

type Profile = {
  id: string;
  name: string;
  notes: string;
  proxy_id: string | null;
  last_launched_at: string | null;
  created_at: string | null;
  pinned: boolean;
  folder: string;
  total_runtime_ms: number;
  tags: string[];
  leak_check: boolean;
  extensions?: string[];
  last_launch?: LastLaunch;
  exit?: { ip: string; country: string };
  shared_exit_key?: string;
};

type LastLaunch = {
  resolved_at: string;
  source: string;
  proxy_id: string;
  timezone: string;
  locale: string;
  icu_locale: string;
  languages: string[];
  voices: string[];
  latitude: number | null;
  longitude: number | null;
  exit_ip: string;
  exit_country: string;
};

type Proxy = {
  id: string;
  name: string;
  kind: "socks5" | "http" | "https";
  host: string;
  port: number;
  username: string;
  password: string;
  country: string;
  notes: string;
  via?: string;
};

const params = new URLSearchParams(location.search);
const scenario = params.get("e2e") ?? "default";
const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));
// "slow-launch": a launch that sits in Starting until it is cancelled, the way
// one behind a slow proxy does.
let cancelPendingLaunch: (() => void) | null = null;

const fixtureProfiles: Profile[] = [
  {
    id: "profile-alpha",
    name: "VN Automation 001 - No Proxy",
    notes: "sanitized fixture",
    proxy_id: "proxy-us",
    last_launched_at: "2026-07-01T00:00:00Z",
    created_at: "2026-06-01T00:00:00Z",
    pinned: true,
    folder: "QA",
    total_runtime_ms: 120_000,
    tags: [],
    leak_check: true,
  },
  {
    id: "profile-beta",
    name: "Beta Research",
    notes: "keyboard regression target",
    proxy_id: null,
    last_launched_at: null,
    created_at: "2026-06-02T00:00:00Z",
    pinned: false,
    folder: "",
    total_runtime_ms: 0,
    tags: [],
    leak_check: true,
  },
];

// "proxy-ux": what the launcher shows once launches and proxy tests have
// happened. Alpha (auto fields) and Gamma (fixed fields) leave from one IP;
// Beta has no proxy.
const SHARED_EXIT = "198.51.100.7";
const launched = (over: Partial<LastLaunch>): LastLaunch => ({
  resolved_at: "@1767225600",
  source: "proxy-live",
  proxy_id: "proxy-us",
  timezone: "Pacific/Honolulu",
  locale: "en-US",
  icu_locale: "en-US",
  languages: ["en-US", "en"],
  voices: ["Microsoft Zira - English (United States)"],
  latitude: 21.31,
  longitude: -157.86,
  exit_ip: SHARED_EXIT,
  exit_country: "US",
  ...over,
});
const proxyUxProfiles: Profile[] = [
  {
    ...fixtureProfiles[0],
    last_launch: launched({}),
    exit: { ip: SHARED_EXIT, country: "US" },
    shared_exit_key: SHARED_EXIT,
  },
  fixtureProfiles[1],
  {
    ...fixtureProfiles[0],
    id: "profile-gamma",
    name: "Gamma Fixed Locale",
    pinned: false,
    proxy_id: "proxy-hma",
    last_launch: launched({
      proxy_id: "proxy-hma", timezone: "Europe/Berlin", locale: "de-DE", icu_locale: "de-DE",
      languages: ["de-DE", "de"], exit_country: "DE", latitude: null, longitude: null,
      voices: [], source: "cached-snapshot",
    }),
    exit: { ip: SHARED_EXIT, country: "DE" },
    shared_exit_key: SHARED_EXIT,
  },
];
// What the editor reads back for each profile: Alpha leaves everything on
// auto, Gamma fixes timezone and language to values the launch did not use.
const storedLocale: Record<string, { timezone: string; language: string }> = {
  "profile-gamma": { timezone: "Europe/Warsaw", language: "pl-PL" },
};
// "real-data": what a library looks like after a year of use: many folders and
// a profile whose proxy has been deleted.
const realDataProfiles: Profile[] = [
  { ...fixtureProfiles[0], id: "real-lost", name: "Lost Proxy", proxy_id: "proxy-deleted", folder: "", pinned: false },
  ...Array.from({ length: 24 }, (_, i): Profile => ({
    ...fixtureProfiles[1], id: `real-${i}`, name: `Shop ${i + 1}`, folder: `Client ${i + 1}`,
  })),
];
// "many-profiles": a big library, for paging, selecting all of it and speed.
const manyProfiles: Profile[] = Array.from({ length: 1_000 }, (_, i): Profile => ({
  ...fixtureProfiles[1], id: `many-${i}`, name: `Store ${i + 1}`, folder: i % 4 ? "Main" : "Spare",
}));
const profiles = scenario === "profiles-empty" ? []
  : scenario === "real-data" ? realDataProfiles
  : scenario === "many-profiles" ? manyProfiles
  : scenario === "proxy-ux" ? proxyUxProfiles
  : scenario === "proxy-chain" ? [{ ...fixtureProfiles[0], proxy_id: "exit-tokyo" }, fixtureProfiles[1]]
    : fixtureProfiles;

// Tags behave like the launcher's: names on each profile, colors on the side,
// kept in sessionStorage so a reload shows what was saved.
type TagState = { byProfile: Record<string, string[]>; colors: Record<string, string> };
const TAGS_KEY = "e2e-tags";
const tagState: TagState = JSON.parse(sessionStorage.getItem(TAGS_KEY) ?? '{"byProfile":{},"colors":{}}');
const saveTags = () => sessionStorage.setItem(TAGS_KEY, JSON.stringify(tagState));
const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase();
const clean = (name: string) => [...name.trim().replace(/\s+/g, " ")].slice(0, 32).join("").trimEnd();
for (const profile of profiles) profile.tags = tagState.byProfile[profile.id] ?? [];
function setProfileTags(id: string, tags: string[]) {
  const known = [...profiles.flatMap((p) => p.tags), ...Object.keys(tagState.colors)];
  const out: string[] = [];
  for (const raw of tags) {
    const name = clean(raw);
    if (!name || out.some((x) => same(x, name))) continue;
    out.push(known.find((k) => same(k, name)) ?? name);
  }
  const profile = profiles.find((p) => p.id === id);
  if (profile) profile.tags = out;
  tagState.byProfile[id] = out;
  saveTags();
  return out;
}
function takeColor(name: string) {
  const key = Object.keys(tagState.colors).find((k) => same(k, name));
  if (!key) return undefined;
  const color = tagState.colors[key];
  delete tagState.colors[key];
  return color;
}
function listTags() {
  const out: { name: string; color: string | null; count: number }[] = [];
  for (const name of profiles.flatMap((p) => p.tags)) {
    const hit = out.find((x) => same(x.name, name));
    if (hit) hit.count += 1;
    else out.push({ name, color: null, count: 1 });
  }
  for (const name of Object.keys(tagState.colors)) {
    if (!out.some((x) => same(x.name, name))) out.push({ name, color: null, count: 0 });
  }
  for (const x of out) {
    x.color = Object.entries(tagState.colors).find(([k]) => same(k, x.name))?.[1] ?? null;
  }
  return out.sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
}

// "proxy-picks": saved proxies in the states the new-profile quick picks rank.
const pickProxy = (id: string, name: string): Proxy => ({
  id, name, kind: "socks5", host: `${id}.example`, port: 1080,
  username: "", password: "", country: "DE", notes: "",
});
// "proxy-twins": entries that are one connection. Alpha is bound to proxy-us.
const twinProxies: Proxy[] = [
  pickProxy("proxy-us", "Bound"),
  { ...pickProxy("proxy-us", "Bound over HTTP"), id: "twin-bound", kind: "http" },
  pickProxy("free", "Free"),
  { ...pickProxy("FREE", "Free again"), id: "twin-free" },
  { ...pickProxy("free", "Free, other session"), id: "free-session", password: "session-2" },
];
const picksProxies: Proxy[] = [
  pickProxy("pick-dead", "Dead Proxy"),
  pickProxy("pick-new-1", "Untested One"),
  pickProxy("pick-new-2", "Untested Two"),
  pickProxy("pick-ok-1", "Good One"),
  pickProxy("pick-ok-2", "Good Two"),
  pickProxy("pick-ok-3", "Good Three"),
];

// "proxy-chain": two proxies go through "First Hop", one through a deleted proxy.
const chainProxies: Proxy[] = [
  pickProxy("plain", "Plain"),
  pickProxy("first-hop", "First Hop"),
  { ...pickProxy("exit-tokyo", "Exit Tokyo"), via: "first-hop" },
  { ...pickProxy("exit-paris", "Exit Paris"), via: "first-hop" },
  { ...pickProxy("orphan", "Orphan"), via: "proxy-deleted" },
];

const proxies: Proxy[] = scenario === "proxies-empty" ? [] : scenario === "proxy-chain" ? chainProxies : scenario === "proxy-picks" ? picksProxies : scenario === "proxy-twins" ? twinProxies : [
  {
    id: "proxy-us",
    name: "US Sanitize 1",
    kind: "socks5",
    host: "203.0.113.10",
    port: 1080,
    username: "",
    password: "",
    country: "US",
    notes: "RFC 5737 test-net address",
  },
  ...(scenario === "proxy-ux" ? [{
    id: "proxy-hma",
    name: "HMA Germany",
    kind: "socks5" as const,
    host: "203.0.113.20",
    port: 1081,
    username: "",
    password: "",
    country: "DE",
    notes: "",
  }] : []),
];

// "proxy-ux": the latest test of each proxy, the way proxy_latest_tests returns it.
const testedSnapshot = (ip: string, country_code: string, country: string, city: string) => ({
  first_seen: "@1767225000", last_seen: "@1767225600", ip, country_code, country, region: "",
  city, isp: "Fixture ISP", timezone: "", latitude: 0, longitude: 0, tcp_ms: 40, udp_ms: 55,
  udp_error: null, provider: "fixture", status: "working", attempts: 1,
});
const proxySnapshots: Record<string, ReturnType<typeof testedSnapshot>> = scenario === "proxy-ux" ? {
  "proxy-us": testedSnapshot("203.0.113.10", "US", "United States", "New York"),
  "proxy-hma": testedSnapshot(SHARED_EXIT, "DE", "Germany", "Frankfurt"),
} : scenario === "proxy-picks" ? {
  "pick-dead": { ...testedSnapshot("", "", "", ""), tcp_ms: null as unknown as number, status: "failed" },
  "pick-ok-1": testedSnapshot("203.0.113.1", "DE", "Germany", "Berlin"),
  "pick-ok-2": testedSnapshot("203.0.113.2", "DE", "Germany", "Berlin"),
  "pick-ok-3": testedSnapshot("203.0.113.3", "DE", "Germany", "Berlin"),
} : {};

// Survives a page reload, as the launcher's settings file does.
const SETTINGS_KEY = "e2e-settings";
const settings = {
  browser_path: null,
  theme: "dark",
  geo_checker: "ipwho.is",
  screen_resolution_mode: "fingerprint",
  minimize_to_tray: true,
  launch_at_login: scenario === "startup-disabled-by-os",
  start_minimized: true,
  lean_windows: false,
  api_enabled: true,
  api_port: 40325,
  mcp_path: "C:\\Users\\Example\\ShardX-MCP",
  // "launcher-proxy-gone": the saved choice points at a proxy that was deleted.
  // "launcher-proxy-list-error": it points at a live one, but the list fails to load.
  launcher_proxy_id: scenario === "launcher-proxy-gone" ? "proxy-deleted"
    : scenario === "launcher-proxy-list-error" ? "proxy-us" : null,
  ...JSON.parse(sessionStorage.getItem(SETTINGS_KEY) ?? "{}"),
};
const persistSettings = () => sessionStorage.setItem(SETTINGS_KEY, JSON.stringify(settings));
let loginEntryRestored = false;
const startupStatus = () => ({
  supported: true,
  configured: settings.launch_at_login,
  // "startup-disabled-by-os": the login entry was switched off in Task Manager,
  // and only an explicit re-register brings it back.
  registered: settings.launch_at_login && (scenario !== "startup-disabled-by-os" || loginEntryRestored),
  matches_configuration: true,
  start_minimized: settings.start_minimized,
  launched_for_autostart: false,
  api_enabled: settings.api_enabled,
  api_mode: "launcher_embedded",
  mcp_mode: "client_spawned",
});

// "fingerprints": a library where two of three cards claim a GPU this machine lacks.
const fingerprints = scenario === "fingerprints" ? [
  { id: "fp-mac", label: "Mac M2 Air", platform: "macOS", chrome: "131", gpu: "Apple M2", tag_color: "", builtin: false, payload: {} },
  { id: "fp-win", label: "Win RTX 3060", platform: "Windows", chrome: "131", gpu: "NVIDIA GeForce RTX 3060", tag_color: "", builtin: false, payload: {} },
  { id: "fp-ref", label: "Windows reference", platform: "Windows", chrome: "130", gpu: "Intel UHD 620", tag_color: "", builtin: true, payload: {} },
] : [];
const mismatch = (profile_renderer: string) =>
  ({ compatible: false, missing_webgl1: ["WEBGL_compressed_texture_astc"], missing_webgl2: [], missing_webgpu: [], profile_renderer });

// The E2E suite runs the production build, so each one-shot fixture fails once.
// "bookmarks": a stored list the page can save back to and delete from, as the launcher's is.
type Bookmark = { id: string; title: string; url: string; folder: string };
const bookmarks: Bookmark[] = scenario === "bookmarks" ? [
  { id: "bm-1", title: "Ads Manager", url: "https://ads.example.com", folder: "" },
  { id: "bm-2", title: "Shop one", url: "https://shop-one.example.com", folder: "QA" },
  { id: "bm-3", title: "Shop two", url: "https://shop-two.example.com", folder: "QA" },
  { id: "bm-4", title: "Docs", url: "https://docs.example.com", folder: "" },
] : [];

let runtimeFailures = scenario === "runtime-error-once" ? 1 : 0;
let runtimeInstallFailures = scenario === "runtime-install-error-once" ? 1 : 0;
let runtimeNeedsInstall = scenario === "runtime-install-error-once";
let profileFailures = scenario === "profile-error-once" ? 1 : 0;
let profileListsInFlight = 0;
let maxProfileListsInFlight = 0;
let proxyListCalls = 0;
let proxyListsInFlight = 0;
let maxProxyListsInFlight = 0;

// __e2eOpenLinks: what the backend queued for open_link_take, set by a test.
// __e2eStartedElsewhere: profiles a test starts behind the UI's back.
// __e2eExtensions: the extension library of a test.
type E2EWindow = Window & {
  __resolveUpdateCheck?: () => void;
  __e2eOpenLinks?: (string | null)[];
  __e2eStartedElsewhere?: string[];
  __e2eLiveViews?: Record<string, { state: string; stamp?: string; url?: string }>;
  __e2eExtensions?: { id: string; name: string; store_id: string; version: string; everywhere: boolean; folders?: string[] }[];
  /** Library id → what the store has; `asks_for` makes the update wait for a yes. */
  __e2eExtensionUpdates?: Record<string, { version: string; asks_for?: object }>;
  __e2eMarket?: { id: string; name: string }[];
  /** Store icon address → data URL. */
  __e2eMarketIcons?: Record<string, string>;
  __e2eLocationWarnings?: { profile_id: string; name: string; from: string; to: string }[];
};

function updateInfo() {
  // "later": published while the launcher is open.
  const available = params.get("update") === "later"
    ? count("UpdateChecks") > 1
    : params.get("update") !== "none";
  return {
    current: "0.1.29",
    latest: available ? "v0.1.29" : null,
    update_available: available,
    release_url: "https://github.com/huuhungn/ShardBrowser/releases/tag/v0.1.29",
    notes: "Sanitized update fixture.",
    pub_date: "2026-07-18T00:00:00Z",
  };
}

type MockUpdateChannel = {
  onmessage?: (event: unknown) => void;
};

let automationIds = 0;
const automations: { id: string }[] = [];
let backups = {
  enabled: false, folder: "", at: "03:00", days: [] as number[], keep: 7, has_passphrase: false,
  running: false, problem: null as string | null, waiting: 0, backed_up: 0, last_at: null as number | null,
  failed: [] as { name: string; error: string }[],
};
const twoFactor = new Map<string, string>();
const twoFactorNow = (id: string) => {
  if (!twoFactor.has(id)) throw "[[shardx:twoFactor.notSet]]";
  return { code: "287082", period: 30, left_ms: 21_000, label: "ACME: ops@example.com" };
};


function updateChannel(payload?: InvokeArgs) {
  return (payload as { onEvent?: MockUpdateChannel } | undefined)?.onEvent;
}

function count(name: string): number {
  const key = `e2e${name}`;
  const current = Number(document.documentElement.dataset[key] ?? 0) + 1;
  document.documentElement.dataset[key] = String(current);
  return current;
}

function mcpStatus() {
  // "mcp-not-downloaded": no server folder yet, so the card offers the download.
  if (scenario === "mcp-not-downloaded") {
    return {
      path: null,
      installed: false,
      files_downloaded: false,
      version: null,
      version_current: false,
      required_version: "0.1.29",
      api_reachable: true,
      ready: false,
      state: "not_downloaded",
      message: "MCP server not downloaded.",
    };
  }
  // "mcp-outdated": the folder holds the previous release's server.
  if (scenario === "mcp-outdated") {
    return {
      path: settings.mcp_path,
      installed: true,
      files_downloaded: true,
      version: "0.1.28",
      version_current: false,
      required_version: "0.1.29",
      api_reachable: true,
      ready: false,
      state: "update_available",
      message: "MCP files are v0.1.28; download/repair them for Launcher v0.1.29.",
    };
  }
  return {
    path: settings.mcp_path,
    installed: true,
    files_downloaded: true,
    version: "0.1.29",
    version_current: true,
    required_version: "0.1.29",
    api_reachable: true,
    ready: true,
    state: "ready",
    message: "MCP fixture ready.",
  };
}

mockWindows("main");
localStorage.setItem("shardx-star-prompt", "done");
if (scenario === "folder-empty") {
  localStorage.setItem("shardx-folders", JSON.stringify(["Empty QA"]));
}

let createdProfiles = 0;

// "slow-loads": the status reads the Settings page makes on open answer late,
// so the cards fill in (and grow) after the first paint.
const SLOW_READS = new Set(["settings_get", "startup_status", "mcp_status", "claude_mcp_status", "hermes_mcp_status", "api_info"]);

mockIPC(async (cmd: string, payload?: InvokeArgs) => {
  // "status-errors": the startup and MCP status reads fail.
  if (scenario === "status-errors" && (cmd === "startup_status" || cmd === "mcp_status")) {
    throw new Error("fixture status read failed");
  }
  if (scenario === "slow-loads" && SLOW_READS.has(cmd)) await new Promise((r) => setTimeout(r, 600));
  if (
    (cmd.startsWith("plugin:") || cmd.startsWith("tauri:"))
    && cmd !== "plugin:dialog|open" && cmd !== "plugin:dialog|save"
  ) {
    return null;
  }
  switch (cmd) {
    case "host_platform":
      return "windows";
    case "runtime_status":
      count("RuntimeChecks");
      if (runtimeFailures-- > 0) throw new Error("fixture runtime check failed");
      return {
        installed: !runtimeNeedsInstall,
        binary_path: "C:\\Program Files\\ShardX\\browser.exe",
        installed_browser_etag: "fixture",
        remote_browser_etag: "fixture",
        update_available: false,
        fingerprints_installed: !runtimeNeedsInstall,
        spec: { browser: { key: "chromium", label: "Chromium" }, widevine: null },
      };
    case "runtime_install":
      if (runtimeInstallFailures-- > 0) throw new Error("fixture runtime install failed");
      runtimeNeedsInstall = false;
      return null;
    case "profile_list": {
      count("ProfileLists");
      profileListsInFlight += 1;
      maxProfileListsInFlight = Math.max(maxProfileListsInFlight, profileListsInFlight);
      document.documentElement.dataset.e2eMaxProfileListsInFlight = String(maxProfileListsInFlight);
      try {
        if (Number(params.get("profilesDelay") ?? 0) > 0) await wait(Number(params.get("profilesDelay")));
        if (profileFailures-- > 0) throw new Error("fixture profile list failed");
        // A copy, as from the backend: a later change must not reach the page by itself.
        return structuredClone(profiles.map((p) => ({ ...p, extensions: p.extensions ?? [] })));
      } finally {
        profileListsInFlight -= 1;
      }
    }
    case "proxy_list": {
      proxyListCalls += 1;
      proxyListsInFlight += 1;
      maxProxyListsInFlight = Math.max(maxProxyListsInFlight, proxyListsInFlight);
      document.documentElement.dataset.e2eMaxProxyListsInFlight = String(maxProxyListsInFlight);
      try {
        if (Number(params.get("proxiesDelay") ?? 0) > 0) await wait(Number(params.get("proxiesDelay")));
        if ((scenario === "proxy-error-once" && proxyListCalls === 2) || (scenario === "launcher-proxy-list-error" && proxyListCalls >= 2)) {
          throw new Error("fixture proxy list failed");
        }
        // A copy, as from the backend, so the page sees a saved or deleted proxy.
        return [...proxies];
      } finally {
        proxyListsInFlight -= 1;
      }
    }
    case "process_list":
      return [
        ...(profiles.some((profile) => profile.id === "profile-beta") ? ["profile-beta"] : []),
        ...((window as E2EWindow).__e2eStartedElsewhere ?? []),
      ].map((profile_id) => ({
        profile_id,
        pid: 4242,
        cdp: {
          port: 9222,
          http_url: "http://127.0.0.1:9222",
          web_socket_debugger_url: "ws://127.0.0.1:9222/devtools/browser/fixture",
        },
        uptime_ms: 5_000,
      }));
    case "fingerprint_list":
      return fingerprints;
    case "gpu_caps":
      if (scenario !== "fingerprints") throw new Error(`Unhandled E2E command: ${cmd}`);
      return { renderer: "Fixture GPU", vendor: "Fixture", webgl1: [], webgl2: [], webgpu: null, engine_version: "fixture" };
    case "gpu_caps_compat":
      if (scenario !== "fingerprints") throw new Error(`Unhandled E2E command: ${cmd}`);
      return {
        "fp-mac": mismatch("Apple M2"),
        "fp-win": mismatch("NVIDIA GeForce RTX 3060"),
        "fp-ref": { compatible: true, missing_webgl1: [], missing_webgl2: [], missing_webgpu: [], profile_renderer: "Intel UHD 620" },
      };
    case "profile_get": {
      if (scenario === "profile-gone") throw new Error("fixture profile is gone");
      const id = (payload as { id?: string } | undefined)?.id;
      const profile = profiles.find((entry) => entry.id === id) ?? fixtureProfiles[0];
      return {
        _meta: {
          id: profile.id,
          proxy_id: profile.proxy_id,
          gpu_preset_id: "",
        },
        name: profile.name,
        notes: profile.notes,
        timezone: storedLocale[profile.id]?.timezone ?? "auto",
        navigator: {
          user_agent: "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/148.0.0.0 Safari/537.36",
          hardware_concurrency: 8,
          device_memory: 16,
          language: storedLocale[profile.id]?.language ?? "auto",
        },
        custom_fonts: {
          mode: "append",
          dirs: ["C:\\Fixture\\Fonts"],
          names: ["Fixture Sans"],
          random_count: 1,
        },
      };
    }
    case "profile_save": {
      count("ProfileSaves");
      const stored = (payload as { payload?: Record<string, unknown> } | undefined)?.payload ?? {};
      document.documentElement.dataset.e2eSavedCustomFonts = JSON.stringify(stored.custom_fonts ?? null);
      const meta = (stored._meta ?? {}) as { id?: string; proxy_id?: string | null };
      document.documentElement.dataset.e2eSavedLocale = JSON.stringify({
        proxy_id: meta.proxy_id ?? null,
        timezone: stored.timezone ?? null,
        language: (stored.navigator as { language?: string } | undefined)?.language ?? null,
        geolocation: stored.geolocation ?? null,
      });
      // As prepare_profile_name_for_save: no two profiles share a name, case aside.
      if (typeof stored.name === "string" && profiles.some((p) => p.id !== meta.id && same(p.name, stored.name as string))) {
        throw new Error(`[[shardx:profile.nameTaken|name=${stored.name}]]`);
      }
      const saved = {
        ...fixtureProfiles[0],
        id: meta.id || `profile-created-${++createdProfiles}`,
        name: typeof stored.name === "string" ? stored.name : "untitled",
        notes: typeof stored.notes === "string" ? stored.notes : "",
        proxy_id: meta.proxy_id ?? null,
      };
      // A new profile is listed from now on, as the launcher's would be.
      if (!meta.id) {
        profiles.push({
          ...saved, pinned: false, folder: "", tags: [], leak_check: true,
        });
      }
      return saved;
    }
    case "profile_clone_many": {
      const { id, targets } = payload as { id: string; targets: { name: string; proxy_id: string | null }[] };
      if (targets.some((c) => profiles.some((p) => same(p.name, c.name)))) throw new Error("fixture name taken");
      const source = profiles.find((p) => p.id === id)!;
      for (const c of targets) profiles.push({ ...source, ...c, id: `profile-created-${++createdProfiles}`, pinned: false });
      document.documentElement.dataset.e2eCopies = JSON.stringify(targets);
      return targets.length;
    }
    case "profile_file_preview": {
      const row = (n: number, name: string, more = {}) => ({
        row: n, name, folder: "", tags: [], notes: "", proxy: null, cookies: 0, two_factor: false,
        errors: [], warnings: [], ticked: true, ...more,
      });
      const rows = [
        row(2, "Shop One", { folder: "QA", tags: ["shop"], notes: "first", proxy: "http://203.0.113.1:80", cookies: 2, two_factor: true }),
        row(3, "Shop Two", { ticked: false, warnings: ["[[shardx:profileImport.cookiesUnreadable]]", "[[shardx:profileImport.realIp]]"] }),
        row(4, "A very long profile name ".repeat(5).trim(), { ticked: false, errors: ["[[shardx:profileImport.proxyTypeUnsupported]]"] }),
        row(5, "Shop Four", { proxy: "socks5://203.0.113.4:1080", warnings: ["[[shardx:profileImport.proxyTypeTaken|type=SOCKS5]]"] }),
      ];
      while (scenario === "profile-file-large" && rows.length < 1000) rows.push(row(rows.length + 2, `Row ${rows.length + 2}`));
      return { digest: "fixture", unused: ["password", "ua"], rows };
    }
    case "profile_file_import": {
      const { digest, rows } = payload as { digest: string; rows: number[] };
      document.documentElement.dataset.e2eFileRows = JSON.stringify(rows);
      if (digest !== "fixture") throw new Error("[[shardx:profileImport.fileChanged]]");
      await emit("profile-import", 1);
      await wait(Number(params.get("importDelay") ?? 0));
      const made = rows.filter((n) => n !== 5);
      for (const n of made) profiles.push({ ...profiles[0], id: `profile-created-${++createdProfiles}`, name: `Imported ${n}`, pinned: false });
      return {
        created: made.length,
        failed: rows.includes(5) ? [{ row: 5, name: "Shop Four", error: "[[shardx:profileImport.rowFailed]]" }] : [],
      };
    }
    case "profile_delete": {
      count("ProfileDeletes");
      const at = profiles.findIndex((p) => p.id === (payload as { id?: string } | undefined)?.id);
      if (at >= 0) profiles.splice(at, 1);
      return null;
    }
    case "profile_validate_name": {
      count("ProfileNameValidations");
      const name = (payload as { name?: string } | undefined)?.name ?? "";
      const normalized = name.trimStart();
      if (!normalized || /[\x00-\x1f\x7f/\\<>:"|?*]/.test(normalized) || /[.\s]$/.test(normalized)) {
        throw new Error("Invalid profile name");
      }
      return normalized;
    }
    case "profile_bind_proxy": {
      const { profileId, proxyId } = payload as { profileId: string; proxyId: string | null };
      const data = document.documentElement.dataset;
      data.e2eBinds = JSON.stringify([...JSON.parse(data.e2eBinds ?? "[]"), [profileId, proxyId]]);
      return null;
    }
    case "proxy_full_test": {
      // "proxy-test-error": the backend itself fails (not a proxy that tested badly).
      if (scenario === "proxy-test-error") throw new Error("fixture proxy test failed");
      // A fresh test lands on a new address, so the row has to show the new one.
      const entry = (payload as { entry: Proxy }).entry;
      const fresh = testedSnapshot("203.0.113.55", "US", "United States", "Chicago");
      proxySnapshots[entry.id] = fresh;
      return fresh;
    }
    // Only `host:port` lines; the real formats are the backend's own tests.
    case "proxy_bulk_parse": {
      const lines = (payload as { text: string }).text.split("\n").map((l) => /^([\w.-]+):(\d+)$/.exec(l.trim()));
      return [lines.flatMap((m) => m ? [{ ...pickProxy("", m[1]), host: m[1], port: Number(m[2]) }] : []), []];
    }
    case "proxy_add":
    case "proxy_save": {
      const { entry } = payload as { entry: Proxy };
      const copy = cmd === "proxy_add" && proxies.find((p) =>
        p.host === entry.host && p.port === entry.port && p.username === entry.username && p.password === entry.password);
      if (copy) return copy;
      const saved = { ...entry, id: entry.id || "proxy-new" };
      const at = proxies.findIndex((p) => p.id === saved.id);
      if (at < 0) proxies.push(saved); else proxies[at] = saved;
      document.documentElement.dataset.e2eSavedProxy = JSON.stringify(saved);
      return saved;
    }
    case "proxy_delete": {
      const at = proxies.findIndex((p) => p.id === (payload as { id: string }).id);
      if (at >= 0) proxies.splice(at, 1);
      return null;
    }
    case "proxy_latest_tests":
      return { ...proxySnapshots };
    case "settings_get":
      return { ...settings };
    case "settings_load_error":
      return null;
    // The backend's rules, not the form's: a save that does not carry the startup
    // fields keeps the login registration, and the MCP folder is never the form's.
    case "settings_save": {
      const { startup_fields_present, ...value } =
        (payload as { value: typeof settings & { startup_fields_present?: boolean } }).value;
      const owned = {
        mcp_path: settings.mcp_path,
        ...(startup_fields_present
          ? {}
          : { launch_at_login: settings.launch_at_login, start_minimized: settings.start_minimized }),
      };
      Object.assign(settings, value, owned);
      persistSettings();
      return null;
    }
    case "startup_status":
      return startupStatus();
    // The same call as the REST PUT /startup: registers the entry again.
    case "startup_reregister":
      loginEntryRestored = true;
      return startupStatus();
    // A test changing the settings file behind the page, as the REST API does.
    case "e2e_settings_patch":
      Object.assign(settings, payload);
      persistSettings();
      return null;
    case "api_info":
      return {
        enabled: true,
        port: settings.api_port,
        base_url: "http://127.0.0.1:40325",
        token: "fixture-token-redacted",
        running: true,
        runtime_enabled: true,
        runtime_port: 40325,
        runtime_base_url: "http://127.0.0.1:40325",
        error: null,
        // The listener keeps the port it started on until the app restarts.
        restart_required: settings.api_port !== 40325,
      };
    case "mcp_status":
      return mcpStatus();
    // "mcp-download-backup": the update replaced files that differed, and saved them.
    case "mcp_download": {
      const dir = String((payload as { dir?: string })?.dir ?? "");
      return { path: dir, backup: scenario === "mcp-download-backup" ? `${dir}\\.shardx-backup-1765700000` : null };
    }
    // Directory pickers are native; the suite drives the value the operator
    // would have chosen so the adopt path stays exercisable headlessly.
    case "plugin:dialog|open":
      if (JSON.stringify(payload ?? {}).includes("shxrecovery")) return "C:\\Users\\Example\\a.shxrecovery";
      if (JSON.stringify(payload ?? {}).includes("shxbak")) return "E:\\Backups\\Shop.shxbak";
      if (JSON.stringify(payload ?? {}).includes("csv")) return "C:\\Users\\Example\\shops.csv";
      return scenario === "mcp-adopt-cancelled"
        ? null
        : "C:\\Users\\Example\\Existing-MCP";
    // Adopting a folder must move the reported path, otherwise the operator
    // cannot tell an adopted server from a freshly downloaded one.
    case "mcp_set_path": {
      const dir = String((payload as { dir?: string })?.dir ?? "");
      if (scenario === "mcp-adopt-invalid") {
        throw new Error("No MCP server found in that folder");
      }
      settings.mcp_path = dir;
      persistSettings();
      return mcpStatus();
    }
    // Raising a page only makes sense for a live profile; the failure path is
    // what the UI must surface, so keep it reachable from a scenario.
    case "devtools_activate": {
      if (scenario === "verification-activate-fails") {
        throw new Error("No active page to raise");
      }
      return null;
    }
    case "claude_mcp_status":
      count("ClaudeStatus");
      if (scenario === "claude-needs-repair") {
        return {
          available: true,
          registered: true,
          enabled: false,
          transport_type: "stdio",
          command: "C:\\Users\\Example\\Old-ShardX-MCP\\shardx-mcp.exe",
          index_path: "C:\\Users\\Example\\Old-ShardX-MCP\\shardx-mcp.exe",
          expected_index_path: "C:\\Users\\Example\\ShardX-MCP\\shardx-mcp.exe",
          path_matches: false,
          api: "http://127.0.0.1:40326",
          expected_api: "http://127.0.0.1:40325",
          api_matches: false,
          token_in_config: false,
          scope: "local",
          ready: false,
          state: "needs_repair",
          message: "Claude Code MCP fixture needs repair.",
          issues: ["Path and API do not match the selected Launcher settings."],
        };
      }
      if (scenario === "claude-not-registered") {
        return {
          available: true,
          registered: false,
          enabled: false,
          transport_type: null,
          command: null,
          index_path: null,
          expected_index_path: "C:\\Users\\Example\\ShardX-MCP\\shardx-mcp.exe",
          path_matches: null,
          api: null,
          expected_api: "http://127.0.0.1:40325",
          api_matches: null,
          token_in_config: false,
          scope: null,
          ready: false,
          state: "not_registered",
          message: "Claude Code MCP fixture is not registered.",
          issues: ["shardbrowser is not registered with Claude Code"],
        };
      }
      return {
        available: true,
        registered: true,
        enabled: true,
        transport_type: "stdio",
        command: "C:\\Users\\Example\\ShardX-MCP\\shardx-mcp.exe",
        index_path: "C:\\Users\\Example\\ShardX-MCP\\shardx-mcp.exe",
        expected_index_path: "C:\\Users\\Example\\ShardX-MCP\\shardx-mcp.exe",
        path_matches: true,
        api: "http://127.0.0.1:40325",
        expected_api: "http://127.0.0.1:40325",
        api_matches: true,
        token_in_config: false,
        scope: "user",
        ready: true,
        state: "registered",
        message: "Claude Code MCP fixture ready.",
        issues: [],
      };
    case "codex_mcp_status":
      count("CodexStatus");
      // "codex-absent": Codex is not installed; its row folds into one line.
      if (scenario === "codex-absent") {
        return {
          available: false,
          registered: false,
          enabled: false,
          transport_type: null,
          command: null,
          index_path: null,
          expected_index_path: "C:\\Users\\Example\\ShardX-MCP\\shardx-mcp.exe",
          path_matches: null,
          api: null,
          expected_api: "http://127.0.0.1:40325",
          api_matches: null,
          token_in_config: false,
          ready: false,
          state: "codex_not_found",
          message: "The Codex CLI was not found on PATH.",
          issues: ["codex command not found"],
        };
      }
      if (scenario === "codex-needs-repair") {
        return {
          available: true,
          registered: true,
          enabled: false,
          transport_type: "stdio",
          command: "C:\\Users\\Example\\Old-ShardX-MCP\\shardx-mcp.exe",
          index_path: "C:\\Users\\Example\\Old-ShardX-MCP\\shardx-mcp.exe",
          expected_index_path: "C:\\Users\\Example\\ShardX-MCP\\shardx-mcp.exe",
          path_matches: false,
          api: "http://127.0.0.1:40326",
          expected_api: "http://127.0.0.1:40325",
          api_matches: false,
          token_in_config: false,
          ready: false,
          state: "needs_repair",
          message: "Codex MCP fixture needs repair.",
          issues: ["Path and API do not match the selected Launcher settings."],
        };
      }
      return {
        available: true,
        registered: true,
        enabled: true,
        transport_type: "stdio",
        command: "C:\\Users\\Example\\ShardX-MCP\\shardx-mcp.exe",
        index_path: "C:\\Users\\Example\\ShardX-MCP\\shardx-mcp.exe",
        expected_index_path: "C:\\Users\\Example\\ShardX-MCP\\shardx-mcp.exe",
        path_matches: true,
        api: "http://127.0.0.1:40325",
        expected_api: "http://127.0.0.1:40325",
        api_matches: true,
        token_in_config: false,
        ready: true,
        state: "registered",
        message: "Codex MCP fixture ready.",
        issues: [],
      };
    case "hermes_mcp_status":
      count("HermesStatus");
      if (scenario === "hermes-not-registered") {
        return {
          available: true,
          registered: false,
          enabled: false,
          index_path: null,
          expected_index_path: "C:\\Users\\Example\\ShardX-MCP\\shardx-mcp.exe",
          path_matches: null,
          api: null,
          expected_api: "http://127.0.0.1:40325",
          api_matches: null,
          token_in_config: false,
          ready: false,
          state: "not_registered",
          message: "Hermes MCP fixture is not registered.",
          issues: ["shardbrowser is not registered with Hermes"],
        };
      }
      return {
        available: true,
        registered: true,
        enabled: true,
        index_path: "C:\\Users\\Example\\ShardX-MCP\\shardx-mcp.exe",
        expected_index_path: "C:\\Users\\Example\\ShardX-MCP\\shardx-mcp.exe",
        path_matches: true,
        api: "http://127.0.0.1:40325",
        expected_api: "http://127.0.0.1:40325",
        api_matches: true,
        token_in_config: false,
        ready: true,
        state: "registered",
        message: "Hermes MCP fixture ready.",
        issues: [],
      };
    case "launcher_update_check":
      if (params.get("updateHold") === "1") {
        document.documentElement.dataset.e2eUpdateCheckPending = "true";
        await new Promise<void>((resolve) => {
          (window as E2EWindow).__resolveUpdateCheck = resolve;
        });
        delete (window as E2EWindow).__resolveUpdateCheck;
        document.documentElement.dataset.e2eUpdateCheckPending = "false";
      }
      if (Number(params.get("updateDelay") ?? 0) > 0) await wait(Number(params.get("updateDelay")));
      if (params.get("update") === "offline-first" && count("UpdateChecks") === 1) throw new Error("fixture offline");
      if (params.get("update") === "check-error") throw new Error("fixture update check failed");
      return updateInfo();
    case "launcher_update_download": {
      count("UpdateDownloads");
      const stepDelay = Number(params.get("updateDownloadStepDelay") ?? 120);
      updateChannel(payload)?.onmessage?.({ event: "started", data: { content_length: 1_000 } });
      await wait(stepDelay);
      updateChannel(payload)?.onmessage?.({ event: "progress", data: { chunk_length: 400 } });
      await wait(stepDelay);
      updateChannel(payload)?.onmessage?.({ event: "progress", data: { chunk_length: 600 } });
      if (params.get("update") === "invalid-signature") {
        throw new Error("Updater signature verification failed");
      }
      updateChannel(payload)?.onmessage?.({ event: "finished" });
      return null;
    }
    case "launcher_update_install":
      count("UpdateInstalls");
      return null;
    case "launcher_update_restart":
      count("RestartRequests");
      return null;
    case "open_link_take":
      return (window as E2EWindow).__e2eOpenLinks?.splice(0) ?? [];
    case "launch": {
      count("Launches");
      // "exit-ip": the proxy exits from the computer's own address, so a launch is
      // refused until the operator chooses; the one-launch override gets through.
      if (scenario === "exit-ip") {
        const { profileId, allowRealIp } = payload as { profileId: string; allowRealIp?: boolean };
        if (allowRealIp) count("RealIpLaunches");
        else if (profiles.find((p) => p.id === profileId)?.leak_check !== false) {
          throw new Error("[[shardx:launch.exitIpIsRealIp|ip=203.0.113.9]]");
        }
        return 4242;
      }
      if (scenario === "many-profiles") {
        await wait(150);
        return 4242;
      }
      if (scenario === "slow-launch") {
        await new Promise<void>((resolve) => { cancelPendingLaunch = resolve; });
        throw new Error("launch.cancelled");
      }
      throw new Error("fixture browser launch failed");
    }
    case "profile_set_leak_check": {
      const { id, enabled } = payload as { id: string; enabled: boolean };
      const profile = profiles.find((p) => p.id === id);
      if (profile) profile.leak_check = enabled;
      return null;
    }
    case "location_warnings_take":
      return (window as E2EWindow).__e2eLocationWarnings?.splice(0) ?? [];
    case "location_recheck":
      count("LocationRechecks");
      return null;
    case "profile_live_view": {
      count("LiveViews");
      const { profileId, seen } = payload as { profileId: string; seen: string | null };
      const view = (window as E2EWindow).__e2eLiveViews?.[profileId];
      if (view) return view.state === "picture" && view.stamp === seen ? { state: "same" } : view;
      const page = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 480 300"><rect width="480" height="300" fill="#fff"/><rect width="480" height="44" fill="#dfe3ea"/><rect x="60" y="14" width="360" height="18" rx="9" fill="#fff"/><rect x="40" y="76" width="220" height="22" rx="4" fill="#27314a"/><rect x="40" y="116" width="400" height="10" rx="4" fill="#c5cbd6"/><rect x="40" y="136" width="340" height="10" rx="4" fill="#c5cbd6"/><rect x="40" y="170" width="120" height="90" rx="8" fill="#6c7cff"/><rect x="180" y="170" width="120" height="90" rx="8" fill="#27c08a"/><rect x="320" y="170" width="120" height="90" rx="8" fill="#ffb44a"/></svg>`;
      return seen === "1" ? { state: "same" } : { state: "picture", stamp: "1", url: `data:image/svg+xml;base64,${btoa(page)}` };
    }
    case "profile_show_window":
      document.documentElement.dataset.e2eShownWindow = (payload as { profileId: string }).profileId;
      return true;
    case "process_kill":
      return false; // no child: the fixture's launches never leave a browser behind
    case "launch_cancel":
      cancelPendingLaunch?.();
      return null;
    case "profile_set_tags": {
      const { id, tags } = payload as { id: string; tags: string[] };
      return setProfileTags(id, tags);
    }
    case "tags_list":
      return listTags();
    case "tag_recolor": {
      const { name, color } = payload as { name: string; color: string | null };
      const spelled = listTags().find((x) => same(x.name, name))?.name ?? clean(name);
      takeColor(spelled);
      if (color) tagState.colors[spelled] = color;
      saveTags();
      return null;
    }
    case "tag_rename":
    case "tag_delete": {
      const { old, new: renamed, name } = payload as { old?: string; new?: string; name?: string };
      const target = old ?? name ?? "";
      let n = 0;
      for (const profile of profiles) {
        if (!profile.tags.some((x) => same(x, target))) continue;
        n += 1;
        const next = profile.tags.flatMap((x) => (same(x, target) ? (renamed ? [renamed] : []) : [x]));
        setProfileTags(profile.id, next);
      }
      const color = takeColor(target);
      if (renamed && color) tagState.colors[clean(renamed)] = color;
      saveTags();
      return n;
    }
    case "ps_get_key":
      return "";
    case "clipboard_write":
      // Expose the copied text so a test can assert what a Copy button wrote.
      document.documentElement.dataset.e2eClipboard = String((payload as { text?: string })?.text ?? "");
      return null;
    case "clipboard_read":
      return "";

    // v2 list endpoints: empty is a valid, uninteresting fixture state.
    case "bookmark_list":
      return [...bookmarks];
    case "bookmark_delete": {
      count("BookmarkDeletes");
      const at = bookmarks.findIndex((b) => b.id === (payload as { id?: string } | undefined)?.id);
      if (at >= 0) bookmarks.splice(at, 1);
      return null;
    }
    case "bookmark_save": {
      count("BookmarkSaves");
      const entry = (payload as { entry: Bookmark }).entry;
      const at = bookmarks.findIndex((b) => b.id === entry.id);
      if (at >= 0) bookmarks[at] = entry; else bookmarks.push(entry);
      return entry;
    }
    case "automation_list":
      return automations;
    case "automation_last_runs":
      return Object.fromEntries(automations.map((a) => [a.id, { at: 1_766_628_000, ok: false, error: "[[shardx:runner.profileBusy]]" }]));
    case "automation_run": {
      const { profileId, closeAfter } = payload as { profileId: string; closeAfter: boolean };
      // The first try in Beta fails, so a retry has something to repeat.
      const failed = profileId === "profile-beta" && count("AutomationRunsBeta") === 1;
      count(closeAfter ? "AutomationRunsClosing" : "AutomationRunsOpen");
      return {
        project_id: "automation-1", profile_id: profileId, ok: !failed, passes: 1, ms: 12, variables: {},
        steps: failed ? [{ block_id: "b", kind: "click", label: "", outcome: "failed", attempt: 1, ms: 3, error: "No button on the page" }] : [],
        stopped_because: failed ? "step b stopped the run" : null,
      };
    }
    case "backup_schedule_get":
      return { ...backups };
    case "backup_schedule_set": {
      const { passphrase, ...change } = (payload as { change: { passphrase: string | null; enabled: boolean; folder: string } }).change;
      if (change.enabled && change.folder.includes("fixture")) throw "[[shardx:backupSchedule.folderIsOurs|path=C:\\fixture]]";
      backups = { ...backups, ...change, has_passphrase: change.enabled && (backups.has_passphrase || passphrase !== null) };
      return { ...backups };
    }
    case "backup_schedule_run_now":
      count("BackupRuns");
      backups = {
        ...backups, backed_up: 1, last_at: 1_766_628_000, waiting: 1,
        failed: [{ name: "Beta Research", error: "[[shardx:backupSchedule.notRestorable|error=disk full]]" }],
      };
      return null;
    case "profile_backup_inspect":
      return {};
    case "profile_backup_restore_new":
      if ((payload as { passphrase: string }).passphrase !== "correct horse") throw "could not open backup";
      return "Shop";
    case "two_factor_profiles":
      return [...twoFactor.keys()];
    case "two_factor_code":
      return twoFactorNow((payload as { id: string }).id);
    case "two_factor_set": {
      const { id, secret } = payload as { id: string; secret: string };
      if (!/^[a-z2-7 ]+$/i.test(secret)) throw "[[shardx:twoFactor.badSecret]]";
      twoFactor.set(id, secret);
      return twoFactorNow(id);
    }
    case "two_factor_remove":
      twoFactor.delete((payload as { id: string }).id);
      return null;
    case "automation_save": {
      const project = (payload as { project: { id: string } }).project;
      const saved = { ...project, id: project.id || `automation-${++automationIds}` };
      automations.splice(0, automations.length, saved);
      document.documentElement.dataset.e2eSavedAutomation = JSON.stringify(saved);
      return saved;
    }
    case "extension_list":
      return ((window as E2EWindow).__e2eExtensions ?? []).map((e) => ({ ...e, folders: [...(e.folders ?? [])] }));
    case "extension_set_everywhere": {
      const { id, on } = payload as { id: string; on: boolean };
      for (const e of (window as E2EWindow).__e2eExtensions ?? []) if (e.id === id) e.everywhere = on;
      return null;
    }
    case "extension_set_folder": {
      const { id, folder, on } = payload as { id: string; folder: string; on: boolean };
      const e = (window as E2EWindow).__e2eExtensions!.find((x) => x.id === id)!;
      e.folders = [...(e.folders ?? []).filter((f) => f !== folder), ...(on ? [folder] : [])];
      return null;
    }
    case "folder_delete": {
      const { folder } = payload as { folder: string };
      for (const e of (window as E2EWindow).__e2eExtensions ?? []) e.folders = e.folders?.filter((f) => f !== folder);
      const mine = profiles.filter((p) => p.folder === folder);
      for (const p of mine) p.folder = "";
      return mine.length;
    }
    case "extension_delete": {
      const w = window as E2EWindow;
      w.__e2eExtensions = (w.__e2eExtensions ?? []).filter((e) => e.id !== (payload as { id: string }).id);
      return null;
    }
    case "extension_updates":
      count("ExtensionUpdateChecks");
      return Object.entries((window as E2EWindow).__e2eExtensionUpdates ?? {})
        .map(([id, { version }]) => ({ id, version }));
    case "extension_update": {
      const { id, accepted } = payload as { id: string; accepted: string | null };
      const { version, asks_for } = (window as E2EWindow).__e2eExtensionUpdates![id];
      const none = { all_sites: false, sites: [], permissions: [] };
      if (asks_for && accepted !== version) return { entry: null, version, asks_for };
      const entry = (window as E2EWindow).__e2eExtensions!.find((e) => e.id === id)!;
      entry.version = version;
      return { entry, version, asks_for: none };
    }
    case "extension_market_search":
      if (!(window as E2EWindow).__e2eMarket) throw new Error("[[shardx:extensions.marketUnreadable]]");
      return (window as E2EWindow).__e2eMarket;
    case "extension_market_icons":
      return (window as E2EWindow).__e2eMarketIcons ?? {};
    case "extension_import_url": {
      const { url } = payload as { url: string };
      const found = (window as E2EWindow).__e2eMarket?.find((m) => m.id === url);
      const entry = {
        id: `ext-${url.slice(0, 6)}`, name: found?.name ?? url, version: "1.0", description: "", icon: null,
        size_bytes: 1024, controls_proxy: false, store_id: url, everywhere: false,
        access: { all_sites: false, sites: [], permissions: [] },
      };
      const w = window as E2EWindow;
      w.__e2eExtensions = [...(w.__e2eExtensions ?? []), entry];
      return entry;
    }
    case "profile_set_extension": {
      const { id, extension, on } = payload as { id: string; extension: string; on: boolean };
      if (id === "profile-beta") throw new Error("fixture profile is running");
      const profile = profiles.find((p) => p.id === id)!;
      const rest = (profile.extensions ?? []).filter((x) => x !== extension);
      profile.extensions = on ? [...rest, extension] : rest;
      return null;
    }
    case "trash_list":
    case "helper_profiles":
    case "sync_group_list":
      return [];

    // v2 scalar/status endpoints with a harmless default.
    case "data_root_get":
      return { path: "C:\\fixture\\shardx", movable: true };
    case "plugin:dialog|save":
      count("SaveDialogs");
      return "C:\\Users\\Example\\shardx-recovery.shxrecovery";

    default:
      throw new Error(`Unhandled E2E command: ${cmd}`);
  }
}, { shouldMockEvents: true });

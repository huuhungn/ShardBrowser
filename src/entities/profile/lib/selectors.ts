import { useMemo } from "react";
import type { ProxyEntry } from "../../proxy";
import { applyProfileFilters, sortProfiles, useProfile, type ProfileFilters } from "./useProfile";

/// How many of the filter bar's filters are set.
export const activeFilterCount = (f: ProfileFilters) =>
  [f.status !== "all", f.country, f.proxy !== "all", f.tag].filter(Boolean).length;

/// Folder tabs derived from profile assignments + the persisted registry of
/// empty folders. Sorted; "all" is rendered separately as the first tab.
export function useFolders() {
  const profiles = useProfile((s) => s.profiles);
  const folderRegistry = useProfile((s) => s.folderRegistry);
  return useMemo(() => {
    const set = new Set<string>(folderRegistry);
    for (const p of profiles) if (p.folder) set.add(p.folder);
    return [...set].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
  }, [profiles, folderRegistry]);
}

/// Profiles filtered by the folder tab, the search query and the filter bar.
export function useVisibleProfiles() {
  const profiles = useProfile((s) => s.profiles);
  const proxies = useProfile((s) => s.proxies);
  const search = useProfile((s) => s.search);
  const folder = useProfile((s) => s.folder);
  const filters = useProfile((s) => s.filters);
  const running = useProfile((s) => s.running);
  const sort = useProfile((s) => s.sort);
  return useMemo(
    () => sortProfiles(
      applyProfileFilters(profiles, proxies, search, folder, filters, running), sort, proxies, running,
    ),
    [profiles, proxies, search, folder, filters, running, sort],
  );
}

/// Country codes present among bound proxies, for the country filter.
export function useProfileCountries() {
  const profiles = useProfile((s) => s.profiles);
  const proxies = useProfile((s) => s.proxies);
  return useMemo(() => {
    const byId = new Map(proxies.map((p) => [p.id, p]));
    const set = new Set<string>();
    for (const p of profiles) {
      const cc = p.proxy_id ? byId.get(p.proxy_id)?.country ?? "" : "";
      if (cc) set.add(cc.toUpperCase());
    }
    return [...set].sort();
  }, [profiles, proxies]);
}

/// proxy_id → ProxyEntry lookup for the Proxy column.
export function useProxyMap() {
  const proxies = useProfile((s) => s.proxies);
  return useMemo(
    () => Object.fromEntries(proxies.map((p) => [p.id, p])) as Record<string, ProxyEntry>,
    [proxies],
  );
}

/// Exit IP -> the names of every profile leaving from it, for the profiles that
/// share one. Built once per list, so a row only looks its group up.
export function useSharedExitNames() {
  const profiles = useProfile((s) => s.profiles);
  return useMemo(() => {
    const groups = new Map<string, string[]>();
    for (const p of profiles) {
      if (!p.shared_exit_key) continue;
      const names = groups.get(p.shared_exit_key);
      if (names) names.push(p.name); else groups.set(p.shared_exit_key, [p.name]);
    }
    return new Map([...groups].map(([key, names]) => [key, names.join(", ")]));
  }, [profiles]);
}

/// Count of currently-running engines (for the Running metric).
export function useRunningCount() {
  const running = useProfile((s) => s.running);
  return useMemo(() => Object.values(running).filter(Boolean).length, [running]);
}

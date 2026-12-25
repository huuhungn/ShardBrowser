import { useMemo } from "react";
import { profileCounts, useProxy, visibleProxies } from "./useProxy";

/// Searched and sorted proxies: search matches name/host/port/country/notes/user + geo snapshot.
export function useVisibleProxies() {
    const proxies = useProxy((s) => s.proxies);
    const snapshots = useProxy((s) => s.snapshots);
    const search = useProxy((s) => s.search);
    const sort = useProxy((s) => s.sort);
    const profiles = useProxy((s) => s.profiles);
    return useMemo(
        () => visibleProxies({ proxies, snapshots, search, sort, profiles }),
        [proxies, snapshots, search, sort, profiles],
    );
}

export function useProfileCountByProxy() {
    const profiles = useProxy((s) => s.profiles);
    return useMemo(() => profileCounts(profiles), [profiles]);
}

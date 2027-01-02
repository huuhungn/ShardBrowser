import { create } from 'zustand'
import { ProxyEntry, ProxyTestSnapshot } from '../model/types'
import { proxyFullTest, proxyLatestTests, proxyList, proxyDelete, proxySave, proxyBulkImport, lineList } from '../model/api';
import { profileBindProxy, profileList } from '../../profile/model/api';
import { toast } from '../../../shared/lib/toast';
import { clip } from '../../../shared/lib/clipboard';
import { confirmModal } from '../../../shared/lib/confirm';
import { storeBus } from '../../../shared/lib/storeBus';
import { nextSort, sortRows, type ColumnSort } from '../../../shared/lib/sortRows';
import { fold } from '@proxyshard/shardx-ui-kit';
import { safeUiError } from '../../../shared/lib/utils';
import { ProfileMeta } from '../../profile/model/types';
import { t } from "../../../shared/i18n";

export type ProxyInfoTarget = { proxy: ProxyEntry; anchor: { x: number; y: number } };

/// Snapshots saved before `status` existed only have the TCP time.
export const testFailed = (snap: ProxyTestSnapshot) =>
    (snap.status ?? (snap.tcp_ms != null ? 'working' : 'failed')) === 'failed';

export type ProxySortKey = 'name' | 'kind' | 'host' | 'country' | 'profiles' | 'test';

export const proxyLabel = (p: ProxyEntry) => p.name || `${p.host}:${p.port}`;

/// The warning a delete adds when proxies that stay go through a deleted one.
function viaWarning(proxies: ProxyEntry[], deleted: Set<string>): string {
    const n = proxies.filter((p) => p.via && deleted.has(p.via) && !deleted.has(p.id)).length;
    return n === 0 ? '' : ' ' + t(n === 1 ? "proxy.deleteViaOne" : "proxy.deleteViaMany", { n });
}

/// proxy_id → bound-profile count (O(n) tally; n is small).
export function profileCounts(profiles: ProfileMeta[]): Record<string, number> {
    const out: Record<string, number> = {};
    for (const p of profiles) {
        if (p.proxy_id) out[p.proxy_id] = (out[p.proxy_id] ?? 0) + 1;
    }
    return out;
}

/// The rows as the table shows them. Shared by the table and by shift-click, so
/// a range covers what is visible.
export function visibleProxies(
    s: Pick<ProxyStore, 'proxies' | 'snapshots' | 'search' | 'sort' | 'profiles'>,
): ProxyEntry[] {
    const rows = filterProxies(s.proxies, s.snapshots, s.search);
    const { sort } = s;
    if (!sort) return rows;
    const counts = profileCounts(s.profiles);
    return sortRows(rows, (p) => {
        const snap = s.snapshots[p.id];
        switch (sort.key) {
            case 'name': return p.name;
            case 'kind': return p.kind;
            case 'host': return `${p.host}:${p.port}`;
            // What the cell shows: the tested exit, else the proxy's own label.
            case 'country': return snap?.country_code || p.country;
            case 'profiles': return counts[p.id] ?? 0;
            // By speed; a failed or untested proxy has none and goes last.
            case 'test': return !snap || testFailed(snap) ? null : snap.tcp_ms;
        }
    }, sort.desc);
}

function filterProxies(
    proxies: ProxyEntry[],
    snapshots: Record<string, ProxyTestSnapshot>,
    search: string,
): ProxyEntry[] {
    const q = fold(search.trim());
    if (!q) return proxies;
    return proxies.filter((p) => {
        const snap = snapshots[p.id];
        return (
            fold(p.name).includes(q) ||
            fold(p.host).includes(q) ||
            String(p.port).includes(q) ||
            fold(p.country).includes(q) ||
            fold(p.notes).includes(q) ||
            fold(p.username).includes(q) ||
            fold(snap?.ip ?? '').includes(q) ||
            fold(snap?.city ?? '').includes(q) ||
            fold(snap?.isp ?? '').includes(q)
        );
    });
}

/// The profile list reads each proxy's exit from its latest test, so a finished
/// test tells the other stores; one notice per burst, not one per proxy.
let announceTimer: ReturnType<typeof setTimeout> | undefined;
function announceTested() {
    clearTimeout(announceTimer);
    announceTimer = setTimeout(() => storeBus.emit('proxies'), 400);
}

let reloads = 0;

export type ProxyStore = {

    status: 'idle' | 'loading' | 'ready' | 'error';
    /// storeBus subscriptions survive a retry; bind them once.
    busBound: boolean;
    error: string | null;

    proxyTesting: Record<string, boolean>,
    proxies: ProxyEntry[],
    snapshots: Record<string, ProxyTestSnapshot>,
    proxySel: Set<string>,
    profiles: ProfileMeta[],

    // UI state lives in the store so feature buttons stay prop-free.
    editing: ProxyEntry | null,
    bulkOpen: boolean,
    infoFor: ProxyInfoTarget | null,
    search: string,
    /// Column the list is sorted by; null = the order the proxies were added in.
    sort: ColumnSort<ProxySortKey> | null,
    /// The bulk "spread these across profiles" dialog.
    distributeOpen: boolean,
    /// Row the last plain click landed on; a shift-click selects the run from it.
    anchorId: string | null,

    init: () => Promise<void>,
    testProxy: (p: ProxyEntry) => Promise<'error' | 'ok'>,
    reload: () => Promise<void>,
    setProxies: (proxies: ProxyEntry[]) => void,
    setSnapshots: (snapshots: Record<string, ProxyTestSnapshot>) => void,
    selectProxy: (isChecked: boolean, proxies: ProxyEntry[]) => void,
    /** Shift-click: selects every row between the anchor and `id`. */
    selectRangeTo: (id: string) => void,
    clearSelected: () => void,

    setEditing: (p: ProxyEntry | null) => void,
    setBulkOpen: (open: boolean) => void,
    setInfoFor: (target: ProxyInfoTarget | null) => void,
    setSearch: (q: string) => void,
    cycleSort: (key: ProxySortKey) => void,
    setDistributeOpen: (open: boolean) => void,

    renameProxy: (id: string, name: string) => Promise<void>,
    removeProxy: (id: string) => Promise<void>,
    bulkTest: () => Promise<void>,
    bulkDelete: () => Promise<void>,
    bulkExport: () => void,
    bulkImportClipboard: () => Promise<void>,
    /** Binds the selected proxies to `profileIds`, one each; returns how many. */
    distribute: (profileIds: string[]) => Promise<number>,
}
export const useProxy = create<ProxyStore>((set, get) => ({
    status: 'idle',
    busBound: false,
    error: null,
    proxyTesting: {},
    proxies: new Array<ProxyEntry>(),
    snapshots: {},
    proxySel: new Set<string>(),
    profiles: new Array<ProfileMeta>(),
    editing: null,
    bulkOpen: false,
    infoFor: null,
    search: '',
    sort: null,
    distributeOpen: false,
    anchorId: null,
    testProxy: async (p: ProxyEntry) => {
        set({ proxyTesting: { ...get().proxyTesting, [p.id]: true } });
        try {
            const snap = await proxyFullTest(p);
            set({ snapshots: { ...get().snapshots, [p.id]: snap } });
            // Refresh: backend may have just populated the country tag.
            get().reload();
            announceTested();
            return 'ok';
        } catch (e) {
            toast.err(safeUiError(e));
            return 'error';
        } finally {
            set({ proxyTesting: { ...get().proxyTesting, [p.id]: false } });
        }
    },
    init: async () => {
        // One list at a time, but a failed attempt must stay retryable —
        // 'error' deliberately falls through.
        if (get().status === 'loading') return;
        // Changes made while the page was closed reached the disk only.
        if (get().status === 'ready') return get().reload();
        set({ status: 'loading', error: null });
        try {
            const proxies = await proxyList();
            const profiles = await profileList();
            const snapshots = await proxyLatestTests().catch(() => ({}));
            set({ proxies, profiles, snapshots, status: 'ready' });
            // A profile bound elsewhere changes the count in the Profiles column,
            // and a proxy added from the profile editor belongs in this table.
            // Reload never emits, so the two stores cannot ping-pong.
            // Retry re-runs init; subscribing twice would double every reload.
            if (!get().busBound) {
                set({ busBound: true });
                storeBus.on('profiles', () => { void get().reload(); });
                storeBus.on('proxies', () => { void get().reload(); });
            }
        } catch (e) {
            set({ status: 'error', error: safeUiError(e) });
        }
    },
    reload: async () => {
        const turn = ++reloads;
        try {
            set({ proxies: await proxyList() });
            set({ profiles: await profileList() });
            const snapshots = await proxyLatestTests();
            // Every test and edit reloads after itself: only the newest read counts.
            if (turn === reloads) set({ snapshots });
        } catch (e) { toast.err(safeUiError(e)); }
    },
    setProxies: (proxies: ProxyEntry[]) => set({ proxies }),
    setSnapshots: (snapshots: Record<string, ProxyTestSnapshot>) => set({ snapshots }),
    selectProxy: (isChecked: boolean, proxies: ProxyEntry[]) => {
        const next = new Set(get().proxySel);
        if (isChecked) {
            for (const p of proxies) next.add(p.id);
        } else {
            for (const p of proxies) next.delete(p.id);
        }
        const single = proxies.length === 1 ? proxies[0].id : null;
        set({ proxySel: next, anchorId: single ?? get().anchorId });
    },
    // Runs over the list as the table orders it. The row you click decides the
    // direction: a ticked one unticks the run, an unticked one ticks it.
    selectRangeTo: (id: string) => {
        const order = visibleProxies(get()).map((p) => p.id);
        const to = order.indexOf(id);
        if (to < 0) return;
        const anchor = get().anchorId;
        // Only a still-ticked anchor has a run to extend; see useProfile.
        const from = anchor && get().proxySel.has(anchor) ? order.indexOf(anchor) : -1;
        if (from < 0) {
            const row = get().proxies.filter((p) => p.id === id);
            get().selectProxy(!get().proxySel.has(id), row);
            return;
        }
        const [lo, hi] = from <= to ? [from, to] : [to, from];
        const removing = get().proxySel.has(id);
        const next = new Set(get().proxySel);
        for (let i = lo; i <= hi; i++) {
            if (removing) next.delete(order[i]); else next.add(order[i]);
        }
        set({ proxySel: next });
    },
    clearSelected: () => set({ proxySel: new Set<string>(), anchorId: null }),

    setEditing: (editing) => set({ editing }),
    setBulkOpen: (bulkOpen) => set({ bulkOpen }),
    setInfoFor: (infoFor) => set({ infoFor }),
    setSearch: (search) => set({ search }),
    cycleSort: (key) => set({ sort: nextSort(get().sort, key) }),
    setDistributeOpen: (distributeOpen) => set({ distributeOpen }),

    renameProxy: async (id, name) => {
        const entry = get().proxies.find((p) => p.id === id);
        if (!entry) return;
        const newName = name.trim();
        if (newName === entry.name) return;
        try {
            await proxySave({ ...entry, name: newName });
            get().reload();
            storeBus.emit('proxies');
        } catch (e) { toast.err(safeUiError(e)); }
    },
    removeProxy: async (id) => {
        if ((await confirmModal({ title: t("proxy.deleteProxy"), message: t("proxy.deleteAskThis") + viaWarning(get().proxies, new Set([id])), danger: true })) !== true) return;
        try { await proxyDelete(id); get().reload(); storeBus.emit('proxies'); toast.ok(t("proxy.proxyDeleted")); }
        catch (e) { toast.err(safeUiError(e)); }
    },
    // Capped-parallel bulk TCP/UDP/geo to avoid socket fan-out.
    bulkTest: async () => {
        const { proxySel, proxies, testProxy } = get();
        const ids = [...proxySel];
        if (ids.length === 0) return;
        toast.info(t(ids.length === 1 ? "proxy.testingOne" : "proxy.testingMany", { n: ids.length }));
        const targets = proxies.filter((p) => proxySel.has(p.id));
        const CONCURRENCY = 5;
        let i = 0;
        await Promise.all(
            Array.from({ length: Math.min(CONCURRENCY, targets.length) }, async () => {
                while (i < targets.length) {
                    const p = targets[i++];
                    if (!p) break;
                    await testProxy(p);
                }
            }),
        );
        toast.ok(t("proxy.bulkTestDone"));
    },
    bulkDelete: async () => {
        const { proxySel, proxies } = get();
        const ids = [...proxySel];
        if (ids.length === 0) return;
        if ((await confirmModal({ title: t("proxy.deleteProxies"), message: t(ids.length === 1 ? "proxy.deleteAskOne" : "proxy.deleteAskMany", { n: ids.length }) + viaWarning(proxies, proxySel), danger: true })) !== true) return;
        for (const id of ids) {
            try { await proxyDelete(id); } catch (e) { toast.err(safeUiError(e)); }
        }
        get().clearSelected();
        get().reload();
        storeBus.emit('proxies');
        toast.ok(t("proxy.deletedCount", { n: ids.length }));
    },
    // Export in bulk-import format so a round-trip preserves the name.
    bulkExport: () => {
        const { proxySel, proxies } = get();
        const targets = proxies.filter((p) => proxySel.has(p.id));
        if (targets.length === 0) return;
        const lines = targets.map((p) => {
            const auth = p.username || p.password ? `${p.username}:${p.password}@` : "";
            const base = `${p.kind}://${auth}${p.host}:${p.port}`;
            // Only the name: the country is derived by the test on import, so
            // writing it down would just be a second copy to go stale.
            const named = p.name && p.name !== `${p.host}:${p.port}`;
            return named ? `${base}  # ${p.name}` : base;
        });
        const text = lines.join("\n");
        clip.write(text).then(
            () => toast.ok(t("common.copiedNToClipboard", { n: targets.length })),
            (e) => toast.err(t("proxy.copyFailed") + safeUiError(e)),
        );
    },
    // One proxy per profile, in the order shown, stopping when the proxies run
    // out. Never twice: two profiles behind one IP is the thing an operator
    // distributing proxies is avoiding.
    distribute: async (profileIds) => {
        const { proxySel, proxies } = get();
        const picked = proxies.filter((p) => proxySel.has(p.id));
        const n = Math.min(picked.length, profileIds.length);
        if (n === 0) return 0;
        let bound = 0;
        for (let i = 0; i < n; i++) {
            try {
                await profileBindProxy(profileIds[i], picked[i].id);
                bound++;
            } catch (e) { toast.err(safeUiError(e)); }
        }
        set({ distributeOpen: false });
        get().reload();
        storeBus.emit('profiles');
        toast.ok(t(bound === 1 ? "proxy.boundProfileOne" : "proxy.boundProfileMany", { n: bound }));
        return bound;
    },

    // Import from clipboard (one per line, bulkExport format).
    bulkImportClipboard: async () => {
        try {
            const text = await clip.read();
            if (!text.trim()) { toast.err(t("proxy.clipboardIsEmpty")); return; }
            const [n, skipped] = await proxyBulkImport(text, "socks5");
            get().reload();
            storeBus.emit('proxies');
            if (n || !skipped.length) toast.ok(t(n === 1 ? "proxy.importedOne" : "proxy.importedMany", { n }));
            if (skipped.length) toast.err(t("proxies.bulk.skippedLines", { lines: lineList(skipped) }));
        } catch (e) { toast.err(t("proxy.importFailed") + safeUiError(e)); }
    },
}))

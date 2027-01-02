import { create } from "zustand";
import { marketIcons, marketSearch } from "../model/api";
import type { MarketItem } from "../model/types";
import { useLang } from "../../../shared/i18n";
import { safeUiError } from "../../../shared/lib/utils";

type MarketStore = {
  /** What the results are for; empty shows the picks. */
  query: string;
  status: "ready" | "loading" | "error";
  error: string;
  results: MarketItem[];
  /** Icon address → data URL, null while it loads, or "" when it did not. */
  icons: Record<string, string | null>;
  search: (query: string) => Promise<void>;
  loadIcons: (urls: string[]) => Promise<void>;
};

/** A slow answer must not replace the one to a later search. */
let latest = 0;

export const useMarket = create<MarketStore>((set, get) => ({
  query: "",
  status: "ready",
  error: "",
  results: [],
  icons: {},

  search: async (raw) => {
    const query = raw.trim();
    const mine = ++latest;
    if (!query) return set({ query, status: "ready", results: [] });
    set({ query, status: "loading", results: [] });
    try {
      const results = await marketSearch(query, useLang.getState().lang);
      if (mine === latest) set({ results, status: "ready" });
    } catch (e) {
      if (mine === latest) set({ status: "error", error: safeUiError(e) });
    }
  },

  loadIcons: async (urls) => {
    const missing = urls.filter((u) => !(u in get().icons));
    if (missing.length === 0) return;
    const all = (v: string | null) => Object.fromEntries(missing.map((u) => [u, v]));
    // Marked first, so a second render does not ask again.
    set((s) => ({ icons: { ...all(null), ...s.icons } }));
    try {
      const got = await marketIcons(missing);
      set((s) => ({ icons: { ...s.icons, ...all(""), ...got } }));
    } catch {
      // Offline, say: forgotten, so the next look at the page asks again.
      set((s) => ({ icons: Object.fromEntries(Object.entries(s.icons).filter(([u]) => !missing.includes(u))) }));
    }
  },
}));

import picks from "./catalog.json";
import type { MarketItem } from "./types";

/** What the market shows before a search: extensions for people who sell
 *  online. scripts/refresh-extension-catalog.mjs writes the file. */
export type CatalogItem = Omit<MarketItem, "description"> & {
  category: string;
  description: { en: string; vi: string };
};

export const CATALOG: CatalogItem[] = picks;
export const CATEGORIES = [...new Set(CATALOG.map((i) => i.category))];

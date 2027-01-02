import { invoke } from "@tauri-apps/api/core";
import type { ExtensionEntry, ExtensionUpdate, ExtensionUpdated, MarketItem } from "./types";

export const extensionList = () => invoke<ExtensionEntry[]>("extension_list");
/** Takes .crx, .zip or unpacked folders; returns what actually went in. */
export const extensionImport = (paths: string[]) =>
  invoke<ExtensionEntry[]>("extension_import", { paths });
/** Web Store link, a bare extension id, or a direct .crx / .zip URL. */
export const extensionImportUrl = (url: string) =>
  invoke<ExtensionEntry>("extension_import_url", { url });
export const extensionDelete = (id: string) => invoke("extension_delete", { id });
export const extensionSetEverywhere = (id: string, on: boolean) =>
  invoke("extension_set_everywhere", { id, on });
export const extensionSetFolder = (id: string, folder: string, on: boolean) =>
  invoke("extension_set_folder", { id, folder, on });
/** Newer versions of what came from the Web Store. */
export const extensionUpdates = () => invoke<ExtensionUpdate[]>("extension_updates");
/** Access the installed version does not have needs `accepted`, the version said yes to. */
export const extensionUpdate = (id: string, accepted: string | null) =>
  invoke<ExtensionUpdated>("extension_update", { id, accepted });
/** Words to search the Chrome Web Store for, or one store link or id. */
export const marketSearch = (query: string, lang: string) =>
  invoke<MarketItem[]>("extension_market_search", { query, lang });
export const storePage = (storeId: string) =>
  "https://chromewebstore.google.com/detail/" + storeId;
/** Store icon address → `data:` URL; one that did not load is left out. */
export const marketIcons = (urls: string[]) =>
  invoke<Record<string, string>>("extension_market_icons", { urls });

import type { ExtensionEntry } from "./types";

/** What a profile loads: its own picks, its folder's set, and what every profile
 *  loads. The launcher decides the same way in `extensions::launch_paths`. */
export const loadedBy = (items: ExtensionEntry[], p: { folder: string; extensions: string[] }) =>
  items.filter((e) => e.everywhere || p.extensions.includes(e.id) || e.folders.includes(p.folder));

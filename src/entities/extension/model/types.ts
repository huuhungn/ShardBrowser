export type ExtensionEntry = {
  id: string;
  name: string;
  version: string;
  description: string;
  /** Largest icon the manifest declares, as a data: URL. Empty when it has none. */
  icon: string;
  path: string;
  size_bytes: number;
  /** "@<unix_secs>". */
  added_at: string;
  /** Asks for the `proxy` permission, so it can change the profile's exit. */
  controls_proxy: boolean;
  /** The Chrome Web Store's id; empty when it did not come from there. */
  store_id: string;
  /** Loaded in every profile, whatever the profile itself picked. */
  everywhere: boolean;
  /** Folders whose profiles all load it, the ones added later too. */
  folders: string[];
  access: ExtensionAccess;
};

/** What an extension may do once it is loaded, from its manifest. */
export type ExtensionAccess = {
  all_sites: boolean;
  /** Site patterns; with every site, only those for local files. */
  sites: string[];
  permissions: string[];
};

export type ExtensionUpdate = { id: string; version: string };

export type ExtensionUpdated = {
  /** Null while it waits for a yes to `asks_for`. */
  entry: ExtensionEntry | null;
  version: string;
  asks_for: ExtensionAccess;
};

/** One extension as the Web Store lists it. */
export type MarketItem = {
  id: string;
  name: string;
  description: string;
  icon_url: string;
  rating: number | null;
  ratings: number;
  users: number;
  access?: ExtensionAccess | null;
};

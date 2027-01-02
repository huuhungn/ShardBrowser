import { invoke } from "@tauri-apps/api/core";
import type { ProxyEntry, ProxyTestSnapshot } from "./types";

// The backend runs these off its main thread, where two calls in flight can
// finish in any order: an older edit could win, or an older list land last.
// So the next one starts only when the one before it is done.
let last: Promise<unknown> = Promise.resolve();
const inOrder = <T>(cmd: string, args?: Record<string, unknown>): Promise<T> => {
  const call = () => invoke<T>(cmd, args);
  const next = last.then(call, call);
  last = next;
  return next;
};

export const proxyList = () => inOrder<ProxyEntry[]>("proxy_list");
export const proxySave = (entry: ProxyEntry) => inOrder<ProxyEntry>("proxy_save", { entry });
/** Adds a pasted proxy, or answers the stored one it is a copy of. */
export const proxyAdd = (entry: ProxyEntry) => inOrder<ProxyEntry>("proxy_add", { entry });

/** A blank entry for the "new proxy" dialog. */
export const emptyProxy = (): ProxyEntry => ({
  id: "",
  name: "",
  kind: "socks5",
  host: "",
  port: 1080,
  username: "",
  password: "",
  country: "",
  notes: "",
});
export const proxyDelete = (id: string) => inOrder<void>("proxy_delete", { id });
export const proxyFullTest = (entry: ProxyEntry) => invoke<ProxyTestSnapshot>("proxy_full_test", { entry });
/** The latest test of every tested proxy, by proxy id. */
export const proxyLatestTests = () => invoke<Record<string, ProxyTestSnapshot>>("proxy_latest_tests");
export const proxyHistory = (id: string) => invoke<ProxyTestSnapshot[]>("proxy_history", { id });
/// The second item holds the numbers of the lines that gave no proxy.
export const proxyBulkParse = (text: string, kind: ProxyEntry["kind"]) => invoke<[ProxyEntry[], number[]]>("proxy_bulk_parse", { text, kind });
export const proxyBulkSave = (entries: any[]) => inOrder<number>("proxy_bulk_save", { entries });
export const proxyBulkImport = (text: string, kind: string) => inOrder<[number, number[]]>("proxy_bulk_import", { text, kind });

/// "3, 7", cut after ten: a wrong file can hold thousands of lines.
export const lineList = (lines: number[]) => lines.slice(0, 10).join(", ") + (lines.length > 10 ? ", …" : "");

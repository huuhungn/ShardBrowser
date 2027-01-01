import { t } from "../../../shared/i18n";
import type { ExtensionAccess } from "./types";

/** Permissions that open the person's logins, files or connection. */
const SENSITIVE = [
  "debugger", "devtools_page", "proxy", "cookies", "nativeMessaging", "management", "history",
  "privacy", "clipboardRead", "desktopCapture",
];

const host = (pattern: string) =>
  pattern.replace(/^[^:]*:\/\//, "").replace(/\/.*$/, "").replace(/^\*\./, "");

/** What an extension may do, in words, or "" for nothing worth one. `every`
 *  also names every site and the plain permissions. */
export function accessText(access: ExtensionAccess, every = false): string {
  const out: string[] = [];
  if (access.all_sites) out.push(t("extensions.access.allSites"));
  const files = access.sites.some((s) => s.startsWith("file:"));
  const sites = [...new Set(access.sites.filter((s) => !s.startsWith("file:")).map(host))];
  if (sites.length > 0) {
    const shown = every ? sites : sites.slice(0, 2);
    const names = shown.join(", ");
    const n = sites.length - shown.length;
    out.push(n > 0 ? t("extensions.access.sitesMore", { names, n }) : t("extensions.access.sites", { names }));
  }
  if (every && files) out.push(t("extensions.access.files"));
  for (const p of SENSITIVE) {
    if (access.permissions.includes(p)) out.push(t(`extensions.access.${p}`));
  }
  const plain = access.permissions.filter((p) => !SENSITIVE.includes(p));
  if (every && plain.length > 0) out.push(t("extensions.access.others", { names: plain.join(", ") }));
  return out.join("; ");
}

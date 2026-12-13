// Test Chromium for the harnesses: the revision in chromium-revision.txt, in Playwright's cache.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

export const revision = fs.readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "chromium-revision.txt"), "utf8").trim();

// The executable's path; it may not exist (the caller reports that).
export function chromiumPath() {
  const base =
    process.env.PLAYWRIGHT_BROWSERS_PATH ||
    (process.platform === "win32"
      ? fs.existsSync("D:\\dev-cache\\ms-playwright")
        ? "D:\\dev-cache\\ms-playwright"
        : path.join(process.env.LOCALAPPDATA ?? "", "ms-playwright")
      : process.platform === "darwin"
        ? path.join(os.homedir(), "Library", "Caches", "ms-playwright")
        : path.join(os.homedir(), ".cache", "ms-playwright"));
  const exe = {
    win32: ["chrome-win64", "chrome.exe"],
    darwin: ["chrome-mac-arm64", "Google Chrome for Testing.app", "Contents", "MacOS", "Google Chrome for Testing"],
  }[process.platform] ?? ["chrome-linux64", "chrome"];
  return path.join(base, `chromium-${revision}`, ...exe);
}

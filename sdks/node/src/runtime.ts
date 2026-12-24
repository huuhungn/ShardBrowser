// Runtime cache: download ShardX engine + Widevine CDM + fingerprint
// library from the ProxyShard CDN, extract into a per-user cache dir,
// place Widevine inside the engine bundle, remember etags so subsequent
// runs are zero-network. Mirrors src-tauri/src/runtime.rs in the launcher.
import { closeSync, createWriteStream, existsSync, mkdirSync, openSync, readdirSync, readFileSync, readSync, realpathSync, renameSync, rmSync, statSync, writeFileSync, chmodSync, copyFileSync, lstatSync } from "node:fs";
import { mkdir, open } from "node:fs/promises";
import { homedir, platform as osPlatform, arch as osArch } from "node:os";
import { join, dirname, resolve } from "node:path";
import { pipeline } from "node:stream/promises";
import { Readable } from "node:stream";
import { spawnSync } from "node:child_process";
import { createHash, randomUUID } from "node:crypto";
import { Lock, tryOpenLock } from "@lickle/lock";

export const PUB_BASE = "https://pub-e57a7c60f6934eb09a6600bf2fc59cdc.r2.dev";
export const CHROMIUM_VERSION = "159.0.8154.58";
/** Engines, as [Chromium version, engine build], that crash when a profile claiming desktop Linux
 *  runs behind a proxy (ProxyShard/ShardBrowser#234). */
const LINUX_PROXY_CRASH_ENGINES: ReadonlyArray<readonly [string, string]> = [
  ["159.0.8154.58", "1"], ["159.0.8154.59", "1"],
];
/** Whether an engine is in the list; an unknown build matches on the version alone. */
export function linuxProxyCrashes(version: string, build?: string): boolean {
  return LINUX_PROXY_CRASH_ENGINES.some(([v, b]) => v === version && (build ?? b) === b);
}
/** This SDK's own version, compared against the manifest's `min_sdk_version`. */
export const SDK_VERSION = "2.1.0";
// Version manifest (GitHub raw) — one tiny GET yields every archive's current
// etag, so we never poll R2/S3 (no per-archive HEAD). Changed archives are then
// pulled from PUB_BASE.
export const MANIFEST_URL = "https://raw.githubusercontent.com/huuhungn/ShardBrowser/main/runtime.json";

export function defaultCacheDir(): string {
  const plat = osPlatform();
  if (plat === "darwin") return join(homedir(), "Library", "Application Support", "shardx-sdk");
  if (plat === "win32")  return join(process.env.LOCALAPPDATA ?? homedir(), "shardx-sdk");
  return join(process.env.XDG_CACHE_HOME ?? join(homedir(), ".cache"), "shardx-sdk");
}

export interface Archive { key: string; label: string; }

export interface HostSpec {
  browser: Archive;
  widevine: Archive | null;
  binarySubpath: string[];
  widevineSubpath: string[];
}

export function hostSpec(): HostSpec {
  const plat = osPlatform();
  const arch = osArch();
  if (plat === "darwin" && arch === "arm64") {
    return {
      browser:  { key: "ShardX-Mac-arm64.zip",          label: "ShardX browser (macOS arm64)" },
      widevine: { key: "ShardX-Widevine-Mac-arm64.zip", label: "Widevine CDM" },
      binarySubpath:   ["ShardX-Mac-arm64", "ShardX.app", "Contents", "MacOS", "ShardX"],
      widevineSubpath: ["ShardX-Mac-arm64", "ShardX.app", "Contents", "Frameworks",
                        "ShardX Framework.framework", "Versions", CHROMIUM_VERSION,
                        "Libraries", "WidevineCdm"],
    };
  }
  if (plat === "win32" && arch === "x64") {
    return {
      browser:  { key: "ShardX-Windows.zip",     label: "ShardX browser (Windows x64)" },
      widevine: { key: "ShardX-Widevine-Win.zip", label: "Widevine CDM" },
      binarySubpath:   ["ShardX-Windows", "chrome.exe"],
      widevineSubpath: ["ShardX-Windows", "WidevineCdm"],
    };
  }
  if (plat === "linux" && arch === "x64") {
    return {
      browser:  { key: "ShardX-Linux.zip",         label: "ShardX browser (Linux x64)" },
      widevine: { key: "ShardX-Widevine-Linux.zip", label: "Widevine CDM" },
      binarySubpath:   ["ShardX-Linux", "chrome"],
      widevineSubpath: ["ShardX-Linux", "WidevineCdm"],
    };
  }
  throw new Error(`Unsupported host: ${plat}/${arch}. ShardX ships mac-arm64, win-x64, linux-x64.`);
}

export const FINGERPRINTS_ARCHIVE: Archive = {
  key: "ShardX-Fingerprints.zip",
  label: "Fingerprint library",
};
const FINGERPRINTS_TOP_DIR = "shardx-fingerprints";

export type ProgressCb = (label: string, received: number, total: number) => void;

/** @internal Shared extraction boundary for the two Windows/plain-data archives.
 *
 *  Windows has no `unzip`, so it uses bsdtar (`tar.exe`, shipped since Windows
 *  10 build 17063), which reads zip archives. Everywhere else GNU tar cannot
 *  read zip at all, so this defers to the same `unzip` the engine bundles use.
 *  Both refuse entries whose paths escape the destination, where adm-zip
 *  followed them and let a crafted archive overwrite arbitrary files
 *  (GHSA-vwc7-r8mq-g2x9). */
export function extractZipArchive(archive: string, destination: string): void {
  mkdirSync(destination, { recursive: true });

  if (osPlatform() !== "win32") {
    systemUnzip(archive, destination);
    return;
  }

  const r = spawnSync(systemTar(), ["-x", "-f", archive, "-C", destination], {
    stdio: ["ignore", "ignore", "pipe"],
  });
  if (r.error) {
    if ((r.error as NodeJS.ErrnoException).code === "ENOENT") {
      throw new Error(
        "system `tar` not found — Windows 10 build 17063 or newer provides it at %SystemRoot%\\System32\\tar.exe",
      );
    }
    throw r.error;
  }
  if ((r.status ?? 0) !== 0) {
    const err = r.stderr?.toString().slice(0, 400) ?? `exit ${r.status}`;
    throw new Error(`tar failed for ${archive} (exit ${r.status}): ${err}`);
  }
}

/** Prefer the System32 copy on Windows: PATH may lead to an MSYS/Git tar that
 *  mangles drive-letter arguments like `C:\dest`. */
function systemTar(): string {
  const system32 = join(process.env.SystemRoot ?? "C:\\Windows", "System32", "tar.exe");
  return existsSync(system32) ? system32 : "tar";
}

interface Manifest {
  engine_generation?: string;
  browser_etag?: string;
  widevine_etag?: string;
  fingerprints_etag?: string;
  /** Chromium version of the engine binary last extracted on disk. The update
   *  is detected by comparing this (or the on-disk version) to the manifest's
   *  chromium version — robust where the etag check failed. */
  installed_chromium_version?: string;
  /** Chrome for Android build of the engine's major, for phone profiles. */
  installed_android_chromium_version?: string;
  /** The build each desktop OS is shipped, by navigator.platform ("macOS", "Windows", "Linux"). */
  installed_desktop_chromium_versions?: Record<string, string>;
  /** Build stamp of the archive last extracted; fallback when it ships none. */
  installed_engine_build?: string;
}

interface RemoteManifest {
  archives: Record<string, string>;
  sha256: Record<string, string>;
  chromiumVersion?: string;
  engineBuild?: string;
  minSdkVersion?: string;
  greaseBrand?: string;
  greaseVersion?: string;
  androidChromiumVersion?: string;
  desktopChromiumVersions?: Record<string, string>;
  tls?: Record<string, unknown>;
}

export class Runtime {
  readonly root: string;
  readonly spec: HostSpec;
  private engineRoot: string;
  private installedManifest: Manifest = {};
  private readonly progress?: ProgressCb;
  private readonly _profilesRoot?: string;
  /** Set after a successful in-process install() so subsequent launches
   *  skip the R2 HEAD round-trip (~1 s over a clean connection).  Cleared
   *  by `install({force: true})`. */
  private _checkedInProcess = false;
  /** Engine chromium version from the manifest (fallback to the build-time
   *  constant). Used by launch to normalise profile UA + client_hints. */
  private _chromiumVersion: string = CHROMIUM_VERSION;
  /** GREASE brand/version from the manifest (rotates per release; can't be
   *  derived from the version number). Applied to profiles on launch. */
  private _greaseBrand?: string;
  private _greaseVersion?: string;
  /** Chrome for Android build of the engine's major, for phone profiles. */
  private _androidVersion?: string;
  /** The build each desktop OS is shipped, keyed as navigator.platform names it ("macOS",
   *  "Windows", "Linux"), when it is not the engine's own: 158 went out as .37 for macOS and
   *  Windows and .36 for Linux. */
  private _desktopVersions?: Record<string, string>;
  /** TLS block from the manifest (signature_algorithms / cipher_suites).
   *  Applied to profiles on launch so the JA4 hash keeps matching the Chrome
   *  version the profile claims — 152 added the ML-DSA signature schemes, and
   *  a profile still carrying the previous list is a mismatch. */
  private _tls?: Record<string, unknown>;

  constructor(opts: { cacheDir?: string; progress?: ProgressCb; profilesDir?: string } = {}) {
    this.root = opts.cacheDir ?? defaultCacheDir();
    mkdirSync(this.root, { recursive: true });
    this._profilesRoot = opts.profilesDir ? resolve(opts.profilesDir) : undefined;
    this.progress = opts.progress;
    this.spec = hostSpec();
    this.engineRoot = this.generationRoot(this.loadManifest());
  }

  get manifestPath(): string  { return join(this.root, "manifest.json"); }
  get binaryPath(): string    { return join(this.engineRoot, ...this.spec.binarySubpath); }
  get fingerprintsDir(): string {
    const d = join(this.root, "fingerprints");
    mkdirSync(d, { recursive: true });
    return d;
  }
  /** Per-profile user-data-dir root. Defaults to `<cacheDir>/profiles/`;
   *  override via `new ShardX({ profilesDir })` or per-launch
   *  `userDataDir`. Resolved path is logged at launch time. */
  get profilesRoot(): string {
    const d = this._profilesRoot ?? join(this.root, "profiles");
    mkdirSync(d, { recursive: true });
    return d;
  }
  get installed(): boolean    { return existsSync(this.binaryPath); }
  /** Engine chromium version (manifest-driven; set on install()). */
  get chromiumVersion(): string { return this._chromiumVersion; }
  /** GREASE brand from the manifest (e.g. "Not)A;Brand"); set on install(). */
  get greaseBrand(): string | undefined { return this._greaseBrand; }
  /** GREASE version from the manifest (e.g. "24"); set on install(). */
  get greaseVersion(): string | undefined { return this._greaseVersion; }
  /** Chrome for Android build phone profiles report; set on install(). */
  get androidChromiumVersion(): string | undefined { return this._androidVersion; }
  /** The build each desktop OS reports, keyed as navigator.platform names it; set on install(). */
  get desktopChromiumVersions(): Record<string, string> | undefined { return this._desktopVersions; }
  /** The build a profile of this platform reports instead of `chromiumVersion`, if any. */
  claimedChromiumVersion(platform: string, mobile: boolean): string | undefined {
    if (mobile) return this._androidVersion;
    const v = this._desktopVersions?.[platform];
    return typeof v === "string" && v ? v : undefined;
  }
  /** TLS overrides from the manifest; set on install(). */
  get tls(): Record<string, unknown> | undefined { return this._tls; }

  /** Chromium version of the engine actually on disk (mac Framework
   *  `Versions/<ver>/`, win `<ver>.manifest`), or undefined on Linux. */
  private installedEngineVersion(): string | undefined {
    try {
      const plat = osPlatform();
      if (plat === "darwin") {
        const versions = join(this.engineRoot, "ShardX-Mac-arm64", "ShardX.app", "Contents",
          "Frameworks", "ShardX Framework.framework", "Versions");
        const v = readdirSync(versions).find((n) => n !== "Current" && /^\d/.test(n));
        return v;
      }
      if (plat === "win32") {
        // Only accept a `<version>.manifest` whose stem parses as a version,
        // so a stray/leftover manifest can't feed a bogus version.
        return readdirSync(join(this.engineRoot, "ShardX-Windows"))
          .filter((f) => f.endsWith(".manifest"))
          .map((f) => f.replace(/\.manifest$/, ""))
          .find((s) => /^\d/.test(s) && s.includes("."));
      }
      return undefined; // linux: no on-disk version marker
    } catch { return undefined; }
  }

  /** Effective installed version. Trusts the version recorded at install time
   *  (authoritative — written only after a successful extract) over re-reading
   *  it off disk, which can carry stale files from a previous version. On-disk
   *  detection is the fallback for legacy installs with no recorded version. */
  private effectiveInstalledVersion(local: Manifest): string | undefined {
    return local.installed_chromium_version ?? this.installedEngineVersion();
  }

  /** The engine on disk as recorded by the install: its Chromium version and engine build. */
  installedEngine(): { version: string; build?: string } | undefined {
    const local = this._checkedInProcess ? this.installedManifest : this.loadManifest();
    const version = this.effectiveInstalledVersion(local);
    return version ? { version, build: this.installedEngineBuild(local) } : undefined;
  }

  /** Build stamp on disk: `<engine>/shardx-build` when the archive ships one,
   *  else what was recorded at install time. */
  private installedEngineBuild(local: Manifest, root = this.engineRoot): string | undefined {
    try {
      const stamp = readFileSync(
        join(root, this.spec.binarySubpath[0], "shardx-build"), "utf8",
      ).trim();
      if (stamp) return stamp;
    } catch { /* archive predates the stamp */ }
    return local.installed_engine_build || undefined;
  }

  /** Dotted-numeric compare; non-numeric parts count as 0. */
  private static versionLt(a: string, b: string): boolean {
    const parts = (v: string) =>
      v.split(/[.\-+]/).map((p) => (/^\d+$/.test(p) ? Number(p) : 0));
    const pa = parts(a), pb = parts(b);
    for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
      const x = pa[i] ?? 0, y = pb[i] ?? 0;
      if (x !== y) return x < y;
    }
    return false;
  }

  /** Chromium version, `engine_build`, or the archive hash — any one of them
   *  means the engine moved. An unknown local value is not a mismatch. */
  private engineOutdated(
    local: Manifest,
    remote: { archives: Record<string, string>; chromiumVersion?: string; engineBuild?: string },
    root = this.engineRoot,
  ): boolean {
    if (remote.chromiumVersion !== undefined
        && this.effectiveInstalledVersion(local) !== remote.chromiumVersion) {
      return true;
    }
    const differs = (have?: string, want?: string) => !!have && !!want && have !== want;
    if (differs(this.installedEngineBuild(local, root), remote.engineBuild)) return true;
    return differs(local.browser_etag, remote.archives[this.spec.browser.key]);
  }

  // ---- manifest ----

  private loadManifest(): Manifest {
    try { return JSON.parse(readFileSync(this.manifestPath, "utf8")); }
    catch { return {}; }
  }
  private generationRoot(m: Manifest): string {
    if (m.engine_generation === undefined) return this.root;
    if (!/^[0-9a-f]{32}$/.test(m.engine_generation)) throw new Error("invalid engine generation in manifest.json");
    return join(this.root, "engines", m.engine_generation);
  }

  private saveManifest(m: Manifest): void {
    const tmp = join(this.root, `.manifest.${randomUUID()}.tmp`);
    try {
      writeFileSync(tmp, JSON.stringify(m, null, 2));
      renameSync(tmp, this.manifestPath);
    } finally {
      rmSync(tmp, { force: true });
    }
  }

  // ---- install ----

  /** One installer at a time per cache dir, across processes. */
  async install(opts: { force?: boolean } = {}): Promise<void> {
    if (this._checkedInProcess && !opts.force) return;
    // Fetched before the lock: a slow network must not hold other installers.
    const remote = await this.fetchManifest();
    mkdirSync(this.root, { recursive: true });
    const release = await acquireInstallLock(this.root);
    try {
      await this.installLocked(!!opts.force, remote);
    } finally {
      await release();
    }
  }

  private async installLocked(force: boolean, remote: RemoteManifest): Promise<void> {
    // Read the local manifest only now: a process that held the lock before us
    // may have installed what we came for.
    const local = this.loadManifest();
    const candidateRoot = this.generationRoot(local);
    // Refused rather than installed: this SDK could not configure it.
    if (remote.minSdkVersion && Runtime.versionLt(SDK_VERSION, remote.minSdkVersion)) {
      throw new Error(
        `this engine build needs @proxyshard/shardx ${remote.minSdkVersion} or newer — `
        + `you are on ${SDK_VERSION}; upgrade the SDK first`,
      );
    }
    // Unknown is never a mismatch, so adopt a stamp once or the first bump
    // never lands.
    if (this.installed && remote.engineBuild && !this.installedEngineBuild(local, candidateRoot)) {
      local.installed_engine_build = remote.engineBuild;
    }
    // Manifest unreachable → don't force a re-download.
    const needBrowser = force || !existsSync(join(candidateRoot, ...this.spec.binarySubpath)) || this.engineOutdated(local, remote, candidateRoot);
    if (needBrowser || (this.spec.widevine && !local.widevine_etag)) {
      const generation = randomUUID().replaceAll("-", "");
      const staging = join(this.root, `.engine-${generation}`);
      mkdirSync(staging);
      try {
        local.browser_etag = await this.downloadAndExtract(this.spec.browser, staging, remote.sha256);
        if (this.spec.widevine) {
          local.widevine_etag = await this.downloadAndExtract(this.spec.widevine, staging, remote.sha256);
          this.placeWidevine(staging);
        }
        if (!existsSync(join(staging, ...this.spec.binarySubpath))) throw new Error("engine archive is missing its executable");
        if (osPlatform() !== "win32") fixUnixExecBits(staging);
        const published = join(this.root, "engines", generation);
        mkdirSync(dirname(published), { recursive: true });
        await publishEngine(staging, published);
        local.engine_generation = generation;
        delete local.installed_chromium_version; // it named the engine before
        if (remote.engineBuild) local.installed_engine_build = remote.engineBuild;
      } finally {
        rmSync(staging, { recursive: true, force: true });
      }
    }
    // Record the version alongside the generation and commit both now: a failed
    // fingerprint download below must not cost the engine a second time.
    // Offline, the engine on disk is still the one recorded.
    local.installed_chromium_version = remote.chromiumVersion ?? local.installed_chromium_version ?? CHROMIUM_VERSION;
    if (remote.androidChromiumVersion) local.installed_android_chromium_version = remote.androidChromiumVersion;
    if (remote.desktopChromiumVersions) local.installed_desktop_chromium_versions = remote.desktopChromiumVersions;
    this.saveManifest(local);
    const remoteFp = remote.archives[FINGERPRINTS_ARCHIVE.key];
    const fpDirHasJson = readdirSync(this.fingerprintsDir).some((f) => f.endsWith(".json"));
    if (force || !fpDirHasJson || (remoteFp !== undefined && local.fingerprints_etag !== remoteFp)) {
      await this.installFingerprints(remote.sha256);
      if (remoteFp !== undefined) local.fingerprints_etag = remoteFp;
    }
    this.saveManifest(local);
    // Remember the engine version + grease so launch can normalise profiles.
    this._chromiumVersion = local.installed_chromium_version;
    this._greaseBrand = remote.greaseBrand;
    this._greaseVersion = remote.greaseVersion;
    this._androidVersion = remote.androidChromiumVersion ?? local.installed_android_chromium_version;
    this._desktopVersions = remote.desktopChromiumVersions ?? local.installed_desktop_chromium_versions;
    this._tls = remote.tls;

    this.engineRoot = this.generationRoot(local);
    this.installedManifest = { ...local };
    this._checkedInProcess = true;
  }

  // ---- helpers ----

  /** Fetch the version manifest (GitHub raw) — one request that yields every
   *  archive's current etag + the chromium version, replacing per-archive HEADs
   *  against R2/S3. Empty archives / undefined version when unreachable. */
  private async fetchManifest(): Promise<RemoteManifest> {
    try {
      const r = await fetch(MANIFEST_URL);
      if (!r.ok) return { archives: {}, sha256: {} };
      const data = await r.json() as { archives?: Record<string, string>; sha256?: Record<string, string>; chromium_version?: string; engine_build?: string | number; min_sdk_version?: string; grease_brand?: string; grease_version?: string; android_chromium_version?: string; desktop_chromium_versions?: Record<string, unknown>; tls?: Record<string, unknown> };
      const str = (v: unknown) => (typeof v === "string" ? v : undefined);
      const desktopVersions = (v: unknown): Record<string, string> | undefined => {
        if (!v || typeof v !== "object" || Array.isArray(v)) return undefined;
        const out = Object.fromEntries(Object.entries(v).filter(([, b]) => typeof b === "string" && b)) as Record<string, string>;
        return Object.keys(out).length ? out : undefined;
      };
      return {
        archives: (data && typeof data.archives === "object" && data.archives) || {},
        sha256: (data && typeof data.sha256 === "object" && data.sha256) || {},
        chromiumVersion: str(data?.chromium_version),
        // Written as a number or a string; both mean the same thing.
        engineBuild: typeof data?.engine_build === "number"
          ? String(data.engine_build)
          : str(data?.engine_build),
        minSdkVersion: str(data?.min_sdk_version),
        greaseBrand: str(data?.grease_brand),
        greaseVersion: str(data?.grease_version),
        androidChromiumVersion: str(data?.android_chromium_version),
        desktopChromiumVersions: desktopVersions(data?.desktop_chromium_versions),
        tls: (data?.tls && typeof data.tls === "object" && !Array.isArray(data.tls))
          ? data.tls as Record<string, unknown>
          : undefined,
      };
    } catch { return { archives: {}, sha256: {} }; }
  }

  private async downloadAndExtract(
    arch: Archive, dest: string, sha256: Record<string, string>,
  ): Promise<string> {
    const url = `${PUB_BASE}/${arch.key}`;
    mkdirSync(dest, { recursive: true });
    const tmp = join(dest, `.${arch.key}.${randomUUID()}.tmp`);

    const r = await fetch(url);
    if (!r.ok || !r.body) throw new Error(`download ${arch.key}: HTTP ${r.status}`);
    const etag = r.headers.get("etag")?.replace(/^"|"$/g, "") ?? "";
    const total = Number(r.headers.get("content-length") ?? 0);

    let received = 0;
    const hash = createHash("sha256");
    const reader = r.body.getReader();
    const out = createWriteStream(tmp);
    const stream = new Readable({
      async read() {
        const { value, done } = await reader.read();
        if (done) { this.push(null); return; }
        received += value.byteLength;
        hash.update(value);
        if (arch.label) {/* throttle: rounded percent */}
        this.push(Buffer.from(value));
      },
    });
    // Wire progress in a parallel listener so pipeline stays clean.
    if (this.progress) {
      stream.on("data", () => this.progress!(arch.label, received, total));
    }
    await pipeline(stream, out);
    checkSha256(arch.key, sha256[arch.key], hash.digest("hex"), tmp);

    // Extract.  IMPORTANT: on macOS/Linux shell out to the system
    // `unzip`, which preserves the symlinks (every `Versions/Current/...`
    // link in a `.app` framework) and the +x bit on every helper
    // executable.  bsdtar is used on Windows, where neither applies.
    if (osPlatform() === "win32") {
      extractZipArchive(tmp, dest);
    } else {
      systemUnzip(tmp, dest);
    }
    rmSync(tmp, { force: true });
    return etag;
  }

  private placeWidevine(root: string): void {
    if (!this.spec.widevine) return;
    const wrapper = this.spec.widevine.key.replace(/\.zip$/, "");
    const src = join(root, wrapper, "WidevineCdm");
    if (!existsSync(src)) throw new Error("Widevine archive is missing WidevineCdm");
    let parts = this.spec.widevineSubpath;
    if (osPlatform() === "darwin") {
      const versions = join(root, this.spec.binarySubpath[0], "ShardX.app", "Contents", "Frameworks", "ShardX Framework.framework", "Versions");
      const version = readdirSync(versions).find((v) => /^\d/.test(v));
      if (!version) throw new Error("engine archive is missing its framework version");
      parts = parts.map((p) => p === CHROMIUM_VERSION ? version : p);
    }
    const dst = join(root, ...parts);
    if (existsSync(dst)) rmSync(dst, { recursive: true, force: true });
    mkdirSync(dirname(dst), { recursive: true });
    renameSync(src, dst);
    rmSync(join(root, wrapper), { recursive: true, force: true });
  }

  private async installFingerprints(sha256: Record<string, string>): Promise<void> {
    const url = `${PUB_BASE}/${FINGERPRINTS_ARCHIVE.key}`;
    const staging = join(this.fingerprintsDir, ".staging");
    if (existsSync(staging)) rmSync(staging, { recursive: true, force: true });
    mkdirSync(staging, { recursive: true });
    const tmp = join(staging, "bundle.zip");

    const r = await fetch(url);
    if (!r.ok || !r.body) throw new Error(`download fingerprints: HTTP ${r.status}`);
    const total = Number(r.headers.get("content-length") ?? 0);

    let received = 0;
    const hash = createHash("sha256");
    const reader = r.body.getReader();
    const out = createWriteStream(tmp);
    const stream = new Readable({
      async read() {
        const { value, done } = await reader.read();
        if (done) { this.push(null); return; }
        received += value.byteLength;
        hash.update(value);
        this.push(Buffer.from(value));
      },
    });
    if (this.progress) {
      stream.on("data", () => this.progress!(FINGERPRINTS_ARCHIVE.label, received, total));
    }
    await pipeline(stream, out);
    checkSha256(FINGERPRINTS_ARCHIVE.key, sha256[FINGERPRINTS_ARCHIVE.key], hash.digest("hex"), tmp);

    // Fingerprints bundle is plain JSON files — no symlinks or exec bits
    // to preserve, so the plain zip path is fine on every platform.
    extractZipArchive(tmp, staging);

    const srcDir = join(staging, FINGERPRINTS_TOP_DIR);
    const walk = existsSync(srcDir) ? srcDir : staging;
    for (const name of readdirSync(walk)) {
      if (!name.endsWith(".json")) continue;
      const dst = join(this.fingerprintsDir, name);
      // Always overwrite bundled templates so engine-version bumps reach
      // existing libraries; user-added files (other names) are never iterated.
      copyFileSync(join(walk, name), dst);
    }
    rmSync(staging, { recursive: true, force: true });
  }
}

/** Only the bytes the manifest names are extracted. An archive the manifest
 *  has no hash for (or no manifest at all) is refused too: the bucket is not
 *  this fork's, and the engine runs with every profile's cookies. */
/** Rename a complete engine folder into place. On Windows that fails with EPERM, EACCES or EBUSY while a
 *  virus scanner has a file in it open, so it is tried for ten seconds before the download is lost. */
export async function publishEngine(staging: string, published: string): Promise<void> {
  const deadline = Date.now() + 10_000;
  for (;;) {
    try {
      return renameSync(staging, published);
    } catch (error) {
      const held = ["EPERM", "EACCES", "EBUSY"].includes((error as NodeJS.ErrnoException).code ?? "");
      if (osPlatform() !== "win32" || !held || Date.now() >= deadline) throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

/** Persistent cache-scoped OS lock. Whole-file flock on Unix, LockFileEx on
 *  Windows, matching Python and Rust. Never unlink the file on release.
 *  The holder may be downloading the engine, so the wait is long; the OS frees the lock if it dies. */
export async function acquireInstallLock(root: string, timeoutMs = 600_000): Promise<() => Promise<void>> {
  mkdirSync(root, { recursive: true });
  const lock = join(realpathSync(root), ".install.lock");
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const guard = await tryOpenLock(lock, Lock.Exclusive, {
      fs: { open: (file) => open(file, "a+", 0o600) },
    });
    if (guard) return () => guard.drop();
    if (Date.now() >= deadline) throw new Error(`another process is installing the engine (${lock})`);
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
}

function checkSha256(key: string, expected: string | undefined, actual: string, tmp: string): void {
  if (expected && expected.toLowerCase() === actual) return;
  rmSync(tmp, { force: true });
  throw new Error(expected
    ? `${key} does not match the SHA-256 in the engine manifest; not installed`
    : `the engine manifest has no SHA-256 for ${key}; not installed`);
}

/** Extract via /usr/bin/unzip — preserves symlinks and permission
 *  bits that a plain zip reader drops.  Required for any macOS .app
 *  bundle (Versions/Current symlinks + Helper exec bits).
 *
 *  Accepts exit code 0 (clean) and 1 (warnings — e.g. "backslashes in
 *  path" for archives zipped on Windows; extraction still completes
 *  correctly).  Only 2+ are real fatal errors per unzip(1). */
function systemUnzip(archive: string, dest: string): void {
  mkdirSync(dest, { recursive: true });
  const r = spawnSync("unzip", ["-q", "-o", archive, "-d", dest], {
    stdio: ["ignore", "ignore", "pipe"],
  });
  if (r.error) {
    if ((r.error as NodeJS.ErrnoException).code === "ENOENT") {
      throw new Error(
        "system `unzip` not found — install with `apt install unzip` / `brew install unzip`",
      );
    }
    throw r.error;
  }
  if ((r.status ?? 0) > 1) {
    const err = r.stderr?.toString().slice(0, 400) ?? `exit ${r.status}`;
    throw new Error(`unzip failed for ${archive} (exit ${r.status}): ${err}`);
  }
}

/** ELF + Mach-O magic bytes; first 4 bytes tell us a file is a native
 *  executable that needs the +x bit, regardless of what zip stored. */
const NATIVE_MAGIC: ReadonlyArray<Buffer> = [
  Buffer.from([0x7f, 0x45, 0x4c, 0x46]),                  // ELF
  Buffer.from([0xfe, 0xed, 0xfa, 0xcf]),                  // Mach-O 64 BE
  Buffer.from([0xcf, 0xfa, 0xed, 0xfe]),                  // Mach-O 64 LE
  Buffer.from([0xfe, 0xed, 0xfa, 0xce]),                  // Mach-O 32 BE
  Buffer.from([0xce, 0xfa, 0xed, 0xfe]),                  // Mach-O 32 LE
  Buffer.from([0xca, 0xfe, 0xba, 0xbe]),                  // Mach-O universal BE
  Buffer.from([0xbe, 0xba, 0xfe, 0xca]),                  // Mach-O universal LE
];

/** Walk `root` and add +x to every file whose first 4 bytes match a known
 *  native-binary magic.  Required because Windows zip producers don't
 *  store Unix exec bits, so chrome / chrome_crashpad_handler / chrome_sandbox
 *  all come out non-executable on Linux. */
function fixUnixExecBits(root: string): void {
  const walk = (dir: string): void => {
    for (const ent of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, ent.name);
      if (ent.isSymbolicLink()) continue;
      if (ent.isDirectory()) { walk(p); continue; }
      if (!ent.isFile()) continue;
      try {
        const fd = openSync(p, "r");
        const buf = Buffer.alloc(4);
        readSync(fd, buf, 0, 4, 0);
        closeSync(fd);
        if (NATIVE_MAGIC.some((m) => buf.equals(m))) {
          chmodSync(p, lstatSync(p).mode | 0o111);
        }
      } catch { /* skip unreadable / racing files */ }
    }
  };
  walk(root);
}

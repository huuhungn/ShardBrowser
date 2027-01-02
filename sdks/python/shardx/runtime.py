"""Runtime cache: download ShardX engine + Widevine CDM + fingerprint library
from the ProxyShard CDN, extract into a per-user cache dir, place Widevine
inside the engine bundle, and remember etags so subsequent runs are
zero-network. Mirrors src-tauri/src/runtime.rs in the launcher."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import tarfile
import time
import uuid
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Optional

import httpx

PUB_BASE = "https://pub-e57a7c60f6934eb09a6600bf2fc59cdc.r2.dev"
CHROMIUM_VERSION = "159.0.8154.58"
# This SDK's own version, compared against the manifest's `min_sdk_version`.
SDK_VERSION = "2.1.0"
# Version manifest (GitHub raw) — one tiny GET tells us every archive's current
# etag, so we never poll R2/S3 (no per-archive HEAD). Updated archives are then
# pulled from PUB_BASE only when their etag changed.
MANIFEST_URL = "https://raw.githubusercontent.com/huuhungn/ShardBrowser/main/runtime.json"

# Default cache: ~/Library/Application Support/shardx-sdk (mac),
# %LOCALAPPDATA%\shardx-sdk (win), ~/.cache/shardx-sdk (linux).
def say(text: str) -> None:
    """Print a line with escapes for what stdout cannot write: on Windows a redirected one often knows
    one alphabet only, and a folder name outside it must not stop a launch."""
    encoding = getattr(sys.stdout, "encoding", None) or "utf-8"
    print(text.encode(encoding, "backslashreplace").decode(encoding), flush=True)


def _default_cache_dir() -> Path:
    if sys.platform == "darwin":
        return Path.home() / "Library" / "Application Support" / "shardx-sdk"
    if sys.platform == "win32":
        return Path(os.environ.get("LOCALAPPDATA", Path.home())) / "shardx-sdk"
    return Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "shardx-sdk"

RUNTIME_DIR = _default_cache_dir()


@dataclass(frozen=True)
class Archive:
    key: str           # filename in R2 bucket
    label: str         # human-readable for progress callbacks


@dataclass(frozen=True)
class HostSpec:
    browser: Archive
    widevine: Optional[Archive]
    binary_subpath: tuple[str, ...]   # path under runtime/ to the executable
    widevine_subpath: tuple[str, ...] # destination for the WidevineCdm dir


def host_spec() -> HostSpec:
    sysname = sys.platform
    arch = platform.machine().lower()
    if sysname == "darwin" and arch in ("arm64", "aarch64"):
        return HostSpec(
            browser=Archive("ShardX-Mac-arm64.zip", "ShardX browser (macOS arm64)"),
            widevine=Archive("ShardX-Widevine-Mac-arm64.zip", "Widevine CDM"),
            binary_subpath=("ShardX-Mac-arm64", "ShardX.app", "Contents", "MacOS", "ShardX"),
            widevine_subpath=("ShardX-Mac-arm64", "ShardX.app", "Contents", "Frameworks",
                              "ShardX Framework.framework", "Versions", CHROMIUM_VERSION,
                              "Libraries", "WidevineCdm"),
        )
    if sysname == "win32" and arch in ("amd64", "x86_64"):
        return HostSpec(
            browser=Archive("ShardX-Windows.zip", "ShardX browser (Windows x64)"),
            widevine=Archive("ShardX-Widevine-Win.zip", "Widevine CDM"),
            binary_subpath=("ShardX-Windows", "chrome.exe"),
            widevine_subpath=("ShardX-Windows", "WidevineCdm"),
        )
    if sysname.startswith("linux") and arch in ("x86_64", "amd64"):
        return HostSpec(
            browser=Archive("ShardX-Linux.zip", "ShardX browser (Linux x64)"),
            widevine=Archive("ShardX-Widevine-Linux.zip", "Widevine CDM"),
            binary_subpath=("ShardX-Linux", "chrome"),
            widevine_subpath=("ShardX-Linux", "WidevineCdm"),
        )
    raise RuntimeError(
        f"Unsupported host: {sysname}/{arch}. ShardX ships mac-arm64, win-x64, linux-x64."
    )


FINGERPRINTS_ARCHIVE = Archive("ShardX-Fingerprints.zip", "Fingerprint library")
FINGERPRINTS_TOP_DIR = "shardx-fingerprints"


ProgressCb = Callable[[str, int, int], None]   # (label, received, total)


def apply_engine_version(
    config: dict,
    chromium_version: str,
    grease_brand: Optional[str] = None,
    grease_version: Optional[str] = None,
    tls: Optional[dict] = None,
    android_version: Optional[str] = None,
) -> None:
    """Normalise a profile config's spoofed Chrome version to `chromium_version`
    (e.g. "156.0.8078.48") so it always matches the running engine — bumps
    `navigator.user_agent` (Chrome/<major>.0.0.0) and the version fields in
    `client_hints`: brand_version / brand_full_version / chrome_build /
    chrome_patch (derived from the version) plus, when supplied, grease_brand /
    grease_version / grease_full_version (GREASE rotates per release, so it
    can't be derived — it comes from the manifest). Leaves platform_version,
    architecture, etc. intact. Mutates `config` in place. SDK equivalent of the
    launcher's post-update profile migration.

    `tls` carries the manifest's TLS block. Only the keys it actually contains
    are overwritten, so a profile's own `shuffle_extensions` (or any field the
    manifest does not ship) survives, and a profile with no `tls` block is left
    alone — absent means "use the engine default", not "stale". Without this the
    profile keeps the previous release's signature_algorithms while the engine
    advertises the new ones, and the JA4 hash no longer matches the Chrome
    version the profile claims: 152 added the ML-DSA schemes 0x0904-0x0906, so
    a 149-era profile is eleven entries short and reads as a mismatch.

    `android_version` is the build this profile's OS is shipped, when it is not
    `chromium_version`: the Chrome for Android build of the same major for a
    phone (a phone reporting a desktop build claims one no phone has), or the
    manifest's `desktop_chromium_versions` entry for a desktop profile (158
    went out as .37 for macOS and Windows and .36 for Linux)."""
    parts = chromium_version.split(".")
    if len(parts) != 4:
        return
    major = parts[0]
    if android_version and len(android_version.split(".")) == 4 and android_version.split(".")[0] == major:
        chromium_version = android_version
        parts = chromium_version.split(".")
    try:
        build = int(parts[2])
        patch = int(parts[3])
    except ValueError:
        build = patch = None

    nav = config.get("navigator")
    if isinstance(nav, dict) and isinstance(nav.get("user_agent"), str):
        ua = nav["user_agent"]
        idx = ua.find("Chrome/")
        if idx >= 0:
            rest = ua[idx + 7:]
            end = rest.find(" ")
            tail = rest[end:] if end >= 0 else ""
            nav["user_agent"] = f"{ua[:idx]}Chrome/{major}.0.0.0{tail}"

    ch = config.get("client_hints")
    if isinstance(ch, dict):
        ch["brand_version"] = major
        ch["brand_full_version"] = chromium_version
        if build is not None:
            ch["chrome_build"] = build
        if patch is not None:
            ch["chrome_patch"] = patch
        if grease_brand:
            ch["grease_brand"] = grease_brand
        if grease_version:
            ch["grease_version"] = grease_version
            ch["grease_full_version"] = f"{grease_version}.0.0.0"

    cfg_tls = config.get("tls")
    if isinstance(tls, dict) and isinstance(cfg_tls, dict):
        cfg_tls.update(tls)


# The brand Chrome lists in `userAgentData.brands` and `Sec-CH-UA`, Android included.
_CHROME_BRAND = "Google Chrome"


def ensure_name(config: dict, profile_id: str) -> None:
    """Name a profile that has no name: the engine refuses the whole fingerprint
    without one, says nothing, and shows pages this computer's own values.
    Mutates `config` in place."""
    if not isinstance(config.get("name"), str) or not config["name"]:
        config["name"] = profile_id or "anonymous"


def apply_chrome_brand(config: dict) -> None:
    """Name the brand on a profile that names none, so the brand list is
    Chrome's and not only "Chromium" and GREASE; a brand the profile names
    stays. Launch calls it for phone profiles, whose library templates lacked
    the field. Mutates `config` in place."""
    ch = config.get("client_hints")
    if not isinstance(ch, dict):
        return
    if isinstance(ch.get("brand"), str) and ch["brand"]:
        return
    ch["brand"] = _CHROME_BRAND


# WebGPU features Chrome 156 reports on Apple M-series that older templates lack.
_APPLE_WEBGPU_ADDED = ("texture-compression-unaligned",)
# Chrome 157 adds these from M2 on (Dawn: Apple8 with Mac2, or Apple9); M1 has none.
_APPLE_M2_WEBGPU_ADDED = ("atomic-vec2u-min-max",)


def apply_apple_webgpu_features(config: dict) -> None:
    """Add the Apple M-series WebGPU features to a profile's `webgpu.features`,
    in sorted place; touches nothing else. An absent or empty list means "the
    host's own" and stays as it is. Mutates `config` in place."""
    webgl = config.get("webgl")
    webgpu = config.get("webgpu")
    renderer = webgl.get("renderer") if isinstance(webgl, dict) else None
    if not isinstance(renderer, str) or not isinstance(webgpu, dict) or webgpu.get("vendor") != "apple":
        return
    gen = re.search(r"Apple M(\d+)", renderer)
    if not gen:
        return
    features = webgpu.get("features")
    if not isinstance(features, list) or not features:
        return
    m2 = _APPLE_M2_WEBGPU_ADDED if int(gen.group(1)) >= 2 else ()
    for feat in _APPLE_WEBGPU_ADDED + m2:
        if feat in features:
            continue
        i = next((k for k, v in enumerate(features) if isinstance(v, str) and v > feat), len(features))
        features.insert(i, feat)


# Engines, as (Chromium version, engine build), that crash when a profile claiming
# desktop Linux runs behind a proxy (ProxyShard/ShardBrowser#234).
LINUX_PROXY_CRASH_ENGINES = (("159.0.8154.58", "1"), ("159.0.8154.59", "1"))


def linux_proxy_crashes(version: str, build: Optional[str] = None) -> bool:
    """Whether an engine is in the list; an unknown build matches on the version alone."""
    return any(v == version and (build or b) == b for v, b in LINUX_PROXY_CRASH_ENGINES)


class Runtime:
    """Owns the cache dir and the install/update lifecycle."""

    def __init__(
        self,
        cache_dir: Optional[str | Path] = None,
        progress: Optional[ProgressCb] = None,
        profiles_dir: Optional[str | Path] = None,
    ):
        self.root = Path(cache_dir) if cache_dir else RUNTIME_DIR
        self.root.mkdir(parents=True, exist_ok=True)
        # Per-profile user-data-dir tree.  Defaults to `./shardx-profiles/`
        # next to the running script so the user can find cookies / cache
        # easily; override with `profiles_dir=...`.  Engine assets stay
        # in `cache_dir`.
        self._profiles_root = Path(profiles_dir).resolve() if profiles_dir else None
        self._progress = progress
        self._spec = host_spec()
        self._installed_manifest = self._load_manifest()
        self._engine_root = self._generation_root(self._installed_manifest)
        # Engine chromium version (manifest-driven; set on install()). Used by
        # launch to normalise profile UA + client_hints to the running engine.
        self._chromium_version = CHROMIUM_VERSION
        # GREASE brand/version from the manifest (rotates per release; can't be
        # derived from the version number). Applied to profiles on launch.
        self._grease_brand: Optional[str] = None
        self._grease_version: Optional[str] = None
        # Chrome for Android build of the engine's major, for phone profiles.
        self._android_version: Optional[str] = None
        # The build each desktop OS is shipped ({"macOS": ..., "Windows": ..., "Linux": ...}),
        # when it is not the engine's own: 158 went out as .37 for macOS and Windows and .36
        # for Linux.
        self._desktop_versions: Optional[dict] = None
        # TLS block from the manifest (signature_algorithms / cipher_suites).
        # Applied to profiles on launch so the JA4 hash keeps matching the
        # Chrome version the profile claims.
        self._tls: Optional[dict] = None
        # Set to True after a successful in-process install() so subsequent
        # launches in the same process skip the R2 HEAD round-trip (~1 s
        # over a clean connection).  Cleared by `install(force=True)`.
        self._checked_in_process = False

    @property
    def profiles_root(self) -> Path:
        d = self._profiles_root if self._profiles_root else self.root / "profiles"
        d.mkdir(parents=True, exist_ok=True)
        return d

    # ---- paths ----

    @property
    def manifest_path(self) -> Path:
        return self.root / "manifest.json"

    @property
    def binary_path(self) -> Path:
        return self._engine_root.joinpath(*self._spec.binary_subpath)

    @property
    def fingerprints_dir(self) -> Path:
        d = self.root / "fingerprints"
        d.mkdir(parents=True, exist_ok=True)
        return d

    @property
    def installed(self) -> bool:
        return self.binary_path.exists()

    @property
    def chromium_version(self) -> str:
        """Engine chromium version (manifest-driven; set on install())."""
        return self._chromium_version

    @property
    def grease_brand(self) -> Optional[str]:
        """GREASE brand from the manifest (e.g. "Not)A;Brand"); set on install()."""
        return self._grease_brand

    @property
    def grease_version(self) -> Optional[str]:
        """GREASE version from the manifest (e.g. "24"); set on install()."""
        return self._grease_version

    @property
    def android_chromium_version(self) -> Optional[str]:
        """Chrome for Android build phone profiles report; set on install()."""
        return self._android_version

    @property
    def desktop_chromium_versions(self) -> Optional[dict]:
        """The build each desktop OS reports, keyed as navigator.platform names it; set on
        install()."""
        return self._desktop_versions

    def claimed_chromium_version(self, platform: str, mobile: bool) -> Optional[str]:
        """The build a profile of this platform reports instead of `chromium_version`, if any."""
        if mobile:
            return self._android_version
        v = (self._desktop_versions or {}).get(platform)
        return v if isinstance(v, str) and v else None

    @property
    def tls(self) -> Optional[dict]:
        """TLS overrides from the manifest; set on install()."""
        return self._tls

    def _installed_engine_version(self) -> Optional[str]:
        """Chromium version of the engine actually on disk — read from the
        mac Framework `Versions/<ver>/` dir or the win `<ver>.manifest` file.
        Returns None on Linux (no on-disk version marker) or when unreadable."""
        try:
            if sys.platform == "darwin":
                versions = self._engine_root / "ShardX-Mac-arm64" / "ShardX.app" / "Contents" / \
                    "Frameworks" / "ShardX Framework.framework" / "Versions"
                for entry in versions.iterdir():
                    if entry.name != "Current" and entry.name[:1].isdigit():
                        return entry.name
                return None
            if sys.platform == "win32":
                # Only accept a `<version>.manifest` whose stem parses as a
                # version, so a stray/leftover manifest can't pin a bogus version.
                for entry in (self._engine_root / "ShardX-Windows").iterdir():
                    if entry.suffix == ".manifest" and entry.stem[:1].isdigit() and "." in entry.stem:
                        return entry.stem
                return None
            return None
        except OSError:
            return None

    def _installed_engine_build(self, local: dict, root: Optional[Path] = None) -> Optional[str]:
        """Build stamp on disk: `<engine>/shardx-build` when the archive ships
        one, else what was recorded at install time."""
        try:
            stamp = ((root or self._engine_root) / self._spec.binary_subpath[0] / "shardx-build").read_text(encoding="utf-8").strip()
            if stamp:
                return stamp
        except OSError:
            pass
        return local.get("installed_engine_build") or None

    def installed_engine(self) -> Optional[tuple[str, Optional[str]]]:
        """The engine on disk as (Chromium version, engine build), from what the install recorded."""
        local = self._installed_manifest if self._checked_in_process else self._load_manifest()
        version = self._effective_installed_version(local)
        return (version, self._installed_engine_build(local)) if version else None

    def _effective_installed_version(self, local: dict) -> Optional[str]:
        """Effective installed version. Trusts the version recorded at install
        time (authoritative — written only after a successful extract) over
        re-reading it off disk, which can carry stale files from a previous
        version. On-disk detection is the fallback for legacy installs."""
        return local.get("installed_chromium_version") or self._installed_engine_version()

    # ---- manifest ----

    def _load_manifest(self) -> dict:
        try:
            return json.loads(self.manifest_path.read_text(encoding="utf-8"))
        except Exception:
            return {}

    def _generation_root(self, manifest: dict) -> Path:
        generation = manifest.get("engine_generation")
        if generation is None:
            return self.root
        if not isinstance(generation, str) or not re.fullmatch(r"[0-9a-f]{32}", generation):
            raise RuntimeError("invalid engine generation in manifest.json")
        return self.root / "engines" / generation

    def _save_manifest(self, m: dict) -> None:
        tmp = self.root / f".manifest.{uuid.uuid4().hex}.tmp"
        try:
            tmp.write_text(json.dumps(m, indent=2), encoding="utf-8")
            os.replace(tmp, self.manifest_path)
        finally:
            tmp.unlink(missing_ok=True)

    # ---- install ----

    @staticmethod
    def _version_lt(a: str, b: str) -> bool:
        """Dotted-numeric compare; non-numeric parts count as 0."""
        def parts(v: str) -> list:
            out = []
            for chunk in v.replace("-", ".").replace("+", ".").split("."):
                out.append(int(chunk) if chunk.isdigit() else 0)
            return out
        pa, pb = parts(a), parts(b)
        for i in range(max(len(pa), len(pb))):
            x = pa[i] if i < len(pa) else 0
            y = pb[i] if i < len(pb) else 0
            if x != y:
                return x < y
        return False

    def _engine_outdated(self, local: dict, manifest: dict, root: Optional[Path] = None) -> bool:
        """Chromium version, `engine_build`, or the archive hash — any one of
        them means the engine moved. An unknown local value is not a mismatch."""
        remote_ver = manifest.get("chromium_version")
        if remote_ver and self._effective_installed_version(local) != remote_ver:
            return True

        def differs(have, want) -> bool:
            return bool(have) and bool(want) and have != want

        if differs(self._installed_engine_build(local, root), manifest.get("engine_build")):
            return True
        archives = manifest.get("archives") if isinstance(manifest.get("archives"), dict) else {}
        return differs(local.get("browser_etag"), archives.get(self._spec.browser.key))

    def install(self, force: bool = False) -> None:
        """Idempotent — re-checks remote etag, skips when nothing changed.
        Within a single process, subsequent calls are no-ops unless `force=True`.
        One installer at a time per cache dir, across processes.
        """
        if self._checked_in_process and not force:
            return
        # Fetched before the lock: a slow network must not hold other installers.
        manifest = self._fetch_manifest()
        self.root.mkdir(parents=True, exist_ok=True)
        with _install_lock(self.root):
            self._install_locked(force, manifest)

    def _install_locked(self, force: bool, manifest: dict) -> None:
        # Read the local manifest only now: a process that held the lock before
        # us may have installed what we came for.
        local = self._load_manifest()
        candidate_root = self._generation_root(local)
        remote = manifest.get("archives") if isinstance(manifest.get("archives"), dict) else {}
        hashes = manifest.get("sha256")
        hashes = hashes if isinstance(hashes, dict) else {}
        # Refused rather than installed: this SDK could not configure it.
        min_sdk = manifest.get("min_sdk_version")
        if min_sdk and self._version_lt(SDK_VERSION, str(min_sdk)):
            raise RuntimeError(
                f"this engine build needs shardx {min_sdk} or newer — "
                f"you are on {SDK_VERSION}; upgrade the SDK first"
            )
        # Unknown is never a mismatch, so adopt a stamp once or the first bump
        # never lands.
        if self.installed and manifest.get("engine_build") \
                and not self._installed_engine_build(local, candidate_root):
            local["installed_engine_build"] = manifest["engine_build"]
        # A None manifest (unreachable) must NOT force a re-download.
        need_browser = force or not candidate_root.joinpath(*self._spec.binary_subpath).is_file() or self._engine_outdated(local, manifest, candidate_root)
        if need_browser or (self._spec.widevine and not local.get("widevine_etag")):
            generation = uuid.uuid4().hex
            staging = self.root / f".engine-{generation}"
            staging.mkdir()
            try:
                local["browser_etag"] = self._download_and_extract(self._spec.browser, staging, hashes)
                if self._spec.widevine:
                    local["widevine_etag"] = self._download_and_extract(self._spec.widevine, staging, hashes)
                    self._place_widevine(staging)
                binary = staging.joinpath(*self._spec.binary_subpath)
                if not binary.is_file():
                    raise RuntimeError(f"engine archive is missing {binary.name}")
                if sys.platform != "win32":
                    _fix_unix_exec_bits(staging)
                published = self.root / "engines" / generation
                published.parent.mkdir(exist_ok=True)
                _publish_engine(staging, published)
                local["engine_generation"] = generation
                local.pop("installed_chromium_version", None)  # it named the engine before
                if manifest.get("engine_build"):
                    local["installed_engine_build"] = manifest["engine_build"]
            finally:
                shutil.rmtree(staging, ignore_errors=True)
        # Record the version alongside the generation and commit both now: a failed
        # fingerprint download below must not cost the engine a second time.
        # Offline, the engine on disk is still the one recorded.
        local["installed_chromium_version"] = (manifest.get("chromium_version")
                                               or local.get("installed_chromium_version") or CHROMIUM_VERSION)
        if manifest.get("android_chromium_version"):
            local["installed_android_chromium_version"] = manifest["android_chromium_version"]
        if isinstance(manifest.get("desktop_chromium_versions"), dict) and manifest["desktop_chromium_versions"]:
            local["installed_desktop_chromium_versions"] = manifest["desktop_chromium_versions"]
        self._save_manifest(local)
        # Fingerprints — additive seed (etag changed → re-extract, never
        # overwrites user-renamed files).
        fp_remote = remote.get(FINGERPRINTS_ARCHIVE.key)
        need_fp = force or not any(self.fingerprints_dir.glob("*.json")) or \
            (fp_remote is not None and local.get("fingerprints_etag") != fp_remote)
        if need_fp:
            self._install_fingerprints(hashes)
            if fp_remote is not None:
                local["fingerprints_etag"] = fp_remote
        self._save_manifest(local)
        # Remember the engine version so launch can normalise profiles to it.
        self._chromium_version = local["installed_chromium_version"]
        self._grease_brand = manifest.get("grease_brand") or None
        self._grease_version = manifest.get("grease_version") or None
        self._android_version = (manifest.get("android_chromium_version")
                                 or local.get("installed_android_chromium_version") or None)
        dv = manifest.get("desktop_chromium_versions")
        if not isinstance(dv, dict) or not dv:
            dv = local.get("installed_desktop_chromium_versions")
        self._desktop_versions = dv if isinstance(dv, dict) and dv else None
        remote_tls = manifest.get("tls")
        self._tls = remote_tls if isinstance(remote_tls, dict) else None
        self._engine_root = self._generation_root(local)
        self._installed_manifest = local.copy()
        self._checked_in_process = True

    def _fetch_manifest(self) -> dict:
        """Fetch the version manifest (GitHub raw) — one request that yields
        every archive's current etag + the chromium version, replacing
        per-archive HEADs against R2/S3. Returns the parsed manifest, or {}
        when unreachable."""
        try:
            with httpx.Client(timeout=8.0, follow_redirects=True) as c:
                r = c.get(MANIFEST_URL)
                if r.status_code != 200:
                    return {}
                data = r.json()
                return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _download_and_extract(self, arch: Archive, dest: Path, hashes: dict) -> str:
        url = f"{PUB_BASE}/{arch.key}"
        tmp = dest / f".{arch.key}.{uuid.uuid4().hex}.tmp"
        tmp.parent.mkdir(parents=True, exist_ok=True)
        etag = ""
        digest = hashlib.sha256()
        with httpx.stream("GET", url, timeout=None, follow_redirects=True) as r:
            r.raise_for_status()
            etag = r.headers.get("etag", "").strip('"')
            total = int(r.headers.get("content-length", 0))
            received = 0
            with tmp.open("wb") as f:
                for chunk in r.iter_bytes(chunk_size=1 << 16):
                    f.write(chunk)
                    digest.update(chunk)
                    received += len(chunk)
                    if self._progress:
                        self._progress(arch.label, received, total)
        _check_sha256(arch.key, hashes.get(arch.key), digest.hexdigest(), tmp)
        # Extract.  IMPORTANT: on macOS/Linux we shell out to the system
        # `unzip` instead of Python's `zipfile` because zipfile cannot
        # restore symlinks (every `Versions/Current/...` link in a `.app`
        # framework gets written as a 24-byte text file) and drops the
        # +x permission bits on every helper executable.  The result
        # extracts cleanly but fails to launch — GPU helper can't find
        # the framework dylib and the engine FATALs on first child.
        if sys.platform == "win32":
            with zipfile.ZipFile(tmp) as z:
                z.extractall(dest)
        else:
            _system_unzip(tmp, dest)
        tmp.unlink(missing_ok=True)
        return etag

    def _place_widevine(self, root: Path) -> None:
        if not self._spec.widevine:
            return
        # Source dir inside the extracted Widevine archive (mirrors the
        # `ShardX-Widevine-<plat>/WidevineCdm` layout from the launcher).
        wrapper_name = self._spec.widevine.key.removesuffix(".zip")
        src = root / wrapper_name / "WidevineCdm"
        if not src.is_dir():
            raise RuntimeError("Widevine archive is missing WidevineCdm")
        parts = list(self._spec.widevine_subpath)
        if sys.platform == "darwin":
            versions = root.joinpath(*self._spec.binary_subpath[:1], "ShardX.app", "Contents", "Frameworks", "ShardX Framework.framework", "Versions")
            version = next(p.name for p in versions.iterdir() if p.is_dir() and p.name[0].isdigit())
            parts = [version if p == CHROMIUM_VERSION else p for p in parts]
        dst = root.joinpath(*parts)
        if dst.exists():
            shutil.rmtree(dst)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(src), str(dst))
        shutil.rmtree(root / wrapper_name, ignore_errors=True)

    def _install_fingerprints(self, hashes: dict) -> None:
        url = f"{PUB_BASE}/{FINGERPRINTS_ARCHIVE.key}"
        staging = self.fingerprints_dir / ".staging"
        if staging.exists():
            shutil.rmtree(staging)
        staging.mkdir(parents=True, exist_ok=True)
        tmp = staging / "bundle.zip"
        digest = hashlib.sha256()
        with httpx.stream("GET", url, timeout=None, follow_redirects=True) as r:
            r.raise_for_status()
            total = int(r.headers.get("content-length", 0))
            received = 0
            with tmp.open("wb") as f:
                for chunk in r.iter_bytes(chunk_size=1 << 16):
                    f.write(chunk)
                    digest.update(chunk)
                    received += len(chunk)
                    if self._progress:
                        self._progress(FINGERPRINTS_ARCHIVE.label, received, total)
        _check_sha256(FINGERPRINTS_ARCHIVE.key, hashes.get(FINGERPRINTS_ARCHIVE.key),
                      digest.hexdigest(), tmp)
        # Fingerprints bundle is plain JSON files — `zipfile` is fine
        # everywhere (no symlinks / exec bits to preserve).
        with zipfile.ZipFile(tmp) as z:
            z.extractall(staging)
        # Move *.json from the wrapper dir into fingerprints/, additive
        # Always overwrite bundled templates so engine-version bumps reach
        # existing libraries; user-added files (other names) are never iterated.
        src_dir = staging / FINGERPRINTS_TOP_DIR
        walk = src_dir if src_dir.exists() else staging
        for p in walk.iterdir():
            if p.suffix == ".json":
                shutil.copy(p, self.fingerprints_dir / p.name)
        shutil.rmtree(staging, ignore_errors=True)


def _publish_engine(staging: Path, published: Path) -> None:
    """Rename a complete engine folder into place. On Windows that fails with error 5 or 32 while a
    virus scanner has a file in it open, so it is tried for ten seconds before the download is lost."""
    deadline = time.monotonic() + 10
    while True:
        try:
            staging.rename(published)
            return
        except PermissionError as error:
            if getattr(error, "winerror", None) not in (5, 32) or time.monotonic() >= deadline:
                raise
        time.sleep(0.1)


@contextlib.contextmanager
def _install_lock(root: Path, timeout: float = 600.0):
    """Persistent cache-scoped OS lock: flock on Unix, LockFileEx on Windows.
    The holder may be downloading the engine, so the wait is long; the OS frees the lock if it dies.
    Never unlink this file: waiters must keep locking the same inode.
    """
    root.mkdir(parents=True, exist_ok=True)
    path = root.resolve() / ".install.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    deadline = time.monotonic() + timeout
    try:
        if sys.platform == "win32":
            import ctypes
            import msvcrt
            from ctypes import wintypes

            class Overlapped(ctypes.Structure):
                _fields_ = [("Internal", ctypes.c_size_t), ("InternalHigh", ctypes.c_size_t),
                            ("Offset", wintypes.DWORD), ("OffsetHigh", wintypes.DWORD),
                            ("hEvent", wintypes.HANDLE)]

            kernel = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel.LockFileEx.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD,
                                         wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(Overlapped)]
            kernel.LockFileEx.restype = wintypes.BOOL
            handle = msvcrt.get_osfhandle(fd)
            overlapped = Overlapped()

            def acquire():
                # Exclusive, nonblocking, whole-file range [0, 2**64-1).
                if kernel.LockFileEx(handle, 3, 0, 0xffffffff, 0xffffffff, ctypes.byref(overlapped)):
                    return True
                error = ctypes.get_last_error()
                if error == 33:  # ERROR_LOCK_VIOLATION
                    return False
                raise ctypes.WinError(error)
        else:
            import fcntl

            def acquire():
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    return True
                except BlockingIOError:
                    return False

        while not acquire():
            if time.monotonic() >= deadline:
                raise RuntimeError(f"another process is installing the engine ({path})")
            time.sleep(0.1)
        yield
    finally:
        # Closing the owning descriptor releases the OS lock, including on death.
        os.close(fd)


def _check_sha256(key: str, expected: Optional[str], actual: str, tmp: Path) -> None:
    """Only the bytes the manifest names are extracted. An archive the manifest
    has no hash for (or no manifest at all) is refused too: the bucket is not
    this fork's, and the engine runs with every profile's cookies."""
    if isinstance(expected, str) and expected.lower() == actual:
        return
    tmp.unlink(missing_ok=True)
    if expected:
        raise RuntimeError(f"{key} does not match the SHA-256 in the engine manifest; not installed")
    raise RuntimeError(f"the engine manifest has no SHA-256 for {key}; not installed")


_NATIVE_MAGIC = (
    b"\x7fELF",                                              # Linux/BSD ELF
    b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe",               # Mach-O 64-bit BE / LE
    b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe",               # Mach-O 32-bit BE / LE
    b"\xca\xfe\xba\xbe", b"\xbe\xba\xfe\xca",               # Mach-O universal
)


def _fix_unix_exec_bits(root: Path) -> None:
    """Walk `root` and add +x to every file whose first 4 bytes are an
    ELF / Mach-O magic.  Required because Windows zip producers don't
    store Unix exec bits, so chrome / chrome_crashpad_handler / chrome_sandbox
    all come out non-executable on Linux."""
    for p in root.rglob("*"):
        try:
            if not p.is_file() or p.is_symlink():
                continue
            with p.open("rb") as f:
                head = f.read(4)
            if any(head.startswith(m) for m in _NATIVE_MAGIC):
                p.chmod(p.stat().st_mode | 0o111)
        except OSError:
            pass


def _system_unzip(archive: Path, dest: Path) -> None:
    """Extract via /usr/bin/unzip — preserves symlinks and permission
    bits that Python's zipfile silently drops.  Required for any
    macOS .app bundle (Versions/Current symlinks + Helper exec bits).

    Accepts exit code 0 (clean) and 1 (warnings — e.g. "backslashes in
    path" for archives zipped on Windows; extraction still completes
    correctly).  Only 2+ are real fatal errors per unzip(1).
    """
    dest.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(
            ["unzip", "-q", "-o", str(archive), "-d", str(dest)],
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
    except FileNotFoundError as e:
        raise RuntimeError(
            "system `unzip` not found — install with "
            "`apt install unzip` / `brew install unzip`"
        ) from e
    if proc.returncode > 1:
        raise RuntimeError(
            f"unzip failed for {archive.name} (exit {proc.returncode}): "
            f"{proc.stderr.decode(errors='replace')[:400]}"
        )

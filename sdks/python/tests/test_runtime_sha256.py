"""install() extracts only archives whose SHA-256 the manifest names.

Run: python -m unittest discover -s sdks/python/tests (or pytest)."""
import contextlib
import hashlib
import importlib.util
import io
import os
import shutil
import sys
import tempfile
import time
import types
import unittest
import zipfile
from pathlib import Path

# runtime.py on its own: no browser driver needed, and httpx is stood in for below.
if "httpx" not in sys.modules:
    try:
        import httpx  # noqa: F401
    except ImportError:
        sys.modules["httpx"] = types.ModuleType("httpx")
RUNTIME_PY = Path(__file__).resolve().parents[1] / "shardx" / "runtime.py"
_spec = importlib.util.spec_from_file_location("shardx_runtime_sha256_test", RUNTIME_PY)
rt = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = rt
_spec.loader.exec_module(rt)


def zip_bytes() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        spec = rt.host_spec()
        z.writestr("marker.txt", "engine")
        z.writestr("/".join(spec.binary_subpath), "engine")
        if sys.platform == "darwin":
            z.writestr("ShardX-Mac-arm64/ShardX.app/Contents/Frameworks/ShardX Framework.framework/Versions/" + rt.CHROMIUM_VERSION + "/marker", "framework")
        if spec.widevine:
            z.writestr(spec.widevine.key.removesuffix(".zip") + "/WidevineCdm/module", "cdm")
    return buf.getvalue()


class _Response:
    def __init__(self, body=b"", manifest=None):
        self.status_code = 200
        self.headers = {"etag": '"etag"', "content-length": str(len(body))}
        self._body, self._manifest = body, manifest

    def json(self):
        return self._manifest

    def raise_for_status(self):
        pass

    def iter_bytes(self, chunk_size=1 << 16):
        yield self._body


class FakeHttpx:
    """The manifest names `hash` (or nothing) for every archive; the bucket serves `body`."""

    def __init__(self, body, keys, hash_):
        self.body = body
        self.manifest = {"archives": {k: "etag" for k in keys}}
        if hash_:
            self.manifest["sha256"] = {k: hash_ for k in keys}

    def Client(self, **_):
        return contextlib.nullcontext(self)

    def get(self, url):
        assert url == rt.MANIFEST_URL, url
        return _Response(manifest=self.manifest)

    @contextlib.contextmanager
    def stream(self, method, url, **_):
        yield _Response(body=self.body)


class InstallChecksSha256(unittest.TestCase):
    def install(self, hash_):
        body = zip_bytes()
        spec = rt.host_spec()
        keys = [a.key for a in (spec.browser, spec.widevine, rt.FINGERPRINTS_ARCHIVE) if a]
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        # A forced reinstall over an engine already on disk.
        old_engine = root / spec.binary_subpath[0] / "old-engine"
        old_engine.parent.mkdir(parents=True)
        old_engine.write_text("working engine")
        real = rt.httpx
        rt.httpx = FakeHttpx(body, keys, hash_)
        try:
            rt.Runtime(cache_dir=root).install(force=True)
            error = None
        except RuntimeError as e:
            error = str(e)
        finally:
            rt.httpx = real
        return error, any(root.glob("engines/*/marker.txt")), old_engine.exists()

    def test_an_archive_with_no_checksum_is_not_extracted(self):
        error, extracted, kept = self.install(None)
        self.assertIn("no SHA-256", error or "")
        self.assertFalse(extracted)
        self.assertTrue(kept, "a refused archive must not cost the engine already installed")

    def test_an_archive_that_does_not_match_is_not_extracted(self):
        error, extracted, kept = self.install("0" * 64)
        self.assertIn("does not match the SHA-256", error or "")
        self.assertFalse(extracted)
        self.assertTrue(kept)

    def test_the_named_archive_is_extracted(self):
        error, extracted, kept = self.install(hashlib.sha256(zip_bytes()).hexdigest().upper())
        self.assertIsNone(error)
        self.assertTrue(extracted)
        self.assertTrue(kept, "a running browser keeps its immutable engine tree")


class InstallIsSafeAcrossProcesses(unittest.TestCase):
    def root(self):
        root = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, root, True)
        return root

    def test_a_second_installer_waits_and_then_gives_up(self):
        root = self.root()
        with rt._install_lock(root):
            with self.assertRaises(RuntimeError):
                with rt._install_lock(root, timeout=0.3):
                    self.fail("two installers at once")
        with rt._install_lock(root, timeout=0.3):
            pass
        self.assertTrue((root / ".install.lock").exists())
        with rt._install_lock(root):
            with rt._install_lock(self.root(), timeout=0.1):
                pass

    def test_an_engine_folder_a_scanner_holds_open_is_published_later(self):
        import threading
        root = self.root()
        staging = root / "staging"
        staging.mkdir(parents=True)
        (staging / "chrome.exe").write_text("engine")
        scanner = (staging / "chrome.exe").open()
        threading.Timer(0.4, scanner.close).start()
        rt._publish_engine(staging, root / "engine")
        self.assertTrue((root / "engine" / "chrome.exe").is_file() and not staging.exists())
        with self.assertRaises(FileNotFoundError):
            rt._publish_engine(staging, root / "none")

    def test_a_killed_installer_does_not_leave_a_lock(self):
        import subprocess
        root = self.root()
        holder = subprocess.Popen([sys.executable, "-c", f"import importlib.util,sys,time; s=importlib.util.spec_from_file_location('runtime_holder', {str(RUNTIME_PY)!r}); m=importlib.util.module_from_spec(s); sys.modules[s.name]=m; s.loader.exec_module(m); c=m._install_lock(m.Path({str(root)!r})); c.__enter__(); print('ready', flush=True); time.sleep(30)"], stdout=subprocess.PIPE, text=True)
        try:
            self.assertEqual(holder.stdout.readline().strip(), "ready")
            with self.assertRaises(RuntimeError):
                with rt._install_lock(root, timeout=0.1):
                    self.fail("two installers")
        finally:
            holder.kill()
            holder.wait()
            holder.stdout.close()
        with rt._install_lock(root, timeout=2):
            pass

    def test_failed_extraction_or_manifest_publication_keeps_the_old_engine(self):
        from unittest.mock import patch
        root = self.root()
        runtime = rt.Runtime(cache_dir=root)
        body = zip_bytes()
        spec = rt.host_spec()
        keys = [a.key for a in (spec.browser, spec.widevine, rt.FINGERPRINTS_ARCHIVE) if a]
        fake = FakeHttpx(body, keys, hashlib.sha256(body).hexdigest())
        with patch.object(rt, "httpx", fake):
            runtime.install(force=True)
            old_path = runtime.binary_path
            old_manifest = runtime.manifest_path.read_bytes()
            with patch.object(rt.Runtime, "_download_and_extract", side_effect=RuntimeError("partial extraction")):
                with self.assertRaisesRegex(RuntimeError, "partial extraction"):
                    rt.Runtime(cache_dir=root).install(force=True)
            self.assertEqual(runtime.manifest_path.read_bytes(), old_manifest)
            self.assertTrue(old_path.is_file())
            with patch.object(rt.os, "replace", side_effect=OSError("publication failed")):
                with self.assertRaisesRegex(OSError, "publication failed"):
                    rt.Runtime(cache_dir=root).install(force=True)
            self.assertEqual(runtime.manifest_path.read_bytes(), old_manifest)
            newer = rt.Runtime(cache_dir=root)
            newer.install(force=True)
            self.assertNotEqual(newer.binary_path, old_path)
            self.assertEqual(runtime.binary_path, old_path)
            self.assertTrue(old_path.is_file())
            with patch.object(rt.Runtime, "_download_and_extract", side_effect=RuntimeError("partial extraction")):
                with self.assertRaisesRegex(RuntimeError, "partial extraction"):
                    runtime.install(force=True)
            self.assertEqual(runtime.binary_path, old_path)

    def test_a_failed_fingerprint_download_does_not_cost_the_engine_again(self):
        from unittest.mock import patch
        root = self.root()
        body = zip_bytes()
        spec = rt.host_spec()
        keys = [a.key for a in (spec.browser, spec.widevine, rt.FINGERPRINTS_ARCHIVE) if a]
        fake = FakeHttpx(body, keys, hashlib.sha256(body).hexdigest())
        fake.manifest["chromium_version"] = "999.0.1.2"
        with patch.object(rt, "httpx", fake):
            with patch.object(rt.Runtime, "_install_fingerprints", side_effect=RuntimeError("no network")):
                with self.assertRaisesRegex(RuntimeError, "no network"):
                    rt.Runtime(cache_dir=root).install()
            with patch.object(rt.Runtime, "_download_and_extract", side_effect=AssertionError("engine again")), \
                    patch.object(rt.Runtime, "_install_fingerprints") as fingerprints:
                runtime = rt.Runtime(cache_dir=root)
                runtime.install()
            # Offline, the recorded version stays, or the next online start downloads it all again.
            fake.manifest = {}
            (runtime.fingerprints_dir / "a.json").write_text("{}")
            offline = rt.Runtime(cache_dir=root)
            offline.install()
            self.assertEqual(offline.chromium_version, "999.0.1.2")
            self.assertEqual(offline._load_manifest()["installed_chromium_version"], "999.0.1.2")
        fingerprints.assert_called_once()
        self.assertTrue(runtime.binary_path.is_file())
        self.assertEqual(len(list(root.glob("engines/*"))), 1)

    def test_every_download_writes_its_own_temporary_file(self):
        root = self.root()
        body = zip_bytes()
        spec = rt.host_spec()
        seen = []

        class Recording(_Response):
            def iter_bytes(self, chunk_size=1 << 16):
                seen.append(sorted(p.name for p in root.glob(".*.tmp")))
                yield self._body

        fake = FakeHttpx(body, [spec.browser.key], hashlib.sha256(body).hexdigest())
        fake.stream = contextlib.contextmanager(
            lambda method, url, **_: (yield Recording(body=body)))
        real = rt.httpx
        rt.httpx = fake
        try:
            hashes = {spec.browser.key: hashlib.sha256(body).hexdigest()}
            runtime = rt.Runtime(cache_dir=root)
            runtime._download_and_extract(spec.browser, root, hashes)
            runtime._download_and_extract(spec.browser, root, hashes)
        finally:
            rt.httpx = real
        first, second = seen
        self.assertEqual(len(first), 1)
        self.assertNotEqual(first[0], f".{spec.browser.key}.tmp")
        self.assertNotEqual(first, second)


if __name__ == "__main__":
    unittest.main()

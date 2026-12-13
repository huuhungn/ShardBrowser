"""Engines 159.0.8154.58 and .59 (build 1) crash on a Linux claim behind a proxy: ProxyShard/ShardBrowser#234.

Run: python -m unittest discover -s sdks/python/tests (or pytest)."""
import importlib.util
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

# runtime.py on its own: no browser driver needed.
if "httpx" not in sys.modules:
    try:
        import httpx  # noqa: F401
    except ImportError:
        sys.modules["httpx"] = types.ModuleType("httpx")
RUNTIME_PY = Path(__file__).resolve().parents[1] / "shardx" / "runtime.py"
_spec = importlib.util.spec_from_file_location("shardx_runtime_linux_proxy_test", RUNTIME_PY)
rt = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = rt
_spec.loader.exec_module(rt)


class LinuxProxyTest(unittest.TestCase):
    def test_only_the_known_crashing_engines_are_listed_a_rebuild_is_not(self):
        for v in ("159.0.8154.58", "159.0.8154.59"):
            self.assertTrue(rt.linux_proxy_crashes(v, "1"), v)
            self.assertTrue(rt.linux_proxy_crashes(v), f"{v} with no build")
            self.assertFalse(rt.linux_proxy_crashes(v, "2"), f"{v} rebuilt")
        self.assertFalse(rt.linux_proxy_crashes("158.0.8127.36", "4"))
        self.assertFalse(rt.linux_proxy_crashes("159.0.8154.60", "1"))

    def test_the_engine_is_read_from_what_the_install_recorded(self):
        with tempfile.TemporaryDirectory() as d:
            runtime = rt.Runtime(cache_dir=d)
            Path(d, "manifest.json").write_text(json.dumps(
                {"installed_chromium_version": "159.0.8154.58", "installed_engine_build": "1"}), encoding="utf-8")
            self.assertEqual(runtime.installed_engine(), ("159.0.8154.58", "1"))


if __name__ == "__main__":
    unittest.main()

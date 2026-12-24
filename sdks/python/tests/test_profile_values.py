"""New profile values and delete_profile.

Run: python -m unittest discover -s sdks/python/tests (or pytest)."""
import copy
import json
import sys
import tempfile
import types
import unittest
from pathlib import Path

# The package on its own: no browser driver needed.
if "httpx" not in sys.modules:
    try:
        import httpx  # noqa: F401
    except ImportError:
        sys.modules["httpx"] = types.ModuleType("httpx")
PKG = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PKG))
try:
    import shardx  # noqa: F401
except ImportError:
    # The package __init__ pulls in the browser driver; the modules under test do not need it.
    stub = types.ModuleType("shardx")
    stub.__path__ = [str(PKG / "shardx")]
    sys.modules["shardx"] = stub

from shardx.languages import accept_language_header, chrome_languages, chrome_pack  # noqa: E402
from shardx.randomize import randomize_device_claims  # noqa: E402

ShardX = getattr(sys.modules["shardx"], "ShardX", None)


class Values(unittest.TestCase):
    def test_languages_header_and_pack_match_the_launchers_vectors(self):
        path = PKG.parents[1] / "src/shared/lib/chromeLanguages.vectors.json"
        vectors = json.loads(path.read_text(encoding="utf-8"))
        for tag, want in vectors["languages"].items():
            self.assertEqual(chrome_languages(tag), want, tag)
        for tag, want in vectors["header"].items():
            self.assertEqual(accept_language_header(chrome_languages(tag)), want, tag)
        for tag, want in vectors["pack"].items():
            self.assertEqual(chrome_pack(tag), want, tag)

    def test_a_new_desktop_profile_draws_what_its_system_can_report(self):
        rates = set()
        for _ in range(200):
            cfg = {"navigator": {"platform": "Windows"}, "audio": {"base_latency": 0.01},
                   "connection": {"rtt_msec": 1}}
            randomize_device_claims(cfg)
            self.assertEqual(cfg["audio"]["base_latency"], 0.01)
            self.assertIn(cfg["connection"]["rtt_msec"], (50, 100, 150))
            rates.add(cfg["audio"]["sample_rate"])
            linux = {"navigator": {"platform": "Linux"}}
            randomize_device_claims(linux)
            self.assertIs(linux["webauthn"]["uvpa"], False)
            self.assertNotIn("connection", linux)
        self.assertEqual(rates, {44100, 48000})

    def test_a_phone_keeps_its_values(self):
        phone = {"navigator": {"platform": "Linux"}, "client_hints": {"mobile": True},
                 "webauthn": {"uvpa": True}}
        cfg = copy.deepcopy(phone)
        randomize_device_claims(cfg)
        self.assertEqual(cfg, phone)

    @unittest.skipUnless(ShardX, "needs the browser driver")
    def test_delete_profile_takes_only_a_folder_below_the_profiles(self):
        with tempfile.TemporaryDirectory() as root:
            profiles = Path(root) / "profiles"
            for name in ("keep", "gone"):
                (profiles / name).mkdir(parents=True)
            sx = ShardX(profiles_dir=profiles)
            for bad in ("", ".", "..", "...", ".. ", "../profiles", "a\\b", "C:"):
                with self.assertRaises(ValueError, msg=repr(bad)):
                    sx.delete_profile(bad)
            sx.delete_profile("gone")
            self.assertTrue((profiles / "keep").exists())
            self.assertFalse((profiles / "gone").exists())


if __name__ == "__main__":
    unittest.main()

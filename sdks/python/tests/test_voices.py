"""A desktop profile never goes to the engine without Chrome's network voices."""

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

from shardx.browser import Browser  # noqa: E402
from shardx.profile import Profile  # noqa: E402
from shardx.voices import settle_voices  # noqa: E402


class VoicesTest(unittest.TestCase):
    def test_a_desktop_profile_always_has_the_network_voices(self):
        junk = {"voices": ["x", None, {}, {"name": "x"}]}
        for speech in (None, "x", {}, {"voices": "x"}, {"voices": []}, junk):
            config = {"navigator": {"platform": "Windows"}, "speech": speech}
            settle_voices(config)
            self.assertEqual(len(config["speech"]["voices"]), 19, speech)
        bare = {}
        settle_voices(bare)
        self.assertEqual(len(bare["speech"]["voices"]), 19)
        own = [
            {"name": "Samantha", "lang": "en-US", "local_service": True, "is_default": True},
            {"name": "Google polski", "lang": "pl-PL", "local_service": False, "is_default": False},
        ]
        config = {"speech": {"voices": list(own)}}
        settle_voices(config)
        self.assertEqual(len(config["speech"]["voices"]), 20)
        self.assertEqual(config["speech"]["voices"][:2], own)

    def test_a_phone_is_left_to_the_engine(self):
        phone = {"client_hints": {"mobile": True}}
        settle_voices(phone)
        self.assertEqual(phone, {"client_hints": {"mobile": True}})

    def test_a_launch_hands_the_engine_a_name_and_the_voices(self):
        with tempfile.TemporaryDirectory() as root:
            runtime = types.SimpleNamespace(
                install=lambda: None, binary_path=Path(root) / "no-engine", chromium_version="159.0.0.0",
                grease_brand=None, grease_version=None, tls=None, profiles_root=root,
                claimed_chromium_version=lambda *_: None)
            # It fails on the missing engine, after it wrote the file for it.
            with self.assertRaises(FileNotFoundError):
                Browser(runtime).launch(Profile({"navigator": {"platform": "Windows"}}))
            sent = json.loads((Path(root) / "anonymous" / "fingerprint.json").read_text(encoding="utf-8"))
        self.assertEqual(sent["name"], "anonymous")
        self.assertEqual(len(sent["speech"]["voices"]), 19)


if __name__ == "__main__":
    unittest.main()

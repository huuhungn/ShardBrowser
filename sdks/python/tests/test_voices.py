"""A desktop profile never goes to the engine without Chrome's network voices."""

import contextlib
import io
import json
import os
import queue
import sys
import tempfile
import threading
import types
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote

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
from shardx.runtime import CHROMIUM_VERSION  # noqa: E402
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

    def test_a_console_without_the_letters_of_a_path_does_not_stop_a_launch(self):
        out = io.TextIOWrapper(io.BytesIO(), encoding="cp1252")
        with tempfile.TemporaryDirectory(prefix="h\u1ed3-s\u01a1-") as root:
            runtime = types.SimpleNamespace(
                install=lambda: None, binary_path=Path(root) / "missing", chromium_version="159.0.0.0",
                grease_brand=None, grease_version=None, tls=None, profiles_root=root,
                claimed_chromium_version=lambda *_: None)
            with contextlib.redirect_stdout(out), self.assertRaises(FileNotFoundError):
                Browser(runtime).launch(Profile({"navigator": {"platform": "Windows"}}))
        self.assertIn(b"h\\u1ed3-s", out.buffer.getvalue())

    @unittest.skipUnless(os.environ.get("SHARDX_TEST_ENGINE"), "needs SHARDX_TEST_ENGINE")
    def test_a_page_sees_no_voice_of_this_computer(self):
        page = (PKG.parent / "test-data" / "voices.html").read_bytes()
        seen = queue.Queue()

        class Page(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path.startswith("/seen/"):
                    seen.put(unquote(self.path))
                self.send_response(200)
                self.send_header("content-type", "text/html")
                self.end_headers()
                self.wfile.write(page)

            def log_message(self, *_):
                pass

        server = ThreadingHTTPServer(("127.0.0.1", 0), Page)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            runtime = types.SimpleNamespace(
                install=lambda: None, binary_path=os.environ["SHARDX_TEST_ENGINE"],
                chromium_version=CHROMIUM_VERSION, grease_brand=None, grease_version=None, tls=None,
                profiles_root=root, claimed_chromium_version=lambda *_: None)
            # No voice list and no name: the engine showed the voices of this computer, and its cores.
            session = Browser(runtime).launch(
                Profile({"navigator": {"platform": "MacIntel", "hardware_concurrency": 7}, "icu_locale": "en-US"}),
                headless=True, extra_args=[f"http://127.0.0.1:{server.server_port}/"])
            try:
                self.assertEqual(seen.get(timeout=90), "/seen/7/19/")
            finally:
                session.stop()


if __name__ == "__main__":
    unittest.main()

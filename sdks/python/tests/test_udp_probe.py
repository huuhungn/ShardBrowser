"""The UDP probe against a SOCKS5 server on loopback that drops, delays or garbles datagrams.

Run: python -m unittest discover -s sdks/python/tests (or pytest)."""
import importlib.util
import socket
import struct
import sys
import threading
import time
import unittest
from pathlib import Path

# proxy.py on its own: no browser driver needed.
_spec = importlib.util.spec_from_file_location(
    "shardx_proxy_udp_test", Path(__file__).resolve().parents[1] / "shardx" / "proxy.py")
px = importlib.util.module_from_spec(_spec)
sys.modules[_spec.name] = px
_spec.loader.exec_module(px)


class Relay:
    """SOCKS5 without auth. `on_request(n, request, send)` is called for the n-th datagram, from 1."""

    def __init__(self, on_request):
        self.on_request = on_request
        self.requests = 0
        self.tcp = socket.create_server(("127.0.0.1", 0))
        self.udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.udp.bind(("127.0.0.1", 0))
        self.port = self.tcp.getsockname()[1]
        threading.Thread(target=self._control, daemon=True).start()
        threading.Thread(target=self._relay, daemon=True).start()

    def _control(self):
        try:
            conn, _ = self.tcp.accept()
            with conn:
                conn.recv(64)
                conn.sendall(b"\x05\x00")
                conn.recv(64)
                conn.sendall(b"\x05\x00\x00\x01" + socket.inet_aton("127.0.0.1")
                             + struct.pack("!H", self.udp.getsockname()[1]))
                conn.recv(64)  # open until the probe closes it
        except OSError:
            pass

    def _relay(self):
        try:
            while True:
                data, peer = self.udp.recvfrom(2048)
                self.requests += 1
                self.on_request(self.requests, data, lambda reply, to=peer: self.udp.sendto(reply, to))
        except OSError:
            pass

    def close(self):
        self.tcp.close()
        self.udp.close()


def answer(request):
    """The STUN success response to a wrapped request: same wrapper, same transaction id."""
    return request[:10] + b"\x01\x01\x00\x00" + request[14:30]


class UdpProbeTest(unittest.TestCase):
    def probe(self, on_request, timeout=0.9):
        relay = Relay(on_request)
        self.addCleanup(relay.close)
        started = time.monotonic()
        ms = px.probe_udp(px.parse_proxy(f"socks5://127.0.0.1:{relay.port}"), timeout=timeout)
        return ms, relay.requests, time.monotonic() - started

    def test_an_answer_that_comes_after_the_next_request_counts(self):
        held = []

        def on_request(n, request, send):
            held.append(request)
            if n == 2:
                send(answer(held[0]))  # the first server, late; the others stay silent

        ms, requests, _ = self.probe(on_request)
        self.assertIsNotNone(ms)
        self.assertEqual(requests, 2)

    def test_a_stray_datagram_does_not_hide_the_answer_behind_it(self):
        def on_request(n, request, send):
            send(b"noise")
            send(answer(request[:18] + bytes(12)))  # a transaction id nobody asked with
            send(answer(request))

        ms, requests, _ = self.probe(on_request)
        self.assertIsNotNone(ms)
        self.assertEqual(requests, 1)

    def test_silence_and_noise_are_no_udp_within_the_timeout(self):
        for reply in (None, b"noise"):
            with self.subTest(reply=reply):
                ms, requests, took = self.probe(lambda n, request, send: reply and send(reply))
                self.assertIsNone(ms)
                self.assertEqual(requests, 3)
                self.assertLess(took, 2.5)


if __name__ == "__main__":
    unittest.main()

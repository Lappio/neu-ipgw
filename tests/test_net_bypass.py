"""Unit tests for proxy/TUN bypass networking, Fake-IP detection, and DNS parser."""

from __future__ import annotations

import http.server
import os
import socket
import struct
import threading
import unittest
from unittest import mock

from neu_ipgw.net_bypass import (
    DirectSession,
    build_dns_a_query,
    is_fake_ip,
    is_virtual_interface,
    parse_dns_a_response,
    parse_scutil_nwi,
)


class TestNetBypass(unittest.TestCase):
    def test_fake_ip_detection(self) -> None:
        self.assertTrue(is_fake_ip("198.18.0.1"))
        self.assertTrue(is_fake_ip("198.19.12.34"))
        self.assertTrue(is_fake_ip("127.0.0.1"))
        self.assertTrue(is_fake_ip("0.0.0.0"))
        self.assertFalse(is_fake_ip("202.118.1.87"))
        self.assertFalse(is_fake_ip("219.216.93.121"))
        self.assertFalse(is_fake_ip("172.22.0.100"))

    def test_virtual_interface_filter(self) -> None:
        self.assertTrue(is_virtual_interface("utun5"))
        self.assertTrue(is_virtual_interface("lo0"))
        self.assertTrue(is_virtual_interface("awdl0"))
        self.assertFalse(is_virtual_interface("en0"))
        self.assertFalse(is_virtual_interface("en7"))

    def test_parse_scutil_nwi_with_clash_tun(self) -> None:
        sample = """Network information

IPv4 network interface information
     en0 : flags      : 0x7 (IPv4,IPv6,DNS)
           address    : 172.22.0.100
           reach      : 0x00000002 (Reachable)

IPv6 network interface information
     en0 : flags      : 0x7 (IPv4,IPv6,DNS)
           address    : 2001:da8:9000:a835::1
           reach      : 0x00000002 (Reachable)

Network interfaces: en0 utun5
"""
        v4, v6, tuns = parse_scutil_nwi(sample)
        self.assertEqual(v4, [("en0", "172.22.0.100")])
        self.assertEqual(v6, [("en0", "2001:da8:9000:a835::1")])
        self.assertEqual(tuns, ["utun5"])

    def test_dns_a_query_and_response_parser(self) -> None:
        txid, query = build_dns_a_query("ipgw.neu.edu.cn", txid=0x1234)
        self.assertEqual(txid, 0x1234)

        # Build a synthetic DNS response with 2 answers: one Fake-IP (ignored) and one real NEU IP
        question = query[12:]
        header = struct.pack("!HHHHHH", txid, 0x8180, 1, 2, 0, 0)
        # Answer 1: compressed pointer 0xC00C -> 198.18.0.5 (Fake-IP, should be filtered out)
        ans_fake = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("198.18.0.5")
        # Answer 2: compressed pointer 0xC00C -> 202.118.1.87 (Real campus IP)
        ans_real = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, 60, 4) + socket.inet_aton("202.118.1.87")

        ips = parse_dns_a_response(header + question + ans_fake + ans_real, expected_txid=txid)
        self.assertEqual(ips, ["202.118.1.87"])

    def test_direct_session_ignores_poison_proxy_env_and_keeps_cookies(self) -> None:
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/start":
                    self.send_response(302)
                    self.send_header("Set-Cookie", "CAS_SID=abc123; Path=/")
                    self.send_header("Location", "/final")
                    self.end_headers()
                    return
                if self.path == "/final":
                    cookie = self.headers.get("Cookie", "")
                    body = f"ok:{cookie}".encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self.send_response(404)
                self.end_headers()

            def log_message(self, format: str, *args) -> None:
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            poison_env = {
                "HTTP_PROXY": "http://127.0.0.1:1",
                "HTTPS_PROXY": "http://127.0.0.1:1",
                "ALL_PROXY": "socks5://127.0.0.1:1",
                "http_proxy": "http://127.0.0.1:1",
            }
            with mock.patch.dict(os.environ, poison_env):
                session = DirectSession(iface=None, dhcp_dns_servers=[])
                resp = session.get(f"http://127.0.0.1:{port}/start", follow_redirects=True)
                self.assertEqual(resp.status, 200)
                self.assertIn("CAS_SID=abc123", resp.text)
                self.assertEqual(len(resp.history), 1)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()

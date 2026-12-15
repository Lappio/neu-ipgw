"""Windows integration boundaries, without reading or changing real credentials."""

import ctypes
import io
from pathlib import Path
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from unittest import mock

from neu_ipgw import cli, keychain, net_bypass as net


class TestWindowsCLI(unittest.TestCase):
    def test_doctor_uses_index_and_hides_proxy_credentials(self):
        snap = net.NetworkSnapshot(physical_iface="WLAN", interface_index=4,
                                   system_proxies={"https": "http://user:secret@localhost:7890"},
                                   env_proxies={"HTTP_PROXY": "user:secret@localhost:7890"})
        out = io.StringIO()
        with mock.patch.object(cli, "load_config", return_value=cli.AppConfig()), \
             mock.patch.object(cli, "DEFAULT_CONFIG_PATH", Path(__file__).with_name("test-config.json")), \
             mock.patch.object(cli, "detect_network_snapshot", return_value=snap), \
             mock.patch.object(cli, "DirectSession") as session, \
             mock.patch.object(cli, "GatewayClient") as gateway, \
             mock.patch("socket.gethostbyname", return_value="198.18.0.1"), redirect_stdout(out):
            gateway.return_value.get_status.return_value = cli.GatewayStatus(online=False)
            self.assertEqual(cli.main(["doctor"]), 0)
        self.assertEqual(session.call_args.kwargs["iface"], "4")
        self.assertIn("WLAN", out.getvalue())
        self.assertIn("localhost:7890", out.getvalue())
        self.assertNotIn("secret", out.getvalue())

    @unittest.skipUnless(sys.platform == "win32", "Windows command launcher")
    def test_launcher_from_another_directory(self):
        launcher = Path(__file__).resolve().parents[1] / "neu-ipgw.cmd"
        result = subprocess.run([str(launcher), "--help"], cwd=launcher.parent / "tests",
                                capture_output=True, encoding="utf-8", check=True)
        self.assertIn("Windows 凭据管理器", result.stdout)
        self.assertNotIn("{STORE_NAME}", result.stdout)

    def test_redirected_status_in_chinese_windows_encoding(self):
        stream = io.TextIOWrapper(io.BytesIO(), encoding="gbk")
        with redirect_stdout(stream):
            cli._print_status(cli.GatewayStatus(online=True, balance=3.5))
        stream.flush()
        self.assertIn("3.50", stream.buffer.getvalue().decode("gbk"))


@unittest.skipUnless(sys.platform == "win32", "Windows credential API")
class TestCredentials(unittest.TestCase):
    def setUp(self):
        from neu_ipgw import wincred

        patcher = mock.patch.object(wincred, "_api")
        self.api = patcher.start()
        self.addCleanup(patcher.stop)

    def test_write_read_and_forget(self):
        password = "密码🔑"
        keychain.set_password("123", password)
        cred = self.api.CredWriteW.call_args.args[0]._obj
        self.assertEqual(cred.TargetName, "neu-ipgw:123")
        self.assertEqual(cred.UserName, "123")
        self.assertEqual(cred.Persist, 2)
        self.assertEqual(cred.Type, 1)
        self.assertEqual(ctypes.string_at(cred.CredentialBlob, cred.CredentialBlobSize),
                         password.encode("utf-16-le"))

        def read(target, kind, flags, out):
            self.assertEqual((target, kind, flags), ("neu-ipgw:123", 1, 0))
            ctypes.cast(out, ctypes.POINTER(ctypes.POINTER(type(cred))))[0] = ctypes.pointer(cred)
            return True

        self.api.CredReadW.side_effect = read
        self.assertEqual(keychain.get_password("123"), password)
        self.api.CredFree.assert_called_once()
        self.assertTrue(keychain.delete_password("456"))
        self.api.CredDeleteW.assert_called_once_with("neu-ipgw:456", 1, 0)

    def test_missing_and_denied(self):
        self.api.CredReadW.return_value = self.api.CredDeleteW.return_value = False
        with mock.patch("ctypes.get_last_error", return_value=1168):
            self.assertIsNone(keychain.get_password("123"))
            self.assertFalse(keychain.delete_password("123"))
        self.api.CredFree.assert_not_called()
        with mock.patch("ctypes.get_last_error", return_value=5):
            with self.assertRaises(keychain.KeychainError):
                keychain.get_password("123")

    def test_setup_only_saves_non_sensitive_config(self):
        out = io.StringIO()
        with mock.patch.object(cli, "load_config", return_value=cli.AppConfig()), \
             mock.patch.object(cli, "save_config") as save, \
             mock.patch("getpass.getpass", return_value="test-secret"), redirect_stdout(out):
            self.assertEqual(cli.main(["setup", "-u", "123", "--ac-id", "15", "-i", "以太网"]), 0)
        self.assertEqual(save.call_args.args[0].interface, "以太网")
        self.assertNotIn("test-secret", repr(save.call_args))
        self.assertNotIn("test-secret", out.getvalue())
        self.assertIn("Windows 凭据管理器", out.getvalue())


@mock.patch.object(net, "sys", mock.Mock(platform="win32"))
class TestWindowsNetwork(unittest.TestCase):
    adapters = [
        dict(name="Tailscale", index=29, hardware=False, ipv4=["100.64.0.1"], dns=[]),
        dict(name="vEthernet (WSL)", index=59, hardware=False, ipv4=["172.30.0.1"], dns=[]),
        dict(name="以太网", index=23, hardware=True, ipv4=["10.0.0.5"], dns=[]),
        dict(name="WLAN", index=4, hardware=True, ipv4=["172.22.0.1"], gateway=True,
             ipv6=["fe80::1", "2001:db8::1"], dns=["198.18.0.1", "127.0.0.1", "10.1.1.1", "::1"]),
    ]

    def test_physical_adapter_and_filtered_dns(self):
        with mock.patch.object(net, "_windows_adapters", return_value=self.adapters):
            snap = net.detect_network_snapshot()
            self.assertEqual(snap.physical_iface, "WLAN")
            self.assertEqual(snap.interface_index, 4)
            self.assertEqual(snap.physical_ipv6, "2001:db8::1")
            self.assertEqual(snap.dhcp_dns_servers, ["10.1.1.1"])
            self.assertIn("Tailscale", snap.tun_ifaces)
            for name in ("23", "以太网"):
                self.assertEqual(net.detect_network_snapshot(name).physical_ipv4, "10.0.0.5")
            for name in ("en0", "Tailscale"):
                with self.assertRaises(net.NetworkBypassError):
                    net.detect_network_snapshot(name)

    def test_no_usable_ipv4(self):
        for addresses in ([], ["198.18.0.2"], ["169.254.1.2"]):
            adapter = dict(self.adapters[-1], ipv4=addresses)
            with mock.patch.object(net, "_windows_adapters", return_value=[adapter]):
                with self.assertRaises(net.NetworkBypassError):
                    net.detect_network_snapshot()

    def test_no_connected_adapters(self):
        with mock.patch.object(subprocess, "run", return_value=mock.Mock(stdout="[null]")):
            with self.assertRaises(net.NetworkBypassError):
                net.detect_network_snapshot()

    def test_bind_network_order(self):
        sock = mock.Mock()
        net.bind_socket_to_interface(sock, "258")
        sock.setsockopt.assert_called_once_with(net.socket.IPPROTO_IP, 31, b"\x00\x00\x01\x02")

    def test_session_uses_index_for_dns_and_tcp(self):
        with mock.patch.object(net, "_windows_adapters", return_value=self.adapters):
            session = cli._make_session(cli.AppConfig())
        self.assertEqual(session.iface, "4")
        self.assertEqual(session.resolver.iface, "4")
        self.assertEqual(session.resolver.dhcp_dns_servers, ["10.1.1.1"])

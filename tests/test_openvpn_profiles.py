"""OpenVPN 443/80 injector profiles + payloads (2026-12-23).

443 is TLS payload mode, 80 is plain payload mode; both are TCP
profiles whose remote is the domain on that port, with the exact
CONNECT payload shown on the card and embedded as a comment.
The 1194 TCP/UDP profiles must not change.
"""
import importlib.util
import os
import pathlib
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="ovpn-profiles-test-")
os.environ.update({
    "VPS_AUTOSCRIPT_TEST": "1",
    "VPS_AUTOSCRIPT_ETC_DIR": TMP,
    "VPS_AUTOSCRIPT_OPENVPN_DIR": os.path.join(TMP, "openvpn"),
    "VPS_AUTOSCRIPT_STATE": os.path.join(TMP, "state.json"),
    "VPS_AUTOSCRIPT_NO_GEO": "1",
})


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manage = load("manage_ovpn_profiles_under_test", "manage.py")
DOMAIN = "vpn.example.com"


class Profiles(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        server = pathlib.Path(TMP) / "openvpn"
        server.mkdir(parents=True, exist_ok=True)
        (server / "ca.crt").write_text("CA-CERT\n")
        (server / "ta.key").write_text("TA-KEY\n")
        with mock.patch.object(manage.socket, "gethostbyname",
                               return_value="203.0.113.10"):
            cls.written = manage.ensure_openvpn_client_files(
                {"domain": DOMAIN})
        cls.dir = pathlib.Path(TMP) / "clients"
        cls.text = {name: (cls.dir / name).read_text()
                    for name in ("client-udp.ovpn", "client-tcp.ovpn",
                                 "client-443.ovpn", "client-80.ovpn",
                                 "index.html")}

    def test_payload_text(self):
        self.assertEqual(
            manage.openvpn_payload(DOMAIN, 443),
            "CONNECT vpn.example.com:443 HTTP/1.1[crlf]"
            "Host: vpn.example.com[crlf][crlf]")
        self.assertEqual(
            manage.openvpn_payload(DOMAIN, 80),
            "CONNECT vpn.example.com:80 HTTP/1.1[crlf]"
            "Host: vpn.example.com[crlf][crlf]")

    def test_443_profile(self):
        text = self.text["client-443.ovpn"]
        self.assertIn("\nproto tcp\n", text)
        self.assertIn("\nremote vpn.example.com 443\n", text)
        self.assertIn(manage.openvpn_payload(DOMAIN, 443), text)
        self.assertIn("TLS ON", text)
        self.assertIn("dhcp-option DNS 10.8.0.1", text)
        self.assertIn("<ca>\nCA-CERT\n</ca>", text)
        self.assertIn("cipher AES-256-GCM", text)

    def test_80_profile(self):
        text = self.text["client-80.ovpn"]
        self.assertIn("\nproto tcp\n", text)
        self.assertIn("\nremote vpn.example.com 80\n", text)
        self.assertIn(manage.openvpn_payload(DOMAIN, 80), text)
        self.assertIn("TLS OFF", text)
        self.assertIn("dhcp-option DNS 10.8.0.1", text)

    def test_1194_profiles_unchanged(self):
        self.assertIn("\nproto udp\n", self.text["client-udp.ovpn"])
        self.assertIn("\nremote vpn.example.com 1194\n",
                      self.text["client-udp.ovpn"])
        self.assertIn("dhcp-option DNS 10.9.0.1",
                      self.text["client-udp.ovpn"])
        self.assertIn("\nproto tcp\n", self.text["client-tcp.ovpn"])
        self.assertIn("\nremote vpn.example.com 1194\n",
                      self.text["client-tcp.ovpn"])
        self.assertNotIn("CONNECT", self.text["client-tcp.ovpn"])

    def test_index_lists_all_four_with_payloads(self):
        index = self.text["index.html"]
        for name in ("client-udp.ovpn", "client-tcp.ovpn",
                     "client-443.ovpn", "client-80.ovpn"):
            self.assertIn(name, index)
        self.assertIn(manage.openvpn_payload(DOMAIN, 443), index)
        self.assertIn(manage.openvpn_payload(DOMAIN, 80), index)


if __name__ == "__main__":
    unittest.main()

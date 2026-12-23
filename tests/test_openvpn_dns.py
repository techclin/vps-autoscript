"""Tunnel-gateway DNS: panel loads on OpenVPN without profile options."""
import importlib.util
import pathlib
import socket
import struct
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")


def load():
    spec = importlib.util.spec_from_file_location(
        "openvpn_dns", ROOT / "openvpn_dns.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


dns = load()


def query(name, qtype):
    labels = b"".join(bytes([len(part)]) + part.encode()
                      for part in name.split("."))
    return (struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
            + labels + b"\0" + struct.pack("!HH", qtype, 1))


class LocalAnswer(unittest.TestCase):
    labels = [b"vpn", b"example", b"com"]

    def answer(self, name, qtype, gateway="10.8.0.1"):
        data = query(name, qtype)
        return dns.local_answer(data, dns.parse_query(data),
                                self.labels, gateway)

    def test_domain_a_is_gateway(self):
        answer = self.answer("vpn.example.com", 1)
        self.assertIsNotNone(answer)
        self.assertEqual(struct.unpack_from("!HHHHHH", answer)[2:], (1, 1, 0, 0))
        self.assertTrue(answer.endswith(socket.inet_aton("10.8.0.1")))

    def test_domain_aaaa_is_nodata_not_public(self):
        answer = self.answer("vpn.example.com", 28)
        self.assertIsNotNone(answer)
        self.assertEqual(struct.unpack_from("!HHHHHH", answer)[2:], (1, 0, 0, 0))

    def test_subdomain_and_other_names_forward(self):
        # DNSTT delegation lives under the domain; it must stay public.
        self.assertIsNone(self.answer("t.vpn.example.com", 16))
        self.assertIsNone(self.answer("example.com", 1))
        self.assertIsNone(self.answer("vpn.example.com", 15))

    def test_case_insensitive(self):
        self.assertIsNotNone(self.answer("VPN.Example.COM", 1))


class InstallerContract(unittest.TestCase):
    def test_no_invalid_push_options(self):
        # HTTP Custom live log: both are rejected in PUSH-OPTIONS.
        self.assertNotIn('push "allow-recursive-routing"', INSTALL)
        self.assertNotIn('push "mssfix', INSTALL)

    def test_gateway_dns_pushed_first(self):
        self.assertIn('push "dhcp-option DNS $gateway"', INSTALL)
        self.assertIn("vps-autoscript-openvpn-dns", INSTALL)
        self.assertIn("openvpn_dns.py", INSTALL)

    def test_only_one_dns_pushed(self):
        # HTTP Custom live log: clients accept at most 4 DNS
        # servers total (profile + app defaults + pushed).
        # Pushing gateway + 1.1.1.1 + 8.8.8.8 overflowed it and
        # the gateway was rejected. The gateway resolver
        # forwards upstream itself, so one pushed entry is all.
        pushes = [line for line in INSTALL.splitlines()
                  if line.startswith('push "dhcp-option DNS')]
        self.assertEqual(pushes, ['push "dhcp-option DNS $gateway"'])

    def test_profile_lines_kept(self):
        manage = (ROOT / "manage.py").read_text(encoding="utf-8")
        self.assertIn("{routes}allow-recursive-routing\n{bypass}mssfix 1360\n", manage)

    def test_profile_dns_first_and_single(self):
        # Fresh profile: gateway is the only profile DNS entry
        # (per-protocol gateway), pull-filter stops the pushed
        # duplicate counting toward the 4-server limit, and
        # auth-nocache silences the password-cache warning.
        manage = (ROOT / "manage.py").read_text(encoding="utf-8")
        self.assertEqual(manage.count("dhcp-option DNS {gateway}"), 1)
        self.assertIn('gateway = "10.8.0.1" if proto == "tcp" '
                      'else "10.9.0.1"', manage)
        self.assertIn('pull-filter ignore "dhcp-option DNS"', manage)
        self.assertIn("\nauth-nocache\n", manage)
        # No other dhcp-option DNS lines in the profile template.
        profile = manage.split("auth-user-pass", 1)[1].split("<ca>", 1)[0]
        dns_lines = [line for line in profile.splitlines()
                     if line.startswith("dhcp-option DNS")]
        self.assertEqual(dns_lines, ["dhcp-option DNS {gateway}"])

    def test_server_ip_bypass_route_pushed_and_in_profile(self):
        # Live 2026-12-17: client DNS bypassed the tunnel
        # resolver (DoH/Private DNS/app override), domain
        # resolved to the public IP inside the tunnel and the
        # core dropped it; no panel hit reached the box. The
        # bypass route must not depend on DNS: pushed (applies
        # on reconnect, old profile) and in the fresh profile.
        self.assertIn(
            'push "route $SERVER_IPV4 255.255.255.255 net_gateway"',
            INSTALL)
        manage = (ROOT / "manage.py").read_text(encoding="utf-8")
        self.assertIn(
            'f"route {public_ip} 255.255.255.255 net_gateway\\n"',
            manage)
        self.assertIn("socket.gethostbyname(state[\"domain\"])", manage)

    def test_explicit_complement_routes_not_redirect_gateway(self):
        # Live 2026-12-17 round 5: HTTP Custom ignored the
        # pushed net_gateway exclusion too (correct PUSH_REPLY,
        # zero panel hits after two reconnects). Included
        # routes must therefore cover all IPv4 except the
        # server /32, with no redirect-gateway push to merge
        # the server IP back into the tunnel. The fresh
        # profile carries the same explicit route list.
        self.assertIn("route_pushes", INSTALL)
        self.assertIn("$route_pushes", INSTALL)
        # redirect-gateway survives only as the unknown-IP
        # fallback inside the route_pushes computation.
        self.assertEqual(
            INSTALL.count('push "redirect-gateway def1 bypass-dhcp"'), 1)
        self.assertIn("sibling=$(( (ip_int & (keep | bit)) ^ bit ))",
                      INSTALL)
        manage = (ROOT / "manage.py").read_text(encoding="utf-8")
        self.assertIn("address_exclude(excluded)", manage)
        self.assertIn("{routes}allow-recursive-routing", manage)
        # Complement math itself: 32 prefixes, server IP in
        # none of them, everything else covered.
        import ipaddress
        server = ipaddress.IPv4Address("203.0.113.10")
        nets = list(ipaddress.IPv4Network("0.0.0.0/0").address_exclude(
            ipaddress.IPv4Network(server)))
        self.assertEqual(len(nets), 32)
        self.assertFalse(any(server in net for net in nets))
        self.assertEqual(
            sum(net.num_addresses for net in nets), 2**32 - 1)

class NoGatewayExplanation(unittest.TestCase):
    """Clinton removed the tunnel-gateway explanation from every
    card/screen (2026-12-23); the underlying DNS/route code stays.
    The 443/80 .ovpn profiles and their payloads replace it."""

    def test_no_gateway_text_and_profiles_shown(self):
        names = ["manage.py", "telegram_bot.py"]
        if (ROOT / "web_panel.py").exists():
            names.append("web_panel.py")
        for name in names:
            text = (ROOT / name).read_text(encoding="utf-8")
            self.assertNotIn("While on OpenVPN", text, name)
            self.assertNotIn("Panel while on OpenVPN", text, name)
            self.assertNotIn("SSH while on OpenVPN", text, name)
            self.assertNotIn("https://10.8.0.1:2083", text, name)
            self.assertIn("client-443.ovpn", text, name)
            self.assertIn("client-80.ovpn", text, name)
            self.assertIn("openvpn_payload", text, name)


if __name__ == "__main__":
    unittest.main()

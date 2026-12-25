import os, sys, unittest
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
os.environ.setdefault("VPS_AUTOSCRIPT_TEST", "1")
import manage

def acct(name="zk", limit=1, disabled=False):
    return {"name": name, "ip_limit": limit, "disabled": disabled,
            "expiry": "2999-01-01", "quota_bytes": 0, "used_bytes": 0}

class Unified(unittest.TestCase):
    def state(self, a=None):
        return {"ssh": [a or acct()], "xray": [], "hysteria": []}
    def test_entries_routes_and_dnstt(self):
        e = manage.unified_ssh_entries(
            self.state(), sessions={"zk": [(11, 100, "sshd"),
                                           (12, 200, "dropbear")]},
            peers={11: (2223, "127.0.0.1"), 12: (143, "1.2.3.4")},
            ovpn=[{"user": "zk", "proto": "tcp", "real": "5.6.7.8:9",
                   "connected": 1, "client_id": 3}],
            socks=[{"user": "zk", "ip": "9.9.9.9", "connections": 7,
                    "bytes": 10}])
        routes = sorted(x["route"] for x in e["zk"])
        self.assertEqual(routes, ["dnstt", "openvpn", "socks5", "ssh"])
    def test_combined_limit_kills_newest(self):
        killed = []
        orig = manage._terminate
        manage._terminate = killed.append
        try:
            actions = manage.enforce_unified_ssh(
                self.state(acct(limit=2)),
                sessions={"zk": [(11, 100, "sshd")]},
                peers={11: (22, "1.1.1.1")},
                ovpn=[{"user": "zk", "proto": "tcp", "real": "2.2.2.2:9",
                       "connected": 1, "client_id": 3}],
                socks=[{"user": "zk", "ip": "9.9.9.9",
                        "connections": 3, "bytes": 1}])
        finally:
            manage._terminate = orig
        # socks treated newest -> blocked; ssh+ovpn kept within limit 2
        self.assertTrue(any("socks5 excess: 9.9.9.9" in a
                            for a in actions), actions)
        self.assertEqual(killed, [])
    def test_inactive_kills_all_routes(self):
        killed = []
        orig = manage._terminate
        manage._terminate = killed.append
        try:
            actions = manage.enforce_unified_ssh(
                self.state(acct(limit=5, disabled=True)),
                sessions={"zk": [(11, 100, "sshd")]},
                peers={11: (2223, "127.0.0.1")},
                ovpn=[{"user": "zk", "proto": "udp", "real": "2.2.2.2:9",
                       "connected": 1, "client_id": 4}],
                socks=[{"user": "zk", "ip": "9.9.9.9",
                        "connections": 1, "bytes": 1}])
        finally:
            manage._terminate = orig
        self.assertEqual(killed, [11])
        self.assertTrue(any("openvpn" in a for a in actions), actions)
        self.assertTrue(any("socks5 excess" in a for a in actions), actions)
    def test_dante_udp_config_in_installer(self):
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        text = open(os.path.join(root, "install.sh"),
                    encoding="utf-8").read()
        self.assertIn("socksmethod: pam.username none", text)
        self.assertIn("command: udpreply", text)
        self.assertIn("udp.portrange: 40000-40999", text)
        # udpreply rule must come before private-destination blocks
        self.assertLess(text.index("command: udpreply"),
                        text.index("socks block {"))
        self.assertIn("40000:40999", open(os.path.join(
            root, "manage.py"), encoding="utf-8").read())

if __name__ == "__main__":
    unittest.main()

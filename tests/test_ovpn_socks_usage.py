#!/usr/bin/env python3
"""OpenVPN + SOCKS5 sessions/usage share the SSH account quota."""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_TMP = tempfile.mkdtemp(prefix="vps-ovpn-socks-test-")
os.environ.update(
    VPS_AUTOSCRIPT_TEST="1",
    VPS_AUTOSCRIPT_ETC_DIR=_TMP,
    VPS_AUTOSCRIPT_STATE=os.path.join(_TMP, "state.json"),
    VPS_AUTOSCRIPT_XRAY_CONFIG=os.path.join(_TMP, "xray.json"),
    VPS_AUTOSCRIPT_NO_GEO="1",
    VPS_AUTOSCRIPT_SSH_ACCOUNTING=os.path.join(_TMP, "accounting.json"),
)
sys.path.insert(0, ROOT)
import manage  # noqa: E402

STATUS = """TITLE,OpenVPN 2.6
TIME,2026-12-23 15:00:00,1798000000
HEADER,CLIENT_LIST,Common Name,Real Address,Virtual Address,Virtual IPv6 Address,Bytes Received,Bytes Sent,Connected Since,Connected Since (time_t),Username,Client ID,Peer ID,Data Channel Cipher
CLIENT_LIST,zk,203.0.113.7:54321,10.8.0.2,,1000,2000,2026-12-23 14:00:00,1797996400,zk,7,0,AES-256-GCM
END
"""

SS = """ESTAB 0 0 192.0.2.1:1080 203.0.113.7:40001 users:(("danted",pid=11,fd=5)) ino:111
\t bytes_sent:3000 bytes_received:500
ESTAB 0 0 192.0.2.1:1080 203.0.113.9:40002 users:(("python3",pid=12,fd=6)) ino:222
\t bytes_sent:700 bytes_received:300
ESTAB 0 0 192.0.2.1:443 203.0.113.7:40003 users:(("haproxy",pid=13,fd=7)) ino:333
\t bytes_sent:99999 bytes_received:99999
"""

LOG = """2026-12-23 14:01:00 connect pass username=zk 203.0.113.7:40001 -> 198.51.100.1:443
2026-12-23 14:02:00 info: pass(1): tcp/connect -: alice@203.0.113.9.40002 -> 198.51.100.2.443
2026-12-23 14:03:00 block connect username=mallory 203.0.113.7:40001 -> 127.0.0.1:10085 refused
"""


def state(quota=0):
    return {"ssh": [{"name": "zk", "expiry": "2099-01-01",
                     "quota_bytes": quota, "used_bytes": 0,
                     "ip_limit": 0, "disabled": False},
                    {"name": "alice", "expiry": "2099-01-01",
                     "quota_bytes": 0, "used_bytes": 0,
                     "ip_limit": 0, "disabled": False}],
            "xray": [], "hysteria": []}


class OpenVPNUsage(unittest.TestCase):
    def test_status_bytes_parsed(self):
        path = os.path.join(_TMP, "openvpn-tcp-status.log")
        with open(path, "w") as fh:
            fh.write(STATUS)
        clients = manage.openvpn_clients_detailed([path])
        self.assertEqual(len(clients), 1)
        c = clients[0]
        self.assertEqual((c["user"], c["proto"], c["virtual"]),
                         ("zk", "tcp", "10.8.0.2"))
        self.assertEqual((c["bytes_received"], c["bytes_sent"]),
                         (1000, 2000))
        counters = manage.openvpn_counters(clients)
        self.assertEqual(list(counters.values()), [("zk", 3000)])


class SocksUsage(unittest.TestCase):
    def test_log_sessions_both_formats(self):
        sessions = manage.parse_socks_log_sessions(LOG)
        self.assertEqual(sessions[("203.0.113.7", 40001)], "zk")
        self.assertEqual(sessions[("203.0.113.9", 40002)], "alice")

    def test_socket_counters_attributed(self):
        counters = manage.socks_socket_counters(text=SS, log_text=LOG)
        self.assertEqual(sorted(counters.values()),
                         [("alice", 1000), ("zk", 3500)])

    def test_live_grouping(self):
        rows = manage.socks_live(text=SS, log_text=LOG)
        self.assertEqual([(r["user"], r["ip"], r["bytes"]) for r in rows],
                         [("alice", "203.0.113.9", 1000),
                          ("zk", "203.0.113.7", 3500)])


class SharedQuota(unittest.TestCase):
    def setUp(self):
        try:
            os.unlink(manage.SSH_ACCOUNTING_PATH)
        except OSError:
            pass

    def test_deltas_count_once_and_enforce(self):
        st = state(quota=4000)
        # First sight sets baselines only (never recount old sessions).
        st, _ = manage.account_ssh_traffic(
            sessions={}, counters={}, state=st,
            ovpn_counters={"ovpn:tcp:7:1": ("zk", 3000)},
            socks_counters={"socks:111": ("zk", 3500)})
        self.assertEqual(st["ssh"][0]["used_bytes"], 0)
        # Growth on both routes lands in the one quota and disables.
        st, actions = manage.account_ssh_traffic(
            sessions={}, counters={}, state=st,
            ovpn_counters={"ovpn:tcp:7:1": ("zk", 5000)},
            socks_counters={"socks:111": ("zk", 6000)})
        self.assertEqual(st["ssh"][0]["used_bytes"], 4500)
        self.assertTrue(st["ssh"][0]["disabled"])
        self.assertTrue(any("Quota used" in a for a in actions))
        # Same counters again: no double count.
        st, _ = manage.account_ssh_traffic(
            sessions={}, counters={}, state=st,
            ovpn_counters={"ovpn:tcp:7:1": ("zk", 5000)},
            socks_counters={"socks:111": ("zk", 6000)})
        self.assertEqual(st["ssh"][0]["used_bytes"], 4500)


if __name__ == "__main__":
    unittest.main()

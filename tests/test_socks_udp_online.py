#!/usr/bin/env python3
"""SOCKS5 UDP associations show in Online and count as sessions."""
import os
import sys
import tempfile
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_TMP = tempfile.mkdtemp(prefix="vps-socks-udp-test-")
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

# Exact live shapes (identifiers anonymised): Dante's associate connect
# line names user+relay but client 0.0.0.0.0; datagram lines name both.
LOG = """Dec 23 15:57:00 danted[1]: info: pass(7): udp/udpassociate [: pam.username%zk@0.0.0.0.0 192.0.2.1.40012
Dec 23 15:57:10 danted[1]: info: block(7): udp/udpassociate -: pam.username%zk@203.0.113.7.58628 192.0.2.1.40012 -> 0.0.0.0.0 0.0.0.0.0: could not resolve
2026-12-23 udpassociate pass username=alice 203.0.113.9:5678 -> 192.0.2.1:40020
"""
UDP_SS = """0 0 192.0.2.1:40012 203.0.113.7:58628 users:(("danted",pid=11,fd=24))
0 0 192.0.2.1:40020 203.0.113.9:5678 users:(("python3",pid=12,fd=9))
0 0 192.0.2.1:40099 203.0.113.99:1234 users:(("danted",pid=11,fd=25))
"""


class SocksUdpOnline(unittest.TestCase):
    def test_relay_parsing(self):
        relays = manage.parse_socks_udp_relays(LOG)
        self.assertEqual(relays[40012], ("zk", "203.0.113.7"))
        self.assertEqual(relays[40020], ("alice", "203.0.113.9"))

    def test_udp_only_session_visible(self):
        rows = manage.socks_live(text="", log_text=LOG, udp_text=UDP_SS)
        by_user = {r["user"]: r for r in rows}
        self.assertEqual(by_user["zk"]["ip"], "203.0.113.7")
        self.assertEqual(by_user["zk"]["udp_ports"], [40012])
        self.assertEqual(by_user["zk"]["connections"], 1)
        self.assertIn("UDP relay 40012", manage.socks_row_label(by_user["zk"]))
        self.assertEqual(by_user["alice"]["udp_ports"], [40020])
        # Unnamed relay 40099 is not guessed.
        self.assertEqual(len(rows), 2)

    def test_associate_line_alone_names_relay(self):
        log = LOG.splitlines()[0] + "\n"
        rows = manage.socks_udp_live(udp_text=UDP_SS, log_text=log)
        self.assertEqual(rows, [{"user": "zk", "ip": "203.0.113.7",
                                 "relay_port": 40012}])

    def test_dante_config_udp_reliability(self):
        with open(os.path.join(ROOT, "install.sh")) as fh:
            install = fh.read()
        self.assertIn("external: $SERVER_IPV4", install)
        self.assertIn("udp.connectdst: no", install)
        self.assertIn("udp.portrange: 40000-40999", install)
        self.assertIn("timeout.io.udp: 600", install)
        # Domain destinations must resolve IPv4-first or Dante binds
        # the IPv4 external for an AAAA tracker and UDP times out.
        self.assertIn("precedence ::ffff:0:0/96  100", install)
        self.assertIn("BindReadOnlyPaths=/etc/vps-autoscript/gai.conf"
                      ":/etc/gai.conf", install)



class StaleRelay(unittest.TestCase):
    def test_disconnect_removes_relay(self):
        log = LOG + ("Dec 23 16:08:41 danted[1]: info: pass(7): "
                     "udp/udpassociate ]: 0/0 -> pam.username%zk@"
                     "203.0.113.7.58628 192.0.2.1.40012 -> 0/0: "
                     "local client closed\n")
        rows = manage.socks_live(text="", log_text=log, udp_text=UDP_SS)
        self.assertNotIn("zk", {r["user"] for r in rows})

class SocksQuotaDisconnect(unittest.TestCase):
    LOG = ("Dec 23 16:15:09 (1798042509.098919) danted[1]: info: "
           "pass(7): tcp/connect ]: 50077060 -> "
           "pam.username%zk@127.0.0.1.48354 127.0.0.1.1080 -> 748, 748 "
           "-> 192.0.2.1.48354 198.51.100.1.443 -> 50077060: closed\n"
           "Dec 23 16:08:41 (1798042121.033297) danted[1]: info: "
           "pass(7): udp/udpassociate ]: 146505234/111716 -> "
           "pam.username%zk@203.0.113.7.40388 192.0.2.1.40357 -> "
           "1153870/30744, 845256/30739 -> 192.0.2.1.40388 0.0.0.0.0 "
           "-> 145388074/111716: closed\n")

    def test_parse_tcp_and_udp_bytes(self):
        rows = manage.parse_socks_disconnects(self.LOG)
        self.assertEqual([r[2] for r in rows],
                         [50077808, 146233330])

    def test_credited_once_and_baseline_first(self):
        for suffix in (".socks-credited.json", ".socks-live.json"):
            try:
                os.remove(manage.SSH_ACCOUNTING_PATH + suffix)
            except OSError:
                pass
        rows = manage.parse_socks_disconnects(self.LOG)
        # First run baselines past sessions, second credits new only.
        self.assertEqual(manage.socks_disconnect_deltas(rows), {})
        self.assertEqual(manage.socks_disconnect_deltas(rows), {})
        new = [("k1", "zk", 1000)]
        self.assertEqual(manage.socks_disconnect_deltas(new), {"zk": 1000})
        self.assertEqual(manage.socks_disconnect_deltas(new), {})


class SocksLiveQuota(unittest.TestCase):
    def setUp(self):
        for suffix in ("", ".socks-credited.json", ".socks-live.json"):
            try:
                os.remove(manage.SSH_ACCOUNTING_PATH + suffix)
            except OSError:
                pass
        # Baseline past disconnects so new ones credit.
        manage.socks_disconnect_deltas([])

    def state(self):
        return {"ssh": [{"name": "zk", "used_bytes": 0,
                         "quota_bytes": 10 ** 12, "disabled": False}]}

    def test_live_tcp_and_udp_move_quota_during_session(self):
        state = self.state()
        counters = {"socks-tcp:203.0.113.7:5000": ("zk", 1000),
                    "socks-udp:40012:203.0.113.7": ("zk", 2000)}
        state, _ = manage.account_ssh_traffic(
            sessions={}, counters={}, ovpn_counters={},
            socks_counters=counters, state=state)
        # First sight is baseline only.
        self.assertEqual(state["ssh"][0]["used_bytes"], 0)
        counters = {"socks-tcp:203.0.113.7:5000": ("zk", 6000),
                    "socks-udp:40012:203.0.113.7": ("zk", 9000)}
        state, _ = manage.account_ssh_traffic(
            sessions={}, counters={}, ovpn_counters={},
            socks_counters=counters, state=state)
        self.assertEqual(state["ssh"][0]["used_bytes"], 12000)

    def test_disconnect_credits_remainder_only(self):
        state = self.state()
        for total in (1000, 6000):
            state, _ = manage.account_ssh_traffic(
                sessions={}, counters={}, ovpn_counters={},
                socks_counters={
                    "socks-tcp:203.0.113.7:5000": ("zk", total)},
                state=state)
        self.assertEqual(state["ssh"][0]["used_bytes"], 5000)
        rows = [("k-tcp", "zk", 7000, "socks-tcp:203.0.113.7:5000")]
        self.assertEqual(manage.socks_disconnect_deltas(rows),
                         {"zk": 2000})
        self.assertEqual(manage.socks_disconnect_deltas(rows), {})

    def test_udp_counters_attributed_by_relay(self):
        rows = [{"user": "zk", "ip": "203.0.113.7", "relay_port": 40012}]
        counters = manage.socks_udp_counters(
            nft_counters={40012: 12345, 40099: 999}, udp_rows=rows)
        self.assertEqual(counters,
                         {"socks-udp:40012:203.0.113.7": ("zk", 12345)})

    def test_disconnect_identity_parsed(self):
        rows = manage.parse_socks_disconnects(SocksQuotaDisconnect.LOG)
        self.assertEqual(rows[0][3], "socks-tcp:127.0.0.1:48354")
        self.assertEqual(rows[1][3], "socks-udp:40357:203.0.113.7")


class SocksTcpUdpSplit(unittest.TestCase):
    def test_repeated_tracker_disconnects_credit_each(self):
        # Same second, same byte counts (tracker announce): keys must
        # differ or only the first ever credits.
        log = "".join(
            "Dec 23 16:46:12 (1798044372.%06d) danted[1]: info: "
            "pass(7): tcp/connect ]: 1130 -> "
            "pam.username%%zk@203.0.113.7.%d 192.0.2.1.1080 -> 363, "
            "363 -> 192.0.2.1.%d 198.51.100.1.8080 -> 1130: closed\n"
            % (100000 + i, 50000 + i, 50000 + i) for i in range(3))
        rows = manage.parse_socks_disconnects(log)
        self.assertEqual(len({r[0] for r in rows}), 3)
        self.assertEqual([r[2] for r in rows], [1493] * 3)

    def test_label_splits_tcp_and_hides_idle_udp(self):
        row = {"connections": 4, "bytes": 6000, "tcp_connections": 3,
               "tcp_bytes": 1000, "udp_ports": [40823],
               "udp_bytes": 5000, "udp_idle": True}
        label = manage.socks_row_label(row)
        self.assertIn("TCP 3 connection(s)", label)
        self.assertNotIn("UDP relay", label)
        self.assertNotIn("idle", label)

    def test_idle_relay_hidden_after_5s(self):
        import json as _json
        import time as _time
        live = {"socks-udp:40012:203.0.113.7":
                ["zk", 5000, int(_time.time()) - 6]}
        with open(manage.SSH_ACCOUNTING_PATH + ".socks-live.json",
                  "w") as fh:
            _json.dump(live, fh)
        rows = manage.socks_live(text="", log_text=LOG, udp_text=UDP_SS)
        self.assertNotIn("zk", {r["user"] for r in rows})
        rows = manage.socks_live(text="", log_text=LOG, udp_text=UDP_SS,
                                 include_idle=True)
        self.assertIn("zk", {r["user"] for r in rows})
        # Fresh byte movement (within 5s) shows again.
        live["socks-udp:40012:203.0.113.7"][2] = int(_time.time())
        with open(manage.SSH_ACCOUNTING_PATH + ".socks-live.json",
                  "w") as fh:
            _json.dump(live, fh)
        rows = manage.socks_live(text="", log_text=LOG, udp_text=UDP_SS)
        self.assertIn("zk", {r["user"] for r in rows})

    def test_python_proxy_resolves_ipv4_first(self):
        import socket as _socket
        from unittest import mock
        import socks5_proxy
        infos = [(_socket.AF_INET6, _socket.SOCK_DGRAM, 17, "",
                  ("2001:db8::1", 6969, 0, 0)),
                 (_socket.AF_INET, _socket.SOCK_DGRAM, 17, "",
                  ("192.0.2.1", 6969))]
        with mock.patch.object(_socket, "getaddrinfo",
                               return_value=infos):
            family, sockaddr = socks5_proxy.resolve_global(
                "tracker.example", 6969, _socket.SOCK_DGRAM)
        self.assertEqual(family, _socket.AF_INET)
        self.assertEqual(sockaddr, ("192.0.2.1", 6969))


if __name__ == "__main__":
    unittest.main()

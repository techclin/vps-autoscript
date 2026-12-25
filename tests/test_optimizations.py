"""v1.0.2 latency/throughput optimizations: pure qdisc planning, the
WebSocket unmasking, the rendered Xray config, and the installer's
kernel/nginx/HAProxy/DNSTT lines.

Nothing here runs tc, touches a qdisc, a service or a network: tc is
mocked from captured `tc qdisc show` text, and the only real sockets
are a loopback pair proving TCP_NODELAY can be set.
"""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import re
import socket
import struct
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="optimizations-test-")
os.environ.update({
    "VPS_AUTOSCRIPT_TEST": "1",
    "VPS_AUTOSCRIPT_ETC_DIR": TMP,
    "VPS_AUTOSCRIPT_STATE": os.path.join(TMP, "state.json"),
    "VPS_AUTOSCRIPT_MANAGE": str(ROOT / "manage.py"),
    "VPS_AUTOSCRIPT_NO_GEO": "1",
})
pathlib.Path(TMP, "state.json").write_text(json.dumps(
    {"version": 2, "domain": "example.com", "ssh": [], "xray": [],
     "hysteria": [], "dnstt": {}}))
INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manage = load("manage_optimizations_under_test", "manage.py")
ws = load("ws_optimizations_under_test", "ssh_ws_proxy.py")

# Captured shapes: the live v1.0.1 box (kernel mq + fq_codel), the same
# tree after recreating the root with a handle, single queues, and the
# custom trees that must never be touched.
MQ_KERNEL = (
    "qdisc mq 0: root \n"
    "qdisc fq_codel 0: parent :1 limit 10240p flows 1024 quantum 1514 "
    "target 5.0ms clock 1024 interval 100.0ms memory_limit 32Mb ecn\n"
    "qdisc fq_codel 0: parent :2 limit 10240p flows 1024 quantum 1514 "
    "target 5.0ms clock 1024 interval 100.0ms memory_limit 32Mb ecn\n")
MQ_HANDLE = (
    "qdisc mq 1: root \n"
    "qdisc fq_codel 8001: parent 1:1 limit 10240p flows 1024 ecn\n"
    "qdisc fq_codel 8002: parent 1:2 limit 10240p flows 1024 ecn\n")
MQ_FQ = (
    "qdisc mq 1: root \n"
    "qdisc fq 8001: parent 1:1 limit 10000p flow_limit 100p buckets 1024\n"
    "qdisc fq 8002: parent 1:2 limit 10000p flow_limit 100p buckets 1024\n")
HTB = (
    "qdisc htb 1: root refcnt 2 r2q 10 default 0x10 direct_packets_stat 0\n"
    "qdisc fq_codel 10: parent 1:10 limit 10240p flows 1024 ecn\n"
    "qdisc ingress ffff: parent ffff:fff1 ----------------\n")


class FqPlanning(unittest.TestCase):
    def plan(self, show):
        return manage.fq_qdisc_plan("eth0", show)

    def test_kernel_mq_recreates_root_with_a_handle_first(self):
        # Handle-0 children cannot be modified directly, and the real
        # parents are only known after the recreate.
        self.assertEqual(
            self.plan(MQ_KERNEL),
            [["tc", "qdisc", "replace", "dev", "eth0", "root",
              "handle", "1:", "mq"]])

    def test_mq_leaves_each_get_fq_pacing(self):
        self.assertEqual(
            self.plan(MQ_HANDLE),
            [["tc", "qdisc", "replace", "dev", "eth0", "parent", "1:1",
              "fq", "pacing"],
             ["tc", "qdisc", "replace", "dev", "eth0", "parent", "1:2",
              "fq", "pacing"]])

    def test_mq_root_is_never_replaced_by_one_fq(self):
        for show in (MQ_KERNEL, MQ_HANDLE):
            for command in self.plan(show):
                self.assertNotIn(["root", "fq"],
                                 [command[i:i + 2]
                                  for i in range(len(command) - 1)])

    def test_already_fq_is_nothing_to_do(self):
        self.assertEqual(self.plan(MQ_FQ), [])
        self.assertEqual(self.plan(
            "qdisc fq 8001: root refcnt 2 limit 10000p flow_limit 100p\n"),
            [])

    def test_mixed_mq_only_replaces_the_leaves_that_are_not_fq(self):
        show = MQ_FQ.replace("qdisc fq 8002:", "qdisc fq_codel 8002:")
        self.assertEqual(
            self.plan(show),
            [["tc", "qdisc", "replace", "dev", "eth0", "parent", "1:2",
              "fq", "pacing"]])

    def test_single_queue_default_becomes_fq_root(self):
        for kind in ("fq_codel", "pfifo_fast", "pfifo", "codel", "sfq"):
            self.assertEqual(
                self.plan(f"qdisc {kind} 0: root refcnt 2 limit 1000p\n"),
                [["tc", "qdisc", "replace", "dev", "eth0", "root",
                  "fq", "pacing"]], kind)

    def test_ingress_does_not_block_or_get_touched(self):
        show = ("qdisc fq_codel 0: root refcnt 2 limit 10240p ecn\n"
                "qdisc ingress ffff: parent ffff:fff1 ----------------\n")
        plan = self.plan(show)
        self.assertEqual(len(plan), 1)
        self.assertNotIn("ingress", plan[0])

    def test_custom_trees_are_left_alone(self):
        for show in (
                HTB,
                "qdisc cake 8001: root refcnt 2 bandwidth 1Gbit\n",
                "qdisc tbf 8001: root refcnt 2 rate 50Mbit burst 64Kb\n",
                "qdisc mqprio 0: root tc 1 map 0 queues (0:1)\n",
                "qdisc prio 8001: root refcnt 2 bands 3\n",
                "qdisc noqueue 0: root refcnt 2\n",
                # An mq whose leaves are somebody's HTB is custom too.
                "qdisc mq 1: root \nqdisc htb 10: parent 1:1 r2q 10\n",
                "", "garbage\n"):
            self.assertIsNone(self.plan(show), show)


class FqApplying(unittest.TestCase):
    def run_tc(self, shows, fail_on=None):
        """Mock tc: `show` answers from `shows` in order, writes are
        recorded (and one may be made to fail)."""
        self.commands = []
        answers = list(shows)

        def fake(command, **kwargs):
            if command[1:3] == ["qdisc", "show"]:
                text = answers.pop(0) if len(answers) > 1 else answers[0]
                return subprocess.CompletedProcess(command, 0, text, "")
            self.commands.append(command)
            if fail_on and fail_on in command:
                return subprocess.CompletedProcess(
                    command, 2, "", "Error: Specified qdisc not found.")
            return subprocess.CompletedProcess(command, 0, "", "")

        with mock.patch.object(manage.subprocess, "run", fake):
            return manage.apply_fq_pacing("eth0")

    def test_boot_sequence_recreate_then_leaves_then_done(self):
        self.assertTrue(self.run_tc([MQ_KERNEL, MQ_HANDLE, MQ_FQ]))
        self.assertEqual(
            [c[-2:] if "parent" in c else c[5:] for c in self.commands],
            [["root", "handle", "1:", "mq"], ["fq", "pacing"],
             ["fq", "pacing"]])

    def test_custom_tree_runs_no_tc_write(self):
        self.assertTrue(self.run_tc([HTB]))
        self.assertEqual(self.commands, [])

    def test_fq_failure_restores_fq_codel_and_never_raises(self):
        self.assertFalse(self.run_tc([MQ_HANDLE], fail_on="pacing"))
        # The failed fq attempt, then fq_codel back on both leaves.
        self.assertEqual([c[-1] for c in self.commands],
                         ["pacing", "fq_codel", "fq_codel"])

    def test_no_limit_apply_does_fq_and_keeps_its_message(self):
        state = {"speed_limit_mbps": 0}
        with mock.patch.object(manage, "TEST_MODE", False), \
                mock.patch.object(manage, "default_interface",
                                  return_value="eth0"), \
                mock.patch.object(manage.shutil, "which",
                                  return_value="/usr/sbin/tc"), \
                mock.patch.object(manage, "apply_fq_pacing",
                                  return_value=False) as fq, \
                mock.patch.object(manage, "apply_initcwnd",
                                  return_value=False) as initcwnd:
            # Even a failed fq is exit 0: pacing must not fail a boot.
            self.assertEqual(manage.apply_speed_limit(state), 0)
        fq.assert_called_once_with("eth0")
        initcwnd.assert_called_once_with()

    def test_stored_limit_still_wins_with_htb_and_fq_codel(self):
        commands = manage.tc_commands("eth0", 50)
        self.assertIn("htb", commands[0])
        self.assertEqual(commands[2][-1], "fq_codel")
        with mock.patch.object(manage, "apply_fq_pacing") as fq:
            # Test mode: a stored limit never even looks at fq.
            self.assertEqual(
                manage.apply_speed_limit({"speed_limit_mbps": 50}), 0)
        fq.assert_not_called()

    def test_clear_goes_to_fq_not_the_kernel_default(self):
        state = {"speed_limit_mbps": 50}
        with mock.patch.object(manage, "TEST_MODE", False), \
                mock.patch.object(manage, "default_interface",
                                  return_value="eth0"), \
                mock.patch.object(manage.shutil, "which",
                                  return_value="/usr/sbin/tc"), \
                mock.patch.object(manage, "_tc_clear") as clear, \
                mock.patch.object(manage, "save_state"), \
                mock.patch.object(manage, "apply_fq_pacing") as fq:
            self.assertEqual(manage.limit_speed(state, "clear"), 0)
        clear.assert_called_once_with("eth0")
        fq.assert_called_once_with("eth0")
        self.assertEqual(state["speed_limit_mbps"], 0)


class WebSocketProxy(unittest.TestCase):
    def test_unmask_every_length(self):
        for length in (0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 125, 126, 127,
                       1023, 4096, 65535, 65536, 100001):
            data = os.urandom(length)
            mask = os.urandom(4)
            masked = bytes(b ^ mask[i % 4] for i, b in enumerate(data))
            self.assertEqual(ws.ws_unmask(masked, mask), data, length)
        # Leading zero bytes must not be eaten by the big-int step.
        self.assertEqual(ws.ws_unmask(b"\x01\x02\x03\x04\x01",
                                      b"\x01\x02\x03\x04"), b"\x00" * 5)
        self.assertEqual(ws.ws_unmask(b"", b"\x01\x02\x03\x04"), b"")

    def test_ws_recv_unmasks_a_real_frame(self):
        for payload in (b"", b"a", b"hello!", os.urandom(200),
                        os.urandom(70000)):
            mask = b"\x11\x22\x33\x44"
            masked = bytes(b ^ mask[i % 4]
                           for i, b in enumerate(payload))
            if len(payload) < 126:
                head = bytes([0x82, 0x80 | len(payload)])
            elif len(payload) <= 0xFFFF:
                head = b"\x82\xfe" + struct.pack("!H", len(payload))
            else:
                head = b"\x82\xff" + struct.pack("!Q", len(payload))
            frame = head + mask + masked + b"leftover"
            opcode, got, rest = ws.ws_recv(None, frame)
            self.assertEqual((opcode, got, rest), (2, payload, b"leftover"))

    def test_no_per_byte_generator_left(self):
        source = (ROOT / "ssh_ws_proxy.py").read_text(encoding="utf-8")
        self.assertNotIn("mask[i % 4] for", source)
        self.assertIn("int.from_bytes", source)

    def test_nodelay_both_legs(self):
        source = (ROOT / "ssh_ws_proxy.py").read_text(encoding="utf-8")
        self.assertIn("nodelay(client)", source)
        self.assertIn("nodelay(upstream)", source)
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        client = socket.create_connection(listener.getsockname())
        server, _ = listener.accept()
        try:
            ws.nodelay(client)
            self.assertEqual(
                client.getsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY), 1)
        finally:
            client.close(); server.close(); listener.close()


class XrayConfig(unittest.TestCase):
    def config(self, **extra):
        state = {"xray": [{"protocol": "shadowsocks", "name": "a",
                           "secret": "s" * 24, "expiry": "2099-01-01"}],
                 "hysteria": [], "ssh": []}
        state.update(extra)
        return manage.xray_config(state)

    def test_checked_dns_and_forced_dialing(self):
        config = self.config()
        self.assertEqual(config["dns"],
                         {"servers": ["localhost"],
                          "queryStrategy": "UseIP"})
        self.assertEqual(config["routing"]["domainStrategy"],
                         "IPIfNonMatch")
        direct = config["outbounds"][0]
        self.assertEqual(direct["protocol"], "freedom")
        sockopt = direct["streamSettings"]["sockopt"]
        self.assertEqual(sockopt["domainStrategy"], "ForceIP")
        self.assertEqual(sockopt["happyEyeballs"]["tryDelayMs"], 250)
        self.assertFalse(sockopt["happyEyeballs"]["prioritizeIPv6"])

    def test_rules_keep_their_order_and_the_private_block(self):
        rules = self.config(block_quic=True)["routing"]["rules"]
        self.assertEqual(rules[0]["inboundTag"], ["api"])
        self.assertEqual((rules[1]["network"], rules[1]["port"]),
                         ("udp", "443"))
        self.assertEqual(rules[2]["ip"], ["geoip:private"])
        self.assertEqual(len(self.config()["routing"]["rules"]), 2)

    def test_sniffing_and_access_log_kept_no_fake_knobs(self):
        config = self.config()
        users = [i for i in config["inbounds"] if i["tag"] != "api"]
        self.assertTrue(users)
        for inbound in users:
            self.assertEqual(inbound["sniffing"],
                             {"enabled": True,
                              "destOverride": ["http", "tls"]},
                             inbound["tag"])
        self.assertEqual(config["log"]["access"], manage.ACCESS_LOG)
        text = json.dumps(config)
        for fake in ("bufferSize", "tcpNoDelay", "tcpcongestion",
                     "serveStale", "127.0.0.53", "UseIPv4", "ForceIPv4"):
            self.assertNotIn(fake, text)

    def test_every_existing_route_still_rendered(self):
        tags = {i["tag"] for i in self.config()["inbounds"]}
        self.assertEqual(tags, {
            "api", "vmess-ws", "vmess-grpc", "vless-ws", "vless-grpc",
            "trojan-ws", "trojan-grpc", "shadowsocks-ws",
            "shadowsocks-direct"})


class InstallerLines(unittest.TestCase):
    def test_sysctl(self):
        for line in ("net.ipv4.tcp_notsent_lowat=262144",
                     "net.ipv4.tcp_mtu_probing=1",
                     "net.ipv4.tcp_rmem=4096 131072 16777216",
                     "net.ipv4.tcp_wmem=4096 16384 16777216",
                     "net.ipv4.tcp_slow_start_after_idle=0",
                     "net.core.rmem_default=1048576",
                     "net.core.wmem_default=1048576",
                     # What was already there stays there.
                     "net.core.rmem_max=16777216",
                     "net.core.wmem_max=16777216",
                     "net.core.default_qdisc=fq",
                     "net.ipv4.tcp_congestion_control=bbr",
                     "net.ipv4.tcp_fastopen=3"):
            self.assertIn(f"echo '{line}'", INSTALL, line)
        for dropped in ("tcp_tw_reuse", "netdev_max_backlog",
                        "tcp_fin_timeout", "tcp_ecn"):
            self.assertNotIn(dropped, INSTALL)

    def test_nginx_grpc(self):
        # Three locations in one helper, emitted for both gRPC servers.
        self.assertEqual(INSTALL.count("grpc_buffer_size 64k;"), 3)
        self.assertEqual(INSTALL.count("grpc_pass grpc://"), 3)
        self.assertEqual(INSTALL.count("nginx_grpc_locations '"), 2)
        for line in ("ssl_buffer_size 4k;",
                     "ssl_session_cache shared:vps_grpc:5m;",
                     "ssl_session_timeout 4h;", "tcp_nodelay on;"):
            self.assertIn(line, INSTALL)

    def test_haproxy_gets_no_invented_nodelay_keyword(self):
        # HAProxy 2.4 has no such keyword and disables Nagle itself in
        # TCP mode; a config carrying one fails haproxy -c.
        start = INSTALL.index("\nwrite_haproxy_config() {")
        body = INSTALL[start:INSTALL.index("\n}\n", start)]
        config = "\n".join(line for line in body.splitlines()
                           if not line.strip().startswith("#"))
        self.assertNotIn("nodelay", config)
        self.assertNotIn("http-no-delay", config)
        self.assertNotIn("tcp-smart", config)
        self.assertIn("mode tcp", config)
        self.assertIn("option tcpka", config)

    def test_dnstt_mtu_defaults_one_byte_under_upstream(self):
        line = next(l for l in INSTALL.splitlines()
                    if "dnstt-server -udp" in l)
        # Explicit, always: upstream's own default is 1232, this
        # project's is 1231 (see DNSTT_MTUS), and the selector's
        # 1232/1024/512 travel the same way. systemd has no
        # shell ${VAR:-default}; Environment= under the env file
        # (documented to lose to EnvironmentFile) is the belt, and
        # the rerun sync rewrites an old domain-only env first.
        self.assertIn(r"-mtu \${DNSTT_MTU}", line)
        self.assertNotIn(":-", line)
        self.assertIn("127.0.0.1:10053", line)
        unit = INSTALL[INSTALL.index("vps-autoscript-dnstt.service"):]
        self.assertLess(unit.index("Environment=DNSTT_MTU=1231"),
                        unit.index("EnvironmentFile="))
        self.assertLess(INSTALL.index('"$LIB_DIR/manage.py" render-dnstt-env'),
                        INSTALL.index("vps-autoscript-dnstt.service"))
        self.assertNotIn("Environment=DNSTT_MTU=1232", INSTALL)
        for raised in ("-mtu 1400", "-mtu 1452", "DNSTT_MTU=1400"):
            self.assertNotIn(raised, INSTALL)

    def test_udpgw_nodelay_and_valid_python(self):
        start = INSTALL.index('cat > "$LIB_DIR/udpgw.py"')
        body = INSTALL[INSTALL.index("\n", start) + 1:
                       INSTALL.index("\nPYEOF\n", start)]
        self.assertIn("socket.TCP_NODELAY", body)
        compile(body, "udpgw.py", "exec")

    def test_tc_oneshot_and_udpgw_restarted_on_a_rerun(self):
        # RemainAfterExit: enable --now alone would keep the old qdisc
        # (and the old gateway code) until the next reboot.
        self.assertIn("\nsystemctl restart vps-autoscript-tc || true\n",
                      INSTALL)
        self.assertRegex(INSTALL, r"systemctl restart "
                                   r"vps-autoscript-udpgw@7100")

    def test_hysteria_config_is_not_fake_tuned(self):
        source = (ROOT / "manage.py").read_text(encoding="utf-8")
        start = source.index("def render_hysteria")
        body = source[start:source.index("\ndef ", start)]
        for fake in ("bandwidth", "ignoreClientBandwidth", "quic:",
                     "initStreamReceiveWindow", "bbrProfile",
                     "udpIdleTimeout"):
            self.assertNotIn(fake, body)

    def test_version_and_manifest(self):
        self.assertEqual(
            re.findall(r'(?m)^SCRIPT_VERSION="([^"]+)"$', INSTALL),
            ["1.0.10"])
        manifest = json.loads((ROOT / "versions.json").read_text())
        self.assertIn([v["version"] for v in manifest["versions"]],
                      (["1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4", "1.0.5", "1.0.6", "1.0.7", "1.0.8", "1.0.9"],
                       ["1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4", "1.0.5", "1.0.6", "1.0.7", "1.0.8", "1.0.9", "1.0.10"]))  # before/after manifest
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertRegex(changelog, r"(?m)^## v?1\.0\.2$")




class PhoneFeedbackFixes(unittest.TestCase):
    def test_dropbear_window_and_haproxy_buffer(self):
        self.assertIn("DROPBEAR_RECEIVE_WINDOW 524288", INSTALL)
        self.assertIn("tune.bufsize 32768", INSTALL)

    def test_udpgw_flow_thread_can_exit(self):
        # close() alone never woke recvfrom; live leak was 695 threads.
        self.assertIn("self.sock.settimeout(5)", INSTALL)
        self.assertIn("except (socket.timeout, TimeoutError):", INSTALL)

    def test_mux_does_not_format_per_packet_when_debug_off(self):
        mux = (ROOT / "udp53_mux.py").read_text(encoding="utf-8")
        self.assertIn("if self.debug:  # never format", mux)


class AuditFixes(unittest.TestCase):
    def test_conntrack_and_watcher_cache(self):
        self.assertIn("nf_conntrack_max=65536", INSTALL)
        self.assertNotIn("nf_conntrack_max=32768", INSTALL)
        # Buckets only after the live write worked, and never fatal:
        # a kernel that refuses the resize keeps the bigger table.
        self.assertIn("[[ -w /proc/sys/net/netfilter/nf_conntrack_buckets ]]",
                      INSTALL)
        self.assertIn("sysctl -q -w net.netfilter.nf_conntrack_buckets=16384"
                      " 2>/dev/null", INSTALL)
        self.assertLess(INSTALL.index("nf_conntrack_buckets=16384 2>"),
                        INSTALL.index("echo 'net.netfilter.nf_conntrack_buckets"
                                      "=16384'"))
        # The global UDP timeout and NOTRACK are not shipped from
        # arithmetic: one would hit Hysteria2/OpenVPN/udpgw, the other
        # is a firewall change that waits for a throwaway box.
        self.assertNotIn("nf_conntrack_udp_timeout", INSTALL)
        self.assertNotIn("NOTRACK", INSTALL)
        manage_text = (ROOT / "manage.py").read_text(encoding="utf-8")
        self.assertIn("_DROPBEAR_LOG_CACHE", manage_text)
        self.assertIn("_SOCKS_FW_SYNCED", manage_text)
        self.assertIn("upstream.recv(16384)",
                      (ROOT / "ssh_ws_proxy.py").read_text(encoding="utf-8"))
        self.assertIn("DNSTT_PENDING_TIMEOUT = 5.0",
                      (ROOT / "udp53_mux.py").read_text(encoding="utf-8"))


class DnsttOnOpenSsh(unittest.TestCase):
    """DNSTT -> OpenSSH 127.0.0.1:2223, SSH-WS still Dropbear, and the
    UDP 53 mapping-cap bug (one phone, ~655 qps, exactly 4096)."""

    def test_upstream_and_ws_unchanged(self):
        line = next(l for l in INSTALL.splitlines()
                    if "dnstt-server -udp" in l)
        self.assertIn("127.0.0.1:2223", line)
        self.assertNotIn("143", line)
        self.assertIn(r"-mtu \${DNSTT_MTU}", line)  # 1231 unless chosen
        self.assertIn("Description=DNSTT DNS tunnel to OpenSSH", INSTALL)
        self.assertIn("write_ws_unit ssh-ws SSH 10015 143 dropbear.service",
                      INSTALL)
        for name in ("manage.py", "telegram_bot.py", "web_panel.py",
                     "i18n.py", "README.md"):
            path = ROOT / name
            if not path.exists():
                continue
            text = path.read_text(encoding="utf-8")
            for stale in ("lands on Dropbear", "upstream Dropbear",
                          "Dropbear 127.0.0.1:143", "tunnel to Dropbear"):
                self.assertNotIn(stale, text, f"{name}: {stale}")

    def test_root_denied_only_on_the_loopback_route(self):
        self.assertIn("Match Address 127.0.0.1 LocalPort 2223\n"
                      "    PermitRootLogin no\nMatch all\n", INSTALL)
        # No global PermitRootLogin: public root stays as found.
        self.assertEqual(INSTALL.count("PermitRootLogin no"), 1)
        self.assertIn("ignoreip = 127.0.0.1/8 ::1", INSTALL)
        self.assertIn("openssh-server", INSTALL)
        # PerSourcePenalties keyword exists only on OpenSSH 9.8+
        # (Ubuntu 26.04, Debian 13); gated on the daemon version.
        gated = INSTALL.index("SSHD_MAJOR > 9")
        self.assertIn("PerSourcePenaltyExemptList 127.0.0.1/32,::1/128",
                      INSTALL[gated:gated + 300])
        for fake in ("LoginGraceTime", "MaxStartups", "MaxSessions"):
            self.assertNotRegex(INSTALL, rf"(?m)^{fake} ")  # defaults kept

    def test_sshd_session_sessions_and_quota(self):
        self.assertEqual(manage.SSH_INBOUND_PORTS["sshd-session"],
                         {22, 2222, 2223})
        root = pathlib.Path(tempfile.mkdtemp(prefix="proc-test-"))
        for pid, comm, uid in ((11, "sshd-session", 1001),
                               (12, "sshd", 1001),
                               (13, "sshd-auth", 1001),
                               (14, "sshd-session", 0)):
            proc = root / str(pid)
            proc.mkdir()
            (proc / "comm").write_text(comm + "\n")
            (proc / "status").write_text(f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
            fields = ["S"] + ["0"] * 18 + [str(5000 + pid)] + ["0"] * 10
            (proc / "stat").write_text(
                f"{pid} ({comm}) " + " ".join(fields) + "\n")
        fake = type("Pw", (), {"pw_name": "tunneluser"})()
        with mock.patch.object(manage.pwd, "getpwuid", return_value=fake):
            sessions = manage.ssh_sessions(str(root))
        self.assertEqual(sorted(c for _p, _s, c in sessions["tunneluser"]),
                         ["sshd", "sshd-session"])
        text = ('ESTAB 0 0 127.0.0.1:2223 127.0.0.1:40000 '
                'users:(("sshd-session",pid=11,fd=9)) ino:777\n'
                ' bytes_sent:1000 bytes_received:500\n')
        counters = manage.parse_ssh_socket_counters(
            text, {"tunneluser": [(11, 5011, "sshd-session")]})
        self.assertEqual(list(counters.values()), [("tunneluser", 1500)])

    def test_dropbear_journal_sessions_are_identified(self):
        # Regression (2026-12-18): the systemd units run Dropbear with
        # -E, so auth lines land in the journal as "[pid] ...", never
        # in auth.log. Online/quota/kick read only auth.log, so a live
        # Dropbear user was invisible everywhere.
        journal = (
            "[12345] Dec 18 13:58:08 Child connection from "
            "127.0.0.1:42454\n"
            "[12345] Dec 18 13:58:08 Password auth succeeded for "
            "'alice' from 127.0.0.1:42454\n"
            "[12346] Dec 18 14:18:34 Password auth succeeded for "
            "'dns' from 127.0.0.1:49658\n"
            "[12344] Dec 18 13:58:06 Exit (alice): Exited normally\n")
        self.assertEqual(manage._parse_dropbear_users(journal),
                         {12345: "alice", 12346: "dns"})
        syslog = ("Dec 17 10:41:45 localhost dropbear[184093]: "
                  "Password auth succeeded for 'alice' from "
                  "127.0.0.1:37382\n"
                  "Dec 17 10:42:00 localhost dropbear[184093]: "
                  "Exit (alice): Exited normally\n")
        self.assertEqual(manage._parse_dropbear_users(syslog), {})
        # Live lookup asks the journal about the exact child pids and
        # caches against (pid, start ticks).
        manage._DROPBEAR_PID_CACHE.clear()
        calls = []

        def fake_run(argv, **_kw):
            calls.append(argv)
            return subprocess.CompletedProcess(argv, 0, stdout=journal)

        with mock.patch.object(manage, "TEST_MODE", False), \
                mock.patch.object(manage.subprocess, "run", fake_run):
            users = manage._dropbear_session_users(
                live={12345: 111, 12347: 222})
            self.assertEqual(users, {12345: "alice"})
            self.assertIn("_PID=12345", calls[0])
            # Second tick: cached, no new journal query for alice; the
            # listener (12347) stays unidentified, never counted.
            calls.clear()
            users = manage._dropbear_session_users(
                live={12345: 111, 12347: 222})
            self.assertEqual(users, {12345: "alice"})
            self.assertTrue(all("_PID=12345" not in argv
                                for argv in calls))
            # A reused pid with new start ticks is not alice.
            users = manage._dropbear_session_users(live={12345: 999})
            self.assertEqual(users, {12345: "alice"})  # journal re-asked
            self.assertTrue(any("_PID=12345" in argv
                                for argv in calls))
        manage._DROPBEAR_PID_CACHE.clear()

    def _mux(self):
        mux_mod = load("udp53_under_test", "udp53_mux.py")
        mux = object.__new__(mux_mod.Mux)
        mux.mappings, mux.debug = {}, False
        mux.lru = mux_mod.OrderedDict()
        mux.pending = mux_mod.OrderedDict()
        mux.next_dnstt_id = 0
        mux.counts = {"dnstt": 0, "hysteria": 0, "dropped_dns": 0,
                      "replies": 0, "stale_replies": 0}
        mux.selector = mock.Mock()
        mux.config = {"backends": {}}
        return mux_mod, mux

    def _add(self, mux_mod, mux, port, now):
        client = ("203.0.113.1", port)
        mapping = mux_mod.Mapping(client, mock.Mock(), now)
        mux.mappings[client] = mapping
        mux.lru[client] = mapping
        return mapping

    def test_mux_cap_evicts_lru_hysteria_in_o1(self):
        mux_mod, mux = self._mux()
        self.assertEqual(mux_mod.HYSTERIA_IDLE_TIMEOUT, 300.0)
        self.assertEqual(mux_mod.DNSTT_PENDING_TIMEOUT, 5.0)
        self.assertEqual(mux_mod.MAX_DNSTT_PENDING, 32768)
        self.assertEqual(mux_mod.CLEANUP_INTERVAL, 1.0)
        self.assertEqual(mux_mod.MAX_MAPPINGS, 4096)   # cap not raised
        source = (ROOT / "udp53_mux.py").read_text(encoding="utf-8")
        self.assertNotIn("min(self.mappings", source)
        # DNSTT has no per-query socket any more, so this cap is
        # Hysteria2's alone and a DNS flood cannot reach it.
        first = self._add(mux_mod, mux, 1, 0.0)
        for port in range(2, mux_mod.MAX_MAPPINGS + 1):
            self._add(mux_mod, mux, port, 2.0)
        self.assertEqual(len(mux.mappings), mux_mod.MAX_MAPPINGS)
        # A reply touches a mapping too: the first mapping is no
        # longer least recently used once traffic moves on it.
        mux.touch(first, 3.0)
        mux.config["backends"]["hysteria"] = mux_mod.Backend(
            "hysteria", socket.AF_INET, ("127.0.0.1", 443), "127.0.0.1:443")
        new = mux.get_mapping(("203.0.113.1", 60000), 4.0)
        try:
            self.assertEqual(len(mux.mappings), mux_mod.MAX_MAPPINGS)
            self.assertIn(first.client_address, mux.mappings)
            self.assertNotIn(("203.0.113.1", 2), mux.mappings)
            self.assertEqual(len(mux.lru), len(mux.mappings))
        finally:
            new.sock.close()

    def test_mux_cleanup_expires_idle_hysteria_and_pending(self):
        mux_mod, mux = self._mux()
        old = self._add(mux_mod, mux, 1, 0.0)
        live = self._add(mux_mod, mux, 2, 200.0)
        mux.pending[7] = (("203.0.113.1", 9), b"\x00\x01", b"q", 5.0)
        mux.pending[8] = (("203.0.113.1", 9), b"\x00\x02", b"q", 400.0)
        mux.cleanup(301.0)
        self.assertNotIn(old.client_address, mux.mappings)
        self.assertIn(live.client_address, mux.mappings)
        self.assertEqual(list(mux.pending), [8])

class ConnectLatency(unittest.TestCase):
    """The common injector payload used to pay 500 ms of quiet (payload)
    or 400 ms (keyless WS) on every connect, measured live at 508/416 ms
    median on loopback. Split and malformed payloads must keep working."""

    @classmethod
    def setUpClass(cls):
        cls.pl = load("payload_under_test", "ssh_payload_proxy.py")

    def _timed(self, fn, data, *args):
        import time
        a, b = socket.socketpair()
        try:
            start = time.monotonic()
            out = fn(a, data, *args)
            return time.monotonic() - start, out
        finally:
            a.close(); b.close()

    def test_complete_headers_answered_fast(self):
        payload = b"GET / HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n\r\n"
        dt, out = self._timed(self.pl.collect_opening, payload)
        self.assertEqual(out, payload)
        self.assertLess(dt, 0.2)
        dt, _ = self._timed(self.pl.collect_opening,
                            b"CONNECT x:443 HTTP/1.1\n\n")
        self.assertLess(dt, 0.2)

    def test_pipelined_blocks_and_last_key_kept(self):
        data = (b"GET /a HTTP/1.1\r\nSec-WebSocket-Key: aaaa\r\n\r\n"
                b"GET /b HTTP/1.1\r\nSec-WebSocket-Key: bbbb\r\n\r\n")
        dt, out = self._timed(self.pl.collect_opening, data)
        self.assertEqual(out, data)
        self.assertLess(dt, 0.2)
        # Last key wins, exactly as before.
        self.assertIn(b"Sec-WebSocket-Accept:",
                      self.pl.switching_protocols(out))
        self.assertNotEqual(self.pl.switching_protocols(out),
                            self.pl.switching_protocols(data.split(b"GET /b")[0]))

    def test_no_terminator_still_waits_the_quiet_window(self):
        dt, out = self._timed(self.pl.collect_opening,
                              b"GET / HTTP/1.1\r\nHost: x\r\n")
        self.assertGreaterEqual(dt, 0.45)   # a split rest may still come
        self.assertTrue(out.startswith(b"GET "))

    def test_proxied_silent_client_not_held_again(self):
        dt, out = self._timed(self.pl.collect_opening, b"", True)
        self.assertEqual(out, b"")
        self.assertLess(dt, 0.2)

    def test_banner_in_payload_immediate(self):
        dt, out = self._timed(self.pl.collect_opening,
                              b"GET / HTTP/1.1\r\n\r\nSSH-2.0-client\r\n")
        self.assertLess(dt, 0.2)
        self.assertEqual(self.pl.split_at_banner(out)[1],
                         b"SSH-2.0-client\r\n")

    def test_ws_keyless_nothing_pipelined_fast(self):
        dt, out = self._timed(ws.absorb_extra_blocks, b"")
        self.assertEqual(out, b"")
        self.assertLess(dt, 0.2)
        for leftover in (b"SSH-2.0-client\r\n", b"\x00\x2a\x38binary"):
            dt, out = self._timed(ws.absorb_extra_blocks, leftover)
            self.assertEqual(out, leftover)
            self.assertLess(dt, 0.1)

    def test_ws_pipelined_block_still_stripped(self):
        data = b"GET /b HTTP/1.1\r\nHost: y\r\n\r\nSSH-2.0-client\r\n"
        _dt, out = self._timed(ws.absorb_extra_blocks, data)
        self.assertEqual(out, b"SSH-2.0-client\r\n")

    def test_banner_coloured_on_tunnel_ports_only(self):
        self.assertIn("Banner $STATE_DIR/banner.plain.txt\n", INSTALL)
        for port in (2222, 2223):  # 22.04 sshd rejects a comma list
            self.assertIn(f"Match LocalPort {port}\n"
                          "    Banner $STATE_DIR/banner.txt\n", INSTALL)
        self.assertNotIn("LocalPort 2222,", INSTALL)
        # Root block still after it, Match all still ends the drop-in.
        self.assertLess(INSTALL.index("Match LocalPort 2222"),
                        INSTALL.index("Match Address 127.0.0.1 LocalPort 2223"))
        self.assertIn("    PermitRootLogin no\nMatch all\n", INSTALL)

    def test_tls_resumption_and_inspect_unchanged(self):
        self.assertNotIn("no-tls-tickets\n", INSTALL)
        self.assertIn("ssl-default-bind-options ssl-min-ver TLSv1.2\n", INSTALL)
        self.assertIn("tune.ssl.lifetime 3600", INSTALL)
        # A running bot must not keep serving pre-update screens.
        self.assertIn("systemctl try-restart vps-autoscript-telegram", INSTALL)
        # Inspection still ends on the first newline; 5 s is only the
        # silent-client ceiling, not a delay on matched routes.
        self.assertIn("tcp-request inspect-delay 5s", INSTALL)
        self.assertIn("tcp-request content accept if", INSTALL)

class AnyPayloadBothWays(unittest.TestCase):
    """Any payload, both ways, automatically: an app that sends the
    payload and waits gets exactly one 101; an app that pipelines the
    payload and its SSH banner gets no response at all and raw SSH.
    A fake Dropbear on loopback proves what each side actually reads,
    and that exactly one upstream connection (one Dropbear session,
    so session limit/kick/quota counting is unchanged) is made."""

    SERVER_BANNER = b"SSH-2.0-dropbear\r\n"
    CLIENT_BANNER = b"SSH-2.0-client\r\n"
    PAYLOAD = (b"GET /anything HTTP/1.1\r\nHost: example.com\r\n"
               b"Upgrade: websocket\r\n\r\n")

    @classmethod
    def setUpClass(cls):
        cls.pl = load("payload_both_ways_under_test",
                      "ssh_payload_proxy.py")

    @contextlib.contextmanager
    def _bridge(self):
        import threading
        pl = self.pl
        upstream_listener = socket.socket()
        upstream_listener.bind(("127.0.0.1", 0))
        upstream_listener.listen(5)
        upstream_listener.settimeout(5)
        client_listener = socket.socket()
        client_listener.bind(("127.0.0.1", 0))
        client_listener.listen(5)
        received, accepts, ponged = [], [], []

        def fake_dropbear():
            try:
                conn, _peer = upstream_listener.accept()
                accepts.append(conn)
                conn.settimeout(5)
                conn.sendall(self.SERVER_BANNER)
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    received.append(data)
                    if b"ping-ssh" in b"".join(received) and not ponged:
                        ponged.append(True)
                        conn.sendall(b"pong-ssh\r\n")
            except OSError:
                pass

        dropbear = threading.Thread(target=fake_dropbear, daemon=True)
        dropbear.start()
        old_upstream = pl.UPSTREAM
        pl.UPSTREAM = upstream_listener.getsockname()
        client = socket.create_connection(
            client_listener.getsockname(), timeout=5)
        server_side, _peer = client_listener.accept()
        pl._slots.acquire()
        handler = threading.Thread(
            target=pl.handle, args=(server_side, ("127.0.0.1", 12345)),
            daemon=True)
        handler.start()
        try:
            yield client, received, accepts
        finally:
            client.close()
            handler.join(timeout=5)
            pl.UPSTREAM = old_upstream
            for conn in accepts:
                conn.close()
            upstream_listener.close()
            client_listener.close()
            dropbear.join(timeout=5)
            self.assertFalse(handler.is_alive())

    def _recv_until(self, sock, marker):
        data = b""
        while marker not in data:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        return data

    def _upstream_bytes(self, received, marker):
        import time
        deadline = time.monotonic() + 5
        while marker not in b"".join(received):
            self.assertLess(time.monotonic(), deadline)
            time.sleep(0.01)
        return b"".join(received)

    def test_waiting_app_gets_one_101_with_ws_accept(self):
        payload = (b"GET / HTTP/1.1\r\nHost: x\r\n"
                   b"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n")
        with self._bridge() as (client, received, accepts):
            client.sendall(payload)
            head = self._recv_until(client, b"\r\n\r\n")
            self.assertTrue(head.startswith(
                b"HTTP/1.1 101 Switching Protocols\r\n"), head)
            # RFC 6455's own example key/accept pair.
            self.assertIn(b"Sec-WebSocket-Accept: "
                          b"s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n", head)
            self.assertEqual(head.count(b"101 Switching"), 1)
            client.sendall(self.CLIENT_BANNER + b"ping-ssh\r\n")
            rest = self._recv_until(client, b"pong-ssh\r\n")
            self.assertIn(self.SERVER_BANNER, head + rest)
            self.assertEqual(
                self._upstream_bytes(received, b"ping-ssh"),
                self.CLIENT_BANNER + b"ping-ssh\r\n")
            self.assertEqual(len(accepts), 1)

    def test_waiting_banner_first_app_not_deadlocked_at_101(self):
        # Clinton's phone: payload, read the 101, then the app waits
        # for Dropbear's banner before sending its own. The peek must
        # time out, assume SSH, and let the server banner flow --
        # not sit silent for ever with the app stuck at the 101.
        import time
        with self._bridge() as (client, received, accepts):
            client.sendall(self.PAYLOAD)
            head = self._recv_until(client, b"\r\n\r\n")
            self.assertTrue(head.startswith(
                b"HTTP/1.1 101 Switching Protocols\r\n"), head)
            self.assertEqual(head.count(b"101 Switching"), 1)
            started = time.monotonic()
            banner = self._recv_until(client, self.SERVER_BANNER)
            waited = time.monotonic() - started
            self.assertEqual(banner, self.SERVER_BANNER)
            # The classify window really elapsed (an OpenVPN packet
            # inside it would have won), but nowhere near a hang.
            self.assertGreaterEqual(waited, 0.3)
            self.assertLess(waited, 3)
            client.sendall(self.CLIENT_BANNER + b"ping-ssh\r\n")
            self._recv_until(client, b"pong-ssh\r\n")
            self.assertEqual(
                self._upstream_bytes(received, b"ping-ssh"),
                self.CLIENT_BANNER + b"ping-ssh\r\n")
            self.assertEqual(len(accepts), 1)

    def test_late_split_block_then_silent_gets_server_banner(self):
        # Split block after the 101, then the app waits for the
        # server banner: the block is discarded, banner still flows.
        with self._bridge() as (client, received, _accepts):
            client.sendall(self.PAYLOAD)
            self._recv_until(client, b"\r\n\r\n")
            client.sendall(b"GET /b HTTP/1.1\r\nHost: y\r\n\r\n")
            banner = self._recv_until(client, self.SERVER_BANNER)
            self.assertEqual(banner, self.SERVER_BANNER)
            client.sendall(self.CLIENT_BANNER + b"ping-ssh\r\n")
            self._recv_until(client, b"pong-ssh\r\n")
            self.assertEqual(
                self._upstream_bytes(received, b"ping-ssh"),
                self.CLIENT_BANNER + b"ping-ssh\r\n")

    def test_pipelined_app_gets_no_response_at_all(self):
        binary = b"\x00\x00\x00\x0c\x05\x14ping-ssh"
        with self._bridge() as (client, received, accepts):
            client.sendall(self.PAYLOAD + self.CLIENT_BANNER + binary)
            data = self._recv_until(client, b"pong-ssh\r\n")
            # Dropbear's banner is the first byte the app reads: no
            # 101, no HTTP anything, in front of it.
            self.assertEqual(data, self.SERVER_BANNER + b"pong-ssh\r\n")
            self.assertEqual(self._upstream_bytes(received, b"ping-ssh"),
                             self.CLIENT_BANNER + binary)
            self.assertEqual(len(accepts), 1)

    def test_pipelined_split_packets_and_split_banner(self):
        with self._bridge() as (client, received, _accepts):
            client.sendall(self.PAYLOAD)
            client.sendall(self.CLIENT_BANNER + b"ping-ssh\r\n")
            data = self._recv_until(client, b"pong-ssh\r\n")
            self.assertNotIn(b"101", data)
            self.assertTrue(data.startswith(self.SERVER_BANNER), data)
            self.assertEqual(self._upstream_bytes(received, b"ping-ssh"),
                             self.CLIENT_BANNER + b"ping-ssh\r\n")
        with self._bridge() as (client, received, _accepts):
            client.sendall(self.PAYLOAD + b"SSH-2.0-cli")
            client.sendall(b"ent\r\nping-ssh\r\n")
            data = self._recv_until(client, b"pong-ssh\r\n")
            self.assertNotIn(b"101", data)
            self.assertEqual(self._upstream_bytes(received, b"ping-ssh"),
                             self.CLIENT_BANNER + b"ping-ssh\r\n")

    def test_malformed_payload_waiting_and_pipelined(self):
        malformed = b"GET / HTTP/1.1\r\nHost: x\r\n"   # no blank line
        with self._bridge() as (client, received, _accepts):
            client.sendall(malformed)
            head = self._recv_until(client, b"\r\n\r\n")
            self.assertIn(b"101 Switching Protocols", head)
            client.sendall(self.CLIENT_BANNER + b"ping-ssh\r\n")
            self._recv_until(client, b"pong-ssh\r\n")
            self.assertEqual(self._upstream_bytes(received, b"ping-ssh"),
                             self.CLIENT_BANNER + b"ping-ssh\r\n")
        with self._bridge() as (client, received, _accepts):
            # No blank line, banner straight after the header lines,
            # then the app waits for the server banner. The grace
            # quiet boundary settles it as pipelined: no 101.
            client.sendall(malformed + self.CLIENT_BANNER)
            data = self._recv_until(client, self.SERVER_BANNER)
            self.assertEqual(data, self.SERVER_BANNER)
            client.sendall(b"ping-ssh\r\n")
            self._recv_until(client, b"pong-ssh\r\n")
            self.assertEqual(self._upstream_bytes(received, b"ping-ssh"),
                             self.CLIENT_BANNER + b"ping-ssh\r\n")

    def test_banner_string_inside_headers_not_misdetected(self):
        # In a header value, and as a whole header line before the
        # blank line: neither is the banner, the app is waiting, and
        # only the real banner ever reaches Dropbear.
        for payload in (
                b"GET / HTTP/1.1\r\nX-Note: SSH-2.0-fake\r\n"
                b"Host: x\r\n\r\n",
                b"GET / HTTP/1.1\r\nSSH-2.0-fake\r\nHost: x\r\n\r\n"):
            with self._bridge() as (client, received, _accepts):
                client.sendall(payload)
                head = self._recv_until(client, b"\r\n\r\n")
                self.assertIn(b"101 Switching Protocols", head)
                client.sendall(self.CLIENT_BANNER + b"ping-ssh\r\n")
                self._recv_until(client, b"pong-ssh\r\n")
                upstream = self._upstream_bytes(received, b"ping-ssh")
                self.assertEqual(upstream,
                                 self.CLIENT_BANNER + b"ping-ssh\r\n")
                self.assertNotIn(b"fake", upstream)
        # The header-line shape split across packets, continuation
        # arriving inside the grace.
        with self._bridge() as (client, received, _accepts):
            client.sendall(b"GET / HTTP/1.1\r\nSSH-2.0-fake\r\n")
            client.sendall(b"Host: x\r\n\r\n")
            head = self._recv_until(client, b"\r\n\r\n")
            self.assertIn(b"101 Switching Protocols", head)
            client.sendall(self.CLIENT_BANNER + b"ping-ssh\r\n")
            self._recv_until(client, b"pong-ssh\r\n")
            self.assertNotIn(b"fake",
                             self._upstream_bytes(received, b"ping-ssh"))

    def test_multiple_blocks_both_ways_and_late_split(self):
        blocks = (b"GET /a HTTP/1.1\r\nSec-WebSocket-Key: aaaa\r\n\r\n"
                  b"CONNECT x:443 HTTP/1.1\r\n"
                  b"Sec-WebSocket-Key: bbbb\r\n\r\n")
        with self._bridge() as (client, received, _accepts):
            client.sendall(blocks)
            head = self._recv_until(client, b"\r\n\r\n")
            self.assertEqual(head.count(b"101 Switching"), 1)
            self.assertTrue(head.startswith(
                self.pl.switching_protocols(blocks)), head)
            client.sendall(self.CLIENT_BANNER + b"ping-ssh\r\n")
            self._recv_until(client, b"pong-ssh\r\n")
        with self._bridge() as (client, received, _accepts):
            client.sendall(blocks + self.CLIENT_BANNER + b"ping-ssh\r\n")
            data = self._recv_until(client, b"pong-ssh\r\n")
            self.assertEqual(data, self.SERVER_BANNER + b"pong-ssh\r\n")
            self.assertEqual(self._upstream_bytes(received, b"ping-ssh"),
                             self.CLIENT_BANNER + b"ping-ssh\r\n")
        # A split block that only turns up after the 101 is still
        # discarded line by line, banner and all.
        with self._bridge() as (client, received, _accepts):
            client.sendall(self.PAYLOAD)
            self._recv_until(client, b"\r\n\r\n")
            client.sendall(b"GET /b HTTP/1.1\r\nSSH-2.0-fake\r\n"
                           b"Host: y\r\n\r\n"
                           + self.CLIENT_BANNER + b"ping-ssh\r\n")
            self._recv_until(client, b"pong-ssh\r\n")
            self.assertEqual(self._upstream_bytes(received, b"ping-ssh"),
                             self.CLIENT_BANNER + b"ping-ssh\r\n")

    def test_raw_banner_no_payload(self):
        with self._bridge() as (client, received, _accepts):
            client.sendall(self.CLIENT_BANNER + b"ping-ssh\r\n")
            data = self._recv_until(client, b"pong-ssh\r\n")
            self.assertEqual(data, self.SERVER_BANNER + b"pong-ssh\r\n")
            self.assertEqual(self._upstream_bytes(received, b"ping-ssh"),
                             self.CLIENT_BANNER + b"ping-ssh\r\n")

    def test_split_at_banner_detection_rules(self):
        pl = self.pl
        # After a blank line: pipelined, settled at once.
        self.assertEqual(pl.split_at_banner(self.PAYLOAD
                                            + self.CLIENT_BANNER),
                         (self.PAYLOAD, self.CLIENT_BANNER))
        # Inside headers, real banner after the blank line.
        payload = b"GET / HTTP/1.1\r\nSSH-2.0-fake\r\nHost: x\r\n\r\n"
        self.assertEqual(pl.split_at_banner(payload + self.CLIENT_BANNER),
                         (payload, self.CLIENT_BANNER))
        self.assertEqual(pl.split_at_banner(payload), (payload, b""))
        # Malformed, no blank line: ambiguous until the quiet
        # boundary, then pipelined; binary following settles at once.
        malformed = b"GET / HTTP/1.1\r\nHost: x\r\n" + self.CLIENT_BANNER
        self.assertEqual(pl.split_at_banner(malformed), (malformed, b""))
        self.assertEqual(pl.split_at_banner(malformed, final=True),
                         (b"GET / HTTP/1.1\r\nHost: x\r\n",
                          self.CLIENT_BANNER))
        binary = malformed + b"\x00\x00\x01\x14\x0e\x14kex"
        self.assertEqual(pl.split_at_banner(binary)[1],
                         self.CLIENT_BANNER + b"\x00\x00\x01\x14\x0e\x14kex")
        # Header continuation after the candidate: not the banner,
        # even at the quiet boundary.
        inside = b"GET / HTTP/1.1\r\nSSH-2.0-fake\r\nHost: x\r\n"
        self.assertEqual(pl.split_at_banner(inside, final=True),
                         (inside, b""))
        # No header block to be inside: settled at once.
        self.assertEqual(pl.split_at_banner(b"HELLO\r\n"
                                            + self.CLIENT_BANNER),
                         (b"HELLO\r\n", self.CLIENT_BANNER))
        # A short partial banner is not trusted yet.
        partial = self.PAYLOAD + b"SSH-2"
        self.assertEqual(pl.split_at_banner(partial, final=True),
                         (partial, b""))

    def test_card_text_says_both_ways(self):
        text = (ROOT / "manage.py").read_text(encoding="utf-8")
        self.assertIn("101 or no-response", text)
        self.assertIn("OpenVPN", text)
        # Telegram card is clean: payloads live in the picker.
        text = (ROOT / "telegram_bot.py").read_text(encoding="utf-8")
        self.assertIn("payloads_screen", text)
        self.assertIn("SSH any-payload", text)
        if (ROOT / "i18n.py").exists():
            i18n = load("i18n_both_ways_under_test", "i18n.py")
            for source in (
                    "YES — any method/path/Host; "
                    "101 or no-response, both work",
                    "  Wait for the 101, or start SSH straight away "
                    "(no response) — both work.",
                    "🧩 Any payload: <b>YES</b> · SSH + OpenVPN · "
                    "101 or no-response · paths <code>/ssh-ws</code> "
                    "<code>/ovpn-ws</code>"):
                self.assertIn(source, i18n.MESSAGES, source)
                index = i18n.MESSAGES.index(source)
                for code, rows in i18n.TRANSLATIONS.items():
                    self.assertIn("101", rows[index], (code, source))


class AnyPayloadOpenVPN(unittest.TestCase):
    """Generic injector OpenVPN payload mode (HTTP Custom): CONNECT
    payload, one 101, then RAW OpenVPN -- not WebSocket framing, and
    never a second HTTP response or Dropbear's banner in the stream
    (OpenVPN reads those as a packet length and resets). The payload
    proxy peeks at the first protocol bytes and routes SSH banners
    to Dropbear, OpenVPN hard-reset packets to OpenVPN TCP."""

    PAYLOAD = (b"CONNECT example.com:443 HTTP/1.1\r\n"
               b"Host: example.com\r\n\r\n")
    # 2-byte length 42, hard-reset-client V2 opcode, session id, body
    PACKET = b"\x00\x2a\x38" + bytes(range(1, 41))
    SERVER_HELLO = b"\x00\x0e\x40" + b"server-hello!!"
    SSH_BANNER = b"SSH-2.0-dropbear\r\n"

    @classmethod
    def setUpClass(cls):
        cls.pl = load("payload_openvpn_under_test",
                      "ssh_payload_proxy.py")

    @contextlib.contextmanager
    def _bridge(self):
        import threading
        pl = self.pl
        listeners = {}
        for name in ("ssh", "ovpn", "client"):
            sock = socket.socket()
            sock.bind(("127.0.0.1", 0))
            sock.listen(5)
            sock.settimeout(5)
            listeners[name] = sock
        got = {"ssh": [], "ovpn": []}
        accepts = {"ssh": [], "ovpn": []}

        def fake(name, hello, marker, pong):
            try:
                conn, _peer = listeners[name].accept()
                accepts[name].append(conn)
                conn.settimeout(5)
                if hello:
                    conn.sendall(hello)
                while True:
                    data = conn.recv(65536)
                    if not data:
                        break
                    got[name].append(data)
                    if marker in b"".join(got[name]):
                        conn.sendall(pong)
                        marker = b"\x00never-again"
            except OSError:
                pass

        threads = [
            threading.Thread(target=fake, daemon=True, args=(
                "ssh", self.SSH_BANNER, b"ping-ssh", b"pong-ssh\r\n")),
            threading.Thread(target=fake, daemon=True, args=(
                "ovpn", self.SERVER_HELLO, b"ping-ovpn", b"pong-ovpn")),
        ]
        for thread in threads:
            thread.start()
        old = (pl.UPSTREAM, pl.OPENVPN_UPSTREAM)
        pl.UPSTREAM = listeners["ssh"].getsockname()
        pl.OPENVPN_UPSTREAM = listeners["ovpn"].getsockname()
        client = socket.create_connection(
            listeners["client"].getsockname(), timeout=5)
        server_side, _peer = listeners["client"].accept()
        pl._slots.acquire()
        handler = threading.Thread(
            target=pl.handle, args=(server_side, ("127.0.0.1", 12345)),
            daemon=True)
        handler.start()
        try:
            yield client, got, accepts
        finally:
            client.close()
            handler.join(timeout=5)
            pl.UPSTREAM, pl.OPENVPN_UPSTREAM = old
            for conns in accepts.values():
                for conn in conns:
                    conn.close()
            for sock in listeners.values():
                sock.close()
            for thread in threads:
                thread.join(timeout=5)
            self.assertFalse(handler.is_alive())

    def _recv_until(self, sock, marker):
        data = b""
        while marker not in data:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
        return data

    def test_waiting_openvpn_gets_one_101_then_raw(self):
        with self._bridge() as (client, got, accepts):
            client.sendall(self.PAYLOAD)
            head = self._recv_until(client, b"\r\n\r\n")
            self.assertTrue(head.startswith(
                b"HTTP/1.1 101 Switching Protocols\r\n"), head)
            self.assertEqual(head.count(b"HTTP/"), 1)
            self.assertNotIn(b"SSH-", head)
            client.sendall(self.PACKET + b"ping-ovpn")
            data = self._recv_until(client, b"pong-ovpn")
            self.assertEqual(data, self.SERVER_HELLO + b"pong-ovpn")
            self.assertEqual(b"".join(got["ovpn"]),
                             self.PACKET + b"ping-ovpn")
            self.assertEqual(accepts["ssh"], [])

    def test_delayed_openvpn_inside_window_no_banner_leak(self):
        # Hard-reset arriving a mobile round trip after the 101,
        # still inside the classify window: OpenVPN wins, Dropbear
        # is never connected, no banner byte reaches the app.
        import time
        with self._bridge() as (client, got, accepts):
            client.sendall(self.PAYLOAD)
            head = self._recv_until(client, b"\r\n\r\n")
            self.assertEqual(head.count(b"HTTP/"), 1)
            time.sleep(0.2)
            client.sendall(self.PACKET + b"ping-ovpn")
            data = self._recv_until(client, b"pong-ovpn")
            self.assertEqual(data, self.SERVER_HELLO + b"pong-ovpn")
            self.assertEqual(accepts["ssh"], [])

    def test_partial_openvpn_packet_outlives_window(self):
        # Length prefix inside the window, rest after it: the client
        # has declared itself, so the silent-SSH assumption must not
        # fire and leak Dropbear's banner into the packet.
        import time
        with self._bridge() as (client, got, accepts):
            client.sendall(self.PAYLOAD)
            self._recv_until(client, b"\r\n\r\n")
            client.sendall(self.PACKET[:2])
            time.sleep(0.7)
            client.sendall(self.PACKET[2:] + b"ping-ovpn")
            data = self._recv_until(client, b"pong-ovpn")
            self.assertEqual(data, self.SERVER_HELLO + b"pong-ovpn")
            self.assertEqual(b"".join(got["ovpn"]),
                             self.PACKET + b"ping-ovpn")
            self.assertEqual(accepts["ssh"], [])

    def test_pipelined_openvpn_gets_no_response(self):
        with self._bridge() as (client, got, accepts):
            client.sendall(self.PAYLOAD + self.PACKET + b"ping-ovpn")
            data = self._recv_until(client, b"pong-ovpn")
            self.assertEqual(data, self.SERVER_HELLO + b"pong-ovpn")
            self.assertEqual(b"".join(got["ovpn"]),
                             self.PACKET + b"ping-ovpn")
            self.assertEqual(accepts["ssh"], [])

    def test_raw_openvpn_and_late_split_block(self):
        with self._bridge() as (client, got, _accepts):
            client.sendall(self.PACKET + b"ping-ovpn")
            data = self._recv_until(client, b"pong-ovpn")
            self.assertEqual(data, self.SERVER_HELLO + b"pong-ovpn")
        with self._bridge() as (client, got, accepts):
            client.sendall(self.PAYLOAD)
            head = self._recv_until(client, b"\r\n\r\n")
            self.assertEqual(head.count(b"HTTP/"), 1)
            client.sendall(b"GET /b HTTP/1.1\r\nHost: y\r\n\r\n"
                           + self.PACKET + b"ping-ovpn")
            data = self._recv_until(client, b"pong-ovpn")
            self.assertEqual(data, self.SERVER_HELLO + b"pong-ovpn")
            self.assertEqual(b"".join(got["ovpn"]),
                             self.PACKET + b"ping-ovpn")
            self.assertEqual(accepts["ssh"], [])

    def test_bad_bytes_still_reach_ssh_by_banner(self):
        with self._bridge() as (client, got, accepts):
            client.sendall(self.PAYLOAD)
            self._recv_until(client, b"\r\n\r\n")
            client.sendall(b"\x00\x02\x99junk\r\nnot a protocol\r\n"
                           b"SSH-2.0-client\r\nping-ssh\r\n")
            data = self._recv_until(client, b"pong-ssh\r\n")
            self.assertIn(self.SSH_BANNER, data)
            self.assertEqual(accepts["ovpn"], [])

    def test_openvpn_detection_rules(self):
        pl = self.pl
        self.assertEqual(pl.split_opening(self.PAYLOAD + self.PACKET),
                         (self.PAYLOAD, "openvpn", self.PACKET))
        self.assertEqual(pl.split_opening(self.PACKET),
                         (b"", "openvpn", self.PACKET))
        # Header text is never a packet; waiting payload stays waiting.
        self.assertEqual(pl.split_opening(self.PAYLOAD),
                         (self.PAYLOAD, None, b""))
        # Wrong opcode / implausible length: not OpenVPN.
        for bad in (b"\x00\x2a\x99" + bytes(40),
                    b"\x00\x05\x38" + bytes(10),
                    b"\xff\xff\x38" + bytes(40)):
            self.assertEqual(pl.split_opening(self.PAYLOAD + bad)[1],
                             None, bad[:3])
        # Whichever protocol starts first wins.
        banner = b"SSH-2.0-client\r\n"
        self.assertEqual(
            pl.split_opening(self.PAYLOAD + banner + self.PACKET)[1],
            "ssh")



class Udp53FastValidationAndSingleSocket(unittest.TestCase):
    """Fast validation must classify exactly as the readable version it
    replaced, and one DNSTT socket must demultiplex by rewritten ID.

    The real pinned dnstt-server with two simultaneous dnstt-clients
    (fresh source port and the same DNS ID for every query) was proved
    live on loopback; these are the repeatable unit cases.
    """

    @classmethod
    def setUpClass(cls):
        cls.m = load("udp53_fast_under_test", "udp53_mux.py")

    @staticmethod
    def _reference(data, zone):
        """The old per-byte contract, verbatim in effect."""
        if len(data) < 12:
            return "hysteria"
        _i, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", data)
        if flags & 0x8000 or flags & 0x7800 or flags & 0x0200 \
                or flags & 0x0040:
            return "hysteria"
        if qd != 1 or an != 0 or ns != 0 or ar > 1:
            return "hysteria"
        offset, labels = 12, []
        while True:
            if offset >= len(data):
                return "hysteria"
            length = data[offset]
            offset += 1
            if length == 0:
                break
            if length > 63 or offset + length > len(data):
                return "hysteria"
            label = data[offset:offset + length]
            offset += length
            if not all(byte in b"-_" or 0x30 <= byte <= 0x39
                       or 0x41 <= byte <= 0x5A or 0x61 <= byte <= 0x7A
                       for byte in label):
                return "hysteria"
            labels.append(label.decode("ascii").lower())
        if offset - 12 > 255 or offset + 4 > len(data):
            return "hysteria"
        qtype, qclass = struct.unpack_from("!HH", data, offset)
        qname = ".".join(labels)
        if zone and qtype == 16 and qclass == 1 and (
                qname == zone or qname.endswith("." + zone)):
            return "dnstt"
        return None

    @staticmethod
    def _query(name="AbC-1_x.t.example.com", flags=0x0100, qtype=16,
               qclass=1, qd=1, an=0, ns=0, ar=1, qid=0x1234, tail=None):
        wire = b"".join(bytes([len(x)]) + x.encode()
                        for x in name.split(".") if x) + b"\x00"
        pkt = (struct.pack("!HHHHHH", qid, flags, qd, an, ns, ar) + wire
               + struct.pack("!HH", qtype, qclass))
        if tail is None:
            tail = b"\x00" + struct.pack("!HHIH", 41, 4096, 0, 0) if ar else b""
        return pkt + tail

    def test_equivalence_hand_cases_and_mutations(self):
        import random
        zone = "t.example.com"
        cached = self.m.zone_labels(zone)
        cases = [
            self._query(), self._query(flags=0x0130),   # AD+CD allowed
            self._query(flags=0x0140),                  # Z
            self._query(flags=0x8100), self._query(flags=0x0900),
            self._query(flags=0x0300), self._query(ar=2),
            self._query(ar=0), self._query(qd=0), self._query(qd=2),
            self._query(an=1), self._query(ns=1),
            self._query(qtype=1), self._query(qclass=3),
            self._query("t.example.com"), self._query("T.EXAMPLE.COM"),
            self._query("nott.example.com"),
            self._query("x.t.example.com.evil.example"),
            self._query("example.com"), self._query("a" * 63 + ".t.example.com"),
            self._query(".".join(["a" * 63] * 3 + ["t", "example", "com"])),
            self._query(".".join(["a" * 63] * 4 + ["t", "example", "com"])),
            b"", b"\xc0" + bytes(40), self._query()[:12],
            self._query()[:-6], self._query()[:20],
            # Compression pointer, 64-byte label, and a bad byte.
            struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c"
            + struct.pack("!HH", 16, 1),
            struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + bytes([64])
            + b"a" * 64 + b"\x00" + struct.pack("!HH", 16, 1),
            self._query("a!.t.example.com"),
            self._query("é.t.example.com"),
        ]
        rng = random.Random(20261214)
        base = self._query()
        for _ in range(3000):
            pkt = bytearray(base)
            for _ in range(rng.randint(1, 4)):
                pkt[rng.randrange(len(pkt))] = rng.randrange(256)
            cases.append(bytes(pkt[:rng.randint(0, len(pkt))])
                         if rng.random() < 0.2 else bytes(pkt))
        for zone_text, labels in ((zone, cached), ("", [])):
            for pkt in cases:
                got, question = self.m.classify(pkt, labels)
                self.assertEqual(got, self._reference(pkt, zone_text), pkt)
                self.assertEqual(question is None, got != "dnstt")
        # The question is the wire bytes as received, case included.
        _got, question = self.m.classify(self._query(), cached)
        self.assertEqual(question, self._query()[12:12 + len(question)])
        self.assertIn(b"AbC-1_x", question)

    class _FakeSock:
        def __init__(self, incoming=(), fail=()):
            self.incoming, self.fail = list(incoming), list(fail)
            self.sent, self.sentto = [], []

        def send(self, data):
            if self.fail:
                raise self.fail.pop(0)
            self.sent.append(data)

        def recv(self, _size):
            if self.fail:
                raise self.fail.pop(0)
            if not self.incoming:
                raise BlockingIOError
            return self.incoming.pop(0)

        def sendto(self, data, address):
            self.sentto.append((data, address))

    def _mux(self):
        mux = object.__new__(self.m.Mux)
        mux.mappings, mux.debug = {}, False
        mux.lru, mux.pending = self.m.OrderedDict(), self.m.OrderedDict()
        mux.next_dnstt_id = 0
        mux.counts = {"dnstt": 0, "hysteria": 0, "dropped_dns": 0,
                      "replies": 0, "stale_replies": 0}
        mux.dnstt_sock, mux.listener = self._FakeSock(), self._FakeSock()
        return mux

    def _forward(self, mux, client, now=100.0, name="abc.t.example.com",
                 qid=0x1234):
        pkt = self._query(name, qid=qid)
        _got, question = self.m.classify(pkt, self.m.zone_labels(
            "t.example.com"))
        self.assertTrue(mux.forward_dnstt(pkt, client, question, now))
        return pkt, question

    def test_id_rewriting_collisions_cap_and_refused(self):
        mux = self._mux()
        # Same DNS ID from two resolvers: distinct rewritten IDs.
        self._forward(mux, ("203.0.113.1", 1))
        self._forward(mux, ("203.0.113.2", 2), name="xyz.t.example.com")
        ids = [int.from_bytes(p[:2], "big") for p in mux.dnstt_sock.sent]
        self.assertEqual(len(set(ids)), 2)
        self.assertTrue(all(p[2:] for p in mux.dnstt_sock.sent))
        # Never reuse a pending ID, even after wrap.
        mux.next_dnstt_id = ids[0]
        self._forward(mux, ("203.0.113.3", 3), name="def.t.example.com")
        self.assertNotIn(int.from_bytes(mux.dnstt_sock.sent[-1][:2], "big"),
                         ids)
        # Cap evicts the oldest query, state stays bounded.
        with mock.patch.object(self.m, "MAX_DNSTT_PENDING", 3):
            self._forward(mux, ("203.0.113.4", 4), name="ghi.t.example.com")
        self.assertEqual(len(mux.pending), 3)
        self.assertNotIn(ids[0], mux.pending)
        # ECONNREFUSED from an earlier datagram is consumed and the
        # query still goes out; a hard failure leaves no pending entry.
        mux.dnstt_sock.fail = [ConnectionRefusedError()]
        self._forward(mux, ("203.0.113.5", 5), name="jkl.t.example.com")
        before = len(mux.pending)
        mux.dnstt_sock.fail = [OSError("down")]
        pkt = self._query("mno.t.example.com")
        _g, question = self.m.classify(pkt, self.m.zone_labels("t.example.com"))
        self.assertFalse(mux.forward_dnstt(pkt, ("203.0.113.6", 6),
                                           question, 100.0))
        self.assertEqual(len(mux.pending), before)

    def test_replies_restored_stale_mismatched_and_expired(self):
        mux = self._mux()
        client = ("203.0.113.1", 1)
        _pkt, question = self._forward(mux, client, now=10 ** 9)
        sent = mux.dnstt_sock.sent[-1]
        reply = sent[:2] + struct.pack("!HHHHH", 0x8400, 1, 1, 0, 0) \
            + question + b"answer"
        # A mismatched question is a stale collision: dropped, and the
        # real entry is kept.  Then the real reply restores the ID,
        # and its duplicate is stale.
        mux.dnstt_sock.incoming = [
            sent[:2] + reply[2:12] + b"\x03xyz\x00" + question[-4:],
            b"\xff\xfe" + reply[2:], reply, reply, b"short"]
        mux.handle_dnstt()
        self.assertEqual(mux.listener.sentto,
                         [(b"\x12\x34" + reply[2:], client)])
        self.assertEqual(mux.counts["replies"], 1)
        self.assertEqual(mux.counts["stale_replies"], 4)
        self.assertFalse(mux.pending)
        # Expired: dropped even though cleanup has not run yet.
        _pkt, question = self._forward(mux, client, now=0.0)
        sent = mux.dnstt_sock.sent[-1]
        mux.dnstt_sock.incoming = [
            sent[:2] + struct.pack("!HHHHH", 0x8400, 1, 1, 0, 0) + question]
        mux.handle_dnstt()
        self.assertEqual(len(mux.listener.sentto), 1)
        self.assertFalse(mux.pending)
        # A refused error on recv does not poison the shared socket.
        _pkt, question = self._forward(mux, client, now=10 ** 9)
        sent = mux.dnstt_sock.sent[-1]
        mux.dnstt_sock.fail = [ConnectionRefusedError()]
        mux.dnstt_sock.incoming = [
            sent[:2] + struct.pack("!HHHHH", 0x8400, 1, 1, 0, 0) + question]
        mux.handle_dnstt()
        self.assertEqual(len(mux.listener.sentto), 2)


class DnsttMtuAndScreens(unittest.TestCase):
    """The 1231/1232/1024/512 selector, and no Dropbear in a DNSTT screen.

    Screens are rendered in process with one account holding OpenSSH,
    Dropbear and OpenVPN sessions at once, which is exactly the live
    shape that used to print "(dropbear)" in the DNSTT menu. SSH
    screens keep Dropbear; enforcement is not filtered at all.
    """

    SESSIONS = {"alice": [(11, 1, "sshd"), (12, 2, "sshd-session"),
                          (13, 3, "dropbear")],
                "bob": [(14, 4, "dropbear")]}

    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp(prefix="dnstt-test-"))
        self.env = self.tmp / "dnstt.env"
        patches = [
            mock.patch.object(manage, "DNSTT_ENV", str(self.env)),
            mock.patch.object(manage, "DNSTT_DIR", str(self.tmp / "dnstt")),
            mock.patch.object(manage, "UDP53_CONFIG",
                              str(self.tmp / "udp53.json")),
            mock.patch.object(manage, "STATE_PATH",
                              str(self.tmp / "state.json")),
            mock.patch.object(manage, "_mux_ipv4", return_value="203.0.113.9"),
        ]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)

    def _state(self, mtu=1024, enabled=True):
        state = {"version": 2, "domain": "example.com",
                 "ssh": [{"name": "alice", "expiry": "2099-01-01"},
                         {"name": "bob", "expiry": "2099-01-01"}],
                 "xray": [], "hysteria": [],
                 "dnstt": {"domain": "t.example.com",
                           "tns": "tns.example.com", "enabled": enabled}}
        if mtu is not None:
            state["dnstt"]["mtu"] = mtu
        return manage.migrate_state(state)

    def _save(self, state):
        manage.save_state(state)
        return state

    @staticmethod
    def _printed(fn, *args, **kwargs):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = fn(*args, **kwargs)
        return result, out.getvalue()

    def _clean(self, text):
        self.assertNotIn("dropbear", text.lower())
        self.assertNotIn("💧", text)

    def test_default_validation_and_state_version(self):
        self.assertEqual(manage.DNSTT_MTUS, (1231, 1232, 1024, 512))
        self.assertEqual(manage.DNSTT_MTU_OPTIONS,
                         ((1231, "1231 · default"), (1232, "1232"),
                          (1024, "1024"), (512, "512")))
        self.assertEqual(manage.DNSTT_DEFAULT_MTU, 1231)
        self.assertIn("1231 is the default because it works with "
                      "resolvers that advertise 1231",
                      manage.DNSTT_MTU_NOTE)
        self.assertIn("1232 carries 1 byte more per response, but "
                      "queries from those resolvers are rejected",
                      manage.DNSTT_MTU_NOTE)
        self.assertIn("1024 and 512 are slower compatibility fallbacks",
                      manage.DNSTT_MTU_NOTE)
        self.assertIn("Clients need no matching setting",
                      manage.DNSTT_MTU_NOTE)
        self.assertIn("short t. domain helps upload",
                      manage.DNSTT_MTU_NOTE)
        self.assertIn("restarts DNSTT", manage.DNSTT_MTU_NOTE)
        # Explicit valid values are never overridden, 1232 included:
        # an unreleased build's auto-written 1232 cannot be told from
        # a deliberate one (published v1.0.1 saved no mtu at all).
        for explicit in (1231, 1232, 1024, 512):
            self.assertEqual(manage.dnstt_mtu(self._state(mtu=explicit)),
                             explicit)
        self.assertIn("phone-app setting, not a server one",
                      manage.DNSTT_MTU_NOTE)
        for stored in (None, 1400, 0, "wide", True, 512.0, [512]):
            state = self._state(mtu=stored)
            self.assertEqual(manage.dnstt_mtu(state), 1231, stored)
        state = self._state(mtu=None)
        self.assertEqual(manage.dnstt_mtu(state), 1231)
        self.assertEqual(manage.dnstt_mtu(self._state(mtu="512")), 512)
        # Additive key, same state version: older code reads the keys
        # it knows and ignores mtu, so rollback is not refused.
        self.assertEqual(self._state(mtu=512)["version"], 2)
        for bad in (None, "", 1400, 1230, 1233, "512x", True):
            with self.assertRaises(manage.ManageError):
                manage.dnstt(self._state(), "mtu", mtu=bad)
        with self.assertRaises(manage.ManageError):
            manage.dnstt(self._state(), "status", mtu=512)

    def test_mtu_action_restarts_only_a_changed_enabled_dnstt(self):
        state = self._save(self._state(mtu=1024))
        self.env.write_text("DNSTT_DOMAIN=t.example.com\n")  # old env
        with mock.patch.object(manage, "system_run") as run:
            _r, text = self._printed(manage.dnstt, state, "mtu", mtu=1024)
        run.assert_not_called()
        self.assertIn("already 1024", text)
        self.assertEqual(self.env.read_text(),
                         "DNSTT_DOMAIN=t.example.com\nDNSTT_MTU=1024\n")
        with mock.patch.object(manage, "system_run") as run:
            _r, text = self._printed(manage.dnstt, state, "mtu", mtu="512")
        # DNSTT only, never the multiplexer or Hysteria.
        run.assert_called_once_with(
            ["systemctl", "restart", manage.DNSTT_UNIT])
        self.assertIn("set to 512; DNSTT restarted", text)
        self.assertEqual(json.loads(
            (self.tmp / "state.json").read_text())["dnstt"]["mtu"], 512)
        self.assertIn("DNSTT_MTU=512\n", self.env.read_text())
        off = self._save(self._state(mtu=1232, enabled=False))
        self.env.unlink()
        with mock.patch.object(manage, "system_run") as run:
            _r, text = self._printed(manage.dnstt, off, "mtu", mtu=512)
        run.assert_not_called()
        self.assertIn("applies when DNSTT is set up", text)
        self.assertFalse(self.env.exists())   # off stays off

    def test_setup_reconfigure_and_disable_keep_the_mtu(self):
        keys = self.tmp / "dnstt"; keys.mkdir()
        (keys / "server.key").write_text("key\n")
        (keys / "server.pub").write_text("pub\n")
        state = self._save(self._state(mtu=512, enabled=False))
        self._printed(manage.dnstt, state, "setup")
        self.assertEqual(state["dnstt"]["mtu"], 512)
        self.assertEqual(self.env.read_text(),
                         "DNSTT_DOMAIN=t.example.com\nDNSTT_MTU=512\n")
        self._printed(manage.dnstt, state, "setup",
                      ns="x.example.com", tns="xns.example.com")
        self.assertEqual(state["dnstt"],
                         {"domain": "x.example.com",
                          "tns": "xns.example.com", "enabled": True,
                          "mtu": 512})
        self.assertIn("DNSTT_MTU=512\n", self.env.read_text())
        self._printed(manage.dnstt, state, "disable")
        self.assertEqual(state["dnstt"]["mtu"], 512)
        self.assertFalse(self.env.exists())
        # Fresh / v1.0.1 state has no mtu: setup lands on 1231. An
        # explicit 1232 survives setup exactly, never overridden.
        fresh = self._save(self._state(mtu=None, enabled=False))
        self.assertNotIn("mtu", fresh["dnstt"])
        self._printed(manage.dnstt, fresh, "setup")
        self.assertEqual(fresh["dnstt"]["mtu"], 1231)
        self.assertEqual(self.env.read_text(),
                         "DNSTT_DOMAIN=t.example.com\nDNSTT_MTU=1231\n")
        chosen = self._save(self._state(mtu=1232, enabled=False))
        self._printed(manage.dnstt, chosen, "setup")
        self.assertEqual(chosen["dnstt"]["mtu"], 1232)
        self.assertIn("DNSTT_MTU=1232\n", self.env.read_text())

    def test_installer_sync_old_absent_and_invalid_env(self):
        state = self._state(mtu=512)
        self.assertFalse(manage.sync_dnstt_env(state))
        self.assertFalse(self.env.exists())
        self.env.write_text("DNSTT_DOMAIN=t.example.com\n")
        self.assertTrue(manage.sync_dnstt_env(state))
        self.assertEqual(self.env.read_text(),
                         "DNSTT_DOMAIN=t.example.com\nDNSTT_MTU=512\n")
        self.env.write_text("DNSTT_DOMAIN=old.example.com\n"
                            "DNSTT_MTU=9999\n")
        self.assertTrue(manage.sync_dnstt_env(self._state(mtu=9999)))
        self.assertEqual(self.env.read_text(),
                         "DNSTT_DOMAIN=t.example.com\nDNSTT_MTU=1231\n")
        # State domain gone: the env's own domain is kept, not invented.
        state = self._state(mtu=1024); state["dnstt"] = {"mtu": 1024}
        self.env.write_text("DNSTT_DOMAIN=kept.example.com\n")
        self.assertTrue(manage.sync_dnstt_env(state))
        self.assertEqual(self.env.read_text(),
                         "DNSTT_DOMAIN=kept.example.com\nDNSTT_MTU=1024\n")

    def test_restore_rewrites_env_with_the_saved_mtu(self):
        state = self._state(mtu=512); state["ssh"] = []
        backup = self.tmp / "backup.json"
        backup.write_text(json.dumps(
            {"format": "vps-autoscript-backup", "state": state,
             "dnstt_keys": {"server.key": "key\n", "server.pub": "pub\n"}}))
        with mock.patch.object(manage, "render_xray"), \
                mock.patch.object(manage, "render_hysteria"):
            self._printed(manage.restore, str(backup))
        self.assertEqual(self.env.read_text(),
                         "DNSTT_DOMAIN=t.example.com\nDNSTT_MTU=512\n")
        saved = json.loads((self.tmp / "state.json").read_text())
        self.assertEqual((saved["version"], saved["dnstt"]["mtu"]), (2, 512))

    def test_online_and_login_filter_only_the_dnstt_context(self):
        state = self._state()
        with mock.patch.object(manage, "ssh_sessions",
                               return_value=self.SESSIONS), \
                mock.patch.object(
                    manage, "openvpn_clients_detailed",
                    return_value=[{"user": "alice", "proto": "tcp",
                                   "real": "10.0.0.2",
                                   "connected": 1}]), \
                mock.patch.object(manage, "socks_live",
                                  return_value=[]):
            _r, dnstt = self._printed(manage.online, state, "dnstt")
            _r, ssh = self._printed(manage.online, state, "ssh")
        self._clean(dnstt)
        self.assertIn("alice  2 session(s) (OpenSSH)", dnstt)
        self.assertNotIn("bob", dnstt)
        self.assertNotIn("openvpn", dnstt)
        self.assertIn("dropbear", ssh)        # SSH keeps Dropbear
        self.assertIn("openvpn", ssh)
        info = manage.account_login(
            state, "dnstt", state["ssh"][0], sessions=self.SESSIONS,
            ovpn=[{"user": "alice", "connected": 1, "proto": "tcp",
                   "real": "10.0.0.2"}])
        self.assertEqual((info["sessions"], info["routes"],
                          info["openvpn"]), (2, ["OpenSSH"], []))
        self.assertIn("Public OpenSSH on 22/2222 is included", info["note"])
        self.assertIn("not separated", info["note"])
        bob = manage.account_login(state, "dnstt", state["ssh"][1],
                                   sessions=self.SESSIONS, ovpn=[])
        self.assertFalse(bob["online"])

    def test_cli_mtu_and_online_dnstt(self):
        self._save(self._state(mtu=1232, enabled=False))
        _r, text = self._printed(manage.main, ["dnstt", "mtu", "512"])
        self.assertIn("set to 512", text)
        self.assertEqual(manage.load_state()["dnstt"]["mtu"], 512)
        self._printed(manage.main, ["render-dnstt-env"])
        self.assertFalse(self.env.exists())
        with mock.patch.object(manage, "ssh_sessions",
                               return_value=self.SESSIONS):
            _r, text = self._printed(manage.main, ["online", "dnstt"])
        self._clean(text)
        self.assertIn("(OpenSSH)", text)

    def test_terminal_menu_status_check_and_selector(self):
        state = self._save(self._state(mtu=1024))
        seen = {}
        with mock.patch.object(
                manage, "_submenu",
                lambda s, title, entries, note="": seen.update(
                    title=title, entries=entries, note=note)):
            manage._dnstt_menu(state)
        labels = [label for label, _h, _f in seen["entries"]]
        order = [labels.index(x) for x in
                 ("Status", "DNS records", "Setup / reconfigure",
                  "DNSTT MTU", "Restart DNSTT", "Disable DNSTT")]
        self.assertEqual(order, sorted(order))
        hints = {label: hint for label, hint, _f in seen["entries"]}
        self.assertEqual(hints["Check login"], "OpenSSH sessions")
        self.assertEqual(hints["DNSTT MTU"], "1231 default")
        check = dict((l, f) for l, _h, f in seen["entries"])["Check login"]
        with mock.patch.object(manage, "ssh_sessions",
                               return_value=self.SESSIONS), \
                mock.patch.object(manage, "openvpn_clients",
                                  return_value=[("tcp", "alice",
                                                 "10.0.0.2")]):
            _r, text = self._printed(check)
        self._clean(text)
        self.assertIn("only OpenSSH sessions are shown", text)
        self.assertIn("22/2222", text)
        _r, status = self._printed(manage.dnstt, state, "status")
        self._clean(status)
        self.assertIn("DNSTT MTU: 1024", status)
        self.assertIn("OpenSSH on 127.0.0.1:2223", status)
        with mock.patch("builtins.input", return_value="0"):
            _r, selector = self._printed(manage._dnstt_mtu_selector, state)
        self._clean(selector)
        tail = selector[selector.index("1231 · default"):]
        self.assertLess(tail.index("1232"), tail.index("1024"))
        self.assertLess(tail.index("1024"), tail.rindex("512"))
        self.assertIn("works with resolvers that advertise 1231", selector)
        self.assertIn("restarts DNSTT", selector)

    def test_telegram_screens_and_callback(self):
        telegram = load("telegram_dnstt_under_test", "telegram_bot.py")
        state = self._save(self._state(mtu=1024))
        panel = telegram.Panel(mg=manage)
        with mock.patch.object(manage, "ssh_sessions",
                               return_value=self.SESSIONS), \
                mock.patch.object(manage, "openvpn_clients",
                                  return_value=[("tcp", "alice",
                                                 "10.0.0.2")]), \
                mock.patch.object(manage, "openvpn_clients_detailed",
                                  return_value=[{"user": "alice",
                                                 "connected": 1}]), \
                mock.patch.object(manage, "socks_live",
                                  return_value=[]):
            screens = [panel.proto_menu("dnstt"),
                       panel.online_screen("dnstt"),
                       panel.login_screen("dnstt", "alice"),
                       panel.dnstt_screen(), panel.dnstt_mtu_screen()]
            ssh = panel.online_screen("ssh")[0]
        for text, keyboard in screens:
            self._clean(text + json.dumps(keyboard, ensure_ascii=False))
        self.assertIn("dropbear", ssh)
        buttons = [b for row in screens[0][1]["inline_keyboard"] for b in row]
        data = [b["callback_data"] for b in buttons]
        self.assertLess(data.index("dnstt"), data.index("dnstt|mtu"))
        self.assertLess(data.index("dnstt|mtu"),
                        data.index("dnstt|disable"))
        self.assertIn("📏 DNSTT MTU · 1024",
                      [b["text"] for b in buttons])
        self.assertIn("2 session(s) (OpenSSH)", screens[1][0])
        self.assertIn("22/2222", screens[1][0])
        self.assertIn("🔐 2 SSH session(s) (OpenSSH)", screens[2][0])
        self.assertIn("🔐 Upstream", screens[3][0])
        self.assertIn("📏 DNSTT MTU <code>1024</code>", screens[3][0])
        picks = [b for row in screens[4][1]["inline_keyboard"] for b in row
                 if b["callback_data"].startswith("dnstt|mtu|")]
        self.assertEqual([b["callback_data"] for b in picks],
                         ["dnstt|mtu|1231", "dnstt|mtu|1232",
                          "dnstt|mtu|1024", "dnstt|mtu|512"])
        self.assertEqual([b["text"] for b in picks],
                         ["1231 · default", "1232",
                          "✅ 1024", "512"])
        with mock.patch.object(manage, "system_run") as run:
            (text, _kb), _flow, _clear = panel.handle_callback(
                "dnstt|mtu|512")
        run.assert_called_once()
        self.assertIn("set to 512; DNSTT restarted", text)
        self.assertEqual(manage.load_state()["dnstt"]["mtu"], 512)

    def test_web_screens_and_post(self):
        if not (ROOT / "web_panel.py").exists():
            self.skipTest("no web panel in this edition")
        web = load("web_dnstt_under_test", "web_panel.py")
        state = self._save(self._state(mtu=1024))
        session = {"username": "admin", "csrf": "csrf-token", "flash": []}
        with mock.patch.multiple(
                web.manage, DNSTT_ENV=str(self.env),
                DNSTT_DIR=str(self.tmp / "dnstt"),
                UDP53_CONFIG=str(self.tmp / "udp53.json"),
                STATE_PATH=str(self.tmp / "state.json"),
                _mux_ipv4=lambda: "203.0.113.9",
                ssh_sessions=lambda: self.SESSIONS,
                openvpn_clients=lambda: [("tcp", "alice", "10.0.0.2")],
                openvpn_clients_detailed=lambda: [{"user": "alice",
                                                   "connected": 1}]):
            pages = [web.online_page(dict(session), state, "dnstt"),
                     web.account_login_page(dict(session), state, "dnstt",
                                            state["ssh"][0]),
                     web.dnstt_page(dict(session), state)]
            handler = object.__new__(web.PanelHandler)
            gone = []
            handler.redirect = lambda url, extra=(): gone.append(url)
            posted = dict(session, flash=[])
            with mock.patch.object(web.manage, "system_run") as run:
                handler._action("t", posted, "/dnstt/mtu", {"mtu": "512"})
        for page in pages:
            self._clean(page)
        self.assertIn("2 session(s) (OpenSSH)", pages[0])
        self.assertIn("22/2222", pages[0])
        self.assertIn("2 SSH session(s)</strong> (OpenSSH)", pages[1])
        radios = re.findall(r'name="mtu" value="(\d+)" required( checked)?',
                            pages[2])
        self.assertEqual(radios, [("1231", ""), ("1232", ""),
                                  ("1024", " checked"), ("512", "")])
        self.assertIn("1231 · default", pages[2])
        self.assertIn("works with resolvers that advertise 1231", pages[2])
        self.assertLess(pages[2].index("Reconfigure</button>"),
                        pages[2].index("<h2>DNSTT MTU</h2>"))
        run.assert_called_once()
        self.assertEqual(gone, ["/dnstt"])
        self.assertIn("set to 512; DNSTT restarted", posted["flash"][0][1])
        self.assertEqual(json.loads(
            (self.tmp / "state.json").read_text())["dnstt"]["mtu"], 512)

    def test_global_catalogue_covers_the_selector(self):
        i18n = getattr(manage, "i18n", None)
        if i18n is None:
            self.skipTest("not the multi-language edition")
        wanted = [manage.DNSTT_SHARED_NOTE, manage.DNSTT_MTU_NOTE,
                  "1231 · default", "DNSTT MTU: {p0}",
                  "DNSTT MTU must be 1231, 1232, 1024 or 512", "DNSTT MTU",
                  "1231 default",
                  "MTU for the mtu action: 1231 (default), 1232, 1024 or 512",
                  "OpenSSH sessions", "Save MTU",
                  "🔐 Upstream <code>OpenSSH 127.0.0.1:2223</code>"]
        for message in wanted:
            self.assertIn(message, i18n.MESSAGES)
            index = i18n.MESSAGES.index(message)
            for code, rows in i18n.TRANSLATIONS.items():
                self.assertTrue(rows[index].strip(), (code, message))
                self.assertNotIn("💧", rows[index])
                self.assertNotIn("dropbear", rows[index].lower())
        self.assertNotIn("💧 Upstream <code>OpenSSH 127.0.0.1:2223</code>",
                         i18n.MESSAGES)
        # Every language carries the 1231 note, not just English.
        index = i18n.MESSAGES.index(manage.DNSTT_MTU_NOTE)
        for code, rows in i18n.TRANSLATIONS.items():
            self.assertIn("1231", rows[index], code)
            self.assertIn("1232", rows[index], code)
            self.assertIn("t.", rows[index], code)
            # A real translation, never the English fallback.
            self.assertNotEqual(rows[index], manage.DNSTT_MTU_NOTE, code)
        state = self._state(mtu=1024)
        try:
            i18n.set_language("es")
            with mock.patch("builtins.input", return_value="0"):
                _r, text = self._printed(manage._dnstt_mtu_selector, state)
        finally:
            i18n.set_language("en")
        self.assertIn("1231 · predeterminado", text)
        self._clean(text)


class MeasuredBoosters(unittest.TestCase):
    """The two benchmarked boosters and nothing else: nginx's gRPC
    receive window, and initcwnd 20 replaying the default route
    exactly. Route text is captured shapes; ip is mocked, so nothing
    here touches a real route."""

    def test_nginx_grpc_window_is_512k_in_both_grpc_servers(self):
        # 2053 TLS and the loopback h2c server behind HAProxy; nowhere
        # else, and never the plain download/ACME server.
        self.assertEqual(INSTALL.count("http2_body_preread_size 512k;"), 2)
        first = INSTALL.index("http2_body_preread_size 512k;")
        second = INSTALL.index("http2_body_preread_size 512k;", first + 1)
        self.assertGreater(first, INSTALL.index("$h2c_listen"))
        self.assertLess(INSTALL.index("ssl_session_timeout 4h;"), second)
        self.assertGreater(second, INSTALL.index("$grpc_listen"))
        for rejected in ("http2_recv_buffer_size", "http2_chunk_size",
                         "http2_body_preread_size 1m",
                         "http2_body_preread_size 2m",
                         "http2_max_concurrent_streams"):
            self.assertNotIn(rejected, INSTALL, rejected)

    def test_simple_static_default(self):
        self.assertEqual(
            manage.initcwnd_command(
                "-4", "default via 192.0.2.1 dev eth0 proto static\n"),
            ["ip", "-4", "route", "change", "default", "table", "main",
             "via", "192.0.2.1", "dev", "eth0", "proto", "static",
             "initcwnd", "20"])

    def test_dhcp_route_replayed_field_for_field(self):
        # Captured from real iproute2 in a netns, locks included. The
        # one normalisation is the lock iproute2 prints on rto_min
        # but refuses to read back (it sets that lock itself).
        show = ("default via 192.0.2.1 dev eth0 proto dhcp "
                "src 192.0.2.10 metric 100 onlink mtu lock 1400 "
                "window 5 rtt lock 100ms rttvar 20ms ssthresh lock 25 "
                "cwnd lock 30 advmss 1360 reordering 4 hoplimit 60 "
                "features ecn rto_min lock 250ms initrwnd 15 "
                "quickack 1 congctl bbr fastopen_no_cookie 1 \n")
        tokens = show.split()
        expected = [t for i, t in enumerate(tokens)
                    if not (t == "lock" and tokens[i - 1] == "rto_min")]
        command = manage.initcwnd_command("-4", show)
        self.assertEqual(command[4:], ["default", "table", "main"]
                         + expected[1:] + ["initcwnd", "20"])
        # The operator's initrwnd is preserved; we never add one.
        self.assertIn("initrwnd", command)
        plain = manage.initcwnd_command(
            "-4", "default via 192.0.2.1 dev eth0\n")
        self.assertNotIn("initrwnd", plain)

    def test_ipv6_ra_expiry_and_preference_kept(self):
        self.assertEqual(
            manage.initcwnd_command(
                "-6", "default via fe80::1 dev eth0 proto ra "
                      "metric 1024 expires 1699sec hoplimit 64 "
                      "pref medium\n"),
            ["ip", "-6", "route", "change", "default", "table", "main",
             "via", "fe80::1", "dev", "eth0", "proto", "ra",
             "metric", "1024", "expires", "1699", "hoplimit", "64",
             "pref", "medium", "initcwnd", "20"])

    def test_dev_only_and_cross_family_gateway(self):
        self.assertIsNotNone(manage.initcwnd_command(
            "-4", "default dev ppp0 proto static scope link\n"))
        command = manage.initcwnd_command(
            "-4", "default via inet6 fe80::1 dev eth0 proto static "
                  "onlink\n")
        self.assertEqual(command[7:10], ["via", "inet6", "fe80::1"])

    def test_custom_multiple_and_already_set_are_left_alone(self):
        for show in (
                "",                                     # no default yet
                "default via 192.0.2.1 dev eth0 initcwnd 20\n",
                "default via 192.0.2.1 dev eth0 initcwnd 32\n",
                ("default via 192.0.2.1 dev eth0 metric 100\n"
                 "default via 192.0.2.2 dev eth1 metric 200\n"),
                ("default proto static \n"
                 "\tnexthop via 192.0.2.1 dev eth0 weight 1 "
                 "nexthop via 192.0.2.2 dev eth0 weight 2\n"),
                "default encap seg6 mode encap segs 2001:db8::1 dev eth0\n",
                "default nhid 42 proto static\n",
                "blackhole default proto static\n",
                "default via 192.0.2.1 dev eth0 linkdown\n",
                "default via 192.0.2.1 dev eth0 from 192.0.2.0/24\n",
                "default via 192.0.2.1 dev eth0 invented 7\n",
                "default via 192.0.2.1\n",             # no dev
                "default via 192.0.2.1 dev eth0 dev eth1\n"):
            self.assertIsNone(manage.initcwnd_command("-4", show), show)

    def _apply(self, shows, change_rc=0, report=True):
        self.writes = []
        def fake(command, **kwargs):
            if "show" in command:
                text = shows.get(command[1])
                if text is None:
                    return subprocess.CompletedProcess(command, 1, "", "")
                return subprocess.CompletedProcess(command, 0, text, "")
            self.writes.append(command)
            return subprocess.CompletedProcess(
                command, change_rc, "", "RTNETLINK answers: Nope"
                if change_rc else "")
        with mock.patch.object(manage, "TEST_MODE", False), \
                mock.patch.object(manage.shutil, "which",
                                  return_value="/usr/sbin/ip"), \
                mock.patch.object(manage.subprocess, "run", fake):
            return manage.apply_initcwnd(report=report)

    def test_apply_both_families_and_idempotent_rerun(self):
        shows = {"-4": "default via 192.0.2.1 dev eth0 proto static\n",
                 "-6": "default via fe80::1 dev eth0 proto ra "
                       "metric 1024 expires 900sec pref medium\n"}
        self.assertTrue(self._apply(shows))
        self.assertEqual([c[1] for c in self.writes], ["-4", "-6"])
        done = {family: text.strip() + " initcwnd 20\n"
                for family, text in shows.items()}
        self.assertTrue(self._apply(done))
        self.assertEqual(self.writes, [])       # a read, no write

    def test_apply_failure_and_missing_family_never_raise(self):
        self.assertFalse(self._apply(
            {"-4": "default via 192.0.2.1 dev eth0\n"}, change_rc=2))
        self.assertTrue(self._apply({}))        # no routes at all
        with mock.patch.object(manage, "TEST_MODE", False), \
                mock.patch.object(manage.shutil, "which",
                                  return_value="/usr/sbin/ip"), \
                mock.patch.object(manage.subprocess, "run",
                                  side_effect=OSError("gone")):
            self.assertFalse(manage.apply_initcwnd())

    def test_enforce_repairs_a_late_route_even_with_no_limit(self):
        with mock.patch.object(manage, "TEST_MODE", False), \
                mock.patch.object(manage, "apply_initcwnd") as initcwnd:
            manage.ensure_speed_limit({"speed_limit_mbps": 0})
        initcwnd.assert_called_once_with(report=False)

    def test_stored_htb_limit_still_gets_initcwnd(self):
        with mock.patch.object(manage, "TEST_MODE", False), \
                mock.patch.object(manage, "apply_initcwnd") as initcwnd, \
                mock.patch.object(manage, "default_interface",
                                  return_value="eth0"), \
                mock.patch.object(manage.shutil, "which",
                                  return_value="/usr/sbin/tc"), \
                mock.patch.object(manage, "_tc_clear"), \
                mock.patch.object(manage, "system_run") as run:
            self.assertEqual(
                manage.apply_speed_limit({"speed_limit_mbps": 50}), 0)
        initcwnd.assert_called_once_with()
        self.assertIn("htb", run.call_args_list[0][0][0])


class GrpcOn443And80(unittest.TestCase):
    """gRPC 443/80 beside 2053: preface routing last, ALPN order,
    loopback h2c, real-IP header, and every link old and new."""

    NOTE = ("gRPC links are port-specific (443/80/2053); "
            "port 80 has no TLS.")

    def setUp(self):
        i18n = getattr(manage, "i18n", None)
        if i18n is not None:
            i18n.set_language("en")

    def test_haproxy_preface_last_443_80_only_never_alpn(self):
        start = INSTALL.index("\nhaproxy_routes() {")
        body = INSTALL[start:INSTALL.index("\n}\n", start)]
        self.assertIn("acl p_h2      req.payload(0,16) -m bin "
                      "505249202a20485454502f322e300d0a", body)
        self.assertEqual(
            bytes.fromhex("505249202a20485454502f322e300d0a"),
            b"PRI * HTTP/2.0\r\n")
        uses = [line.split()[1] for line in body.splitlines()
                if line.strip().startswith("use_backend")]
        self.assertEqual(uses, ["ssh_ws", "ovpn_ws", "vmess", "vless",
                                "trojan", "ss", "web", "grpc_h2c"])
        self.assertIn("use_backend grpc_h2c if p_h2 { dst_port 80 443 }",
                      body)
        self.assertLess(body.index("grpc_h2c if"),
                        body.index("default_backend ssh_payload"))
        # Inspection is untouched: one delay, one newline accept rule.
        self.assertEqual(body.count("tcp-request inspect-delay 5s"), 1)
        self.assertEqual(body.count("tcp-request content accept"), 1)
        for never in ("ssl_fc_alpn", "proto h2", "8443", "8080"):
            self.assertNotIn(never, body)
        self.assertIn("backend grpc_h2c\n    server nginx "
                      "127.0.0.1:10008 send-proxy-v2", INSTALL)

    def test_alpn_http11_first_on_443_only(self):
        binds = [line.strip() for line in INSTALL.splitlines()
                 if line.strip().startswith("bind :")
                 and "ssl crt" in line]
        self.assertEqual(len(binds), 4)
        self.assertTrue(binds[0].startswith("bind :443 "))
        self.assertTrue(binds[0].endswith("alpn http/1.1,h2"))
        for other in binds[1:]:
            self.assertTrue(other.endswith("alpn http/1.1"), other)
        self.assertNotIn("alpn h2,http/1.1", INSTALL)

    def test_nginx_h2c_loopback_always_and_real_ip_overwritten(self):
        self.assertIn("listen 127.0.0.1:10008 http2 proxy_protocol;",
                      INSTALL)
        self.assertIn("listen 127.0.0.1:10008 proxy_protocol;", INSTALL)
        # Emitted before the certificate conditional, so pre-cert http
        # mode has the backend too; verification checks it loopback.
        self.assertLess(INSTALL.index("$h2c_listen"),
                        INSTALL.index('if [[ -s "$TLS_DIR/fullchain.pem"'))
        self.assertIn("10007 10008", INSTALL)
        self.assertIn("nginx_grpc_locations '$proxy_protocol_addr'",
                      INSTALL)
        self.assertIn("nginx_grpc_locations '$remote_addr'", INSTALL)
        self.assertEqual(
            INSTALL.count("grpc_set_header X-Forwarded-For $real_ip;"), 3)
        self.assertEqual(
            INSTALL.count("grpc_set_header X-Real-IP $real_ip;"), 3)
        public = INSTALL[INSTALL.index("PUBLIC_TCP=("):]
        self.assertNotIn("10008", public[:public.index(")")])

    def test_xray_grpc_trusts_only_nginx_xff_ss_has_no_grpc(self):
        config = manage.xray_config(
            {"xray": [{"protocol": "shadowsocks", "name": "a",
                       "secret": "s" * 24, "expiry": "2099-01-01"}],
             "hysteria": [], "ssh": []})
        grpc = [i for i in config["inbounds"]
                if i["tag"].endswith("-grpc")]
        self.assertEqual([i["tag"] for i in grpc],
                         ["vmess-grpc", "vless-grpc", "trojan-grpc"])
        for inbound in grpc:
            self.assertEqual(inbound["listen"], "127.0.0.1")
            self.assertEqual(
                inbound["streamSettings"]["sockopt"],
                {"trustedXForwardedFor": ["X-Forwarded-For"]})
        for inbound in config["inbounds"]:
            if inbound["tag"].endswith("-ws"):
                self.assertNotIn("sockopt", inbound["streamSettings"])

    def test_links_every_protocol_transport_port_old_kept(self):
        import base64
        import urllib.parse
        state = {"domain": "example.com"}
        secret = "11111111-2222-3333-4444-555555555555"
        for proto in ("vmess", "vless", "trojan"):
            links = manage.links_for(
                state, {"protocol": proto, "name": "a",
                        "secret": secret})
            self.assertEqual(
                [label for label, _l in links],
                ["WS TLS 443", "WS 80", "gRPC TLS 443", "gRPC 80",
                 "gRPC TLS 2053"], proto)
            service = manage.PROTOCOLS[proto]["grpc_service"]
            for (label, link), port, tls in zip(
                    links[2:], (443, 80, 2053), (True, False, True)):
                if proto == "vmess":
                    data = json.loads(base64.b64decode(link[8:]))
                    self.assertEqual(
                        (data["port"], data["net"], data["path"],
                         data["tls"]),
                        (str(port), "grpc", service,
                         "tls" if tls else ""), label)
                    self.assertEqual(data.get("alpn"),
                                     "h2" if tls else None, label)
                    self.assertEqual(data["sni"],
                                     "example.com" if tls else "")
                else:
                    parsed = urllib.parse.urlparse(link)
                    query = dict(urllib.parse.parse_qsl(parsed.query))
                    self.assertEqual(parsed.port, port, label)
                    self.assertEqual(query["type"], "grpc")
                    self.assertEqual(query["serviceName"], service)
                    self.assertEqual(query["security"],
                                     "tls" if tls else "none")
                    self.assertEqual(query.get("alpn"),
                                     "h2" if tls else None, label)
                    self.assertEqual(query.get("sni"),
                                     "example.com" if tls else None)
            # WS links are exactly the old two ports and paths.
            for (_label, link), port in zip(links[:2], (443, 80)):
                if proto == "vmess":
                    data = json.loads(base64.b64decode(link[8:]))
                    self.assertEqual((data["port"], data["net"],
                                      data["path"]),
                                     (str(port), "ws",
                                      manage.PROTOCOLS[proto]["path"]))
                    self.assertNotIn("alpn", data)
                else:
                    parsed = urllib.parse.urlparse(link)
                    query = dict(urllib.parse.parse_qsl(parsed.query))
                    self.assertEqual((parsed.port, query["type"],
                                      query["path"]),
                                     (port, "ws",
                                      manage.PROTOCOLS[proto]["path"]))
        ss = manage.links_for(state, {"protocol": "shadowsocks",
                                      "name": "a", "secret": "s" * 24})
        self.assertEqual([label for label, _l in ss],
                         ["WS TLS 443", "WS 80", "direct 8388 TCP/UDP"])
        self.assertNotIn("grpc", " ".join(l for _x, l in ss))

    def test_panels_ports_status_and_carve_out(self):
        sources = {"manage.py": (ROOT / "manage.py").read_text(
                       encoding="utf-8"),
                   "telegram_bot.py": (ROOT / "telegram_bot.py").read_text(
                       encoding="utf-8")}
        if (ROOT / "web_panel.py").exists():
            sources["web_panel.py"] = (ROOT / "web_panel.py").read_text(
                encoding="utf-8")
        for name, source in sources.items():
            self.assertIn("443 TLS · 80 · 2053 TLS", source, name)
            self.assertNotIn("2053  ·  service", source, name)
        # Telegram card is grouped short lines with no explanation
        # paragraph; terminal/web keep the port-specific note.
        self.assertNotIn(self.NOTE, sources["telegram_bot.py"])
        self.assertIn(self.NOTE, sources["manage.py"])
        if "web_panel.py" in sources:
            self.assertIn(self.NOTE, sources["web_panel.py"])
        self.assertIn("PRI * HTTP/2.0 goes to gRPC, not SSH",
                      sources["manage.py"])
        if "web_panel.py" in sources:
            self.assertIn("PRI * HTTP/2.0 goes to gRPC, not SSH",
                          sources["web_panel.py"])
        rows = {ports: what for _p, ports, what in manage.PORT_TABLE}
        self.assertEqual(rows["127.0.0.1:10008"],
                         "nginx gRPC behind HAProxy (loopback)")
        self.assertIn("gRPC on 443 only", rows["443/8443/2096/2087"])
        self.assertIn("gRPC on 80 only", rows["80/8080/8880"])
        self.assertIn("2053", rows)
        nginx = next(g for g in manage._STATUS_GROUPS if g[0] == "nginx")
        self.assertEqual(nginx[3], (("tcp", 2053), ("tcp", 10008),
                                    ("tcp", 10080)))

    def test_global_catalogue_and_installer_summaries(self):
        i18n = getattr(manage, "i18n", None)
        if i18n is None:
            self.skipTest("not the multi-language edition")
        wanted = ["gRPC TLS 443", "gRPC 80", "gRPC TLS 2053", self.NOTE,
                  "nginx gRPC behind HAProxy (loopback)",
                  "HAProxy TLS: WS/payload to SSH; gRPC on 443 only",
                  "HAProxy HTTP: WS/payload/ACME; gRPC on 80 only"]
        for message in wanted:
            index = i18n.MESSAGES.index(message)
            for code, rows in i18n.TRANSLATIONS.items():
                self.assertTrue(rows[index].strip(), (code, message))
                self.assertEqual(i18n.placeholders(rows[index]),
                                 i18n.placeholders(message))
        self.assertEqual(INSTALL.count("443 TLS, 80 plain (no TLS), "
                                       "2053 TLS"), 14)
        self.assertGreaterEqual(INSTALL.count("PRI * HTTP/2.0"), 14)


if __name__ == "__main__":
    unittest.main()

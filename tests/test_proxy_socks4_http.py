#!/usr/bin/env python3
"""SOCKS4 + HTTP proxy share the SSH account (quota/session/limit)."""
import base64
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_TMP = tempfile.mkdtemp(prefix="vps-proxy-test-")
os.environ.update(
    VPS_AUTOSCRIPT_TEST="1",
    VPS_AUTOSCRIPT_ETC_DIR=_TMP,
    VPS_AUTOSCRIPT_STATE=os.path.join(_TMP, "state.json"),
    VPS_AUTOSCRIPT_XRAY_CONFIG=os.path.join(_TMP, "xray.json"),
    VPS_AUTOSCRIPT_NO_GEO="1",
    VPS_AUTOSCRIPT_SSH_ACCOUNTING=os.path.join(_TMP, "accounting.json"),
    SOCKS_LOG=os.path.join(_TMP, "danted.log"),
)
sys.path.insert(0, ROOT)
import manage  # noqa: E402
import socks5_proxy as proxy  # noqa: E402

_orig_check, _orig_resolve = proxy.check_password, proxy.resolve_global
_orig_resolve_all = proxy.resolve_all_global
proxy.check_password = lambda u, p: (u, p) == ("zk", "secret")
proxy.resolve_global = lambda host, port, t: (
    socket.AF_INET, ("127.0.0.1", port))
proxy.resolve_all_global = lambda host, port, t: [
    (socket.AF_INET, ("127.0.0.1", port))]
import atexit
atexit.register(lambda: setattr(proxy, "check_password", _orig_check))
# restore at module teardown via unittest load_tests hook below


def echo_server():
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def run():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            def handle(c=conn):
                try:
                    data = c.recv(65536)
                    if data.startswith(b"GET "):
                        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2"
                                  b"\r\n\r\nok")
                    elif data:
                        c.sendall(b"echo:" + data)
                except OSError:
                    pass
                c.close()
            threading.Thread(target=handle, daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
    return srv, srv.getsockname()[1]


def pair(handler):
    a, b = socket.socketpair()
    threading.Thread(target=lambda: (handler(b, ("203.0.113.7", 40001)),
                                     b.close()), daemon=True).start()
    a.settimeout(5)
    return a


class Socks4(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.port = echo_server()

    def request(self, userid, host_ip="127.0.0.1", domain=None):
        c = pair(proxy.handle_socks4)
        ip = socket.inet_aton(host_ip)
        c.sendall(b"\x04\x01" + struct.pack("!H", self.port) + ip
                  + userid + b"\x00"
                  + ((domain + b"\x00") if domain else b""))
        return c, c.recv(8)

    def test_ip_and_domain(self):
        for kwargs in ({}, {"host_ip": "0.0.0.1", "domain": b"example.com"}):
            c, reply = self.request(b"zk:secret", **kwargs)
            self.assertEqual(reply[1], 90)
            c.sendall(b"ping")
            self.assertEqual(c.recv(64), b"echo:ping")
            c.close()

    def test_bare_username_and_wrong_password_refused(self):
        for userid in (b"zk", b"zk:wrong", b"mallory:secret"):
            c, reply = self.request(userid)
            self.assertEqual(reply[1], 91)
            c.close()


class HttpProxy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.srv, cls.port = echo_server()

    def test_get_connect_and_407(self):
        auth = base64.b64encode(b"zk:secret").decode()
        c = pair(proxy.handle_http)
        c.sendall(("GET http://example.com:%d/x HTTP/1.1\r\n"
                   "Host: example.com\r\nProxy-Authorization: Basic %s\r\n"
                   "\r\n" % (self.port, auth)).encode())
        self.assertIn(b"200 OK", c.recv(4096))
        c.close()
        c = pair(proxy.handle_http)
        c.sendall(("CONNECT example.com:%d HTTP/1.1\r\n"
                   "Proxy-Authorization: Basic %s\r\n\r\n"
                   % (self.port, auth)).encode())
        self.assertIn(b"200 Connection Established", c.recv(4096))
        c.sendall(b"ping")
        self.assertEqual(c.recv(64), b"echo:ping")
        c.close()
        c = pair(proxy.handle_http)
        c.sendall(b"GET http://example.com/ HTTP/1.1\r\n\r\n")
        self.assertIn(b"407", c.recv(4096))
        c.close()


class Accounting(unittest.TestCase):
    SS = ("ESTAB 0 0 192.0.2.1:1081 203.0.113.7:40001 "
          "users:((\"python3\",pid=11,fd=5)) ino:111\n"
          "\t bytes_sent:3000 bytes_received:500\n"
          "ESTAB 0 0 192.0.2.1:3128 203.0.113.7:40002 "
          "users:((\"python3\",pid=11,fd=6)) ino:222\n"
          "\t bytes_sent:700 bytes_received:300\n")
    LOG = ("2026-12-25 10:00:00 connect pass proto=socks4 username=zk "
           "203.0.113.7:40001 -> 198.51.100.1:443\n"
           "2026-12-25 10:00:01 connect pass proto=http username=zk "
           "203.0.113.7:40002 -> 198.51.100.1:443\n")

    def test_live_rows_split_by_route(self):
        counters = manage.socks_socket_counters(text=self.SS,
                                                log_text=self.LOG)
        self.assertEqual(sorted(counters), ["http-tcp:203.0.113.7:40002",
                                            "socks4-tcp:203.0.113.7:40001"])
        rows = manage.socks_live(text=self.SS, log_text=self.LOG)
        self.assertEqual(sorted(r["route"] for r in rows),
                         ["http", "socks4"])

    def test_disconnect_identity(self):
        rows = manage.parse_socks_disconnects(
            "2026-12-25 10:01:00 disconnect proto=http username=zk "
            "203.0.113.7:40002 bytes=1234\n")
        self.assertEqual(rows[0][1:], ("zk", 1234,
                                       "http-tcp:203.0.113.7:40002"))

    def test_idle_http_tcp_hidden_after_5s(self):
        # Clinton 2026-12-25: Check login showed 33 HTTP TCP
        # connections, idle for minutes. Same 5s standard as UDP:
        # idle TCP hides/stops counting, include_idle still sees it
        # (locked-account enforcement), fresh movement shows again.
        import json as _json
        import time as _time
        path = manage.SSH_ACCOUNTING_PATH + ".socks-live.json"
        live = {"http-tcp:203.0.113.7:40002":
                ["zk", 1000, int(_time.time()) - 60],
                "socks4-tcp:203.0.113.7:40001":
                ["zk", 3500, int(_time.time())]}
        try:
            with open(path, "w") as fh:
                _json.dump(live, fh)
            rows = manage.socks_live(text=self.SS, log_text=self.LOG)
            self.assertEqual([r["route"] for r in rows], ["socks4"])
            rows = manage.socks_live(text=self.SS, log_text=self.LOG,
                                     include_idle=True)
            self.assertEqual(sorted(r["route"] for r in rows),
                             ["http", "socks4"])
            live["http-tcp:203.0.113.7:40002"][2] = int(_time.time())
            with open(path, "w") as fh:
                _json.dump(live, fh)
            rows = manage.socks_live(text=self.SS, log_text=self.LOG)
            self.assertIn("http", [r["route"] for r in rows])
        finally:
            try:
                os.remove(path)
            except OSError:
                pass

    def test_auto_refresh_targets(self):
        import telegram_bot as tb
        target = tb.Telegram._auto_refresh_target
        self.assertEqual(target("login|ssh|zk"), ("login", "ssh", "zk"))
        self.assertEqual(target("refresh|login|ssh|zk"),
                         ("login", "ssh", "zk"))
        self.assertEqual(target("online|ssh"), ("online", "ssh", None))
        self.assertEqual(target("refresh|online"),
                         ("online", None, None))
        self.assertIsNone(target("show|ssh|zk"))
        self.assertEqual(tb.Telegram.AUTO_REFRESH_SECONDS, 5)

    def test_ports_registered(self):
        for port in (1080, 1081, 3128):
            self.assertIn(port, manage.EXPECTED_TCP_PORTS)
        install = open(os.path.join(ROOT, "install.sh")).read()
        self.assertIn("vps-autoscript-proxy", install)
        self.assertIn("1081", install)
        self.assertIn("3128", install)


def keepalive_server(tag):
    """Upstream that answers many requests on one connection,
    naming itself so a request routed to the wrong host shows."""
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(5)

    def run():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return

            def handle(c=conn):
                fh = c.makefile("rb")
                try:
                    while True:
                        head = b""
                        while b"\r\n\r\n" not in head:
                            chunk = fh.readline()
                            if not chunk:
                                return
                            head += chunk
                        length = 0
                        for line in head.split(b"\r\n"):
                            if line.lower().startswith(b"content-length:"):
                                length = int(line.split(b":")[1])
                        body = fh.read(length) if length else b""
                        if b" /chunked " in head.split(b"\r\n")[0]:
                            c.sendall(b"HTTP/1.1 200 OK\r\n"
                                      b"Transfer-Encoding: chunked\r\n"
                                      b"\r\n2\r\nok\r\n0\r\n\r\n")
                            continue
                        payload = tag + b":" + body
                        c.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: "
                                  + str(len(payload)).encode()
                                  + b"\r\n\r\n" + payload)
                except OSError:
                    pass
                c.close()
            threading.Thread(target=handle, daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
    return srv, srv.getsockname()[1]


def read_response(fh):
    head = b""
    while b"\r\n\r\n" not in head:
        line = fh.readline()
        if not line:
            break
        head += line
    length = 0
    chunked = False
    for line in head.split(b"\r\n"):
        if line.lower().startswith(b"content-length:"):
            length = int(line.split(b":")[1])
        if b"chunked" in line.lower():
            chunked = True
    body = b""
    if chunked:
        while True:
            size = int(fh.readline().split(b";")[0] or b"0", 16)
            if size == 0:
                fh.readline()
                break
            body += fh.read(size)
            fh.read(2)
    elif length:
        body = fh.read(length)
    return head, body


class HttpKeepAlive(unittest.TestCase):
    """Clinton's APN report 2026-12-25: slow, some apps broken.
    Android reuses one proxy connection across hosts and first
    asks without credentials; both must work on that connection."""

    @classmethod
    def setUpClass(cls):
        cls.srv_a, cls.port_a = keepalive_server(b"host-a")
        cls.srv_b, cls.port_b = keepalive_server(b"host-b")
        cls.auth = base64.b64encode(b"zk:secret").decode()

    def get(self, fh, c, target, auth=True):
        c.sendall(("GET %s HTTP/1.1\r\nHost: x\r\n%s\r\n"
                   % (target, ("Proxy-Authorization: Basic %s\r\n"
                               % self.auth) if auth else "")).encode())
        return read_response(fh)

    def test_reuse_across_hosts(self):
        c = pair(proxy.handle_http)
        fh = c.makefile("rb")
        head, body = self.get(
            fh, c, "http://one.example:%d/" % self.port_a)
        self.assertIn(b"200", head)
        self.assertEqual(body, b"host-a:")
        head, body = self.get(
            fh, c, "http://two.example:%d/" % self.port_b)
        self.assertIn(b"200", head)
        self.assertEqual(body, b"host-b:")
        c.close()

    def test_407_retry_same_connection(self):
        c = pair(proxy.handle_http)
        fh = c.makefile("rb")
        head, _body = self.get(
            fh, c, "http://one.example:%d/" % self.port_a, auth=False)
        self.assertIn(b"407", head)
        self.assertIn(b"keep-alive", head.lower())
        head, body = self.get(
            fh, c, "http://one.example:%d/" % self.port_a)
        self.assertIn(b"200", head)
        self.assertEqual(body, b"host-a:")
        c.close()

    def test_origin_form_and_chunked(self):
        c = pair(proxy.handle_http)
        fh = c.makefile("rb")
        c.sendall(("GET /x HTTP/1.1\r\nHost: one.example:%d\r\n"
                   "Proxy-Authorization: Basic %s\r\n\r\n"
                   % (self.port_a, self.auth)).encode())
        head, body = read_response(fh)
        self.assertEqual(body, b"host-a:")
        head, body = self.get(
            fh, c, "http://one.example:%d/chunked" % self.port_a)
        self.assertEqual(body, b"ok")
        c.close()

    def test_post_expect_continue(self):
        c = pair(proxy.handle_http)
        fh = c.makefile("rb")
        c.sendall(("POST http://one.example:%d/submit HTTP/1.1\r\n"
                   "Host: one.example\r\nContent-Length: 4\r\n"
                   "Expect: 100-continue\r\n"
                   "Proxy-Authorization: Basic %s\r\n\r\n"
                   % (self.port_a, self.auth)).encode())
        self.assertIn(b"100", fh.readline())
        fh.readline()
        c.sendall(b"data")
        head, body = read_response(fh)
        self.assertEqual(body, b"host-a:data")
        c.close()


class AuthCacheAndFallback(unittest.TestCase):
    def test_auth_cache_skips_crypt_but_not_lock(self):
        calls = []
        state = {"hash": "$y$fakehash"}
        orig_hash, orig_crypt = proxy._account_hash, proxy._crypt
        proxy._account_hash = lambda u: state["hash"]
        proxy._crypt = lambda p, h: calls.append(1) or h
        proxy._auth_cache.clear()
        try:
            for _ in range(5):
                self.assertTrue(_orig_check("zk", "secret"))
            self.assertEqual(len(calls), 1)   # yescrypt paid once
            state["hash"] = "$y$newhash"      # password changed
            self.assertTrue(_orig_check("zk", "secret"))
            self.assertEqual(len(calls), 2)
            state["hash"] = None              # locked/expired
            self.assertFalse(_orig_check("zk", "secret"))
        finally:
            proxy._account_hash, proxy._crypt = orig_hash, orig_crypt
            proxy._auth_cache.clear()

    def test_connect_upstream_tries_next_address(self):
        srv, port = keepalive_server(b"host-a")
        dead = socket.socket()
        dead.bind(("127.0.0.1", 0))
        dead_port = dead.getsockname()[1]
        dead.close()
        orig = proxy.resolve_all_global
        proxy.resolve_all_global = lambda h, p, t: [
            (socket.AF_INET, ("127.0.0.1", dead_port)),
            (socket.AF_INET, ("127.0.0.1", port))]
        try:
            upstream = proxy.connect_upstream("one.example", port)
            self.assertTrue(upstream)
            upstream.close()
        finally:
            proxy.resolve_all_global = orig


def tearDownModule():
    proxy.check_password = _orig_check
    proxy.resolve_global = _orig_resolve
    proxy.resolve_all_global = _orig_resolve_all


if __name__ == "__main__":
    unittest.main()

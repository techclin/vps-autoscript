#!/usr/bin/env python3
"""Authenticated SOCKS5/SOCKS4/HTTP proxy for vps-autoscript.

Original code, standard library only. This exists because Debian 13
dropped dante-server: where the distro still packages Dante the
installer uses it, and where it does not, this serves the same port
with the same rules -- tunnel accounts only (system users in the
vps-tunnel group, password checked against /etc/shadow), CONNECT and
UDP ASSOCIATE, private destinations refused so a SOCKS login can
never be turned into a route to loopback backends, and a connect log
in the shape manage.py's session/IP-limit parser already reads.

Usage: socks5_proxy.py [port]   SOCKS5 (default 1080)
       socks5_proxy.py proxy    SOCKS4 1081 + HTTP 3128
Log:   $SOCKS_LOG or /var/log/vps-autoscript/danted.log
"""
import base64
import ctypes
import datetime
import grp
import hashlib
import hmac
import ipaddress
import os
import pwd
import select
import socket
import struct
import sys
import threading
import time

LOG_PATH = os.environ.get("SOCKS_LOG",
                          "/var/log/vps-autoscript/danted.log")
GROUP = "vps-tunnel"
_log_lock = threading.Lock()


def log(line):
    stamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with _log_lock:
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as fh:
                fh.write("%s %s\n" % (stamp, line))
        except OSError:
            pass


def _crypt(password, setting):
    """crypt(3) via libcrypt, so yescrypt/sha512crypt hashes verify
    the same way PAM would. The crypt module is gone in Python 3.13,
    which is exactly where this server runs."""
    try:
        lib = ctypes.CDLL("libcrypt.so.1")
    except OSError:
        return None
    lib.crypt_r.restype = ctypes.c_char_p
    lib.crypt_r.argtypes = [ctypes.c_char_p, ctypes.c_char_p,
                            ctypes.c_void_p]
    # struct crypt_data is large and opaque; 128 KiB covers every
    # libxcrypt build (its real size is about 32 KiB).
    data = ctypes.create_string_buffer(131072)
    result = lib.crypt_r(password.encode("utf-8"),
                         setting.encode("utf-8"), data)
    return result.decode("utf-8") if result else None


def _account_hash(username):
    """Shadow hash for an unlocked, unexpired vps-tunnel account,
    else None. Cheap (no crypt), so it runs on every connection and
    a lock, expiry or password change takes effect immediately."""
    if not username or "/" in username or ":" in username:
        return None
    try:
        entry = pwd.getpwnam(username)
        group = grp.getgrnam(GROUP)
    except KeyError:
        return None
    if entry.pw_gid != group.gr_gid and username not in group.gr_mem:
        return None
    try:
        with open("/etc/shadow", encoding="utf-8") as fh:
            for line in fh:
                fields = line.rstrip("\n").split(":")
                if fields[0] != username:
                    continue
                hashed = fields[1] if len(fields) > 1 else ""
                if not hashed or hashed[0] in "!*x":
                    return None
                # Shadow expiry is days since the epoch; empty = never.
                if len(fields) > 7 and fields[7].isdigit():
                    today = (datetime.date.today()
                             - datetime.date(1970, 1, 1)).days
                    if int(fields[7]) < today:
                        return None
                return hashed
    except OSError:
        return None
    return None


# yescrypt is deliberately expensive: on a 1-CPU box a burst of app
# connections each paying it serialises into ~1s of auth delay.
# Cache the verdict keyed by a digest of the presented password and
# the exact shadow hash it was checked against, so a lock, expiry
# or password change (all re-read above on every connection) still
# applies at once. Successes cache 120s, failures 10s.
_auth_cache = {}
_auth_cache_lock = threading.Lock()


def check_password(username, password):
    """True only for an unlocked, unexpired vps-tunnel account whose
    shadow password matches -- the same gate Dante's PAM stack
    (pam_succeed_if ingroup vps-tunnel + common-auth) applied."""
    hashed = _account_hash(username)
    if hashed is None:
        with _auth_cache_lock:
            _auth_cache.pop(username, None)
        return False
    digest = hashlib.sha256(password.encode("utf-8")).hexdigest()
    now = time.monotonic()
    with _auth_cache_lock:
        hit = _auth_cache.get(username)
        if hit and hit[0] == digest and hit[1] == hashed \
                and hit[3] > now:
            return hit[2]
    computed = _crypt(password, hashed)
    ok = bool(computed) and hmac.compare_digest(computed, hashed)
    with _auth_cache_lock:
        if len(_auth_cache) > 512:
            _auth_cache.clear()
        _auth_cache[username] = (digest, hashed, ok,
                                 now + (120 if ok else 10))
    return ok


def read_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise ConnectionError("client closed")
        data += chunk
    return data


# The same destination blocks the Dante config carries, so swapping
# implementations never changes what a SOCKS login can reach: the
# loopback Xray API and LAN addresses stay refused, everything else
# (including CGNAT space Dante allowed) stays reachable.
_BLOCKED = [ipaddress.ip_network(net) for net in (
    "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
    "169.254.0.0/16", "::1/128", "fe80::/10", "fc00::/7", "::/128")]


_dns_cache = {}
_dns_cache_lock = threading.Lock()


def resolve_all_global(host, port, socktype):
    """Every allowed address for host, IPv4 first, or [] when every
    answer is a blocked destination. The checked addresses are the
    ones connected to, so a name cannot rebind between check and
    connect. Cached 60s: an app opening twenty connections to the
    same API host should not pay twenty resolver round trips."""
    key = (host.lower(), port, socktype)
    now = time.monotonic()
    with _dns_cache_lock:
        hit = _dns_cache.get(key)
        if hit and hit[0] > now:
            return list(hit[1])
    try:
        infos = socket.getaddrinfo(host, port, 0, socktype)
    except OSError:
        return []
    # Prefer IPv4: the UDP relay socket is IPv4, and torrent
    # trackers publish AAAA records whose UDP service Dante/the
    # relay cannot reach from an IPv4 association (the domain
    # form then times out while the IPv4 form works).
    infos = sorted(infos, key=lambda i: i[0] != socket.AF_INET)
    out = []
    for family, _type, _proto, _name, sockaddr in infos:
        addr = ipaddress.ip_address(sockaddr[0])
        if addr.is_multicast or addr.is_unspecified:
            continue
        if any(addr.version == net.version and addr in net
               for net in _BLOCKED):
            continue
        if (family, sockaddr) not in out:
            out.append((family, sockaddr))
    if out:
        with _dns_cache_lock:
            if len(_dns_cache) > 512:
                _dns_cache.clear()
            _dns_cache[key] = (now + 60, list(out))
    return out


def resolve_global(host, port, socktype):
    """First allowed address for host, or None (see above)."""
    out = resolve_all_global(host, port, socktype)
    return out[0] if out else None


def tune(sock):
    """No Nagle delay, and kernel keepalive so a tunnel the carrier
    NAT silently dropped is detected and freed instead of holding
    its threads and session slot forever."""
    for opt, val in ((socket.TCP_NODELAY, 1),):
        try:
            sock.setsockopt(socket.IPPROTO_TCP, opt, val)
        except OSError:
            pass
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        for name, val in (("TCP_KEEPIDLE", 120),
                          ("TCP_KEEPINTVL", 30), ("TCP_KEEPCNT", 4)):
            if hasattr(socket, name):
                sock.setsockopt(socket.IPPROTO_TCP,
                                getattr(socket, name), val)
    except OSError:
        pass


def parse_address(sock, atyp):
    if atyp == 1:
        return socket.inet_ntoa(read_exact(sock, 4))
    if atyp == 4:
        return socket.inet_ntop(socket.AF_INET6, read_exact(sock, 16))
    if atyp == 3:
        length = read_exact(sock, 1)[0]
        return read_exact(sock, length).decode("utf-8", "replace")
    raise ValueError("bad address type")


def reply(sock, code, addr="0.0.0.0", port=0):
    if ":" in addr:
        body = b"\x04" + socket.inet_pton(socket.AF_INET6, addr)
    else:
        body = b"\x01" + socket.inet_aton(addr)
    sock.sendall(b"\x05" + bytes([code]) + b"\x00" + body
                 + struct.pack("!H", port))


def pump(source, dest, counter=None):
    try:
        while True:
            data = source.recv(65536)
            if not data:
                break
            dest.sendall(data)
            if counter is not None:
                counter[0] += len(data)
    except OSError:
        pass
    finally:
        for sock in (source, dest):
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


def handle_connect(client, src, username, host, port):
    if not resolve_all_global(host, port, socket.SOCK_STREAM):
        log("block connect username=%s %s:%d -> %s:%d refused"
            % (username, src[0], src[1], host, port))
        reply(client, 2)          # connection not allowed by ruleset
        return
    upstream = connect_upstream(host, port)
    if not upstream:
        reply(client, 5)          # connection refused
        return
    sockaddr = upstream.getpeername()
    bound = upstream.getsockname()
    reply(client, 0, bound[0], bound[1])
    log("connect pass username=%s %s:%d -> %s:%d"
        % (username, src[0], src[1], sockaddr[0], sockaddr[1]))
    sent, received = [0], [0]
    thread = threading.Thread(target=pump,
                              args=(client, upstream, sent),
                              daemon=True)
    thread.start()
    pump(upstream, client, received)
    thread.join(timeout=5)
    upstream.close()
    log("disconnect username=%s %s:%d bytes=%d"
        % (username, src[0], src[1], sent[0] + received[0]))


def handle_udp(client, src, username):
    relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    # Relay ports live in the same 40000-40999 range Dante uses, so the
    # Ports menu closed mode and Online relay detection cover both.
    for relay_port in range(40000, 41000):
        try:
            relay.bind(("0.0.0.0", relay_port))
            break
        except OSError:
            continue
    else:
        relay.bind(("0.0.0.0", 0))
    relay.settimeout(600)
    bound = relay.getsockname()
    # The client sends datagrams to the address we name; name the
    # interface address it reached us on, not the wildcard.
    local = client.getsockname()
    reply(client, 0, local[0], bound[1])
    log("udpassociate pass username=%s %s:%d -> %s:%d"
        % (username, src[0], src[1], local[0], bound[1]))
    client.settimeout(600)
    stop = threading.Event()

    def watch_client():
        # The association lives as long as the TCP control connection.
        try:
            while client.recv(4096):
                pass
        except OSError:
            pass
        stop.set()
        relay.close()

    threading.Thread(target=watch_client, daemon=True).start()
    peers = {}
    udp_bytes = [0]
    try:
        while not stop.is_set():
            try:
                data, sender = relay.recvfrom(65535)
            except (socket.timeout, TimeoutError):
                break
            except OSError:
                break
            if sender[0] == src[0] and len(data) > 10 \
                    and data[2] == 0:      # from client, no fragment
                atyp = data[3]
                try:
                    if atyp == 1:
                        host = socket.inet_ntoa(data[4:8])
                        offset = 8
                    elif atyp == 4:
                        host = socket.inet_ntop(socket.AF_INET6,
                                                data[4:20])
                        offset = 20
                    elif atyp == 3:
                        length = data[4]
                        host = data[5:5 + length].decode(
                            "utf-8", "replace")
                        offset = 5 + length
                    else:
                        continue
                    port = struct.unpack(
                        "!H", data[offset:offset + 2])[0]
                    payload = data[offset + 2:]
                except (struct.error, IndexError):
                    continue
                resolved = resolve_global(host, port,
                                          socket.SOCK_DGRAM)
                if resolved is None:
                    log("block udpassociate username=%s %s:%d -> %s:%d"
                        " refused" % (username, src[0], src[1],
                                      host, port))
                    continue
                family, sockaddr = resolved
                if family != socket.AF_INET:
                    continue
                peers[sockaddr] = sender
                try:
                    relay.sendto(payload, sockaddr)
                    udp_bytes[0] += len(payload)
                except OSError:
                    pass
            elif sender in peers:
                header = (b"\x00\x00\x00\x01"
                          + socket.inet_aton(sender[0])
                          + struct.pack("!H", sender[1]))
                try:
                    relay.sendto(header + data, peers[sender])
                    udp_bytes[0] += len(data)
                except OSError:
                    pass
    finally:
        stop.set()
        relay.close()
        log("disconnect username=%s %s:%d bytes=%d relay=%d"
            % (username, src[0], src[1], udp_bytes[0], bound[1]))



def tunnel(client, src, username, proto, upstream, initial=b""):
    log("connect pass proto=%s username=%s %s:%d -> %s:%d"
        % (proto, username, src[0], src[1],
           upstream.getpeername()[0], upstream.getpeername()[1]))
    sent, received = [len(initial)], [0]
    if initial:
        upstream.sendall(initial)
    thread = threading.Thread(target=pump, args=(client, upstream, sent),
                              daemon=True)
    thread.start()
    pump(upstream, client, received)
    thread.join(timeout=5)
    upstream.close()
    log("disconnect proto=%s username=%s %s:%d bytes=%d"
        % (proto, username, src[0], src[1], sent[0] + received[0]))


def connect_upstream(host, port):
    """Connect to the first allowed address that answers. Trying
    only the first A record made a dead first address a 5s hang
    then a failure while the host's other addresses were fine."""
    candidates = resolve_all_global(host, port, socket.SOCK_STREAM)
    if not candidates:
        return None
    deadline = time.monotonic() + 8
    for family, sockaddr in candidates:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        upstream = socket.socket(family, socket.SOCK_STREAM)
        upstream.settimeout(min(3, remaining))
        try:
            upstream.connect(sockaddr)
        except OSError:
            upstream.close()
            continue
        upstream.settimeout(None)
        tune(upstream)
        return upstream
    return False


def read_cstring(sock):
    data = b""
    while len(data) < 1024:
        chunk = sock.recv(1)
        if not chunk:
            raise ConnectionError("client closed")
        if chunk == b"\x00":
            return data.decode("utf-8", "replace")
        data += chunk
    raise ValueError("string too long")


def handle_socks4(client, src):
    # SOCKS4 has no password field: userid must be username:password.
    # A bare username is refused, never an open proxy.
    header = read_exact(client, 8)
    version, command = header[0], header[1]
    port = struct.unpack("!H", header[2:4])[0]
    ip = socket.inet_ntoa(header[4:8])
    userid = read_cstring(client)
    host = read_cstring(client) if ip.startswith("0.0.0.") and ip != "0.0.0.0" else ip
    username, sep, password = userid.partition(":")
    if version != 4 or command != 1 or not sep or not check_password(username, password):
        log("block auth proto=socks4 username=%s %s:%d refused"
            % (username or "-", src[0], src[1]))
        client.sendall(b"\x00\x5b" + header[2:8])
        return
    upstream = connect_upstream(host, port)
    if not upstream:
        client.sendall(b"\x00\x5b" + header[2:8])
        return
    bound = upstream.getsockname()
    client.sendall(b"\x00\x5a" + struct.pack("!H", bound[1])
                   + socket.inet_aton(bound[0] if ":" not in bound[0] else "0.0.0.0"))
    client.settimeout(None)
    tunnel(client, src, username, "socks4", upstream)


class _Reader(object):
    """Buffered socket reader: HTTP framing needs exact boundaries
    a raw recv loop cannot give (the old one-request tunnel sent a
    reused connection's second request, whatever host it named, to
    the first request's upstream)."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError("closed")
        self.buf += chunk

    def read_until(self, sep, limit):
        while sep not in self.buf:
            if len(self.buf) > limit:
                raise ValueError("head too large")
            self._fill()
        head, _s, rest = self.buf.partition(sep)
        self.buf = rest
        return head

    def read_exact(self, count):
        while len(self.buf) < count:
            self._fill()
        data, self.buf = self.buf[:count], self.buf[count:]
        return data

    def read_line(self, limit=8192):
        return self.read_until(b"\r\n", limit)


def _forward_exact(reader, dest, count, counter):
    while count > 0:
        data = reader.read_exact(min(count, 65536))
        dest.sendall(data)
        counter[0] += len(data)
        count -= len(data)


def _forward_chunked(reader, dest, counter):
    while True:
        line = reader.read_line()
        dest.sendall(line + b"\r\n")
        counter[0] += len(line) + 2
        size = int(line.split(b";")[0].strip() or b"0", 16)
        if size == 0:
            while True:                    # trailers to empty line
                trailer = reader.read_line()
                dest.sendall(trailer + b"\r\n")
                counter[0] += len(trailer) + 2
                if not trailer:
                    return
        _forward_exact(reader, dest, size + 2, counter)  # data+CRLF


def _framing(headers, method=None, status=None):
    """(kind, length) for a message body: none/length/chunked/close."""
    if status is not None and (100 <= status < 200 or status in (204, 304)
                               or method == "HEAD"):
        return "none", 0
    if "chunked" in headers.get("transfer-encoding", "").lower():
        return "chunked", 0
    length = headers.get("content-length", "")
    if length.isdigit():
        return "length", int(length)
    return ("close", 0) if status is not None else ("none", 0)


def _forward_body(reader, dest, framing, counter):
    kind, length = framing
    if kind == "length":
        _forward_exact(reader, dest, length, counter)
    elif kind == "chunked":
        _forward_chunked(reader, dest, counter)
    elif kind == "close":
        if reader.buf:
            dest.sendall(reader.buf)
            counter[0] += len(reader.buf)
            reader.buf = b""
        while True:
            data = reader.sock.recv(65536)
            if not data:
                return
            dest.sendall(data)
            counter[0] += len(data)


def _discard_body(reader, framing):
    sink = _Sink()
    _forward_body(reader, sink, framing, [0])


class _Sink(object):
    def sendall(self, data):
        pass


def _parse_authority(authority, default_port):
    authority = authority.rsplit("@", 1)[-1]     # strip userinfo
    if authority.startswith("["):
        host, _c, rest = authority[1:].partition("]")
        port = int(rest[1:]) if rest.startswith(":") \
            and rest[1:].isdigit() else default_port
        return host, port
    host, _c, port_s = authority.rpartition(":")
    if host and port_s.isdigit():
        return host, int(port_s)
    return authority, default_port


_HOP = ("proxy-authorization", "proxy-connection", "connection",
        "keep-alive", "expect")


def handle_http(client, src):
    """HTTP proxy for APN/browser clients. One client connection
    carries many requests, possibly to different hosts (that is how
    Android reuses it), and a client that first asks without
    credentials gets its 407 on the same connection so its retry
    does not pay a second carrier round trip -- the log showed
    roughly as many unauthenticated first tries as real requests.
    One connect/disconnect log pair per client socket, so quota
    and session accounting keep their existing identity."""
    tune(client)
    reader = _Reader(client)
    upstream = None
    upstream_reader = None
    upstream_key = None
    username = None
    sent, received = [0], [0]
    logged = False
    auth_failures = 0
    try:
        for _request in range(1000):
            client.settimeout(120)
            try:
                head = reader.read_until(b"\r\n\r\n", 65536)
            except (ConnectionError, ValueError):
                return
            lines = head.decode("iso-8859-1", "replace").split("\r\n")
            parts = lines[0].split(" ") if lines else []
            if len(parts) < 3:
                client.sendall(b"HTTP/1.1 400 Bad Request\r\n"
                               b"Content-Length: 0\r\n"
                               b"Connection: close\r\n\r\n")
                return
            method, target, version = parts[0].upper(), parts[1], parts[2]
            headers = {}
            kept = []
            for line in lines[1:]:
                name, _c, value = line.partition(":")
                headers[name.strip().lower()] = value.strip()
                if name.strip().lower() not in _HOP:
                    kept.append(line)
            req_framing = _framing(headers, method=method)
            expect_continue = "100-continue" in \
                headers.get("expect", "").lower()
            user = password = ""
            auth = headers.get("proxy-authorization", "")
            if auth.lower().startswith("basic "):
                try:
                    decoded = base64.b64decode(
                        auth[6:]).decode("utf-8", "replace")
                    user, _c, password = decoded.partition(":")
                except Exception:
                    pass
            if not check_password(user, password) \
                    or (username is not None and user != username):
                auth_failures += 1
                log("block auth proto=http username=%s %s:%d refused"
                    % (user or "-", src[0], src[1]))
                if not expect_continue and method != "CONNECT":
                    _discard_body(reader, req_framing)
                close = auth_failures >= 3
                client.sendall(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\n"
                    b"Proxy-Authenticate: Basic realm=\"TECHCLIN\"\r\n"
                    b"Content-Length: 0\r\nProxy-Connection: "
                    + (b"close" if close else b"keep-alive")
                    + b"\r\n\r\n")
                if close:
                    return
                continue
            username = user
            auth_failures = 0
            client_keep = version.upper() != "HTTP/1.0" or \
                "keep-alive" in (headers.get("proxy-connection", "")
                                 + headers.get("connection", "")).lower()
            if "close" in (headers.get("proxy-connection", "")
                           + headers.get("connection", "")).lower():
                client_keep = False
            if method == "CONNECT":
                host, port = _parse_authority(target, 443)
                path = None
            elif "://" in target:
                scheme, rest_target = target.split("://", 1)
                authority, slash, rest_path = rest_target.partition("/")
                path = "/" + rest_path if slash else "/"
                host, port = _parse_authority(
                    authority, 443 if scheme.lower() == "https" else 80)
            else:
                # Origin-form (GET /path) with a Host header: some
                # apps send this to a proxy instead of absolute-form.
                path = target
                host, port = _parse_authority(headers.get("host", ""), 80)
            if not host:
                if not expect_continue and method != "CONNECT":
                    _discard_body(reader, req_framing)
                client.sendall(b"HTTP/1.1 400 Bad Request\r\n"
                               b"Content-Length: 0\r\n"
                               b"Proxy-Connection: keep-alive\r\n\r\n")
                continue
            key = (host.lower(), port)
            if upstream is not None and key != upstream_key:
                upstream.close()
                upstream = upstream_reader = upstream_key = None
            if upstream is not None and upstream_reader.buf == b"":
                # Stale pooled upstream (server closed it while
                # idle): detect before sending, not after.
                try:
                    readable, _w, _x = select.select(
                        [upstream], [], [], 0)
                    if readable and not upstream.recv(
                            1, socket.MSG_PEEK | socket.MSG_DONTWAIT):
                        upstream.close()
                        upstream = upstream_reader = upstream_key = None
                except (OSError, ValueError):
                    upstream = upstream_reader = upstream_key = None
            if upstream is None:
                upstream = connect_upstream(host, port)
                if not upstream:
                    upstream = None
                    if expect_continue:
                        client.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                    if method != "CONNECT":
                        _discard_body(reader, req_framing)
                    client.sendall(
                        b"HTTP/1.1 502 Bad Gateway\r\n"
                        b"Content-Length: 0\r\nProxy-Connection: "
                        + (b"keep-alive" if client_keep else b"close")
                        + b"\r\n\r\n")
                    if not client_keep:
                        return
                    continue
                upstream_reader = _Reader(upstream)
                upstream_key = key
                if not logged:
                    peer = upstream.getpeername()
                    log("connect pass proto=http username=%s %s:%d"
                        " -> %s:%d" % (username, src[0], src[1],
                                       peer[0], peer[1]))
                    logged = True
            client.settimeout(None)
            upstream.settimeout(120)
            if method == "CONNECT":
                client.sendall(b"HTTP/1.1 200 Connection Established\r\n"
                               b"Proxy-Connection: keep-alive\r\n\r\n")
                upstream.settimeout(None)
                initial, reader.buf = reader.buf, b""
                sent[0] += len(initial)
                if initial:
                    upstream.sendall(initial)
                thread = threading.Thread(
                    target=pump, args=(client, upstream, sent),
                    daemon=True)
                thread.start()
                pump(upstream, client, received)
                thread.join(timeout=5)
                return
            request = ("%s %s %s\r\n" % (method, path, version)
                       + "\r\n".join(kept)
                       + ("\r\n" if kept else "")
                       + "Connection: keep-alive\r\n\r\n") \
                .encode("iso-8859-1")
            upstream.sendall(request)
            sent[0] += len(request)
            if expect_continue:
                # Answer here: the upstream never saw Expect, and
                # waiting for the body before reading a response
                # would deadlock against a client waiting for 100.
                client.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
            _forward_body(reader, upstream, req_framing, sent)
            # Response, forwarding any interim 1xx heads first.
            while True:
                resp_head = upstream_reader.read_until(b"\r\n\r\n", 65536)
                resp_lines = resp_head.decode(
                    "iso-8859-1", "replace").split("\r\n")
                status_parts = resp_lines[0].split(" ")
                status = int(status_parts[1]) \
                    if len(status_parts) > 1 \
                    and status_parts[1].isdigit() else 0
                resp_headers = {}
                resp_kept = []
                for line in resp_lines[1:]:
                    name, _c, value = line.partition(":")
                    resp_headers[name.strip().lower()] = value.strip()
                    if name.strip().lower() not in (
                            "connection", "proxy-connection",
                            "keep-alive"):
                        resp_kept.append(line)
                if 100 <= status < 200 and status != 101:
                    interim = (resp_lines[0] + "\r\n"
                               + "\r\n".join(resp_kept)
                               + "\r\n\r\n").encode("iso-8859-1")
                    client.sendall(interim)
                    received[0] += len(interim)
                    continue
                break
            resp_framing = _framing(resp_headers, method=method,
                                    status=status)
            upstream_close = resp_framing[0] == "close" or \
                "close" in resp_headers.get("connection", "").lower()
            keep = client_keep and resp_framing[0] != "close" \
                and status != 101
            out_head = (resp_lines[0] + "\r\n"
                        + ("\r\n".join(resp_kept) + "\r\n"
                           if resp_kept else "")
                        + "Proxy-Connection: "
                        + ("keep-alive" if keep else "close")
                        + "\r\n\r\n").encode("iso-8859-1")
            client.sendall(out_head)
            received[0] += len(out_head)
            if status == 101:
                upstream.settimeout(None)
                # Upgrade (e.g. WebSocket): raw tunnel from here.
                initial, reader.buf = reader.buf, b""
                if initial:
                    upstream.sendall(initial)
                    sent[0] += len(initial)
                if upstream_reader.buf:
                    client.sendall(upstream_reader.buf)
                    received[0] += len(upstream_reader.buf)
                    upstream_reader.buf = b""
                thread = threading.Thread(
                    target=pump, args=(client, upstream, sent),
                    daemon=True)
                thread.start()
                pump(upstream, client, received)
                thread.join(timeout=5)
                return
            _forward_body(upstream_reader, client, resp_framing,
                          received)
            if upstream_close:
                upstream.close()
                upstream = upstream_reader = upstream_key = None
            if not keep:
                return
    except (ConnectionError, OSError, ValueError, struct.error):
        pass
    finally:
        if upstream is not None:
            upstream.close()
        if logged:
            log("disconnect proto=http username=%s %s:%d bytes=%d"
                % (username, src[0], src[1], sent[0] + received[0]))


def handle(client, src):
    try:
        client.settimeout(60)
        tune(client)
        version, count = read_exact(client, 2)
        if version != 5:
            return
        methods = read_exact(client, count)
        if 2 not in methods:      # username/password only, never open
            client.sendall(b"\x05\xff")
            return
        client.sendall(b"\x05\x02")
        auth_version, ulen = read_exact(client, 2)
        if auth_version != 1:
            return
        username = read_exact(client, ulen).decode("utf-8", "replace")
        plen = read_exact(client, 1)[0]
        password = read_exact(client, plen).decode("utf-8", "replace")
        if not check_password(username, password):
            log("block auth username=%s %s:%d refused"
                % (username, src[0], src[1]))
            client.sendall(b"\x01\x01")
            return
        client.sendall(b"\x01\x00")
        version, command, _reserved, atyp = read_exact(client, 4)
        if version != 5:
            return
        host = parse_address(client, atyp)
        port = struct.unpack("!H", read_exact(client, 2))[0]
        client.settimeout(None)
        if command == 1:
            handle_connect(client, src, username, host, port)
        elif command == 3:
            handle_udp(client, src, username)
        else:
            reply(client, 7)      # command not supported
    except (ConnectionError, OSError, ValueError, struct.error):
        pass
    finally:
        client.close()


def serve(port, handler, label):
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("0.0.0.0", port))
    server.listen(256)
    print("%s listening on 0.0.0.0:%d" % (label, port), flush=True)
    log("%s server started on port %d" % (label, port))
    while True:
        client, src = server.accept()
        def run(client=client, src=src):
            try:
                client.settimeout(60)
                handler(client, src)
            except (ConnectionError, OSError, ValueError, struct.error):
                pass
            finally:
                client.close()
        threading.Thread(target=run, daemon=True).start()


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "proxy":
        socks4_port = int(os.environ.get("SOCKS4_PORT", "1081"))
        http_port = int(os.environ.get("HTTP_PROXY_PORT", "3128"))
        threading.Thread(target=serve,
                         args=(socks4_port, handle_socks4, "socks4"),
                         daemon=True).start()
        serve(http_port, handle_http, "http-proxy")
        return
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 1080
    serve(port, handle, "socks5")


if __name__ == "__main__":
    main()

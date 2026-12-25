#!/usr/bin/env python3
"""Admin-only Telegram panel for vps-autoscript.

Original code, standard library only. A proper inline-keyboard panel:
dashboard, a submenu per protocol, conversational account creation and
formatted cards with copyable links. Typed commands still work as a
fallback.

All account logic is manage.py's, imported as a module, so the bot can
never disagree with the terminal menu about what an account is. DNSTT
and OpenVPN accounts are SSH accounts, shown through their own cards.

Configuration comes from /etc/vps-autoscript/telegram.env (written 0600
by `menu setup-telegram`) or the environment, which wins:

    TELEGRAM_TOKEN=<bot token from @BotFather>
    TELEGRAM_ADMINS=<comma separated numeric Telegram user ids>

Only those ids are answered at all, messages and callbacks alike;
everyone else is ignored in silence. There is no token in this file and
the token is scrubbed out of every log line.
"""
import contextlib
import datetime
import html
import importlib.util
import inspect
import io
import json
import math
import os
import re
import secrets
import shlex
import shutil
import string
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

ENV_PATH = os.environ.get("VPS_AUTOSCRIPT_TELEGRAM_ENV",
                          "/etc/vps-autoscript/telegram.env")
API_ROOT = os.environ.get("TELEGRAM_API_ROOT", "https://api.telegram.org")
MESSAGE_LIMIT = 4000          # Telegram's cap is 4096 characters
POLL_TIMEOUT = 50
PAGE_SIZE = 8

# key -> (button label, manage.py kind, one-line note)
PROTOCOLS = {
    "ssh": ("🔐 SSH", "ssh", "Dropbear · WS · any payload"),
    "vmess": ("🟣 VMess", "vmess", "WS · gRPC"),
    "vless": ("🔵 VLESS", "vless", "WS · gRPC"),
    "trojan": ("🟠 Trojan", "trojan", "WS · gRPC"),
    "shadowsocks": ("⚫ Shadowsocks", "shadowsocks", "WS · 8388"),
    "hysteria": ("🚀 Hysteria2", "hysteria", "UDP 53/443 · hopping"),
    "dnstt": ("📡 DNSTT", "ssh", "DNS tunnel · UDP 53"),
    "openvpn": ("🛡 OpenVPN", "ssh", "TCP/UDP 1194 · 443/80 · udpgw"),
}
TITLES = {key: label.split(" ", 1)[1] for key, (label, _k, _n)
          in PROTOCOLS.items()}
LIMIT_LABEL = {"ssh": "session limit", "dnstt": "session limit",
               "openvpn": "session limit", "hysteria": "device limit"}
PASSWORD_PROTOS = ("ssh", "dnstt", "openvpn", "hysteria", "trojan",
                   "shadowsocks")
QUOTA_PROTOS = ("ssh", "dnstt", "openvpn", "vmess", "vless", "trojan",
               "shadowsocks", "hysteria")
QUOTA_PROMPT = ("📊 Quota in GB?\n"
                "<i>e.g. 50 = 50 GB · 0 = unlimited</i>")

COMMANDS = [
    ("menu", "Open the panel"),
    ("status", "Service status"),
    ("online", "Who is connected now"),
    ("list", "All accounts"),
    ("expired", "Expired and expiring accounts"),
    ("ports", "Ports"),
    ("system", "System & Tools"),
    ("speedtest", "Speedtest (Ookla)"),
    ("backup", "Dated backup on the server"),
    ("banner", "SSH banner message"),
    ("autoreboot", "Auto reboot 6h/12h/24h/30d"),
    ("help", "Typed commands"),
]

HELP = """<b>⌨️ Typed commands</b>
The buttons do all of this — these are the fallback.

/menu — the panel
/status · /online [kind] · /list · /expired
/ports · /system · /speedtest · /backup
/addssh &lt;name&gt; &lt;days&gt; [sessions] [quota GB]
/addxray &lt;vmess|vless|trojan|shadowsocks&gt; &lt;name&gt; &lt;days&gt; [quota GB] [IP limit]
/addhysteria &lt;name&gt; &lt;days&gt; [quota GB] [devices]
/dnstt — DNSTT status and records
/banner — SSH banner message
/autoreboot — auto reboot 6h · 12h · 24h · 30d
/trial &lt;kind&gt; [days] [quota GB]
/delete &lt;kind&gt; &lt;name&gt; — asks to confirm
/checklogin [kind]

Kinds: ssh, vmess, vless, trojan, shadowsocks, hysteria, dnstt, openvpn.
Quotas and limits of 0 mean unlimited."""


def esc(value):
    return html.escape(str(value), quote=False)


def btn(text, data):
    return {"text": text, "callback_data": data}


def kb(*rows):
    return {"inline_keyboard": [list(row) for row in rows if row]}


def bar(fraction, width=10):
    fraction = max(0.0, min(1.0, fraction or 0.0))
    filled = int(round(fraction * width))
    return "█" * filled + "░" * (width - filled)


def fit(lines, limit=MESSAGE_LIMIT):
    """Join lines without ever cutting an HTML tag in half."""
    out, size = [], 0
    for line in lines:
        if size + len(line) + 1 > limit - 40:
            out.append("<i>…truncated — use the buttons to page through</i>")
            break
        out.append(line)
        size += len(line) + 1
    return "\n".join(out)


SPEEDTEST_TERMS = ("Ookla Speedtest® CLI — personal, non-commercial "
                   "use only under Ookla's terms. A test uses real "
                   "bandwidth and sends the result to Ookla.")


def _st_number(value):
    """A finite float from manage.py's dict, or None. Ookla strings are
    escaped at render; numbers are never trusted to be numbers."""
    if isinstance(value, bool) or value is None:
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    return number if math.isfinite(number) else None


def _st_mbps(value):
    number = _st_number(value)
    if number is None:
        return "—"
    if abs(number) >= 10000:
        return f"{number:,.0f}"
    if abs(number) >= 1000:
        return f"{number:,.1f}"
    return f"{number:,.2f}"


def _st_ms(value):
    number = _st_number(value)
    return "—" if number is None else f"{number:.2f}"


def _st_time(value):
    """ISO string (Ookla's own, usually ...Z) or epoch, readably; any
    other string is shown as it came, escaped by the caller."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        try:
            moment = datetime.datetime.fromtimestamp(
                value, datetime.timezone.utc)
        except (OverflowError, OSError, ValueError):
            return str(value)
        return moment.strftime("%d %b %Y · %H:%M UTC")
    text = str(value or "").strip()
    if not text:
        return "—"
    try:
        moment = datetime.datetime.fromisoformat(
            text[:-1] + "+00:00" if text.endswith("Z") else text)
    except ValueError:
        return text
    if moment.tzinfo is not None:
        moment = moment.astimezone(datetime.timezone.utc)
        return moment.strftime("%d %b %Y · %H:%M UTC")
    return moment.strftime("%d %b %Y · %H:%M")


def _st_url(value):
    """The result link, only if it really is https on speedtest.net.
    It arrives from a network tool's JSON, so it is not linked blind."""
    text = str(value or "").strip()
    try:
        parts = urllib.parse.urlsplit(text)
        port = parts.port
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if (parts.scheme != "https" or parts.username or parts.password
            or port not in (None, 443)
            or not (host == "speedtest.net"
                    or host.endswith(".speedtest.net"))):
        return None
    return text


def _st_concurrent(message):
    return bool(re.search(r"already|in progress|another speedtest|"
                          r"concurrent|is running", str(message),
                          re.IGNORECASE))

SPEEDTEST_PHASES = {
    "starting": ("🔎", "Finding server"),
    "ping": ("🏓", "Ping"),
    "download": ("⬇️", "Download"),
    "upload": ("⬆️", "Upload"),
    "result": ("🏁", "Finishing up"),
}
SPEEDTEST_EDIT_INTERVAL = 2.0   # seconds between live message edits


def _st_accepts_progress(fn):
    """True if run_speedtest can be called as fn(progress=...).

    Decided from the signature, never by trying and catching TypeError:
    a failed-looking call may already have run a real, bandwidth-burning
    test, and retrying it plain would run a second one."""
    if fn is None:
        return False
    try:
        params = inspect.signature(fn).parameters
    except (TypeError, ValueError):
        return False
    param = params.get("progress")
    if param is not None:
        return param.kind in (inspect.Parameter.POSITIONAL_OR_KEYWORD,
                              inspect.Parameter.KEYWORD_ONLY)
    return any(p.kind is inspect.Parameter.VAR_KEYWORD
               for p in params.values())


def _st_fraction(value):
    number = _st_number(value)
    return None if number is None else max(0.0, min(1.0, number))


def _st_nonnegative(value):
    number = _st_number(value)
    return number if number is not None and number >= 0 else None


def _st_snapshot(value):
    """One live-progress snapshot from manage.py, sanitised, or None.

    Known phases and keys only; fractions clamped, speeds finite and
    non-negative, strings trimmed and capped. The card renders whatever
    survives, so a stray event can never break (or bloat) the message."""
    if not isinstance(value, dict):
        return None
    phase = str(value.get("phase") or "").strip().lower()
    if phase not in SPEEDTEST_PHASES:
        return None
    snap = {"phase": phase,
            "overall": _st_fraction(value.get("overall")),
            "progress": _st_fraction(value.get("progress")),
            "elapsed_s": _st_nonnegative(value.get("elapsed_s")) or 0.0}
    for key in ("server_name", "server_location", "server_country", "isp"):
        raw = value.get(key)
        snap[key] = ("" if raw is None else str(raw)).strip()[:200]
    for key in ("ping_ms", "jitter_ms", "download_mbps", "upload_mbps"):
        snap[key] = _st_nonnegative(value.get(key))
    return snap


def _st_emoji_bar(fraction, width=12):
    if fraction is None:
        return "⬜" * width
    filled = int(round(max(0.0, min(1.0, fraction)) * width))
    return "🟦" * filled + "⬜" * (width - filled)


# --------------------------------------------------------------------------
# Configuration
# --------------------------------------------------------------------------

def load_env_file(path=ENV_PATH):
    values = {}
    try:
        with open(path, encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                values[key.strip()] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return values


def parse_admins(raw):
    admins = set()
    for part in str(raw or "").replace(";", ",").split(","):
        part = part.strip()
        if part.isdigit():
            admins.add(int(part))
    return admins


def load_config(env=None, path=ENV_PATH):
    env = os.environ if env is None else env
    merged = {**load_env_file(path), **{k: v for k, v in env.items() if v}}
    token = (merged.get("TELEGRAM_TOKEN") or "").strip()
    admins = parse_admins(merged.get("TELEGRAM_ADMINS"))
    if not token:
        raise SystemExit(f"no TELEGRAM_TOKEN in {path} or the environment; "
                         f"run: menu setup-telegram")
    if not admins:
        raise SystemExit("no TELEGRAM_ADMINS configured; a bot with no admin "
                         "list would answer anybody, so it refuses to start")
    return token, admins


def manage_path():
    candidates = [os.environ.get("VPS_AUTOSCRIPT_MANAGE"),
                  os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "manage.py"),
                  "/usr/local/lib/vps-autoscript/manage.py"]
    for candidate in candidates:
        if candidate and os.path.isfile(candidate):
            return candidate
    return "/usr/local/lib/vps-autoscript/manage.py"


def load_manage():
    spec = importlib.util.spec_from_file_location("vps_manage",
                                                  manage_path())
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    # The bot replies with the card itself; a second notification message
    # for the same action would just be spam.
    module.notify = lambda state, text: False
    return module


def is_admin(user_id, admins):
    try:
        return int(user_id) in admins
    except (TypeError, ValueError):
        return False


def parse_command(text):
    text = (text or "").strip()
    if not text.startswith("/"):
        return None, []
    try:
        parts = shlex.split(text)
    except ValueError:
        parts = text.split()
    if not parts:
        return None, []
    command = parts[0][1:].split("@", 1)[0].lower()
    return (command or None), parts[1:]


def _number(value, label, integer=True, positive=False):
    try:
        number = int(value) if integer else float(value)
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be a number")
    if number < 0 or (positive and number == 0):
        raise ValueError(f"{label} must be "
                         + ("positive" if positive else "0 or more"))
    return number


def _proto(value):
    key = {"ss": "shadowsocks", "hy2": "hysteria",
           "hysteria2": "hysteria"}.get((value or "").lower(),
                                         (value or "").lower())
    if key not in PROTOCOLS:
        raise ValueError("kind must be " + ", ".join(PROTOCOLS))
    return key


# Presentation only: the groups, numbers, names and hints are
# manage.SYSTEM_TOOL_GROUPS / SYSTEM_TOOLS, the same registry the
# terminal pages through. These dicts only say which icon a page or a
# tool wears here.
SYSTEM_GROUP_ICONS = {"status-performance": "📈", "domain-tls": "🌐",
                      "maintenance-controls": "🧰", "script-danger": "⚠️"}
SYSTEM_TOOL_ICONS = {
    "service-status": "📈", "restart-services": "♻️", "ports": "🔌",
    "system-information": "🖥", "bandwidth": "📊", "speedtest": "🚀",
    "speedtest-history": "🕘", "change-domain": "🌐",
    "fix-tls-certificate": "🔐", "renew-tls-certificate": "🔒",
    "cloudflare-dns": "☁️", "clear-cache": "🧹", "clear-logs": "🗂",
    "speed-limit": "🐢", "autokill-multi-login": "👥",
    "quic-block": "🎬", "slowdns": "📡", "update-script": "⬆️",
    "uninstall": "🗑"}
STATE_ICONS = {"green": "🟢", "amber": "🟡", "red": "🔴",
               "unknown": "⚪", "off": "⚪", None: "⚪"}


# --------------------------------------------------------------------------
# The panel: screens are (HTML text, inline keyboard)
# --------------------------------------------------------------------------

class Panel:
    def __init__(self, mg=None):
        self.mg = mg if mg is not None else load_manage()
        self.toast = None
        # One Speedtest thread per bot. manage.py holds the real
        # cross-process lock (terminal / web / here); this only stops
        # a double tap spawning a second thread to be refused.
        self._speedtest_guard = threading.Lock()
        self._speedtest_running = False
        self._system_pending = {}   # one-time System & Tools confirmations

    def state(self):
        return self.mg.load_state()

    def accounts(self, state, proto):
        kind = PROTOCOLS[proto][1]
        if kind == "ssh":
            return list(state["ssh"])
        if kind == "hysteria":
            return list(state.get("hysteria", []))
        return [a for a in state["xray"] if a["protocol"] == kind]

    def _quiet(self, fn, *args, **kwargs):
        with contextlib.redirect_stdout(io.StringIO()):
            return fn(*args, **kwargs)

    def _capture(self, fn, *args, **kwargs):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            result = fn(*args, **kwargs)
        return result, buffer.getvalue()

    @staticmethod
    def _notices(text):
        """manage.py lines the operator must see: an account brought
        back by raising its quota, or why it is still disabled."""
        keep = ("re-enabled ", "still disabled", "warning:")
        return [("✅ " if line.startswith("re-enabled ") else "🟡 ")
                + esc(line) for line in (text or "").splitlines()
                if line.strip().startswith(keep)]

    # -- dashboard -------------------------------------------------------

    def _resources(self):
        mem = {}
        try:
            with open("/proc/meminfo", encoding="utf-8") as fh:
                for line in fh:
                    key, _, rest = line.partition(":")
                    if rest.split():
                        mem[key] = int(rest.split()[0]) * 1024
        except (OSError, ValueError):
            pass
        total = mem.get("MemTotal", 0)
        used = total - mem.get("MemAvailable", 0)
        return used, total, shutil.disk_usage("/")

    def _brand_line(self):
        """© TECHCLIN · edition [ version ], from manage.py's constants
        and the install marker, escaped like everything else here.
        Short enough that fit() and Telegram's cap never notice it."""
        mg = self.mg
        return (f"<b>{esc(mg.BRAND)}</b> · <b>{esc(mg.DISPLAY_NAME)}</b> "
                f"<b>{esc(mg.version_badge())}</b>")

    def dashboard(self):
        mg, state = self.mg, self.state()
        ram_used, ram_total, disk = self._resources()
        cert = mg._cert_days()
        traffic = mg._vnstat_totals()
        counts = mg._account_counts(state)
        online = mg._online_count(state)
        states = mg._service_states(state)
        green = sum(1 for v in states.values() if v == "green")
        lines = [
            f"⚡ <b>{esc(mg.BRAND)}</b>",
            f"<b>{esc(mg.DISPLAY_NAME)}</b>  "
            f"<b>{esc(mg.version_badge())}</b>",
            f"<i>{esc(mg.BRAND_PROTOCOLS)}</i>",
            "",
            f"🌐 <b>{esc(state['domain'])}</b>",
            f"🖥 <code>{esc(mg.server_ipv4() or 'unknown')}</code>"
            f" · ⏱ {esc(mg._human_uptime())}"
            f" · load {os.getloadavg()[0]:.2f}",
            "",
            f"🧠 RAM  <code>{bar(ram_used / ram_total if ram_total else 0)}"
            f"</code> {esc(mg._compact_bytes(ram_used))}/"
            f"{esc(mg._compact_bytes(ram_total))}",
            f"💾 Disk <code>{bar(disk.used / disk.total if disk.total else 0)}"
            f"</code> {esc(mg._compact_bytes(disk.used))}/"
            f"{esc(mg._compact_bytes(disk.total))}",
        ]
        if traffic:
            lines.append(f"📊 Today ↓ {esc(mg.format_bytes(traffic[0]))}"
                         f" · ↑ {esc(mg.format_bytes(traffic[1]))}")
            lines.append(f"📅 Month ↓ {esc(mg.format_bytes(traffic[2]))}"
                         f" · ↑ {esc(mg.format_bytes(traffic[3]))}")
        lines += [
            "🔒 Cert " + ("—" if cert is None else
                          "<b>EXPIRED</b>" if cert < 0
                          else f"{cert} day(s) left"),
            f"🟢 Services {green}/{len(states)} healthy"
            f" · 👥 <b>{online} online</b>",
            "",
            "<b>Accounts</b>",
            f"SSH {counts['ssh']} · VMess {counts['vmess']}"
            f" · VLESS {counts['vless']} · Trojan {counts['trojan']}",
            f"Shadowsocks {counts['shadowsocks']}"
            f" · Hysteria2 {counts['hysteria']}",
            "<i>DNSTT and OpenVPN share the SSH accounts.</i>",
        ]
        keys = list(PROTOCOLS)
        rows = [[btn(PROTOCOLS[k][0], f"p|{k}") for k in keys[i:i + 2]]
                for i in range(0, len(keys), 2)]
        rows += [
            [btn("📈 Status", "status"), btn("👥 Online", "online")],
            [btn("🗂 All Accounts", "all|0"), btn("⏰ Expired", "expired")],
            [btn("🛠 System & Tools", "system")],
            [btn("🚀 Speedtest (Ookla)", "speedtest")],
            [btn("💾 Backup", "backup"),
             btn("📜 Banner Message", "banner")],
            [btn("🔁 Auto Reboot", "autoreboot"),
             btn("🔄 Refresh", "refresh|menu")],
        ]
        return fit(lines), kb(*rows)

    # -- System & Tools navigation -----------------------------------------
    # One short index and one page per manage.SYSTEM_TOOL_GROUPS group,
    # the terminal's own grouping: original numbers, names, hints,
    # order and backends, sliced from the registry, never copied.
    # Every page carries [Previous] [Next] over [Back] [Main menu]
    # (wrapping, so no button is dead), and every option, confirmation,
    # flow, job and error carries [Back] [Main menu] with Back landing
    # on the exact group the tool lives in.

    def _group_callback(self, page):
        return f"st|group|{self.mg.system_group(page)['page']}"

    def _system_nav(self, tool_id=None):
        back = (self._group_callback(
            self.mg.system_group_for(tool_id)["page"])
            if tool_id else "system")
        return [btn("⬅️ Back", back), btn("⚡ Main menu", "menu")]

    def _cancel_row(self, tool_id):
        return [btn("✖️ Cancel", self._group_callback(
            self.mg.system_group_for(tool_id)["page"]))]

    def _system_rows(self, tool_id, *rows):
        return kb(*(list(rows) + [self._system_nav(tool_id)]))

    def _system_title(self, tool_id):
        number, _tid, label, hint, _kind = self.mg.system_tool(tool_id)
        return (f"{SYSTEM_TOOL_ICONS.get(tool_id, '🛠')} "
                f"<b>{number}. {esc(label)}</b>"
                + (f" <i>· {esc(hint)}</i>" if hint else ""))

    @staticmethod
    def _kv(label, value, code=False):
        value = esc(value)
        return f"<b>{esc(label)}:</b> " + (
            f"<code>{value}</code>" if code else value)

    @staticmethod
    def _trimmed_lines(text, max_lines=16, max_chars=1500):
        """Detail text, neat and capped: escaped code lines under a
        summary, with the truncation said out loud."""
        lines = [line.rstrip() for line in (text or "").splitlines()
                 if line.strip()]
        out, size, truncated = [], 0, False
        for line in lines:
            if len(out) >= max_lines or size + len(line) > max_chars:
                truncated = True
                break
            if len(line) > 110:
                line, truncated = line[:109] + "…", True
            out.append(f"<code>{esc(line)}</code>")
            size += len(line) + 1
        if truncated:
            out.append("<i>…truncated — the terminal shows it all</i>")
        return out

    @staticmethod
    def _pre_lines(text, limit=2200):
        """A log tail in <pre>, budgeted on the escaped text so fit()
        can never cut the closing tag away."""
        raw = [line.rstrip() for line in (text or "").strip().splitlines()]
        if not raw:
            return ["<i>Nothing to show.</i>"]
        lines, size, truncated = [], 0, False
        for line in raw:
            piece = esc(line[:200]) or " "
            if size + len(piece) + 1 > limit:
                truncated = True
                break
            lines.append(piece)
            size += len(piece) + 1
            truncated = truncated or len(line) > 200
        if truncated or len(lines) < len(raw):
            lines.append("…truncated")
        lines[0] = "<pre>" + lines[0]
        lines[-1] += "</pre>"
        return lines

    def system_error_screen(self, message, tool_id=None):
        lines = [self._system_title(tool_id) if tool_id
                 else "🛠 <b>System &amp; Tools</b>", "",
                 f"🟡 <b>That did not work</b>", "", esc(message)]
        return fit(lines), kb(self._system_nav(tool_id))

    def system_tool_for_callback(self, data):
        """The tool a callback belongs to, for an error's Back button.
        A one-time confirmation token is deliberately not decoded: it
        may already be spent, and the index is the honest landing."""
        parts = (data or "").split("|")
        tool_id = None
        if parts[0] == "st" and len(parts) > 1:
            tool_id = parts[1]
        elif parts[0] in ("ports", "speedtest"):
            tool_id = ("speedtest-history"
                       if parts[:2] == ["speedtest", "history"]
                       else parts[0])
        elif parts[0] == "quic":
            tool_id = "quic-block"
        try:
            self.mg.system_tool(tool_id)
        except Exception:
            return None
        return tool_id

    # -- status / ports, from manage's structured helpers -----------------

    def _service_lines(self, state, report=None, extra_optional=()):
        report = (self.mg.service_status_report(state)
                  if report is None else report)
        if not report and not extra_optional:
            return ["<i>No services to report.</i>"]
        counts = {value: sum(1 for e in report if e["state"] == value)
                  for value in ("green", "amber", "red", "unknown", "off")}
        summary = [f"🟢 <b>{counts['green']}</b> healthy",
                   f"🟡 <b>{counts['amber']}</b> partial",
                   f"🔴 <b>{counts['red']}</b> down"]
        if counts["unknown"]:
            summary.append(f"⚪ <b>{counts['unknown']}</b> not checked")
        if counts["off"]:
            summary.append(f"⚪ <b>{counts['off']}</b> off")
        lines = [" · ".join(summary),
                 "<i>Green is functional: the unit active and its ports "
                 "or runtime check passed.</i>"]
        attention = [e for e in report if e["state"] in ("amber", "red")]
        unknown = [e for e in report if e["state"] == "unknown"]
        if attention or unknown:
            lines += ["", "<b>⚠️ Needs attention</b>"]
            for entry in attention:
                lines.append(f"{STATE_ICONS[entry['state']]} "
                             f"<b>{esc(entry['label'])}</b> — "
                             f"{esc(entry['detail'])}")
                check = (entry["units"]
                         + (["one of " + "/".join(entry["any_of_units"])]
                            if entry["any_of_units"] else [])
                         + entry["ports"] + entry["files"])
                if check:
                    lines.append("    <b>Check:</b> <code>"
                                 + esc(" · ".join(check)) + "</code>")
            if unknown:
                lines.append("⚪ <b>Not checked</b> <i>(no systemctl, or "
                             "test mode)</i>: "
                             + esc(", ".join(e["label"] for e in unknown)))
        active = [e for e in report if e["state"] == "green"]
        if active:
            lines += ["", "<b>🟢 Active</b>",
                      " · ".join(esc(e["label"]) for e in active)]
        optional = [f"⚪ {esc(e['label'])} — {esc(e['detail'])}"
                    for e in report if e["state"] == "off"]
        optional += list(extra_optional)
        if optional:
            lines += ["", "<b>⚪ Optional</b>"] + optional
        return lines

    def status_screen(self):
        mg, state = self.mg, self.state()
        optional = []
        try:
            reboot = mg.auto_reboot_status()
            optional.append(
                f"{'🟢' if reboot['enabled'] else '⚪'} Auto Reboot — "
                + (esc(reboot["interval_label"])
                   + (f" · next {esc(reboot['next_reboot_display'])} "
                      f"(in {esc(reboot['countdown'])})"
                      if reboot["next_reboot_display"] else "")
                   if reboot["enabled"] else "off, optional"))
        except Exception:
            optional.append("🟡 Auto Reboot — status unavailable")
        active = mg._unit_active("vps-autoscript-slowdns")
        optional.append(f"{'🟢' if active else '⚪'} SlowDNS (iodine) — "
                        + ("on" if active else "off, optional"))
        lines = ["📈 <b>Service status</b>", ""]
        lines += self._service_lines(state, extra_optional=optional)
        rows = [[btn("🔄 Refresh", "refresh|status"),
                 btn("🔌 Ports", "ports")]]
        if not state.get("dnstt", {}).get("enabled"):
            rows.append([btn("🛰 Setup DNSTT", "dnstt|setup")])
        rows.append([btn("⚡ Main menu", "menu")])
        return fit(lines), kb(*rows)

    def service_status_screen(self):
        lines = [self._system_title("service-status"), ""]
        lines += self._service_lines(self.state())
        return fit(lines), self._system_rows(
            "service-status",
            [btn("🔄 Refresh", "st|service-status"),
             btn("🔌 3. Ports", "st|ports")])

    def quic_screen(self, notice=None):
        state = self.state()
        on = bool(state.get("block_quic"))
        lines = [self._system_title("quic-block")]
        if notice:
            lines += ["", notice]
        lines += ["", f"{'🟢' if on else '⚪'} <b>Status:</b> "
                      f"<b>{'ON' if on else 'OFF'}</b> · "
                      f"<code>Xray UDP 443</code>",
                  "", f"<i>{esc(self.mg.QUIC_NOTE)}</i>"]
        return fit(lines), self._system_rows(
            "quic-block",
            [btn("🟢 ON" + (" ✅" if on else ""), "quic|enable"),
             btn("🔴 OFF" + ("" if on else " ✅"), "quic|disable")])

    def do_quic(self, action):
        state = self.state()
        changed = bool(state.get("block_quic")) != (action == "enable")
        with self.mg.system_mutation_lock():
            on = self._quiet(self.mg.quic_block, state, action)
        return self.quic_screen(
            f"✅ <b>QUIC block {'ON' if on else 'OFF'}.</b>"
            + (" <i>Xray restarted; reconnect the VPN to test.</i>"
               if changed else " <i>Already in that state.</i>"))

    def ports_screen(self, notice=None, settings=None):
        """Option 3: the saved setting, then manage.PORTS_OPTIONS in
        the terminal's own names and order. The old direct callbacks
        (ports, st|ports) land here; the table is option 1."""
        mg = self.mg
        status = mg.ports_setting_status(settings)
        lines = [self._system_title("ports")]
        if notice:
            lines += ["", notice]
        lines += [
            "",
            self._kv("Mode", status["mode_label"]),
            self._kv("Specific opened",
                     ", ".join(map(str, status["specific_opened"]))
                     or "none"),
            self._kv("Specific closed",
                     ", ".join(map(str, status["specific_closed"]))
                     or "none"),
            self._kv("Outgoing", "open"),
            "",
            f"<i>{esc(mg.PORTS_NOTE)}</i>",
        ]
        rows = [[btn(f"{number}. {label}", f"st|ports|{sub}")]
                for number, (label, sub) in enumerate(
                    zip(mg.PORTS_OPTIONS,
                        ("view", "open-all", "close-all", "open",
                         "close")), 1)]
        return fit(lines), self._system_rows("ports", *rows)

    def do_ports(self, action, port=None):
        mg = self.mg
        with mg.system_mutation_lock():
            settings = mg.change_ports(action, port)
        if action in ("open", "close"):
            notice = (f"✅ <b>Port {mg.validate_specific_port(port)} "
                      f"{'opened' if action == 'open' else 'closed'}"
                      f"</b> <i>(incoming TCP + UDP)</i>")
        else:
            notice = (f"✅ <b>{esc(mg.PORTS_MODE_LABELS[settings['mode']])}"
                      f".</b>")
        return self.ports_screen(notice, settings)

    def ports_table_screen(self, status=None):
        mg = self.mg
        status = mg.ports_status() if status is None else status
        lines = [self._system_title("ports"), "",
                 f"<b>1. {esc(mg.PORTS_OPTIONS[0])}</b>", ""]
        if not status:
            lines.append("<i>No ports to report.</i>")
            return fit(lines), self._system_rows(
                "ports", [btn("🔌 Ports", "st|ports")])
        up = [r for r in status if mg._PORT_MARKS.get(r["mark"]) == "green"]
        attention = [r for r in status
                     if mg._PORT_MARKS.get(r["mark"]) in ("red", "amber")
                     and r["mark"] != "not checked"]
        other = [r for r in status if r not in up and r not in attention]
        lines.append(f"🟢 <b>{len(up)}</b> up · "
                     f"{'🔴' if attention else '⚪'} "
                     f"<b>{len(attention)}</b> need attention · "
                     f"⚪ <b>{len(other)}</b> off / not checked")

        def section(title, entries):
            if not entries:
                return
            lines.extend(["", f"<b>{title}</b>"])
            for row in entries:
                icon = STATE_ICONS[mg._PORT_MARKS.get(row["mark"])]
                lines.append(f"{icon} <code>{esc(row['protocol'])} "
                             f"{esc(row['ports'])}</code> · "
                             f"<i>{esc(row['mark'])}</i>")
                lines.append(f"    {esc(row['what'])}")

        section("⚠️ Needs attention", attention)
        section("🟢 Up", up)
        section("⚪ Off / not checked", other)
        return fit(lines), self._system_rows(
            "ports", [btn("🔄 Refresh", "st|ports|view"),
                      btn("🔌 Ports", "st|ports")])

    def system_info_screen(self, state=None, info=None):
        mg = self.mg
        state = self.state() if state is None else state
        info = mg.system_information(state) if info is None else info
        installed, accounts = info["installed"], info["accounts"]
        memory, redirect = info["memory"], info["hopping_redirect"]
        lines = [self._system_title("system-information"), "",
                 "<b>🖥 Server</b>",
                 self._kv("Domain", info["domain"], code=True),
                 self._kv("IPv4", mg.server_ipv4() or "unknown", code=True),
                 self._kv("Script",
                          f"{mg.DISPLAY_NAME} "
                          f"{mg.version_badge(installed)}"
                          f" · {info['edition']}"
                          + (f" · installed {installed['installed_at']}"
                             if installed.get("installed_at") else "")),
                 self._kv("OS", info["os"]),
                 self._kv("Kernel", f"{info['kernel']} · {info['machine']}",
                          code=True)]
        if installed.get("note"):
            lines.append(f"🟡 {esc(installed['note'])}")
        if installed.get("installer_sha256"):
            lines.append(self._kv("Installer SHA-256",
                                  installed["installer_sha256"], code=True))
        lines += ["", "<b>🧠 Resources</b>",
                  self._kv("CPU", f"{info['cpu_model']} "
                                  f"×{info['cpu_count'] or 1}"),
                  self._kv("RAM",
                           f"{mg.format_bytes(memory['total'])} total · "
                           f"{mg.format_bytes(memory['available'])} "
                           f"available · swap "
                           f"{mg.format_bytes(memory['swap'])}"
                           if memory else "unknown"),
                  self._kv("Disk /",
                           f"{mg.format_bytes(info['disk']['used'])} used "
                           f"of {mg.format_bytes(info['disk']['total'])} · "
                           f"{mg.format_bytes(info['disk']['free'])} free"),
                  self._kv("Uptime", info["uptime"]),
                  self._kv("Load", ", ".join(f"{n:.2f}"
                                             for n in info["load"]),
                           code=True),
                  "", "<b>👥 Accounts</b>",
                  self._kv("SSH", accounts["ssh"]),
                  self._kv("Xray", f"{accounts['xray']} (VMess "
                                   f"{accounts['vmess']} · VLESS "
                                   f"{accounts['vless']} · Trojan "
                                   f"{accounts['trojan']} · Shadowsocks "
                                   f"{accounts['shadowsocks']})"),
                  self._kv("Hysteria2", accounts["hysteria"]),
                  self._kv("Disabled", accounts["disabled"]),
                  "", "<b>🌐 Network</b>",
                  self._kv("TCP up", ", ".join(
                      str(p) for p in info["tcp_listening"]) or "none",
                      code=True),
                  self._kv("UDP up", ", ".join(
                      str(p) for p in info["udp_listening"]) or "none",
                      code=True),
                  self._kv("Hysteria2",
                           f"unit {info['hysteria_unit']} · UDP 443 "
                           + ("listening" if info["udp443_listening"]
                              else "not listening")),
                  self._kv("UDP 53 mux", info["udp53_unit"]),
                  self._kv("DNSTT", info["dnstt_unit"]
                           + (f" for {info['dnstt_domain']}"
                              if info["dnstt_domain"] else "")),
                  self._kv("Hopping", "20000-30000 → 443 · "
                           + ("redirect present" if redirect
                              else "not checked" if redirect is None
                              else "redirect MISSING"))]
        if info["tcp_missing"]:
            lines += ["", "🟡 <b>TCP expected but not listening:</b> "
                          "<code>" + esc(", ".join(
                              str(p) for p in info["tcp_missing"]))
                          + "</code>"]
        return fit(lines), self._system_rows(
            "system-information",
            [btn("🔄 Refresh", "st|system-information")])

    def bandwidth_screen(self, status=None):
        mg = self.mg
        status = mg.bandwidth_status() if status is None else status
        lines = [self._system_title("bandwidth"), ""]
        if status["totals"]:
            today_down, today_up, month_down, month_up = status["totals"]
            lines += [f"📅 <b>Today:</b> ↓ "
                      f"<b>{esc(mg.format_bytes(today_down))}</b> · ↑ "
                      f"<b>{esc(mg.format_bytes(today_up))}</b>",
                      f"🗓 <b>Month:</b> ↓ "
                      f"<b>{esc(mg.format_bytes(month_down))}</b> · ↑ "
                      f"<b>{esc(mg.format_bytes(month_up))}</b>"]
        if status["source"] == "empty":
            lines += ["", "🟡 vnstat has no data yet; it needs a little "
                          "time on a fresh server."]
        elif status["source"] == "counters":
            lines += ["", "<b>Interface counters since boot</b>"]
            lines += [self._kv(iface["name"],
                               f"↓ {mg.format_bytes(iface['received'])} · "
                               f"↑ {mg.format_bytes(iface['sent'])}")
                      for iface in status["interfaces"]] \
                or ["<i>No interfaces found.</i>"]
            lines += ["", "<i>vnstat is not available, so there are no "
                          "daily or monthly totals.</i>"]
        elif status["detail"]:
            lines += ["", "<b>vnstat detail</b>"]
            lines += self._trimmed_lines(status["detail"])
        if len(lines) == 2:
            lines.append("<i>No bandwidth data.</i>")
        return fit(lines), self._system_rows(
            "bandwidth", [btn("🔄 Refresh", "st|bandwidth")])

    # -- the index and the group pages --------------------------------------

    def _pending_system(self, tool_id, params=None):
        """A one-time in-memory confirmation token. Callback data is
        visible and replayable, so a typed domain never rides in it."""
        now = time.time()
        self._system_pending = {
            k: v for k, v in self._system_pending.items()
            if now - v[2] < 1800}
        token = secrets.token_hex(6)
        self._system_pending[token] = (tool_id, dict(params or {}), now)
        return token

    def system_tools_screen(self, notice=None):
        state = self.state()
        lines = ["🛠 <b>System &amp; Tools</b>", self._brand_line(),
                 f"<i>{esc(state['domain'])} · 19 options in 4 groups, "
                 f"the terminal menu's own</i>"]
        if notice:
            lines += ["", notice]
        rows = []
        for group in self.mg.system_groups():
            rows.append([btn(
                f"{group['page']}. "
                f"{SYSTEM_GROUP_ICONS.get(group['id'], '🛠')} "
                f"{group['title']} · {group['first']}–{group['last']}",
                self._group_callback(group["page"]))])
        job = self.mg.latest_system_job()
        if job:
            lines += ["", f"{'⏳' if job['state'] == 'running' else '🧾'} "
                          f"<b>{esc(job['label'])}:</b> "
                          f"{esc(job['state'])}"]
            rows.append([btn("🧾 Job status / result",
                             f"st|job|{job['id']}")])
        rows.append([btn("⚡ Main menu", "menu")])
        return fit(lines), kb(*rows)

    def system_group_screen(self, page, notice=None):
        group = self.mg.system_group(page)
        state = self.state()
        lines = [f"{SYSTEM_GROUP_ICONS.get(group['id'], '🛠')} "
                 f"<b>{esc(group['title'])}</b> "
                 f"<i>· page {group['page']}/{group['pages']}</i>",
                 self._brand_line(),
                 f"<i>{esc(state['domain'])} · options "
                 f"{group['first']}–{group['last']} of 19</i>"]
        if notice:
            lines += ["", notice]
        rows = [[btn(f"{number}. {label}"
                     + (f" · {hint}" if hint else ""), f"st|{tid}")]
                for number, tid, label, hint, _kind in group["tools"]]
        rows.append([btn("◀️ Previous",
                         self._group_callback(group["page"] - 1)),
                     btn("Next ▶️",
                         self._group_callback(group["page"] + 1))])
        rows.append([btn("⬅️ Back", "system"),
                     btn("⚡ Main menu", "menu")])
        return fit(lines), kb(*rows)

    def _system_confirm(self, tool_id, params=None, extra=(), yes="✅ Yes"):
        mg = self.mg
        lines = [self._system_title(tool_id), ""]
        lines += list(extra)
        if extra:
            lines.append("")
        lines += ["<b>What happens</b>",
                  esc(mg.SYSTEM_TOOL_DETAILS[tool_id]), "",
                  "<i>This runs as a detached job on the server, so a "
                  "panel restart cannot stop it halfway. The result "
                  "stays in System &amp; Tools.</i>"]
        token = self._pending_system(tool_id, params)
        return fit(lines), self._system_rows(
            tool_id, [btn(yes, f"st|confirm|{token}")],
            [btn("✖️ Cancel",
                 self._group_callback(
                     mg.system_group_for(tool_id)["page"]))])

    def system_job_screen(self, job_id, secret=False):
        mg = self.mg
        record = (mg.secret_tool_status(job_id) if secret
                  else mg.system_job(job_id))
        icons = {"running": "⏳", "done": "🟢", "failed": "🔴",
                 "interrupted": "🟡"}
        tool_id = record.get("tool")
        try:
            mg.system_tool(tool_id)
        except Exception:
            tool_id = None
        lines = [self._system_title(tool_id) if tool_id
                 else f"🧾 <b>{esc(record.get('label') or 'Job')}</b>",
                 "",
                 f"{icons.get(record['state'], '⚪')} <b>State:</b> "
                 f"<b>{esc(record['state'])}</b> · "
                 f"<code>{record['elapsed']}s</code>"]
        if record.get("created"):
            lines.append(self._kv("Started", time.strftime(
                "%Y-%m-%d %H:%M:%S",
                time.localtime(float(record["created"]))), code=True))
        if record.get("error"):
            lines += ["", "<b>⚠️ Error</b>", esc(record["error"])]
        if record.get("log_tail"):
            tail = record["log_tail"][-2600:]
            lines += ["", "<b>🧾 Log tail</b>"
                          + (" <i>· truncated</i>"
                             if len(record["log_tail"]) > len(tail)
                             else "")]
            lines += self._pre_lines(tail)
        kind = "secret" if secret else "job"
        return fit(lines), self._system_rows(
            tool_id, [btn("🔄 Refresh", f"st|{kind}|{job_id}")])

    def _start_system_job(self, tool_id, params=None):
        record = self.mg.start_system_job(tool_id, params,
                                          surface="telegram")
        if tool_id == "uninstall":
            # No buttons: this bot is about to stop, and a button that
            # can never answer is worse than none.
            return (fit([self._system_title("uninstall"), "",
                         "🔴 <b>Uninstalling now.</b> This bot will stop "
                         "and there will be no completion message. Root "
                         "SSH and packages stay.",
                         "",
                         self._kv("Log on the server",
                                  self.mg.UNINSTALL_LOG_PATH, code=True)]),
                    kb())
        return self.system_job_screen(record["id"])

    def _update_lines(self, status=None):
        mg = self.mg
        installed = (status or {}).get("installed") \
            or mg.installed_version()
        lines = [self._system_title("update-script"), "",
                 f"<b>Installed:</b> <b>{esc(mg.DISPLAY_NAME)} "
                 f"{esc(mg.version_badge(installed))}</b>"
                 f" <i>({esc(mg.EDITION)})</i>"
                 + (f" · <code>{esc(installed['installed_at'])}</code>"
                    if installed.get("installed_at") else "")]
        if installed.get("note") and status is None:
            lines.append(f"🟡 <i>{esc(installed['note'])}</i>")
        if status is not None:
            if status["latest"]:
                lines.append(
                    f"<b>Latest release:</b> "
                    f"<b>v{esc(status['latest']['version'])}</b> · "
                    f"<code>{esc(status['latest']['released'])}</code>")
            lines += ["", esc(status["message"])]
        return lines

    def _release_flow(self, info):
        """A verified download, waiting for its typed word. The flow
        holds only the hash; manage.py re-verifies file and metadata,
        and the job record carries nothing but that hash."""
        heading = (f"🟢 <b>Downloaded and verified:</b> "
                   f"<b>{esc(info['edition'])} "
                   f"v{esc(info['version'])}</b> ({esc(info['action'])})\n"
                   f"<b>Source:</b> <code>{esc(info['url'])}</code>\n"
                   f"<b>Size:</b> <code>{info['bytes']} bytes</code>\n"
                   f"<b>SHA-256:</b>\n<code>{esc(info['sha256'])}</code>\n"
                   + (f"\n🟡 {esc(self.mg.ROLLBACK_WARNING)}\n"
                      if info["action"] == "rollback" else "")
                   + "\n<i>Nothing has run. A backup is taken first, "
                     "accounts and settings are kept, most services "
                     "restart, and this bot goes quiet at the end before "
                     "returning on the installed code.</i>")
        return self._system_flow(
            "update-script",
            "rollback" if info["action"] == "rollback" else "run",
            {"sha256": info["sha256"], "heading": heading})

    def _update_check(self):
        """(screen, flow-or-None) for Check for update."""
        mg, state = self.mg, self.state()
        status = mg.update_status(state)
        manifest = {"edition": mg.EDITION, "versions": status["versions"]}
        target = action = None
        if status["update"] is not None:
            target, action = status["update"], "update"
        elif status["status"] == "modified":
            target, action = status["repair"], "repair"
        if target is not None:
            flow = self._release_flow(mg.download_release(
                target["version"], action, state, manifest))
            return self._system_flow_screen(flow), flow
        rows = []
        if status["repair"] is not None:
            rows.append([btn("🩹 Repair / reinstall",
                             "st|update-script|repair")])
        if status["previous"]:
            rows.append([btn("⏪ Previous versions / Rollback",
                             "st|update-script|previous")])
        return (fit(self._update_lines(status)),
                self._system_rows("update-script", *rows)), None

    def _update_previous(self):
        mg = self.mg
        status = mg.update_status(self.state())
        lines = self._update_lines(status)
        lines += ["", "<b>⚠️ Rollback</b>", esc(mg.ROLLBACK_WARNING)]
        if status["status"] == "unknown" and status["previous"]:
            lines += ["", "<i>The installed version is unknown, so these "
                          "are the releases below the latest; be sure one "
                          "is really older than what is on the box.</i>"]
        rows = []
        for entry in status["previous"][:20]:
            if entry["compatible"]:
                rows.append([btn(
                    f"⏪ v{entry['version']} · {entry['released']}",
                    f"st|update-script|rollback|{entry['version']}")])
            else:
                lines.append(f"⚪ <code>v{esc(entry['version'])}</code> · "
                             f"{esc(entry['released'])} — state version "
                             f"too old for this server")
        if len(status["previous"]) > 20:
            lines += ["", "<i>Older releases still: menu rollback in the "
                          "terminal lists them all.</i>"]
        if not status["previous"]:
            lines += ["", "<i>No previous released versions to roll "
                          "back to.</i>"]
        return fit(lines), self._system_rows("update-script", *rows)

    def system_tool_screen(self, tool_id, notice=None):
        mg, state = self.mg, self.state()
        if tool_id == "service-status":
            return self.service_status_screen()
        if tool_id == "ports":
            return self.ports_screen(notice)
        if tool_id == "system-information":
            return self.system_info_screen(state)
        if tool_id == "bandwidth":
            return self.bandwidth_screen()
        if tool_id == "speedtest":
            return self.speedtest_screen()
        if tool_id == "speedtest-history":
            return self.speedtest_history_screen()
        if tool_id == "quic-block":
            return self.quic_screen(notice)
        if tool_id == "change-domain":
            lines = [self._system_title(tool_id), "",
                     self._kv("Current domain", state["domain"],
                              code=True),
                     "", "<b>What happens</b>",
                     esc(mg.SYSTEM_TOOL_DETAILS[tool_id])]
            return fit(lines), self._system_rows(
                tool_id,
                [btn("🌐 Enter the new domain", "st|change-domain|form")])
        if tool_id in ("fix-tls-certificate", "renew-tls-certificate"):
            days = mg._cert_days()
            return self._system_confirm(tool_id, extra=[
                self._kv("Domain", state["domain"], code=True),
                f"{'⚪' if days is None else '🟢' if days >= 14 else '🟡'} "
                f"<b>Certificate:</b> "
                + ("unknown" if days is None
                   else f"{days} day(s) left")])
        if tool_id == "cloudflare-dns":
            lines = [self._system_title(tool_id), "",
                     self._kv("Record", f"{state['domain']} A · DNS only",
                              code=True),
                     "", "<b>What happens</b>",
                     esc(mg.SYSTEM_TOOL_DETAILS[tool_id]), "",
                     "🟡 <i>The token transits Telegram. Your message is "
                     "deleted as soon as it arrives, but deletion does not "
                     "un-send it from Telegram's servers, so a scoped, "
                     "short-lived token is the honest choice.</i>"]
            return fit(lines), self._system_rows(
                tool_id,
                [btn("🔑 Enter the token", "st|cloudflare-dns|form")])
        if tool_id in ("restart-services", "clear-cache", "clear-logs"):
            extra = (["<i>The bot itself stays up.</i>"]
                     if tool_id == "restart-services" else [])
            return self._system_confirm(tool_id, extra=extra)
        if tool_id == "speed-limit":
            status = mg.speed_limit_status(state)
            lines = [self._system_title(tool_id)]
            if notice:
                lines += ["", notice]
            lines += ["", f"{'🟢' if status['mbps'] else '⚪'} "
                          f"<b>Status:</b> "
                          + (f"<b>{esc(status['mbps'])} Mbit/s</b> "
                             f"each way" if status["mbps"]
                             else "no limit"),
                      self._kv("Interface",
                               status["interface"] or "unknown",
                               code=True),
                      "", f"<i>{esc(mg.SYSTEM_TOOL_DETAILS[tool_id])}</i>"]
            detail = "\n".join(text for text in status["tc"] if text)
            if detail:
                lines += ["", "<b>tc detail</b>"]
                lines += self._trimmed_lines(detail, max_lines=10)
            return fit(lines), self._system_rows(
                tool_id,
                [btn("🐢 Set a limit", "st|speed-limit|form"),
                 btn("🚀 Clear", "st|speed-limit|clear")])
        if tool_id == "autokill-multi-login":
            lines = [self._system_title(tool_id)]
            if notice:
                lines += ["", notice]
            try:
                status = mg.autokill_status()
            except Exception as exc:
                lines += ["", f"🟡 {esc(exc)}"]
            else:
                lines += ["",
                          self._kv("Timer", status["unit"], code=True),
                          self._kv("Enabled",
                                   status["enabled"] or "not checked"),
                          f"{'🟢' if status['active'] == 'active' else '⚪'} "
                          f"<b>Active:</b> "
                          f"{esc(status['active'] or 'not checked')}"]
                if status["timers"]:
                    lines += ["", "<b>systemd detail</b>"]
                    lines += self._trimmed_lines(status["timers"],
                                                 max_lines=8)
            lines += ["", f"🟡 {esc(mg.AUTOKILL_NOTE)}"]
            return fit(lines), self._system_rows(
                tool_id,
                [btn("🟢 Enable", "st|autokill-multi-login|enable"),
                 btn("🔴 Disable", "st|autokill-multi-login|disable")])
        if tool_id == "slowdns":
            status = mg.slowdns_status(state)
            lines = [self._system_title(tool_id), "",
                     self._kv("Setup script",
                              ("present" if status["script_present"]
                               else "absent")
                              + f" · {status['script_path']}", code=True),
                     f"{'🟢' if status['udp53_listening'] else '⚪'} "
                     f"<b>UDP 53:</b> "
                     + ("listening" if status["udp53_listening"]
                        else "not listening"),
                     self._kv("Setup", "possible"
                              if status["setup_possible"]
                              else "not possible here")]
            if status["units"]:
                lines += ["", "<b>Units</b>"]
                lines += [f"{'🟢' if value == 'active' else '⚪'} "
                          f"<code>{esc(unit)}</code> · {esc(value)}"
                          for unit, value in status["units"].items()]
            if status["refusal"]:
                lines += ["", f"🟡 {esc(status['refusal'])}"]
            lines += ["", f"<i>{esc(status['note'])}</i>"]
            return fit(lines), self._system_rows(
                tool_id, [btn("🛠 Setup", "st|slowdns|setup")])
        if tool_id == "update-script":
            lines = self._update_lines()
            lines += ["", "<b>What happens</b>",
                      esc(mg.SYSTEM_TOOL_DETAILS[tool_id]), "",
                      "<i>Checking changes nothing. If you then confirm "
                      "an install, expect this bot to go quiet at the end "
                      "and come back on the installed code.</i>"]
            return fit(lines), self._system_rows(
                tool_id,
                [btn("🔎 Check for update", "st|update-script|check")],
                [btn("⏪ Previous versions / Rollback",
                     "st|update-script|previous")],
                [btn("🩹 Repair / reinstall", "st|update-script|repair")])
        if tool_id == "uninstall":
            lines = [self._system_title(tool_id), "",
                     "<b>⚠️ Danger</b>",
                     esc(mg.SYSTEM_TOOL_DETAILS[tool_id]), "",
                     "🔴 <b>This bot will stop. There will be no "
                     "completion message.</b>",
                     self._kv("Log afterwards", mg.UNINSTALL_LOG_PATH,
                              code=True)]
            return fit(lines), self._system_rows(
                tool_id,
                [btn("💾 Backup first", "backup|uninstall")],
                [btn("🗑 Uninstall…", "st|uninstall|form")])
        raise ValueError("that button is out of date — tap /menu")

    def _system_flow(self, tool_id, step, data=None, secret=False):
        return {"type": "system", "proto": None, "tool": tool_id,
                "step": step, "data": dict(data or {}), "secret": secret}

    def _system_flow_screen(self, flow, error=None):
        tool_id, step = flow["tool"], flow["step"]
        prompts = {
            "domain": "🌐 New domain?\n<i>Its A record must already point "
                      "at this server.</i>",
            "token": "🔑 Cloudflare API token (Zone DNS edit)?\n"
                     "<i>Your message is deleted after you send it. The "
                     "token is never stored or logged.</i>",
            "mbps": "🐢 Mbit/s, each way, whole interface?\n"
                    "<i>e.g. 50</i>",
            "ns": "📡 Delegated NS subdomain?\n<i>DNS delegation is yours "
                  "to create; this cannot create those records.</i>",
            "password": "🔑 iodine password?\n<i>1–32 characters of "
                        "A-Za-z0-9._- · your message is deleted after "
                        "you send it.</i>",
            "run": "Type <b>RUN</b> to install that exact file, or "
                   "anything else to cancel.",
            "rollback": "Type <b>ROLLBACK</b> to install that exact "
                        "older release, or anything else to cancel.",
            "delete": "Type <b>DELETE</b> to go ahead, or anything else "
                      "to cancel.",
            "port-open": "🔌 Port number to open?\n"
                         "<i>One number, incoming TCP + UDP together. "
                         "Script ports and UDP 20000-30000 cannot be "
                         "changed here.</i>",
            "port-close": "🔌 Port number to close?\n"
                          "<i>One number, incoming TCP + UDP together. "
                          "Script ports and UDP 20000-30000 cannot be "
                          "changed here.</i>",
        }
        lines = [self._system_title(tool_id), ""]
        if flow["data"].get("heading"):
            lines += [flow["data"]["heading"], ""]
        if error:
            lines += [f"🟡 {esc(error)}", ""]
        lines.append(prompts[step])
        return fit(lines), self._system_rows(
            tool_id,
            [btn("✖️ Cancel", self._group_callback(
                self.mg.system_group_for(tool_id)["page"]))])

    def _advance_system_flow(self, flow, text):
        mg, tool_id, step = self.mg, flow["tool"], flow["step"]
        try:
            if step == "domain":
                old = mg.check_new_domain(self.state(), text)
                extra = [f"<code>{esc(old)}</code> → "
                         f"<code>{esc(text)}</code>"]
                url = getattr(mg, "_web_panel_url", None)
                if url:
                    extra.append(f"New web panel: "
                                 f"<code>{esc(url({'domain': text}))}</code>"
                                 f" · web sessions will end")
                return self._system_confirm(
                    tool_id, {"domain": text}, extra), True
            if step == "token":
                if not text:
                    raise ValueError("no Cloudflare token given")
                record = mg.start_secret_tool(
                    tool_id,
                    lambda token=text: mg.cloudflare_dns(
                        mg.load_state(), token=token, quiet=True))
                return self.system_job_screen(record["id"], secret=True), True
            if step == "mbps":
                try:
                    rate = float(text)
                except ValueError:
                    raise ValueError("Mbit/s must be a number")
                with mg.system_mutation_lock():
                    _r, out = self._capture(mg.limit_speed, self.state(),
                                            "set", rate)
                return self.system_tool_screen(
                    tool_id, f"✅ {esc(out.strip())}"), True
            if step == "ns":
                if not mg.DOMAIN_RE.match(text):
                    raise ValueError(f"that does not look like a domain: "
                                     f"{text}")
                flow["data"]["ns"] = text
                flow["step"], flow["secret"] = "password", True
                return self._system_flow_screen(flow), False
            if step == "password":
                ns = flow["data"]["ns"]
                record = mg.start_secret_tool(
                    tool_id,
                    lambda password=text: mg.slowdns(
                        mg.load_state(), "setup", ns=ns, password=password))
                return self.system_job_screen(record["id"], secret=True), True
            if step in ("run", "rollback"):
                if text != ("RUN" if step == "run" else "ROLLBACK"):
                    return self.system_group_screen(
                        mg.system_group_for(tool_id)["page"],
                        "✖️ Update cancelled; the download was not "
                        "run."), True
                return self._start_system_job(
                    tool_id, {"sha256": flow["data"]["sha256"]}), True
            if step in ("port-open", "port-close"):
                return self.do_ports(step.split("-", 1)[1], text), True
            if step == "delete":
                if text != "DELETE":
                    return self.system_group_screen(
                        mg.system_group_for(tool_id)["page"],
                        "✖️ Uninstall cancelled."), True
                return self._start_system_job(tool_id), True
        except Exception as exc:
            # A job refusal or a bad secret is not a step to re-ask with
            # the secret still in hand; validation errors are.
            if step in ("token", "password", "run", "rollback", "delete"):
                raise
            return self._system_flow_screen(flow, str(exc)), False
        raise ValueError("that button is out of date — tap /menu")

    def _system_callback(self, parts):
        """(screen, flow-or-None, clear-flow) for st|… callbacks."""
        mg = self.mg
        if len(parts) < 2:
            return self.system_tools_screen(), None, False
        what = parts[1]
        if what == "group":
            try:
                page = int(parts[2])
            except (IndexError, ValueError):
                return self.system_tools_screen(), None, True
            # Back or Cancel from a flow lands here: the flow is over.
            return self.system_group_screen(page), None, True
        if what in ("job", "secret") and len(parts) > 2:
            return (self.system_job_screen(parts[2],
                                           secret=what == "secret"),
                    None, False)
        if what == "confirm" and len(parts) > 2:
            pending = self._system_pending.pop(parts[2], None)
            if not pending or time.time() - pending[2] > 1800:
                raise ValueError("that confirmation has expired — open "
                                 "System & Tools again")
            return self._start_system_job(pending[0], pending[1]), None, True
        tool_id = what
        mg.system_tool(tool_id)       # whitelist, from the registry
        sub = parts[2] if len(parts) > 2 else None
        if sub is None:
            return self.system_tool_screen(tool_id), None, False
        if tool_id == "ports" and sub == "view":
            return self.ports_table_screen(), None, False
        if tool_id == "ports" and sub == "open-all":
            return self.do_ports("open-all"), None, True
        if tool_id == "ports" and sub == "close-all":
            screen = (fit([self._system_title(tool_id), "",
                           f"<b>3. {esc(mg.PORTS_OPTIONS[2])}</b>", "",
                           f"🟡 {esc(mg.PORTS_CLOSE_WARNING)}", "",
                           f"<i>{esc(mg.PORTS_NOTE)}</i>"]),
                      self._system_rows(
                          tool_id,
                          [btn("✅ Yes", "st|ports|close-allyes")],
                          [btn("✖️ Cancel", "st|ports")]))
            return screen, None, False
        if tool_id == "ports" and sub == "close-allyes":
            return self.do_ports("close-all"), None, True
        if tool_id == "ports" and sub in ("open", "close"):
            flow = self._system_flow(tool_id, f"port-{sub}")
            return self._system_flow_screen(flow), flow, False
        if tool_id == "change-domain" and sub == "form":
            flow = self._system_flow(tool_id, "domain")
            return self._system_flow_screen(flow), flow, False
        if tool_id == "cloudflare-dns" and sub == "form":
            flow = self._system_flow(tool_id, "token", secret=True)
            return self._system_flow_screen(flow), flow, False
        if tool_id == "speed-limit" and sub == "form":
            flow = self._system_flow(tool_id, "mbps")
            return self._system_flow_screen(flow), flow, False
        if tool_id == "speed-limit" and sub == "clear":
            screen = (fit([self._system_title(tool_id), "",
                           "Clear the whole-interface speed limit?"]),
                      self._system_rows(
                          tool_id,
                          [btn("✅ Yes", "st|speed-limit|clearyes")],
                          self._cancel_row(tool_id)))
            return screen, None, False
        if tool_id == "speed-limit" and sub == "clearyes":
            with mg.system_mutation_lock():
                _r, out = self._capture(mg.limit_speed, self.state(),
                                        "clear")
            return (self.system_tool_screen(tool_id,
                                            f"✅ {esc(out.strip())}"),
                    None, True)
        if tool_id == "autokill-multi-login" and sub == "disable":
            screen = (fit([self._system_title(tool_id), "",
                           f"🟡 {esc(mg.AUTOKILL_NOTE)}", "",
                           "<b>Disable the whole enforce timer?</b>"]),
                      self._system_rows(
                          tool_id,
                          [btn("✅ Yes",
                               "st|autokill-multi-login|disableyes")],
                          self._cancel_row(tool_id)))
            return screen, None, False
        if tool_id == "autokill-multi-login" and sub in ("enable",
                                                         "disableyes"):
            action = "enable" if sub == "enable" else "disable"
            with mg.system_mutation_lock():
                _r, out = self._capture(mg.autokill_settings, action)
            return (self.system_tool_screen(tool_id,
                                            f"✅ {esc(out.strip())}"),
                    None, True)
        if tool_id == "slowdns" and sub == "setup":
            status = mg.slowdns_status(self.state())
            if not status["setup_possible"]:
                # The same refusal the terminal gives, from the backend.
                return (fit([self._system_title(tool_id), "",
                             f"🟡 {esc(status['refusal'])}"]),
                        self._system_rows(tool_id)), None, False
            flow = self._system_flow(tool_id, "ns")
            return self._system_flow_screen(flow), flow, False
        if tool_id == "update-script" and sub == "check":
            screen, flow = self._update_check()
            return screen, flow, False
        if tool_id == "update-script" and sub == "previous":
            return self._update_previous(), None, False
        if tool_id == "update-script" and sub == "repair":
            state = self.state()
            status = mg.update_status(state)
            if status["repair"] is None:
                lines = self._update_lines(status)
                lines += ["", "There is no released version of this "
                              "install to repair to."]
                return (fit(lines),
                        self._system_rows(tool_id)), None, False
            flow = self._release_flow(mg.download_release(
                status["repair"]["version"], "repair", state,
                {"edition": mg.EDITION, "versions": status["versions"]}))
            return self._system_flow_screen(flow), flow, False
        if tool_id == "update-script" and sub == "rollback" \
                and len(parts) > 3:
            # Only a version rides in the callback; manage.py resolves
            # it against a freshly fetched manifest and checks that a
            # rollback to it makes sense before downloading anything.
            flow = self._release_flow(mg.download_release(
                parts[3], "rollback", self.state()))
            return self._system_flow_screen(flow), flow, False
        if tool_id == "uninstall" and sub == "form":
            flow = self._system_flow(tool_id, "delete")
            return self._system_flow_screen(flow), flow, False
        raise ValueError("that button is out of date — tap /menu")

    # -- Ookla Speedtest ---------------------------------------------------
    # manage.run_speedtest(progress=None) -> dict (ManageError on
    # concurrent run, timeout or CLI failure), calling progress with
    # a live snapshot dict per event when given one; an older manage.py
    # without the keyword is called plain. speedtest_history() -> up to 20 result
    # dicts, newest first (last_speedtest() alone on an older core).
    # The run itself is started by the Telegram layer below, in a
    # thread, because only it knows which message to edit afterwards.

    def _speedtest_last(self):
        """(result-or-None, error-or-None). A missing API or an unreadable
        cache must never take the history screen down with it."""
        fn = getattr(self.mg, "last_speedtest", None)
        if fn is None:
            return None, None
        try:
            result = fn()
        except Exception as exc:
            return None, str(exc) or exc.__class__.__name__
        return (result if isinstance(result, dict) and result else None), None

    def _speedtest_history(self):
        """(results newest first, error-or-None), at most 20.

        manage.speedtest_history() when it exists; an older manage.py
        falls back to just the cached last result, if any."""
        fn = getattr(self.mg, "speedtest_history", None)
        if fn is None:
            last, error = self._speedtest_last()
            return ([last] if last else []), error
        try:
            rows = fn()
        except Exception as exc:
            return [], str(exc) or exc.__class__.__name__
        if not isinstance(rows, (list, tuple)):
            return [], None
        return [r for r in rows if isinstance(r, dict) and r][:20], None

    def claim_speedtest(self):
        with self._speedtest_guard:
            if self._speedtest_running:
                return False
            self._speedtest_running = True
            return True

    def release_speedtest(self):
        with self._speedtest_guard:
            self._speedtest_running = False

    def do_speedtest(self, progress=None):
        """The blocking run, for the worker thread only. Called direct,
        never through _quiet(): redirect_stdout is process-wide, so
        capturing a 30-second run would swallow the whole bot's output
        and race every other handler."""
        fn = getattr(self.mg, "run_speedtest", None)
        if fn is None:
            raise RuntimeError("manage.py on this server has no Ookla "
                               "Speedtest yet — update the script first")
        result = (fn(progress=progress)
                  if progress is not None and _st_accepts_progress(fn)
                  else fn())
        if not isinstance(result, dict) or not result:
            raise RuntimeError("Speedtest finished but returned no result")
        return result

    def _speedtest_lines(self, result):
        down = _st_number(result.get("download_mbps"))
        up = _st_number(result.get("upload_mbps"))
        loss = _st_number(result.get("packet_loss"))
        lines = [
            f"⬇️ <b>{_st_mbps(down)}</b> Mbps  download",
            f"<code>{bar(math.log10(down) / 4 if down and down > 1 else 0, 16)}</code>",
            f"⬆️ <b>{_st_mbps(up)}</b> Mbps  upload",
            f"<code>{bar(math.log10(up) / 4 if up and up > 1 else 0, 16)}</code>",
            "<i>log bars · 10 · 100 · 1,000 · 10,000 Mbps</i>",
            "",
            f"🏓 Ping <b>{_st_ms(result.get('ping_ms'))} ms</b>"
            f" · jitter {_st_ms(result.get('jitter_ms'))} ms",
            "📉 Packet loss " + ("— <i>not reported</i>" if loss is None
                                 else f"<b>{loss:.2f}%</b>"),
            "",
        ]
        server = str(result.get("server_name") or "").strip()
        place = ", ".join(str(result.get(k) or "").strip()
                          for k in ("server_location", "server_country")
                          if str(result.get(k) or "").strip())
        if server or place:
            lines.append("🖥 <b>" + esc(server or "Speedtest server")
                         + "</b>" + (f" · {esc(place)}" if place else ""))
        if result.get("server_id") is not None:
            lines.append(f"    <i>server {esc(result['server_id'])}</i>")
        if str(result.get("isp") or "").strip():
            lines.append(f"🌐 ISP {esc(str(result['isp']).strip())}")
        used = []
        for label, key in (("↓", "download_bytes"), ("↑", "upload_bytes")):
            size = _st_number(result.get(key))
            if size is not None:
                used.append(f"{label} {esc(self.mg.format_bytes(size))}")
        if used:
            lines.append("📦 Data used " + " · ".join(used))
        lines.append(f"🕐 {esc(_st_time(result.get('timestamp')))}")
        url = _st_url(result.get("result_url"))
        if url:
            lines += ["", f'🔗 <a href="{html.escape(url, quote=True)}">'
                      f"{esc(url)}</a>"]
        return lines

    def speedtest_screen(self, result=None, fresh=False):
        """A clean Start screen, or the just-measured card after a run.

        Deliberately no last result here, ever: opening Speedtest is a
        blank test page until Start is tapped, and earlier tests live
        only behind History. Tapping Speedtest never burns bandwidth
        by itself."""
        available = getattr(self.mg, "run_speedtest", None) is not None
        lines = ["🚀 <b>6. Speedtest (Ookla)</b> <i>· official</i>"]
        if fresh and result:
            lines += ["<i>just measured</i>", ""]
            lines += self._speedtest_lines(result)
        else:
            result = None
            lines += ["",
                      "⬇️ <b>0</b> Mbps  download",
                      "⬆️ <b>0</b> Mbps  upload",
                      "🏓 Ping <b>— ms</b>",
                      "",
                      "<i>Ready. Start runs a fresh test on this server "
                      "— ping, download, then upload, about 30 seconds, "
                      "with live numbers. Earlier tests are in "
                      "History.</i>"]
        if not available:
            lines += ["", "🟡 manage.py on this server has no Ookla "
                          "Speedtest yet — update the script first."]
        lines += ["", f"<i>{esc(SPEEDTEST_TERMS)}</i>"]
        rows = []
        url = _st_url((result or {}).get("result_url"))
        if url:
            rows.append([{"text": "🔗 Ookla result", "url": url}])
        if available:
            rows.append([btn("🔄 Run again" if result
                             else "▶️ Start Speedtest", "speedtest|run")])
        rows.append([btn("🕘 7. Speedtest history", "speedtest|history|0")])
        return fit(lines), self._system_rows("speedtest", *rows)

    def speedtest_history_screen(self, page=0):
        """Earlier tests, newest first, ten a page (20 kept)."""
        rows, error = self._speedtest_history()
        per = 10
        pages = max(1, (len(rows) + per - 1) // per)
        page = max(0, min(int(page or 0), pages - 1))
        lines = ["🕘 <b>7. Speedtest history</b> <i>· last 20</i>",
                 f"<i>{len(rows)} test(s), newest first"
                 + (f" · page {page + 1}/{pages}" if pages > 1 else "")
                 + "</i>", ""]
        if error:
            lines.append(f"🟡 The history could not be read: {esc(error)}")
        elif not rows:
            lines.append("<i>No tests yet on this server.</i>")
        for index, result in enumerate(rows[page * per:(page + 1) * per],
                                       page * per + 1):
            server = str(result.get("server_name") or "").strip()[:80]
            place = ", ".join(
                str(result.get(k) or "").strip()[:60]
                for k in ("server_location", "server_country")
                if str(result.get(k) or "").strip())
            lines.append(f"<b>{index}. "
                         f"{esc(_st_time(result.get('timestamp')))}</b>")
            lines.append(f"⬇️ <b>{_st_mbps(result.get('download_mbps'))}</b>"
                         f" · ⬆️ <b>{_st_mbps(result.get('upload_mbps'))}</b>"
                         f" Mbps · 🏓 {_st_ms(result.get('ping_ms'))} ms")
            detail = "🖥 " + esc(server or "Speedtest server")
            if place:
                detail += f" · {esc(place)}"
            url = _st_url(result.get("result_url"))
            if url:
                detail += (f' · 🔗 <a href="'
                           f'{html.escape(url, quote=True)}">Ookla</a>')
            lines += [detail, ""]
        nav = []
        if page > 0:
            nav.append(btn("⬅️ Newer", f"speedtest|history|{page - 1}"))
        if page + 1 < pages:
            nav.append(btn("Older ➡️", f"speedtest|history|{page + 1}"))
        buttons = [nav] if nav else []
        if getattr(self.mg, "run_speedtest", None) is not None:
            buttons.append([btn("▶️ Start Speedtest", "speedtest|run")])
        buttons.append([btn("🚀 6. Speedtest (Ookla)", "speedtest")])
        return fit(lines), self._system_rows("speedtest-history",
                                             *buttons)

    def speedtest_running_screen(self):
        # No buttons on purpose: this message is edited into the result,
        # so navigating it away would have the result overwrite a menu.
        # The bot itself stays responsive — the run is in a thread.
        return ("🚀 <b>Running Ookla Speedtest…</b>\n\n"
                "⏳ About 30 seconds — ping, download, then upload "
                "(the first run also installs the CLI).\n"
                "<i>This message becomes the result. The bot stays "
                "responsive meanwhile; /menu opens a fresh panel.</i>",
                kb())

    def speedtest_live_screen(self, snapshot):
        """The live card for one progress snapshot. Same shape every
        phase -- placeholders included -- so the message edits in place
        without jumping around. No buttons, for the running screen's
        reason: this message is edited into the final result."""
        snap = _st_snapshot(snapshot) or _st_snapshot({"phase": "starting"})
        icon, label = SPEEDTEST_PHASES[snap["phase"]]
        fraction = (snap["overall"] if snap["overall"] is not None
                    else snap["progress"])
        scope = ("overall" if snap["overall"] is not None
                 else label.lower() if fraction is not None else "working")
        percent = ("—" if fraction is None
                   else f"{fraction * 100:.0f}%")
        lines = ["🚀 <b>Ookla Speedtest</b>  <i>live</i>", "",
                 f"{icon} <b>{label}</b>",
                 f"{_st_emoji_bar(fraction)}  <b>{percent}</b> "
                 f"<i>{scope}</i>", ""]
        place = ", ".join(snap[k] for k in ("server_location",
                                            "server_country") if snap[k])
        if snap["server_name"] or place:
            lines.append("🖥 <b>"
                         + esc(snap["server_name"] or "Speedtest server")
                         + "</b>" + (f" · {esc(place)}" if place else ""))
        else:
            lines.append("🖥 <i>Finding the nearest Ookla server…</i>")
        if snap["isp"]:
            lines.append(f"🌐 ISP {esc(snap['isp'])}")
        lines += [
            f"🏓 Ping <b>{_st_ms(snap['ping_ms'])} ms</b>"
            f" · jitter {_st_ms(snap['jitter_ms'])} ms",
            f"⬇️ <b>{_st_mbps(snap['download_mbps'])}</b> Mbps  download",
            f"⬆️ <b>{_st_mbps(snap['upload_mbps'])}</b> Mbps  upload",
            f"⏱ {snap['elapsed_s']:.0f}s elapsed",
            "",
            "<i>Live numbers, updated every couple of seconds — this "
            "message becomes the final result. The bot stays responsive "
            "meanwhile; /menu opens a fresh panel.</i>",
        ]
        return fit(lines), kb()

    def speedtest_error_screen(self, message):
        if _st_concurrent(message):
            body = ("⏳ <b>A Speedtest is already running</b>\n\n"
                    "One at a time — terminal, web panel and here share "
                    "the same lock. Give it about 30 seconds, then look "
                    "again: the result lands in History.")
        else:
            body = ("🟡 <b>Speedtest did not finish</b>\n\n"
                    + esc(message)
                    + "\n\n<i>No result was cached from this attempt; "
                      "the previous one, if any, is untouched.</i>")
        return body, self._system_rows(
            "speedtest", [btn("🚀 6. Speedtest (Ookla)", "speedtest")])


    # -- online / expired --------------------------------------------------

    def online_lines(self, state, proto=None):
        mg = self.mg
        lines = []
        kind = PROTOCOLS[proto][1] if proto else None
        many_ips = False
        if kind in (None, "vmess", "vless", "trojan", "shadowsocks"):
            seen = mg.parse_access_log(mg.read_access_log_tail())
            for acct in state["xray"]:
                if not mg.is_active(acct) or (kind and
                                             acct["protocol"] != kind):
                    continue
                ips = mg.online_ips(acct, seen)
                if ips:
                    many_ips = many_ips or len(ips) > 1
                    lines.append(
                        f"🟢 <b>{esc(TITLES[acct['protocol']])}</b> "
                        f"<code>{esc(acct['name'])}</code> — {len(ips)} IP(s), "
                        f"{len(mg.ip_limit_clusters(ips))} network(s) with open connections"
                        f"\n    <code>{esc(', '.join(sorted(ips)))}</code>")
        if kind in (None, "hysteria"):
            devices = mg._hysteria_devices(state)
            if devices is None and state.get("hysteria"):
                lines.append("🟡 <b>Hysteria2</b> — stats API not answering")
            for acct in state.get("hysteria", []):
                count = (devices or {}).get(acct["name"], 0)
                if count and mg.is_active(acct):
                    lines.append(f"🟢 <b>Hysteria2</b> "
                                 f"<code>{esc(acct['name'])}</code> — "
                                 f"{count} device(s)")
        if kind in (None, "ssh"):
            sessions = mg.ssh_sessions()
            if proto == "dnstt":
                # OpenSSH only: a Dropbear or OpenVPN session can
                # never be a DNSTT one. The screen says public
                # 22/2222 is included, route not separated.
                sessions = mg._openssh_sessions(sessions)
            for acct in state["ssh"]:
                mine = sessions.get(acct["name"], ())
                if mine:
                    routes = ("OpenSSH" if proto == "dnstt" else
                              ", ".join(sorted({c for _p, _s, c in mine})))
                    lines.append(f"🟢 <b>SSH</b> <code>{esc(acct['name'])}"
                                 f"</code> — {len(mine)} session(s) "
                                 f"({esc(routes)})")
            for c in (() if proto == "dnstt"
                      else mg.openvpn_clients_detailed()):
                lines.append(
                    f"🟢 <b>OpenVPN</b> <code>{esc(c['user'])}</code>"
                    f" — <code>{esc(c.get('real') or '—')}</code> "
                    f"({esc((c.get('proto') or '').upper())}, "
                    f"{esc(mg.format_bytes(int(c.get('bytes_received') or 0) + int(c.get('bytes_sent') or 0)))})")
            for row in (() if proto == "dnstt" else mg.socks_live()):
                lines.append(
                    f"🟢 <b>{esc(row.get('route','socks5').upper())}</b> <code>{esc(row['user'])}</code>"
                    f" — <code>{esc(row['ip'])}</code> "
                    f"({esc(mg.socks_row_label(row))})")
        if many_ips:
            lines += ["", f"<i>{esc(mg.CGNAT_NOTE)}.</i>"]
        return lines

    def online_screen(self, proto=None):
        state = self.state()
        title = TITLES[proto] if proto else "Online now"
        body = self.online_lines(state, proto)
        lines = [f"👥 <b>{esc(title)}</b>", ""] + (
            body or ["<i>Nobody online.</i>"])
        if proto == "dnstt":
            lines += ["", f"<i>{esc(self.mg.DNSTT_SHARED_NOTE)}.</i>"]
        back = f"p|{proto}" if proto else "menu"
        return fit(lines), kb([btn("🔄 Refresh",
                                   f"refresh|online|{proto}" if proto
                                   else "refresh|online")],
                              [btn("⬅️ Back", back)])

    def expired_screen(self, proto=None):
        mg, state = self.mg, self.state()
        today = datetime.date.today()
        pools = ([(proto, self.accounts(state, proto))] if proto else
                 [("ssh", state["ssh"])]
                 + [(a["protocol"], [a]) for a in state["xray"]]
                 + [("hysteria", state.get("hysteria", []))])
        rows = []
        for label, pool in pools:
            for acct in pool:
                expiry = datetime.date.fromisoformat(acct["expiry"])
                days = (expiry - today).days
                if days < 0:
                    rows.append(f"🔴 <b>{esc(TITLES[label])}</b> "
                                f"<code>{esc(acct['name'])}</code> — expired "
                                f"{esc(acct['expiry'])}")
                elif days <= 3:
                    rows.append(f"🟡 <b>{esc(TITLES[label])}</b> "
                                f"<code>{esc(acct['name'])}</code> — "
                                f"{days} day(s) left")
        lines = ["⏰ <b>Expired &amp; expiring</b>", ""] + (
            rows or ["<i>Nothing expired, nothing expiring within "
                     "3 days.</i>"])
        return fit(lines), kb([btn("⬅️ Back",
                                   f"p|{proto}" if proto else "menu")])

    # -- protocol menus and lists ------------------------------------------

    def proto_menu(self, proto):
        state = self.state()
        label, _kind, note = PROTOCOLS[proto]
        count = len(self.accounts(state, proto))
        lines = [f"{label.split(' ')[0]} <b>{esc(TITLES[proto])}</b>",
                 f"<i>{esc(note)}</i>", "",
                 f"👥 {count} account(s)"
                 + (" · shared SSH accounts" if proto in
                    ("dnstt", "openvpn") else "")]
        if proto == "dnstt":
            info = state.get("dnstt", {})
            lines.append("🟢 <code>" + esc(info["domain"]) + "</code>"
                         if info.get("enabled") and info.get("domain")
                         else "⚪ Not enabled yet")
        rows = []
        if proto == "dnstt":
            rows.append([btn("🛰 Setup DNSTT", "dnstt|setup")]
                        if not state.get("dnstt", {}).get("enabled")
                        else [btn("🛰 Reconfigure", "dnstt|setup"),
                              btn("🔄 Restart", "dnstt|restart")])
        rows += [
            [btn("➕ Create", f"create|{proto}"),
             btn("🎁 Trial", f"trial|{proto}")],
            [btn("🗂 Accounts", f"list|{proto}|0|show"),
             btn("👥 Check login", f"online|{proto}")],
            [btn("♻️ Renew", f"list|{proto}|0|renew"),
             btn("🗑 Delete", f"list|{proto}|0|delete")],
            [btn("📊 Set quota / limit", f"list|{proto}|0|limits"),
             btn("⏰ Expired", f"expired|{proto}")],
        ]
        if proto == "dnstt":
            rows.append([btn("📡 Status & records", "dnstt")])
            rows.append([btn(f"📏 DNSTT MTU · {self.mg.dnstt_mtu(state)}",
                             "dnstt|mtu")])
            if state.get("dnstt", {}).get("enabled"):
                rows.append([btn("⏻ Disable DNSTT", "dnstt|disable")])
        if proto == "openvpn":
            rows.append([btn("⬇️ Client files", "ovpnfiles")])
        if proto == "ssh":
            rows.append([btn(
                f"🔐 {self.mg._db_t('Dropbear version')} · "
                f"{self.mg.dropbear_choice()}", "dropbear")])
        rows.append([btn("⬅️ Main menu", "menu")])
        return fit(lines), kb(*rows)

    def _quota_lines(self, acct):
        """GB-first styled quota: headline, coloured bar, remaining.
        Unlimited keeps its ∞ and exact usage — no invented cap."""
        mg = self.mg
        headline, fraction, detail = mg._quota_display(acct)
        lines = [f"📊 <b>Quota</b>  <b>{esc(headline)}</b>"]
        if fraction is None:
            lines.append(f"♾️ <i>{esc(detail)}</i>")
        else:
            filled = mg._quota_filled(fraction, 10)
            square = ("🟥" if fraction >= 0.9
                      else "🟨" if fraction >= 0.75 else "🟩")
            lines.append(square * filled + "⬜" * (10 - filled))
            lines.append(esc(detail))
        return lines

    def _account_line(self, acct):
        mg = self.mg
        status = mg._status_text(acct)
        icon = "🟢" if status == "ACTIVE" else "🔴"
        return (f"{icon} <code>{esc(acct['name'])}</code> · expires "
                f"{esc(acct['expiry'])} · 📊 {esc(mg._quota_compact(acct))}"
                + ("" if status == "ACTIVE" else f" · {esc(status)}"))

    def list_screen(self, proto, page=0, mode="show"):
        state = self.state()
        accounts = self.accounts(state, proto)
        pages = max(1, (len(accounts) + PAGE_SIZE - 1) // PAGE_SIZE)
        page = min(max(page, 0), pages - 1)
        chunk = accounts[page * PAGE_SIZE:(page + 1) * PAGE_SIZE]
        verb = {"show": "Tap an account for its card.",
                "delete": "Tap an account to delete it.",
                "renew": "Tap an account to renew it.",
                "limits": "Tap an account to set quota / limit."}[mode]
        lines = [f"🗂 <b>{esc(TITLES[proto])} accounts</b>"
                 f" · {len(accounts)}", f"<i>{verb}</i>", ""]
        lines += [self._account_line(a) for a in chunk] or \
            ["<i>No accounts yet.</i>"]
        rows = []
        for acct in chunk:
            target = (f"del|{proto}|{acct['name']}" if mode == "delete"
                      else f"ren|{proto}|{acct['name']}" if mode == "renew"
                      else f"lim|{proto}|{acct['name']}" if mode == "limits"
                      else f"show|{proto}|{acct['name']}")
            rows.append([btn(f"👤 {acct['name']}", target)])
        nav = []
        if page:
            nav.append(btn("⬅️ Prev", f"list|{proto}|{page - 1}|{mode}"))
        if pages > 1:
            nav.append(btn(f"{page + 1}/{pages}", "noop"))
        if page + 1 < pages:
            nav.append(btn("Next ➡️", f"list|{proto}|{page + 1}|{mode}"))
        rows += [nav, [btn("➕ Create", f"create|{proto}"),
                       btn("⬅️ Back", f"p|{proto}")]]
        return fit(lines), kb(*rows)

    def all_screen(self, page=0):
        state = self.state()
        rows_all = ([("ssh", a) for a in state["ssh"]]
                    + [(a["protocol"], a) for a in state["xray"]]
                    + [("hysteria", a)
                       for a in state.get("hysteria", [])])
        pages = max(1, (len(rows_all) + PAGE_SIZE - 1) // PAGE_SIZE)
        page = min(max(page, 0), pages - 1)
        chunk = rows_all[page * PAGE_SIZE:(page + 1) * PAGE_SIZE]
        lines = [f"🗂 <b>All accounts</b> · {len(rows_all)}",
                 "<i>DNSTT/OpenVPN share SSH. Tap for the card.</i>", ""]
        lines += [f"<b>{esc(TITLES[p])}</b> " + self._account_line(a)
                  for p, a in chunk] or ["<i>No accounts yet.</i>"]
        rows = [[btn(f"{TITLES[p]} · {a['name']}", f"show|{p}|{a['name']}")]
                for p, a in chunk]
        nav = []
        if page:
            nav.append(btn("⬅️ Prev", f"all|{page - 1}"))
        if pages > 1:
            nav.append(btn(f"{page + 1}/{pages}", "noop"))
        if page + 1 < pages:
            nav.append(btn("Next ➡️", f"all|{page + 1}"))
        rows += [nav, [btn("⬅️ Main menu", "menu")]]
        return fit(lines), kb(*rows)

    # -- cards ---------------------------------------------------------------

    def card(self, proto, acct, state=None, password=None, created=False,
             notices=None, updated=False):
        mg = self.mg
        state = state or self.state()
        domain = state["domain"]
        limit = acct.get("ip_limit") or "unlimited"
        lines = [f"{PROTOCOLS[proto][0].split(' ')[0]} "
                 f"<b>{esc(TITLES[proto])} account"
                 + (" created" if created else "") + "</b>", "",
                 f"👤 <b>{esc(acct['name'])}</b>"]
        if notices:
            lines[1:1] = [""] + list(notices)
        links = []
        if proto in ("ssh", "openvpn", "dnstt"):
            lines.append("🔑 <b>Password:</b> " + (f"<code>{esc(password)}</code>"
                         if password else "<i>not stored</i>"))
        if proto == "dnstt":
            info = state.get("dnstt", {})
            lines += [
                "📡 <b>Nameserver:</b>",
                f"<code>{esc(info.get('domain') or 'not set up')}</code>",
                "🔐 <b>Public key:</b>",
                f"<code>{esc(mg._dnstt_pubkey() or 'not set up')}</code>",
                "🌍 <b>Resolver:</b> carrier / public DNS",
            ]
            if not info.get("enabled"):
                lines.append("🟡 DNSTT is not enabled on this server yet.")
        elif proto in ("ssh", "openvpn"):
            lines += [
                f"🌐 <code>{esc(domain)}</code>",
                f"🖥 <code>{esc(mg.server_ipv4() or '—')}</code>",
                "",
                "<b>— Ports —</b>",
                "<b>SSH:</b> <code>22 · 2222 · 2223</code>",
                "<b>Dropbear:</b> <code>109 · 143</code>",
                "<b>SSL:</b> <code>445 · 777</code>",
                "<b>WS TLS:</b> <code>443 · 8443 · 2096 · 2087</code>",
                "<b>WS plain:</b> <code>80 · 8080 · 8880</code>",
                "<b>OpenVPN:</b> <code>1194 TCP+UDP</code>",
                "↳ <code>443 TLS · 80 plain</code>",
                "<b>SOCKS5:</b> <code>1080 TCP+UDP</code>",
                "<b>SOCKS4:</b> <code>1081</code>",
                "<b>HTTP proxy:</b> <code>3128</code>",
                "<b>UDP gateway:</b> <code>7100 · 7200 · 7300</code>",
            ]
        elif proto == "hysteria":
            lines += [
                f"🔑 <b>Password:</b> <code>{esc(acct['secret'])}</code>",
                "🧾 <b>Auth (apps):</b>",
                f"<code>{esc(acct['name'])}:{esc(acct['secret'])}</code>",
                f"🌐 <code>{esc(domain)}</code>",
                "",
                "<b>— Ports —</b>",
                "<b>UDP:</b> <code>53 · 443</code>",
                "<b>Hopping:</b> <code>20000-30000</code>",
                "✨ <b>SNI:</b> any · <b>Insecure:</b> ON",
            ]
            links = mg.links_for(state, acct)
        else:
            secret_label = ("UUID" if proto in ("vmess", "vless")
                            else "Password")
            spec = mg.PROTOCOLS[proto]
            lines += [
                f"🔑 <b>{secret_label}:</b> <code>{esc(acct['secret'])}</code>",
                f"🌐 <code>{esc(domain)}</code>",
                f"🛣 <b>WS path:</b> <code>{esc(spec['path'])}</code>",
                "",
                "<b>— Ports —</b>",
                "<b>WS TLS:</b> <code>443 · 8443 · 2096 · 2087</code>",
                "<b>WS plain:</b> <code>80 · 8080 · 8880</code>",
            ]
            if spec.get("grpc_service"):
                lines.append("<b>gRPC:</b> <code>443 TLS · 80 · 2053 TLS</code>")
                lines.append(f"↳ <code>{esc(spec['grpc_service'])}</code>")
            if proto == "shadowsocks":
                lines.append("<b>Direct:</b> <code>8388 TCP+UDP</code>")
                lines.append(f"<b>Method:</b> <code>{esc(mg.SS_METHOD)}</code>")
            links = mg.links_for(state, acct)
        lines += [
            "",
            f"👥 <b>{esc(LIMIT_LABEL.get(proto, 'IP limit').capitalize())}:</b> "
            f"{esc(limit)}",
            f"⏰ <b>Expires:</b> {esc(mg._expiry_text(acct))}",
        ]
        if proto in QUOTA_PROTOS:
            lines += self._quota_lines(acct)
        lines.append(f"📌 <b>Status:</b> {esc(mg._status_text(acct))}")
        if updated:
            lines.append(f"🕐 Updated {datetime.datetime.now():%H:%M:%S}")
        for label, link in links:
            lines += ["", f"<b>{esc(label)}</b>", f"<code>{esc(link)}</code>"]
        name = acct["name"]
        rows = []
        if proto == "dnstt" and not state.get("dnstt", {}).get("enabled"):
            rows.append([btn("🛰 Setup DNSTT", "dnstt|setup")])
        if proto in ("ssh", "openvpn"):
            rows.append([btn('🧩 Payloads',
                             f"payloads|{proto}|{name}"),
                         btn('📄 .ovpn files',
                             f"ovpnmenu|{proto}|{name}")])
        rows.append([btn("🔄 Refresh", f"ref|{proto}|{name}"),
                     btn("📊 Quota / limit", f"lim|{proto}|{name}")])
        rows.append([btn("👥 Check login", f"login|{proto}|{name}")])
        if acct.get("disabled"):
            rows.append([btn("🔓 Unlock", f"unl|{proto}|{name}"),
                         btn("♻️ Renew", f"ren|{proto}|{name}")])
            rows.append([btn("🧹 Unlock + reset usage",
                             f"unr|{proto}|{name}")])
        else:
            rows.append([btn("♻️ Renew", f"ren|{proto}|{name}"),
                         btn("🔒 Lock", f"lok|{proto}|{name}")])
        rows += [[btn("🗑 Delete", f"del|{proto}|{name}"),
                 btn("🗂 Accounts", f"list|{proto}|0|show")],
                [btn("⬅️ Back", f"p|{proto}")]]
        return fit(lines), kb(*rows)

    def login_screen(self, proto, name):
        mg, state = self.mg, self.state()
        acct = mg.find_account(state, PROTOCOLS[proto][1], name)
        info = mg.account_login(
            state, "dnstt" if proto == "dnstt" else PROTOCOLS[proto][1],
            acct)
        lines = [f"👥 <b>Check login · {esc(TITLES[proto])}</b>", "",
                 f"👤 <code>{esc(name)}</code> · "
                 f"<b>{esc(mg._status_text(acct))}</b>", ""]
        if info["online"] is None:
            lines.append("🟡 <b>Unknown</b>")
        elif not info["online"]:
            lines.append("⚪ <b>Offline</b> — no live login right now.")
        else:
            lines.append("🟢 <b>Online</b>")
        if info["ips"]:
            lines.append(f"🌐 {len(info['ips'])} IP(s), "
                         f"{len(info['networks'])} network(s) with open "
                         "connections")
            for net, addrs in info["networks"].items():
                lines.append(f"  <b>{esc(net)}</b>\n    "
                             f"<code>{esc(', '.join(addrs))}</code>")
        if info["sessions"]:
            # 🔐 is OpenSSH here; 💧 is Dropbear's icon, and DNSTT
            # is OpenSSH, not Dropbear.
            icon = "🔐" if proto == "dnstt" else "💧"
            lines.append(f"{icon} {info['sessions']} SSH session(s)"
                         + (f" ({esc(', '.join(info['routes']))})"
                            if info["routes"] else ""))
        for c in info["openvpn"]:
            lines.append(
                f"🛡 OpenVPN {esc(c.get('proto', '').upper())} "
                f"— <code>{esc(c.get('real', ''))}</code> "
                f"({esc(mg.format_bytes(int(c.get('bytes_received') or 0) + int(c.get('bytes_sent') or 0)))})")
        for row in info.get("socks", []):
            lines.append(
                f"🧦 {esc(row.get('route','socks5').upper())} — <code>{esc(row['ip'])}</code> "
                f"({esc(mg.socks_row_label(row))})")
        if info["devices"] is not None:
            lines.append(f"📱 {info['devices']} device(s)")
        if info["last_activity"]:
            lines.append(f"🕐 Last activity {esc(info['last_activity'])}")
        if info["note"]:
            lines += ["", f"<i>{esc(info['note'])}.</i>"]
        return fit(lines), kb(
            [btn("🔄 Refresh", f"refresh|login|{proto}|{name}")],
            [btn("⬅️ Back to account", f"show|{proto}|{name}")])

    def show_screen(self, proto, name, notices=None, state=None,
                    updated=False):
        state = state or self.state()
        acct = self.mg.find_account(state, PROTOCOLS[proto][1], name)
        return self.card(proto, acct, state, notices=notices,
                         updated=updated)

    def do_refresh(self, proto, name):
        # Sample first (SSH sockets / the locked enforce run, exactly
        # what the timers do, so nothing counts twice), then re-read.
        try:
            state = self.mg.refresh_usage(PROTOCOLS[proto][1])
        except Exception:
            state = self.state()   # a dead daemon still shows last state
        self.toast = "Quota refreshed"
        return self.show_screen(proto, name, state=state, updated=True)

    def do_unlock(self, proto, name, reset_usage=False):
        state = self.state()
        _acct, text = self._capture(self.mg.unlock, state,
                                    PROTOCOLS[proto][1], name,
                                    reset_usage=reset_usage)
        note = "✅ Unlocked" + (" · usage reset" if reset_usage else "")
        return self.show_screen(proto, name,
                                notices=[note] + self._notices(text))

    def lock_confirm(self, proto, name):
        return (f"🔒 <b>Lock {esc(TITLES[proto])} account?</b>\n\n"
                f"<code>{esc(name)}</code>\n"
                "<i>Live sessions drop now. Unlock brings it back.</i>",
                kb([btn("🔒 Yes, lock", f"lokyes|{proto}|{name}")],
                   [btn("⬅️ Cancel", f"show|{proto}|{name}")]))

    def do_lock(self, proto, name):
        self._quiet(self.mg.lock, self.state(), PROTOCOLS[proto][1], name)
        return self.show_screen(proto, name, notices=["🔒 Locked"])

    def _dnstt_proposed(self, state):
        info = state.get("dnstt", {})
        return (info.get("domain") or f"t.{state['domain']}",
                info.get("tns") or f"tns.{state['domain']}")

    def dnstt_screen(self, notice=None):
        mg, state = self.mg, self.state()
        info = state.get("dnstt", {})
        enabled = bool(info.get("enabled"))
        domain, tns = self._dnstt_proposed(state)
        ip = mg._mux_ipv4() or mg.server_ipv4() or "this server IPv4"
        lines = ["📡 <b>DNSTT</b>"]
        if notice:
            lines += ["", notice]
        lines += [
            "",
            ("🟢 Enabled" if enabled else "⚪ Not enabled yet"),
            f"📡 Nameserver (for the app) <code>{esc(domain)}</code>",
            f"🔐 Public key <code>{esc(mg._dnstt_pubkey() or 'not set up yet')}</code>",
            "🔐 Upstream <code>OpenSSH 127.0.0.1:2223</code>",
            f"📏 DNSTT MTU <code>{mg.dnstt_mtu(state)}</code>",
            "",
            "<b>DNS records to add</b>",
            f"A <code>{esc(tns)}</code> → <code>{esc(ip)}</code>",
            f"NS <code>{esc(domain)}</code> → <code>{esc(tns)}</code>",
            "<i>Grey-cloud / DNS-only if your provider has a proxy "
            "toggle. No AAAA for either name, and nothing else under "
            f"{esc(domain)}. In the app use the nameserver above, not "
            "the tns. record.</i>",
        ]
        if enabled:
            lines.append("<i>It answers nothing until those records "
                         "exist and have propagated.</i>")
            rows = [[btn("🛰 Reconfigure", "dnstt|setup"),
                     btn("🔄 Restart", "dnstt|restart")],
                    [btn(f"📏 DNSTT MTU · {mg.dnstt_mtu(state)}",
                         "dnstt|mtu")],
                    [btn("⏻ Disable DNSTT", "dnstt|disable")],
                    [btn("⬅️ DNSTT", "p|dnstt")]]
        else:
            rows = [[btn("🛰 Setup DNSTT", "dnstt|setup")],
                    [btn(f"📏 DNSTT MTU · {mg.dnstt_mtu(state)}",
                         "dnstt|mtu")],
                    [btn("⬅️ DNSTT", "p|dnstt")]]
        return fit(lines), kb(*rows)

    def dnstt_mtu_screen(self, notice=None):
        mg, state = self.mg, self.state()
        current = mg.dnstt_mtu(state)
        lines = ["📏 <b>DNSTT MTU</b>"]
        if notice:
            lines += ["", notice]
        lines += ["", f"DNSTT MTU: <code>{current}</code>", "",
                  f"<i>{esc(mg.DNSTT_MTU_NOTE)}</i>"]
        rows = [[btn(("✅ " if mtu == current else "") + label,
                     f"dnstt|mtu|{mtu}")]
                for mtu, label in mg.DNSTT_MTU_OPTIONS]
        rows.append([btn("⬅️ DNSTT", "p|dnstt")])
        return fit(lines), kb(*rows)

    def do_dnstt_mtu(self, value):
        _result, text = self._capture(self.mg.dnstt, self.state(),
                                      "mtu", mtu=value)
        return self.dnstt_mtu_screen("✅ " + esc(text.strip()))


    def dropbear_screen(self, notice=None, group=None):
        mg = self.mg
        status = mg.dropbear_status()
        groups = dict(mg.dropbear_groups())
        heading = {"older": "Older versions",
                   "newer": "Newer versions"}.get(group)
        lines = [f"🔐 <b>{esc(mg._db_t('Dropbear version'))}</b>", ""]
        if notice:
            lines += [notice, ""]
        lines += [
            mg._db_t("Current: {p0} (running {p1}; system package {p2})",
                     p0=f"<code>{esc(status['choice'])}</code>",
                     p1=f"<code>{esc(status['running'] or '?')}</code>",
                     p2=f"<code>{esc(status['system'] or '?')}</code>"),
            "", f"⚠️ {esc(mg._db_t(mg.DROPBEAR_OLD_WARNING))}"]
        if status.get("fallback_from"):
            lines += ["", "⚠️ " + esc(mg._db_t(
                "Dropbear fallback: {p0} failed, {p1} is running "
                "instead", p0=status["fallback_from"],
                p1=status["choice"]))]
        if heading:
            lines += ["", f"<b>{esc(mg._db_t(heading))}</b>"]
            rows = [[btn(("✅ " if status["choice"] == version else "")
                          + version
                          + (f" · {mg._db_t('default')}"
                             if version == mg.DROPBEAR_DEFAULT_CHOICE
                             else ""),
                          f"dropbear|{version}")]
                    for version in groups[heading]]
            rows.append([btn(f"⬅️ {mg._db_t('Back')}", "dropbear")])
        else:
            default = mg.DROPBEAR_DEFAULT_CHOICE
            rows = [
                [btn(("✅ " if status["choice"] == "latest" else "")
                     + mg._db_t("Latest (system)"),
                     "dropbear|latest")],
                [btn(("✅ " if status["choice"] == default else "")
                     + f"{default} · {mg._db_t('default')}",
                     f"dropbear|{default}")],
                [btn(f"{mg._db_t('Older versions')} ›",
                     "dropbear|older")],
                [btn(f"{mg._db_t('Newer versions')} ›",
                     "dropbear|newer")],
                [btn("⬅️ SSH", "p|ssh")],
            ]
        return fit(lines), kb(*rows)


    def do_dropbear(self, choice):
        record = self.mg.start_dropbear_job(choice, surface="telegram")
        return self.dropbear_screen(
            "⏳ " + esc(self.mg._db_t(
                "Switching Dropbear to {p0} in the background; "
                "tap Dropbear version again to check (job {p1})",
                p0=choice, p1=record["id"])))

    def dnstt_setup_screen(self, error=None):
        state = self.state()
        enabled = bool(state.get("dnstt", {}).get("enabled"))
        domain, tns = self._dnstt_proposed(state)
        lines = ["🛰 <b>" + ("Reconfigure DNSTT" if enabled
                              else "Setup DNSTT") + "</b>", ""]
        if error:
            lines += [f"🟡 {esc(error)}", ""]
        lines += [
            "Proposed names:",
            f"📡 Delegated domain <code>{esc(domain)}</code>",
            f"🌐 Nameserver name <code>{esc(tns)}</code>",
            "",
            "<i>Setup generates the key (an existing key is kept), "
            "starts DNSTT behind the UDP 53 multiplexer and shows the "
            "public key plus the exact A/NS records to add.</i>",
        ]
        return fit(lines), kb(
            [btn("✅ Use defaults", "dnstt|defaults")],
            [btn("⌨️ Type custom domains", "dnstt|custom")],
            [btn("✖️ Cancel", "p|dnstt")])

    def dnstt_setup_prompt(self):
        return ("🛰 <b>DNSTT is not enabled yet</b>\n\n"
                "Set it up first — that generates the key and shows "
                "the nameserver and DNS records. Accounts are ordinary "
                "SSH accounts, so nothing is lost by doing this now.",
                kb([btn("🛰 Setup DNSTT", "dnstt|setup")],
                   [btn("⬅️ DNSTT", "p|dnstt")]))

    def do_dnstt_setup(self, ns=None, tns=None):
        state = self.state()
        if ns is None:
            ns, tns = self._dnstt_proposed(state)
        # manage.py's own setup: same validation, key handling, units
        # and active check as the terminal menu. Errors come back as
        # plain ManageError text for the error screen.
        self._quiet(self.mg.dnstt, state, "setup", ns=ns, tns=tns)
        return self.dnstt_screen(
            "✅ <b>DNSTT is up.</b> Add the two records below, then use "
            "the nameserver and public key in your app.")

    def do_dnstt_restart(self):
        self._quiet(self.mg.dnstt, self.state(), "restart")
        return self.dnstt_screen("✅ DNSTT and the UDP 53 multiplexer "
                                 "restarted.")

    def dnstt_disable_confirm(self):
        return ("⏻ <b>Disable DNSTT?</b>\n\n"
                "The DNS tunnel stops and the multiplexer zone is "
                "cleared. Hysteria2 on UDP 53 keeps working, and the "
                "key is kept, so setup again reuses the same public key.",
                kb([btn("⏻ Yes, disable", "dnstt|disableyes")],
                   [btn("⬅️ Cancel", "p|dnstt")]))

    def do_dnstt_disable(self):
        self._quiet(self.mg.dnstt, self.state(), "disable")
        return self.dnstt_screen("✅ DNSTT disabled. Key kept.")

    def banner_screen(self, notice=None):
        enabled, text = self.mg.read_banner()
        lines = ["📜 <b>Banner Message</b>",
                 "<i>Shown by SSH apps when a user connects.</i>"]
        if notice:
            lines += ["", notice]
        # The stored banner is HTML for tunnel apps; show the plain text
        # here (escaped, so its tags can never break Telegram's parser).
        lines += ["", "🟢 Enabled" if enabled else "⚪ Disabled",
                  "<i>Colours show in SSH tunnel apps.</i>",
                  "", f"<pre>{esc(self.mg.banner_plain(text).rstrip())}</pre>"]
        rows = [[btn("⌨️ Edit banner", "banner|edit")],
                [btn("♻️ Reset to default", "banner|reset")],
                [btn("⏻ Disable" if enabled else "✅ Enable",
                     "banner|disable" if enabled else "banner|enable")],
                [btn("⬅️ Main menu", "menu")]]
        return fit(lines), kb(*rows)

    def banner_confirm(self, action):
        label = (f"reset it to the {self.mg.DISPLAY_NAME} default"
                 if action == "reset" else "disable it (text is kept)")
        return (f"📜 <b>Banner Message</b>\n\nReally {label}?",
                kb([btn("✅ Yes", f"banner|{action}yes")],
                   [btn("⬅️ Cancel", "banner")]))

    def do_banner(self, action, text=None):
        self._quiet(self.mg.banner_action, action, text)
        notices = {"set": "✅ <b>Banner updated.</b> New SSH connections "
                          "see it at once.",
                   "reset": "✅ <b>Default banner restored.</b>",
                   "enable": "✅ <b>Banner enabled.</b>",
                   "disable": "✅ <b>Banner disabled.</b> Text kept."}
        return self.banner_screen(notices[action])

    def auto_reboot_screen(self, notice=None):
        # manage.py's status whole: stored interval, the VPS default
        # timezone, and systemd's real next run with its countdown.
        status = self.mg.auto_reboot_status()
        lines = ["🔁 <b>Auto Reboot</b>"]
        if notice:
            lines += ["", notice]
        lines += [
            "",
            ("🟢 <b>" + esc(status["interval_label"]) + "</b>"
             if status["enabled"] else "⚪ <b>Off</b>"),
            f"🌍 Timezone <b>{esc(status['timezone'])}</b> "
            "<i>(VPS default)</i>",
            f"🕐 Server time {esc(status['now_display'])}",
            "⏭ Next reboot " + (
                f"<b>{esc(status['next_reboot_display'])}</b> "
                f"(in {esc(status['countdown'])})"
                if status["next_reboot_display"] else "—"),
            "",
            "<i>Counted from when the timer starts, then from each "
            "boot — not a fixed clock time. A manual reboot resets "
            "it.</i>",
        ]
        if status["warning"]:
            lines += ["", f"🟡 {esc(status['warning'])}"]
        buttons = [btn(("✅ " if option["value"] == status["interval"]
                        else "")
                       + (option["label"][6:] if option["label"].startswith("Every ") else option["label"]),
                       f"autoreboot|set|{option['value']}")
                   for option in status["options"]]
        rows = [buttons[:2], buttons[2:]]
        if status["enabled"]:
            rows.append([btn("⏻ Disable auto reboot", "autoreboot|off")])
        rows += [[btn("🔄 Refresh", "refresh|autoreboot")],
                 [btn("⬅️ Main menu", "menu")]]
        return fit(lines), kb(*rows)

    def auto_reboot_confirm(self, interval):
        if interval is None:
            return ("🔁 <b>Auto Reboot</b>\n\nDisable auto reboot?\n"
                    "<i>The VPS will stay up until you reboot it "
                    "yourself.</i>",
                    kb([btn("⏻ Yes, disable", "autoreboot|offyes")],
                       [btn("⬅️ Cancel", "autoreboot")]))
        options = {option["value"]: option
                   for option in self.mg.auto_reboot_status()["options"]}
        if interval not in options:
            raise ValueError("that button is out of date — tap /menu")
        label = options[interval]["label"]
        return (f"🔁 <b>Auto Reboot</b>\n\n"
                f"Reboot the VPS <b>{esc(label.lower())}</b>?\n\n"
                "<i>The first reboot is one full interval from now, "
                "then one interval after each boot. Connected users "
                "are dropped at every reboot.</i>",
                kb([btn("✅ Yes, enable", f"autoreboot|yes|{interval}")],
                   [btn("⬅️ Cancel", "autoreboot")]))

    def do_auto_reboot(self, interval):
        status = self.mg.auto_reboot_set(interval)
        notice = (f"✅ <b>Auto reboot: {esc(status['interval_label'])}."
                  "</b>" if status["enabled"]
                  else "✅ <b>Auto reboot disabled.</b>")
        return self.auto_reboot_screen(notice)

    # -- OpenVPN .ovpn documents --------------------------------------
    # Files are sent as Telegram documents, never as download URLs:
    # the token URL stays off Telegram entirely.

    _OVPN_FILES = {"udp": "client-udp.ovpn", "tcp": "client-tcp.ovpn",
                   "443": "client-443.ovpn", "80": "client-80.ovpn"}

    def _ovpn_file_rows(self):
        return [[btn("📄 UDP .ovpn", "ovpnfile|udp"),
                 btn("📄 TCP .ovpn", "ovpnfile|tcp")],
                [btn("📄 443 .ovpn", "ovpnfile|443"),
                 btn("📄 80 .ovpn", "ovpnfile|80")]]

    def ovpn_document(self, kind):
        """(filename, bytes, caption) for one .ovpn profile."""
        filename = self._OVPN_FILES.get(str(kind))
        if not filename:
            raise ValueError("that button is out of date — tap /menu")
        state = self.state()
        self._quiet(self.mg.ensure_openvpn_client_files, state)
        path = os.path.join(self.mg.ETC_DIR, "clients", filename)
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            raise ValueError("that .ovpn file is not available yet")
        caption = (f"🛡 <b>{esc(filename)}</b>\n"
                   "⏳ <i>Auto-deletes in 2 minutes.</i>")
        return filename, data, caption

    def payloads_screen(self, proto, name):
        """Payload picker: the card stays clean, each payload is
        sent as its own copyable message when tapped."""
        lines = ["🧩 <b>Payloads</b>", "",
                 "<i>Tap one — it is sent as a copyable message.</i>"]
        rows = [[btn("✨ SSH-WS 443", "payload|ssh443"),
                 btn("✨ SSH-WS 80", "payload|ssh80")],
                [btn("🧩 SSH any-payload", "payload|sshany")],
                [btn("🛡 OpenVPN 443", "payload|ovpn443"),
                 btn("🛡 OpenVPN 80", "payload|ovpn80")],
                [btn("⬅️ Back", f"show|{proto}|{name}")]]
        return fit(lines), kb(*rows)

    def payload_message(self, kind):
        """One short message: label + payload alone in <code>."""
        domain = self.state()["domain"]
        mg = self.mg
        items = {
            "ssh443": ("✨ SSH-WS 443 payload (TLS ON)",
                       mg.ssh_ws_payload(domain)),
            "ssh80": ("✨ SSH-WS 80 payload (TLS OFF / plain)",
                      mg.ssh_ws_payload(domain)),
            "sshany": ("🧩 SSH any-payload (443 TLS / 80 plain)",
                       mg.ssh_any_payload(domain)),
            "ovpn443": ("🛡 OpenVPN 443 payload (TLS ON)",
                        mg.openvpn_payload(domain, 443)),
            "ovpn80": ("🛡 OpenVPN 80 payload (TLS OFF / plain)",
                       mg.openvpn_payload(domain, 80)),
        }
        if kind not in items:
            raise ValueError("that button is out of date — tap /menu")
        label, payload = items[kind]
        return (f"{label}\n<code>{esc(payload)}</code>\n"
                + "⏳ <i>Auto-deletes in 2 minutes.</i>")

    def ovpn_files_screen(self, proto=None, name=None):
        state = self.state()
        self._quiet(self.mg.ensure_openvpn_client_files, state)
        lines = ["🛡 <b>OpenVPN client files</b>", "",
                 "📄 <i>Tap a .ovpn button below — the file is sent here.</i>"]
        rows = self._ovpn_file_rows()
        rows.append([btn("⬅️ Back",
                         f"show|{proto}|{name}"
                         if proto and name else "p|openvpn")])
        return fit(lines), kb(*rows)

    def backup_screen(self, tool_id=None):
        # tool_id is set only by Uninstall's Backup first: that visit
        # keeps its exact group for Back, on the confirmation and on
        # the result alike. The main menu's Backup is unchanged.
        text = ("💾 <b>Backup</b>\n\nMake a dated backup on the server?\n"
                "<i>Only the path comes back — the file holds secrets "
                "and is never sent.</i>")
        if tool_id:
            return text, self._system_rows(
                tool_id, [btn("✅ Back up now",
                              f"backup|{tool_id}-go")])
        return text, kb([btn("✅ Back up now", "backup|go")],
                        [btn("⬅️ Main menu", "menu")])

    def do_backup(self, tool_id=None):
        path = self._quiet(self.mg.auto_backup, self.state())
        text = f"✅ <b>Backup done</b>\n\n<code>{esc(path)}</code>"
        if tool_id:
            return text, self._system_rows(tool_id)
        return text, kb([btn("⬅️ Main menu", "menu")])

    # -- mutations -----------------------------------------------------------

    def create_account(self, proto, data):
        mg, state = self.mg, self.state()
        kind = PROTOCOLS[proto][1]
        if kind == "ssh":
            acct = self._quiet(
                mg.add_ssh, state, data["name"], data["days"],
                data.get("password"), data.get("limit", 0),
                presentation="dnstt" if proto == "dnstt" else "ssh",
                quota_gb=data.get("quota", 0))
        elif kind == "hysteria":
            acct = self._quiet(mg.add_hysteria, state, data["name"],
                               data["days"], data.get("quota", 0),
                               data.get("limit", 0),
                               password=data.get("password"))
        else:
            acct = self._quiet(mg.add_xray, state, kind, data["name"],
                               data["days"], data.get("quota", 0),
                               data.get("limit", 0),
                               password=data.get("password"))
        return self.card(proto, acct, state, data.get("password"),
                         created=True)

    def trial_account(self, proto, days=1, quota=0):
        state = self.state()
        if proto == "dnstt" and not state.get("dnstt", {}).get("enabled"):
            return self.dnstt_setup_prompt()
        existing = {a["name"] for a in self.accounts(state, proto)}
        for _ in range(50):
            name = "trial-" + secrets.token_hex(3)
            if name not in existing:
                break
        password = None
        if proto in PASSWORD_PROTOS:
            alphabet = string.ascii_letters + string.digits
            password = "".join(secrets.choice(alphabet) for _ in range(16))
        return self.create_account(proto, {"name": name, "days": days,
                                           "password": password,
                                           "quota": quota, "limit": 0})

    def delete_confirm(self, proto, name):
        return (f"🗑 <b>Delete {esc(TITLES[proto])} account?</b>\n\n"
                f"<code>{esc(name)}</code>\n"
                + ("<i>This is an SSH account — SSH, DNSTT and OpenVPN "
                   "all lose it.</i>\n" if PROTOCOLS[proto][1] == "ssh"
                   else "")
                + "This cannot be undone.",
                kb([btn("🗑 Yes, delete", f"delyes|{proto}|{name}")],
                   [btn("⬅️ Cancel", f"p|{proto}")]))

    def do_delete(self, proto, name):
        self._quiet(self.mg.delete, self.state(), PROTOCOLS[proto][1], name)
        return (f"✅ Deleted <b>{esc(TITLES[proto])}</b> "
                f"<code>{esc(name)}</code>",
                kb([btn("🗂 Accounts", f"list|{proto}|0|show")],
                   [btn("⬅️ Back", f"p|{proto}")]))

    def do_renew(self, proto, name, days):
        state = self.state()
        acct, text = self._capture(self.mg.renew, state,
                                   PROTOCOLS[proto][1], name, days)
        return self.card(proto, acct, state, notices=self._notices(text))

    # -- conversational flows ------------------------------------------------

    def create_steps(self, proto):
        steps = [("name", "👤 Username?\n<i>Lowercase letters, digits, "
                  "- or _ (2–31 chars)</i>")]
        if proto in PASSWORD_PROTOS:
            steps.append(("password", "🔑 Password of your choice?\n"
                          "<i>Your message is deleted after you send it.</i>"))
        steps.append(("days", "📅 How many days?\n<i>e.g. 30</i>"))
        if proto in QUOTA_PROTOS:
            steps.append(("quota", QUOTA_PROMPT))
        label = LIMIT_LABEL.get(proto, "IP limit")
        steps.append(("limit", f"👥 {label.capitalize()}?\n"
                      "<i>0 = unlimited</i>"))
        return steps

    def start_flow(self, flow):
        return flow, self.flow_screen(flow)

    def flow_screen(self, flow, error=None):
        if flow["type"] == "system":
            return self._system_flow_screen(flow, error)
        if flow["type"] == "dropbear":
            choice = flow["data"]["choice"]
            lines = [f"🔐 <b>{esc(self.mg._db_t('Dropbear version'))}"
                     "</b>", ""]
            if error:
                lines += [f"🟡 {esc(error)}", ""]
            if choice != "latest":
                lines += ["⚠️ " + esc(self.mg._db_t(
                    self.mg.DROPBEAR_OLD_WARNING)), ""]
            lines.append(esc(self.mg._db_t(
                "Type RUN to switch Dropbear to {p0}", p0=choice)))
            return fit(lines), kb([btn("✖️ Cancel", "cancel")])
        if flow["type"] == "banner_edit":
            lines = ["📜 <b>Edit banner</b>", ""]
            if error:
                lines += [f"🟡 {esc(error)}", ""]
            lines.append("Send the whole new banner as one message.\n"
                         "<i>Tunnel apps render HTML: end each line with "
                         "&lt;br&gt;, colour with &lt;font color=\"#00E5FF\"&gt;, "
                         "bold with &lt;b&gt;. 4096 bytes max.</i>")
            return fit(lines), kb([btn("✖️ Cancel", "cancel")])
        proto = flow["proto"]
        if flow["type"] in ("limits", "trial"):
            if flow["type"] == "trial":
                prompt = QUOTA_PROMPT
                title = f"🎁 <b>{esc(TITLES[proto])} trial</b>"
            else:
                label = LIMIT_LABEL.get(proto, "IP limit")
                prompt = (QUOTA_PROMPT
                          if flow["step"] == 0 else
                          f"👥 {label.capitalize()}?\n<i>0 = unlimited</i>")
                title = (f"📊 <b>Set quota / limit</b> · "
                         f"<code>{esc(flow['name'])}</code>"
                         f" · step {flow['step'] + 1}/2")
            lines = [title, ""]
            if error:
                lines += [f"🟡 {esc(error)}", ""]
            lines.append(prompt)
            return fit(lines), kb([btn("✖️ Cancel", "cancel")])
        if flow["type"] == "dnstt_setup":
            domain, tns = self._dnstt_proposed(self.state())
            prompt = (
                "📡 Delegated domain?\n"
                f"<i>The zone clients query, e.g. <code>{esc(domain)}</code></i>"
                if flow["step"] == 0 else
                "🌐 Nameserver name?\n"
                f"<i>The A record name, outside that zone, e.g. "
                f"<code>{esc(tns)}</code></i>")
            lines = [f"🛰 <b>Setup DNSTT</b> · step {flow['step'] + 1}/2",
                     ""]
            if error:
                lines += [f"🟡 {esc(error)}", ""]
            lines.append(prompt)
            return fit(lines), kb([btn("✖️ Cancel", "cancel")])
        if flow["type"] == "renew":
            prompt = (f"♻️ Renew <code>{esc(flow['name'])}</code>\n\n"
                      "📅 Extra days?\n<i>e.g. 30</i>")
            steps_total = 1
        else:
            steps = self.create_steps(proto)
            steps_total = len(steps)
            prompt = steps[flow["step"]][1]
        lines = [f"{PROTOCOLS[proto][0].split(' ')[0]} "
                 f"<b>{esc(TITLES[proto])}</b>"
                 + (f" · step {flow['step'] + 1}/{steps_total}"
                    if flow["type"] == "create" else ""), ""]
        if error:
            lines += [f"🟡 {esc(error)}", ""]
        lines.append(prompt)
        return fit(lines), kb([btn("✖️ Cancel", "cancel")])

    def advance_flow(self, flow, text):
        """(screen, finished). Validation errors re-ask the same step."""
        raw = text or ""
        text = raw.strip()
        if flow["type"] == "system":
            return self._advance_system_flow(flow, text)
        if flow["type"] == "dropbear":
            if text != "RUN":
                return self.flow_screen(
                    flow, self.mg._db_t("Not switched")), False
            return self.do_dropbear(flow["data"]["choice"]), True
        if flow["type"] == "banner_edit":
            try:
                return self.do_banner("set", raw.strip() + "\n"), True
            except Exception as exc:
                return self.flow_screen(flow, str(exc)), False
        proto = flow["proto"]
        if flow["type"] == "trial":
            try:
                quota = _number(text, "quota GB", integer=False)
            except Exception as exc:
                return self.flow_screen(flow, str(exc)), False
            return self.trial_account(proto, flow["days"], quota), True
        if flow["type"] == "limits":
            try:
                if flow["step"] == 0:
                    flow["data"]["quota"] = _number(
                        text, "quota GB", integer=False)
                    flow["step"] = 1
                    return self.flow_screen(flow), False
                limit = _number(text, "limit")
            except Exception as exc:
                return self.flow_screen(flow, str(exc)), False
            state = self.state()
            _acct, text = self._capture(
                self.mg.set_limits, state, PROTOCOLS[proto][1],
                flow["name"], quota_gb=flow["data"]["quota"],
                ip_limit=limit)
            return self.show_screen(proto, flow["name"],
                                    notices=self._notices(text)), True
        if flow["type"] == "dnstt_setup":
            value = text.strip().lower().rstrip(".")
            if not self.mg.DOMAIN_RE.match(value):
                return self.flow_screen(
                    flow, f"that does not look like a domain: {value}"), False
            if flow["step"] == 0:
                flow["data"]["ns"] = value
                flow["step"] = 1
                return self.flow_screen(flow), False
            try:
                ns, tns = self.mg._dnstt_names(
                    self.state(), flow["data"]["ns"], value)
            except Exception as exc:
                flow["step"] = 0
                flow["data"] = {}
                return self.flow_screen(flow, str(exc)), False
            return self.do_dnstt_setup(ns, tns), True
        try:
            if flow["type"] == "renew":
                days = _number(text, "days", positive=True)
                return self.do_renew(proto, flow["name"], days), True
            steps = self.create_steps(proto)
            key = steps[flow["step"]][0]
            if key == "name":
                self.mg.check_name(text)
                if any(a["name"] == text
                       for a in self.accounts(self.state(), proto)):
                    raise ValueError(f"{text} already exists")
                value = text
            elif key == "password":
                if not text or " " in text:
                    raise ValueError("password must not be empty or "
                                     "contain spaces")
                value = self.mg.check_password(
                    text, system_account=PROTOCOLS[proto][1] == "ssh")
            elif key == "days":
                value = _number(text, "days", positive=True)
            elif key == "quota":
                value = _number(text, "quota GB", integer=False)
            else:
                value = _number(text, "limit")
        except Exception as exc:
            return self.flow_screen(flow, str(exc)), False
        flow["data"][key] = value
        flow["step"] += 1
        if flow["step"] < len(steps):
            return self.flow_screen(flow), False
        return self.create_account(proto, flow["data"]), True

    # -- typed commands --------------------------------------------------------

    def handle_command(self, command, args):
        if command in ("start", "menu"):
            return self.dashboard()
        if command == "help":
            return HELP, kb([btn("⚡ Open panel", "menu")])
        if command == "status":
            return self.status_screen()
        if command in ("online", "checklogin"):
            return self.online_screen(_proto(args[0]) if args else None)
        if command == "list":
            return self.all_screen()
        if command == "expired":
            return self.expired_screen(_proto(args[0]) if args else None)
        if command == "ports":
            return self.ports_screen()
        if command == "system":
            return self.system_tools_screen()
        if command == "speedtest":
            return self.speedtest_screen()
        if command == "backup":
            return self.backup_screen()
        if command == "dnstt":
            return self.dnstt_screen()
        if command == "banner":
            return self.banner_screen()
        if command == "autoreboot":
            return self.auto_reboot_screen()
        if command == "trial":
            if len(args) not in (1, 2, 3):
                raise ValueError("usage: /trial <kind> [days] [quota GB]")
            return self.trial_account(
                _proto(args[0]),
                _number(args[1], "days", positive=True) if len(args) >= 2
                else 1,
                _number(args[2], "quota GB", integer=False)
                if len(args) == 3 else 0)
        if command == "delete":
            if len(args) != 2:
                raise ValueError("usage: /delete <kind> <name>")
            return self.delete_confirm(_proto(args[0]), args[1])
        if command == "addssh":
            if len(args) not in (2, 3, 4):
                raise ValueError(
                    "usage: /addssh <name> <days> [sessions] [quota GB]")
            password = "".join(secrets.choice(
                string.ascii_letters + string.digits) for _ in range(16))
            return self.create_account("ssh", {
                "name": args[0], "password": password,
                "days": _number(args[1], "days", positive=True),
                "limit": _number(args[2], "limit") if len(args) >= 3 else 0,
                "quota": _number(args[3], "quota GB", integer=False)
                if len(args) == 4 else 0})
        if command in ("addxray", "addhysteria"):
            proto = _proto(args[0]) if command == "addxray" and args \
                else "hysteria"
            rest = args[1:] if command == "addxray" else args
            if len(rest) not in (2, 3, 4) or proto in ("ssh", "dnstt",
                                                        "openvpn"):
                raise ValueError("usage: /addxray <kind> <name> <days> "
                                 "[quota GB] [limit] · /addhysteria <name> "
                                 "<days> [quota GB] [devices]")
            password = None
            if proto in PASSWORD_PROTOS:
                password = "".join(secrets.choice(
                    string.ascii_letters + string.digits)
                    for _ in range(16))
            return self.create_account(proto, {
                "name": rest[0], "password": password,
                "days": _number(rest[1], "days", positive=True),
                "quota": _number(rest[2], "quota GB", integer=False)
                if len(rest) >= 3 else 0,
                "limit": _number(rest[3], "limit") if len(rest) == 4 else 0})
        raise ValueError(f"unknown command /{command} — try /menu")

    def handle_callback(self, data):
        """(screen, flow-or-None, clear-flow)."""
        parts = (data or "").split("|")
        action = parts[0]
        if action == "noop":
            return None, None, False
        if action == "cancel":
            return self.dashboard(), None, True
        if action == "menu":
            return self.dashboard(), None, True
        if action == "refresh":
            # Refresh buttons re-render the same screen; the transport
            # edits the tapped message in place. The timestamp makes
            # the tap visible even when nothing else changed.
            target = parts[1] if len(parts) > 1 else ""
            if target == "menu":
                screen, clear = self.dashboard(), True
            elif target == "status":
                screen, clear = self.status_screen(), False
            elif target == "online":
                screen = self.online_screen(
                    parts[2] if len(parts) > 2 else None)
                clear = False
            elif target == "login":
                screen = self.login_screen(_proto(parts[2]), parts[3])
                clear = False
            elif target == "autoreboot":
                screen, clear = self.auto_reboot_screen(), False
            else:
                raise ValueError("that button is out of date — tap /menu")
            self.toast = "Refreshed"
            text, keyboard = screen
            return (text + f"\n\n🕐 Updated "
                    f"{datetime.datetime.now():%H:%M:%S}",
                    keyboard), None, clear
        if action == "status":
            return self.status_screen(), None, False
        if action == "system":
            return self.system_tools_screen(), None, True
        if action == "st":
            return self._system_callback(parts)
        if action == "quic":
            if len(parts) > 1 and parts[1] in ("enable", "disable"):
                return self.do_quic(parts[1]), None, True
            return self.quic_screen(), None, False
        if action == "ports":
            return self.ports_screen(), None, False
        if action == "speedtest":
            # "speedtest|run" never lands here from Telegram: the
            # transport intercepts it, because running needs a thread
            # and a message to edit. History is paged; anything
            # else shows the clean Start screen.
            if len(parts) > 1 and parts[1] == "history":
                try:
                    page = int(parts[2]) if len(parts) > 2 else 0
                except ValueError:
                    page = 0
                return self.speedtest_history_screen(page), None, False
            return self.speedtest_screen(), None, False
        if action == "dnstt":
            sub = parts[1] if len(parts) > 1 else None
            if sub == "setup":
                return self.dnstt_setup_screen(), None, True
            if sub == "defaults":
                return self.do_dnstt_setup(), None, True
            if sub == "custom":
                flow = {"type": "dnstt_setup", "proto": "dnstt",
                        "step": 0, "data": {}}
                return self.flow_screen(flow), flow, False
            if sub == "mtu":
                if len(parts) > 2:
                    return self.do_dnstt_mtu(parts[2]), None, True
                return self.dnstt_mtu_screen(), None, False
            if sub == "restart":
                return self.do_dnstt_restart(), None, True
            if sub == "disable":
                return self.dnstt_disable_confirm(), None, False
            if sub == "disableyes":
                return self.do_dnstt_disable(), None, True
            return self.dnstt_screen(), None, False
        if action == "dropbear":
            sub = parts[1] if len(parts) > 1 else None
            if sub is None:
                return self.dropbear_screen(), None, False
            if sub in ("older", "newer"):
                return self.dropbear_screen(group=sub), None, False
            if sub != "latest" and sub not in self.mg.DROPBEAR_VERSIONS:
                raise ValueError("that button is out of date — tap /menu")
            if sub == self.mg.dropbear_choice():
                return self.dropbear_screen(
                    "✅ " + esc(self.mg._db_t("Already on {p0}",
                                              p0=sub))), None, False
            flow = {"type": "dropbear", "proto": "ssh", "step": 0,
                    "data": {"choice": sub}}
            return self.flow_screen(flow), flow, False
        if action == "banner":
            sub = parts[1] if len(parts) > 1 else None
            if sub == "edit":
                flow = {"type": "banner_edit", "proto": None, "step": 0,
                        "data": {}}
                return self.flow_screen(flow), flow, False
            if sub in ("reset", "disable"):
                return self.banner_confirm(sub), None, False
            if sub in ("resetyes", "disableyes", "enable"):
                return self.do_banner(sub.replace("yes", "")), None, True
            return self.banner_screen(), None, False
        if action == "autoreboot":
            sub = parts[1] if len(parts) > 1 else None
            if sub == "set" and len(parts) > 2:
                return self.auto_reboot_confirm(parts[2]), None, False
            if sub == "yes" and len(parts) > 2:
                return self.do_auto_reboot(parts[2]), None, True
            if sub == "off":
                return self.auto_reboot_confirm(None), None, False
            if sub == "offyes":
                return self.do_auto_reboot(None), None, True
            return self.auto_reboot_screen(), None, False
        if action == "payloads":
            return self.payloads_screen(_proto(parts[1]), parts[2]), \
                None, False
        if action == "ovpnmenu":
            return self.ovpn_files_screen(_proto(parts[1]), parts[2]), \
                None, False
        if action == "ovpnfiles":
            return self.ovpn_files_screen(), None, False
        if action == "backup":
            sub = parts[1] if len(parts) > 1 else None
            if sub == "uninstall":
                # A confirmation, never the backup itself.
                return self.backup_screen("uninstall"), None, False
            if sub == "uninstall-go":
                return self.do_backup("uninstall"), None, False
            return (self.do_backup() if sub
                    else self.backup_screen()), None, False
        if action == "online":
            return self.online_screen(parts[1] if len(parts) > 1
                                      else None), None, False
        if action == "expired":
            return self.expired_screen(parts[1] if len(parts) > 1
                                       else None), None, False
        if action == "all":
            return self.all_screen(int(parts[1])), None, False
        proto = _proto(parts[1])
        if action == "p":
            return self.proto_menu(proto), None, True
        if action == "list":
            return self.list_screen(proto, int(parts[2]), parts[3]), \
                None, False
        if action == "show":
            return self.show_screen(proto, parts[2]), None, False
        if action == "login":
            return self.login_screen(proto, parts[2]), None, False
        if action in ("create", "trial") and proto == "dnstt" and \
                not self.state().get("dnstt", {}).get("enabled"):
            return self.dnstt_setup_prompt(), None, True
        if action == "create":
            flow = {"type": "create", "proto": proto, "step": 0,
                    "data": {}}
            return self.flow_screen(flow), flow, False
        if action == "trial":
            if len(parts) > 2:
                flow = {"type": "trial", "proto": proto, "step": 0,
                        "days": int(parts[2]), "data": {}}
                return self.flow_screen(flow), flow, False
            screen = (f"🎁 <b>{esc(TITLES[proto])} trial</b>\n\n"
                      "<i>Automatic name and password.</i>\n\nHow long?",
                      kb([btn("1 day", f"trial|{proto}|1"),
                          btn("3 days", f"trial|{proto}|3"),
                          btn("7 days", f"trial|{proto}|7")],
                         [btn("⬅️ Back", f"p|{proto}")]))
            return screen, None, False
        if action == "del":
            return self.delete_confirm(proto, parts[2]), None, False
        if action == "delyes":
            return self.do_delete(proto, parts[2]), None, False
        if action == "lim":
            flow = {"type": "limits", "proto": proto, "name": parts[2],
                    "step": 0, "data": {}}
            return self.flow_screen(flow), flow, False
        if action == "ref":
            return self.do_refresh(proto, parts[2]), None, False
        if action == "unl":
            return self.do_unlock(proto, parts[2]), None, False
        if action == "unr":
            return self.do_unlock(proto, parts[2], True), None, False
        if action == "lok":
            return self.lock_confirm(proto, parts[2]), None, False
        if action == "lokyes":
            return self.do_lock(proto, parts[2]), None, False
        if action == "ren":
            flow = {"type": "renew", "proto": proto, "name": parts[2],
                    "step": 0, "data": {}}
            return self.flow_screen(flow), flow, False
        raise ValueError("that button is out of date — tap /menu")


# --------------------------------------------------------------------------
# Telegram Bot API
# --------------------------------------------------------------------------

class Telegram:
    def __init__(self, token, panel=None, opener=urllib.request.urlopen):
        self._token = token
        self._opener = opener
        self.panel = panel
        self.flows = {}
        self._delete_lock = threading.Lock()
        self._delete_timers = {}
        self._auto_refresh_lock = threading.Lock()
        self._auto_refresh_gen = {}

    # -- payload/.ovpn auto-delete -------------------------------------------
    # Sent payload messages and .ovpn documents delete after 2 minutes. The
    # pending list is persisted beside the panel state so a bot
    # restart inside the window still deletes (overdue on startup,
    # remaining time re-armed), instead of orphaning the file.

    OVPN_DELETE_AFTER = 120

    def _pending_deletes_path(self):
        etc = getattr(getattr(self.panel, "mg", None), "ETC_DIR", None) \
            or os.environ.get("VPS_AUTOSCRIPT_ETC_DIR",
                              "/etc/vps-autoscript")
        return os.path.join(etc, "telegram-pending-deletes.json")

    def _load_pending_deletes(self):
        try:
            with open(self._pending_deletes_path(),
                      encoding="utf-8") as fh:
                rows = json.load(fh)
        except (OSError, ValueError):
            return []
        return [r for r in rows if isinstance(r, dict)
                and r.get("chat_id") is not None
                and r.get("message_id") is not None] \
            if isinstance(rows, list) else []

    def _save_pending_deletes(self, rows):
        path = self._pending_deletes_path()
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(rows, fh)
            os.chmod(tmp, 0o600)
            os.replace(tmp, path)
        except OSError:
            pass  # timer still fires; persistence is best-effort

    def _arm_delete_timer(self, chat_id, message_id, delay):
        timer = threading.Timer(max(0, delay), self._delete_message,
                                args=(chat_id, message_id))
        timer.daemon = True
        with self._delete_lock:
            old = self._delete_timers.pop((chat_id, message_id), None)
            if old is not None:
                old.cancel()
            self._delete_timers[(chat_id, message_id)] = timer
        timer.start()
        return timer

    def schedule_delete(self, chat_id, message_id, delay=None):
        if delay is None:
            delay = self.OVPN_DELETE_AFTER
        with self._delete_lock:
            rows = [r for r in self._load_pending_deletes()
                    if not (r["chat_id"] == chat_id
                            and r["message_id"] == message_id)]
            rows.append({"chat_id": chat_id, "message_id": message_id,
                         "delete_at": time.time() + delay})
            self._save_pending_deletes(rows)
        return self._arm_delete_timer(chat_id, message_id, delay)

    def _delete_message(self, chat_id, message_id):
        with contextlib.suppress(Exception):
            self.call("deleteMessage", {"chat_id": chat_id,
                                        "message_id": message_id})
        with self._delete_lock:
            self._delete_timers.pop((chat_id, message_id), None)
            rows = [r for r in self._load_pending_deletes()
                    if not (r["chat_id"] == chat_id
                            and r["message_id"] == message_id)]
            self._save_pending_deletes(rows)

    def resume_pending_deletes(self):
        now = time.time()
        for row in self._load_pending_deletes():
            delay = float(row.get("delete_at") or 0) - now
            self._arm_delete_timer(row["chat_id"],
                                   row["message_id"], delay)

    def _scrub(self, text):
        return str(text).replace(self._token, "<token>")

    def call(self, method, payload=None, timeout=30):
        request = urllib.request.Request(
            f"{API_ROOT}/bot{self._token}/{method}",
            data=json.dumps(payload or {}).encode(),
            headers={"Content-Type": "application/json"},
            method="POST")
        try:
            with self._opener(request, timeout=timeout) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            # Telegram answers 400 with a JSON description ("message
            # is not modified", ...); urlopen raises before we can
            # read it, which used to hide the reason and make edit()
            # spam a new message on an unchanged Refresh. Auth
            # codes stay HTTPError so poll() can stop on a bad token.
            if exc.code in (401, 403, 404):
                raise
            raw = exc.read()
        body = json.loads(raw.decode("utf-8", "replace"))
        if not body.get("ok"):
            raise RuntimeError(self._scrub(
                f"Telegram {method} failed: {body.get('description', body)}"))
        return body.get("result")

    def _payload(self, chat_id, screen):
        text, keyboard = screen
        payload = {"chat_id": chat_id, "text": text[:4096],
                   "parse_mode": "HTML", "disable_web_page_preview": True}
        if keyboard:
            payload["reply_markup"] = keyboard
        return payload

    def send(self, chat_id, screen):
        return self.call("sendMessage", self._payload(chat_id, screen))

    def send_document(self, chat_id, filename, data, caption=None):
        """sendDocument with the file bytes attached (multipart).

        The caption carries only the profile name -- never a
        server path or download token."""
        boundary = "----techclin" + secrets.token_hex(16)
        chunks = []
        def field(name, value):
            chunks.append(
                f"--{boundary}\r\nContent-Disposition: form-data; "
                f'name="{name}"\r\n\r\n{value}\r\n'.encode())
        field("chat_id", chat_id)
        if caption:
            field("caption", caption[:1024])
            field("parse_mode", "HTML")
        chunks.append(
            f"--{boundary}\r\nContent-Disposition: form-data; "
            f'name="document"; filename="{filename}"\r\n'
            "Content-Type: application/x-openvpn-profile\r\n\r\n"
            .encode())
        chunks.append(data)
        chunks.append(f"\r\n--{boundary}--\r\n".encode())
        request = urllib.request.Request(
            f"{API_ROOT}/bot{self._token}/sendDocument",
            data=b"".join(chunks),
            headers={"Content-Type":
                     f"multipart/form-data; boundary={boundary}"},
            method="POST")
        try:
            with self._opener(request, timeout=60) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403, 404):
                raise
            raw = exc.read()
        body = json.loads(raw.decode("utf-8", "replace"))
        if not body.get("ok"):
            raise RuntimeError(self._scrub(
                f"Telegram sendDocument failed: "
                f"{body.get('description', body)}"))
        return body.get("result")

    def edit(self, chat_id, message_id, screen):
        payload = self._payload(chat_id, screen)
        payload["message_id"] = message_id
        try:
            return self.call("editMessageText", payload)
        except Exception as exc:
            reason = str(exc).lower()
            if "message is not modified" in reason:
                return None        # unchanged: never spam a new one
            if any(x in reason for x in (
                    "message to edit not found",
                    "message can't be edited",
                    "message_id_invalid")):
                return self.send(chat_id, screen)   # deleted / too old
            raise

    def error_screen(self, exc, tool_id=None):
        if tool_id:
            return self.panel.system_error_screen(self._scrub(exc), tool_id)
        return (f"🟡 <b>That did not work</b>\n\n{esc(self._scrub(exc))}",
                kb([btn("⚡ Main menu", "menu")]))

    def _show(self, chat_id, message_id, screen):
        if message_id:
            return self.edit(chat_id, message_id, screen)
        return self.send(chat_id, screen)

    def _start_speedtest(self, chat_id, message_id):
        """Running screen first, then the test in a daemon thread.

        Polling is single-threaded, so a synchronous 30-second run would
        freeze every button and delay the callback answer past what
        Telegram likes. The thread touches no flows and no toast —
        only the panel's Speedtest guard, throttled live edits of this
        one message, and the final edit at the end."""
        if not self.panel.claim_speedtest():
            self._show(chat_id, message_id, self.panel.speedtest_error_screen(
                "a speedtest is already running"))
            return None
        try:
            sent = self._show(chat_id, message_id,
                              self.panel.speedtest_running_screen())
        except Exception:
            self.panel.release_speedtest()   # never wedge the guard
            raise
        if not message_id and isinstance(sent, dict):
            message_id = sent.get("message_id")
        thread = threading.Thread(
            target=self._speedtest_worker, args=(chat_id, message_id),
            name="ookla-speedtest", daemon=True)
        thread.start()
        return thread

    def _speedtest_progress_callback(self, chat_id, message_id,
                                     interval=None, clock=time.monotonic):
        """The progress= callback handed to manage.run_speedtest().

        Telegram rate-limits edits, so at most one edit per interval
        (2s), counted from the running screen just shown; identical
        text is skipped, the "result" snapshot is left to the final
        card that follows it immediately, and every failure -- a 429,
        a deleted message, "not modified", a malformed snapshot -- is
        swallowed with a longer backoff. A callback that raised, or a
        live edit that fell back to sendMessage the way edit() does,
        would respectively abort the test or spam the chat; neither
        may happen for decoration."""
        if interval is None:
            interval = SPEEDTEST_EDIT_INTERVAL
        state = {"next": clock() + interval, "text": None}

        def progress(snapshot):
            try:
                snap = _st_snapshot(snapshot)
                if (snap is None or snap["phase"] == "result"
                        or not message_id):
                    return
                now = clock()
                if now < state["next"]:
                    return
                screen = self.panel.speedtest_live_screen(snap)
                if screen[0] == state["text"]:
                    return
                state["next"] = now + interval
                state["text"] = screen[0]
                payload = self._payload(chat_id, screen)
                payload["message_id"] = message_id
                try:
                    # Short timeout: this runs on manage.py's reading
                    # thread, and a hung edit must not stall the test.
                    self.call("editMessageText", payload, timeout=5)
                except Exception:
                    state["next"] = now + max(interval, 5.0)
            except Exception:
                pass

        return progress

    def _speedtest_worker(self, chat_id, message_id):
        try:
            progress = (self._speedtest_progress_callback(chat_id,
                                                           message_id)
                        if message_id else None)
            screen = self.panel.speedtest_screen(
                self.panel.do_speedtest(progress=progress), fresh=True)
        except Exception as exc:
            # ManageError (concurrent / timeout / CLI) and anything else
            # alike: the operator gets the real sentence, token scrubbed.
            screen = self.panel.speedtest_error_screen(
                self._scrub(str(exc) or exc.__class__.__name__))
        finally:
            self.panel.release_speedtest()
        try:
            self._show(chat_id, message_id, screen)
        except Exception as exc:
            print(f"speedtest reply failed: {self._scrub(exc)}",
                  file=sys.stderr, flush=True)


    # -- 5-second auto-refresh for Check login / Online ---------------
    # Clinton asked for it on the Check login screen (2026-12-25):
    # while that screen (or Online) is showing, re-render and edit
    # the same message every 5 seconds so connections appearing,
    # going idle or closing show without tapping Refresh. Any other
    # tap or message in the chat cancels it; it also stops itself
    # after 5 minutes so a forgotten screen does not edit forever.

    AUTO_REFRESH_SECONDS = 5
    AUTO_REFRESH_MAX = 60

    @staticmethod
    def _auto_refresh_target(data):
        parts = str(data or "").split("|")
        if parts[0] == "login" and len(parts) >= 3:
            return ("login", parts[1], parts[2])
        if parts[:2] == ["refresh", "login"] and len(parts) >= 4:
            return ("login", parts[2], parts[3])
        if parts[0] == "online":
            return ("online", parts[1] if len(parts) > 1 else None,
                    None)
        if parts[:2] == ["refresh", "online"]:
            return ("online", parts[2] if len(parts) > 2 else None,
                    None)
        return None

    def _cancel_auto_refresh(self, chat_id):
        with self._auto_refresh_lock:
            self._auto_refresh_gen[chat_id] = \
                self._auto_refresh_gen.get(chat_id, 0) + 1

    def _start_auto_refresh(self, chat_id, message_id, target):
        if not message_id or target is None:
            return None
        with self._auto_refresh_lock:
            gen = self._auto_refresh_gen.get(chat_id, 0) + 1
            self._auto_refresh_gen[chat_id] = gen
        thread = threading.Thread(
            target=self._auto_refresh_worker,
            args=(chat_id, message_id, target, gen),
            name="auto-refresh", daemon=True)
        thread.start()
        return thread

    def _auto_refresh_worker(self, chat_id, message_id, target, gen):
        kind, proto, name = target
        for _ in range(self.AUTO_REFRESH_MAX):
            for _tick in range(self.AUTO_REFRESH_SECONDS * 2):
                time.sleep(0.5)
                with self._auto_refresh_lock:
                    if self._auto_refresh_gen.get(chat_id) != gen:
                        return
            try:
                if kind == "login":
                    screen = self.panel.login_screen(
                        _proto(proto), name)
                else:
                    screen = self.panel.online_screen(proto)
                text, keyboard = screen
                screen = (text + "\n\n🕐 Updated "
                          f"{datetime.datetime.now():%H:%M:%S}",
                          keyboard)
                payload = self._payload(chat_id, screen)
                payload["message_id"] = message_id
                # Direct edit, never edit(): its send-a-new-message
                # fallback would spam the chat every 5 seconds if
                # the screen message was deleted.
                self.call("editMessageText", payload, timeout=5)
            except Exception:
                return

    def handle_update(self, update, admins):
        callback = update.get("callback_query")
        if callback:
            sender = (callback.get("from") or {}).get("id")
            if not is_admin(sender, admins):
                return
            message = callback.get("message") or {}
            chat_id = (message.get("chat") or {}).get("id")
            if chat_id is None:
                self.call("answerCallbackQuery",
                          {"callback_query_id": callback.get("id")})
                return
            self.panel.toast = None
            if self._auto_refresh_target(
                    callback.get("data")) is None:
                self._cancel_auto_refresh(chat_id)
            if str(callback.get("data") or "").startswith("payload|"):
                kind = str(callback["data"]).split("|", 1)[1]
                try:
                    sent = self.send(
                        chat_id,
                        (self.panel.payload_message(kind), None))
                    if isinstance(sent, dict) \
                            and sent.get("message_id") is not None:
                        self.schedule_delete(chat_id,
                                             sent["message_id"])
                except Exception as exc:
                    self.send(chat_id, self.error_screen(exc))
                with contextlib.suppress(Exception):
                    self.call("answerCallbackQuery",
                              {"callback_query_id": callback.get("id")})
                return
            if str(callback.get("data") or "").startswith("ovpnfile|"):
                kind = str(callback["data"]).split("|", 1)[1]
                try:
                    filename, data, caption = \
                        self.panel.ovpn_document(kind)
                    sent = self.send_document(chat_id, filename, data,
                                              caption)
                    if isinstance(sent, dict) \
                            and sent.get("message_id") is not None:
                        self.schedule_delete(chat_id,
                                             sent["message_id"])
                    answer_text = None
                except Exception as exc:
                    self.send(chat_id, self.error_screen(exc))
                    answer_text = None
                with contextlib.suppress(Exception):
                    self.call("answerCallbackQuery",
                              {"callback_query_id": callback.get("id")})
                return
            if callback.get("data") == "speedtest|run":
                with contextlib.suppress(Exception):
                    self.call("answerCallbackQuery",
                              {"callback_query_id": callback.get("id"),
                               "text": "Running Ookla Speedtest…"})
                self.flows.pop((chat_id, sender), None)
                self._start_speedtest(chat_id, message.get("message_id"))
                return
            try:
                screen, flow, clear = self.panel.handle_callback(
                    callback.get("data"))
            except Exception as exc:
                screen, flow, clear = self.error_screen(
                    exc, self.panel.system_tool_for_callback(
                        callback.get("data"))), None, True
            # Answered after the work so Refresh can toast; an unchanged
            # card is swallowed in edit(), so the toast is the feedback.
            answer = {"callback_query_id": callback.get("id")}
            if self.panel.toast:
                answer["text"] = self.panel.toast
            with contextlib.suppress(Exception):
                self.call("answerCallbackQuery", answer)
            key = (chat_id, sender)
            if clear:
                self.flows.pop(key, None)
            if flow:
                self.flows[key] = flow
            if screen:
                if message.get("message_id"):
                    self.edit(chat_id, message["message_id"], screen)
                else:
                    self.send(chat_id, screen)
            target = self._auto_refresh_target(callback.get("data"))
            if target is not None and screen:
                self._start_auto_refresh(
                    chat_id, message.get("message_id"), target)
            else:
                self._cancel_auto_refresh(chat_id)
            return
        message = update.get("message") or {}
        if (message.get("chat") or {}).get("id") is not None:
            self._cancel_auto_refresh(message["chat"]["id"])
        sender = (message.get("from") or {}).get("id")
        chat_id = (message.get("chat") or {}).get("id")
        if chat_id is None or not is_admin(sender, admins):
            return
        text = message.get("text") or ""
        command, args = parse_command(text)
        key = (chat_id, sender)
        if command is None and key in self.flows:
            flow = self.flows[key]
            steps = (self.panel.create_steps(flow["proto"])
                     if flow["type"] == "create" else [])
            is_password = bool(flow.get("secret")) or (
                bool(steps) and flow["step"] < len(steps) \
                and steps[flow["step"]][0] == "password")
            if is_password and message.get("message_id"):
                with contextlib.suppress(Exception):
                    self.call("deleteMessage",
                              {"chat_id": chat_id,
                               "message_id": message["message_id"]})
            try:
                screen, finished = self.panel.advance_flow(flow, text)
            except Exception as exc:
                screen, finished = self.error_screen(
                    exc, flow.get("tool")
                    if flow.get("type") == "system" else None), True
            if finished:
                self.flows.pop(key, None)
            self.send(chat_id, screen)
            return
        if command is None:
            return
        self.flows.pop(key, None)
        try:
            screen = self.panel.handle_command(command, args)
        except Exception as exc:
            screen = self.error_screen(
                exc, {"ports": "ports", "speedtest": "speedtest",
                      "status": "service-status"}.get(command))
        self.send(chat_id, screen)

    def poll(self, admins):
        offset, delay = None, 1
        while True:
            try:
                payload = {"timeout": POLL_TIMEOUT,
                           "allowed_updates": ["message", "callback_query"]}
                if offset is not None:
                    payload["offset"] = offset
                updates = self.call("getUpdates", payload,
                                    timeout=POLL_TIMEOUT + 15) or []
                delay = 1
            except urllib.error.HTTPError as exc:
                if exc.code in (401, 403, 404):
                    raise SystemExit(
                        f"Telegram rejected the bot token (HTTP {exc.code}); "
                        f"run menu setup-telegram again")
                print(f"Telegram HTTP {exc.code}, retrying in {delay}s",
                      file=sys.stderr, flush=True)
                time.sleep(delay)
                delay = min(delay * 2, 60)
                continue
            except (urllib.error.URLError, OSError, ValueError,
                    RuntimeError) as exc:
                print(f"poll failed ({self._scrub(exc)}), retrying in "
                      f"{delay}s", file=sys.stderr, flush=True)
                time.sleep(delay)
                delay = min(delay * 2, 60)
                continue
            for update in updates:
                offset = update.get("update_id", offset or 0) + 1
                try:
                    self.handle_update(update, admins)
                except Exception as exc:
                    print(f"reply failed: {self._scrub(exc)}",
                          file=sys.stderr, flush=True)


def main():
    token, admins = load_config()
    bot = Telegram(token, panel=Panel())
    try:
        me = bot.call("getMe")
        bot.call("setMyCommands", {"commands": [
            {"command": name, "description": text}
            for name, text in COMMANDS]})
        print(f"vps-autoscript panel @{(me or {}).get('username', '?')} "
              f"listening for {len(admins)} admin(s)", flush=True)
    except urllib.error.HTTPError as exc:
        if exc.code in (401, 403, 404):
            raise SystemExit(f"Telegram rejected the bot token "
                             f"(HTTP {exc.code}); run menu setup-telegram")
        print(f"getMe failed (HTTP {exc.code}); polling anyway",
              file=sys.stderr, flush=True)
    except (urllib.error.URLError, OSError, ValueError, RuntimeError) as exc:
        print(f"getMe failed ({bot._scrub(exc)}); polling anyway",
              file=sys.stderr, flush=True)
    bot.resume_pending_deletes()
    bot.poll(admins)


if __name__ == "__main__":
    main()

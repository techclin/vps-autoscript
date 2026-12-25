"""Telegram SSH/OpenVPN card: clean card, payload submenu, .ovpn docs.

Regression for 2026-12-23 screenshots: payload text on the card
wrapped and linkified the domain, making it bulky and ugly. The
card now carries no payload text; Payloads opens a picker and each
payload is sent as its own copyable <code> message.
"""
import io
import json
import os
import sys
import tempfile
import time
import types
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
import manage  # noqa: E402
import telegram_bot as tb  # noqa: E402

DOMAIN = "vpn.example.com"
TOKEN_URL = "https://vpn.example.com/clients-SECRETTOKEN/"


def stub_panel(tmp):
    mg = types.SimpleNamespace(
        **{k: getattr(manage, k) for k in dir(manage)
           if not k.startswith("__")})
    mg.ETC_DIR = tmp
    mg.load_state = lambda: {"domain": DOMAIN, "ssh": [], "xray": [],
                             "hysteria": []}
    mg.server_ipv4 = lambda: "203.0.113.10"
    mg.download_url = lambda state: TOKEN_URL

    def ensure(state):
        directory = os.path.join(tmp, "clients")
        os.makedirs(directory, exist_ok=True)
        paths = []
        for name in ("client-udp.ovpn", "client-tcp.ovpn",
                     "client-443.ovpn", "client-80.ovpn"):
            path = os.path.join(directory, name)
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("client\nremote %s\n" % DOMAIN)
            paths.append(path)
        return paths
    mg.ensure_openvpn_client_files = ensure
    return tb.Panel(mg)


ACCT = {"name": "zk", "expiry": "2027-01-19", "ip_limit": 5,
        "used_bytes": 1000, "quota_bytes": 50 * 1000 ** 3}


class Card(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.panel = stub_panel(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def test_card_clean_no_payload_text_no_token_url(self):
        for proto in ("ssh", "openvpn"):
            text, keyboard = self.panel.card(proto, dict(ACCT))
            for payload in (manage.ssh_ws_payload(DOMAIN),
                            manage.ssh_any_payload(DOMAIN),
                            manage.openvpn_payload(DOMAIN, 443),
                            manage.openvpn_payload(DOMAIN, 80)):
                self.assertNotIn(payload, text, proto)
            for label in ("SSH-WS 443 payload", "SSH-WS 80 payload",
                          "OpenVPN 443 payload", "OpenVPN 80 payload",
                          "[crlf]"):
                self.assertNotIn(label, text, proto)
            # Pro layout: grouped short lines, one service per line,
            # nothing long enough to wrap awkwardly on a phone.
            for line in ("👤 <b>zk</b>",
                         "🔑 <b>Password:</b> <i>not stored</i>",
                         "🌐 <code>vpn.example.com</code>",
                         "🖥 <code>203.0.113.10</code>",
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
                         "👥 <b>Session limit:</b> 5"):
                self.assertIn(line, text, proto)
            self.assertIn("— Ports —", text)
            # Order: identity, ports group, then limit/expiry/quota.
            self.assertLess(text.index("👤 <b>zk</b>"),
                            text.index("<b>SSH:</b>"))
            self.assertLess(text.index("<b>UDP gateway:</b>"),
                            text.index("Session limit"))
            # No line (tags stripped) is long enough to wrap badly.
            import re as _re
            for raw in text.split("\n"):
                plain = _re.sub(r"<[^>]+>", "", raw)
                self.assertLessEqual(len(plain), 42, (proto, plain))
            # Quota bar sits on its own line, detail below it.
            qlines = text.split("\n")
            bar = [i for i, l in enumerate(qlines) if "🟩" in l or "⬜" in l]
            self.assertTrue(bar)
            self.assertNotIn("GB left", qlines[bar[0]])
            self.assertNotIn("clients-", text)
            self.assertNotIn("SECRETTOKEN", text)
            callbacks = [b["callback_data"]
                         for row in keyboard["inline_keyboard"]
                         for b in row]
            self.assertIn("payloads|%s|zk" % proto, callbacks)
            self.assertIn("ovpnmenu|%s|zk" % proto, callbacks)
            for kind in ("udp", "tcp", "443", "80"):
                self.assertNotIn("ovpnfile|" + kind, callbacks)
            for action in ("ref|", "lim|", "login|", "ren|", "lok|",
                           "del|", "list|"):
                self.assertTrue(any(c.startswith(action)
                                    for c in callbacks), action)

    def test_payloads_submenu_and_messages_exact(self):
        text, keyboard = self.panel.payloads_screen("ssh", "zk")
        self.assertNotIn("[crlf]", text)
        callbacks = [b["callback_data"]
                     for row in keyboard["inline_keyboard"] for b in row]
        self.assertEqual(
            callbacks,
            ["payload|ssh443", "payload|ssh80", "payload|sshany",
             "payload|ovpn443", "payload|ovpn80", "show|ssh|zk"])
        expected = {
            "ssh443": manage.ssh_ws_payload(DOMAIN),
            "ssh80": manage.ssh_ws_payload(DOMAIN),
            "sshany": manage.ssh_any_payload(DOMAIN),
            "ovpn443": manage.openvpn_payload(DOMAIN, 443),
            "ovpn80": manage.openvpn_payload(DOMAIN, 80),
        }
        for kind, payload in expected.items():
            message = self.panel.payload_message(kind)
            self.assertIn("<code>%s</code>" % payload, message, kind)
            self.assertIn("Auto-deletes in 2 minutes", message, kind)
            self.assertEqual(message.count("\n"), 2, kind)
            # Label carries no bare domain for Telegram to linkify.
            self.assertNotIn(DOMAIN, message.split("\n")[0], kind)
        with self.assertRaises(ValueError):
            self.panel.payload_message("nope")
        # Submenu callbacks route through handle_callback.
        screen, flow, clear = self.panel.handle_callback(
            "payloads|ssh|zk")
        self.assertIn("Payloads", screen[0])
        screen, flow, clear = self.panel.handle_callback(
            "ovpnmenu|ssh|zk")
        self.assertIn("OpenVPN client files", screen[0])

    def test_client_files_screen_no_token_url(self):
        text, keyboard = self.panel.ovpn_files_screen("ssh", "zk")
        self.assertNotIn(manage.openvpn_payload(DOMAIN, 443), text)
        self.assertNotIn("[crlf]", text)
        self.assertNotIn("clients-", text)
        callbacks = [b["callback_data"]
                     for row in keyboard["inline_keyboard"] for b in row]
        for kind in ("udp", "tcp", "443", "80"):
            self.assertIn("ovpnfile|" + kind, callbacks)
        self.assertIn("show|ssh|zk", callbacks)

    def test_status_screen_not_corrupted_by_payload_lines(self):
        # The misplaced lines made groups contain plain strings;
        # rendering must not crash on unpacking them.
        self.panel.mg._service_states = lambda state: {"HAProxy": "green"}
        self.panel.mg.auto_reboot_status = lambda: {"enabled": False}
        self.panel.mg._unit_active = lambda unit: False
        text, _ = self.panel.status_screen()
        self.assertIn("HAProxy", text)
        self.assertNotIn("SSH-WS 443 payload", text)

    def test_ovpn_document_caption_has_no_path_or_token(self):
        filename, data, caption = self.panel.ovpn_document("443")
        self.assertEqual(filename, "client-443.ovpn")
        self.assertIn(b"client", data)
        self.assertNotIn(manage.openvpn_payload(DOMAIN, 443), caption)
        self.assertIn("Auto-deletes in 2 minutes", caption)
        self.assertNotIn(self.tmp.name, caption)
        self.assertNotIn("SECRETTOKEN", caption)
        with self.assertRaises(ValueError):
            self.panel.ovpn_document("../../etc/passwd")


class SendDocument(unittest.TestCase):
    def test_multipart_send_document(self):
        captured = {}

        class Response(io.BytesIO):
            def __enter__(self):
                return self

            def __exit__(self, *args):
                return False

        def opener(request, timeout=None):
            captured["url"] = request.full_url
            captured["data"] = request.data
            captured["type"] = request.headers.get("Content-type")
            return Response(json.dumps(
                {"ok": True, "result": {"message_id": 7}}).encode())

        bot = tb.Telegram("123:abc", opener=opener)
        result = bot.send_document(42, "client-443.ovpn",
                                   b"client\n", "caption")
        self.assertEqual(result, {"message_id": 7})
        self.assertTrue(captured["url"].endswith("/sendDocument"))
        self.assertIn("multipart/form-data", captured["type"])
        self.assertIn(b'filename="client-443.ovpn"', captured["data"])
        self.assertIn(b"client\n", captured["data"])
        self.assertIn(b'name="chat_id"', captured["data"])

    def test_callback_sends_document_not_edit(self):
        with tempfile.TemporaryDirectory() as tmp:
            panel = stub_panel(tmp)
            sent = []
            calls = []
            scheduled = []

            class FakeBot(tb.Telegram):
                def send_document(self, chat_id, filename, data,
                                  caption=None):
                    sent.append((chat_id, filename, data, caption))
                    return {"message_id": 9}

                def schedule_delete(self, chat_id, message_id,
                                    delay=None):
                    scheduled.append((chat_id, message_id, delay))

                def call(self, method, payload=None, timeout=30):
                    calls.append(method)
                    return True

            bot = FakeBot("123:abc", panel=panel)
            bot.handle_update(
                {"callback_query": {
                    "id": "cb1", "from": {"id": 5},
                    "data": "ovpnfile|80",
                    "message": {"message_id": 3,
                                "chat": {"id": 42}}}},
                admins=[5])
            self.assertEqual(len(sent), 1)
            self.assertEqual(sent[0][1], "client-80.ovpn")
            self.assertNotIn(manage.openvpn_payload(DOMAIN, 80),
                             sent[0][3])
            self.assertNotIn("editMessageText", calls)
            self.assertEqual(scheduled, [(42, 9, None)])

    def test_payload_callback_sends_separate_message(self):
        with tempfile.TemporaryDirectory() as tmp:
            panel = stub_panel(tmp)
            sent = []
            calls = []

            scheduled = []

            class FakeBot(tb.Telegram):
                def send(self, chat_id, screen):
                    sent.append((chat_id, screen))
                    return {"message_id": 10}

                def schedule_delete(self, chat_id, message_id,
                                    delay=None):
                    scheduled.append((chat_id, message_id, delay))

                def call(self, method, payload=None, timeout=30):
                    calls.append(method)
                    return True

            bot = FakeBot("123:abc", panel=panel)
            bot.handle_update(
                {"callback_query": {
                    "id": "cb2", "from": {"id": 5},
                    "data": "payload|ovpn443",
                    "message": {"message_id": 3,
                                "chat": {"id": 42}}}},
                admins=[5])
            self.assertEqual(len(sent), 1)
            self.assertEqual(sent[0][0], 42)
            self.assertIn(
                "<code>%s</code>"
                % manage.openvpn_payload(DOMAIN, 443), sent[0][1][0])
            self.assertIn("Auto-deletes in 2 minutes", sent[0][1][0])
            self.assertEqual(scheduled, [(42, 10, None)])
            self.assertIsNone(sent[0][1][1])
            self.assertNotIn("editMessageText", calls)

class AutoDelete(unittest.TestCase):
    def test_timer_persistence_and_resume(self):
        with tempfile.TemporaryDirectory() as tmp:
            panel = stub_panel(tmp)
            timers = []
            calls = []

            class FakeTimer:
                def __init__(self, delay, fn, args=()):
                    self.delay, self.fn, self.args = delay, fn, args
                    self.daemon = False
                    timers.append(self)

                def start(self):
                    pass

                def cancel(self):
                    pass

            class FakeBot(tb.Telegram):
                def call(self, method, payload=None, timeout=30):
                    calls.append((method, payload))
                    return True

            real_timer = tb.threading.Timer
            tb.threading.Timer = FakeTimer
            try:
                bot = FakeBot("123:abc", panel=panel)
                self.assertEqual(bot.OVPN_DELETE_AFTER, 120)
                bot.schedule_delete(42, 9)
                self.assertEqual(timers[-1].delay, 120)
                rows = bot._load_pending_deletes()
                self.assertEqual(len(rows), 1)
                self.assertEqual((rows[0]["chat_id"],
                                  rows[0]["message_id"]), (42, 9))
                self.assertAlmostEqual(rows[0]["delete_at"],
                                       time.time() + 120, delta=5)
                # Timer firing deletes and clears the pending row.
                timers[-1].fn(*timers[-1].args)
                self.assertEqual(calls[-1],
                                 ("deleteMessage",
                                  {"chat_id": 42, "message_id": 9}))
                self.assertEqual(bot._load_pending_deletes(), [])
                # Restart resume: overdue fires at once (delay 0),
                # future re-arms with remaining time.
                bot._save_pending_deletes([
                    {"chat_id": 42, "message_id": 10,
                     "delete_at": time.time() - 5},
                    {"chat_id": 42, "message_id": 11,
                     "delete_at": time.time() + 60}])
                timers.clear()
                bot.resume_pending_deletes()
                self.assertEqual(timers[0].delay, 0)
                self.assertAlmostEqual(timers[1].delay, 60, delta=2)
                self.assertEqual([t.args for t in timers],
                                 [(42, 10), (42, 11)])
            finally:
                tb.threading.Timer = real_timer


if __name__ == "__main__":
    unittest.main()

"""SSH-WS / any-payload strings shown on the SSH card.

Exact copy-paste payloads, checked against the routing they ride:
HAProxy sends a first path of /ssh-ws to the SSH-WS proxy (keyless
upgrade -> one 101, then raw SSH); every other first path goes to
the any-payload proxy. 443/80 share the payload; only the app's
TLS wrap differs.
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
import manage  # noqa: E402

DOMAIN = "vpn.example.com"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class SshPayloads(unittest.TestCase):
    def test_ssh_ws_payload_exact(self):
        self.assertEqual(
            manage.ssh_ws_payload(DOMAIN),
            "GET /ssh-ws HTTP/1.1[crlf]Host: vpn.example.com[crlf]"
            "Upgrade: websocket[crlf]Connection: Upgrade[crlf][crlf]")

    def test_ssh_any_payload_exact(self):
        self.assertEqual(
            manage.ssh_any_payload(DOMAIN),
            "GET / HTTP/1.1[crlf]Host: vpn.example.com[crlf]"
            "Upgrade: websocket[crlf][crlf]")

    def test_payloads_shown_on_panels(self):
        for name in ("manage.py", "telegram_bot.py", "web_panel.py"):
            path = os.path.join(ROOT, name)
            if not os.path.exists(path):
                continue
            with open(path, encoding="utf-8") as fh:
                text = fh.read()
            self.assertIn("ssh_ws_payload", text, name)
            self.assertIn("ssh_any_payload", text, name)
            self.assertIn("SSH-WS 443 payload", text, name)
            self.assertIn("SSH-WS 80 payload", text, name)


if __name__ == "__main__":
    unittest.main()

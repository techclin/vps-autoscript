"""Xray pin + blackhole replacement, and renew-after-expiry/quota.

Regression for: an account that expired or used its whole quota was
renewed for more days and then login said incorrect username or
password, until the account was deleted and recreated. Renewing days
alone left quota-disabled accounts disabled (Telegram/OpenVPN/DNSTT
renew never ask about usage), and a stacked "!!" shadow lock survived
a single usermod -U.
"""
import contextlib
import datetime
import importlib.util
import io
import json
import os
import pathlib
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="xray-pin-renew-test-")
os.environ.update({
    "VPS_AUTOSCRIPT_TEST": "1",
    "VPS_AUTOSCRIPT_ETC_DIR": TMP,
    "VPS_AUTOSCRIPT_STATE": os.path.join(TMP, "state.json"),
    "VPS_AUTOSCRIPT_XRAY_CONFIG": os.path.join(TMP, "xray-config.json"),
    "VPS_AUTOSCRIPT_XRAY_BIN": os.path.join(TMP, "no-xray-here"),
    "VPS_AUTOSCRIPT_HYSTERIA_CONFIG": os.path.join(TMP, "hysteria.yaml"),
    "VPS_AUTOSCRIPT_SHADOW": os.path.join(TMP, "shadow"),
    "VPS_AUTOSCRIPT_MANAGE": str(ROOT / "manage.py"),
    "VPS_AUTOSCRIPT_NO_GEO": "1",
})
INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manage = load("manage_xray_pin_renew_under_test", "manage.py")
TODAY = datetime.date.today()
PAST = (TODAY - datetime.timedelta(days=2)).isoformat()
FUTURE = (TODAY + datetime.timedelta(days=10)).isoformat()


def acct(name="alice", expiry=PAST, used=100, quota=100, disabled=True,
         reason="quota used: 100 B of 100 B", **extra):
    base = {"name": name, "expiry": expiry, "used_bytes": used,
            "quota_bytes": quota, "ip_limit": 0, "disabled": disabled,
            "disabled_reason": reason, "last_counter": 555}
    base.update(extra)
    return base


def state(ssh=(), xray=(), hysteria=()):
    return {"version": 2, "domain": "example.com", "ssh": list(ssh),
            "xray": list(xray), "hysteria": list(hysteria), "dnstt": {}}


class XrayPin(unittest.TestCase):
    def test_pinned_official_asset_with_all_hashes(self):
        self.assertIn('XRAY_VERSION="v26.12.22"', INSTALL)
        self.assertIn(
            "https://github.com/XTLS/Xray-core/releases/download/"
            "v26.12.22/Xray-linux-64.zip", INSTALL)
        for var in ("XRAY_ZIP_SHA256", "XRAY_BIN_SHA256",
                    "XRAY_GEOIP_SHA256", "XRAY_GEOSITE_SHA256"):
            self.assertRegex(INSTALL, var + r'="[0-9a-f]{64}"', var)

    def test_no_unpinned_official_installer(self):
        self.assertNotIn("Xray-install", INSTALL)
        self.assertNotIn("install-release.sh", INSTALL)

    def test_atomic_swap_and_skip_when_already_pinned(self):
        self.assertIn('mktemp /usr/local/bin/.xray.XXXXXX', INSTALL)
        self.assertIn('mv "$XRAY_BIN_TMP" /usr/local/bin/xray', INSTALL)
        self.assertIn("already present and hash-verified", INSTALL)
        self.assertIn("Xray %s binary, pinned hash", INSTALL)
        # geo data and the official unit/user layout are kept
        self.assertIn("/usr/local/share/xray/geoip.dat", INSTALL)
        self.assertIn("User=xray", INSTALL)
        self.assertIn(
            "ExecStart=/usr/local/bin/xray run -config "
            "/usr/local/etc/xray/config.json", INSTALL)


class BlackholeReplacement(unittest.TestCase):
    def test_blocked_is_freedom_firewall_not_blackhole(self):
        cfg = manage.xray_config(state())
        outbounds = {o["tag"]: o for o in cfg["outbounds"]}
        self.assertNotIn("blackhole",
                         [o["protocol"] for o in cfg["outbounds"]])
        self.assertEqual(outbounds["blocked"]["protocol"], "freedom")
        self.assertEqual(outbounds["blocked"]["settings"],
                         {"firewall": [{"action": "block"}]})
        self.assertEqual(outbounds["direct"]["protocol"], "freedom")
        rules = cfg["routing"]["rules"]
        self.assertIn({"type": "field", "ip": ["geoip:private"],
                       "outboundTag": "blocked"}, rules)


class RenewAfterExpiryOrQuota(unittest.TestCase):
    def renew(self, st, kind, name="alice", days=30, **kw):
        calls = []
        with mock.patch.object(
                manage, "system_run",
                side_effect=lambda cmd, **k: calls.append((cmd, k))), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            result = manage.renew(st, kind, name, days, **kw)
        return result, calls, out.getvalue()

    def test_ssh_expired_and_quota_used_renews_working(self):
        # Shadow double-locked, as quota-disable + operator lock stacks.
        pathlib.Path(TMP, "shadow").write_text(
            "alice:!!$6$rounds=5000$salt$hash:20000:0:99999:7:::\n")
        st = state(ssh=[acct()])
        result, calls, text = self.renew(st, "ssh")
        self.assertFalse(result["disabled"])
        self.assertEqual(result["used_bytes"], 0)
        self.assertGreater(result["expiry"], TODAY.isoformat())
        self.assertIn("usage reset", text)
        # expiry pushed to the system user, password fully unlocked
        self.assertIn((["usermod", "-e", result["expiry"], "alice"],
                       {"check": False}), calls)
        chpasswd = [k for c, k in calls if c == ["chpasswd", "-e"]]
        self.assertEqual(len(chpasswd), 1)
        self.assertEqual(chpasswd[0]["input"],
                         "alice:$6$rounds=5000$salt$hash\n")

    def test_xray_each_protocol_expired_quota_renews_into_config(self):
        for proto in ("vmess", "vless", "trojan", "shadowsocks"):
            secret = ("12345678-1234-4234-8234-123456789abc"
                      if proto in ("vmess", "vless") else "s3cret-pw")
            st = state(xray=[acct(protocol=proto, secret=secret)])
            result, _calls, _text = self.renew(st, proto)
            self.assertFalse(result["disabled"], proto)
            self.assertEqual(result["used_bytes"], 0, proto)
            self.assertEqual(result["secret"], secret, proto)
            self.assertEqual(result["last_counter"], 555, proto)
            cfg = json.loads(pathlib.Path(
                TMP, "xray-config.json").read_text())
            clients = []
            for inbound in cfg["inbounds"]:
                if inbound["protocol"] == proto:
                    clients += inbound["settings"].get(
                        "clients", inbound["settings"].get("users", []))
            self.assertTrue(clients, proto)
            self.assertIn(secret, json.dumps(clients), proto)

    def test_hysteria_expired_quota_renews_into_yaml(self):
        st = state(hysteria=[acct(protocol="hysteria", secret="hy-pw")])
        result, _calls, _text = self.renew(st, "hysteria")
        self.assertFalse(result["disabled"])
        self.assertEqual(result["used_bytes"], 0)
        self.assertEqual(result["secret"], "hy-pw")
        yaml = pathlib.Path(TMP, "hysteria.yaml").read_text()
        self.assertIn('"alice": "hy-pw"', yaml)

    def test_quota_only_not_expired_also_resets(self):
        st = state(xray=[acct(protocol="vless", expiry=FUTURE,
                              secret="12345678-1234-4234-8234-123456789abc")])
        result, _c, _t = self.renew(st, "vless")
        self.assertFalse(result["disabled"])
        self.assertEqual(result["used_bytes"], 0)

    def test_early_renew_of_live_account_keeps_usage(self):
        st = state(xray=[acct(protocol="vless", expiry=FUTURE, used=40,
                              disabled=False, reason="",
                              secret="12345678-1234-4234-8234-123456789abc")])
        result, _c, _t = self.renew(st, "vless")
        self.assertEqual(result["used_bytes"], 40)
        self.assertFalse(result["disabled"])

    def test_manual_lock_survives_renew(self):
        st = state(xray=[acct(protocol="vless",
                              reason="locked by operator",
                              secret="12345678-1234-4234-8234-123456789abc")])
        result, _c, text = self.renew(st, "vless")
        self.assertTrue(result["disabled"])
        self.assertIn("unlock it explicitly", text)


class SshLockNormalisation(unittest.TestCase):
    def run_lock(self, shadow, locked):
        pathlib.Path(TMP, "shadow").write_text(shadow)
        calls = []
        with mock.patch.object(
                manage, "system_run",
                side_effect=lambda cmd, **k: calls.append((cmd, k))):
            manage._ssh_set_locked("alice", locked)
        return calls

    def test_lock_adds_exactly_one_bang(self):
        calls = self.run_lock("alice:$6$salt$hash:1:0:99999:7:::\n", True)
        self.assertEqual(calls[0][1]["input"], "alice:!$6$salt$hash\n")

    def test_already_correct_is_a_noop(self):
        self.assertEqual(
            self.run_lock("alice:!$6$salt$hash:1:0:99999:7:::\n", True), [])
        self.assertEqual(
            self.run_lock("alice:$6$salt$hash:1:0:99999:7:::\n", False), [])

    def test_no_password_field_falls_back_to_usermod(self):
        calls = self.run_lock("alice:*:1:0:99999:7:::\n", False)
        self.assertEqual(calls[0][0], ["usermod", "-U", "alice"])


if __name__ == "__main__":
    unittest.main()

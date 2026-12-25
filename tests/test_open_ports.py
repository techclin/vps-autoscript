"""v1.0.3: all ports open by default, and the persistent Ports menu.

UFW is mocked and recorded; nothing here runs UFW, iptables, an
installer or a service. One fake below simulates the skip-existing
semantics proven on live UFW (Ubuntu 22.04, 2026-12-16); proof of
the fix itself still needs a real box and external TCP and UDP
checks in both modes.
"""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="ports-test-")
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
MANAGE = (ROOT / "manage.py").read_text(encoding="utf-8")


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manage = load("manage_ports_under_test", "manage.py")
telegram = load("telegram_ports_under_test", "telegram_bot.py")

NOTE = ("Incoming TCP + UDP together. Outgoing always stays open, "
        "or tunnels and updates would break.")
OPTIONS = ("View current ports",
           "Open all ports not used by the script",
           "Close all ports not used by the script",
           "Open a specific port",
           "Close a specific port")


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="ports-case-"))
        self.state_path = self.dir / "ports.json"
        self.defaults = self.dir / "ufw"
        self.defaults.write_text(
            'IPV6=yes\nDEFAULT_FORWARD_POLICY="ACCEPT"\n')
        for name, value in (("PORTS_STATE_PATH", str(self.state_path)),
                            ("UFW_DEFAULTS_PATH", str(self.defaults)),
                            ("LIB_DIR", str(self.dir))):
            patcher = mock.patch.object(manage, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.calls = []
        self.ufw_active = True
        self.verbose = None
        patcher = mock.patch.object(manage, "_ufw", self.fake_ufw)
        patcher.start()
        self.addCleanup(patcher.stop)

    def fake_ufw(self, *args, check=True):
        self.calls.append(args)
        if args[:1] == ("status",):
            if self.verbose is not None and len(args) > 1:
                text = self.verbose
            else:
                text = ("Status: active\n" if self.ufw_active
                        else "Status: inactive\n")
            return subprocess.CompletedProcess(["ufw", *args], 0, text, "")
        return subprocess.CompletedProcess(["ufw", *args], 0, "", "")

    def save(self, mode, specific=None):
        self.state_path.write_text(json.dumps(
            {"mode": mode, "specific": specific or {}}) + "\n")

    def index(self, call):
        return self.calls.index(call)

    def script_specs(self):
        return ([f"{p}/tcp" for p in manage.SCRIPT_PUBLIC_TCP]
                + [f"{p}/udp" for p in manage.SCRIPT_PUBLIC_UDP]
                + ["20000:30000/udp", "40000:40999/udp"])


class Backend(Base):
    def test_missing_is_open_and_apply_writes_and_opens(self):
        self.assertEqual(manage.ports_settings(),
                         {"mode": "open", "specific": {}})
        self.assertFalse(self.state_path.exists())
        settings = manage.apply_ports_settings()
        self.assertEqual(settings, {"mode": "open", "specific": {}})
        self.assertEqual(json.loads(self.state_path.read_text()), settings)
        allow = self.index(("default", "allow", "incoming"))
        self.assertIn(("default", "allow", "outgoing"), self.calls)
        self.assertNotIn(("default", "deny", "incoming"), self.calls)
        # The old per-port allows go only after allow is live.
        for spec in self.script_specs():
            self.assertGreater(
                self.index(("--force", "delete", "allow", "in", spec)),
                allow, spec)
        self.assertNotIn("reset", [a for call in self.calls for a in call])

    def test_close_all_allows_script_first_then_denies(self):
        self.save("open", {"3000": "open", "4000": "closed"})
        settings = manage.change_ports("close-all")
        self.assertEqual(settings, {"mode": "closed", "specific": {}})
        deny = self.index(("default", "deny", "incoming"))
        self.assertLess(self.index(("default", "allow", "outgoing")), deny)
        for spec in self.script_specs():
            self.assertLess(
                self.index(("prepend", "allow", "in", spec)), deny, spec)
        self.assertNotIn(("default", "allow", "incoming"), self.calls)
        # Each script allow deletes its contrary deny first, or live
        # UFW would skip the allow as an existing rule.
        for spec in self.script_specs():
            self.assertLess(
                self.index(("--force", "delete", "deny", "in", spec)),
                self.index(("prepend", "allow", "in", spec)), spec)
        # Removed specifics are cleared after the deny, so the closed
        # one is never briefly open; nothing unrelated is deleted:
        # the script contrary denies plus those four are every delete.
        for action, spec in (("allow", "3000/tcp"), ("allow", "3000/udp"),
                             ("deny", "4000/tcp"), ("deny", "4000/udp")):
            self.assertGreater(
                self.index(("--force", "delete", action, "in", spec)), deny)
        deletes = [c for c in self.calls if "delete" in c]
        self.assertEqual(len(deletes), len(self.script_specs()) + 4)
        self.assertNotIn("reset", [a for call in self.calls for a in call])

    def test_open_all_allows_first_then_deletes_managed(self):
        self.save("closed", {"3000": "open", "4000": "closed"})
        self.assertEqual(manage.change_ports("open-all"),
                         {"mode": "open", "specific": {}})
        allow = self.index(("default", "allow", "incoming"))
        for spec in self.script_specs():
            self.assertGreater(
                self.index(("--force", "delete", "allow", "in", spec)),
                allow, spec)
        for action, spec in (("allow", "3000/tcp"), ("deny", "4000/udp")):
            self.assertGreater(
                self.index(("--force", "delete", action, "in", spec)),
                allow)
        self.assertIn(("default", "allow", "outgoing"), self.calls)
        self.assertNotIn(("default", "deny", "incoming"), self.calls)

    def test_specific_pairs_in_both_modes_and_transitions(self):
        # Closed mode, open one: the TCP+UDP allow pair is prepended
        # before the deny default is (re)stated.
        self.save("closed")
        settings = manage.change_ports("open", "3000")
        self.assertEqual(settings["specific"], {"3000": "open"})
        deny = self.index(("default", "deny", "incoming"))
        for proto in ("tcp", "udp"):
            self.assertLess(
                self.index(("prepend", "allow", "in", f"3000/{proto}")),
                deny)
        # Open mode, close one: the deny pair lands before default
        # allow, so applying can never briefly open it.
        self.calls.clear()
        self.save("open")
        manage.change_ports("close", 3000)
        allow = self.index(("default", "allow", "incoming"))
        for proto in ("tcp", "udp"):
            self.assertLess(
                self.index(("prepend", "deny", "in", f"3000/{proto}")),
                allow)
        # Changing a specific port: the contrary rule is deleted
        # BEFORE the new one is prepended, once per proto and not
        # again afterwards. Live UFW treats allow and deny for one
        # port/proto as the same existing rule, so the old order
        # (add, then delete the stale opposite) silently left no
        # rule at all.
        self.calls.clear()
        manage.change_ports("open", 3000)
        for proto in ("tcp", "udp"):
            delete = ("--force", "delete", "deny", "in", f"3000/{proto}")
            self.assertLess(
                self.index(delete),
                self.index(("prepend", "allow", "in", f"3000/{proto}")))
            self.assertEqual(self.calls.count(delete), 1, proto)
        # A specific exception in the mode that already agrees is still
        # a managed pair, not a no-op an operator rule could beat.
        self.calls.clear()
        self.save("closed")
        manage.change_ports("close", 4000)
        self.assertIn(("prepend", "deny", "in", "4000/tcp"), self.calls)
        self.assertIn(("prepend", "deny", "in", "4000/udp"), self.calls)

    def test_apply_preserves_a_closed_choice_exactly(self):
        self.save("closed", {"3000": "open", "4000": "closed"})
        before = self.state_path.read_bytes()
        settings = manage.apply_ports_settings()
        self.assertEqual(settings["mode"], "closed")
        self.assertEqual(self.state_path.read_bytes(), before)
        self.assertNotIn(("default", "allow", "incoming"), self.calls)
        self.assertIn(("prepend", "allow", "in", "3000/udp"), self.calls)
        self.assertIn(("prepend", "deny", "in", "4000/tcp"), self.calls)

    def test_invalid_state_is_a_clear_error_never_a_reset(self):
        for text in ("not json", "", "[]",
                     '{"mode": "ajar", "specific": {}}',
                     '{"mode": "closed"}',
                     '{"mode": "closed", "specific": [], "x": 1}',
                     '{"mode": "closed", "specific": {"22": "closed"}}',
                     '{"mode": "closed", "specific": {"25000": "open"}}',
                     '{"mode": "closed", "specific": {"03000": "open"}}',
                     '{"mode": "closed", "specific": {"3000": "ajar"}}'):
            self.state_path.write_text(text)
            with self.assertRaises(manage.ManageError) as caught:
                manage.ports_settings()
            self.assertIn("not reset", str(caught.exception), text)
            self.assertEqual(self.state_path.read_text(), text)
            with self.assertRaises(manage.ManageError):
                manage.apply_ports_settings()
            self.assertEqual(self.calls, [], text)

    def test_validation_protected_hopping_and_shapes(self):
        for port in sorted(set(manage.SCRIPT_PUBLIC_TCP)
                           | set(manage.SCRIPT_PUBLIC_UDP)):
            with self.assertRaises(manage.ManageError) as caught:
                manage.validate_specific_port(port)
            self.assertIn("used by this script", str(caught.exception))
        for port in (20000, 25000, 30000):
            with self.assertRaises(manage.ManageError) as caught:
                manage.validate_specific_port(str(port))
            self.assertIn("redirected to Hysteria2",
                          str(caught.exception))
        for value in (True, False, 3000.0, 0, 65536, -1, None, "",
                      "3000:3001", "3000-3001", "3000,4000", "3000/tcp",
                      "+3000", "3 000", [3000]):
            with self.assertRaises(manage.ManageError, msg=repr(value)):
                manage.validate_specific_port(value)
        for value, port in (("3000", 3000), (1, 1), (19999, 19999),
                            (30001, 30001), (65535, 65535)):
            self.assertEqual(manage.validate_specific_port(value), port)

    def test_defaults_file_enable_reload_and_aftercare(self):
        self.defaults.write_text(
            'IPV6=no\nDEFAULT_FORWARD_POLICY="DROP"\nOTHER=kept\n')
        manage.apply_ports_settings()
        text = self.defaults.read_text()
        self.assertIn("IPV6=yes\n", text)
        self.assertIn('DEFAULT_FORWARD_POLICY="ACCEPT"\n', text)
        self.assertIn("OTHER=kept\n", text)
        # A live firewall whose defaults file changed is reloaded; an
        # inactive one is enabled only with every rule already stored.
        self.assertLess(self.index(("reload",)),
                        self.index(("default", "allow", "incoming")))
        self.calls.clear()
        self.ufw_active = False
        self.save("closed")
        with mock.patch.object(manage, "_ports_aftercare") as aftercare:
            manage.apply_ports_settings()
        aftercare.assert_called_once_with()
        self.assertLess(self.index(("default", "deny", "incoming")),
                        self.index(("--force", "enable")))
        self.assertNotIn(("reload",), self.calls)
        # Aftercare restarts only running units; nat.sh is reapplied.
        with mock.patch.object(manage, "_unit_active", return_value=True), \
                mock.patch.object(manage, "system_run") as run:
            manage._ports_aftercare()
        self.assertEqual([c.args[0] for c in run.call_args_list],
                         [["systemctl", "restart", "fail2ban"],
                          ["systemctl", "restart",
                           "vps-autoscript-session-watch"]])
        nat = self.dir / "nat.sh"
        nat.write_text("#!/usr/bin/env bash\n")
        nat.chmod(0o755)
        with mock.patch.object(manage, "system_run") as run:
            manage._reapply_nat()
        run.assert_called_once_with([str(nat)])

    def test_verify_checks_the_saved_policy(self):
        self.save("closed", {"3000": "open"})
        self.verbose = ("Status: active\n"
                        "Default: deny (incoming), allow (outgoing), "
                        "allow (routed)\n")
        self.assertEqual(manage.ports_verify()["mode"], "closed")
        self.verbose = ("Status: active\n"
                        "Default: allow (incoming), allow (outgoing)\n")
        with self.assertRaises(manage.ManageError):
            manage.ports_verify()
        self.verbose = ("Status: inactive\n"
                        "Default: deny (incoming), allow (outgoing)\n")
        with self.assertRaises(manage.ManageError):
            manage.ports_verify()
        self.verbose = ("Status: active\n"
                        "Default: deny (incoming), allow (outgoing)\n")
        self.defaults.write_text(
            'IPV6=no\nDEFAULT_FORWARD_POLICY="ACCEPT"\n')
        with self.assertRaises(manage.ManageError) as caught:
            manage.ports_verify()
        self.assertIn("IPV6", str(caught.exception))

    def test_cli_plain_and_close_all_needs_yes(self):
        self.save("closed", {"3000": "open", "4000": "closed"})
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            manage.ports_cli("status")
        self.assertEqual(out.getvalue().splitlines(), [
            "mode: closed", "mode label: Script ports only",
            "specific opened: 3000", "specific closed: 4000",
            "outgoing: open", NOTE])
        with self.assertRaises(manage.ManageError) as caught:
            manage.ports_cli("close-all")
        self.assertIn("Other apps will become unreachable. "
                      "Script ports stay open.", str(caught.exception))
        self.assertEqual(self.calls, [])
        out = io.StringIO()
        with mock.patch.object(manage, "ports_status", return_value=[
                {"protocol": "tcp", "ports": "443", "what": "TLS",
                 "mark": "up"}]), contextlib.redirect_stdout(out):
            manage.ports_cli()
        self.assertIn("mode: closed", out.getvalue())
        self.assertIn("443", out.getvalue())     # the existing table
        # The installer path: ports never loads the account state.
        out = io.StringIO()
        with mock.patch.object(manage, "load_state",
                               side_effect=AssertionError("state loaded")), \
                contextlib.redirect_stdout(out):
            self.assertEqual(manage.main(["ports", "status"]), 0)
        with self.assertRaises(manage.ManageError):
            manage.ports_cli("open")
        with self.assertRaises(manage.ManageError):
            manage.ports_cli("status", "3000")


class SkipExistingUfw:
    """Live UFW semantics (Ubuntu 22.04, 2026-12-16), not a recorder.

    Rules are keyed by port/proto alone: prepending is skipped when
    that spec already exists, whatever the action ("Skipping
    inserting existing rule"), and delete removes only a rule whose
    action matches, reporting a non-existent rule otherwise.
    """

    def __init__(self, rules=None, incoming="allow"):
        self.rules = dict(rules or {})
        self.incoming = incoming
        self.outgoing = "allow"
        self.active = True
        self.calls = []

    def __call__(self, *args, check=True):
        self.calls.append(args)

        def done(code=0, text=""):
            return subprocess.CompletedProcess(["ufw", *args], code,
                                               text, "")

        if args[:1] == ("status",):
            return done(text="Status: %s\n"
                        % ("active" if self.active else "inactive"))
        if args[0] == "prepend":
            _prepend, action, direction, spec = args
            assert direction == "in", args
            if spec in self.rules:
                return done(text="Skipping inserting existing rule\n")
            self.rules[spec] = action
            return done()
        if args[:2] == ("--force", "delete"):
            _force, _delete, action, direction, spec = args
            assert direction == "in", args
            if self.rules.get(spec) != action:
                return done(1, "ERROR: Could not delete "
                               "non-existent rule\n")
            del self.rules[spec]
            return done()
        if args[0] == "default":
            if args[2] == "incoming":
                self.incoming = args[1]
            else:
                self.outgoing = args[1]
            return done()
        if args in (("--force", "enable"), ("reload",)):
            self.active = True
            return done()
        raise AssertionError(f"unexpected ufw call {args!r}")


class RealUfwSkipExisting(Base):
    """Regression for the live 2026-12-16 flip bug: "Port 18080
    closed" left no rule at all, because the deny was skipped over
    the existing allow and the stale allow was then deleted."""

    def run_with(self, fake, func, *args):
        with mock.patch.object(manage, "_ufw", fake):
            return func(*args)

    def test_fake_really_skips_existing_and_deletes_by_action(self):
        fake = SkipExistingUfw()
        fake("prepend", "allow", "in", "18099/tcp")
        skipped = fake("prepend", "deny", "in", "18099/tcp")
        self.assertIn("Skipping inserting existing rule", skipped.stdout)
        self.assertEqual(fake.rules, {"18099/tcp": "allow"})
        fake("--force", "delete", "deny", "in", "18099/tcp")
        self.assertEqual(fake.rules, {"18099/tcp": "allow"})
        fake("--force", "delete", "allow", "in", "18099/tcp")
        self.assertEqual(fake.rules, {})

    def test_open_mode_close_specific_after_allow_ends_denied(self):
        self.save("open", {"18080": "open"})
        fake = SkipExistingUfw({"18080/tcp": "allow",
                                "18080/udp": "allow",
                                "9999/tcp": "allow"})  # unrelated
        settings = self.run_with(fake, manage.change_ports,
                                 "close", 18080)
        self.assertEqual(settings["specific"], {"18080": "closed"})
        self.assertEqual(fake.rules["18080/tcp"], "deny")
        self.assertEqual(fake.rules["18080/udp"], "deny")
        self.assertEqual(fake.rules["9999/tcp"], "allow")
        self.assertEqual((fake.incoming, fake.outgoing),
                         ("allow", "allow"))
        self.assertNotIn("reset", [a for c in fake.calls for a in c])

    def test_closed_mode_open_specific_after_deny_ends_allowed(self):
        self.save("closed", {"3000": "closed"})
        fake = SkipExistingUfw({"3000/tcp": "deny", "3000/udp": "deny",
                                "9999/udp": "deny"}, incoming="deny")
        settings = self.run_with(fake, manage.change_ports, "open", 3000)
        self.assertEqual(settings["specific"], {"3000": "open"})
        self.assertEqual(fake.rules["3000/tcp"], "allow")
        self.assertEqual(fake.rules["3000/udp"], "allow")
        self.assertEqual(fake.rules["9999/udp"], "deny")
        self.assertEqual((fake.incoming, fake.outgoing),
                         ("deny", "allow"))

    def test_installer_apply_beats_operator_opposite_specifics(self):
        # old == new on apply, so no saved-setting diff can be what
        # deletes the contrary rule; the add itself must do it.
        for mode, incoming in (("open", "allow"), ("closed", "deny")):
            with self.subTest(mode=mode):
                self.save(mode, {"3000": "closed", "4000": "open"})
                fake = SkipExistingUfw(
                    {"3000/tcp": "allow", "3000/udp": "allow",
                     "4000/tcp": "deny", "4000/udp": "deny"},
                    incoming=incoming)
                self.run_with(fake, manage.apply_ports_settings)
                self.assertEqual(fake.rules["3000/tcp"], "deny")
                self.assertEqual(fake.rules["3000/udp"], "deny")
                self.assertEqual(fake.rules["4000/tcp"], "allow")
                self.assertEqual(fake.rules["4000/udp"], "allow")
                self.assertEqual(fake.incoming, incoming)

    def test_operator_deny_on_script_ports_ends_allowed_closed(self):
        self.save("closed")
        fake = SkipExistingUfw({"22/tcp": "deny", "443/udp": "deny",
                                "20000:30000/udp": "deny",
                                "9999/tcp": "deny"}, incoming="deny")
        self.run_with(fake, manage.apply_ports_settings)
        for spec in self.script_specs():
            self.assertEqual(fake.rules[spec], "allow", spec)
        self.assertEqual(fake.rules["9999/tcp"], "deny")
        self.assertEqual((fake.incoming, fake.outgoing),
                         ("deny", "allow"))


class InstallerAndGuards(unittest.TestCase):
    def test_components_first_then_apply_and_verify(self):
        fetch = INSTALL.index('fetch_component manage.py')
        apply_at = INSTALL.index('"$LIB_DIR/manage.py" ports apply')
        self.assertLess(fetch, apply_at)
        self.assertIn('step "Configuring UFW ports (TCP + UDP; '
                      'all open by default)"', INSTALL)
        self.assertLess(INSTALL.index("Configuring UFW ports"), apply_at)
        self.assertIn('check_cmd "UFW ports setting applied (TCP + UDP)"',
                      INSTALL)
        self.assertIn('"$LIB_DIR/manage.py" ports verify', INSTALL)
        # One backend owns the policy: no UFW policy is duplicated in
        # bash, and the firewall is never reset anywhere.
        self.assertNotRegex(INSTALL, r"(?m)^\s*ufw\b")
        self.assertNotIn("ufw reset", INSTALL + MANAGE)
        self.assertNotIn("ufw_all_ports_open", INSTALL)

    def test_script_port_lists_agree(self):
        def listed(name):
            body = re.search(rf"(?ms)^{name}=\((.*?)\)", INSTALL).group(1)
            return tuple(int(n) for n in body.split())
        self.assertEqual(listed("PUBLIC_TCP"), manage.SCRIPT_PUBLIC_TCP)
        self.assertEqual(listed("PUBLIC_UDP"), manage.SCRIPT_PUBLIC_UDP)
        self.assertIn(22, manage.SCRIPT_PUBLIC_TCP)
        self.assertIn(53, manage.SCRIPT_PUBLIC_UDP)

    def test_no_script_rule_blocks_ordinary_outgoing(self):
        self.assertNotIn('"OUTPUT"', MANAGE)
        self.assertNotRegex(INSTALL, r"iptables[^\n]*\bOUTPUT\b")
        self.assertNotIn('"deny", "outgoing"', MANAGE)
        self.assertNotIn('"out"', MANAGE.split("def _ufw_add_rule")[1]
                         .split("def _ufw_delete_rule")[0])
        # The exceptions that stay are not host firewall port blocks:
        # an off-by-default Xray QUIC toggle and proxy private-address
        # routing.
        self.assertIn('state["block_quic"] = bool(state.get("block_quic", False))',
                      MANAGE)
        self.assertIn('if state.get("block_quic") else []', MANAGE)
        self.assertIn('"geoip:private"', MANAGE)

    def test_hopping_is_local_destination_only(self):
        narrow = ("iptables -t nat -C PREROUTING -p udp -m addrtype "
                  "--dst-type LOCAL --dport 20000:30000")
        self.assertIn(narrow, INSTALL)
        # Reruns remove the old broad rule that also caught OpenVPN
        # clients' forwarded UDP to the internet.
        self.assertIn("while iptables -t nat -D PREROUTING -p udp "
                      "--dport 20000:30000", INSTALL)
        self.assertIn("-m addrtype --dst-type LOCAL \\\n"
                      "        --dport 20000:30000", INSTALL)
        self.assertIn('"--dst-type", "LOCAL"', MANAGE)  # uninstall

    def test_nat_checks_are_silent(self):
        # iptables-nft -C prints the matching rule to stdout, so
        # 2>/dev/null alone put ten iptables lines into every ports
        # change (checks per network, plus the hopping one).
        nat = INSTALL.split('cat > "$LIB_DIR/nat.sh" <<\'EOF\'\n')[1] \
            .split("\nEOF\n")[0]
        checks = [line for line in nat.splitlines()
                  if line.strip().startswith("iptables")
                  and " -C " in line]
        self.assertEqual(len(checks), 6)
        for line in checks:
            self.assertIn(">/dev/null 2>&1", line)
            self.assertNotIn("2>/dev/null", line)

    def test_explicit_drops_still_present(self):
        self.assertIn("systemctl enable --now fail2ban", INSTALL)
        self.assertIn("ignoreip = 127.0.0.1/8 ::1", INSTALL)
        self.assertIn('chain = "VPS-SOCKS-LIMIT"', MANAGE)
        self.assertIn('for port in ("1080", "1081", "3128")', MANAGE)
        self.assertIn('run("-I", "INPUT", "1", "-p", "tcp", "--dport", '
                      'port, "-j", chain)', MANAGE)
        self.assertIn('"-j", "DROP")', MANAGE)

    def test_danted_log_is_logrotate_readable(self):
        # Live 2026-12-16: daily logrotate failed, Permission denied
        # on root-owned 640 danted.log under su $XRAY_USER.
        self.assertIn('chown "$XRAY_USER":root '
                      '/var/log/vps-autoscript/danted.log', INSTALL)


class Panels(Base):
    def test_terminal_box_and_menu(self):
        self.assertEqual(manage.PORTS_OPTIONS, OPTIONS)
        self.assertEqual(manage.PORTS_NOTE, NOTE)
        settings = {"mode": "closed",
                    "specific": {"3000": "open", "4000": "closed"}}
        for width in (80, 40):
            lines = manage._ports_menu_box(width, settings)
            self.assertTrue(all(manage._vlen(line) == width
                                for line in lines), width)
        text = "\n".join(manage._ports_menu_box(80, settings))
        for piece in ("3 · PORTS", "Script ports only",
                      "Specific opened", "3000", "Specific closed",
                      "4000", "Outgoing", "Incoming TCP + UDP together.",
                      "Back", "Main menu"):
            self.assertIn(piece, text)
        positions = [text.index(option) for option in OPTIONS]
        self.assertEqual(positions, sorted(positions))
        # The 19 are not renumbered: Ports is still option 3.
        self.assertEqual(manage.system_tool("ports")[0], 3)
        self.assertEqual(len(manage.SYSTEM_TOOLS), 19)

        state = {"domain": "example.com"}
        out = io.StringIO()
        with mock.patch.object(manage, "server_ipv4",
                               return_value="192.0.2.1"), \
                mock.patch.object(manage, "change_ports") as change, \
                mock.patch("builtins.input",
                           side_effect=["3", "n", "", "0"]), \
                contextlib.redirect_stdout(out):
            self.assertEqual(manage._ports_menu(state), "back")
        change.assert_not_called()          # y/N defaults to no
        self.assertIn("Other apps will become unreachable. "
                      "Script ports stay open.", out.getvalue())
        self.assertIn("cancelled", out.getvalue())
        out = io.StringIO()
        with mock.patch.object(manage, "server_ipv4",
                               return_value="192.0.2.1"), \
                mock.patch("builtins.input",
                           side_effect=["5", "3000", "", "m"]), \
                contextlib.redirect_stdout(out):
            self.assertEqual(manage._ports_menu(state), "main")
        self.assertEqual(manage.ports_settings()["specific"],
                         {"3000": "closed"})
        self.assertIn("port 3000 closed (incoming TCP + UDP)",
                      out.getvalue())

    def test_telegram_parity_callbacks_and_flow(self):
        panel = telegram.Panel(mg=manage)
        self.save("closed", {"3000": "open"})

        def buttons(screen):
            return [(b["text"], b["callback_data"])
                    for row in screen[1]["inline_keyboard"] for b in row]

        screen = panel.ports_screen()
        for piece in ("3. Ports", "Script ports only", "Specific opened",
                      "3000", "Specific closed", "Outgoing", NOTE):
            self.assertIn(piece, screen[0])
        self.assertEqual(
            buttons(screen)[:5],
            [(f"{n}. {label}", f"st|ports|{sub}")
             for n, (label, sub) in enumerate(
                 zip(OPTIONS, ("view", "open-all", "close-all", "open",
                               "close")), 1)])
        self.assertEqual([c for _t, c in buttons(screen)[5:]],
                         ["st|group|1", "menu"])   # Back / Main
        # The old direct callbacks land on the menu, not a crash.
        for data in ("ports", "st|ports"):
            old, _flow, _clear = panel.handle_callback(data)
            self.assertIn("Script ports only", old[0], data)
        with mock.patch.object(manage, "ports_status", return_value=[
                {"protocol": "tcp", "ports": "443", "what": "TLS",
                 "mark": "up"}]):
            table, _f, _c = panel.handle_callback("st|ports|view")
        self.assertIn("1. View current ports", table[0])
        self.assertIn("443", table[0])
        # Close all confirms first; only the Yes button acts.
        with mock.patch.object(manage, "change_ports",
                               return_value={"mode": "closed",
                                             "specific": {}}) as change:
            confirm, _f, _c = panel.handle_callback("st|ports|close-all")
            change.assert_not_called()
            self.assertIn("Other apps will become unreachable. "
                          "Script ports stay open.", confirm[0])
            self.assertIn("st|ports|close-allyes",
                          [c for _t, c in buttons(confirm)])
            done, _f, _c = panel.handle_callback("st|ports|close-allyes")
            change.assert_called_once_with("close-all", None)
            self.assertIn("Script ports only", done[0])
        # The specific-port text flow, with a refusal re-asked.
        screen, flow, _c = panel.handle_callback("st|ports|open")
        self.assertIn("Port number to open?", screen[0])
        again, finished = panel.advance_flow(flow, "22")
        self.assertFalse(finished)
        self.assertIn("used by this script", again[0])
        done, finished = panel.advance_flow(flow, "4000")
        self.assertTrue(finished)
        self.assertIn("Port 4000 opened", done[0])
        self.assertEqual(manage.ports_settings()["specific"]["4000"],
                         "open")


class ListenerBinds(unittest.TestCase):
    def test_internal_services_are_loopback_bound(self):
        for text in ("listen 127.0.0.1:10080 default_server;",
                     "listen 127.0.0.1:10008",
                     "Environment=WS_LISTEN_HOST=127.0.0.1",
                     "Environment=PAYLOAD_LISTEN_HOST=127.0.0.1",
                     'server.bind(("127.0.0.1", port))',  # udpgw
                     "management 127.0.0.1 $mgmt",
                     "dnstt-server -udp 127.0.0.1:10053",
                     "10012 10014 10015 10016 10020 10021 10080 10085"):
            self.assertIn(text, INSTALL)
        for text in ('"tag": "api", "listen": "127.0.0.1", "port": 10085',
                     'f"{proto}-ws", "127.0.0.1"',
                     'f"{proto}-grpc", "127.0.0.1"',
                     '"127.0.0.1:10014"'):
            self.assertIn(text, MANAGE)

    def test_intended_public_services_unchanged(self):
        for text in ("bind :80", "bind :443 ssl", "accept = 445",
                     "accept = 777", "internal: 0.0.0.0 port = 1080",
                     "port 1194"):
            self.assertIn(text, INSTALL)
        self.assertIn('"listen: :443"', MANAGE)
        self.assertIn('"shadowsocks-direct", None, 8388', MANAGE)
        panel = ROOT / "web_panel.py"
        if panel.exists():
            source = panel.read_text(encoding="utf-8")
            self.assertIn('"VPS_AUTOSCRIPT_PANEL_BIND", "0.0.0.0"', source)
            self.assertIn("is loopback only", source)  # plain HTTP mode


class Release(unittest.TestCase):
    def test_version_changelog_readme_and_manifest(self):
        self.assertEqual(
            re.findall(r'(?m)^SCRIPT_VERSION="([^"]+)"$', INSTALL),
            ["1.0.10"])
        manifest = json.loads((ROOT / "versions.json").read_text())
        self.assertIn([v["version"] for v in manifest["versions"]],
                      (["1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4", "1.0.5", "1.0.6", "1.0.7", "1.0.8", "1.0.9"],
                       ["1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4", "1.0.5", "1.0.6", "1.0.7", "1.0.8", "1.0.9", "1.0.10"]))
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertRegex(changelog, r"(?m)^## v?1\.0\.3$")
        self.assertIn("All ports are open by default, TCP and UDP",
                      changelog)
        self.assertIn("Ports menu", changelog)
        self.assertIn("outgoing always stays open", changelog)
        self.assertIn("loopback", changelog)
        readme = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertIn("all ports are open by default", readme.lower())
        self.assertIn("TCP and UDP", readme)
        self.assertIn("3. Ports", readme)
        self.assertIn("outgoing always stays open", readme)

    def test_global_strings_in_all_14_languages(self):
        if "MSG_en[configuring_ufw]" not in INSTALL:
            self.skipTest("not the multi-language edition")
        for key in ("configuring_ufw", "ufw_all_ports_open"):
            rows = re.findall(r"(?m)^MSG_([A-Za-z_]+)\[%s\]=(.*)$" % key,
                              INSTALL)
            self.assertEqual(len(rows), 14, key)
            self.assertEqual(len({lang for lang, _ in rows}), 14, key)
            for lang, text in rows:
                self.assertIn("TCP + UDP", text, (key, lang))


if __name__ == "__main__":
    unittest.main()

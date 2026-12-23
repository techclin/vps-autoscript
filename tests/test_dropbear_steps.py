"""Dropbear version menu, installer step screens, panel HTTPS redirect."""
import contextlib
import http.client
import importlib.util
import io
import json
import os
import pathlib
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="dropbear-test-")
os.environ.update({
    "VPS_AUTOSCRIPT_TEST": "1",
    "VPS_AUTOSCRIPT_ETC_DIR": TMP,
    "VPS_AUTOSCRIPT_STATE": os.path.join(TMP, "state.json"),
    "VPS_AUTOSCRIPT_MANAGE": str(ROOT / "manage.py"),
    "VPS_AUTOSCRIPT_NO_GEO": "1",
    "VPS_AUTOSCRIPT_PANEL_AUTH": os.path.join(TMP, "web-panel.json"),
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


manage = load("manage_dropbear_under_test", "manage.py")
telegram = load("telegram_dropbear_under_test", "telegram_bot.py")


class DropbearBase(unittest.TestCase):
    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp(prefix="db-case-"))
        self.paths = {
            "DROPBEAR_STATE_PATH": str(self.dir / "dropbear-version.json"),
            "DROPBEAR_DROPIN": str(self.dir / "override-vps.conf"),
            "DROPBEAR_LEGACY_DROPIN": str(self.dir / "override-2019.78.conf"),
            "DROPBEAR_CACHE_DIR": str(self.dir / "cache"),
            "DROPBEAR_DEFAULTS": str(self.dir / "dropbear-defaults"),
        }
        pathlib.Path(self.paths["DROPBEAR_DEFAULTS"]).write_text(
            'DROPBEAR_PORT=109\nDROPBEAR_RECEIVE_WINDOW=524288\n'
            'DROPBEAR_EXTRA_ARGS="-p 143 -w -T 5 -K 60 '
            '-b /etc/vps-autoscript/banner.txt"\n')
        self.patchers = [mock.patch.object(manage, k, v)
                         for k, v in self.paths.items()]
        for patcher in self.patchers:
            patcher.start()
        self.addCleanup(lambda: [p.stop() for p in self.patchers])


class Releases(DropbearBase):
    def test_pinned_official_releases(self):
        self.assertEqual(manage.DROPBEAR_VERSIONS[0], "2013.62")
        self.assertNotIn("2011.54", manage.DROPBEAR_VERSIONS)
        self.assertNotIn("2012.55", manage.DROPBEAR_VERSIONS)
        self.assertIn("2019.78", manage.DROPBEAR_VERSIONS)
        self.assertIn("2022.83", manage.DROPBEAR_VERSIONS)
        groups = manage.dropbear_groups()
        self.assertEqual([h for h, _v in groups],
                         ["Older versions", "Newer versions"])
        self.assertEqual(groups[0][1][0], "2020.81")
        self.assertEqual(groups[0][1][-1], "2013.62")
        self.assertEqual(groups[1][1],
                         ["2022.83", "2024.85", "2024.86", "2025.88",
                          "2025.89", "2026.95"])
        flat = groups[0][1] + groups[1][1]
        self.assertEqual(sorted(flat), sorted(manage.DROPBEAR_VERSIONS))
        for version, sha in manage.DROPBEAR_RELEASES:
            self.assertRegex(version, r"^\d{4}\.\d+$")
            self.assertRegex(sha, r"^[0-9a-f]{64}$")
        self.assertIn("ed25519", manage.DROPBEAR_OLD_WARNING)

    def test_choice_detection(self):
        # Fresh/no explicit choice: 2019.78 default (Clinton).
        self.assertEqual(manage.dropbear_choice(), "2019.78")
        self.assertEqual(manage.DROPBEAR_DEFAULT_CHOICE, "2019.78")
        # Explicit Latest is preserved, never overridden by default.
        pathlib.Path(self.paths["DROPBEAR_STATE_PATH"]).write_text(
            json.dumps({"choice": "latest"}))
        self.assertEqual(manage.dropbear_choice(), "latest")
        pathlib.Path(self.paths["DROPBEAR_STATE_PATH"]).unlink()
        pathlib.Path(self.paths["DROPBEAR_LEGACY_DROPIN"]).write_text(
            "[Service]\nExecStart=/usr/local/sbin/dropbear-2019.78 -EF\n")
        self.assertEqual(manage.dropbear_choice(), "2019.78")
        pathlib.Path(self.paths["DROPBEAR_STATE_PATH"]).write_text(
            json.dumps({"choice": "2022.83"}))
        self.assertEqual(manage.dropbear_choice(), "2022.83")

    def test_switch_old_writes_managed_dropin(self):
        binary = str(self.dir / "cache" / "2022.83" / "dropbear")
        with mock.patch.object(manage, "_dropbear_build",
                               return_value=binary), \
                mock.patch.object(manage, "_dropbear_restart_and_verify",
                                  return_value="2022.83"):
            self.assertEqual(manage.dropbear_switch("2022.83"), "2022.83")
        text = pathlib.Path(self.paths["DROPBEAR_DROPIN"]).read_text()
        self.assertIn("Type=simple", text)
        self.assertIn("KillMode=control-group", text)
        self.assertIn(f"ExecStart={binary} -EF -p 109 -W 524288 "
                      "-p 143 -w -T 5 -K 60", text)
        self.assertEqual(manage.dropbear_choice(), "2022.83")

    def test_dropin_filters_unsupported_flags(self):
        # Very old binaries lack -W/-K/-T; the drop-in must not pass
        # flags the binary's -h does not list.
        fake = self.dir / "dropbear-old"
        fake.write_text("#!/bin/sh\necho '-p port -w -b banner -E -F'\n")
        fake.chmod(0o755)
        text = manage._dropbear_dropin_text(str(fake))
        self.assertIn("-p 109", text)
        self.assertIn("-p 143 -w", text)
        self.assertNotIn("-W", text)
        self.assertNotIn("-K", text)
        self.assertNotIn("-T", text)

    def test_apply_default_falls_back_to_latest(self):
        # Fallback chain: 2019.78 -> 2020.81 -> Latest (system).
        # Install never breaks; state shows actual + fallback_from.
        calls = []
        def fake_switch(choice, restart=True):
            calls.append(choice)
            if choice == "2019.78":
                raise manage.ManageError("build failed")
            return choice
        with mock.patch.object(manage, "dropbear_switch",
                               side_effect=fake_switch):
            self.assertEqual(manage.dropbear_apply(), "2020.81")
        self.assertEqual(calls, ["2019.78", "2020.81"])
        state = json.loads(pathlib.Path(
            self.paths["DROPBEAR_STATE_PATH"]).read_text())
        self.assertEqual(state, {"choice": "2020.81",
                                 "fallback_from": "2019.78"})
        self.assertEqual(manage.dropbear_status()["fallback_from"],
                         "2019.78")
        # Both fail -> Latest.
        pathlib.Path(self.paths["DROPBEAR_STATE_PATH"]).unlink()
        calls.clear()
        def fake_switch2(choice, restart=True):
            calls.append(choice)
            if choice != "latest":
                raise manage.ManageError("build failed")
            return "2020.81"
        with mock.patch.object(manage, "dropbear_switch",
                               side_effect=fake_switch2):
            self.assertEqual(manage.dropbear_apply(), "2020.81")
        self.assertEqual(calls, ["2019.78", "2020.81", "latest"])
        # Explicit choice tried first, then next-up, then Latest;
        # all failing raises.
        pathlib.Path(self.paths["DROPBEAR_STATE_PATH"]).write_text(
            json.dumps({"choice": "2022.83"}))
        calls.clear()
        def fake_switch3(choice, restart=True):
            calls.append(choice)
            raise manage.ManageError("boom")
        with mock.patch.object(manage, "dropbear_switch",
                               side_effect=fake_switch3):
            with self.assertRaises(manage.ManageError):
                manage.dropbear_apply()
        self.assertEqual(calls, ["2022.83", "2024.85", "latest"])

    def test_apply_logs_the_failure_detail(self):
        # The Debian 11 fallback was undiagnosable from the install
        # log because dropbear_apply swallowed the exception text.
        def fake_switch(choice, restart=True):
            if choice == "2019.78":
                raise manage.ManageError(
                    "could not install the build tools Dropbear "
                    "needs: libc6-dev Depends libc6 "
                    "(= 2.31-13+deb11u11) but 2.31-13+deb11u14 "
                    "is to be installed")
            return choice
        out = io.StringIO()
        with mock.patch.object(manage, "dropbear_switch",
                               side_effect=fake_switch), \
                contextlib.redirect_stdout(out):
            self.assertEqual(manage.dropbear_apply(), "2020.81")
        self.assertIn("could not be set up", out.getvalue())
        self.assertIn("libc6-dev Depends libc6", out.getvalue())

    def test_apply_retries_default_after_fallback(self):
        # A fallback to Latest is not an explicit choice: the next
        # install retries 2019.78 (deps may be fixed by then), and
        # only an explicit switch (which clears fallback_from)
        # makes Latest stick.
        pathlib.Path(self.paths["DROPBEAR_STATE_PATH"]).write_text(
            json.dumps({"choice": "latest",
                        "fallback_from": "2019.78"}))
        calls = []
        def fake_switch(choice, restart=True):
            calls.append(choice)
            return choice
        with mock.patch.object(manage, "dropbear_switch",
                               side_effect=fake_switch):
            self.assertEqual(manage.dropbear_apply(), "2019.78")
        self.assertEqual(calls, ["2019.78"])
        # Explicit Latest (no fallback_from) is preserved.
        pathlib.Path(self.paths["DROPBEAR_STATE_PATH"]).write_text(
            json.dumps({"choice": "latest"}))
        calls.clear()
        with mock.patch.object(manage, "dropbear_switch",
                               side_effect=fake_switch):
            self.assertEqual(manage.dropbear_apply(), "latest")
        self.assertEqual(calls, ["latest"])

    def test_build_deps_not_skipped_without_zlib_header(self):
        # Update box shape: cc+make present, zlib1g-dev absent --
        # configure died "zlib missing" and the default fell back.
        real_isfile = os.path.isfile
        def fake_isfile(path):
            if path == "/usr/include/zlib.h":
                return False
            return real_isfile(path)
        ok = subprocess.CompletedProcess([], 0, "", "")
        with mock.patch.object(manage.shutil, "which",
                               return_value="/usr/bin/cc"), \
                mock.patch.object(manage.os.path, "isfile",
                                  side_effect=fake_isfile), \
                mock.patch.object(
                    manage, "_ensure_archived_debian_sources",
                    return_value=False), \
                mock.patch.object(manage.subprocess, "run",
                                  return_value=ok) as run, \
                contextlib.redirect_stdout(io.StringIO()):
            manage._dropbear_ensure_build_deps()
        run.assert_called_once()
        self.assertIn("zlib1g-dev", run.call_args[0][0])

    def test_leftover_listener_identified_by_socket(self):
        # Only the process holding a LISTEN socket on 109/143 is a
        # leftover listener; a session child (same comm) is not.
        proc = self.dir / "proc"
        (proc / "net").mkdir(parents=True)
        def tcp_line(port, state, inode):
            return (f"  0: 00000000:{port:04X} 00000000:0000 "
                    f"{state} 00000000:00000000 00:00000000 "
                    f"00000000     0        0 {inode} 1 x\n")
        (proc / "net" / "tcp").write_text(
            "  sl  local_address rem_address   st tx_queue "
            "rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            + tcp_line(109, "0A", 111)
            + tcp_line(143, "0A", 222)
            + tcp_line(22, "0A", 333)
            + tcp_line(143, "01", 444))
        for pid, comm, inode in (("100", "dropbear", 111),
                                 ("101", "dropbear", 444),
                                 ("102", "sshd", 333)):
            base = proc / pid
            (base / "fd").mkdir(parents=True)
            (base / "comm").write_text(comm + "\n")
            os.symlink(f"socket:[{inode}]", base / "fd" / "4")
        self.assertEqual(
            manage._dropbear_leftover_listeners(str(proc)), [100])
        killed = []
        def fake_kill(pid, sig):
            killed.append((pid, sig))
            # Listener dies: its socket leaves the table.
            (proc / "net" / "tcp").write_text(
                "  sl  local_address rem_address   st\n")
        with mock.patch.object(manage.os, "kill",
                               side_effect=fake_kill):
            self.assertEqual(
                manage._dropbear_kill_leftover_listeners(str(proc)),
                [100])
        self.assertEqual(killed, [(100, manage.signal.SIGTERM)])

    def test_installer_clears_leftover_dropbear(self):
        self.assertIn("systemctl stop dropbear", INSTALL)
        self.assertIn("sport = :109 or sport = :143", INSTALL)
        self.assertIn("systemctl reset-failed dropbear", INSTALL)
        stop = INSTALL.index("systemctl stop dropbear")
        enable = INSTALL.index("systemctl enable --now dropbear")
        self.assertLess(stop, enable)

    def test_archived_debian_sources_added_for_provider_mirror(self):
        # Linode Debian 11 shape: provider mirror main+updates,
        # security commented out. All three archive suites are
        # missing and must be added; a rerun changes nothing.
        root = pathlib.Path(tempfile.mkdtemp(prefix="apt-case-"))
        os_release = root / "os-release"
        os_release.write_text('ID=debian\nVERSION_ID="11"\n')
        sources_list = root / "sources.list"
        sources_list.write_text(
            "deb http://mirrors.linode.com/debian bullseye main\n"
            "#deb [check-valid-until=no] "
            "http://mirrors.linode.com/debian-security "
            "bullseye-security main\n"
            "deb http://mirrors.linode.com/debian "
            "bullseye-updates main\n")
        sources_dir = root / "sources.list.d"
        sources_dir.mkdir()
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            changed = manage._ensure_archived_debian_sources(
                str(os_release), str(sources_list), str(sources_dir))
        self.assertTrue(changed)
        self.assertIn("archive.debian.org", out.getvalue())
        archive_list = sources_dir / "vps-autoscript-archive.list"
        text = archive_list.read_text()
        self.assertIn("archive.debian.org/debian bullseye main",
                      text)
        self.assertIn("archive.debian.org/debian bullseye-updates",
                      text)
        self.assertIn(
            "archive.debian.org/debian-security bullseye-security",
            text)
        self.assertIn("[check-valid-until=no]", text)
        # Provider sources untouched, rerun is a no-op.
        self.assertIn("mirrors.linode.com",
                      sources_list.read_text())
        self.assertFalse(manage._ensure_archived_debian_sources(
            str(os_release), str(sources_list), str(sources_dir)))
        self.assertEqual(archive_list.read_text(), text)

    def test_archived_debian_sources_only_missing_and_backup(self):
        root = pathlib.Path(tempfile.mkdtemp(prefix="apt-case-"))
        os_release = root / "os-release"
        os_release.write_text('ID=debian\nVERSION_ID="10"\n')
        sources_list = root / "sources.list"
        sources_list.write_text(
            "deb http://archive.debian.org/debian buster main\n"
            "deb http://archive.debian.org/debian buster-updates "
            "main\n")
        sources_dir = root / "sources.list.d"
        sources_dir.mkdir()
        archive_list = sources_dir / "vps-autoscript-archive.list"
        archive_list.write_text("# operator file\n")
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertTrue(manage._ensure_archived_debian_sources(
                str(os_release), str(sources_list), str(sources_dir)))
        text = archive_list.read_text()
        self.assertIn("debian-security buster/updates", text)
        self.assertNotIn("debian buster main", text)
        backup = pathlib.Path(str(archive_list)
                              + ".vps-autoscript.bak")
        self.assertEqual(backup.read_text(), "# operator file\n")
        # Newer Debian and Ubuntu are never touched.
        os_release.write_text('ID=debian\nVERSION_ID="12"\n')
        self.assertFalse(manage._ensure_archived_debian_sources(
            str(os_release), str(sources_list), str(sources_dir)))
        os_release.write_text('ID=ubuntu\nVERSION_ID="20.04"\n')
        self.assertFalse(manage._ensure_archived_debian_sources(
            str(os_release), str(sources_list), str(sources_dir)))

    def test_switch_latest_removes_dropins(self):
        for key in ("DROPBEAR_DROPIN", "DROPBEAR_LEGACY_DROPIN"):
            pathlib.Path(self.paths[key]).write_text("x")
        with mock.patch.object(manage, "_dropbear_restart_and_verify",
                               return_value="2020.81"):
            manage.dropbear_switch("latest")
        for key in ("DROPBEAR_DROPIN", "DROPBEAR_LEGACY_DROPIN"):
            self.assertFalse(pathlib.Path(self.paths[key]).exists())
        self.assertEqual(manage.dropbear_choice(), "latest")

    def test_failure_reverts(self):
        pathlib.Path(self.paths["DROPBEAR_LEGACY_DROPIN"]).write_text(
            "ExecStart=/usr/local/sbin/dropbear-2019.78 -EF\n")
        with mock.patch.object(manage, "_dropbear_build",
                               return_value="/bin/true"), \
                mock.patch.object(
                    manage, "_dropbear_restart_and_verify",
                    side_effect=manage.ManageError("boom")), \
                mock.patch.object(manage, "_dropbear_run"):
            with self.assertRaises(manage.ManageError):
                manage.dropbear_switch("2022.83")
        self.assertTrue(
            pathlib.Path(self.paths["DROPBEAR_LEGACY_DROPIN"]).exists())
        self.assertFalse(pathlib.Path(self.paths["DROPBEAR_DROPIN"]).exists())
        self.assertEqual(manage.dropbear_choice(), "2019.78")

    def test_hash_mismatch_no_change(self):
        dest = str(self.dir / "tarball")
        fake = io.BytesIO(b"not dropbear")
        with mock.patch.object(manage.urllib.request, "urlopen",
                               return_value=contextlib.closing(fake)):
            with self.assertRaises(manage.ManageError):
                manage._dropbear_download(
                    "2019.78", dict(manage.DROPBEAR_RELEASES)["2019.78"],
                    dest)

    def test_cli_refuses_unconfirmed_non_tty(self):
        with mock.patch.object(manage.sys.stdin, "isatty",
                               return_value=False):
            with self.assertRaises(manage.ManageError):
                manage.dropbear_version_cli("2019.78", yes=False)

    def test_job_validator(self):
        self.assertEqual(
            manage._validate_system_job(
                "dropbear-version", {"choice": "2019.78"}),
            {"choice": "2019.78"})
        with self.assertRaises(manage.ManageError):
            manage._validate_system_job(
                "dropbear-version", {"choice": "1999.99"})


class Panels(DropbearBase):
    def test_terminal_menu_divided(self):
        status = {"choice": "2019.78", "running": "2019.78",
                  "system": "2020.81", "fallback_from": None}
        out = io.StringIO()
        with mock.patch.object(manage, "dropbear_status",
                               return_value=status), \
                mock.patch.object(manage, "_choose",
                                  side_effect=[2, 2]), \
                mock.patch.object(manage, "_ask", return_value="RUN"), \
                mock.patch.object(manage, "dropbear_switch") as switch, \
                contextlib.redirect_stdout(out):
            manage._dropbear_version_menu({})
        switch.assert_called_once_with("2018.76")
        text = out.getvalue()
        self.assertIn("Older versions", text)
        self.assertIn("2013.62", text)
        self.assertNotIn("2026.95", text)
        # Back from a submenu returns to the short first screen.
        out = io.StringIO()
        with mock.patch.object(manage, "dropbear_status",
                               return_value=status), \
                mock.patch.object(manage, "_choose",
                                  side_effect=[3, None, None]), \
                contextlib.redirect_stdout(out):
            manage._dropbear_version_menu({})
        self.assertEqual(out.getvalue().count("Older versions"), 2)

    def test_telegram_screen_and_flow(self):
        panel = telegram.Panel(mg=manage)
        text, keyboard = panel.dropbear_screen()
        self.assertIn("Dropbear", text)
        flat = str(keyboard)
        self.assertIn("dropbear|latest", flat)
        self.assertIn("dropbear|2019.78", flat)
        self.assertIn("dropbear|older", flat)
        self.assertIn("dropbear|newer", flat)
        self.assertIn("Older versions", flat)
        self.assertIn("Newer versions", flat)
        # First screen is short: no full version list.
        for version in ("2020.81", "2018.76", "2022.83", "2026.95"):
            self.assertNotIn(f"dropbear|{version}", flat)
        (older_text, older_kb), flow, _c = panel.handle_callback(
            "dropbear|older")
        self.assertIsNone(flow)
        older = str(older_kb)
        for version in ("2020.81", "2019.78", "2018.76", "2017.75",
                        "2016.74", "2015.71", "2014.66", "2013.62"):
            self.assertIn(f"dropbear|{version}", older)
        self.assertNotIn("dropbear|2022.83", older)
        self.assertIn("'dropbear'", older)  # Back to first screen
        (newer_text, newer_kb), flow, _c = panel.handle_callback(
            "dropbear|newer")
        self.assertIsNone(flow)
        newer = str(newer_kb)
        for version in ("2022.83", "2024.85", "2024.86", "2025.88",
                        "2025.89", "2026.95"):
            self.assertIn(f"dropbear|{version}", newer)
        self.assertNotIn("dropbear|2019.78", newer)
        screen, flow, _clear = panel.handle_callback("dropbear|2022.83")
        self.assertEqual(flow["type"], "dropbear")
        screen, done = panel.advance_flow(flow, "nope")
        self.assertFalse(done)
        with mock.patch.object(manage, "start_dropbear_job",
                               return_value={"id": "abc123"}):
            screen, done = panel.advance_flow(flow, "RUN")
        self.assertTrue(done)

    def test_installer_steps(self):
        self.assertEqual(len(re.findall(r"^step ", INSTALL, re.M)), 19)
        self.assertIn("STEP_TOTAL=19", INSTALL)
        self.assertIn('[[ -t 1 && "${TERM:-}" != "dumb" ]]', INSTALL)
        self.assertIn("dropbear-version apply --no-restart", INSTALL)
        # plain log line itself carries no escape codes
        self.assertIn("log()  { printf '\\n==> %s\\n' \"$*\"; }", INSTALL)


@unittest.skipUnless((ROOT / "web_panel.py").exists(), "no web panel")
class WebPanel(DropbearBase):
    @classmethod
    def setUpClass(cls):
        cls.web = load("web_dropbear_under_test", "web_panel.py")

    def test_dropbear_page_and_colours(self):
        session = {"username": "admin", "csrf": "x"}
        state = {"domain": "example.com", "ssh": [], "xray": [],
                 "hysteria": [], "dnstt": {}}
        html = self.web.dropbear_page(session, state)
        self.assertIn("/dropbear", html)
        self.assertIn("2019.78", html)
        source = (ROOT / "web_panel.py").read_text(encoding="utf-8")
        for pink in ("255,120,220", "255,40,160", "255,90,60",
                     "190,60,255", "#7a0f6e", "#1b0f4d"):
            self.assertNotIn(pink, source)
        self.assertIn("#071426", source)

    def test_plain_http_redirects_https_unchanged(self):
        tls = pathlib.Path(tempfile.mkdtemp(prefix="panel-tls-"))
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(tls / "privkey.pem"),
             "-out", str(tls / "fullchain.pem"), "-days", "1",
             "-subj", "/CN=example.com"],
            check=True, capture_output=True)
        with mock.patch.object(self.web.manage, "TLS_DIR", str(tls)):
            server = self.web.make_server("127.0.0.1", 0, no_tls=False)
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever,
                                  daemon=True)
        thread.start()
        try:
            conn = http.client.HTTPConnection("127.0.0.1", port,
                                              timeout=5)
            conn.request("GET", "/login?next=/",
                         headers={"Host": "example.com:2083"})
            resp = conn.getresponse(); resp.read()
            self.assertEqual(resp.status, 302)
            self.assertEqual(
                resp.getheader("Location"),
                f"https://example.com:{port}/login?next=/")
            ctx = ssl._create_unverified_context()
            conn = http.client.HTTPSConnection("127.0.0.1", port,
                                               timeout=5, context=ctx)
            conn.request("GET", "/login")
            resp = conn.getresponse(); resp.read()
            self.assertIn(resp.status, (200, 303))
        finally:
            server.shutdown(); server.server_close()


@unittest.skipUnless((ROOT / "i18n.py").exists(), "not Global")
class I18n(unittest.TestCase):
    def test_catalogue_aligned(self):
        i18n = load("i18n_dropbear_under_test", "i18n.py")
        self.assertIn("Dropbear version", i18n.MESSAGES)
        for lang, rows in i18n.TRANSLATIONS.items():
            self.assertEqual(len(rows), len(i18n.MESSAGES), lang)
        for key in ("step_of", "checking_server"):
            self.assertEqual(
                len(re.findall(r"\[%s\]=" % key, INSTALL)), 14, key)


class OpenVpnProfile(unittest.TestCase):
    def test_generated_profile_old_core_options_only(self):
        root = pathlib.Path(tempfile.mkdtemp(prefix="ovpn-case-"))
        server = root / "server"; server.mkdir()
        (server / "ca.crt").write_text("CA-PLACEHOLDER")
        (server / "ta.key").write_text("TA-PLACEHOLDER")
        state = {"domain": "example.com"}
        with mock.patch.object(manage, "OPENVPN_SERVER_DIR", str(server)), \
                mock.patch.object(manage, "ETC_DIR", str(root)):
            written = manage.ensure_openvpn_client_files(state)
        profiles = [p for p in written if p.endswith(".ovpn")]
        self.assertEqual(len(profiles), 4)  # udp, tcp, 443, 80
        for path in profiles:
            text = pathlib.Path(path).read_text()
            self.assertIn("cipher AES-256-GCM", text)
            self.assertNotIn("auth SHA256", text)
            self.assertIn("allow-recursive-routing", text)
            self.assertIn("mssfix 1360", text)
            self.assertNotIn('push "allow-recursive-routing"', INSTALL)
            self.assertNotIn('push "mssfix', INSTALL)
            self.assertIn('push "dhcp-option DNS $gateway"', INSTALL)
            self.assertIn("TCPMSS --clamp-mss-to-pmtu", INSTALL)
            self.assertIn("systemctl restart openvpn-server@server-tcp "
                          "openvpn-server@server-udp", INSTALL)
            self.assertNotIn("auth SHA256", INSTALL)
            for banned in ("data-ciphers", "ncp-ciphers",
                           "data-ciphers-fallback", "tls-ciphersuites",
                           "providers", "allow-compression"):
                self.assertNotIn(banned, text)


if __name__ == "__main__":
    unittest.main()

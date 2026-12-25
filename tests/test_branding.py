"""© TECHCLIN headers: the terminal banner at every width that matters,
mini headers, Telegram, the installer header, the default SSH banner's
migration, and the v1.0.1 pins. Fake marker and state in a temp
directory; the one real child process is bash running the installer's
print_header function on its own. Nothing touches a network or a box.
"""
import hashlib
import importlib.util
import json
import os
import pathlib
import re
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="branding-test-")
os.environ.update({
    "VPS_AUTOSCRIPT_TEST": "1",
    "VPS_AUTOSCRIPT_ETC_DIR": TMP,
    "VPS_AUTOSCRIPT_STATE": os.path.join(TMP, "state.json"),
    "VPS_AUTOSCRIPT_MANAGE": str(ROOT / "manage.py"),
    "VPS_AUTOSCRIPT_NO_GEO": "1",
})
for _name in ("VPS_AUTOSCRIPT_VERSION_FILE", "VPS_AUTOSCRIPT_BANNER",
              "VPS_AUTOSCRIPT_BANNER_SAVED", "VPS_AUTOSCRIPT_BANNER_PLAIN"):
    os.environ.pop(_name, None)
pathlib.Path(TMP, "state.json").write_text(json.dumps(
    {"version": 2, "domain": "example.com", "ssh": [], "xray": [],
     "hysteria": [], "dnstt": {}}))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manage = load("manage_branding_under_test", "manage.py")
telegram = load("telegram_branding_under_test", "telegram_bot.py")
STATE = {"version": 2, "domain": "example.com", "ssh": [], "xray": [],
         "hysteria": [], "dnstt": {}}
WIDTHS = (40, 50, 60, 64, 76, 80, 100)
TECHCLIN_ART = [
    "█████ ████  ███ █  █  ███ █    ███ █  █",
    "  █   ███  █    ████ █    █     █  ██ █",
    "  █   █    █    █  █ █    █     █  █ ██",
    "  █   ████  ███ █  █  ███ ████ ███ █  █",
]
# The v1.0.0 default SSH banner: today's, with only the brand line put
# back. The hash assertion below proves that really is the old text.
OLD_DEFAULT = manage.DEFAULT_BANNER.replace(
    "© TECHCLIN · Premium Tunnel Server",
    "Premium Tunnel Server · techclin")


def plain(lines):
    return [manage._ANSI_RE.sub("", line) for line in lines]


class Base(unittest.TestCase):
    def setUp(self):
        self.marker("1.0.1")
        for path in (manage.BANNER_PATH, manage.BANNER_SAVED_PATH,
                     manage.BANNER_PLAIN_PATH):
            pathlib.Path(path).unlink(missing_ok=True)
        self.addCleanup(pathlib.Path(manage.VERSION_FILE).unlink,
                        missing_ok=True)

    def marker(self, version):
        if version is None:
            pathlib.Path(manage.VERSION_FILE).unlink(missing_ok=True)
            return
        pathlib.Path(manage.VERSION_FILE).write_text(json.dumps(
            {"edition": "vps-autoscript", "version": version,
             "installer_sha256": "a" * 64,
             "installed_at": "2026-12-13T00:00:00Z"}))

    def assert_fits(self, lines, width):
        for line in plain(lines):
            self.assertLessEqual(len(line), width,
                                 f"width {width}: {line!r}")


class Constants(Base):
    def test_display_only_internal_id_unchanged(self):
        self.assertEqual(manage.BRAND, "© TECHCLIN")
        self.assertEqual(manage.DISPLAY_NAME, "VPS-AUTOSCRIPT")
        self.assertEqual(manage.EDITION, "vps-autoscript")
        self.assertEqual(manage.BRAND_PROTOCOLS,
                         "Xray · SSH · Hysteria2 · DNSTT")

    def test_block_art_verbatim_39_columns(self):
        self.assertEqual(manage._TECHCLIN_ART, TECHCLIN_ART)
        self.assertEqual([len(row) for row in TECHCLIN_ART], [39] * 4)
        self.assertTrue(all(len(row) <= 27 for row in manage._BANNER_ART))

    def test_version_badge_known_and_honest_unknown(self):
        self.assertEqual(manage.version_badge(), "[ v1.0.1 ]")
        self.marker(None)
        self.assertEqual(manage.version_badge(), "[ version unknown ]")
        pathlib.Path(manage.VERSION_FILE).write_text("{corrupt")
        self.assertEqual(manage.version_badge(), "[ version unknown ]")


class TerminalBanner(Base):
    def test_every_width_fits_with_branding_edition_version(self):
        for width in WIDTHS + (73, 74):
            lines = plain(manage._banner(width))
            self.assert_fits(lines, width)
            text = "\n".join(lines)
            self.assertIn("©", text, width)
            self.assertIn("VPS-AUTOSCRIPT", text, width)
            self.assertIn("[ v1.0.1 ]", text, width)
            self.assertIn("Xray · SSH · Hysteria2 · DNSTT", text, width)
            self.assertNotIn("…", text, width)   # never clipped

    def test_unknown_version_honest_at_every_width(self):
        self.marker(None)
        for width in WIDTHS + (73, 74):
            lines = plain(manage._banner(width))
            self.assert_fits(lines, width)
            text = "\n".join(lines)
            self.assertIn("[ version unknown ]", text, width)
            self.assertNotIn("[ v1", text, width)
            self.assertIn("VPS-AUTOSCRIPT", text, width)

    def test_full_art_at_74_and_up(self):
        for width in (74, 76, 80, 100):
            lines = plain(manage._banner(width))
            text = "\n".join(lines)
            for i, row in enumerate(TECHCLIN_ART):
                self.assertIn(("© " if i == 0 else "  ") + row, text, width)
            # Edition and badge share the fifth art row, protocols sixth.
            self.assertIn("VPS-AUTOSCRIPT [ v1.0.1 ]", lines[5], width)
            self.assertIn("Xray · SSH · Hysteria2 · DNSTT", lines[6], width)

    def test_plain_bold_beside_vps_art_64_to_73(self):
        for width in (64, 70, 73):
            text = "\n".join(plain(manage._banner(width)))
            self.assertIn(manage._BANNER_ART[0], text, width)
            self.assertIn("© TECHCLIN", text, width)
            self.assertNotIn(TECHCLIN_ART[0], text, width)

    def test_no_big_art_below_64_badge_on_own_line(self):
        for width in (40, 50, 60, 63):
            lines = plain(manage._banner(width))
            text = "\n".join(lines)
            self.assertNotIn("██", text, width)
            self.assertIn("© TECHCLIN", text, width)
            badge = [line for line in lines if "[ v1.0.1 ]" in line]
            self.assertEqual(len(badge), 1, width)
            self.assertEqual(badge[0].strip(" ║"), "[ v1.0.1 ]", width)

    def test_colours_cyan_vps_white_bold_techclin_accent_badge(self):
        with mock.patch.object(manage, "_colour", return_value=True):
            text = "\n".join(manage._banner(80))
        self.assertIn("\x1b[1;36m" + manage._BANNER_ART[0], text)
        self.assertIn("\x1b[1;97m© " + TECHCLIN_ART[0], text)
        self.assertIn("\x1b[1;97mVPS-AUTOSCRIPT\x1b[0m "
                      "\x1b[1;36m[ v1.0.1 ]\x1b[0m", text)

    def test_mini_header_every_width(self):
        with mock.patch.object(manage, "server_ipv4",
                               return_value="192.0.2.1"):
            for width in WIDTHS:
                lines = plain(manage._mini_header(
                    dict(STATE), "SYSTEM & TOOLS", width))
                self.assert_fits(lines, width)
                text = "\n".join(lines)
                for piece in ("SYSTEM & TOOLS", "© TECHCLIN",
                              "VPS-AUTOSCRIPT", "[ v1.0.1 ]",
                              "example.com"):
                    self.assertIn(piece, text, (width, piece))
                self.assertNotIn(TECHCLIN_ART[0], text, width)


class SshBanner(Base):
    def test_old_default_is_the_exact_v100_text(self):
        self.assertNotEqual(OLD_DEFAULT, manage.DEFAULT_BANNER)
        self.assertEqual(
            hashlib.sha256(OLD_DEFAULT.encode("utf-8")).hexdigest(),
            manage.OLD_TECHCLIN_BANNER_SHA256)
        self.assertTrue(manage._is_old_default_banner(OLD_DEFAULT))
        self.assertTrue(manage._is_old_default_banner(
            manage.OLD_DEFAULT_BANNER))
        # One character edited and it is the operator's own banner.
        self.assertFalse(manage._is_old_default_banner(OLD_DEFAULT + "x"))
        self.assertFalse(manage._is_old_default_banner(manage.DEFAULT_BANNER))

    def test_new_default_branded_and_within_limits(self):
        self.assertIn("© TECHCLIN", manage.DEFAULT_BANNER)
        self.assertIn("VPS-AUTOSCRIPT", manage.DEFAULT_BANNER)
        self.assertLessEqual(len(manage.DEFAULT_BANNER.encode("utf-8")), 4096)
        self.assertEqual(manage._check_banner(manage.DEFAULT_BANNER),
                         manage.DEFAULT_BANNER)
        self.assertIn("© TECHCLIN", manage.banner_plain(manage.DEFAULT_BANNER))

    def test_ensure_upgrades_old_default_keeps_custom(self):
        pathlib.Path(manage.BANNER_PATH).write_text(OLD_DEFAULT)
        self.assertEqual(manage.ensure_banner(), manage.DEFAULT_BANNER)
        self.assertEqual(pathlib.Path(manage.BANNER_PATH).read_text(),
                         manage.DEFAULT_BANNER)
        self.assertIn("© TECHCLIN",
                      pathlib.Path(manage.BANNER_PLAIN_PATH).read_text())
        custom = "<b>my own server</b><br>\n"
        pathlib.Path(manage.BANNER_PATH).write_text(custom)
        self.assertEqual(manage.ensure_banner(), custom)
        self.assertEqual(pathlib.Path(manage.BANNER_PATH).read_text(), custom)

    def test_disabled_old_default_upgraded_still_disabled(self):
        pathlib.Path(manage.BANNER_PATH).write_text("")
        pathlib.Path(manage.BANNER_SAVED_PATH).write_text(OLD_DEFAULT)
        manage.ensure_banner()
        self.assertEqual(pathlib.Path(manage.BANNER_PATH).read_text(), "")
        self.assertEqual(pathlib.Path(manage.BANNER_SAVED_PATH).read_text(),
                         manage.DEFAULT_BANNER)
        custom = "<b>mine</b><br>\n"
        pathlib.Path(manage.BANNER_SAVED_PATH).write_text(custom)
        manage.ensure_banner()
        self.assertEqual(pathlib.Path(manage.BANNER_SAVED_PATH).read_text(),
                         custom)
        self.assertEqual(pathlib.Path(manage.BANNER_PATH).read_text(), "")


class Telegram(Base):
    def panel(self):
        return telegram.Panel(mg=manage)

    def test_dashboard_bold_brand_edition_version(self):
        counts = {"ssh": 0, "vmess": 0, "vless": 0, "trojan": 0,
                   "shadowsocks": 0, "hysteria": 0}
        with mock.patch.object(manage, "_cert_days", return_value=60), \
                mock.patch.object(manage, "_vnstat_totals",
                                  return_value=None), \
                mock.patch.object(manage, "_account_counts",
                                  return_value=counts), \
                mock.patch.object(manage, "_online_count", return_value=0), \
                mock.patch.object(manage, "_service_states",
                                  return_value={"Xray": "green"}), \
                mock.patch.object(manage, "server_ipv4",
                                  return_value="192.0.2.1"):
            text = self.panel().dashboard()[0]
            self.marker(None)
            unknown = self.panel().dashboard()[0]
        self.assertIn("<b>© TECHCLIN</b>", text)
        self.assertIn("<b>VPS-AUTOSCRIPT</b>", text)
        self.assertIn("<b>[ v1.0.1 ]</b>", text)
        self.assertIn("Xray · SSH · Hysteria2 · DNSTT", text)
        self.assertLessEqual(len(text), telegram.MESSAGE_LIMIT)
        self.assertIn("<b>[ version unknown ]</b>", unknown)
        self.assertNotIn("[ v1", unknown)

    def test_system_and_update_headers(self):
        panel = self.panel()
        with mock.patch.object(manage, "latest_system_job",
                               return_value=None):
            index = panel.system_tools_screen()[0]
            group = panel.system_group_screen(1)[0]
        for text in (index, group):
            self.assertIn("<b>© TECHCLIN</b> · <b>VPS-AUTOSCRIPT</b> "
                          "<b>[ v1.0.1 ]</b>", text)
            self.assertLessEqual(len(text), telegram.MESSAGE_LIMIT)
        update = "\n".join(panel._update_lines())
        self.assertIn("<b>VPS-AUTOSCRIPT [ v1.0.1 ]</b>", update)
        self.assertIn("(vps-autoscript)", update)   # technical detail kept


class InstallerAndRelease(Base):
    def setUp(self):
        super().setUp()
        self.install = (ROOT / "install.sh").read_text()

    def test_version_bumped_manifest_untouched(self):
        self.assertIn('\nSCRIPT_EDITION="vps-autoscript"\n', self.install)
        self.assertIn('\nSCRIPT_VERSION="1.0.10"\n', self.install)
        self.assertIn('\nSCRIPT_DISPLAY_NAME="VPS-AUTOSCRIPT"\n',
                      self.install)
        manifest = json.loads((ROOT / "versions.json").read_text())
        self.assertEqual(manifest["edition"], "vps-autoscript")
        self.assertIn([v["version"] for v in manifest["versions"]],
                      (["1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4", "1.0.5", "1.0.6", "1.0.7", "1.0.8", "1.0.9"],
                       ["1.0.0", "1.0.1", "1.0.2", "1.0.3", "1.0.4", "1.0.5", "1.0.6", "1.0.7", "1.0.8", "1.0.9", "1.0.10"]))  # before/after manifest
        self.assertIn("## v1.0.3", (ROOT / "CHANGELOG.md").read_text())
        self.assertIn("# © TECHCLIN · VPS-AUTOSCRIPT",
                      (ROOT / "README.md").read_text())

    def test_installer_header_every_width(self):
        function = re.search(r"(?ms)^print_header\(\) \{.*?^\}\n",
                             self.install).group(0)
        constants = "\n".join(re.findall(
            r'(?m)^SCRIPT_(?:VERSION|DISPLAY_NAME)="[^"]*"$', self.install))
        for width in WIDTHS + (73, 74):
            got = subprocess.run(
                ["bash", "-c",
                 f"{constants}\n{function}\nprint_header {width}\n"],
                capture_output=True, text=True, timeout=30)
            self.assertEqual(got.returncode, 0, got.stderr)
            lines = got.stdout.splitlines()
            self.assert_fits(lines, width)
            text = got.stdout
            self.assertIn("©", text, width)
            self.assertIn("VPS-AUTOSCRIPT", text, width)
            self.assertIn("[ v1.0.10 ]", text, width)
            if width >= 74:
                for row in TECHCLIN_ART:
                    self.assertIn(row, text, width)
            elif width >= 64:
                self.assertIn("© TECHCLIN", text, width)
                self.assertNotIn(TECHCLIN_ART[0], text, width)
            else:
                self.assertNotIn("██", text, width)


if __name__ == "__main__":
    unittest.main()

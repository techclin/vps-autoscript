#!/usr/bin/env python3
"""v1.0.5: Hysteria2 is pinned to v2.14.1, hash and URL together."""
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parent.parent
INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")


class HysteriaPin(unittest.TestCase):
    def test_pin_is_2141_everywhere(self):
        self.assertEqual(
            re.findall(r'(?m)^HYSTERIA_VERSION="([^"]+)"$', INSTALL),
            ["v2.14.1"])
        self.assertEqual(
            re.findall(r'(?m)^HYSTERIA_URL="([^"]+)"$', INSTALL),
            ["https://github.com/HyNetworks/hysteria/releases/download/"
             "app/v2.14.1/hysteria-linux-amd64"])
        self.assertEqual(
            re.findall(r'(?m)^HYSTERIA_SHA256="([^"]+)"$', INSTALL),
            ["365d2ad2c8c3c5318930ed85f9ed2c204154af4159da327d44253f66fc200115"])
        self.assertNotIn("v2.14.0", INSTALL)
        self.assertNotIn(
            "fc25edff9948708cb00a4ff01f3bccde677660aca050133bb1ad46c6860362d2",
            INSTALL)

    def test_version_and_changelog(self):
        self.assertEqual(
            re.findall(r'(?m)^SCRIPT_VERSION="([^"]+)"$', INSTALL),
            ["1.0.10"])
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertRegex(changelog, r"(?m)^## v?1\.0\.5$")
        self.assertIn("2026-12-17", changelog)
        self.assertIn("Hysteria2 updated to v2.14.1", changelog)


if __name__ == "__main__":
    unittest.main()

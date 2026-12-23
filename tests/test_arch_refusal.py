#!/usr/bin/env python3
"""32-bit / unsupported-arch refusal must happen before any write.

Proven live 2026-12-19 in an i386 Debian 12 rootfs (qemu-i386): all
three editions refused with a clear x86_64-only message, but the
state/lib directories and install log (Global: language preseed too)
were created first, so "nothing has been changed" was not literally
true. The OS + architecture checks now run before the first write.
"""
import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")


class ArchRefusalBeforeWrites(unittest.TestCase):
    def test_arch_check_precedes_first_write(self):
        arch = INSTALL.index('if [[ "$(uname -m)" != "x86_64" ]]')
        for marker in ('mkdir -p "$(dirname "$LOG_FILE")"',
                       'exec > >(tee -a "$LOG_FILE")'):
            self.assertLess(arch, INSTALL.index(marker), marker)
        # Global only: language preseed is a write too.
        if "select_language\n" in INSTALL:
            self.assertLess(arch, INSTALL.index("select_language\n"))

    def test_os_check_precedes_first_write(self):
        os_check = INSTALL.index('case "$OS_ID:$OS_VERSION" in')
        self.assertLess(os_check,
                        INSTALL.index('mkdir -p "$(dirname "$LOG_FILE")"'))


if __name__ == "__main__":
    unittest.main()

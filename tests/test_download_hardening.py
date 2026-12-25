#!/usr/bin/env python3
"""v1.0.4: a failed download can never break a working file.

The real fetch_component (and die) are cut out of install.sh and run
in bash against a fake curl on PATH, so these prove the behaviour --
old file byte-identical, temp cleaned up, good download swapped in
with its mode -- rather than the wording of the script. One static
guard holds the audit: every curl -o in install.sh writes to a temp
file that is verified before anything live is touched.
"""
import hashlib
import os
from pathlib import Path
import re
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
INSTALL = (ROOT / "install.sh").read_text(encoding="utf-8")

GOOD = b'#!/usr/bin/env python3\nprint("new component")\n'
OLD = b'#!/usr/bin/env python3\nprint("working old component")\n'

FAKE_CURL = """#!/usr/bin/env bash
out=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        *) shift ;;
    esac
done
printf '%s\\n' "$out" >> "$FAKE_CURL_LOG"
cp "$FAKE_CURL_PAYLOAD" "$out"
exit "${FAKE_CURL_EXIT:-0}"
"""


def sha(data):
    return hashlib.sha256(data).hexdigest()


class FetchComponent(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        base = Path(self.tmp.name)
        self.script_dir = base / "script"   # where install.sh "lives"
        self.bin_dir = base / "bin"
        self.lib = base / "lib"             # the live directory
        for d in (self.script_dir, self.bin_dir, self.lib):
            d.mkdir()
        die = re.search(r"(?m)^die\(\).*$\n", INSTALL).group(0)
        function = re.search(r"(?ms)^fetch_component\(\) \{.*?^\}\n",
                             INSTALL).group(0)
        self.harness = self.script_dir / "install.sh"
        self.harness.write_text(
            "#!/usr/bin/env bash\nset -Eeuo pipefail\n"
            'REPO_RAW="https://example.invalid/repo"\n'
            + die + function
            + 'fetch_component "$1" "$2" "$3"\n')
        curl = self.bin_dir / "curl"
        curl.write_text(FAKE_CURL)
        curl.chmod(0o755)
        self.log = base / "curl.log"
        self.payload = base / "payload"
        self.dest = self.lib / "manage.py"
        self.dest.write_bytes(OLD)
        self.dest.chmod(0o755)

    def run_fetch(self, expected=None, payload=GOOD, curl_exit=0):
        self.payload.write_bytes(payload)
        env = dict(os.environ)
        env["PATH"] = str(self.bin_dir) + os.pathsep + env["PATH"]
        env["FAKE_CURL_LOG"] = str(self.log)
        env["FAKE_CURL_PAYLOAD"] = str(self.payload)
        env["FAKE_CURL_EXIT"] = str(curl_exit)
        return subprocess.run(
            ["bash", str(self.harness), "manage.py",
             expected or sha(GOOD), str(self.dest)],
            capture_output=True, text=True, timeout=30, env=env)

    def assert_old_intact(self, got):
        self.assertNotEqual(got.returncode, 0, got.stdout + got.stderr)
        self.assertEqual(self.dest.read_bytes(), OLD)
        self.assertEqual(self.dest.stat().st_mode & 0o777, 0o755)
        # No temp file, no __pycache__: the live directory is as found.
        self.assertEqual(sorted(p.name for p in self.lib.iterdir()),
                         ["manage.py"])

    def test_truncated_download_leaves_old_file_byte_identical(self):
        # curl exits 0 but the body was cut halfway: the pinned hash
        # is what catches it, on the temp file, not the live one.
        got = self.run_fetch(payload=GOOD[:len(GOOD) // 2])
        self.assert_old_intact(got)
        self.assertIn("hash mismatch", got.stderr)
        self.assertIn("was left unchanged", got.stderr)

    def test_hash_mismatch_leaves_old_file_byte_identical(self):
        got = self.run_fetch(payload=b'print("someone else")\n')
        self.assert_old_intact(got)
        self.assertIn("hash mismatch", got.stderr)

    def test_curl_failure_with_partial_file_leaves_old_file(self):
        # A connection dropped mid-transfer: partial bytes on disk,
        # nonzero exit (curl's 18), nothing live touched.
        got = self.run_fetch(payload=GOOD[:10], curl_exit=18)
        self.assert_old_intact(got)
        self.assertIn("download failed", got.stderr)
        self.assertIn("was left unchanged", got.stderr)

    def test_empty_download_leaves_old_file(self):
        got = self.run_fetch(payload=b"")
        self.assert_old_intact(got)
        self.assertIn("downloaded empty", got.stderr)

    def test_compile_failure_leaves_old_file(self):
        # Hash matches the pin, but this Python cannot run it: still
        # refused before the swap (the Ubuntu 22.04 lesson).
        broken = b"def broken(:\n"
        got = self.run_fetch(expected=sha(broken), payload=broken)
        self.assert_old_intact(got)
        self.assertIn("does not compile", got.stderr)

    def test_good_download_swaps_in_with_mode(self):
        self.dest.chmod(0o600)
        got = self.run_fetch()
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(self.dest.read_bytes(), GOOD)
        self.assertEqual(self.dest.stat().st_mode & 0o777, 0o755)
        self.assertEqual(sorted(p.name for p in self.lib.iterdir()),
                         ["manage.py"])   # no temp, no __pycache__
        # The download landed in a temp file in the same directory
        # (so the final rename is atomic), never on the live file.
        target = Path(self.log.read_text().strip())
        self.assertEqual(target.parent, self.lib)
        self.assertNotEqual(target, self.dest)
        self.assertTrue(target.name.startswith(".manage.py."), target)

    def test_failed_fresh_install_installs_nothing(self):
        self.dest.unlink()
        got = self.run_fetch(payload=GOOD[:10], curl_exit=18)
        self.assertNotEqual(got.returncode, 0)
        self.assertEqual(list(self.lib.iterdir()), [])

    def test_local_copy_beside_installer(self):
        (self.script_dir / "manage.py").write_bytes(GOOD)
        # curl would fail loudly; the local copy must be used instead.
        got = self.run_fetch(payload=b"not it\n", curl_exit=22)
        self.assertEqual(got.returncode, 0, got.stderr)
        self.assertEqual(self.dest.read_bytes(), GOOD)
        self.assertEqual(self.dest.stat().st_mode & 0o777, 0o755)
        self.assertFalse(self.log.exists())
        self.assertEqual(sorted(p.name for p in self.lib.iterdir()),
                         ["manage.py"])

    def test_bad_local_copy_leaves_old_file(self):
        (self.script_dir / "manage.py").write_bytes(GOOD[:10])
        got = self.run_fetch()
        self.assert_old_intact(got)
        self.assertIn("hash mismatch", got.stderr)


class DownloadAudit(unittest.TestCase):
    def test_every_curl_output_is_a_verified_temp_file(self):
        # The whole audit in one list. A new download has to be added
        # here on purpose, temp-first and verified, or this fails:
        # components ($tmp, pinned hash + compile), the Xray installer
        # (mktemp, non-empty + bash -n), Hysteria2 (temp in LIB_DIR,
        # pinned hash), Ookla (temp dir, pinned tarball + binary
        # hashes). The only other curls read api.ipify.org into a
        # variable that is validated before use; DNSTT clones into a
        # temp dir and its pinned commit is verified before building;
        # apt and certbot manage their own stores.
        targets = re.findall(r'\bcurl\b[^\n]* -o "([^"]+)"', INSTALL)
        self.assertEqual(targets, ["$tmp", "$XRAY_TMP/Xray-linux-64.zip",
                                   "$HYSTERIA_TMP",
                                   "$DNSTT_TMP/go.tgz",
                                   "$SPEEDTEST_TMP/speedtest.tgz"])
        self.assertNotRegex(INSTALL, r"(?m)^\s*wget\b")
        self.assertNotIn('-o "$dest"', INSTALL)
        # Xray: pinned zip, hash-checked before anything is unpacked;
        # the upstream installer script no longer runs at all.
        self.assertNotIn("XRAY_INSTALLER", INSTALL)
        self.assertLess(INSTALL.index('"$XRAY_ZIP_SHA256"'),
                        INSTALL.index('unzip -q -o "$XRAY_TMP/Xray-linux-64.zip"'))
        # Components: python3 is installed before the compile check.
        self.assertLess(INSTALL.index("python3 ssl-cert"),
                        INSTALL.index("fetch_component manage.py"))

    def test_version_and_changelog(self):
        self.assertEqual(
            re.findall(r'(?m)^SCRIPT_VERSION="([^"]+)"$', INSTALL),
            ["1.0.10"])
        changelog = (ROOT / "CHANGELOG.md").read_text(encoding="utf-8")
        self.assertRegex(changelog, r"(?m)^## v1\.0\.4$")
        self.assertIn("2026-12-16", changelog)
        self.assertLess(changelog.index("## v1.0.4"),
                        changelog.index("## v1.0.3"))


if __name__ == "__main__":
    unittest.main()

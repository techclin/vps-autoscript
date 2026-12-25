"""Versioning, update checking and rollback: fake manifest, fake
installers, mocked urlopen/system_run/backup. Nothing here touches a
network, a real system, or an installer that could run -- the one real
child processes are bash snippets writing a version marker in a temp
directory.
"""
import contextlib
import hashlib
import importlib.util
import io
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import urllib.error
from unittest import mock

ROOT = pathlib.Path(__file__).resolve().parent.parent
TMP = tempfile.mkdtemp(prefix="versions-test-")
os.environ.update({
    "VPS_AUTOSCRIPT_TEST": "1",
    "VPS_AUTOSCRIPT_ETC_DIR": TMP,
    "VPS_AUTOSCRIPT_STATE": os.path.join(TMP, "state.json"),
    "VPS_AUTOSCRIPT_MANAGE": str(ROOT / "manage.py"),
    "VPS_AUTOSCRIPT_NO_GEO": "1",
})
# The constants under test must be the defaults, not a stray override.
for _name in ("VPS_AUTOSCRIPT_VERSION_FILE", "VPS_AUTOSCRIPT_VERSIONS_URL",
              "VPS_AUTOSCRIPT_RAW_BASE", "VPS_AUTOSCRIPT_RAW"):
    os.environ.pop(_name, None)
pathlib.Path(TMP, "state.json").write_text(json.dumps(
    {"version": 2, "domain": "example.com", "ssh": [], "xray": [],
     "hysteria": [], "dnstt": {}}))


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


manage = load("manage_versions_under_test", "manage.py")
telegram = load("telegram_versions_under_test", "telegram_bot.py")
STATE = {"version": 2, "domain": "example.com", "ssh": [], "xray": [],
         "hysteria": [], "dnstt": {}}
COMMITS = {"1.0.0": "a" * 40, "1.1.0": "b" * 40, "1.2.0": "c" * 40,
           "1.9.0": "d" * 40, "1.10.0": "e" * 40}


def installer(version, edition="vps-autoscript"):
    return (f"#!/bin/bash\n# {edition} installer\n"
            f'SCRIPT_EDITION="{edition}"\n'
            f'SCRIPT_VERSION="{version}"\n').encode() \
        + b"# padding\n" * 200


SCRIPTS = {v: installer(v) for v in COMMITS}


def release(version, **kw):
    entry = {"version": version, "commit": COMMITS[version],
             "installer_sha256":
                 hashlib.sha256(SCRIPTS[version]).hexdigest(),
             "released": "2026-01-01", "state_version": 2}
    entry.update(kw)
    return entry


def manifest(*versions, **kw):
    return {"edition": kw.get("edition", "vps-autoscript"),
            "versions": [v if isinstance(v, dict) else release(v)
                         for v in versions]}


class Response:
    def __init__(self, body):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def read(self, size=-1):
        return self.body if size is None or size < 0 else self.body[:size]


def fake_urlopen(manifest_body=None, scripts=None, seen=None):
    """Manifest at VERSIONS_URL, installers by exact commit only."""
    by_commit = {COMMITS[v]: s for v, s in (scripts or SCRIPTS).items()}

    def urlopen(url, timeout=None):
        if seen is not None:
            seen.append(url)
        if url == manage.VERSIONS_URL:
            assert manifest_body is not None, url
            return Response(manifest_body if isinstance(manifest_body, bytes)
                            else json.dumps(manifest_body).encode())
        match = re.fullmatch(re.escape(manage.REPO_RAW_BASE)
                             + r"/([0-9a-f]{40})/install\.sh", url)
        assert match, f"not an exact-commit installer URL: {url}"
        return Response(by_commit[match.group(1)])
    return urlopen


class Base(unittest.TestCase):
    def setUp(self):
        shutil.rmtree(manage.SYSTEM_JOBS_DIR, ignore_errors=True)
        pathlib.Path(manage.VERSION_FILE).unlink(missing_ok=True)
        self.addCleanup(lambda: (
            shutil.rmtree(manage.SYSTEM_JOBS_DIR, ignore_errors=True),
            pathlib.Path(manage.VERSION_FILE).unlink(missing_ok=True)))

    def marker(self, version="1.0.0", digest="release", **kw):
        if digest == "release":
            digest = hashlib.sha256(SCRIPTS[version]).hexdigest()
        data = {"edition": "vps-autoscript", "version": version,
                "installer_sha256": digest,
                "installed_at": "2026-01-01T00:00:00Z"}
        data.update(kw)
        pathlib.Path(manage.VERSION_FILE).write_text(json.dumps(data))
        return data

    def status(self, *versions, **kw):
        return manage.update_status(dict(STATE),
                                    manifest(*versions, **kw))


class MarkerAndSemver(Base):
    def test_version_tuple_numeric_and_v_prefix(self):
        self.assertGreater(manage.version_tuple("1.10.0"),
                           manage.version_tuple("1.9.0"))
        self.assertEqual(manage.version_tuple("v1.0.0"), (1, 0, 0))
        self.assertEqual(manage.version_tuple(" 1.0.0 "), (1, 0, 0))
        for bad in ("1.0", "1.0.0.0", "01.0.0", "1.0.x", "main", "",
                    "https://example.com/install.sh", None, "1.0.0-rc1"):
            with self.assertRaises(manage.ManageError, msg=repr(bad)):
                manage.version_tuple(bad)

    def test_marker_missing_corrupt_and_other_edition(self):
        self.assertFalse(manage.installed_version()["known"])
        self.assertIn("predates", manage.installed_version()["note"])
        for body in ("not json", "[]", '"x"'):
            pathlib.Path(manage.VERSION_FILE).write_text(body)
            self.assertFalse(manage.installed_version()["known"], body)
        self.marker(edition="unified-vps-panel")
        got = manage.installed_version()
        self.assertFalse(got["known"])
        self.assertIn("unified-vps-panel", got["note"])
        self.marker(version="v1.0.0", digest="0" * 64)
        self.assertFalse(manage.installed_version()["known"])

    def test_marker_valid_null_and_bad_hash(self):
        self.marker()
        got = manage.installed_version()
        self.assertTrue(got["known"])
        self.assertEqual(got["version"], "1.0.0")
        self.assertEqual(manage._version_label(got), "v1.0.0")
        for digest in (None, "", "zz", 5):
            self.marker(digest=digest)
            got = manage.installed_version()
            self.assertTrue(got["known"])
            self.assertIsNone(got["installer_sha256"])
            self.assertIn("not recorded", got["note"])

    def test_version_cli_needs_no_network(self):
        self.marker()
        out = io.StringIO()
        with mock.patch.object(manage.urllib.request, "urlopen",
                               side_effect=AssertionError("network")), \
                contextlib.redirect_stdout(out):
            self.assertEqual(manage.main(["version"]), 0)
        self.assertIn("© TECHCLIN · VPS-AUTOSCRIPT [ v1.0.0 ]",
                      out.getvalue())
        self.assertIn("edition: vps-autoscript", out.getvalue())

    def test_version_in_banner_and_system_information(self):
        self.marker()
        self.assertIn("v1.0.0", "\n".join(manage._banner(90)))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            manage.system_info(dict(STATE))
        self.assertIn("script:  VPS-AUTOSCRIPT [ v1.0.0 ]  (vps-autoscript)",
                      out.getvalue())


class Manifest(Base):
    def test_valid_sorted_numerically_extra_fields_ignored(self):
        got = manage.validate_versions_manifest(
            {"edition": "vps-autoscript", "future": 1, "versions": [
                dict(release("1.10.0"), future="x"), release("1.9.0")]})
        self.assertEqual([v["version"] for v in got["versions"]],
                         ["1.9.0", "1.10.0"])
        self.assertEqual(set(got["versions"][0]),
                         {"version", "commit", "installer_sha256",
                          "released", "state_version"})

    def test_strict_refusals(self):
        good = release("1.0.0")
        cases = [
            [], {"edition": "unified-vps-panel", "versions": []},
            {"edition": "vps-autoscript"},
            {"edition": "vps-autoscript", "versions": {}},
            {"edition": "vps-autoscript", "versions": ["x"]},
            manifest(dict(good, version="v1.0.0")),
            manifest(dict(good, version="1.0")),
            manifest(good, dict(release("1.1.0"), version="1.0.0")),
            manifest(good, dict(release("1.1.0"), commit=good["commit"])),
            manifest(good, dict(release("1.1.0"),
                                installer_sha256=good["installer_sha256"])),
            manifest(dict(good, commit="a" * 39)),
            manifest(dict(good, commit="A" * 40)),
            manifest(dict(good, commit="main")),
            manifest(dict(good, installer_sha256="a" * 63)),
            manifest(dict(good, released="2026-02-30")),
            manifest(dict(good, released="01/01/2026")),
            manifest(dict(good, state_version=0)),
            manifest(dict(good, state_version=True)),
            manifest(dict(good, state_version="2")),
        ]
        for case in cases:
            with self.assertRaises(manage.ManageError, msg=repr(case)[:80]):
                manage.validate_versions_manifest(case)

    def test_repo_manifest_is_valid(self):
        body = json.loads((ROOT / "versions.json").read_text())
        clean = manage.validate_versions_manifest(body)
        self.assertEqual(clean["edition"], "vps-autoscript")
        self.assertIn("1.0.0", [e["version"] for e in clean["versions"]])

    def test_fetch_network_and_json_errors_are_plain(self):
        with mock.patch.object(
                manage.urllib.request, "urlopen",
                side_effect=urllib.error.URLError("no route")):
            with self.assertRaises(manage.ManageError) as ctx:
                manage.fetch_versions()
        self.assertIn("could not check for updates", str(ctx.exception))
        self.assertIn("Nothing was changed", str(ctx.exception))
        with mock.patch.object(manage.urllib.request, "urlopen",
                               return_value=Response(b"<html>")):
            with self.assertRaises(manage.ManageError):
                manage.fetch_versions()
        seen = []
        with mock.patch.object(
                manage.urllib.request, "urlopen",
                fake_urlopen(manifest("1.0.0"), seen=seen)):
            self.assertEqual(manage.fetch_versions()["versions"][0]
                             ["version"], "1.0.0")
        self.assertTrue(seen[0].endswith("/main/versions.json"))


class States(Base):
    def test_empty_manifest(self):
        self.marker()
        got = self.status()
        self.assertEqual(got["status"], "empty")
        self.assertIsNone(got["latest"])
        self.assertEqual(got["previous"], [])
        self.assertIn("No released versions", got["message"])

    def test_latest_update_and_previous(self):
        self.marker("1.2.0")
        got = self.status("1.0.0", "1.1.0", "1.2.0")
        self.assertEqual(got["status"], "latest")
        self.assertIsNone(got["update"])
        self.assertEqual(got["repair"]["version"], "1.2.0")
        self.assertEqual([v["version"] for v in got["previous"]],
                         ["1.1.0", "1.0.0"])
        self.marker("1.0.0")
        got = self.status("1.0.0", "1.1.0", "1.2.0")
        self.assertEqual(got["status"], "update_available")
        self.assertEqual(got["update"]["version"], "1.2.0")
        self.assertEqual(got["previous"], [])

    def test_modified_and_unknown_hash(self):
        self.marker("1.1.0", digest="0" * 64)
        got = self.status("1.0.0", "1.1.0")
        self.assertEqual(got["status"], "modified")
        self.assertEqual(got["repair"]["version"], "1.1.0")
        self.assertIn("does not match", got["message"])
        self.marker("1.1.0", digest=None)
        got = self.status("1.0.0", "1.1.0")
        self.assertEqual(got["status"], "modified")
        self.assertIn("unknown", got["message"])
        self.marker("1.0.0", digest="0" * 64)
        got = self.status("1.0.0", "1.1.0")
        self.assertEqual(got["status"], "update_available")
        self.assertIn("modified or unreleased", got["message"])
        self.assertEqual(got["repair"]["version"], "1.0.0")

    def test_newer_unknown_and_unreleased(self):
        self.marker("1.2.0")
        got = self.status("1.0.0", "1.1.0")
        self.assertEqual(got["status"], "newer")
        self.assertIsNone(got["update"])
        self.assertEqual([v["version"] for v in got["previous"]],
                         ["1.1.0", "1.0.0"])
        pathlib.Path(manage.VERSION_FILE).unlink()
        got = self.status("1.0.0", "1.1.0", "1.2.0")
        self.assertEqual(got["status"], "unknown")
        self.assertEqual(got["update"]["version"], "1.2.0")
        self.assertEqual([v["version"] for v in got["previous"]],
                         ["1.1.0", "1.0.0"])   # below the latest
        self.marker(version="1.0.5", digest="0" * 64)
        got = self.status("1.0.0", "1.1.0")
        self.assertEqual(got["status"], "update_available")
        self.assertIn("not a release", got["message"])

    def test_state_compatibility_flag(self):
        self.marker("1.1.0")
        got = self.status(release("1.0.0", state_version=1),
                          release("1.1.0"))
        self.assertFalse(got["previous"][0]["compatible"])
        self.assertEqual(got["current_state_version"], 2)


class DownloadAndRun(Base):
    def download(self, version="1.1.0", action="update", body=None,
                 scripts=None):
        with mock.patch.object(manage.urllib.request, "urlopen",
                               fake_urlopen(scripts=scripts)):
            return manage.download_release(
                version, action, dict(STATE),
                body or manifest("1.0.0", "1.1.0", "1.2.0"))

    def test_action_semantics_and_client_names_only_a_version(self):
        self.marker("1.1.0")
        cases = [("1.1.0", "update"),      # not the latest
                 ("1.2.0", "repair"),      # not what is installed
                 ("1.1.0", "rollback"), ("1.2.0", "rollback"),
                 ("1.2.0", "install"), ("9.9.9", "update"),
                 ("main", "update"),
                 ("https://example.com/install.sh", "update"),
                 ("a" * 40, "update")]
        with mock.patch.object(manage.urllib.request, "urlopen",
                               side_effect=AssertionError("downloaded")):
            for version, action in cases:
                with self.assertRaises(manage.ManageError,
                                       msg=f"{action} {version}"):
                    manage.download_release(
                        version, action, dict(STATE),
                        manifest("1.0.0", "1.1.0", "1.2.0"))

    def test_state_version_refused_plainly(self):
        self.marker("1.1.0")
        body = manifest(release("1.0.0", state_version=1), release("1.1.0"))
        with mock.patch.object(manage.urllib.request, "urlopen",
                               side_effect=AssertionError("downloaded")):
            with self.assertRaises(manage.ManageError) as ctx:
                manage.download_release("1.0.0", "rollback", dict(STATE),
                                        body)
        self.assertIn("state version 1", str(ctx.exception))
        self.assertIn("misread your accounts", str(ctx.exception))

    def test_hash_version_edition_and_size_mismatch(self):
        self.marker("1.0.0")
        wrong_version = installer("9.9.9")
        wrong_edition = installer("1.1.0", "unified-vps-panel")
        cases = [
            # Real installer, manifest hash of something else.
            (manifest("1.0.0", release("1.1.0",
                                       installer_sha256="0" * 64)), None),
            # Hash matches the file, but the file says another version.
            (manifest("1.0.0", release(
                "1.1.0",
                installer_sha256=hashlib.sha256(wrong_version).hexdigest())),
             dict(SCRIPTS, **{"1.1.0": wrong_version})),
            (manifest("1.0.0", release(
                "1.1.0",
                installer_sha256=hashlib.sha256(wrong_edition).hexdigest())),
             dict(SCRIPTS, **{"1.1.0": wrong_edition})),
            (manifest("1.0.0", "1.1.0"),
             dict(SCRIPTS, **{"1.1.0": b"#!/bin/bash\n"})),
        ]
        for body, scripts in cases:
            with self.assertRaises(manage.ManageError):
                self.download(body=body, scripts=scripts)
        with mock.patch.object(
                manage.urllib.request, "urlopen",
                side_effect=urllib.error.URLError("down")):
            with self.assertRaises(manage.ManageError) as ctx:
                manage.download_release("1.1.0", "update", dict(STATE),
                                        manifest("1.0.0", "1.1.0"))
        self.assertIn("Nothing was changed", str(ctx.exception))

    def test_metadata_sidecar_modes_and_job_params(self):
        self.marker("1.0.0")
        info = self.download(version="v1.2.0")   # v prefix accepted
        self.assertEqual(info["version"], "1.2.0")
        sidecar = json.loads(pathlib.Path(info["metadata_path"]).read_text())
        self.assertEqual(sidecar, {
            "version": "1.2.0", "commit": COMMITS["1.2.0"],
            "action": "update", "edition": "vps-autoscript",
            "url": f"{manage.REPO_RAW_BASE}/{COMMITS['1.2.0']}/install.sh"})
        self.assertEqual(os.stat(info["path"]).st_mode & 0o777, 0o700)
        self.assertEqual(os.stat(info["metadata_path"]).st_mode & 0o777,
                         0o600)
        self.assertEqual(
            manage._validate_system_job("update-script",
                                        {"sha256": info["sha256"]}),
            {"sha256": info["sha256"]})
        with mock.patch.object(
                manage.subprocess, "run",
                return_value=subprocess.CompletedProcess([], 0, "", "")):
            record = manage.start_system_job(
                "update-script", {"sha256": info["sha256"]},
                surface="telegram")
        self.assertEqual(record["params"], {"sha256": info["sha256"]})
        sidecar["commit"] = "f" * 40      # tampered metadata never runs
        pathlib.Path(info["metadata_path"]).write_text(json.dumps(sidecar))
        with self.assertRaises(manage.ManageError):
            manage._downloaded_update(info["sha256"])

    def test_backup_first_exact_commit_env_and_abort(self):
        self.marker("1.0.0")
        info = self.download(version="1.2.0")
        order = []
        with mock.patch.object(manage, "backup",
                               side_effect=lambda s: order.append("backup")), \
                mock.patch.object(
                    manage, "system_run",
                    side_effect=lambda cmd, **kw: order.append((cmd, kw))), \
                mock.patch.object(manage, "_unit_active", return_value=True), \
                contextlib.redirect_stdout(io.StringIO()):
            manage.run_update(dict(STATE), info["sha256"])
        self.assertEqual(order[0], "backup")
        cmd, kw = order[1]
        self.assertEqual(cmd, ["bash", info["path"], "--domain",
                               "example.com", "--skip-dns-check"])
        self.assertEqual(kw["env"]["VPS_AUTOSCRIPT_RAW"],
                         f"{manage.REPO_RAW_BASE}/{COMMITS['1.2.0']}")
        self.assertIn("vps-autoscript-telegram", order[2][0])
        with mock.patch.object(manage, "backup",
                               side_effect=OSError("disk full")), \
                mock.patch.object(manage, "system_run") as run, \
                contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(OSError):
                manage.run_update(dict(STATE), info["sha256"])
        run.assert_not_called()

    def test_simulated_update_then_rollback(self):
        # v1.0.0 -> v1.1.0 -> v1.0.0 against a fetched fake manifest.
        # The fake installer "run" writes the marker a real verified
        # install would, from the commit in its environment.
        self.marker("1.0.0")
        body = manifest("1.0.0", "1.1.0")
        seen, backups, envs = [], [], []

        def fake_run(cmd, **kw):
            if cmd[0] != "bash":
                return
            commit = kw["env"]["VPS_AUTOSCRIPT_RAW"].rsplit("/", 1)[1]
            envs.append(commit)
            version = next(v for v, c in COMMITS.items() if c == commit)
            self.marker(version)

        with mock.patch.object(manage.urllib.request, "urlopen",
                               fake_urlopen(body, seen=seen)), \
                mock.patch.object(manage, "backup",
                                  side_effect=lambda s: backups.append(1)), \
                mock.patch.object(manage, "system_run", fake_run), \
                mock.patch.object(manage, "_unit_active", return_value=False), \
                contextlib.redirect_stdout(io.StringIO()):
            info = manage.download_release("1.1.0", "update", dict(STATE))
            manage.run_update(dict(STATE), info["sha256"])
            self.assertEqual(manage.installed_version()["version"], "1.1.0")
            self.assertEqual(manage.update_status(dict(STATE))["status"],
                             "latest")
            info = manage.download_release("1.0.0", "rollback", dict(STATE))
            manage.run_update(dict(STATE), info["sha256"])
        self.assertEqual(manage.installed_version()["version"], "1.0.0")
        self.assertEqual(envs, [COMMITS["1.1.0"], COMMITS["1.0.0"]])
        self.assertEqual(len(backups), 2)
        self.assertTrue(all("/main/install.sh" not in url for url in seen))


class CliAndTerminal(Base):
    def test_update_cli_noop_download_and_yes(self):
        body = manifest("1.0.0", "1.1.0")
        self.marker("1.1.0")
        with mock.patch.object(manage.urllib.request, "urlopen",
                               side_effect=AssertionError("downloaded")), \
                contextlib.redirect_stdout(io.StringIO()) as out:
            got = manage.update_script(dict(STATE), yes=True, manifest=body)
        self.assertEqual(got["status"], "latest")   # --yes is a no-op
        self.assertIn("--repair", out.getvalue())
        self.marker("1.0.0")
        with mock.patch.object(manage.urllib.request, "urlopen",
                               fake_urlopen()), \
                mock.patch.object(manage, "run_update") as run, \
                contextlib.redirect_stdout(io.StringIO()):
            info = manage.update_script(dict(STATE), manifest=body)
            run.assert_not_called()                 # downloaded only
            manage.update_script(dict(STATE), yes=True, manifest=body)
        run.assert_called_once()
        self.assertEqual(info["version"], "1.1.0")

    def test_repair_flag_and_modified_update(self):
        body = manifest("1.0.0", "1.1.0")
        self.marker("1.1.0")
        with mock.patch.object(manage.urllib.request, "urlopen",
                               fake_urlopen()), \
                mock.patch.object(manage, "run_update") as run, \
                contextlib.redirect_stdout(io.StringIO()):
            info = manage.update_script(dict(STATE), yes=True, repair=True,
                                        manifest=body)
        self.assertEqual((info["version"], info["action"]),
                         ("1.1.0", "repair"))
        run.assert_called_once()
        self.marker("1.1.0", digest="0" * 64)
        with mock.patch.object(manage.urllib.request, "urlopen",
                               fake_urlopen()), \
                contextlib.redirect_stdout(io.StringIO()):
            info = manage.update_script(dict(STATE), manifest=body)
        self.assertEqual(info["action"], "repair")

    def test_rollback_cli_lists_and_never_guesses(self):
        body = manifest("1.0.0", "1.1.0")
        self.marker("1.1.0")
        with mock.patch.object(manage, "run_update") as run, \
                contextlib.redirect_stdout(io.StringIO()) as out:
            manage.rollback_script(dict(STATE), yes=True, manifest=body)
        run.assert_not_called()
        self.assertIn("v1.0.0", out.getvalue())
        self.assertIn("not a snapshot", out.getvalue())
        with mock.patch.object(manage.urllib.request, "urlopen",
                               fake_urlopen()), \
                mock.patch.object(manage, "run_update") as run, \
                contextlib.redirect_stdout(io.StringIO()):
            info = manage.rollback_script(dict(STATE), "v1.0.0", yes=True,
                                          manifest=body)
        self.assertEqual(info["action"], "rollback")
        run.assert_called_once()

    def test_main_parsing(self):
        with mock.patch.object(manage, "update_script") as update, \
                mock.patch.object(manage, "rollback_script") as rollback:
            manage.main(["update", "--yes", "--repair"])
            manage.main(["rollback", "1.0.0", "--yes"])
            manage.main(["rollback"])
        self.assertEqual(update.call_args[0][1:], (True, True))
        self.assertEqual(rollback.call_args_list[0][0][1:],
                         ("1.0.0", True))
        self.assertEqual(rollback.call_args_list[1][0][1:], (None, False))

    def test_terminal_prompts_and_typed_words(self):
        body = manage.validate_versions_manifest(
            manifest("1.0.0", "1.1.0"))
        self.marker("1.0.0")
        with mock.patch.object(manage, "fetch_versions", return_value=body), \
                mock.patch.object(manage.urllib.request, "urlopen",
                                  fake_urlopen()), \
                mock.patch.object(manage, "run_update") as run, \
                contextlib.redirect_stdout(io.StringIO()):
            with mock.patch.object(manage, "_ask", return_value="run"):
                self.assertFalse(manage._check_update_prompt(dict(STATE)))
            run.assert_not_called()
            with mock.patch.object(manage, "_ask", return_value="RUN"):
                self.assertTrue(manage._check_update_prompt(dict(STATE)))
            run.assert_called_once()
            self.marker("1.1.0")
            with mock.patch.object(manage, "_ask",
                                   side_effect=["1", "RUN"]):
                self.assertFalse(manage._rollback_prompt(dict(STATE)))
            with mock.patch.object(manage, "_ask",
                                   side_effect=["1.0.0", "ROLLBACK"]):
                self.assertTrue(manage._rollback_prompt(dict(STATE)))
            with mock.patch.object(manage, "_ask", return_value="RUN"):
                self.assertTrue(manage._repair_prompt(dict(STATE)))
        self.assertEqual(run.call_count, 3)

    def test_terminal_18_is_the_update_menu(self):
        source = (ROOT / "manage.py").read_text()
        self.assertIn('"update-script": lambda: _update_menu(state)',
                      source)
        self.assertEqual(len(manage.SYSTEM_TOOLS), 19)
        self.assertEqual(manage.SYSTEM_TOOLS[17][0], "update-script")


def buttons(screen):
    return [b for row in screen[1].get("inline_keyboard", []) for b in row]


class Telegram(Base):
    def setUp(self):
        super().setUp()
        self.panel = telegram.Panel(mg=manage)
        self.body = manage.validate_versions_manifest(
            manifest("1.0.0", "1.1.0"))

    def assert_callbacks_fit(self, screen):
        for button in buttons(screen):
            self.assertLessEqual(
                len(button.get("callback_data", "").encode()), 64)

    def test_screen_18_shows_installed_and_three_ways(self):
        self.marker("1.0.0")
        screen = self.panel.system_tool_screen("update-script")
        self.assertIn("v1.0.0", screen[0])
        data = [b["callback_data"] for b in buttons(screen)]
        for sub in ("check", "previous", "repair"):
            self.assertIn(f"st|update-script|{sub}", data)
        self.assert_callbacks_fit(screen)

    def test_check_flow_typed_run_only(self):
        self.marker("1.0.0")
        with mock.patch.object(manage, "fetch_versions",
                               return_value=self.body), \
                mock.patch.object(manage.urllib.request, "urlopen",
                                  fake_urlopen()):
            screen, flow, _clear = self.panel.handle_callback(
                "st|update-script|check")
        self.assertIn("v1.1.0", screen[0])
        self.assertEqual(flow["step"], "run")
        self.assertEqual(set(flow["data"]) - {"heading"}, {"sha256"})
        screen, finished = self.panel._advance_system_flow(flow, "run")
        self.assertTrue(finished)
        self.assertIn("cancelled", screen[0])
        record = {"id": "a" * 16, "tool": "update-script",
                  "label": "Update script", "state": "running",
                  "elapsed": 0, "error": "", "log_tail": ""}
        with mock.patch.object(manage, "start_system_job",
                               return_value=record) as start, \
                mock.patch.object(manage, "system_job", return_value=record):
            _screen, finished = self.panel._advance_system_flow(flow, "RUN")
        self.assertTrue(finished)
        start.assert_called_once_with(
            "update-script", {"sha256": flow["data"]["sha256"]},
            surface="telegram")

    def test_previous_rollback_and_repair(self):
        self.marker("1.1.0")
        with mock.patch.object(manage, "fetch_versions",
                               return_value=self.body), \
                mock.patch.object(manage.urllib.request, "urlopen",
                                  fake_urlopen()):
            screen, _f, _c = self.panel.handle_callback(
                "st|update-script|previous")
            self.assertIn("not a snapshot", screen[0])
            self.assertIn("st|update-script|rollback|1.0.0",
                          [b["callback_data"] for b in buttons(screen)])
            self.assert_callbacks_fit(screen)
            screen, flow, _c = self.panel.handle_callback(
                "st|update-script|rollback|1.0.0")
            self.assertEqual(flow["step"], "rollback")
            self.assertIn("ROLLBACK", screen[0])
            _s, flow2, _c = self.panel.handle_callback(
                "st|update-script|repair")
            self.assertEqual(flow2["step"], "run")
            with self.assertRaises(manage.ManageError):
                self.panel.handle_callback("st|update-script|rollback|1.1.0")
        screen, finished = self.panel._advance_system_flow(flow, "RUN")
        self.assertIn("cancelled", screen[0])   # rollback needs ROLLBACK

    def test_incompatible_previous_has_no_button(self):
        self.marker("1.1.0")
        body = manage.validate_versions_manifest(manifest(
            release("1.0.0", state_version=1), release("1.1.0")))
        with mock.patch.object(manage, "fetch_versions", return_value=body):
            screen = self.panel._update_previous()
        self.assertIn("too old", screen[0])
        self.assertNotIn("rollback|1.0.0",
                         " ".join(b["callback_data"] for b in buttons(screen)))

    def test_non_admin_update_callback_ignored(self):
        bot = telegram.Telegram("fake", panel=self.panel)
        calls = []
        bot.call = lambda method, payload=None, timeout=30: \
            calls.append(method) or {}
        bot.handle_update({"callback_query": {
            "id": "1", "from": {"id": 9},
            "message": {"chat": {"id": 1}, "message_id": 2},
            "data": "st|update-script|check"}}, {7})
        self.assertEqual(calls, [])


class InstallerMarker(Base):
    def snippet(self, state_dir):
        source = (ROOT / "install.sh").read_text()
        detection = re.search(r"(?ms)^INSTALLER_PATH=.*?^fi\n",
                              source).group(0)
        function = re.search(r"(?ms)^write_version_marker\(\) \{.*?^\}\n",
                             source).group(0)
        return ("set -Eeuo pipefail\n"
                'SCRIPT_EDITION="vps-autoscript"\n'
                'SCRIPT_VERSION="1.0.0"\n'
                f'STATE_DIR="{state_dir}"\n'
                + detection + function + "write_version_marker\n")

    def test_marker_from_file_and_from_stdin(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = pathlib.Path(tmp, "state"); state.mkdir()
            script = pathlib.Path(tmp, "install.sh")
            script.write_text(self.snippet(state))
            subprocess.run(["bash", str(script)], check=True)
            got = json.loads((state / "version.json").read_text())
            self.assertEqual(got["edition"], "vps-autoscript")
            self.assertEqual(got["version"], "1.0.0")
            self.assertEqual(got["installer_sha256"],
                             hashlib.sha256(script.read_bytes()).hexdigest())
            self.assertRegex(got["installed_at"],
                             r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
            self.assertEqual(
                (state / "version.json").stat().st_mode & 0o777, 0o600)
            # Piped in: no file was run, so a null hash -- even with a
            # file called "main" (what BASH_SOURCE says) sitting here.
            pathlib.Path(tmp, "main").write_text("not the installer")
            subprocess.run(["bash"], input=self.snippet(state), text=True,
                           cwd=tmp, check=True)
            got = json.loads((state / "version.json").read_text())
            self.assertIsNone(got["installer_sha256"])
            self.assertEqual(got["version"], "1.0.0")

    def test_marker_only_after_verification_and_version_once(self):
        source = (ROOT / "install.sh").read_text()
        self.assertEqual(re.findall(r'(?m)^SCRIPT_VERSION="([^"]+)"$',
                                    source), ["1.0.10"])
        self.assertEqual(re.findall(r'(?m)^SCRIPT_EDITION="([^"]+)"$',
                                    source), ["vps-autoscript"])
        failed = source.index("verification failed above")
        calls = [m.start() for m in
                 re.finditer(r"(?m)^write_version_marker$", source)]
        self.assertEqual(len(calls), 1)
        self.assertGreater(calls[0], failed)

    def test_component_pins_current(self):
        source = (ROOT / "install.sh").read_text()
        pins = dict(re.findall(r'(?m)^([A-Z0-9]+)_SHA256="([0-9a-f]{64})"$',
                               source))
        files = {"MANAGE": "manage.py", "WS": "ssh_ws_proxy.py",
                 "TELEGRAM": "telegram_bot.py", "UDP53": "udp53_mux.py",
                 "PAYLOAD": "ssh_payload_proxy.py",
                 "SOCKS": "socks5_proxy.py"}
        for pin, name in files.items():
            self.assertEqual(
                pins[pin],
                hashlib.sha256((ROOT / name).read_bytes()).hexdigest(), name)


if __name__ == "__main__":
    unittest.main()

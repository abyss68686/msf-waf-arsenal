#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Smoke tests for msf-waf-arsenal.

Runs the real installer CLI against a throwaway fake Metasploit tree and checks
JSON integrity and (if Ruby is available) Ruby syntax. Pure stdlib + unittest so
it works the same on Linux and Windows:

    python3 -m unittest -v tests.test_waf_arsenal
    # or
    python3 tests/test_waf_arsenal.py
"""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
INSTALLER = os.path.join(REPO, "waf_arsenal.py")
PY = sys.executable or "python3"


def run_cli(*args, cwd=REPO):
    env = dict(os.environ, NO_COLOR="1")
    return subprocess.run(
        [PY, INSTALLER, *args],
        cwd=cwd, env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        universal_newlines=True,
    )


def make_fake_msf(base):
    root = os.path.join(base, "opt", "metasploit", "apps", "pro", "msf3")
    for d in ("modules", "plugins", "data"):
        os.makedirs(os.path.join(root, d))
    return root


class TestJsonIntegrity(unittest.TestCase):
    def _load(self, rel):
        with open(os.path.join(REPO, rel), "r", encoding="utf-8") as fh:
            return json.load(fh)

    def test_manifest(self):
        m = self._load("arsenal/manifest.json")
        self.assertIn("components", m)
        by_id = {c["id"]: c for c in m["components"]}
        self.assertEqual(
            set(by_id),
            {"waf", "mad-metasploit", "msf-exploit-collection", "mad-metasploit-archive"},
        )
        # The archive is opt-in; the other three are defaults.
        self.assertFalse(by_id["mad-metasploit-archive"].get("default", True))
        for cid in ("waf", "mad-metasploit", "msf-exploit-collection"):
            self.assertTrue(by_id[cid].get("default"))
        for c in m["components"]:
            self.assertTrue(c.get("deployments"))
            for d in c["deployments"]:
                self.assertIn("from", d)
                self.assertRegex(d["into"], r"^(modules|plugins|data)(/|$)")

    def test_signatures(self):
        d = self._load("arsenal/data/waf_arsenal/waf_signatures.json")
        self.assertGreaterEqual(len(d["wafs"]), 20)
        for w in d["wafs"]:
            self.assertIn("name", w)
            for h in w.get("headers", []):
                self.assertEqual(len(h), 2, "header pattern must be [name, value]: %r in %s" % (h, w["name"]))

    def test_evasions(self):
        d = self._load("arsenal/data/waf_arsenal/evasion_profiles.json")
        self.assertTrue(d["techniques"])
        self.assertIn("sqli", d["canaries"])


class TestCliBasics(unittest.TestCase):
    def test_list(self):
        r = run_cli("list")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("waf", r.stdout)

    def test_doctor(self):
        r = run_cli("doctor")
        # doctor returns 0 when all good; data JSON must be valid here.
        self.assertIn("valid JSON", r.stdout)

    def test_help(self):
        r = run_cli("--help")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("install", r.stdout)


class TestInstallCycle(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wafarsenal_test_")
        self.root = make_fake_msf(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_detect_classifies_pro(self):
        r = run_cli("detect", "--msf-path", self.root)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("[pro]", r.stdout)

    def test_dry_run_writes_nothing(self):
        r = run_cli("install", "--target", "system", "--msf-path", self.root, "--dry-run", "-y")
        self.assertEqual(r.returncode, 0, r.stdout)
        # No files created under modules/
        created = [f for _, _, fs in os.walk(os.path.join(self.root, "modules")) for f in fs]
        self.assertEqual(created, [])

    def test_full_cycle(self):
        r = run_cli("install", "--target", "system", "--msf-path", self.root, "-y")
        self.assertEqual(r.returncode, 0, r.stdout)

        expect = [
            "modules/auxiliary/scanner/http/waf_detect.rb",
            "plugins/waf_arsenal.rb",
            "plugins/waf_arsenal/signatures.rb",
            "data/waf_arsenal/waf_signatures.json",
            "modules/auxiliary/mad_metasploit/scanner/http/fingerprint.rb",
            "modules/exploits/collection/multi/http/flowise_js_rce.rb",
        ]
        for rel in expect:
            self.assertTrue(os.path.isfile(os.path.join(self.root, rel)), "missing %s" % rel)

        # status reports installed
        r = run_cli("status", "--target", "system", "--msf-path", self.root)
        self.assertIn("Installed:", r.stdout)

        # uninstall removes everything it tracked
        r = run_cli("uninstall", "--target", "system", "--msf-path", self.root, "-y")
        self.assertEqual(r.returncode, 0, r.stdout)
        remaining = [f for _, _, fs in os.walk(os.path.join(self.root, "modules")) for f in fs]
        self.assertEqual(remaining, [], "modules not fully removed: %s" % remaining)
        self.assertFalse(os.path.isfile(os.path.join(self.root, "data", "waf_arsenal", "install_state.json")))

    def test_component_filter(self):
        r = run_cli("install", "--target", "system", "--msf-path", self.root, "--components", "waf", "-y")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertTrue(os.path.isfile(os.path.join(self.root, "modules/auxiliary/scanner/http/waf_detect.rb")))
        # mad-metasploit must NOT be present when only 'waf' was requested
        self.assertFalse(os.path.isdir(os.path.join(self.root, "modules/auxiliary/mad_metasploit")))


class TestArchive(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="wafarsenal_arch_")
        self.root = make_fake_msf(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_archive_excluded_from_default_install(self):
        r = run_cli("install", "--target", "system", "--msf-path", self.root, "-y")
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertFalse(os.path.isdir(os.path.join(self.root, "modules/exploits/mad_archive")),
                         "archive must NOT be installed by default")

    def test_archive_opt_in_only_rb(self):
        r = run_cli("install", "--target", "system", "--msf-path", self.root,
                    "--components", "mad-metasploit-archive", "-y")
        self.assertEqual(r.returncode, 0, r.stdout)
        arch = os.path.join(self.root, "modules/exploits/mad_archive")
        self.assertTrue(os.path.isdir(arch))
        rb = non_rb = 0
        for _dp, _dirs, files in os.walk(arch):
            for f in files:
                if f.endswith(".rb"):
                    rb += 1
                else:
                    non_rb += 1
        self.assertGreater(rb, 2000, "expected the full archive of .rb modules")
        self.assertEqual(non_rb, 0, "only_ext filter must deploy .rb files only")

    def test_sync_archive_dry_run(self):
        csv = os.path.join(REPO, "vendor", "mad-metasploit", "files_exploits.csv")
        self.assertTrue(os.path.isfile(csv), "vendored Exploit-DB CSV must be present")
        r = run_cli("sync", "--archive", "--dry-run", "--csv", csv)
        self.assertEqual(r.returncode, 0, r.stdout)
        self.assertIn("Metasploit-tagged entries", r.stdout)
        # The vendored archive already contains the snapshot, so nothing is missing.
        self.assertIn("would be fetched", r.stdout)


class TestRubySyntax(unittest.TestCase):
    @unittest.skipUnless(shutil.which("ruby"), "ruby not on PATH")
    def test_arsenal_ruby_parses(self):
        targets = []
        for sub in ("arsenal/modules", "arsenal/plugins"):
            for dp, _dirs, files in os.walk(os.path.join(REPO, sub)):
                targets += [os.path.join(dp, f) for f in files if f.endswith(".rb")]
        self.assertTrue(targets)
        for f in targets:
            r = subprocess.run(["ruby", "-c", f], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                               universal_newlines=True)
            self.assertEqual(r.returncode, 0, "ruby -c failed for %s:\n%s" % (f, r.stdout))


if __name__ == "__main__":
    unittest.main(verbosity=2)

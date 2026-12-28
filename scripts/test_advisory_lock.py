"""Offline regression tests for the advisory scanner and coverage of its own environment."""
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK = "scripts/advisory-requirements.txt"


class AdvisoryLock(unittest.TestCase):
    def test_install_requires_verified_wheels(self):
        workflow = (ROOT / ".github/workflows/advisories.yml").read_text()
        self.assertIn('python3.12 -m venv "$RUNNER_TEMP/pa"', workflow)
        installs = [line.strip() for line in workflow.splitlines() if "pip install" in line]
        self.assertEqual(installs, [f'"$RUNNER_TEMP/pa/bin/python" -m pip install --require-hashes --only-binary=:all: -r {LOCK}'])
        self.assertIn('"$RUNNER_TEMP/pa/bin/python" -m pip check', workflow)

    def test_both_services_cover_all_locks(self):
        workflow = (ROOT / ".github/workflows/advisories.yml").read_text()
        paths = [line for line in workflow.splitlines() if line.strip().startswith("paths:")]
        self.assertEqual(len(paths), 2)
        for line in paths:
            self.assertIn(LOCK, line)
        self.assertIn(f"lockfile: [app/requirements.lock, app/requirements-dev.lock, {LOCK}]", workflow)
        self.assertIn("service: [pypi, osv]", workflow)
        self.assertIn('"$RUNNER_TEMP/pa/bin/pip-audit" -r "$LOCKFILE" --require-hashes --disable-pip', workflow)

    def test_every_record_is_exact_and_hashed(self):
        pins = set()
        for line in (ROOT / LOCK).read_text().replace("\\\n", " ").splitlines():
            if not line.strip() or line.startswith("#"):
                continue
            fields = line.split()
            self.assertRegex(fields[0], r"^[a-z0-9-]+==[0-9]+(?:\.[0-9]+)+$")
            name = fields[0].split("==")[0]
            self.assertNotIn(name, pins)
            pins.add(name)
            self.assertGreater(len(fields), 1)
            for flag in fields[1:]:
                self.assertIsNotNone(re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", flag))
        self.assertTrue({"pip-audit", "pip", "requests", "cyclonedx-python-lib"} <= pins)

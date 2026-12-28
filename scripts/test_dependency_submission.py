"""Offline tests for the lockfile snapshot and its GitHub Actions privilege boundary."""
import json
import unittest
from pathlib import Path

from scripts import dep_snapshot

ROOT = Path(__file__).resolve().parents[1]


class DependencySubmission(unittest.TestCase):
    def setUp(self):
        self.workflow = (ROOT / ".github/workflows/dependency-submission.yml").read_text()

    def test_generation_has_no_write_token(self):
        self.assertIn("\npermissions:\n  contents: read\n", self.workflow)
        self.assertEqual(self.workflow.count(": write"), 1)
        build, submit = self.workflow.split("\n  submit:\n")
        self.assertIn("python3 scripts/dep_snapshot.py", build)
        self.assertIn("persist-credentials: false", build)
        self.assertNotIn(": write", build)
        self.assertNotIn("github.token", build)
        self.assertIn("needs: build", submit)
        self.assertIn("permissions:\n      contents: write", submit)
        self.assertEqual(self.workflow.count("if: github.ref == 'refs/heads/main'"), 2)

    def test_submit_uses_only_data_from_build(self):
        submit = self.workflow.split("\n  submit:\n")[1]
        self.assertNotIn("uses:", submit)
        self.assertNotIn("scripts/", submit)
        self.assertIn("SNAPSHOT: ${{ needs.build.outputs.snapshot }}", submit)
        self.assertIn('gh api -X POST "repos/${GITHUB_REPOSITORY}/dependency-graph/snapshots" --input -', submit)
        self.assertNotIn("${{", submit.split("run: |")[-1])
        self.assertIn(".sha == env.GITHUB_SHA", submit)
        self.assertIn(".ref == env.GITHUB_REF", submit)
        self.assertIn(".job.id == env.GITHUB_RUN_ID", submit)

    def test_both_scopes_fit_one_output(self):
        data = dep_snapshot.snapshot("a" * 40, "refs/heads/main", "42", "lockfiles")
        self.assertEqual(set(data["manifests"]), set(dep_snapshot.LOCKS))
        for path, scope in dep_snapshot.LOCKS.items():
            packages = data["manifests"][path]["resolved"]
            self.assertEqual(set(packages), set(dep_snapshot.pins(ROOT / path)))
            self.assertEqual({p["scope"] for p in packages.values()}, {scope})
        # A job output is transferred as one environment string on Linux.
        self.assertLess(len(json.dumps(data).encode()), 120_000)

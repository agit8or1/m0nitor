"""Tests for scripts/dev_status.py (standard library only: python3 -m unittest scripts/test_dev_status.py)."""
from __future__ import annotations

import copy
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET  # nosec B405 # nosemgrep: use-defused-xml -- test-only, parses SVGs this repository generates
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import dev_status as ds  # noqa: E402

ROOT = ds.ROOT


def roadmap() -> dict:
    return json.loads((ROOT / ds.ROADMAP_JSON).read_text(encoding="utf-8"))


class Validation(unittest.TestCase):
    def setUp(self):
        self.data = roadmap()
        self.profiles = ds.vendor_profiles()

    def invalid(self, mutate, fragment):
        d = copy.deepcopy(self.data)
        mutate(d)
        with self.assertRaises(ds.RoadmapError) as cm:
            ds.validate(d, self.profiles)
        self.assertIn(fragment, str(cm.exception))

    def item(self, d, iid):
        return next(i for i in d["items"] if i["id"] == iid)

    def test_repository_roadmap_is_valid(self):
        ds.validate(self.data, self.profiles)

    def test_verified_needs_real_evidence(self):
        def m(d):
            i = self.item(d, "sys.vendor-parsers")
            i.update(testing="verified", readiness="ready")
            i.pop("tests")
        self.invalid(m, "verified needs production, staging or lab evidence")

    def test_ci_evidence_is_enough_only_for_tooling(self):
        self.invalid(lambda d: self.item(d, "test.unit").pop("kind"), "verified needs production")

    def test_automated_needs_existing_test_files(self):
        self.invalid(lambda d: self.item(d, "col.ipfix").pop("tests"), "must list the test files")
        self.invalid(lambda d: self.item(d, "col.ipfix").update(tests=["app/tests/test_nope.py"]), "does not exist")

    def test_evidence_only_with_verified_testing(self):
        self.invalid(lambda d: self.item(d, "col.ipfix").update(evidence="production"), "recorded but testing")

    def test_ready_needs_complete_verified_and_unblocked(self):
        self.invalid(lambda d: self.item(d, "col.ipfix").update(readiness="ready"), "ready needs")
        self.invalid(lambda d: self.item(d, "col.pipeline").update(blocked_by="x"), "ready needs")

    def test_not_started_cannot_claim_testing(self):
        self.invalid(lambda d: self.item(d, "sys.auth-view").update(testing="automated",
                                                                    tests=["app/tests/test_web.py"]), "nothing to test")

    def test_partial_needs_note(self):
        self.invalid(lambda d: self.item(d, "perf.detector").pop("note"), "needs a note")

    def test_verification_tasks_have_progress_only(self):
        self.invalid(lambda d: self.item(d, "ven.pfsense").update(implementation="complete"), "has progress")
        self.invalid(lambda d: self.item(d, "ven.pfsense").update(progress="done"), "needs production")

    def test_unknown_values_and_duplicates(self):
        self.invalid(lambda d: self.item(d, "col.ipfix").update(implementation="done"), "unknown implementation")
        self.invalid(lambda d: self.item(d, "col.ipfix").update(release="someday"), "release must be")
        self.invalid(lambda d: d["items"].append(copy.deepcopy(d["items"][0])), "duplicate id")

        def dup_title(d):
            x = copy.deepcopy(d["items"][0])
            x["id"] = "col.copy"
            d["items"].append(x)
        self.invalid(dup_title, "duplicate title")

    def test_vendor_list_must_match_code(self):
        self.invalid(lambda d: d["vendors"].pop(), "vendors must list exactly")

    def test_real_device_claim_must_match_vendors_py(self):
        def m(d):
            next(v for v in d["vendors"] if v["id"] == "pfsense")["real_device"] = "yes"
        self.invalid(m, "vendors.py says")


def feat(impl="complete", test="none", ready="not_ready", release="current", **kw):
    return {"implementation": impl, "testing": test, "readiness": ready, "release": release, **kw}


class Calculation(unittest.TestCase):
    def test_credits_per_implementation_level(self):
        items = [feat(x) for x in ("complete", "substantial", "partial", "early", "not_started")]
        self.assertEqual(ds.indicators(items)["development"]["percent"], (100 + 75 + 50 + 25) // 5)

    def test_untested_feature_counts_fully_for_development(self):
        o = ds.indicators([feat("complete", "none"), feat("complete", "automated")])
        self.assertEqual((o["development"]["percent"], o["testing"]["percent"], o["readiness"]["percent"]), (100, 25, 0))

    def test_three_measures_are_independent(self):
        o = ds.indicators([feat("complete", "verified", "ready"), feat("partial", "verified_partial"),
                           feat("not_started")])
        self.assertEqual(o["development"]["percent"], 50)
        self.assertEqual(o["testing"]["percent"], 58)   # (100 + 75 + 0) / 3, rounded down
        self.assertEqual(o["readiness"]["percent"], 33)

    def test_future_items_and_tasks_are_not_counted(self):
        base = [feat("complete", "verified", "ready")]
        more = base + [feat("not_started", release="future"),
                       {"kind": "verification", "release": "current", "progress": "not_started"}]
        self.assertEqual(ds.indicators(base), ds.indicators(more))

    def test_vendor_parser_alone_is_never_verified(self):
        stats = ds.compute(roadmap(), ds.app_version(), ds.vendor_profiles())
        for r in stats["_vrows"]:
            if r["real_device"] != "yes":
                self.assertNotEqual(r["status"], "verified", r["id"])
        self.assertEqual([r["id"] for r in stats["_vrows"] if r["status"] == "verified"], ["opnsense"])

    def test_json_matches_items(self):
        d = roadmap()
        s = json.loads((ROOT / "docs/dev-status.json").read_text(encoding="utf-8"))
        cur = ds.counted(d["items"])
        self.assertEqual(s["features"]["current"], len(cur))
        self.assertEqual(s["features"]["current"] + s["features"]["future"] + s["features"]["verification_tasks"],
                         len(d["items"]))
        self.assertEqual(s["readiness"]["ready"], sum(i["readiness"] == "ready" for i in cur))
        self.assertEqual(sum(c["features"] for c in s["categories"]), len(cur))
        self.assertEqual(len(s["categories"]), 23)
        self.assertEqual(set(s["indicators"]), {"development", "testing", "readiness"})


class GeneratedFiles(unittest.TestCase):
    @unittest.skipIf(os.environ.get("DEV_STATUS_SKIP_CURRENT"), "reported by the workflow instead")
    def test_committed_files_are_current(self):
        self.assertEqual(ds.main(["--check"]), 0)

    def test_generation_is_deterministic(self):
        args = (roadmap(), ds.app_version(), ds.vendor_profiles(), (ROOT / "README.md").read_text(encoding="utf-8"))
        self.assertEqual(ds.outputs(*args), ds.outputs(*args))

    def test_svgs_are_well_formed_and_themed(self):
        for name, bg in (("dev-status.svg", ds.THEMES["light"]["bg"]), ("dev-status-dark.svg", ds.THEMES["dark"]["bg"])):
            text = (ROOT / "docs" / name).read_text(encoding="utf-8")
            root = ET.fromstring(text)  # nosec B314 # parses SVGs this repository generates
            self.assertTrue(root.tag.endswith("svg"))
            self.assertIn(bg, text)
            self.assertNotIn("<script", text)
        for k in ds.INDICATORS:
            ET.fromstring((ROOT / f"docs/badges/{k}.svg").read_text(encoding="utf-8"))  # nosec B314 # parses SVGs this repository generates

    def test_readme_block_present_once_with_three_measures(self):
        r = (ROOT / "README.md").read_text(encoding="utf-8")
        self.assertEqual(r.count(ds.README_START), 1)
        self.assertEqual(r.count(ds.README_END), 1)
        self.assertIn("Pre-release", r)  # the pre-release warning stays
        for label in ("Development completion", "Testing & validation", "Production readiness"):
            self.assertIn(label, r)


class Links(unittest.TestCase):
    def test_relative_links_in_tracked_markdown_resolve(self):
        files = subprocess.run(["git", "ls-files", "*.md"], cwd=ROOT, capture_output=True, text=True,
                               check=True).stdout.split()
        broken = []
        for f in files:
            text = (ROOT / f).read_text(encoding="utf-8")
            for m in re.finditer(r'\]\(([^)\s]+)\)|(?:src|href|srcset)="([^"]+)"', text):
                url = m.group(1) or m.group(2)
                if re.match(r"^(https?:|mailto:|#)", url):
                    continue
                path = url.split("#")[0]
                if path and not (ROOT / os.path.dirname(f) / path).exists():
                    broken.append(f"{f}: {url}")
        self.assertEqual(broken, [])


class Reconcile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.old_root = ds.ROOT
        ds.ROOT = self.root
        self.git("init", "-q", "-b", "main")
        self.git("config", "user.email", "t@example.invalid")
        self.git("config", "user.name", "t")
        (self.root / "docs").mkdir()
        (self.root / "docs/roadmap.json").write_text("{}")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", "init")
        self.base = self.head()

    def tearDown(self):
        ds.ROOT = self.old_root
        self.tmp.cleanup()

    def git(self, *a):
        return subprocess.run(["git", *a], cwd=self.root, check=True, capture_output=True, text=True).stdout

    def head(self):
        return self.git("rev-parse", "HEAD").strip()

    def commit(self, msg, path="app.py", content=None):
        p = self.root / path
        p.write_text(content if content is not None else (p.read_text() if p.exists() else "") + "x\n")
        self.git("add", "-A")
        self.git("commit", "-q", "-m", msg)

    def test_feature_commit_without_roadmap_fails(self):
        self.commit("v1.64: new thing")
        self.assertTrue(ds.reconcile(self.base, self.head(), {"a.b"}))

    def test_trailer_or_roadmap_change_passes(self):
        self.commit("v1.64: new thing\n\nRoadmap: a.b")
        self.commit("feat: other thing", "docs/roadmap.json", '{"x": 1}')
        self.commit("docs: typo")
        self.commit("v1.65: fix\n\nRoadmap: none — bug fix with no roadmap item")
        self.assertEqual(ds.reconcile(self.base, self.head(), {"a.b"}), [])

    def test_unknown_item_and_bare_none_fail(self):
        self.commit("v1.64: x\n\nRoadmap: nope.nope")
        self.commit("v1.65: y\n\nRoadmap: none")
        problems = ds.reconcile(self.base, self.head(), {"a.b"})
        self.assertEqual(len(problems), 2)

    def test_new_branch_compares_with_main(self):
        self.git("switch", "-q", "-c", "topic")
        self.commit("docs: fine")
        self.assertEqual(ds.reconcile("0" * 40, self.head(), set()), [])
        self.commit("v1.64: missing")
        self.assertEqual(len(ds.reconcile("0" * 40, self.head(), set())), 1)


if __name__ == "__main__":
    unittest.main()

"""Tests for the quality, test, type-check and audit report scripts (standard library only:
python3 -m unittest scripts/test_quality_metrics.py)."""
from __future__ import annotations

import ast
import copy
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import audit_report as ar  # noqa: E402
import mypy_ratchet as mr  # noqa: E402
import quality_metrics as qm  # noqa: E402
import test_report as tr  # noqa: E402


def fn(src: str):
    return next(n for n in ast.walk(ast.parse(src)) if isinstance(n, ast.FunctionDef))


class Complexity(unittest.TestCase):
    def test_straight_line_is_one(self):
        self.assertEqual(qm.complexity(fn("def f():\n    return 1\n")), 1)

    def test_decision_points(self):
        src = ("def f(a, b):\n    if a and b:\n        pass\n    for x in a:\n        pass\n    try:\n        pass\n"
               "    except ValueError:\n        pass\n    return [y for y in b if y]\n")
        # if, and, for, except, comprehension + its if
        self.assertEqual(qm.complexity(fn(src)), 1 + 1 + 1 + 1 + 1 + 2)

    def test_nested_function_is_measured_separately(self):
        src = "def outer():\n    def inner(x):\n        if x:\n            return 1\n    return inner\n"
        tree = ast.parse(src)
        got = {name: qm.complexity(node) for name, node in qm.functions(tree)}
        self.assertEqual(got, {"outer": 1, "outer.inner": 2})

    def test_silent_broad_excepts(self):
        tree = ast.parse("try:\n    x()\nexcept Exception:\n    pass\ntry:\n    x()\nexcept ValueError:\n    pass\n"
                         "try:\n    x()\nexcept Exception:\n    log()\n")
        self.assertEqual(qm.silent_broad_excepts(tree), 1)

    def test_duplication_counts_repeated_windows(self):
        block = "\n".join(f"x{i} = {i}" for i in range(10))
        pct, dup, total, _ = qm.duplication({"a.py": block, "b.py": block, "c.py": "only = 1\n"})
        self.assertEqual((dup, total), (20, 21))
        self.assertGreater(pct, 90)


class Ratchet(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.m = qm.measure()
        cls.base = qm.baseline_of(cls.m)

    def test_repository_matches_its_baseline(self):
        base = json.loads(qm.BASELINE.read_text(encoding="utf-8"))
        fails, _ = qm.check(self.m, base)
        self.assertEqual(fails, [], "run scripts/quality_metrics.py --check and fix or review the new debt")

    def test_new_complex_function_fails(self):
        m = copy.deepcopy(self.m)
        m["functions"]["app/netmon/x.py::new"] = {"complexity": qm.COMPLEXITY_LIMIT + 1, "length": 10}
        fails, _ = qm.check(m, self.base)
        self.assertTrue(any("x.py::new" in f for f in fails))

    def test_recorded_debt_may_not_grow(self):
        key = next(iter(self.base["functions"]))
        m = copy.deepcopy(self.m)
        m["functions"][key]["complexity"] = self.base["functions"][key]["complexity"] + 1 + qm.COMPLEXITY_LIMIT
        fails, _ = qm.check(m, self.base)
        self.assertTrue(any(key in f for f in fails))

    def test_more_duplication_and_silent_handlers_fail(self):
        m = copy.deepcopy(self.m)
        m["summary"]["duplication_pct"] = self.base["duplication_pct"] + qm.DUP_TOLERANCE + 0.1
        m["summary"]["silent_broad_excepts"] = self.base["silent_broad_excepts"] + 1
        fails, _ = qm.check(m, self.base)
        self.assertEqual(len(fails), 2)

    def test_new_oversized_module_fails_and_growth_warns(self):
        m = copy.deepcopy(self.m)
        m["modules"]["app/netmon/huge.py"] = qm.MODULE_LIMIT + 1
        big = next(iter(self.base["modules"]))
        m["modules"][big] = self.base["modules"][big] + 5
        fails, warns = qm.check(m, self.base)
        self.assertTrue(any("huge.py" in f for f in fails) and any(big in w for w in warns))


JUNIT = """<?xml version="1.0"?><testsuites><testsuite name="pytest" tests="{t}" failures="{f}" errors="0" skipped="{s}"
time="1.5"></testsuite></testsuites>"""


def cov(pct_all=75.0, pct_sec=80.0):
    files = {k: {"summary": {"covered_lines": pct_sec, "num_statements": 100, "covered_branches": 0, "num_branches": 0,
                             "percent_covered": pct_sec}} for k in tr.SECURITY_MODULES}
    return {"totals": {"percent_covered": pct_all, "covered_lines": 75, "num_statements": 100, "num_branches": 0},
            "files": files}


class TestReport(unittest.TestCase):
    def run_report(self, junit=None, coverage=None):
        with tempfile.TemporaryDirectory() as d:
            j, c = Path(d, "junit.xml"), Path(d, "coverage.json")
            if junit is not None:
                j.write_text(junit, encoding="utf-8")
            if coverage is not None:
                c.write_text(json.dumps(coverage), encoding="utf-8")
            t = tr.junit(j) if j.exists() else None
            cc = tr.coverage(c) if c.exists() else None
            return tr.evaluate(t, cc)

    def test_pass(self):
        self.assertEqual(self.run_report(JUNIT.format(t=10, f=0, s=1), cov())[0], "PASS")

    def test_failed_test_fails(self):
        self.assertEqual(self.run_report(JUNIT.format(t=10, f=1, s=0), cov())[0], "FAIL")

    def test_missing_results_are_not_run_never_pass(self):
        self.assertEqual(self.run_report(None, cov())[0], "NOT RUN")
        self.assertEqual(self.run_report(JUNIT.format(t=10, f=0, s=0), None)[0], "NOT RUN")

    def test_coverage_below_floor_fails(self):
        self.assertEqual(self.run_report(JUNIT.format(t=10, f=0, s=0), cov(pct_all=tr.COVERAGE_FLOOR - 1))[0], "FAIL")
        self.assertEqual(self.run_report(JUNIT.format(t=10, f=0, s=0), cov(pct_sec=tr.SECURITY_FLOOR - 1))[0], "FAIL")


class MypyRatchet(unittest.TestCase):
    def test_new_error_fails_and_line_moves_do_not(self):
        with tempfile.TemporaryDirectory() as d:
            base, out = Path(d, "base.txt"), Path(d, "out.txt")
            base.write_text('netmon/a.py: Name "x" is not defined  [name-defined]\n', encoding="utf-8")
            out.write_text('netmon/a.py:99: error: Name "x" is not defined  [name-defined]\nFound 1 error\n', encoding="utf-8")
            self.assertEqual(mr.main([str(out), "--baseline", str(base)]), 0)
            out.write_text(out.read_text() + 'netmon/b.py:3: error: Incompatible types  [assignment]\n', encoding="utf-8")
            self.assertEqual(mr.main([str(out), "--baseline", str(base)]), 1)

    def test_incomplete_output_is_not_run(self):
        with tempfile.TemporaryDirectory() as d:
            out = Path(d, "out.txt")
            out.write_text("Traceback (most recent call last):\n", encoding="utf-8")
            self.assertEqual(mr.main([str(out), "--baseline", str(Path(d, "none.txt"))]), 1)


class AuditReport(unittest.TestCase):
    META = {"repository": "o/r", "version": "1.0", "commit": "0" * 40, "executed_at": "now"}

    def artifacts(self, d: Path, security=True):
        (d / "test-report").mkdir()
        (d / "test-report" / "test-report.json").write_text(json.dumps(
            {"state": "PASS", "tests": {"passed": 5, "failures": 0, "errors": 0, "skipped": 1}, "coverage": {"overall_pct": 71}}))
        (d / "quality-report").mkdir()
        (d / "quality-report" / "quality-report.json").write_text(json.dumps({"summary": {}, "result": {"state": "PASS"}}))
        if security:
            (d / "security-report").mkdir()
            (d / "security-report" / "security-report.json").write_text(json.dumps(
                {"scanners": [{"job": "bandit", "tool": "Bandit", "state": "PASS"}]}))

    def test_skipped_workflow_is_not_run(self):
        with tempfile.TemporaryDirectory() as d:
            self.artifacts(Path(d))
            res = {k: {"result": "success"} for k in ar.WORKFLOWS}
            self.assertEqual(ar.build(res, Path(d), self.META)["overall"], "PASS")
            res["codeql"] = {"result": "skipped"}
            r = ar.build(res, Path(d), self.META)
            self.assertEqual(r["overall"], "NOT RUN")
            self.assertEqual(next(w for w in r["workflows"] if w["workflow"] == "codeql")["state"], "NOT RUN")

    def test_missing_artifact_is_unavailable_and_failure_wins(self):
        with tempfile.TemporaryDirectory() as d:
            self.artifacts(Path(d), security=False)
            res = {k: {"result": "success"} for k in ar.WORKFLOWS}
            r = ar.build(res, Path(d), self.META)
            self.assertIn({"check": "Security scanners", "state": "UNAVAILABLE", "reason": "no security-report artifact"}, r["checks"])
            res["ci"] = {"result": "failure"}
            self.assertEqual(ar.build(res, Path(d), self.META)["overall"], "FAIL")

    def test_unconfigured_scanner_never_reported_as_run(self):
        eh = next(n for n in ar.NOT_AUTOMATED if n["check"].startswith("ExploitHound"))
        self.assertEqual(eh["state"], "UNAVAILABLE")


if __name__ == "__main__":
    unittest.main()

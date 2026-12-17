#!/usr/bin/env python3
"""Summarize a test run: pytest JUnit XML plus coverage.py JSON (standard library only).

Writes Markdown to stdout (for the GitHub Actions job summary) and, with --json, a machine-readable report.
Fails (exit 1) when tests failed or errored, when the result files are missing (a run that did not happen is never
reported as passing), or when coverage falls below the recorded floors.

The floors are the measured baseline (docs/TESTING.md), rounded down. They only move up: raise them when coverage
improves, never lower them to make a run pass, and never exclude production files to raise the number.

Usage: python3 scripts/test_report.py junit.xml coverage.json [--json report.json]
"""
from __future__ import annotations

import argparse
import json
import sys
import xml.etree.ElementTree as ET  # nosec B405 # nosemgrep: use-defused-xml -- parses the JUnit file pytest wrote in this job
from pathlib import Path

# measured 2026-12-17 (v1.78): 70.48 % overall, 67.4 % security-sensitive (line + branch)
COVERAGE_FLOOR = 70.0
SECURITY_FLOOR = 67.0
# authentication, sessions and 2FA; secrets at rest; per-user firewall scoping; everything that changes a firewall;
# firewall API permission checks; data sent to an AI provider
SECURITY_MODULES = ("netmon/auth.py", "netmon/secretbox.py", "netmon/access.py", "netmon/block.py",
                    "netmon/autoresp.py", "netmon/respond.py", "netmon/fwperms.py", "netmon/ai.py")
TARGETS = {"overall": 80.0, "overall_long_term": 90.0, "security_sensitive": 95.0, "new_code": 90.0}


def junit(path: Path) -> dict:
    root = ET.parse(path).getroot()  # nosec B314 # nosemgrep: use-defused-xml-parse -- the JUnit file pytest wrote in this job
    suites = [root] if root.tag == "testsuite" else root.findall("testsuite")
    t = {k: sum(int(s.get(k, 0)) for s in suites) for k in ("tests", "failures", "errors", "skipped")}
    t["passed"] = t["tests"] - t["failures"] - t["errors"] - t["skipped"]
    t["time_s"] = round(sum(float(s.get("time", 0)) for s in suites), 1)
    return t


def coverage(path: Path) -> dict:
    d = json.loads(path.read_text(encoding="utf-8"))
    files = d["files"]

    def pct(keys):
        cov = sum(files[k]["summary"]["covered_lines"] + files[k]["summary"].get("covered_branches", 0) for k in keys)
        tot = sum(files[k]["summary"]["num_statements"] + files[k]["summary"].get("num_branches", 0) for k in keys)
        return round(100.0 * cov / tot, 2) if tot else 0.0
    missing = [k for k in SECURITY_MODULES if k not in files]
    lowest = sorted(files, key=lambda k: files[k]["summary"]["percent_covered"])[:10]
    return {"overall_pct": round(d["totals"]["percent_covered"], 2),
            "line_pct": round(100.0 * d["totals"]["covered_lines"] / max(d["totals"]["num_statements"], 1), 2),
            "branch_measured": "num_branches" in d["totals"],
            "security_pct": pct([k for k in SECURITY_MODULES if k in files]),
            "security_missing": missing,
            "security_modules": {k: round(files[k]["summary"]["percent_covered"], 1) for k in SECURITY_MODULES if k in files},
            "lowest_files": {k: round(files[k]["summary"]["percent_covered"], 1) for k in lowest},
            "files": len(files)}


def evaluate(t: dict | None, c: dict | None) -> tuple[str, list[str]]:
    problems = []
    if t is None:
        problems.append("NOT RUN: no JUnit result file (the test step did not produce results)")
    elif t["failures"] or t["errors"]:
        problems.append(f"{t['failures']} failed and {t['errors']} errored tests")
    elif t["tests"] == 0:
        problems.append("no tests were collected")
    if c is None:
        problems.append("NOT RUN: no coverage data")
    else:
        if c["overall_pct"] < COVERAGE_FLOOR:
            problems.append(f"coverage {c['overall_pct']} % is below the floor {COVERAGE_FLOOR} %")
        if c["security_missing"]:
            problems.append(f"security-sensitive modules missing from coverage: {', '.join(c['security_missing'])}")
        elif c["security_pct"] < SECURITY_FLOOR:
            problems.append(f"security-sensitive coverage {c['security_pct']} % is below the floor {SECURITY_FLOOR} %")
    if t is None or c is None:
        return "NOT RUN", problems
    return ("FAIL" if problems else "PASS"), problems


def markdown(t, c, state, problems) -> str:
    out = [f"### Tests and coverage: {state}", ""]
    if t:
        out += [f"**{t['passed']} passed, {t['failures']} failed, {t['errors']} errors, {t['skipped']} skipped** "
                f"({t['tests']} collected, {t['time_s']} s)", ""]
    if c:
        out += ["| Coverage (line + branch) | Measured | Floor (gate) | Target |", "|---|---|---|---|",
                f"| Production code (`netmon`) | {c['overall_pct']} % | {COVERAGE_FLOOR} % | {TARGETS['overall']} % "
                f"(long term {TARGETS['overall_long_term']} %) |",
                f"| Security-sensitive modules | {c['security_pct']} % | {SECURITY_FLOOR} % | {TARGETS['security_sensitive']} % |",
                "", "Security-sensitive modules: " + ", ".join(f"`{k}` {v} %" for k, v in c["security_modules"].items()),
                "", "Lowest covered files: " + ", ".join(f"`{k}` {v} %" for k, v in c["lowest_files"].items())]
    out += [""] + [f"- {p}" for p in problems]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Summarize pytest JUnit XML and coverage.py JSON")
    ap.add_argument("junit")
    ap.add_argument("coverage")
    ap.add_argument("--json", metavar="FILE")
    a = ap.parse_args(argv)
    t = junit(Path(a.junit)) if Path(a.junit).is_file() else None
    c = coverage(Path(a.coverage)) if Path(a.coverage).is_file() else None
    state, problems = evaluate(t, c)
    if a.json:
        Path(a.json).write_text(json.dumps({"state": state, "problems": problems, "tests": t, "coverage": c,
                                            "floors": {"overall": COVERAGE_FLOOR, "security_sensitive": SECURITY_FLOOR},
                                            "targets": TARGETS}, indent=1) + "\n", encoding="utf-8")
    print(markdown(t, c, state, problems), end="")
    return 0 if state == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())

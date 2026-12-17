#!/usr/bin/env python3
"""Weekly audit report: one human-readable and one machine-readable summary of every check (standard library only).

Reads the results of the workflows the weekly audit called (their job results as JSON) and the report artifacts they
uploaded (test-report.json, quality-report.json, security-report.json), and writes audit-report.json plus Markdown.

States: PASS, FAIL, WARNING, NOT RUN, NOT APPLICABLE, UNAVAILABLE. A workflow or scanner that was skipped, cancelled
or produced no result is NOT RUN or UNAVAILABLE, never PASS. Exit status 1 when anything is FAIL, NOT RUN or
UNAVAILABLE among the checks that are expected to run, so the scheduled run is red and GitHub notifies the watchers.

The report holds states and counts only, not finding details: it is an artifact of a public repository.

Usage: python3 scripts/audit_report.py --results results.json --artifacts DIR [--json out.json]
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULT_STATE = {"success": "PASS", "failure": "FAIL", "cancelled": "NOT RUN", "skipped": "NOT RUN"}
WORKFLOWS = {"ci": "Build, lint (Ruff), tests with coverage, secret scanning (Gitleaks)",
             "security": "Bandit, Semgrep, OSV-Scanner, Trivy, SBOM, ShellCheck, zizmor, actionlint",
             "codeql": "CodeQL (Python, JavaScript, GitHub Actions)",
             "advisories": "pip-audit against PyPI and OSV (runtime and development lockfiles)",
             "quality": "Complexity, size, duplication, dead code, type checking"}
# checks that are deliberately not part of the automated run, with the reason (shown, never counted as passing)
NOT_AUTOMATED = [
    {"check": "ExploitHound repository scanning", "state": "UNAVAILABLE",
     "reason": "not configured for this repository; results are correlated when an integration is set up"},
    {"check": "Performance benchmarks", "state": "NOT RUN",
     "reason": "run on demand on an isolated stack (docs/performance-benchmarks.md); no CI hardware baseline"},
    {"check": "ESLint for browser JavaScript", "state": "NOT RUN",
     "reason": "not configured (no JavaScript package manifest); CodeQL analyzes the JavaScript for security"},
    {"check": "Hadolint", "state": "NOT APPLICABLE",
     "reason": "Dockerfiles are covered by Trivy misconfiguration and Semgrep Dockerfile rules"},
]
BAD = {"FAIL", "NOT RUN", "UNAVAILABLE"}


def version() -> str:
    m = re.search(r'__version__\s*=\s*"([^"]+)"', (ROOT / "app/netmon/__init__.py").read_text(encoding="utf-8"))
    return m.group(1) if m else "unknown"


def load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def find(artifacts: Path, name: str):
    hits = sorted(artifacts.rglob(name)) if artifacts.is_dir() else []
    return load(hits[0]) if hits else None


def _tests_check(tests) -> dict:
    if not tests:
        return {"check": "Tests and coverage", "state": "UNAVAILABLE", "reason": "no test-report artifact"}
    t, c = tests.get("tests") or {}, tests.get("coverage") or {}
    return {"check": "Tests and coverage", "state": tests.get("state", "UNAVAILABLE"),
            "passed": t.get("passed"), "failed": t.get("failures"), "errors": t.get("errors"), "skipped": t.get("skipped"),
            "coverage_pct": c.get("overall_pct"), "security_coverage_pct": c.get("security_pct"),
            "floors": tests.get("floors"), "targets": tests.get("targets")}


def _quality_check(quality) -> dict:
    if not quality:
        return {"check": "Code quality metrics", "state": "UNAVAILABLE", "reason": "no quality-report artifact"}
    s, r = quality.get("summary", {}), quality.get("result") or {}
    return {"check": "Code quality metrics", "state": r.get("state", "UNAVAILABLE"),
            "warnings": len(r.get("warnings", [])), "failures": len(r.get("failures", [])),
            **{k: s.get(k) for k in ("functions_over_complexity", "functions_over_length", "modules_over_size",
                                     "duplication_pct", "silent_broad_excepts", "static_asset_bytes")}}


def build(results: dict, artifacts: Path, meta: dict) -> dict:
    wf = [{"workflow": k, "covers": v, "state": RESULT_STATE.get((results.get(k) or {}).get("result", ""), "UNAVAILABLE")}
          for k, v in WORKFLOWS.items()]
    security = find(artifacts, "security-report.json")
    checks = [_tests_check(find(artifacts, "test-report.json")), _quality_check(find(artifacts, "quality-report.json"))]
    scanners = (security or {}).get("scanners") or []
    if not scanners:
        checks.append({"check": "Security scanners", "state": "UNAVAILABLE", "reason": "no security-report artifact"})
    states = [x["state"] for x in wf] + [x["state"] for x in checks] + [x["state"] for x in scanners]
    overall = "FAIL" if "FAIL" in states else ("NOT RUN" if BAD & set(states) else
                                               ("WARNING" if "WARNING" in states else "PASS"))
    return {"repository": meta["repository"], "version": meta["version"], "commit": meta["commit"],
            "executed_at": meta["executed_at"], "run_url": meta.get("run_url", ""), "overall": overall,
            "workflows": wf, "checks": checks, "scanners": scanners, "not_automated": NOT_AUTOMATED,
            "limitations": ["Counts and states only: finding details stay in the workflow logs and code-scanning alerts.",
                            "Coverage comes from unit tests on synthetic data; the ClickHouse integration tests run "
                            "in ci.yml but are not part of the coverage figure."]}


def markdown(r: dict) -> str:
    out = [f"## Weekly audit: {r['overall']}", "",
           f"Repository `{r['repository']}` · version {r['version']} · commit `{r['commit'][:12]}` · {r['executed_at']}", "",
           "| Workflow | Covers | Result |", "|---|---|---|"]
    out += [f"| {w['workflow']} | {w['covers']} | {w['state']} |" for w in r["workflows"]]
    out += ["", "| Check | Result | Detail |", "|---|---|---|"]
    for c in r["checks"]:
        detail = ", ".join(f"{k} {v}" for k, v in c.items() if k not in ("check", "state", "floors", "targets") and v is not None)
        out.append(f"| {c['check']} | {c['state']} | {detail} |")
    for s in r["scanners"]:
        out.append(f"| {s['tool']} | {s['state']} | job `{s['job']}` |")
    for n in r["not_automated"]:
        out.append(f"| {n['check']} | {n['state']} | {n['reason']} |")
    out += ["", "Limitations:"] + [f"- {x}" for x in r["limitations"]]
    return "\n".join(out) + "\n"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description="Combine the weekly audit's workflow results and report artifacts")
    ap.add_argument("--results", required=True, help="JSON of the called workflows' results (toJSON(needs))")
    ap.add_argument("--artifacts", required=True, help="directory with the downloaded report artifacts")
    ap.add_argument("--json", metavar="FILE")
    a = ap.parse_args(argv)
    meta = {"repository": os.environ.get("GITHUB_REPOSITORY", "local"), "version": version(),
            "commit": os.environ.get("GITHUB_SHA", "unknown"),
            "executed_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
            "run_url": (f"{os.environ.get('GITHUB_SERVER_URL', '')}/{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/"
                        f"{os.environ.get('GITHUB_RUN_ID', '')}" if os.environ.get("GITHUB_RUN_ID") else "")}
    r = build(load(Path(a.results)) or {}, Path(a.artifacts), meta)
    if a.json:
        Path(a.json).write_text(json.dumps(r, indent=1) + "\n", encoding="utf-8")
    print(markdown(r), end="")
    return 1 if r["overall"] in BAD else 0


if __name__ == "__main__":
    sys.exit(main())

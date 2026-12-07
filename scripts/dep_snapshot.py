#!/usr/bin/env python3
"""Build a GitHub dependency-graph snapshot from the pip-compile lockfiles (standard library only).

GitHub's dependency graph reads requirements*.txt (direct dependencies) but not the *.lock files, so packages pulled
in indirectly never reached Dependabot alerts. This turns app/requirements.lock (runtime) and app/requirements-dev.lock
(development) into the dependency submission format; .github/workflows/dependency-submission.yml posts it.

    python3 scripts/dep_snapshot.py --sha SHA --ref refs/heads/main --run-id N > snapshot.json
    python3 scripts/dep_snapshot.py --check      # CI: requirements*.txt pins match the lockfiles the image installs

The image installs only the hash-pinned lockfiles. A pin bumped in requirements*.txt alone (for example by a
Dependabot security update) would change nothing that runs, so --check fails until the lockfile is regenerated.
"""
import argparse
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCKS = {"app/requirements.lock": "runtime", "app/requirements-dev.lock": "development"}
DIRECT = ["app/requirements.txt", "app/requirements-dev.txt"]
PIN = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\]+)")


def norm(name: str) -> str:
    """PEP 503 normalized name, as package URLs for PyPI use it."""
    return re.sub(r"[-_.]+", "-", name).lower()


def pins(path: Path) -> dict:
    """{normalized name: version} for every `name==version` line (hash and comment lines are skipped)."""
    out = {}
    for line in path.read_text().splitlines():
        m = PIN.match(line.strip())
        if m:
            out[norm(m.group(1))] = m.group(2)
    return out


def direct_names() -> set:
    names = set()
    for f in DIRECT:
        p = ROOT / f
        if p.exists():
            for line in p.read_text().splitlines():
                m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*)", line.strip())
                if m and not line.strip().startswith(("#", "-")):
                    names.add(norm(m.group(1)))
    return names


PAIRS = {"app/requirements.txt": ["app/requirements.lock", "app/requirements-dev.lock"],
         "app/requirements-dev.txt": ["app/requirements-dev.lock"]}


def check() -> list:
    """Problems where a direct pin and a lockfile disagree, or the two lockfiles pin a shared package differently."""
    problems = []
    for txt, locks in PAIRS.items():
        if not (ROOT / txt).exists():
            continue
        want = pins(ROOT / txt)
        for lock in locks:
            have = pins(ROOT / lock)
            for n, v in sorted(want.items()):
                if have.get(n) != v:
                    problems.append(f"{txt} pins {n}=={v} but {lock} has {n}=={have.get(n) or '(missing)'}")
    run, dev = pins(ROOT / "app/requirements.lock"), pins(ROOT / "app/requirements-dev.lock")
    for n in sorted(set(run) & set(dev)):
        if run[n] != dev[n]:
            problems.append(f"{n}: app/requirements.lock has {run[n]}, app/requirements-dev.lock has {dev[n]}")
    return problems


def snapshot(sha: str, ref: str, run_id: str, correlator: str) -> dict:
    direct = direct_names()
    manifests = {}
    for f, scope in LOCKS.items():
        p = ROOT / f
        if not p.exists():
            continue
        resolved = {n: {"package_url": f"pkg:pypi/{n}@{v}", "relationship": "direct" if n in direct else "indirect",
                        "scope": scope} for n, v in sorted(pins(p).items())}
        if not resolved:
            raise SystemExit(f"{f}: no pinned packages found (format changed?)")
        manifests[f] = {"name": f, "file": {"source_location": f}, "resolved": resolved}
    if not manifests:
        raise SystemExit("no lockfiles found")
    return {"version": 0, "sha": sha, "ref": ref, "job": {"correlator": correlator, "id": str(run_id)},
            "detector": {"name": "m0nitor-lockfile-snapshot", "version": "1",
                         "url": "https://github.com/agit8or1/m0nitor/blob/main/scripts/dep_snapshot.py"},
            "scanned": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "manifests": manifests}


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="only check that requirements*.txt and the lockfiles agree")
    ap.add_argument("--sha")
    ap.add_argument("--ref")
    ap.add_argument("--run-id", default="0")
    ap.add_argument("--correlator", default="lockfiles")
    a = ap.parse_args()
    if a.check:
        problems = check()
        for p in problems:
            print(f"::error::{p}")
        if problems:
            print("Regenerate the lockfiles with hashes from requirements*.txt (pip-compile --generate-hashes) and commit them.")
            raise SystemExit(1)
        print("requirements*.txt and the lockfiles agree.")
        return
    if not a.sha or not a.ref:
        ap.error("--sha and --ref are required to build a snapshot")
    if not re.fullmatch(r"[0-9a-f]{40}", a.sha) or not a.ref.startswith("refs/"):
        raise SystemExit("--sha must be a full commit SHA and --ref a full ref (refs/heads/...)")
    json.dump(snapshot(a.sha, a.ref, a.run_id, a.correlator), sys.stdout, indent=1)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()

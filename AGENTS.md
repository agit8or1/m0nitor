# Instructions for coding agents

These instructions apply to every AI coding agent working in this repository (OpenAI Codex, Claude Code and others)
and to the humans reviewing their work. They are permanent and apply to every task, without being asked.

**The standards are in [docs/ENGINEERING_STANDARDS.md](docs/ENGINEERING_STANDARDS.md). Read it before changing
anything and follow it in full.** It is the single authoritative document; this file only adds how an agent applies
it, so the two cannot drift apart. Do not copy the standards into this file.

## Before you change anything

- Read the existing code, tests and docs for the area you touch; follow its conventions and architecture.
- Identify the security implications (section 1 of the standards) and the m0nitor-specific requirements (section 13):
  per-user firewall restrictions, sealed monitoring credentials, passive-by-design firewall changes, parameterized SQL,
  explainable findings.
- Work on a branch, never directly on `main`.

## While you work

- Follow [CONTRIBUTING.md](CONTRIBUTING.md): synthetic data only, the versioning rule (every change is a new version)
  and the roadmap rule (`docs/roadmap.json`, then `python3 scripts/dev_status.py`).
- Add regression tests for every behaviour change and every security fix ([docs/TESTING.md](docs/TESTING.md)).
- Do not add dependencies, external services or integrations without a reason you state in the change; pin anything
  you add (hash-pinned lockfile, digest, commit SHA).
- Never weaken a test, a check, a baseline or a security control to get a green build. A baseline or exception change
  is reviewed like code and recorded with scope, reason, evidence, owner and review date
  ([docs/security-scanning.md](docs/security-scanning.md)).

## Before you finish

Run what applies and report the actual results:

```sh
docker build --build-arg DEV=1 -t netmon-app:test app
docker run --rm --network none netmon-app:test python -m pytest -q -p no:cacheprovider tests
pipx run ruff==0.8.4 check app scripts
python3 scripts/quality_metrics.py --check
python3 -m unittest scripts/test_quality_metrics.py scripts/test_dev_status.py
python3 scripts/dev_status.py --check && python3 scripts/dep_snapshot.py --check
```

The security scanners and how to run them locally are in [docs/security-scanning.md](docs/security-scanning.md); CI
runs all of them on the pull request.

Report, as section 11 of the standards requires: what changed, security implications, vulnerabilities found and fixed,
dependencies added or updated, tests and checks run with their results, new warnings or debt, performance
implications and remaining limitations. Say plainly when a check could not run; never describe a check, scan,
benchmark or review as done unless it was.

## Never without explicit authorization

Merging into `main`, publishing a release or tag, deploying, touching real networks or data, rotating credentials,
changing repository settings or branch protection, or configuring external accounts and integrations.

## Security assurance

Follow [MSZ-SDS v1.0](SECURITY-ASSURANCE.md) alongside existing project engineering requirements. Do not weaken security gates or accept findings without documented scope, compensating controls and expiry. Treat AI-generated changes as untrusted until reviewed and tested. Record commit-specific evidence and disclose limitations; never claim independent certification or binary provenance from a source-only scan.

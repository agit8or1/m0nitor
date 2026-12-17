# Release checklist

Every change to m0nitor is a release (`vMAJOR.MINOR`, see [CONTRIBUTING.md](../CONTRIBUTING.md)). A release is
published only by the maintainers, after the pull request is merged. Standards:
[ENGINEERING_STANDARDS.md](ENGINEERING_STANDARDS.md).

## Release quality targets

| Target | How it is verified |
|---|---|
| Zero unresolved critical vulnerabilities in the release | Trivy image gates, OSV-Scanner, pip-audit, CodeQL and Semgrep on the pull request; open code-scanning and Dependabot alerts reviewed |
| Zero unapproved high-severity vulnerabilities | same; any retained high finding is a recorded exception with scope, reason, evidence, owner and review date ([security-scanning.md](security-scanning.md)) |
| Zero confirmed exposed credentials | Gitleaks over the full history, Trivy secret scanning, GitHub secret scanning |
| Zero unexpected failed required tests | `ci` / test (JUnit summary) |
| Zero new unexplained compiler or lint warnings | Ruff, mypy ratchet, vulture, quality metrics; pytest warnings summary reviewed |
| Successful required security checks | all required checks green on the merge commit's pull request |
| No unexplained reduction in coverage | coverage floors in `scripts/test_report.py` ([TESTING.md](TESTING.md)) |
| Successful installation, upgrade and migration where the change affects them | the procedure in [install.md](install.md) exercised on a test installation or the demo, and noted in the pull request |

Coverage targets (progressive, from the baseline in [TESTING.md](TESTING.md)): 80 % overall, then 90 %; 95 % for
security-sensitive modules; 90 % for new code; duplicated code below 5 %. Baselines are recorded before thresholds
are enforced on existing code; new work may not increase the existing debt.

## Checklist

Before merge (pull request):

- [ ] Version bumped in `app/netmon/__init__.py` and `app/docker-compose.yml`, changelog section added
      (`tests/test_version.py`).
- [ ] Roadmap updated and `python3 scripts/dev_status.py` run (`--check` passes).
- [ ] Tests added for new behaviour; security fixes include a regression test.
- [ ] All required checks green: `lint`, `test`, `secrets`, `bandit`, `semgrep`, `osv-scanner`, `trivy`,
      `shellcheck`, `workflows`, the three CodeQL `analyze` jobs. The `quality` workflow and dependency review are
      green or their findings are explained in the pull request.
- [ ] No new exception or baseline entry without scope, reason, evidence, owner and review date.
- [ ] Docs updated where behaviour changed; upgrade notes in the changelog if an install must do something.
- [ ] Install / upgrade / migration exercised if the change touches them.

After merge (maintainers):

- [ ] The merge commit's tree equals the reviewed pull request head (`git diff --stat <head> <merge>` is empty).
- [ ] Annotated tag `vX.YY` on the merge commit; tags are never moved or reused. A wrong tag is fixed with a new
      version.
- [ ] GitHub release created from the tag, with the changelog section as notes.
- [ ] SBOM artifacts of the merge commit's `security` run kept with the release record (90-day artifact retention).
- [ ] Deployment, where one exists, verified on the running version (`/netmon/healthz` reports it).

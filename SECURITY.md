# Security policy

## Supported versions
m0nitor is pre-release. Security fixes go into the latest version only (see the version in the app's top bar or
`/netmon/healthz`, and the [changelog](CHANGELOG.md)).

## Reporting
Report vulnerabilities privately through GitHub: **Security → Report a vulnerability** on this repository
(<https://github.com/agit8or1/m0nitor/security/advisories/new>), not in public issues. Please include the affected
version, impact and reproduction steps. Do not include real network data, credentials or captures.

## Design rules the code follows
- The monitor is passive and read-mostly: it is not in the traffic path. It changes a firewall only through objects it created itself (one block
  alias, its own auto-response alias and rules, recorded by UUID), and only when an admin has enabled that feature.
- Every automation is switchable and ships off (auto-response ships in dry-run). Notifications stay off until a test
  to the configured destination succeeded.
- Secrets are encrypted at rest (AES-256-GCM, master key in its own directory, see docs/configuration.md#secrets-at-rest),
  never in config.yaml, the database's settings JSON, logs or the UI.
  API secrets are never displayed after entry.
- ClickHouse access from the app is read-only and parameterized; DDL is applied by an admin (`python -m netmon.schema`).
- AI analysis is manual and preview-first: you see exactly what will be sent; internal addresses and names are
  pseudonymized; daily caps apply; AI output can never trigger blocking.
- The app container runs non-root, read-only root filesystem, no capabilities, bound to loopback behind Caddy.
- No TLS interception is configured or supported.

## How reports are handled
Reports are acknowledged, reproduced and prioritized by severity, exploitability, actual exposure and impact, then
fixed with a regression test and released as a new version; the changelog names the fix once it is released. Internal
remediation targets and the exception process are in
[docs/ENGINEERING_STANDARDS.md](docs/ENGINEERING_STANDARDS.md#9-vulnerability-management). Please allow time for a fix
before public disclosure.

## Automated checks
Every pull request and push to `main` runs CodeQL, Semgrep, Bandit, Ruff, a mypy ratchet, OSV-Scanner, Trivy (both
container images, Dockerfiles, compose files, secrets), Gitleaks, ShellCheck, zizmor, actionlint, dependency review,
the test suite with coverage and the code quality metrics; pip-audit runs when the lockfiles change. A weekly audit
runs all of them again against unchanged code and reports a state per check. Reviewed exceptions are listed with
reasons and review dates in [docs/security-scanning.md](docs/security-scanning.md). Engineering standards:
[docs/ENGINEERING_STANDARDS.md](docs/ENGINEERING_STANDARDS.md).

## Hardening checklist
See docs/privacy-hardening.md (ports, firewall ACLs, retention, account security, 2FA).

# Engineering, security and code quality standards

These standards apply to every change in this repository, whoever or whatever makes it: human contributors, AI
coding agents (Claude Code, OpenAI Codex and others) and automated CI/CD workflows. Security and code quality are
part of every change, not a pre-release activity. The goal is to stop vulnerabilities, exploitable defects, poor
construction, dependency risk, performance problems and regressions before they reach a release.

Repository specifics are in section 12, the contribution workflow in [CONTRIBUTING.md](CONTRIBUTING.md), and the
automated checks and reviewed exceptions in [docs/security-scanning.md](docs/security-scanning.md).

## 1. Secure development

Before changing code, understand the existing architecture, security controls, dependencies and behaviour. Review
new and modified code for:

- SQL injection and unsafe database queries
- command injection and unsafe process execution
- cross-site scripting (XSS) and cross-site request forgery (CSRF)
- server-side request forgery (SSRF)
- path traversal and unsafe file operations
- authentication and authorization bypasses; privilege escalation
- insecure session and token handling
- exposure of one site's or user's data to another (per-user firewall restrictions)
- insecure cryptography and TLS validation
- unsafe deserialization and input handling
- exposed secrets, passwords and API credentials
- insecure defaults and configuration
- race conditions and concurrency problems
- resource exhaustion and denial of service

Prefer established, framework-supported mechanisms to custom security code. Follow OWASP guidance and applicable
industry standards.

## 2. CVEs and dependencies

Review direct and transitive dependencies, including runtime, development, test, build and CI dependencies, against
CVE records, GitHub Security Advisories, OSV, CISA Known Exploited Vulnerabilities, EPSS where available, and
container / operating-system package advisories. Determine whether an affected dependency is actually used in a
shipped component.

- Keep dependencies current and supported; prefer security patches and compatible maintenance releases.
- Remove obsolete and unnecessary dependencies; review abandoned packages.
- Keep lockfiles synchronized and builds reproducible (hash-pinned lockfiles, digest-pinned images, SHA-pinned
  actions).
- Check licenses and provenance. CI produces a CycloneDX SBOM of the application image.
- Never upgrade a major version without compatibility testing.

## 3. Code construction

New and modified code must be maintainable, efficient and consistent with the existing architecture:

- appropriate typing and input validation; clear function and module responsibilities
- consistent naming and formatting; appropriate error handling
- safe database transactions and efficient queries; values always bound as parameters
- resource and connection cleanup; timeouts and bounded retries
- secure logging and error messages (no secrets, no internal detail to clients)
- appropriate concurrency controls
- no hardcoded credentials, duplication, dead code, unnecessary dependencies or unexplained security suppressions

Avoid overly complex functions, deep nesting, needless abstraction and shortcuts that trade away maintainability
or security.

## 4. Performance and efficiency

Watch for N+1 queries, missing or inefficient indexes and ClickHouse scans, repeated API requests, excessive
polling, blocking calls in async code, memory leaks, unbounded queues, inefficient algorithms, excessive frontend
rendering, large initial bundles and unnecessary background work. Measure material performance changes
([bench/](bench/), [docs/performance-benchmarks.md](docs/performance-benchmarks.md)). Never trade away monitoring
accuracy or security controls for speed.

## 5. Automated security and quality checks

The checks that apply to this stack run in CI and are listed, with what each gates on, in
[docs/security-scanning.md](docs/security-scanning.md): CodeQL, Semgrep, Bandit, Ruff, OSV-Scanner, pip-audit,
Trivy (image vulnerabilities, Dockerfile misconfiguration, secrets, SBOM), Gitleaks, ShellCheck, zizmor and
actionlint, plus the synthetic test suite. Also keep GitHub Actions permissions minimal, Dockerfiles and container
dependencies current, and installation, upgrade and release procedures sound.

A scanner that fails to run must never be reported as passing: the CI jobs fail when a scanner errors, times out or
finds nothing to scan.

## 6. ExploitHound independent scanning

ExploitHound.com is an independent repository scanning service used alongside this project's own checks. When its
results are available: review them, correlate them with the other scanners, investigate potentially exploitable
code, de-duplicate while keeping the evidence, track confirmed findings to remediation and verify fixes with
regression tests. Its findings are neither automatically correct nor automatically false positives, it does not
replace dependency audits, static analysis, tests or code review, and a scan is never claimed without evidence.

## 7. Testing and regression prevention

Every meaningful change includes appropriate tests: unit, integration, authentication and authorization, per-user
and per-site isolation, schema changes, API compatibility, installation and upgrade, backup and restore, error
handling, concurrency, and existing behaviour. Tests use synthetic fixtures only (see CONTRIBUTING.md).

Security fixes include a regression test that demonstrates the original problem is prevented. Never remove or
weaken a test to get a passing build, and never introduce new warnings or failures without documenting and
resolving them. Track existing technical debt and reduce it progressively.

## 8. Continuous review

- **Every change:** review security implications, run the applicable tests and checks, check new dependencies,
  preserve existing security controls.
- **Daily:** incremental review of recent changes, advisories, alerts and open findings.
- **Weekly:** scheduled CI runs of every scanner against unchanged code (new advisories and rules); full dependency
  and CVE review; static analysis and secret scanning; performance, maintainability and test coverage review;
  ExploitHound correlation; comparison with the previous results.
- **Monthly:** architecture and technical debt review, dependency lifecycle review, security control and release
  process review.

These reviews are independent: passing one does not mean the others passed.

## 9. Severity and remediation

Prioritize by severity, exploitability, exposure and impact. Remediation targets:

| Severity | Target |
|---|---|
| Actively exploited | immediate triage |
| Critical | 48 hours |
| High | 7 days |
| Medium | 30 days |
| Low | 90 days |

Never dismiss a finding silently. Every retained exception has a justification, supporting evidence, a precise
scope, a review date and an owner, and is recorded in [docs/security-scanning.md](docs/security-scanning.md). No
blanket exclusions to turn a dashboard green.

## 10. Development and release rules

Before completing a change:

1. Review the existing implementation and requirements.
2. Identify security and compatibility implications.
3. Implement it using the project's conventions.
4. Add regression tests.
5. Run the relevant static analysis and dependency checks.
6. Run the applicable unit and integration tests.
7. Review the final diff for unintended effects.
8. Update the documentation, changelog and roadmap.
9. Report the actual verification results.
10. State the remaining limitations.

Do not deploy to production, alter real data, rotate live credentials, weaken security policies or publish releases
without authorization. Keep commits focused and leave unrelated work alone.

## 11. Reporting

At the end of each meaningful change, report: what changed; security implications; vulnerabilities found and
fixed; dependencies added or updated; tests and checks run, with results; new warnings or technical debt;
performance implications; remaining limitations. Distinguish confirmed vulnerabilities from potential issues and
false positives. Never claim a test, scan, benchmark or review that did not happen.

## 12. m0nitor-specific requirements

- **No real data in the repository:** documentation and private address ranges, example domains, synthetic fixtures
  and demo screenshots only (CONTRIBUTING.md).
- **Passive by design:** the monitor changes a firewall only through objects it created and recorded, only when an
  admin enabled that feature, and every automation ships off or in dry-run (SECURITY.md).
- **Database access:** ClickHouse queries run read-only and pass every value as a server-side parameter
  (`{name:Type}`); SQLite uses `?` bindings. Text built into SQL is limited to constants and allowlisted
  identifiers; Bandit's reviewed baseline makes every new SQL-construction site a review item.
- **Secrets** are sealed at rest (AES-256-GCM) and never written to config.yaml, logs, the UI or the repository.
- **Firewall API privileges:** a feature that needs a new firewall API privilege documents it in
  `app/netmon/fwperms.py` and [docs/opnsense-permissions.md](docs/opnsense-permissions.md).
- **Findings stay explainable:** evidence, query, baseline, alternatives, next steps; never claim what flow metadata
  cannot show.
- **AI analysis** is manual and preview-first, pseudonymized and capped, and can never trigger blocking.
- **Every change is a version:** bump `__version__`, the compose image tag and the changelog together
  (`tests/test_version.py`), and keep [docs/roadmap.json](docs/roadmap.json) truthful: development, testing and
  readiness are separate measures, and testing that did not happen is never recorded.

**Security, maintainability, performance and reliability are required properties of every feature, not
improvements to postpone until release.**

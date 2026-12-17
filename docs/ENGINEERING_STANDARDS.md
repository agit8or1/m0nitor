# Engineering, security and code quality standards

This is the single authoritative statement of how m0nitor is built and checked. [AGENTS.md](../AGENTS.md) and
[CLAUDE.md](../CLAUDE.md) point here; [CONTRIBUTING.md](../CONTRIBUTING.md) describes the workflow,
[TESTING.md](TESTING.md) the tests and quality metrics, [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md) the release
gates and [security-scanning.md](security-scanning.md) every automated check and reviewed exception. When these
documents disagree, this one wins and the others are corrected.

The standards apply to every change, whoever or whatever makes it: human contributors, AI coding agents (Claude
Code, OpenAI Codex and others) and automated workflows. Security, performance, maintainability and reliability are
part of every change and every feature, not a pre-release activity: a feature is not complete until they have been
considered.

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
- exposure of one firewall's or user's data to another (per-user firewall restrictions)
- insecure cryptography and TLS certificate validation
- unsafe deserialization and input handling
- exposed secrets, passwords and API credentials
- insecure defaults and configuration
- race conditions and concurrency problems
- resource exhaustion and denial of service

Prefer established, framework-supported mechanisms to custom security code. Follow OWASP guidance and applicable
industry standards.

## 2. Engineering requirements

Every change:

- follows established secure development practice and the existing architecture and conventions;
- uses supported libraries and frameworks;
- validates input and enforces authorization on the server, for every route and API;
- keeps per-user firewall restrictions intact: a user limited to some firewalls sees only their data, on every page
  and in the API;
- protects credentials and sensitive information, and uses appropriate encryption and certificate validation;
- uses efficient database operations, with every value bound as a parameter;
- avoids unnecessary duplication and excessive complexity (section 7 has the measured limits);
- handles errors appropriately: no silently swallowed exceptions, no internal detail or secrets in messages to
  clients or in logs;
- cleans up resources (connections, files, processes) and uses timeouts and bounded retries for every network call;
- keeps backward compatibility of configuration, stored data and the HTTP API, and preserves existing functionality;
- preserves upgrade and migration integrity (schema changes are additive or migrated; see [install.md](install.md));
- keeps builds reproducible (section 3);
- includes regression tests (section 6) and documents significant changes (changelog, docs, roadmap);
- resolves any new warning it introduces, or documents why it cannot yet.

## 3. CVEs, dependencies and supply chain

Review direct and transitive dependencies, including runtime, development, test, build and CI dependencies, against
CVE records, GitHub Security Advisories, OSV, CISA Known Exploited Vulnerabilities, EPSS where available, and
container / operating-system package advisories. Determine whether an affected dependency is actually used in a
shipped component.

- Keep dependencies current and supported; prefer security patches and compatible maintenance releases. Never
  upgrade a major version without compatibility testing.
- Remove obsolete and unnecessary dependencies; review abandoned packages; check licenses and provenance.
- Builds are reproducible: Python packages are installed from hash-pinned lockfiles (`--require-hashes`), container
  base images are pinned by digest, GitHub Actions by commit SHA, and CI tools by version plus checksum or digest.
  Lockfiles stay in step with `requirements*.txt` (`scripts/dep_snapshot.py --check` in CI).
- Each security run produces CycloneDX SBOMs of the application and reverse proxy images.

### GitHub Actions safeguards

- Least privilege: every workflow sets `permissions: contents: read`; jobs that need more (code-scanning upload,
  dependency submission, the dev-status branch push) raise it for that job only.
- Third-party actions are pinned to verified commit SHAs, with the version in a comment; Dependabot proposes updates
  after a 7-day cooldown.
- Workflow configuration is validated by zizmor and actionlint on every change.
- `actions/checkout` never persists credentials unless the job must push; untrusted input from pull requests reaches
  shell steps only through environment variables. Pull requests from forks run without secrets; no workflow uses
  `pull_request_target`.
- Tests use synthetic data on an isolated Docker network (`--network none`, or an internal network with a throwaway
  ClickHouse). No workflow connects to real firewalls, real networks or production infrastructure.
- Scanner output in artifacts and summaries is limited to states and counts; findings live in the workflow logs and
  code-scanning alerts.
- Releases are tagged on the merge commit after checking that its tree equals the reviewed pull request head; `v*`
  tags are never moved (see [RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md)).
- Repository visibility, billing and account security settings are not changed without the maintainers' approval.

## 4. Code construction

New and modified code is maintainable, efficient and consistent with the existing architecture: appropriate typing
and input validation; clear function and module responsibilities; consistent naming and formatting; safe database
transactions; secure logging; appropriate concurrency controls; no hardcoded credentials, dead code, unnecessary
dependencies or unexplained security suppressions. Avoid deep nesting, needless abstraction and shortcuts that trade
away maintainability or security. Avoid cosmetic refactoring and rewrites that do not bring a measurable improvement.

## 5. Automated checks

The checks that apply to this stack (Python/FastAPI backend, plain browser JavaScript, shell helpers, Dockerfiles and
compose files, GitHub Actions) run in CI. Each one, with its version and what it gates on, is listed in
[security-scanning.md](security-scanning.md); the tests and quality metrics are described in [TESTING.md](TESTING.md).

| Area | Tools |
|---|---|
| Static analysis | CodeQL (Python, JavaScript, Actions), Semgrep, Bandit, Ruff, mypy (ratchet) |
| Dependencies and CVEs | pip-audit, OSV-Scanner, Trivy (images), dependency review on pull requests, Dependabot |
| Containers and configuration | Trivy (Dockerfile and compose misconfiguration), Semgrep Dockerfile rules |
| Secrets | Gitleaks (full history), Trivy secret scanning |
| Shell and workflows | ShellCheck, zizmor, actionlint |
| Quality and debt | complexity, function and module size, duplicated code, silent exception handlers, browser asset size (`scripts/quality_metrics.py`), dead code (vulture) |
| Tests | pytest on synthetic fixtures with line and branch coverage; NAT and deduplication scenarios against a throwaway ClickHouse |
| Supply chain | SHA-pinned actions, hash-pinned lockfiles, digest-pinned images, CycloneDX SBOM |

Tools that do not apply are not added: there is no npm, Composer, Go module or Cargo project in the repository.
Dockerfile linting is covered by Trivy and Semgrep, so Hadolint would duplicate it. Paid services and external
integrations that receive the source code are added only with the maintainers' approval.

**A check that fails to run is never reported as passing.** Jobs fail when a scanner errors, times out, finds nothing
to scan or produces no result; reports use the states PASS, FAIL, WARNING, NOT RUN, NOT APPLICABLE and UNAVAILABLE,
and a skipped, cancelled or incomplete check is never shown as PASS.

## 6. Testing and regression prevention

Every meaningful change includes appropriate tests: unit, integration, authentication and authorization, per-user
firewall isolation, schema changes, API compatibility, installation and upgrade, backup and restore, error handling,
concurrency and existing behaviour. Tests use synthetic fixtures only.

Security fixes include a regression test demonstrating that the original problem is prevented. Never remove or weaken
a test to get a passing build, and never exclude production files from coverage to raise the number. Details,
baselines and targets: [TESTING.md](TESTING.md).

## 7. Code quality and performance

Measured on every pull request against a reviewed baseline ([TESTING.md](TESTING.md#code-quality-metrics)); new debt
fails, recorded debt may only shrink:

| Metric | Limit for new code | How |
|---|---|---|
| Cyclomatic complexity per function | 15 | `scripts/quality_metrics.py` |
| Function length | 120 lines | same |
| Module size | 1000 lines | same |
| Duplicated code (8-line windows) | baseline + 0.5 points; target below 5 % | same |
| Silent broad exception handlers (`except Exception: pass`) | no new ones | same |
| Browser assets (own JS/CSS) | warning above baseline + 10 % | same |
| Type errors | no new ones | mypy against `docs/mypy-baseline.txt` |
| Unused imports, variables, unreachable code | none | Ruff (F401, F841), vulture at 80 % confidence |

Review changes for N+1 queries, missing indexes and full ClickHouse scans, repeated API requests and excessive network
calls, excessive polling, blocking calls in async code, memory leaks, unbounded queues and background work, inefficient
algorithms, excessive frontend rendering, large bundles, startup time, and deprecated APIs and runtime warnings (pytest
prints its warnings summary in CI).

Material performance changes come with before-and-after measurements from [bench/](../bench/)
([performance-benchmarks.md](performance-benchmarks.md)). Never invent a benchmark, and never trade away monitoring
accuracy or security controls for speed.

## 8. Review and automated check schedule

- **Every pull request and push to main:** build, lint, type check, tests with coverage, the security scanners,
  dependency review, secret scanning, workflow validation and the quality metrics (the `ci`, `security`, `codeql` and
  `quality` workflows; `advisories` when lockfiles change).
- **Weekly, on the weekend:** the `weekly audit` workflow runs all of the above against unchanged code, with current
  advisory databases and rules: the entire source tree, runtime, development, build and CI dependencies, both container
  images, CodeQL, the tests with coverage, the quality metrics and the SBOMs, then publishes one report with a state
  per check (section 11). Dependency-graph submission runs on the weekend too.
- **Independent reviews:** routine incremental and periodic comprehensive reviews of recent changes, advisories,
  alerts and open findings, including AI-assisted code review, outside the repository's automation.
- **Monthly:** architecture and technical debt review, dependency lifecycle review, security control and release
  process review.

These reviews are independent: passing one does not mean the others passed.

## 9. Vulnerability management

Findings come from GitHub security tooling (code scanning, Dependabot, secret scanning), the CI scanners, dependency
advisories, AI-assisted development reviews, independent audit reports, ExploitHound when configured, and responsible
disclosure ([SECURITY.md](../SECURITY.md)). Prioritize by severity, exploitability, actual exposure, affected
versions, impact and available remediation. Internal remediation targets:

| Severity | Target |
|---|---|
| Actively exploited and applicable | immediate triage and mitigation planning |
| Critical | 48 hours |
| High | 7 days |
| Medium | 30 days |
| Low | 90 days |

Track confirmed findings through remediation and verification. Never dismiss a finding silently. Every retained
exception has a specific scope, a documented justification, supporting evidence, a responsible owner and a review or
expiry date, and is recorded in [security-scanning.md](security-scanning.md). No broad suppressions or blanket
exclusions to manufacture passing results.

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

Work on a branch; `main` is protected and changes arrive through reviewed pull requests with the required checks
green. Do not deploy to production, alter real data, rotate live credentials, weaken security policies or publish
releases without authorization. Keep commits focused and leave unrelated work alone. Release gates:
[RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).

## 11. Reporting

**Per change:** report what changed; security implications; vulnerabilities found and fixed; dependencies added or
updated; tests and checks run, with results; new warnings or technical debt; performance implications; remaining
limitations. Distinguish confirmed vulnerabilities from potential issues and false positives. Never claim a test,
scan, benchmark or review that did not happen.

**Automated:** every workflow writes a GitHub Actions job summary. The weekly audit combines them into
`audit-report.json` and `audit-report.md` (artifact `audit-report`, kept 90 days) with the repository, version, commit,
execution date, the workflows and tools run with their versions, tests passed / failed / skipped, coverage, quality
metrics, the checks that did not run and why, and the known limitations. The overall state is FAIL or NOT RUN when any
expected check failed or did not run. Reports carry states and counts only; detailed findings are not published in
artifacts, the README or the application.

## 12. ExploitHound independent scanning

[ExploitHound](https://exploithound.com) is an independent repository scanning service that can be used alongside this
project's own checks. **Status: not configured for this repository.** No ExploitHound result is claimed anywhere, and
the weekly audit report lists it as UNAVAILABLE. Configuring it needs an external account and the maintainers'
approval.

When results are available: review them, correlate them with the other scanners, investigate potentially exploitable
code, de-duplicate while keeping the evidence, track confirmed findings to remediation and verify fixes with regression
tests. Its findings are neither automatically correct nor automatically false positives, and it does not replace
dependency audits, static analysis, tests or code review.

Once the integration is verified as configured and operational (a completed scan with results on record), add this
sentence to the Security & Code Quality section of the README and of the About page (`app/netmon/about.py`), linking
the name to https://exploithound.com, and change its state in `scripts/audit_report.py`:

> Additional repository security analysis is performed using ExploitHound, providing another layer of automated
> vulnerability detection and code review.

## 13. m0nitor-specific requirements

- **No real data in the repository:** documentation and private address ranges, example domains, synthetic fixtures
  and demo screenshots only ([CONTRIBUTING.md](../CONTRIBUTING.md)).
- **Monitoring credentials:** firewall API keys, SNMP communities and SNMPv3 credentials, notification tokens and AI
  provider keys are sealed at rest (AES-256-GCM, [configuration.md](configuration.md#secrets-at-rest)), never written to
  config.yaml, logs, the UI or the repository, and never displayed after entry. Prefer SNMPv3 authPriv; the app flags
  SNMPv2c communities as sent in clear text.
- **Passive by design:** the monitor changes a firewall only through objects it created and recorded, only when an
  admin enabled that feature, and every automation ships off or in dry-run ([SECURITY.md](../SECURITY.md)).
- **Firewall API privileges:** a feature that needs a new firewall API privilege documents it in
  `app/netmon/fwperms.py` and [opnsense-permissions.md](opnsense-permissions.md).
- **Polling efficiency:** SNMP and API polling stay within the documented per-firewall cost
  ([firewall-resource-requirements.md](firewall-resource-requirements.md)); new polling has an interval, a timeout and
  bounded retries, and is measured before it ships.
- **Database access:** ClickHouse queries run read-only and pass every value as a server-side parameter
  (`{name:Type}`); SQLite uses `?` bindings. Text built into SQL is limited to constants and allowlisted identifiers;
  Bandit's reviewed baseline makes every new SQL-construction site a review item.
- **Monitoring accuracy:** findings stay explainable (evidence, query, baseline, alternatives, next steps); never claim
  what flow metadata cannot show; missing telemetry is shown as missing, not as zero. Detection changes are covered by
  detection tests on synthetic scenarios.
- **Notification reliability:** delivery uses timeouts, retries with backoff and per-channel rate limits, records every
  attempt, and a channel stays off until a test message to it succeeded.
- **Dashboard permissions:** viewer, analyst and admin roles and per-user firewall restrictions are enforced on the
  server for every page and API route, with tests for each new route.
- **AI analysis** is manual and preview-first, pseudonymized and capped, and can never trigger blocking.
- **Every change is a version:** bump `__version__`, the compose image tag and the changelog together
  (`tests/test_version.py`), and keep [roadmap.json](roadmap.json) truthful: development, testing and readiness are
  separate measures, and testing that did not happen is never recorded.

**Security, maintainability, performance and reliability are required properties of every feature, not improvements
to postpone until release.**

# Security scanning

How the repository is checked automatically, what each check gates on, and every reviewed exception. The standards
behind it are in [ENGINEERING_STANDARDS.md](ENGINEERING_STANDARDS.md); tests, coverage and quality metrics are
described in [TESTING.md](TESTING.md).

## Checks

| Check | Workflow / job | Scope | Fails on |
|---|---|---|---|
| Gitleaks 8.30.1 | `ci` / secrets | full git history | any secret |
| Ruff 0.8.4 | `ci` / lint | `app`, `scripts` | any lint error |
| Tests (pytest) with coverage.py 7.18.0 | `ci` / test | synthetic fixtures, line + branch coverage of `app/netmon`; NAT and dedup scenarios against a throwaway ClickHouse | any failure, missing results, or coverage below the floors in `scripts/test_report.py` |
| pip-audit 2.10.1 | `advisories` | runtime, dev and scanner lockfiles, PyPI and OSV databases | any advisory |
| CodeQL (security-extended) | `codeql` | Python, browser JavaScript, GitHub Actions | analysis failure; results go to code-scanning alerts |
| Semgrep 1.189.0 | `security` / semgrep | rulesets `p/python`, `p/security-audit`, `p/dockerfile`, `p/github-actions` | any finding, rule timeout or parse error |
| Bandit 1.9.4 | `security` / bandit | `app/netmon`, `scripts`, `bench`, host Python scripts | medium or high severity not in the reviewed baseline |
| OSV-Scanner 2.7.1 | `security` / osv-scanner | hash-pinned lockfiles the image installs | any vulnerability |
| Trivy 0.77.0 (images) | `security` / trivy | the production app image and the reverse proxy image (`caddy/image`), as built | high or critical vulnerability with a fix available |
| Trivy 0.77.0 (repository) | `security` / trivy | Dockerfiles, compose files, secrets | high or critical misconfiguration or any secret |
| SBOM | `security` / trivy | application and reverse proxy images, CycloneDX, kept 90 days as the `sbom-cyclonedx` artifact | SBOM missing |
| Dependency review (dependency-review-action 5.0.1) | `security` / dependency-review | dependencies added or changed by a pull request (pull requests only) | high or critical advisory |
| Quality metrics (`scripts/quality_metrics.py`) | `quality` / metrics | complexity, function and module size, duplication, silent exception handlers, browser asset size | new debt against `docs/quality-baseline.json` |
| mypy 2.4.1 | `quality` / typecheck | `app/netmon`, with the locked runtime dependencies installed | a type error not in `docs/mypy-baseline.txt`, or mypy not completing |
| vulture 2.16 | `quality` / deadcode | `app/netmon`, `scripts`, `bench` | unused or unreachable code at 80 % confidence |
| ShellCheck 0.12.0 | `security` / shellcheck | every tracked file with a sh/bash shebang | any warning; also fails when no script is found |
| zizmor 1.33.1 | `security` / workflows | workflows and Dependabot configuration | any finding at its default persona |
| actionlint 1.7.9 | `security` / workflows | workflow syntax, expressions and embedded shell | any error |
| Dependabot | repository settings + `.github/dependabot.yml` | Python security updates; Actions updates; base-image digest and patch updates only, minor/major moves by hand (7-day cooldown) | — |

Dependency submission runs on main. A read-only job checks the pins and builds a compact JSON snapshot.
A separate job with the write access required by the dependency graph API checks the commit, ref, run ID and
both manifests before submitting. It checks out no code and consumes the snapshot only as data.

Required to merge into `main` (branch protection): `lint`, `test`, `secrets`, `bandit`, `semgrep`, `osv-scanner`,
`trivy`, `shellcheck`, `workflows` and the three CodeQL `analyze` jobs. `pip-audit` is not required because it runs
only when the lockfiles change; the `quality` jobs and `dependency-review` run on every pull request but are not yet
required checks (adding them is a branch-protection change for the maintainers).

`ci`, `security`, `codeql` and `quality` run on every pull request and push to main and on demand. The `weekly audit`
workflow calls them, and `advisories`, every weekend against unchanged code (new advisories and rules), then writes
one report with a state per check (artifact `audit-report`). Tools are pinned by version plus image digest or
checksum. The registry rulesets Semgrep downloads are the one part that changes between runs; a new rule can
therefore fail a run on unchanged code, which is intended.

Report-only output, which never fails a job: Bandit low-severity findings, Trivy image vulnerabilities of every
severity and vulture's lower-confidence candidates, so the full picture stays visible in the job logs.

## Advisory scanner lock

The scanner runs in its own Python 3.12 environment on Ubuntu x86_64. The initial
[`scripts/advisory-requirements.txt`](../scripts/advisory-requirements.txt) uses the pip-audit dependency
subset of the [verified scanner pins](https://github.com/agit8or1/clientst0r/blob/621c72937f8d0cb2cbc465a09a7f275518c1cf9d/scripts/ci/scanner-requirements.txt).
It excludes unrelated tools and optional CycloneDX validation extras. No application image uses this lock.

To refresh, review the desired pip-audit version, then regenerate the lock on that platform using an approved
local uv installation. Review all version and hash changes before submitting. Require the clean wheel-only
install, `pip check` and all six advisory jobs to pass.

```sh
echo 'pip-audit==2.10.1' | uv pip compile - --python-version 3.12 --generate-hashes --no-annotate --no-header -o scripts/advisory-requirements.txt
python3 -m unittest scripts.test_advisory_lock
```

## Running them locally

```sh
pipx run bandit==1.9.4 -r app/netmon scripts bench host/netmon-apply-sites host/netmon-hostinfo -ll -b .github/bandit-baseline.json
docker run --rm -v "$PWD:/src:ro" -w /src semgrep/semgrep:1.189.0 semgrep scan --metrics=off \
  --config p/python --config p/security-audit --config p/dockerfile --config p/github-actions --timeout 120 --timeout-threshold 0 --error
docker build -t netmon-app:scan app && docker run --rm -v /var/run/docker.sock:/var/run/docker.sock aquasec/trivy:0.77.0 \
  image --scanners vuln --ignore-unfixed --severity HIGH,CRITICAL netmon-app:scan
pipx run zizmor==1.33.1 --offline .github
python3 scripts/quality_metrics.py --check
pipx run vulture==2.16 app/netmon scripts bench --min-confidence 80
```

## Reviewed exceptions

Every exception names its scope, reason, evidence, review date and owner. Inline suppressions carry their reason on
the same line. Owner for all entries: the maintainers.

| Scope | Check | Reason and evidence | Review by |
|---|---|---|---|
| `.github/bandit-baseline.json`: 100 SQL-construction sites (B608) in `app/netmon` and `bench`, 1 B610 in `app/netmon/intel.py` | Bandit | Each site was traced on 2026-12-16: the text built into SQL is constants, allowlisted identifiers, schema names from `system.*` or values escaped by type (`dtest._lit`); request, flow, DNS and firewall values only reach the database as ClickHouse `{name:Type}` parameters or SQLite `?` bindings, and ClickHouse queries run with `readonly=1`. The B610 entry is an HTML-cell callback named `extra`, not Django. Baseline entries match on file and code text, so an edited or new query fails the job until it is reviewed and the baseline regenerated (`bandit ... -t B608,B610 -f json -o .github/bandit-baseline.json`). | 2027-03-16 |
| `caddy/image/Dockerfile` | Trivy DS-0002 (runs as root) | The reverse proxy extends the upstream caddy image, which runs as root to bind 80/443 and own its certificate volume. Moving it to an unprivileged user needs `CAP_NET_BIND_SERVICE` and a volume ownership migration on existing installs. The application image runs as uid 10001. Recorded in `.github/trivyignore.yaml` with `expired_at`, after which CI fails again. | 2027-03-16 |
| `.github/workflows/dev-status.yml`, regenerate job checkout | zizmor artipacked | The job pushes a branch with the persisted `GITHUB_TOKEN` and uploads no artifacts. | 2027-03-16 |
| `.github/workflows/weekly-audit.yml`, the five `uses: ./.github/workflows/...` calls | zizmor self-repository (help level) | zizmor suggests GitHub's newer `$/` self-repository syntax; actionlint 1.7.9 rejects it, and `./` is the documented local form. Revisit when actionlint supports `$/`. | 2027-03-16 |
| `app/netmon/secretbox.py` (2 log lines) | Semgrep logger-credential-disclosure | The log lines print counts and a key file path with a fixed error message; key bytes are never formatted (`_parse_key` raises a constant message). | 2027-03-16 |
| `app/netmon/web.py` (no-firewalls page) | Semgrep raw-html-format | The message is a constant and the CSRF token is `html.escape`d. | 2027-03-16 |
| `scripts/dev_status.py`, `scripts/test_dev_status.py` | Bandit B405/B406/B314, Semgrep use-defused-xml | `escape()` writes XML; the tests parse SVGs this repository generates. No untrusted XML is parsed. | 2027-03-16 |
| `scripts/test_report.py` | Bandit B405/B314, Semgrep use-defused-xml | Parses the JUnit XML that pytest wrote in the same CI job; no untrusted XML is parsed. | 2027-03-16 |
| `docs/quality-baseline.json` | quality metrics | Records the debt that existed when the metrics were introduced (2026-12-17): 167 functions over complexity 15, 5 functions over 120 lines, 5 modules over 1000 lines, 16 silent broad exception handlers. New debt fails; recorded entries may not grow. | 2027-03-16 |
| `docs/mypy-baseline.txt` | mypy | 63 type errors that existed when type checking was introduced, most of them FastAPI form values typed `UploadFile \| str` passed where `str` is expected. Matched without line numbers; a new error fails. | 2027-03-16 |
| `bench/bench.py` metrics fetch | Bandit B310, Semgrep dynamic-urllib | Operator-run benchmark reading a local container's metrics endpoint. | 2027-03-16 |

## Known debt (tracked, not gating)

- **Bandit low severity (51 findings on 2026-12-16):** 16 `try/except/pass` and 1 `try/except/continue`
  (best-effort paths such as optional enrichment; each should log or narrow its exception), 9 `assert` (internal
  invariants in `capacity.py` and `health.py` and in the benchmark generator; input validation no longer uses
  `assert`), 20 subprocess-related notes (fixed argument lists, no shell), 3 hard-coded-password false positives on
  words like `pass` / `totp_secret`, 2 uses of `random` in the synthetic flow generator.
- **Reverse proxy as root:** see the exceptions table.
- **Trivy image findings without a fix** (Debian packages with no fixed version yet) are visible in the report-only
  step and are picked up by the build's `apt-get upgrade` once Debian ships fixes.
- **Reverse proxy, no fix available (2026-12-17):** the Caddy 2.11.9 binary includes `github.com/go-jose/go-jose/v3`
  v3.0.5 through a dependency, with one high (CVE-2026-116587, denial of service via a crafted RSA parameter) and two
  medium denial-of-service advisories and no fixed v3 release. Caddy's own JOSE handling uses the patched v4 line.
  Add a replace in `caddy/image/Dockerfile` as soon as a fixed v3 release exists; the weekly scheduled run shows the
  fix becoming available (the weekly audit's Trivy gate then fails until it is applied). Review by 2027-01-16.
- **Type errors with possible behaviour impact (2026-12-17):** `autoresp.py` calls `toggle()` on any firewall's
  enforcer, but only OPNsense implements it: on another vendor the rule switch reports an attribute error message
  instead of "OPNsense-only" (no change is made). Recorded in the mypy baseline; fix with a vendor check and a test.
- **Coverage below target:** 70.5 % overall and 67.4 % for security-sensitive modules against targets of 80 % and
  95 % ([TESTING.md](TESTING.md)).
- **ExploitHound:** not configured; results are correlated with these checks when available
  ([ENGINEERING_STANDARDS.md](ENGINEERING_STANDARDS.md) section 12). The weekly audit reports it as UNAVAILABLE.

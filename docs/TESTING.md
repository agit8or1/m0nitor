# Testing, coverage and quality metrics

How m0nitor is tested, what is measured, the current baselines and the targets. The standards behind this are in
[ENGINEERING_STANDARDS.md](ENGINEERING_STANDARDS.md) (sections 6 and 7).

## Test suites

| Suite | Where | What it covers | Runs in |
|---|---|---|---|
| Unit and web tests | `app/tests/` (pytest) | parsers, detection rules, authentication, sessions, 2FA, CSRF, roles, per-user firewall restrictions, secrets at rest, blocking and auto-response objects, ingest, capacity, search, incidents, version consistency | `ci` / test |
| ClickHouse scenarios | `app/tests/test_nat_scenarios.py`, `test_dedup.py` | NAT attribution and insert deduplication against a throwaway ClickHouse on an internal Docker network | `ci` / test |
| Repository tooling | `scripts/test_dev_status.py`, `scripts/test_quality_metrics.py` | the roadmap/status generator, the quality metrics, the test, type-check and audit reports | `dev-status`, `quality` |
| Detection tests | Investigate → Detection tests (in the app) | synthetic scenarios against the live rules, expected vs actual | on demand |
| Benchmarks | `bench/` | flow and syslog throughput of isolated components and the pipeline | on demand ([performance-benchmarks.md](performance-benchmarks.md)) |

All tests use synthetic fixtures: documentation and private address ranges, example domains. They run without a
firewall, network access or any external service:

```sh
docker build --build-arg DEV=1 -t netmon-app:test app
docker run --rm --network none netmon-app:test python -m pytest -q -p no:cacheprovider tests
```

With coverage, as CI runs it:

```sh
mkdir -p out && chmod 777 out
docker run --rm --network none -v "$PWD/out:/out" netmon-app:test sh -c \
  'python -m coverage run --branch --source=netmon --data-file=/tmp/.coverage -m pytest -q -p no:cacheprovider --junitxml=/out/junit.xml tests;
   python -m coverage json --data-file=/tmp/.coverage -q -o /out/coverage.json'
python3 scripts/test_report.py out/junit.xml out/coverage.json
```

## Coverage

Coverage is line plus branch coverage of the production package (`app/netmon`), measured by coverage.py over the unit
and web tests. No production file is excluded. The ClickHouse scenario tests run separately and are not included in
the figure.

| Measure | Baseline (2026-12-17, v1.78) | Gate in CI (floor) | Target |
|---|---|---|---|
| Production code | 70.5 % | 70 % | 80 %, long term 90 % |
| Security-sensitive modules | 67.4 % | 67 % | 95 % |
| New code | not measured per change yet | — | 90 % |

Security-sensitive modules: `auth.py` (sessions, passwords, 2FA), `secretbox.py` (secrets at rest), `access.py`
(per-user firewall restrictions), `block.py`, `autoresp.py`, `respond.py` (everything that changes a firewall),
`fwperms.py` (firewall API permission checks) and `ai.py` (data sent to an AI provider). The list is in
`scripts/test_report.py`.

The floors only move up: raise them in `scripts/test_report.py` when coverage improves. Never lower a floor or exclude
files to make a run pass. The lowest-covered files are listed in every CI run's summary; the largest gaps at the
baseline were `changes_views.py`, `notify.py`, `health.py`, `autoresp.py` and `schema.py`. A per-change "new code"
coverage gate needs diff coverage tooling that is not set up yet; until then, new code is reviewed for tests in the
pull request.

## Code quality metrics

`scripts/quality_metrics.py` (standard library only) measures the production Python code and browser assets and
compares them with [quality-baseline.json](quality-baseline.json). New debt fails the `quality` workflow; the recorded
debt may only shrink. Regenerate the baseline with `--write-baseline` only to record a reviewed change (for example
after paying debt down), and review the diff like code.

| Metric | Baseline (2026-12-17) | Limit for new code |
|---|---|---|
| Python files / lines | 84 / 29,362 | — |
| Functions over cyclomatic complexity 15 | 167 of 1,548 (mean 7.3) | none new; recorded ones may not grow |
| Functions over 120 lines | 5 | none new |
| Modules over 1000 lines | 5 (`web.py`, `admin.py`, `views.py`, `capacity.py`, `detect.py`) | none new; growth warns |
| Duplicated code (8-line windows) | 0.06 % | baseline + 0.5 points; target below 5 % |
| Silent broad exception handlers | 16 | no new ones |
| Browser assets (own JS/CSS, vendored libraries excluded) | about 330 KB | warning above + 10 % |
| mypy type errors | 63 (mostly FastAPI form values typed `UploadFile \| str`) | no new ones (`docs/mypy-baseline.txt`) |
| vulture dead code at 80 % confidence | 0 | none |

The exact current values are in every `quality` run's job summary and `quality-report` artifact.

Runtime warnings: pytest prints its warnings summary in the `ci` test log. At the baseline there is one, test-only:
Starlette deprecates its `httpx`-based test client (`StarletteDeprecationWarning`), to be resolved when the test
client is migrated. Not yet measured automatically: application startup time. N+1 queries, excessive polling and unbounded background work are review items
([ENGINEERING_STANDARDS.md](ENGINEERING_STANDARDS.md) section 7); throughput is measured with `bench/` when a change
affects it.

## Reports

Every run writes a job summary. The `test` job uploads `test-report` (JUnit XML, coverage JSON and the summary as
JSON), the `quality` workflow `quality-report`, the `security` workflow `security-report` and the SBOMs; the weekly
audit combines them into `audit-report` ([ENGINEERING_STANDARDS.md](ENGINEERING_STANDARDS.md) section 11). A run
whose results are missing is reported as NOT RUN or UNAVAILABLE and fails; it is never reported as passing.

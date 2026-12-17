# Contributing

## Ground rules
- **No real data in the repository.** Use documentation ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24),
  private ranges and example.com/.net/.org. Never commit captures, logs, databases, config.yaml, .env or anything
  under secrets/ or data/. CI runs gitleaks on every push and pull request.
- Findings must stay explainable: evidence, query, baseline, alternatives, next steps. Do not claim what flow
  metadata cannot show (payloads, authentication outcome, the user behind a shared NAT without a return path).
- Firewall-changing code must only touch objects netmon created and recorded, and must be switchable.

## Workflow
1. Branch from `main`; keep changes focused.
2. Run the tests (see the README, "Contributing and security"); add tests with synthetic fixtures for new behaviour.
3. `ruff check app scripts` must pass (CI runs it, together with gitleaks and the tests with coverage). The
   `security` and `codeql` workflows run the static analysis, dependency, container, shell and workflow scanners; see
   [docs/security-scanning.md](docs/security-scanning.md) for what each gates on, how to run them locally and how an
   exception is reviewed and recorded. The `quality` workflow refuses new debt (complexity, size, duplication, silent
   exception handlers, type errors, dead code): run `python3 scripts/quality_metrics.py --check` before pushing
   ([docs/TESTING.md](docs/TESTING.md)). The standards every change follows are in
   [docs/ENGINEERING_STANDARDS.md](docs/ENGINEERING_STANDARDS.md); AI coding agents also read [AGENTS.md](AGENTS.md).
4. **Versioning:** every change is a new version. Bump `__version__` in `app/netmon/__init__.py` (`1.12` → `1.13`),
   the image tag in `app/docker-compose.yml`, and add a `## v1.13 — YYYY-MM-DD` section at the top of
   `app/CHANGELOG.md` (the root `CHANGELOG.md` is a copy). `tests/test_version.py` checks that all three agree.
5. **Roadmap:** [`docs/roadmap.json`](docs/roadmap.json) is the one roadmap and feature inventory. In the same commit
   as the work, update the item's `implementation`, `testing` (with `tests` or `evidence`), `readiness` and `note`,
   then run `python3 scripts/dev_status.py` and commit the regenerated files (CI fails when they are stale or a claim
   lacks evidence). Development completion, testing & validation and production readiness are separate measures:
   a built but untested feature is `implementation: complete`, `testing: none` or `automated`. Never record testing
   or validation that did not happen. See [docs/roadmap-methodology.md](docs/roadmap-methodology.md). A feature commit
   that does not change the roadmap names its item with a `Roadmap: <item id>` trailer, or
   `Roadmap: none — <reason>`.
6. Update the docs where behaviour changes; screenshots come from the demo (`demo/screenshots.py`), never from a
   real network.
7. Open a pull request using the template; CI must be green. Releases follow
   [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md).

## Local setup
- Demo with synthetic data: [docs/demo.md](docs/demo.md).
- Lint like CI: `docker run --rm -v "$PWD":/src:ro -w /src python:3.12-slim sh -c "pip install -q ruff==0.8.4 && ruff check --no-cache app"`.

## Commit identity
Use a neutral or project identity unless you choose otherwise; do not include personal infrastructure names in
commit messages.

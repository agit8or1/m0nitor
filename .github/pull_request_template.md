## What and why

<!-- What does this change, and why? Link the issue if there is one. -->

## Checklist

- [ ] Tests pass locally (`docker build --build-arg DEV=1 -t netmon-app:test app && docker run --rm --network none netmon-app:test python -m pytest -q -p no:cacheprovider tests`)
- [ ] `ruff check app scripts` and `python3 scripts/quality_metrics.py --check` pass (no new debt; [docs/TESTING.md](../docs/TESTING.md))
- [ ] Security implications reviewed ([docs/ENGINEERING_STANDARDS.md](../docs/ENGINEERING_STANDARDS.md)); security fixes include a regression test
- [ ] Roadmap: item's implementation / testing / readiness updated in `docs/roadmap.json` ([methodology](../docs/roadmap-methodology.md)) and `python3 scripts/dev_status.py` run (or a `Roadmap: <item id>` / `Roadmap: none — <reason>` trailer on feature commits)
- [ ] Version bumped and a CHANGELOG section added (app changes only — see CONTRIBUTING.md)
- [ ] Docs updated where behaviour changed
- [ ] No real data: only documentation/private address ranges and example.com names; no secrets, logs or captures

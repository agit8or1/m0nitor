# How progress is measured

m0nitor reports **three separate measures** of progress. They are never combined into one completion number,
because "the code is built", "the code is tested" and "the code is ready for someone else's production network"
are different questions.

| Measure | Question | Badge |
|---|---|---|
| **Development completion** | How much of the current release is built? | ![development](badges/development.svg) |
| **Testing & validation** | How much of it is tested, and how much is verified on real traffic or hardware? | ![testing](badges/testing.svg) |
| **Production readiness** | How much of it is implemented, verified on real data and free of blocking issues? | ![readiness](badges/readiness.svg) |

The numbers come from one machine-readable feature inventory, [`docs/roadmap.json`](roadmap.json).
[`scripts/dev_status.py`](../scripts/dev_status.py) checks it and generates [ROADMAP.md](ROADMAP.md),
[dev-status.json](dev-status.json), the status cards, the badges and the README status block.

## The feature inventory

Each feature (one item per feature, never two items for the same feature) records these fields separately:

| Field | Values | Meaning |
|---|---|---|
| `implementation` | `complete`, `substantial`, `partial`, `early`, `not_started` | How much is built. Tests, QA and acceptance have no effect on this field. |
| `testing` | `verified`, `verified_partial`, `automated`, `none` | What is tested and verified. |
| `evidence` | `production`, `staging`, `lab` (or `ci` for tooling) | Where verification happened. Required for `verified` and `verified_partial`. |
| `tests` | test file paths | Required for `automated`. The files must exist. |
| `readiness` | `ready`, `not_ready` | Production readiness. |
| `release` | `current`, `future` | Whether the item belongs to the release being measured. |
| `kind` | `feature` (default), `tooling`, `verification` | `verification` items are checks, not features (see below). |
| `note`, `since`, `blocked_by` | text | What is missing, the version it shipped in, and what blocks it. |

## 1. Development completion

| Implementation | Credit | Use when |
|---|---|---|
| `complete` | 100% | Fully implemented. Use it even if the feature is untested or not yet accepted, or has minor bugs or cosmetic issues. |
| `substantial` | 75% | Most of the functionality works and a clearly bounded part is missing. The note says which part. |
| `partial` | 50% | A usable part works and a significant part is missing, or a major functional defect remains. |
| `early` | 25% | A first working piece exists. |
| `not_started` | 0% | Nothing usable exists. Placeholders, mocks, empty interfaces and stubs count as not started. |

**Development completion = the sum of credits ÷ the number of current-release features, rounded down.**

Never mark a feature incomplete only because it lacks tests, QA, a security review, a documentation review or formal
acceptance. Those gaps show in the other two measures. A feature with fundamentally missing functionality or a major
functional defect gets partial credit, and its note names the gap.

## 2. Testing & validation

| Testing | Credit | Meaning |
|---|---|---|
| `verified` | 100% | Checked on real traffic or hardware. For tooling, CI is the real environment. |
| `verified_partial` | 75% | Part of it is checked on real traffic or hardware; the rest has automated tests at most. The note says which part is which. |
| `automated` | 50% | Automated tests with synthetic data exercise it (the listed `tests` files). It has not been checked on real traffic or hardware. |
| `none` | 0% | No automated test and no real-world check. |

**Testing & validation = the sum of credits ÷ the number of current-release features, rounded down.**

Features that are not built count as untested. Evidence levels:

- **production:** in use on the reference deployment.
- **staging:** checked on a staging copy against the reference deployment's real data.
- **lab:** measured in an isolated lab or benchmark stack.
- **ci:** accepted as verification only for test, CI and documentation tooling.

## 3. Production readiness

A feature is `ready` only if it is `complete`, `verified` and nothing blocks it. A maintainer can mark a verified
feature `not_ready` when a known defect makes it unsafe to rely on.

**Production readiness = the number of ready features ÷ the number of current-release features, rounded down.**

## What is counted

- **Current release** means the scope of m0nitor 1.0:
  - every feature already shipped or started;
  - the non-optional items carried over from the previous roadmap;
  - the 1.0 release criteria (installer, restore drill, a second vendor verified on hardware).
- **Future release** covers optional adapters (LibreNMS, NetBox), new external integrations, enhancements beyond the
  1.0 criteria, and deferred items. These are listed in the roadmap but never counted, so adding future ideas cannot
  lower the current numbers. Moving an item between releases is a reviewed change to `roadmap.json`.
- **Verification tasks** (`kind: verification`) are checks rather than features:
  - real-device validation of a vendor;
  - the restore drill;
  - a security review;
  - an accessibility review;
  - sizing measurements;
  - the 1.0 criteria themselves.

  A task's outcome is recorded in the testing field of the features it checks and in the
  [vendor compatibility matrix](vendor-compatibility.md), so the task is not counted a second time.
- **Vendor support** is tracked per device in the [vendor compatibility matrix](vendor-compatibility.md), with
  implementation, parser tests, lab validation and real-device validation as separate columns. A vendor counts as
  verified only when `app/netmon/vendors.py` and the matrix agree.

## Rules that keep the numbers honest

The validator in `scripts/dev_status.py` enforces these rules, and CI fails if any is broken:

- `verified` and `verified_partial` need production, staging or lab evidence (or CI evidence for tooling).
- `automated` must list test files that exist in the repository.
- `ready` needs `complete`, `verified` and nothing blocking.
- A `not_started` feature cannot claim testing.
- A `substantial`, `partial` or `early` feature needs a note saying what is missing.
- Item ids are unique, and two items cannot share the same title.
- A done verification task needs real evidence.

The generator only reads these fields. It never sets a testing or readiness value, so automation cannot mark
anything as tested or validated.

## Automation

- **Every push, on every branch:** [`.github/workflows/dev-status.yml`](../.github/workflows/dev-status.yml)
  1. runs the generator's tests;
  2. checks feature commits against the roadmap;
  3. recalculates the three measures;
  4. writes them to the run summary.
- **On a branch or pull request:** stale generated files fail the build, and the required `lint` check in `ci.yml`
  does the same. Because of this, `main` always carries current numbers.
- **On `main`, the default branch:** the workflow repeats the calculation after every push. Branch protection is
  never bypassed.
  - If the files ever drift, for example after a direct push, the regenerated files go to a new branch with a link
    to open a pull request.
  - Pushes made by the workflow start no further runs, so it cannot loop.
- The project has no website, so there are no website progress indicators to keep in sync. The README, ROADMAP.md,
  the badges, the status cards and dev-status.json are all generated.

## When you change a feature

In the same commit as the work, update the item in `docs/roadmap.json`. Then run `python3 scripts/dev_status.py` and
commit the regenerated files. A feature commit (subject `vX.YY: …` or `feat…`) must either change `roadmap.json` or
carry a `Roadmap: <item id>` trailer (or `Roadmap: none — <reason>`).

## History

Until 2026-11-30 the roadmap had a single status per item, and only verified items counted as complete: **54%**
(88 of 161 items). Under that rule, features that were built but only tested with synthetic data counted as not
done, and future ideas lowered the percentage. On 2026-11-30 the inventory moved to this three-measure method:

- the code and tests behind every item were re-checked;
- every reclassification is listed in the pull request that made the change.

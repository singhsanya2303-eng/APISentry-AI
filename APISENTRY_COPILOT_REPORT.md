# APISentry AI Integration Verification Report

## Status

The cumulative v1.8 patch was compatibility-checked against its exact base and
applied once to `feature/apisentry-v1.8-integration`. The patch was found as
`APISentry-1.8 (2).patch` in the workspace root; it remains uncommitted.

- Patch base: `b556ab7312b95f60c7dfd0f0394ededb5b05486c`
- Branch: `feature/apisentry-v1.8-integration`
- Integration commit: `e1eb1adaae29836daab6f692e18f18ce624acf2a`
- Verification-fix commit: `bbf788bdbce7262d5573d801e07180a7bbb27c07`
- Pull request: [#5](https://github.com/singhsanya2303-eng/APISentry-AI/pull/5), open against `master`, not merged
- Upstream `master` at fetch: `b556ab7312b95f60c7dfd0f0394ededb5b05486c`
- Pre-integration report commit: `74d4f0d9c0252e76001826324a6663b2605fdc02`

`git apply --check` passed against both the exact base and current feature
branch before application. The local patch file is not included in the changes.

## Files changed

The cumulative patch touches 105 paths, plus this report. Changes include:

- Workflows and setup: `.github/workflows/ci-master.yml`,
  `.github/workflows/apisentry-studio.yml`, `.gitignore`, `README.md`
- Backend BOLA/review-window behavior and regression tests:
  `backend/app/**`, `backend/tests/test_bola_window.py`,
  `backend/tests/test_review_window.py`, `backend/requirements.txt`
- Batch documentation and synthetic evidence:
  `docs/BATCH1.md` through `docs/BATCH4.md`,
  `docs/load-18.json`, `docs/quality-17.json`
- Main React review UI and tests: `frontend/src/**`,
  `frontend/tests/securityReview.test.mjs`, `frontend/index.html`
- Verification tools: `scripts/check_frozen.py`, `scripts/install_classifier.py`,
  `scripts/verify_*.py`
- Studio companion, SDK wheel, UI, tests, and synthetic preview: `studio/**`

Existing untracked models, datasets, archives, screenshots, and `.env.local`
were not staged. Model and dataset artifacts remain outside Git history.

## Problems discovered and fixes

1. The Studio Actions workflow referenced a nonexistent SDK 1.4.0 wheel while
   the bundled wheel and Studio package are 1.8.0. Updated the workflow to
   install the actual 1.8.0 wheel; verified its offline install and isolated
   import.
2. The PostgreSQL verifier assumed Unix executable names and passed a Unix
   socket option that Windows PostgreSQL interpreted as a literal directory.
   Added `.exe` selection and omitted the Unix-only option on Windows. The
   verifier now accepts a temporary compiled-frontend path, avoiding
   overwriting the pre-existing ignored `frontend/dist`.
3. Added the documented 12,000-request disposable PostgreSQL load check to the
   Linux source-check workflow.
4. The first green hosted source run used PostgreSQL 18.7 from the runner's
   default `pg_config`, not the PostgreSQL 16 version required by Batch 1.
   Pinned CI to the official PostgreSQL 16 apt packages and added a runtime
   major-version guard to the isolated load verifier. The rerun passed on
   PostgreSQL 16.16.

## Dataset and frozen-artifact verification

The local `research/datasets/raw/HttpParamsDataset-master.zip` SHA-256 is
`b67bbb66ac3e280584741c3ad234eb0c0f5ef6bd57017031afb295c7651fb7de`, matching
the original model metadata. The archive contains `payload_train.csv` and
`payload_test.csv`.

Before any model-loading tests, `scripts/check_frozen.py` verified all six
expected SHA-256 values from
`research/tests/test_http_payload_classifier_phase3.py`: `model.joblib`,
`vectorizer.joblib`, `scaler.joblib`, `model_bundle.joblib`, `metadata.json`,
and `evaluation.json`. No hashes were changed, and no model or dataset was
fabricated.

## Exact local test results

All runs below used isolated synthetic inputs and/or disposable database
clusters on Windows:

| Check | Result |
|---|---|
| Strict source verification (`scripts/verify_source.py --strict`) | **PASS** — 1,570 backend tests passed, 29 warnings; 157 research tests passed; frozen digests passed |
| PostgreSQL migration/persistence through strict source verification | **PASS** — fresh upgrade to `0004_revoked_tokens`; seeded upgrade, downgrade, and re-upgrade preserved rows/indexes; 12 persistence tests passed |
| Application and SDK bridge smoke checks | **PASS** — startup/readiness/auth and four protected windows; replay deduplication, workspace isolation, SDK decision matrix, BOLA windows and spool recovery passed |
| PostgreSQL browser verification (`scripts/verify_postgres.py --browser`) | **PASS** — 12 persistence tests; seven browser checks; cluster, token, and payload optional gateway checks passed; compiled frontend login and coverage/export checks passed |
| PostgreSQL version | **17.10** for local Windows checks; the hosted 12,000-request load run passed on **16.16** Linux. |
| Main frontend Node tests | **PASS** — 72 passed, 0 failed |
| Main frontend lint and production build | **PASS** — staging origin present and no localhost API fallback; build output used a temporary directory |
| Studio Python/UI verification (`studio/verify.py --ui`) | **PASS** — 62 Python tests and 28 JavaScript tests; launcher check passed |
| Studio boot test stability | **PASS** — `test_boot` passed three consecutive targeted repetitions |
| Studio UI lint and production build | **PASS** |
| Studio synthetic browser smoke | **PASS** — synthetic preview checks and sanitized export passed |
| Studio detection-quality evaluation (`studio/quality.py`) | **PASS** — completed all six rule categories using synthetic scenarios |
| Python dependency checks | **PASS** — no broken requirements in the backend or isolated Studio environment |

One initial Studio test run encountered a Windows temporary-log cleanup error;
the complete suite passed on retry and the boot test then passed three
consecutive repetitions. Backend warnings are framework deprecations and one
synthetic classifier convergence warning.

## CI/CD results

- Verified against commit `bbf788bdbce7262d5573d801e07180a7bbb27c07`:
  - [Source checks run #13](https://github.com/singhsanya2303-eng/APISentry-AI/actions/runs/49071372200) — **PASS** on `ubuntu-latest`. PostgreSQL installation, backend dependency check, source/migration checks, PostgreSQL 16 isolated load verification, frontend tests, lint, and production build all passed.
  - [Studio checks run #2](https://github.com/singhsanya2303-eng/APISentry-AI/actions/runs/49071372221) — **PASS** on both `ubuntu-latest` and `windows-latest`. Studio Python/UI tests, SDK wheel install/import, frontend lint/build, synthetic preview, and browser smoke passed.
- Hosted source-check summaries: 1,507 passed / 63 skipped / 9 warnings; 145 research passed / 10 skipped / 2 deselected by source-only mode; 12 PostgreSQL persistence tests passed; 72 frontend tests passed / 0 failed.
- PostgreSQL 16.16 synthetic load result: 12,000 input, captured and unique records; 0 lost and 0 pending; 120.48 s; client p95 0.43 ms, scan p95 259.593 ms, visibility p95 24,508.148 ms, newest-event-age p95 1,473.786 ms.
- The earlier run #12 was green but used PostgreSQL 18.7; the explicit version pin and guard were added before the successful PostgreSQL 16.16 rerun.
- The optional Copilot AI review was not run because of insufficient quota. Human review is still required. PR #5 remains open and unmerged.

## Remaining blockers and human intervention

- No unresolved automated verification blocker is known for the checks listed
  above. Source-only hosted CI intentionally omits the two model-dependent
  tests when private frozen model files are absent; the local strict suite ran
  with the authorized local dataset and all six verified artifacts.
- A human reviewer must review the open PR; optional Copilot AI review was
  skipped due to quota. Do not merge until that review is complete.
- The `APISentry-1.8 (2).patch` file is intentionally left uncommitted.
- No public deployment or production database/customer data was used.

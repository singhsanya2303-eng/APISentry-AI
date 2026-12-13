# APISentry AI 1.5 | Batch 1 foundation

This release contains the integrated source for the existing React app, FastAPI backend and the Studio companion. Extract to a fresh folder. No earlier ZIP or installer is required. The two applications still have separate startup and authentication flows. A unified ingestion path belongs to Batch 2.

## Quick start

For a walkthrough open `studio/Preview.html`. This uses synthetic data. For a local simulation with persistent history run `python studio/studio.py`. On Windows use `studio/Start-Studio.cmd`. See [Studio setup](../studio/README.md) for hosted workspaces and [local capture](../studio/SDK.md) to connect another FastAPI app.

For the repository application, use Python 3.12 and Node 24. Run the commands below from the repository root with a new Python virtual environment activated. The tested machine used Linux x86-64 with CPU PyTorch. For other platforms use the appropriate PyTorch distribution.

```sh
python -m pip install --index-url https://download.pytorch.org/whl/cpu torch==2.15.0+cpu
python -m pip install -r backend/requirements.txt -r research/requirements.txt
python -m pip check
npm ci --prefix frontend
```

For local development create backend/.env from the example. Configure a dedicated local PostgreSQL database and private keys. Set AUTO_CREATE_SCHEMA=false before using migrations. Review [the main setup guide](../README.md) for provisioning. On a fresh empty database run `python -m alembic -c backend/alembic.ini upgrade head` from the root. Existing databases require a backup and schema verification before migration. Never automatically stamp a populated database.

Run `python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1`. Check /health and /ready locally. In another terminal run `npm --prefix frontend run dev`. Sign in using a provisioned analyst account. Use a separate Studio workspace and private analysis key only if running the companion. The seven-check review can persist advisory audit decisions. Never place service secrets in the frontend.

## Branch decisions

The base is [master b556ab7](https://github.com/singhsanya2303-eng/APISentry-AI/commit/b556ab7312b95f60c7dfd0f0394ededb5b05486c). GitHub's default checkout points at a separate history. Local work is isolated on feature/apisentry-batch1-foundation.

| Branch | Tip | Relative to master | Decision |
|---|---|---|---|
| master | b556ab7 | Baseline | Integrate here |
| feature/apisentry-security-hardening | fd1160d | 1 behind, 0 ahead | Already included |
| fix/stabilize-stacked-autoencoder-reliability-test | 87ce929 | 3 behind, 0 ahead | Already included |
| integration/apisentry-final-contribution | 36f3168 | 5 behind, 0 ahead | Already included |
| feature/apisentry-master-ci | 5dd2ed6 | 9 behind, 0 ahead | Already included |
| main | 8d4d9c7 | No common ancestor | Keep separate |

Direct tree comparison from main to master showed 296 additions, 39 modifications and one deletion. Only .github/workflows/ci.yml was unique by path to main. It targets main. The master pipeline and Studio workflow cover this integrated checkout. No unrelated histories were merged and no default branch was changed.

## What changed

- Applied the 20-file cumulative application patch against the complete master checkout. Staged the companion in studio and CI under .github/workflows.
- Pinned scikit-learn to 1.9.1. The shipped tree model failed to load with 1.10.0 and two API tests skipped. Both passed with the compatible version. Retained the separate HTTP classifier's original artifact checks.
- Removed redundant Pydantic requirement, unused Studio chart dependency and duplicate workflow template. The original frontend still uses charts. Its initial JS chunk dropped from about 646 KB to 284 KB with a separate overview chunk of about 362 KB. This is deferred loading, not a reduction of the whole application by that amount.
- Aligned the review plan and end timestamps across frontends. A regression verifies that all seven requests use the same time boundary. The source verifier compares shared CSS, plan and tests so the independently buildable UIs cannot silently diverge.
- Updated CI to exercise both JavaScript test extensions, the SQLite migration tests and the dedicated isolated PostgreSQL suite. Added an explicit source-only mode and a strict artifact check.

## Reproduce verification

Install PostgreSQL 16 server tools locally. Run as a non-root user with PG_BIN pointing at the folder containing initdb and pg_ctl. The harness creates a fresh, random-password loopback cluster, uses synthetic data and stops it afterward. It never runs a migration against an existing application database. Run from a clean checkout without real settings.

```sh
export PG_BIN="$(pg_config --bindir)"
python scripts/verify_source.py --source-only
node --test frontend/tests/*.test.js frontend/tests/*.test.mjs
npm --prefix frontend run lint
VITE_API_BASE_URL=https://api.example.test npm --prefix frontend run build
python -m playwright install chromium
python scripts/verify_postgres.py --browser
```

The browser step uses OpenSSL and a disposable HTTPS certificate. Build the frontend with the exact test origin above before this step. Playwright serves the compiled files locally and forwards calls only to the temporary local API. For Studio use a separate environment with studio/requirements-test.txt and run `python verify.py --ui` in studio. In studio/ui run npm ci, npm run lint, npm test and npm run build. Rebuild Preview.html from studio with python build_preview.py. The separate browser_smoke.py requires Playwright and Chromium.

## Evidence and open gates

| Check | Local result |
|---|---|
| Main backend | 1,507 passed, 63 skipped for missing HTTP bundle |
| Dedicated PostgreSQL persistence | 12 passed separately |
| Research, source-only | 145 passed, 10 skipped, 2 deselected for absent frozen files |
| Main frontend | 71 passed, lint and production build passed |
| Studio | 50 Python and 23 JS passed, including 15 JS tests shared with the main frontend |
| PostgreSQL 16.2 | Empty to 0004, seeded 0001 to 0004, back to 0001, then forward to 0004 |
| Data checks | All 32 seeded traffic rows and one user preserved. Column types, nullability and index definitions compared at each stage |
| Runtime | FastAPI startup with automatic schema creation disabled. Health, readiness and four authorized window routes passed. Missing credentials denied |
| Chromium | Analyst login and all seven checks on the compiled frontend. Studio gateway ran seven checks, exported a sanitized summary and showed two coverage gaps. Three input-dependent modules were omitted |

The rollback test protects the two original baseline tables. Downgrades can drop later tables and their data. It does not establish a production rollback strategy. The advisory fixture had no active mitigation policy and incomplete bot evidence. A returned result is not proof of accurate detection.

### Frozen model gate

The original unfiltered research suite returned 145 passed, 10 skipped and two failures for missing files. No original assertion or reference checksum was changed. The source-only mode explicitly deselects those two tests only when the entire directory is absent. The strict release gate is still blocked. The missing HTTP model is separate from the shipped token classifier. None of the six Git branches, published releases or available Actions artifacts supplied this frozen set.

Restore the original trusted directory `research/models/http_payload_classifier/v1/` with model.joblib, vectorizer.joblib, scaler.joblib, model_bundle.joblib, metadata.json and evaluation.json. Use only trusted original artifacts. Run `python scripts/check_frozen.py` to verify all six recorded SHA-256 values before loading them. Then run `python scripts/verify_source.py --strict` and repeat the application checks with approved sanitized inputs. Retraining a replacement would not reproduce the original byte-level checksums.

The GitHub app rejected remote branch creation with HTTP 403. The local commit and source ZIP have not been published. The hosted workflows, Windows, cloud deployment and live provider credentials remain unverified. The source-only build is suitable for controlled development, not public release.

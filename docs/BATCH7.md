# APISentry 2.0 RC1 · 13 December 2026

## Decision

Keep the candidate on a feature branch. Native Windows, hosted CI for this candidate, the container rehearsal, private staging and human review are outstanding. No public deployment, remote push or merge took place.

## Integrating PR #5

The target is ab6c74546db1a3f7047425ceddb0ad86de4d1044, based on b556ab7. All 106 changed paths were compared with local 1.8 by Git blob ID. The local reconstruction uses the original base and the changed file contents from the PR. The previous patch fails on the generated preview. RC1 includes the rebuilt 2.0 preview and keeps the PR's PostgreSQL 16 guard, custom frontend output directory support, Windows launcher line endings from the PR and historical Copilot report. The workflow now installs SDK 1.9 and checks its source against the checkout.

Use the RC1 patch alone on a clean checkout of the stated PR head. Extract the patch outside the repository. Start a separate branch and check the patch before applying it. Stop on any mismatch. Inspect the staged changes before committing. Do not include private model files, real configuration, database files or local patch files.

```sh
git rev-parse HEAD
git status --short
git switch -c feature/apisentry-2-0-rc1
git apply --check --index ../APISentry-PR5-to-2.0-RC1.patch
git apply --index ../APISentry-PR5-to-2.0-RC1.patch
git diff --cached --check
git diff --cached --stat
```

## Local results

- Fresh Linux Python 3.12 environment, pinned Studio requirements, installed wheel source match and pip check passed. Studio ran 68 Python and 37 JavaScript tests. Studio lint passed.
- Chromium ran desktop and mobile emulation, incident state changes, sanitized downloads and the first local FastAPI request. Empty became Live with exactly one request.
- Isolated PostgreSQL 16.2 passed 12 persistence tests, SDK replay with one row and zero in the other workspace, restore and browser checks. Seven standard reviews finished with missing policy and unknown client gaps. Three optional gateway calls passed separately. Six private artifact digests matched locally. The full backend and research suites were not rerun.
- Local TLS webhook and SMTP fixtures verified a signed request, matching event IDs, HTTP 503 and SMTP 451, no early retry, successful retry after reopening the outbox and no automatic replay after an ambiguous SMTP handoff. No external messages were sent.
- Two separate TLS server processes retained a synthetic scan across restart and added a fresh scan. Dockerfile COPY inputs passed isolated imports. Docker execution remains pending.

## Reproduce

From studio in a fresh Python 3.12 environment, install requirements-test.txt, the bundled SDK wheel and Playwright 1.62.0. Install Chromium with Playwright. Use Node 24 for the UI suite and OpenSSL on Linux for disposable certificates.

```sh
python verify.py --ui
python browser_smoke.py
python verify_first_scan.py
python verify_notifications.py
python verify_release.py
python verify_release.py --docker
```

The last command requires a local Docker daemon. It builds the Studio image, runs it read-only with a disposable volume and loopback TLS, recreates the container and checks history. This test uses simulation and direct Uvicorn TLS. Private staging still needs the actual proxy certificate, workspace configuration, PostgreSQL source and freshness verification.

GET /healthz measures liveness. GET /readyz requires the workspace key and returns 503 for no successful scan, an active scan error, a cutoff older than 150 seconds or over 60 seconds ahead. It exposes only mode and cutoff with readiness. A fresh empty scan or simulation can be ready. Inspect authenticated /snapshot for mode, counts, import backlog and incomplete coverage before accepting live traffic.

## Synthetic load

The PostgreSQL 16.2 trial captured all 12,000 distinct requests over 120.6 seconds with zero lost or pending. Client p95 was 1.43 ms, scan p95 512.165 ms and measured visibility p95 24.76 seconds under the trial scan schedule. The scan includes at most 10,000 events. At 10,001 it returned 10,000 and flagged truncation. Persistence and full analysis coverage are separate outcomes.

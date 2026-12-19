# APISentry 2.0 RC2 · Batch 7 only
13 December 2026

## Release decision

Hold for native Windows and hosted Linux checks on the exact candidate plus a Docker image build and persistent-volume restart. Local private staging passed with synthetic traffic. No external deployment took place. RC1 notes describe the prior snapshot.

## Changes and evidence

- The proxy error path could log request headers during startup. The new Caddyfile removes the complete request header field from the default structured log. The regression sends a synthetic authenticated request while the backend is offline, observes 502, requires a proxy error entry and checks that the temporary key does not appear.
- A recent row in the previous process could satisfy readiness before PostgreSQL had been read again. The latest stored cutoff must now match a successful scan in the current process. A restart regression requires 503 before the first successful scan.
- scripts/verify_postgres.py --staging creates and migrates a disposable loopback cluster. scripts/verify_staging.py runs a real Caddy HTTPS proxy, Uvicorn and a read-only PostgreSQL role. It uses an ephemeral trusted certificate and temp storage. The proxy template substitutes only local addresses and TLS fixture settings, disables automatic HTTPS and the admin listener. The production network and certificate issuer were never contacted.
- Both Caddy 2.6.2 and 2.11.2 passed with PostgreSQL 16.2. Anonymous snapshot returned 401. One fresh record appeared. Revoking read access produced 503 readiness with 200 liveness. Restoring it showed two records. Restart retained the earlier history and required a newer scan.
- Linux regression results include 69 Studio Python and 37 JavaScript passes, synthetic browser triage at 390 and 1440 pixels, first FastAPI scan with one request, process TLS restart, webhook and SMTP retry plus ambiguous delivery handling. PostgreSQL persistence had 12 passes and one warning. The earlier RC1 throughput test was not repeated for RC2.
- Deployment operators should keep existing proxy logs private and rotate affected workspace keys if older installations recorded them. All keys in this rehearsal were temporary synthetic values.

## Remaining evidence

Use a separate branch based on PR #5 commit ab6c74546db1a3f7047425ceddb0ad86de4d1044. Apply only APISentry-PR5-to-RC2.patch there. Use APISentry-RC1-to-RC2.patch only on the exact local 5eb7f85 source. Stop on any mismatch. Never stack these patches.

Run git apply --check --index with the chosen file, then git apply --index and git diff --cached --check. Keep local secrets and model files untracked. Open a separate PR targeting master to trigger both workflow paths. Do not merge or deploy. Confirm the exact candidate SHA for both matrix jobs and the source workflow. Check the Docker step built the image and recreated the container with the same named volume. Earlier 1.8 runs do not qualify.

To reproduce the local staging test, install backend requirements, Caddy 2, OpenSSL and PostgreSQL 16. Set PG_BIN to the PostgreSQL binary directory and run python scripts/verify_postgres.py --staging from the repository root. Use the workflow in .github/workflows/apisentry-studio.yml for Studio prerequisites and the container check.

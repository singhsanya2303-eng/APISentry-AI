# Batch 15 • SDK staging verification

Run from the repository root in a disposable Linux test environment. Use Python 3.12 with the backend and studio/requirements-test.txt dependencies, Alembic, PostgreSQL 16 server tools, OpenSSL and Caddy 2. Set PG_BIN to the directory containing initdb and pg_ctl. Run as an unprivileged user. No real traffic, user password or existing database is needed.

```sh
python scripts/verify_postgres.py --sdk-staging
```

Use this option on its own. The check creates two migrated databases and separate restricted roles in a temporary loopback cluster. It records one synthetic FastAPI request through the local SDK. Studio imports the spool, and Caddy serves the authenticated snapshots over HTTPS. The client validates the certificate against an ephemeral local trust anchor. It checks HSTS, anonymous rejection, viewer scan denial and omission of test credentials and private markers from response bodies.

After stopping Studio, the test marks exactly one delivery unacknowledged, restarts the disposable PostgreSQL server on the same data directory and starts Studio again with its existing history. It requires the original delivery ID, UTC timestamp, one matching row in alpha, zero rows in beta, matching dashboard counts, preserved history and no pending deliveries. A missing assertion, database failure or timeout fails the process. Run without Python optimization.

The source workflow invokes this check after the existing TLS recovery test. It does not deploy a service. A successful loopback result covers process restarts only. To close external staging, repeat the acceptance criteria on the reviewed commit with an authorized private hostname, trusted certificate chain, isolated synthetic databases and a persistent volume. Record volume remount evidence, redacted counts and the tested commit. Do not point this disposable-cluster harness at a running installation or copy real workspaces into it.

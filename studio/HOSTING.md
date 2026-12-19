# APISentry Studio | Hosted and multi-workspace mode

## Choose a launch mode

- Start-Studio.cmd opens the original local simulation. No installation is required beyond Python 3.10+.
- Start-Workspaces.cmd sets up a virtual environment, installs the hosted dependencies and runs the gateway locally at http://127.0.0.1:8787 or the next available port through 8797. This is the mode for scheduled models, email, webhooks and separate analyst or viewer access. The local single-user launchers do not start these jobs.
- To use the first-run wizard, choose a new lowercase name like personal. Answer n to the PostgreSQL prompt for a simulated workspace. No external services are called by a simulation. Save the two generated keys in a password manager. They appear once in your terminal. Close the terminal after stopping the service.
- To add another workspace, stop the process, run .venv\Scripts\python.exe configure.py in this folder and restart. Keep workspaces.json private. It contains DSNs and integration credentials. Keep the entire working directory outside synced shared folders. Never send an initialized copy or a screenshot showing keys.
- To revoke a key, remove its digest from the appropriate keys map and restart. For local recovery use Manage-Workspace.cmd while stopped. To manually replace a lost key, generate a new random token locally with Python secrets.token_urlsafe(36), keep that token private and store only its SHA-256 hex digest with the appropriate role. Revoke the old digest. Signing out clears the browser's in-memory key. It does not rotate the credential.

## What needs an external account

Use Studio as the primary monitoring UI. Route HTTPS through Caddy to the one-worker Studio service. Studio reads PostgreSQL and serves the dashboard. For optional reviews, configure the matching FastAPI origin and analysis key for that workspace. Keep the SDK app and the Studio importer on the same machine and OS account with the same local spool. Do not assume a host spool is visible inside Docker. The supported local import rehearsal uses native processes. For a separate container without that spool, monitor existing PostgreSQL rows only.

### Choose a database role before setup

- Existing traffic requires a dedicated reader. Leave SDK import off. The reader does not insert events.
- Same-host SDK import requires a separate limited writer. Set capture_project to the exact project name. Studio inserts events and reads them back through this login. Give the app no Studio administrator credentials. Use only one ingestion path for each request.
- Use separate, non-owner login roles per workspace without inherited administrative grants. The Studio login must never be the API migration role. Restrict database CONNECT and network access independently. Workspaces sharing a cluster can inherit CONNECT from PUBLIC. Review this with the database administrator before operating beyond isolated tests.

For a newly migrated, isolated database, the following examples assume existing logins called ws_reader and ws_import. Replace those names per workspace. Apply only the grants for the selected login. Check the sequence name first. Never use administrator credentials as a workaround for a failing scan.

```sql
SELECT pg_get_serial_sequence('public.api_traffic_logs', 'id');
GRANT USAGE ON SCHEMA public TO ws_reader, ws_import;
GRANT SELECT (id, request_id, timestamp, method, path, client_ip,
              status_code, response_time_ms, actor_id, user_agent)
ON public.api_traffic_logs TO ws_reader, ws_import;
GRANT INSERT (request_id, timestamp, method, path, client_ip, status_code,
              response_time_ms, actor_id, user_agent, query_params)
ON public.api_traffic_logs TO ws_import;
GRANT USAGE ON SEQUENCE public.api_traffic_logs_id_seq TO ws_import;
```

In the hosted Python environment, run `python db_access.py` for the reader or `python db_access.py --capture` for the importer. Supply the DSN at the hidden prompt. The setup wizard offers the same optional check before saving. It checks traffic columns and sequence privileges in a read-only transaction. It does not inspect user traffic, unrelated tables, all role memberships, row-level policies or network rules. Excess grants require administrator review. Verify with a synthetic request after setup.

Use an explicit single host and numeric port. Multi-host, service and hostaddr overrides are rejected. Existing deployments using those forms should plan a migration before upgrading. DNS aliases can still point to one backend. Preserve original connection spelling for an existing history binding.

Supply a standard psycopg URI or conninfo with explicit host and dbname. Use sslmode=verify-full with the proper CA for remote databases. Use a different database for each workspace. The application checks for matching host/port/database names. It cannot identify aliases pointing to the same backend. Separate SQLite files isolate local history. Different project names alone are not a tenant boundary. Keep this release restricted to trusted users. There is no SSO, self-service registration, billing, MFA or independent tenant infrastructure.

Optional alerts are sent for newly opened high-priority incidents, grouped per scan. A persisted outbox retries after 1, 2, 4 and 8 minutes and then records failure. Delivery can repeat if the process stops after the receiver accepted the message. Dedupe using the event ID. Use an authorized SMTP account, implicit TLS on port 465 and one recipient. The webhook receiver must accept HTTPS JSON and verify X-APISentry-Signature as sha256= followed by the HMAC-SHA256 hex digest of the exact body using the shared signing key. It should reject stale or duplicate events. Payloads contain workspace, time, event ID, rule names and count. No raw traffic is sent to notification channels. Clear or review queued alerts before switching recipients. Integration changes require a restart.

Scheduled inference requires the actual trusted APISentry API origin over HTTPS and a working analysis API key scoped to the same workspace and database. Every 15 minutes the worker compares the latest 15 minutes with the preceding 24 hours via the traffic-trend API and submits 15 pairs of per-minute request and server-error counts to clustering. Trend training may be expensive and can time out. Summaries are advisory, stored for seven days and shown separately from rule-based incidents. No automatic policy change, token collection or payload submission. For manual reviews, use the backend included in this checkout. See README.md.

## Private deployment on a Linux VM

1. Provision a trusted Linux VM with Docker Engine and Compose, persistent storage and DNS pointing to the VM. Restrict access through a private network or authenticated access gateway. Use a dedicated unprivileged deployment account. Budget and capacity depend on your provider. No resources have been provisioned.
2. On the host install Python 3.12, create a venv, install requirements-hosted.txt and run configure.py. Alternatively supply workspaces.json via your secret management process. Keep secrets out of builds and source control. For a rootful Linux Docker host the container uses UID 10001. Grant that UID read-only access to workspaces.json, for example via a file ACL. Do not make it world-readable. Adjust ownership for rootless Docker or use a managed secret mount.
3. Set STUDIO_DOMAIN to the DNS hostname only. In this folder run docker compose config --quiet and docker compose up -d --build. Caddy handles TLS on ports 80/443. Do not expose the Studio container directly. Keep the application to one instance and one Uvicorn worker. Multiple replicas can duplicate background jobs. Persist and back up the history volume. Do not mount your laptop's data directory into a shared deployment.
4. Check docker compose ps and the HTTPS /healthz endpoint. It is a process check only. Verify scan freshness, access separation, test delivery and model status using a staging workspace. Compare counts against the source. Confirm retention, restore and permissions before using sensitive traffic. Stop with docker compose down, preserving the volumes. For sustained scale use a durable shared database and dedicated job coordinator before increasing worker count.

## Verification and limits

Run python -m pip install httpx in the hosted virtual environment and then python -m unittest -v. Run python benchmark.py to repeat the local synthetic read test on an ephemeral loopback port. The benchmark only talks to its own server. Results in benchmark.json reflect one Linux run, four independent simulated workspaces, 20 clients and 1,000 responses. Each workspace was preloaded with a 10,000-event scan. It excludes production network, PostgreSQL contention, live model costs, horizontal scaling and long soak tests.

The separate integration checks used a temporary PostgreSQL 16.2 database, the existing middleware and detector, repository traffic trend and clustering functions behind a local test HTTPS handler, a local TLS SMTP receiver and a signed webhook receiver. No external notifications were sent. Browser checks exercised analyst and viewer roles, cross-workspace state and sign-out. No public DNS, cloud deployment, Docker runtime, real provider, Windows shell or full upstream CI was verified here. The gateway is a companion service and does not replace the original React project.

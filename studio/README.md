# APISentry Studio v2.0

Run `python start_here.py` here or open Start-Here.cmd on Windows. [Setup and verification](../docs/BATCH6.md)

[Workspace privacy and upgrade notes](../docs/BATCH5.md)

[Queue limits, workload results and delivery recovery](../docs/BATCH4.md)

[Detection quality and upgrade notes](../docs/BATCH3.md)

[SDK import, workspace setup and verified limits](../docs/BATCH2.md)

## New in 1.4

- **Connect a local application** with the included Python wheel. SDK.md covers setup, privacy and recording a trusted permission decision. A denied application decision followed by HTTP 2xx produces a high-priority review signal in local capture. The original PostgreSQL schema has no policy column and continues using pattern analysis.
- **API routes → 30-day inventory** lists up to 2,000 recently observed normalized routes. First and last times are observation times. The inventory can include normalized unknown paths. Review sensitive route names before sharing screenshots.
- **History → Daily reports** updates after successful scans. Counts are grouped by UTC scan date. Peak traffic and peak 5xx refer to individual 15-minute scans, which may span midnight. Signals and routes are distinct per day. Partial scans indicate invalid or capped rows. Missing scans are not counted. The monitor must be running. The reports are local, with manual JSON export and no scheduled email.
- **Incidents → Related signals** groups distinct findings for the same pseudonymous subject and method plus route within the current scan. The ten first matching groups are shown. Shared clients and legitimate bulk operations can create coincidental patterns.
- **Preview.html** has synthetic data to exercise all four views. Policy and object signals overlap on purpose. No real requests are sent.
- Daily summaries and inventory start on the first successful v1.4 scan. They are retained separately from the 120-scan history. Existing capture users should follow the upgrade notes in SDK.md before starting a new monitor.

## Choose one installation path

- To try the dashboard, use Preview.html. For a private workspace, open Start-Workspaces.cmd.
- This source tree already contains the patched backend and frontend. Start at [the Batch 1 guide](../docs/BATCH1.md). No earlier installer or patch is needed.
- Use a new directory for a fresh install. Do not overwrite local workspace configuration or data.
- In the staged studio folder the patch is already applied to its parent checkout. Install the original backend requirements separately, including CPU PyTorch and scikit-learn for traffic trends. The desktop launcher installs dashboard dependencies only.

## Verification and recovery

- Open Verify-Windows.cmd for Python checks. It installs test dependencies into the local virtual environment. To also test exports, use Node 24 and run python verify.py --ui in the hosted environment after installing requirements-test.txt. Tests create isolated settings and history. NEW during verification indicates an empty test directory.
- The repository includes .github/workflows/apisentry-studio.yml for pull requests and manual runs on Windows and Linux. It checks a real loopback startup, test login, key rotation, backup recovery, JS reports, a fresh frontend build and Chromium preview. This workflow covers Studio only. It requires GitHub Actions and permission to commit workflow files.
- Stop the gateway before local maintenance. In Manage-Workspace.cmd choose 5 to save a history snapshot, or 6 to restore a trusted snapshot into an empty location. Keep backups private on storage that supports hard links. They contain incident metadata and local identifiers, are unencrypted and are not included in the release. Keep the original workspace settings separately in secure storage. Pending and in-flight alerts are omitted to avoid duplicate sends.
- To recover without touching an existing database, set STUDIO_DATA to a fresh local directory in the same shell for management and launch. Restore each workspace from its original backups folder. Restart and check incident counts before switching over. The tool refuses to overwrite existing history. This recovers local SQLite history only. PostgreSQL, API credentials and live services need separate recovery plans.
- The combined JSON export now uses formatVersion 2. It includes numeric history, check statuses and limited incident metadata. No samples, raw payloads, request paths or identity strings are needed. Treat reports as private.
- The Linux test environment ran the suite and Chromium preview locally. Native Windows and hosted GitHub Actions execution remain unverified.

## Workspace management

Run all checks, then return to Overview to see progress, coverage gaps and the last review. Export includes a session summary alongside the latest monitoring snapshot. These have separate timestamps and can cover different windows. Signing out or reloading clears review results. Use Integrations to check traffic freshness, identity gaps, scheduled jobs and delivery issues.

With the gateway stopped, use Manage-Workspace.cmd or run manage.py in the hosted environment. Check database access without printing rows, enable or disable analysis on an existing live workspace, or replace all keys for one role. Save the displayed key privately. Restart the gateway for changes to take effect. This is a local administrator tool. Restrict access to your project directory. If using a mounted container secret, replace the secret through the host and recreate the container.


Open Check-Setup.cmd for offline diagnostics. Start-Workspaces.cmd creates the environment, installs missing pinned packages and opens the browser after startup. The first install needs internet. If 8787 is busy, use the printed address. A NEW status means setup is still needed. Diagnostics do not test live connectivity or print configuration values.

Open Preview.html for an offline walkthrough using synthetic data. Select **Run all checks**, expand a finding and export the summary. This preview cannot access your service.

## Start a real review

1. Run the patched backend with the team's normal migrations and authentication. Its source must have traffic and stored actor IDs for meaningful BOLA results. The companion dashboard runs separately.
2. Launch Start-Workspaces.cmd with Python 3.12 or follow HOSTING.md. Choose PostgreSQL and enable manual reviews. Use the dedicated reader for existing rows or the limited importer for same-host SDK capture (see HOSTING.md). Configure an HTTPS API origin and analysis key for that same dataset. The API may write audit decisions. Keep all credentials local.
3. Sign in as analyst. Select a time range and run all checks. Review coverage before interpreting findings. Shorten the interval if a window exceeds 5,000 requests. Unknown clients and missing policy configuration require follow-up. Never infer an ownership violation from an access pattern alone.
4. Optional sanitized samples enable three additional checks. No automatic enforcement. The local single-user monitor below works independently of the upstream application and does not run the full live review.

## Release verification

See [the Batch 1 evidence](../docs/BATCH1.md). Rebuild this UI with Node 24 by running npm ci, npm run lint, npm test and npm run build inside studio/ui. Run python build_preview.py inside studio afterward. The standalone HTML uses synthetic fixtures.

## Suggested staging work

| Priority | Owner | Dependency | Done when |
|---|---|---|---|
| P0 | Prityush | Repository write access or a fork | Rebase staged work against current master and pass full CI on a clean database |
| P0 | Ishika | Patched staging backend | Compare known actor and missing actor cases with stored logs and verify policy coverage in advisory mode |
| P1 | Sanya | Staging identities and sample fixtures | Confirm viewer restrictions, all optional classifiers and sanitized exports on Windows |
| P1 | Prityush | All above | Validate TLS, backups and restore, notification delivery and rollback before limited private use |


# APISentry Studio · Local monitoring

## 1. Run now
Extract the ZIP. With Python 3.10+ on Windows, double-click Start-Studio.cmd. On macOS or Linux run python3 studio.py. This local simulation needs no pip packages, GitHub login or database. The browser opens on a random loopback port. Keep the terminal running. Ctrl+C stops the process. No public hosting is configured.

Studio is a companion to the team's existing FastAPI project. It reads already recorded traffic, never probes an endpoint and never modifies policies. It has its own dashboard and storage.

## 2. Pick one real source

### Existing APISentry PostgreSQL
Install the optional driver in your Python environment with python -m pip install -r requirements-live.txt, then run Monitor-Postgres.cmd or python studio.py --live --project Personal. Enter the read-only PostgreSQL connection string in the hidden prompt, or supply APISENTRY_READ_DSN through a process secret manager. Do not paste credentials in source files. Use a SELECT-only account and validated TLS for remote hosts. Do not run this on an untrusted shared machine.

Requires the master traffic schema with public.api_traffic_logs including id, timestamp, method, path, client_ip, status_code, response_time_ms, actor_id, request_id and user_agent. The reader uses a read-only transaction and a bounded query. It does not migrate the source. Use a separate project slug for each data source. A slug selects local history and does not filter a shared table by tenant.

### A different local FastAPI app
Copy studio_capture.py beside your app module. Add these lines before startup, after creating the FastAPI app:

    from studio_capture import StudioCapture
    app.add_middleware(StudioCapture, project="Personal")

Run that app normally. Start Monitor-FastAPI.cmd or python studio.py --capture --project Personal as the same operating system user. Use an identical project name. The adapter stores route templates and pseudonymous ID values for parameters ending in id. Unmatched routes collapse to /unmatched. It expects only trusted authentication code to set request.state.actor_id. Anonymous requests will not trigger object-access findings. Client grouping uses the ASGI peer address, so check proxy configuration first. Do not install both collectors on the same application unless you want two separate views.

No request bodies, headers or query values are collected by this adapter. Buffered writes are best effort. Abrupt shutdown or disk errors can lose events. The dropped count is updated after a successful write. The local queue has 4,096 slots. Standalone capture rows older than one hour are pruned during writes and capture scans. Existing PostgreSQL paths can contain names or other identifying strings even after normalization. Protect local files.

## 3. Triage
A scan runs at startup and approximately every 60 seconds while the Python process runs, including when the tab closes. Each scan reads the latest 15 minutes, capped at 10,000 events. The UI polls the local snapshot every five seconds. Manual scans are rate limited. Use Inspect to view context, acknowledge, resolve or reopen. Unresolved incidents include acknowledged ones. A resolved pattern stays resolved while observed continuously and reopens after an observation gap longer than 15 minutes. A monitor outage also creates such a gap.

Alerts on highlights new high-priority incidents in the open tab. No email, SMS, desktop notification or automatic blocking. Export summary omits subject references and routes. The page shows at most 500 incidents and the latest 100 state changes. The SQLite history in the user's .apisentry-studio folder retains at most 120 scans within 30 days, state transitions for 30 days and unresolved incidents until resolved. Resolved items are pruned 30 days after last observation. Files and session links are private. Local session links expire when Studio stops. This is a single-user loopback application. Do not expose it through a proxy.

## 4. Rule definitions
- Object access flags three distinct numeric or UUID terminal objects on successful GETs for one stored actor and route. The capture adapter also pseudonymizes non-numeric ID parameters. A match does not establish an authorization violation.
- Access denials flag eight 401/403 responses per client and route.
- Request bursts flag 120 requests per client and route within one aligned minute of the scan.
- Server errors require five 5xx responses and at least 5% error rate on one route.
- Slow responses require 20 samples and p95 of at least 1,000 ms on one route.

These are starting thresholds. Calibrate against ordinary workloads. Route normalization can combine parent resources. NAT, service accounts and bulk clients can produce false positives. This worker does not rerun the existing React dashboard's classifiers, mitigation endpoint or ML models.

## 5. Verify
Run python -m unittest -v in this folder. The FastAPI capture test requires fastapi and httpx. All other Studio tests use the standard library. The separate one-click patch includes its own tests and installation instructions.

Validated with Python 3.12 on Linux, a disposable PostgreSQL 16.2 server and synthetic traffic through the project's request middleware and BOLA service. Chromium exercises included offline and local modes, narrow screens, history and incident updates. Windows launchers, actual deployment credentials, production traffic, uptime and full repository CI remain unverified.

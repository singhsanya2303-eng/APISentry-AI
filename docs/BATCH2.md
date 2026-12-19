# APISentry 1.6 • Private evaluation • 13 December 2026

## Start with a disposable workspace

1. Use Python 3.12 on one trusted host. Follow [Batch 1](BATCH1.md) for dependencies and [Studio setup](../studio/README.md) for the gateway. Use a separate migrated PostgreSQL database per workspace. Never share an SDK project, OS profile with an untrusted user, or backend database between tenants.
2. Install [the SDK](../studio/SDK.md) from the studio directory into your sample app environment. After creating the FastAPI app and before serving requests, call the following code.

       import studio_capture
       studio_capture.install(app, project="Orders")

   Within an authenticated route, after the application's own authorization check, call the following function with the verified principal and actual boolean decision. The app must still enforce that decision.

       studio_capture.record_access(request, actor_id=current_user.id, allowed=allowed)

3. Start the app and send one synthetic request. Stop the Studio gateway and run python configure.py in studio using its environment. Select PostgreSQL and SDK import, then enter Orders exactly. Supply the dedicated psycopg connection privately. Grant schema USAGE, traffic table SELECT and INSERT, and sequence USAGE only. Ordinary PostgreSQL workspaces remain read-only. Enable the HTTPS analysis API only when it reads this same database. Distinct URLs cannot establish database identity by themselves.
4. Start Start-Workspaces.cmd under the same OS account. Use the analyst key. Check Integrations → Workspace health. Monitoring starts automatically. Scan now refreshes local checks. Run all checks also syncs SDK data first and starts compatible API checks when configured. Sample checks stay skipped until their inputs are provided. Export records coverage. Never interpret a skipped check as a clean result.

## Traffic contract and limits

- One instrumented source per app. Do not also log that app through a second middleware into this database. The SDK records completion time as epoch seconds. The bridge converts to UTC timestamptz. The dashboard uses a 15-minute window ending at the scan boundary, excluding that boundary. A just-completed request can appear on the next scan.
- Method, templated route with pseudonymous object IDs, pseudonymous peer and optional actor, status and elapsed ms travel to api_traffic_logs. No raw request headers, payloads or query values are forwarded. Static route names remain visible. Pseudonyms are linkable. Client values are opaque strings, unsuitable for geolocation or IP enforcement. The SDK-only source marker occupies user_agent and can include allowed or denied. Only SDK mode interprets that marker with a matching SDK request ID. This is application evidence, never proof of ownership.
- A local spool binds to its first workspace and database fingerprint. Changing target requires a fresh project and workspace. Keep the file private. Binding prevents accidental reuse and cannot protect against an administrator editing the database. One gateway worker is supported. The SDK and gateway share local storage, so a separate Docker filesystem will not discover a host spool.
- SQLite assigns a stable random delivery ID. PostgreSQL serializes bridge writes with a transaction lock and checks request_id before insert. Acknowledgement follows commit. This handles bridge replay while records exist. It cannot deduplicate separate SDK installations or other writers.
- Scan interval 60 seconds, up to 1,000 oldest pending rows per scan. Monitor limit 10,000 rows. Local capture queue 4,096. SDK cleanup prunes rows older than one hour during new writes. Unsent rows deleted after bridge setup increment the loss counter. Process crashes can lose queued events. Plan retention separately for PostgreSQL. High-volume delivery and extended outages remain unverified.
- Local rules run every scan. Configured trend and clustering jobs run on eligible recent snapshots at roughly 15-minute intervals. Full review remains analyst-triggered and may write audit records. Missing policy, actor, model or samples limits conclusions. No automated enforcement is enabled.

## Recovery

Missing → check the exact project, OS account and app startup. Mismatch → create a fresh project, never clear the existing binding. Retrying → check spool access, database availability, migrations and insert privileges. Backlog → allow subsequent scans to drain and inspect losses. No recent event → check clock and send a known request. For a disconnected API, local monitoring continues. Verify the matching origin and credentials before retrying. Keep the previous history until the replacement is verified.

## Evidence and reproduction

Use the cumulative source directly or apply the cumulative patch once to b556ab7. The two downloads contain the same changes. Do not apply this patch on top of 1.5.

    python scripts/install_classifier.py /path/to/HTTP-Classifier.zip
    python scripts/check_frozen.py
    python scripts/verify_source.py --strict
    python scripts/verify_postgres.py --browser

The installer accepts Windows ZIP separators and installs six upstream digest-pinned files plus examples.json pinned from the supplied archive in a fresh checkout. Use only the trusted original archive. No private classifier files are distributed. For strict research provenance place the original HttpParamsDataset-master.zip in research/datasets/raw locally. The original SHA256 must match metadata. Follow BATCH1.md for PostgreSQL binaries, frontend build, Playwright and environment requirements. Run the separate PostgreSQL command even if strict research stops early.

| Check | Observed on synthetic or local fixtures |
| --- | --- |
| Frozen classifier | 6 of 6 digests matched before loading |
| Backend | 1,570 passed plus 12 isolated PostgreSQL persistence tests |
| Research | 156 passed, 1 failed. test_model_metadata_compatibility could not open the separate raw dataset ZIP |
| UI and Studio | 71 main frontend, 50 Studio Python and 24 Studio JavaScript passed |
| Database | Fresh upgrade and populated upgrade, downgrade and re-upgrade preserved baseline rows and indexes |
| scripts/verify_bridge.py | Single request, replay after lost acknowledgement, one hosted and BOLA event, zero in other database. Checked trusted decision, UTC, missing spool recovery, database outage retry, unsent loss counting and rebinding refusal |
| scripts/verify_browser.py | Local TLS, SDK sync on Run all checks, seven checks finished, three missing inputs and two coverage gaps. Combined export and compiled frontend checked |

Batch 1 strict release sign-off remains blocked. GitHub refused feature branch creation with HTTP 403. No public deployment or production database was used. Browser checks used Linux Chromium and a synthetic admin database fixture. Windows startup, restricted-role grants, real deployments, model accuracy and sustained load remain unverified.

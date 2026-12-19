# Beta 5 • Internal review only

No public deployment. Use synthetic data and fresh test profiles. Review the two release checklists in BETA25.md and DISTRIBUTION28.md before enabling any optional integration.

## Verify the local candidate

Use Python 3.12, the backend and Studio test environments, Node 24, OpenSSL and a Playwright Chromium browser. Run these commands from the checkout root.

```sh
python studio/verify.py --ui
python studio/verify_release.py
python studio/browser_smoke.py
python studio/verify_first_scan.py
python studio/verify_notifications.py
python scripts/verify_postgres.py --sdk-staging --remote --restore-drill
```

The final command also needs the PostgreSQL 16 toolchain, Caddy and cryptography. The Docker check is separate. On a Docker host run python studio/verify_release.py --docker. It creates disposable simulation volumes, takes a checked backup, restores to a different volume and verifies the earlier scan after a TLS restart. This does not validate recovery of an external database.

## Private relay lab

Follow REMOTE27.md. Keep LAB_DIR outside the checkout. Supply workspaces.json, receivers.json and a localhost lab.crt and lab.key readable by UID 10001. Use distinct keys for ingest and dashboard. Assign one capture project to each dedicated lab database. Do not point a service at production. The following checks do not start the stack.

```sh
python studio/lab_check.py "$LAB_DIR"
docker compose -f studio/compose.lab.yaml config --quiet
```

After those checks, an authorized operator can run docker compose -p apisentry-lab -f studio/compose.lab.yaml up --build in a private environment. The receiver listens at https://localhost:18443 and the dashboard at https://localhost:19443. Do not combine this file with the public proxy. Validate the local certificate, database grants and tenant counts. Stop with the matching down command. Retain the volumes for recovery. Changing configuration requires a restart. A reduced send batch retries after 429 responses. The SDK expiry limit still applies.

The optional push_receiver.build function accepts a protected database path, workspace signing keys and an injected provider. Only a trusted host may register consent through PushAdapter. Bind behind TLS with proxy headers disabled. Signed webhook processing does not prove a device received a notification. There is no enabled provider or native background registration in this APK.

## Pilot

Check an existing private log with python studio/pilot_watch.py DAY.jsonl. RECENT means the last valid sample is less than 120 seconds old. Only PASS proves the full validator accepted a bound log. STALE requires investigation. Preserve failed attempts. Never merge logs. For a fresh attempt use Pilot-24h.cmd on Windows or python studio/pilot_watch.py --start NEW.jsonl. Windows requests idle sleep prevention during the run. Closing the lid, shutting down or suspending the runtime can still interrupt it.

## Device and reporting

Use a clean Android profile. A different disposable signer cannot upgrade an earlier installed beta. Preserve existing data. Compare the SHA-256 and signing certificate to the private kit. With Android build tools and one authorized USB phone, python mobile/device_check.py CANDIDATE.apk --pin CERTIFICATE_SHA256 checks the installed base APK without installing, deleting or reading app data. It cannot prove a real user completed the tasks in mobile/ACCEPTANCE22.md.

Open History, Daily reports, Save CSV for UTC peak counts. Blank cells mean missing values. JSON remains available under Export. Print adds source and scan context. Incident explanations follow the six monitor rules and run on-device. No third-party language model receives the events. Preserve the distinction between observed patterns, verified authorization and independent review.

## Classifier evidence

Use python scripts/replay_frozen.py PRIVATE_ROOT with the trusted local research tree. The script verifies six frozen hashes and the dataset before loading the model. It checks exact string overlap and reports only aggregate results. This is the existing HTTP parameter dataset, not an independent test of API authorization. Rule quality is measured separately by python studio/quality.py.

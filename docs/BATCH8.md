# APISentry • Batch 8 observation in progress
13 December 2026 · Local synthetic evaluation only

The incoming Batch 8 archive contained a short pilot and a tracker. Its RC2 tree ID matches local 3c1918f. The supplied run had one sample. This package adds a durable aggregate log, a validator, a Windows launcher and a separate prior-version rollback rehearsal.

| Check | Evidence | Decision |
|---|---|---|
| 8.1 Example application | FastAPI order handler, 100 responses, 5 deliberate 503s, 100 captures, 5 errors, 1 finding, zero reported drops. Independent short restore 1.44 ms. | Verified for controlled counts |
| 8.2 Observation and rollback | Full-day run started. RC2 to RC1 and back on isolated Caddy TLS and PostgreSQL. Restored history and read the third record. | Await complete uninterrupted log |
| 8.3 Release decision | 73 Studio Python tests and 37 JavaScript tests passed. Native Windows, hosted Linux and Docker execution for the candidate remain unverified. | Hold |

## Observation rules

Run studio/Pilot-24h.cmd on Windows or from studio with a Python 3.12 virtual environment run the commands below. The Windows helper is provided for fallback and has not been run on native Windows. Keep the machine awake. Use a new output filename per run. Never join partial logs. No live settings or customer data are required.

```sh
python -m pip install -r requirements-test.txt
python pilot.py --day --output pilot-day.jsonl
python pilot_report.py pilot-day.jsonl
```

The fixture compares the rolling 15-minute scan with the handler's own response log. Initial burst 100, then one request per minute for 1,440 minutes. Require 1,441 samples, 1,540 total requests, at least 86,400 elapsed seconds, no gap of 120 seconds or more, zero reported loss, matching counts and a verified restore. A short run or incomplete log returns status 2 from the validator. Window counts overlap and must not be summed. Flagged windows are not distinct notifications. This process samples a synthetic application and does not measure continuous production availability.

## Recovery rehearsal

With Caddy 2 and OpenSSL on PATH, backend requirements installed and PG_BIN pointing to PostgreSQL 16 tools, set STUDIO_RC1_ZIP to the original APISentry-2.0-RC1.zip if commit 5eb7f85 is unavailable. The script verifies the archive digest before loading the selected runtime files. From the repository root run

```sh
python scripts/verify_postgres.py --staging --rollback
```

Stop writers, preserve original storage, make an offline snapshot and restore it to a fresh directory. Confirm source and workspace identity. Pending and in-flight notifications are excluded. Reconcile uncertain deliveries before resuming. Start the previous runtime against the restored copy. Require a newer successful cutoff, preserved history and the new PostgreSQL record. Stop the prior runtime and check the candidate against its original history. Leave the original volume intact on failure.

The first attempt could not distinguish two scans in the same integer second. The rehearsal now waits for a distinct cutoff, including the wait in the measured interval. The successful Git-based run measured 1.81 ms for the history copy, 1.619 s from first observed 502 to verified recovery, and 1.789 s from last good response to verified recovery. These are local observations, not production outage estimates.

## Hold points

The original research dataset checksum is outstanding. No GitHub merge, public deployment, live recipients or external customer traffic. Use the earlier Batch 7 notes for remaining host and container checks. Do not begin Android work until the pilot and release checks are verified.

Second rehearsal using the checksum-verified RC1 ZIP passed. History copy 1.43 ms, first 502 to verified recovery 1.431 s, last good to verified recovery 1.650 s.

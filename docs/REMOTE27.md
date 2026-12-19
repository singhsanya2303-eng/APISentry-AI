# B27 • Private SDK relay

Opt-in experiment for synthetic workspaces. Leave it off for same-machine capture. The SDK still has a memory queue before SQLite commits. After that commit the sender keeps the event in the existing local spool until matching acknowledgement or SDK expiry. The server commits a receipt and event together before acknowledging. The hosted Bridge assigns its own delivery ID and drains this separate spool to PostgreSQL.

## Rehearse without real secrets

Use Python 3.12, the backend and Studio test dependencies, OpenSSL, Caddy, cryptography and a disposable PostgreSQL toolchain as in the staging workflow. Run from the source root.

```sh
(cd studio && python -m unittest test_remote)
python scripts/verify_postgres.py --sdk-staging --remote --restore-drill
```

The second command starts an isolated temporary server, uses a fresh certificate and a synthetic authenticated order request, then checks both workspaces after a database and service restart. It does not need workspace credentials.

## Configuration for a private lab

1. Give each synthetic source its own SDK project on the sender, its own fresh server capture_project, separate hosted workspace and database. Use the same OS home for the receiver and hosted service. Never share a spool with another source, another destination or direct SDK writes. Protect the home directory. Install studio/requirements-hosted.txt on each host. Run commands from studio.
2. Generate a separate random channel with secrets.token_hex(16) and a random ingest token with secrets.token_hex(32) in a private provisioning process. Store only the lowercase SHA-256 hex of the token's ASCII bytes on the receiver. Keep credentials out of command arguments, logs and Git. Inject APISENTRY_RECEIVERS as a JSON array from protected settings. Each entry takes project, channel, sha256 and optional budget, capacity, trust. Default trust is false, dropping both actor and policy. Enable only for a controlled backend that verifies its own principals and decisions. A compromised trusted sender could fabricate either.
3. Start the receiver first. For loopback TLS use the following with a private lab certificate whose SAN matches the sender origin. Use one worker and disable forwarded headers. For multi-host experiments require a private network, an approved endpoint, upstream connection and request limits and an operator review first.

```sh
python -m uvicorn remote_collector:configured --factory --host 127.0.0.1 --port 8443 --ssl-certfile lab.crt --ssl-keyfile lab.key --no-proxy-headers --no-access-log --limit-concurrency 32
```

4. Start hosted Studio with the server project bound to the intended database. On the SDK machine inject APISENTRY_PROJECT, APISENTRY_ORIGIN (HTTPS origin only), APISENTRY_CHANNEL, APISENTRY_TOKEN and optionally APISENTRY_CA (trusted CA file). Run python remote_collector.py alongside the SDK. Treat the origin string and channel as permanent. Revoke by removing the receiver entry and restarting. To rotate replace the token hash, restart and update the sender secret without changing the channel.
5. Check sender sent, pending and lost counters and server pending independently. Sender acknowledgement confirms SQLite receipt only. Check one unique event in the correct PostgreSQL workspace before increasing load. Stop on any cross-workspace event, increasing lost counter or repeated delivery pause.

## Capacity and recovery

Up to 100 events or 128 KiB per POST. Default budget is 3,000 accepted rows including retries per UTC minute per channel. The default pending cap is 10,000 rows. Rate or capacity pressure rejects the transaction with 429. Replays with changed content return 409. Network failures and wrong acknowledgements retain unsent rows. The sender backs off up to 60 seconds. Inspect clock drift, credentials, CA, capacity and unsupported routes or methods on repeated failures. Do not reset target bindings to force delivery.

Only allowlisted SDK route segments and pseudonymous identifiers are expected. Sender and receiver reject events over one hour old or over ten seconds in the future. Invalid rows can stall a batch. The SDK removes old rows during writes, so outages nearing one hour risk data loss. Server receipt and sent-row cleanup runs on subsequent successful ingestion. Unsent server rows stay queued. Protect and purge inactive stores separately. Back up receiver database and receipts together with hosted state. Reconcile any restored IDs before replay. No exactly-once guarantee across a lost receipt store, long outages or clock changes. A local concurrency fixture does not establish internet capacity.

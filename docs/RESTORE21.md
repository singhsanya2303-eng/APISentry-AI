# Offline recovery rehearsal

Use the isolated Linux staging setup described in BATCH15.md. Install cryptography==51.0.1 in the test environment. Run the command below from the repository root.

```sh
python scripts/verify_postgres.py --sdk-staging --restore-drill
```

Only the newly created synthetic PostgreSQL 16 cluster is stopped. The service and test producer have exited. The drill takes a cold physical copy, including Studio history and collector SQLite files. It encrypts the small archive in memory with AES-GCM and a new disposable key. It checks wrong-key, altered archive, low-space preflight and refusal to overwrite. The low-space test supplies zero available bytes to the preflight. It does not fill a real disk. Fresh files and directories are owner-only. The trial restores into new storage, checks SQLite integrity and restarts PostgreSQL and Studio. It verifies one accepted request after replay, an empty peer workspace, zero backlog, retained history and viewer key rotation.

Pending and sending synthetic deliveries are held as uncertain with blank bodies. Before any operational retry, compare event IDs and channel receipts with the receiver. Do not automatically resend an uncertain delivery. The trial sends no external alerts.

The test archive and key are ephemeral. This helper does not accept user archives. It does not encrypt standard Studio snapshots. The 256 MiB fixture cap, in-memory archive and disposable key make this a test only. Production recovery needs a protected key store, encrypted durable copies, a compatible PostgreSQL version, configuration recovery and a volume-level rehearsal. Preserve original storage until verification. Automated retention tests cover old history, resolved incidents, model results and completed notifications. Existing downloads and external copies require separate expiration controls.

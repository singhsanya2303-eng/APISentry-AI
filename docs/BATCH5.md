# APISentry 1.9 • Workspace privacy and recovery

13 December 2026 • Batch 5 • Local release based on b359eb9

## Integration

Choose one path. Keep settings, traffic, history and the separate private model archive out of Git.

- For a new installation use the cumulative source ZIP in a fresh directory.
- For an existing 1.8 integration apply only APISentry-1.8-to-1.9.patch. The exact starting tree is the 1.8 release, even when a different local commit ID was generated. Preserve any newer Copilot edits and reconcile conflicts on a separate branch.
- For the original master b556ab7 use the cumulative patch instead. Never stack both patches.

Before upgrading, stop the gateway and collectors. Keep an offline copy of the original settings and history on private storage. Install the new 1.9 SDK wheel in each monitored app and update Studio together. Preserve project names, database mappings and the original workspace folders. Run the role and recovery checks in a separate test environment before connecting any real accounts.

## 5.1 • Who can see and change what

| Action | Viewer | Analyst |
|---|---|---|
| Workspace snapshot, history, report export | Own workspace | Own workspace |
| Change incident state, trigger scan, request model review | Refused | Own workspace when configured |
| Manage keys and restore snapshots | Offline host administration only | Offline host administration only |

The gateway uses the authenticated key to select history. Duplicate key headers are refused. Existing history is checked against its recorded workspace, source mode and PostgreSQL fingerprint. A backup cannot serve as the live history directly. Names must remain stable. Older histories without a workspace binding acquire it on first opening, so verify their filenames before upgrading. Distinct host aliases can still point to one physical database. The operator must maintain separate databases and matching analysis API origins.

Browser sign-out clears the active session. Calls started under a prior session cannot deliver their results to the new session. Reports still include incident references, aggregate counts and timestamps. Keep them private. Downloaded reports cannot be recalled by key rotation.

## 5.2 • Stored data and retention

- SDK and Studio use keyed labels for nonstandard static route segments. Common words such as orders and accounts stay readable. Numeric and UUID resource identifiers are normalized in Studio. Legacy Studio inventory, daily route keys, scan results and incident routes migrate on opening. Route grouping and incident references for custom endpoints may change. Existing PostgreSQL rows, older SDK queues, backups and previous exports are not rewritten.
- History retains up to 120 successful scans within 30 days. Daily summaries cover 30 UTC dates, inventory and state changes about 30 days, model results and completed delivery history about seven days. Cleanup runs on successful scans. Offline stores require separate lifecycle management. Unresolved incidents remain until resolved. Resolved incidents expire 30 days after last observation.
- Backup and restore reject source mismatches, existing target files and leftover database journals. Pending and in-flight sends are removed. Completed delivery bodies are cleared. SQLite copies retain the workspace salt and incident metadata. Backups are unencrypted. Linux tests verified owner-only 0600 files. Windows ACLs, older backup removal, secure erasure and disk encryption remain operator responsibilities.

## 5.3 • Key rotation and rehearsal

Use Manage-Workspace.cmd with the gateway stopped. Option 3 replaces every key for one selected role. Store the new value privately, restart the gateway, then verify the replacement and the refusal of the old key. An already-running process retains its in-memory configuration until restart. Use option 5 to back up history and option 6 with fresh storage to restore. Preserve the exact workspace slug and database. History restore does not recover database traffic, SDK storage or credentials.

## Verification evidence

- studio/test_privacy.py tested two roles across two workspaces, all ten review operations, scan and incident permissions, key replacement, role continuity, wrong-history refusal, legacy redaction, retention and backup permissions.
- scripts/verify_bridge.py restored a PostgreSQL-backed workspace into fresh local storage. Incident count, incident details and history matched. The prior analyst key returned 401. The other workspace stayed separate. Dispatch made zero calls for the queued backup alerts.
- scripts/verify_browser.py signed out an analyst and signed in a different workspace viewer in the same Chromium tab. The second exported report had no prior review, incidents or history. The SDK probe route was pseudonymous in PostgreSQL. No actual customer data was used.
- 67 Studio Python and 29 JavaScript tests passed. UI lint and build passed. The isolated PostgreSQL suite passed 12 persistence tests. Browser checks covered seven standard operations and three optional model calls. The complete backend and research suites were not rerun. The original dataset checksum blocker remains.

Run python verify.py --ui from studio with its test environment. Follow BATCH1.md and BATCH3.md for browser prerequisites and model verification, then run python scripts/verify_postgres.py --browser from the repository root. No public deployment or remote Git write was performed.

# Private beta decision • HOLD

Internal testing only. The owner has not signed off. No deployment, production capture or public distribution is authorized. Release support is assigned to the project owner until a named backup operator accepts responsibility. Record reports privately using the build hash, device and OS version, time, impact and redacted reproduction steps. Do not attach keys, raw requests or unredacted logs.

## Evidence

Run python studio/beta_gate.py CANDIDATE.apk SOURCE.zip DAY.jsonl review.json from the exact candidate checkout. The review file in the kit starts with empty attestations. Retain the original; create a new copy for each candidate. Fill a check only after independent verification with a durable private evidence reference. An empty critical issue list requires explicit triage. The tool trusts the reviewer's assertions, checks candidate hashes and validates the pilot log locally. Exit 2 means hold. Exit 0 only permits human review. The tool cannot prove the tester's identity or authorize deployment.

## Known limitations

The beta APK is signed by a disposable rehearsal certificate. It cannot update an earlier differently signed beta. Background provider delivery is excluded. Mobile OS behavior, external deployment, owner key custody, a completed full-day run and independent reviews remain open. Synthetic model performance is not live validation. Unencrypted standard snapshots and exported files require protected storage. See MODEL19.md, LOAD22.md, RESTORE21.md, PILOT24.md and mobile/ACCEPTANCE22.md.

## Incident and rollback procedure

Pause further installs on isolation failures, lost data, repeated alerts or unavailable sign-in. Stop writers and preserve the failing state in protected storage. Revoke affected credentials. Restore the last verified compatible database, history and collector copies to isolated storage. Reconcile uncertain event IDs with receivers before resuming. Verify correct tenant counts and denial of the old key. For Android use an owner-signed forward fix with a higher version code, or test the earlier release on a clean profile. Never discard the only local copy to force a downgrade. Resume only after a documented retest and owner approval.

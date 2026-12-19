# Public distribution • HOLD

Internal synthetic testing only. No release channel or public support contact has been approved. Beta 4 uses a disposable signing identity. A real release needs a new owner-controlled build, device tests and a new evidence set. The relay and background push are excluded by default.

## Candidate review

Run from the exact reviewed source. Use a private evidence directory outside version control. Replace the paths below with the reviewed candidate and a real, completed day log. The first invocation creates a blank checklist without overwriting a prior file. Exit 2 indicates a hold. Omit --init for subsequent checks.

```sh
python studio/public_gate.py candidate.apk source.zip day.jsonl private/review.json --init
python studio/public_gate.py candidate.apk source.zip day.jsonl private/review.json
```

- Assign an owner alias. Leave critical_issues unknown until triage is complete. Only an explicitly empty list passes. Include the exact APK and source archive hashes and the pilot for the reviewed build.
- For each item attach a nonempty private PDF, TXT, JSON or MD beside the review. Use a simple filename, lowercase sha256, reviewer alias and passed set to true only after acceptance. Independent reviewers must differ from the owner. Record original artifact hashes in all reports and verify them manually. The checker detects file changes but cannot authenticate the reviewers or judge report quality.
- Include all private beta checks in BETA25.md. Verify current store requirements in the target developer account before signoff. Record actual package ID, signing certificate, bundle hash, version progression, device support, SDK level, permissions, rating, audience, test access, screenshots, disclosures, privacy and support URLs, deletion process and store validation result. A review of an APK alone cannot establish store acceptance.
- If enabling remote_collectors add remote_capacity_review and remote_isolation_review. If enabling background_push add native_push_delivery. Follow REMOTE27.md and PUSH26.md. Verify locked-device delivery, permission denial, logout and revocation with a real test provider before promising it.

## Privacy notice draft for owner review

APISentry helps operators review API activity. Offline demo data is synthetic. Connected mode contacts the HTTPS Studio selected by the tester with a workspace credential. Operators can view summaries, findings and history according to role. The SDK records time, method, normalized route, pseudonymous identifiers, status, latency and optionally an application authorization decision. These values may still identify activity. This SDK path excludes request bodies, cookies, raw query strings and authorization headers from event records. Other data sources require their own review.

The optional relay sends these records to a configured receiver, which stores a queue and receipts before PostgreSQL import. See REMOTE27.md for cleanup limits. Operators must set and verify retention for database records, history, alerts, backups and inactive queues before use. User exports can survive sign-out. Keep them private and remove them separately. Android alerts are optional and foreground-only for this candidate. The operator must disclose any enabled destinations and processing partners.

Before publication identify the responsible operator, supported regions, purposes, applicable retention periods and a monitored contact. Exercise an access and deletion request using a test identity, remove retained copies under the approved policy, verify the next restore does not resurrect deleted data and document any mandated exceptions. Replace this draft with the approved notice.

## Support and controlled rollout

The owner handles intake and nominates a backup before opening access. Use a private support channel. Collect build digest, OS, approximate UTC time, symptoms and sanitized reproduction steps. Reject credentials, raw traffic and unredacted screenshots. Assign an incident ID and record acknowledgement, impact, containment, fix and retest. Immediately pause expansion on suspected leakage, data loss, unexpected access or a critical regression. Follow BETA25.md for recovery. Check both workspaces and revoke compromised credentials before resuming.

Start at stage_percent 0 with completed_stages empty. A human may consider 1%, 5%, 20%, 50% and 100% in order. After each actual stage, append an evidence item with percent, hours, users, critical, data_loss and isolation_errors as integers. Require at least 24 hours, at least one observed user and zero for all three incident fields, plus manual review of crashes, support load and rollback readiness. Failures require containment and a new review. Neither tool deploys, contacts a store or approves expansion.

# Local acceptance record • batches 16–18

## 16 • Access and privacy

Studio checks stored workspace ownership before opening a populated history or preparing a backup. An old unbound database now stops startup. Preserve it offline and verify its provenance before migrating. Use a fresh directory for new captures. Do not attach an unknown file to the workspace named by its filename. Rotation takes effect on restart. Backups remain unencrypted, and downloads survive logout.

Run the hosted privacy, recovery and retention tests via studio/verify.py. The disposable PostgreSQL rehearsal with --sdk-staging checks actual TLS snapshots, rejects the old viewer key after restart, checks the replacement viewer cannot scan, replays one delivery and checks synthetic secret markers in captured service logs. These checks only cover the tested data flows. Independent review and external infrastructure checks remain outstanding.

## 17 • Coverage

Run all checks starts the seven compatible operations. The three optional operations use feature_vectors, features and payloads. Expand the check for retry guidance. Each new run consumes fresh samples. The JSON review and combined reports use an explicit allowlist, omit raw inputs and free-text notes, and separate full results, limited, empty, failed, stopped, pending, skipped and unknown outcomes. Full results can include findings. A completed request alone does not mean a full result. Automated browser checks do not replace a first-time human usability test.

## 18 • Detection evidence

From studio, run python evidence.py to reproduce docs/evidence18.json. The original 33 cases and 15 additions each score one named Studio rule. A miss means that the annotated scenario expected that rule and it did not fire. A false alarm means the reverse. Context such as approval of a bulk export can be absent from the traffic itself. These synthetic examples are deliberately difficult and unbalanced. Do not infer a live error rate, model accuracy or automatic blocking policy from them.

Give docs/review18.csv separately to a reviewer before showing reference outputs. They can inspect the synthetic rows in quality.py and evidence.py if necessary, but those files reveal reference labels. Preserve the ID, rule and context. Enter 1 when the named rule should flag the case or 0 when it should not. Run python evidence.py --labels reviewed.csv to score the supplied labels. The importer rejects duplicates and missing or changed cases. A completed CSV cannot prove reviewer independence. No independent labels have been claimed.

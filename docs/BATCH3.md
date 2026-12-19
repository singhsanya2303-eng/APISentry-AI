# APISentry 1.7 • Batch 3 detection quality

13 December 2026 • Private evaluation on isolated Linux fixtures

## What changed

The Studio gateway verifies an HMAC for each SDK decision in PostgreSQL. It covers delivery ID, UTC timestamp, request fields, pseudonymous identity and decision. A request ID and user-agent string by themselves cannot establish trust. This replaces the unsigned marker described in the historical Batch 2 notes. An invalid or old marker counts as unverified when an actor exists. The spool, app and gateway remain trusted. The signature cannot protect against compromise of the host, tampering before signing, or incorrect policy logic in the app.

The SDK supports direct, shared and admin grants. A denied decision paired with 2xx still triggers review. Verified decisions take precedence over the Studio distinct-object heuristic. The independent backend BOLA window continues to measure patterns and can flag legitimate grants. Inspect the Studio decision counts before interpreting such a candidate. Missing identity remains a coverage gap. No automatic enforcement was enabled.

## Measured outcomes

33 fixed synthetic scenarios. Each scenario has one named target rule and one label. A positive means the fixture describes a situation requiring investigation. TP and TN are correct alert and non-alert decisions. FP is a false alarm and FN a missed case. Precision is TP divided by all alerts. Recall is TP divided by all labeled positives. Undefined ratios are recorded as null.

| Studio rule | Cases | TP | FP | FN | TN | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| Policy mismatch | 6 | 2 | 1 | 1 | 2 | 66.7% | 66.7% |
| Object access | 8 | 1 | 1 | 1 | 5 | 50% | 50% |
| Access denials | 5 | 2 | 1 | 1 | 1 | 66.7% | 66.7% |
| Request burst | 4 | 1 | 1 | 1 | 1 | 50% | 50% |
| Server errors | 5 | 2 | 0 | 1 | 2 | 100% | 66.7% |
| Slow responses | 5 | 1 | 1 | 1 | 2 | 50% | 50% |

Using the same eight object cases with the previous monitor from bb332dd, false alarms fell from four to one. Precision rose from 20% to 50%. Recall stayed at 50%. The remaining false positive was an approved export without recorded permission. The miss lacked an actor. Other misses included a quiet endpoint outage and an unrecorded authorization violation.

These are deliberately small regression examples. Some labels depend on context absent from the event. The metrics do not estimate production accuracy or measure the predictive quality of the three optional models. The next evaluation should use independently labeled holdout data and route-specific service expectations. Keep mitigation advisory.

## Verification evidence

- scripts/verify_bridge.py exercised SDK → SQLite → disposable PostgreSQL → hosted snapshot. A replay produced one event and zero in the other workspace. The real BOLA endpoint counted one in the original window and five after adding direct, shared, admin and missing-actor cases to the denial. Only the policy mismatch fired in Studio.
- scripts/verify_browser.py completed seven browser checks over synthetic traffic including BOLA, login failures, request rate, behavior, bot, trend and mitigation advice. Three checks needed samples. Separate authenticated calls through the same gateway successfully ran clustering, token classification and HTTP payload classification. Integration success does not validate every prediction.
- The exported coverage reasons included unknown clients and absent policy. Mocked HTTP 503 responses were checked separately for all three model routes. The dashboard reports unavailability and avoids leaking service error text.
- 212 selected backend tests passed with 1,370 deselected. The separate PostgreSQL suite passed 12 tests. Studio passed 55 Python and 26 JavaScript tests. The frontend passed 72 JavaScript tests. Shared checks overlap. Both UI builds passed. The wheel source matched studio_capture.py.
- No live traffic, external deployment or production database. This is a local release. The previous research dataset checksum blocker remains. Windows startup, sustained load and production accuracy remain unverified.

## Reproduce

Use the cumulative ZIP or apply the cumulative patch once to b556ab7. Do not apply it to the 1.6 release. Follow BATCH2.md and studio/SDK.md for environment setup. Upgrade the SDK wheel and gateway together. The private model archive stays separate. The browser test now exercises the payload model and needs that archive installed. The offline benchmark runs without it.

    python studio/quality.py
    python scripts/install_classifier.py /path/to/HTTP-Classifier.zip
    python scripts/check_frozen.py
    python scripts/verify_postgres.py --browser

The scenario breakdown is in docs/quality-17.json. Run python verify.py --ui from studio in the test environment. For browser verification, first build frontend with VITE_API_BASE_URL=https://api.example.test and use a disposable PostgreSQL 16 installation as in BATCH1.md.

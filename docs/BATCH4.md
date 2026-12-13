# APISentry 1.8 • Reliability and recovery

13 December 2026 • Local private evaluation • Baseline ffcfa99

**12,000 synthetic requests reached PostgreSQL exactly once in this run.** The last scan evaluated the newest 10,000. Earlier events remained in storage. A full queue can still drop events, and interrupted email delivery can require human review.

## 4.1 • Queue and window boundaries

| Test | Result |
| --- | --- |
| SDK writer held, 4,096 queued | All 4,096 subsequently flushed |
| One additional request during saturation | Request completed, capture discarded, persisted loss counter increased by one |
| Shared review service and BOLA at 5,000 | Both accepted all rows |
| Same services at 5,001 | Shared service returned 422. BOLA raised WindowTooLarge. Neither silently sampled |
| Monitor at 10,000 | All analyzed, no truncation |
| Monitor at 10,001 | 10,000 analyzed, truncation visible |
| Mock backlog of 8,500 | 8,000 acknowledged, 500 reported pending, next scan drained remainder |

The queue test uses a deliberately stopped consumer. Its single loss is separate from the sustained workload. If a review exceeds 5,000 records, shorten the review window. A high-rate 15-minute interval may still exceed the limit at the smallest UI setting. Reducing data volume or paging the detector requires further work.

## 4.2 • Restart behavior

- SDK 1.8 waits up to five seconds on graceful ASGI shutdown and retries writing loss counters after storage recovery even without new events. Abrupt process exit can still discard memory-only work.
- The gateway processes up to eight 1,000-row batches per scan and checks an eight-second budget between batches. A slow individual database call can overrun the budget. A scan reports pending events as of its final batch read. The normal monitoring interval remains 60 seconds.
- Restarted scans preserve the last failure where history storage remains writable. Successful scans separated by more than two minutes record a break. The dashboard and JSON report include the time outside overlapping 15-minute windows over recent history. This estimate excludes time before the first scan and does not quantify capped or missing source events.
- A subprocess exited after the synthetic receiver saved an alert and before local acknowledgement. The webhook retried with the same event key. The deduplicating receiver stored one receipt. Real receivers must honor Idempotency-Key. An interrupted email was marked uncertain after the 120-second lease. SMTP confirmation timeouts after handoff also require manual review. Check provider logs before resending. No real provider was contacted.
- Restart after completing the trend job resumed only the unfinished clustering job. Backups omit queued and in-flight sends. Restoring a backup is distinct from restarting with the existing history.

## 4.3 • Sustained PostgreSQL measurement

Linux, PostgreSQL 16.2, one local SDK and one gateway. The test sent 100 sequential FastAPI requests in each of 120 one-second bursts. It used in-process ASGI transport, SQLite capture and a real disposable PostgreSQL cluster. Scans ran every ten seconds for this experiment. Skipping the 50s and 60s scans created a 30-second gap between scans. At 70s the gateway caught up from 4,000 to 7,000 eligible events.

| Metric | Final measured run |
| --- | ---: |
| Elapsed | 120.44 s |
| Requests / captured / unique PostgreSQL IDs | 12,000 / 12,000 / 12,000 |
| Recorded losses / pending at finish | 0 / 0 |
| In-process request p95 | 0.575 ms |
| Scan duration p95, 10 scans | 274.454 ms |
| Event to first eligible completed database scan p95 | 24.525 s |
| Newest eligible event age at completion p95 | 1.488 s |
| Python process peak RSS | 79.33 MiB |
| Python CPU time | 6.182 s |
| PostgreSQL traffic table and index growth | 5,963,776 bytes |
| Final temporary SQLite files | 2,478,080 bytes |

Visibility measures persistence by scan cutoff, not a guarantee of inclusion in a capped result. CPU and memory exclude the separate PostgreSQL server. Disk growth excludes WAL. Client timings exclude network latency. The p95 uses nearest rank, so with ten scans it equals the slowest scan. This two-minute test cannot establish day-long stability, production throughput or an uptime guarantee.

## Reproduction and release

Use the cumulative ZIP directly or apply the cumulative patch once to b556ab7. Do not apply the cumulative patch over 1.7. Update both Studio and the SDK wheel per studio/SDK.md. Preserve local settings and history. See docs/BATCH1.md for the disposable PostgreSQL environment and docs/BATCH3.md for separate classifier installation.

    python scripts/verify_postgres.py --load
    python scripts/check_frozen.py
    python scripts/verify_postgres.py --browser

Run the load command separately on Linux. It creates a new loopback database and prints LOAD_RESULT plus boundary checks. See docs/load-18.json for raw samples. From studio run python verify.py --ui in the Studio test environment. See studio/test_reliability.py for crash simulations.

Verified 62 Studio Python tests, 28 Studio JavaScript tests, UI lint and build, 12 PostgreSQL persistence tests, migrations, two-workspace SDK replay, seven browser checks and three optional gateway calls. The full backend and research suites were not rerun. The original research dataset checksum remains blocked. No GitHub push, deployment, real mail or live data.

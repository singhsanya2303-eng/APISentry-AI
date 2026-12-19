# Predefined local performance budget

Use one loopback FastAPI producer for 120 seconds. Send 100 requests per second except for 200/s at seconds 40–49 and 50/s at seconds 50–69. Total 12,000. Fail the collector delivery at seconds 50 and 60 to model a transient database outage. Scan every ten seconds. Require all successful requests stored uniquely and processed across windows, no pending or lost events at completion, both failed deliveries observed and a visible truncation warning on the last window.

Local regression limits are 10 ms p95 client time, 2 s p95 scan time and 35 s p95 time to a completed scan including the outage. These are synthetic test budgets. They do not represent the production polling frequency or an SLA. The last 15-minute Studio snapshot must disclose its 10,000-event cap. API reviews reject windows exceeding 5,000 events.

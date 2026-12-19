# Private pilot protocol

Run from studio in an isolated Python 3.12 environment with requirements-test.txt installed. Use a persistent machine, synchronize its clock and keep it awake. Use a new filename outside the project per attempt.

```sh
python pilot.py --day --output /private/location/day.jsonl
python pilot_report.py --bound /private/location/day.jsonl
```

On Windows Pilot-24h.cmd uses a random local output name. The first observation sends 100 synthetic requests, five deliberately failing. Subsequent observations send one each. Validation requires 1,441 samples, 86,400 seconds between first and last samples on both clocks, gaps below 120 seconds, matching window and error counts, no drops and verified history restore. The final record contains a digest of the pilot modules. This identifies code drift, not evidence authenticity. Keep the original log private. Never concatenate logs or extrapolate from a short run.

## Separate user feedback

Ask a new authorized tester to use a synthetic workspace. Record the candidate digest, anonymous tester label, device/API level, time to first result, whether missing coverage was understood, any blocked steps, severity, resolution and retest outcome. Never record access keys, traffic or personal identifiers. No feedback has been collected in the included record. The synthetic day run cannot satisfy the feedback requirement.

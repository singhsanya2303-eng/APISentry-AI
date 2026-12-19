# APISentry Studio 2.0 · Batch 6
13 December 2026 · Local evaluation build

## First request

Extract the full archive. Open studio/Start-Here.cmd on Windows or run `python start_here.py` from studio with Python 3.10+. Choose 1 for local capture. Install the bundled 1.9 SDK wheel in your FastAPI environment using the displayed command. Add the two printed lines after creating the app and restart it under the same OS account. No JSON edit is required. Use a disposable app and a harmless read-only route. Wait until the next minute or press Scan now after five seconds. A fresh project with a single request should show Live and one request. If empty, check the exact project name, account and app restart. Check Integrations for import failures.

Choose 2 for a separately configured team service following [workspace setup](BATCH2.md). Choose 3 for synthetic data. Preview.html is a standalone simulation. Its incident changes do not update a server.

## Reading the dashboard

The monitor counts events in the 15 minutes before the scan cutoff, excluding the cutoff itself. The strip shows local time. Export records UTC bounds in scanWindow and separate review bounds in latestReview.window. Live means a fresh scan found traffic. It does not certify complete ingestion, identity evidence or policy coverage. Check partial results, invalid rows, missing identities and review gaps separately.

Waiting means no successful scan yet. Empty means a fresh scan found zero requests. Stale means older than 150 seconds or over 60 seconds ahead of the browser clock. Check clocks and the monitor. Failed indicates a source or scan issue. Offline indicates loss of dashboard connectivity. Earlier counts may remain visible. Simulation identifies generated events.

Open Incidents, choose Policy mismatch in Related signals and inspect Object access. Return to the policy item and select Resolve. Export from Overview. Reopen the same incident and export again. Resolution records analyst workflow only.

## Reproduced locally

| Evidence | Outcome |
|---|---|
| studio/verify_first_scan.py | Temporary home, scripted launcher inputs, real SDK and FastAPI TestClient, local Chromium dashboard. Empty to Live, one request, no route or private marker in download. |
| studio/browser_smoke.py | Chromium at 1440 × 960 and 390 × 844. Linked signals, resolve, reopen and both exported states passed in simulation. No remote requests. |
| studio/verify.py --ui | 67 Python and 37 JavaScript tests. Includes stale timestamp regression, partial coverage and separate review duration. |
| scripts/verify_postgres.py --browser and scripts/verify_browser.py | 12 persistence tests. SDK replay counted once, second workspace zero. Restore and viewer switch passed. Seven standard checks finished with gaps for missing policy and unknown clients. Three optional calls passed separately. |
| scripts/check_frozen.py | Six local digests matched. Private classifier files excluded from distribution. |

Linux tests used synthetic inputs. Launcher choice and UI were automated. Native Windows, physical phones, usability with a new person, staging, notification delivery and a real pilot remain unverified. The original research dataset checksum is still outstanding. Full backend and research suites were not rerun. No deployment or remote merge is claimed.

## Integration

Use the full source on its own or apply one matching patch on a clean feature branch. The cumulative patch starts at b556ab7. The incremental patch starts at ec7bc86. Run git apply --check first. A checkout at 1.8 needs the 1.8 to 1.9 change before the incremental patch. Do not stack the cumulative and incremental patches.

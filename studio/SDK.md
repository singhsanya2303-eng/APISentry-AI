# APISentry local capture 1.10

Use this collector with a FastAPI application you control. Run the app and local dashboard under the same OS account on the same computer. Use a unique project name per app. No cloud account is required.

## Connect

1. Stop older capture processes before upgrading. Preserve your local history. Remove any old copied studio_capture.py from your application's import path after backing it up, since it can shadow an installed wheel. Upgrade both collector and monitor together. The first use adds a nullable policy column to local capture storage.
2. From the extracted studio folder, with your application's virtual environment active, run the following command.

       python -m pip install ./sdk/apisentry_local_capture-1.10.0-py3-none-any.whl

3. Add the following lines after creating your FastAPI app, before serving requests. Use either this helper or the earlier add_middleware method once.

       import studio_capture
       studio_capture.install(app, project="Personal")

4. Start your app normally. Open Monitor-FastAPI.cmd or run python studio.py --capture --project Personal. Use your application normally. The next scan should show its registered routes. Check the project name and OS account if traffic stays empty.
5. In API routes choose 30-day inventory. In History choose Daily reports. Export saves the aggregate numbers without the route inventory. For optional hosted import see [Batch 2](../docs/BATCH2.md).

## Optional authorization evidence

Only use the application's trusted identity and final authorization decision. Never accept those values from a client header. Keep the application's permission check in place. For example, in a handler with an authenticated principal and a loaded order, use your existing policy evaluator.

    allowed = permissions.can_read_order(principal, order)
    studio_capture.record_access(
        request, actor_id=principal.id, allowed=allowed
    )
    if not allowed:
        raise HTTPException(status_code=403)
    return order

The SDK requires a boolean and an actor identifier. Use one actor per request. A denial takes precedence when multiple decisions are recorded. A denied decision paired with a 2xx response raises a review signal. A correct 403 does not trigger this rule. A 2xx may still contain an error or a redacted response. Inspect your application's behavior before declaring a violation. The SDK does not independently determine ownership, grant permission or block requests.

## Data handling

The capture writer uses a bounded queue. It stores method, registered route shape, pseudonymous ID parameters, pseudonymous client and actor when available, optional decision, timestamp, latency and status. It does not read bodies or query strings. Route templates must not contain private static data. Dropped events and incomplete traffic affect coverage. Stop collectors before moving files. Local SQLite history and backups need private filesystem permissions.

## Rebuild

From the folder containing pyproject.toml use python -m pip wheel --no-deps --wheel-dir ./dist . and install the resulting wheel in a clean environment. The packaged module has no runtime dependencies beyond Python 3.10+. The host application provides FastAPI.

## Hosted evidence in 1.7

Pass basis="shared" or basis="admin" to record_access only when that is the verified reason for an allowed request. The default is "direct". For denial use allowed=False with the default basis. Record the final decision for the route object, after the application checks access. Never derive the basis from a client header or query. Keep the same authenticated principal throughout the request. Multiple calls keep a denial and otherwise use the last grant basis.

Upgrade the gateway and SDK together. Only fresh events written by this bridge carry authenticated markers in PostgreSQL. Unsigned 1.6 rows stay visible with unknown authorization. Back up the local project privately. Losing its salt prevents verification of earlier markers. Historical local scan summaries are not recomputed. See [Batch 3](../docs/BATCH3.md).

## Shutdown and pressure in 1.8

With ASGI lifespan enabled the SDK waits up to five seconds before forwarding shutdown completion. The queue is bounded at 4,096 waiting events. Full queues drop new events without blocking the application. After storage errors the writer retries recording the cumulative loss count while idle. Lost events are not recreated. A process kill can still discard unflushed rows or counters. Check [Batch 4](../docs/BATCH4.md) for observed limits.

## Route privacy in 1.9

Upgrade the SDK and gateway together. Registered route segments outside the small common vocabulary in studio_capture.ROUTE_WORDS receive project-specific aliases. Dynamic object identifiers stay pseudonymous. Studio applies its own workspace key when grouping routes. Custom endpoints can appear with new labels after upgrading. Keep secrets out of URLs and static route names. Review the [migration and retention limits](../docs/BATCH5.md).

## Deterministic capture flush in 1.10

For integration tests and controlled local workflows, call `studio_capture.flush(app)` after an ASGI request and before reading the local capture database. It waits for the writer to commit all queued events ahead of the flush barrier and raises a timeout or storage error instead of silently reporting completion. Call it outside a request handler; ordinary application requests remain non-blocking.

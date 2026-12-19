"""Synthetic in-process ASGI workload. Only invoked in a fresh loopback cluster."""

import asyncio, json, math, os, resource, sqlite3, tempfile, time
from pathlib import Path
from unittest.mock import patch
from contextlib import closing
from datetime import datetime, timezone, timedelta
import psycopg
from sqlalchemy.engine import make_url
from fastapi import FastAPI, Request
from httpx import ASGITransport, AsyncClient
from studio_capture import StudioCapture, install, record_access
from monitor import Monitor, postgres, analyze
from bridge import Bridge


def p95(values):
    return round(sorted(values)[math.ceil(len(values) * 0.95) - 1], 3)


def validate():
    url = make_url(os.environ["DATABASE_URL"])
    if (
        url.host != "127.0.0.1"
        or url.database != "studio_load_trial"
        or url.username != "batch_admin"
        or os.getenv("ENVIRONMENT") != "test"
    ):
        raise SystemExit("Use verify_postgres.py --load")
    return os.environ["DATABASE_URL"].replace("postgresql+psycopg://", "postgresql://")


async def measure(root, dsn, db):
    sample = install(FastAPI(), project="load")

    @sample.get("/items/{item_id}")
    async def get_item(item_id: int, request: Request):
        record_access(request, actor_id="synthetic", allowed=True)
        return {"ok": True}

    bridge = Bridge("load", "load", b"fixture", dsn)
    processed = set()
    outages = []

    def observed(end):
        rows = bridge(end)
        processed.update(r[2] for r in rows[:10000])
        return rows

    engine = Monitor(root / "history.db", observed)

    def size():
        return db.execute(
            "SELECT pg_total_relation_size('public.api_traffic_logs')"
        ).fetchone()[0]

    base = size()
    assert db.execute("SELECT count(*) FROM api_traffic_logs").fetchone()[0] == 0
    latencies = []
    scans = []
    lags = []
    points = []
    visibility = []
    previous = 0
    cpu = time.process_time()
    start = time.monotonic()
    async with AsyncClient(
        transport=ASGITransport(app=sample), base_url="http://fixture.invalid"
    ) as client:

        async def produce():
            for i in range(120):
                await asyncio.sleep(max(0, start + i - time.monotonic()))
                volume = 200 if 40 <= i < 50 else 50 if 50 <= i < 70 else 100
                for j in range(volume):
                    t = time.perf_counter()
                    r = await client.get(f"/items/{len(latencies)}")
                    latencies.append(1000 * (time.perf_counter() - t))
                    assert r.status_code == 200
                layer = sample.middleware_stack
                while not isinstance(layer, StudioCapture):
                    layer = layer.app
                await asyncio.to_thread(layer.items.join)

        async def consume():
            nonlocal previous
            for sec in range(10, 121, 10):
                await asyncio.sleep(max(0, start + sec + 0.25 - time.monotonic()))
                wall = time.time()
                if sec in (50, 60):
                    with patch.object(bridge, "deliver", side_effect=psycopg.OperationalError("fixture outage")) as attempt:
                        failed = await asyncio.to_thread(engine.scan, int(wall))
                        assert not failed and attempt.called and bridge.health["pending"] > 0
                        outages.append(bridge.health["pending"])
                    continue
                ok = await asyncio.to_thread(engine.scan, int(wall))
                assert ok, bridge.health["state"]
                done = time.time()
                scans.append((done - wall) * 1000)
                newest = db.execute(
                    "SELECT count(*),max(extract(epoch from timestamp)::float8) FROM api_traffic_logs WHERE timestamp<to_timestamp(%s)",
                    (int(wall),),
                ).fetchone()
                visible = db.execute(
                    "SELECT id,extract(epoch from timestamp)::float8 FROM api_traffic_logs WHERE id>%s AND timestamp<to_timestamp(%s) ORDER BY id",
                    (previous, int(wall)),
                ).fetchall()
                if visible:
                    previous = visible[-1][0]
                    visibility.extend(1000 * (done - t) for _, t in visible)
                lags.append((done - newest[1]) * 1000)
                s = engine.snapshot()["current"]
                points.append(
                    [
                        sec,
                        newest[0],
                        s["count"],
                        s["truncated"],
                        round(scans[-1], 2),
                        round(lags[-1], 2),
                    ]
                )
                print("sample", points[-1], flush=True)

        await asyncio.gather(produce(), consume())
    n, unique, paths = db.execute(
        "SELECT count(*),count(DISTINCT request_id),count(DISTINCT path) FROM api_traffic_logs"
    ).fetchone()
    with closing(sqlite3.connect(bridge.path)) as spool:
        captured, pending = spool.execute(
            "SELECT count(*),sum(1-sent) FROM events"
        ).fetchone()
        lost = spool.execute("SELECT lost FROM stats").fetchone()[0]
    assert (
        n == unique == paths == captured == len(latencies) == 12000
        and pending == lost == 0
    )
    assert len(visibility) == n
    assert points[-1][2:4] == [10000, True]
    stats = dict(
        visibility_p95_ms=p95(visibility),
        input=len(latencies),
        stored=n,
        analyzed_distinct=len(processed),
        final_window=points[-1][2],
        outage_backlogs=outages,
        unique=unique,
        captured=captured,
        lost=lost,
        pending=pending,
        seconds=round(time.monotonic() - start, 2),
        client_p95_ms=p95(latencies),
        scan_p95_ms=p95(scans),
        latest_event_age_p95_ms=p95(lags),
        peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
        cpu_seconds=round(time.process_time() - cpu, 3),
        pg_growth_bytes=size() - base,
        sqlite_bytes=sum(f.stat().st_size for f in root.rglob("*") if f.is_file()),
        samples=points,
    )
    print("LOAD_RESULT", json.dumps(stats), flush=True)
    assert len(outages) == 2 and len(processed) == n
    assert stats["client_p95_ms"] <= 10
    assert stats["scan_p95_ms"] <= 2000
    assert stats["visibility_p95_ms"] <= 35000
    return stats


def windows(db, dsn):
    from app.services.review_window import review_window
    from app.services.bola_window import analyze_window, WindowTooLarge
    from app.db.session import SessionLocal
    from fastapi import HTTPException
    from types import SimpleNamespace

    end = datetime(2020, 1, 1, tzinfo=timezone.utc)
    for n in (5000, 5001, 10000, 10001):
        start = 0 if n == 5000 else prev
        db.execute(
            """INSERT INTO api_traffic_logs(request_id,timestamp,method,path,client_ip,status_code,response_time_ms,query_params)
          SELECT 'boundary-'||i,%s,'GET','/fixture','unknown',200,1,'{}'::json FROM generate_series(%s::int,%s::int) i""",
            (end - timedelta(seconds=1), start + 1, n),
        )
        prev = n
        if n <= 5001:
            with SessionLocal() as session:
                try:
                    r = review_window(
                        session,
                        end,
                        15,
                        lambda **kw: SimpleNamespace(
                            model_dump=lambda: dict(seen=len(kw["window_records"]))
                        ),
                    )
                    assert r["window_count"] == r["seen"] == n == 5000
                except HTTPException as exc:
                    assert n == 5001 and exc.status_code == 422
                try:
                    assert (
                        analyze_window(session, end, 15).analyzed_event_count
                        == n
                        == 5000
                    )
                except WindowTooLarge:
                    assert n == 5001
        scan = analyze(postgres(end.timestamp(), dsn), end.timestamp(), b"fixture")
        assert scan["count"] == min(n, 10000) and scan["truncated"] == (n > 10000)
        print("Boundary passed", n, scan["count"], scan["truncated"], flush=True)


if __name__ == "__main__":
    dsn = validate()
    with tempfile.TemporaryDirectory() as temp, patch.object(
        Path, "home", return_value=Path(temp)
    ), psycopg.connect(dsn, autocommit=True) as db:
        asyncio.run(measure(Path(temp), dsn, db))
        windows(db, dsn)

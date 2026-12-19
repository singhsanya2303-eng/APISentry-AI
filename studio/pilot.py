"""Run from RC2 studio/ with requirements-test.txt installed."""

import argparse, json, os, sqlite3, time
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from fastapi import FastAPI, Response
from fastapi.testclient import TestClient
from studio import Monitor, CaptureSource
from monitor import WINDOW
import studio_capture
from pilot_report import pilot_digest


def check(ok, message):
    if not ok:
        raise RuntimeError(message)


def run(root, log, full):
    source = CaptureSource("Pilot")
    engine = Monitor(root / "history", source)
    app = FastAPI()
    studio_capture.install(app, project="Pilot")
    records = []

    @app.get("/orders/{number}")
    def order(number: int):
        code = 503 if number < 5 else 200
        records.append((time.time(), code))
        return Response(status_code=code)

    version = pilot_digest()
    start = time.monotonic()
    previous = start
    began = time.time()
    rounds = 1441 if full else 1
    for i in range(rounds):
        due = start + 60 * i
        if i == 1440:
            due = max(due, first_sample + 86400)
        time.sleep(max(0, due - time.monotonic()))
        with TestClient(app) as client:
            for n in (range(100) if i == 0 else [100]):
                check(
                    client.get(f"/orders/{n}").status_code == records[-1][1], "response"
                )
        layer = app.middleware_stack
        while not isinstance(layer, studio_capture.StudioCapture):
            layer = layer.app
        layer.items.join()
        time.sleep(1.1)
        end = int(time.time())
        expected = [c for t, c in records if end - WINDOW <= t < end]
        check(engine.scan(end), "scan failed")
        snapshot = engine.snapshot()
        row = snapshot["history"][0]
        now = time.monotonic()
        if i == 0:
            first_sample = now
        print(
            json.dumps(
                dict(
                    row,
                    sample=i,
                    started=began,
                    utc_epoch=end,
                    app_total=len(records),
                    expected=len(expected),
                    expected_errors=expected.count(503),
                    lost=source.lost,
                    elapsed=round(now - start, 3),
                    gap=round(now - previous, 3),
                )
            ),
            file=log,
            flush=True,
        )
        os.fsync(log.fileno())
        check(
            row["end"] == end
            and row["count"] == len(expected)
            and row["errors"] == expected.count(503)
            and not source.lost,
            "capture mismatch",
        )
        check(i or row["flags"] > 0, "missing alert")
        check(now - previous < 120, "observation gap")
        previous = now
    if full:
        check(now - start >= 86400 and time.time() - began >= 86400, "short run")
    check(version == pilot_digest(), "pilot source changed")
    backup = root / "backup"
    with closing(engine.connect()) as db, closing(sqlite3.connect(backup)) as dest:
        db.backup(dest)
    begin = time.monotonic()
    restored = root / "restored"
    with closing(sqlite3.connect(backup)) as db, closing(
        sqlite3.connect(restored)
    ) as dest:
        db.backup(dest)
        check(
            dest.execute("pragma integrity_check").fetchall() == [("ok",)], "integrity"
        )
    fresh = Monitor(restored, source)
    state = fresh.snapshot()
    check(
        fresh.key == engine.key
        and all(state[k] == snapshot[k] for k in ("history", "incidents", "total")),
        "restore",
    )
    print(
        json.dumps(
            dict(
                restore_ms=round(1000 * (time.monotonic() - begin), 2),
                restored=True,
                source_sha256=version,
                samples=rounds,
                incidents=state["total"],
                mode="24h" if full else "short",
            )
        ),
        file=log,
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--day", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as tmp, patch.object(
        Path, "home", return_value=Path(tmp)
    ):
        with open(args.output or f"pilot-{time.time_ns()}.jsonl", "x") as log:
            run(Path(tmp), log, args.day)

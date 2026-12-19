"""Run only inside verify_postgres.py's disposable cluster."""

import hashlib, os, secrets, sqlite3, tempfile, time
from pathlib import Path
from unittest.mock import patch
from contextlib import closing
import psycopg
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from hosted import build, validate
from studio_capture import install, record_access, location, StudioCapture


def run(root):
    assert os.environ["BATCH1_TEMP_CLUSTER"] == "yes"
    dsn = os.environ["DATABASE_URL"].replace("postgresql+psycopg://", "postgresql://")
    assert dsn.endswith("/apisentry_gateb_retry") and "@127.0.0.1:" in dsn
    other = dsn.rsplit("/", 1)[0] + "/empty_trial"
    from verify_roles import restricted
    from psycopg.conninfo import conninfo_to_dict, make_conninfo
    sources = [restricted(other, "first"), restricted(dsn, "second")]
    for url, target in zip(sources, ("apisentry_gateb_retry", "empty_trial")):
        with psycopg.connect(make_conninfo(url, dbname=target)) as db:
            assert not db.execute(
                "SELECT has_any_column_privilege('public.api_traffic_logs','SELECT,INSERT')"
            ).fetchone()[0]
    tokens = [secrets.token_hex(32) for i in range(2)]
    config = {
        k: dict(
            dsn=url,
            keys={hashlib.sha256(token.encode()).hexdigest(): "analyst"},
            capture_project=k,
        )
        for k, url, token in zip(["first", "second"], sources, tokens)
    }
    try:
        validate(dict(config, second=dict(config["second"], capture_project="FIRST")))
    except ValueError:
        pass
    else:
        raise AssertionError("Project reuse")
    gateway = build(config, root / "state", workers=False)
    engine = gateway.state.tenants["first"][0]
    assert not engine.scan() and engine.source.health["state"] == "Missing"
    app = install(FastAPI(), project="first")

    @app.get("/orders/{item_id}")
    def order(item_id: str, request: Request):
        if item_id != "missing":
            grant = item_id in ("shared", "admin", "direct")
            record_access(
                request,
                actor_id="trusted-user",
                allowed=grant,
                basis=item_id if grant else "direct",
            )
        return {}

    with TestClient(app) as c:
        assert (
            c.get(
                "/orders/private-object?q=private-query",
                headers={"X-Actor-ID": "spoofed"},
            ).status_code
            == 200
        )
        layer = app.middleware_stack
        while not isinstance(layer, StudioCapture):
            layer = layer.app
        layer.items.join()
    end = int(time.time()) + 1
    with patch(
        "bridge.psycopg.connect",
        side_effect=psycopg.OperationalError("synthetic outage"),
    ):
        assert not engine.scan(end)
        assert (
            engine.source.health["state"] == "Retrying"
            and engine.source.health["pending"] == 1
        )
    assert engine.scan(end)
    with closing(sqlite3.connect(location("first"))) as db, db:
        assert db.execute("UPDATE events SET sent=0 WHERE sent=1").rowcount == 1
    assert engine.scan(end + 1)
    with TestClient(gateway) as c:

        def snapshot(i):
            return c.get("/snapshot", headers={"X-Studio-Key": tokens[i]}).json()

        s = snapshot(0)
        assert s["current"]["count"] == s["current"]["checked"] == 1
        assert s["capture"]["pending"] == 0 and not snapshot(1)["current"]
    for url, n in [(other, 1), (dsn, 0)]:
        with psycopg.connect(url) as db:
            rows = db.execute(
                "SELECT path, actor_id,extract(epoch FROM timestamp),query_params FROM api_traffic_logs WHERE request_id LIKE 'sdk-%'"
            ).fetchall()
            assert len(rows) == n
            if n:
                path, actor, t, params = rows[0]
                first_cutoff = float(t) + 0.000001
                assert (
                    path.startswith("/orders/")
                    and actor
                    and not params
                    and end - 10 < t < end
                )
                assert all(
                    x not in str(rows)
                    for x in (
                        "trusted-user",
                        "private-object",
                        "spoofed",
                        "private-query",
                    )
                )
    with closing(sqlite3.connect(location("first"))) as db, db:
        db.execute("INSERT INTO events(t) VALUES(0)")
        db.execute("DELETE FROM events WHERE t=0")
        assert db.execute("SELECT lost FROM stats").fetchone() == (1,)
    with TestClient(app) as client:
        for kind in ("direct", "shared", "admin", "missing"):
            assert (
                client.get(
                    "/orders/" + kind, headers={"X-Actor-ID": "spoofed"}
                ).status_code
                == 200
            )
        layer.items.join()
    assert engine.scan(max(end + 2, int(time.time()) + 1))
    current = engine.snapshot()["current"]
    print(current["decisions"], flush=True)
    assert current["decisions"] == dict(
        direct=1, shared=1, admin=1, denied=1, missingIdentity=1, unverified=0
    )
    assert [f["kind"] for f in current["findings"]] == ["Policy mismatch"]
    print("Hosted access matrix: 5 distinct outcomes verified")
    os.environ["DATABASE_URL"] = (
        os.environ["DATABASE_URL"].rsplit("/", 1)[0] + "/empty_trial"
    )
    from app.main import app as backend
    from datetime import datetime, timezone

    with TestClient(backend) as c:
        r = c.get(
            "/api/v1/security/bola/window",
            params={
                "minutes": 15,
                "end_time": datetime.fromtimestamp(
                    current["end"], timezone.utc
                ).isoformat(),
            },
            headers={"X-API-Key": os.environ["API_KEY"]},
        )
        assert r.status_code == 200 and r.json()["analyzed_event_count"] == 5
        single = c.get(
            "/api/v1/security/bola/window",
            params={
                "minutes": 15,
                "end_time": datetime.fromtimestamp(
                    first_cutoff, timezone.utc
                ).isoformat(),
            },
            headers={"X-API-Key": os.environ["API_KEY"]},
        )
        assert single.status_code == 200 and single.json()["analyzed_event_count"] == 1
    print(
        "Real BOLA 15-minute review windows: 1 after replay, 5 after access matrix",
        flush=True,
    )
    from recovery import checked_copy, local_file
    from manage import rotate
    from operations import dispatch, enqueue
    from unittest.mock import Mock

    workspace = config["first"]
    before = engine.snapshot()
    with closing(engine.connect()) as history, history:
        enqueue(
            history,
            ["webhook", "email"],
            "first",
            int(time.time()),
            ["Policy mismatch"],
        )
    archive = root / "backup" / "first.sqlite3"
    checked_copy(engine.file, archive, "first", workspace)
    for private in (dsn, other, *sources, *(conninfo_to_dict(u)["password"] for u in sources), *tokens):
        assert private.encode() not in archive.read_bytes()
    restored = root / "restored"
    checked_copy(
        archive, local_file(restored, "first", workspace), "first", workspace, True
    )
    replacement = rotate(workspace, "analyst")
    resumed = build(config, restored, workers=False)
    with TestClient(resumed) as c:
        assert (
            c.get("/snapshot", headers={"X-Studio-Key": tokens[0]}).status_code == 401
        )
        after = c.get("/snapshot", headers={"X-Studio-Key": replacement}).json()
        assert before["total"] == after["total"] > 0
        assert (
            before["incidents"] == after["incidents"]
            and after["history"] == before["history"]
        )
        assert not c.get("/snapshot", headers={"X-Studio-Key": tokens[1]}).json()[
            "history"
        ]
    sender = Mock()
    dispatch(
        resumed.state.tenants["first"][0],
        {"email": {}, "webhook": {}},
        int(time.time()) + 600,
        sender,
    )
    sender.assert_not_called()
    print(
        "PostgreSQL workspace restored: incident/history match, prior key refused, no alert replay",
        flush=True,
    )
    second = gateway.state.tenants["second"][0]
    second.source.path = location("first")
    assert not second.scan() and second.source.health["state"] == "Mismatch"
    print(
        "SDK -> PostgreSQL -> hosted snapshot: replay 1, other workspace 0, UTC, privacy, decision, missing spool recovery and rebind refusal passed.",
        flush=True,
    )


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as folder, patch.object(
        Path, "home", return_value=Path(folder)
    ):
        run(Path(folder))

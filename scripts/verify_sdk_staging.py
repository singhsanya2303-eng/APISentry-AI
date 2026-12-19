"""Isolated SDK to PostgreSQL to HTTPS rehearsal, invoked by verify_postgres."""
from contextlib import closing
import hashlib
import sys
import json
import secrets
import sqlite3
import time
from unittest.mock import patch
from pathlib import Path

import psycopg
from psycopg.conninfo import make_conninfo, conninfo_to_dict
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from studio_capture import install, location, record_access, StudioCapture
from verify_roles import restricted

DATABASES = ("empty_trial", "apisentry_gateb_retry")


def digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def prepare(options, folder):
    config = {}
    fixture = {k: secrets.token_hex(32) for k in ("alpha", "beta", "viewer")}
    sensitive = list(fixture.values())
    for name, database in zip(("alpha", "beta"), DATABASES):
        admin = make_conninfo(host="127.0.0.1", port=options["port"],
                              user="batch_admin", password=options["password"],
                              dbname=database)
        url = restricted(admin, name)
        sensitive.append(conninfo_to_dict(url)["password"])
        config[name] = dict(dsn=url, keys={digest(fixture[name]): "analyst"})
    config["alpha"]["capture_project"] = "fixture"
    config["alpha"]["keys"][digest(fixture["viewer"])] = "viewer"
    (folder / "workspaces.json").write_text(json.dumps(config), encoding="utf8")
    marker = secrets.token_hex(12)
    sensitive.extend([marker, "synthetic-private-actor"])
    fixture["config"] = folder / "workspaces.json"
    fixture["sensitive"] = sensitive
    remote = "--remote" in sys.argv
    with patch.object(Path, "home", return_value=folder/"sender" if remote else folder):
        app = install(FastAPI(), project="fixture")

        @app.get("/orders/{item}")
        def order(item: int, request: Request):
            record_access(request, actor_id="synthetic-private-actor",
                          allowed=True, basis="direct")
            return {"ok": True}

        with TestClient(app) as client:
            response = client.get("/orders/42", params={"private": marker})
            assert response.status_code == 200
            layer = app.middleware_stack
            while not isinstance(layer, StudioCapture):
                layer = layer.app
            layer.items.join()
        fixture["spool"] = location("fixture")
    if remote:
        from verify_remote import relay
        relay(folder, fixture)
    time.sleep(1.1)  # The monitor uses an exclusive whole-second cutoff.
    return fixture


def verify(options, fixture, request, wait, launch, restart_cluster):
    def snapshot(name):
        status, body = request("/snapshot", credential=fixture[name])
        assert status == 200 and body["name"] == name
        assert body["current"]["count"] == int(name == "alpha")
        return body

    def check_storage():
        with closing(sqlite3.connect(fixture["spool"])) as spool:
            rows = spool.execute("SELECT delivery_id,sent,t FROM events").fetchall()
            assert len(rows) == 1 and rows[0][1] == 1 and rows[0][0]
            uid, _, stamp = rows[0]
        for index, database in enumerate(DATABASES):
            with psycopg.connect(dbname=database, **options) as db:
                records = db.execute("""
                    SELECT request_id,extract(epoch FROM timestamp),method,status_code,
                           query_params FROM public.api_traffic_logs
                """).fetchall()
                if index:
                    assert not records
                else:
                    assert len(records) == 1
                    key, epoch, method, status, params = records[0]
                    assert key == "sdk-" + uid and abs(float(epoch) - stamp) < 0.001
                    assert (method, status, params) == ("GET", 200, {})
        return uid

    def ready():
        wait("/readyz", 200)
        for _ in range(80):
            if request("/readyz", credential=fixture["beta"])[0] == 200:
                return
            time.sleep(0.2)
        raise RuntimeError("Second workspace did not become ready")

    with launch():
        ready()
        assert request("/snapshot", False)[0] == 401
        assert request("/scan", credential=fixture["viewer"])[0] == 403
        first = snapshot("alpha")
        snapshot("beta")
        uid = check_storage()
    wait("/readyz", 502)
    # Simulate a lost acknowledgement only after the importer is stopped.
    with closing(sqlite3.connect(fixture["spool"])) as spool, spool:
        assert spool.execute("UPDATE events SET sent=0 WHERE delivery_id=?", (uid,)).rowcount == 1
    from manage import rotate
    cfg = json.loads(fixture["config"].read_text(encoding="utf8"))
    previous = fixture["viewer"]
    fixture["viewer"] = rotate(cfg["alpha"], "viewer")
    fixture["sensitive"].append(fixture["viewer"])
    fixture["config"].write_text(json.dumps(cfg), encoding="utf8")
    recovery_start = time.monotonic()
    restart_cluster()
    time.sleep(1.1)
    with launch():
        ready()
        assert request("/snapshot", credential=previous)[0] == 401
        status, view = request("/snapshot", credential=fixture["viewer"])
        assert status == 200 and view["role"] == "viewer" and view["name"] == "alpha"
        assert request("/scan", credential=fixture["viewer"])[0] == 403
        assert wait("/scan", 200)["ok"]
        current = snapshot("alpha")
        snapshot("beta")
        assert first["history"][0] in current["history"]
        assert current["history"][0]["end"] > first["history"][0]["end"]
        assert current["capture"]["pending"] == 0
        assert check_storage() == uid
        if "restored" in fixture:
            with closing(sqlite3.connect(fixture["restored"]/"history/PostgreSQL-alpha.sqlite3")) as db:
                assert db.execute("SELECT count(*) FROM outbox WHERE status='uncertain'").fetchone()[0] == 2
            print("RECOVERY VERIFIED seconds", round(time.monotonic()-recovery_start,3), flush=True)
    print("SDK STAGING PASS verified TLS, 401/403, UTC, replay after PostgreSQL + Studio restart, "
          "alpha=1 beta=0 pending=0, retained history")

import unittest, tempfile, json, sqlite3
from pathlib import Path
from unittest.mock import patch
from contextlib import closing
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
import monitor as m, studio, studio_capture as sdk

T = 1800000000


class Intelligence(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.root = Path(d.name)
        self.db = self.root / "test.db"

    def test_only_trusted_denial_and_success_is_flagged(self):
        for status, decision, wanted in [
            (200, 0, True),
            (204, 0, True),
            (200, 1, False),
            (403, 0, False),
            (200, None, False),
        ]:
            s = m.analyze(
                [(T - 1, "GET", "/orders/1", "peer", status, 1, "actor", decision)],
                T,
                b"k",
            )
            self.assertEqual(bool(s["findings"]), wanted)
            self.assertEqual(s["checked"], int(decision is not None))

    def test_daily_counts_deduplicate(self):
        e = m.Monitor(self.db, m.demo)
        for t in [T, T, T + 60]:
            self.assertTrue(e.scan(t))
        s = e.snapshot()
        day = s["daily"][0]
        self.assertEqual(day["scans"], 2)
        self.assertEqual(day["signals"], 5)
        self.assertEqual(day["routes"], len(s["inventory"]))
        self.assertEqual(day["peak"], len(m.demo(T)))
        self.assertEqual(m.Monitor(self.db, m.demo).snapshot()["daily"], s["daily"])

    def test_inventory_retention(self):
        e = m.Monitor(
            self.db,
            lambda end: [
                (end - 1, "GET", "/orders/123?private=yes", None, 200, 20, None)
            ],
        )
        e.scan(T)
        self.assertEqual(e.snapshot()["inventory"][0]["route"], "GET /orders/{id}")
        e.source = lambda end: []
        e.scan(T + 86400)
        self.assertEqual(len(e.snapshot()["daily"]), 2)
        e.scan(T + 31 * 86400)
        self.assertFalse(e.snapshot()["inventory"])
        self.assertEqual(len(e.snapshot()["daily"]), 1)

    def test_migration(self):
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute(
                "CREATE TABLE events(t REAL,method TEXT,path TEXT,client TEXT,status INTEGER,ms REAL,actor TEXT)"
            )
            db.execute("INSERT INTO events VALUES(1,'GET','/orders',NULL,200,1,NULL)")
        sdk.initialize(self.db)
        sdk.initialize(self.db)
        with closing(sqlite3.connect(self.db)) as db:
            self.assertEqual(
                db.execute("SELECT policy FROM events").fetchall(), [(None,)]
            )

    def test_external_app(self):
        import time

        with patch.object(Path, "home", return_value=self.root):
            app = FastAPI()
            sdk.install(app)
            sdk.install(app)
            self.assertEqual(len(app.user_middleware), 1)

            @app.get("/orders/{order_id}")
            def route(order_id: str, request: Request):
                sdk.record_access(request, actor_id="private-actor", allowed=False)
                sdk.record_access(request, actor_id="private-actor", allowed=True)
                return {"synthetic": True}

            with TestClient(app) as client:
                client.get("/orders/private-value?private=ignored")
                app.middleware_stack.app.items.join()
            end = int(time.time()) + 1
            rows = studio.CaptureSource("Personal")(end)
            self.assertEqual(len(rows), 1)
            self.assertNotIn("private", repr(rows))
            self.assertEqual(
                m.analyze(rows, end, b"key")["findings"][0]["kind"], "Policy mismatch"
            )

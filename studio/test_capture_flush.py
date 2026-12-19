import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from fastapi import FastAPI
from fastapi.testclient import TestClient

from monitor import Monitor
import studio_capture


class CaptureFlush(unittest.TestCase):
    def test_flush_waits_for_sqlite_commit(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(
            Path, "home", return_value=Path(folder)
        ):
            app = FastAPI()
            studio_capture.install(app, project="flush-test")

            @app.get("/orders/{order_id}")
            def read_order(order_id: str):
                return {"ok": True}

            with TestClient(app) as client:
                self.assertEqual(client.get("/orders/42").status_code, 200)
                self.assertTrue(studio_capture.flush(client.app))

            with closing(sqlite3.connect(studio_capture.location("flush-test"))) as db, db:
                self.assertEqual(db.execute("SELECT count(*) FROM events").fetchone()[0], 1)

    def test_flush_requires_a_started_app(self):
        app = FastAPI()
        studio_capture.install(app, project="not-started")
        with self.assertRaisesRegex(RuntimeError, "Start the ASGI application"):
            studio_capture.flush(app)

    def test_scan_includes_events_from_the_current_second(self):
        with tempfile.TemporaryDirectory() as folder:
            captured = time.time()
            engine = Monitor(
                Path(folder) / "history.sqlite3",
                lambda end: [
                    (captured, "GET", "/orders", "client", 200, 1, "actor")
                ],
            )
            self.assertTrue(engine.scan())
            self.assertEqual(engine.snapshot()["current"]["count"], 1)

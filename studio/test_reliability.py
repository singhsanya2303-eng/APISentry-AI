"""Deterministic pressure, shutdown, and interrupted delivery tests. No external I/O."""

import asyncio
from contextlib import closing
from pathlib import Path
import sqlite3, sys, subprocess, tempfile, threading, time, unittest
from unittest.mock import patch
from monitor import Monitor, demo
from operations import dispatch, inference
from studio_capture import StudioCapture

NOW = 1800000000


async def application(scope, receive, send):
    if scope["type"] == "lifespan":
        await send({"type": "lifespan.shutdown.complete"})
    else:
        await send({"type": "http.response.start", "status": 200})


async def noop(*args):
    pass


class Reliability(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.file = self.root / "history.db"

    def test_queue_limit_and_graceful_flush(self):
        with patch.object(Path, "home", return_value=self.root), patch.object(
            threading.Thread, "start"
        ):
            sdk = StudioCapture(application)

        async def run():
            for _ in range(4097):
                await sdk(
                    {"type": "http", "path": "/synthetic", "method": "GET"}, noop, noop
                )
            self.assertEqual((sdk.items.qsize(), sdk.lost), (4096, 1))
            threading.Thread(target=sdk.writer, daemon=True).start()
            await sdk({"type": "lifespan"}, noop, noop)

        asyncio.run(run())
        with closing(sqlite3.connect(sdk.path)) as db:
            self.assertEqual(
                db.execute("SELECT count(*) FROM events").fetchone()[0], 4096
            )
            self.assertEqual(db.execute("SELECT lost FROM stats").fetchone()[0], 1)
        self.assertEqual(sdk.items.unfinished_tasks, 0)

    def test_disconnected_writer_reports_without_new_requests(self):
        with patch.object(Path, "home", return_value=self.root):
            sdk = StudioCapture(application)
        with patch(
            "studio_capture.sqlite3.connect",
            side_effect=sqlite3.OperationalError("offline"),
        ):
            asyncio.run(
                sdk({"type": "http", "path": "/fixture", "method": "GET"}, noop, noop)
            )
            sdk.items.join()
            self.assertEqual(sdk.lost, 1)
        with closing(sqlite3.connect(sdk.path)) as db:
            for _ in range(40):
                if db.execute("SELECT lost FROM stats").fetchone()[0] == 1:
                    return
                time.sleep(0.05)
        self.fail("Dropped event was not recorded")

    def test_failure_and_uncovered_interval_survive_restart(self):
        e = Monitor(self.file, demo)
        self.assertTrue(e.scan(NOW))

        def offline(end):
            raise ConnectionError("private-marker")

        e.source = offline
        self.assertFalse(e.scan(NOW + 60))
        restarted = Monitor(self.file, demo)
        self.assertTrue(restarted.snapshot()["problem"])
        self.assertTrue(restarted.scan(NOW + 1200))
        state = Monitor(self.file, demo).snapshot()
        self.assertFalse(state["problem"])
        self.assertEqual(
            state["interruptions"], dict(count=1, longest=1200, uncovered=300)
        )
        self.assertNotIn("private-marker", str(state))

    def test_partial_model_run_resumes_missing_job(self):
        e = Monitor(self.file, demo)
        self.assertTrue(e.scan(NOW))
        cfg = dict(api_key="synthetic", origin="https://fixture.invalid")
        calls = []

        def model(url, method, *args):
            calls.append(method)
            if method == "GET":
                return {"predictions": []}
            if len(calls) == 2:
                raise SystemExit
            return {"kmeans": {"anomaly_count": 1}}

        with self.assertRaises(SystemExit):
            inference(e, cfg, NOW, model)
        restarted = Monitor(self.file, demo)
        inference(restarted, cfg, NOW + 10, model)
        self.assertEqual(calls, ["GET", "POST", "POST"])
        self.assertEqual(len(restarted.snapshot()["models"]), 2)

    def test_process_exit_after_receiver_acceptance(self):
        for channel in ("webhook", "email"):
            path = self.root / (channel + ".db")
            e = Monitor(path, demo, "trial", [channel])
            self.assertTrue(e.scan(NOW))
            # A separate process exits after a durable mock receipt, before the local acknowledgement.
            script = """
import sys,os,sqlite3
from monitor import Monitor,demo
from operations import dispatch
def receiver(channel,settings,report):
    with sqlite3.connect(sys.argv[1]) as db:
        db.execute("CREATE TABLE receipts(event TEXT PRIMARY KEY)")
        db.execute("INSERT INTO receipts VALUES(?)",(report["event"],))
    os._exit(37)
dispatch(Monitor(sys.argv[1],demo),{sys.argv[2]:{}},1800000000,receiver)
"""
            child = subprocess.run(
                [sys.executable, "-c", script, str(path), channel],
                cwd=Path(__file__).parent,
                timeout=15,
            )
            self.assertEqual(child.returncode, 37)
            restarted = Monitor(path, demo, "trial", [channel])
            retries = []

            def receiver(ch, settings, report):
                retries.append(ch)
                with closing(sqlite3.connect(path)) as db, db:
                    db.execute(
                        "INSERT OR IGNORE INTO receipts VALUES(?)", (report["event"],)
                    )

            for sec in (119, 120, 121, 600):
                dispatch(restarted, {channel: {}}, NOW + sec, receiver)
            self.assertEqual(retries, ["webhook"] if channel == "webhook" else [])
            self.assertEqual(
                restarted.snapshot()["delivery"][0]["state"],
                "sent" if channel == "webhook" else "uncertain",
            )
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(
                    db.execute("SELECT count(*) FROM receipts").fetchone()[0], 1
                )

    @patch("operations.smtplib.SMTP_SSL")
    def test_lost_smtp_confirmation_is_visible_without_replay(self, mail):
        settings = {
            "email": dict(
                sender="sender@example.invalid",
                recipient="receiver@example.invalid",
                host="example.invalid",
                user="test",
                password="test",
            )
        }
        client = mail.return_value.__enter__.return_value
        client.send_message.side_effect = TimeoutError
        engine = Monitor(self.file, demo, "sample", ["email"])
        self.assertTrue(engine.scan(NOW))
        for delta in (0, 121, 600):
            dispatch(engine, settings, NOW + delta)
        self.assertEqual(client.send_message.call_count, 1)
        self.assertEqual(engine.snapshot()["delivery"][0]["state"], "uncertain")

    def test_backlog_has_a_bounded_drain_and_remains_visible(self):
        from bridge import Bridge

        source = Bridge("test", "test", b"fixture", "unused")
        source.sdk_key = b"fixture"
        remaining = [8500]

        def pending():
            return [None] * min(1000, remaining[0]), remaining[0], 0, NOW

        def deliver(rows):
            remaining[0] -= len(rows)

        with patch.object(source, "pending", pending), patch.object(
            source, "deliver", deliver
        ), patch("bridge.postgres", return_value=[]):
            source(NOW)
            self.assertEqual(source.health["acknowledged"], 8000)
            self.assertEqual(source.health["pending"], 500)
            self.assertEqual(source.health["state"], "Backlog")
            source(NOW + 60)
            self.assertEqual(source.health["pending"], 0)
            self.assertEqual(source.health["state"], "Connected")

from pathlib import Path
from tempfile import TemporaryDirectory
import unittest, sqlite3
from contextlib import closing
from recovery import checked_copy
from monitor import Monitor, demo
from hosted import build
from manage import rotate
from test_operations import fixtures
from fastapi.testclient import TestClient


class Recovery(unittest.TestCase):
    def setUp(self):
        d = TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = Path(d.name)
        self.old, self.snapshot, self.new = [
            self.path / n for n in ("original", "copy", "restored")
        ]
        self.w = {"simulation": True}
        self.engine = Monitor(self.old, demo, "one")
        with closing(self.engine.connect()) as db, db:
            db.execute("INSERT INTO config VALUES('workspace','one')")
        self.assertTrue(self.engine.scan())

    def backup(self):
        checked_copy(self.old, self.snapshot, "one", self.w)

    def test_preserve_history_without_replaying_pending(self):
        with closing(self.engine.connect()) as db, db:
            db.execute(
                "INSERT INTO outbox VALUES('id','email','private',0,0,'pending')"
            )
        self.backup()
        checked_copy(self.snapshot, self.new, "one", self.w, True)
        restored = Monitor(self.new, demo)
        self.assertEqual(
            restored.snapshot()["history"], self.engine.snapshot()["history"]
        )
        self.assertEqual(restored.key, self.engine.key)
        self.assertFalse(restored.snapshot()["delivery"])
        self.assertTrue(self.engine.snapshot()["delivery"])

    def test_wrong_workspace_and_source(self):
        self.backup()
        for name, config in [
            ("two", self.w),
            ("one", {"dsn": "host=example.invalid dbname=other"}),
        ]:
            with self.assertRaises(ValueError):
                checked_copy(self.snapshot, self.new, name, config, True)
            self.assertFalse(self.new.exists())

    def test_nonoverwrite(self):
        self.backup()
        with self.assertRaises(FileExistsError):
            self.backup()
        with self.assertRaises(FileExistsError):
            checked_copy(self.snapshot, self.old, "one", self.w, True)

    def test_corrupt(self):
        self.snapshot.write_bytes(b"broken")
        with self.assertRaises(sqlite3.DatabaseError):
            checked_copy(self.snapshot, self.new, "one", self.w, True)
        self.assertFalse(self.new.exists())
        self.assertFalse(list(self.path.glob("*.new")))

    def test_key_recovery_after_restart(self):
        keys, cfg = fixtures()

        def status(client, key):
            return client.get("/snapshot", headers={"X-Studio-Key": key}).status_code

        with TestClient(build(cfg, self.path, False)) as client:
            self.assertEqual(status(client, keys[0]), 200)
        new = rotate(cfg["one"], "analyst")
        with TestClient(build(cfg, self.path, False)) as client:
            self.assertEqual(
                [status(client, k) for k in [*keys, new]], [401, 200, 200, 200]
            )

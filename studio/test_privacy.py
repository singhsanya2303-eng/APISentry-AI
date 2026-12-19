"""Cross-workspace, storage and recovery checks. Synthetic keys and local files only."""

from contextlib import closing
from pathlib import Path
import hashlib, json, os, shutil, sqlite3, stat, tempfile, unittest
from unittest.mock import Mock
from fastapi.testclient import TestClient
from hosted import build
from monitor import Monitor, demo
from operations import dispatch, enqueue
from recovery import checked_copy, local_file
from manage import rotate, save
from review_gateway import ROUTES
from test_operations import fixtures

T = 1800000000


def headers(key):
    return {"X-Studio-Key": key}


class WorkspacePrivacy(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.tokens, self.cfg = fixtures()
        self.cfg["two"]["keys"][hashlib.sha256(b"x" * 48).hexdigest()] = "viewer"
        self.tokens.append("x" * 48)
        self.folder = self.root / "data"
        self.app = build(self.cfg, self.folder, False)
        self.a = self.app.state.tenants["one"][0]
        self.b = self.app.state.tenants["two"][0]
        self.assertTrue(self.a.scan(T))
        self.assertTrue(self.b.scan(T + 73))
        self.file = local_file(self.folder, "one", self.cfg["one"])

    def test_roles_across_tenants(self):
        with TestClient(self.app) as c:
            a, b = self.a.snapshot(), self.b.snapshot()
            self.assertTrue(
                set(x["id"] for x in a["incidents"]).isdisjoint(
                    {x["id"] for x in b["incidents"]}
                )
            )
            for i, key in enumerate(self.tokens):
                own, other = (a, b) if i < 2 else (b, a)
                h = headers(key)
                view = c.get(
                    "/snapshot?workspace=" + ("two" if i < 2 else "one"), headers=h
                )
                self.assertEqual(view.headers["cache-control"], "no-store")
                for field in ("history", "daily", "incidents", "changes", "inventory"):
                    self.assertEqual(view.json()[field], own[field])
                self.assertNotIn(other["incidents"][0]["id"], view.text)
                if i % 2:
                    for endpoint in (
                        ["/scan"]
                        + ["/review/" + k for k in ROUTES]
                        + [
                            "/incident/" + own["incidents"][0]["id"] + "/" + s
                            for s in ["Open", "Acknowledged", "Resolved"]
                        ]
                    ):
                        self.assertEqual(
                            c.post(endpoint, headers=h, json={}).status_code, 403
                        )
                else:
                    self.assertEqual(
                        c.post(
                            "/incident/" + other["incidents"][0]["id"] + "/Resolved",
                            headers=h,
                        ).status_code,
                        404,
                    )
            self.assertEqual(self.a.snapshot(), a)
            self.assertEqual(self.b.snapshot(), b)
            self.assertEqual(
                c.get(
                    "/snapshot", headers=[("X-Studio-Key", k) for k in self.tokens[:2]]
                ).status_code,
                401,
            )

    def test_offline_rotate_restore_and_no_replay(self):
        settings = self.root / "workspaces.json"
        settings.write_text(json.dumps(self.cfg))
        with closing(self.a.connect()) as db, db:
            enqueue(db, ["email", "webhook"], "one", T, ["Server errors"])
            db.execute("UPDATE outbox SET status='sending' WHERE channel='email'")
            db.execute(
                "INSERT INTO outbox VALUES('old','webhook','private-marker',0,1,'sent')"
            )
        snapshot = self.root / "backups" / "copy.db"
        checked_copy(self.file, snapshot, "one", self.cfg["one"])
        fresh = self.root / "restored"
        target = local_file(fresh, "one", self.cfg["one"])
        checked_copy(snapshot, target, "one", self.cfg["one"], True)
        new = [rotate(self.cfg["one"], role) for role in ("analyst", "viewer")]
        save(settings, settings.read_bytes(), self.cfg)
        for path in (self.file, snapshot, target, settings):
            if os.name == "posix":
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
            for token in self.tokens + new:
                self.assertNotIn(token.encode(), path.read_bytes())
        self.assertNotIn(b"private-marker", snapshot.read_bytes())
        loaded = build(json.loads(settings.read_text()), fresh, False)
        with TestClient(loaded) as c:
            for key in self.tokens[:2]:
                self.assertEqual(
                    c.get("/snapshot", headers=headers(key)).status_code, 401
                )
            for key, role in zip(new, ["analyst", "viewer"]):
                state = c.get("/snapshot", headers=headers(key)).json()
                self.assertEqual(state["role"], role)
                self.assertEqual(state["incidents"], self.a.snapshot()["incidents"])
                self.assertEqual(state["total"], self.a.snapshot()["total"])
            self.assertEqual(
                c.get("/snapshot", headers=headers(self.tokens[2])).status_code, 200
            )
        restored = loaded.state.tenants["one"][0]
        sender = Mock()
        dispatch(restored, {"email": {}, "webhook": {}}, T + 900, sender)
        sender.assert_not_called()
        self.assertEqual(
            restored.snapshot()["delivery"],
            [dict(state="sent", channel="webhook", count=1)],
        )

    def test_wrong_history_name_and_sidecar(self):
        wrong = self.root / "fresh"
        wrong.mkdir()
        target = local_file(wrong, "two", self.cfg["two"])
        shutil.copyfile(self.file, target)
        with self.assertRaises(ValueError):
            build({"two": self.cfg["two"]}, wrong, False)
        with self.assertRaises(ValueError):
            checked_copy(self.file, self.root / "wrong", "two", self.cfg["two"])
        (self.root / "backup-wal").touch()
        with self.assertRaises(FileExistsError):
            checked_copy(self.file, self.root / "backup", "one", self.cfg["one"])

    def test_sensitive_route_redaction_and_legacy_upgrade(self):
        marker = "ConfidentialMember"

        def source(end):
            return [
                (
                    end - 1,
                    "GET",
                    f"/orders/{marker}/{i}?private=query-marker",
                    "peer-marker",
                    200,
                    1,
                    "actor-marker",
                )
                for i in range(4)
            ]

        path = self.root / "legacy"
        engine = Monitor(path, source)
        self.assertTrue(engine.scan(T))
        route = engine.snapshot()["inventory"][0]["route"]
        self.assertTrue(route.startswith("GET /orders/~"))
        with closing(engine.connect()) as db, db:
            text = "".join(db.iterdump())
            for raw in [marker, "peer-marker", "actor-marker", "query-marker"]:
                self.assertNotIn(raw, text)
            db.execute("DELETE FROM config WHERE k='private_routes_v1'")
            db.execute("INSERT INTO config VALUES('workspace','sample')")
            legacy = "GET /orders/" + marker + "/{id}"
            for table, column in [
                ("inventory", "route"),
                ("daily_keys", "item"),
                ("runs", "data"),
                ("incidents", "data"),
            ]:
                db.execute(
                    f"UPDATE {table} SET {column}=replace({column},?,?)",
                    (route, legacy),
                )
        target = self.root / "clean-copy"
        checked_copy(path, target, "sample", {"simulation": True})
        self.assertNotIn(marker.encode(), target.read_bytes())
        migrated = Monitor(path, source)
        self.assertEqual(migrated.snapshot()["inventory"][0]["route"], route)
        with closing(migrated.connect()) as db:
            self.assertNotIn(marker, "".join(db.iterdump()))
        other = Monitor(self.root / "other", source)
        self.assertTrue(other.scan(T))
        self.assertNotEqual(other.snapshot()["inventory"][0]["route"], route)

    def test_history_expiry_preserves_unresolved(self):
        ident = self.a.snapshot()["incidents"][0]["id"]
        self.assertTrue(self.a.change(ident, "Resolved"))
        with closing(self.a.connect()) as db, db:
            db.execute("INSERT INTO models VALUES(?,?,?)", (T, "trend", "fixture"))
            db.execute("INSERT INTO outbox VALUES('old','email','{}',?,1,'sent')", (T,))
            db.execute("UPDATE changes SET t=?", (T,))
        self.a.source = lambda end: []
        self.assertTrue(self.a.scan(T + 31 * 86400))
        state = self.a.snapshot()
        self.assertEqual(len(state["history"]), 1)
        self.assertEqual(len(state["daily"]), 1)
        self.assertFalse(
            any(state[k] for k in ["inventory", "models", "changes", "delivery"])
        )
        self.assertTrue(state["incidents"])
        self.assertNotIn(ident, [r["id"] for r in state["incidents"]])

    def test_unbound_history_cannot_be_claimed_or_backed_up(self):
        with closing(self.a.connect()) as db, db:
            db.execute("DELETE FROM config WHERE k='workspace'")
        target = self.root / "unclaimed"
        with self.assertRaises(ValueError):
            checked_copy(self.file, target, "one", self.cfg["one"])
        self.assertFalse(target.exists())
        with self.assertRaises(ValueError):
            build(self.cfg, self.folder, False)
        with closing(self.a.connect()) as db:
            self.assertIsNone(db.execute("SELECT v FROM config WHERE k='workspace'").fetchone())

    def test_conflicting_keys_and_rotation_after_restart(self):
        new = rotate(self.cfg["one"], "analyst")
        with TestClient(build(self.cfg, self.folder, False)) as client:
            duplicate = [("X-Studio-Key", key) for key in (new, self.tokens[2])]
            self.assertEqual(client.get("/snapshot", headers=duplicate).status_code, 401)
            self.assertEqual(client.get("/snapshot", headers=headers(self.tokens[0])).status_code, 401)
            for key, name in [(new, "one"), (self.tokens[2], "two")]:
                response = client.get("/snapshot", headers=headers(key))
                self.assertEqual(response.json()["name"], name)
                self.assertEqual(response.headers["cache-control"], "no-store")
                self.assertNotIn(key, response.text)

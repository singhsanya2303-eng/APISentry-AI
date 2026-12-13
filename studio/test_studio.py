import json
import threading
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch
import urllib.request as url
from urllib.error import HTTPError

import monitor as m
import studio
import studio_capture as capture

NOW = 1800000000


class StudioTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.db = Path(temp.name) / "state.db"
        self.engine = m.Monitor(self.db, m.demo)

    def test_all_rules(self):
        self.engine.source = lambda end: m.demo(end) + [
            (end - 1, "GET", "/orders/13", "peer", 200, 1, "actor", 0)
        ]
        self.assertTrue(self.engine.scan(NOW))
        self.assertEqual(
            {i["kind"] for i in self.engine.snapshot()["incidents"]}, set(m.RULES)
        )

    def test_restart_dedup_and_reopen(self):
        self.engine.scan(NOW)
        item = self.engine.snapshot()["incidents"][0]
        self.assertTrue(self.engine.change(item["id"], "Resolved"))
        fresh = m.Monitor(self.db, m.demo)
        fresh.scan(NOW + 60)
        self.assertEqual(len(fresh.snapshot()["incidents"]), 5)
        self.assertEqual(
            next(
                i["state"]
                for i in fresh.snapshot()["incidents"]
                if i["id"] == item["id"]
            ),
            "Resolved",
        )
        fresh.scan(NOW + 1100)
        self.assertTrue(
            all(i["state"] == "Open" for i in fresh.snapshot()["incidents"])
        )

    def test_no_false_clean_on_error(self):
        self.engine.scan(NOW)

        def broken(end):
            raise IOError("sensitive-marker")

        self.engine.source = broken
        self.assertFalse(self.engine.scan(NOW + 1))
        result = self.engine.snapshot()
        self.assertTrue(result["problem"])
        self.assertNotIn("sensitive-marker", str(result))
        self.assertEqual(result["current"]["end"], NOW)

    def test_empty(self):
        self.assertEqual(m.analyze([], NOW, b"k")["findings"], [])

    def test_bounds(self):
        rows = [
            (ts, "GET", "/users/1", None, 200, 1, None)
            for ts in [NOW - 901, NOW - 900, NOW - 1, NOW]
        ]
        out = m.analyze(rows, NOW, b"k")
        self.assertEqual(out["count"], 2)
        self.assertEqual(out["missing"], 2)

    def test_no_identity_no_candidate(self):
        rows = [
            (
                NOW - 1,
                "GET",
                f"/users/{i}?actor_id=private-marker",
                "client-marker",
                200,
                1,
                None,
            )
            for i in range(8)
        ]
        out = m.analyze(rows, NOW, b"k")
        self.assertNotIn("marker", str(out))
        self.assertFalse(out["findings"])

    def test_repeats(self):
        rows = [
            (NOW - 1, "GET", "/users/1", "client-marker", 200, 1, "user-marker")
        ] * 5
        out = m.analyze(rows, NOW, b"k")
        self.assertFalse(out["findings"])
        self.assertNotIn("marker", str(out))

    def test_bounded_scan(self):
        rows = [(NOW - 1, "GET", "/users/1", None, 200, 1, None)] * (m.CAP + 1)
        out = m.analyze(rows, NOW, b"k")
        self.assertTrue(out["truncated"])
        self.assertEqual(out["count"], m.CAP)

    def test_reject_invalid_transition(self):
        self.assertFalse(self.engine.change("bad", "Archived"))

    def test_access_control(self):
        srv, link = studio.build_server(self.engine, "test", "Simulation")
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base, key = link.split("#")
        try:
            for headers in [
                {},
                {"X-Studio-Key": key, "Origin": "https://untrusted.invalid"},
                {"X-Studio-Key": key, "Host": "example.invalid"},
            ]:
                with self.assertRaises(HTTPError):
                    url.urlopen(
                        url.Request(base + "snapshot", headers=headers), timeout=3
                    )
            with url.urlopen(
                url.Request(base + "snapshot", headers={"X-Studio-Key": key}), timeout=3
            ) as response:
                self.assertEqual(json.load(response)["name"], "test")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_route_mask(self):
        route = type("Route", (), {"path": "/accounts/{account_id}/orders/{id}"})()
        safe = capture.safe_route(
            dict(route=route, path="/accounts/user-marker/orders/order-marker"), b"k"
        )
        self.assertNotIn("marker", safe)
        self.assertEqual(m.normalize(safe)[0], "/accounts/{id}/orders/{id}")

    def test_real_fastapi(self):
        try:
            from fastapi import FastAPI, Request
            from fastapi.testclient import TestClient
        except ImportError:
            self.skipTest(
                "Install FastAPI and httpx for the optional integration check"
            )
        app = FastAPI()

        @app.get("/orders/{order_id}")
        def get_order(order_id: int, request: Request):
            request.state.actor_id = "private-marker"
            return {"ok": True}

        import time

        with patch.object(Path, "home", return_value=self.db.parent):
            a = capture.StudioCapture(app)
            with TestClient(a) as client:
                for i in range(4):
                    self.assertEqual(
                        client.get(f"/orders/{i}?private=marker").status_code, 200
                    )
            a.items.join()
            source = studio.CaptureSource("Personal")
            end = int(time.time()) + 1
            rows = source(end)
            self.assertEqual(len(rows), 4)
            self.assertNotIn("marker", str(rows))
            self.assertEqual(
                m.analyze(rows, end, b"k")["findings"][0]["kind"], "Object access"
            )


if __name__ == "__main__":
    unittest.main()

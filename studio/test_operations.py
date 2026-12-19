import tempfile, unittest, hashlib, secrets, time, json
from pathlib import Path
from unittest.mock import patch
from contextlib import closing
import monitor as m
from operations import deliver, dispatch, inference

try:
    from fastapi.testclient import TestClient
    from hosted import build
    import httpx
except ImportError:
    TestClient = None


def fixtures():
    keys = [secrets.token_urlsafe(36) for _ in range(3)]
    h = [hashlib.sha256(k.encode()).hexdigest() for k in keys]
    return keys, {
        "one": {"simulation": True, "keys": {h[0]: "analyst", h[1]: "viewer"}},
        "two": {"simulation": True, "keys": {h[2]: "analyst"}},
    }


@unittest.skipUnless(TestClient, "optional hosted dependencies")
class Gateway(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.keys, self.config = fixtures()
        self.app = build(self.config, Path(temp.name), workers=False)
        self.engine = self.app.state.tenants["one"][0]
        self.engine.scan()
        self.client = TestClient(self.app)
        self.addCleanup(self.client.close)

    def req(self, i, path="/snapshot", method="GET"):
        return self.client.request(method, path, headers={"X-Studio-Key": self.keys[i]})

    def test_readiness_is_fresh_and_tenant_scoped(self):
        self.assertEqual(self.client.get("/readyz").status_code, 401)
        self.assertEqual(self.req(0, "/readyz").json()["mode"], "Simulation")
        self.assertEqual(self.req(1, "/readyz").status_code, 200)
        self.assertEqual(self.req(2, "/readyz").status_code, 503)
        with patch("hosted.time.time", return_value=time.time() + 180):
            self.assertEqual(self.req(0, "/readyz").status_code, 503)
        self.engine.problem = "test error"
        self.assertEqual(self.req(0, "/readyz").status_code, 503)
        self.assertEqual(self.client.get("/healthz").status_code, 200)

    def test_restart_requires_a_success_in_this_process(self):
        restarted = build(self.config, self.engine.file.parent, workers=False)
        with TestClient(restarted) as client:
            headers = {"X-Studio-Key": self.keys[0]}
            self.assertTrue(client.get("/snapshot", headers=headers).json()["current"])
            self.assertEqual(client.get("/readyz", headers=headers).status_code, 503)
            self.assertTrue(restarted.state.tenants["one"][0].scan())
            self.assertEqual(client.get("/readyz", headers=headers).status_code, 200)

    def test_anonymous(self):
        self.assertEqual(self.client.get("/snapshot").status_code, 401)
        self.assertIn('data-hosted="yes"', self.client.get("/").text)
        self.assertEqual(self.client.get("/healthz").json(), {"ok": True})

    def test_cross_tenant(self):
        state = self.req(0).json()
        ident = state["incidents"][0]["id"]
        self.assertFalse(self.req(2).json()["incidents"])
        self.assertEqual(
            self.req(2, "/incident/" + ident + "/Resolved", "POST").status_code, 404
        )
        self.assertEqual(self.req(2, "/snapshot?workspace=one").json()["name"], "two")
        self.assertEqual(self.req(0).json()["incidents"][0]["state"], "Open")

    def test_viewer(self):
        state = self.req(1).json()
        self.assertEqual(state["role"], "viewer")
        path = "/incident/" + state["incidents"][0]["id"] + "/Acknowledged"
        self.assertEqual(self.req(1, path, "POST").status_code, 403)
        self.assertEqual(self.req(1, "/scan", "POST").status_code, 403)
        self.assertEqual(self.req(0, path, "POST").status_code, 200)
        self.assertIn(
            "Acknowledged", [i["state"] for i in self.req(1).json()["incidents"]]
        )

    def test_keys_never_exported(self):
        for token in self.keys:
            self.assertNotIn(token, self.req(0).text)
        self.assertEqual(self.req(0).headers["cache-control"], "no-store")

    def test_ambiguous_key_refused(self):
        self.config["two"]["keys"] = self.config["one"]["keys"]
        with self.assertRaises(ValueError):
            build(self.config, Path("."), False)

    def test_no_external_demo_delivery(self):
        self.config["one"]["alerts"] = {"email": {}}
        with self.assertRaises(ValueError):
            build(self.config, Path("."), False)


class Jobs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "test.db"
        self.e = m.Monitor(self.db, m.demo, "test", ["email", "webhook"])
        self.now = 1800000000
        self.e.scan(self.now)
        self.config = dict(email={}, webhook={})

    def test_dedup_and_privacy(self):
        self.e.scan(self.now + 60)
        out = []
        dispatch(self.e, self.config, self.now + 60, lambda c, s, r: out.append(r))
        self.assertEqual(len(out), 2)
        self.assertEqual(out[0]["count"], 2)
        self.assertEqual(set(out[0]), {"event", "workspace", "rules", "at", "count"})
        self.assertEqual(out[0], out[1])

    def test_queue_recovery(self):
        def fail(*a):
            raise TimeoutError("private-marker")

        dispatch(self.e, self.config, self.now, fail)
        new = m.Monitor(self.db, m.demo, "test", ["email", "webhook"])
        sent = []
        for t in (59, 60, 61):
            dispatch(new, self.config, self.now + t, lambda c, s, r: sent.append(c))
        self.assertEqual(sorted(sent), ["email", "webhook"])
        self.assertNotIn("private-marker", str(new.snapshot()))

    def test_retry_budget(self):
        def fail(*a):
            raise OSError()

        for i in range(7):
            dispatch(self.e, self.config, self.now + i * 1000, fail)
        self.assertEqual(
            {d["state"] for d in self.e.snapshot()["delivery"]}, {"failed"}
        )

    def test_webhook_signature(self):
        import hmac

        with patch("operations.send_http") as f:
            deliver(
                "webhook",
                dict(url="https://example.invalid", signing_key="x" * 32),
                dict(event="ee"),
            )
            _, _, headers, raw = f.call_args.args
            self.assertEqual(
                headers["X-APISentry-Signature"],
                "sha256=" + hmac.new(b"x" * 32, raw, hashlib.sha256).hexdigest(),
            )

    def test_smtp_summary(self):
        with patch("operations.smtplib.SMTP_SSL") as mail:
            deliver(
                "email",
                dict(
                    host="mail.invalid",
                    sender="a@example.invalid",
                    recipient="b@example.invalid",
                    user="sender",
                    password="private-marker",
                ),
                dict(event="ee", count=2, workspace="alpha"),
            )
            msg = mail.return_value.__enter__.return_value.send_message.call_args.args[
                0
            ]
            self.assertNotIn("private-marker", str(msg))
            self.assertIn("incidents: 2", msg.get_content())

    def test_inference_period_and_failure(self):
        seen = []

        def fake(url, method, headers, body=None):
            seen.append(url)
            if method == "GET":
                raise TimeoutError("private-marker")
            self.assertEqual(len(json.loads(body)["feature_vectors"]), 15)
            self.assertNotIn("orders", str(body))
            return {"kmeans": {"anomaly_count": 1}}

        cfg = dict(origin="https://model.invalid", api_key="private-marker")
        for t in (0, 1, 899):
            inference(self.e, cfg, self.now + t, fake)
        self.assertEqual(len(seen), 2)
        models = str(self.e.snapshot()["models"])
        self.assertIn("Unavailable", models)
        self.assertIn("1 outlier", models)
        self.assertNotIn("private-marker", models)

    def test_no_analysis_of_stale_data(self):
        with patch("operations.send_http") as call:
            inference(
                self.e,
                dict(origin="https://model.invalid", api_key="test"),
                self.now + 200,
                call,
            )
            call.assert_not_called()

    def test_empty_is_not_clean_prediction(self):
        self.e.source = lambda end: []
        self.e.scan(self.now + 1)
        inference(
            self.e, dict(origin="https://model.invalid", api_key="test"), self.now + 1
        )
        self.assertEqual(
            {m["summary"] for m in self.e.snapshot()["models"]}, {"No traffic"}
        )

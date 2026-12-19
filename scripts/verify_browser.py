"""Optional local TLS test. Only launched on the new disposable cluster."""

import uvicorn, hashlib, threading, subprocess, tempfile, time, socket, os, secrets, sys
from datetime import datetime, timezone
from pathlib import Path
from contextlib import contextmanager
from playwright.sync_api import sync_playwright
from sqlalchemy.engine import make_url
from app.main import app
from app.db.session import SessionLocal
from app.models.traffic import APITrafficLog
import hosted, monitor


@contextmanager
def serve(app, ssl={}):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        server = uvicorn.Server(
            uvicorn.Config(
                app, access_log=False, log_level="error", loop="asyncio", **ssl
            )
        )
        th = threading.Thread(
            target=server.run, kwargs={"sockets": [sock]}, daemon=True
        )
        th.start()
        for _ in range(150):
            if server.started:
                break
            time.sleep(0.025)
        assert server.started
        try:
            yield ("https" if ssl else "http") + "://127.0.0.1:" + str(
                sock.getsockname()[1]
            )
        finally:
            server.should_exit = True
            th.join(5)


url = make_url(os.environ["DATABASE_URL"])
if (
    os.environ.get("BATCH1_TEMP_CLUSTER") != "yes"
    or url.host != "127.0.0.1"
    or url.username != "batch_admin"
    or url.database != "apisentry_gateb_retry"
):
    raise SystemExit("Use verify_postgres.py --browser")
secret = os.environ["API_KEY"]
password = url.password
dsn = os.environ["DATABASE_URL"].replace("postgresql+psycopg://", "postgresql://", 1)
end = int(time.time()) - 3
with SessionLocal() as db:
    for i, (ts, method, path, ip, code, ms, a) in enumerate(
        monitor.demo(end) + monitor.demo(end - 4600)
    ):
        db.add(
            APITrafficLog(
                timestamp=datetime.fromtimestamp(ts, timezone.utc),
                method=method,
                path=path,
                client_ip="192.0.2." + ip[5:],
                request_id="synthetic-" + str(i),
                status_code=code,
                response_time_ms=ms,
                actor_id=a,
            )
        )
    from app.models.user import User
    from app.core.security import hash_password

    login = secrets.token_urlsafe(24)
    db.add(
        User(
            username="review_analyst",
            email="review@example.invalid",
            hashed_password=hash_password(login),
            role="analyst",
        )
    )
    db.commit()
with tempfile.TemporaryDirectory() as tmp:
    cert = tmp + "/local.crt"
    key = tmp + "/local.key"
    subprocess.run(
        [
            "openssl",
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-keyout",
            key,
            "-out",
            cert,
            "-subj",
            "/CN=localhost",
            "-addext",
            "subjectAltName=IP:127.0.0.1",
        ],
        check=True,
        capture_output=True,
    )
    os.environ["SSL_CERT_FILE"] = cert
    os.environ["NODE_EXTRA_CA_CERTS"] = cert
    with serve(app, {"ssl_keyfile": key, "ssl_certfile": cert}) as origin:
        token = secrets.token_urlsafe(36)
        viewer = secrets.token_urlsafe(36)
        config = {
            "other": {
                "simulation": True,
                "keys": {hashlib.sha256(viewer.encode()).hexdigest(): "viewer"},
            },
            "personal": {
                "dsn": dsn,
                "capture_project": "browser",
                "keys": {hashlib.sha256(token.encode()).hexdigest(): "analyst"},
                "models": {"origin": origin, "api_key": secret},
            },
        }
        from manage import verify_source

        assert "Recent traffic found" in verify_source(config["personal"])
        from unittest.mock import patch
        from studio_capture import initialize, location, install, StudioCapture
        from fastapi import FastAPI
        from fastapi.testclient import TestClient

        with patch.object(Path, "home", return_value=Path(tmp)):
            initialize(location("browser"))
            gateway = hosted.build(config, Path(tmp), False)
        assert gateway.state.tenants["personal"][0].scan()
        with patch.object(Path, "home", return_value=Path(tmp)):
            sample = install(FastAPI(), project="browser")

            @sample.get("/browserprobe")
            def probe():
                return {}

            with TestClient(sample) as tc:
                assert tc.get("/browserprobe").status_code == 200
                layer = sample.middleware_stack
                while not isinstance(layer, StudioCapture):
                    layer = layer.app
                layer.items.join()
                from studio_capture import route_segment

                probe_path = "/" + route_segment("browserprobe", layer.key)
                assert "browserprobe" not in probe_path
        with serve(gateway) as addr, sync_playwright() as p:
            b = p.chromium.launch(
                executable_path=os.environ.get("STUDIO_TEST_CHROMIUM")
            )
            page = b.new_page(viewport={"width": 1440, "height": 1100})
            page.set_default_timeout(20000)
            page.goto(addr)
            page.locator("#credential").fill(token)
            page.get_by_role("button", name="Sign in").click()
            page.get_by_role("button", name="Run all checks").click()
            page.get_by_text("Export summary", exact=True).wait_for(timeout=90000)
            print(page.locator(".sr-summary").inner_text(), flush=True)

            assert page.locator('[data-state="failed"]').count() == 0
            assert page.locator('[data-state="skipped"]').count() == 3
            samples = {
                "cluster": {
                    "feature_vectors": [[i / 20, (i % 4) / 4] for i in range(40)]
                },
                "token": {
                    "features": {
                        "requests_per_minute": 12,
                        "unique_ips": 2,
                        "failed_requests_ratio": 0.02,
                        "token_reuse_count": 1,
                        "geo_distance_km": 10,
                    }
                },
                "payload": {"payloads": ["product=notebook", "color=blue"]},
            }
            for check, body in samples.items():
                response = page.request.post(
                    addr + "/review/" + check,
                    headers={"X-Studio-Key": token},
                    data=body,
                )
                assert response.status == 200, (check, response.status)
                data = response.json()
                if check == "cluster":
                    assert isinstance(data["kmeans"]["anomaly_count"], int)
                elif check == "token":
                    assert data["predicted_label"]
                else:
                    assert len(data["results"]) == 2 and all(
                        row["label"] in ("benign", "anomalous")
                        for row in data["results"]
                    )
                    assert "notebook" not in str(data)
                print("Optional gateway check passed", check, flush=True)
            page.get_by_role("button", name="Overview", exact=True).click()
            page.get_by_text("Latest security review", exact=False).wait_for()
            with page.expect_download() as download:
                page.get_by_role("button", name="Export", exact=True).click()
            raw = download.value.path().read_text()
            import json

            result = json.loads(raw)
            assert not any(key in raw for key in [token, secret, password])
            assert result["latestReview"]["finished"] == 7
            coverage = result["latestReview"]["coverage"]
            assert coverage["total"] == 10 and coverage["skipped"] == 3
            assert coverage["failed"] == coverage["pending"] == coverage["unknown"] == 0
            assert len(coverage["missingInputs"]) == 3
            assert result["scanWindow"]["status"] == "Live"
            assert result["latestReview"]["window"]["endUTC"].endswith("Z")
            reasons = {
                code
                for check in result["latestReview"]["checks"]
                for code in check["reasons"]
            }
            print("Coverage reasons", sorted(reasons), flush=True)
            assert "missing_policy" in reasons
            assert result["access"]["missingIdentity"] >= 1
            with SessionLocal() as session:
                assert (
                    session.query(APITrafficLog).filter_by(path=probe_path).count() == 1
                )
            assert gateway.state.tenants["personal"][0].source.health["pending"] == 0
            print("Verified combined export", result["health"])
            page.get_by_role("button", name="Integrations", exact=True).click()
            page.get_by_role("heading", name="Workspace health").wait_for()
            assert not any(x in raw for x in [viewer, probe_path, "browserprobe"])
            page.get_by_role("button", name="Sign out").click()
            page.locator("#credential").fill(viewer)
            page.get_by_role("button", name="Sign in").click()
            page.get_by_role("button", name="Export", exact=True).wait_for()
            assert page.get_by_role("button", name="Scan now").count() == 0
            assert page.get_by_role("button", name="Run all checks").count() == 0
            with page.expect_download() as other_download:
                page.get_by_role("button", name="Export", exact=True).click()
            other_raw = other_download.value.path().read_text()
            other = json.loads(other_raw)
            assert (
                other["latestReview"] is None
                and not other["incidents"]
                and not other["history"]
            )
            assert other["mode"] == "Simulation" and all(
                k not in other_raw for k in (token, viewer, secret, password)
            )
            print(
                "Browser switch: analyst to independent viewer, clean second export",
                flush=True,
            )
            # A locally intercepted test origin serves the compiled UI and forwards
            # API calls only to this process's ephemeral TLS server.
            from urllib.parse import urlsplit

            site = Path(
                os.environ.get("APISENTRY_FRONTEND_DIST", "frontend/dist")
            ).resolve()
            if (site / "index.html").is_file():
                ui = b.new_page()
                ui.set_default_timeout(15000)

                def handle(route):
                    u = urlsplit(route.request.url)
                    if u.netloc != "api.example.test":
                        return route.abort()
                    asset = (site / (u.path.lstrip("/") or "index.html")).resolve()
                    if asset.is_relative_to(site) and asset.is_file():
                        return route.fulfill(path=asset)
                    if u.path.startswith("/api/") or u.path in ("/health", "/ready"):
                        response = route.fetch(
                            url=origin + u.path + ("?" + u.query if u.query else ""),
                            max_redirects=0,
                            timeout=60000,
                        )
                        return route.fulfill(response=response)
                    return route.abort()

                ui.route("**/*", handle)
                ui.goto("https://api.example.test/")
                ui.locator('input[autocomplete="username"]').fill("review_analyst")
                ui.locator("input[type=password]").fill(login)
                ui.locator(".auth-submit").click()
                ui.get_by_role("button", name="Run all checks").click()
                ui.get_by_text("Export summary", exact=True).wait_for(timeout=90000)
                assert ui.locator('[data-state="failed"]').count() == 0
                assert ui.locator('[data-state="skipped"]').count() == 3
                print("Compiled frontend login and seven checks passed.")
            b.close()

"""Exercise the launcher, SDK, local dashboard and download in a disposable home."""

import json, os, threading
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from fastapi import FastAPI
from fastapi.testclient import TestClient
from playwright.sync_api import sync_playwright
import studio, studio_capture, start_here


def verify():
    with TemporaryDirectory() as tmp, patch.object(
        Path, "home", return_value=Path(tmp)
    ):
        with patch("builtins.input", side_effect=["0", "1", "bad name", "Shop", ""]):
            args = start_here.choose()
        assert args == ["studio.py", "--capture", "--project", "Shop"]
        engine = studio.Monitor(
            Path(tmp) / "history.db", studio.CaptureSource(args[-1])
        )
        engine.scan()
        server, url = studio.build_server(engine, args[-1], "Capture")
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with sync_playwright() as p:
                browser = p.chromium.launch(
                    executable_path=os.environ.get("STUDIO_TEST_CHROMIUM")
                )
                page = browser.new_page()
                page.set_default_timeout(8000)
                page.goto(url)
                page.get_by_text("Empty", exact=True).first.wait_for()
                page.get_by_text("Connect your first app", exact=True).first.click()
                assert (
                    'project="Shop"'
                    in page.locator("details.setup pre").first.inner_text()
                )
                app = FastAPI()
                studio_capture.install(app, project=args[-1])

                @app.get("/orders/{order_id}")
                def order(order_id: str):
                    return {"ok": True}

                with TestClient(app) as client:
                    assert (
                        client.get("/orders/private-example?test=ignored").status_code
                        == 200
                    )
                    assert studio_capture.flush(client.app)
                engine.last_attempt = 0
                with page.expect_response(
                    lambda response: response.url.endswith("/snapshot")
                    and response.status == 200
                    and response.json().get("current", {}).get("count") == 1
                ):
                    page.get_by_role("button", name="Scan now").click()
                page.get_by_text("Live", exact=True).first.wait_for()
                with page.expect_download() as download:
                    page.get_by_role("button", name="Export", exact=True).click()
                raw = download.value.path().read_text()
                window = json.loads(raw)["scanWindow"]
                assert window["requests"] == 1 and window["status"] == "Live", (
                    "Dashboard export did not match the synchronized scan: "
                    f"requests={window['requests']}, status={window['status']}"
                )
                assert "private-example" not in raw and "/orders" not in raw
                browser.close()
        finally:
            server.shutdown()
            server.server_close()
    print("Fresh project passed. Empty -> Live, one request, sanitized export.")


if __name__ == "__main__":
    verify()

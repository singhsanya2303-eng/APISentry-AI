"""Chromium smoke test for the built console, using synthetic data."""

from pathlib import Path
import os, json
from playwright.sync_api import sync_playwright


def smoke():
    with sync_playwright() as p:
        browser = p.chromium.launch(
            executable_path=os.environ.get("STUDIO_TEST_CHROMIUM")
        )
        page = browser.new_page()
        page.set_default_timeout(10000)
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.on(
            "request",
            lambda r: (
                errors.append("Unexpected remote request")
                if r.url.startswith(("http:", "https:"))
                else None
            ),
        )
        page.goto(Path(__file__).with_name("Preview.html").resolve().as_uri())

        def click(name):
            page.get_by_role("button", name=name, exact=True).click()

        click("Run all checks")
        page.get_by_text("Export summary", exact=True).wait_for()
        page.get_by_text("Optional inputs missing", exact=False).wait_for()
        with page.expect_download() as subset:
            click("Export summary")
        partial = json.loads(subset.value.path().read_text())
        assert partial["coverage"]["skipped"] == 3
        assert len(partial["coverage"]["missingInputs"]) == 3
        assert all(r["nextStep"] for r in partial["checks"] if r["phase"] == "skipped")
        page.locator(".sr-config summary").click()
        page.locator("textarea").fill(
            '{"features":{"marker":2},"feature_vectors":[[1],[2],[3]],"payloads":["example-private-sample"]}'
        )
        click("Run all checks")
        page.get_by_text("10/10 finished", exact=False).wait_for()
        click("Overview")
        with page.expect_download() as download:
            click("Export")
        raw = download.value.path().read_text()
        report = json.loads(raw)
        assert report["latestReview"]["finished"] == 10
        assert len(report["latestReview"]["checks"]) == 10
        assert report["latestReview"]["coverage"]["missingInputs"] == []
        assert report["latestReview"]["coverage"]["skipped"] == 0
        assert "example-private-sample" not in raw
        assert report["formatVersion"] == 2
        assert report["dailyUTC"] and report["relatedGroups"] >= 1
        assert "/api/v1/orders" not in raw
        click("History")
        click("Daily reports")
        page.get_by_text("Peak requests", exact=True).first.wait_for()
        with page.expect_download() as csv:
            click("Save CSV")
        daily = csv.value.path().read_text()
        assert "simulation," in daily and "/api/" not in daily and "example-private" not in daily
        click("API routes")
        click("30-day inventory")
        page.get_by_text("First seen", exact=True).first.wait_for()
        page.locator("nav").get_by_role("button", name="Incidents").click()
        page.get_by_role("heading", name="Related signals", exact=False).wait_for()
        page.get_by_role("button", name="Policy mismatch", exact=True).first.click()
        click("Close")
        click("Integrations")
        page.get_by_role("heading", name="Workspace health").wait_for()
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth") <= 390
        for width, height in [(1440, 960), (390, 844)]:
            page.set_viewport_size({"width": width, "height": height})
            for action, state in [("Resolve", "Resolved"), ("Reopen", "Open")]:
                page.locator("nav").get_by_role("button", name="Incidents").click()
                page.get_by_role(
                    "button", name="Policy mismatch", exact=True
                ).first.click()
                drawer = page.get_by_role("dialog")
                drawer.get_by_role("button", name="Object access", exact=True).click()
                drawer.get_by_role("button", name="Policy mismatch", exact=True).click()
                assert drawer.evaluate("e=>e.scrollWidth<=e.clientWidth")
                drawer.get_by_role("button", name=action, exact=True).click()
                drawer.wait_for(state="hidden")
                click("Overview")
                assert page.evaluate("document.documentElement.scrollWidth") <= width
                with page.expect_download() as download:
                    click("Export")
                raw = download.value.path().read_text()
                data = json.loads(raw)
                assert data["scanWindow"]["status"] == "Simulation"
                assert (
                    next(
                        x for x in data["incidents"] if x["kind"] == "Policy mismatch"
                    )["state"]
                    == state
                )
                assert (
                    "/api/v1/orders" not in raw and "example-private-sample" not in raw
                )
            print(width, "triage and export passed")
        assert not errors
        browser.close()
        print("Browser checks passed. Synthetic data only.")


if __name__ == "__main__":
    smoke()

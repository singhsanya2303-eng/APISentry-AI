"""Run directly against the pages in the signed APK using Chromium."""
import json,os,zipfile,time
from pathlib import Path
from playwright.sync_api import sync_playwright
out=Path(__file__).resolve().parents[1]/"out"
with zipfile.ZipFile(out/"APISentry-Beta.apk") as z:
    assert z.testzip() is None
    pages={f:z.read("assets/"+f+".html") for f in ["home","demo","hosted"]}
    assert set(x for x in z.namelist() if x.startswith("assets/"))==set("assets/"+f+".html" for f in pages)
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.getenv("STUDIO_TEST_CHROMIUM"))
    def test(width,height):
        page=browser.new_page(viewport=dict(width=width,height=height))
        page.set_default_timeout(5000)
        dialogs=[];errors=[];calls=[];fixture={}
        page.on("pageerror",lambda e:errors.append(str(e)))
        def dialog(d):
            dialogs.append((d.message,d.default_value))
            d.dismiss()
        page.on("dialog",dialog)
        offline = False
        def serve(route):
            name=route.request.url.split("/")[-1]
            if name in pages:
                route.fulfill(body=pages[name],content_type="text/html; charset=utf-8")
            elif name=="snapshot":
                calls.append(route.request.headers.get("x-studio-key"))
                if offline:
                    route.abort()
                elif calls[-1]=="test-analyst":
                    route.fulfill(json=dict(fixture,role="analyst",name="analyst-fixture",review_enabled=True))
                elif calls[-1]=="test-viewer":
                    route.fulfill(json=fixture)
                else:route.fulfill(status=401,json={"detail":"Denied"})
            else:route.abort()
        page.route("**/*",serve)
        def go(name):
            page.goto("https://studio.example.test/"+name)
            assert page.evaluate("document.documentElement.scrollWidth")<=width
        go("home")
        if width==390:page.screenshot(path=out/"home.png",animations="disabled")
        field=page.locator("#address")
        for url in ["http://example.com","https://example.com/abc","https://user@studio.example.test","https://localhost"]:
            field.fill(url);page.locator(".primary").click()
            assert not dialogs and page.locator("#error").inner_text()
        field.fill("https://studio.example.test:8443/")
        page.locator(".primary").click()
        assert dialogs.pop()==("studio.connect","https://studio.example.test:8443")
        page.locator("#demo").click()
        assert dialogs.pop()==("studio.demo","")
        go("demo")
        def click(text):page.get_by_role("button",name=text,exact=True).first.click()
        if width==390:page.screenshot(path=out/"dashboard.png")
        click("Run all checks")
        page.get_by_text("Export summary",exact=True).wait_for()
        click("Export summary")
        command,report=dialogs.pop()
        assert command=="studio.export" and json.loads(report)
        assert json.loads(report)["coverage"]["skipped"] == 3
        click("Overview")
        click("Print report")
        assert dialogs.pop()==("studio.print","")
        click("Export")
        command,report=dialogs.pop()
        assert command=="studio.export" and json.loads(report)["scanWindow"]["simulation"]
        assert not calls and "/api/v1/orders" not in report
        click("History")
        click("Daily reports")
        click("Save CSV")
        command, csv = dialogs.pop()
        assert command == "studio.csv" and "simulation," in csv and "/api/" not in csv
        fixture.update(page.evaluate("window.__PREVIEW__"))
        fixture.update(name="test-team",role="viewer",mode="PostgreSQL")
        go("hosted")
        page.get_by_label("Workspace key").fill("synthetic-only")
        click("Sign in")
        page.get_by_role("alert").wait_for()
        assert calls==["synthetic-only"] and not errors,(calls,errors)
        assert dialogs.pop()==("studio.alerts","off")
        page.get_by_label("Workspace key").fill("test-analyst")
        click("Sign in")
        page.get_by_role("button",name="Run all checks").wait_for()
        click("Sign out")
        assert dialogs.pop()==("studio.exit","")
        go("hosted")
        page.get_by_label("Workspace key").fill("test-viewer")
        click("Sign in")
        page.get_by_role("heading",name="Security overview").wait_for()
        assert not page.get_by_role("button",name="Run all checks").count()
        assert not page.get_by_role("button",name="Scan now").count()
        page.set_viewport_size(dict(width=height,height=width))
        assert page.evaluate("document.documentElement.scrollWidth")<=height
        page.set_viewport_size(dict(width=width,height=height))
        offline=True
        page.evaluate("window.dispatchEvent(new Event('studio-resume'))")
        page.get_by_text("Last values may be stale",exact=False).first.wait_for()
        offline=False
        page.evaluate("window.dispatchEvent(new Event('studio-resume'))")
        page.get_by_text("Last values may be stale",exact=False).first.wait_for(state="hidden")
        click("Export")
        command,report=dialogs.pop()
        assert command=="studio.export" and "analyst-fixture" not in report
        click("Tab alerts")
        assert dialogs.pop()==("studio.alerts","on")
        fixture["current"]["end"]=int(time.time())+30
        fixture["incidents"].append(dict(fixture["incidents"][0],id="0123456789af",level="High",state="Open"))
        def poll():
            scan=page.locator("section").filter(has=page.get_by_text("Traffic source",exact=True)).locator("p").first
            previous=scan.inner_text()
            with page.expect_response("**/snapshot") as answer:
                page.evaluate("window.dispatchEvent(new Event('studio-resume'))")
            assert answer.value.status==200
            page.wait_for_function("""previous => {
                const section = Array.from(document.querySelectorAll("section"))
                    .find(item => item.querySelector("small")?.textContent === "Traffic source");
                return section?.querySelector("p")?.textContent !== previous;
            }""",previous)
        with page.expect_event("dialog") as incident_alert:
            poll()
        assert (incident_alert.value.message,incident_alert.value.default_value)==("studio.alerts","incident")
        assert dialogs==[("studio.alerts","incident")],(dialogs,errors)
        dialogs.clear()
        fixture["current"]["end"]=int(time.time())-30
        poll()
        assert not dialogs
        click("Tab alerts")
        assert dialogs.pop()==("studio.alerts","off")
        click("Sign out")
        assert dialogs.pop()==("studio.exit","") and not errors,errors
        page.close()
        print(width,"home, demo, checks, exports, print bridge, role change, reconnect, resize, hosted login, alert dedup and sign-out passed")
    for dims in [(390,844),(320,640),(430,932)]:test(*dims)
    browser.close()

"""Real headless browser fixtures. No customer connections or response actions."""
import json
import os
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "secops-search-evidence"
OUT.mkdir(exist_ok=True)

def exercise(browser, width):
    context = browser.new_context(viewport={"width": width, "height": 1000})
    queries, promoted, imports = [], [], []
    saved = []
    hostile = "<img src=x onerror=window.bad=1>"
    row = {"EventId": "e" * 64, "TimeGenerated": 1794844800000, "Computer": hostile,
           "Severity": "high", "Title": "Encoded PowerShell", "RawData": "{\"message\":\"untrusted evidence\"}"}
    def route(req):
        path = req.request.url.split("secops.test", 1)[1]
        if path == "/search":
            return req.fulfill(content_type="text/html", body=(ROOT / "app/secops-search.html").read_text())
        if path == "/siem/v1/schema":
            return req.fulfill(json={"columns": list(row)})
        if path == "/siem/v1/sources":
            return req.fulfill(json={"sources": [{"source": "sentinel", "events": 12, "alerts": 2, "pending_alerts": 1, "last_ingested_ms": 1794844800000}]})
        if path == "/siem/v1/saved":
            if req.request.method == "POST":
                saved.append({"id": "hunt-1", **req.request.post_data_json})
                return req.fulfill(status=201, json={"id": "hunt-1"})
            return req.fulfill(json={"queries": saved})
        if path == "/siem/v1/query":
            body = req.request.post_data_json
            queries.append(body)
            if "join" in body["query"]:
                return req.fulfill(status=400, json={"detail": "Unsupported operator: join"})
            return req.fulfill(json={"columns": list(row), "rows": [row], "truncated": True, "elapsed_ms": 12})
        if path == "/siem/v1/validate":
            return req.fulfill(json={"valid": True})
        if path == "/siem/v1/promote":
            promoted.append(req.request.post_data_json)
            return req.fulfill(status=202, json={"event": {"situation_id": "situation-1"}})
        if path == "/siem/v1/ingest/generic":
            imports.append(req.request.post_data_json)
            return req.fulfill(status=202, json={"accepted": 1})
        return req.fulfill(status=404, json={})
    context.route("https://secops.test/**", route)
    page = context.new_page()
    errors = []
    page.on("pageerror", lambda error: errors.append(str(error)))
    page.on("dialog", lambda dialog: dialog.accept())
    page.goto("https://secops.test/search")
    page.get_by_text("Connected to SecOps.", exact=False).wait_for()
    page.get_by_role("button", name="Run query", exact=True).click()
    page.get_by_text("Result limit reached.", exact=False).wait_for()
    assert len(queries) == 1 and queries[0]["end_ms"] > queries[0]["start_ms"]
    assert page.locator("#rows img").count() == 0 and page.evaluate("window.bad") is None
    page.get_by_role("button", name="Inspect", exact=True).click()
    page.get_by_role("button", name="Send to triage", exact=True).click()
    page.get_by_role("link", name="Open situation").wait_for()
    assert promoted == [{"event_id": "e" * 64}]
    page.get_by_role("button", name="Close", exact=True).click()
    page.get_by_role("button", name="Inspect", exact=True).click()
    page.get_by_role("button", name="Search this host", exact=True).click()
    assert page.locator("#query").input_value() == 'Logs\n| where Computer =~ ' + json.dumps(hostile) + '\n| order by TimeGenerated desc\n| take 100'
    assert len(queries) == 1
    if not page.locator("#huntTools").evaluate("el => el.open"):
        page.get_by_text("Hunt tools", exact=True).click()
    page.get_by_role("button", name="Shield and Defender alerts", exact=True).click()
    assert "connector:defender:" in page.locator("#query").input_value()
    page.get_by_label("Saved hunt name").fill("PowerShell hunt")
    page.get_by_role("button", name="Save hunt", exact=True).click()
    page.get_by_text("Hunt saved to this tenant workspace.").wait_for()
    assert len(saved) == 1
    page.locator("#query").fill("Logs | join OtherTable")
    page.get_by_role("button", name="Run query", exact=True).click()
    page.locator("#resultStatus").get_by_text("Unsupported operator: join").wait_for()
    page.locator("#batch").set_input_files({"name": "events.json", "mimeType": "application/json",
        "buffer": json.dumps({"events": [{"id": "one", "message": "authorized fixture"}]}).encode()})
    page.get_by_text("1 events ready.", exact=False).wait_for()
    assert not imports
    page.locator("#importConsent").check()
    page.get_by_role("button", name="Ingest batch", exact=True).click()
    page.get_by_text("1 events accepted.", exact=False).wait_for()
    assert len(imports) == 1
    page.locator("#query").fill("SecurityEvent\n| where Severity == \"high\"\n| take 100")
    page.get_by_role("button", name="Run query", exact=True).click()
    page.get_by_text("Search complete.", exact=True).wait_for()
    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), f"Horizontal overflow at {width}"
    page.screenshot(path=str(OUT / f"secops-search-{width}.png"), full_page=True)
    assert not errors, errors
    context.close()

with sync_playwright() as p:
    browser = p.chromium.launch(headless=True, executable_path=os.environ.get("CHROMIUM_PATH"))
    for width in (1440, 390):
        exercise(browser, width)
    browser.close()
print("SecOps browser fixtures passed at 1440px and 390px")

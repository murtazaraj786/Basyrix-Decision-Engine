"""Headless browser verification. Fixtures only: no customer sites, uploads or host actions."""
from pathlib import Path
import json
import os
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
ARTIFACTS = Path(os.environ.get("SHIELD_TEST_ARTIFACTS", "/tmp/shield-browser-evidence"))
ARTIFACTS.mkdir(parents=True, exist_ok=True)
DEFAULT = {"mode": "monitor", "classifiers": ["credential", "private_key", "email", "payment_card", "custom_keyword"], "keywords": [], "blocked_apps": [], "allowed_apps": [], "block_uninspectable_files": False}


def management(browser):
    ctx = browser.new_context(viewport={"width": 1440, "height": 1000})
    devices, requests = [], []
    policy = {"version": 0, "policy": DEFAULT.copy()}

    def route(req):
        path = req.request.url.split("spyshield.test", 1)[1]
        method = req.request.method
        if path == "/protection":
            return req.fulfill(content_type="text/html", body=(ROOT / "app/spyshield-protection.html").read_text())
        if path == "/spyshield/security/overview":
            return req.fulfill(json={"devices": {"enrolled": len(devices), "connected": len(devices)}, "last_24_hours": []})
        if path == "/spyshield/me":
            return req.fulfill(json={"roles": ["tenant_admin"], "plan": "enterprise"})
        if path == "/spyshield/devices" and method == "POST":
            body = req.request.post_data_json
            requests.append(body)
            devices.append({"id": "device-1", "label": body["label"], "platform": body["platform"], "organization": body["organization"], "capabilities": ["scan", "lock"], "last_seen": "2026-11-16T12:00:00Z"})
            return req.fulfill(status=201, json={"id": "device-1", "device_token": "a" * 64})
        if path == "/spyshield/devices":
            return req.fulfill(json={"devices": devices})
        if path.endswith("/events"):
            return req.fulfill(json={"events": [{"kind": "ai_submission", "created_at": "2026-11-16T12:00:00Z", "attempts": 1, "delivered_at": None, "metadata": json.dumps({"app": "chatgpt", "classifiers": ["credential"], "action": "block"})}]})
        if path.endswith("/commands"):
            return req.fulfill(json={"commands": []})
        if path.startswith("/spyshield/security/policy"):
            if method == "PUT":
                body = req.request.post_data_json
                requests.append(body)
                policy.update(version=policy["version"] + 1, policy=body["policy"])
            return req.fulfill(json=policy)
        return req.fulfill(status=404, json={"detail": "Not a fixture route"})

    ctx.route("https://spyshield.test/**", route)
    page = ctx.new_page()
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.goto("https://spyshield.test/protection")
    page.get_by_text("Protection status loaded.", exact=True).wait_for()
    page.locator("#label").fill("Work laptop <img src=x onerror=alert(1)>")
    page.locator("#consent").check()
    page.get_by_role("button", name="Create device credential").click()
    page.locator("#tokenPanel").wait_for(state="visible")
    assert page.locator("#token").input_value() == "a" * 64
    assert page.locator("#devices img").count() == 0
    page.get_by_role("button", name="I have saved it").click()
    assert page.locator("#token").input_value() == ""
    page.locator(".device").click()
    page.get_by_text("SecOps delivery pending", exact=False).wait_for()
    page.locator("#mode").select_option("block")
    page.locator("#keywords").fill("Project Confidential")
    page.get_by_role("button", name="Save policy").click()
    page.get_by_text("Policy saved.", exact=False).wait_for()
    assert requests[-1]["policy"]["mode"] == "block"
    for width in (1440, 390):
        page.set_viewport_size({"width": width, "height": 1000})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), f"Horizontal overflow at {width}"
        page.screenshot(path=str(ARTIFACTS / f"shield-protection-{width}.png"), full_page=True)
    assert not errors, errors
    ctx.close()


def composer(browser, mode, text, attachment=False, change_policy=False):
    ctx = browser.new_context()
    policy = {**DEFAULT, "mode": mode}
    fixture = """<!doctype html><html><body><form><textarea id='prompt-textarea'></textarea><input id='file' type='file'><button data-testid='send-button' type='submit'>Send</button></form><script>
window.sent=0;window.uploads=0;window.evidence=[];
document.querySelector('form').addEventListener('submit', e => {e.preventDefault();window.sent++});
document.querySelector('#file').addEventListener('change', () => window.uploads++);
window.protectionPolicy=POLICY;window.policyVersion=1;
window.chrome={runtime:{sendMessage:async m => {if(m.type==='policy')return {configured:true,protection:{version:window.policyVersion,policy:window.protectionPolicy},stale:false};window.evidence.push(m);return {accepted:true}}}};
</script></body></html>""".replace("POLICY", json.dumps(policy))
    ctx.route("https://chatgpt.com/**", lambda r: r.fulfill(content_type="text/html", body=fixture))
    page = ctx.new_page()
    page.goto("https://chatgpt.com/")
    page.add_script_tag(content=(ROOT / "extensions/shield-browser/policy.js").read_text())
    page.add_script_tag(content=(ROOT / "extensions/shield-browser/content.js").read_text())
    page.wait_for_timeout(100)
    if attachment:
        page.locator("#file").set_input_files({"name": "notes.txt", "mimeType": "text/plain", "buffer": text.encode()})
    else:
        page.locator("#prompt-textarea").fill(text)
        page.get_by_role("button", name="Send", exact=True).click()
    page.wait_for_timeout(100)
    key = "uploads" if attachment else "sent"
    if mode == "block" or mode == "warn":
        assert page.evaluate(f"window.{key}") == 0, f"{mode} leaked {key} before intervention"
        if mode == "warn":
            if change_policy:
                page.evaluate("window.protectionPolicy={...window.protectionPolicy,mode:'block'};window.policyVersion=2;window.dispatchEvent(new Event('focus'))")
                page.wait_for_timeout(100)
            # The dialog's closed shadow root is intentionally not inspected by page scripts.
            # Its keyboard trap moves from Return to Continue once.
            page.keyboard.press("Tab")
            page.keyboard.press("Enter")
            page.wait_for_timeout(100)
            assert page.evaluate(f"window.{key}") == (0 if change_policy else 1), "Warn override ignored content/policy boundaries"
    else:
        assert page.evaluate(f"window.{key}") == 1
    evidence = page.evaluate("window.evidence")
    assert evidence
    assert text not in json.dumps(evidence), "Raw content left the content script"
    ctx.close()


with sync_playwright() as p:
    executable = os.environ.get("CHROMIUM_PATH")
    browser = p.chromium.launch(headless=True, **({"executable_path": executable} if executable else {}))
    management(browser)
    for mode in ("monitor", "warn", "block"):
        composer(browser, mode, "api_key=example-secret-value-123456")
        composer(browser, mode, "api_key=example-secret-value-123456", attachment=True)
    composer(browser, "warn", "api_key=example-secret-value-123456", change_policy=True)
    composer(browser, "warn", "api_key=example-secret-value-123456", attachment=True, change_policy=True)
    browser.close()
print("Shield browser checks passed: responsive management, policy updates, prompt and pre-upload file enforcement, warn override and content minimization.")

import http.client
import json
import threading
import time

import pytest

PIL = pytest.importorskip("PIL")
from PIL import Image, ImageDraw  # noqa: E402

from munchkin.agent import Settings  # noqa: E402
from munchkin.companion.brain import Brain, EventBus  # noqa: E402
from munchkin.companion.desktop import Desktop, NullOverlay, Screen, scale_for  # noqa: E402
from munchkin.companion.server import CompanionServer  # noqa: E402

from .conftest import FakeClient, message, text, tool_use  # noqa: E402


def grabber(w=2880, h=1800, mon=None):
    """A fake Retina display: 2880x1800 physical pixels, 1440x900 logical points."""
    img = Image.new("RGB", (w, h), (240, 240, 240))
    ImageDraw.Draw(img).rectangle((100, 100, 900, 300), fill=(200, 0, 0))
    mon = mon or {"left": 0, "top": 0, "width": 1440, "height": 900}
    return lambda: (img.copy(), dict(mon))


class FakeInput:
    def __init__(self):
        self.calls = []
        self.pos = (10, 10)

    def __getattr__(self, name):
        def rec(*a, **k):
            self.calls.append((name, a, k))
        return rec

    def position(self):
        return self.pos


def cu(id_, name, inp):
    b = tool_use(id_, name, inp)
    b.toolset_name = "computer"
    return b


def drain(q, timeout=2.0):
    out, end = [], time.time() + timeout
    while time.time() < end:
        try:
            out.append(q.get(timeout=0.05))
        except Exception:
            if out:
                break
    return out


# -- coordinates --------------------------------------------------------------------------

def test_scale_fits_model_limits():
    s = scale_for(2880, 1800)
    w, h = round(2880 * s), round(1800 * s)
    assert max(w, h) <= 1600 and -(-w // 28) * -(-h // 28) <= 4784
    assert scale_for(1024, 768) == 1.0


def test_retina_mapping_round_trip():
    shot = Screen(grabber()).capture()
    mw, mh = shot.model_size
    assert shot.to_screen(mw, mh) == (1440, 900)        # model corner -> logical corner
    assert shot.to_screen(0, 0) == (0, 0)
    x, y = shot.to_model(720, 450)
    assert abs(x - mw / 2) <= 1 and abs(y - mh / 2) <= 1


def test_offset_monitor_mapping():
    shot = Screen(grabber(1920, 1080, {"left": -1920, "top": 100, "width": 1920, "height": 1080})).capture()
    assert shot.to_screen(0, 0) == (-1920, 100)


def test_change_detection():
    sc = Screen(grabber())
    a, b = sc.capture(), sc.capture()
    assert not Screen.changed(a, b)
    img = Image.new("RGB", (2880, 1800), (0, 0, 0))
    c = Screen(lambda: (img, {"left": 0, "top": 0, "width": 1440, "height": 900})).capture()
    assert Screen.changed(a, c)


# -- computer toolset executor ------------------------------------------------------------

def test_desktop_executes_and_maps_coordinates():
    fake = FakeInput()
    d = Desktop(Screen(grabber()), input_backend=fake)
    content, digest = d.run("screenshot", {})
    assert content[0]["type"] == "image" and digest
    mw, mh = d.screen.last.model_size
    d.run("left_click", {"coordinate": [mw // 2, mh // 2]})
    name, _, kw = fake.calls[-1]
    assert name == "click" and abs(kw["x"] - 720) <= 1 and abs(kw["y"] - 450) <= 1
    d.run("key", {"text": "ctrl+shift+t"})
    assert fake.calls[-1][0] == "hotkey" and fake.calls[-1][1] == ("ctrl", "shift", "t")
    d.run("type", {"text": "hello"})
    assert fake.calls[-1][0] == "write"
    with pytest.raises(ValueError):
        d.run("left_click", {"coordinate": [mw + 50, 10]})


def test_tiers_and_preview():
    d = Desktop(Screen(grabber()), input_backend=FakeInput())
    assert d.tier_for("screenshot") == "screen" and d.tier_for("zoom") == "screen"
    assert d.tier_for("left_click") == "control" and d.tier_for("type") == "control"
    assert d.tier_for("something_new") not in ("screen", "control")  # unknown members fail closed
    d.run("screenshot", {})
    prev = d.preview("left_click", {"coordinate": [100, 100]})
    assert prev["image"].startswith("data:image/jpeg;base64,")


# -- brain --------------------------------------------------------------------------------

def make_brain(policy, audit, script, **kw):
    fake = FakeInput()
    screen = Screen(grabber())
    desktop = Desktop(screen, NullOverlay(), input_backend=fake)
    brain = Brain(FakeClient(script), policy, audit, Settings(), screen, NullOverlay(), desktop=desktop, **kw)
    return brain, fake


def test_brain_point_and_auto_look(policy, audit):
    def script(params):
        msgs = params["messages"]
        if len(msgs) == 1:
            assert msgs[0]["content"][0]["type"] == "image"  # screenshot attached automatically
            return message(tool_use("p1", "point_at", {"coordinate": [100, 50], "label": "fake domain"}))
        return message(text("That's a lookalike domain."))

    brain, _ = make_brain(policy, audit, script)
    q = brain.bus.subscribe()
    brain._handle("is this legit?")
    evs = drain(q)
    types = [e["type"] for e in evs]
    assert "point" in types and "say_done" in types
    pt = next(e for e in evs if e["type"] == "point")
    assert 0 < pt["x"] < 1 and pt["label"] == "fake domain"
    assert next(e for e in evs if e["type"] == "say_done")["text"] == "That's a lookalike domain."


def test_brain_control_needs_phone_approval(policy, audit):
    def script(params):
        msgs = params["messages"]
        if len(msgs) == 1:
            return message(text("Closing it."), cu("c1", "key", {"text": "ctrl+w"}), cu("c2", "screenshot", {}))
        results = msgs[-1]["content"]
        assert all(r["toolset_name"] == "computer" for r in results)
        script.results = results
        return message(text("ok"))

    brain, fake = make_brain(policy, audit, script)
    q = brain.bus.subscribe()

    def approver():
        for _ in range(100):
            for e in drain(q, 0.1):
                if e["type"] == "approval":
                    assert e["tool"] == "key" and e["summary"] == "press ctrl+w"
                    brain.resolve_approval(e["id"], True)
                    return
    t = threading.Thread(target=approver)
    t.start()
    brain._handle("close that tab")
    t.join(5)
    assert ("hotkey", ("ctrl", "w"), {}) in fake.calls
    assert not any(r.get("is_error") for r in script.results)
    log = audit.path.read_text()
    assert '"phone_approval"' in log and '"approver": "human"' in log


def test_denied_control_stops_the_batch(policy, audit):
    def script(params):
        msgs = params["messages"]
        if len(msgs) == 1:
            return message(cu("c1", "left_click", {"coordinate": [10, 10]}), cu("c2", "type", {"text": "x"}))
        script.results = msgs[-1]["content"]
        return message(text("ok"))

    brain, fake = make_brain(policy, audit, script)
    brain.approvals.timeout = 0.2  # nobody answers -> deny
    brain._handle("click it")
    first, second = script.results
    assert first["is_error"] and "declined" in first["content"]
    assert second["is_error"] and second["content"].startswith("Not executed")
    assert all(r["toolset_name"] == "computer" for r in script.results)
    assert not any(c[0] in ("click", "write") for c in fake.calls)


def test_guard_alerts_and_dedupes(policy, audit):
    brain, _ = make_brain(policy, audit, lambda p: message(text("unused")))
    verdict = {"risk": "high", "finding": "Credential form on lookalike domain", "say": "Careful!", "point_x": 40, "point_y": 20, "label": "here"}
    calls = []

    def create(**params):
        calls.append(params)
        from types import SimpleNamespace as NS
        return NS(content=[NS(type="text", text=json.dumps(verdict))], stop_reason="end_turn", usage=None)

    brain.client.create = create
    q = brain.bus.subscribe()
    shot = brain.screen.capture()
    brain.guard_check(shot)
    evs = drain(q)
    assert any(e["type"] == "guard_alert" and e["risk"] == "high" for e in evs)
    assert any(e["type"] == "point" for e in evs)
    assert calls[0]["output_config"]["format"]["type"] == "json_schema"
    brain.guard_check(shot)  # same finding within 5 minutes: no second alert
    assert not any(e["type"] == "guard_alert" for e in drain(q, 0.3))


def test_guard_requires_screen_allow(tmp_path, audit):
    from munchkin.policy import load_policy

    p = tmp_path / "p.toml"
    p.write_text('[tiers]\nscreen="ask"\ncontrol="deny"\n')
    brain, _ = make_brain(load_policy(str(p)), audit, lambda p: message(text("x")))
    assert brain.set_guard(True) is False
    assert brain.auto_look is False


def test_stop_cancels_turn(policy, audit):
    def script(params):
        brain.stop()  # user taps Stop while the model is answering
        return message(cu("c1", "key", {"text": "a"}))

    brain, fake = make_brain(policy, audit, script)
    brain._handle("type a")
    assert not fake.calls


# -- server ---------------------------------------------------------------------------------

@pytest.fixture
def served(policy, audit):
    brain, _ = make_brain(policy, audit, lambda p: message(text("hi")))
    srv = CompanionServer(brain, host="127.0.0.1", port=0, token="tok-123")
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv, brain
    srv.shutdown()


def req(srv, method, path, body=None, headers=None):
    c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
    h = dict(headers or {})
    data = json.dumps(body).encode() if body is not None else None
    if data is not None:
        h.setdefault("Content-Type", "application/json")
    c.request(method, path, body=data, headers=h)
    r = c.getresponse()
    out = (r.status, dict(r.getheaders()), r.read())
    c.close()
    return out


def test_server_pairing_auth_and_csrf(served):
    srv, brain = served
    st, hdr, body = req(srv, "GET", "/")
    assert st == 200 and b"Munchkin" in body and "frame-ancestors 'none'" in hdr["Content-Security-Policy"]
    assert req(srv, "GET", "/api/state")[0] == 401
    assert req(srv, "POST", "/api/pair", {"token": "tok-123"})[0] == 403          # no CSRF header
    assert req(srv, "POST", "/api/pair", {"token": "wrong"}, {"X-Munchkin": "1"})[0] == 403
    st, hdr, _ = req(srv, "POST", "/api/pair", {"token": "tok-123"}, {"X-Munchkin": "1"})
    assert st == 200
    cookie = hdr["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Strict" in cookie
    sid = cookie.split(";")[0]
    st, _, body = req(srv, "GET", "/api/state", headers={"Cookie": sid})
    assert st == 200 and json.loads(body)["type"] == "hello"
    assert req(srv, "POST", "/api/guard", {"on": True}, {"Cookie": sid})[0] == 403  # cookie alone isn't enough
    st, _, body = req(srv, "POST", "/api/guard", {"on": True}, {"Cookie": sid, "X-Munchkin": "1"})
    assert st == 200 and json.loads(body)["guard"] is True
    assert req(srv, "POST", "/api/say", {"text": "x"}, {"Cookie": "munchkin_session=forged", "X-Munchkin": "1"})[0] == 401
    log = brain.audit.path.read_text()
    assert '"pair_failed"' in log and '"paired"' in log


def test_server_event_stream(served):
    srv, brain = served
    _, hdr, _ = req(srv, "POST", "/api/pair", {"token": "tok-123"}, {"X-Munchkin": "1"})
    sid = hdr["Set-Cookie"].split(";")[0]
    c = http.client.HTTPConnection("127.0.0.1", srv.port, timeout=5)
    c.request("GET", "/api/events", headers={"Cookie": sid})
    r = c.getresponse()
    assert r.status == 200 and r.getheader("Content-Type") == "text/event-stream"
    first = r.fp.readline().decode()
    assert first.startswith("data: ") and json.loads(first[6:])["type"] == "hello"
    r.fp.readline()
    brain.bus.publish({"type": "mood", "mood": "alert"})
    line = r.fp.readline().decode()
    assert json.loads(line[6:])["mood"] == "alert"
    c.close()

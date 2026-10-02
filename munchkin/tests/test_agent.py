import json

from munchkin.agent import Agent, QuietUI, Settings
from munchkin.audit import verify

from .conftest import FakeClient, message, text, tool_use


def _last_tool_results(params):
    return [m for m in params["messages"] if m["role"] == "user" and isinstance(m["content"], list)][-1]["content"]


def _agent(client, policy, audit, ui=None, **kw):
    return Agent(client, policy, audit, Settings(**kw), ui or QuietUI())


def test_tool_loop_round_trip(policy, audit):
    def script(params):
        if len(params["messages"]) == 1:
            return message(text("*sniff*"), tool_use("t1", "extract_iocs", {"text": "beacon to hxxp://bad[.]example[.]net"}))
        results = _last_tool_results(params)
        assert results[0]["tool_use_id"] == "t1" and "bad[.]example[.]net" in results[0]["content"]
        return message(text("Verdict: suspicious."))

    client = FakeClient(script)
    agent = _agent(client, policy, audit)
    assert agent.ask("check this") == "Verdict: suspicious."
    req = client.calls[0]
    assert req["model"] == "claude-opus-5-5"
    assert req["thinking"]["type"] == "adaptive" and req["fallbacks"] == "default"
    assert any(t.get("name") == "dispatch_minions" for t in req["tools"])
    assert any(t.get("type") == "web_search_20260209" for t in req["tools"])
    # history is append-only: user, assistant(tool_use), user(tool_result), assistant(final)
    assert [m["role"] for m in agent.messages] == ["user", "assistant", "user", "assistant"]
    ok, n, _ = verify(audit.path)
    assert ok and n == 1


def test_out_of_scope_recon_denied_without_prompt(policy, audit):
    class TrapUI(QuietUI):
        def approve(self, *a):
            raise AssertionError("must not ask: target is out of scope")

    def script(params):
        if len(params["messages"]) == 1:
            return message(tool_use("t1", "tcp_probe", {"host": "scanme.example.com", "ports": [22]}))
        r = _last_tool_results(params)[0]
        assert r["is_error"] and "allowed_targets" in r["content"]
        return message(text("blocked"))

    _agent(FakeClient(script), policy, audit, ui=TrapUI()).ask("probe it")
    assert '"tool_denied"' in audit.path.read_text()


def test_ask_tier_needs_human(policy, audit):
    seen = {}

    def script(params):
        if len(params["messages"]) == 1:
            return message(tool_use("t1", "tcp_probe", {"host": "127.0.0.1", "ports": [22]}))
        seen["result"] = _last_tool_results(params)[0]
        return message(text("ok"))

    _agent(FakeClient(script), policy, audit).ask("probe localhost")  # QuietUI declines
    assert seen["result"]["is_error"] and "declined" in seen["result"]["content"]

    _agent(FakeClient(script), policy, audit, auto_approve=True).ask("probe localhost")
    assert not seen["result"].get("is_error")
    assert "22" in json.loads(seen["result"]["content"])["results"]


def test_invalid_tool_input_rejected(policy, audit):
    def script(params):
        if len(params["messages"]) == 1:
            return message(tool_use("t1", "read_file", {"path": "x", "evil": 1}))
        r = _last_tool_results(params)[0]
        assert r["is_error"] and "unexpected fields" in r["content"]
        return message(text("done"))

    _agent(FakeClient(script), policy, audit).ask("go")


def test_truncated_tool_call_not_executed(policy, audit):
    def script(params):
        if len(params["messages"]) == 1:
            return message(tool_use("t1", "scan_secrets", {"path": "."}), stop="max_tokens")
        r = _last_tool_results(params)[0]
        assert r["is_error"] and "truncated" in r["content"]
        return message(text("retrying"))

    _agent(FakeClient(script), policy, audit).ask("go")
    assert "tool_call" not in audit.path.read_text() if audit.path.exists() else True


def test_refusal_handled(policy, audit):
    client = FakeClient(lambda p: message(stop="refusal"))
    agent = _agent(client, policy, audit)
    assert agent.ask("something") == ""
    assert agent.messages[-1]["role"] == "user"  # empty refusal content is not appended


def test_swarm_dispatch_runs_minions_in_parallel(policy, audit):
    def script(params):
        system = params["system"]
        if system.startswith("You are Munchkin"):
            if len(params["messages"]) == 1:
                return message(tool_use("s1", "dispatch_minions", {"minions": [
                    {"role": "sniffer", "task": "Analyse tests/fixtures/auth.log for brute force."},
                    {"role": "reviewer", "task": "Review tests/fixtures/vuln_app.py for injection bugs."},
                ]}))
            reports = json.loads(_last_tool_results(params)[0]["content"])["reports"]
            assert {r["role"] for r in reports} == {"sniffer", "reviewer"}
            assert all(r["status"] == "done" for r in reports)
            return message(text("synthesised: " + " | ".join(r["report"] for r in reports)))
        # minion
        tool_names = {t["name"] for t in params["tools"]}
        assert "dispatch_minions" not in tool_names  # no recursive swarms
        if "sniffer" in system:
            assert tool_names == {"analyze_log", "read_file", "list_dir", "extract_iocs", "mitre_lookup"}
            if len(params["messages"]) == 1:
                return message(tool_use("m1", "analyze_log", {"path": "tests/fixtures/auth.log"}))
            assert "203.0.113.7" in _last_tool_results(params)[0]["content"]
            return message(text("spray from 203.0.113.7 then deploy login"))
        if len(params["messages"]) == 1:
            return message(tool_use("m2", "analyze_code", {"path": "tests/fixtures/vuln_app.py"}))
        assert "py-sqli" in _last_tool_results(params)[0]["content"]
        return message(text("SQLi at vuln_app.py:9"))

    client = FakeClient(script)
    agent = _agent(client, policy, audit)
    out = agent.ask("triage the box")
    assert "spray from 203.0.113.7" in out and "SQLi at vuln_app.py:9" in out
    log = audit.path.read_text()
    assert "swarm_dispatch" in log and log.count('"minion_done"') == 2
    assert "Pip-the-sniffer" in log and "Bean-the-reviewer" in log
    assert verify(audit.path)[0]
    assert agent.usage.requests == 6


def test_swarm_cap_enforced(policy, audit):
    too_many = [{"role": "scout", "task": "x"}] * (policy.max_minions + 1)

    def script(params):
        if len(params["messages"]) == 1:
            return message(tool_use("s1", "dispatch_minions", {"minions": too_many}))
        r = _last_tool_results(params)[0]
        assert r["is_error"] and "more than" in r["content"]
        return message(text("ok"))

    _agent(FakeClient(script), policy, audit).ask("go")


def test_swarm_disabled_by_policy(tmp_path, audit, monkeypatch):
    from munchkin.policy import load_policy

    p = tmp_path / "p.toml"
    p.write_text('[tiers]\npassive="allow"\nswarm="deny"\nweb_search="ask"\n')
    agent = _agent(FakeClient(lambda p: message(text("hi"))), load_policy(str(p)), audit)
    names = {t.get("name") for t in agent._api_tools()}
    assert "dispatch_minions" not in names and "web_search" not in names


def test_failed_turn_rolls_back(policy, audit):
    import anthropic as _anthropic
    import pytest

    calls = {"n": 0}

    def script(params):
        calls["n"] += 1
        if calls["n"] == 1:
            return message(tool_use("t1", "mitre_lookup", {"query": "T1110"}))
        raise _anthropic.APIConnectionError(request=None)

    agent = _agent(FakeClient(script), policy, audit)
    with pytest.raises(_anthropic.APIConnectionError):
        agent.ask("go")
    assert agent.messages == []

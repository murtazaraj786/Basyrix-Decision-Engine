import json
import os

import pytest

from munchkin.audit import AuditLog, verify
from munchkin.policy import ALLOW, ASK, DENY, PolicyError, load_policy


def test_unknown_tier_is_denied(policy):
    assert policy.tier_verdict("nope").verdict == DENY


def test_default_tiers(policy):
    assert policy.tier_verdict("passive").verdict == ALLOW
    assert policy.tier_verdict("recon").verdict == ASK


def test_path_confinement(policy, tmp_path):
    assert policy.resolve_path("tests/fixtures/auth.log").name == "auth.log"
    with pytest.raises(PolicyError):
        policy.resolve_path("../../../../etc/passwd")
    with pytest.raises(PolicyError):
        policy.resolve_path("/etc/passwd")


def test_symlink_escape_blocked(policy, tmp_path):
    link = tmp_path / "x"
    os.symlink("/etc", link)
    inside = policy.roots[0] / "tests" / "fixtures" / "_link_escape"
    try:
        os.symlink("/etc", inside)
        with pytest.raises(PolicyError):
            policy.resolve_path(str(inside / "passwd"))
    finally:
        if inside.is_symlink():
            inside.unlink()


def test_scope(tmp_path, monkeypatch):
    p = tmp_path / "p.toml"
    p.write_text(
        '[tiers]\nrecon="allow"\n[scope]\nallowed_targets=["10.0.0.0/24","*.corp.example","app.example.com"]\n'
        "allowed_ports=[22,443]\nmax_ports_per_call=2\n[workspace]\nroots=[\".\"]\n"
    )
    pol = load_policy(str(p))
    assert pol.gate_recon("10.0.0.7").verdict == ALLOW
    assert pol.gate_recon("10.0.1.7").verdict == DENY
    assert pol.gate_recon("vpn.corp.example").verdict == ALLOW
    assert pol.gate_recon("corp.example").verdict == DENY  # wildcard excludes apex
    assert pol.gate_recon("app.example.com").verdict == ALLOW
    assert pol.gate_recon("evil.com").verdict == DENY
    assert pol.gate_recon("10.0.0.7", [22, 443]).verdict == ALLOW
    assert pol.gate_recon("10.0.0.7", [3389]).verdict == DENY


def test_recon_deny_tier_wins(tmp_path):
    p = tmp_path / "p.toml"
    p.write_text('[tiers]\nrecon="deny"\n[scope]\nallowed_targets=["127.0.0.1"]\n')
    assert load_policy(str(p)).gate_recon("127.0.0.1").verdict == DENY


def test_bad_verdict_rejected(tmp_path):
    p = tmp_path / "p.toml"
    p.write_text('[tiers]\npassive="maybe"\n')
    with pytest.raises(PolicyError):
        load_policy(str(p))


def test_audit_chain_and_tamper(tmp_path):
    path = tmp_path / "a.jsonl"
    log = AuditLog(path)
    for i in range(5):
        log.record("tool_call", tool="t", n=i)
    # A new session continues the same chain.
    AuditLog(path).record("session_start")
    ok, n, _ = verify(path)
    assert ok and n == 6

    lines = path.read_text().splitlines()
    rec = json.loads(lines[2])
    rec["tool"] = "something_else"
    lines[2] = json.dumps(rec, sort_keys=True)
    path.write_text("\n".join(lines) + "\n")
    ok, _, msg = verify(path)
    assert not ok and "line 3" in msg

    del lines[2]
    path.write_text("\n".join(lines) + "\n")
    ok, _, msg = verify(path)
    assert not ok and "chain broken" in msg


def test_walkers_skip_file_symlinks_outside_workspace(policy, tmp_path):
    import json as _json

    from munchkin.tools.codescan import analyze_code
    from munchkin.tools.secrets import scan_secrets

    outside = tmp_path / "outside.py"
    outside.write_text('import os\nos.system("x")\npassword = "Zq8-Lm2-Pw9-Xr4-Tk7"\n')
    d = policy.roots[0] / "tests" / "fixtures" / "_linkdir"
    d.mkdir(exist_ok=True)
    link = d / "leak.py"
    try:
        os.symlink(outside, link)
        assert _json.loads(scan_secrets(policy, "tests/fixtures/_linkdir"))["files_scanned"] == 0
        assert _json.loads(analyze_code(policy, path="tests/fixtures/_linkdir"))["files_scanned"] == 0
    finally:
        if link.is_symlink():
            link.unlink()
        d.rmdir()

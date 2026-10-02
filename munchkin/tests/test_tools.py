import json
import os
import struct

import pytest

from munchkin.tools import ToolInputError, all_tools, validate
from munchkin.tools.codescan import analyze_code
from munchkin.tools.decode import analyze_payload
from munchkin.tools.files import triage_file
from munchkin.tools.iocs import defang, extract, refang
from munchkin.tools.logs import analyze_log
from munchkin.tools.mitre import lookup
from munchkin.tools.secrets import scan_text

from .conftest import FIXTURES


def test_tool_names_unique_and_schemas_valid():
    names = [t.name for t in all_tools()]
    assert len(names) == len(set(names))
    for t in all_tools():
        assert t.schema["type"] == "object" and t.schema["additionalProperties"] is False
        assert t.to_api()["eager_input_streaming"] is True


def test_validate():
    schema = all_tools()[0].schema  # extract_iocs
    validate(schema, {"text": "x"})
    with pytest.raises(ToolInputError):
        validate(schema, {})
    with pytest.raises(ToolInputError):
        validate(schema, {"text": 3})
    with pytest.raises(ToolInputError):
        validate(schema, {"text": "x", "rm_rf": True})


def test_ioc_refang_and_filters():
    t = "C2 at hxxps://bad[.]example[.]com/x and 8.8.8.8, 10.1.2.3, System.IO.File, os.path.join, evil.exe CVE-2024-3400 T1059.001"
    assert "https://bad.example.com/x" in refang(t)
    found = extract(t)
    assert found["urls"] == ["https://bad.example.com/x"]
    assert "bad.example.com" in found["domains"]
    assert not any("system.io" in d or "os.path" in d or d.endswith(".exe") for d in found["domains"])
    assert found["ipv4_public"] == ["8.8.8.8"]
    assert found["ipv4_reserved"] == ["10.1.2.3"]
    assert found["cves"] == ["CVE-2024-3400"]
    assert found["attack_techniques"] == ["T1059.001"]
    assert defang("http://a.b") == "hxxp://a[.]b"


def test_hashes_not_double_counted():
    sha256 = "a" * 64
    found = extract(f"hash {sha256}")
    assert found == {"sha256": [sha256]}


def test_decode_layered_powershell_dropper():
    cmd = (FIXTURES / "dropper_cmdline.txt").read_text()
    r = analyze_payload(cmd)
    kinds = [layer["layer"] for layer in r["layers"]]
    assert kinds[0] == "powershell-encodedcommand-arg"
    assert "embedded-base64-literal" in kinds and "gzip" in kinds
    assert "DownloadString" in r["decoded"]
    assert r["iocs"]["urls"] == ["http://evil-cdn.example.org/a.ps1"]
    behaviours = {b["indicator"] for b in r["behaviour"]}
    assert {"AMSI bypass", "PowerShell download cradle", "scheduled-task persistence"} <= behaviours


def test_decode_hex_url_and_xor():
    assert analyze_payload("68747470733a2f2f6578616d706c652e636f6d")["decoded"] == "https://example.com"
    assert analyze_payload("cmd%20%2Fc%20whoami")["decoded"] == "cmd /c whoami"
    xored = bytes(b ^ 0xA5 for b in b"this is a hidden configuration string for c2").hex()
    r = analyze_payload(xored)
    assert r["decoded"] is None
    assert r["xor_candidates"][0]["key"] == "0xa5"


def test_auth_log_spray_then_success(policy):
    r = json.loads(analyze_log(policy, path="tests/fixtures/auth.log"))
    spray = r["findings"][0]
    assert spray["type"].startswith("password spraying") and spray["source"] == "203.0.113.7"
    assert spray["severity"] == "high" and spray["successful_logins_from_same_source"][0]["user"] == "deploy"
    brute = next(f for f in r["findings"] if f["type"].startswith("brute force"))
    assert brute["source"] == "198.51.100.9"
    assert "curl" in r["auth"]["sudo_commands"][0]["command"]


def test_web_log_attacks(policy):
    r = json.loads(analyze_log(policy, path="tests/fixtures/access.log"))
    types = {f["type"]: f for f in r["findings"]}
    assert types["web attack: sqli"]["returned_2xx"] == 1 and types["web attack: sqli"]["severity"] == "high"
    assert "web attack: log4shell" in types and "web attack: sensitive_file" in types
    assert any("sqlmap" in s["value"] for s in r["web"]["scanner_user_agents"])


def test_windows_events_json(policy):
    lines = "\n".join([json.dumps({"EventID": 1102, "Computer": "dc01"}), json.dumps({"EventID": 4720, "TargetUserName": "svc_x"})])
    r = json.loads(analyze_log(policy, text=lines))
    assert r["findings"][0]["type"].startswith("audit log cleared")


def test_code_analysis(policy):
    r = json.loads(analyze_code(policy, path="tests/fixtures"))
    rules = {(f["file"], f["rule"]) for f in r["findings"]}
    for rule in ("py-sqli", "py-shell", "py-pickle", "py-tls-off", "py-yaml", "py-debug", "hardcoded-secret"):
        assert ("vuln_app.py", rule) in rules, rule
    assert ("obfuscated.js", "js-eval") in rules
    assert "packed/encoded eval" in r["obfuscation"]["obfuscated.js"]


def test_code_snippet(policy):
    r = json.loads(analyze_code(policy, code="$x = 'abc'; IEX $x; [Ref].Assembly.GetType('System.Management.Automation.AmsiUtils')", language="powershell"))
    assert {"ps-iex", "ps-amsi"} <= {f["rule"] for f in r["findings"]}


def test_secrets_redacted_and_placeholders_skipped():
    hits = scan_text('aws = "AKIAQ3J7ZNWB4K2PLX9R"\nkey = "AKIAIOSFODNN7EXAMPLE"\npassword = "changeme123"\n')
    assert len(hits) == 1
    assert hits[0]["match"].startswith("AKIA") and "*" in hits[0]["match"]
    assert "Q3J7ZNWB4K2PLX" not in json.dumps(hits)


def test_pe_triage(policy, tmp_path, monkeypatch):
    pe = bytearray(0x400)
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, 0x80)
    pe[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<HHI", pe, 0x84, 0x8664, 1, 1700000000)
    struct.pack_into("<HH", pe, 0x84 + 16, 0xF0, 0x22)
    struct.pack_into("<H", pe, 0x98, 0x20B)
    sec = 0x98 + 0xF0
    pe[sec:sec + 8] = b"UPX0\0\0\0\0"
    body = os.urandom(4096)
    struct.pack_into("<IIII", pe, sec + 8, 0x20000, 0x1000, len(body), 0x400)
    struct.pack_into("<I", pe, sec + 36, 0xE0000020)
    sample = tmp_path / "s.bin"
    sample.write_bytes(bytes(pe) + body + b"VirtualAllocEx\0http://203.0.113.9/beacon\0")
    monkeypatch.chdir(tmp_path)
    from munchkin.policy import load_policy

    r = json.loads(triage_file(load_policy(), "s.bin"))
    assert r["type"].startswith("PE") and r["pe"]["machine"] == "x64"
    assert "UPX-packed" in r["pe"]["warnings"]
    assert any("writable+executable" in w for w in r["pe"]["warnings"])
    assert r["suspicious_strings"][0]["indicator"] == "process injection APIs"
    assert r["embedded_iocs"]["urls"] == ["http://203.0.113.9/beacon"]


def test_mitre_lookup():
    assert lookup("T1110.003")[0]["name"] == "Password Spraying"
    assert any(h["id"] == "T1003.001" for h in lookup("lsass"))

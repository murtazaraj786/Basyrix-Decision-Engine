"""Log analysis: auth brute force / spraying, web attack patterns, top talkers.

Handles common text formats (sshd/auth.log, Apache/Nginx combined, generic key=value,
JSON lines incl. Windows Security events exported as JSON). Heuristics are meant to
point an analyst at the right lines quickly, not to be a SIEM.
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict

from ..policy import Policy
from . import Tool, clip, obj
from .files import _read

RE_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
RE_SSH_FAIL = re.compile(r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-f]+)", re.I)
RE_SSH_OK = re.compile(r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[\d.:a-f]+)", re.I)
RE_SSH_INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>[\d.:a-f]+)", re.I)
RE_SUDO = re.compile(r"sudo:\s+(?P<user>\S+) : .*COMMAND=(?P<cmd>.+)$")
RE_WEB = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<path>\S+)[^"]*" (?P<status>\d{3}) \S+(?: "[^"]*" "(?P<ua>[^"]*)")?'
)

WEB_ATTACKS = [
    ("sqli", re.compile(r"(?i)(union(\s|%20|\+)+select|'\s*or\s*'?1'?\s*=\s*'?1|sleep\(\d|benchmark\(|information_schema|--\s*$|%27)")),
    ("xss", re.compile(r"(?i)(<script|%3cscript|javascript:|onerror=|onload=|alert\()")),
    ("path_traversal", re.compile(r"(?i)(\.\./|%2e%2e%2f|%2e%2e/|\.\.%2f|/etc/passwd|win\.ini|boot\.ini)")),
    ("cmd_injection", re.compile(r"(?i)(;|\||%7c|`|\$\()\s*(id|whoami|uname|cat|wget|curl|nc|bash|sh)\b")),
    ("log4shell", re.compile(r"(?i)\$\{(jndi|\$\{lower|::-j)")),
    ("ssrf_metadata", re.compile(r"(?i)169\.254\.169\.254|metadata\.google\.internal|/latest/meta-data")),
    ("webshell_probe", re.compile(r"(?i)/(shell|cmd|c99|r57|wso|b374k)\.(php|aspx?|jsp)|eval-stdin\.php")),
    ("sensitive_file", re.compile(r"(?i)/\.(env|git/config|aws/credentials|ssh/id_rsa|htpasswd|DS_Store)\b|/wp-config\.php|/web\.config")),
]
SCANNER_UA = re.compile(r"(?i)sqlmap|nikto|nmap|masscan|zgrab|nuclei|dirbuster|gobuster|ffuf|wpscan|acunetix|nessus|openvas|python-requests|curl/|go-http-client")

# Windows Security event ids worth calling out.
WIN_EVENTS = {
    4625: "failed logon", 4624: "successful logon", 4648: "explicit-credential logon", 4672: "special privileges assigned",
    4720: "user created", 4728: "added to global group", 4732: "added to local group", 4756: "added to universal group",
    4740: "account locked out", 4697: "service installed", 7045: "service installed", 4698: "scheduled task created",
    1102: "audit log cleared", 4719: "audit policy changed", 4688: "process created", 4104: "PowerShell script block",
}


def _top(counter: Counter, n: int = 10) -> list:
    return [{"value": k, "count": v} for k, v in counter.most_common(n)]


def analyze(lines: list[str], fail_threshold: int = 10) -> dict:
    fails_by_ip: Counter = Counter()
    users_by_ip: dict[str, set] = defaultdict(set)
    fails_by_user: Counter = Counter()
    success: list[dict] = []
    sudo: list[dict] = []
    web_hits: dict[str, list] = defaultdict(list)
    web_ips: Counter = Counter()
    status: Counter = Counter()
    scanners: Counter = Counter()
    win: Counter = Counter()
    win_samples: dict[int, str] = {}
    all_ips: Counter = Counter()
    fmt: Counter = Counter()

    for lineno, line in enumerate(lines, 1):
        for ip in RE_IP.findall(line):
            all_ips[ip] += 1
        stripped = line.strip()
        if stripped.startswith("{"):
            try:
                ev = json.loads(stripped)
            except ValueError:
                ev = None
            if isinstance(ev, dict):
                fmt["json"] += 1
                eid = ev.get("EventID") or ev.get("event_id") or ev.get("EventId") or (ev.get("event") or {}).get("code")
                try:
                    eid = int(eid) if eid is not None else None
                except (TypeError, ValueError):
                    eid = None
                if eid in WIN_EVENTS:
                    win[eid] += 1
                    win_samples.setdefault(eid, stripped[:300])
                    if eid == 4625:
                        ip = str(ev.get("IpAddress") or ev.get("source_ip") or "-")
                        user = str(ev.get("TargetUserName") or ev.get("user") or "-")
                        fails_by_ip[ip] += 1
                        fails_by_user[user] += 1
                        users_by_ip[ip].add(user)
                    elif eid == 4624:
                        ip = str(ev.get("IpAddress") or ev.get("source_ip") or "-")
                        success.append({"line": lineno, "user": str(ev.get("TargetUserName") or "-"), "ip": ip})
                continue
        if m := RE_SSH_FAIL.search(line) or RE_SSH_INVALID.search(line):
            fmt["auth"] += 1
            fails_by_ip[m["ip"]] += 1
            fails_by_user[m["user"]] += 1
            users_by_ip[m["ip"]].add(m["user"])
            continue
        if m := RE_SSH_OK.search(line):
            fmt["auth"] += 1
            success.append({"line": lineno, "user": m["user"], "ip": m["ip"]})
            continue
        if m := RE_SUDO.search(line):
            sudo.append({"line": lineno, "user": m["user"], "command": m["cmd"][:200]})
            continue
        if m := RE_WEB.match(line):
            fmt["web"] += 1
            web_ips[m["ip"]] += 1
            status[m["status"]] += 1
            if m["ua"] and SCANNER_UA.search(m["ua"]):
                scanners[f'{m["ip"]} | {m["ua"][:80]}'] += 1
            for label, rx in WEB_ATTACKS:
                if rx.search(m["path"]):
                    web_hits[label].append({"line": lineno, "ip": m["ip"], "status": m["status"], "request": f'{m["method"]} {m["path"][:200]}'})

    findings = []
    for ip, n in fails_by_ip.most_common():
        if n < fail_threshold:
            break
        users = users_by_ip[ip]
        kind = "password spraying (T1110.003)" if len(users) >= 5 else "brute force (T1110.001)"
        later_success = [s for s in success if s["ip"] == ip]
        sev = "high" if later_success else "medium"
        findings.append({
            "severity": sev, "type": kind, "source": ip, "failures": n, "distinct_users": len(users),
            "sample_users": sorted(users)[:10],
            "successful_logins_from_same_source": later_success[:5],
        })
    for label, hits in web_hits.items():
        ok = [h for h in hits if h["status"].startswith("2")]
        findings.append({
            "severity": "high" if ok and label in ("sqli", "cmd_injection", "log4shell", "path_traversal", "ssrf_metadata") else "medium",
            "type": f"web attack: {label}", "attempts": len(hits), "returned_2xx": len(ok),
            "sources": _top(Counter(h["ip"] for h in hits), 5), "samples": (ok or hits)[:5],
        })
    if win.get(1102):
        findings.append({"severity": "high", "type": "audit log cleared (T1070.001)", "count": win[1102], "sample": win_samples[1102]})
    for eid in (4720, 4728, 4732, 4756, 4697, 7045, 4698, 4719):
        if win.get(eid):
            findings.append({"severity": "medium", "type": f"{WIN_EVENTS[eid]} (event {eid})", "count": win[eid], "sample": win_samples[eid]})

    sev_rank = {"high": 0, "medium": 1, "low": 2}
    findings.sort(key=lambda f: sev_rank.get(f["severity"], 3))
    return {
        "lines": len(lines),
        "formats_detected": dict(fmt),
        "findings": findings,
        "auth": {
            "failures_total": sum(fails_by_ip.values()),
            "top_failing_sources": _top(fails_by_ip),
            "top_failing_users": _top(fails_by_user),
            "successful_logins": success[:25],
            "sudo_commands": sudo[:25],
        },
        "web": {"requests": sum(web_ips.values()), "status_codes": dict(status), "top_clients": _top(web_ips), "scanner_user_agents": _top(scanners)},
        "windows_events": {f"{k} {WIN_EVENTS[k]}": v for k, v in win.most_common()},
        "top_ips_anywhere": _top(all_ips),
    }


def analyze_log(policy: Policy, path: str | None = None, text: str | None = None, fail_threshold: int = 10) -> str:
    if not path and not text:
        return "Provide either path or text."
    if path:
        _, data = _read(policy, path)
        content = data.decode("utf-8", "replace")
    else:
        content = text or ""
    return clip(json.dumps(analyze(content.splitlines(), fail_threshold), indent=2))


TOOLS = [
    Tool(
        name="analyze_log",
        description=(
            "Analyze auth/web/Windows-event logs for attacks. Detects SSH/RDP brute force vs password spraying "
            "(and successful logins from the same source), sudo usage, web attacks in access logs (SQLi, XSS, "
            "traversal, command injection, Log4Shell, SSRF to metadata, webshell probes, sensitive-file probes) "
            "with whether they returned 2xx, scanner user-agents, and high-signal Windows event ids (1102, 4720, "
            "7045, 4698...). Give a local path or paste text."
        ),
        schema=obj(
            {
                "path": {"type": "string", "maxLength": 4096},
                "text": {"type": "string", "maxLength": 5_000_000},
                "fail_threshold": {"type": "integer", "minimum": 1, "maximum": 100000},
            },
            [],
        ),
        tier="local_read",
        func=analyze_log,
        describe=lambda a: f"analyze {a.get('path') or 'pasted text'}",
    )
]

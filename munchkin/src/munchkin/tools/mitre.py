"""Offline MITRE ATT&CK quick reference for the techniques SOC teams hit most.

Deliberately small and local so triage works air-gapped. For anything not listed,
Munchkin falls back to its own knowledge or web search.
"""

from __future__ import annotations

import json

from . import Tool, obj

# id: (name, tactic, what to look for, first response)
TECHNIQUES: dict[str, tuple[str, str, str, str]] = {
    "T1059.001": ("PowerShell", "Execution", "EncodedCommand, IEX/DownloadString, AMSI bypass strings, 4104 script-block logs", "Enable script-block logging; constrained language mode; block via WDAC/ASR"),
    "T1059.003": ("Windows Command Shell", "Execution", "cmd /c chains spawned by Office/browsers, ^-obfuscation", "ASR rule: block Office child processes"),
    "T1059.004": ("Unix Shell", "Execution", "curl|sh, bash -i >& /dev/tcp, base64 -d | sh", "Restrict egress; auditd execve rules"),
    "T1566.001": ("Spearphishing Attachment", "Initial Access", "Macro docs, ISO/LNK/HTML smuggling, password-protected zips", "Detonate in sandbox; purge from mailboxes; block hash/sender"),
    "T1566.002": ("Spearphishing Link", "Initial Access", "Lookalike domains, newly registered domains, redirect chains", "Block URL/domain; reset creds of clickers; check sign-ins"),
    "T1078": ("Valid Accounts", "Defense Evasion / Persistence", "Impossible travel, new MFA device, logins from hosting ASNs", "Revoke sessions, reset password, review MFA methods"),
    "T1110.001": ("Password Guessing", "Credential Access", "Many failures for one user from one source", "Lockout/smart lockout; block source; enforce MFA"),
    "T1110.003": ("Password Spraying", "Credential Access", "Few failures each across many users from one source", "Block source; hunt for any success from same source"),
    "T1110.004": ("Credential Stuffing", "Credential Access", "Many users, many sources, known-breached creds", "Rate limit; bot protection; force resets on hits"),
    "T1003.001": ("LSASS Memory", "Credential Access", "Handle to lsass.exe with 0x1010/0x1410, procdump/comsvcs MiniDump", "Isolate host; enable RunAsPPL/Credential Guard; rotate creds"),
    "T1021.001": ("Remote Desktop Protocol", "Lateral Movement", "4624 type 10 from unusual sources, RDP from workstations", "Restrict RDP to jump hosts; NLA; MFA"),
    "T1021.002": ("SMB/Admin Shares", "Lateral Movement", "ADMIN$/C$ writes, PsExec service creation (7045)", "Block workstation-to-workstation SMB; LAPS"),
    "T1047": ("WMI", "Execution", "wmiprvse.exe spawning shells, remote WMI process create", "Monitor WMI-Activity log; restrict DCOM"),
    "T1053.005": ("Scheduled Task", "Persistence / Execution", "4698 task created, schtasks /create with odd paths", "Remove task; hunt same name fleet-wide"),
    "T1543.003": ("Windows Service", "Persistence", "7045 new service, binaries in temp/user dirs", "Remove service; check signer and path"),
    "T1547.001": ("Registry Run Keys", "Persistence", "Run/RunOnce values pointing to user-writable paths", "Remove value; quarantine binary"),
    "T1055": ("Process Injection", "Defense Evasion", "CreateRemoteThread, unbacked RWX memory, hollowed processes", "Isolate; memory capture before reboot"),
    "T1027": ("Obfuscated Files or Information", "Defense Evasion", "High-entropy blobs, layered base64, string concatenation", "Decode statically; detonate in sandbox"),
    "T1562.001": ("Disable or Modify Tools", "Defense Evasion", "Defender exclusions added, EDR service stopped, tamper alerts", "Enable tamper protection; restore config; treat as hands-on-keyboard"),
    "T1070.001": ("Clear Windows Event Logs", "Defense Evasion", "1102 / 104 events, wevtutil cl", "Treat as confirmed intrusion; rely on forwarded logs"),
    "T1105": ("Ingress Tool Transfer", "Command and Control", "certutil -urlcache, bitsadmin, curl/wget to temp", "Block domain/IP; quarantine downloaded file"),
    "T1071.001": ("Web Protocols C2", "Command and Control", "Periodic beacons, rare user-agents, JA3/JA4 outliers", "Block destination; hunt beacon interval fleet-wide"),
    "T1071.004": ("DNS C2", "Command and Control", "Long/high-entropy subdomains, TXT query bursts", "Sinkhole domain; DNS RPZ"),
    "T1090": ("Proxy", "Command and Control", "Traffic to Tor/residential proxies, SOCKS on odd ports", "Block egress except via approved proxies"),
    "T1190": ("Exploit Public-Facing Application", "Initial Access", "Exploit strings in web logs, new webshells, child processes of web server", "Patch/mitigate; WAF rule; hunt webshells"),
    "T1505.003": ("Web Shell", "Persistence", "New .aspx/.php/.jsp in web roots, w3wp/httpd spawning cmd", "Remove shell; rotate app secrets; review access logs"),
    "T1133": ("External Remote Services", "Initial Access", "VPN/Citrix logins from new geos or without MFA", "Enforce MFA; patch appliance; review sessions"),
    "T1486": ("Data Encrypted for Impact", "Impact", "Mass file renames, ransom notes, vssadmin delete shadows", "Isolate network segment; preserve evidence; invoke IR plan"),
    "T1490": ("Inhibit System Recovery", "Impact", "vssadmin/wbadmin delete, bcdedit recoveryenabled no", "Isolate immediately; it usually precedes encryption"),
    "T1567.002": ("Exfiltration to Cloud Storage", "Exfiltration", "Large uploads to mega/dropbox/rclone use", "Block destination; scope data accessed"),
    "T1048": ("Exfiltration Over Alternative Protocol", "Exfiltration", "Large outbound FTP/DNS/ICMP volumes", "Egress filtering; quantify volume"),
    "T1098": ("Account Manipulation", "Persistence", "New app credentials, added role assignments, mailbox rules", "Remove additions; review audit logs for the actor"),
    "T1114.003": ("Email Forwarding Rule", "Collection", "New inbox rules forwarding externally or moving to RSS/Archive", "Remove rule; block external auto-forwarding"),
    "T1528": ("Steal Application Access Token", "Credential Access", "Consent to unknown OAuth apps with broad scopes", "Revoke consent and tokens; restrict user consent"),
    "T1552.001": ("Credentials In Files", "Credential Access", "Secrets in repos, config files, scripts", "Rotate the secret first, then purge history"),
    "T1195.002": ("Compromise Software Supply Chain", "Initial Access", "Unexpected dependency versions, typosquats, post-install scripts", "Pin and verify; SBOM diff; block package"),
    "T1046": ("Network Service Discovery", "Discovery", "One source touching many ports/hosts quickly", "Confirm whether authorized; contain source host"),
    "T1087": ("Account Discovery", "Discovery", "net user /domain, AD enumeration (BloodHound/SharpHound patterns)", "Alert on LDAP recon volume; honey accounts"),
}


def lookup(query: str) -> list[dict]:
    q = query.strip().lower()
    hits = []
    for tid, (name, tactic, detect, respond) in TECHNIQUES.items():
        hay = f"{tid} {name} {tactic} {detect}".lower()
        if q == tid.lower() or tid.lower().startswith(q) or q in hay:
            hits.append({"id": tid, "name": name, "tactic": tactic, "detect": detect, "respond": respond,
                         "url": f"https://attack.mitre.org/techniques/{tid.replace('.', '/')}/"})
    return hits


def mitre_lookup(policy, query: str) -> str:
    hits = lookup(query)
    if not hits:
        return json.dumps({"query": query, "hits": [], "note": "not in offline table; use your own knowledge or web_search"})
    return json.dumps({"query": query, "hits": hits[:15]}, indent=2)


TOOLS = [
    Tool(
        name="mitre_lookup",
        description=(
            "Offline MITRE ATT&CK quick reference. Query by technique id (T1110, T1059.001) or keyword "
            "(phishing, lsass, ransomware). Returns tactic, detection cues, and first-response actions."
        ),
        schema=obj({"query": {"type": "string", "maxLength": 200}}, ["query"]),
        tier="passive",
        func=mitre_lookup,
    )
]

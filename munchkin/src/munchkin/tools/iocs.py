"""IOC extraction with refanging and defanging."""

from __future__ import annotations

import ipaddress
import json
import re

from . import Tool, clip, obj

_REFANG = [
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", re.I), "."),
    (re.compile(r"\[:\]|\[:/\]"), ":"),
    (re.compile(r"\bhxxp", re.I), "http"),
    (re.compile(r"\bfxp", re.I), "ftp"),
    (re.compile(r"\[at\]|\(at\)|\[@\]", re.I), "@"),
]

# Common file extensions that look like TLDs; dropped from domain hits.
_FAKE_TLDS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "vbs", "js", "jar", "zip", "rar", "7z", "doc",
    "docx", "xls", "xlsx", "ppt", "pptx", "pdf", "txt", "log", "png", "jpg", "jpeg", "gif",
    "tmp", "dat", "bin", "ini", "cfg", "json", "xml", "yml", "yaml", "py", "sh", "msi", "lnk",
    "html", "htm", "php", "asp", "aspx", "csv", "evtx", "toml", "md",
}

# Domain candidates must end in a 2-letter ccTLD or one of these gTLDs. This drops
# code identifiers (System.IO.File, os.path.join) that otherwise look like domains.
_GTLDS = {
    "com", "net", "org", "info", "biz", "io", "co", "xyz", "top", "online", "site", "club", "shop", "app",
    "dev", "cloud", "live", "life", "link", "click", "store", "tech", "space", "website", "fun", "icu",
    "buzz", "monster", "rest", "cyou", "sbs", "lol", "work", "world", "today", "news", "email", "digital",
    "network", "services", "support", "solutions", "agency", "group", "global", "pro", "mobi", "name",
    "asia", "tel", "edu", "gov", "mil", "int", "onion", "bit", "page", "host", "press", "blog", "zip",
    "mov", "ink", "art", "bond", "vip", "win", "bid", "loan", "date", "download", "stream", "racing",
    "review", "party", "trade", "science", "men", "cam", "quest", "beauty", "hair", "skin", "makeup",
}

RE_URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\]\)]+", re.I)
RE_IPV4 = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")
RE_IPV6 = re.compile(r"\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b", re.I)
RE_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\b", re.I)
RE_EMAIL = re.compile(r"\b[a-z0-9._%+-]+@(?:[a-z0-9-]+\.)+[a-z]{2,}\b", re.I)
RE_MD5 = re.compile(r"\b[a-f0-9]{32}\b", re.I)
RE_SHA1 = re.compile(r"\b[a-f0-9]{40}\b", re.I)
RE_SHA256 = re.compile(r"\b[a-f0-9]{64}\b", re.I)
RE_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
RE_ATTACK = re.compile(r"\bT1\d{3}(?:\.\d{3})?\b")
RE_BTC = re.compile(r"\b(?:bc1[a-z0-9]{25,39}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})\b")
RE_REGKEY = re.compile(r"\b(?:HKLM|HKCU|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKCR|HKU)\\[^\s\"']+", re.I)


def refang(text: str) -> str:
    for pattern, repl in _REFANG:
        text = pattern.sub(repl, text)
    return text


def defang(value: str) -> str:
    v = re.sub(r"^http", "hxxp", value, flags=re.I)
    v = re.sub(r"^ftp", "fxp", v, flags=re.I)
    return v.replace(".", "[.]").replace("@", "[@]")


def _uniq(items) -> list[str]:
    seen, out = set(), []
    for i in items:
        if i not in seen:
            seen.add(i)
            out.append(i)
    return out


def extract(text: str) -> dict[str, list[str]]:
    clean = refang(text)
    urls = _uniq(u.rstrip(".,;") for u in RE_URL.findall(clean))
    emails = _uniq(e.lower() for e in RE_EMAIL.findall(clean))
    sha256 = _uniq(h.lower() for h in RE_SHA256.findall(clean))
    # \b anchors stop shorter hash patterns matching inside longer hex runs.
    sha1 = _uniq(h.lower() for h in RE_SHA1.findall(clean))
    md5 = _uniq(h.lower() for h in RE_MD5.findall(clean))

    ipv4, reserved = [], []
    for ip in _uniq(RE_IPV4.findall(clean)):
        (ipv4 if ipaddress.ip_address(ip).is_global else reserved).append(ip)
    ipv6 = []
    for cand in _uniq(RE_IPV6.findall(clean)):
        try:
            ipaddress.IPv6Address(cand)
            ipv6.append(cand.lower())
        except ValueError:
            pass

    email_domains = {e.split("@", 1)[1] for e in emails}
    domains = []
    for d in _uniq(m.lower() for m in RE_DOMAIN.findall(clean)):
        tld = d.rsplit(".", 1)[-1]
        if tld in _FAKE_TLDS or RE_IPV4.fullmatch(d) or d in email_domains:
            continue
        if not (len(tld) == 2 or tld in _GTLDS or tld.startswith("xn--")):
            continue
        domains.append(d)

    result = {
        "urls": urls,
        "domains": domains,
        "ipv4_public": ipv4,
        "ipv4_reserved": reserved,  # RFC1918, loopback, doc ranges, CGNAT...
        "ipv6": ipv6,
        "emails": emails,
        "md5": md5,
        "sha1": sha1,
        "sha256": sha256,
        "cves": _uniq(c.upper() for c in RE_CVE.findall(clean)),
        "attack_techniques": _uniq(RE_ATTACK.findall(clean)),
        "btc_addresses": _uniq(RE_BTC.findall(clean)),
        "registry_keys": _uniq(RE_REGKEY.findall(clean)),
    }
    return {k: v for k, v in result.items() if v}


def extract_iocs(policy, text: str, defang_output: bool = True) -> str:
    found = extract(text)
    if defang_output:
        for key in ("urls", "domains", "emails", "ipv4_public"):
            if key in found:
                found[key] = [defang(v) for v in found[key]]
    counts = {k: len(v) for k, v in found.items()}
    return clip(json.dumps({"counts": counts, "iocs": found}, indent=2))


TOOLS = [
    Tool(
        name="extract_iocs",
        description=(
            "Extract indicators of compromise from free text (alerts, emails, reports, logs): URLs, "
            "domains, public and reserved IPv4, IPv6, emails, MD5/SHA1/SHA256, CVE ids, ATT&CK technique ids, "
            "BTC addresses, Windows registry keys. Refangs input like hxxp:// and example[.]com first. "
            "Output is defanged by default so it is safe to paste into tickets."
        ),
        schema=obj(
            {
                "text": {"type": "string", "description": "Text to scan.", "maxLength": 2_000_000},
                "defang_output": {"type": "boolean", "description": "Defang network IOCs in output (default true)."},
            },
            ["text"],
        ),
        tier="passive",
        func=extract_iocs,
    )
]

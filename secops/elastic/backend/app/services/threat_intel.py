"""Elastic-native threat intelligence pipeline.

This replaces the previous MISP deployment. Instead of pushing indicators into
MISP and syncing them back out, Basyrix SecOps pulls open threat intel feeds
directly, normalises them to ECS `threat.indicator.*` documents, and writes
them straight into Elasticsearch. Elastic Security indicator match rules then
run against that index, which is what MISP was standing in for.

Design notes:

* Documents use a deterministic `_id` (sha256 of type|value|feed) so a feed
  pull every 15 minutes upserts rather than duplicating.
* `secops.expires_at` carries the TTL. Stale indicators are removed by
  delete-by-query rather than ILM, because ILM works at index granularity and
  would break the dedupe guarantee above.
* Feeds that now require a free API key (abuse.ch, PhishTank) are wired up but
  stay disabled until the key is present, so a fresh clone still gets a useful
  intel set without any signup.
"""

from __future__ import annotations

import csv
import gzip
import io
import ipaddress
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Callable
from urllib.parse import urlparse

import httpx

from app.services.elastic_client import (
    THREAT_INTEL_INDEX,
    ElasticClient,
    ElasticError,
    chunked,
    deterministic_id,
)

ECS_VERSION = "8.11.0"

# ECS threat.indicator.type values used by this pipeline.
TYPE_IPV4 = "ipv4-addr"
TYPE_IPV6 = "ipv6-addr"
TYPE_URL = "url"
TYPE_DOMAIN = "domain-name"
TYPE_FILE = "file"
TYPE_EMAIL = "email-addr"


@dataclass(frozen=True)
class ParsedIndicator:
    """One indicator lifted out of a feed, before ECS normalisation."""

    value: str
    description: str | None = None
    reference: str | None = None
    first_seen: datetime | None = None
    tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class FeedDefinition:
    name: str
    url: str
    indicator_type: str
    parser: Callable[[str], list[ParsedIndicator]]
    threat_level: str = "medium"
    confidence: str = "Medium"
    reference: str | None = None
    region: str = "Global"
    tlp: str = "CLEAR"
    method: str = "GET"
    # Feeds behind a free API key stay off until the key is configured.
    auth_env_var: str | None = None
    auth_header: str | None = None
    post_data: dict[str, str] | None = None
    url_template_key: bool = False
    tags: tuple[str, ...] = ()

    def api_key(self) -> str | None:
        if not self.auth_env_var:
            return None
        return (os.getenv(self.auth_env_var) or "").strip() or None

    def is_available(self) -> bool:
        return self.auth_env_var is None or self.api_key() is not None

    def resolved_url(self) -> str:
        if self.url_template_key:
            return self.url.format(api_key=self.api_key() or "")
        return self.url


# ----------------------------------------------------------------------
# Feed parsers
# ----------------------------------------------------------------------


def _clean_lines(text: str) -> list[str]:
    lines = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";") or line.startswith("//"):
            continue
        lines.append(line)
    return lines


def _is_url(value: str) -> bool:
    parsed = urlparse(value)
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def _is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def _is_public_ip(value: str) -> bool:
    """A routable address, so blocklist artefacts never become indicators.

    Some public lists carry entries like 0.0.0.2 or 10.0.0.0. Indexed as
    indicators they match ordinary internal traffic, which is worse than
    missing them.

    The ranges are listed explicitly rather than using ``is_private``, which
    also covers the documentation ranges (192.0.2.0/24, 198.51.100.0/24,
    203.0.113.0/24). Those are harmless in an indicator store and are what
    every example and test in this repo uses.
    """
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return False

    if address.version == 6:
        return not (
            address.is_loopback or address.is_link_local or address.is_multicast or address.is_unspecified
        )

    first, second = (int(part) for part in value.split(".")[:2])
    if first in {0, 10, 127} or first >= 224:
        return False
    if first == 172 and 16 <= second <= 31:
        return False
    if first == 192 and second == 168:
        return False
    if first == 169 and second == 254:
        return False
    if first == 100 and 64 <= second <= 127:
        return False
    return True


def _is_hash(value: str) -> bool:
    return len(value) in {32, 40, 64} and all(char in "0123456789abcdefABCDEF" for char in value)


def _is_domain(value: str) -> bool:
    if not value or " " in value or "/" in value or _is_ip(value):
        return False
    if "." not in value:
        return False
    return all(part and len(part) <= 63 for part in value.split("."))


def parse_url_lines(text: str) -> list[ParsedIndicator]:
    """Plain-text feeds with one URL per line (OpenPhish, Phishing.Database)."""
    return [ParsedIndicator(value=line) for line in _clean_lines(text) if _is_url(line)]


def parse_ip_lines(text: str) -> list[ParsedIndicator]:
    """Plain-text IP lists (Emerging Threats, blocklist.de, CINS, Tor exits)."""
    indicators = []
    for line in _clean_lines(text):
        candidate = line.split()[0].strip()
        if _is_public_ip(candidate):
            indicators.append(ParsedIndicator(value=candidate))
    return indicators


def parse_hash_lines(text: str) -> list[ParsedIndicator]:
    """Plain-text hash lists, one MD5/SHA1/SHA256 per line (ThreatView)."""
    return [
        ParsedIndicator(value=line.split()[0].strip().lower())
        for line in _clean_lines(text)
        if _is_hash(line.split()[0].strip())
    ]


def parse_domain_lines(text: str) -> list[ParsedIndicator]:
    """Domain lists, optionally with a trailing `# comment` (Botvrij, DigitalSide)."""
    indicators = []
    for line in _clean_lines(text):
        parts = line.split("#", 1)
        candidate = parts[0].strip().lower().rstrip(".")
        description = parts[1].strip() if len(parts) > 1 else None
        if _is_domain(candidate):
            indicators.append(ParsedIndicator(value=candidate, description=description))
    return indicators


def parse_ipsum(text: str) -> list[ParsedIndicator]:
    """Stamparm ipsum: `<ip>\\t<number of blocklists reporting it>`."""
    indicators = []
    for line in _clean_lines(text):
        parts = line.split()
        if not parts or not _is_public_ip(parts[0]):
            continue
        description = None
        if len(parts) > 1:
            description = f"Reported by {parts[1]} blocklists"
        indicators.append(ParsedIndicator(value=parts[0], description=description))
    return indicators


def _csv_rows(text: str) -> list[list[str]]:
    rows = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    if not rows:
        return []
    return [row for row in csv.reader(io.StringIO("\n".join(rows))) if row]


def parse_phishtank_csv(text: str) -> list[ParsedIndicator]:
    """PhishTank verified-online CSV.

    Columns: phish_id, url, phish_detail_url, submission_time, verified,
    verification_time, online, target
    """
    indicators: list[ParsedIndicator] = []
    rows = _csv_rows(text)
    for index, row in enumerate(rows):
        if index == 0 and row and row[0].strip().lower() == "phish_id":
            continue
        if len(row) < 2:
            continue
        url_value = row[1].strip()
        if not _is_url(url_value):
            continue
        detail_url = row[2].strip() if len(row) > 2 else None
        target = row[7].strip() if len(row) > 7 else None
        submitted = _parse_timestamp(row[3]) if len(row) > 3 else None
        indicators.append(
            ParsedIndicator(
                value=url_value,
                description=f"PhishTank verified phishing page impersonating {target}" if target else None,
                reference=detail_url or None,
                first_seen=submitted,
                tags=(f"target:{target}",) if target else (),
            )
        )
    return indicators


def parse_phishtank_json(text: str) -> list[ParsedIndicator]:
    """PhishTank JSON dump, used when an application key is configured."""
    try:
        entries = json.loads(text)
    except json.JSONDecodeError:
        return []
    if not isinstance(entries, list):
        return []

    indicators: list[ParsedIndicator] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        url_value = str(entry.get("url") or "").strip()
        if not _is_url(url_value):
            continue
        target = str(entry.get("target") or "").strip() or None
        indicators.append(
            ParsedIndicator(
                value=url_value,
                description=f"PhishTank verified phishing page impersonating {target}" if target else None,
                reference=str(entry.get("phish_detail_url") or "") or None,
                first_seen=_parse_timestamp(str(entry.get("submission_time") or "")),
                tags=(f"target:{target}",) if target else (),
            )
        )
    return indicators


def parse_urlhaus_csv(text: str) -> list[ParsedIndicator]:
    """URLhaus recent CSV: id, dateadded, url, url_status, last_online, threat, tags, link, reporter."""
    indicators: list[ParsedIndicator] = []
    for row in _csv_rows(text):
        if len(row) < 3:
            continue
        url_value = row[2].strip().strip('"')
        if not _is_url(url_value):
            continue
        threat = row[5].strip() if len(row) > 5 else None
        raw_tags = row[6].strip() if len(row) > 6 else ""
        reference = row[7].strip() if len(row) > 7 else None
        tags = tuple(tag for tag in raw_tags.split(",") if tag) if raw_tags and raw_tags != "None" else ()
        indicators.append(
            ParsedIndicator(
                value=url_value,
                description=f"URLhaus {threat}" if threat else None,
                reference=reference or None,
                first_seen=_parse_timestamp(row[1]) if len(row) > 1 else None,
                tags=tags,
            )
        )
    return indicators


def parse_feodo_csv(text: str) -> list[ParsedIndicator]:
    """Feodo Tracker botnet C2 IP blocklist CSV: first_seen, dst_ip, dst_port, ..., malware."""
    indicators: list[ParsedIndicator] = []
    for row in _csv_rows(text):
        if not row:
            continue
        # Older exports lead with the IP, newer ones lead with first_seen.
        candidate = row[0].strip()
        first_seen = None
        if not _is_ip(candidate) and len(row) > 1:
            first_seen = _parse_timestamp(candidate)
            candidate = row[1].strip()
        if not _is_ip(candidate):
            continue
        malware = row[-1].strip() if len(row) > 2 else None
        indicators.append(
            ParsedIndicator(
                value=candidate,
                description=f"Feodo Tracker botnet C2 ({malware})" if malware else "Feodo Tracker botnet C2",
                first_seen=first_seen,
            )
        )
    return indicators


def parse_sslbl_csv(text: str) -> list[ParsedIndicator]:
    """abuse.ch SSL blacklist IP CSV: firstseen, dstip, dstport."""
    indicators: list[ParsedIndicator] = []
    for row in _csv_rows(text):
        if len(row) < 2:
            continue
        candidate = row[1].strip()
        if not _is_ip(candidate):
            continue
        port = row[2].strip() if len(row) > 2 else None
        indicators.append(
            ParsedIndicator(
                value=candidate,
                description=f"Malicious SSL certificate C2 on port {port}" if port else "Malicious SSL certificate C2",
                first_seen=_parse_timestamp(row[0]),
            )
        )
    return indicators


def parse_threatfox_json(text: str) -> list[ParsedIndicator]:
    """ThreatFox recent IOC API response."""
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return []

    data = payload.get("data") if isinstance(payload, dict) else None
    if isinstance(data, dict):
        entries: list[Any] = []
        for value in data.values():
            if isinstance(value, list):
                entries.extend(value)
            elif isinstance(value, dict):
                entries.append(value)
    elif isinstance(data, list):
        entries = data
    else:
        return []

    indicators: list[ParsedIndicator] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        value = str(entry.get("ioc") or "").strip()
        if not value:
            continue
        # ThreatFox encodes host:port for network IOCs; keep the host part.
        if entry.get("ioc_type") in {"ip:port", "domain:port"} and ":" in value:
            value = value.rsplit(":", 1)[0]
        malware = str(entry.get("malware_printable") or entry.get("malware") or "").strip() or None
        indicators.append(
            ParsedIndicator(
                value=value,
                description=f"ThreatFox IOC linked to {malware}" if malware else "ThreatFox IOC",
                reference=str(entry.get("reference") or "") or None,
                first_seen=_parse_timestamp(str(entry.get("first_seen") or "")),
                tags=tuple(entry.get("tags") or ()) if isinstance(entry.get("tags"), list) else (),
            )
        )
    return indicators


def parse_malwarebazaar_json(text: str) -> list[ParsedIndicator]:
    """MalwareBazaar recent-sample API response (SHA256 payload hashes)."""
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        return []

    entries = payload.get("data") if isinstance(payload, dict) else None
    if not isinstance(entries, list):
        return []

    indicators: list[ParsedIndicator] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        sha256 = str(entry.get("sha256_hash") or "").strip()
        if len(sha256) != 64:
            continue
        signature = str(entry.get("signature") or "").strip() or None
        file_name = str(entry.get("file_name") or "").strip() or None
        indicators.append(
            ParsedIndicator(
                value=sha256,
                description=f"MalwareBazaar sample {file_name or ''} ({signature})".strip() if signature else "MalwareBazaar sample",
                reference=f"https://bazaar.abuse.ch/sample/{sha256}/",
                first_seen=_parse_timestamp(str(entry.get("first_seen") or "")),
                tags=tuple(entry.get("tags") or ()) if isinstance(entry.get("tags"), list) else (),
            )
        )
    return indicators


def parse_malwarebazaar_csv(text: str) -> list[ParsedIndicator]:
    """MalwareBazaar recent-samples CSV export.

    The same samples as the API, but this endpoint needs no Auth-Key, so it is
    the only source of file hashes on a deployment with no abuse.ch account.

    Columns: first_seen_utc, sha256_hash, md5_hash, sha1_hash, reporter,
    file_name, file_type_guess, mime_type, signature, ...
    """
    indicators: list[ParsedIndicator] = []
    for row in _csv_rows(text):
        # The export pads its separators (`", "`), so every field needs stripping.
        fields = [field.strip().strip('"').strip() for field in row]
        if len(fields) < 2:
            continue
        sha256 = fields[1]
        if len(sha256) != 64 or not _is_hash(sha256):
            continue
        file_name = fields[5] if len(fields) > 5 else ""
        signature = fields[8] if len(fields) > 8 else ""
        signature = "" if signature.lower() in {"n/a", "none"} else signature
        description = " ".join(
            part for part in ("MalwareBazaar sample", file_name, f"({signature})" if signature else "") if part
        )
        indicators.append(
            ParsedIndicator(
                value=sha256.lower(),
                description=description,
                reference=f"https://bazaar.abuse.ch/sample/{sha256.lower()}/",
                first_seen=_parse_timestamp(fields[0]),
                tags=(f"signature:{signature}",) if signature else (),
            )
        )
    return indicators


def _parse_timestamp(raw: str | None) -> datetime | None:
    if not raw:
        return None
    text = str(raw).strip().strip('"')
    if not text:
        return None
    formats = (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S UTC",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%dT%H:%M:%S%z",
        "%Y-%m-%d",
    )
    for fmt in formats:
        try:
            parsed = datetime.strptime(text, fmt)
            return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


# ----------------------------------------------------------------------
# Feed catalogue
# ----------------------------------------------------------------------

FEEDS: list[FeedDefinition] = [
    FeedDefinition(
        name="PhishTank",
        url="https://data.phishtank.com/data/{api_key}/online-valid.csv.gz",
        indicator_type=TYPE_URL,
        parser=parse_phishtank_csv,
        threat_level="high",
        confidence="High",
        reference="https://phishtank.org/",
        auth_env_var="PHISHTANK_APP_KEY",
        url_template_key=True,
        tags=("phishing",),
    ),
    FeedDefinition(
        name="PhishTank Anonymous",
        url="http://data.phishtank.com/data/online-valid.csv.gz",
        indicator_type=TYPE_URL,
        parser=parse_phishtank_csv,
        threat_level="high",
        confidence="High",
        reference="https://phishtank.org/",
        tags=("phishing",),
    ),
    FeedDefinition(
        name="OpenPhish",
        url="https://openphish.com/feed.txt",
        indicator_type=TYPE_URL,
        parser=parse_url_lines,
        threat_level="high",
        confidence="High",
        reference="https://openphish.com/",
        tags=("phishing",),
    ),
    FeedDefinition(
        name="Phishing.Database Active",
        url="https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt",
        indicator_type=TYPE_URL,
        parser=parse_url_lines,
        threat_level="high",
        confidence="Medium",
        reference="https://github.com/mitchellkrogza/Phishing.Database",
        tags=("phishing",),
    ),
    FeedDefinition(
        name="URLhaus Recent",
        url="https://urlhaus.abuse.ch/downloads/csv_recent/",
        indicator_type=TYPE_URL,
        parser=parse_urlhaus_csv,
        threat_level="high",
        confidence="High",
        reference="https://urlhaus.abuse.ch/",
        tags=("malware", "payload-delivery"),
    ),
    FeedDefinition(
        name="Feodo Tracker C2",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        indicator_type=TYPE_IPV4,
        parser=parse_feodo_csv,
        threat_level="critical",
        confidence="High",
        reference="https://feodotracker.abuse.ch/",
        tags=("botnet", "c2"),
    ),
    FeedDefinition(
        name="SSL Blacklist C2",
        url="https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
        indicator_type=TYPE_IPV4,
        parser=parse_sslbl_csv,
        threat_level="high",
        confidence="High",
        reference="https://sslbl.abuse.ch/",
        tags=("c2",),
    ),
    FeedDefinition(
        name="ThreatFox",
        url="https://threatfox-api.abuse.ch/api/v1/",
        indicator_type="auto",
        parser=parse_threatfox_json,
        threat_level="high",
        confidence="High",
        reference="https://threatfox.abuse.ch/",
        method="POST",
        auth_env_var="ABUSECH_AUTH_KEY",
        auth_header="Auth-Key",
        post_data={"query": "get_iocs", "days": "1"},
        tags=("malware", "c2"),
    ),
    FeedDefinition(
        name="MalwareBazaar Recent",
        url="https://mb-api.abuse.ch/api/v1/",
        indicator_type=TYPE_FILE,
        parser=parse_malwarebazaar_json,
        threat_level="critical",
        confidence="High",
        reference="https://bazaar.abuse.ch/",
        method="POST",
        auth_env_var="ABUSECH_AUTH_KEY",
        auth_header="Auth-Key",
        post_data={"query": "get_recent", "selector": "time"},
        tags=("malware",),
    ),
    FeedDefinition(
        name="MalwareBazaar Recent CSV",
        url="https://bazaar.abuse.ch/export/csv/recent/",
        indicator_type=TYPE_FILE,
        parser=parse_malwarebazaar_csv,
        threat_level="critical",
        confidence="High",
        reference="https://bazaar.abuse.ch/",
        tags=("malware",),
    ),
    FeedDefinition(
        name="ThreatView MD5 Hashes",
        url="https://threatview.io/Downloads/MD5-HASH-ALL.txt",
        indicator_type=TYPE_FILE,
        parser=parse_hash_lines,
        threat_level="high",
        confidence="Medium",
        reference="https://threatview.io/",
        tags=("malware",),
    ),
    FeedDefinition(
        name="ThreatView URLs",
        url="https://threatview.io/Downloads/URL-High-Confidence-Feed.txt",
        indicator_type=TYPE_URL,
        parser=parse_url_lines,
        threat_level="high",
        confidence="Medium",
        reference="https://threatview.io/",
        tags=("malware", "payload-delivery"),
    ),
    FeedDefinition(
        name="Binary Defense Banlist",
        url="https://binarydefense.com/banlist.txt",
        indicator_type=TYPE_IPV4,
        parser=parse_ip_lines,
        threat_level="medium",
        confidence="Medium",
        reference="https://www.binarydefense.com/",
        tags=("scanning", "attacker"),
    ),
    FeedDefinition(
        name="GreenSnow",
        url="https://blocklist.greensnow.co/greensnow.txt",
        indicator_type=TYPE_IPV4,
        parser=parse_ip_lines,
        threat_level="medium",
        confidence="Medium",
        reference="https://greensnow.co/",
        tags=("brute-force", "scanning"),
    ),
    FeedDefinition(
        name="Emerging Threats Compromised",
        url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        indicator_type=TYPE_IPV4,
        parser=parse_ip_lines,
        threat_level="high",
        confidence="Medium",
        reference="https://rules.emergingthreats.net/",
        tags=("compromised-host",),
    ),
    FeedDefinition(
        name="Blocklist.de All",
        url="https://lists.blocklist.de/lists/all.txt",
        indicator_type=TYPE_IPV4,
        parser=parse_ip_lines,
        threat_level="medium",
        confidence="Medium",
        reference="https://www.blocklist.de/",
        tags=("brute-force", "scanning"),
    ),
    FeedDefinition(
        name="CINS Army List",
        url="https://cinsscore.com/list/ci-badguys.txt",
        indicator_type=TYPE_IPV4,
        parser=parse_ip_lines,
        threat_level="medium",
        confidence="Medium",
        reference="https://cinsscore.com/",
        tags=("scanning",),
    ),
    FeedDefinition(
        name="Stamparm Ipsum",
        url="https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        indicator_type=TYPE_IPV4,
        parser=parse_ipsum,
        threat_level="medium",
        confidence="Medium",
        reference="https://github.com/stamparm/ipsum",
        tags=("aggregate",),
    ),
    FeedDefinition(
        name="Tor Exit Nodes",
        url="https://check.torproject.org/torbulkexitlist",
        indicator_type=TYPE_IPV4,
        parser=parse_ip_lines,
        threat_level="low",
        confidence="High",
        reference="https://check.torproject.org/",
        tags=("anonymiser", "tor"),
    ),
    FeedDefinition(
        name="Botvrij Domains",
        url="https://www.botvrij.eu/data/ioclist.domain",
        indicator_type=TYPE_DOMAIN,
        parser=parse_domain_lines,
        threat_level="high",
        confidence="Medium",
        reference="https://www.botvrij.eu/",
        tags=("osint",),
    ),
    FeedDefinition(
        name="DigitalSide Domains",
        url="https://osint.digitalside.it/Threat-Intel/lists/latestdomains.txt",
        indicator_type=TYPE_DOMAIN,
        parser=parse_domain_lines,
        threat_level="high",
        confidence="Medium",
        reference="https://osint.digitalside.it/",
        tags=("osint",),
    ),
    FeedDefinition(
        name="DigitalSide URLs",
        url="https://osint.digitalside.it/Threat-Intel/lists/latesturls.txt",
        indicator_type=TYPE_URL,
        parser=parse_url_lines,
        threat_level="high",
        confidence="Medium",
        reference="https://osint.digitalside.it/",
        tags=("osint",),
    ),
    FeedDefinition(
        name="DigitalSide IPs",
        url="https://osint.digitalside.it/Threat-Intel/lists/latestips.txt",
        indicator_type=TYPE_IPV4,
        parser=parse_ip_lines,
        threat_level="high",
        confidence="Medium",
        reference="https://osint.digitalside.it/",
        tags=("osint",),
    ),
]


def enabled_feeds() -> list[FeedDefinition]:
    """Feeds that can actually run right now.

    PhishTank is listed twice: a keyed endpoint and an anonymous one. Only the
    keyed variant is used when PHISHTANK_APP_KEY is set, because the anonymous
    endpoint is aggressively rate limited.
    """
    disabled = {
        name.strip().lower()
        for name in (os.getenv("SECOPS_TI_DISABLED_FEEDS") or "").split(",")
        if name.strip()
    }

    phishtank_key_present = bool((os.getenv("PHISHTANK_APP_KEY") or "").strip())

    selected: list[FeedDefinition] = []
    for feed in FEEDS:
        if feed.name.strip().lower() in disabled:
            continue
        if feed.name == "PhishTank Anonymous" and phishtank_key_present:
            continue
        if not feed.is_available():
            continue
        selected.append(feed)
    return selected


# ----------------------------------------------------------------------
# ECS normalisation
# ----------------------------------------------------------------------


def _detect_type(value: str) -> str:
    if _is_ip(value):
        return TYPE_IPV6 if ":" in value else TYPE_IPV4
    if _is_url(value):
        return TYPE_URL
    if "@" in value and "." in value.split("@")[-1]:
        return TYPE_EMAIL
    stripped = value.strip()
    if len(stripped) in {32, 40, 64} and all(char in "0123456789abcdefABCDEF" for char in stripped):
        return TYPE_FILE
    if _is_domain(value):
        return TYPE_DOMAIN
    return "unknown"


def _hash_field(value: str) -> str:
    return {32: "md5", 40: "sha1", 64: "sha256"}.get(len(value.strip()), "sha256")


def build_indicator_document(
    feed: FeedDefinition,
    parsed: ParsedIndicator,
    now: datetime | None = None,
    max_age_hours: int = 168,
    customer_id: str | None = None,
) -> tuple[str, dict[str, Any]] | None:
    """Turn a parsed feed entry into an ECS threat.indicator document.

    Returns (document_id, source) or None when the value cannot be classified.
    """
    now = now or datetime.now(timezone.utc)
    value = parsed.value.strip()
    if not value:
        return None

    indicator_type = feed.indicator_type
    if indicator_type == "auto":
        indicator_type = _detect_type(value)
    if indicator_type == "unknown":
        return None

    # Reject values that do not match the declared type, so a feed changing
    # format does not silently poison the index.
    if indicator_type in {TYPE_IPV4, TYPE_IPV6} and not _is_ip(value):
        return None
    if indicator_type == TYPE_URL and not _is_url(value):
        return None
    if indicator_type == TYPE_DOMAIN and not _is_domain(value):
        return None

    first_seen = parsed.first_seen or now
    indicator: dict[str, Any] = {
        "type": indicator_type,
        "confidence": feed.confidence,
        "provider": feed.name,
        "first_seen": first_seen,
        "last_seen": now,
        "modified_at": now,
        "sightings": 1,
        "marking": {"tlp": feed.tlp},
    }

    if parsed.description:
        indicator["description"] = parsed.description
    if parsed.reference or feed.reference:
        indicator["reference"] = parsed.reference or feed.reference

    if indicator_type in {TYPE_IPV4, TYPE_IPV6}:
        indicator["ip"] = value
    elif indicator_type == TYPE_URL:
        parsed_url = urlparse(value)
        indicator["url"] = {
            "full": value,
            "original": value,
            "domain": parsed_url.hostname or "",
            "path": parsed_url.path or "",
            "scheme": parsed_url.scheme or "",
        }
        if parsed_url.port:
            indicator["url"]["port"] = parsed_url.port
        if parsed_url.hostname:
            # Populated so domain-based indicator match rules see URL feeds too.
            indicator["domain"] = parsed_url.hostname
    elif indicator_type == TYPE_DOMAIN:
        indicator["domain"] = value.lower()
        indicator["url"] = {"domain": value.lower()}
    elif indicator_type == TYPE_FILE:
        indicator["file"] = {"hash": {_hash_field(value): value.lower()}}
    elif indicator_type == TYPE_EMAIL:
        indicator["email"] = {"address": value.lower()}

    tags = ["soc-monitor", "threat-intel", f"feed:{feed.name.lower().replace(' ', '-')}"]
    tags.extend(str(tag) for tag in feed.tags)
    tags.extend(str(tag) for tag in parsed.tags)

    document: dict[str, Any] = {
        "@timestamp": now,
        "ecs": {"version": ECS_VERSION},
        "event": {
            "kind": "enrichment",
            "category": ["threat"],
            "type": ["indicator"],
            "dataset": "secops_ti.indicator",
            "module": "secops",
            "provider": feed.name,
            "created": now,
            "ingested": now,
            "reference": feed.reference,
        },
        "threat": {
            "feed": {"name": feed.name, "reference": feed.reference},
            "indicator": indicator,
        },
        "secops": {
            "indicator_value": value,
            "threat_level": feed.threat_level,
            "feed_source": feed.name,
            "region": feed.region,
            "expires_at": now + timedelta(hours=max_age_hours),
        },
        "tags": sorted(set(tags)),
    }

    if customer_id:
        document["secops"]["customer_id"] = customer_id
        document["organization"] = {"id": customer_id}

    doc_id = deterministic_id(indicator_type, value, feed.name)
    document["secops"]["indicator_id"] = doc_id
    return doc_id, document


# ----------------------------------------------------------------------
# Feed fetching and syncing
# ----------------------------------------------------------------------


def _decode_response(response: httpx.Response) -> str:
    """Decode a feed response, transparently handling gzip payloads."""
    content = response.content
    if content[:2] == b"\x1f\x8b":
        try:
            content = gzip.decompress(content)
        except OSError:
            pass
    return content.decode("utf-8", errors="replace")


def fetch_feed(feed: FeedDefinition, client: httpx.Client) -> list[ParsedIndicator]:
    headers: dict[str, str] = {"User-Agent": "soc-monitor-threat-intel/1.0"}
    api_key = feed.api_key()
    if api_key and feed.auth_header:
        headers[feed.auth_header] = api_key

    if feed.method == "POST":
        response = client.post(feed.resolved_url(), headers=headers, data=feed.post_data or {})
    else:
        response = client.get(feed.resolved_url(), headers=headers)
    response.raise_for_status()

    return feed.parser(_decode_response(response))


@dataclass
class FeedSyncResult:
    feed_name: str
    fetched: int = 0
    indexed: int = 0
    errors: list[str] = field(default_factory=list)


def sync_feeds_to_elastic(
    elastic: ElasticClient,
    feeds: list[FeedDefinition] | None = None,
    max_per_feed: int = 5000,
    max_age_hours: int = 168,
    timeout_seconds: float = 60.0,
    batch_size: int = 500,
    customer_id: str | None = None,
) -> dict[str, Any]:
    """Pull every enabled feed and bulk-index the results into Elasticsearch."""
    feeds = feeds if feeds is not None else enabled_feeds()
    elastic.ensure_index(THREAT_INTEL_INDEX)

    results: list[FeedSyncResult] = []
    total_indexed = 0

    with httpx.Client(timeout=timeout_seconds, follow_redirects=True) as http_client:
        for feed in feeds:
            result = FeedSyncResult(feed_name=feed.name)
            try:
                parsed = fetch_feed(feed, http_client)
            except Exception as exc:  # noqa: BLE001 - one bad feed must not stop the rest
                result.errors.append(f"fetch failed: {exc}")
                results.append(result)
                continue

            # Deduplicate within the feed before hitting Elasticsearch.
            seen: set[str] = set()
            documents: list[tuple[str, dict[str, Any]]] = []
            for item in parsed:
                if len(documents) >= max_per_feed:
                    break
                built = build_indicator_document(
                    feed,
                    item,
                    max_age_hours=max_age_hours,
                    customer_id=customer_id,
                )
                if not built:
                    continue
                doc_id, document = built
                if doc_id in seen:
                    continue
                seen.add(doc_id)
                documents.append((doc_id, document))

            result.fetched = len(documents)

            for batch in chunked(documents, batch_size):
                try:
                    outcome = elastic.bulk_index(THREAT_INTEL_INDEX, batch)
                except ElasticError as exc:
                    result.errors.append(f"bulk index failed: {exc}")
                    break
                result.indexed += int(outcome.get("indexed", 0))
                for sample in outcome.get("error_samples", []):
                    if len(result.errors) < 5:
                        result.errors.append(sample)

            total_indexed += result.indexed
            results.append(result)

    try:
        elastic.refresh(THREAT_INTEL_INDEX)
    except ElasticError:
        pass

    return {
        "indexed_total": total_indexed,
        "feed_count": len(feeds),
        "feeds": [
            {
                "name": result.feed_name,
                "fetched": result.fetched,
                "indexed": result.indexed,
                "errors": result.errors,
            }
            for result in results
        ],
        "errors": [f"{result.feed_name}: {error}" for result in results for error in result.errors],
    }


def indicator_view_from_document(document: dict[str, Any]) -> dict[str, Any]:
    """Flatten an ECS indicator document into the shape the frontend expects.

    The workbench UI predates the Elastic migration and reads a flat indicator
    record. Rather than reshape the UI and the API at the same time, the ECS
    document is projected back into that flat form here.
    """
    threat = document.get("threat", {}) or {}
    indicator = threat.get("indicator", {}) or {}
    secops = document.get("secops", {}) or {}

    value = secops.get("indicator_value")
    if not value:
        value = (
            indicator.get("ip")
            or (indicator.get("url") or {}).get("full")
            or indicator.get("domain")
            or (indicator.get("file") or {}).get("hash", {}).get("sha256")
            or (indicator.get("email") or {}).get("address")
            or ""
        )

    confidence_map = {"high": 0.9, "medium": 0.6, "low": 0.3}
    confidence = confidence_map.get(str(indicator.get("confidence", "")).lower(), 0.6)

    return {
        "id": secops.get("indicator_id") or document.get("_id") or "",
        "value": str(value),
        "indicator_type": indicator.get("type") or "unknown",
        "threat_level": secops.get("threat_level") or "medium",
        "confidence": confidence,
        "source": "Elastic",
        "feed_source": secops.get("feed_source") or indicator.get("provider"),
        "region": secops.get("region"),
        "first_seen": indicator.get("first_seen"),
        "last_seen": indicator.get("last_seen"),
        "ingested_at": (document.get("event") or {}).get("ingested"),
    }


def search_indicators(
    elastic: ElasticClient,
    query_text: str | None = None,
    indicator_type: str | None = None,
    feed_source: str | None = None,
    threat_level: str | None = None,
    limit: int = 200,
) -> list[dict[str, Any]]:
    """Search the threat intel index and return flattened indicator records."""
    if not elastic.index_exists(THREAT_INTEL_INDEX):
        return []

    filters: list[dict[str, Any]] = []
    if indicator_type:
        filters.append({"term": {"threat.indicator.type": indicator_type}})
    if feed_source:
        filters.append({"term": {"secops.feed_source": feed_source}})
    if threat_level:
        filters.append({"term": {"secops.threat_level": threat_level.lower()}})

    must: list[dict[str, Any]] = []
    if query_text:
        must.append(
            {
                "query_string": {
                    "query": f"*{query_text}*",
                    "fields": [
                        "secops.indicator_value",
                        "threat.indicator.domain",
                        "threat.indicator.url.full",
                        "threat.indicator.file.hash.sha256",
                    ],
                }
            }
        )

    body: dict[str, Any] = {
        "size": min(limit, 1000),
        "sort": [{"threat.indicator.last_seen": {"order": "desc"}}],
        "query": {"bool": {"must": must or [{"match_all": {}}], "filter": filters}},
    }

    return [indicator_view_from_document(hit) for hit in elastic.search_hits(THREAT_INTEL_INDEX, body)]


def feed_source_counts(elastic: ElasticClient, limit: int = 50) -> dict[str, int]:
    if not elastic.index_exists(THREAT_INTEL_INDEX):
        return {}
    return elastic.terms_aggregation(THREAT_INTEL_INDEX, "secops.feed_source", size=limit)


def indicator_type_counts(elastic: ElasticClient, limit: int = 20) -> dict[str, int]:
    if not elastic.index_exists(THREAT_INTEL_INDEX):
        return {}
    return elastic.terms_aggregation(THREAT_INTEL_INDEX, "threat.indicator.type", size=limit)


def expire_indicators(elastic: ElasticClient, now: datetime | None = None) -> int:
    """Delete indicators whose TTL has passed."""
    now = now or datetime.now(timezone.utc)
    if not elastic.index_exists(THREAT_INTEL_INDEX):
        return 0
    return elastic.delete_by_query(
        THREAT_INTEL_INDEX,
        {"range": {"secops.expires_at": {"lt": now.isoformat()}}},
    )


def seed_curated_indicators(elastic: ElasticClient, max_age_hours: int = 168) -> int:
    """Write a small curated indicator set for demos and offline development.

    This is what makes the Threat Intel dashboard and indicator match rules
    show something useful when the lab has no internet access.
    """
    curated_feed = FeedDefinition(
        name="SOC Curated",
        url="",
        indicator_type="auto",
        parser=parse_url_lines,
        threat_level="critical",
        confidence="High",
        reference="internal://soc-monitor/curated",
        tags=("curated", "demo"),
    )

    curated: list[ParsedIndicator] = [
        ParsedIndicator(value="185.220.101.4", description="Known anonymising relay used in prior intrusion"),
        ParsedIndicator(value="104.21.58.36", description="Phishing infrastructure fronted by a CDN"),
        ParsedIndicator(value="update-security-check.com", description="Credential harvesting domain"),
        ParsedIndicator(value="https://cdn-sync-office365.com/login/verify", description="Fake SaaS login lure"),
        ParsedIndicator(
            value="d2d2d0c0dcbf356f6f3d83b6b9bb58a4f04b140f64e56819794b2074fa3437ea",
            description="Loader family sample observed in customer environment",
        ),
        ParsedIndicator(value="alerts@ms-security-center.com", description="Business email compromise sender"),
    ]

    elastic.ensure_index(THREAT_INTEL_INDEX)
    documents: list[tuple[str, dict[str, Any]]] = []
    for item in curated:
        built = build_indicator_document(curated_feed, item, max_age_hours=max_age_hours)
        if built:
            documents.append(built)

    outcome = elastic.bulk_index(THREAT_INTEL_INDEX, documents)
    try:
        elastic.refresh(THREAT_INTEL_INDEX)
    except ElasticError:
        pass
    return int(outcome.get("indexed", 0))

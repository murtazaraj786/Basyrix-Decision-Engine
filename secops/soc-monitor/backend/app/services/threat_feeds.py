from __future__ import annotations

import csv
import io
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlparse

import httpx

from app.services.misp_client import MispClient


@dataclass(frozen=True)
class KnownFeed:
    name: str
    url: str
    indicator_type: str
    category: str
    threat_level: str
    parser: Callable[[str], list[str]]


def _parse_openphish(text: str) -> list[str]:
    values: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parsed = urlparse(line)
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            values.append(line)
    return values


def _parse_urlhaus_csv(text: str) -> list[str]:
    values: list[str] = []
    rows = [line for line in text.splitlines() if line and not line.startswith("#")]
    reader = csv.reader(io.StringIO("\n".join(rows)))
    for row in reader:
        if len(row) < 3:
            continue
        url_value = row[2].strip()
        parsed = urlparse(url_value)
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            values.append(url_value)
    return values


def _parse_feodo_ip_csv(text: str) -> list[str]:
    values: list[str] = []
    rows = [line for line in text.splitlines() if line and not line.startswith("#")]
    reader = csv.reader(io.StringIO("\n".join(rows)))
    for row in reader:
        if not row:
            continue
        # feodotracker format typically has IP in first column.
        ip = row[0].strip()
        if ip and ip.count(".") == 3:
            values.append(ip)
    return values


def _parse_simple_ip_lines(text: str) -> list[str]:
    values: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        ip = line.split()[0].strip()
        if ip.count(".") == 3:
            values.append(ip)
    return values


def _parse_ipsum(text: str) -> list[str]:
    values: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        ip = line.split("\t")[0].strip()
        if ip.count(".") == 3:
            values.append(ip)
    return values


def _parse_simple_urls(text: str) -> list[str]:
    values: list[str] = []
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        parsed = urlparse(line)
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            values.append(line)
    return values


KNOWN_FEEDS: list[KnownFeed] = [
    KnownFeed(
        name="OpenPhish",
        url="https://openphish.com/feed.txt",
        indicator_type="url",
        category="Network activity",
        threat_level="high",
        parser=_parse_openphish,
    ),
    KnownFeed(
        name="URLhaus Recent",
        url="https://urlhaus.abuse.ch/downloads/csv_recent/",
        indicator_type="url",
        category="Network activity",
        threat_level="high",
        parser=_parse_urlhaus_csv,
    ),
    KnownFeed(
        name="Feodo Tracker IP Blocklist",
        url="https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
        indicator_type="ip-dst",
        category="Network activity",
        threat_level="high",
        parser=_parse_feodo_ip_csv,
    ),
    KnownFeed(
        name="Emerging Threats Compromised IPs",
        url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
        indicator_type="ip-dst",
        category="Network activity",
        threat_level="high",
        parser=_parse_simple_ip_lines,
    ),
    KnownFeed(
        name="Stamparm Ipsum",
        url="https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt",
        indicator_type="ip-dst",
        category="Network activity",
        threat_level="medium",
        parser=_parse_ipsum,
    ),
    KnownFeed(
        name="Phishing Database Active",
        url="https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-links-ACTIVE.txt",
        indicator_type="url",
        category="Network activity",
        threat_level="high",
        parser=_parse_simple_urls,
    ),
]


def import_known_feeds_to_misp(
    misp_client: MispClient,
    max_per_feed: int = 50,
    timeout_seconds: float = 20.0,
    api_key_override: str | None = None,
) -> dict[str, int | list[str]]:
    imported_total = 0
    feed_errors: list[str] = []

    with httpx.Client(timeout=timeout_seconds, follow_redirects=True) as http_client:
        for feed in KNOWN_FEEDS:
            try:
                response = http_client.get(feed.url)
                response.raise_for_status()
                parsed_values = feed.parser(response.text)
                deduped = list(dict.fromkeys(parsed_values))[:max_per_feed]
                if not deduped:
                    continue

                event_id = misp_client.create_event(
                    info=f"SOC Monitor known feed import: {feed.name}",
                    api_key_override=api_key_override,
                )

                for value in deduped:
                    misp_client.add_attribute(
                        event_id,
                        {
                            "type": feed.indicator_type,
                            "category": feed.category,
                            "to_ids": True,
                            "value": value,
                            "comment": f"source={feed.name} region=Global threat={feed.threat_level}",
                        },
                        api_key_override=api_key_override,
                    )
                imported_total += len(deduped)
            except Exception as exc:
                feed_errors.append(f"{feed.name}: {exc}")

    return {
        "imported_total": imported_total,
        "feed_count": len(KNOWN_FEEDS),
        "errors": feed_errors,
    }
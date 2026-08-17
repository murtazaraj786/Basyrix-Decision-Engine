"""Shared contract for Basyrix SecOps SIEM/SOAR/security platform connectors.

A connector's job is narrow on purpose:

    1. authenticate to the upstream platform
    2. pull alerts/incidents/events since a watermark
    3. normalise them into `NormalisedAlert`
    4. hand them to Elastic as ECS documents in the `secops-alerts` index

Correlation, enrichment, and analyst workflow stay in the platform, so adding a
new SIEM means implementing `fetch_alerts` and nothing else.
"""

from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any, Iterable

import httpx

from app.services.elastic_client import ALERTS_INDEX, ElasticClient, ElasticError, chunked, deterministic_id

ECS_VERSION = "8.11.0"

SEVERITY_ORDER = ("informational", "low", "medium", "high", "critical")

# Upstream platforms all spell severity differently; this is the single place
# that difference is resolved.
SEVERITY_ALIASES: dict[str, str] = {
    "informational": "informational",
    "info": "informational",
    "unknown": "informational",
    "none": "informational",
    "0": "informational",
    "low": "low",
    "1": "low",
    "medium": "medium",
    "moderate": "medium",
    "warning": "medium",
    "2": "medium",
    "high": "high",
    "important": "high",
    "error": "high",
    "3": "high",
    "critical": "critical",
    "severe": "critical",
    "4": "critical",
}

STATUS_ALIASES: dict[str, str] = {
    "new": "new",
    "active": "active",
    "inprogress": "active",
    "in_progress": "active",
    "investigating": "active",
    "triaging": "active",
    "resolved": "resolved",
    "closed": "closed",
    "redirected": "closed",
    "falsepositive": "false_positive",
    "false_positive": "false_positive",
    "truepositive": "resolved",
}


class ConnectorError(RuntimeError):
    """Raised when an upstream platform cannot be reached or rejects a request."""


def normalise_severity(raw: Any) -> str:
    if raw is None:
        return "medium"
    key = str(raw).strip().lower().replace(" ", "")
    return SEVERITY_ALIASES.get(key, "medium")


def normalise_status(raw: Any) -> str:
    if raw is None:
        return "new"
    key = str(raw).strip().lower().replace(" ", "").replace("-", "_")
    return STATUS_ALIASES.get(key, key or "new")


def severity_to_risk_score(severity: str) -> int:
    return {"informational": 10, "low": 25, "medium": 50, "high": 75, "critical": 95}.get(severity, 50)


def parse_datetime(raw: Any) -> datetime | None:
    """Parse the ISO-8601 variants Microsoft and Cloudflare APIs return."""
    if raw is None:
        return None
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=timezone.utc)

    text = str(raw).strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Python cannot parse more than 6 fractional-second digits.
    if "." in text:
        head, _, tail = text.partition(".")
        digits = ""
        rest = ""
        for index, char in enumerate(tail):
            if char.isdigit():
                digits += char
            else:
                rest = tail[index:]
                break
        text = f"{head}.{digits[:6]}{rest}" if digits else head + rest

    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)


@dataclass
class ConnectorStatusInfo:
    name: str
    configured: bool
    healthy: bool = False
    detail: str | None = None
    tenant: str | None = None
    workspace: str | None = None
    last_sync_at: datetime | None = None
    last_sync_count: int | None = None
    last_error: str | None = None


@dataclass
class NormalisedAlert:
    """Platform-neutral alert shape shared by every connector."""

    alert_id: str
    source_system: str
    title: str
    severity: str = "medium"
    status: str = "new"
    description: str | None = None
    customer_id: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    closed_at: datetime | None = None
    first_activity_at: datetime | None = None
    last_activity_at: datetime | None = None
    assigned_to: str | None = None
    classification: str | None = None
    determination: str | None = None
    confidence: float | None = None
    source_url: str | None = None
    rule_id: str | None = None
    rule_name: str | None = None
    tenant_id: str | None = None
    workspace: str | None = None
    incident_number: int | None = None
    alert_count: int | None = None
    host_names: list[str] = field(default_factory=list)
    user_names: list[str] = field(default_factory=list)
    source_ips: list[str] = field(default_factory=list)
    destination_ips: list[str] = field(default_factory=list)
    file_hashes: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    mitre_tactics: list[str] = field(default_factory=list)
    entities: list[dict[str, Any]] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)
    raw: dict[str, Any] = field(default_factory=dict)

    def document_id(self) -> str:
        return deterministic_id(self.source_system, self.alert_id)

    def ecs_document(self, include_raw: bool = True) -> dict[str, Any]:
        now = datetime.now(timezone.utc)
        timestamp = self.created_at or self.first_activity_at or now
        severity = normalise_severity(self.severity)

        document: dict[str, Any] = {
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": {
                "kind": "alert",
                "category": ["intrusion_detection"],
                "type": ["info"],
                "dataset": f"soc_alerts.{self.source_system}",
                "module": "secops",
                "provider": self.source_system,
                "id": self.alert_id,
                "severity": SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 2,
                "risk_score": float(severity_to_risk_score(severity)),
                "created": self.created_at or timestamp,
                "ingested": now,
                "url": self.source_url,
            },
            "secops": {
                "alert_id": self.alert_id,
                "source_system": self.source_system,
                "connector": self.source_system,
                "title": self.title,
                "severity": severity,
                "status": normalise_status(self.status),
                "created_at": self.created_at,
                "updated_at": self.updated_at,
                "closed_at": self.closed_at,
                "first_activity_at": self.first_activity_at,
                "last_activity_at": self.last_activity_at,
                "assigned_to": self.assigned_to,
                "classification": self.classification,
                "determination": self.determination,
                "confidence": self.confidence,
                "source_url": self.source_url,
                "tenant_id": self.tenant_id,
                "workspace": self.workspace,
                "incident_number": self.incident_number,
                "alert_count": self.alert_count,
                "customer_id": self.customer_id,
            },
            "tags": sorted({"soc-monitor", "connector", f"source:{self.source_system}", *self.tags}),
        }

        if self.description:
            document["secops"]["description"] = self.description
            document["message"] = self.description
        if self.rule_name or self.rule_id:
            document["rule"] = {"id": self.rule_id, "name": self.rule_name, "ruleset": self.source_system}
        if self.customer_id:
            document["organization"] = {"id": self.customer_id}
        if self.host_names:
            document["host"] = {"name": self.host_names[0], "hostname": self.host_names[0]}
        if self.user_names:
            document["user"] = {"name": self.user_names[0]}
        if self.source_ips:
            document["source"] = {"ip": self.source_ips[0]}
        if self.destination_ips:
            document["destination"] = {"ip": self.destination_ips[0]}
        if self.file_hashes:
            document["file"] = {"hash": {"sha256": self.file_hashes[0]}}
        if self.urls:
            document["url"] = {"full": self.urls[0]}
        if self.domains:
            document.setdefault("url", {})["domain"] = self.domains[0]

        if self.mitre_techniques or self.mitre_tactics:
            document["threat"] = {
                "framework": "MITRE ATT&CK",
                "technique": {"id": self.mitre_techniques} if self.mitre_techniques else {},
                "tactic": {"name": self.mitre_tactics} if self.mitre_tactics else {},
            }

        if self.entities:
            document["secops"]["entities"] = {"items": self.entities}

        # Every observable is kept in one place so indicator match rules and
        # analyst pivots do not have to know which upstream field it came from.
        linked = [
            *self.source_ips,
            *self.destination_ips,
            *self.file_hashes,
            *self.urls,
            *self.domains,
        ]
        if linked:
            document["secops"]["linked_iocs"] = sorted(set(linked))

        if include_raw and self.raw:
            document["secops"]["raw"] = self.raw

        # Drop empty values so the index does not fill with nulls.
        document["secops"] = {key: value for key, value in document["secops"].items() if value not in (None, [], {})}
        document["event"] = {key: value for key, value in document["event"].items() if value not in (None, [], {})}
        return document


class BaseConnector(ABC):
    """Base class every connector implements."""

    name: str = "base"

    @abstractmethod
    def is_configured(self) -> bool:
        """True when the connector has all credentials it needs."""

    @abstractmethod
    def status(self) -> ConnectorStatusInfo:
        """Check connectivity to the upstream platform."""

    @abstractmethod
    def fetch_alerts(self, since: datetime | None = None, limit: int = 200) -> list[NormalisedAlert]:
        """Pull alerts changed since `since`, newest first."""

    # ------------------------------------------------------------------
    # Shared behaviour
    # ------------------------------------------------------------------

    def default_since(self, lookback_hours: int | None = None) -> datetime:
        hours = lookback_hours if lookback_hours is not None else int(os.getenv("SECOPS_CONNECTOR_LOOKBACK_HOURS", "24"))
        return datetime.now(timezone.utc) - timedelta(hours=max(hours, 1))

    def sync_to_elastic(
        self,
        elastic: ElasticClient,
        since: datetime | None = None,
        limit: int = 200,
        batch_size: int = 250,
        include_raw: bool = True,
    ) -> dict[str, Any]:
        """Fetch alerts and upsert them into the shared `secops-alerts` index."""
        if not self.is_configured():
            raise ConnectorError(f"{self.name} connector is not configured")

        alerts = self.fetch_alerts(since=since or self.default_since(), limit=limit)
        elastic.ensure_index(ALERTS_INDEX)

        documents = [(alert.document_id(), alert.ecs_document(include_raw=include_raw)) for alert in alerts]

        indexed = 0
        errors: list[str] = []
        for batch in chunked(documents, batch_size):
            try:
                outcome = elastic.bulk_index(ALERTS_INDEX, batch)
            except ElasticError as exc:
                errors.append(str(exc))
                break
            indexed += int(outcome.get("indexed", 0))
            errors.extend(outcome.get("error_samples", []))

        try:
            elastic.refresh(ALERTS_INDEX)
        except ElasticError:
            pass

        return {
            "connector": self.name,
            "fetched": len(alerts),
            "indexed": indexed,
            "errors": errors[:5],
        }


def http_client(timeout_seconds: float = 60.0, verify_tls: bool = True) -> httpx.Client:
    return httpx.Client(timeout=timeout_seconds, verify=verify_tls, follow_redirects=True)


def first_str(values: Iterable[Any]) -> str | None:
    for value in values:
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return None

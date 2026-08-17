"""Cloudflare security log connector.

Two data paths, because Cloudflare exposes security data two different ways:

    * GraphQL Analytics API - WAF/firewall events per zone. Good for a lab or a
      modest estate, pulled on the same schedule as the other connectors.
    * REST audit logs - account-level control plane changes (who changed a WAF
      rule, who rotated a token). Low volume, high value for security logging.

For high-volume production estates, Cloudflare Logpush should push directly to
the OpenTelemetry syslog gateway (HTTP receiver) instead of being polled here -
see infrastructure/otel/README.md. This connector is the pull-based path that
needs no inbound network exposure.

Environment:
    CLOUDFLARE_API_TOKEN     API token with Analytics:Read and Audit Logs:Read
    CLOUDFLARE_ACCOUNT_ID    account id (for audit logs)
    CLOUDFLARE_ZONE_IDS      comma-separated zone ids (for firewall events)
    CLOUDFLARE_CUSTOMER_ID   optional, tags records for multi-tenant use
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

import httpx

from app.connectors.base import (
    BaseConnector,
    ConnectorError,
    ConnectorStatusInfo,
    NormalisedAlert,
    http_client,
    parse_datetime,
)
from app.services.elastic_client import (
    CLOUDFLARE_AUDIT_DATA_STREAM,
    CLOUDFLARE_FIREWALL_DATA_STREAM,
    ElasticClient,
    ElasticError,
    chunked,
)

API_BASE = os.getenv("CLOUDFLARE_API_BASE", "https://api.cloudflare.com/client/v4").rstrip("/")
GRAPHQL_URL = f"{API_BASE}/graphql"
ECS_VERSION = "8.11.0"

# Cloudflare firewall actions that are worth treating as security signal.
BLOCKING_ACTIONS = {"block", "drop", "challenge", "jschallenge", "managed_challenge", "connectionclose"}

FIREWALL_EVENTS_QUERY = """
query FirewallEvents($zoneTag: String!, $since: Time!, $until: Time!, $limit: Int!) {
  viewer {
    zones(filter: {zoneTag: $zoneTag}) {
      firewallEventsAdaptive(
        filter: {datetime_geq: $since, datetime_leq: $until}
        limit: $limit
        orderBy: [datetime_DESC]
      ) {
        action
        clientAsn
        clientCountryName
        clientIP
        clientRequestHTTPHost
        clientRequestHTTPMethodName
        clientRequestPath
        clientRequestQuery
        clientRequestScheme
        datetime
        edgeResponseStatus
        kind
        matchIndex
        originResponseStatus
        rayName
        ruleId
        source
        userAgent
      }
    }
  }
}
"""


class CloudflareConnector(BaseConnector):
    name = "cloudflare"

    def __init__(
        self,
        api_token: str,
        account_id: str | None = None,
        zone_ids: list[str] | None = None,
        customer_id: str | None = None,
        timeout_seconds: float = 60.0,
    ) -> None:
        self._api_token = api_token
        self._account_id = account_id
        self._zone_ids = zone_ids or []
        self._customer_id = customer_id
        self._timeout = timeout_seconds

    @classmethod
    def from_env(cls) -> "CloudflareConnector":
        raw_zones = os.getenv("CLOUDFLARE_ZONE_IDS") or os.getenv("CLOUDFLARE_ZONE_ID") or ""
        return cls(
            api_token=(os.getenv("CLOUDFLARE_API_TOKEN") or "").strip(),
            account_id=(os.getenv("CLOUDFLARE_ACCOUNT_ID") or "").strip() or None,
            zone_ids=[zone.strip() for zone in raw_zones.split(",") if zone.strip()],
            customer_id=(os.getenv("CLOUDFLARE_CUSTOMER_ID") or "").strip() or None,
            timeout_seconds=float(os.getenv("CLOUDFLARE_TIMEOUT_SECONDS", "60")),
        )

    def is_configured(self) -> bool:
        return bool(self._api_token and (self._zone_ids or self._account_id))

    def _headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self._api_token}", "Content-Type": "application/json"}

    # ------------------------------------------------------------------
    # Health
    # ------------------------------------------------------------------

    def status(self) -> ConnectorStatusInfo:
        info = ConnectorStatusInfo(name=self.name, configured=self.is_configured())

        if not info.configured:
            info.detail = (
                "Set CLOUDFLARE_API_TOKEN plus CLOUDFLARE_ZONE_IDS (firewall events) "
                "and/or CLOUDFLARE_ACCOUNT_ID (audit logs) to enable this connector"
            )
            return info

        try:
            with http_client(self._timeout) as client:
                response = client.get(f"{API_BASE}/user/tokens/verify", headers=self._headers())
        except httpx.HTTPError as exc:
            info.detail = str(exc)
            info.last_error = str(exc)
            return info

        if response.status_code >= 400:
            info.detail = f"token verification returned {response.status_code}: {response.text[:200]}"
            info.last_error = info.detail
            return info

        info.healthy = True
        zone_count = len(self._zone_ids)
        info.detail = f"token valid; {zone_count} zone(s) configured" + (
            f", account {self._account_id}" if self._account_id else ""
        )
        return info

    # ------------------------------------------------------------------
    # Firewall / WAF events
    # ------------------------------------------------------------------

    def fetch_firewall_events(
        self,
        since: datetime | None = None,
        until: datetime | None = None,
        limit: int = 1000,
    ) -> list[dict[str, Any]]:
        """Fetch raw firewall events across every configured zone."""
        if not self._api_token:
            raise ConnectorError("CLOUDFLARE_API_TOKEN is required")
        if not self._zone_ids:
            return []

        since = since or self.default_since()
        until = until or datetime.now(timezone.utc)

        events: list[dict[str, Any]] = []
        with http_client(self._timeout) as client:
            for zone_id in self._zone_ids:
                variables = {
                    "zoneTag": zone_id,
                    "since": since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "until": until.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    "limit": min(limit, 10000),
                }
                try:
                    response = client.post(
                        GRAPHQL_URL,
                        headers=self._headers(),
                        json={"query": FIREWALL_EVENTS_QUERY, "variables": variables},
                    )
                except httpx.HTTPError as exc:
                    raise ConnectorError(f"Cloudflare GraphQL request failed: {exc}") from exc

                if response.status_code >= 400:
                    raise ConnectorError(
                        f"Cloudflare GraphQL request failed ({response.status_code}): {response.text[:300]}"
                    )

                payload = response.json()
                if payload.get("errors"):
                    raise ConnectorError(f"Cloudflare GraphQL returned errors: {payload['errors']}")

                zones = (payload.get("data") or {}).get("viewer", {}).get("zones", []) or []
                for zone in zones:
                    for event in zone.get("firewallEventsAdaptive", []) or []:
                        event["_zone_id"] = zone_id
                        events.append(event)

        return events

    def firewall_event_document(self, event: dict[str, Any]) -> dict[str, Any]:
        """Normalise one firewall event to an ECS log document."""
        action = str(event.get("action") or "").lower()
        timestamp = parse_datetime(event.get("datetime")) or datetime.now(timezone.utc)
        host = event.get("clientRequestHTTPHost")
        path = event.get("clientRequestPath") or ""
        scheme = event.get("clientRequestScheme") or "https"
        query = event.get("clientRequestQuery") or ""
        full_url = f"{scheme}://{host}{path}{query}" if host else None

        document: dict[str, Any] = {
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": {
                "kind": "event",
                "category": ["network", "web"],
                "type": ["denied"] if action in BLOCKING_ACTIONS else ["allowed"],
                "action": action or "unknown",
                "dataset": "cloudflare.firewall",
                "module": "cloudflare",
                "provider": "cloudflare",
                "outcome": "failure" if action in BLOCKING_ACTIONS else "success",
                "id": event.get("rayName"),
                "ingested": datetime.now(timezone.utc),
            },
            "observer": {"vendor": "Cloudflare", "product": "WAF", "type": "firewall"},
            "cloudflare": {
                "zone_id": event.get("_zone_id"),
                "ray_id": event.get("rayName"),
                "rule_id": event.get("ruleId"),
                "source": event.get("source"),
                "kind": event.get("kind"),
                "match_index": event.get("matchIndex"),
            },
            "rule": {"id": event.get("ruleId"), "name": event.get("source"), "ruleset": "cloudflare-waf"},
            "source": {
                "ip": event.get("clientIP"),
                "as": {"number": event.get("clientAsn")},
                "geo": {"country_name": event.get("clientCountryName")},
            },
            "http": {
                "request": {"method": event.get("clientRequestHTTPMethodName")},
                "response": {"status_code": event.get("edgeResponseStatus")},
            },
            "user_agent": {"original": event.get("userAgent")},
            "tags": ["soc-monitor", "cloudflare", "waf"],
        }

        if full_url:
            document["url"] = {"full": full_url, "domain": host, "path": path, "scheme": scheme}
        if self._customer_id:
            document["organization"] = {"id": self._customer_id}
            document["secops"] = {"customer_id": self._customer_id}

        return document

    # ------------------------------------------------------------------
    # Account audit logs
    # ------------------------------------------------------------------

    def fetch_audit_logs(self, since: datetime | None = None, limit: int = 1000) -> list[dict[str, Any]]:
        """Fetch control-plane audit logs for the account."""
        if not self._account_id:
            return []

        since = since or self.default_since()
        collected: list[dict[str, Any]] = []
        page = 1

        with http_client(self._timeout) as client:
            while len(collected) < limit and page <= 20:
                try:
                    response = client.get(
                        f"{API_BASE}/accounts/{self._account_id}/audit_logs",
                        headers=self._headers(),
                        params={
                            "since": since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                            "per_page": "100",
                            "page": str(page),
                            "direction": "desc",
                        },
                    )
                except httpx.HTTPError as exc:
                    raise ConnectorError(f"Cloudflare audit log request failed: {exc}") from exc

                if response.status_code >= 400:
                    raise ConnectorError(
                        f"Cloudflare audit log request failed ({response.status_code}): {response.text[:300]}"
                    )

                payload = response.json()
                results = payload.get("result") or []
                collected.extend(results)

                info = payload.get("result_info") or {}
                if not results or page >= int(info.get("total_pages") or 1):
                    break
                page += 1

        return collected[:limit]

    def audit_log_document(self, entry: dict[str, Any]) -> dict[str, Any]:
        """Normalise one audit log entry to an ECS log document."""
        actor = entry.get("actor") or {}
        resource = entry.get("resource") or {}
        timestamp = parse_datetime(entry.get("when")) or datetime.now(timezone.utc)

        document: dict[str, Any] = {
            "@timestamp": timestamp,
            "ecs": {"version": ECS_VERSION},
            "event": {
                "kind": "event",
                "category": ["configuration"],
                "type": ["change"],
                "action": str(entry.get("action", {}).get("type") or "unknown"),
                "dataset": "cloudflare.audit",
                "module": "cloudflare",
                "provider": "cloudflare",
                "outcome": "success" if (entry.get("action") or {}).get("result") else "failure",
                "id": entry.get("id"),
                "ingested": datetime.now(timezone.utc),
            },
            "observer": {"vendor": "Cloudflare", "product": "Control Plane", "type": "audit"},
            "user": {"email": actor.get("email"), "id": actor.get("id"), "name": actor.get("email")},
            "source": {"ip": actor.get("ip")},
            "cloudflare": {
                "account_id": self._account_id,
                "actor_type": actor.get("type"),
                "resource_type": resource.get("type"),
                "resource_id": resource.get("id"),
                "interface": entry.get("interface"),
                "owner_id": entry.get("owner", {}).get("id") if isinstance(entry.get("owner"), dict) else None,
            },
            "message": f"{actor.get('email') or 'unknown actor'} performed {(entry.get('action') or {}).get('type')} on {resource.get('type')}",
            "tags": ["soc-monitor", "cloudflare", "audit"],
        }

        if self._customer_id:
            document["organization"] = {"id": self._customer_id}
            document["secops"] = {"customer_id": self._customer_id}

        return document

    # ------------------------------------------------------------------
    # Alert surface and Elastic sync
    # ------------------------------------------------------------------

    def fetch_alerts(self, since: datetime | None = None, limit: int = 200) -> list[NormalisedAlert]:
        """Surface blocked/challenged firewall events as normalised alerts.

        Only blocking actions become alerts. Everything Cloudflare logs still
        lands in the log data streams via `sync_logs_to_elastic`.
        """
        events = self.fetch_firewall_events(since=since, limit=max(limit, 200))
        alerts: list[NormalisedAlert] = []

        for event in events:
            action = str(event.get("action") or "").lower()
            if action not in BLOCKING_ACTIONS:
                continue
            host = event.get("clientRequestHTTPHost")
            path = event.get("clientRequestPath") or ""
            scheme = event.get("clientRequestScheme") or "https"
            full_url = f"{scheme}://{host}{path}" if host else None

            alerts.append(
                NormalisedAlert(
                    alert_id=str(event.get("rayName") or f"{event.get('_zone_id')}-{event.get('datetime')}"),
                    source_system=self.name,
                    title=f"Cloudflare {action} - {event.get('source') or 'firewall rule'}",
                    description=(
                        f"Cloudflare {action} on {host or 'zone'}{path} "
                        f"from {event.get('clientIP')} (ASN {event.get('clientAsn')}, "
                        f"{event.get('clientCountryName')})"
                    ),
                    severity="medium" if action in {"challenge", "managed_challenge", "jschallenge"} else "high",
                    status="new",
                    customer_id=self._customer_id,
                    created_at=parse_datetime(event.get("datetime")),
                    updated_at=parse_datetime(event.get("datetime")),
                    rule_id=event.get("ruleId"),
                    rule_name=event.get("source"),
                    source_ips=[str(event["clientIP"])] if event.get("clientIP") else [],
                    urls=[full_url] if full_url else [],
                    domains=[str(host)] if host else [],
                    tags=["cloudflare", "waf", action],
                    raw={key: value for key, value in event.items() if key != "userAgent"},
                )
            )
            if len(alerts) >= limit:
                break

        return alerts

    def sync_logs_to_elastic(
        self,
        elastic: ElasticClient,
        since: datetime | None = None,
        limit: int = 5000,
        batch_size: int = 500,
    ) -> dict[str, Any]:
        """Write firewall events and audit logs into their Elastic data streams."""
        if not self.is_configured():
            raise ConnectorError("Cloudflare connector is not configured")

        summary: dict[str, Any] = {"connector": self.name, "firewall_events": 0, "audit_logs": 0, "errors": []}

        try:
            events = self.fetch_firewall_events(since=since, limit=limit)
            documents = [self.firewall_event_document(event) for event in events]
            for batch in chunked(documents, batch_size):
                outcome = elastic.bulk_append(CLOUDFLARE_FIREWALL_DATA_STREAM, batch)
                summary["firewall_events"] += int(outcome.get("indexed", 0))
                summary["errors"].extend(outcome.get("error_samples", [])[:2])
        except (ConnectorError, ElasticError) as exc:
            summary["errors"].append(f"firewall events: {exc}")

        try:
            entries = self.fetch_audit_logs(since=since, limit=limit)
            documents = [self.audit_log_document(entry) for entry in entries]
            for batch in chunked(documents, batch_size):
                outcome = elastic.bulk_append(CLOUDFLARE_AUDIT_DATA_STREAM, batch)
                summary["audit_logs"] += int(outcome.get("indexed", 0))
                summary["errors"].extend(outcome.get("error_samples", [])[:2])
        except (ConnectorError, ElasticError) as exc:
            summary["errors"].append(f"audit logs: {exc}")

        summary["errors"] = summary["errors"][:5]
        return summary

"""Microsoft Defender XDR connector.

Pulls Defender incidents and alerts through the Microsoft Graph security API
and exposes advanced hunting (KQL) for analyst investigations.

Required application permissions on the app registration:
    SecurityIncident.Read.All   - incidents
    SecurityAlert.Read.All      - alerts_v2
    ThreatHunting.Read.All      - advanced hunting queries

Environment:
    AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET
        (or DEFENDER_TENANT_ID / DEFENDER_CLIENT_ID / DEFENDER_CLIENT_SECRET
         when Defender uses its own app registration)
    DEFENDER_CUSTOMER_ID   optional, tags alerts for multi-tenant use
    DEFENDER_EXPAND_ALERTS optional, "true" to expand each incident's alerts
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
from app.connectors.microsoft_auth import SCOPE_GRAPH, AzureCredentials, TokenError, get_access_token

GRAPH_HOST = os.getenv("MICROSOFT_GRAPH_HOST", "https://graph.microsoft.com").rstrip("/")
GRAPH_VERSION = os.getenv("MICROSOFT_GRAPH_VERSION", "v1.0")

# Graph evidence objects are discriminated by @odata.type.
EVIDENCE_DEVICE = "#microsoft.graph.security.deviceEvidence"
EVIDENCE_IP = "#microsoft.graph.security.ipEvidence"
EVIDENCE_FILE = "#microsoft.graph.security.fileEvidence"
EVIDENCE_URL = "#microsoft.graph.security.urlEvidence"
EVIDENCE_USER = "#microsoft.graph.security.userEvidence"
EVIDENCE_PROCESS = "#microsoft.graph.security.processEvidence"
EVIDENCE_MAILBOX = "#microsoft.graph.security.mailboxEvidence"


class DefenderConnector(BaseConnector):
    name = "defender"

    def __init__(
        self,
        credentials: AzureCredentials,
        customer_id: str | None = None,
        expand_alerts: bool = False,
        timeout_seconds: float = 60.0,
    ) -> None:
        self._credentials = credentials
        self._customer_id = customer_id
        self._expand_alerts = expand_alerts
        self._timeout = timeout_seconds

    @classmethod
    def from_env(cls) -> "DefenderConnector":
        return cls(
            credentials=AzureCredentials.from_env("DEFENDER"),
            customer_id=(os.getenv("DEFENDER_CUSTOMER_ID") or "").strip() or None,
            expand_alerts=(os.getenv("DEFENDER_EXPAND_ALERTS", "false").strip().lower() in {"1", "true", "yes", "on"}),
            timeout_seconds=float(os.getenv("DEFENDER_TIMEOUT_SECONDS", "60")),
        )

    def is_configured(self) -> bool:
        return self._credentials.is_complete

    def _token(self) -> str:
        return get_access_token(self._credentials, SCOPE_GRAPH, self._timeout)

    def _graph_url(self, path: str) -> str:
        return f"{GRAPH_HOST}/{GRAPH_VERSION}/{path.lstrip('/')}"

    # ------------------------------------------------------------------
    # Health
    # ------------------------------------------------------------------

    def status(self) -> ConnectorStatusInfo:
        info = ConnectorStatusInfo(
            name=self.name,
            configured=self.is_configured(),
            tenant=self._credentials.tenant_id or None,
        )

        if not info.configured:
            info.detail = (
                "Set AZURE_TENANT_ID, AZURE_CLIENT_ID and AZURE_CLIENT_SECRET "
                "(or the DEFENDER_* equivalents) to enable this connector"
            )
            return info

        try:
            token = self._token()
            with http_client(self._timeout) as client:
                response = client.get(
                    self._graph_url("security/incidents"),
                    headers={"Authorization": f"Bearer {token}"},
                    params={"$top": "1"},
                )
            if response.status_code == 403:
                info.detail = "authenticated, but the app registration lacks SecurityIncident.Read.All"
                info.last_error = info.detail
                return info
            if response.status_code >= 400:
                info.detail = f"Graph returned {response.status_code}: {response.text[:200]}"
                info.last_error = info.detail
                return info

            info.healthy = True
            info.detail = "connected to Microsoft Graph security API"
        except (TokenError, httpx.HTTPError) as exc:
            info.detail = str(exc)
            info.last_error = str(exc)

        return info

    # ------------------------------------------------------------------
    # Incidents
    # ------------------------------------------------------------------

    def fetch_alerts(self, since: datetime | None = None, limit: int = 200) -> list[NormalisedAlert]:
        if not self.is_configured():
            raise ConnectorError("Defender connector is not configured")

        since = since or self.default_since()
        token = self._token()

        params: dict[str, str] = {
            "$filter": f"lastUpdateDateTime ge {since.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
            "$top": str(min(limit, 50)),
        }
        if self._expand_alerts:
            params["$expand"] = "alerts"

        incidents: list[dict[str, Any]] = []
        try:
            with http_client(self._timeout) as client:
                url: str | None = self._graph_url("security/incidents")
                next_params: dict[str, str] | None = params
                while url and len(incidents) < limit:
                    response = client.get(
                        url,
                        headers={"Authorization": f"Bearer {token}"},
                        params=next_params,
                    )
                    if response.status_code >= 400:
                        raise ConnectorError(
                            f"Defender incidents request failed ({response.status_code}): {response.text[:300]}"
                        )
                    payload = response.json()
                    incidents.extend(payload.get("value", []) or [])
                    url = payload.get("@odata.nextLink")
                    next_params = None
        except httpx.HTTPError as exc:
            raise ConnectorError(f"Defender incidents request failed: {exc}") from exc

        return [self._normalise_incident(incident) for incident in incidents[:limit]]

    def _normalise_incident(self, incident: dict[str, Any]) -> NormalisedAlert:
        alerts = incident.get("alerts") or []
        observables = _collect_observables(alerts)

        techniques: list[str] = []
        tactics: list[str] = []
        detection_sources: list[str] = []
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            techniques.extend(str(item) for item in (alert.get("mitreTechniques") or []) if item)
            source = alert.get("detectionSource") or alert.get("serviceSource")
            if source:
                detection_sources.append(str(source))
            category = alert.get("category")
            if category:
                tactics.append(str(category))

        severity = incident.get("severity")
        if not severity and alerts:
            severity = alerts[0].get("severity") if isinstance(alerts[0], dict) else None

        return NormalisedAlert(
            alert_id=str(incident.get("id") or "unknown"),
            source_system=self.name,
            title=str(incident.get("displayName") or "Defender incident"),
            description=incident.get("summary") or incident.get("description"),
            severity=severity,
            status=incident.get("status"),
            customer_id=self._customer_id,
            created_at=parse_datetime(incident.get("createdDateTime")),
            updated_at=parse_datetime(incident.get("lastUpdateDateTime")),
            closed_at=parse_datetime(incident.get("resolvedDateTime")),
            assigned_to=incident.get("assignedTo"),
            classification=incident.get("classification"),
            determination=incident.get("determination"),
            source_url=incident.get("incidentWebUrl"),
            rule_name=str(incident.get("displayName") or "") or None,
            tenant_id=incident.get("tenantId") or self._credentials.tenant_id or None,
            alert_count=len(alerts) or None,
            host_names=observables["hosts"],
            user_names=observables["users"],
            source_ips=observables["ips"],
            file_hashes=observables["hashes"],
            urls=observables["urls"],
            mitre_techniques=sorted(set(techniques)),
            mitre_tactics=sorted(set(tactics)),
            entities=observables["entities"],
            tags=sorted({str(tag) for tag in (incident.get("tags") or []) if tag} | set(detection_sources)),
            raw={
                "id": incident.get("id"),
                "incidentWebUrl": incident.get("incidentWebUrl"),
                "status": incident.get("status"),
                "severity": incident.get("severity"),
                "alert_ids": [alert.get("id") for alert in alerts if isinstance(alert, dict)],
            },
        )

    # ------------------------------------------------------------------
    # Alerts and hunting
    # ------------------------------------------------------------------

    def fetch_alerts_v2(self, since: datetime | None = None, limit: int = 200) -> list[NormalisedAlert]:
        """Pull individual Defender alerts rather than incident-level rollups."""
        if not self.is_configured():
            raise ConnectorError("Defender connector is not configured")

        since = since or self.default_since()
        token = self._token()

        try:
            with http_client(self._timeout) as client:
                response = client.get(
                    self._graph_url("security/alerts_v2"),
                    headers={"Authorization": f"Bearer {token}"},
                    params={
                        "$filter": f"lastUpdateDateTime ge {since.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
                        "$top": str(min(limit, 50)),
                    },
                )
        except httpx.HTTPError as exc:
            raise ConnectorError(f"Defender alerts request failed: {exc}") from exc

        if response.status_code >= 400:
            raise ConnectorError(f"Defender alerts request failed ({response.status_code}): {response.text[:300]}")

        return [self._normalise_alert(alert) for alert in (response.json().get("value") or [])[:limit]]

    def _normalise_alert(self, alert: dict[str, Any]) -> NormalisedAlert:
        observables = _collect_observables([alert])

        return NormalisedAlert(
            alert_id=str(alert.get("id") or alert.get("providerAlertId") or "unknown"),
            source_system=self.name,
            title=str(alert.get("title") or "Defender alert"),
            description=alert.get("description"),
            severity=alert.get("severity"),
            status=alert.get("status"),
            customer_id=self._customer_id,
            created_at=parse_datetime(alert.get("createdDateTime")),
            updated_at=parse_datetime(alert.get("lastUpdateDateTime")),
            closed_at=parse_datetime(alert.get("resolvedDateTime")),
            first_activity_at=parse_datetime(alert.get("firstActivityDateTime")),
            last_activity_at=parse_datetime(alert.get("lastActivityDateTime")),
            assigned_to=alert.get("assignedTo"),
            classification=alert.get("classification"),
            determination=alert.get("determination"),
            source_url=alert.get("alertWebUrl"),
            rule_id=alert.get("detectorId"),
            rule_name=alert.get("title"),
            tenant_id=alert.get("tenantId") or self._credentials.tenant_id or None,
            incident_number=int(alert["incidentId"]) if str(alert.get("incidentId") or "").isdigit() else None,
            host_names=observables["hosts"],
            user_names=observables["users"],
            source_ips=observables["ips"],
            file_hashes=observables["hashes"],
            urls=observables["urls"],
            mitre_techniques=[str(item) for item in (alert.get("mitreTechniques") or []) if item],
            mitre_tactics=[str(alert.get("category"))] if alert.get("category") else [],
            entities=observables["entities"],
            tags=[str(item) for item in [alert.get("serviceSource"), alert.get("detectionSource")] if item],
            raw={
                "id": alert.get("id"),
                "providerAlertId": alert.get("providerAlertId"),
                "incidentId": alert.get("incidentId"),
                "serviceSource": alert.get("serviceSource"),
                "detectionSource": alert.get("detectionSource"),
            },
        )

    def run_hunting_query(self, query: str, timespan_hours: int | None = None) -> dict[str, Any]:
        """Run a Defender advanced hunting (KQL) query."""
        if not self.is_configured():
            raise ConnectorError("Defender connector is not configured")

        token = self._token()
        body: dict[str, Any] = {"Query": query}
        if timespan_hours:
            body["Timespan"] = f"PT{int(timespan_hours)}H"

        try:
            with http_client(self._timeout) as client:
                response = client.post(
                    self._graph_url("security/runHuntingQuery"),
                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    json=body,
                )
        except httpx.HTTPError as exc:
            raise ConnectorError(f"Defender hunting query failed: {exc}") from exc

        if response.status_code >= 400:
            raise ConnectorError(f"Defender hunting query failed ({response.status_code}): {response.text[:400]}")

        payload = response.json()
        return {
            "schema": payload.get("schema", []),
            "rows": payload.get("results", []),
            "row_count": len(payload.get("results", []) or []),
        }


def _collect_observables(alerts: list[Any]) -> dict[str, Any]:
    """Extract hosts, users, IPs, hashes and URLs from Graph evidence objects."""
    hosts: list[str] = []
    users: list[str] = []
    ips: list[str] = []
    hashes: list[str] = []
    urls: list[str] = []
    entities: list[dict[str, Any]] = []

    for alert in alerts:
        if not isinstance(alert, dict):
            continue
        for evidence in alert.get("evidence") or []:
            if not isinstance(evidence, dict):
                continue
            odata_type = str(evidence.get("@odata.type") or "")

            if odata_type == EVIDENCE_DEVICE:
                name = evidence.get("deviceDnsName") or evidence.get("hostName")
                if name:
                    hosts.append(str(name))
                    entities.append({"type": "host", "value": str(name)})
            elif odata_type == EVIDENCE_IP:
                address = evidence.get("ipAddress")
                if address:
                    ips.append(str(address))
                    entities.append({"type": "ip", "value": str(address)})
            elif odata_type == EVIDENCE_FILE:
                file_details = evidence.get("fileDetails") or {}
                sha256 = file_details.get("sha256")
                if sha256:
                    hashes.append(str(sha256))
                    entities.append({"type": "file", "value": str(sha256), "name": file_details.get("fileName")})
            elif odata_type == EVIDENCE_PROCESS:
                image = evidence.get("imageFile") or {}
                sha256 = image.get("sha256")
                if sha256:
                    hashes.append(str(sha256))
                    entities.append({"type": "process", "value": str(sha256), "name": image.get("fileName")})
            elif odata_type == EVIDENCE_URL:
                url_value = evidence.get("url")
                if url_value:
                    urls.append(str(url_value))
                    entities.append({"type": "url", "value": str(url_value)})
            elif odata_type == EVIDENCE_USER:
                account = evidence.get("userAccount") or {}
                name = account.get("userPrincipalName") or account.get("accountName")
                if name:
                    users.append(str(name))
                    entities.append({"type": "user", "value": str(name)})
            elif odata_type == EVIDENCE_MAILBOX:
                address = (evidence.get("primaryAddress") or {}) if isinstance(evidence.get("primaryAddress"), dict) else {}
                value = address.get("address") or evidence.get("primaryAddress")
                if value:
                    users.append(str(value))
                    entities.append({"type": "mailbox", "value": str(value)})

    return {
        "hosts": sorted(set(hosts)),
        "users": sorted(set(users)),
        "ips": sorted(set(ips)),
        "hashes": sorted(set(hashes)),
        "urls": sorted(set(urls)),
        "entities": entities,
    }

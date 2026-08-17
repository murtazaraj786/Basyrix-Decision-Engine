"""Microsoft Sentinel connector.

Pulls Sentinel incidents through the Azure Management API and runs analyst KQL
through the Log Analytics query API, normalising both into the platform alert
model.

Required app registration permissions:
    * Microsoft Sentinel Reader (or Responder for future write-back) on the
      workspace resource group - for the incidents API
    * Log Analytics Reader on the workspace - for KQL execution

Environment:
    AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET
    AZURE_SUBSCRIPTION_ID
    SENTINEL_RESOURCE_GROUP
    SENTINEL_WORKSPACE_NAME
    SENTINEL_WORKSPACE_ID        (GUID, required only for KQL queries)
    SENTINEL_CUSTOMER_ID         (optional, tags alerts for multi-tenant use)
    SENTINEL_API_VERSION         (optional, defaults to 2023-02-01)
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
from app.connectors.microsoft_auth import (
    SCOPE_LOG_ANALYTICS,
    SCOPE_MANAGEMENT,
    AzureCredentials,
    TokenError,
    get_access_token,
)

MANAGEMENT_HOST = os.getenv("AZURE_MANAGEMENT_HOST", "https://management.azure.com").rstrip("/")
LOG_ANALYTICS_HOST = os.getenv("AZURE_LOG_ANALYTICS_HOST", "https://api.loganalytics.io").rstrip("/")


class SentinelConnector(BaseConnector):
    name = "sentinel"

    def __init__(
        self,
        credentials: AzureCredentials,
        subscription_id: str,
        resource_group: str,
        workspace_name: str,
        workspace_id: str | None = None,
        customer_id: str | None = None,
        api_version: str = "2023-02-01",
        timeout_seconds: float = 60.0,
    ) -> None:
        self._credentials = credentials
        self._subscription_id = subscription_id
        self._resource_group = resource_group
        self._workspace_name = workspace_name
        self._workspace_id = workspace_id
        self._customer_id = customer_id
        self._api_version = api_version
        self._timeout = timeout_seconds

    @classmethod
    def from_env(cls) -> "SentinelConnector":
        return cls(
            credentials=AzureCredentials.from_env("SENTINEL"),
            subscription_id=(os.getenv("AZURE_SUBSCRIPTION_ID") or "").strip(),
            resource_group=(os.getenv("SENTINEL_RESOURCE_GROUP") or "").strip(),
            workspace_name=(os.getenv("SENTINEL_WORKSPACE_NAME") or "").strip(),
            workspace_id=(os.getenv("SENTINEL_WORKSPACE_ID") or "").strip() or None,
            customer_id=(os.getenv("SENTINEL_CUSTOMER_ID") or "").strip() or None,
            api_version=(os.getenv("SENTINEL_API_VERSION") or "2023-02-01").strip(),
            timeout_seconds=float(os.getenv("SENTINEL_TIMEOUT_SECONDS", "60")),
        )

    # ------------------------------------------------------------------
    # Configuration and health
    # ------------------------------------------------------------------

    def is_configured(self) -> bool:
        return bool(
            self._credentials.is_complete
            and self._subscription_id
            and self._resource_group
            and self._workspace_name
        )

    @property
    def _workspace_path(self) -> str:
        return (
            f"/subscriptions/{self._subscription_id}"
            f"/resourceGroups/{self._resource_group}"
            f"/providers/Microsoft.OperationalInsights/workspaces/{self._workspace_name}"
        )

    def _management_token(self) -> str:
        return get_access_token(self._credentials, SCOPE_MANAGEMENT, self._timeout)

    def status(self) -> ConnectorStatusInfo:
        info = ConnectorStatusInfo(
            name=self.name,
            configured=self.is_configured(),
            tenant=self._credentials.tenant_id or None,
            workspace=self._workspace_name or None,
        )

        if not info.configured:
            info.detail = (
                "Set AZURE_TENANT_ID, AZURE_CLIENT_ID, AZURE_CLIENT_SECRET, AZURE_SUBSCRIPTION_ID, "
                "SENTINEL_RESOURCE_GROUP and SENTINEL_WORKSPACE_NAME to enable this connector"
            )
            return info

        try:
            token = self._management_token()
            url = f"{MANAGEMENT_HOST}{self._workspace_path}"
            with http_client(self._timeout) as client:
                response = client.get(
                    url,
                    headers={"Authorization": f"Bearer {token}"},
                    params={"api-version": "2022-10-01"},
                )
            if response.status_code >= 400:
                info.detail = f"workspace lookup returned {response.status_code}: {response.text[:200]}"
                info.last_error = info.detail
                return info

            info.healthy = True
            info.detail = f"connected to workspace {self._workspace_name}"
        except (TokenError, httpx.HTTPError) as exc:
            info.detail = str(exc)
            info.last_error = str(exc)

        return info

    # ------------------------------------------------------------------
    # Incidents
    # ------------------------------------------------------------------

    def fetch_alerts(self, since: datetime | None = None, limit: int = 200) -> list[NormalisedAlert]:
        if not self.is_configured():
            raise ConnectorError("Sentinel connector is not configured")

        since = since or self.default_since()
        token = self._management_token()
        url = f"{MANAGEMENT_HOST}{self._workspace_path}/providers/Microsoft.SecurityInsights/incidents"

        params = {
            "api-version": self._api_version,
            "$top": str(min(limit, 200)),
            "$orderby": "properties/lastModifiedTimeUtc desc",
            "$filter": f"properties/lastModifiedTimeUtc ge {since.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')}",
        }

        incidents: list[dict[str, Any]] = []
        try:
            with http_client(self._timeout) as client:
                next_url: str | None = url
                next_params: dict[str, str] | None = params
                while next_url and len(incidents) < limit:
                    response = client.get(
                        next_url,
                        headers={"Authorization": f"Bearer {token}"},
                        params=next_params,
                    )
                    if response.status_code >= 400:
                        raise ConnectorError(
                            f"Sentinel incidents request failed ({response.status_code}): {response.text[:300]}"
                        )
                    payload = response.json()
                    incidents.extend(payload.get("value", []) or [])
                    # nextLink already carries its query string.
                    next_url = payload.get("nextLink")
                    next_params = None
        except httpx.HTTPError as exc:
            raise ConnectorError(f"Sentinel incidents request failed: {exc}") from exc

        return [self._normalise_incident(incident) for incident in incidents[:limit]]

    def _normalise_incident(self, incident: dict[str, Any]) -> NormalisedAlert:
        properties = incident.get("properties", {}) or {}
        owner = properties.get("owner", {}) or {}
        additional = properties.get("additionalData", {}) or {}

        labels = [
            str(label.get("labelName"))
            for label in (properties.get("labels") or [])
            if isinstance(label, dict) and label.get("labelName")
        ]

        techniques = [str(item) for item in (additional.get("techniques") or []) if item]
        tactics = [str(item) for item in (additional.get("tactics") or []) if item]

        return NormalisedAlert(
            alert_id=str(properties.get("incidentNumber") or incident.get("name") or incident.get("id") or "unknown"),
            source_system=self.name,
            title=str(properties.get("title") or "Sentinel incident"),
            description=properties.get("description"),
            severity=properties.get("severity"),
            status=properties.get("status"),
            customer_id=self._customer_id,
            created_at=parse_datetime(properties.get("createdTimeUtc")),
            updated_at=parse_datetime(properties.get("lastModifiedTimeUtc")),
            closed_at=parse_datetime(properties.get("closedTime")),
            first_activity_at=parse_datetime(properties.get("firstActivityTimeUtc")),
            last_activity_at=parse_datetime(properties.get("lastActivityTimeUtc")),
            assigned_to=owner.get("assignedTo") or owner.get("userPrincipalName"),
            classification=properties.get("classification"),
            determination=properties.get("classificationReason"),
            source_url=properties.get("incidentUrl"),
            rule_id=(properties.get("relatedAnalyticRuleIds") or [None])[0],
            rule_name=str(properties.get("title") or "") or None,
            tenant_id=self._credentials.tenant_id or None,
            workspace=self._workspace_name,
            incident_number=int(properties["incidentNumber"]) if str(properties.get("incidentNumber") or "").isdigit() else None,
            alert_count=additional.get("alertsCount"),
            mitre_techniques=techniques,
            mitre_tactics=tactics,
            tags=labels,
            raw={"id": incident.get("id"), "name": incident.get("name"), "properties": properties},
        )

    # ------------------------------------------------------------------
    # Entities and hunting
    # ------------------------------------------------------------------

    def fetch_incident_entities(self, incident_name: str) -> list[dict[str, Any]]:
        """Expand an incident's entities (hosts, accounts, IPs, files, URLs)."""
        if not self.is_configured():
            raise ConnectorError("Sentinel connector is not configured")

        token = self._management_token()
        url = (
            f"{MANAGEMENT_HOST}{self._workspace_path}"
            f"/providers/Microsoft.SecurityInsights/incidents/{incident_name}/entities"
        )
        try:
            with http_client(self._timeout) as client:
                response = client.post(
                    url,
                    headers={"Authorization": f"Bearer {token}"},
                    params={"api-version": self._api_version},
                )
        except httpx.HTTPError as exc:
            raise ConnectorError(f"Sentinel entity expansion failed: {exc}") from exc

        if response.status_code >= 400:
            raise ConnectorError(
                f"Sentinel entity expansion failed ({response.status_code}): {response.text[:300]}"
            )
        return response.json().get("entities", []) or []

    def run_kql(self, query: str, timespan: str = "PT24H") -> dict[str, Any]:
        """Run a KQL query against the Log Analytics workspace.

        This is what backs analyst hunting and the AI assistant's KQL
        suggestions - the query runs upstream in Sentinel rather than being
        translated into Elasticsearch DSL.
        """
        if not self._workspace_id:
            raise ConnectorError("SENTINEL_WORKSPACE_ID (workspace GUID) is required to run KQL queries")

        token = get_access_token(self._credentials, SCOPE_LOG_ANALYTICS, self._timeout)
        url = f"{LOG_ANALYTICS_HOST}/v1/workspaces/{self._workspace_id}/query"

        try:
            with http_client(self._timeout) as client:
                response = client.post(
                    url,
                    headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
                    json={"query": query, "timespan": timespan},
                )
        except httpx.HTTPError as exc:
            raise ConnectorError(f"Sentinel KQL query failed: {exc}") from exc

        if response.status_code >= 400:
            raise ConnectorError(f"Sentinel KQL query failed ({response.status_code}): {response.text[:400]}")

        payload = response.json()
        return {"tables": payload.get("tables", []), "rows": _rows_as_dicts(payload)}


def _rows_as_dicts(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten the Log Analytics table/column/row response into dicts."""
    tables = payload.get("tables") or []
    if not tables:
        return []

    table = tables[0]
    columns = [column.get("name") for column in table.get("columns", [])]
    rows = []
    for row in table.get("rows", []):
        rows.append({name: value for name, value in zip(columns, row)})
    return rows

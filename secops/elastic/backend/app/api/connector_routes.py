"""SIEM/SOAR connector endpoints.

One shape for every upstream platform: list, status, sync, and (where the
platform supports it) run a query. Adding a connector adds it to this surface
automatically via `app.connectors.get_connector`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, HTTPException

from app.connectors import ConnectorError, available_connectors, get_connector
from app.models.schemas import (
    AlertRecord,
    ConnectorQueryRequest,
    ConnectorQueryResult,
    ConnectorStatus,
    ConnectorSyncResult,
)
from app.services.elastic_client import ALERTS_INDEX, ElasticError, create_client_from_env
from app.services.security_log import log_security_event

router = APIRouter(tags=["connectors"])


def _status_model(name: str) -> ConnectorStatus:
    try:
        info = get_connector(name).status()
    except ConnectorError as exc:
        return ConnectorStatus(name=name, configured=False, healthy=False, detail=str(exc))
    except Exception as exc:  # noqa: BLE001 - a broken connector must not break the list
        return ConnectorStatus(name=name, configured=False, healthy=False, detail=str(exc))

    return ConnectorStatus(
        name=info.name,
        configured=info.configured,
        healthy=info.healthy,
        detail=info.detail,
        tenant=info.tenant,
        workspace=info.workspace,
        last_sync_at=info.last_sync_at,
        last_sync_count=info.last_sync_count,
        last_error=info.last_error,
    )


@router.get("/connectors", response_model=list[ConnectorStatus])
def list_connectors() -> list[ConnectorStatus]:
    return [_status_model(name) for name in available_connectors()]


@router.get("/connectors/{name}/status", response_model=ConnectorStatus)
def connector_status(name: str) -> ConnectorStatus:
    if name.lower() not in available_connectors():
        raise HTTPException(status_code=404, detail=f"Unknown connector '{name}'")
    return _status_model(name)


@router.post("/connectors/{name}/sync", response_model=ConnectorSyncResult)
def connector_sync(name: str, lookback_hours: int = 24, limit: int = 200) -> ConnectorSyncResult:
    """Pull alerts from an upstream platform into the shared secops-alerts index."""
    try:
        connector = get_connector(name)
    except ConnectorError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc

    if not connector.is_configured():
        raise HTTPException(status_code=400, detail=f"{name} connector is not configured")

    since = datetime.now(timezone.utc) - timedelta(hours=max(lookback_hours, 1))

    try:
        outcome = connector.sync_to_elastic(create_client_from_env(), since=since, limit=limit)
    except ConnectorError as exc:
        log_security_event(
            "connector.sync",
            category="process",
            outcome="failure",
            severity="medium",
            target=name,
            target_type="connector",
            error=str(exc),
        )
        raise HTTPException(status_code=502, detail=str(exc)) from exc
    except ElasticError as exc:
        raise HTTPException(status_code=502, detail=f"Elastic write failed: {exc}") from exc

    log_security_event(
        "connector.sync",
        category="process",
        message=f"{name} connector indexed {outcome.get('indexed', 0)} alerts",
        target=name,
        target_type="connector",
        extra={"fetched": outcome.get("fetched", 0), "indexed": outcome.get("indexed", 0)},
    )

    return ConnectorSyncResult(
        connector=outcome.get("connector", name),
        accepted=True,
        fetched=int(outcome.get("fetched", 0)),
        indexed=int(outcome.get("indexed", 0)),
        errors=[str(error) for error in outcome.get("errors", [])],
    )


@router.post("/connectors/cloudflare/sync-logs")
def cloudflare_sync_logs(lookback_hours: int = 24, limit: int = 5000) -> dict:
    """Pull Cloudflare firewall events and audit logs into their data streams.

    This is separate from /connectors/cloudflare/sync, which only promotes
    blocked requests to alerts. This endpoint ships the full security log.
    """
    from app.connectors.cloudflare import CloudflareConnector

    connector = CloudflareConnector.from_env()
    if not connector.is_configured():
        raise HTTPException(status_code=400, detail="Cloudflare connector is not configured")

    since = datetime.now(timezone.utc) - timedelta(hours=max(lookback_hours, 1))
    try:
        summary = connector.sync_logs_to_elastic(create_client_from_env(), since=since, limit=limit)
    except (ConnectorError, ElasticError) as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    log_security_event(
        "connector.sync_logs",
        category="process",
        message=f"Cloudflare log sync: {summary.get('firewall_events', 0)} firewall, {summary.get('audit_logs', 0)} audit",
        target="cloudflare",
        target_type="connector",
        extra={
            "firewall_events": summary.get("firewall_events", 0),
            "audit_logs": summary.get("audit_logs", 0),
        },
    )
    return summary


@router.post("/connectors/sentinel/query", response_model=ConnectorQueryResult)
def sentinel_query(payload: ConnectorQueryRequest) -> ConnectorQueryResult:
    """Run a KQL query against the Sentinel Log Analytics workspace."""
    from app.connectors.sentinel import SentinelConnector

    connector = SentinelConnector.from_env()
    if not connector.is_configured():
        raise HTTPException(status_code=400, detail="Sentinel connector is not configured")

    timespan = f"PT{int(payload.timespan_hours or 24)}H"
    try:
        result = connector.run_kql(payload.query, timespan=timespan)
    except ConnectorError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    rows = result.get("rows", [])
    log_security_event(
        "connector.query",
        category="database",
        message="Sentinel KQL query executed",
        target="sentinel",
        target_type="connector",
        extra={"row_count": len(rows)},
    )

    tables = result.get("tables") or []
    schema_fields = tables[0].get("columns", []) if tables else []
    return ConnectorQueryResult(connector="sentinel", row_count=len(rows), rows=rows, schema_fields=schema_fields)


@router.post("/connectors/defender/hunt", response_model=ConnectorQueryResult)
def defender_hunt(payload: ConnectorQueryRequest) -> ConnectorQueryResult:
    """Run a Defender advanced hunting query."""
    from app.connectors.defender import DefenderConnector

    connector = DefenderConnector.from_env()
    if not connector.is_configured():
        raise HTTPException(status_code=400, detail="Defender connector is not configured")

    try:
        result = connector.run_hunting_query(payload.query, timespan_hours=payload.timespan_hours)
    except ConnectorError as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    log_security_event(
        "connector.query",
        category="database",
        message="Defender advanced hunting query executed",
        target="defender",
        target_type="connector",
        extra={"row_count": result.get("row_count", 0)},
    )

    return ConnectorQueryResult(
        connector="defender",
        row_count=int(result.get("row_count", 0)),
        rows=result.get("rows", []),
        schema_fields=result.get("schema", []),
    )


@router.get("/alerts", response_model=list[AlertRecord])
def list_alerts(
    source_system: str | None = None,
    severity: str | None = None,
    status: str | None = None,
    customer_id: str | None = None,
    limit: int = 100,
) -> list[AlertRecord]:
    """Read normalised connector alerts back out of Elastic."""
    client = create_client_from_env()

    filters: list[dict] = []
    if source_system:
        filters.append({"term": {"secops.source_system": source_system.lower()}})
    if severity:
        filters.append({"term": {"secops.severity": severity.lower()}})
    if status:
        filters.append({"term": {"secops.status": status.lower()}})
    if customer_id:
        filters.append({"term": {"secops.customer_id": customer_id}})

    body = {
        "size": min(limit, 1000),
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {"bool": {"must": [{"match_all": {}}], "filter": filters}},
    }

    try:
        hits = client.search_hits(ALERTS_INDEX, body)
    except ElasticError as exc:
        raise HTTPException(status_code=502, detail=f"Alert search failed: {exc}") from exc

    records: list[AlertRecord] = []
    for hit in hits:
        secops = hit.get("secops", {}) or {}
        records.append(
            AlertRecord(
                alert_id=str(secops.get("alert_id") or hit.get("_id") or "unknown"),
                source_system=str(secops.get("source_system") or "unknown"),
                title=str(secops.get("title") or "Untitled alert"),
                severity=str(secops.get("severity") or "medium"),
                status=str(secops.get("status") or "new"),
                customer_id=secops.get("customer_id"),
                description=secops.get("description"),
                created_at=secops.get("created_at"),
                updated_at=secops.get("updated_at"),
                assigned_to=secops.get("assigned_to"),
                source_url=secops.get("source_url"),
                rule_name=(hit.get("rule") or {}).get("name"),
                linked_iocs=list(secops.get("linked_iocs") or []),
            )
        )
    return records

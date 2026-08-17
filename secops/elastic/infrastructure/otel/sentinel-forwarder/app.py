"""OTLP-to-Microsoft-Sentinel forwarder.

The OpenTelemetry Collector has no native Microsoft Sentinel exporter. This
service closes that gap: the collector's `otlphttp` exporter posts OTLP/JSON
logs here, and this service forwards them to the Azure Monitor Logs Ingestion
API against a Data Collection Rule, which is what lands data in a Sentinel
(Log Analytics) workspace.

Flow:
    firewall syslog -> OTel Collector (parse to ECS) -> this service -> DCE/DCR
                                                                     -> Sentinel custom table

Azure prerequisites (see infrastructure/otel/README.md for the full walkthrough):
    * a Data Collection Endpoint (DCE)
    * a custom table in the Log Analytics workspace, e.g. SocSyslog_CL
    * a Data Collection Rule (DCR) with a stream named Custom-SocSyslog_CL
    * an app registration granted "Monitoring Metrics Publisher" on the DCR

Environment:
    AZURE_TENANT_ID / AZURE_CLIENT_ID / AZURE_CLIENT_SECRET
    SENTINEL_DCE_ENDPOINT     https://<name>-<hash>.<region>.ingest.monitor.azure.com
    SENTINEL_DCR_IMMUTABLE_ID dcr-xxxxxxxxxxxxxxxxxxxx
    SENTINEL_DCR_STREAM       Custom-SocSyslog_CL
    SENTINEL_FORWARD_ENABLED  set false to run in log-only mode
"""

from __future__ import annotations

import gzip
import json
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import FastAPI, Request, Response

app = FastAPI(title="Basyrix SecOps Sentinel Forwarder", version="1.0.0")

LOGIN_HOST = os.getenv("AZURE_LOGIN_HOST", "https://login.microsoftonline.com").rstrip("/")
INGEST_SCOPE = "https://monitor.azure.com/.default"
API_VERSION = "2023-01-01"
MAX_ROWS_PER_REQUEST = int(os.getenv("SENTINEL_MAX_ROWS", "500"))

_token_lock = threading.Lock()
_token: tuple[str, float] | None = None

_stats = {"received": 0, "forwarded": 0, "failed": 0, "last_error": None}
_stats_lock = threading.Lock()


def _env(name: str, default: str = "") -> str:
    return (os.getenv(name) or default).strip()


def forwarding_enabled() -> bool:
    if _env("SENTINEL_FORWARD_ENABLED", "true").lower() in {"0", "false", "no", "off"}:
        return False
    return bool(_env("SENTINEL_DCE_ENDPOINT") and _env("SENTINEL_DCR_IMMUTABLE_ID") and _env("SENTINEL_DCR_STREAM"))


def get_token() -> str:
    global _token
    with _token_lock:
        if _token and time.time() < _token[1]:
            return _token[0]

    tenant = _env("AZURE_TENANT_ID")
    client_id = _env("AZURE_CLIENT_ID")
    client_secret = _env("AZURE_CLIENT_SECRET")
    if not (tenant and client_id and client_secret):
        raise RuntimeError("Entra ID credentials are not configured")

    response = httpx.post(
        f"{LOGIN_HOST}/{tenant}/oauth2/v2.0/token",
        data={
            "grant_type": "client_credentials",
            "client_id": client_id,
            "client_secret": client_secret,
            "scope": INGEST_SCOPE,
        },
        timeout=30.0,
    )
    if response.status_code >= 400:
        raise RuntimeError(f"Entra ID token request failed ({response.status_code}): {response.text[:200]}")

    payload = response.json()
    access_token = payload.get("access_token")
    if not access_token:
        raise RuntimeError("Entra ID response contained no access token")

    with _token_lock:
        _token = (access_token, time.time() + int(payload.get("expires_in", 3600)) - 60)
    return access_token


def _attribute_value(value: dict[str, Any]) -> Any:
    """Unwrap an OTLP AnyValue into a plain Python value."""
    if not isinstance(value, dict):
        return value
    for key in ("stringValue", "boolValue", "intValue", "doubleValue"):
        if key in value:
            raw = value[key]
            if key == "intValue":
                try:
                    return int(raw)
                except (TypeError, ValueError):
                    return raw
            return raw
    if "arrayValue" in value:
        return [_attribute_value(item) for item in value["arrayValue"].get("values", [])]
    if "kvlistValue" in value:
        return {
            item.get("key"): _attribute_value(item.get("value", {}))
            for item in value["kvlistValue"].get("values", [])
        }
    return None


def _flatten_attributes(attributes: list[dict[str, Any]] | None) -> dict[str, Any]:
    flattened: dict[str, Any] = {}
    for attribute in attributes or []:
        key = attribute.get("key")
        if key:
            flattened[str(key)] = _attribute_value(attribute.get("value", {}))
    return flattened


def _timestamp_from_nanos(raw: Any) -> str:
    try:
        nanos = int(raw)
    except (TypeError, ValueError):
        nanos = 0
    if nanos <= 0:
        return datetime.now(timezone.utc).isoformat()
    return datetime.fromtimestamp(nanos / 1_000_000_000, tz=timezone.utc).isoformat()


def otlp_to_rows(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Convert an OTLP/JSON ExportLogsServiceRequest into DCR stream rows.

    The DCR transformation (KQL, defined in Azure) is what maps these columns
    into the final custom table, so the row shape here stays flat and stable.
    """
    rows: list[dict[str, Any]] = []

    for resource_log in payload.get("resourceLogs", []) or []:
        resource_attributes = _flatten_attributes((resource_log.get("resource") or {}).get("attributes"))

        for scope_log in resource_log.get("scopeLogs", []) or []:
            for record in scope_log.get("logRecords", []) or []:
                attributes = _flatten_attributes(record.get("attributes"))
                merged = {**resource_attributes, **attributes}

                body = record.get("body") or {}
                message = _attribute_value(body) if isinstance(body, dict) else body

                rows.append(
                    {
                        "TimeGenerated": _timestamp_from_nanos(
                            record.get("timeUnixNano") or record.get("observedTimeUnixNano")
                        ),
                        "Message": message if isinstance(message, str) else json.dumps(message, default=str),
                        "SeverityText": record.get("severityText") or merged.get("log.level") or "informational",
                        "EventDataset": merged.get("event.dataset") or "syslog.generic",
                        "ObserverVendor": merged.get("observer.vendor"),
                        "ObserverProduct": merged.get("observer.product"),
                        "ObserverHostname": merged.get("observer.hostname"),
                        "SourceIP": merged.get("source.ip"),
                        "SourcePort": merged.get("source.port"),
                        "DestinationIP": merged.get("destination.ip"),
                        "DestinationPort": merged.get("destination.port"),
                        "NetworkTransport": merged.get("network.transport"),
                        "NetworkApplication": merged.get("network.application"),
                        "EventAction": merged.get("event.action"),
                        "EventOutcome": merged.get("event.outcome"),
                        "RuleName": merged.get("rule.name"),
                        "SourceUser": merged.get("source.user.name"),
                        "Attributes": json.dumps(merged, default=str),
                    }
                )

    return rows


def forward_rows(rows: list[dict[str, Any]]) -> None:
    if not rows:
        return

    endpoint = _env("SENTINEL_DCE_ENDPOINT").rstrip("/")
    dcr_id = _env("SENTINEL_DCR_IMMUTABLE_ID")
    stream = _env("SENTINEL_DCR_STREAM")
    url = f"{endpoint}/dataCollectionRules/{dcr_id}/streams/{stream}?api-version={API_VERSION}"

    token = get_token()
    headers = {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}

    # The Logs Ingestion API caps request size, so send in chunks.
    for start in range(0, len(rows), MAX_ROWS_PER_REQUEST):
        chunk = rows[start : start + MAX_ROWS_PER_REQUEST]
        response = httpx.post(url, headers=headers, json=chunk, timeout=60.0)
        if response.status_code >= 400:
            raise RuntimeError(f"Logs Ingestion API returned {response.status_code}: {response.text[:300]}")


@app.post("/v1/logs")
async def receive_logs(request: Request) -> Response:
    raw = await request.body()
    if request.headers.get("content-encoding", "").lower() == "gzip":
        try:
            raw = gzip.decompress(raw)
        except OSError:
            return Response(content='{"error":"invalid gzip body"}', status_code=400, media_type="application/json")

    try:
        payload = json.loads(raw or b"{}")
    except json.JSONDecodeError:
        return Response(content='{"error":"invalid JSON body"}', status_code=400, media_type="application/json")

    rows = otlp_to_rows(payload)
    with _stats_lock:
        _stats["received"] += len(rows)

    if not forwarding_enabled():
        # Log-only mode keeps the collector pipeline healthy while Azure side
        # of the integration is still being built.
        return Response(content='{"partialSuccess":{}}', status_code=200, media_type="application/json")

    try:
        forward_rows(rows)
        with _stats_lock:
            _stats["forwarded"] += len(rows)
    except Exception as exc:  # noqa: BLE001 - report upstream, let the collector retry
        with _stats_lock:
            _stats["failed"] += len(rows)
            _stats["last_error"] = str(exc)
        return Response(
            content=json.dumps({"error": str(exc)}),
            status_code=503,
            media_type="application/json",
        )

    return Response(content='{"partialSuccess":{}}', status_code=200, media_type="application/json")


@app.get("/health")
def health() -> dict[str, Any]:
    with _stats_lock:
        stats = dict(_stats)
    return {
        "status": "ok",
        "forwarding_enabled": forwarding_enabled(),
        "dcr_stream": _env("SENTINEL_DCR_STREAM") or None,
        "stats": stats,
    }

"""API schemas for the Basyrix SecOps Elastic service.

Scoped deliberately: this service owns threat intelligence, upstream connector
alerts, and its own audit trail. Workflow/decision models stay in
services/secops-api, and analyst workbench models stay in secops/soc-monitor.
"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class IngestResult(BaseModel):
    accepted: bool
    message: str
    id: str | None = None


class Indicator(BaseModel):
    id: str
    value: str
    indicator_type: str
    threat_level: str
    confidence: float = Field(ge=0.0, le=1.0)
    source: str = "Elastic"
    feed_source: str | None = None
    region: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    ingested_at: datetime | None = None


class ThreatIntelSchedulerStatus(BaseModel):
    scheduler_enabled: bool
    interval_seconds: int | None = None
    last_sync_started_at: datetime | None = None
    last_sync_completed_at: datetime | None = None
    last_sync_indexed: int | None = None
    last_expired_count: int | None = None
    next_scheduled_run_at: datetime | None = None
    last_error: str | None = None


class ElasticIndexStatus(BaseModel):
    name: str
    exists: bool
    document_count: int = 0


class ElasticStatus(BaseModel):
    configured: bool
    healthy: bool
    url: str
    cluster_name: str | None = None
    version: str | None = None
    cluster_status: str | None = None
    indices: list[ElasticIndexStatus] = Field(default_factory=list)
    detail: str | None = None


class ThreatIntelFeedInfo(BaseModel):
    name: str
    indicator_type: str
    threat_level: str
    confidence: str
    reference: str | None = None
    available: bool
    requires_key: str | None = None
    indicator_count: int = 0


class ThreatIntelSyncResult(BaseModel):
    accepted: bool
    indexed_total: int
    feed_count: int
    feeds: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class ConnectorStatus(BaseModel):
    name: str
    configured: bool
    healthy: bool = False
    detail: str | None = None
    tenant: str | None = None
    workspace: str | None = None
    last_sync_at: datetime | None = None
    last_sync_count: int | None = None
    last_error: str | None = None


class ConnectorSyncResult(BaseModel):
    connector: str
    accepted: bool
    fetched: int = 0
    indexed: int = 0
    errors: list[str] = Field(default_factory=list)


class ConnectorQueryRequest(BaseModel):
    query: str
    timespan_hours: int | None = 24


class ConnectorQueryResult(BaseModel):
    connector: str
    row_count: int
    rows: list[dict[str, Any]] = Field(default_factory=list)
    schema_fields: list[dict[str, Any]] = Field(default_factory=list)


class AlertRecord(BaseModel):
    alert_id: str
    source_system: str
    title: str
    severity: str
    status: str
    customer_id: str | None = None
    description: str | None = None
    created_at: datetime | None = None
    updated_at: datetime | None = None
    assigned_to: str | None = None
    source_url: str | None = None
    rule_name: str | None = None
    linked_iocs: list[str] = Field(default_factory=list)

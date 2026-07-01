from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


class DashboardEvent(BaseModel):
    event_id: str
    timestamp: datetime
    customer_id: str
    category: str
    title: str
    severity: str
    confidence: float = Field(ge=0.0, le=1.0)
    source_systems: list[str] = Field(default_factory=list)
    status: str
    summary: str
    linked_records: dict[str, Any] = Field(default_factory=dict)


class WorkflowResult(BaseModel):
    id: str
    workflow_name: str
    source_event_id: str | None = None
    status: str
    started_at: datetime
    completed_at: datetime | None = None
    decisions: list[dict[str, Any]] = Field(default_factory=list)
    actions_taken: list[dict[str, Any]] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)
    ticket_id: str | None = None
    dashboard_event_id: str | None = None


class Indicator(BaseModel):
    id: str
    value: str
    indicator_type: str
    threat_level: str
    confidence: float = Field(ge=0.0, le=1.0)
    source: str = "MISP"
    feed_source: str | None = None
    region: str | None = None
    first_seen: datetime | None = None
    last_seen: datetime | None = None
    ingested_at: datetime | None = None


class IngestResult(BaseModel):
    accepted: bool
    message: str
    id: str | None = None


class DashboardSummary(BaseModel):
    total_events: int
    active_threats: int
    high_severity_alerts: int
    open_incidents: int
    assets_at_risk: int
    workflow_runs: int
    workflow_failures: int


class MispSchedulerStatus(BaseModel):
    scheduler_enabled: bool
    interval_seconds: int | None = None
    last_sync_started_at: datetime | None = None
    last_sync_completed_at: datetime | None = None
    last_sync_upserts: int | None = None
    next_scheduled_run_at: datetime | None = None
    last_error: str | None = None


class SandboxStatus(BaseModel):
    configured: bool
    provider: str
    base_url: str | None = None
    healthy: bool = False
    detail: str | None = None


class SandboxSubmitUrlRequest(BaseModel):
    customer_id: str
    submitted_by: str
    url: str
    source_alert_id: str | None = None
    source_case_id: str | None = None
    environment_profile: str | None = None
    network_profile: str | None = None


class SandboxSubmitFileRequest(BaseModel):
    customer_id: str
    submitted_by: str
    source_alert_id: str | None = None
    source_case_id: str | None = None
    environment_profile: str | None = None
    network_profile: str | None = None


class SandboxJob(BaseModel):
    sandbox_job_id: str
    customer_id: str
    submitted_by: str
    submitted_at: datetime | None = None
    artefact_type: str
    artefact_name: str | None = None
    artefact_hash: str | None = None
    url: str | None = None
    source_alert_id: str | None = None
    source_case_id: str | None = None
    status: str
    verdict: str | None = None
    risk_score: int | None = None
    environment_profile: str | None = None
    network_profile: str | None = None
    report_url: str | None = None
    extracted_iocs: list[dict[str, Any]] = Field(default_factory=list)
    behaviour_summary: str | None = None
    error_message: str | None = None


class SandboxSubmitResult(BaseModel):
    accepted: bool
    message: str
    job: SandboxJob | None = None

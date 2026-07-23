import os
import threading
import time
from datetime import datetime, timedelta, timezone

from fastapi import FastAPI, Header, HTTPException, UploadFile
import httpx
from fastapi.middleware.cors import CORSMiddleware

from app.models.schemas import DashboardEvent, DashboardSummary, Indicator, IngestResult, WorkflowResult
from app.models.schemas import MispSchedulerStatus, SandboxJob, SandboxStatus, SandboxSubmitResult, SandboxSubmitUrlRequest, SandboxSubmitFileRequest
from app.services.misp_client import MispClient, MispClientConfig
from app.services.sandbox_client import SandboxClient, SandboxClientConfig
from app.services.store import create_store_from_env
from app.services.threat_feeds import import_known_feeds_to_misp

app = FastAPI(title="SOC Monitor API", version=os.getenv("SOC_MONITOR_VERSION", "0.1.0"))
store = create_store_from_env()
_scheduler_stop_event = threading.Event()
_scheduler_thread: threading.Thread | None = None
_scheduler_status_lock = threading.Lock()
_last_sync_started_at: datetime | None = None
_last_sync_completed_at: datetime | None = None
_last_sync_upserts: int | None = None
_next_scheduled_run_at: datetime | None = None
_last_scheduler_error: str | None = None

allowed_origins = os.getenv(
    "SOC_FRONTEND_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173,http://localhost:5174,http://127.0.0.1:5174",
).split(",")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in allowed_origins if origin.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _require_torq_api_key(x_api_key: str | None) -> None:
    expected = os.getenv("TORQ_INGEST_API_KEY", "replace-with-local-dev-key")
    if not x_api_key or x_api_key != expected:
        raise HTTPException(status_code=401, detail="Invalid ingest API key")


def _require_misp_api_key(x_api_key: str | None) -> None:
    expected = os.getenv("MISP_INGEST_API_KEY", "replace-with-local-dev-key")
    if not x_api_key or x_api_key != expected:
        raise HTTPException(status_code=401, detail="Invalid MISP ingest API key")


def _as_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _get_misp_client() -> MispClient:
    base_url = os.getenv("MISP_BASE_URL", "http://localhost:8081").rstrip("/")
    api_key = os.getenv("MISP_API_KEY")
    verify_tls = _as_bool(os.getenv("MISP_VERIFY_TLS"), default=False)
    return MispClient(MispClientConfig(base_url=base_url, api_key=api_key, verify_tls=verify_tls))


def _sandbox_verify_tls() -> bool:
    return _as_bool(os.getenv("SANDBOX_VERIFY_TLS"), default=True)


def _sandbox_provider(base_url: str) -> str:
    """Derive a human-readable provider label from the sandbox base URL."""
    if not base_url:
        return "unconfigured"
    lower = base_url.lower()
    if "127.0.0.1" in lower or "localhost" in lower:
        return "local-poc"
    if "azure" in lower or ".azurewebsites.net" in lower:
        return "azure-web-app"
    return "remote"


def _get_sandbox_client() -> SandboxClient:
    base_url = os.getenv("SANDBOX_BASE_URL", "").strip().rstrip("/")
    if not base_url:
        raise ValueError("SANDBOX_BASE_URL is required")
    api_key = os.getenv("SANDBOX_API_KEY")
    timeout_seconds = float(os.getenv("SANDBOX_TIMEOUT_SECONDS", "20"))
    return SandboxClient(
        SandboxClientConfig(
            base_url=base_url,
            api_key=api_key,
            verify_tls=_sandbox_verify_tls(),
            timeout_seconds=timeout_seconds,
        )
    )


def _map_remote_job(raw: dict) -> SandboxJob:
    extracted_iocs = raw.get("extracted_iocs")
    if extracted_iocs is None and isinstance(raw.get("iocs"), list):
        extracted_iocs = raw.get("iocs")

    artefact_name = raw.get("artefact_name")
    if artefact_name is None:
        artefact_name = raw.get("sampleName")

    submitted_at = raw.get("submitted_at")
    if submitted_at is None:
        submitted_at = raw.get("createdAt")

    status = raw.get("status") or "queued"
    if isinstance(status, str) and status.lower() == "pending_analysis":
        status = "queued"

    return SandboxJob(
        sandbox_job_id=str(raw.get("sandbox_job_id") or raw.get("job_id") or raw.get("id") or "unknown"),
        customer_id=str(raw.get("customer_id") or "unknown"),
        submitted_by=str(raw.get("submitted_by") or "analyst"),
        submitted_at=submitted_at,
        artefact_type=str(raw.get("artefact_type") or "url"),
        artefact_name=artefact_name,
        artefact_hash=raw.get("artefact_hash") or raw.get("sha256"),
        url=raw.get("url") or raw.get("sampleName"),
        source_alert_id=raw.get("source_alert_id"),
        source_case_id=raw.get("source_case_id"),
        status=str(status),
        verdict=raw.get("verdict") or raw.get("label"),
        risk_score=raw.get("risk_score"),
        environment_profile=raw.get("environment_profile"),
        network_profile=raw.get("network_profile"),
        report_url=raw.get("report_url") or raw.get("reportUrl"),
        extracted_iocs=extracted_iocs or [],
        behaviour_summary=raw.get("behaviour_summary"),
        error_message=raw.get("error_message"),
    )


def _extract_region_from_comment(comment: str | None) -> str | None:
    if not comment:
        return None
    marker = "region="
    lower_comment = comment.lower()
    if marker not in lower_comment:
        return None
    idx = lower_comment.find(marker)
    tail = comment[idx + len(marker):].split()[0].strip().upper()
    if tail in {"US", "EU", "APAC", "GLOBAL"}:
        return "Global" if tail == "GLOBAL" else tail
    return None


def _extract_threat_level(comment: str | None) -> str:
    if not comment:
        return "medium"
    marker = "threat="
    lower_comment = comment.lower()
    if marker not in lower_comment:
        return "medium"
    idx = lower_comment.find(marker)
    tail = comment[idx + len(marker):].split()[0].strip().lower()
    if tail in {"low", "medium", "high", "critical"}:
        return tail
    return "medium"


def _extract_feed_source(comment: str | None) -> str | None:
    if not comment:
        return None
    marker = "source="
    lower_comment = comment.lower()
    if marker not in lower_comment:
        return None
    idx = lower_comment.find(marker)
    tail = comment[idx + len(marker):]
    stop_positions = [
        lower_comment.find(" region=", idx),
        lower_comment.find(" threat=", idx),
    ]
    stop_positions = [pos for pos in stop_positions if pos != -1]
    if stop_positions:
        stop = min(stop_positions)
        tail = comment[idx + len(marker):stop]

    tail = tail.strip()
    if not tail:
        return None
    return tail.replace("_", " ").replace("-", " ")


def _confidence_for_type(indicator_type: str) -> float:
    t = indicator_type.lower()
    if t in {"sha256", "sha1", "md5"}:
        return 0.95
    if t in {"domain", "hostname", "url"}:
        return 0.9
    if t.startswith("ip"):
        return 0.85
    return 0.8


def _indicator_from_misp_attribute(attribute: dict) -> Indicator:
    indicator_id = str(attribute.get("id") or attribute.get("uuid") or attribute.get("value") or "unknown")
    indicator_type = str(attribute.get("type") or "unknown")
    comment = str(attribute.get("comment") or "")
    timestamp_raw = attribute.get("timestamp")

    last_seen = None
    if timestamp_raw is not None:
        try:
            last_seen = datetime.fromtimestamp(int(str(timestamp_raw)), tz=timezone.utc)
        except (TypeError, ValueError):
            last_seen = None

    return Indicator(
        id=f"misp-{indicator_id}",
        value=str(attribute.get("value") or ""),
        indicator_type=indicator_type,
        threat_level=_extract_threat_level(comment),
        confidence=_confidence_for_type(indicator_type),
        source="MISP",
        feed_source=_extract_feed_source(comment),
        region=_extract_region_from_comment(comment),
        first_seen=last_seen,
        last_seen=last_seen,
        ingested_at=datetime.now(timezone.utc),
    )


def _indicator_max_age_hours() -> int:
    raw = os.getenv("SOC_INDICATOR_MAX_AGE_HOURS", "168")
    try:
        value = int(raw)
        return value if value > 0 else 168
    except ValueError:
        return 168


def _sync_from_misp(limit: int, x_misp_api_key: str | None = None) -> int:
    global _last_sync_started_at, _last_sync_completed_at, _last_sync_upserts, _last_scheduler_error
    with _scheduler_status_lock:
        _last_sync_started_at = datetime.now(timezone.utc)
    client = _get_misp_client()
    attributes = client.rest_search_attributes(limit=limit, api_key_override=x_misp_api_key)
    upserts = 0
    for attribute in attributes:
        indicator = _indicator_from_misp_attribute(attribute)
        store.upsert_indicator(indicator)
        upserts += 1
    store.expire_old_indicators(max_age_hours=_indicator_max_age_hours())
    with _scheduler_status_lock:
        _last_sync_completed_at = datetime.now(timezone.utc)
        _last_sync_upserts = upserts
        _last_scheduler_error = None
    return upserts


def _scheduler_enabled() -> bool:
    return _as_bool(os.getenv("SOC_MISP_SCHEDULER_ENABLED"), default=True)


def _scheduler_interval_seconds() -> int:
    raw = os.getenv("SOC_MISP_SCHEDULER_INTERVAL_SECONDS", "900")
    try:
        value = int(raw)
        return value if value >= 60 else 900
    except ValueError:
        return 900


def _scheduler_import_max_per_feed() -> int:
    raw = os.getenv("SOC_MISP_SCHEDULER_MAX_PER_FEED", "25")
    try:
        value = int(raw)
        return value if value > 0 else 25
    except ValueError:
        return 25


def _scheduler_sync_limit() -> int:
    raw = os.getenv("SOC_MISP_SCHEDULER_SYNC_LIMIT", "2500")
    try:
        value = int(raw)
        return value if value > 0 else 2500
    except ValueError:
        return 2500


def _scheduled_misp_loop() -> None:
    global _next_scheduled_run_at, _last_scheduler_error
    interval = _scheduler_interval_seconds()
    with _scheduler_status_lock:
        _next_scheduled_run_at = datetime.now(timezone.utc)

    while not _scheduler_stop_event.is_set():
        try:
            client = _get_misp_client()
            import_known_feeds_to_misp(
                misp_client=client,
                max_per_feed=_scheduler_import_max_per_feed(),
            )
            _sync_from_misp(limit=_scheduler_sync_limit())
        except Exception as exc:
            # Keep scheduler resilient in dev mode; failures surface through API calls and logs.
            with _scheduler_status_lock:
                _last_scheduler_error = str(exc)

        with _scheduler_status_lock:
            _next_scheduled_run_at = datetime.now(timezone.utc) + timedelta(seconds=interval)

        if _scheduler_stop_event.wait(interval):
            break


def _get_scheduler_status() -> MispSchedulerStatus:
    with _scheduler_status_lock:
        return MispSchedulerStatus(
            scheduler_enabled=_scheduler_enabled(),
            interval_seconds=_scheduler_interval_seconds() if _scheduler_enabled() else None,
            last_sync_started_at=_last_sync_started_at,
            last_sync_completed_at=_last_sync_completed_at,
            last_sync_upserts=_last_sync_upserts,
            next_scheduled_run_at=_next_scheduled_run_at if _scheduler_enabled() else None,
            last_error=_last_scheduler_error,
        )


@app.on_event("startup")
def startup_scheduler() -> None:
    global _scheduler_thread
    if not _scheduler_enabled():
        return

    if _scheduler_thread and _scheduler_thread.is_alive():
        return

    _scheduler_stop_event.clear()
    _scheduler_thread = threading.Thread(target=_scheduled_misp_loop, name="soc-misp-scheduler", daemon=True)
    _scheduler_thread.start()


@app.on_event("shutdown")
def shutdown_scheduler() -> None:
    _scheduler_stop_event.set()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "soc-monitor-backend"}


@app.get("/version")
def version() -> dict[str, str]:
    return {"version": app.version}


@app.get("/dashboard/summary", response_model=DashboardSummary)
def dashboard_summary() -> DashboardSummary:
    return store.get_summary()


@app.post("/ingest/torq/dashboard-event", response_model=IngestResult)
def ingest_dashboard_event(payload: DashboardEvent, x_api_key: str | None = Header(default=None)) -> IngestResult:
    _require_torq_api_key(x_api_key)
    created = store.upsert_dashboard_event(payload)
    msg = "created" if created else "updated"
    return IngestResult(accepted=True, message=msg, id=payload.event_id)


@app.post("/ingest/torq/workflow-result", response_model=IngestResult)
def ingest_workflow_result(payload: WorkflowResult, x_api_key: str | None = Header(default=None)) -> IngestResult:
    # Despite the path/env-var name (a Torq-era holdover), this endpoint now also receives real
    # results from services/secops-api's own Decision Engine (see its src/soc-monitor-bridge.ts) --
    # the auth check and payload shape don't care which control plane sent it.
    _require_torq_api_key(x_api_key)
    created = store.upsert_workflow_result(payload)
    msg = "created" if created else "updated"
    return IngestResult(accepted=True, message=msg, id=payload.id)


@app.post("/ingest/simulate", response_model=IngestResult)
def ingest_simulate() -> IngestResult:
    event = DashboardEvent(
        event_id="sim-event-001",
        timestamp=datetime.now(timezone.utc),
        customer_id="customer-a",
        category="threat",
        title="Simulated Torq curated threat",
        severity="high",
        confidence=0.91,
        source_systems=["torq", "cyble", "sentinel"],
        status="active",
        summary="Simulated event for local dashboard testing",
        linked_records={"finding_id": "finding-sim-001"},
    )
    store.upsert_dashboard_event(event)
    return IngestResult(accepted=True, message="simulation ingested", id=event.event_id)


@app.post("/ingest/misp/indicator", response_model=IngestResult)
def ingest_misp_indicator(payload: Indicator, x_api_key: str | None = Header(default=None)) -> IngestResult:
    _require_misp_api_key(x_api_key)
    created = store.upsert_indicator(payload)
    msg = "created" if created else "updated"
    return IngestResult(accepted=True, message=msg, id=payload.id)


@app.post("/ingest/misp/simulate", response_model=IngestResult)
def ingest_misp_simulate() -> IngestResult:
    now = datetime.now(timezone.utc)
    indicators = [
        Indicator(
            id="misp-ioc-001",
            value="185.220.101.4",
            indicator_type="ip-dst",
            threat_level="high",
            confidence=0.88,
            source="MISP",
            region="EU",
            first_seen=now,
            last_seen=now,
        ),
        Indicator(
            id="misp-ioc-002",
            value="hxxp://malicious-control-node.example",
            indicator_type="url",
            threat_level="critical",
            confidence=0.94,
            source="MISP",
            region="US",
            first_seen=now,
            last_seen=now,
        ),
    ]

    for indicator in indicators:
        store.upsert_indicator(indicator)

    return IngestResult(accepted=True, message="misp simulation ingested", id=indicators[0].id)


@app.post("/integrations/misp/seed-curated", response_model=IngestResult)
def integrations_misp_seed_curated(x_misp_api_key: str | None = Header(default=None)) -> IngestResult:
    client = _get_misp_client()
    try:
        result = client.seed_curated_iocs(api_key_override=x_misp_api_key)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"MISP seed failed: {exc}") from exc

    return IngestResult(
        accepted=True,
        message=f"Seeded {result['created']} curated IOCs into MISP event {result['event_id']}",
        id=str(result["event_id"]),
    )


@app.post("/integrations/misp/sync", response_model=IngestResult)
def integrations_misp_sync(limit: int = 200, x_misp_api_key: str | None = Header(default=None)) -> IngestResult:
    try:
        upserts = _sync_from_misp(limit=limit, x_misp_api_key=x_misp_api_key)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"MISP sync failed: {exc}") from exc

    return IngestResult(accepted=True, message=f"Synced {upserts} MISP indicators", id=str(upserts))


@app.post("/integrations/misp/import-known-feeds", response_model=IngestResult)
def integrations_misp_import_known_feeds(
    max_per_feed: int = 50,
    x_misp_api_key: str | None = Header(default=None),
) -> IngestResult:
    client = _get_misp_client()
    try:
        result = import_known_feeds_to_misp(
            misp_client=client,
            max_per_feed=max_per_feed,
            api_key_override=x_misp_api_key,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Known feed import failed: {exc}") from exc

    imported_total = int(result["imported_total"])
    errors = result["errors"]
    if imported_total == 0 and errors:
        raise HTTPException(status_code=502, detail=f"No feeds imported. Errors: {' | '.join(errors)}")

    error_suffix = ""
    if errors:
        error_suffix = f" with partial feed errors ({len(errors)})"

    return IngestResult(
        accepted=True,
        message=f"Imported {imported_total} feed IOCs into MISP{error_suffix}. Run /integrations/misp/sync to refresh SOC Monitor.",
        id=str(imported_total),
    )


@app.get("/integrations/misp/status", response_model=MispSchedulerStatus)
def integrations_misp_status() -> MispSchedulerStatus:
    return _get_scheduler_status()


@app.get("/integrations/sandbox/status", response_model=SandboxStatus)
def integrations_sandbox_status() -> SandboxStatus:
    base_url = os.getenv("SANDBOX_BASE_URL", "").strip().rstrip("/")
    provider = _sandbox_provider(base_url)
    if not base_url:
        return SandboxStatus(
            configured=False,
            provider=provider,
            healthy=False,
            detail="Set SANDBOX_BASE_URL to enable sandbox integration",
        )

    try:
        client = _get_sandbox_client()
        remote_status = client.status()
        return SandboxStatus(
            configured=True,
            provider=provider,
            base_url=base_url,
            healthy=True,
            detail=str(remote_status.get("detail") or f"connected ({remote_status.get('mode', 'sandbox')})"),
        )
    except ValueError as exc:
        return SandboxStatus(configured=False, provider=provider, healthy=False, detail=str(exc))
    except httpx.HTTPError as exc:
        return SandboxStatus(
            configured=True,
            provider=provider,
            base_url=base_url,
            healthy=False,
            detail=f"sandbox endpoint error: {exc}",
        )


@app.get("/integrations/sandbox/jobs", response_model=list[SandboxJob])
def integrations_sandbox_jobs() -> list[SandboxJob]:
    try:
        client = _get_sandbox_client()
        raw = client.jobs()
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Sandbox jobs fetch failed: {exc}") from exc

    jobs = raw.get("jobs", raw if isinstance(raw, list) else [])
    if not isinstance(jobs, list):
        return []
    return [_map_remote_job(item) for item in jobs if isinstance(item, dict)]


@app.get("/integrations/sandbox/jobs/{job_id}", response_model=SandboxJob)
def integrations_sandbox_job_by_id(job_id: str) -> SandboxJob:
    try:
        client = _get_sandbox_client()
        raw = client.job(job_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            raise HTTPException(status_code=404, detail="Sandbox job not found") from exc
        raise HTTPException(status_code=502, detail=f"Sandbox job fetch failed: {exc}") from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Sandbox job fetch failed: {exc}") from exc

    raw_job = raw.get("job", raw)
    if not isinstance(raw_job, dict):
        raise HTTPException(status_code=502, detail="Invalid sandbox response payload")
    return _map_remote_job(raw_job)


@app.post("/integrations/sandbox/submit-url", response_model=SandboxSubmitResult)
def integrations_sandbox_submit_url(payload: SandboxSubmitUrlRequest) -> SandboxSubmitResult:
    try:
        client = _get_sandbox_client()
        raw = client.submit_url(payload.model_dump())
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Sandbox URL submission failed: {exc}") from exc

    raw_job = raw.get("job", raw)
    if not isinstance(raw_job, dict):
        raise HTTPException(status_code=502, detail="Invalid sandbox submission response")

    job = _map_remote_job(raw_job)
    return SandboxSubmitResult(
        accepted=True,
        message=str(raw.get("message") or f"Sandbox job {job.sandbox_job_id} accepted"),
        job=job,
    )


@app.post("/integrations/sandbox/submit-file", response_model=SandboxSubmitResult)
async def integrations_sandbox_submit_file(
    file: UploadFile,
    customer_id: str,
    submitted_by: str,
    source_alert_id: str | None = None,
    source_case_id: str | None = None,
    environment_profile: str | None = None,
    network_profile: str | None = None,
) -> SandboxSubmitResult:
    try:
        # Read file contents
        file_bytes = await file.read()
        if not file_bytes:
            raise ValueError("File is empty")
        
        # Prepare payload
        payload = {
            "customer_id": customer_id,
            "submitted_by": submitted_by,
            "source_alert_id": source_alert_id,
            "source_case_id": source_case_id,
            "environment_profile": environment_profile or "windows-latest",
            "network_profile": network_profile or "default",
        }
        
        client = _get_sandbox_client()
        raw = client.submit_file(file_bytes, file.filename or "unknown", payload)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Sandbox file submission failed: {exc}") from exc

    raw_job = raw.get("job", raw)
    if not isinstance(raw_job, dict):
        raise HTTPException(status_code=502, detail="Invalid sandbox submission response")

    # Set artefact_type to "file" for file submissions
    raw_job["artefact_type"] = "file"
    
    job = _map_remote_job(raw_job)
    return SandboxSubmitResult(
        accepted=True,
        message=str(raw.get("message") or f"Sandbox job {job.sandbox_job_id} accepted"),
        job=job,
    )


@app.post("/integrations/sandbox/jobs/{job_id}/cancel", response_model=IngestResult)
def integrations_sandbox_cancel_job(job_id: str) -> IngestResult:
    try:
        client = _get_sandbox_client()
        client.cancel_job(job_id)
    except NotImplementedError as exc:
        raise HTTPException(status_code=501, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except httpx.HTTPError as exc:
        raise HTTPException(status_code=502, detail=f"Sandbox cancel failed: {exc}") from exc

    return IngestResult(accepted=True, message=f"Sandbox job {job_id} cancel requested", id=job_id)


# Placeholder routes for the broader API surface required by MVP planning.
@app.get("/dashboard/threats")
def dashboard_threats() -> list[DashboardEvent]:
    return [e for e in store.list_dashboard_events() if e.category.lower() == "threat"]


@app.get("/dashboard/vulnerabilities")
def dashboard_vulnerabilities() -> list[DashboardEvent]:
    return [e for e in store.list_dashboard_events() if e.category.lower() == "vulnerability"]


@app.get("/dashboard/incidents")
def dashboard_incidents() -> list[DashboardEvent]:
    return [e for e in store.list_dashboard_events() if e.category.lower() in {"incident", "case"}]


@app.get("/dashboard/workflows")
def dashboard_workflows() -> list[WorkflowResult]:
    return store.list_workflow_results()


@app.get("/findings")
def findings() -> list[dict]:
    return []


@app.get("/findings/{finding_id}")
def finding_by_id(finding_id: str) -> dict:
    return {"id": finding_id, "status": "not-implemented"}


@app.get("/indicators")
def indicators(source: str | None = None) -> list[Indicator]:
    return store.get_indicators(source=source, max_age_hours=_indicator_max_age_hours())


@app.get("/indicators/source-counts")
def indicator_source_counts(source: str | None = None) -> dict[str, int]:
    return store.get_indicator_source_counts(source=source, max_age_hours=_indicator_max_age_hours())


@app.get("/indicators/{indicator_id}")
def indicator_by_id(indicator_id: str) -> Indicator:
    indicator = store.get_indicator(indicator_id)
    if not indicator:
        raise HTTPException(status_code=404, detail="Indicator not found")
    return indicator


@app.get("/assets")
def assets() -> list[dict]:
    return []


@app.get("/cases")
def cases() -> list[dict]:
    return []


@app.get("/customers")
def customers() -> list[dict]:
    return [{"id": "customer-a", "name": "Customer A"}]


@app.post("/actions/acknowledge")
def acknowledge_action() -> dict[str, str]:
    return {"status": "queued"}


@app.post("/actions/escalate")
def escalate_action() -> dict[str, str]:
    return {"status": "queued"}


@app.post("/actions/create-report")
def create_report_action() -> dict[str, str]:
    return {"status": "queued"}

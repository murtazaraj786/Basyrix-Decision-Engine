"""Basyrix SecOps Elastic service.

The ingestion and intelligence half of Basyrix SecOps. It owns everything that
has to run as a long-lived process against Elasticsearch, which a Cloudflare
Worker cannot do:

    * scheduled threat intelligence feed pulls into `secops-threat-intel`
    * SIEM/XDR/Cloudflare connector pulls into `secops-alerts`
    * its own ECS audit trail into `logs-app.secops-default`

Decision compilation, policy gates, and the audit ledger stay in
services/secops-api (the Worker). This service is what that Worker queries
when a decision needs live security data behind it.
"""

import os

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.connector_routes import router as connector_router
from app.api.elastic_routes import router as elastic_router
from app.models.schemas import Indicator
from app.services.elastic_client import ElasticError, create_client_from_env
from app.services.security_log import get_security_logger, log_security_event
from app.services.threat_intel import feed_source_counts, search_indicators
from app.services.ti_scheduler import get_scheduler

app = FastAPI(
    title="Basyrix SecOps Elastic API",
    version=os.getenv("SECOPS_VERSION", "0.1.0"),
    description="Threat intelligence, connector alerts, and security logging on Elastic.",
)

app.include_router(elastic_router)
app.include_router(connector_router)

allowed_origins = os.getenv(
    "SECOPS_ALLOWED_ORIGINS",
    "http://localhost:5173,http://127.0.0.1:5173",
).split(",")
app.add_middleware(
    CORSMiddleware,
    allow_origins=[origin.strip() for origin in allowed_origins if origin.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def startup_background_workers() -> None:
    """Start the audit log shipper and the threat intel scheduler."""
    get_security_logger().start()
    started = get_scheduler().start()
    log_security_event(
        "service.startup",
        category="process",
        message=f"Basyrix SecOps Elastic service started (threat intel scheduler {'on' if started else 'off'})",
        extra={"scheduler_started": started},
    )


@app.on_event("shutdown")
def shutdown_background_workers() -> None:
    get_scheduler().stop()
    log_security_event("service.shutdown", category="process", message="SecOps Elastic service shutting down")
    get_security_logger().stop()


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok", "service": "basyrix-secops-elastic"}


@app.get("/version")
def version() -> dict[str, str]:
    return {"version": app.version}


@app.get("/indicators", response_model=list[Indicator])
def indicators(source: str | None = None, limit: int = 500) -> list[Indicator]:
    """Flat indicator view, for consumers that do not speak ECS.

    Returns an empty list rather than an error when Elastic is unreachable, so
    a caller rendering an IOC panel degrades to empty instead of failing.
    """
    try:
        records = search_indicators(create_client_from_env(), feed_source=source, limit=limit)
        return [Indicator(**record) for record in records]
    except ElasticError:
        return []


@app.get("/indicators/source-counts")
def indicator_source_counts(source: str | None = None) -> dict[str, int]:
    try:
        counts = feed_source_counts(create_client_from_env())
        if source:
            return {key: value for key, value in counts.items() if key.lower() == source.lower()}
        return counts
    except ElasticError:
        return {}

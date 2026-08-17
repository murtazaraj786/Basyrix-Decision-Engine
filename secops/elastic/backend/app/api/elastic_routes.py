"""Elastic and threat intelligence endpoints.

These replace the previous /integrations/misp surface. Threat intel is pulled
from open feeds directly into Elasticsearch, so there is no intermediate
platform to seed, sync, or keep credentials for.
"""

from __future__ import annotations

from fastapi import APIRouter, HTTPException, Query

from app.models.schemas import (
    ElasticIndexStatus,
    ElasticStatus,
    IngestResult,
    ThreatIntelFeedInfo,
    ThreatIntelSchedulerStatus,
    ThreatIntelSyncResult,
)
from app.services.elastic_client import (
    ALERTS_INDEX,
    APP_LOGS_DATA_STREAM,
    THREAT_INTEL_INDEX,
    ElasticError,
    config_from_env,
    create_client_from_env,
)
from app.services.security_log import get_security_logger, log_security_event
from app.services.threat_intel import (
    FEEDS,
    enabled_feeds,
    feed_source_counts,
    indicator_type_counts,
    search_indicators,
    seed_curated_indicators,
)
from app.services.ti_scheduler import get_scheduler, indicator_max_age_hours, max_per_feed
from app.services.threat_intel import expire_indicators, sync_feeds_to_elastic

router = APIRouter(tags=["elastic"])


@router.get("/integrations/elastic/status", response_model=ElasticStatus)
def elastic_status() -> ElasticStatus:
    config = config_from_env()
    client = create_client_from_env()

    try:
        info = client.info()
        health = client.cluster_health()
    except ElasticError as exc:
        return ElasticStatus(
            configured=bool(config.base_url),
            healthy=False,
            url=config.base_url,
            detail=str(exc),
        )

    indices: list[ElasticIndexStatus] = []
    for index in (THREAT_INTEL_INDEX, ALERTS_INDEX):
        try:
            exists = client.index_exists(index)
            count = client.count(index) if exists else 0
        except ElasticError:
            exists, count = False, 0
        indices.append(ElasticIndexStatus(name=index, exists=exists, document_count=count))

    # Data streams answer to the same _count API.
    try:
        indices.append(
            ElasticIndexStatus(
                name=APP_LOGS_DATA_STREAM,
                exists=True,
                document_count=client.count(APP_LOGS_DATA_STREAM),
            )
        )
    except ElasticError:
        indices.append(ElasticIndexStatus(name=APP_LOGS_DATA_STREAM, exists=False, document_count=0))

    return ElasticStatus(
        configured=True,
        healthy=str(health.get("status", "")).lower() in {"green", "yellow"},
        url=config.base_url,
        cluster_name=info.get("cluster_name"),
        version=(info.get("version") or {}).get("number"),
        cluster_status=health.get("status"),
        indices=indices,
        detail=f"cluster {health.get('status')} with {health.get('number_of_nodes', 0)} node(s)",
    )


@router.post("/integrations/elastic/bootstrap", response_model=IngestResult)
def elastic_bootstrap() -> IngestResult:
    """Create the managed indices if they are missing.

    Mappings come from the index templates applied by
    infrastructure/elastic/provision.py; this only ensures the concrete indices
    exist so the first write does not race template creation.
    """
    client = create_client_from_env()
    created: list[str] = []
    try:
        for index in (THREAT_INTEL_INDEX, ALERTS_INDEX):
            if client.ensure_index(index):
                created.append(index)
    except ElasticError as exc:
        raise HTTPException(status_code=502, detail=f"Elastic bootstrap failed: {exc}") from exc

    log_security_event(
        "elastic.bootstrap",
        category="configuration",
        message=f"Ensured Elastic indices; created {created or 'none'}",
        extra={"created": ",".join(created) or "none"},
    )
    return IngestResult(
        accepted=True,
        message=f"Indices ready. Created: {', '.join(created) if created else 'none (already present)'}",
        id=str(len(created)),
    )


@router.get("/integrations/threat-intel/feeds", response_model=list[ThreatIntelFeedInfo])
def threat_intel_feeds() -> list[ThreatIntelFeedInfo]:
    """List the feed catalogue, which feeds are live, and their indicator counts."""
    try:
        counts = feed_source_counts(create_client_from_env())
    except ElasticError:
        counts = {}

    available_names = {feed.name for feed in enabled_feeds()}

    return [
        ThreatIntelFeedInfo(
            name=feed.name,
            indicator_type=feed.indicator_type,
            threat_level=feed.threat_level,
            confidence=feed.confidence,
            reference=feed.reference,
            available=feed.name in available_names,
            requires_key=feed.auth_env_var,
            indicator_count=counts.get(feed.name, 0),
        )
        for feed in FEEDS
    ]


@router.post("/integrations/threat-intel/sync", response_model=ThreatIntelSyncResult)
def threat_intel_sync(max_per_feed_override: int | None = Query(default=None, alias="max_per_feed")) -> ThreatIntelSyncResult:
    """Pull every enabled feed into Elasticsearch now."""
    client = create_client_from_env()
    try:
        result = sync_feeds_to_elastic(
            client,
            max_per_feed=max_per_feed_override or max_per_feed(),
            max_age_hours=indicator_max_age_hours(),
        )
    except ElasticError as exc:
        log_security_event(
            "threat_intel.sync",
            category="process",
            outcome="failure",
            severity="medium",
            error=str(exc),
        )
        raise HTTPException(status_code=502, detail=f"Threat intel sync failed: {exc}") from exc

    indexed = int(result.get("indexed_total", 0))
    errors = [str(error) for error in result.get("errors", [])]

    log_security_event(
        "threat_intel.sync",
        category="process",
        outcome="success" if indexed else "failure",
        message=f"Manual threat intel sync indexed {indexed} indicators",
        extra={"indexed": indexed, "errors": len(errors)},
    )

    if indexed == 0 and errors:
        raise HTTPException(status_code=502, detail=f"No indicators indexed. Errors: {' | '.join(errors[:3])}")

    return ThreatIntelSyncResult(
        accepted=True,
        indexed_total=indexed,
        feed_count=int(result.get("feed_count", 0)),
        feeds=result.get("feeds", []),
        errors=errors,
    )


@router.post("/integrations/threat-intel/seed-curated", response_model=IngestResult)
def threat_intel_seed_curated() -> IngestResult:
    """Seed a small curated indicator set for demos and offline development."""
    client = create_client_from_env()
    try:
        created = seed_curated_indicators(client, max_age_hours=indicator_max_age_hours())
    except ElasticError as exc:
        raise HTTPException(status_code=502, detail=f"Curated seed failed: {exc}") from exc

    log_security_event("threat_intel.seed_curated", category="process", extra={"created": created})
    return IngestResult(accepted=True, message=f"Seeded {created} curated indicators", id=str(created))


@router.post("/integrations/threat-intel/expire", response_model=IngestResult)
def threat_intel_expire() -> IngestResult:
    client = create_client_from_env()
    try:
        deleted = expire_indicators(client)
    except ElasticError as exc:
        raise HTTPException(status_code=502, detail=f"Indicator expiry failed: {exc}") from exc

    return IngestResult(accepted=True, message=f"Expired {deleted} indicators", id=str(deleted))


@router.get("/integrations/threat-intel/status", response_model=ThreatIntelSchedulerStatus)
def threat_intel_status() -> ThreatIntelSchedulerStatus:
    return ThreatIntelSchedulerStatus(**get_scheduler().status())


@router.get("/threat-intel/indicators")
def threat_intel_indicators(
    q: str | None = None,
    indicator_type: str | None = None,
    feed_source: str | None = None,
    threat_level: str | None = None,
    limit: int = 200,
) -> list[dict]:
    """Search indicators held in Elastic."""
    client = create_client_from_env()
    try:
        return search_indicators(
            client,
            query_text=q,
            indicator_type=indicator_type,
            feed_source=feed_source,
            threat_level=threat_level,
            limit=limit,
        )
    except ElasticError as exc:
        raise HTTPException(status_code=502, detail=f"Indicator search failed: {exc}") from exc


@router.get("/threat-intel/source-counts")
def threat_intel_source_counts() -> dict[str, int]:
    try:
        return feed_source_counts(create_client_from_env())
    except ElasticError as exc:
        raise HTTPException(status_code=502, detail=f"Source counts failed: {exc}") from exc


@router.get("/threat-intel/type-counts")
def threat_intel_type_counts() -> dict[str, int]:
    try:
        return indicator_type_counts(create_client_from_env())
    except ElasticError as exc:
        raise HTTPException(status_code=502, detail=f"Type counts failed: {exc}") from exc


@router.get("/security-log/status")
def security_log_status() -> dict:
    """Health of the application audit trail shipper."""
    return get_security_logger().stats()

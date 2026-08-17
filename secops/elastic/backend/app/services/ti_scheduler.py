"""Background scheduler for threat intel feeds and connector pulls.

Replaces the old MISP import/sync loop. Each cycle:

    1. pull every enabled threat intel feed into `secops-threat-intel`
    2. delete indicators whose TTL has expired
    3. optionally pull each configured connector into `secops-alerts`

Failures are recorded and the loop continues - a broken feed or an expired
Sentinel secret must not stop the rest of the platform from updating.
"""

from __future__ import annotations

import os
import threading
from datetime import datetime, timedelta, timezone
from typing import Any

from app.services.elastic_client import ElasticClient, create_client_from_env
from app.services.security_log import log_security_event
from app.services.threat_intel import expire_indicators, sync_feeds_to_elastic


def _as_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def _as_int(raw: str | None, default: int, minimum: int = 1) -> int:
    try:
        value = int(str(raw))
    except (TypeError, ValueError):
        return default
    return value if value >= minimum else default


def scheduler_enabled() -> bool:
    return _as_bool(os.getenv("SECOPS_TI_SCHEDULER_ENABLED"), default=True)


def scheduler_interval_seconds() -> int:
    return _as_int(os.getenv("SECOPS_TI_SCHEDULER_INTERVAL_SECONDS"), default=900, minimum=60)


def max_per_feed() -> int:
    return _as_int(os.getenv("SECOPS_TI_MAX_PER_FEED"), default=5000, minimum=1)


def indicator_max_age_hours() -> int:
    return _as_int(os.getenv("SECOPS_INDICATOR_MAX_AGE_HOURS"), default=168, minimum=1)


def connector_sync_enabled() -> bool:
    return _as_bool(os.getenv("SECOPS_CONNECTOR_SCHEDULER_ENABLED"), default=False)


def scheduled_connectors() -> list[str]:
    raw = os.getenv("SECOPS_CONNECTOR_SCHEDULE", "sentinel,defender,cloudflare")
    return [name.strip().lower() for name in raw.split(",") if name.strip()]


class ThreatIntelScheduler:
    def __init__(self, elastic: ElasticClient | None = None) -> None:
        self._elastic = elastic
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self._last_started_at: datetime | None = None
        self._last_completed_at: datetime | None = None
        self._last_indexed: int | None = None
        self._last_expired: int | None = None
        self._next_run_at: datetime | None = None
        self._last_error: str | None = None

    def _client(self) -> ElasticClient:
        if self._elastic is None:
            self._elastic = create_client_from_env()
        return self._elastic

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> bool:
        if not scheduler_enabled():
            return False
        if self._thread and self._thread.is_alive():
            return True
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name="secops-ti-scheduler", daemon=True)
        self._thread.start()
        return True

    def stop(self) -> None:
        self._stop.set()

    def status(self) -> dict[str, Any]:
        with self._lock:
            return {
                "scheduler_enabled": scheduler_enabled(),
                "interval_seconds": scheduler_interval_seconds() if scheduler_enabled() else None,
                "last_sync_started_at": self._last_started_at,
                "last_sync_completed_at": self._last_completed_at,
                "last_sync_indexed": self._last_indexed,
                "last_expired_count": self._last_expired,
                "next_scheduled_run_at": self._next_run_at if scheduler_enabled() else None,
                "last_error": self._last_error,
            }

    # ------------------------------------------------------------------
    # Work
    # ------------------------------------------------------------------

    def run_once(self) -> dict[str, Any]:
        """Run one full cycle. Safe to call directly from an API endpoint."""
        with self._lock:
            self._last_started_at = datetime.now(timezone.utc)

        elastic = self._client()
        summary: dict[str, Any] = {}

        result = sync_feeds_to_elastic(
            elastic,
            max_per_feed=max_per_feed(),
            max_age_hours=indicator_max_age_hours(),
        )
        summary["threat_intel"] = result

        expired = expire_indicators(elastic)
        summary["expired"] = expired

        log_security_event(
            "threat_intel.sync",
            category="process",
            outcome="success" if not result.get("errors") else "failure",
            message=f"Threat intel sync indexed {result.get('indexed_total', 0)} indicators, expired {expired}",
            extra={
                "indexed": result.get("indexed_total", 0),
                "feeds": result.get("feed_count", 0),
                "expired": expired,
                "errors": len(result.get("errors", [])),
            },
        )

        if connector_sync_enabled():
            summary["connectors"] = self._sync_connectors(elastic)

        with self._lock:
            self._last_completed_at = datetime.now(timezone.utc)
            self._last_indexed = int(result.get("indexed_total", 0))
            self._last_expired = expired
            errors = result.get("errors") or []
            self._last_error = "; ".join(errors[:3]) if errors else None

        return summary

    def _sync_connectors(self, elastic: ElasticClient) -> list[dict[str, Any]]:
        from app.connectors import ConnectorError, get_connector

        outcomes: list[dict[str, Any]] = []
        for name in scheduled_connectors():
            try:
                connector = get_connector(name)
                if not connector.is_configured():
                    continue
                outcome = connector.sync_to_elastic(elastic)
                outcomes.append(outcome)
                log_security_event(
                    "connector.sync",
                    category="process",
                    outcome="success",
                    message=f"{name} connector indexed {outcome.get('indexed', 0)} alerts",
                    target=name,
                    target_type="connector",
                    extra={"fetched": outcome.get("fetched", 0), "indexed": outcome.get("indexed", 0)},
                )
            except ConnectorError as exc:
                outcomes.append({"connector": name, "error": str(exc)})
                log_security_event(
                    "connector.sync",
                    category="process",
                    outcome="failure",
                    severity="medium",
                    message=f"{name} connector sync failed",
                    target=name,
                    target_type="connector",
                    error=str(exc),
                )
            except Exception as exc:  # noqa: BLE001 - one bad connector must not stop the loop
                outcomes.append({"connector": name, "error": str(exc)})
        return outcomes

    def _run(self) -> None:
        interval = scheduler_interval_seconds()
        with self._lock:
            self._next_run_at = datetime.now(timezone.utc)

        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception as exc:  # noqa: BLE001 - scheduler must stay alive
                with self._lock:
                    self._last_error = str(exc)

            interval = scheduler_interval_seconds()
            with self._lock:
                self._next_run_at = datetime.now(timezone.utc) + timedelta(seconds=interval)

            if self._stop.wait(interval):
                break


_SCHEDULER = ThreatIntelScheduler()


def get_scheduler() -> ThreatIntelScheduler:
    return _SCHEDULER

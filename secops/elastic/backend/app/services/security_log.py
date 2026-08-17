"""Application security logging for Basyrix SecOps.

A SOC platform that cannot answer "who did what, when, and did it work?" about
itself is not defensible. This module gives the backend one ECS-shaped audit
trail covering:

    * authentication outcomes on ingest and integration endpoints
    * analyst actions (acknowledge, escalate, submit to sandbox)
    * threat intel feed syncs and indicator expiry
    * connector runs against Sentinel, Defender, and Cloudflare
    * configuration reads that touch credentials

Events go two places:

    1. stdout as ECS JSON, so container log collection (Elastic Agent, the OTel
       gateway, or `docker logs`) picks them up with no extra wiring
    2. the `logs-app.secops-default` data stream in Elastic, shipped by a
       background worker

Shipping is deliberately fire-and-forget. A request must never fail, block, or
slow down because the audit sink is unavailable - the stdout copy is the
durable fallback.
"""

from __future__ import annotations

import json
import os
import queue
import socket
import sys
import threading
from datetime import datetime, timezone
from typing import Any

from app.services.elastic_client import (
    APP_LOGS_DATA_STREAM,
    ElasticClient,
    ElasticError,
    create_client_from_env,
)

ECS_VERSION = "8.11.0"
SERVICE_NAME = "basyrix-secops-elastic"

# Bounded so a stalled Elastic cannot grow memory without limit.
QUEUE_MAX_SIZE = int(os.getenv("SECOPS_SECURITY_LOG_QUEUE_SIZE", "5000"))
FLUSH_INTERVAL_SECONDS = float(os.getenv("SECOPS_SECURITY_LOG_FLUSH_SECONDS", "5"))
FLUSH_BATCH_SIZE = int(os.getenv("SECOPS_SECURITY_LOG_BATCH_SIZE", "100"))


def _as_bool(raw: str | None, default: bool = False) -> bool:
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def ship_to_elastic_enabled() -> bool:
    return _as_bool(os.getenv("SECOPS_SECURITY_LOG_TO_ELASTIC"), default=True)


def stdout_enabled() -> bool:
    return _as_bool(os.getenv("SECOPS_SECURITY_LOG_TO_STDOUT"), default=True)


class SecurityLogger:
    """Queue-backed ECS audit logger."""

    def __init__(self, elastic: ElasticClient | None = None) -> None:
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=QUEUE_MAX_SIZE)
        self._stop = threading.Event()
        self._worker: threading.Thread | None = None
        self._elastic = elastic
        self._lock = threading.Lock()
        self._dropped = 0
        self._shipped = 0
        self._last_error: str | None = None
        self._host = socket.gethostname()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def start(self) -> None:
        if not ship_to_elastic_enabled():
            return
        if self._worker and self._worker.is_alive():
            return
        self._stop.clear()
        self._worker = threading.Thread(target=self._run, name="secops-security-log", daemon=True)
        self._worker.start()

    def stop(self, drain: bool = True) -> None:
        self._stop.set()
        if drain and self._worker and self._worker.is_alive():
            self._worker.join(timeout=5)

    def stats(self) -> dict[str, Any]:
        with self._lock:
            return {
                "queued": self._queue.qsize(),
                "shipped": self._shipped,
                "dropped": self._dropped,
                "last_error": self._last_error,
                "shipping_enabled": ship_to_elastic_enabled(),
                "data_stream": APP_LOGS_DATA_STREAM,
            }

    # ------------------------------------------------------------------
    # Emitting
    # ------------------------------------------------------------------

    def log(
        self,
        action: str,
        *,
        category: str = "api",
        outcome: str = "success",
        message: str | None = None,
        actor: str | None = None,
        actor_type: str = "service",
        source_ip: str | None = None,
        customer_id: str | None = None,
        target: str | None = None,
        target_type: str | None = None,
        severity: str = "informational",
        http_method: str | None = None,
        http_path: str | None = None,
        http_status: int | None = None,
        duration_ms: float | None = None,
        error: str | None = None,
        extra: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Record one security-relevant event.

        `action` is the stable machine-readable verb (for example
        `threat_intel.sync` or `auth.ingest_key_rejected`). Everything else is
        context. Never pass secrets - see `redact` for the fields that are
        stripped automatically.
        """
        now = datetime.now(timezone.utc)

        event: dict[str, Any] = {
            "@timestamp": now,
            "ecs": {"version": ECS_VERSION},
            "event": {
                "kind": "event",
                "category": [category],
                "type": ["info"],
                "action": action,
                "outcome": outcome,
                "dataset": "secops.audit",
                "module": "secops",
                "provider": SERVICE_NAME,
                "created": now,
                "ingested": now,
                "duration": int(duration_ms * 1_000_000) if duration_ms is not None else None,
            },
            "service": {
                "name": SERVICE_NAME,
                "version": os.getenv("SECOPS_VERSION", "0.1.0"),
                "environment": os.getenv("SECOPS_ENV", "development"),
            },
            "host": {"name": self._host},
            "message": message or action,
            "log": {"level": _level_for(outcome, severity)},
            "secops": {
                "audit_action": action,
                "severity": severity,
                "customer_id": customer_id,
                "target": target,
                "target_type": target_type,
            },
            "tags": ["soc-monitor", "audit", f"category:{category}"],
        }

        if actor:
            event["user"] = {"name": actor, "id": actor}
            event["secops"]["actor_type"] = actor_type
        if source_ip:
            event["source"] = {"ip": source_ip}
        if http_method or http_path or http_status is not None:
            event["http"] = {
                "request": {"method": http_method},
                "response": {"status_code": http_status},
            }
            event["url"] = {"path": http_path}
        if error:
            event["error"] = {"message": redact(error)}

        if extra:
            event["secops"]["details"] = {key: redact_field(key, value) for key, value in extra.items()}

        event["event"] = {key: value for key, value in event["event"].items() if value is not None}
        event["secops"] = {key: value for key, value in event["secops"].items() if value is not None}

        self._emit(event)
        return event

    def _emit(self, event: dict[str, Any]) -> None:
        if stdout_enabled():
            try:
                print(json.dumps(event, default=str), file=sys.stdout, flush=False)
            except (TypeError, ValueError):
                pass

        if not ship_to_elastic_enabled():
            return

        try:
            self._queue.put_nowait(event)
        except queue.Full:
            with self._lock:
                self._dropped += 1

    # ------------------------------------------------------------------
    # Worker
    # ------------------------------------------------------------------

    def _client(self) -> ElasticClient:
        if self._elastic is None:
            self._elastic = create_client_from_env()
        return self._elastic

    def _run(self) -> None:
        while not self._stop.is_set():
            batch = self._drain(FLUSH_BATCH_SIZE, FLUSH_INTERVAL_SECONDS)
            if batch:
                self._ship(batch)

        # Final drain on shutdown so in-flight audit events are not lost.
        remaining = self._drain(FLUSH_BATCH_SIZE * 5, 0.1)
        if remaining:
            self._ship(remaining)

    def _drain(self, max_items: int, timeout: float) -> list[dict[str, Any]]:
        batch: list[dict[str, Any]] = []
        try:
            first = self._queue.get(timeout=timeout)
            batch.append(first)
        except queue.Empty:
            return batch

        while len(batch) < max_items:
            try:
                batch.append(self._queue.get_nowait())
            except queue.Empty:
                break
        return batch

    def _ship(self, batch: list[dict[str, Any]]) -> None:
        try:
            outcome = self._client().bulk_append(APP_LOGS_DATA_STREAM, batch)
            with self._lock:
                self._shipped += int(outcome.get("indexed", 0))
                samples = outcome.get("error_samples") or []
                self._last_error = samples[0] if samples else None
        except ElasticError as exc:
            with self._lock:
                self._dropped += len(batch)
                self._last_error = str(exc)
        except Exception as exc:  # noqa: BLE001 - the audit path must never crash the app
            with self._lock:
                self._dropped += len(batch)
                self._last_error = str(exc)


SECRET_MARKERS = ("password", "api_key", "apikey", "secret", "token", "authorization", "client_secret")


def is_secret_key(name: str) -> bool:
    """True when a field *name* indicates the value is a credential.

    The name is the reliable signal: `extra={"api_key": "AKIA..."}` carries a
    secret whose value looks like ordinary text. Checking only the value would
    let it through.
    """
    lowered = name.lower()
    return any(marker in lowered for marker in SECRET_MARKERS)


def redact(value: str) -> str:
    """Strip anything that looks like a credential out of audit text."""
    lowered = value.lower()
    if any(marker in lowered for marker in SECRET_MARKERS):
        return "[redacted]"
    return value[:2000]


def redact_field(name: str, value: Any) -> str:
    """Redact by field name first, then by value content."""
    if is_secret_key(name):
        return "[redacted]"
    return redact(str(value))


def _level_for(outcome: str, severity: str) -> str:
    if outcome == "failure":
        return "error" if severity in {"high", "critical"} else "warning"
    return "info"


_LOGGER = SecurityLogger()


def get_security_logger() -> SecurityLogger:
    return _LOGGER


def log_security_event(action: str, **kwargs: Any) -> dict[str, Any]:
    """Module-level shortcut used throughout the API layer."""
    return _LOGGER.log(action, **kwargs)

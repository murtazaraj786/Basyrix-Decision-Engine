import os
from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import Protocol

from app.models.schemas import DashboardEvent, DashboardSummary, Indicator, WorkflowResult


class Store(Protocol):
    def upsert_dashboard_event(self, event: DashboardEvent) -> bool:
        ...

    def upsert_workflow_result(self, result: WorkflowResult) -> bool:
        ...

    def upsert_indicator(self, indicator: Indicator) -> bool:
        ...

    def expire_old_indicators(self, max_age_hours: int = 168) -> int:
        ...

    def get_indicators(self, source: str | None = None, max_age_hours: int = 168) -> list[Indicator]:
        ...

    def get_indicator_source_counts(self, source: str | None = None, max_age_hours: int = 168) -> dict[str, int]:
        ...

    def get_indicator(self, indicator_id: str) -> Indicator | None:
        ...

    def get_summary(self) -> DashboardSummary:
        ...

    def list_dashboard_events(self) -> list[DashboardEvent]:
        ...

    def list_workflow_results(self) -> list[WorkflowResult]:
        ...


class InMemoryStore:
    def __init__(self) -> None:
        self.dashboard_events: dict[str, DashboardEvent] = {}
        self.workflow_results: dict[str, WorkflowResult] = {}
        self.indicators: dict[str, Indicator] = {}
        self._indicator_key_index: dict[str, str] = {}

    def _canonical_indicator_key(self, indicator: Indicator) -> str:
        return "|".join(
            [
                indicator.source.strip().lower(),
                indicator.indicator_type.strip().lower(),
                indicator.value.strip().lower(),
            ]
        )

    def _severity_rank(self, level: str) -> int:
        rank = {"low": 1, "medium": 2, "high": 3, "critical": 4}
        return rank.get(level.lower(), 0)

    def _merge_indicator(self, existing: Indicator, incoming: Indicator) -> Indicator:
        existing_last = existing.last_seen or existing.first_seen
        incoming_last = incoming.last_seen or incoming.first_seen

        best_severity = incoming.threat_level
        if self._severity_rank(existing.threat_level) > self._severity_rank(incoming.threat_level):
            best_severity = existing.threat_level

        merged_first = incoming.first_seen or existing.first_seen
        if existing.first_seen and incoming.first_seen:
            merged_first = min(existing.first_seen, incoming.first_seen)

        merged_last = incoming_last or existing_last
        if existing_last and incoming_last:
            merged_last = max(existing_last, incoming_last)

        return Indicator(
            id=existing.id,
            value=existing.value,
            indicator_type=existing.indicator_type,
            threat_level=best_severity,
            confidence=max(existing.confidence, incoming.confidence),
            source=existing.source,
            feed_source=incoming.feed_source or existing.feed_source,
            region=incoming.region or existing.region,
            first_seen=merged_first,
            last_seen=merged_last,
            ingested_at=incoming.ingested_at or datetime.now(timezone.utc),
        )

    def expire_old_indicators(self, max_age_hours: int = 168) -> int:
        if max_age_hours <= 0:
            return 0

        cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
        to_remove: list[str] = []

        for indicator_id, indicator in self.indicators.items():
            reference = indicator.last_seen or indicator.first_seen or indicator.ingested_at
            if reference and reference < cutoff:
                to_remove.append(indicator_id)

        for indicator_id in to_remove:
            indicator = self.indicators.pop(indicator_id, None)
            if indicator:
                key = self._canonical_indicator_key(indicator)
                self._indicator_key_index.pop(key, None)

        return len(to_remove)

    def upsert_dashboard_event(self, event: DashboardEvent) -> bool:
        exists = event.event_id in self.dashboard_events
        self.dashboard_events[event.event_id] = event
        return not exists

    def upsert_workflow_result(self, result: WorkflowResult) -> bool:
        exists = result.id in self.workflow_results
        self.workflow_results[result.id] = result
        return not exists

    def upsert_indicator(self, indicator: Indicator) -> bool:
        now = datetime.now(timezone.utc)
        normalized = Indicator(
            id=indicator.id,
            value=indicator.value,
            indicator_type=indicator.indicator_type,
            threat_level=indicator.threat_level,
            confidence=indicator.confidence,
            source=indicator.source,
            feed_source=indicator.feed_source,
            region=indicator.region,
            first_seen=indicator.first_seen,
            last_seen=indicator.last_seen,
            ingested_at=indicator.ingested_at or now,
        )

        key = self._canonical_indicator_key(normalized)
        existing_id = self._indicator_key_index.get(key)
        if existing_id and existing_id in self.indicators:
            existing = self.indicators[existing_id]
            self.indicators[existing_id] = self._merge_indicator(existing, normalized)
            return False

        exists = normalized.id in self.indicators
        self.indicators[normalized.id] = normalized
        self._indicator_key_index[key] = normalized.id
        return not exists

    def get_indicators(self, source: str | None = None, max_age_hours: int = 168) -> list[Indicator]:
        self.expire_old_indicators(max_age_hours=max_age_hours)
        indicators = list(self.indicators.values())
        if source:
            indicators = [i for i in indicators if i.source.lower() == source.lower()]
        return sorted(indicators, key=lambda i: i.last_seen or i.ingested_at or datetime.min.replace(tzinfo=timezone.utc), reverse=True)

    def get_indicator_source_counts(self, source: str | None = None, max_age_hours: int = 168) -> dict[str, int]:
        indicators = self.get_indicators(source=source, max_age_hours=max_age_hours)
        counts: dict[str, int] = {}
        for indicator in indicators:
            bucket = (indicator.feed_source or indicator.source or "Unknown").strip()
            counts[bucket] = counts.get(bucket, 0) + 1
        return dict(sorted(counts.items(), key=lambda pair: pair[1], reverse=True))

    def get_indicator(self, indicator_id: str) -> Indicator | None:
        return self.indicators.get(indicator_id)

    def get_summary(self) -> DashboardSummary:
        events = self.list_dashboard_events()
        workflows = self.list_workflow_results()
        severity_counts = Counter([e.severity.lower() for e in events])

        return DashboardSummary(
            total_events=len(events),
            active_threats=sum(1 for e in events if e.category.lower() == "threat" and e.status.lower() == "active"),
            high_severity_alerts=severity_counts.get("high", 0) + severity_counts.get("critical", 0),
            open_incidents=sum(1 for e in events if e.category.lower() in {"incident", "case"} and e.status.lower() != "closed"),
            assets_at_risk=sum(1 for e in events if e.category.lower() == "vulnerability"),
            workflow_runs=len(workflows),
            workflow_failures=sum(1 for w in workflows if w.status.lower() in {"failed", "error"}),
        )

    def list_dashboard_events(self) -> list[DashboardEvent]:
        return list(self.dashboard_events.values())

    def list_workflow_results(self) -> list[WorkflowResult]:
        return list(self.workflow_results.values())


def create_store_from_env() -> Store:
    backend = os.getenv("SOC_STORE_BACKEND", "memory").strip().lower()
    if backend in {"memory", "in-memory", "inmemory"}:
        return InMemoryStore()

    if backend in {"sql", "db", "database", "azuresql", "azure-sql"}:
        from app.services.sql_store import SqlStore

        return SqlStore.from_env()

    raise ValueError(
        "Unsupported SOC_STORE_BACKEND value. Use one of: memory, sql, azuresql"
    )

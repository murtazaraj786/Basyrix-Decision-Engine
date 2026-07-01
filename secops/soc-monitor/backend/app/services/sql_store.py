import os
from collections import Counter
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote_plus

from sqlalchemy import JSON, DateTime, Float, String, create_engine
from sqlalchemy import select
from sqlalchemy.orm import DeclarativeBase, Mapped, Session, mapped_column, sessionmaker

from app.models.schemas import DashboardEvent, DashboardSummary, Indicator, WorkflowResult


class Base(DeclarativeBase):
    pass


class DashboardEventRecord(Base):
    __tablename__ = "dashboard_events"

    event_id: Mapped[str] = mapped_column(String(128), primary_key=True)
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    customer_id: Mapped[str] = mapped_column(String(128), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(512), nullable=False)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    source_systems: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    summary: Mapped[str] = mapped_column(String(2000), nullable=False)
    linked_records: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)


class WorkflowResultRecord(Base):
    __tablename__ = "workflow_results"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    workflow_name: Mapped[str] = mapped_column(String(256), nullable=False)
    source_event_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    status: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decisions: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    actions_taken: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    errors: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    ticket_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    dashboard_event_id: Mapped[str | None] = mapped_column(String(128), nullable=True)


class IndicatorRecord(Base):
    __tablename__ = "indicators"

    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    canonical_key: Mapped[str] = mapped_column(String(1024), nullable=False, unique=True, index=True)
    value: Mapped[str] = mapped_column(String(1024), nullable=False)
    indicator_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    threat_level: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence: Mapped[float] = mapped_column(Float, nullable=False)
    source: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    feed_source: Mapped[str | None] = mapped_column(String(256), nullable=True, index=True)
    region: Mapped[str | None] = mapped_column(String(128), nullable=True)
    first_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    ingested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)


class SqlStore:
    def __init__(self, database_url: str) -> None:
        self.database_url = database_url
        self.engine = create_engine(database_url, future=True, pool_pre_ping=True)
        self.session_factory = sessionmaker(bind=self.engine, autoflush=False, expire_on_commit=False, future=True)
        Base.metadata.create_all(self.engine)

    @classmethod
    def from_env(cls) -> "SqlStore":
        return cls(database_url=_database_url_from_env())

    def _session(self) -> Session:
        return self.session_factory()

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

    def _to_dashboard_event(self, row: DashboardEventRecord) -> DashboardEvent:
        return DashboardEvent(
            event_id=row.event_id,
            timestamp=row.timestamp,
            customer_id=row.customer_id,
            category=row.category,
            title=row.title,
            severity=row.severity,
            confidence=row.confidence,
            source_systems=list(row.source_systems or []),
            status=row.status,
            summary=row.summary,
            linked_records=dict(row.linked_records or {}),
        )

    def _to_workflow_result(self, row: WorkflowResultRecord) -> WorkflowResult:
        return WorkflowResult(
            id=row.id,
            workflow_name=row.workflow_name,
            source_event_id=row.source_event_id,
            status=row.status,
            started_at=row.started_at,
            completed_at=row.completed_at,
            decisions=list(row.decisions or []),
            actions_taken=list(row.actions_taken or []),
            errors=list(row.errors or []),
            ticket_id=row.ticket_id,
            dashboard_event_id=row.dashboard_event_id,
        )

    def _to_indicator(self, row: IndicatorRecord) -> Indicator:
        return Indicator(
            id=row.id,
            value=row.value,
            indicator_type=row.indicator_type,
            threat_level=row.threat_level,
            confidence=row.confidence,
            source=row.source,
            feed_source=row.feed_source,
            region=row.region,
            first_seen=row.first_seen,
            last_seen=row.last_seen,
            ingested_at=row.ingested_at,
        )

    def _merge_indicator(self, existing: IndicatorRecord, incoming: Indicator) -> None:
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

        existing.threat_level = best_severity
        existing.confidence = max(existing.confidence, incoming.confidence)
        existing.feed_source = incoming.feed_source or existing.feed_source
        existing.region = incoming.region or existing.region
        existing.first_seen = merged_first
        existing.last_seen = merged_last
        existing.ingested_at = incoming.ingested_at or datetime.now(timezone.utc)

    def upsert_dashboard_event(self, event: DashboardEvent) -> bool:
        with self._session() as session:
            row = session.get(DashboardEventRecord, event.event_id)
            created = row is None
            if row is None:
                row = DashboardEventRecord(event_id=event.event_id)
                session.add(row)

            row.timestamp = event.timestamp
            row.customer_id = event.customer_id
            row.category = event.category
            row.title = event.title
            row.severity = event.severity
            row.confidence = event.confidence
            row.source_systems = list(event.source_systems)
            row.status = event.status
            row.summary = event.summary
            row.linked_records = dict(event.linked_records)

            session.commit()
            return created

    def upsert_workflow_result(self, result: WorkflowResult) -> bool:
        with self._session() as session:
            row = session.get(WorkflowResultRecord, result.id)
            created = row is None
            if row is None:
                row = WorkflowResultRecord(id=result.id)
                session.add(row)

            row.workflow_name = result.workflow_name
            row.source_event_id = result.source_event_id
            row.status = result.status
            row.started_at = result.started_at
            row.completed_at = result.completed_at
            row.decisions = list(result.decisions)
            row.actions_taken = list(result.actions_taken)
            row.errors = list(result.errors)
            row.ticket_id = result.ticket_id
            row.dashboard_event_id = result.dashboard_event_id

            session.commit()
            return created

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

        with self._session() as session:
            existing = session.scalar(select(IndicatorRecord).where(IndicatorRecord.canonical_key == key))
            if existing:
                self._merge_indicator(existing, normalized)
                session.commit()
                return False

            by_id = session.get(IndicatorRecord, normalized.id)
            created = by_id is None
            if by_id is None:
                by_id = IndicatorRecord(id=normalized.id)
                session.add(by_id)

            by_id.canonical_key = key
            by_id.value = normalized.value
            by_id.indicator_type = normalized.indicator_type
            by_id.threat_level = normalized.threat_level
            by_id.confidence = normalized.confidence
            by_id.source = normalized.source
            by_id.feed_source = normalized.feed_source
            by_id.region = normalized.region
            by_id.first_seen = normalized.first_seen
            by_id.last_seen = normalized.last_seen
            by_id.ingested_at = normalized.ingested_at

            session.commit()
            return created

    def expire_old_indicators(self, max_age_hours: int = 168) -> int:
        if max_age_hours <= 0:
            return 0

        cutoff = datetime.now(timezone.utc) - timedelta(hours=max_age_hours)
        removed = 0
        with self._session() as session:
            rows = session.scalars(select(IndicatorRecord)).all()
            for row in rows:
                reference = row.last_seen or row.first_seen or row.ingested_at
                if reference and reference < cutoff:
                    session.delete(row)
                    removed += 1
            if removed:
                session.commit()
        return removed

    def get_indicators(self, source: str | None = None, max_age_hours: int = 168) -> list[Indicator]:
        self.expire_old_indicators(max_age_hours=max_age_hours)
        with self._session() as session:
            stmt = select(IndicatorRecord)
            if source:
                stmt = stmt.where(IndicatorRecord.source.ilike(source))
            rows = session.scalars(stmt).all()

        indicators = [self._to_indicator(row) for row in rows]
        return sorted(
            indicators,
            key=lambda i: i.last_seen or i.ingested_at or datetime.min.replace(tzinfo=timezone.utc),
            reverse=True,
        )

    def get_indicator_source_counts(self, source: str | None = None, max_age_hours: int = 168) -> dict[str, int]:
        indicators = self.get_indicators(source=source, max_age_hours=max_age_hours)
        counts: dict[str, int] = {}
        for indicator in indicators:
            bucket = (indicator.feed_source or indicator.source or "Unknown").strip()
            counts[bucket] = counts.get(bucket, 0) + 1
        return dict(sorted(counts.items(), key=lambda pair: pair[1], reverse=True))

    def get_indicator(self, indicator_id: str) -> Indicator | None:
        with self._session() as session:
            row = session.get(IndicatorRecord, indicator_id)
            if not row:
                return None
            return self._to_indicator(row)

    def list_dashboard_events(self) -> list[DashboardEvent]:
        with self._session() as session:
            rows = session.scalars(select(DashboardEventRecord)).all()
        return [self._to_dashboard_event(row) for row in rows]

    def list_workflow_results(self) -> list[WorkflowResult]:
        with self._session() as session:
            rows = session.scalars(select(WorkflowResultRecord)).all()
        return [self._to_workflow_result(row) for row in rows]

    def get_summary(self) -> DashboardSummary:
        events = self.list_dashboard_events()
        workflows = self.list_workflow_results()
        severity_counts = Counter([e.severity.lower() for e in events])

        return DashboardSummary(
            total_events=len(events),
            active_threats=sum(
                1
                for e in events
                if e.category.lower() == "threat" and e.status.lower() == "active"
            ),
            high_severity_alerts=severity_counts.get("high", 0) + severity_counts.get("critical", 0),
            open_incidents=sum(
                1
                for e in events
                if e.category.lower() in {"incident", "case"} and e.status.lower() != "closed"
            ),
            assets_at_risk=sum(1 for e in events if e.category.lower() == "vulnerability"),
            workflow_runs=len(workflows),
            workflow_failures=sum(1 for w in workflows if w.status.lower() in {"failed", "error"}),
        )


def _database_url_from_env() -> str:
    explicit_url = os.getenv("SOC_DATABASE_URL", "").strip()
    if explicit_url:
        if explicit_url.startswith("sqlite:///"):
            _ensure_sqlite_parent_dir(explicit_url)
        return explicit_url

    azure_conn = os.getenv("AZURE_SQL_CONNECTIONSTRING", "").strip()
    if azure_conn:
        normalized = azure_conn
        if "Driver=" not in normalized and "DRIVER=" not in normalized:
            normalized = "Driver={ODBC Driver 18 for SQL Server};" + normalized
        return "mssql+pyodbc:///?odbc_connect=" + quote_plus(normalized)

    default_sqlite = "sqlite:///./backend/data/soc_monitor.db"
    _ensure_sqlite_parent_dir(default_sqlite)
    return default_sqlite


def _ensure_sqlite_parent_dir(sqlite_url: str) -> None:
    raw_path = sqlite_url.replace("sqlite:///", "", 1)
    if raw_path:
        path = Path(raw_path)
        if not path.is_absolute():
            path = Path.cwd() / path
        path.parent.mkdir(parents=True, exist_ok=True)

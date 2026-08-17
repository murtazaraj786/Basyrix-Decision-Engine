"""Elasticsearch client for Basyrix SecOps.

Elastic is the platform's SecOps backbone: it holds threat intelligence,
normalised connector alerts, and the telemetry detection rules run against.
This is a deliberately small httpx wrapper rather than the official
elasticsearch-py client - the backend only needs bulk writes, search,
delete-by-query and a couple of admin calls, and keeping the dependency
surface small matters more here than client-side conveniences.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any, Iterable, Sequence

import httpx

THREAT_INTEL_INDEX = "secops-threat-intel"
ALERTS_INDEX = "secops-alerts"

# Append-only telemetry lands in data streams rather than plain indices:
# it is never updated in place and benefits from ILM-driven rollover.
APP_LOGS_DATA_STREAM = "logs-app.secops-default"
CLOUDFLARE_FIREWALL_DATA_STREAM = "logs-cloudflare.firewall-default"
CLOUDFLARE_AUDIT_DATA_STREAM = "logs-cloudflare.audit-default"
CLOUDFLARE_HTTP_DATA_STREAM = "logs-cloudflare.http-default"


@dataclass
class ElasticClientConfig:
    base_url: str
    api_key: str | None = None
    username: str | None = None
    password: str | None = None
    verify_tls: bool = True
    timeout_seconds: float = 30.0


class ElasticError(RuntimeError):
    """Raised when Elasticsearch rejects a request or is unreachable."""


def config_from_env() -> ElasticClientConfig:
    return ElasticClientConfig(
        base_url=os.getenv("ELASTIC_URL", "http://localhost:9200").rstrip("/"),
        api_key=(os.getenv("ELASTIC_API_KEY") or "").strip() or None,
        username=os.getenv("ELASTIC_USERNAME", "elastic"),
        password=os.getenv("ELASTIC_PASSWORD", "changeme-local-dev"),
        verify_tls=(os.getenv("ELASTIC_VERIFY_TLS", "true").strip().lower() in {"1", "true", "yes", "on"}),
        timeout_seconds=float(os.getenv("ELASTIC_TIMEOUT_SECONDS", "30")),
    )


def json_default(value: Any) -> str:
    """JSON encoder hook for values Elasticsearch has to parse.

    Datetimes must be ISO-8601. Python's `str(datetime)` produces a space
    between the date and the time ("2026-08-16 09:00:00+00:00"), which the
    `date` field type rejects with a document_parsing_exception - so every
    document carrying a timestamp would be dropped. `isoformat()` gives the
    'T' separator that `strict_date_optional_time` expects.
    """
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    return str(value)


def encode_document(source: dict[str, Any]) -> str:
    """Serialise a document for Elasticsearch with correct date handling."""
    return json.dumps(source, default=json_default)


def deterministic_id(*parts: str) -> str:
    """Stable document id so repeated ingests upsert instead of duplicating.

    Feed pulls run every few minutes and re-present the same indicators, and
    connectors re-present the same incidents as their status changes. Hashing
    the identifying parts means both cases update a document in place.
    """
    joined = "|".join(part.strip().lower() for part in parts if part)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


class ElasticClient:
    def __init__(self, config: ElasticClientConfig) -> None:
        self._config = config

    @property
    def base_url(self) -> str:
        return self._config.base_url

    def _headers(self, content_type: str = "application/json") -> dict[str, str]:
        headers = {"Content-Type": content_type, "Accept": "application/json"}
        if self._config.api_key:
            headers["Authorization"] = f"ApiKey {self._config.api_key}"
        elif self._config.username and self._config.password:
            raw = f"{self._config.username}:{self._config.password}".encode()
            headers["Authorization"] = f"Basic {base64.b64encode(raw).decode()}"
        return headers

    def _client(self) -> httpx.Client:
        return httpx.Client(
            timeout=self._config.timeout_seconds,
            verify=self._config.verify_tls,
            base_url=self._config.base_url,
        )

    def _request(
        self,
        method: str,
        path: str,
        json_body: Any | None = None,
        raw_body: str | None = None,
        content_type: str = "application/json",
        params: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            with self._client() as client:
                response = client.request(
                    method,
                    path,
                    headers=self._headers(content_type),
                    json=json_body,
                    content=raw_body,
                    params=params,
                )
        except httpx.HTTPError as exc:
            raise ElasticError(f"Elasticsearch request failed: {exc}") from exc

        if response.status_code >= 400:
            raise ElasticError(
                f"Elasticsearch {method} {path} returned {response.status_code}: {response.text[:500]}"
            )

        if not response.content:
            return {}
        try:
            return response.json()
        except json.JSONDecodeError as exc:
            raise ElasticError(f"Elasticsearch returned a non-JSON body for {path}") from exc

    # ------------------------------------------------------------------
    # Health and admin
    # ------------------------------------------------------------------

    def info(self) -> dict[str, Any]:
        return self._request("GET", "/")

    def cluster_health(self) -> dict[str, Any]:
        return self._request("GET", "/_cluster/health")

    def index_exists(self, index: str) -> bool:
        try:
            with self._client() as client:
                response = client.request("HEAD", f"/{index}", headers=self._headers())
        except httpx.HTTPError as exc:
            raise ElasticError(f"Elasticsearch index check failed: {exc}") from exc
        return response.status_code == 200

    def ensure_index(self, index: str) -> bool:
        """Create the index if it is missing. Returns True when it was created.

        Mappings come from the index templates applied by
        infrastructure/elastic/provision.py, so this only has to make sure the
        concrete index exists before the first write.
        """
        if self.index_exists(index):
            return False
        try:
            self._request("PUT", f"/{index}", json_body={})
            return True
        except ElasticError as exc:
            # A parallel worker may have created it between the check and the PUT.
            if "resource_already_exists_exception" in str(exc):
                return False
            raise

    def refresh(self, index: str) -> None:
        self._request("POST", f"/{index}/_refresh")

    # ------------------------------------------------------------------
    # Writes
    # ------------------------------------------------------------------

    def bulk_index(
        self,
        index: str,
        documents: Sequence[tuple[str, dict[str, Any]]],
        op_type: str = "index",
    ) -> dict[str, Any]:
        """Index documents with explicit ids.

        `documents` is a sequence of (document_id, source) pairs. Returns a
        summary with counts and the first few errors, so callers can surface
        partial failures instead of silently dropping indicators.

        Use `op_type="create"` for data streams, which reject the `index`
        action. Data streams also reject explicit ids, so ids are omitted in
        that mode - append-only log data has no upsert semantics to preserve.
        """
        if not documents:
            return {"indexed": 0, "errors": 0, "error_samples": []}

        lines: list[str] = []
        for doc_id, source in documents:
            if op_type == "create":
                action: dict[str, Any] = {"create": {"_index": index}}
            else:
                action = {"index": {"_index": index, "_id": doc_id}}
            lines.append(json.dumps(action))
            lines.append(encode_document(source))
        payload = "\n".join(lines) + "\n"

        result = self._request(
            "POST",
            "/_bulk",
            raw_body=payload,
            content_type="application/x-ndjson",
            params={"refresh": "false"},
        )

        indexed = 0
        errors: list[str] = []
        for item in result.get("items", []):
            outcome = item.get("index") or item.get("create") or {}
            if outcome.get("error"):
                if len(errors) < 5:
                    errors.append(json.dumps(outcome["error"])[:300])
            else:
                indexed += 1

        return {
            "indexed": indexed,
            "errors": len(result.get("items", [])) - indexed,
            "error_samples": errors,
            "took_ms": result.get("took"),
        }

    def bulk_append(self, data_stream: str, documents: Sequence[dict[str, Any]]) -> dict[str, Any]:
        """Append documents to a data stream (create op, no explicit ids)."""
        return self.bulk_index(data_stream, [("", document) for document in documents], op_type="create")

    def index_document(self, index: str, doc_id: str, source: dict[str, Any]) -> dict[str, Any]:
        # Serialised here rather than handed to httpx's `json=`, which would
        # raise on datetime values instead of encoding them as ISO-8601.
        return self._request(
            "PUT",
            f"/{index}/_doc/{doc_id}",
            raw_body=encode_document(source),
            params={"refresh": "wait_for"},
        )

    def delete_by_query(self, index: str, query: dict[str, Any]) -> int:
        result = self._request(
            "POST",
            f"/{index}/_delete_by_query",
            json_body={"query": query},
            params={"conflicts": "proceed", "refresh": "true"},
        )
        return int(result.get("deleted", 0))

    # ------------------------------------------------------------------
    # Reads
    # ------------------------------------------------------------------

    def search(self, index: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", f"/{index}/_search", json_body=body, params={"ignore_unavailable": "true"})

    def search_hits(self, index: str, body: dict[str, Any]) -> list[dict[str, Any]]:
        result = self.search(index, body)
        return [hit.get("_source", {}) | {"_id": hit.get("_id")} for hit in result.get("hits", {}).get("hits", [])]

    def count(self, index: str, query: dict[str, Any] | None = None) -> int:
        body = {"query": query} if query else {}
        result = self._request("POST", f"/{index}/_count", json_body=body, params={"ignore_unavailable": "true"})
        return int(result.get("count", 0))

    def terms_aggregation(self, index: str, field: str, size: int = 50, query: dict[str, Any] | None = None) -> dict[str, int]:
        body: dict[str, Any] = {
            "size": 0,
            "aggs": {"grouped": {"terms": {"field": field, "size": size}}},
        }
        if query:
            body["query"] = query

        result = self.search(index, body)
        buckets = result.get("aggregations", {}).get("grouped", {}).get("buckets", [])
        return {str(bucket["key"]): int(bucket["doc_count"]) for bucket in buckets}


def create_client_from_env() -> ElasticClient:
    return ElasticClient(config_from_env())


def chunked(items: Iterable[Any], size: int) -> Iterable[list[Any]]:
    """Split an iterable into lists of at most `size` items for bulk requests."""
    batch: list[Any] = []
    for item in items:
        batch.append(item)
        if len(batch) >= size:
            yield batch
            batch = []
    if batch:
        yield batch

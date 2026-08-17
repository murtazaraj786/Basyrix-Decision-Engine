"""Tests for the Elasticsearch client wrapper and audit logger."""

import json

import pytest

from app.services.elastic_client import (
    ALERTS_INDEX,
    APP_LOGS_DATA_STREAM,
    THREAT_INTEL_INDEX,
    ElasticClient,
    ElasticClientConfig,
    ElasticError,
    chunked,
    config_from_env,
    deterministic_id,
)
from app.services.security_log import SecurityLogger, redact
from app.services.threat_intel import indicator_view_from_document


class RecordingClient(ElasticClient):
    """ElasticClient with the HTTP layer replaced by a recorder."""

    def __init__(self, response=None):
        super().__init__(ElasticClientConfig(base_url="http://elastic.test:9200"))
        self.calls = []
        self._response = response or {}

    def _request(self, method, path, json_body=None, raw_body=None, content_type="application/json", params=None):
        self.calls.append(
            {
                "method": method,
                "path": path,
                "json": json_body,
                "raw": raw_body,
                "content_type": content_type,
                "params": params,
            }
        )
        return self._response


class TestDeterministicId:
    def test_same_inputs_produce_same_id(self):
        assert deterministic_id("url", "https://x.example/a", "PhishTank") == deterministic_id(
            "url", "https://x.example/a", "PhishTank"
        )

    def test_case_and_whitespace_insensitive(self):
        assert deterministic_id("URL", " https://X.example/a ", "phishtank") == deterministic_id(
            "url", "https://x.example/a", "PhishTank"
        )

    def test_different_inputs_differ(self):
        assert deterministic_id("url", "a", "feed") != deterministic_id("url", "b", "feed")

    def test_empty_parts_are_skipped_without_error(self):
        assert deterministic_id("", "value", "") == deterministic_id("value")


class TestChunked:
    def test_splits_evenly(self):
        assert list(chunked(range(6), 2)) == [[0, 1], [2, 3], [4, 5]]

    def test_final_partial_batch_is_returned(self):
        assert list(chunked(range(5), 2)) == [[0, 1], [2, 3], [4]]

    def test_empty_input(self):
        assert list(chunked([], 10)) == []


class TestAuthHeaders:
    def test_api_key_takes_precedence_over_basic(self):
        client = ElasticClient(
            ElasticClientConfig(base_url="http://x", api_key="abc", username="elastic", password="p")
        )
        assert client._headers()["Authorization"] == "ApiKey abc"

    def test_basic_auth_fallback(self):
        client = ElasticClient(ElasticClientConfig(base_url="http://x", username="elastic", password="p"))
        assert client._headers()["Authorization"].startswith("Basic ")

    def test_no_credentials_sends_no_auth_header(self):
        client = ElasticClient(ElasticClientConfig(base_url="http://x", username=None, password=None))
        assert "Authorization" not in client._headers()

    def test_config_from_env(self, monkeypatch):
        monkeypatch.setenv("ELASTIC_URL", "https://elastic.internal:9243/")
        monkeypatch.setenv("ELASTIC_API_KEY", "  key-value  ")
        monkeypatch.setenv("ELASTIC_VERIFY_TLS", "false")

        config = config_from_env()
        assert config.base_url == "https://elastic.internal:9243"
        assert config.api_key == "key-value"
        assert config.verify_tls is False


class TestBulkOperations:
    def test_bulk_index_builds_ndjson_with_ids(self):
        client = RecordingClient({"items": [{"index": {"status": 201}}, {"index": {"status": 200}}]})
        result = client.bulk_index(THREAT_INTEL_INDEX, [("id-1", {"a": 1}), ("id-2", {"a": 2})])

        call = client.calls[0]
        assert call["content_type"] == "application/x-ndjson"
        lines = [json.loads(line) for line in call["raw"].strip().split("\n")]
        assert lines[0] == {"index": {"_index": THREAT_INTEL_INDEX, "_id": "id-1"}}
        assert lines[1] == {"a": 1}
        assert result["indexed"] == 2
        assert result["errors"] == 0

    def test_bulk_append_uses_create_and_omits_ids(self):
        client = RecordingClient({"items": [{"create": {"status": 201}}]})
        client.bulk_append(APP_LOGS_DATA_STREAM, [{"message": "hello"}])

        lines = [json.loads(line) for line in client.calls[0]["raw"].strip().split("\n")]
        # Data streams reject the index action and explicit ids.
        assert lines[0] == {"create": {"_index": APP_LOGS_DATA_STREAM}}
        assert "_id" not in json.dumps(lines[0])

    def test_bulk_index_reports_partial_failures(self):
        client = RecordingClient(
            {
                "items": [
                    {"index": {"status": 201}},
                    {"index": {"error": {"type": "mapper_parsing_exception", "reason": "bad field"}}},
                ]
            }
        )
        result = client.bulk_index(ALERTS_INDEX, [("a", {}), ("b", {})])

        assert result["indexed"] == 1
        assert result["errors"] == 1
        assert "mapper_parsing_exception" in result["error_samples"][0]

    def test_empty_bulk_is_a_no_op(self):
        client = RecordingClient()
        assert client.bulk_index(ALERTS_INDEX, []) == {"indexed": 0, "errors": 0, "error_samples": []}
        assert client.calls == []

    def test_delete_by_query_returns_deleted_count(self):
        client = RecordingClient({"deleted": 17})
        assert client.delete_by_query(THREAT_INTEL_INDEX, {"match_all": {}}) == 17
        assert client.calls[0]["params"]["conflicts"] == "proceed"

    def test_terms_aggregation_flattens_buckets(self):
        client = RecordingClient(
            {"aggregations": {"grouped": {"buckets": [{"key": "OpenPhish", "doc_count": 42}]}}}
        )
        assert client.terms_aggregation(THREAT_INTEL_INDEX, "secops.feed_source") == {"OpenPhish": 42}

    def test_search_hits_include_document_id(self):
        client = RecordingClient({"hits": {"hits": [{"_id": "abc", "_source": {"secops": {"threat_level": "high"}}}]}})
        hits = client.search_hits(THREAT_INTEL_INDEX, {})
        assert hits[0]["_id"] == "abc"
        assert hits[0]["secops"]["threat_level"] == "high"

    def test_ensure_index_swallows_race_on_already_exists(self, monkeypatch):
        client = RecordingClient()
        monkeypatch.setattr(client, "index_exists", lambda index: False)

        def raise_exists(*args, **kwargs):
            raise ElasticError("resource_already_exists_exception")

        monkeypatch.setattr(client, "_request", raise_exists)
        assert client.ensure_index("secops-alerts") is False

    def test_ensure_index_propagates_other_errors(self, monkeypatch):
        client = RecordingClient()
        monkeypatch.setattr(client, "index_exists", lambda index: False)

        def raise_other(*args, **kwargs):
            raise ElasticError("cluster_block_exception")

        monkeypatch.setattr(client, "_request", raise_other)
        with pytest.raises(ElasticError, match="cluster_block_exception"):
            client.ensure_index("secops-alerts")


class TestIndicatorProjection:
    def test_ecs_document_projects_to_flat_indicator(self):
        document = {
            "_id": "doc-1",
            "threat": {
                "indicator": {
                    "type": "url",
                    "url": {"full": "https://phish.example/login"},
                    "confidence": "High",
                    "provider": "PhishTank",
                    "first_seen": "2026-08-16T09:00:00Z",
                    "last_seen": "2026-08-16T09:30:00Z",
                }
            },
            "secops": {
                "indicator_id": "abc123",
                "indicator_value": "https://phish.example/login",
                "threat_level": "high",
                "feed_source": "PhishTank",
                "region": "Global",
            },
            "event": {"ingested": "2026-08-16T09:31:00Z"},
        }

        view = indicator_view_from_document(document)
        assert view["id"] == "abc123"
        assert view["value"] == "https://phish.example/login"
        assert view["indicator_type"] == "url"
        assert view["threat_level"] == "high"
        assert view["confidence"] == 0.9
        assert view["source"] == "Elastic"
        assert view["feed_source"] == "PhishTank"

    def test_value_falls_back_to_ecs_fields(self):
        view = indicator_view_from_document(
            {"threat": {"indicator": {"type": "ipv4-addr", "ip": "203.0.113.5"}}, "secops": {}}
        )
        assert view["value"] == "203.0.113.5"

    def test_confidence_defaults_when_missing(self):
        view = indicator_view_from_document({"threat": {"indicator": {"type": "file"}}, "secops": {}})
        assert view["confidence"] == 0.6


class TestSecurityLog:
    def test_redact_masks_credential_shaped_text(self):
        assert redact("client_secret=abcdef") == "[redacted]"
        assert redact("Authorization header missing") == "[redacted]"
        assert redact("connection refused") == "connection refused"

    def test_redact_truncates_long_values(self):
        assert len(redact("x" * 5000)) == 2000

    def test_log_builds_ecs_event(self, monkeypatch):
        monkeypatch.setenv("SECOPS_SECURITY_LOG_TO_ELASTIC", "false")
        monkeypatch.setenv("SECOPS_SECURITY_LOG_TO_STDOUT", "false")

        logger = SecurityLogger()
        event = logger.log(
            "auth.ingest_key_rejected",
            category="authentication",
            outcome="failure",
            severity="medium",
            source_ip="203.0.113.7",
            http_status=401,
        )

        assert event["event"]["action"] == "auth.ingest_key_rejected"
        assert event["event"]["category"] == ["authentication"]
        assert event["event"]["outcome"] == "failure"
        assert event["log"]["level"] == "warning"
        assert event["source"]["ip"] == "203.0.113.7"
        assert event["service"]["name"] == "basyrix-secops-elastic"

    def test_details_are_redacted_by_field_name(self, monkeypatch):
        monkeypatch.setenv("SECOPS_SECURITY_LOG_TO_ELASTIC", "false")
        monkeypatch.setenv("SECOPS_SECURITY_LOG_TO_STDOUT", "false")

        # The value here deliberately looks like ordinary text, so this only
        # passes if redaction keys off the field NAME. An earlier version
        # checked the value alone and leaked credentials passed this way.
        event = SecurityLogger().log(
            "test.event",
            extra={"api_key": "AKIAIOSFODNN7EXAMPLE", "client_secret": "abc123", "count": 3},
        )
        assert event["secops"]["details"]["api_key"] == "[redacted]"
        assert event["secops"]["details"]["client_secret"] == "[redacted]"
        assert event["secops"]["details"]["count"] == "3"

    def test_details_are_redacted_by_value_content(self, monkeypatch):
        monkeypatch.setenv("SECOPS_SECURITY_LOG_TO_ELASTIC", "false")
        monkeypatch.setenv("SECOPS_SECURITY_LOG_TO_STDOUT", "false")

        event = SecurityLogger().log("test.event", extra={"detail": "Authorization header rejected"})
        assert event["secops"]["details"]["detail"] == "[redacted]"

    def test_queue_drops_rather_than_blocking_when_full(self, monkeypatch):
        monkeypatch.setenv("SECOPS_SECURITY_LOG_TO_ELASTIC", "true")
        monkeypatch.setenv("SECOPS_SECURITY_LOG_TO_STDOUT", "false")

        logger = SecurityLogger()
        # Fill the queue without starting the worker that would drain it.
        logger._queue.maxsize = 2
        for index in range(5):
            logger.log(f"test.event.{index}")

        stats = logger.stats()
        assert stats["queued"] == 2
        assert stats["dropped"] == 3

    def test_high_severity_failure_logs_at_error_level(self, monkeypatch):
        monkeypatch.setenv("SECOPS_SECURITY_LOG_TO_ELASTIC", "false")
        monkeypatch.setenv("SECOPS_SECURITY_LOG_TO_STDOUT", "false")

        event = SecurityLogger().log("connector.sync", outcome="failure", severity="critical")
        assert event["log"]["level"] == "error"

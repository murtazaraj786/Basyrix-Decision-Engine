"""Smoke tests for the SecOps Elastic HTTP surface.

These catch wiring mistakes - a router that fails to import, or a schema that
no longer matches its route.
"""

import pytest
from fastapi.testclient import TestClient

from app.main import app


@pytest.fixture(scope="module")
def client() -> TestClient:
    # The context manager runs startup/shutdown, which is where the audit
    # logger and threat intel scheduler are wired in.
    with TestClient(app) as test_client:
        yield test_client


class TestCoreRoutes:
    def test_health(self, client):
        response = client.get("/health")
        assert response.status_code == 200
        assert response.json()["service"] == "basyrix-secops-elastic"

    def test_version(self, client):
        assert client.get("/version").status_code == 200


class TestRouteRegistration:
    @pytest.fixture(scope="class")
    def paths(self, client) -> set[str]:
        return set(client.get("/openapi.json").json()["paths"].keys())

    @pytest.mark.parametrize(
        "path",
        [
            "/integrations/elastic/status",
            "/integrations/elastic/bootstrap",
            "/integrations/threat-intel/feeds",
            "/integrations/threat-intel/sync",
            "/integrations/threat-intel/seed-curated",
            "/integrations/threat-intel/expire",
            "/integrations/threat-intel/status",
            "/threat-intel/indicators",
            "/threat-intel/source-counts",
            "/security-log/status",
            "/connectors",
            "/connectors/{name}/status",
            "/connectors/{name}/sync",
            "/connectors/sentinel/query",
            "/connectors/defender/hunt",
            "/connectors/cloudflare/sync-logs",
            "/alerts",
            "/indicators",
        ],
    )
    def test_routes_are_registered(self, paths, path):
        assert path in paths

    def test_soc_monitor_routes_are_not_here(self, paths):
        """SOC Monitor is a separate product; its workbench surface must not
        leak into the Basyrix SecOps service."""
        for path in paths:
            assert "sandbox" not in path
            assert "/ingest/torq" not in path
            assert "/dashboard/" not in path


class TestConnectorEndpoints:
    def test_connector_list_reports_unconfigured_without_crashing(self, client):
        response = client.get("/connectors")
        assert response.status_code == 200

        names = {entry["name"] for entry in response.json()}
        assert {"sentinel", "defender", "cloudflare"} <= names

    def test_unknown_connector_returns_404(self, client):
        assert client.get("/connectors/splunk/status").status_code == 404

    def test_sync_on_unconfigured_connector_returns_400(self, client, monkeypatch):
        for variable in ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET",
                         "SENTINEL_TENANT_ID", "SENTINEL_CLIENT_ID", "SENTINEL_CLIENT_SECRET"):
            monkeypatch.delenv(variable, raising=False)

        assert client.post("/connectors/sentinel/sync").status_code == 400

    def test_threat_intel_feed_catalogue_lists_without_elastic(self, client):
        response = client.get("/integrations/threat-intel/feeds")
        assert response.status_code == 200

        feeds = response.json()
        assert len(feeds) > 10
        assert any(feed["name"] == "PhishTank" for feed in feeds)

    def test_indicators_degrade_to_empty_without_elastic(self, client):
        response = client.get("/indicators")
        assert response.status_code == 200
        assert response.json() == []

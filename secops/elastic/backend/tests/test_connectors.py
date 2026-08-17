"""Tests for the SIEM/SOAR connector normalisation layer."""

from datetime import datetime, timezone

import pytest

from app.connectors import available_connectors, get_connector
from app.connectors.base import (
    ConnectorError,
    NormalisedAlert,
    normalise_severity,
    normalise_status,
    parse_datetime,
    severity_to_risk_score,
)
from app.connectors.cloudflare import CloudflareConnector
from app.connectors.defender import DefenderConnector, _collect_observables
from app.connectors.microsoft_auth import AzureCredentials
from app.connectors.sentinel import SentinelConnector, _rows_as_dicts


class TestNormalisation:
    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("High", "high"),
            ("HIGH", "high"),
            ("informational", "informational"),
            ("Info", "informational"),
            ("unknown", "informational"),
            ("Medium", "medium"),
            ("moderate", "medium"),
            ("Critical", "critical"),
            (None, "medium"),
            ("something-new", "medium"),
        ],
    )
    def test_severity_aliases(self, raw, expected):
        assert normalise_severity(raw) == expected

    @pytest.mark.parametrize(
        "raw,expected",
        [
            ("New", "new"),
            ("InProgress", "active"),
            ("in_progress", "active"),
            ("Resolved", "resolved"),
            ("FalsePositive", "false_positive"),
            (None, "new"),
        ],
    )
    def test_status_aliases(self, raw, expected):
        assert normalise_status(raw) == expected

    def test_risk_score_increases_with_severity(self):
        scores = [severity_to_risk_score(level) for level in ("informational", "low", "medium", "high", "critical")]
        assert scores == sorted(scores)

    @pytest.mark.parametrize(
        "raw",
        [
            "2026-08-16T09:14:22Z",
            "2026-08-16T09:14:22+00:00",
            "2026-08-16T09:14:22.1234567Z",  # Graph returns 7 fractional digits
            "2026-08-16T09:14:22.123Z",
        ],
    )
    def test_parse_datetime_variants(self, raw):
        parsed = parse_datetime(raw)
        assert parsed is not None
        assert parsed.tzinfo is not None
        assert parsed.year == 2026 and parsed.hour == 9

    def test_parse_datetime_rejects_junk(self):
        assert parse_datetime("not a date") is None
        assert parse_datetime(None) is None
        assert parse_datetime("") is None


class TestNormalisedAlertDocument:
    def make_alert(self, **overrides) -> NormalisedAlert:
        defaults = dict(
            alert_id="INC-1024",
            source_system="sentinel",
            title="Suspicious sign-in",
            severity="High",
            status="Active",
            description="Impossible travel detected",
            customer_id="customer-a",
            created_at=datetime(2026, 8, 16, 9, 0, tzinfo=timezone.utc),
            source_ips=["203.0.113.10"],
            host_names=["WKS-001"],
            user_names=["a.patel@example.test"],
            file_hashes=["e" * 64],
            urls=["https://phish.example/login"],
        )
        defaults.update(overrides)
        return NormalisedAlert(**defaults)

    def test_document_id_is_stable_and_source_scoped(self):
        first = self.make_alert().document_id()
        second = self.make_alert().document_id()
        other_source = self.make_alert(source_system="defender").document_id()

        assert first == second
        assert first != other_source

    def test_ecs_document_core_fields(self):
        document = self.make_alert().ecs_document()

        assert document["event"]["kind"] == "alert"
        assert document["event"]["id"] == "INC-1024"
        assert document["secops"]["severity"] == "high"
        assert document["secops"]["status"] == "active"
        assert document["secops"]["customer_id"] == "customer-a"
        assert document["host"]["name"] == "WKS-001"
        assert document["user"]["name"] == "a.patel@example.test"
        assert document["source"]["ip"] == "203.0.113.10"
        assert "source:sentinel" in document["tags"]

    def test_observables_are_collected_into_linked_iocs(self):
        document = self.make_alert().ecs_document()
        linked = document["secops"]["linked_iocs"]
        assert "203.0.113.10" in linked
        assert "https://phish.example/login" in linked
        assert "e" * 64 in linked

    def test_empty_fields_are_dropped(self):
        document = NormalisedAlert(alert_id="A1", source_system="test", title="t").ecs_document()
        assert "assigned_to" not in document["secops"]
        assert "closed_at" not in document["secops"]

    def test_raw_payload_can_be_excluded(self):
        alert = self.make_alert(raw={"secret_ish": "value"})
        assert "raw" in alert.ecs_document(include_raw=True)["secops"]
        assert "raw" not in alert.ecs_document(include_raw=False)["secops"]


class TestSentinelConnector:
    def make_connector(self) -> SentinelConnector:
        return SentinelConnector(
            credentials=AzureCredentials(tenant_id="t", client_id="c", client_secret="s"),
            subscription_id="sub",
            resource_group="rg",
            workspace_name="ws",
            workspace_id="00000000-0000-0000-0000-000000000000",
            customer_id="customer-a",
        )

    def test_is_configured_requires_workspace_details(self):
        assert self.make_connector().is_configured()

        incomplete = SentinelConnector(
            credentials=AzureCredentials(tenant_id="", client_id="", client_secret=""),
            subscription_id="",
            resource_group="",
            workspace_name="",
        )
        assert not incomplete.is_configured()

    def test_normalise_incident(self):
        incident = {
            "id": "/subscriptions/sub/.../incidents/abc",
            "name": "abc",
            "properties": {
                "title": "Multiple failed sign-ins",
                "description": "Brute force pattern",
                "severity": "High",
                "status": "Active",
                "incidentNumber": 4212,
                "createdTimeUtc": "2026-08-16T09:00:00Z",
                "lastModifiedTimeUtc": "2026-08-16T09:30:00Z",
                "firstActivityTimeUtc": "2026-08-16T08:55:00Z",
                "incidentUrl": "https://portal.azure.com/#asset/incident/abc",
                "owner": {"assignedTo": "secops.analyst@example.test"},
                "classification": "TruePositive",
                "labels": [{"labelName": "brute-force"}],
                "relatedAnalyticRuleIds": ["/rules/rule-1"],
                "additionalData": {
                    "alertsCount": 7,
                    "tactics": ["CredentialAccess"],
                    "techniques": ["T1110"],
                },
            },
        }

        alert = self.make_connector()._normalise_incident(incident)

        assert alert.alert_id == "4212"
        assert alert.incident_number == 4212
        assert alert.severity == "High"
        assert alert.assigned_to == "secops.analyst@example.test"
        assert alert.alert_count == 7
        assert alert.mitre_techniques == ["T1110"]
        assert alert.tags == ["brute-force"]
        assert alert.customer_id == "customer-a"

        document = alert.ecs_document()
        assert document["secops"]["severity"] == "high"
        assert document["secops"]["workspace"] == "ws"

    def test_normalise_incident_tolerates_sparse_payload(self):
        alert = self.make_connector()._normalise_incident({"name": "xyz", "properties": {}})
        assert alert.alert_id == "xyz"
        assert alert.title == "Sentinel incident"
        assert alert.incident_number is None

    def test_run_kql_requires_workspace_guid(self):
        connector = SentinelConnector(
            credentials=AzureCredentials(tenant_id="t", client_id="c", client_secret="s"),
            subscription_id="sub",
            resource_group="rg",
            workspace_name="ws",
            workspace_id=None,
        )
        with pytest.raises(ConnectorError, match="SENTINEL_WORKSPACE_ID"):
            connector.run_kql("SecurityEvent | take 1")

    def test_log_analytics_rows_are_flattened(self):
        payload = {
            "tables": [
                {
                    "name": "PrimaryResult",
                    "columns": [{"name": "TimeGenerated"}, {"name": "Account"}],
                    "rows": [["2026-08-16T09:00:00Z", "acme\\svc"]],
                }
            ]
        }
        assert _rows_as_dicts(payload) == [{"TimeGenerated": "2026-08-16T09:00:00Z", "Account": "acme\\svc"}]

    def test_log_analytics_empty_response(self):
        assert _rows_as_dicts({}) == []


class TestDefenderConnector:
    def make_connector(self) -> DefenderConnector:
        return DefenderConnector(
            credentials=AzureCredentials(tenant_id="t", client_id="c", client_secret="s"),
            customer_id="customer-a",
        )

    def test_evidence_extraction_by_odata_type(self):
        alerts = [
            {
                "evidence": [
                    {"@odata.type": "#microsoft.graph.security.deviceEvidence", "deviceDnsName": "wks-01"},
                    {"@odata.type": "#microsoft.graph.security.ipEvidence", "ipAddress": "203.0.113.44"},
                    {
                        "@odata.type": "#microsoft.graph.security.fileEvidence",
                        "fileDetails": {"sha256": "f" * 64, "fileName": "dropper.exe"},
                    },
                    {"@odata.type": "#microsoft.graph.security.urlEvidence", "url": "https://bad.example/x"},
                    {
                        "@odata.type": "#microsoft.graph.security.userEvidence",
                        "userAccount": {"userPrincipalName": "j.smith@example.test"},
                    },
                    {"@odata.type": "#microsoft.graph.security.unknownEvidence", "junk": True},
                ]
            }
        ]

        observables = _collect_observables(alerts)
        assert observables["hosts"] == ["wks-01"]
        assert observables["ips"] == ["203.0.113.44"]
        assert observables["hashes"] == ["f" * 64]
        assert observables["urls"] == ["https://bad.example/x"]
        assert observables["users"] == ["j.smith@example.test"]
        assert len(observables["entities"]) == 5

    def test_collect_observables_handles_empty_input(self):
        observables = _collect_observables([])
        assert observables["hosts"] == []
        assert observables["entities"] == []

    def test_normalise_incident_rolls_up_alerts(self):
        incident = {
            "id": "inc-99",
            "displayName": "Ransomware activity",
            "severity": "high",
            "status": "active",
            "createdDateTime": "2026-08-16T09:00:00Z",
            "lastUpdateDateTime": "2026-08-16T09:45:00.1234567Z",
            "incidentWebUrl": "https://security.microsoft.com/incidents/99",
            "assignedTo": "secops.lead@example.test",
            "classification": "truePositive",
            "determination": "malware",
            "tags": ["ransomware"],
            "alerts": [
                {
                    "id": "alert-1",
                    "mitreTechniques": ["T1486"],
                    "category": "Impact",
                    "detectionSource": "microsoftDefenderForEndpoint",
                    "evidence": [
                        {"@odata.type": "#microsoft.graph.security.deviceEvidence", "deviceDnsName": "srv-fs-01"}
                    ],
                }
            ],
        }

        alert = self.make_connector()._normalise_incident(incident)

        assert alert.alert_id == "inc-99"
        assert alert.alert_count == 1
        assert alert.host_names == ["srv-fs-01"]
        assert alert.mitre_techniques == ["T1486"]
        assert "ransomware" in alert.tags
        assert "microsoftDefenderForEndpoint" in alert.tags
        assert alert.updated_at is not None

    def test_normalise_alert_v2(self):
        alert = self.make_connector()._normalise_alert(
            {
                "id": "da-1",
                "title": "Suspicious PowerShell",
                "severity": "medium",
                "status": "new",
                "detectorId": "detector-7",
                "createdDateTime": "2026-08-16T09:00:00Z",
                "serviceSource": "microsoftDefenderForEndpoint",
                "mitreTechniques": ["T1059.001"],
                "category": "Execution",
                "evidence": [],
            }
        )
        assert alert.alert_id == "da-1"
        assert alert.rule_id == "detector-7"
        assert alert.mitre_tactics == ["Execution"]


class TestCloudflareConnector:
    def make_connector(self) -> CloudflareConnector:
        return CloudflareConnector(
            api_token="token",
            account_id="acct-1",
            zone_ids=["zone-1"],
            customer_id="customer-a",
        )

    def test_is_configured_requires_zone_or_account(self):
        assert self.make_connector().is_configured()
        assert not CloudflareConnector(api_token="", account_id="a", zone_ids=["z"]).is_configured()
        assert not CloudflareConnector(api_token="t", account_id=None, zone_ids=[]).is_configured()

    def test_firewall_event_document(self):
        event = {
            "action": "block",
            "clientIP": "203.0.113.90",
            "clientAsn": 64512,
            "clientCountryName": "Netherlands",
            "clientRequestHTTPHost": "app.example.test",
            "clientRequestPath": "/wp-login.php",
            "clientRequestQuery": "?a=1",
            "clientRequestScheme": "https",
            "clientRequestHTTPMethodName": "POST",
            "datetime": "2026-08-16T09:00:00Z",
            "edgeResponseStatus": 403,
            "rayName": "8f0c1",
            "ruleId": "waf-rule-1",
            "source": "waf",
            "_zone_id": "zone-1",
        }

        document = self.make_connector().firewall_event_document(event)

        assert document["event"]["type"] == ["denied"]
        assert document["event"]["outcome"] == "failure"
        assert document["source"]["ip"] == "203.0.113.90"
        assert document["url"]["full"] == "https://app.example.test/wp-login.php?a=1"
        assert document["cloudflare"]["zone_id"] == "zone-1"
        assert document["organization"]["id"] == "customer-a"

    def test_allowed_action_is_not_marked_as_denied(self):
        document = self.make_connector().firewall_event_document(
            {"action": "log", "datetime": "2026-08-16T09:00:00Z", "clientIP": "203.0.113.1"}
        )
        assert document["event"]["type"] == ["allowed"]
        assert document["event"]["outcome"] == "success"

    def test_audit_log_document(self):
        entry = {
            "id": "audit-1",
            "when": "2026-08-16T09:00:00Z",
            "actor": {"email": "admin@example.test", "id": "user-1", "ip": "198.51.100.5", "type": "user"},
            "action": {"type": "firewall_rule_update", "result": True},
            "resource": {"type": "firewall.rule", "id": "rule-9"},
            "interface": "API",
        }

        document = self.make_connector().audit_log_document(entry)

        assert document["event"]["category"] == ["configuration"]
        assert document["event"]["action"] == "firewall_rule_update"
        assert document["event"]["outcome"] == "success"
        assert document["user"]["email"] == "admin@example.test"
        assert document["source"]["ip"] == "198.51.100.5"

    def test_fetch_alerts_only_promotes_blocking_actions(self, monkeypatch):
        connector = self.make_connector()
        monkeypatch.setattr(
            connector,
            "fetch_firewall_events",
            lambda since=None, limit=200: [
                {"action": "block", "rayName": "r1", "datetime": "2026-08-16T09:00:00Z", "clientIP": "203.0.113.1"},
                {"action": "log", "rayName": "r2", "datetime": "2026-08-16T09:00:00Z", "clientIP": "203.0.113.2"},
                {"action": "managed_challenge", "rayName": "r3", "datetime": "2026-08-16T09:00:00Z", "clientIP": "203.0.113.3"},
            ],
        )

        alerts = connector.fetch_alerts()
        assert [alert.alert_id for alert in alerts] == ["r1", "r3"]
        assert alerts[0].severity == "high"
        assert alerts[1].severity == "medium"

    def test_no_zones_returns_no_events(self):
        connector = CloudflareConnector(api_token="t", account_id="acct", zone_ids=[])
        assert connector.fetch_firewall_events() == []


class TestConnectorRegistry:
    def test_available_connectors(self):
        assert available_connectors() == ["sentinel", "defender", "cloudflare"]

    @pytest.mark.parametrize("name", ["sentinel", "defender", "cloudflare", "cf", "defender-xdr"])
    def test_get_connector_resolves_aliases(self, name):
        assert get_connector(name) is not None

    def test_unknown_connector_raises(self):
        with pytest.raises(ConnectorError, match="Unknown connector"):
            get_connector("splunk")

    def test_unconfigured_connector_refuses_to_sync(self, monkeypatch):
        for variable in ("AZURE_TENANT_ID", "AZURE_CLIENT_ID", "AZURE_CLIENT_SECRET"):
            monkeypatch.delenv(variable, raising=False)
            monkeypatch.delenv(f"DEFENDER_{variable.split('_', 1)[1]}", raising=False)

        connector = DefenderConnector.from_env()
        assert not connector.is_configured()
        with pytest.raises(ConnectorError, match="not configured"):
            connector.sync_to_elastic(elastic=None)

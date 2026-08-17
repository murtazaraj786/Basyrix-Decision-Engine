"""SIEM, XDR, and security platform connectors for Basyrix SecOps.

Every connector normalises upstream alerts into the same ECS-aligned shape and
writes them into the `secops-alerts` index in Elastic, so the analyst workbench,
Kibana dashboards, and detection rules see one consistent alert model no matter
which platform raised the original alert.

Implemented:
    sentinel   - Microsoft Sentinel incidents and Log Analytics KQL
    defender   - Microsoft Defender XDR incidents, alerts, advanced hunting
    cloudflare - Cloudflare WAF/firewall events and Zero Trust Gateway logs

See docs/connectors.md for the roadmap covering Splunk, QRadar, Chronicle,
CrowdStrike, XSOAR, Tines, and Swimlane.
"""

from app.connectors.base import (
    BaseConnector,
    ConnectorError,
    ConnectorStatusInfo,
    NormalisedAlert,
    normalise_severity,
)

__all__ = [
    "BaseConnector",
    "ConnectorError",
    "ConnectorStatusInfo",
    "NormalisedAlert",
    "normalise_severity",
    "get_connector",
    "available_connectors",
]


def available_connectors() -> list[str]:
    return ["sentinel", "defender", "cloudflare"]


def get_connector(name: str) -> BaseConnector:
    """Resolve a connector by name.

    Imports are deferred so that a misconfigured or unused connector never
    prevents the backend from starting.
    """
    key = name.strip().lower()

    if key == "sentinel":
        from app.connectors.sentinel import SentinelConnector

        return SentinelConnector.from_env()
    if key in {"defender", "defender-xdr", "mdatp"}:
        from app.connectors.defender import DefenderConnector

        return DefenderConnector.from_env()
    if key in {"cloudflare", "cf"}:
        from app.connectors.cloudflare import CloudflareConnector

        return CloudflareConnector.from_env()

    raise ConnectorError(f"Unknown connector '{name}'. Available: {', '.join(available_connectors())}")

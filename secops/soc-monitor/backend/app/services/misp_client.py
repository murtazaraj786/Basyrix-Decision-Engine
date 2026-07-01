from __future__ import annotations

from dataclasses import dataclass

import httpx


@dataclass
class MispClientConfig:
    base_url: str
    api_key: str | None = None
    verify_tls: bool = False
    timeout_seconds: float = 20.0


class MispClient:
    def __init__(self, config: MispClientConfig) -> None:
        self._config = config

    def _headers(self, api_key_override: str | None = None) -> dict[str, str]:
        api_key = api_key_override or self._config.api_key
        if not api_key:
            raise ValueError("MISP API key is required")
        return {
            "Authorization": api_key,
            "Accept": "application/json",
            "Content-Type": "application/json",
        }

    def rest_search_attributes(self, limit: int = 200, api_key_override: str | None = None) -> list[dict]:
        payload = {
            "returnFormat": "json",
            "to_ids": 1,
            "page": 1,
            "limit": limit,
            "order": "timestamp desc",
        }
        with httpx.Client(timeout=self._config.timeout_seconds, verify=self._config.verify_tls) as client:
            response = client.post(
                f"{self._config.base_url}/attributes/restSearch",
                headers=self._headers(api_key_override),
                json=payload,
            )
            response.raise_for_status()

        data = response.json()
        response_data = data.get("response", {})
        if isinstance(response_data, dict):
            attributes = response_data.get("Attribute", [])
            return attributes if isinstance(attributes, list) else []
        if isinstance(response_data, list):
            return response_data
        return []

    def create_event(self, info: str, api_key_override: str | None = None) -> str:
        payload = {
            "Event": {
                "info": info,
                "threat_level_id": "1",
                "analysis": "2",
                "distribution": "0",
            }
        }
        with httpx.Client(timeout=self._config.timeout_seconds, verify=self._config.verify_tls) as client:
            response = client.post(
                f"{self._config.base_url}/events/add",
                headers=self._headers(api_key_override),
                json=payload,
            )
            response.raise_for_status()

        data = response.json()
        event_id = data.get("Event", {}).get("id")
        if not event_id:
            raise ValueError("MISP event creation did not return an event id")
        return str(event_id)

    def add_attribute(self, event_id: str, attribute: dict, api_key_override: str | None = None) -> str:
        payload = {"Attribute": attribute}
        with httpx.Client(timeout=self._config.timeout_seconds, verify=self._config.verify_tls) as client:
            response = client.post(
                f"{self._config.base_url}/attributes/add/{event_id}",
                headers=self._headers(api_key_override),
                json=payload,
            )
            response.raise_for_status()

        data = response.json()
        attribute_id = data.get("Attribute", {}).get("id")
        if not attribute_id:
            raise ValueError("MISP attribute creation did not return an attribute id")
        return str(attribute_id)

    def seed_curated_iocs(self, api_key_override: str | None = None) -> dict[str, str | int]:
        curated_iocs = [
            {
                "type": "ip-dst",
                "category": "Network activity",
                "to_ids": True,
                "value": "104.21.58.36",
                "comment": "phishing infra region=US threat=high",
            },
            {
                "type": "domain",
                "category": "Network activity",
                "to_ids": True,
                "value": "update-security-check[.]com",
                "comment": "credential harvesting region=EU threat=critical",
            },
            {
                "type": "url",
                "category": "Network activity",
                "to_ids": True,
                "value": "https://cdn-sync-office365[.]com/login/verify",
                "comment": "fake SaaS login lure region=EU threat=high",
            },
            {
                "type": "sha256",
                "category": "Payload delivery",
                "to_ids": True,
                "value": "d2d2d0c0dcbf356f6f3d83b6b9bb58a4f04b140f64e56819794b2074fa3437ea",
                "comment": "loader family sample region=APAC threat=critical",
            },
            {
                "type": "email-src",
                "category": "Payload delivery",
                "to_ids": True,
                "value": "alerts@ms-security-center[.]com",
                "comment": "business email compromise lure region=US threat=high",
            },
        ]

        event_id = self.create_event("SOC Monitor Curated Threat IOC Feed", api_key_override=api_key_override)
        created = 0
        for ioc in curated_iocs:
            self.add_attribute(event_id, ioc, api_key_override=api_key_override)
            created += 1

        return {"event_id": event_id, "created": created}
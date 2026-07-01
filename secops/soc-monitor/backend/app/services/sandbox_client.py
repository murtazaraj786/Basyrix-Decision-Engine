from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import httpx


@dataclass
class SandboxClientConfig:
    base_url: str
    api_key: str | None = None
    verify_tls: bool = True
    timeout_seconds: float = 20.0


class SandboxClient:
    def __init__(self, config: SandboxClientConfig) -> None:
        self._config = config

    def _headers(self) -> dict[str, str]:
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
        }
        if self._config.api_key:
            headers["x-api-key"] = self._config.api_key
        return headers

    def _request(self, method: str, path: str, payload: dict[str, Any] | None = None) -> Any:
        with httpx.Client(timeout=self._config.timeout_seconds, verify=self._config.verify_tls) as client:
            response = client.request(
                method=method,
                url=f"{self._config.base_url}{path}",
                headers=self._headers(),
                json=payload,
            )
            response.raise_for_status()

        if not response.content:
            return {}

        data = response.json()
        if isinstance(data, dict):
            return data
        return {"data": data}

    def _request_form(self, method: str, path: str, form_payload: dict[str, Any]) -> Any:
        headers = {"Accept": "application/json"}
        if self._config.api_key:
            headers["x-api-key"] = self._config.api_key

        with httpx.Client(timeout=self._config.timeout_seconds, verify=self._config.verify_tls) as client:
            response = client.request(
                method=method,
                url=f"{self._config.base_url}{path}",
                headers=headers,
                data=form_payload,
            )
            response.raise_for_status()

        if not response.content:
            return {}

        data = response.json()
        if isinstance(data, dict):
            return data
        return {"data": data}

    def _request_with_fallback(
        self,
        method: str,
        primary_path: str,
        fallback_path: str,
        payload: dict[str, Any] | None = None,
    ) -> tuple[Any, str]:
        try:
            return self._request(method, primary_path, payload=payload), "sandbox"
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise
        except httpx.RequestError:
            raise

        return self._request(method, fallback_path, payload=payload), "triage"

    def status(self) -> dict[str, Any]:
        # 1. Custom sandbox API
        try:
            data = self._request("GET", "/sandbox/status")
            return {**data, "mode": "sandbox"}
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise
        except httpx.RequestError:
            pass

        # 2. CAPE / Cuckoo v2 API
        try:
            data = self._request("GET", "/apiv2/cuckoo/status/")
            cape_data = data.get("data") or data
            return {
                "healthy": True,
                "detail": f"CAPE {cape_data.get('version', 'sandbox')} connected",
                "mode": "cape",
            }
        except (httpx.HTTPStatusError, httpx.RequestError):
            pass

        # 3. Generic triage/local webapp health endpoint
        data = self._request("GET", "/api/health")
        return {
            "healthy": True,
            "detail": str(data.get("service") or "soc-triage-webapp"),
            "mode": "triage",
        }

    def jobs(self) -> dict[str, Any]:
        # 1. Custom sandbox API
        try:
            data = self._request("GET", "/sandbox/jobs")
            return {**data, "mode": "sandbox"}
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise
        except httpx.RequestError:
            pass

        # 2. CAPE / Cuckoo v2 API
        try:
            data = self._request("GET", "/apiv2/tasks/list/")
            items = data.get("data") or data if not isinstance(data, list) else data
            if isinstance(items, dict):
                items = items.get("tasks") or []
            return {"jobs": items, "mode": "cape"}
        except (httpx.HTTPStatusError, httpx.RequestError):
            pass

        # 3. Generic triage webapp
        data = self._request("GET", "/api/submissions")
        if isinstance(data, list):
            items = data
        else:
            items = data.get("items") or data.get("submissions") or data.get("data") or []
        return {"jobs": items, "mode": "triage"}

    def job(self, job_id: str) -> dict[str, Any]:
        data, mode = self._request_with_fallback("GET", f"/sandbox/jobs/{job_id}", f"/api/submissions/{job_id}")
        if mode == "triage":
            return {"job": data, "mode": mode}
        return {**data, "mode": mode}

    def submit_url(self, payload: dict[str, Any]) -> dict[str, Any]:
        try:
            data = self._request("POST", "/sandbox/submit-url", payload=payload)
            return {**data, "mode": "sandbox"}
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise

        url = str(payload.get("url") or "unknown-url")

        # CAPE / Cuckoo v2 URL submission endpoint
        try:
            data = self._request_form("POST", "/apiv2/tasks/create/url/", {"url": url})
            data_block = data.get("data") if isinstance(data, dict) else None
            task_ids = data_block.get("task_ids") if isinstance(data_block, dict) else None
            task_id = None
            if isinstance(task_ids, list) and task_ids:
                task_id = task_ids[0]
            elif isinstance(data_block, dict):
                task_id = data_block.get("task_id")
            elif isinstance(data, dict):
                task_id = data.get("task_id")

            return {
                "job": {
                    "sandbox_job_id": str(task_id or "unknown"),
                    "job_id": str(task_id or "unknown"),
                    "id": task_id,
                    "status": "queued",
                    "url": url,
                    "sampleName": url,
                    "customer_id": payload.get("customer_id"),
                    "submitted_by": payload.get("submitted_by"),
                    "environment_profile": payload.get("environment_profile"),
                    "network_profile": payload.get("network_profile"),
                },
                "message": "Sandbox submission accepted",
                "mode": "cape",
            }
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise

        triage_payload = {
            "sampleName": url,
            "source": "soc-monitor",
            "sha256": "",
            "notes": (
                f"customer_id={payload.get('customer_id', 'unknown')} "
                f"submitted_by={payload.get('submitted_by', 'analyst')} "
                f"source_alert_id={payload.get('source_alert_id', '')}"
            ).strip(),
        }
        data = self._request("POST", "/api/submissions", payload=triage_payload)
        return {"job": data, "message": "Sandbox submission accepted", "mode": "triage"}

    def submit_file(self, file_bytes: bytes, filename: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Submit a file for sandbox analysis with multi-provider fallback."""
        # 1. Custom sandbox API
        try:
            with httpx.Client(timeout=self._config.timeout_seconds, verify=self._config.verify_tls) as client:
                files = {"file": (filename, file_bytes, "application/octet-stream")}
                form_data = {
                    "customer_id": payload.get("customer_id", "unknown"),
                    "submitted_by": payload.get("submitted_by", "analyst"),
                    "source_case_id": payload.get("source_case_id", ""),
                    "source_alert_id": payload.get("source_alert_id", ""),
                    "environment_profile": payload.get("environment_profile", ""),
                    "network_profile": payload.get("network_profile", ""),
                }
                headers = {"Accept": "application/json"}
                if self._config.api_key:
                    headers["x-api-key"] = self._config.api_key
                
                response = client.request(
                    method="POST",
                    url=f"{self._config.base_url}/sandbox/submit-file",
                    headers=headers,
                    files=files,
                    data=form_data,
                )
                response.raise_for_status()
            
            data = response.json() if response.content else {}
            return {**data, "mode": "sandbox"}
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise

        # 2. CAPE / Cuckoo v2 file submission endpoint
        try:
            with httpx.Client(timeout=self._config.timeout_seconds, verify=self._config.verify_tls) as client:
                files = {"file": (filename, file_bytes, "application/octet-stream")}
                response = client.request(
                    method="POST",
                    url=f"{self._config.base_url}/apiv2/tasks/create/file/",
                    files=files,
                )
                response.raise_for_status()
            
            data = response.json() if response.content else {}
            data_block = data.get("data") if isinstance(data, dict) else None
            task_ids = data_block.get("task_ids") if isinstance(data_block, dict) else None
            task_id = None
            if isinstance(task_ids, list) and task_ids:
                task_id = task_ids[0]
            elif isinstance(data_block, dict):
                task_id = data_block.get("task_id")
            elif isinstance(data, dict):
                task_id = data.get("task_id")

            return {
                "job": {
                    "sandbox_job_id": str(task_id or "unknown"),
                    "job_id": str(task_id or "unknown"),
                    "id": task_id,
                    "status": "queued",
                    "artefact_name": filename,
                    "sampleName": filename,
                    "customer_id": payload.get("customer_id"),
                    "submitted_by": payload.get("submitted_by"),
                    "environment_profile": payload.get("environment_profile"),
                    "network_profile": payload.get("network_profile"),
                },
                "message": "Sandbox submission accepted",
                "mode": "cape",
            }
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise

        # 3. Generic Triage webapp
        triage_payload = {
            "sampleName": filename,
            "source": "soc-monitor",
            "notes": (
                f"customer_id={payload.get('customer_id', 'unknown')} "
                f"submitted_by={payload.get('submitted_by', 'analyst')} "
                f"source_alert_id={payload.get('source_alert_id', '')}"
            ).strip(),
        }
        with httpx.Client(timeout=self._config.timeout_seconds, verify=self._config.verify_tls) as client:
            files = {"file": (filename, file_bytes, "application/octet-stream")}
            headers = {"Accept": "application/json"}
            if self._config.api_key:
                headers["x-api-key"] = self._config.api_key
            
            response = client.request(
                method="POST",
                url=f"{self._config.base_url}/api/submissions",
                headers=headers,
                files=files,
                data=triage_payload,
            )
            response.raise_for_status()
        
        data = response.json() if response.content else {}
        return {"job": data, "message": "Sandbox submission accepted", "mode": "triage"}

    def cancel_job(self, job_id: str) -> dict[str, Any]:
        try:
            return {**self._request("POST", f"/sandbox/jobs/{job_id}/cancel"), "mode": "sandbox"}
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise

        # Local sandbox API compatibility fallbacks.
        for method, path in [
            ("POST", f"/api/submissions/{job_id}/cancel"),
            ("DELETE", f"/api/submissions/{job_id}"),
        ]:
            try:
                data = self._request(method, path)
                return {**(data if isinstance(data, dict) else {}), "mode": "sandbox-api"}
            except httpx.HTTPStatusError as exc:
                if exc.response.status_code != 404:
                    raise

        # CAPE / Cuckoo v2 task deletion endpoint.
        try:
            data = self._request("GET", f"/apiv2/tasks/delete/{job_id}/")
            if isinstance(data, dict) and data.get("error"):
                raise NotImplementedError(str(data.get("error_value") or "CAPE task deletion is disabled"))
            return {**(data if isinstance(data, dict) else {}), "mode": "cape"}
        except httpx.HTTPStatusError as exc:
            if exc.response.status_code != 404:
                raise

        raise NotImplementedError("Cancel is not supported by this sandbox provider")

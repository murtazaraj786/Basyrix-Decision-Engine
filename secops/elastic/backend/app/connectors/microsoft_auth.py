"""Microsoft Entra ID (Azure AD) client-credentials auth shared by the
Microsoft connectors.

Sentinel and Defender XDR use the same app registration pattern but different
audiences, so token acquisition and caching live here once. Tokens are cached
in-process per scope and refreshed a minute before expiry.
"""

from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass

import httpx

LOGIN_HOST = os.getenv("AZURE_LOGIN_HOST", "https://login.microsoftonline.com").rstrip("/")

SCOPE_MANAGEMENT = "https://management.azure.com/.default"
SCOPE_LOG_ANALYTICS = "https://api.loganalytics.io/.default"
SCOPE_GRAPH = "https://graph.microsoft.com/.default"
SCOPE_DEFENDER_ATP = "https://api.securitycenter.microsoft.com/.default"


@dataclass(frozen=True)
class AzureCredentials:
    tenant_id: str
    client_id: str
    client_secret: str

    @property
    def is_complete(self) -> bool:
        return bool(self.tenant_id and self.client_id and self.client_secret)

    @classmethod
    def from_env(cls, prefix: str = "AZURE") -> "AzureCredentials":
        """Read credentials, falling back to the shared AZURE_* variables.

        A connector can be pointed at its own app registration (for example
        DEFENDER_CLIENT_ID) without forcing every deployment to duplicate
        credentials it already has.
        """
        return cls(
            tenant_id=(os.getenv(f"{prefix}_TENANT_ID") or os.getenv("AZURE_TENANT_ID") or "").strip(),
            client_id=(os.getenv(f"{prefix}_CLIENT_ID") or os.getenv("AZURE_CLIENT_ID") or "").strip(),
            client_secret=(os.getenv(f"{prefix}_CLIENT_SECRET") or os.getenv("AZURE_CLIENT_SECRET") or "").strip(),
        )


class TokenError(RuntimeError):
    pass


class _TokenCache:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._tokens: dict[tuple[str, str, str], tuple[str, float]] = {}

    def get(self, key: tuple[str, str, str]) -> str | None:
        with self._lock:
            entry = self._tokens.get(key)
            if not entry:
                return None
            token, expires_at = entry
            if time.time() >= expires_at:
                self._tokens.pop(key, None)
                return None
            return token

    def set(self, key: tuple[str, str, str], token: str, expires_in: int) -> None:
        with self._lock:
            # Refresh a minute early so a token never expires mid-request.
            self._tokens[key] = (token, time.time() + max(expires_in - 60, 30))


_CACHE = _TokenCache()


def get_access_token(credentials: AzureCredentials, scope: str, timeout_seconds: float = 30.0) -> str:
    if not credentials.is_complete:
        raise TokenError("Entra ID credentials are incomplete (tenant id, client id, client secret required)")

    cache_key = (credentials.tenant_id, credentials.client_id, scope)
    cached = _CACHE.get(cache_key)
    if cached:
        return cached

    url = f"{LOGIN_HOST}/{credentials.tenant_id}/oauth2/v2.0/token"
    payload = {
        "grant_type": "client_credentials",
        "client_id": credentials.client_id,
        "client_secret": credentials.client_secret,
        "scope": scope,
    }

    try:
        with httpx.Client(timeout=timeout_seconds) as client:
            response = client.post(url, data=payload)
    except httpx.HTTPError as exc:
        raise TokenError(f"Token request to Entra ID failed: {exc}") from exc

    if response.status_code >= 400:
        # Entra returns a useful error_description; surface it without the token.
        raise TokenError(f"Entra ID rejected the token request ({response.status_code}): {response.text[:300]}")

    data = response.json()
    token = data.get("access_token")
    if not token:
        raise TokenError("Entra ID response did not contain an access token")

    _CACHE.set(cache_key, token, int(data.get("expires_in", 3600)))
    return token

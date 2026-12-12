from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any


class HookGuardApiError(RuntimeError):
    def __init__(self, status: int, message: str, code: str | None = None) -> None:
        super().__init__(message)
        self.status = status
        self.code = code


class HookGuardClient:
    """Zero-dependency typed HTTP client for the HookGuard Management API."""

    def __init__(
        self,
        management_url: str = "http://localhost:3000",
        api_key: str | None = None,
        timeout: float = 20.0,
    ) -> None:
        self.management_url = management_url.rstrip("/")
        self.api_key = api_key.strip() if api_key else None
        self.timeout = timeout

    def _request(
        self,
        method: str,
        path: str,
        *,
        query: dict[str, Any] | None = None,
        body: Any | None = None,
    ) -> Any:
        url = f"{self.management_url}{path}"
        if query:
            filtered = {k: str(v) for k, v in query.items() if v is not None and v != ""}
            if filtered:
                url = f"{url}?{urllib.parse.urlencode(filtered)}"

        data = None
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["Authorization"] = f"Bearer {self.api_key}"
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as err:
            raw = err.read().decode("utf-8", errors="replace")
            msg = raw or f"HTTP {err.code}"
            code = None
            try:
                parsed = json.loads(raw)
                if isinstance(parsed, dict):
                    msg = str(parsed.get("error") or msg)
                    code = parsed.get("code")
            except Exception:
                pass
            raise HookGuardApiError(err.code, msg, code) from err

    def list_endpoints(self) -> list[dict[str, Any]]:
        return self._request("GET", "/api/endpoints")

    def get_endpoint(self, endpoint_id: str) -> dict[str, Any]:
        return self._request("GET", f"/api/endpoints/{urllib.parse.quote(endpoint_id, safe='')}")

    def create_endpoint(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/endpoints", body=payload)

    def update_endpoint(self, endpoint_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "PATCH",
            f"/api/endpoints/{urllib.parse.quote(endpoint_id, safe='')}",
            body=payload,
        )

    def delete_endpoint(self, endpoint_id: str) -> dict[str, Any]:
        return self._request("DELETE", f"/api/endpoints/{urllib.parse.quote(endpoint_id, safe='')}")

    def list_dlq(
        self,
        *,
        limit: int = 25,
        endpoint: str | None = None,
        replayable_only: bool | None = None,
    ) -> dict[str, Any]:
        return self._request(
            "GET",
            "/api/dlq",
            query={
                "limit": limit,
                "endpoint": endpoint,
                "replayable_only": "true" if replayable_only else None,
            },
        )

    def diagnose_dlq(
        self,
        *,
        delivery_id: str | None = None,
        event_id: str | None = None,
        mode: str = "auto",
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"mode": mode}
        if delivery_id:
            payload["delivery_id"] = delivery_id
        if event_id:
            payload["event_id"] = event_id
        return self._request("POST", "/api/dlq/diagnose", body=payload)

    def replay_delivery(self, delivery_id: str) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/deliveries/{urllib.parse.quote(delivery_id, safe='')}/replay",
        )

    def get_dashboard_summary(self, window_minutes: int = 60) -> dict[str, Any]:
        return self._request(
            "GET",
            "/api/dashboard/summary",
            query={"window_minutes": window_minutes},
        )

    def export_endpoints(self) -> dict[str, Any]:
        return self._request("GET", "/api/endpoints/export")

    def sync_endpoints(
        self,
        endpoints: list[dict[str, Any]],
        *,
        dry_run: bool = False,
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            "/api/endpoints/sync",
            body={
                "version": "hookguard/v1",
                "dry_run": dry_run,
                "endpoints": endpoints,
            },
        )

    def simulate_playground(self, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", "/api/playground/simulate", body=payload)

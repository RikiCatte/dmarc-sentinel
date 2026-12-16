"""Minimal HTTP client for the parse-dmarc local API (standard library only)."""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from typing import Any

log = logging.getLogger(__name__)

DEFAULT_TIMEOUT = 15


class ParseDmarcError(RuntimeError):
    """Raised when the parse-dmarc API cannot be reached or returns garbage."""


class ParseDmarcClient:
    def __init__(self, base_url: str, timeout: int = DEFAULT_TIMEOUT) -> None:
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout

    def _get(self, path: str) -> Any:
        url = f"{self._base_url}{path}"
        request = urllib.request.Request(url, headers={"User-Agent": "dmarc-sentinel/1.0"})
        try:
            with urllib.request.urlopen(request, timeout=self._timeout) as response:
                return json.loads(response.read().decode("utf-8"))
        except (urllib.error.URLError, OSError, ValueError) as exc:
            raise ParseDmarcError(f"GET {path} failed: {exc}") from exc

    def statistics(self) -> dict[str, Any]:
        """Overall statistics; raises ParseDmarcError when unavailable."""
        data = self._get("/api/statistics")
        if not isinstance(data, dict):
            raise ParseDmarcError(f"/api/statistics returned unexpected payload: {data!r}")
        return data

    def top_sources(self, limit: int = 100) -> list[dict[str, Any]]:
        """Sending sources sorted by volume; empty list when there is no data."""
        data = self._get(f"/api/top-sources?limit={limit}")
        return data if isinstance(data, list) else []

    def reports(self, limit: int = 50) -> list[dict[str, Any]]:
        """Most recent aggregate reports; empty list when there is no data."""
        data = self._get(f"/api/reports?limit={limit}")
        return data if isinstance(data, list) else []

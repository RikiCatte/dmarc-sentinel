"""Country lookup for sending-source IPs via an offline GeoLite2 database.

The database is optional: when missing, lookups return None and alerts are
sent without country information (a warning is logged once).
"""

from __future__ import annotations

import logging
from pathlib import Path

log = logging.getLogger(__name__)

try:
    import maxminddb
except ImportError:  # pragma: no cover - maxminddb is a declared dependency
    maxminddb = None


class GeoIPLookup:
    def __init__(self, db_path: str) -> None:
        self._db_path = db_path
        self._reader = None
        self._load_failed = False

    def _ensure_reader(self):
        if self._reader is not None or self._load_failed:
            return self._reader
        if maxminddb is None:
            log.warning("maxminddb package not installed; country lookup disabled")
            self._load_failed = True
            return None
        path = Path(self._db_path)
        if not self._db_path or not path.is_file():
            log.warning(
                "GeoIP database not found at %s; alerts will skip country info "
                "(run scripts/download-geoip.py to fetch it)",
                self._db_path,
            )
            self._load_failed = True
            return None
        try:
            self._reader = maxminddb.open_database(str(path))
        except Exception as exc:  # maxminddb raises various errors on bad files
            log.error("could not open GeoIP database %s: %s", path, exc)
            self._load_failed = True
        return self._reader

    def country(self, ip: str) -> str | None:
        """Return the ISO country code for an IP, or None when unknown."""
        reader = self._ensure_reader()
        if reader is None:
            return None
        try:
            record = reader.get(ip)
        except Exception as exc:
            log.debug("GeoIP lookup failed for %s: %s", ip, exc)
            return None
        if not record:
            return None
        country = record.get("country") or {}
        return country.get("iso_code")

    def label(self, ip: str) -> str:
        """Country code for messages, or '?' when unknown."""
        return self.country(ip) or "?"

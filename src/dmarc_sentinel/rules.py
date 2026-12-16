"""Pure alert-rule decision functions.

Every function here is side-effect free so the rules can be unit-tested
without network access, databases or clocks. Message formatting and
state handling live in main.py.
"""

from __future__ import annotations

import ipaddress
from typing import Any

Network = ipaddress.IPv4Network | ipaddress.IPv6Network


def parse_allowlist(text: str) -> list[Network]:
    """Parse an allowlist file: one IP or CIDR per line, '#' starts a comment."""
    networks: list[Network] = []
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        networks.append(ipaddress.ip_network(line, strict=False))
    return networks


def in_allowlist(ip: str, networks: list[Network]) -> bool:
    """True when the IP belongs to any allowlist network."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in network for network in networks)


def is_new_source(ip: str, networks: list[Network], seen: set[str]) -> bool:
    """Alert-worthy new source: outside the allowlist and never seen before.

    Sources inside the allowlist are NOT marked as seen by the caller, so
    removing one from the allowlist later makes it alert again.
    """
    return not in_allowlist(ip, networks) and ip not in seen


def is_known_source_failure(ip: str, networks: list[Network], fail: int) -> bool:
    """Alert-worthy misconfiguration: an allowlisted sender with DMARC failures."""
    return in_allowlist(ip, networks) and fail > 0


def compliance_rate(statistics: dict[str, Any]) -> float | None:
    """Effective compliance rate used by the threshold rule.

    Prefers the delivered rate (compliant / delivered) because blocked
    spoofing (enforced) would otherwise drag the number down and trigger
    a second alert on top of the new-source alert. Returns None when
    there is no data yet.
    """
    if not statistics.get("has_data"):
        return None
    delivered = statistics.get("delivered_compliance_rate")
    if delivered is not None:
        return float(delivered)
    return float(statistics.get("compliance_rate") or 0.0)


def is_below_compliance(statistics: dict[str, Any], threshold_percent: float) -> bool:
    """True when the effective compliance rate is under the threshold."""
    rate = compliance_rate(statistics)
    return rate is not None and rate < threshold_percent


def latest_report_ts(reports: list[dict[str, Any]] | None) -> int | None:
    """Newest report end timestamp from the reports list, or None."""
    if not reports:
        return None
    stamps = [int(r["date_end"]) for r in reports if r.get("date_end")]
    return max(stamps) if stamps else None


def silence_days(latest_ts: int | None, now_ts: float) -> float | None:
    """Days elapsed since the newest report, or None when never reported."""
    if latest_ts is None:
        return None
    return max(0.0, (now_ts - latest_ts) / 86400.0)


def is_silent(days: float | None, max_days: int) -> bool:
    """True when the silence window exceeded max_days (None = never silent)."""
    return days is not None and days > max_days


def iso_week_key(now) -> str:
    """Dedup key for weekly rules, e.g. '2026-W51'."""
    iso = now.isocalendar()
    return f"{iso.year}-W{iso.week:02d}"


def daily_key(prefix: str, now) -> str:
    """Dedup key for daily rules, e.g. 'compliance:2026-12-16'."""
    return f"{prefix}:{now.date().isoformat()}"

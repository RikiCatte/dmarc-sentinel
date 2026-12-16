"""Unit tests for the pure alert rules (no network, no state)."""

from datetime import datetime
from zoneinfo import ZoneInfo

from dmarc_sentinel import rules

ALLOWLIST_TEXT = """\
# Allowed sending sources
203.0.113.0/24
198.51.100.0/24
192.0.2.0/23

192.0.2.64  # inline comment
"""


def test_parse_allowlist_skips_comments_and_blank_lines():
    networks = rules.parse_allowlist(ALLOWLIST_TEXT)
    assert len(networks) == 4


def test_parse_allowlist_accepts_single_ips():
    networks = rules.parse_allowlist("203.0.113.5\n")
    assert len(networks) == 1


def test_in_allowlist_matches_cidr_ranges():
    networks = rules.parse_allowlist(ALLOWLIST_TEXT)
    assert rules.in_allowlist("203.0.113.10", networks)
    assert rules.in_allowlist("198.51.100.255", networks)
    # /23 covers 192.0.2.0 - 192.0.3.255
    assert rules.in_allowlist("192.0.3.5", networks)
    assert not rules.in_allowlist("192.0.1.255", networks)


def test_in_allowlist_returns_false_for_invalid_ip():
    networks = rules.parse_allowlist(ALLOWLIST_TEXT)
    assert not rules.in_allowlist("not-an-ip", networks)
    assert not rules.in_allowlist("1.2.3.4", [])


def test_is_new_source_logic():
    networks = rules.parse_allowlist(ALLOWLIST_TEXT)
    # Outside allowlist and never seen -> alert
    assert rules.is_new_source("1.2.3.4", networks, set())
    # Outside allowlist but already alerted -> no repeat
    assert not rules.is_new_source("1.2.3.4", networks, {"1.2.3.4"})
    # Allowlisted sources never trigger the new-source rule
    assert not rules.is_new_source("203.0.113.1", networks, set())


def test_is_known_source_failure_logic():
    networks = rules.parse_allowlist(ALLOWLIST_TEXT)
    # Allowlisted sender with failures -> alert
    assert rules.is_known_source_failure("203.0.113.1", networks, 5)
    # Allowlisted sender fully passing -> no alert
    assert not rules.is_known_source_failure("203.0.113.1", networks, 0)
    # Non-allowlisted source is the new-source rule's job, not this one
    assert not rules.is_known_source_failure("1.2.3.4", networks, 5)


def test_compliance_rate_prefers_delivered_rate():
    stats = {
        "has_data": True,
        "compliance_rate": 40.0,
        "delivered_compliance_rate": 95.0,
    }
    assert rules.compliance_rate(stats) == 95.0


def test_compliance_rate_falls_back_to_overall_rate():
    stats = {"has_data": True, "compliance_rate": 40.0, "delivered_compliance_rate": None}
    assert rules.compliance_rate(stats) == 40.0


def test_compliance_rate_without_data_is_none():
    assert rules.compliance_rate({"has_data": False}) is None


def test_is_below_compliance_boundary_is_inclusive():
    stats = {"has_data": True, "compliance_rate": 90.0, "delivered_compliance_rate": None}
    # Exactly at the threshold is NOT below it
    assert not rules.is_below_compliance(stats, 90)
    stats["compliance_rate"] = 89.9
    assert rules.is_below_compliance(stats, 90)


def test_latest_report_ts_picks_newest():
    reports = [{"date_end": 1000}, {"date_end": 2000}, {"date_end": 1500}]
    assert rules.latest_report_ts(reports) == 2000


def test_latest_report_ts_without_reports_is_none():
    assert rules.latest_report_ts([]) is None
    assert rules.latest_report_ts(None) is None


def test_silence_days():
    assert rules.silence_days(1000, 1000 + 3 * 86400) == 3.0
    assert rules.silence_days(None, 123.0) is None


def test_is_silent():
    assert rules.is_silent(20.0, 14)
    assert not rules.is_silent(10.0, 14)
    assert not rules.is_silent(14.0, 14)  # boundary: exactly N days is fine
    assert not rules.is_silent(None, 14)  # never reported is handled elsewhere


def test_dedup_keys():
    now = datetime(2026, 12, 16, 8, 0, tzinfo=ZoneInfo("Europe/Rome"))
    assert rules.daily_key("compliance", now) == "compliance:2026-12-16"
    week = rules.iso_week_key(now)
    assert week.startswith("2026-W")
    assert len(week) == len("2026-W00")

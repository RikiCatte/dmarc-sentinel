"""Unit tests for the startup dependency gate (no network, monkeypatched)."""

import logging
import smtplib
import urllib.error

import pytest

from dmarc_sentinel import preflight
from dmarc_sentinel.config import Config, RecapConfig, RulesConfig, SmtpConfig

WEBHOOK_URL = "https://discord.com/api/webhooks/123456/secret-token"


def make_config(**overrides) -> Config:
    defaults = dict(
        parse_dmarc_url="http://parse-dmarc:8080",
        domain="example.com",
        discord_enabled=False,
        email_enabled=False,
        smtp=SmtpConfig(host="smtp.gmail.com", port=587, security="starttls", sender="a@b.c"),
        alert_email_to="alerts@example.com",
        rules=RulesConfig(True, True, True, 90.0, True, 14),
        recap=RecapConfig(True, "monday", 8),
        check_hour=8,
        timezone="UTC",
        allowlist_file="/config/allowlist.txt",
        geoip_db_path="",
    )
    defaults.update(overrides)
    return Config(**defaults)


@pytest.fixture
def sleeps(monkeypatch):
    calls: list[float] = []
    monkeypatch.setattr(preflight.time, "sleep", calls.append)
    return calls


def test_all_ready_first_try_no_sleep(sleeps, monkeypatch, caplog):
    config = make_config()
    calls = []
    monkeypatch.setattr(preflight, "check_parse_dmarc", lambda cfg: calls.append(cfg) or None)
    with caplog.at_level(logging.INFO):
        preflight.wait_for_dependencies(config)
    assert len(calls) == 1
    assert sleeps == []
    assert "dependency ready: parse-dmarc" in caplog.text


def test_failed_check_retried_until_ready(sleeps, monkeypatch, caplog):
    results = iter(["API unreachable: connection refused", "API unreachable: timeout", None])
    monkeypatch.setattr(preflight, "check_parse_dmarc", lambda cfg: next(results))
    with caplog.at_level(logging.WARNING):
        preflight.wait_for_dependencies(make_config())
    assert sleeps == [preflight.RETRY_SECONDS, preflight.RETRY_SECONDS]
    assert caplog.text.count("waiting for parse-dmarc") == 2


def test_passed_checks_are_cached(sleeps, monkeypatch):
    counts = {"parse": 0, "discord": 0}
    discord_results = iter(["webhook returned HTTP 503", None])

    def parse_check(cfg):
        counts["parse"] += 1
        return None

    def discord_check(cfg):
        counts["discord"] += 1
        return next(discord_results)

    monkeypatch.setattr(preflight, "check_parse_dmarc", parse_check)
    monkeypatch.setattr(preflight, "check_discord", discord_check)
    preflight.wait_for_dependencies(make_config(discord_enabled=True))
    # parse-dmarc passed on round 1 and is never probed again on round 2
    assert counts == {"parse": 1, "discord": 2}
    assert len(sleeps) == 1


def test_disabled_channels_never_block_or_probe(sleeps, monkeypatch):
    def forbidden(cfg):
        raise AssertionError("disabled channel must not be probed")

    monkeypatch.setattr(preflight, "check_discord", forbidden)
    monkeypatch.setattr(preflight, "check_smtp", forbidden)
    monkeypatch.setattr(preflight, "check_parse_dmarc", lambda cfg: None)
    preflight.wait_for_dependencies(make_config())
    assert sleeps == []


def test_geoip_warning_is_non_blocking(sleeps, monkeypatch, caplog):
    monkeypatch.setattr(preflight, "check_parse_dmarc", lambda cfg: None)
    with caplog.at_level(logging.WARNING):
        preflight.wait_for_dependencies(make_config(geoip_db_path="/geoip/GeoLite2-Country.mmdb"))
    assert "GeoIP database not found" in caplog.text
    assert sleeps == []


def test_discord_check_never_leaks_url(monkeypatch):
    config = make_config(discord_enabled=True, discord_webhook_url=WEBHOOK_URL)

    def fail(url, timeout):
        raise urllib.error.URLError("connection refused")

    monkeypatch.setattr(preflight.urllib.request, "urlopen", fail)
    reason = preflight.check_discord(config)
    assert reason is not None
    assert "secret-token" not in reason
    assert "webhooks" not in reason


def test_smtp_check_never_leaks_password(monkeypatch):
    config = make_config(email_enabled=True, smtp_password="hunter2")

    class FailingSMTP:
        def __init__(self, host, port, timeout, context=None):
            pass

        def starttls(self, context=None):
            pass

        def login(self, user, password):
            raise smtplib.SMTPAuthenticationError(535, b"535 bad credentials hunter2")

        def quit(self):
            pass

    monkeypatch.setattr(preflight.smtplib, "SMTP", FailingSMTP)
    reason = preflight.check_smtp(config)
    assert reason is not None
    assert "hunter2" not in reason
    assert "authentication rejected" in reason

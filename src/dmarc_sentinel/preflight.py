"""Startup dependency gate for the notifier.

Before the loop starts, every enabled blocking dependency is probed:
the parse-dmarc API, and (when their channel is enabled) the Discord
webhook and the SMTP login. A failed probe is retried every
RETRY_SECONDS; each probe that succeeds is cached and never run again.
Secrets (webhook URL, SMTP password) never appear in check results.

Non-blocking: a missing GeoIP database only costs country labels and is
reported as a warning, it never holds the startup.
"""

from __future__ import annotations

import json
import logging
import smtplib
import ssl
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from pathlib import Path

from dmarc_sentinel.client import ParseDmarcClient, ParseDmarcError
from dmarc_sentinel.config import Config

log = logging.getLogger(__name__)

RETRY_SECONDS = 15
CHECK_TIMEOUT = 10


def check_parse_dmarc(config: Config) -> str | None:
    """Probe the parse-dmarc API. None when it answers with JSON, else why not."""
    try:
        ParseDmarcClient(config.parse_dmarc_url, timeout=CHECK_TIMEOUT).statistics()
    except ParseDmarcError as exc:
        return f"API unreachable: {exc}"
    return None


def check_discord(config: Config) -> str | None:
    """GET the webhook (sends nothing) and require 2xx with valid JSON."""
    request = urllib.request.Request(
        config.discord_webhook_url, method="GET", headers={"User-Agent": "dmarc-sentinel/1.0"}
    )
    try:
        with urllib.request.urlopen(request, timeout=CHECK_TIMEOUT) as response:
            status, body = response.status, response.read()
    except urllib.error.HTTPError as exc:
        return f"webhook returned HTTP {exc.code}"
    except urllib.error.URLError as exc:
        return f"webhook unreachable: {exc.reason}"
    except OSError:
        return "webhook unreachable"
    except ValueError:
        return "invalid webhook URL"
    if not 200 <= status < 300:
        return f"webhook returned HTTP {status}"
    try:
        json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return "webhook returned invalid JSON"
    return None


def check_smtp(config: Config) -> str | None:
    """Log into the SMTP server and quit, without sending anything."""
    smtp = config.smtp
    context = ssl.create_default_context()
    try:
        if smtp.security == "ssl":
            server = smtplib.SMTP_SSL(smtp.host, smtp.port, timeout=CHECK_TIMEOUT, context=context)
        else:
            server = smtplib.SMTP(smtp.host, smtp.port, timeout=CHECK_TIMEOUT)
        try:
            if smtp.security == "starttls":
                server.starttls(context=context)
            server.login(smtp.sender, config.smtp_password)
        finally:
            server.quit()
    except smtplib.SMTPAuthenticationError:
        return f"SMTP authentication rejected for {smtp.sender} on {smtp.host}:{smtp.port}"
    except (smtplib.SMTPException, OSError) as exc:
        return f"SMTP {smtp.host}:{smtp.port} ({smtp.security}) failed: {exc}"
    return None


def warn_geoip(config: Config) -> None:
    """Non-blocking warning when the optional GeoIP database is unusable."""
    path = Path(config.geoip_db_path)
    if config.geoip_db_path and not path.is_file():
        log.warning(
            "GeoIP database not found at %s; alerts will skip country info "
            "(non-blocking, run scripts/download-geoip.py to fetch it)",
            path,
        )


def wait_for_dependencies(config: Config) -> None:
    """Block until every enabled blocking dependency is ready.

    Passed checks are cached; only still-failing ones are retried, so a
    slow SMTP never re-probes an already-healthy parse-dmarc.
    """
    warn_geoip(config)
    checks: dict[str, Callable[[], str | None]] = {
        "parse-dmarc": lambda: check_parse_dmarc(config),
    }
    if config.discord_enabled:
        checks["Discord webhook"] = lambda: check_discord(config)
    if config.email_enabled:
        checks["SMTP"] = lambda: check_smtp(config)

    pending = dict(checks)
    while pending:
        for name, check in list(pending.items()):
            reason = check()
            if reason is None:
                log.info("dependency ready: %s", name)
                del pending[name]
            else:
                log.warning("waiting for %s: %s (retry in %ss)", name, reason, RETRY_SECONDS)
        if pending:
            time.sleep(RETRY_SECONDS)

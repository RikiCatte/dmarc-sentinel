"""Configuration loading and validation for dmarc-sentinel.

Non-secret operational settings live in config.json; secrets and
container-injected values come from the environment (.env via compose).
Validation fails fast so a misconfigured container exits immediately
with a clear error instead of running silently broken.
"""

from __future__ import annotations

import json
import logging
import os
from dataclasses import dataclass, field
from pathlib import Path
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

log = logging.getLogger(__name__)

VALID_SECURITY = ("starttls", "ssl", "none")
VALID_WEEKDAYS = (
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
)


class ConfigError(ValueError):
    """Raised when the configuration is missing or inconsistent."""


@dataclass(frozen=True)
class SmtpConfig:
    host: str
    port: int
    security: str
    sender: str


@dataclass(frozen=True)
class RulesConfig:
    new_source_enabled: bool
    known_source_failure_enabled: bool
    compliance_enabled: bool
    compliance_threshold_percent: float
    no_report_enabled: bool
    no_report_days: int


@dataclass(frozen=True)
class RecapConfig:
    enabled: bool
    weekday: str
    hour: int


@dataclass(frozen=True)
class Config:
    parse_dmarc_url: str
    domain: str
    discord_enabled: bool
    email_enabled: bool
    smtp: SmtpConfig
    alert_email_to: str
    rules: RulesConfig
    recap: RecapConfig
    check_hour: int
    timezone: str
    allowlist_file: str
    geoip_db_path: str
    # Secrets (never logged, never repr'd)
    discord_webhook_url: str = field(default="", repr=False)
    smtp_password: str = field(default="", repr=False)
    healthcheck_ping_url: str = field(default="", repr=False)
    # Runtime paths (overridable for tests)
    state_db_path: str = "/data/notifier-state.db"
    heartbeat_file: str = "/data/notifier.heartbeat"
    warnings: tuple[str, ...] = ()


def _require(mapping: dict, key: str, where: str) -> object:
    if key not in mapping:
        raise ConfigError(f"missing key '{key}' in {where}")
    return mapping[key]


def _bool(mapping: dict, key: str, where: str, default: bool) -> bool:
    value = mapping.get(key, default)
    if not isinstance(value, bool):
        raise ConfigError(f"'{key}' in {where} must be a boolean")
    return value


def load_config(path: str | None = None) -> Config:
    """Load config.json plus environment secrets; fail fast on bad config."""
    path = path or os.environ.get("CONFIG_FILE", "config.json")
    file = Path(path)
    if not file.is_file():
        raise ConfigError(
            f"config file not found: {path} (copy config.json.example to get started)"
        )
    try:
        raw = json.loads(file.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"{path} is not valid JSON: {exc}") from exc
    if not isinstance(raw, dict):
        raise ConfigError(f"{path} must contain a JSON object")

    parse_dmarc_url = str(_require(raw, "parse_dmarc_url", path)).rstrip("/")
    if not parse_dmarc_url:
        raise ConfigError("'parse_dmarc_url' must not be empty")

    notify = raw.get("notify") or {}
    smtp_raw = raw.get("smtp") or {}
    rules_raw = raw.get("rules") or {}
    recap_raw = raw.get("recap") or {}

    discord_enabled = _bool(notify, "discord_enabled", "notify", True)
    email_enabled = _bool(notify, "email_enabled", "notify", False)

    smtp = SmtpConfig(
        host=str(smtp_raw.get("host", "")),
        port=int(smtp_raw.get("port", 587)),
        security=str(smtp_raw.get("security", "starttls")).lower(),
        sender=str(smtp_raw.get("from", "")),
    )
    if smtp.security not in VALID_SECURITY:
        raise ConfigError(f"smtp.security must be one of {VALID_SECURITY}")

    rules = RulesConfig(
        new_source_enabled=_bool(rules_raw, "new_source_enabled", "rules", True),
        known_source_failure_enabled=_bool(
            rules_raw, "known_source_failure_enabled", "rules", True
        ),
        compliance_enabled=_bool(rules_raw, "compliance_enabled", "rules", True),
        compliance_threshold_percent=float(rules_raw.get("compliance_threshold_percent", 90)),
        no_report_enabled=_bool(rules_raw, "no_report_enabled", "rules", True),
        no_report_days=int(rules_raw.get("no_report_days", 14)),
    )
    if not 0 <= rules.compliance_threshold_percent <= 100:
        raise ConfigError("rules.compliance_threshold_percent must be between 0 and 100")
    if rules.no_report_days < 1:
        raise ConfigError("rules.no_report_days must be >= 1")

    recap = RecapConfig(
        enabled=_bool(recap_raw, "enabled", "recap", False),
        weekday=str(recap_raw.get("weekday", "monday")).lower(),
        hour=int(recap_raw.get("hour", 8)),
    )
    if recap.weekday not in VALID_WEEKDAYS:
        raise ConfigError(f"recap.weekday must be one of {VALID_WEEKDAYS}")
    if not 0 <= recap.hour <= 23:
        raise ConfigError("recap.hour must be between 0 and 23")

    check_hour = int(raw.get("check_hour", 8))
    if not 0 <= check_hour <= 23:
        raise ConfigError("check_hour must be between 0 and 23")

    timezone = str(raw.get("timezone", "UTC"))
    try:
        ZoneInfo(timezone)
    except (ZoneInfoNotFoundError, ValueError) as exc:
        raise ConfigError(f"unknown timezone '{timezone}': {exc}") from exc

    alert_email_to = str(raw.get("alert_email_to", ""))
    discord_webhook_url = os.environ.get("DISCORD_WEBHOOK_URL", "").strip()
    smtp_password = os.environ.get("SMTP_PASSWORD", "").strip()
    healthcheck_ping_url = os.environ.get("HEALTHCHECK_PING_URL", "").strip()

    warnings: list[str] = []
    if discord_enabled and not discord_webhook_url:
        raise ConfigError("notify.discord_enabled is true but DISCORD_WEBHOOK_URL is not set")
    if email_enabled:
        if not smtp_password:
            warnings.append(
                "email notifications disabled: SMTP_PASSWORD is empty "
                "(set it in .env and restart the notifier container)"
            )
            email_enabled = False
        elif not smtp.host:
            raise ConfigError("notify.email_enabled is true but smtp.host is empty")
        elif not alert_email_to:
            raise ConfigError("notify.email_enabled is true but alert_email_to is empty")

    return Config(
        parse_dmarc_url=parse_dmarc_url,
        domain=str(raw.get("domain", "")).strip(),
        discord_enabled=discord_enabled,
        email_enabled=email_enabled,
        smtp=smtp,
        alert_email_to=alert_email_to,
        rules=rules,
        recap=recap,
        check_hour=check_hour,
        timezone=timezone,
        allowlist_file=str(raw.get("allowlist_file", "/config/allowlist.txt")),
        geoip_db_path=str(raw.get("geoip_db_path", "")),
        discord_webhook_url=discord_webhook_url,
        smtp_password=smtp_password,
        healthcheck_ping_url=healthcheck_ping_url,
        warnings=tuple(warnings),
    )

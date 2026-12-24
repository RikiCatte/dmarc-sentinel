"""Resident evaluation loop, alert dispatch and weekly recap.

The notifier wakes every LOOP_SECONDS, writes a heartbeat file (used by
the Docker healthcheck), pings the dead-man healthcheck URL, and runs one
evaluation cycle per day at check_hour. A cycle is retried every wake
until it succeeds, so a temporary parse-dmarc outage delays alerts but
never loses them.
"""

from __future__ import annotations

import argparse
import logging
import sys
import time
from datetime import datetime
from pathlib import Path
from zoneinfo import ZoneInfo

from dmarc_sentinel import notify, preflight, rules
from dmarc_sentinel.client import ParseDmarcClient, ParseDmarcError
from dmarc_sentinel.config import Config, ConfigError, load_config
from dmarc_sentinel.geoip import GeoIPLookup
from dmarc_sentinel.state import State

log = logging.getLogger(__name__)

LOOP_SECONDS = 600
HEALTH_MAX_AGE_SECONDS = 1500  # 2.5x the loop interval


# ---------------------------------------------------------------------------
# text helpers
# ---------------------------------------------------------------------------


def _title(config: Config, text: str) -> str:
    return f"[{config.domain}] {text}" if config.domain else text


def _ip_label(ip: str, geo: GeoIPLookup) -> str:
    return f"{ip} ({geo.country(ip) or '?'})"


def _summary(subject: str, body: str) -> str:
    first_line = body.splitlines()[0] if body else ""
    return f"{subject} — {first_line}" if first_line else subject


# ---------------------------------------------------------------------------
# alert evaluation
# ---------------------------------------------------------------------------


def _evaluate(
    config: Config,
    now: datetime,
    state: State,
    stats: dict,
    sources: list[dict],
    reports: list[dict],
    allowlist: list,
    geo: GeoIPLookup,
) -> list[tuple]:
    """Pure-ish rule evaluation: returns (key, rule, subject, body, ip) tuples.

    Dedup keys already recorded in state are filtered out here.
    """
    now_ts = now.timestamp()
    alerts: list[tuple] = []
    seen = state.seen_sources()

    if config.rules.new_source_enabled:
        for source in sources:
            ip = source.get("source_ip", "")
            if not ip or not rules.is_new_source(ip, allowlist, seen):
                continue
            key = f"new_source:{ip}"
            if state.last_alert(key) is not None:
                continue
            subject = _title(config, "New sending source outside allowlist")
            body = (
                f"Source IP: {_ip_label(ip, geo)}\n"
                f"Messages: {source.get('count', '?')} "
                f"(pass {source.get('pass', '?')} / fail {source.get('fail', '?')})\n"
                "This source is not in your allowlist — possible spoofing. "
                "Investigate, then add it to allowlist.txt if it is legitimate."
            )
            alerts.append((key, "new_source", subject, body, ip))

    if config.rules.known_source_failure_enabled:
        for source in sources:
            ip = source.get("source_ip", "")
            if not rules.is_known_source_failure(ip, allowlist, source.get("fail", 0)):
                continue
            key = rules.daily_key(f"known_failure:{ip}", now)
            if state.last_alert(key) is not None:
                continue
            subject = _title(config, "Allowlisted sender failing DMARC")
            body = (
                f"Source IP: {_ip_label(ip, geo)}\n"
                f"Messages: {source.get('count', '?')} "
                f"(pass {source.get('pass', '?')} / fail {source.get('fail', '?')})\n"
                "A trusted sender is failing DMARC — check its SPF/DKIM setup."
            )
            alerts.append((key, "known_source_failure", subject, body, None))

    if config.rules.compliance_enabled and rules.is_below_compliance(
        stats, config.rules.compliance_threshold_percent
    ):
        rate = rules.compliance_rate(stats)
        key = rules.daily_key("compliance", now)
        if state.last_alert(key) is None:
            delivered = stats.get("delivered_compliance_rate")
            delivered_text = f"{float(delivered):.1f}%" if delivered is not None else "n/a"
            subject = _title(config, "DMARC compliance below threshold")
            body = (
                f"Compliance: {rate:.1f}% "
                f"(threshold {config.rules.compliance_threshold_percent:.0f}%)\n"
                f"Total messages: {stats.get('total_messages', '?')} | "
                f"Enforced (blocked): {stats.get('enforced_messages', '?')} | "
                f"Delivered compliance: {delivered_text}\n"
                "Compliance dropped below the configured threshold."
            )
            alerts.append((key, "compliance", subject, body, None))

    if config.rules.no_report_enabled:
        latest = rules.latest_report_ts(reports)
        days = rules.silence_days(latest, now_ts)
        if days is None:
            # No report ever ingested: measure from first run so a fresh
            # install does not alert immediately.
            first_run = float(state.get_meta("first_run_ts") or now_ts)
            days = (now_ts - first_run) / 86400.0
        if rules.is_silent(days, config.rules.no_report_days):
            key = f"no_report:{rules.iso_week_key(now)}"
            if state.last_alert(key) is None:
                subject = _title(config, "No DMARC reports received")
                if latest is None:
                    body = (
                        f"No reports ingested yet ({days:.0f} days since first run; "
                        f"alert threshold {config.rules.no_report_days} days)."
                    )
                else:
                    body = (
                        f"No aggregate reports in the last {days:.0f} days "
                        f"(threshold {config.rules.no_report_days} days). "
                        "Senders may have stopped reporting, or IMAP ingestion "
                        "is broken."
                    )
                alerts.append((key, "no_report", subject, body, None))

    return alerts


def _dispatch_alert(config: Config, state: State, alert: tuple) -> None:
    """Send one alert; on success record it (and mark the IP seen).

    When every enabled channel fails the alert is NOT recorded, so the
    next cycle retries it. With no channels enabled at all the alert is
    only logged to the local alert log.
    """
    key, rule_name, subject, body, ip = alert
    now_ts = time.time()
    if not notify.channels_enabled(config):
        log.warning("no notification channels enabled; recording alert only: %s", subject)
        state.set_alert(key, now_ts)
        state.log_alert(now_ts, rule_name, _summary(subject, body))
        if ip:
            state.mark_source_seen(ip, datetime.now())
        return
    if notify.dispatch(config, subject, body):
        state.set_alert(key, now_ts)
        state.log_alert(now_ts, rule_name, _summary(subject, body))
        if ip:
            state.mark_source_seen(ip, datetime.now())
    else:
        log.error("alert failed on all channels, will retry: %s", subject)


def _run_cycle(
    config: Config,
    now: datetime,
    state: State,
    client: ParseDmarcClient,
    allowlist: list,
    geo: GeoIPLookup,
) -> tuple | None:
    """One evaluation cycle. Returns (stats, sources) on success, else None."""
    try:
        stats = client.statistics()
        sources = client.top_sources(limit=100)
        reports = client.reports(limit=50)
    except ParseDmarcError as exc:
        log.error("parse-dmarc unavailable: %s", exc)
        return None

    if state.get_meta("first_run_ts") is None:
        state.set_meta("first_run_ts", str(now.timestamp()))

    for alert in _evaluate(config, now, state, stats, sources, reports, allowlist, geo):
        _dispatch_alert(config, state, alert)

    state.set_meta("last_eval_date", now.date().isoformat())
    log.info(
        "evaluation cycle done: %s reports, %s messages, compliance %s%%",
        stats.get("total_reports", "?"),
        stats.get("total_messages", "?"),
        rules.compliance_rate(stats),
    )
    return stats, sources


# ---------------------------------------------------------------------------
# weekly recap
# ---------------------------------------------------------------------------


def _maybe_send_recap(
    config: Config,
    now: datetime,
    state: State,
    last_data: tuple | None,
) -> bool:
    """Send the weekly recap when due. Returns True when nothing is pending.

    Checked on every wake (not only inside evaluation cycles) so a recap
    is never missed because check_hour and recap.hour differ.
    """
    if not config.recap.enabled:
        return True
    if now.strftime("%A").lower() != config.recap.weekday:
        return True
    if now.hour < config.recap.hour:
        return True
    week = rules.iso_week_key(now)
    if state.get_meta("last_recap_week") == week:
        return True
    if last_data is None:
        log.warning("recap is due but no evaluation data yet; will retry next wake")
        return False
    if not notify.channels_enabled(config):
        log.warning("recap is due but no notification channels enabled; skipping")
        return True

    stats, sources = last_data
    now_ts = now.timestamp()
    lines = [
        "Period: last 7 days",
        f"Reports: {stats.get('total_reports', '?')}",
        f"Messages: {stats.get('total_messages', '?')}",
    ]
    rate = rules.compliance_rate(stats)
    lines.append(f"Compliance: {rate:.1f}%" if rate is not None else "Compliance: n/a")
    lines.append(f"Enforced (blocked): {stats.get('enforced_messages', '?')}")
    lines.append("")
    rows = state.alerts_since(now_ts - 7 * 86400)
    if rows:
        lines.append(f"Alerts in the period ({len(rows)}):")
        for row in rows:
            ts = datetime.fromtimestamp(row["ts"], now.tzinfo)
            lines.append(f"- {ts:%Y-%m-%d %H:%M} [{row['rule']}] {row['summary']}")
    else:
        lines.append("Alerts in the period: none")
    lines.append("")
    if sources:
        lines.append("Top sources:")
        for source in sources[:5]:
            lines.append(
                f"- {source.get('source_ip', '?')}: {source.get('count', '?')} messages "
                f"(pass {source.get('pass', '?')} / fail {source.get('fail', '?')})"
            )

    subject = _title(config, "Weekly DMARC recap")
    if notify.dispatch(config, subject, "\n".join(lines)):
        state.set_meta("last_recap_week", week)
        state.log_alert(now_ts, "recap", f"weekly recap sent ({len(rows)} alerts in period)")
        return True
    log.warning("recap dispatch failed; will retry next wake")
    return False


# ---------------------------------------------------------------------------
# loop + entrypoints
# ---------------------------------------------------------------------------


def _write_heartbeat(config: Config) -> None:
    Path(config.heartbeat_file).write_text(str(time.time()), encoding="utf-8")


def _maybe_evaluate(
    config: Config,
    now: datetime,
    state: State,
    client: ParseDmarcClient,
    allowlist: list,
    geo: GeoIPLookup,
) -> tuple | None:
    """Run a cycle when due (once per day at check_hour, catch-up on failure)."""
    today = now.date().isoformat()
    last = state.get_meta("last_eval_date")
    if last == today:
        return None
    if last is not None and now.hour < config.check_hour:
        return None
    return _run_cycle(config, now, state, client, allowlist, geo)


def check_health(config: Config) -> int:
    """Docker healthcheck: exit 0 while the loop heartbeat is fresh."""
    path = Path(config.heartbeat_file)
    if not path.is_file():
        print("unhealthy: heartbeat file missing", file=sys.stderr)
        return 1
    age = time.time() - path.stat().st_mtime
    if age > HEALTH_MAX_AGE_SECONDS:
        print(
            f"unhealthy: heartbeat is {age:.0f}s old (max {HEALTH_MAX_AGE_SECONDS}s)",
            file=sys.stderr,
        )
        return 1
    print(f"healthy: heartbeat {age:.0f}s old")
    return 0


def run_test(config: Config) -> int:
    """Send a test notification through every enabled channel."""
    for warning in config.warnings:
        log.warning("%s", warning)
    subject = _title(config, "dmarc-sentinel test notification")
    body = "This is a test message. If you can read it, your channels work."
    ok = True
    if notify.channels_enabled(config):
        if not notify.dispatch(config, subject, body):
            ok = False
            print("channels: FAILED (see log above)")
        else:
            print("channels: OK (at least one channel delivered)")
    else:
        print("channels: none enabled — nothing to test")
    if config.healthcheck_ping_url:
        if notify.ping_healthcheck(config.healthcheck_ping_url):
            print("healthcheck ping: OK")
        else:
            print("healthcheck ping: FAILED")
            ok = False
    else:
        print("healthcheck ping: not configured")
    return 0 if ok else 1


def run(config: Config) -> int:
    for warning in config.warnings:
        log.warning("%s", warning)
    tz = ZoneInfo(config.timezone)
    try:
        allowlist = rules.parse_allowlist(Path(config.allowlist_file).read_text(encoding="utf-8"))
    except OSError as exc:
        log.error("cannot read allowlist file %s: %s", config.allowlist_file, exc)
        return 1
    # Dependency gate: drop the heartbeat so --health reports unhealthy while
    # blocking dependencies (parse-dmarc API, Discord, SMTP) are still down.
    Path(config.heartbeat_file).unlink(missing_ok=True)
    preflight.wait_for_dependencies(config)
    state = State(config.state_db_path)
    geo = GeoIPLookup(config.geoip_db_path)
    client = ParseDmarcClient(config.parse_dmarc_url)
    last_data: tuple | None = None

    log.info(
        "notifier started (domain=%s, check_hour=%02d:00 %s, loop=%ds)",
        config.domain or "-",
        config.check_hour,
        config.timezone,
        LOOP_SECONDS,
    )
    while True:
        _write_heartbeat(config)
        if config.healthcheck_ping_url and not notify.ping_healthcheck(config.healthcheck_ping_url):
            log.warning("healthcheck ping failed (continuing)")
        now = datetime.now(tz)
        try:
            data = _maybe_evaluate(config, now, state, client, allowlist, geo)
            if data:
                last_data = data
            _maybe_send_recap(config, now, state, last_data)
        except Exception:
            log.exception("evaluation cycle failed")
        try:
            time.sleep(LOOP_SECONDS)
        except KeyboardInterrupt:
            log.info("interrupted, shutting down")
            return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dmarc-sentinel",
        description="Lightweight DMARC monitoring notifier for parse-dmarc.",
    )
    parser.add_argument("--health", action="store_true", help="report container health and exit")
    parser.add_argument(
        "--test",
        action="store_true",
        help="send a test notification on all enabled channels and exit",
    )
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    try:
        config = load_config()
    except ConfigError as exc:
        log.error("configuration error: %s", exc)
        return 2
    if args.health:
        return check_health(config)
    if args.test:
        return run_test(config)
    return run(config)


if __name__ == "__main__":
    raise SystemExit(main())

"""Notification transports: Discord webhook, email (SMTP) and healthchecks ping.

All transports use the standard library only. Every send function returns
True/False and logs failures; the caller decides what to do with the result.
"""

from __future__ import annotations

import json
import logging
import smtplib
import ssl
import urllib.error
import urllib.request
from email.message import EmailMessage

log = logging.getLogger(__name__)

DISCORD_CONTENT_LIMIT = 1900  # Discord hard limit is 2000 characters


def send_discord(webhook_url: str, content: str, timeout: int = 15) -> bool:
    """Post a plain message to a Discord webhook. Returns True on success."""
    payload = json.dumps({"content": content[:DISCORD_CONTENT_LIMIT]}).encode("utf-8")
    request = urllib.request.Request(
        webhook_url,
        data=payload,
        headers={"Content-Type": "application/json", "User-Agent": "dmarc-sentinel/1.0"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return 200 <= response.status < 300
    except urllib.error.HTTPError as exc:
        body = exc.read().decode("utf-8", errors="replace")[:200]
        log.error("Discord webhook returned HTTP %s: %s", exc.code, body)
        return False
    except (urllib.error.URLError, OSError, ValueError) as exc:
        log.error("Discord webhook failed: %s", exc)
        return False


def send_email(
    host: str,
    port: int,
    security: str,
    sender: str,
    password: str,
    recipient: str,
    subject: str,
    body: str,
    timeout: int = 30,
) -> bool:
    """Send a plain-text email over SMTP. Returns True on success."""
    message = EmailMessage()
    message["From"] = sender
    message["To"] = recipient
    message["Subject"] = subject
    message.set_content(body)

    context = ssl.create_default_context()
    try:
        if security == "ssl":
            server = smtplib.SMTP_SSL(host, port, timeout=timeout, context=context)
        else:
            server = smtplib.SMTP(host, port, timeout=timeout)
        try:
            if security == "starttls":
                server.starttls(context=context)
            server.login(sender, password)
            server.send_message(message)
        finally:
            server.quit()
        return True
    except (smtplib.SMTPException, OSError) as exc:
        log.error("email to %s failed via %s:%s (%s): %s", recipient, host, port, security, exc)
        return False


def ping_healthcheck(url: str, timeout: int = 15) -> bool:
    """Ping a healthchecks.io-style dead-man URL. Returns True on 2xx."""
    request = urllib.request.Request(
        url, method="GET", headers={"User-Agent": "dmarc-sentinel/1.0"}
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return 200 <= response.status < 300
    except urllib.error.HTTPError as exc:
        log.error("healthcheck ping returned HTTP %s", exc.code)
        return False
    except (urllib.error.URLError, OSError, ValueError) as exc:
        log.error("healthcheck ping failed: %s", exc)
        return False


def channels_enabled(config) -> bool:
    """True when at least one notification channel is active."""
    return config.discord_enabled or config.email_enabled


def dispatch(config, subject: str, body: str) -> bool:
    """Send one alert through every enabled channel.

    Returns True when at least one channel delivered, so a partial
    failure does not cause duplicate retries on the healthy channel.
    Returns False when no channel is enabled or all fail (caller retries).
    """
    results: list[bool] = []
    if config.discord_enabled:
        text = f"**{subject}**\n{body}" if body else f"**{subject}**"
        results.append(send_discord(config.discord_webhook_url, text))
    if config.email_enabled:
        results.append(
            send_email(
                host=config.smtp.host,
                port=config.smtp.port,
                security=config.smtp.security,
                sender=config.smtp.sender,
                password=config.smtp_password,
                recipient=config.alert_email_to,
                subject=subject,
                body=body,
            )
        )
    if not results:
        log.warning("no notification channels enabled; alert not sent: %s", subject)
        return False
    return any(results)

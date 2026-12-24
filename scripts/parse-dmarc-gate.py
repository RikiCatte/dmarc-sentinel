"""Startup gate for the parse-dmarc container.

The upstream image is distroless (no shell, no Python), so the wrapper
image runs this script on python:3.12-slim: it blocks until the IMAP
mailbox accepts the configured credentials, then replaces itself with
the upstream binary via os.execv. `--health` is the Docker healthcheck:
it probes the local API and exits 0/1.

IMAP_PASSWORD is never printed or logged.
"""

from __future__ import annotations

import argparse
import contextlib
import imaplib
import json
import logging
import os
import sys
import time
import urllib.error
import urllib.request

RETRY_SECONDS = 15
CONNECT_TIMEOUT = 10
BINARY = "/app/parse-dmarc"
API_STATISTICS_URL = "http://127.0.0.1:8080/api/statistics"

log = logging.getLogger("parse-dmarc-gate")


def imap_reason() -> str | None:
    """Try one IMAP login + INBOX select. None when ready, else a short reason."""
    host = os.environ.get("IMAP_HOST", "")
    username = os.environ.get("IMAP_USERNAME", "")
    password = os.environ.get("IMAP_PASSWORD", "")
    if not host or not username or not password:
        return "IMAP_HOST/IMAP_USERNAME/IMAP_PASSWORD is not set"
    try:
        port = int(os.environ.get("IMAP_PORT", "993"))
    except ValueError:
        return f"invalid IMAP_PORT {os.environ['IMAP_PORT']!r}"
    try:
        client = imaplib.IMAP4_SSL(host, port, timeout=CONNECT_TIMEOUT)
        try:
            client.login(username, password)
            client.select("INBOX")
        finally:
            with contextlib.suppress(Exception):
                client.logout()
    except (imaplib.IMAP4.error, OSError) as exc:
        return f"IMAP login failed for {username} on {host}:{port}: {exc}"
    return None


def wait_for_imap() -> None:
    while True:
        reason = imap_reason()
        if reason is None:
            log.info(
                "IMAP ready: %s on %s:%s — starting parse-dmarc",
                os.environ.get("IMAP_USERNAME", "?"),
                os.environ.get("IMAP_HOST", "?"),
                os.environ.get("IMAP_PORT", "993"),
            )
            return
        log.warning("waiting for IMAP: %s (retry in %ss)", reason, RETRY_SECONDS)
        time.sleep(RETRY_SECONDS)


def run_health() -> int:
    """Probe the local parse-dmarc API: 200 with valid JSON means healthy."""
    try:
        with urllib.request.urlopen(API_STATISTICS_URL, timeout=CONNECT_TIMEOUT) as response:
            status, body = response.status, response.read()
    except (urllib.error.URLError, OSError) as exc:
        print(f"unhealthy: parse-dmarc API unreachable: {exc}", file=sys.stderr)
        return 1
    if not 200 <= status < 300:
        print(f"unhealthy: parse-dmarc API returned HTTP {status}", file=sys.stderr)
        return 1
    try:
        json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        print("unhealthy: parse-dmarc API returned invalid JSON", file=sys.stderr)
        return 1
    print("healthy: parse-dmarc API responding")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="parse-dmarc-gate")
    parser.add_argument("--health", action="store_true", help="probe the local API and exit")
    args = parser.parse_args(argv)
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    if args.health:
        return run_health()
    wait_for_imap()
    os.execv(BINARY, [BINARY, "--config=/app/config.json"])


if __name__ == "__main__":
    raise SystemExit(main())

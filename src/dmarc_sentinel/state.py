"""SQLite-backed notifier state.

Tracks which source IPs were already alerted, de-duplicates repeated
alerts per rule, remembers when the weekly recap was last sent, and
keeps an alert log used by the recap and by operators.
"""

from __future__ import annotations

import sqlite3
from datetime import datetime
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS seen_sources (
    ip TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alert_state (
    key TEXT PRIMARY KEY,
    last_sent REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS alert_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    rule TEXT NOT NULL,
    summary TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class State:
    def __init__(self, path: str) -> None:
        parent = Path(path).parent
        parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    # --- seen sources ---------------------------------------------------
    def seen_sources(self) -> set[str]:
        rows = self.conn.execute("SELECT ip FROM seen_sources").fetchall()
        return {row["ip"] for row in rows}

    def is_source_seen(self, ip: str) -> bool:
        row = self.conn.execute("SELECT 1 FROM seen_sources WHERE ip = ?", (ip,)).fetchone()
        return row is not None

    def mark_source_seen(self, ip: str, now: datetime) -> None:
        self.conn.execute(
            "INSERT OR IGNORE INTO seen_sources (ip, first_seen) VALUES (?, ?)",
            (ip, now.isoformat(timespec="seconds")),
        )
        self.conn.commit()

    # --- alert de-duplication -------------------------------------------
    def last_alert(self, key: str) -> float | None:
        row = self.conn.execute(
            "SELECT last_sent FROM alert_state WHERE key = ?", (key,)
        ).fetchone()
        return row["last_sent"] if row else None

    def set_alert(self, key: str, ts: float) -> None:
        self.conn.execute(
            "INSERT INTO alert_state (key, last_sent) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET last_sent = excluded.last_sent",
            (key, ts),
        )
        self.conn.commit()

    # --- alert log --------------------------------------------------------
    def log_alert(self, ts: float, rule: str, summary: str) -> None:
        self.conn.execute(
            "INSERT INTO alert_log (ts, rule, summary) VALUES (?, ?, ?)",
            (ts, rule, summary),
        )
        self.conn.commit()

    def alerts_since(self, ts: float) -> list[sqlite3.Row]:
        return self.conn.execute(
            "SELECT ts, rule, summary FROM alert_log WHERE ts >= ? ORDER BY ts",
            (ts,),
        ).fetchall()

    # --- generic key/value metadata ---------------------------------------
    def get_meta(self, key: str, default: str | None = None) -> str | None:
        row = self.conn.execute("SELECT value FROM meta WHERE key = ?", (key,)).fetchone()
        return row["value"] if row else default

    def set_meta(self, key: str, value: str) -> None:
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES (?, ?) "
            "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
        self.conn.commit()

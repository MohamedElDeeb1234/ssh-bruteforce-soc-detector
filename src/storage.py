"""Local SQLite persistence for analyst reviews and analysis runs.

Only metadata is stored (alert id, status, analyst note, run summaries). Raw
log content is never written to the database. All queries use parameters
(``?``) - user input is never concatenated into SQL.
"""

from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path

from .utils import DEFAULT_DB_PATH, REVIEW_STATUSES

SCHEMA = """
CREATE TABLE IF NOT EXISTS alert_reviews (
    alert_id    TEXT PRIMARY KEY,
    rule_id     TEXT NOT NULL,
    status      TEXT NOT NULL,
    analyst     TEXT NOT NULL DEFAULT '',
    note        TEXT NOT NULL DEFAULT '',
    updated_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS review_history (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id    TEXT NOT NULL,
    status      TEXT NOT NULL,
    analyst     TEXT NOT NULL DEFAULT '',
    note        TEXT NOT NULL DEFAULT '',
    changed_at  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS analysis_runs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    run_at        TEXT NOT NULL,
    source_name   TEXT NOT NULL,
    total_lines   INTEGER NOT NULL,
    auth_events   INTEGER NOT NULL,
    malformed     INTEGER NOT NULL,
    alerts        INTEGER NOT NULL,
    config_json   TEXT NOT NULL
);
"""

MAX_NOTE_LENGTH = 2000


class ReviewStore:
    """Thin wrapper around a SQLite file. Safe to create many times."""

    def __init__(self, db_path: str | Path = DEFAULT_DB_PATH) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect()) as conn, conn:
            conn.executescript(SCHEMA)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    # ---------------------------------------------------------------- reviews
    def save_review(self, alert_id: str, rule_id: str, status: str, analyst: str = "", note: str = "") -> None:
        if status not in REVIEW_STATUSES:
            raise ValueError(f"Unknown review status '{status}'. Allowed: {REVIEW_STATUSES}")
        if not alert_id:
            raise ValueError("alert_id is required")
        analyst = analyst.strip()[:100]
        note = note.strip()[:MAX_NOTE_LENGTH]
        now = datetime.now().isoformat(timespec="seconds")
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT INTO alert_reviews (alert_id, rule_id, status, analyst, note, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(alert_id) DO UPDATE SET "
                "status=excluded.status, analyst=excluded.analyst, note=excluded.note, updated_at=excluded.updated_at",
                (alert_id, rule_id, status, analyst, note, now))
            conn.execute(
                "INSERT INTO review_history (alert_id, status, analyst, note, changed_at) VALUES (?, ?, ?, ?, ?)",
                (alert_id, status, analyst, note, now))

    def get_review(self, alert_id: str) -> dict | None:
        with closing(self._connect()) as conn:
            row = conn.execute("SELECT * FROM alert_reviews WHERE alert_id = ?", (alert_id,)).fetchone()
        return dict(row) if row else None

    def get_reviews(self) -> dict[str, dict]:
        with closing(self._connect()) as conn:
            rows = conn.execute("SELECT * FROM alert_reviews").fetchall()
        return {r["alert_id"]: dict(r) for r in rows}

    def get_history(self, alert_id: str) -> list[dict]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT status, analyst, note, changed_at FROM review_history WHERE alert_id = ? ORDER BY id DESC",
                (alert_id,)).fetchall()
        return [dict(r) for r in rows]

    def delete_all_reviews(self) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute("DELETE FROM alert_reviews")
            conn.execute("DELETE FROM review_history")

    # ------------------------------------------------------------------- runs
    def record_run(self, source_name: str, total_lines: int, auth_events: int, malformed: int,
                   alerts: int, config_json: str) -> None:
        with closing(self._connect()) as conn, conn:
            conn.execute(
                "INSERT INTO analysis_runs (run_at, source_name, total_lines, auth_events, malformed, alerts, config_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (datetime.now().isoformat(timespec="seconds"), source_name[:255], total_lines, auth_events,
                 malformed, alerts, config_json))

    def recent_runs(self, limit: int = 20) -> list[dict]:
        with closing(self._connect()) as conn:
            rows = conn.execute("SELECT * FROM analysis_runs ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
        return [dict(r) for r in rows]

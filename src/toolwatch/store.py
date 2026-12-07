"""Local SQLite history. Not a replicated monitoring backend."""
import json
import sqlite3
from datetime import datetime, timezone

from .probe import LIMITS


def latest_status(db_path):
    rows = _latest_rows(db_path)
    return {
        "observed_at": rows[0]["checked_at"] if rows else None,
        "observer": "single-location",
        "limits": list(LIMITS),
        "targets": [json.loads(row["detail_json"]) for row in rows],
    }


def list_drift(db_path):
    return [
        row for row in latest_status(db_path)["targets"]
        if row.get("status") in ("drift", "schema_change") or row.get("drift")
    ]


class Store:
    def __init__(self, path):
        self.path = path
        con = self._connect()
        try:
            con.execute(
                """CREATE TABLE IF NOT EXISTS checks (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    checked_at TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    status TEXT NOT NULL,
                    http_status INTEGER,
                    latency_ms REAL,
                    drift INTEGER NOT NULL,
                    detail_json TEXT NOT NULL
                )"""
            )
            con.execute(
                """CREATE TABLE IF NOT EXISTS snapshots (
                    target_id TEXT PRIMARY KEY,
                    shape_json TEXT,
                    tools_json TEXT,
                    saved_at TEXT NOT NULL
                )"""
            )
            con.commit()
        finally:
            con.close()

    def _connect(self):
        con = sqlite3.connect(self.path)
        con.row_factory = sqlite3.Row
        return con

    def snapshot(self, target_id):
        con = self._connect()
        try:
            row = con.execute(
                "SELECT shape_json, tools_json FROM snapshots WHERE target_id = ?",
                (target_id,),
            ).fetchone()
        finally:
            con.close()
        if row is None:
            return None
        return {
            "shape": json.loads(row["shape_json"]) if row["shape_json"] else None,
            "tools": json.loads(row["tools_json"]) if row["tools_json"] else None,
        }

    def save_snapshot(self, target_id, shape, tools):
        now = datetime.now(timezone.utc).isoformat()
        con = self._connect()
        try:
            con.execute(
                """INSERT INTO snapshots (target_id, shape_json, tools_json, saved_at)
                   VALUES (?, ?, ?, ?)
                   ON CONFLICT(target_id) DO UPDATE SET
                     shape_json = excluded.shape_json,
                     tools_json = excluded.tools_json,
                     saved_at = excluded.saved_at""",
                (
                    target_id,
                    json.dumps(shape) if shape is not None else None,
                    json.dumps(tools) if tools is not None else None,
                    now,
                ),
            )
            con.commit()
        finally:
            con.close()

    def record(self, checked_at, row):
        drifted = 1 if row.get("drift") or row.get("status") in ("drift", "schema_change") else 0
        con = self._connect()
        try:
            con.execute(
                """INSERT INTO checks
                   (checked_at, target_id, kind, status, http_status, latency_ms, drift, detail_json)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    checked_at,
                    row.get("id"),
                    row.get("kind"),
                    row.get("status"),
                    row.get("http_status"),
                    row.get("latency_ms"),
                    drifted,
                    json.dumps(row),
                ),
            )
            con.commit()
        finally:
            con.close()


def _latest_rows(db_path):
    Store(db_path)
    con = sqlite3.connect(db_path)
    try:
        con.row_factory = sqlite3.Row
        return list(con.execute(
            """SELECT checked_at, detail_json FROM checks
               WHERE id IN (SELECT MAX(id) FROM checks GROUP BY target_id)
               ORDER BY target_id"""
        ))
    finally:
        con.close()

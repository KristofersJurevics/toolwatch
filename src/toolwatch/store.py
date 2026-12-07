"""Local SQLite history. Not a replicated monitoring backend."""
import json
import os
import sqlite3
import stat
import subprocess
from datetime import datetime, timezone
from pathlib import Path

from .probe import LIMITS


def default_db_path():
    """History file under the user data directory, never the repository.

    Windows does not enforce Unix mode bits. ``Store`` removes inherited ACLs
    and grants the current user full control. Elsewhere the file is mode 0600.
    """
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    else:
        base = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    return Path(base) / "toolwatch" / "history.sqlite"


def restrict_to_owner(path):
    path = Path(path)
    if os.name == "nt":
        _windows_owner_only(path)
        return
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)


def _windows_owner_only(path):
    user = os.environ.get("USERNAME")
    domain = os.environ.get("USERDOMAIN")
    if not user:
        raise OSError("cannot determine the current user to lock the history database")
    principal = f"{domain}\\{user}" if domain else user
    result = subprocess.run(
        ["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:(F)"],
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
    )
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "icacls failed").strip()
        raise OSError(f"could not restrict history database permissions: {detail}")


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
        self._prepare()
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
        restrict_to_owner(self.path)

    def _prepare(self):
        path = Path(self.path)
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            fd = os.open(str(path), os.O_CREAT | os.O_RDWR, 0o600)
            os.close(fd)
            restrict_to_owner(path)
        elif _is_sqlite(path):
            restrict_to_owner(path)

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
        restrict_to_owner(self.path)


def _is_sqlite(path):
    try:
        with open(path, "rb") as handle:
            return handle.read(16).startswith(b"SQLite format 3")
    except OSError:
        return False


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

#!/usr/bin/env python3
"""
Session/project catalog — a thin index over the per-session JSON blob folders.

Why this exists: session listing used to walk *every* session directory and
parse *every* info.json on startup and on every `/sessions` (O(n) disk scan),
and "project" was just a bare string with no registry. This is an indexed
SQLite catalog so listing/onboarding is an exact-match query, not a disk walk.

The JSON blobs under <palace>/sessions/<id>/ remain the source of truth; this
catalog only mirrors metadata (title, target, status, counts, dir). If the
catalog is ever lost it can be rebuilt from the blobs via `migrate_from_dir`.

ponytail: stdlib sqlite3, single-file DB, process-local. Ceiling = one host,
no concurrent writers across machines. Upgrade path = swap this one class for
a psycopg-backed one (same method surface) if a shared team-server is ever
wanted. Kept deliberately thin so that swap stays contained.
"""

import sqlite3
import time
from pathlib import Path
from typing import List, Optional, Dict, Any, Union

_SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
  id           TEXT PRIMARY KEY,
  name         TEXT NOT NULL,
  created_at   REAL,
  last_opened_at REAL
);
CREATE TABLE IF NOT EXISTS sessions (
  id             TEXT PRIMARY KEY,
  project_id     TEXT REFERENCES projects(id),
  title          TEXT,
  target         TEXT,
  status         TEXT DEFAULT 'idle',   -- idle | running | done | stopped
  created_at     REAL,
  updated_at     REAL,
  findings_count INTEGER DEFAULT 0,
  dir            TEXT,                  -- path to the JSON blob folder (source of truth)
  archived_at    REAL
);
CREATE INDEX IF NOT EXISTS idx_sessions_project
  ON sessions(project_id, updated_at DESC);
"""

_VALID_STATUS = {"idle", "running", "done", "stopped"}


class Catalog:
    """Indexed catalog over the session blob folders. All reads are
    exact-match or index-ordered — never a directory walk."""

    def __init__(self, db_path: Union[str, Path]):
        self.db_path = Path(db_path).expanduser()
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False: the async console may touch this from the
        # loop's default executor; a single process-local connection is fine.
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    def close(self):
        self._conn.close()

    # ---- projects -------------------------------------------------------
    def upsert_project(self, project_id: str, name: Optional[str] = None) -> None:
        now = time.time()
        self._conn.execute(
            """INSERT INTO projects (id, name, created_at, last_opened_at)
               VALUES (?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET name=excluded.name""",
            (project_id, name or project_id, now, now),
        )
        self._conn.commit()

    def touch_project(self, project_id: str) -> None:
        self._conn.execute(
            "UPDATE projects SET last_opened_at=? WHERE id=?",
            (time.time(), project_id),
        )
        self._conn.commit()

    def list_projects(self) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            "SELECT * FROM projects ORDER BY last_opened_at DESC"
        ).fetchall()
        return [dict(r) for r in rows]

    # ---- sessions -------------------------------------------------------
    def upsert_session(
        self,
        session_id: str,
        project_id: str,
        title: Optional[str] = None,
        target: Optional[str] = None,
        dir: Optional[str] = None,
        created_at: Optional[float] = None,
        updated_at: Optional[float] = None,
        status: str = "idle",
        findings_count: int = 0,
    ) -> None:
        if status not in _VALID_STATUS:
            raise ValueError(f"invalid status {status!r}")
        # Make sure the project row exists so the FK/listing is coherent.
        self.upsert_project(project_id)
        now = time.time()
        self._conn.execute(
            """INSERT INTO sessions
                 (id, project_id, title, target, status,
                  created_at, updated_at, findings_count, dir)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET
                 project_id=excluded.project_id,
                 title=excluded.title,
                 target=excluded.target,
                 updated_at=excluded.updated_at,
                 findings_count=excluded.findings_count,
                 dir=excluded.dir""",
            (
                session_id, project_id, title, target, status,
                created_at or now, updated_at or now, findings_count, dir,
            ),
        )
        self._conn.commit()

    def get_session_row(self, session_id: str) -> Optional[Dict[str, Any]]:
        row = self._conn.execute(
            "SELECT * FROM sessions WHERE id=?", (session_id,)
        ).fetchone()
        return dict(row) if row else None

    def list_sessions(
        self,
        project_id: Optional[str] = None,
        limit: int = 100,
        include_archived: bool = False,
    ) -> List[Dict[str, Any]]:
        clauses, params = [], []
        if project_id is not None:
            clauses.append("project_id=?")
            params.append(project_id)
        if not include_archived:
            clauses.append("archived_at IS NULL")
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        params.append(limit)
        rows = self._conn.execute(
            f"SELECT * FROM sessions{where} ORDER BY updated_at DESC LIMIT ?",
            params,
        ).fetchall()
        return [dict(r) for r in rows]

    def set_status(self, session_id: str, status: str) -> None:
        if status not in _VALID_STATUS:
            raise ValueError(f"invalid status {status!r}")
        self._conn.execute(
            "UPDATE sessions SET status=?, updated_at=? WHERE id=?",
            (status, time.time(), session_id),
        )
        self._conn.commit()

    def set_findings(self, session_id: str, n: int) -> None:
        self._conn.execute(
            "UPDATE sessions SET findings_count=?, updated_at=? WHERE id=?",
            (n, time.time(), session_id),
        )
        self._conn.commit()

    def touch_session(self, session_id: str) -> None:
        self._conn.execute(
            "UPDATE sessions SET updated_at=? WHERE id=?",
            (time.time(), session_id),
        )
        self._conn.commit()

    def archive(self, session_id: str) -> None:
        self._conn.execute(
            "UPDATE sessions SET archived_at=? WHERE id=?",
            (time.time(), session_id),
        )
        self._conn.commit()

    def delete(self, session_id: str) -> None:
        self._conn.execute("DELETE FROM sessions WHERE id=?", (session_id,))
        self._conn.commit()

    # ---- rebuild from blobs (migration / recovery) ----------------------
    def migrate_from_dir(self, sessions_root: Union[str, Path]) -> int:
        """Idempotent: scan <sessions_root>/*/info.json and upsert a row for
        each. The blobs stay the source of truth; this only (re)builds the
        index. Returns the number of sessions catalogued."""
        import json

        root = Path(sessions_root).expanduser()
        if not root.exists():
            return 0
        n = 0
        for session_dir in root.iterdir():
            info_file = session_dir / "info.json"
            if not info_file.is_file():
                continue
            try:
                info = json.loads(info_file.read_text())
            except Exception:
                continue
            sid = info.get("id") or session_dir.name
            self.upsert_session(
                session_id=sid,
                project_id=info.get("project_id") or "default",
                title=info.get("title"),
                target=_read_target(session_dir),
                dir=str(session_dir),
                created_at=info.get("time_created"),
                updated_at=info.get("time_updated"),
                findings_count=_count_vulns(session_dir),
            )
            if info.get("time_archived"):
                self.archive(sid)
            n += 1
        return n


def _read_target(session_dir: Path) -> Optional[str]:
    """Best-effort pull of the target URL from the session's memory.json."""
    import json

    mem = session_dir / "memory.json"
    if not mem.is_file():
        return None
    try:
        data = json.loads(mem.read_text())
    except Exception:
        return None
    val = data.get("target")
    if isinstance(val, dict):  # memory values may be wrapped
        val = val.get("value") or val.get("target")
    return val if isinstance(val, str) else None


def _count_vulns(session_dir: Path) -> int:
    """Count confirmed vulnerabilities from the vulns room state."""
    import json

    state = session_dir / "vulnerabilities" / "state.json"
    if not state.is_file():
        return 0
    try:
        data = json.loads(state.read_text())
    except Exception:
        return 0
    return len(data) if isinstance(data, (dict, list)) else 0


# ---- self-check ---------------------------------------------------------
if __name__ == "__main__":
    import tempfile

    with tempfile.TemporaryDirectory() as d:
        c = Catalog(Path(d) / "catalog.db")
        c.upsert_session("s1", "proj-a", title="first", target="http://x")
        c.upsert_session("s2", "proj-a", title="second")
        c.upsert_session("s3", "proj-b", title="other")
        assert len(c.list_sessions()) == 3
        assert len(c.list_sessions(project_id="proj-a")) == 2
        c.set_status("s1", "running")
        assert c.get_session_row("s1")["status"] == "running"
        c.set_findings("s1", 5)
        assert c.get_session_row("s1")["findings_count"] == 5
        c.archive("s2")
        assert len(c.list_sessions(project_id="proj-a")) == 1
        assert len(c.list_sessions(project_id="proj-a", include_archived=True)) == 2
        c.delete("s3")
        assert c.get_session_row("s3") is None
        assert {p["id"] for p in c.list_projects()} == {"proj-a", "proj-b"}
        print("catalog self-check OK")

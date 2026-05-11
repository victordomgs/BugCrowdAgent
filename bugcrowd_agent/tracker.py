"""Tracker SQLite para assets, findings y evidencias."""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

DEFAULT_DB = Path(__file__).parent / "data" / "tracker.db"

SCHEMA = """
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    host TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL DEFAULT 'web',          -- web, api, mobile, dns
    in_scope INTEGER NOT NULL DEFAULT 1,
    notes TEXT,
    tags TEXT,                                  -- JSON list
    added_at TEXT NOT NULL,
    last_seen_at TEXT
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER REFERENCES assets(id) ON DELETE SET NULL,
    title TEXT NOT NULL,
    vrt_id TEXT,                                -- e.g. server_side_injection.sql_injection
    priority TEXT,                              -- P1..P5
    cvss_vector TEXT,
    cvss_score REAL,
    status TEXT NOT NULL DEFAULT 'draft',       -- draft, validated, reported, accepted, duplicate, na, resolved
    summary TEXT,
    impact TEXT,
    repro_steps TEXT,
    remediation TEXT,
    references_text TEXT,
    bugcrowd_url TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER REFERENCES findings(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,                          -- request, response, screenshot, note
    path_or_text TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS methodology_runs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id INTEGER REFERENCES assets(id) ON DELETE CASCADE,
    category TEXT NOT NULL,                      -- web_application, api, mobile, dns_infra
    item TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',      -- pending, in_progress, done, na
    notes TEXT,
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_findings_asset ON findings(asset_id);
CREATE INDEX IF NOT EXISTS idx_method_asset ON methodology_runs(asset_id);
"""


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Tracker:
    def __init__(self, db_path: Path | str | None = None):
        self.db_path = Path(db_path) if db_path else DEFAULT_DB
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.executescript(SCHEMA)

    @contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys = ON")
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    # ---------------- Assets -----------------------------------------------
    def add_asset(self, host: str, kind: str = "web", in_scope: bool = True,
                  notes: str = "", tags: list[str] | None = None) -> int:
        with self._conn() as c:
            cur = c.execute(
                """INSERT INTO assets (host, kind, in_scope, notes, tags, added_at, last_seen_at)
                   VALUES (?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT(host) DO UPDATE SET
                       kind=excluded.kind,
                       in_scope=excluded.in_scope,
                       notes=excluded.notes,
                       tags=excluded.tags,
                       last_seen_at=excluded.last_seen_at
                """,
                (host.lower().strip(), kind, int(in_scope), notes,
                 json.dumps(tags or []), now(), now()),
            )
            return cur.lastrowid or self._asset_id(host)

    def _asset_id(self, host: str) -> int:
        with self._conn() as c:
            row = c.execute("SELECT id FROM assets WHERE host=?", (host.lower(),)).fetchone()
            return int(row["id"]) if row else 0

    def list_assets(self, only_in_scope: bool = False) -> list[dict[str, Any]]:
        sql = "SELECT * FROM assets"
        if only_in_scope:
            sql += " WHERE in_scope=1"
        sql += " ORDER BY host"
        with self._conn() as c:
            return [dict(r) for r in c.execute(sql).fetchall()]

    # ---------------- Findings ---------------------------------------------
    def add_finding(self, **kwargs: Any) -> int:
        kwargs.setdefault("status", "draft")
        kwargs["created_at"] = now()
        kwargs["updated_at"] = now()
        cols = ["asset_id", "title", "vrt_id", "priority", "cvss_vector", "cvss_score",
                "status", "summary", "impact", "repro_steps", "remediation",
                "references_text", "bugcrowd_url", "created_at", "updated_at"]
        values = [kwargs.get(c) for c in cols]
        placeholders = ", ".join("?" for _ in cols)
        with self._conn() as c:
            cur = c.execute(
                f"INSERT INTO findings ({', '.join(cols)}) VALUES ({placeholders})",
                values,
            )
            return cur.lastrowid

    def update_finding(self, finding_id: int, **fields: Any) -> None:
        if not fields:
            return
        fields["updated_at"] = now()
        sets = ", ".join(f"{k}=?" for k in fields)
        with self._conn() as c:
            c.execute(f"UPDATE findings SET {sets} WHERE id=?", (*fields.values(), finding_id))

    def get_finding(self, finding_id: int) -> dict[str, Any] | None:
        with self._conn() as c:
            row = c.execute(
                """SELECT f.*, a.host AS asset_host
                   FROM findings f LEFT JOIN assets a ON f.asset_id=a.id
                   WHERE f.id=?""",
                (finding_id,),
            ).fetchone()
            return dict(row) if row else None

    def list_findings(self, status: str | None = None) -> list[dict[str, Any]]:
        sql = ("SELECT f.id, f.title, f.priority, f.status, f.vrt_id, a.host AS asset_host "
               "FROM findings f LEFT JOIN assets a ON f.asset_id=a.id")
        params: tuple[Any, ...] = ()
        if status:
            sql += " WHERE f.status=?"
            params = (status,)
        sql += " ORDER BY f.priority, f.id"
        with self._conn() as c:
            return [dict(r) for r in c.execute(sql, params).fetchall()]

    # ---------------- Evidence ---------------------------------------------
    def add_evidence(self, finding_id: int, kind: str, path_or_text: str) -> int:
        with self._conn() as c:
            cur = c.execute(
                "INSERT INTO evidence (finding_id, kind, path_or_text, created_at) VALUES (?, ?, ?, ?)",
                (finding_id, kind, path_or_text, now()),
            )
            return cur.lastrowid

    def list_evidence(self, finding_id: int) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM evidence WHERE finding_id=? ORDER BY id", (finding_id,)
            ).fetchall()
            return [dict(r) for r in rows]

    # ---------------- Methodology ------------------------------------------
    def seed_methodology(self, asset_id: int, category: str, items: list[str]) -> int:
        inserted = 0
        with self._conn() as c:
            for item in items:
                exists = c.execute(
                    "SELECT 1 FROM methodology_runs WHERE asset_id=? AND category=? AND item=?",
                    (asset_id, category, item),
                ).fetchone()
                if exists:
                    continue
                c.execute(
                    """INSERT INTO methodology_runs
                       (asset_id, category, item, status, notes, updated_at)
                       VALUES (?, ?, ?, 'pending', NULL, ?)""",
                    (asset_id, category, item, now()),
                )
                inserted += 1
        return inserted

    def update_method_item(self, run_id: int, status: str, notes: str | None = None) -> None:
        with self._conn() as c:
            c.execute(
                "UPDATE methodology_runs SET status=?, notes=COALESCE(?, notes), updated_at=? WHERE id=?",
                (status, notes, now(), run_id),
            )

    def methodology_for_asset(self, asset_id: int) -> list[dict[str, Any]]:
        with self._conn() as c:
            rows = c.execute(
                "SELECT * FROM methodology_runs WHERE asset_id=? ORDER BY category, id",
                (asset_id,),
            ).fetchall()
            return [dict(r) for r in rows]

    def methodology_coverage(self, asset_id: int) -> dict[str, dict[str, int]]:
        coverage: dict[str, dict[str, int]] = {}
        for r in self.methodology_for_asset(asset_id):
            cat = r["category"]
            coverage.setdefault(cat, {"pending": 0, "in_progress": 0, "done": 0, "na": 0})
            coverage[cat][r["status"]] = coverage[cat].get(r["status"], 0) + 1
        return coverage

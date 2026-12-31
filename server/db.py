"""SQLite-backed scan history store."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = ROOT / "server" / "seclite.db"


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _connect() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scans (
                id           INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id      TEXT NOT NULL UNIQUE,
                hostname     TEXT,
                score        INTEGER,
                coverage     INTEGER,
                scan_time    TEXT,
                duration_s   REAL,
                context      TEXT,
                version      TEXT,
                json_path    TEXT,
                html_path    TEXT,
                created_at   TEXT DEFAULT (datetime('now'))
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_scan_time ON scans(scan_time)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_scans_hostname ON scans(hostname)"
        )
        # Migration for databases created before the html_path column existed.
        _migrate_scans_table(conn)
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS live_samples (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id       TEXT NOT NULL,
                ts            INTEGER NOT NULL,
                mem_used_pct  INTEGER,
                cpu_pct       INTEGER,
                net_up_rate   TEXT,
                net_down_rate TEXT,
                connections   INTEGER,
                disk_used_pct INTEGER,
                uptime        TEXT,
                raw_json      TEXT,
                created_at    TEXT DEFAULT (datetime('now'))
            )
            """
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_live_samples_scan_ts ON live_samples(scan_id, ts DESC)"
        )


def _first(d: dict[str, Any], *keys: str) -> Any:
    for k in keys:
        if k in d and d[k] is not None:
            return d[k]
    return None


def _migrate_scans_table(conn: sqlite3.Connection) -> None:
    cols = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
    if "html_path" not in cols:
        conn.execute("ALTER TABLE scans ADD COLUMN html_path TEXT")


def insert_scan(payload: dict[str, Any]) -> int:
    meta = payload.get("meta", {})
    artefacts = payload.get("_artefacts", {})
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO scans (scan_id, hostname, score, coverage, scan_time,
                               duration_s, context, version, json_path, html_path)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                _first(meta, "scanId", "ScanId"),
                _first(meta, "Hostname", "hostname"),
                payload.get("score"),
                payload.get("coverage"),
                _first(meta, "ScanTime", "scanTime"),
                _first(meta, "Duration", "duration"),
                _first(meta, "Context", "context"),
                _first(meta, "Version", "version"),
                artefacts.get("json"),
                artefacts.get("html"),
            ),
        )
        return int(cur.lastrowid)


def list_scans(limit: int = 50) -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT id, scan_id, hostname, score, coverage, scan_time,
                   duration_s, context, version, html_path, created_at
            FROM scans
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(r) for r in rows]


def get_scan(scan_id: int) -> dict[str, Any] | None:
    with _connect() as conn:
        row = conn.execute(
            """
            SELECT id, scan_id, hostname, score, coverage, scan_time,
                   duration_s, context, version, json_path, html_path, created_at
            FROM scans
            WHERE id = ?
            """,
            (scan_id,),
        ).fetchone()
    return dict(row) if row else None


def insert_live_sample(scan_id: str, sample: dict[str, Any]) -> int:
    mem = sample.get("mem") or {}
    cpu = sample.get("cpu") or {}
    net = sample.get("net") or {}
    status = net.get("status") or {}
    volumes = sample.get("volumes") or []
    disk_pct = None
    if volumes:
        disk_pct = int(volumes[0].get("usedPct", 0))
    with _connect() as conn:
        cur = conn.execute(
            """
            INSERT INTO live_samples (scan_id, ts, mem_used_pct, cpu_pct,
                                      net_up_rate, net_down_rate, connections,
                                      disk_used_pct, uptime, raw_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                sample.get("ts"),
                mem.get("usedPct"),
                cpu.get("pct"),
                net.get("upRate"),
                net.get("downRate"),
                net.get("connections"),
                disk_pct,
                sample.get("uptime"),
                json.dumps(sample, default=str),
            ),
        )
        return int(cur.lastrowid)


def get_telemetry(scan_id: str, limit: int = 100) -> list[dict[str, Any]]:
    with _connect() as conn:
        rows = conn.execute(
            """
            SELECT id, ts, mem_used_pct, cpu_pct, net_up_rate, net_down_rate,
                   connections, disk_used_pct, uptime, created_at
            FROM live_samples
            WHERE scan_id = ?
            ORDER BY ts DESC
            LIMIT ?
            """,
            (scan_id, limit),
        ).fetchall()
    return [dict(r) for r in rows]

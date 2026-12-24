"""SQLite connection and initialization helpers."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"


@contextmanager
def get_connection(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Open a short-lived WAL-mode SQLite connection with foreign keys enabled."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA journal_mode = WAL;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _migrate_scans_table_if_needed(conn: sqlite3.Connection) -> None:
    """Upgrade legacy scans tables to support partial/unsupported states and isolation columns."""
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='scans'"
    ).fetchone()
    if row is None or not row["sql"]:
        return
    table_sql = str(row["sql"])
    if "'unsupported'" in table_sql and "failed_stages" in table_sql and "isolation_mode" in table_sql:
        return

    existing_cols = {
        r["name"] for r in conn.execute("PRAGMA table_info(scans)").fetchall()
    }
    iso_expr = "isolation_mode" if "isolation_mode" in existing_cols else "NULL"
    failed_expr = "failed_stages" if "failed_stages" in existing_cols else "'[]'"

    conn.execute("PRAGMA foreign_keys = OFF;")
    conn.execute("DROP TABLE IF EXISTS scans_migrated;")
    conn.execute(
        """
        CREATE TABLE scans_migrated (
            scan_id TEXT PRIMARY KEY,
            filename TEXT NOT NULL,
            sha256 TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            device_info TEXT,
            status TEXT NOT NULL CHECK (
                status IN (
                    'queued',
                    'extracting',
                    'inventorying',
                    'scanning',
                    'completed',
                    'partial',
                    'failed',
                    'unsupported'
                )
            ),
            progress INTEGER NOT NULL DEFAULT 0 CHECK (progress >= 0 AND progress <= 100),
            stage_message TEXT NOT NULL DEFAULT 'Queued',
            extractor_engine TEXT,
            isolation_mode TEXT,
            failed_stages TEXT NOT NULL DEFAULT '[]',
            extraction_attempted INTEGER NOT NULL DEFAULT 0,
            extraction_succeeded INTEGER NOT NULL DEFAULT 0,
            extracted_files_count INTEGER NOT NULL DEFAULT 0,
            error_message TEXT,
            started_at TEXT,
            completed_at TEXT,
            duration_seconds REAL,
            created_at TEXT NOT NULL
        );
        """
    )
    conn.execute(
        f"""
        INSERT INTO scans_migrated (
            scan_id, filename, sha256, file_size, device_info, status, progress,
            stage_message, extractor_engine, isolation_mode, failed_stages,
            extraction_attempted, extraction_succeeded, extracted_files_count,
            error_message, started_at, completed_at, duration_seconds, created_at
        )
        SELECT
            scan_id, filename, sha256, file_size, device_info, status, progress,
            stage_message, extractor_engine, {iso_expr}, {failed_expr},
            extraction_attempted, extraction_succeeded, extracted_files_count,
            error_message, started_at, completed_at, duration_seconds, created_at
        FROM scans;
        """
    )
    conn.execute("DROP TABLE scans;")
    conn.execute("ALTER TABLE scans_migrated RENAME TO scans;")
    conn.execute("PRAGMA foreign_keys = ON;")


def init_db(db_path: Path) -> None:
    """Create the database directory, apply schema.sql, migrate legacy tables, and seed CVEs."""
    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    with get_connection(db_path) as conn:
        _migrate_scans_table_if_needed(conn)
        conn.executescript(schema_sql)
    from backend.database.cve_seed import seed_cve_database

    seed_cve_database(db_path)

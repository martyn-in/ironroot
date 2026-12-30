"""SQLite connection and initialization helpers."""

from __future__ import annotations

import sqlite3
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

SCHEMA_PATH = Path(__file__).resolve().parent / "schema.sql"
_INITIALIZED_DBS: set[tuple[str, int]] = set()


@contextmanager
def get_connection(db_path: Path) -> Iterator[sqlite3.Connection]:
    """Open a short-lived SQLite connection with foreign keys enabled."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=30.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _migrate_scans_table_if_needed(conn: sqlite3.Connection) -> None:
    """Upgrade legacy scans tables to support archive preprocessing statuses and metadata columns."""
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='scans'"
    ).fetchone()
    if row is None or not row["sql"]:
        return
    table_sql = str(row["sql"])
    if (
        "'awaiting_firmware_selection'" in table_sql
        and "'risk_scoring'" in table_sql
        and "archive_format" in table_sql
        and "selected_firmware_sha256" in table_sql
        and "failed_stages" in table_sql
        and "isolation_mode" in table_sql
    ):
        return

    existing_cols = {
        r["name"] for r in conn.execute("PRAGMA table_info(scans)").fetchall()
    }

    def _expr(col: str, default_sql: str) -> str:
        return col if col in existing_cols else default_sql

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
                    'validating',
                    'archive_preprocessing',
                    'firmware_discovery',
                    'awaiting_firmware_selection',
                    'extracting',
                    'inventorying',
                    'scanning',
                    'risk_scoring',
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
            created_at TEXT NOT NULL,
            is_archive INTEGER NOT NULL DEFAULT 0,
            archive_format TEXT,
            archive_extracted_size INTEGER,
            archive_entries_count INTEGER,
            archive_candidate_count INTEGER,
            archive_duration_seconds REAL,
            archive_isolation_mode TEXT,
            archive_warnings TEXT NOT NULL DEFAULT '[]',
            archive_failure_reason TEXT,
            archive_security_rejected INTEGER NOT NULL DEFAULT 0,
            selected_firmware_filename TEXT,
            selected_firmware_rel_path TEXT,
            selected_firmware_sha256 TEXT,
            selected_firmware_size INTEGER,
            selected_firmware_format TEXT
        );
        """
    )
    conn.execute(
        f"""
        INSERT INTO scans_migrated (
            scan_id, filename, sha256, file_size, device_info, status, progress,
            stage_message, extractor_engine, isolation_mode, failed_stages,
            extraction_attempted, extraction_succeeded, extracted_files_count,
            error_message, started_at, completed_at, duration_seconds, created_at,
            is_archive, archive_format, archive_extracted_size, archive_entries_count,
            archive_candidate_count, archive_duration_seconds, archive_isolation_mode,
            archive_warnings, archive_failure_reason, archive_security_rejected,
            selected_firmware_filename, selected_firmware_rel_path,
            selected_firmware_sha256, selected_firmware_size, selected_firmware_format
        )
        SELECT
            scan_id, filename, sha256, file_size, device_info, status, progress,
            stage_message, extractor_engine, {_expr("isolation_mode", "NULL")}, {_expr("failed_stages", "'[]'")},
            extraction_attempted, extraction_succeeded, extracted_files_count,
            error_message, started_at, completed_at, duration_seconds, created_at,
            {_expr("is_archive", "0")},
            {_expr("archive_format", "NULL")},
            {_expr("archive_extracted_size", "NULL")},
            {_expr("archive_entries_count", "NULL")},
            {_expr("archive_candidate_count", "NULL")},
            {_expr("archive_duration_seconds", "NULL")},
            {_expr("archive_isolation_mode", "NULL")},
            {_expr("archive_warnings", "'[]'")},
            {_expr("archive_failure_reason", "NULL")},
            {_expr("archive_security_rejected", "0")},
            {_expr("selected_firmware_filename", "NULL")},
            {_expr("selected_firmware_rel_path", "NULL")},
            {_expr("selected_firmware_sha256", "NULL")},
            {_expr("selected_firmware_size", "NULL")},
            {_expr("selected_firmware_format", "NULL")}
        FROM scans;
        """
    )
    conn.execute("DROP TABLE scans;")
    conn.execute("ALTER TABLE scans_migrated RENAME TO scans;")
    conn.commit()
    conn.execute("PRAGMA foreign_keys = ON;")


def _migrate_findings_table_if_needed(conn: sqlite3.Connection) -> None:
    """Add priority_reason, remediation_checklist, and verification_steps columns if missing."""
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='findings'"
    ).fetchone()
    if row is None:
        return
    existing_cols = {
        r["name"] for r in conn.execute("PRAGMA table_info(findings)").fetchall()
    }
    if "priority_reason" not in existing_cols:
        conn.execute("ALTER TABLE findings ADD COLUMN priority_reason TEXT NOT NULL DEFAULT '';")
    if "remediation_checklist" not in existing_cols:
        conn.execute("ALTER TABLE findings ADD COLUMN remediation_checklist TEXT NOT NULL DEFAULT '[]';")
    if "verification_steps" not in existing_cols:
        conn.execute("ALTER TABLE findings ADD COLUMN verification_steps TEXT NOT NULL DEFAULT '[]';")
    if "device_class_highlighted" not in existing_cols:
        conn.execute("ALTER TABLE findings ADD COLUMN device_class_highlighted INTEGER NOT NULL DEFAULT 0;")


def _ensure_scans_optional_columns(conn: sqlite3.Connection) -> None:
    """Add optional non-breaking columns to scans if missing."""
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type='table' AND name='scans'"
    ).fetchone()
    if row is None:
        return
    existing_cols = {
        r["name"] for r in conn.execute("PRAGMA table_info(scans)").fetchall()
    }
    if "device_class" not in existing_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN device_class TEXT;")
    if "ml_skip_reason" not in existing_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN ml_skip_reason TEXT;")


def init_db(db_path: Path) -> None:
    """Create the database directory, apply schema.sql, migrate legacy tables, and seed CVEs."""
    resolved = str(db_path.resolve())
    if db_path.exists():
        try:
            key = (resolved, db_path.stat().st_ino)
        except OSError:
            key = None
        if key is not None and key in _INITIALIZED_DBS:
            return

    schema_sql = SCHEMA_PATH.read_text(encoding="utf-8")
    with get_connection(db_path) as conn:
        conn.execute("PRAGMA journal_mode = WAL;")
        _migrate_scans_table_if_needed(conn)
        _ensure_scans_optional_columns(conn)
        _migrate_findings_table_if_needed(conn)
        conn.executescript(schema_sql)
    from backend.database.cve_seed import seed_cve_database

    seed_cve_database(db_path)
    if db_path.exists():
        try:
            _INITIALIZED_DBS.add((resolved, db_path.stat().st_ino))
        except OSError:
            pass

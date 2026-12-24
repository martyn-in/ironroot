"""SQLite repository functions for scans, inventory files, and findings."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional, Union

from backend.database.db import get_connection
from backend.models import (
    FileType,
    Finding,
    FindingCategory,
    FindingConfidence,
    FindingSeverity,
    FindingStatus,
    InventoryFile,
    InventorySummary,
    ScanRecord,
    SeveritySummary,
)
from backend.scanners.risk_scoring import finding_sort_key

_ALLOWED_SCAN_UPDATE_FIELDS = frozenset(
    {
        "device_info",
        "status",
        "progress",
        "stage_message",
        "extractor_engine",
        "isolation_mode",
        "failed_stages",
        "extraction_attempted",
        "extraction_succeeded",
        "extracted_files_count",
        "error_message",
        "started_at",
        "completed_at",
        "duration_seconds",
    }
)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _serialize_priority(priority: Union[int, float, str]) -> str:
    return json.dumps(priority)


def _deserialize_priority(raw: str) -> Union[int, float, str]:
    try:
        val = json.loads(raw)
        if isinstance(val, (int, float, str)):
            return val
    except (json.JSONDecodeError, TypeError):
        pass
    return raw


def create_scan(
    db_path: Path,
    *,
    scan_id: str,
    filename: str,
    sha256: str,
    file_size: int,
    device_info: Optional[str] = None,
) -> ScanRecord:
    """Insert a new queued scan record."""
    created_at = utc_now_iso()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO scans (
                scan_id, filename, sha256, file_size, device_info,
                status, progress, stage_message, created_at
            ) VALUES (?, ?, ?, ?, ?, 'queued', 0, 'Queued for extraction', ?)
            """,
            (scan_id, filename, sha256, file_size, device_info, created_at),
        )
    record = get_scan(db_path, scan_id)
    assert record is not None
    return record


def update_scan(db_path: Path, scan_id: str, **fields: Any) -> None:
    """Update allowed fields on a scan record."""
    if not fields:
        return
    invalid = set(fields) - _ALLOWED_SCAN_UPDATE_FIELDS
    if invalid:
        raise ValueError(f"Unsupported scan update fields: {sorted(invalid)}")

    assignments = ", ".join(f"{key} = ?" for key in fields)
    values: list[Any] = []
    for key, val in fields.items():
        if key == "failed_stages" and isinstance(val, list):
            values.append(json.dumps(val))
        else:
            values.append(val)
    values.append(scan_id)
    with get_connection(db_path) as conn:
        conn.execute(f"UPDATE scans SET {assignments} WHERE scan_id = ?", values)


def get_scan(db_path: Path, scan_id: str) -> Optional[ScanRecord]:
    """Fetch a scan record along with aggregated inventory and severity summaries."""
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT * FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        if row is None:
            return None

        inv_rows = conn.execute(
            "SELECT file_type, COUNT(*) AS cnt FROM inventory_files WHERE scan_id = ? GROUP BY file_type",
            (scan_id,),
        ).fetchall()
        inv_counts: dict[str, int] = {r["file_type"]: int(r["cnt"]) for r in inv_rows}
        inv_summary = InventorySummary(
            total=sum(inv_counts.values()),
            binary=inv_counts.get("binary", 0),
            config_text=inv_counts.get("config_text", 0),
            library=inv_counts.get("library", 0),
            web_resource=inv_counts.get("web_resource", 0),
            other=inv_counts.get("other", 0),
        )

        sev_rows = conn.execute(
            "SELECT severity, COUNT(*) AS cnt FROM findings WHERE scan_id = ? GROUP BY severity",
            (scan_id,),
        ).fetchall()
        sev_counts: dict[str, int] = {r["severity"]: int(r["cnt"]) for r in sev_rows}
        sev_summary = SeveritySummary(
            critical=sev_counts.get("critical", 0),
            high=sev_counts.get("high", 0),
            medium=sev_counts.get("medium", 0),
            low=sev_counts.get("low", 0),
            unknown=sev_counts.get("unknown", 0),
        )

    raw_failed = row["failed_stages"] if "failed_stages" in row.keys() else "[]"
    try:
        parsed_failed = json.loads(raw_failed) if raw_failed else []
        failed_stages = [str(x) for x in parsed_failed] if isinstance(parsed_failed, list) else []
    except (json.JSONDecodeError, TypeError):
        failed_stages = []

    return ScanRecord(
        scan_id=row["scan_id"],
        filename=row["filename"],
        sha256=row["sha256"],
        file_size=row["file_size"],
        device_info=row["device_info"],
        status=row["status"],
        progress=row["progress"],
        stage_message=row["stage_message"],
        extractor_engine=row["extractor_engine"],
        isolation_mode=row["isolation_mode"] if "isolation_mode" in row.keys() else None,
        failed_stages=failed_stages,
        extraction_attempted=bool(row["extraction_attempted"]),
        extraction_succeeded=bool(row["extraction_succeeded"]),
        extracted_files_count=row["extracted_files_count"],
        error_message=row["error_message"],
        started_at=row["started_at"],
        completed_at=row["completed_at"],
        duration_seconds=row["duration_seconds"],
        created_at=row["created_at"],
        inventory_summary=inv_summary,
        severity_summary=sev_summary,
    )


def scan_exists(db_path: Path, scan_id: str) -> bool:
    with get_connection(db_path) as conn:
        row = conn.execute("SELECT 1 FROM scans WHERE scan_id = ?", (scan_id,)).fetchone()
        return row is not None


def replace_inventory_files(db_path: Path, scan_id: str, files: list[InventoryFile]) -> None:
    """Atomically replace all inventory records for a scan."""
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM inventory_files WHERE scan_id = ?", (scan_id,))
        if files:
            conn.executemany(
                """
                INSERT INTO inventory_files (scan_id, relative_path, file_type, size, sha256)
                VALUES (?, ?, ?, ?, ?)
                """,
                [(scan_id, f.relative_path, f.file_type, f.size, f.sha256) for f in files],
            )


def list_inventory_files(
    db_path: Path,
    scan_id: str,
    *,
    file_type: Optional[FileType] = None,
    limit: int = 500,
    offset: int = 0,
) -> tuple[list[InventoryFile], int]:
    """List inventory files for a scan with optional file_type filtering."""
    clauses = ["scan_id = ?"]
    params: list[Any] = [scan_id]
    if file_type is not None:
        clauses.append("file_type = ?")
        params.append(file_type)
    where_sql = " AND ".join(clauses)

    with get_connection(db_path) as conn:
        total_row = conn.execute(
            f"SELECT COUNT(*) AS cnt FROM inventory_files WHERE {where_sql}", params
        ).fetchone()
        total = int(total_row["cnt"]) if total_row else 0

        rows = conn.execute(
            f"""
            SELECT relative_path, file_type, size, sha256
            FROM inventory_files
            WHERE {where_sql}
            ORDER BY relative_path ASC
            LIMIT ? OFFSET ?
            """,
            [*params, limit, offset],
        ).fetchall()

    items = [
        InventoryFile(
            relative_path=r["relative_path"],
            file_type=r["file_type"],
            size=r["size"],
            sha256=r["sha256"],
        )
        for r in rows
    ]
    return items, total


def save_findings(db_path: Path, scan_id: str, findings: list[Finding]) -> None:
    """Atomically replace all findings for a scan."""
    now = utc_now_iso()
    with get_connection(db_path) as conn:
        conn.execute("DELETE FROM findings WHERE scan_id = ?", (scan_id,))
        if findings:
            conn.executemany(
                """
                INSERT INTO findings (
                    finding_id, scan_id, category, severity, confidence,
                    priority, evidence, status, remediation, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                [
                    (
                        f.finding_id,
                        scan_id,
                        f.category,
                        f.severity,
                        f.confidence,
                        _serialize_priority(f.priority),
                        f.evidence,
                        f.status,
                        f.remediation,
                        now,
                    )
                    for f in findings
                ],
            )


def list_findings(
    db_path: Path,
    scan_id: str,
    *,
    category: Optional[FindingCategory] = None,
    severity: Optional[FindingSeverity] = None,
    confidence: Optional[FindingConfidence] = None,
    status: Optional[FindingStatus] = None,
) -> list[Finding]:
    """Query findings for a scan with optional filters."""
    clauses = ["scan_id = ?"]
    params: list[Any] = [scan_id]
    if category is not None:
        clauses.append("category = ?")
        params.append(category)
    if severity is not None:
        clauses.append("severity = ?")
        params.append(severity)
    if confidence is not None:
        clauses.append("confidence = ?")
        params.append(confidence)
    if status is not None:
        clauses.append("status = ?")
        params.append(status)
    where_sql = " AND ".join(clauses)

    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT finding_id, scan_id, category, severity, confidence,
                   priority, evidence, status, remediation
            FROM findings
            WHERE {where_sql}
            ORDER BY finding_id ASC
            """,
            params,
        ).fetchall()

    items = [
        Finding(
            finding_id=r["finding_id"],
            scan_id=r["scan_id"],
            category=r["category"],
            severity=r["severity"],
            confidence=r["confidence"],
            priority=_deserialize_priority(r["priority"]),
            evidence=r["evidence"],
            status=r["status"],
            remediation=r["remediation"],
        )
        for r in rows
    ]
    items.sort(key=finding_sort_key)
    return items

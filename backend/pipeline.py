"""IronRoot static analysis pipeline orchestrator matching the 9-stage architecture flow.

1. Input (main.py) -> 2. Extraction -> 3. Inventory -> 4. Concurrent Security Scanning Modules
-> 5. Consolidated Findings (SQLite) -> 6. Risk Prioritization -> 7. Remediation Guidance
-> 8. Security Dashboard (API/UI) <- 9. Validation & Evaluation (validation.py)
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from typing import Optional

from backend.config import Settings, get_settings
from backend.database.repository import (
    replace_inventory_files,
    save_findings,
    update_scan,
    utc_now_iso,
)
from backend.extractor import UnsupportedFirmwareError, extract_firmware
from backend.inventory import build_inventory
from backend.models import Finding
from backend.scanners import BaseScanner, ScanContext
from backend.scanners.binary_analysis import BinaryAnalysisScanner
from backend.scanners.component_cve import ComponentCVEScanner
from backend.scanners.ml_triage import MLTriageScanner
from backend.scanners.risk_scoring import RemediationEngine, RiskScoringEngine
from backend.scanners.secrets_config import SecretsConfigScanner
from backend.scanners.yara_scanner import YaraPatternScanner


def default_scanners() -> list[BaseScanner]:
    return [
        SecretsConfigScanner(),
        ComponentCVEScanner(),
        BinaryAnalysisScanner(),
        YaraPatternScanner(),
        MLTriageScanner(),
    ]


def run_scanners_concurrent(
    scanners: list[BaseScanner],
    context: ScanContext,
) -> tuple[list[Finding], list[str]]:
    """Run independent scanner modules concurrently via threads with per-module exception handling.

    Note: Python threads share process memory (and GIL for pure Python bytecode), so this
    catches Python exceptions per module rather than providing OS-level process/memory isolation.
    """
    if not scanners:
        return [], []

    def _run_one(scanner: BaseScanner) -> tuple[list[Finding], Optional[str]]:
        try:
            return scanner.run(context), None
        except Exception as exc:
            return [], f"{scanner.name}: {str(exc)[:300]}"

    with ThreadPoolExecutor(max_workers=len(scanners)) as pool:
        futures = [pool.submit(_run_one, scanner) for scanner in scanners]
        results = [future.result() for future in futures]

    consolidated: list[Finding] = []
    failed_stages: list[str] = []
    for batch, err in results:
        consolidated.extend(batch)
        if err:
            failed_stages.append(err)
    return consolidated, failed_stages


def run_pipeline(scan_id: str, settings: Optional[Settings] = None) -> None:
    """Execute the full static analysis pipeline synchronously for a scan record."""
    cfg = settings or get_settings()
    t0 = time.monotonic()
    started_at = utc_now_iso()

    upload_dir = cfg.uploads_dir / scan_id
    extracted_dir = cfg.extracted_dir / scan_id

    try:
        candidates = [p for p in upload_dir.iterdir() if p.is_file()] if upload_dir.exists() else []
        if not candidates:
            raise FileNotFoundError(f"Uploaded firmware artifact missing for scan {scan_id}.")
        firmware_path = candidates[0]

        # 2. Extraction
        update_scan(
            cfg.db_path,
            scan_id,
            status="extracting",
            progress=10,
            extraction_attempted=1,
            started_at=started_at,
            stage_message="Extracting firmware image...",
        )
        result = extract_firmware(firmware_path, extracted_dir, cfg)

        # 3. File Inventory
        update_scan(
            cfg.db_path,
            scan_id,
            extractor_engine=result.engine,
            isolation_mode=result.isolation_mode,
            extraction_succeeded=1,
            status="inventorying",
            progress=35,
            stage_message="Building file inventory...",
        )
        inventory = build_inventory(result.extracted_dir)
        replace_inventory_files(cfg.db_path, scan_id, inventory)

        # 4. Concurrent Security Scanning Modules
        update_scan(
            cfg.db_path,
            scan_id,
            extracted_files_count=len(inventory),
            status="scanning",
            progress=55,
            stage_message="Running security scanners concurrently...",
        )
        context = ScanContext(
            scan_id=scan_id,
            firmware_path=firmware_path,
            extracted_dir=result.extracted_dir,
            inventory=inventory,
            settings=cfg,
        )
        raw_findings, failed_stages = run_scanners_concurrent(default_scanners(), context)

        # 5. Consolidated Findings (SQLite)
        update_scan(
            cfg.db_path,
            scan_id,
            progress=75,
            failed_stages=failed_stages,
            stage_message="Consolidating findings in SQLite...",
        )
        save_findings(cfg.db_path, scan_id, raw_findings)

        # 6. Risk Prioritization (severity, confidence, priority kept separate)
        update_scan(
            cfg.db_path,
            scan_id,
            progress=85,
            stage_message="Prioritizing findings (severity, confidence, priority)...",
        )
        prioritized = RiskScoringEngine().score(raw_findings)

        # 7. Remediation Guidance (plain-language recommendation per category)
        update_scan(
            cfg.db_path,
            scan_id,
            progress=92,
            stage_message="Attaching plain-language remediation guidance...",
        )
        final_findings = RemediationEngine().attach(prioritized)
        save_findings(cfg.db_path, scan_id, final_findings)

        duration = round(time.monotonic() - t0, 3)
        if failed_stages:
            update_scan(
                cfg.db_path,
                scan_id,
                status="partial",
                progress=100,
                failed_stages=failed_stages,
                completed_at=utc_now_iso(),
                duration_seconds=duration,
                stage_message=(
                    f"Partial completion: {len(failed_stages)} scanner stage(s) failed "
                    f"({len(final_findings)} findings from remaining stages)"
                ),
            )
        else:
            update_scan(
                cfg.db_path,
                scan_id,
                status="completed",
                progress=100,
                failed_stages=[],
                completed_at=utc_now_iso(),
                duration_seconds=duration,
                stage_message=(
                    f"Completed: {len(inventory)} files inventoried, "
                    f"{len(final_findings)} findings prioritized"
                ),
            )
    except UnsupportedFirmwareError as exc:
        duration = round(time.monotonic() - t0, 3)
        update_scan(
            cfg.db_path,
            scan_id,
            status="unsupported",
            error_message=str(exc)[:1000],
            completed_at=utc_now_iso(),
            duration_seconds=duration,
            stage_message="Unsupported firmware format",
        )
    except Exception as exc:
        duration = round(time.monotonic() - t0, 3)
        update_scan(
            cfg.db_path,
            scan_id,
            status="failed",
            error_message=str(exc)[:1000],
            completed_at=utc_now_iso(),
            duration_seconds=duration,
            stage_message="Scan failed",
        )

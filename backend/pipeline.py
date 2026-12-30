"""IronRoot static analysis pipeline orchestrator with secure archive preprocessing.

Upload -> Signature Validation -> [Isolated Archive Preprocessing -> Firmware Discovery
-> Candidate Selection] -> Firmware Extraction -> File Inventory -> Concurrent Scanners
-> SQLite Consolidation -> Risk Scoring -> Remediation Guidance -> Dashboard / Validation.
"""

from __future__ import annotations

import hashlib
import shutil
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Optional

from backend.archive_extractor import (
    ArchiveError,
    ArchiveFeatureUnsupportedError,
    DockerArchivePreprocessor,
    detect_upload_signature,
)
from backend.config import Settings, get_settings
from backend.database.repository import (
    get_firmware_candidate,
    get_scan,
    mark_firmware_candidate_selected,
    replace_firmware_candidates,
    replace_inventory_files,
    save_findings,
    update_scan,
    utc_now_iso,
)
from backend.extractor import (
    DockerBinwalkExtractor,
    UnsupportedFirmwareError,
    extract_firmware,
    safe_join_within,
)
from backend.inventory import build_inventory
from backend.models import Finding, FirmwareCandidate
from backend.scanners import BaseScanner, ScanContext
from backend.scanners.binary_analysis import BinaryAnalysisScanner
from backend.scanners.component_cve import ComponentCVEScanner
from backend.scanners.ml_triage import MLTriageScanner
from backend.scanners.risk_scoring import RemediationEngine, RiskScoringEngine
from backend.scanners.secrets_config import SecretsConfigScanner
from backend.scanners.yara_scanner import YaraPatternScanner

_STALE_STAGE_MAX_AGE_SECONDS = 3600


def default_scanners() -> list[BaseScanner]:
    return [
        SecretsConfigScanner(),
        ComponentCVEScanner(),
        BinaryAnalysisScanner(),
        YaraPatternScanner(),
        MLTriageScanner(),
    ]


def _sanitize_error_message(msg: str, cfg: Settings) -> str:
    """Strip host directory prefixes before persisting or returning error strings."""
    sanitized = str(msg)
    for prefix in (
        str(cfg.uploads_dir.resolve()),
        str(cfg.extracted_dir.resolve()),
        str(cfg.data_dir.resolve()),
        str(cfg.uploads_dir),
        str(cfg.extracted_dir),
        str(cfg.data_dir),
    ):
        if prefix:
            sanitized = sanitized.replace(prefix, "<workspace>")
    return sanitized[:1000]


def _archive_stage_dir(cfg: Settings, scan_id: str) -> Path:
    return cfg.extracted_dir / f"_archive_stage_{scan_id}"


def _cleanup_stale_archive_stages(cfg: Settings) -> None:
    if not cfg.extracted_dir.exists():
        return
    cutoff = time.time() - _STALE_STAGE_MAX_AGE_SECONDS
    for child in cfg.extracted_dir.glob("_archive_stage_*"):
        try:
            if child.is_dir() and child.stat().st_mtime < cutoff:
                shutil.rmtree(child, ignore_errors=True)
        except OSError:
            pass


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(64 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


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


def _run_firmware_analysis(
    scan_id: str,
    firmware_path: Path,
    extracted_dir: Path,
    cfg: Settings,
    t0: float,
    *,
    started_at: str,
) -> None:
    """Execute firmware extraction, inventory, concurrent scanners, risk scoring, and remediation."""
    # Firmware Extraction
    update_scan(
        cfg.db_path,
        scan_id,
        status="extracting",
        progress=40,
        extraction_attempted=1,
        started_at=started_at,
        stage_message="Extracting firmware image...",
    )
    result = extract_firmware(firmware_path, extracted_dir, cfg)

    # File Inventory
    update_scan(
        cfg.db_path,
        scan_id,
        extractor_engine=result.engine,
        isolation_mode=result.isolation_mode,
        extraction_succeeded=1,
        status="inventorying",
        progress=55,
        stage_message="Building file inventory...",
    )
    inventory = build_inventory(result.extracted_dir)
    replace_inventory_files(cfg.db_path, scan_id, inventory)

    # Concurrent Security Scanning Modules
    update_scan(
        cfg.db_path,
        scan_id,
        extracted_files_count=len(inventory),
        status="scanning",
        progress=70,
        stage_message="Running security scanners concurrently...",
    )
    context = ScanContext(
        scan_id=scan_id,
        firmware_path=firmware_path,
        extracted_dir=result.extracted_dir,
        inventory=inventory,
        settings=cfg,
    )
    scanners = default_scanners()
    total_scanners = len(scanners)
    raw_findings, failed_stages = run_scanners_concurrent(scanners, context)
    ml_skip_reason = next(
        (getattr(sc, "last_skip_reason", None) for sc in scanners if sc.name == "ml_triage"),
        None,
    )

    # All-scanners-failed MUST transition to 'failed' (never 'partial' or 'completed').
    if total_scanners > 0 and len(failed_stages) >= total_scanners:
        save_findings(cfg.db_path, scan_id, [])
        duration = round(time.monotonic() - t0, 3)
        summary_err = _sanitize_error_message(
            f"All {total_scanners} security scanner module(s) failed: " + "; ".join(failed_stages),
            cfg,
        )
        update_scan(
            cfg.db_path,
            scan_id,
            status="failed",
            progress=100,
            failed_stages=failed_stages,
            ml_skip_reason=ml_skip_reason,
            error_message=summary_err,
            completed_at=utc_now_iso(),
            duration_seconds=duration,
            stage_message=f"Scan failed: all {total_scanners} security scanner modules failed",
        )
        return

    # Consolidated Findings (SQLite)
    update_scan(
        cfg.db_path,
        scan_id,
        progress=82,
        failed_stages=failed_stages,
        ml_skip_reason=ml_skip_reason,
        stage_message="Consolidating findings in SQLite...",
    )
    save_findings(cfg.db_path, scan_id, raw_findings)

    # Risk Prioritization (severity, confidence, priority kept separate)
    update_scan(
        cfg.db_path,
        scan_id,
        status="risk_scoring",
        progress=90,
        stage_message="Prioritizing findings (severity, confidence, priority)...",
    )
    scan_meta = get_scan(cfg.db_path, scan_id)
    prioritized = RiskScoringEngine().score(
        raw_findings,
        device_class=scan_meta.device_class if scan_meta is not None else None,
    )

    # Remediation Guidance (plain-language recommendation per category)
    update_scan(
        cfg.db_path,
        scan_id,
        progress=95,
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


def run_pipeline(scan_id: str, settings: Optional[Settings] = None) -> None:
    """Execute signature detection, optional isolated archive preprocessing, and firmware analysis."""
    cfg = settings or get_settings()
    t0 = time.monotonic()
    started_at = utc_now_iso()

    upload_dir = cfg.uploads_dir / scan_id
    extracted_dir = cfg.extracted_dir / scan_id
    stage_dir = _archive_stage_dir(cfg, scan_id)
    keep_stage_dir = False

    try:
        _cleanup_stale_archive_stages(cfg)
        scan_rec = get_scan(cfg.db_path, scan_id)
        firmware_path: Optional[Path] = None
        orig_filename = scan_rec.filename if scan_rec is not None else ""
        if scan_rec is not None:
            expected_path = upload_dir / scan_rec.filename
            if expected_path.is_file():
                firmware_path = expected_path
        if firmware_path is None:
            candidates = [p for p in upload_dir.iterdir() if p.is_file()] if upload_dir.exists() else []
            if not candidates:
                raise FileNotFoundError(f"Uploaded firmware artifact missing for scan {scan_id}.")
            firmware_path = candidates[0]
            if not orig_filename:
                orig_filename = firmware_path.name

        # 1. Signature validation
        update_scan(
            cfg.db_path,
            scan_id,
            status="validating",
            progress=5,
            started_at=started_at,
            stage_message="Validating upload signature...",
        )
        sig = detect_upload_signature(firmware_path, orig_filename)

        # 2. Compressed Archive Preprocessing (strictly fail-closed Docker isolation)
        if sig.is_archive:
            file_size = firmware_path.stat().st_size
            if file_size > cfg.archive_limits.max_archive_size_bytes:
                raise ArchiveError(
                    "archive_size_exceeded",
                    f"Archive exceeds maximum allowed size ({cfg.archive_limits.max_archive_size_bytes} bytes).",
                    is_security_rejection=True,
                )

            if DockerBinwalkExtractor.is_available(cfg.docker_image):
                arch_stage_msg = f"Extracting {sig.detected_format.upper()} archive inside isolated Docker container..."
            elif cfg.allow_unisolated_archive_fallback:
                arch_stage_msg = f"Extracting {sig.detected_format.upper()} archive (bounded Python fallback)..."
            else:
                arch_stage_msg = f"Extracting {sig.detected_format.upper()} archive inside isolated Docker container..."

            update_scan(
                cfg.db_path,
                scan_id,
                is_archive=1,
                archive_format=sig.detected_format,
                status="archive_preprocessing",
                progress=12,
                stage_message=arch_stage_msg,
            )
            arch_res = DockerArchivePreprocessor().preprocess(
                firmware_path,
                stage_dir,
                cfg,
                detected_format=sig.detected_format,
            )

            update_scan(
                cfg.db_path,
                scan_id,
                status="firmware_discovery",
                progress=25,
                archive_format=arch_res.archive_format,
                archive_extracted_size=arch_res.actual_extracted_size,
                archive_entries_count=arch_res.entries_count,
                archive_candidate_count=len(arch_res.candidates),
                archive_duration_seconds=arch_res.duration_seconds,
                archive_isolation_mode=arch_res.isolation_mode,
                archive_warnings=arch_res.warnings,
                stage_message=f"Discovering firmware candidates ({arch_res.entries_count} archive entries inspected)...",
            )

            # Remove original uploaded archive once extracted into stage_dir.
            shutil.rmtree(upload_dir, ignore_errors=True)

            if len(arch_res.candidates) == 0:
                duration = round(time.monotonic() - t0, 3)
                update_scan(
                    cfg.db_path,
                    scan_id,
                    status="unsupported",
                    progress=100,
                    archive_failure_reason="no_firmware_candidate",
                    error_message=(
                        "Archive extracted successfully, but no valid router firmware image "
                        "(.bin, .img, .dav, .trx, .chk, .rom, .fw, .img.gz, .gz with firmware signature) was found. "
                        "Documentation, installers, and plain-text files were ignored."
                    ),
                    completed_at=utc_now_iso(),
                    duration_seconds=duration,
                    stage_message="No supported firmware candidate discovered in archive",
                )
                return

            model_candidates = [
                FirmwareCandidate(
                    candidate_id=c.candidate_id,
                    filename=c.filename,
                    relative_path=c.relative_path,
                    file_size=c.size,
                    sha256=c.sha256,
                    detected_format=c.detected_format,
                    discovery_reason=c.discovery_reason,
                    selected=(len(arch_res.candidates) == 1),
                )
                for c in arch_res.candidates
            ]
            replace_firmware_candidates(cfg.db_path, scan_id, model_candidates)

            if len(arch_res.candidates) > 1:
                keep_stage_dir = True
                update_scan(
                    cfg.db_path,
                    scan_id,
                    status="awaiting_firmware_selection",
                    progress=30,
                    stage_message=(
                        f"Discovered {len(arch_res.candidates)} firmware candidates — "
                        "select one image to continue analysis"
                    ),
                )
                return

            # Exactly one valid candidate: continue automatically.
            only = arch_res.candidates[0]
            candidate_path = safe_join_within(arch_res.files_dir, only.relative_path)
            if candidate_path is None or not candidate_path.is_file():
                raise ArchiveError(
                    "path_traversal",
                    "Selected firmware candidate path failed safety validation.",
                    is_security_rejection=True,
                )
            update_scan(
                cfg.db_path,
                scan_id,
                selected_firmware_filename=only.filename,
                selected_firmware_rel_path=only.relative_path,
                selected_firmware_sha256=only.sha256,
                selected_firmware_size=only.size,
                selected_firmware_format=only.detected_format,
            )
            _run_firmware_analysis(
                scan_id,
                candidate_path,
                extracted_dir,
                cfg,
                t0,
                started_at=started_at,
            )
            return

        # 3. Direct Raw Firmware / Standalone Gzip Firmware Path
        update_scan(
            cfg.db_path,
            scan_id,
            is_archive=0,
            archive_format=sig.detected_format,
            selected_firmware_filename=orig_filename,
            selected_firmware_rel_path=None,
            selected_firmware_sha256=scan_rec.sha256 if scan_rec is not None else _sha256_file(firmware_path),
            selected_firmware_size=scan_rec.file_size if scan_rec is not None else firmware_path.stat().st_size,
            selected_firmware_format=sig.detected_format,
        )
        _run_firmware_analysis(
            scan_id,
            firmware_path,
            extracted_dir,
            cfg,
            t0,
            started_at=started_at,
        )

    except ArchiveFeatureUnsupportedError as exc:
        duration = round(time.monotonic() - t0, 3)
        stage_msg = (
            "Encrypted firmware detected (unsupported for static extraction)"
            if exc.failure_reason == "encrypted_firmware"
            else "Unsupported archive feature"
        )
        update_scan(
            cfg.db_path,
            scan_id,
            is_archive=1,
            status="unsupported",
            archive_failure_reason=exc.failure_reason,
            archive_security_rejected=0,
            error_message=_sanitize_error_message(exc.message, cfg),
            completed_at=utc_now_iso(),
            duration_seconds=duration,
            stage_message=stage_msg,
        )
    except ArchiveError as exc:
        duration = round(time.monotonic() - t0, 3)
        update_scan(
            cfg.db_path,
            scan_id,
            is_archive=1,
            status="failed",
            archive_failure_reason=exc.failure_reason,
            archive_security_rejected=1 if exc.is_security_rejection else 0,
            error_message=_sanitize_error_message(exc.message, cfg),
            completed_at=utc_now_iso(),
            duration_seconds=duration,
            stage_message=(
                "Archive rejected by security policy"
                if exc.is_security_rejection
                else "Archive preprocessing failed"
            ),
        )
    except UnsupportedFirmwareError as exc:
        duration = round(time.monotonic() - t0, 3)
        err_msg = _sanitize_error_message(str(exc), cfg)
        stage_msg = (
            "Encrypted firmware detected (unsupported for static extraction)"
            if "encrypted" in err_msg.lower()
            else "Unsupported firmware format"
        )
        update_scan(
            cfg.db_path,
            scan_id,
            status="unsupported",
            error_message=err_msg,
            completed_at=utc_now_iso(),
            duration_seconds=duration,
            stage_message=stage_msg,
        )
    except Exception as exc:
        duration = round(time.monotonic() - t0, 3)
        update_scan(
            cfg.db_path,
            scan_id,
            status="failed",
            error_message=_sanitize_error_message(str(exc), cfg),
            completed_at=utc_now_iso(),
            duration_seconds=duration,
            stage_message="Scan failed",
        )
    finally:
        shutil.rmtree(upload_dir, ignore_errors=True)
        shutil.rmtree(extracted_dir, ignore_errors=True)
        if not keep_stage_dir:
            shutil.rmtree(stage_dir, ignore_errors=True)


def run_selected_firmware_pipeline(
    scan_id: str,
    candidate_id: str,
    settings: Optional[Settings] = None,
) -> None:
    """Resume a scan paused at awaiting_firmware_selection for an explicitly validated candidate."""
    cfg = settings or get_settings()
    t0 = time.monotonic()
    started_at = utc_now_iso()
    stage_dir = _archive_stage_dir(cfg, scan_id)
    files_dir = stage_dir / "files"
    extracted_dir = cfg.extracted_dir / scan_id

    try:
        candidate = get_firmware_candidate(cfg.db_path, scan_id, candidate_id)
        if candidate is None:
            raise ArchiveError(
                "invalid_candidate",
                "Selected firmware candidate does not belong to this scan.",
                is_security_rejection=True,
            )

        candidate_path = safe_join_within(files_dir, candidate.relative_path)
        if candidate_path is None or not candidate_path.is_file():
            raise ArchiveError(
                "candidate_missing",
                "Staged firmware candidate is no longer available (expired or cleaned up). Please re-upload the archive.",
            )

        actual_sha = _sha256_file(candidate_path)
        if actual_sha != candidate.sha256:
            raise ArchiveError(
                "candidate_integrity_mismatch",
                "Staged firmware candidate failed SHA-256 integrity verification.",
                is_security_rejection=True,
            )

        mark_firmware_candidate_selected(cfg.db_path, scan_id, candidate_id)
        update_scan(
            cfg.db_path,
            scan_id,
            selected_firmware_filename=candidate.filename,
            selected_firmware_rel_path=candidate.relative_path,
            selected_firmware_sha256=candidate.sha256,
            selected_firmware_size=candidate.file_size,
            selected_firmware_format=candidate.detected_format,
        )
        _run_firmware_analysis(
            scan_id,
            candidate_path,
            extracted_dir,
            cfg,
            t0,
            started_at=started_at,
        )
    except UnsupportedFirmwareError as exc:
        duration = round(time.monotonic() - t0, 3)
        err_msg = _sanitize_error_message(str(exc), cfg)
        stage_msg = (
            "Encrypted firmware detected (unsupported for static extraction)"
            if "encrypted" in err_msg.lower()
            else "Unsupported firmware format"
        )
        update_scan(
            cfg.db_path,
            scan_id,
            status="unsupported",
            error_message=err_msg,
            completed_at=utc_now_iso(),
            duration_seconds=duration,
            stage_message=stage_msg,
        )
    except ArchiveError as exc:
        duration = round(time.monotonic() - t0, 3)
        update_scan(
            cfg.db_path,
            scan_id,
            status="failed",
            archive_failure_reason=exc.failure_reason,
            archive_security_rejected=1 if exc.is_security_rejection else 0,
            error_message=_sanitize_error_message(exc.message, cfg),
            completed_at=utc_now_iso(),
            duration_seconds=duration,
            stage_message="Firmware selection failed",
        )
    except Exception as exc:
        duration = round(time.monotonic() - t0, 3)
        update_scan(
            cfg.db_path,
            scan_id,
            status="failed",
            error_message=_sanitize_error_message(str(exc), cfg),
            completed_at=utc_now_iso(),
            duration_seconds=duration,
            stage_message="Scan failed",
        )
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)
        shutil.rmtree(extracted_dir, ignore_errors=True)

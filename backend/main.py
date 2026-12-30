"""IronRoot FastAPI application (Upload, Extraction, Inventory, Scanning, Validation)."""

from __future__ import annotations

import asyncio
import hashlib
import os
import re
import shutil
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator, Optional

from fastapi import BackgroundTasks, FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from backend.config import get_settings, is_allowed_upload_filename, is_archive_extension
from backend.database.db import init_db
from backend.database.repository import (
    create_scan,
    get_firmware_candidate,
    get_scan,
    list_findings,
    list_inventory_files,
    scan_exists,
    update_scan,
)
from backend.extractor import get_extractor_capabilities
from backend.models import (
    DeviceClass,
    FileType,
    FindingCategory,
    FindingConfidence,
    FindingSeverity,
    FindingStatus,
    FindingsResponse,
    InventoryResponse,
    ScanRecord,
    SelectFirmwareRequest,
)
from backend.pipeline import run_pipeline, run_selected_firmware_pipeline
from backend.validation import compute_operational_metrics, run_labeled_validation

try:
    from vercel import blob as vercel_blob
except ImportError:
    vercel_blob = None

_UPLOAD_CHUNK_SIZE = 1024 * 1024  # 1 MiB
_MAX_PART_BYTES = 4 * 1024 * 1024  # 4 MiB (below Vercel's 4.5 MB request body limit)
_MAX_PARTS = 512
_MAX_DEVICE_INFO_LEN = 200
_UPLOAD_ID_RE = re.compile(r"^[0-9a-f]{32}$")
_CANDIDATE_ID_RE = re.compile(r"^[0-9a-f]{16,32}$")


def _max_bytes_for_upload(filename: str, settings) -> int:
    if is_archive_extension(filename):
        return min(settings.max_upload_bytes, settings.archive_limits.max_archive_size_bytes)
    return settings.max_upload_bytes


class CompleteUploadRequest(BaseModel):
    filename: str
    total_parts: int = Field(ge=1, le=_MAX_PARTS)
    device_info: Optional[str] = Field(default=None, max_length=_MAX_DEVICE_INFO_LEN)
    device_class: Optional[DeviceClass] = None


_VALID_DEVICE_CLASSES: frozenset[str] = frozenset({"router", "camera", "smart-plug", "hub", "other"})


def _normalize_device_class(raw: Optional[str]) -> Optional[str]:
    if raw is None:
        return None
    cleaned = raw.strip().lower()
    if not cleaned:
        return None
    if cleaned not in _VALID_DEVICE_CLASSES:
        raise HTTPException(
            status_code=400,
            detail="Invalid device_class. Allowed values: router, camera, smart-plug, hub, other.",
        )
    return cleaned


def _prune_ephemeral_tmp_on_vercel(settings, keep_scan_id: Optional[str] = None) -> None:
    """Reclaim ephemeral /tmp space on warm Vercel instances before storing a new upload."""
    if os.getenv("VERCEL") != "1":
        return
    if settings.uploads_dir.exists():
        for child in settings.uploads_dir.iterdir():
            if child.name in {"_chunks", keep_scan_id}:
                continue
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)
    if settings.extracted_dir.exists():
        for child in settings.extracted_dir.iterdir():
            if child.name == keep_scan_id:
                continue
            if child.is_dir():
                shutil.rmtree(child, ignore_errors=True)


def _use_blob_staging() -> bool:
    return vercel_blob is not None and any(
        os.getenv(key)
        for key in ("BLOB_READ_WRITE_TOKEN", "VERCEL_BLOB_READ_WRITE_TOKEN", "BLOB_STORE_ID")
    )


def _validate_upload_id(upload_id: str) -> None:
    if not _UPLOAD_ID_RE.fullmatch(upload_id):
        raise HTTPException(status_code=400, detail="Invalid upload ID format.")


def _sanitize_and_validate_filename(raw_name: str, allowed_extensions: frozenset[str]) -> str:
    safe_name = Path((raw_name or "").replace("\\", "/")).name.strip()
    if not safe_name:
        raise HTTPException(status_code=400, detail="Missing firmware or archive filename.")
    if not is_allowed_upload_filename(safe_name, allowed_extensions):
        raise HTTPException(
            status_code=400,
            detail=(
                "Unsupported file type. Accepted formats: "
                ".bin, .img, .dav, .trx, .chk, .rom, .fw, .upg, .sqsh/.squashfs, .jffs2, .cpio, "
                ".gz/.xz/.bz2/.lzma/.zst, and archives (.rar, .zip, .7z, .tar.gz, .tgz)."
            ),
        )
    return safe_name


def _clean_device_info(device_info: Optional[str]) -> Optional[str]:
    if not device_info:
        return None
    cleaned = device_info.strip()
    if not cleaned:
        return None
    return cleaned[:_MAX_DEVICE_INFO_LEN]


def _finalize_scan_response(settings, scan_id: str, initial_record: ScanRecord, background_tasks: BackgroundTasks) -> ScanRecord:
    if settings.sync_pipeline:
        run_pipeline(scan_id, settings)
        completed = get_scan(settings.db_path, scan_id)
        if completed is not None:
            completed.findings = list_findings(settings.db_path, scan_id)
            return completed
        return initial_record
    background_tasks.add_task(run_pipeline, scan_id, settings)
    return initial_record


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    settings = get_settings()
    settings.uploads_dir.mkdir(parents=True, exist_ok=True)
    settings.extracted_dir.mkdir(parents=True, exist_ok=True)
    init_db(settings.db_path)
    yield


app = FastAPI(
    title="IronRoot Static Firmware Security Analysis",
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> dict[str, object]:
    settings = get_settings()
    return {
        "status": "ok",
        "extractor_capabilities": get_extractor_capabilities(settings),
    }


@app.put("/api/uploads/{upload_id}/parts/{part_index}")
async def upload_firmware_part(
    upload_id: str,
    part_index: int,
    request: Request,
) -> dict[str, object]:
    """Stage one chunk (<= 4 MiB) of a large firmware upload in private Vercel Blob or local disk."""
    _validate_upload_id(upload_id)
    if part_index < 0 or part_index >= _MAX_PARTS:
        raise HTTPException(status_code=400, detail=f"Part index must be between 0 and {_MAX_PARTS - 1}.")

    body = await request.body()
    if len(body) == 0:
        raise HTTPException(status_code=400, detail="Uploaded chunk is empty.")
    if len(body) > _MAX_PART_BYTES:
        raise HTTPException(
            status_code=413,
            detail=f"Uploaded chunk exceeds maximum part size ({_MAX_PART_BYTES} bytes).",
        )

    settings = get_settings()
    if _use_blob_staging():
        part_path = f"tmp-uploads/{upload_id}/{part_index:05d}"
        try:
            await vercel_blob.put_blob(
                part_path,
                body,
                access="private",
                allow_overwrite=True,
                add_random_suffix=False,
            )
        except Exception as exc:
            raise HTTPException(status_code=502, detail=f"Failed to stage upload chunk: {type(exc).__name__}") from exc
    else:
        chunk_dir = settings.uploads_dir / "_chunks" / upload_id
        chunk_dir.mkdir(parents=True, exist_ok=True)
        part_file = chunk_dir / f"{part_index:05d}"
        tmp_file = chunk_dir / f"{part_index:05d}.tmp"
        tmp_file.write_bytes(body)
        os.replace(tmp_file, part_file)

    return {"upload_id": upload_id, "part_index": part_index, "size": len(body)}


@app.post("/api/uploads/{upload_id}/complete", response_model=ScanRecord, status_code=202)
async def complete_firmware_upload(
    upload_id: str,
    payload: CompleteUploadRequest,
    background_tasks: BackgroundTasks,
) -> ScanRecord:
    """Reassemble staged chunks in order, clean up staged parts, and launch the scan pipeline."""
    _validate_upload_id(upload_id)
    settings = get_settings()
    init_db(settings.db_path)

    safe_name = _sanitize_and_validate_filename(payload.filename, settings.allowed_extensions)
    cleaned_device_info = _clean_device_info(payload.device_info)
    max_bytes = _max_bytes_for_upload(safe_name, settings)

    scan_id = uuid.uuid4().hex
    _prune_ephemeral_tmp_on_vercel(settings, keep_scan_id=scan_id)
    dest_dir = settings.uploads_dir / scan_id
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_path = dest_dir / safe_name

    sha256 = hashlib.sha256()
    total_size = 0
    use_blob = _use_blob_staging()
    part_paths = [f"tmp-uploads/{upload_id}/{idx:05d}" for idx in range(payload.total_parts)]
    chunk_dir = settings.uploads_dir / "_chunks" / upload_id

    try:
        with open(dest_path, "wb") as out_fh:
            if use_blob:
                batch_size = 6
                for start in range(0, len(part_paths), batch_size):
                    batch = part_paths[start : start + batch_size]
                    try:
                        results = await asyncio.gather(
                            *(vercel_blob.get_blob(p, access="private") for p in batch)
                        )
                    except Exception as exc:
                        raise HTTPException(
                            status_code=400,
                            detail=f"Missing or unreadable staged upload chunk: {type(exc).__name__}",
                        ) from exc
                    for res in results:
                        chunk = res.body
                        total_size += len(chunk)
                        if total_size > max_bytes:
                            raise HTTPException(
                                status_code=413,
                                detail=(
                                    f"Uploaded file exceeds maximum allowed size "
                                    f"({max_bytes // (1024 * 1024)} MB / {max_bytes} bytes)."
                                ),
                            )
                        sha256.update(chunk)
                        out_fh.write(chunk)
            else:
                for idx in range(payload.total_parts):
                    part_file = chunk_dir / f"{idx:05d}"
                    if not part_file.is_file():
                        raise HTTPException(status_code=400, detail=f"Missing staged upload chunk {idx}.")
                    chunk = part_file.read_bytes()
                    total_size += len(chunk)
                    if total_size > max_bytes:
                        raise HTTPException(
                            status_code=413,
                            detail=(
                                f"Uploaded file exceeds maximum allowed size "
                                f"({max_bytes // (1024 * 1024)} MB / {max_bytes} bytes)."
                            ),
                        )
                    sha256.update(chunk)
                    out_fh.write(chunk)
    except HTTPException:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise
    except Exception as exc:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise HTTPException(status_code=500, detail=f"Failed to assemble upload: {type(exc).__name__}") from exc
    finally:
        if use_blob:
            try:
                await vercel_blob.delete_blob(part_paths)
            except Exception:
                pass
        else:
            shutil.rmtree(chunk_dir, ignore_errors=True)

    if total_size == 0:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise HTTPException(status_code=400, detail="Uploaded firmware file is empty.")

    record = create_scan(
        settings.db_path,
        scan_id=scan_id,
        filename=safe_name,
        sha256=sha256.hexdigest(),
        file_size=total_size,
        device_info=cleaned_device_info,
        device_class=_normalize_device_class(payload.device_class),
    )
    return _finalize_scan_response(settings, scan_id, record, background_tasks)


@app.post("/api/scans", response_model=ScanRecord, status_code=202)
async def create_firmware_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    device_info: Optional[str] = Form(default=None),
    device_class: Optional[str] = Form(default=None),
) -> ScanRecord:
    settings = get_settings()
    init_db(settings.db_path)

    safe_name = _sanitize_and_validate_filename(file.filename or "", settings.allowed_extensions)
    cleaned_device_info = _clean_device_info(device_info)
    cleaned_device_class = _normalize_device_class(device_class)
    max_bytes = _max_bytes_for_upload(safe_name, settings)

    scan_id = uuid.uuid4().hex
    _prune_ephemeral_tmp_on_vercel(settings, keep_scan_id=scan_id)
    dest_dir = settings.uploads_dir / scan_id
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest_path = dest_dir / safe_name

    sha256 = hashlib.sha256()
    total_size = 0

    try:
        with open(dest_path, "wb") as out_fh:
            while True:
                chunk = await file.read(_UPLOAD_CHUNK_SIZE)
                if not chunk:
                    break
                total_size += len(chunk)
                if total_size > max_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=(
                            f"Uploaded file exceeds maximum allowed size "
                            f"({max_bytes // (1024 * 1024)} MB / {max_bytes} bytes)."
                        ),
                    )
                sha256.update(chunk)
                out_fh.write(chunk)
    except HTTPException:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise
    except Exception as exc:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise HTTPException(status_code=500, detail=f"Failed to store upload: {type(exc).__name__}") from exc
    finally:
        await file.close()

    if total_size == 0:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise HTTPException(status_code=400, detail="Uploaded firmware file is empty.")

    record = create_scan(
        settings.db_path,
        scan_id=scan_id,
        filename=safe_name,
        sha256=sha256.hexdigest(),
        file_size=total_size,
        device_info=cleaned_device_info,
        device_class=cleaned_device_class,
    )
    return _finalize_scan_response(settings, scan_id, record, background_tasks)


@app.post("/api/scans/{scan_id}/select-firmware", response_model=ScanRecord, status_code=202)
def select_firmware_candidate(
    scan_id: str,
    payload: SelectFirmwareRequest,
    background_tasks: BackgroundTasks,
) -> ScanRecord:
    """Select one discovered firmware candidate from an archive scan and continue analysis."""
    settings = get_settings()
    init_db(settings.db_path)

    candidate_id = (payload.candidate_id or "").strip()
    if not _CANDIDATE_ID_RE.fullmatch(candidate_id):
        raise HTTPException(status_code=400, detail="Invalid firmware candidate identifier.")

    record = get_scan(settings.db_path, scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    if record.status != "awaiting_firmware_selection":
        raise HTTPException(
            status_code=409,
            detail=f"Scan is not awaiting firmware selection (current status: {record.status}).",
        )

    candidate = get_firmware_candidate(settings.db_path, scan_id, candidate_id)
    if candidate is None:
        raise HTTPException(status_code=404, detail="Firmware candidate not found for this scan.")

    update_scan(
        settings.db_path,
        scan_id,
        status="extracting",
        progress=35,
        stage_message=f"Selected '{candidate.filename}' — starting firmware extraction...",
    )
    updated = get_scan(settings.db_path, scan_id) or record
    if settings.sync_pipeline:
        run_selected_firmware_pipeline(scan_id, candidate_id, settings)
        completed = get_scan(settings.db_path, scan_id)
        if completed is not None:
            completed.findings = list_findings(settings.db_path, scan_id)
            return completed
        return updated
    background_tasks.add_task(run_selected_firmware_pipeline, scan_id, candidate_id, settings)
    return updated


@app.get("/api/scans/{scan_id}", response_model=ScanRecord)
def get_scan_status(scan_id: str) -> ScanRecord:
    settings = get_settings()
    init_db(settings.db_path)
    record = get_scan(settings.db_path, scan_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Scan not found.")
    return record


@app.get("/api/scans/{scan_id}/inventory", response_model=InventoryResponse)
def get_scan_inventory(
    scan_id: str,
    file_type: Optional[FileType] = Query(default=None),
    limit: int = Query(default=500, ge=1, le=5000),
    offset: int = Query(default=0, ge=0),
) -> InventoryResponse:
    settings = get_settings()
    init_db(settings.db_path)
    if not scan_exists(settings.db_path, scan_id):
        raise HTTPException(status_code=404, detail="Scan not found.")
    files, total = list_inventory_files(
        settings.db_path,
        scan_id,
        file_type=file_type,
        limit=limit,
        offset=offset,
    )
    return InventoryResponse(scan_id=scan_id, total=total, files=files)


@app.get("/api/scans/{scan_id}/findings", response_model=FindingsResponse)
def get_scan_findings(
    scan_id: str,
    category: Optional[FindingCategory] = Query(default=None),
    severity: Optional[FindingSeverity] = Query(default=None),
    confidence: Optional[FindingConfidence] = Query(default=None),
    status: Optional[FindingStatus] = Query(default=None),
) -> FindingsResponse:
    settings = get_settings()
    init_db(settings.db_path)
    if not scan_exists(settings.db_path, scan_id):
        raise HTTPException(status_code=404, detail="Scan not found.")
    findings = list_findings(
        settings.db_path,
        scan_id,
        category=category,
        severity=severity,
        confidence=confidence,
        status=status,
    )
    return FindingsResponse(scan_id=scan_id, total=len(findings), findings=findings)


@app.get("/api/validation")
def get_validation_metrics() -> dict[str, object]:
    """Expose extraction success rate, precision (TP/(TP+FP)), and scan duration metrics."""
    settings = get_settings()
    init_db(settings.db_path)
    return {
        "operational": compute_operational_metrics(settings.db_path),
        "benchmark": run_labeled_validation(settings),
    }

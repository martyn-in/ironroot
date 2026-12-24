"""IronRoot FastAPI application (Stage 1: Upload, Extraction, Inventory)."""

from __future__ import annotations

import hashlib
import shutil
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator, Optional

from fastapi import BackgroundTasks, FastAPI, File, Form, HTTPException, Query, UploadFile
from fastapi.middleware.cors import CORSMiddleware

from backend.config import get_settings
from backend.database.db import init_db
from backend.database.repository import (
    create_scan,
    get_scan,
    list_findings,
    list_inventory_files,
    scan_exists,
)
from backend.extractor import get_extractor_capabilities
from backend.models import (
    FileType,
    FindingCategory,
    FindingConfidence,
    FindingSeverity,
    FindingStatus,
    FindingsResponse,
    InventoryResponse,
    ScanRecord,
)
from backend.pipeline import run_pipeline
from backend.validation import compute_operational_metrics, run_labeled_validation

_UPLOAD_CHUNK_SIZE = 1024 * 1024  # 1 MiB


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
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)


@app.get("/api/health")
def health() -> dict[str, object]:
    settings = get_settings()
    return {
        "status": "ok",
        "extractor_capabilities": get_extractor_capabilities(settings),
    }


@app.post("/api/scans", response_model=ScanRecord, status_code=202)
async def create_firmware_scan(
    background_tasks: BackgroundTasks,
    file: UploadFile = File(...),
    device_info: Optional[str] = Form(default=None),
) -> ScanRecord:
    settings = get_settings()
    init_db(settings.db_path)

    raw_name = file.filename or ""
    safe_name = Path(raw_name.replace("\\", "/")).name.strip()
    if not safe_name:
        raise HTTPException(status_code=400, detail="Missing firmware filename.")

    suffix = Path(safe_name).suffix.lower()
    if suffix not in settings.allowed_extensions:
        raise HTTPException(
            status_code=400,
            detail="Unsupported file type. Only .bin, .img, and .gz (.img.gz/.bin.gz) firmware files are accepted.",
        )

    cleaned_device_info = device_info.strip() if device_info and device_info.strip() else None

    scan_id = uuid.uuid4().hex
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
                if total_size > settings.max_upload_bytes:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Uploaded file exceeds maximum allowed size ({settings.max_upload_bytes} bytes).",
                    )
                sha256.update(chunk)
                out_fh.write(chunk)
    except HTTPException:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise
    except Exception as exc:
        shutil.rmtree(dest_dir, ignore_errors=True)
        raise HTTPException(status_code=500, detail=f"Failed to store upload: {exc}") from exc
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
    )
    background_tasks.add_task(run_pipeline, scan_id, settings)
    return record


@app.get("/api/scans/{scan_id}", response_model=ScanRecord)
def get_scan_status(scan_id: str) -> ScanRecord:
    settings = get_settings()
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

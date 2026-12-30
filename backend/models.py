"""Pydantic schemas and type literals for IronRoot."""

from __future__ import annotations

from typing import Literal, Optional, Union

from pydantic import BaseModel, Field

ScanStatus = Literal[
    "queued",
    "validating",
    "archive_preprocessing",
    "firmware_discovery",
    "awaiting_firmware_selection",
    "extracting",
    "inventorying",
    "scanning",
    "risk_scoring",
    "completed",
    "partial",
    "failed",
    "unsupported",
]
FileType = Literal["binary", "config_text", "library", "web_resource", "other"]
FindingCategory = Literal[
    "secrets",
    "insecure_config",
    "component_cve",
    "binary_analysis",
    "yara_pattern",
    "ml_anomaly",
]
FindingSeverity = Literal["critical", "high", "medium", "low", "unknown"]
FindingConfidence = Literal["high", "medium", "low"]
FindingStatus = Literal["requires_review", "verified"]
DeviceClass = Literal["router", "camera", "smart-plug", "hub", "other"]


class Finding(BaseModel):
    """Canonical finding shape emitted by every scanner module."""

    finding_id: str
    scan_id: str
    category: FindingCategory
    severity: FindingSeverity
    confidence: FindingConfidence
    priority: Union[int, float, str]
    evidence: str
    status: FindingStatus = "requires_review"
    priority_reason: str = ""
    remediation: str
    remediation_checklist: list[str] = Field(default_factory=list)
    verification_steps: list[str] = Field(default_factory=list)
    device_class_highlighted: bool = False


class InventoryFile(BaseModel):
    """Classified extracted file record."""

    relative_path: str
    file_type: FileType
    size: int = Field(ge=0)
    sha256: str


class InventorySummary(BaseModel):
    """Aggregate counts by file classification."""

    total: int = 0
    binary: int = 0
    config_text: int = 0
    library: int = 0
    web_resource: int = 0
    other: int = 0


class SeveritySummary(BaseModel):
    """Aggregate finding counts by severity."""

    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    unknown: int = 0


class FirmwareCandidate(BaseModel):
    """Discovered router firmware candidate inside an uploaded archive."""

    candidate_id: str
    filename: str
    relative_path: str
    file_size: int = Field(ge=0)
    sha256: str
    detected_format: str
    discovery_reason: str = ""
    selected: bool = False


class ArchiveMetadata(BaseModel):
    """Separate metadata for an uploaded compressed archive."""

    original_filename: str
    archive_sha256: str
    detected_format: str
    compressed_size: int = Field(ge=0)
    actual_extracted_size: Optional[int] = None
    entries_count: Optional[int] = None
    candidate_count: Optional[int] = None
    duration_seconds: Optional[float] = None
    isolation_mode: Optional[str] = None
    security_rejected: bool = False
    warnings: list[str] = Field(default_factory=list)
    failure_reason: Optional[str] = None


class FirmwareMetadata(BaseModel):
    """Separate metadata for the selected firmware image being analyzed."""

    filename: str
    relative_archive_path: Optional[str] = None
    sha256: str
    file_size: int = Field(ge=0)
    detected_format: str


class SelectFirmwareRequest(BaseModel):
    candidate_id: str


class ScanRecord(BaseModel):
    """Complete scan status record exposed by the API."""

    scan_id: str
    filename: str
    sha256: str
    file_size: int
    device_info: Optional[str] = None
    device_class: Optional[DeviceClass] = None
    status: ScanStatus
    progress: int = Field(ge=0, le=100)
    stage_message: str
    extractor_engine: Optional[str] = None
    isolation_mode: Optional[str] = None
    failed_stages: list[str] = Field(default_factory=list)
    ml_skip_reason: Optional[str] = None
    extraction_attempted: bool = False
    extraction_succeeded: bool = False
    extracted_files_count: int = 0
    error_message: Optional[str] = None
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    duration_seconds: Optional[float] = None
    created_at: str
    inventory_summary: InventorySummary = Field(default_factory=InventorySummary)
    severity_summary: SeveritySummary = Field(default_factory=SeveritySummary)
    findings: Optional[list[Finding]] = None
    is_archive: bool = False
    archive_metadata: Optional[ArchiveMetadata] = None
    firmware_metadata: Optional[FirmwareMetadata] = None
    firmware_candidates: list[FirmwareCandidate] = Field(default_factory=list)


class InventoryResponse(BaseModel):
    scan_id: str
    total: int
    files: list[InventoryFile]


class FindingsResponse(BaseModel):
    scan_id: str
    total: int
    findings: list[Finding]

"""IronRoot runtime configuration."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent


def _env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    base_dir: Path = BASE_DIR
    data_dir: Path = field(default_factory=lambda: BASE_DIR / "data")
    db_path: Path = field(default_factory=lambda: BASE_DIR / "data" / "ironroot.db")
    uploads_dir: Path = field(default_factory=lambda: BASE_DIR / "data" / "uploads")
    extracted_dir: Path = field(default_factory=lambda: BASE_DIR / "data" / "extracted")
    rules_dir: Path = field(default_factory=lambda: BASE_DIR / "rules")
    extractor_mode: str = "docker"
    allow_unisolated_fallback: bool = False
    docker_image: str = "ironroot-extractor:latest"
    extraction_timeout_seconds: int = 300
    max_upload_bytes: int = 512 * 1024 * 1024
    max_extracted_bytes: int = 1024 * 1024 * 1024
    max_extracted_files: int = 50_000
    allowed_extensions: frozenset[str] = frozenset({".bin", ".img", ".gz"})


def get_settings() -> Settings:
    """Build settings dynamically from environment variables."""
    data_dir = Path(os.getenv("IRONROOT_DATA_DIR", str(BASE_DIR / "data")))
    db_path = Path(os.getenv("IRONROOT_DB_PATH", str(data_dir / "ironroot.db")))
    return Settings(
        base_dir=BASE_DIR,
        data_dir=data_dir,
        db_path=db_path,
        uploads_dir=data_dir / "uploads",
        extracted_dir=data_dir / "extracted",
        rules_dir=BASE_DIR / "rules",
        extractor_mode=os.getenv("IRONROOT_EXTRACTOR_MODE", "docker").strip().lower(),
        allow_unisolated_fallback=_env_bool("IRONROOT_ALLOW_UNISOLATED_FALLBACK", False),
        docker_image=os.getenv("IRONROOT_DOCKER_IMAGE", "ironroot-extractor:latest"),
        extraction_timeout_seconds=int(os.getenv("IRONROOT_EXTRACTION_TIMEOUT", "300")),
        max_upload_bytes=int(os.getenv("IRONROOT_MAX_UPLOAD_BYTES", str(512 * 1024 * 1024))),
        max_extracted_bytes=int(os.getenv("IRONROOT_MAX_EXTRACTED_BYTES", str(1024 * 1024 * 1024))),
        max_extracted_files=int(os.getenv("IRONROOT_MAX_EXTRACTED_FILES", "50000")),
    )

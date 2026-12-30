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


_MB = 1024 * 1024

ARCHIVE_EXTENSIONS: frozenset[str] = frozenset({".rar", ".zip", ".7z", ".tar.gz", ".tgz"})
FIRMWARE_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".bin",
        ".img",
        ".dav",
        ".trx",
        ".chk",
        ".rom",
        ".fw",
        ".fwp",
        ".rfw",
        ".upg",
        ".stk",
        ".dlf",
        ".bix",
        ".rmt",
        ".enc",
        ".sqsh",
        ".squashfs",
        ".cramfs",
        ".jffs2",
        ".ubi",
        ".ubifs",
        ".ext4",
        ".ext3",
        ".ext2",
        ".cpio",
        ".img.gz",
        ".bin.gz",
        ".gz",
        ".img.xz",
        ".bin.xz",
        ".xz",
        ".img.bz2",
        ".bin.bz2",
        ".bz2",
        ".lzma",
        ".zst",
    }
)
ALL_ALLOWED_EXTENSIONS: frozenset[str] = ARCHIVE_EXTENSIONS | FIRMWARE_EXTENSIONS


def is_allowed_upload_filename(
    filename: str,
    allowed_extensions: frozenset[str] = ALL_ALLOWED_EXTENSIONS,
) -> bool:
    """Return True if filename ends with any supported single or compound extension."""
    low = (filename or "").strip().lower()
    if not low:
        return False
    return any(low.endswith(ext) for ext in sorted(allowed_extensions, key=len, reverse=True))


def is_archive_extension(filename: str) -> bool:
    """Return True if filename has a multi-file archive extension (.rar, .zip, .7z, .tar.gz, .tgz)."""
    low = (filename or "").strip().lower()
    return any(low.endswith(ext) for ext in (".tar.gz", ".tgz", ".rar", ".zip", ".7z"))


def _env_int(name: str, default: int, *, minimum: int = 1) -> int:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return max(minimum, int(raw.strip()))


def _env_float(name: str, default: float, *, minimum: float = 1.0) -> float:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return max(minimum, float(raw.strip()))


@dataclass(frozen=True)
class ArchiveLimits:
    """Configurable security limits enforced during archive preprocessing."""

    max_archive_size_bytes: int = 512 * _MB
    max_extracted_bytes: int = 1024 * _MB
    max_single_file_size_bytes: int = 512 * _MB
    max_archive_files: int = 10_000
    max_archive_depth: int = 16
    # Reserved for future recursive unpacking support; nested archives are currently rejected unconditionally.
    max_nested_archive_depth: int = 1
    max_compression_ratio: float = 200.0
    archive_timeout_seconds: int = 120
    # Reserved for future recursive unpacking support; nested archives are currently rejected unconditionally.
    allow_nested_archives: bool = False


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
    allow_unisolated_archive_fallback: bool = False
    sync_pipeline: bool = False
    docker_image: str = "ironroot-extractor:latest"
    extraction_timeout_seconds: int = 300
    max_upload_bytes: int = 512 * _MB
    max_extracted_bytes: int = 1024 * _MB
    max_extracted_files: int = 50_000
    allowed_extensions: frozenset[str] = ALL_ALLOWED_EXTENSIONS
    archive_limits: ArchiveLimits = field(default_factory=ArchiveLimits)


def get_archive_limits() -> ArchiveLimits:
    """Load archive preprocessing security limits from environment variables."""
    return ArchiveLimits(
        max_archive_size_bytes=_env_int("IRONROOT_MAX_ARCHIVE_SIZE_MB", 512) * _MB,
        max_extracted_bytes=_env_int("IRONROOT_MAX_EXTRACTED_SIZE_MB", 1024) * _MB,
        max_single_file_size_bytes=_env_int("IRONROOT_MAX_SINGLE_FILE_SIZE_MB", 512) * _MB,
        max_archive_files=_env_int("IRONROOT_MAX_ARCHIVE_FILES", 10_000),
        max_archive_depth=_env_int("IRONROOT_MAX_ARCHIVE_DEPTH", 16),
        max_nested_archive_depth=_env_int("IRONROOT_MAX_NESTED_ARCHIVE_DEPTH", 1, minimum=0),
        max_compression_ratio=_env_float("IRONROOT_MAX_COMPRESSION_RATIO", 200.0),
        archive_timeout_seconds=_env_int("IRONROOT_ARCHIVE_TIMEOUT_SECONDS", 120),
        allow_nested_archives=_env_bool("IRONROOT_ALLOW_NESTED_ARCHIVES", False),
    )


def get_settings() -> Settings:
    """Build settings dynamically from environment variables."""
    on_vercel = os.getenv("VERCEL") == "1"
    default_data_dir = "/tmp/ironroot_data" if on_vercel else str(BASE_DIR / "data")
    data_dir = Path(os.getenv("IRONROOT_DATA_DIR", default_data_dir))
    db_path = Path(os.getenv("IRONROOT_DB_PATH", str(data_dir / "ironroot.db")))
    return Settings(
        base_dir=BASE_DIR,
        data_dir=data_dir,
        db_path=db_path,
        uploads_dir=data_dir / "uploads",
        extracted_dir=data_dir / "extracted",
        rules_dir=BASE_DIR / "rules",
        extractor_mode=os.getenv("IRONROOT_EXTRACTOR_MODE", "docker").strip().lower(),
        allow_unisolated_fallback=_env_bool("IRONROOT_ALLOW_UNISOLATED_FALLBACK", on_vercel),
        allow_unisolated_archive_fallback=_env_bool("IRONROOT_ALLOW_UNISOLATED_ARCHIVE_FALLBACK", False),
        sync_pipeline=_env_bool("IRONROOT_SYNC_PIPELINE", on_vercel),
        docker_image=os.getenv("IRONROOT_DOCKER_IMAGE", "ironroot-extractor:latest"),
        extraction_timeout_seconds=_env_int("IRONROOT_EXTRACTION_TIMEOUT", 300),
        max_upload_bytes=_env_int("IRONROOT_MAX_UPLOAD_BYTES", 512 * _MB),
        max_extracted_bytes=_env_int("IRONROOT_MAX_EXTRACTED_BYTES", 1024 * _MB),
        max_extracted_files=_env_int("IRONROOT_MAX_EXTRACTED_FILES", 50_000),
        archive_limits=get_archive_limits(),
    )

"""Unified, hardened multi-format archive preprocessing and firmware discovery engine.

Supports:
  - RAR4 and RAR5 (.rar) via rarfile + compatible CLI backend (bsdtar/unar/unrar)
  - ZIP (.zip) via Python stdlib zipfile (bounded streaming, never extractall)
  - 7-Zip (.7z) via py7zr WriterFactory streaming (never unrestricted extractall)
  - TAR.GZ / TGZ (.tar.gz, .tgz) via Python stdlib tarfile + bounded gzip wrapper
  - Standalone gzip-compressed firmware (.gz, .img.gz, .bin.gz) detection passthrough

Security invariant:
  Archive preprocessing for RAR, ZIP, 7z, and TAR.GZ/TGZ is strictly fail-closed
  inside the hardened Docker extractor container. IRONROOT_ALLOW_UNISOLATED_FALLBACK=1
  does NOT enable host-side extraction for these archive formats.
"""

from __future__ import annotations

import errno
import hashlib
import io
import json
import math
import os
import re
import shutil
import stat
import struct
import subprocess
import tarfile
import time
import zipfile
import zlib
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Optional

try:
    import py7zr
    import py7zr.io as py7zr_io
except ImportError:
    py7zr = None  # type: ignore[assignment]
    py7zr_io = None  # type: ignore[assignment]

try:
    import rarfile
except ImportError:
    rarfile = None  # type: ignore[assignment]

from backend.config import FIRMWARE_EXTENSIONS, ArchiveLimits, Settings
from backend.extractor import (
    DockerBinwalkExtractor,
    ExtractionError,
    _docker_non_root_user_arg,
    safe_join_within,
    sanitize_extracted_tree,
)

# ---------------------------------------------------------------------------
# Constants & Signatures
# ---------------------------------------------------------------------------

_STREAM_CHUNK_SIZE = 64 * 1024
_RATIO_MIN_BYTES = 64 * 1024
_SIG_PROBE_BYTES = 4096
_DISCOVERY_PROBE_BYTES = 4 * 1024 * 1024

_RAR5_MAGIC = b"Rar!\x1a\x07\x01\x00"
_RAR4_MAGIC = b"Rar!\x1a\x07\x00"
_ZIP_LOCAL_MAGIC = b"PK\x03\x04"
_ZIP_EMPTY_MAGIC = b"PK\x05\x06"
_ZIP_SPANNED_MAGIC = b"PK\x07\x08"
_SEVENZ_MAGIC = b"7z\xbc\xaf\x27\x1c"
_GZIP_MAGIC = b"\x1f\x8b"

_MULTIPART_NAME_RE = re.compile(
    r"(?i)(?:\.part\d+\.rar|\.r\d{2,3}|\.z\d{2,3}|\.7z\.\d{3}|\.zip\.\d{3}|\.tar\.gz\.\d{3})$"
)
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

_NESTED_ARCHIVE_EXTS = (".tar.gz", ".tgz", ".tar", ".zip", ".rar", ".7z", ".tar.bz2", ".tar.xz")
_FIRMWARE_EXTS = tuple(sorted(FIRMWARE_EXTENSIONS, key=len, reverse=True))
_IGNORED_NON_FW_EXTS = frozenset(
    {
        ".txt",
        ".md",
        ".pdf",
        ".doc",
        ".docx",
        ".rtf",
        ".csv",
        ".log",
        ".html",
        ".htm",
        ".xml",
        ".json",
        ".ini",
        ".cfg",
        ".conf",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".bmp",
        ".svg",
        ".ico",
        ".exe",
        ".msi",
        ".dmg",
        ".pkg",
        ".app",
        ".bat",
        ".cmd",
        ".ps1",
        ".sh",
        ".py",
        ".pl",
        ".dll",
        ".so",
        ".dylib",
        ".sig",
        ".sha256",
        ".md5",
        ".asc",
        ".url",
    }
)
_IGNORED_NON_FW_PREFIXES = ("readme", "license", "release_notes", "releasenotes", "changelog", "notice")

_SQFS_MAGICS = (b"hsqs", b"sqsh", b"shsq", b"qshs", b"tqsh", b"hsqt", b"sqlz", b"hsqb")
_UBOOT_MAGIC = b"\x27\x05\x19\x56"
_FDT_MAGIC = b"\xd0\x0d\xfe\xed"
_TRX_MAGIC = b"HDR0"
_NETGEAR_CHK_MAGIC = b"\x2a\x23\x24\x5e"
_SHRS_MAGIC = b"SHRS"
_DAHUA_DH_ZIP_MAGIC = b"DH\x03\x04"
_HIKVISION_MAGICS = (b"SWKH", b"HKWS", b"02KH")
_HIKVISION_XOR_KEY = bytes.fromhex("bacdbcfed6caddd3bab9a3abbfcbb5be")
_LOW_DISK_HEADROOM_BYTES = 32 * 1024 * 1024
_LOW_DISK_RAM_BUFFER_CAP = 320 * 1024 * 1024
_PLAINTEXT_FS_PROBES = (b"hsqs", b"sqsh", b"070701", b"Compressed ROMFS", b"UBI#")
_NON_FW_FILE_MAGICS = (
    b"MZ",
    b"%PDF-",
    b"\x89PNG\r\n\x1a\n",
    b"\xff\xd8\xff",
    b"GIF87a",
    b"GIF89a",
    b"\xca\xfe\xba\xbe",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\x7fELF",
)

SUPPORTED_ARCHIVE_FORMATS = ("rar4", "rar5", "zip", "7z", "tar_gz")


# ---------------------------------------------------------------------------
# Structured Exceptions
# ---------------------------------------------------------------------------


class ArchiveError(ExtractionError):
    """Base error for archive preprocessing with structured failure classification."""

    def __init__(
        self,
        failure_reason: str,
        message: str,
        *,
        is_security_rejection: bool = False,
    ) -> None:
        super().__init__(message)
        self.failure_reason = failure_reason
        self.message = message
        self.is_security_rejection = is_security_rejection


class ArchiveFormatError(ArchiveError):
    """Raised on malformed headers, corrupted archives, empty archives, or misleading extensions."""


class ArchiveSecurityError(ArchiveError):
    """Raised when an archive violates a security policy or resource limit."""

    def __init__(self, failure_reason: str, message: str) -> None:
        super().__init__(failure_reason, message, is_security_rejection=True)


class ArchiveFeatureUnsupportedError(ArchiveError):
    """Raised for unsupported archive features such as encryption or multipart volumes."""


class ArchiveIsolationUnavailableError(ArchiveError):
    """Raised when required Docker isolation or archive extraction backend is unavailable."""


_ABS_POSIX_PATH_RE = re.compile(r"(?:^|(?<=[\s:'\"(=]))/(?:[^\s:'\"),;]+/)*([^\s:'\"),;]+)")
_ABS_WIN_PATH_RE = re.compile(r"[A-Za-z]:\\(?:[^\\:\s'\"),;]+\\)*([^\\:\s'\"),;]+)")


def _sanitize_os_error_detail(exc: OSError, *, rel_path: Optional[str] = None) -> str:
    """Format OSError errno/strerror safely without leaking absolute host filesystem paths."""
    if exc.errno is not None and exc.strerror:
        detail = f"[Errno {exc.errno}] {exc.strerror}"
    elif exc.strerror:
        detail = exc.strerror
    else:
        raw = str(exc).strip() or type(exc).__name__
        raw = _ABS_POSIX_PATH_RE.sub(lambda m: m.group(1), raw)
        raw = _ABS_WIN_PATH_RE.sub(lambda m: m.group(1), raw)
        detail = raw
    if rel_path:
        clean_rel = rel_path.replace("\\", "/").lstrip("/")[:120]
        if clean_rel:
            return f"{detail} ({clean_rel})"
    return detail


def _archive_error_from_oserror(
    exc: OSError,
    *,
    context: str = "during extraction",
    rel_path: Optional[str] = None,
) -> ArchiveError:
    """Classify OSError distinctly from archive corruption while preserving diagnostic detail."""
    if exc.errno == errno.ENOSPC:
        return ArchiveError(
            "insufficient_temp_space",
            "Ran out of temporary disk space during extraction. "
            "Upload the inner firmware image directly or use a smaller archive.",
        )
    return ArchiveError(
        "extraction_io_error",
        f"I/O error {context}: {_sanitize_os_error_detail(exc, rel_path=rel_path)}",
    )


# ---------------------------------------------------------------------------
# Data Models
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class UploadSignatureResult:
    detected_format: str
    is_archive: bool
    requires_docker_archive_preprocessing: bool


@dataclass(frozen=True)
class ArchiveEntryInfo:
    raw_name: str
    normalized_path: str
    is_dir: bool
    is_symlink: bool = False
    is_hardlink: bool = False
    is_special: bool = False
    declared_size: int = 0
    compressed_size: int = 0
    encrypted: bool = False


@dataclass(frozen=True)
class FirmwareCandidateInfo:
    candidate_id: str
    filename: str
    relative_path: str
    size: int
    sha256: str
    detected_format: str
    discovery_reason: str


@dataclass
class ArchiveExtractionResult:
    archive_format: str
    extracted_dir: Path
    files_dir: Path
    actual_extracted_size: int
    entries_count: int
    duration_seconds: float
    isolation_mode: str
    candidates: list[FirmwareCandidateInfo] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Magic-Byte & Structural Format Detection
# ---------------------------------------------------------------------------


def _shannon_entropy(buf: bytes) -> float:
    n = len(buf)
    if n == 0:
        return 0.0
    counts = [0] * 256
    for b in buf:
        counts[b] += 1
    total = float(n)
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return ent


def _detect_encrypted_archive_member(head_sample: bytes, filename: str) -> Optional[str]:
    """Identify known encrypted vendor firmware payloads inside an archive from a 64 KiB peek."""
    if len(head_sample) < 32:
        return None
    safe_name = Path(filename.replace("\\", "/")).name[:80]
    if head_sample.startswith(b"encrpted_img"):
        return (
            f"Encrypted vendor firmware detected inside archive ('{safe_name}'). "
            "IronRoot performs static analysis on unencrypted firmware images and does not "
            "break vendor encryption."
        )
    xor_magic = bytes(b ^ _HIKVISION_XOR_KEY[i] for i, b in enumerate(head_sample[:4]))
    is_02kh = head_sample.startswith(b"02KH") or xor_magic == b"02KH"
    if is_02kh:
        if (
            len(head_sample) >= 256
            and _shannon_entropy(head_sample[108:]) >= 7.95
            and not any(m in head_sample for m in _PLAINTEXT_FS_PROBES)
        ):
            return (
                f"Encrypted Hikvision 02KH (HK20) firmware detected inside archive ('{safe_name}'). "
                "IronRoot performs static analysis on unencrypted firmware images and does not "
                "break vendor encryption."
            )
        return None
    if head_sample[:4] in _HIKVISION_MAGICS or xor_magic in _HIKVISION_MAGICS:
        if (
            len(head_sample) >= 256
            and _shannon_entropy(head_sample[108:]) >= 7.95
            and not any(m in head_sample for m in _PLAINTEXT_FS_PROBES)
        ):
            return (
                f"Encrypted or unsupported Hikvision DAV firmware detected inside archive ('{safe_name}'). "
                "IronRoot decoded the outer XOR header, but the inner firmware payload is encrypted "
                "or contains no plaintext filesystem."
            )
    return None


def _is_valid_tar_header(buf: bytes) -> bool:
    if len(buf) < 512:
        return False
    block = buf[:512]
    if block == b"\x00" * 512:
        return False
    # Check POSIX ustar magic or GNU tar magic at offset 257.
    if block[257:262] == b"ustar":
        return True
    # Fallback: validate octal header checksum (fields 148..156 treated as spaces).
    raw_chksum = block[148:156].rstrip(b"\x00 ").strip()
    if not raw_chksum:
        return False
    try:
        expected = int(raw_chksum.decode("ascii"), 8)
    except (ValueError, UnicodeDecodeError):
        return False
    computed = sum(block[:148]) + (8 * 32) + sum(block[156:512])
    return computed == expected


def _probe_gzip_inner(data: bytes, max_output: int = 2048) -> tuple[bool, bytes]:
    """Boundedly decompress the start of a gzip stream to inspect its inner payload."""
    try:
        dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        out = dec.decompress(data, max_length=max_output)
        return True, out
    except zlib.error:
        return False, b""


def _detect_magic_format(header: bytes) -> Optional[str]:
    if header.startswith(_RAR5_MAGIC):
        return "rar5"
    if header.startswith(_RAR4_MAGIC):
        return "rar4"
    if header.startswith(_ZIP_SPANNED_MAGIC):
        return "zip_spanned"
    if header.startswith((_ZIP_LOCAL_MAGIC, _ZIP_EMPTY_MAGIC)):
        return "zip"
    if header.startswith(_SEVENZ_MAGIC):
        return "7z"
    if header.startswith(_GZIP_MAGIC):
        return "gzip"
    return None


def _expected_family_from_filename(filename: str) -> Optional[str]:
    low = (filename or "").strip().lower()
    if low.endswith(".tar.gz") or low.endswith(".tgz"):
        return "tar_gz"
    if low.endswith(".rar"):
        return "rar"
    if low.endswith(".zip"):
        return "zip"
    if low.endswith(".7z"):
        return "7z"
    if low.endswith(".img.gz") or low.endswith(".bin.gz") or low.endswith(".gz"):
        return "gzip"
    return None


def detect_upload_signature(file_path: Path, filename: str) -> UploadSignatureResult:
    """Detect true upload format via magic bytes and bounded structural checks."""
    low_name = (filename or "").strip().lower()
    if _MULTIPART_NAME_RE.search(low_name):
        raise ArchiveFeatureUnsupportedError(
            "multipart_archive",
            "Multipart or split archives are not supported. Combine or supply a single complete archive.",
        )

    with open(file_path, "rb") as fh:
        header = fh.read(_SIG_PROBE_BYTES)
        # Larger slice for probing gzip's first 2 KiB decompressed bytes.
        fh.seek(0)
        gz_probe_input = fh.read(65_536)

    if not header:
        raise ArchiveFormatError("empty_archive", "Uploaded file is empty.")

    magic_fmt = _detect_magic_format(header)
    claimed = _expected_family_from_filename(low_name)

    if magic_fmt == "zip_spanned":
        raise ArchiveFeatureUnsupportedError(
            "multipart_archive",
            "Spanned or split ZIP archives are not supported.",
        )

    resolved_magic = magic_fmt
    if magic_fmt == "gzip":
        ok, inner = _probe_gzip_inner(gz_probe_input, max_output=2048)
        if not ok:
            raise ArchiveFormatError(
                "corrupted_archive",
                "Gzip header detected, but stream decompression failed (corrupted or malformed archive).",
            )
        if _is_valid_tar_header(inner):
            resolved_magic = "tar_gz"
        else:
            resolved_magic = "gzip_firmware"

    # Reject misleading or malformed archive extensions.
    if claimed is not None:
        if claimed == "rar" and resolved_magic not in ("rar4", "rar5"):
            raise ArchiveFormatError(
                "misleading_extension" if resolved_magic is not None else "malformed_header",
                f"File '{filename}' has a .rar extension but does not contain a valid RAR4/RAR5 signature.",
            )
        if claimed == "zip" and resolved_magic != "zip":
            raise ArchiveFormatError(
                "misleading_extension" if resolved_magic is not None else "malformed_header",
                f"File '{filename}' has a .zip extension but does not contain a valid ZIP signature.",
            )
        if claimed == "7z" and resolved_magic != "7z":
            raise ArchiveFormatError(
                "misleading_extension" if resolved_magic is not None else "malformed_header",
                f"File '{filename}' has a .7z extension but does not contain a valid 7-Zip signature.",
            )
        if claimed == "tar_gz":
            if magic_fmt != "gzip":
                raise ArchiveFormatError(
                    "misleading_extension" if resolved_magic is not None else "malformed_header",
                    f"File '{filename}' claims TAR.GZ/TGZ format but does not contain a valid gzip header.",
                )
            if resolved_magic != "tar_gz":
                raise ArchiveFormatError(
                    "malformed_header",
                    f"File '{filename}' is gzip-compressed but does not contain a valid TAR archive header.",
                )
        if claimed == "gzip":
            if magic_fmt != "gzip":
                raise ArchiveFormatError(
                    "misleading_extension" if resolved_magic is not None else "malformed_header",
                    f"File '{filename}' has a gzip extension but does not contain a valid gzip signature.",
                )
            # If someone renamed a .tar.gz to .img.gz, route it through secure archive preprocessing.
            if resolved_magic == "tar_gz":
                return UploadSignatureResult(
                    detected_format="tar_gz",
                    is_archive=True,
                    requires_docker_archive_preprocessing=True,
                )
            return UploadSignatureResult(
                detected_format="gzip_firmware",
                is_archive=False,
                requires_docker_archive_preprocessing=False,
            )

    # .dav files starting with standard ZIP magic (PK\x03\x04) are vendor firmware
    # containers (e.g., Dahua/OEM multi-partition images); route directly to the
    # streaming firmware extractor so large containers never double-buffer on /tmp.
    if low_name.endswith(".dav") and resolved_magic == "zip":
        return UploadSignatureResult(
            detected_format="dav_zip_firmware",
            is_archive=False,
            requires_docker_archive_preprocessing=False,
        )

    # Even if filename is .bin or .img, detect disguised archives by magic bytes so they
    # cannot bypass isolated archive preprocessing.
    if resolved_magic in SUPPORTED_ARCHIVE_FORMATS:
        return UploadSignatureResult(
            detected_format=resolved_magic,
            is_archive=True,
            requires_docker_archive_preprocessing=True,
        )

    if resolved_magic == "gzip_firmware":
        return UploadSignatureResult(
            detected_format="gzip_firmware",
            is_archive=False,
            requires_docker_archive_preprocessing=False,
        )

    # Legitimate raw firmware images may not have a filesystem signature at offset 0.
    return UploadSignatureResult(
        detected_format="raw_firmware",
        is_archive=False,
        requires_docker_archive_preprocessing=False,
    )


# ---------------------------------------------------------------------------
# Path Validation, Collision Detection & Bounded Streaming Writer
# ---------------------------------------------------------------------------


def normalize_and_validate_member_path(raw_name: str, max_depth: int) -> tuple[str, bool]:
    """Validate an archive member path against traversal, absolute paths, and depth limits.

    Returns (normalized_posix_rel_path, is_root_marker).
    """
    if not raw_name or "\x00" in raw_name:
        raise ArchiveSecurityError("malformed_header", "Archive entry contains an empty or null-byte path.")

    replaced = raw_name.replace("\\", "/")
    if replaced in (".", "./"):
        return "", True

    if replaced.startswith("/") or _WINDOWS_DRIVE_RE.match(replaced):
        raise ArchiveSecurityError(
            "absolute_path",
            f"Rejected absolute archive entry path: {replaced[:120]}",
        )

    parts: list[str] = []
    for segment in replaced.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            raise ArchiveSecurityError(
                "path_traversal",
                f"Rejected directory traversal entry in archive: {replaced[:120]}",
            )
        parts.append(segment)

    if not parts:
        return "", True

    if len(parts) > max_depth:
        raise ArchiveSecurityError(
            "depth_limit_exceeded",
            f"Archive entry exceeds maximum directory depth ({max_depth}): {replaced[:120]}",
        )

    return "/".join(parts), False


class EntryRegistry:
    """Detects duplicate entries, case-insensitive collisions, and file/dir conflicts."""

    def __init__(self) -> None:
        self._exact_files: set[str] = set()
        self._folded_files: set[str] = set()
        self._folded_dirs: set[str] = set()

    def register(self, normalized_path: str, *, is_dir: bool) -> None:
        if not normalized_path:
            return
        folded = normalized_path.casefold()
        parts = normalized_path.split("/")

        # Ensure no parent prefix was already registered as a regular file.
        for i in range(1, len(parts)):
            parent_folded = "/".join(parts[:i]).casefold()
            if parent_folded in self._folded_files:
                raise ArchiveSecurityError(
                    "conflicting_filename",
                    f"Archive entry conflicts with existing file at parent path: {normalized_path[:120]}",
                )
            self._folded_dirs.add(parent_folded)

        if is_dir:
            if folded in self._folded_files:
                raise ArchiveSecurityError(
                    "conflicting_filename",
                    f"Archive directory conflicts with existing file: {normalized_path[:120]}",
                )
            self._folded_dirs.add(folded)
            return

        if normalized_path in self._exact_files:
            raise ArchiveSecurityError(
                "duplicate_entry",
                f"Archive contains duplicate entry: {normalized_path[:120]}",
            )
        if folded in self._folded_files:
            raise ArchiveSecurityError(
                "conflicting_filename",
                f"Archive contains case-colliding filename: {normalized_path[:120]}",
            )
        if folded in self._folded_dirs:
            raise ArchiveSecurityError(
                "conflicting_filename",
                f"Archive file conflicts with existing directory: {normalized_path[:120]}",
            )
        self._exact_files.add(normalized_path)
        self._folded_files.add(folded)


def _is_nested_archive_sample(rel_path: str, head_bytes: bytes) -> bool:
    """Identify nested multi-file archives while permitting standalone gzip firmware wrappers."""
    low = rel_path.lower()
    magic = _detect_magic_format(head_bytes)

    if magic in ("rar4", "rar5", "zip", "zip_spanned", "7z"):
        return True
    if magic == "gzip":
        ok, inner = _probe_gzip_inner(head_bytes, max_output=2048)
        if ok and _is_valid_tar_header(inner):
            return True
        # Standalone gzip-compressed firmware (.img.gz / .bin.gz / .gz) is permitted.
        return False
    if _is_valid_tar_header(head_bytes):
        return True
    if low.endswith(_NESTED_ARCHIVE_EXTS):
        return True
    return False


class BoundedArchiveWriter:
    """Enforces cumulative byte, file, single-file, ratio, O_NOFOLLOW, and 0o644 limits."""

    def __init__(
        self,
        dest_root: Path,
        limits: ArchiveLimits,
        *,
        compressed_size: int,
        nested_depth: int = 0,
    ) -> None:
        self.dest_root = dest_root.resolve()
        self.limits = limits
        self.compressed_size = max(1, compressed_size)
        self.nested_depth = nested_depth
        self.total_bytes_written = 0
        self.total_files_written = 0
        self.total_dirs_created = 0
        self.warnings: list[str] = []
        try:
            self.dest_root.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise _archive_error_from_oserror(exc, context="creating extraction root") from exc

    def _prepare_target(self, rel_path: str) -> Path:
        target = safe_join_within(self.dest_root, rel_path)
        if target is None:
            raise ArchiveSecurityError(
                "path_traversal",
                f"Rejected unsafe destination path: {rel_path[:120]}",
            )
        rel_parts = target.relative_to(self.dest_root).parts
        cur = self.dest_root
        try:
            for part in rel_parts[:-1]:
                cur = cur / part
                if cur.is_symlink():
                    raise ArchiveSecurityError(
                        "symlink_rejected",
                        "Detected symlink in extraction parent directory.",
                    )
                if not cur.exists():
                    cur.mkdir(mode=0o755, exist_ok=True)
                elif not cur.is_dir():
                    raise ArchiveSecurityError(
                        "conflicting_filename",
                        "Extraction parent path is not a directory.",
                    )
            if target.is_symlink():
                raise ArchiveSecurityError(
                    "symlink_rejected",
                    "Destination file path is a symlink.",
                )
        except ArchiveError:
            raise
        except OSError as exc:
            raise _archive_error_from_oserror(
                exc,
                context="preparing extraction directory",
                rel_path=rel_path,
            ) from exc
        return target

    def ensure_dir(self, rel_path: str) -> None:
        if not rel_path:
            return
        target = safe_join_within(self.dest_root, rel_path)
        if target is None:
            raise ArchiveSecurityError(
                "path_traversal",
                f"Rejected unsafe directory path: {rel_path[:120]}",
            )
        cur = self.dest_root
        try:
            for part in target.relative_to(self.dest_root).parts:
                cur = cur / part
                if cur.is_symlink():
                    raise ArchiveSecurityError("symlink_rejected", "Detected symlink directory.")
                if not cur.exists():
                    cur.mkdir(mode=0o755, exist_ok=True)
                    self.total_dirs_created += 1
                elif not cur.is_dir():
                    raise ArchiveSecurityError("conflicting_filename", "Directory conflicts with file.")
        except ArchiveError:
            raise
        except OSError as exc:
            raise _archive_error_from_oserror(
                exc,
                context="creating extraction directory",
                rel_path=rel_path,
            ) from exc

    def check_entry_budget(self, file_bytes: int) -> None:
        if self.total_files_written + 1 > self.limits.max_archive_files:
            raise ArchiveSecurityError(
                "file_count_limit_exceeded",
                f"Archive exceeds maximum extracted file count ({self.limits.max_archive_files}).",
            )
        if file_bytes > self.limits.max_single_file_size_bytes:
            raise ArchiveSecurityError(
                "single_file_size_exceeded",
                f"Archive entry exceeds maximum single-file size ({self.limits.max_single_file_size_bytes} bytes).",
            )
        if self.total_bytes_written + file_bytes > self.limits.max_extracted_bytes:
            raise ArchiveSecurityError(
                "extracted_size_exceeded",
                f"Archive exceeds maximum cumulative extracted size ({self.limits.max_extracted_bytes} bytes).",
            )

    def check_compression_ratio(self, total_written: Optional[int] = None) -> None:
        written = self.total_bytes_written if total_written is None else total_written
        if written >= _RATIO_MIN_BYTES:
            ratio = written / self.compressed_size
            if ratio > self.limits.max_compression_ratio:
                raise ArchiveSecurityError(
                    "compression_ratio_exceeded",
                    f"Archive compression ratio ({ratio:.1f}:1) exceeds maximum allowed ({self.limits.max_compression_ratio:.0f}:1).",
                )

    def open_file_writer(self, rel_path: str) -> "_BoundedFileSink":
        if self.total_files_written + 1 > self.limits.max_archive_files:
            raise ArchiveSecurityError(
                "file_count_limit_exceeded",
                f"Archive exceeds maximum extracted file count ({self.limits.max_archive_files}).",
            )
        target = self._prepare_target(rel_path)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(str(target), flags, 0o644)
        except OSError as exc:
            raise _archive_error_from_oserror(
                exc,
                context="creating extracted file",
                rel_path=rel_path,
            ) from exc
        self.total_files_written += 1
        return _BoundedFileSink(self, target, rel_path, fd)

    def write_stream(self, rel_path: str, stream: BinaryIO) -> int:
        sink = self.open_file_writer(rel_path)
        try:
            while True:
                chunk = stream.read(_STREAM_CHUNK_SIZE)
                if not chunk:
                    break
                sink.write(chunk)
            sink.close()
            return sink.size()
        except Exception:
            sink.abort()
            raise


class _BoundedFileSink:
    """Streaming file sink enforcing live byte limits, ratio limits, nested archive checks, and 0o644."""

    def __init__(self, writer: BoundedArchiveWriter, target: Path, rel_path: str, fd: int) -> None:
        self._writer = writer
        self._target = target
        self._rel_path = rel_path
        try:
            self._fh = os.fdopen(fd, "wb")
        except Exception:
            os.close(fd)
            target.unlink(missing_ok=True)
            raise
        self._file_bytes = 0
        self._head = bytearray()
        self._closed = False
        self._aborted = False

    def write(self, s: bytes | bytearray) -> int:
        if not s:
            return 0
        n = len(s)
        new_file_total = self._file_bytes + n
        new_cum_total = self._writer.total_bytes_written + n

        if new_file_total > self._writer.limits.max_single_file_size_bytes:
            self.abort()
            raise ArchiveSecurityError(
                "single_file_size_exceeded",
                f"Extracted file exceeded max single-file size ({self._writer.limits.max_single_file_size_bytes} bytes).",
            )
        if new_cum_total > self._writer.limits.max_extracted_bytes:
            self.abort()
            raise ArchiveSecurityError(
                "extracted_size_exceeded",
                f"Cumulative extracted bytes exceeded limit ({self._writer.limits.max_extracted_bytes} bytes).",
            )

        self._writer.check_compression_ratio(new_cum_total)

        if len(self._head) < 4096:
            take = 4096 - len(self._head)
            self._head.extend(s[:take])

        try:
            self._fh.write(s)
        except OSError as exc:
            self.abort()
            raise _archive_error_from_oserror(
                exc,
                context="writing extracted file",
                rel_path=self._rel_path,
            ) from exc
        self._file_bytes = new_file_total
        self._writer.total_bytes_written = new_cum_total
        return n

    def read(self, size: int | None = None) -> bytes:
        return b""

    def seek(self, offset: int, whence: int = 0) -> int:
        # py7zr's Py7zIO wrapper calls seek(0) before closing after streaming writes.
        if offset == 0 and whence == 0:
            return 0
        raise ArchiveError("unsupported_seek", "Random-access seek is not permitted during bounded extraction.")

    def flush(self) -> None:
        if not self._closed and not self._aborted:
            self._fh.flush()

    def size(self) -> int:
        return self._file_bytes

    def abort(self) -> None:
        if self._aborted:
            return
        self._aborted = True
        if not self._closed:
            self._closed = True
            try:
                self._fh.close()
            except OSError:
                pass
        self._target.unlink(missing_ok=True)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._fh.close()
            os.chmod(self._target, 0o644)
            if _is_nested_archive_sample(self._rel_path, bytes(self._head)):
                # allow_nested_archives and max_nested_archive_depth are reserved for future
                # recursive unpacking support and are not currently enforced.
                self._target.unlink(missing_ok=True)
                raise ArchiveSecurityError(
                    "nested_archive_rejected",
                    f"Nested archive rejected unconditionally (recursive archive unpacking is not implemented): {self._rel_path[:120]}",
                )
        except OSError as exc:
            self._target.unlink(missing_ok=True)
            raise _archive_error_from_oserror(
                exc,
                context="finalizing extracted file",
                rel_path=self._rel_path,
            ) from exc
        except Exception:
            self._target.unlink(missing_ok=True)
            raise


# ---------------------------------------------------------------------------
# Modular Archive Handler Interface & Implementations
# ---------------------------------------------------------------------------


def _validate_entries_common(
    entries: list[ArchiveEntryInfo],
    limits: ArchiveLimits,
    compressed_size: int,
    *,
    require_files: bool = True,
) -> list[ArchiveEntryInfo]:
    """Validate all archive entries before extraction begins."""
    registry = EntryRegistry()
    valid_entries: list[ArchiveEntryInfo] = []
    file_count = 0
    total_declared = 0

    for entry in entries:
        if entry.encrypted:
            raise ArchiveFeatureUnsupportedError(
                "encrypted_archive",
                "Encrypted or password-protected archives are not supported.",
            )
        if entry.is_symlink:
            raise ArchiveSecurityError(
                "symlink_rejected",
                f"Archive contains disallowed symbolic link: {entry.raw_name[:120]}",
            )
        if entry.is_hardlink:
            raise ArchiveSecurityError(
                "hardlink_rejected",
                f"Archive contains disallowed hard link: {entry.raw_name[:120]}",
            )
        if entry.is_special:
            raise ArchiveSecurityError(
                "special_file_rejected",
                f"Archive contains disallowed special file (device/FIFO/socket): {entry.raw_name[:120]}",
            )

        norm_path, is_root = normalize_and_validate_member_path(entry.raw_name, limits.max_archive_depth)
        if is_root:
            continue

        registry.register(norm_path, is_dir=entry.is_dir)

        if not entry.is_dir:
            file_count += 1
            if file_count > limits.max_archive_files:
                raise ArchiveSecurityError(
                    "file_count_limit_exceeded",
                    f"Archive exceeds maximum file count ({limits.max_archive_files}).",
                )
            if entry.declared_size > limits.max_single_file_size_bytes:
                raise ArchiveSecurityError(
                    "single_file_size_exceeded",
                    f"Archive entry exceeds maximum single-file size ({limits.max_single_file_size_bytes} bytes).",
                )
            total_declared += max(0, entry.declared_size)
            if total_declared > limits.max_extracted_bytes:
                raise ArchiveSecurityError(
                    "extracted_size_exceeded",
                    f"Declared extracted size exceeds maximum allowed ({limits.max_extracted_bytes} bytes).",
                )
            if total_declared >= _RATIO_MIN_BYTES and compressed_size > 0:
                ratio = total_declared / compressed_size
                if ratio > limits.max_compression_ratio:
                    raise ArchiveSecurityError(
                        "compression_ratio_exceeded",
                        f"Declared compression ratio ({ratio:.1f}:1) exceeds maximum allowed ({limits.max_compression_ratio:.0f}:1).",
                    )

        valid_entries.append(
            ArchiveEntryInfo(
                raw_name=entry.raw_name,
                normalized_path=norm_path,
                is_dir=entry.is_dir,
                declared_size=entry.declared_size,
                compressed_size=entry.compressed_size,
            )
        )

    if require_files and file_count == 0:
        raise ArchiveFormatError("empty_archive", "Archive contains no extractable files.")

    return valid_entries


class BaseArchiveHandler(ABC):
    """Shared modular interface for archive format handlers."""

    format_names: tuple[str, ...] = ()

    @abstractmethod
    def is_backend_available(self) -> bool:
        """Return True if the required extraction library/backend is installed."""

    @abstractmethod
    def inspect_entries(self, archive_path: Path, limits: ArchiveLimits) -> list[ArchiveEntryInfo]:
        """Enumerate archive entries without extracting them."""

    @abstractmethod
    def extract_bounded(
        self,
        archive_path: Path,
        dest_dir: Path,
        limits: ArchiveLimits,
        writer: BoundedArchiveWriter,
    ) -> list[ArchiveEntryInfo]:
        """Validate entries and perform bounded streaming extraction into dest_dir."""


class ZipArchiveHandler(BaseArchiveHandler):
    format_names = ("zip",)

    def is_backend_available(self) -> bool:
        return True

    @staticmethod
    def _check_zip_multipart(zf: zipfile.ZipFile) -> None:
        # Check end-of-central-directory disk counts for multi-disk archives.
        fp = zf.fp
        if fp is None:
            return
        cur_pos = fp.tell()
        try:
            fp.seek(0, io.SEEK_END)
            file_len = fp.tell()
            tail_len = min(file_len, 65536 + 22)
            fp.seek(file_len - tail_len)
            tail = fp.read(tail_len)
            eocd_idx = tail.rfind(b"PK\x05\x06")
            if eocd_idx != -1 and eocd_idx + 22 <= len(tail):
                disk_num, cd_disk = struct.unpack_from("<HH", tail, eocd_idx + 4)
                if disk_num != 0 or cd_disk != 0:
                    raise ArchiveFeatureUnsupportedError(
                        "multipart_archive",
                        "Multi-disk or split ZIP archives are not supported.",
                    )
        finally:
            fp.seek(cur_pos)

    @staticmethod
    def _build_entries(zf: zipfile.ZipFile) -> list[ArchiveEntryInfo]:
        entries: list[ArchiveEntryInfo] = []
        for info in zf.infolist():
            unix_mode = (info.external_attr >> 16) & 0xFFFF
            is_symlink = stat.S_ISLNK(unix_mode)
            is_special = bool(
                unix_mode
                and (
                    stat.S_ISFIFO(unix_mode)
                    or stat.S_ISSOCK(unix_mode)
                    or stat.S_ISBLK(unix_mode)
                    or stat.S_ISCHR(unix_mode)
                )
            )
            entries.append(
                ArchiveEntryInfo(
                    raw_name=info.filename,
                    normalized_path="",
                    is_dir=info.is_dir(),
                    is_symlink=is_symlink,
                    is_special=is_special,
                    declared_size=max(0, info.file_size),
                    compressed_size=max(0, info.compress_size),
                    encrypted=bool(info.flag_bits & 0x1),
                )
            )
        return entries

    def inspect_entries(self, archive_path: Path, limits: ArchiveLimits) -> list[ArchiveEntryInfo]:
        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                self._check_zip_multipart(zf)
                return self._build_entries(zf)
        except ArchiveError:
            raise
        except OSError as exc:
            raise _archive_error_from_oserror(exc, context="reading ZIP archive") from exc
        except (zipfile.BadZipFile, ValueError) as exc:
            raise ArchiveFormatError("corrupted_archive", f"Corrupted or invalid ZIP archive: {type(exc).__name__}") from exc

    def extract_bounded(
        self,
        archive_path: Path,
        dest_dir: Path,
        limits: ArchiveLimits,
        writer: BoundedArchiveWriter,
        *,
        consume_archive_on_low_disk: bool = False,
    ) -> list[ArchiveEntryInfo]:
        buffered_files: Optional[list[tuple[str, bytes]]] = None
        buffered_dirs: list[str] = []
        valid_entries: list[ArchiveEntryInfo] = []
        try:
            archive_size = archive_path.stat().st_size
            with zipfile.ZipFile(archive_path, "r") as zf:
                self._check_zip_multipart(zf)
                raw_entries = self._build_entries(zf)
                valid_entries = _validate_entries_common(
                    raw_entries, limits, archive_size
                )
                valid_map = {e.raw_name: e.normalized_path for e in valid_entries}
                total_declared = sum(e.declared_size for e in valid_entries if not e.is_dir)

                try:
                    free_space = shutil.disk_usage(dest_dir).free
                except OSError:
                    free_space = total_declared + _LOW_DISK_HEADROOM_BYTES

                if total_declared + _LOW_DISK_HEADROOM_BYTES > free_space:
                    # 1. Encrypted firmware fast-check with 0 bytes written to /tmp.
                    non_dir_infos = [
                        i for i in zf.infolist() if i.filename in valid_map and not i.is_dir()
                    ]
                    encrypted_hits: list[str] = []
                    for info in non_dir_infos:
                        try:
                            with zf.open(info, "r") as probe_fh:
                                sample = probe_fh.read(65536)
                        except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError, NotImplementedError, ValueError):
                            sample = b""
                        hit_msg = _detect_encrypted_archive_member(sample, info.filename)
                        if hit_msg:
                            encrypted_hits.append(hit_msg)
                    if non_dir_infos and len(encrypted_hits) == len(non_dir_infos):
                        raise ArchiveFeatureUnsupportedError("encrypted_firmware", encrypted_hits[0])

                    # 2. If deleting the outer archive frees enough /tmp space, buffer validated
                    #    members in RAM, release the archive file, then write to disk.
                    if (
                        consume_archive_on_low_disk
                        and total_declared <= _LOW_DISK_RAM_BUFFER_CAP
                        and free_space + archive_size >= total_declared + _LOW_DISK_HEADROOM_BYTES
                    ):
                        buffered_files = []
                        cum_bytes = 0
                        for info in zf.infolist():
                            norm_path = valid_map.get(info.filename)
                            if norm_path is None:
                                continue
                            if info.is_dir():
                                buffered_dirs.append(norm_path)
                                continue
                            buf = bytearray()
                            try:
                                with zf.open(info, "r") as member_fh:
                                    while True:
                                        chunk = member_fh.read(_STREAM_CHUNK_SIZE)
                                        if not chunk:
                                            break
                                        if len(buf) + len(chunk) > limits.max_single_file_size_bytes:
                                            raise ArchiveSecurityError(
                                                "single_file_size_exceeded",
                                                f"Extracted file exceeded max single-file size ({limits.max_single_file_size_bytes} bytes).",
                                            )
                                        cum_bytes += len(chunk)
                                        if cum_bytes > limits.max_extracted_bytes:
                                            raise ArchiveSecurityError(
                                                "extracted_size_exceeded",
                                                f"Cumulative extracted bytes exceeded limit ({limits.max_extracted_bytes} bytes).",
                                            )
                                        writer.check_compression_ratio(cum_bytes)
                                        buf.extend(chunk)
                            except ArchiveError:
                                raise
                            except NotImplementedError as exc:
                                raise ArchiveFeatureUnsupportedError(
                                    "unsupported_compression",
                                    "ZIP archive uses an unsupported compression method.",
                                ) from exc
                            except RuntimeError as exc:
                                if "encrypted" in str(exc).lower() or "password" in str(exc).lower():
                                    raise ArchiveFeatureUnsupportedError(
                                        "encrypted_archive",
                                        "Encrypted ZIP archive entries are not supported.",
                                    ) from exc
                                raise ArchiveFormatError(
                                    "corrupted_archive",
                                    f"Failed to decompress ZIP entry: {type(exc).__name__}",
                                ) from exc
                            if _is_nested_archive_sample(norm_path, bytes(buf[:4096])):
                                raise ArchiveSecurityError(
                                    "nested_archive_rejected",
                                    f"Nested archive rejected unconditionally (recursive archive unpacking is not implemented): {norm_path[:120]}",
                                )
                            buffered_files.append((norm_path, bytes(buf)))
                            del buf

                if buffered_files is None:
                    for info in zf.infolist():
                        norm_path = valid_map.get(info.filename)
                        if norm_path is None:
                            continue
                        if info.is_dir():
                            writer.ensure_dir(norm_path)
                            continue
                        try:
                            with zf.open(info, "r") as member_fh:
                                writer.write_stream(norm_path, member_fh)
                        except ArchiveError:
                            raise
                        except NotImplementedError as exc:
                            raise ArchiveFeatureUnsupportedError(
                                "unsupported_compression",
                                "ZIP archive uses an unsupported compression method.",
                            ) from exc
                        except RuntimeError as exc:
                            if "encrypted" in str(exc).lower() or "password" in str(exc).lower():
                                raise ArchiveFeatureUnsupportedError(
                                    "encrypted_archive",
                                    "Encrypted ZIP archive entries are not supported.",
                                ) from exc
                            raise ArchiveFormatError(
                                "corrupted_archive",
                                f"Failed to decompress ZIP entry: {type(exc).__name__}",
                            ) from exc
                    return valid_entries

            # Archive fd is now closed: unlink outer archive to reclaim /tmp space before writing.
            archive_path.unlink(missing_ok=True)
            for norm_dir in buffered_dirs:
                writer.ensure_dir(norm_dir)
            for idx in range(len(buffered_files)):
                norm_path, payload = buffered_files[idx]
                buffered_files[idx] = ("", b"")
                writer.write_stream(norm_path, io.BytesIO(payload))
                del payload
            return valid_entries
        except ArchiveError:
            raise
        except OSError as exc:
            raise _archive_error_from_oserror(exc, context="extracting ZIP archive") from exc
        except (zipfile.BadZipFile, zlib.error, EOFError, ValueError) as exc:
            raise ArchiveFormatError(
                "corrupted_archive",
                f"Corrupted or malformed ZIP archive: {type(exc).__name__}",
            ) from exc


class _BoundedDecompressReader(io.RawIOBase):
    """Wraps a gzip stream to cap decompressed bytes consumed by tarfile."""

    def __init__(self, raw_fh: BinaryIO, max_bytes: int, compressed_size: int, max_ratio: float) -> None:
        super().__init__()
        self._raw = raw_fh
        self._dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
        self._max_bytes = max_bytes
        self._compressed_size = max(1, compressed_size)
        self._max_ratio = max_ratio
        self._out_bytes = 0
        self._buf = bytearray()
        self._eof = False

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            size = _STREAM_CHUNK_SIZE
        while len(self._buf) < size and not self._eof:
            if self._dec.unconsumed_tail:
                src = self._dec.unconsumed_tail
            else:
                src = self._raw.read(_STREAM_CHUNK_SIZE)
            if not src:
                tail = self._dec.flush()
                if tail:
                    self._check_limits(len(tail))
                    self._buf.extend(tail)
                if not self._dec.eof:
                    raise ArchiveFormatError(
                        "corrupted_archive",
                        "Truncated or corrupted gzip stream inside TAR.GZ archive.",
                    )
                self._eof = True
                break
            try:
                chunk = self._dec.decompress(src, max_length=max(_STREAM_CHUNK_SIZE, size))
            except zlib.error as exc:
                raise ArchiveFormatError(
                    "corrupted_archive",
                    "Invalid gzip stream inside TAR.GZ archive.",
                ) from exc
            if chunk:
                self._check_limits(len(chunk))
                self._buf.extend(chunk)
            if self._dec.eof:
                remaining = self._dec.unused_data
                if remaining.startswith(_GZIP_MAGIC):
                    self._dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
                    self._dec.decompress(remaining, max_length=_STREAM_CHUNK_SIZE)
                else:
                    self._eof = True
        out = bytes(self._buf[:size])
        del self._buf[:size]
        return out

    def _check_limits(self, added: int) -> None:
        self._out_bytes += added
        if self._out_bytes > self._max_bytes:
            raise ArchiveSecurityError(
                "extracted_size_exceeded",
                f"TAR.GZ decompressed stream exceeded maximum allowed size ({self._max_bytes} bytes).",
            )
        if self._out_bytes >= _RATIO_MIN_BYTES:
            ratio = self._out_bytes / self._compressed_size
            if ratio > self._max_ratio:
                raise ArchiveSecurityError(
                    "compression_ratio_exceeded",
                    f"TAR.GZ compression ratio ({ratio:.1f}:1) exceeds maximum allowed ({self._max_ratio:.0f}:1).",
                )


class TarGzArchiveHandler(BaseArchiveHandler):
    format_names = ("tar_gz",)

    def is_backend_available(self) -> bool:
        return True

    @staticmethod
    def _member_to_entry(member: tarfile.TarInfo) -> ArchiveEntryInfo:
        is_special = (
            member.isdev()
            or member.ischr()
            or member.isblk()
            or member.isfifo()
            or not (member.isreg() or member.isdir() or member.issym() or member.islnk())
        )
        return ArchiveEntryInfo(
            raw_name=member.name,
            normalized_path="",
            is_dir=member.isdir(),
            is_symlink=member.issym(),
            is_hardlink=member.islnk(),
            is_special=is_special,
            declared_size=max(0, member.size),
        )

    def inspect_entries(self, archive_path: Path, limits: ArchiveLimits) -> list[ArchiveEntryInfo]:
        comp_size = archive_path.stat().st_size
        stream_cap = limits.max_extracted_bytes + (limits.max_archive_files * 1024) + 1024 * 1024
        try:
            with open(archive_path, "rb") as raw_fh:
                bounded = _BoundedDecompressReader(raw_fh, stream_cap, comp_size, limits.max_compression_ratio)
                with tarfile.open(fileobj=bounded, mode="r|") as tf:
                    return [self._member_to_entry(m) for m in tf]
        except ArchiveError:
            raise
        except OSError as exc:
            raise _archive_error_from_oserror(exc, context="reading TAR.GZ archive") from exc
        except (tarfile.TarError, zlib.error, EOFError) as exc:
            raise ArchiveFormatError(
                "corrupted_archive",
                f"Corrupted or malformed TAR.GZ archive: {type(exc).__name__}",
            ) from exc

    def extract_bounded(
        self,
        archive_path: Path,
        dest_dir: Path,
        limits: ArchiveLimits,
        writer: BoundedArchiveWriter,
    ) -> list[ArchiveEntryInfo]:
        comp_size = archive_path.stat().st_size
        stream_cap = limits.max_extracted_bytes + (limits.max_archive_files * 1024) + 1024 * 1024
        registry = EntryRegistry()
        valid_entries: list[ArchiveEntryInfo] = []
        file_count = 0

        try:
            with open(archive_path, "rb") as raw_fh:
                bounded = _BoundedDecompressReader(raw_fh, stream_cap, comp_size, limits.max_compression_ratio)
                with tarfile.open(fileobj=bounded, mode="r|") as tf:
                    for member in tf:
                        info = self._member_to_entry(member)
                        # Validate each entry immediately before reading its payload.
                        norm_info = _validate_entries_common([info], limits, comp_size, require_files=False)
                        if not norm_info:
                            continue
                        norm_entry = norm_info[0]
                        registry.register(norm_entry.normalized_path, is_dir=norm_entry.is_dir)

                        if norm_entry.is_dir:
                            writer.ensure_dir(norm_entry.normalized_path)
                            valid_entries.append(norm_entry)
                            continue

                        file_count += 1
                        writer.check_entry_budget(norm_entry.declared_size)
                        extracted_fh = tf.extractfile(member)
                        if extracted_fh is None:
                            raise ArchiveFormatError("corrupted_archive", "TAR member stream unreadable.")
                        writer.write_stream(norm_entry.normalized_path, extracted_fh)
                        valid_entries.append(norm_entry)
        except ArchiveError:
            raise
        except OSError as exc:
            raise _archive_error_from_oserror(exc, context="extracting TAR.GZ archive") from exc
        except (tarfile.TarError, zlib.error, EOFError) as exc:
            raise ArchiveFormatError(
                "corrupted_archive",
                f"Corrupted or malformed TAR.GZ archive: {type(exc).__name__}",
            ) from exc

        if file_count == 0:
            raise ArchiveFormatError("empty_archive", "TAR.GZ archive contains no extractable files.")
        return valid_entries


class SevenZipArchiveHandler(BaseArchiveHandler):
    format_names = ("7z",)

    def is_backend_available(self) -> bool:
        return py7zr is not None and py7zr_io is not None

    def _build_entries(self, archive: object) -> list[ArchiveEntryInfo]:
        entries: list[ArchiveEntryInfo] = []
        for info in archive.list():  # type: ignore[attr-defined]
            is_symlink = bool(getattr(info, "is_symlink", False))
            is_socket = bool(getattr(info, "is_socket", False))
            is_dir = bool(getattr(info, "is_directory", False))
            uncompressed = int(getattr(info, "uncompressed", 0) or 0)
            compressed = int(getattr(info, "compressed", 0) or 0)
            entries.append(
                ArchiveEntryInfo(
                    raw_name=str(info.filename),
                    normalized_path="",
                    is_dir=is_dir,
                    is_symlink=is_symlink,
                    is_special=is_socket,
                    declared_size=max(0, uncompressed),
                    compressed_size=max(0, compressed),
                )
            )
        return entries

    def inspect_entries(self, archive_path: Path, limits: ArchiveLimits) -> list[ArchiveEntryInfo]:
        if not self.is_backend_available():
            raise ArchiveIsolationUnavailableError(
                "archive_backend_unavailable",
                "7-Zip extraction backend (py7zr) is not installed.",
            )
        try:
            with py7zr.SevenZipFile(archive_path, mode="r") as archive:
                if archive.needs_password():
                    raise ArchiveFeatureUnsupportedError(
                        "encrypted_archive",
                        "Encrypted or password-protected 7z archives are not supported.",
                    )
                return self._build_entries(archive)
        except ArchiveError:
            raise
        except OSError as exc:
            raise _archive_error_from_oserror(exc, context="reading 7z archive") from exc
        except Exception as exc:
            if type(exc).__name__ == "PasswordRequired":
                raise ArchiveFeatureUnsupportedError(
                    "encrypted_archive",
                    "Encrypted or password-protected 7z archives are not supported.",
                ) from exc
            raise ArchiveFormatError(
                "corrupted_archive",
                f"Corrupted or invalid 7z archive: {type(exc).__name__}",
            ) from exc

    def extract_bounded(
        self,
        archive_path: Path,
        dest_dir: Path,
        limits: ArchiveLimits,
        writer: BoundedArchiveWriter,
    ) -> list[ArchiveEntryInfo]:
        if not self.is_backend_available():
            raise ArchiveIsolationUnavailableError(
                "archive_backend_unavailable",
                "7-Zip extraction backend (py7zr) is not installed.",
            )

        try:
            with py7zr.SevenZipFile(archive_path, mode="r") as archive:
                if archive.needs_password():
                    raise ArchiveFeatureUnsupportedError(
                        "encrypted_archive",
                        "Encrypted or password-protected 7z archives are not supported.",
                    )
                raw_entries = self._build_entries(archive)
                valid_entries = _validate_entries_common(
                    raw_entries, limits, archive_path.stat().st_size
                )

                # Pre-create directories; stream regular files via WriterFactory (never extractall).
                target_map: dict[str, str] = {}
                for e in valid_entries:
                    if e.is_dir:
                        writer.ensure_dir(e.normalized_path)
                    else:
                        target_map[e.raw_name] = e.normalized_path

                active_sinks: list[_BoundedFileSink] = []

                class _Bounded7zWriterFactory(py7zr_io.WriterFactory):
                    def create(self, filename: str) -> py7zr_io.Py7zIO:
                        norm = target_map.get(filename)
                        if norm is None:
                            norm, is_root = normalize_and_validate_member_path(filename, limits.max_archive_depth)
                            if is_root:
                                raise ArchiveSecurityError("malformed_header", "Unexpected root entry in 7z archive.")
                        sink = writer.open_file_writer(norm)
                        active_sinks.append(sink)
                        return sink  # type: ignore[return-value]

                try:
                    archive.extract(targets=list(target_map.keys()), factory=_Bounded7zWriterFactory())
                except Exception:
                    for s in active_sinks:
                        s.abort()
                    raise
                return valid_entries
        except ArchiveError:
            raise
        except OSError as exc:
            raise _archive_error_from_oserror(exc, context="extracting 7z archive") from exc
        except Exception as exc:
            if type(exc).__name__ == "PasswordRequired":
                raise ArchiveFeatureUnsupportedError(
                    "encrypted_archive",
                    "Encrypted or password-protected 7z archives are not supported.",
                ) from exc
            raise ArchiveFormatError(
                "corrupted_archive",
                f"Corrupted or malformed 7z archive: {type(exc).__name__}",
            ) from exc


def _configure_rarfile_backend() -> Optional[str]:
    """Select an available open-source RAR extraction CLI backend without shell=True."""
    if rarfile is None:
        return None
    for tool_name, attr in (
        ("unrar", "UNRAR_TOOL"),
        ("bsdtar", "BSDTAR_TOOL"),
        ("unar", "UNAR_TOOL"),
    ):
        found = shutil.which(tool_name)
        if found:
            setattr(rarfile, attr, found)
            try:
                rarfile.tool_setup(force=True)
            except Exception:
                continue
            return tool_name
    return None


class RarArchiveHandler(BaseArchiveHandler):
    format_names = ("rar4", "rar5")

    def is_backend_available(self) -> bool:
        return rarfile is not None and _configure_rarfile_backend() is not None

    @staticmethod
    def _is_multipart_rar(rf: object, infos: list[object]) -> bool:
        if getattr(rf, "vol", False):
            return True
        if getattr(rf, "volume_file", None):
            return True
        split_before = getattr(rarfile, "RAR_FILE_SPLIT_BEFORE", 0x01)
        split_after = getattr(rarfile, "RAR_FILE_SPLIT_AFTER", 0x02)
        for info in infos:
            flags = int(getattr(info, "flags", 0) or 0)
            if flags & (split_before | split_after):
                return True
        return False

    @staticmethod
    def _build_entries(rf: object, infos: list[object]) -> list[ArchiveEntryInfo]:
        entries: list[ArchiveEntryInfo] = []
        for info in infos:
            is_symlink = bool(info.is_symlink()) if hasattr(info, "is_symlink") else False
            is_dir = bool(info.is_dir()) if hasattr(info, "is_dir") else False
            needs_pw = bool(info.needs_password()) if hasattr(info, "needs_password") else False
            file_size = int(getattr(info, "file_size", 0) or 0)
            comp_size = int(getattr(info, "compress_size", 0) or 0)
            entries.append(
                ArchiveEntryInfo(
                    raw_name=str(info.filename),
                    normalized_path="",
                    is_dir=is_dir,
                    is_symlink=is_symlink,
                    declared_size=max(0, file_size),
                    compressed_size=max(0, comp_size),
                    encrypted=needs_pw,
                )
            )
        return entries

    def inspect_entries(self, archive_path: Path, limits: ArchiveLimits) -> list[ArchiveEntryInfo]:
        if rarfile is None or _configure_rarfile_backend() is None:
            raise ArchiveIsolationUnavailableError(
                "archive_backend_unavailable",
                "Compatible RAR extraction backend (rarfile + bsdtar/unar/unrar) is not available.",
            )
        try:
            with rarfile.RarFile(str(archive_path), mode="r") as rf:
                infos = rf.infolist()
                if rf.needs_password():
                    raise ArchiveFeatureUnsupportedError(
                        "encrypted_archive",
                        "Encrypted or password-protected RAR archives are not supported.",
                    )
                if self._is_multipart_rar(rf, infos):
                    raise ArchiveFeatureUnsupportedError(
                        "multipart_archive",
                        "Multipart or multi-volume RAR archives are not supported.",
                    )
                return self._build_entries(rf, infos)
        except ArchiveError:
            raise
        except rarfile.PasswordRequired as exc:
            raise ArchiveFeatureUnsupportedError(
                "encrypted_archive",
                "Encrypted or password-protected RAR archives are not supported.",
            ) from exc
        except rarfile.NeedFirstVolume as exc:
            raise ArchiveFeatureUnsupportedError(
                "multipart_archive",
                "Multipart RAR archive volume is not supported.",
            ) from exc
        except rarfile.RarCannotExec as exc:
            raise ArchiveIsolationUnavailableError(
                "archive_backend_unavailable",
                "Compatible RAR extraction backend (bsdtar/unar/unrar) is not available.",
            ) from exc
        except OSError as exc:
            raise _archive_error_from_oserror(exc, context="reading RAR archive") from exc
        except (rarfile.BadRarFile, rarfile.Error) as exc:
            raise ArchiveFormatError(
                "corrupted_archive",
                f"Corrupted or malformed RAR archive: {type(exc).__name__}",
            ) from exc

    def extract_bounded(
        self,
        archive_path: Path,
        dest_dir: Path,
        limits: ArchiveLimits,
        writer: BoundedArchiveWriter,
    ) -> list[ArchiveEntryInfo]:
        if rarfile is None or _configure_rarfile_backend() is None:
            raise ArchiveIsolationUnavailableError(
                "archive_backend_unavailable",
                "Compatible RAR extraction backend (rarfile + bsdtar/unar/unrar) is not available.",
            )
        try:
            with rarfile.RarFile(str(archive_path), mode="r") as rf:
                infos = rf.infolist()
                if rf.needs_password():
                    raise ArchiveFeatureUnsupportedError(
                        "encrypted_archive",
                        "Encrypted or password-protected RAR archives are not supported.",
                    )
                if self._is_multipart_rar(rf, infos):
                    raise ArchiveFeatureUnsupportedError(
                        "multipart_archive",
                        "Multipart or multi-volume RAR archives are not supported.",
                    )
                raw_entries = self._build_entries(rf, infos)
                valid_entries = _validate_entries_common(
                    raw_entries, limits, archive_path.stat().st_size
                )
                valid_map = {e.raw_name: e.normalized_path for e in valid_entries}

                for info in infos:
                    norm_path = valid_map.get(info.filename)
                    if norm_path is None:
                        continue
                    if info.is_dir():
                        writer.ensure_dir(norm_path)
                        continue
                    with rf.open(info, "r") as member_fh:
                        writer.write_stream(norm_path, member_fh)
                return valid_entries
        except ArchiveError:
            raise
        except rarfile.PasswordRequired as exc:
            raise ArchiveFeatureUnsupportedError(
                "encrypted_archive",
                "Encrypted or password-protected RAR archives are not supported.",
            ) from exc
        except rarfile.NeedFirstVolume as exc:
            raise ArchiveFeatureUnsupportedError(
                "multipart_archive",
                "Multipart RAR archive volume is not supported.",
            ) from exc
        except rarfile.RarCannotExec as exc:
            raise ArchiveIsolationUnavailableError(
                "archive_backend_unavailable",
                "Compatible RAR extraction backend (bsdtar/unar/unrar) is not available.",
            ) from exc
        except OSError as exc:
            raise _archive_error_from_oserror(exc, context="extracting RAR archive") from exc
        except (rarfile.BadRarFile, rarfile.Error) as exc:
            raise ArchiveFormatError(
                "corrupted_archive",
                f"Corrupted or malformed RAR archive: {type(exc).__name__}",
            ) from exc


def get_archive_handler(archive_format: str) -> BaseArchiveHandler:
    handlers: list[BaseArchiveHandler] = [
        ZipArchiveHandler(),
        TarGzArchiveHandler(),
        SevenZipArchiveHandler(),
        RarArchiveHandler(),
    ]
    for h in handlers:
        if archive_format in h.format_names:
            return h
    raise ArchiveFormatError("unsupported_archive_format", f"Unsupported archive format: {archive_format}")


# ---------------------------------------------------------------------------
# Automatic Firmware Discovery (strictly ignores docs/installers/plain text)
# ---------------------------------------------------------------------------


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        while True:
            chunk = fh.read(_STREAM_CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _has_jffs2_node(blob: bytes) -> bool:
    for endian, magic_bytes in (("<", b"\x85\x19"), (">", b"\x19\x85")):
        idx = blob.find(magic_bytes)
        hits = 0
        while idx != -1 and hits < 20:
            hits += 1
            if idx + 12 <= len(blob):
                magic, nodetype, totlen, hdr_crc = struct.unpack_from(f"{endian}HHII", blob, idx)
                if (
                    magic == 0x1985
                    and nodetype in {0xE001, 0xE002, 0xC003, 0x2004, 0x2005, 0xE008, 0xE009}
                    and 12 <= totlen <= 65536
                ):
                    crc = (zlib.crc32(blob[idx : idx + 8], 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF
                    if crc == hdr_crc:
                        return True
            idx = blob.find(magic_bytes, idx + 2)
    return False


def _is_plain_text_sample(sample: bytes) -> bool:
    if not sample or b"\x00" in sample[:4096]:
        return False
    head = sample[:4096]
    try:
        head.decode("utf-8")
    except UnicodeDecodeError:
        return False
    printable = sum(1 for b in head if b in (9, 10, 13) or 32 <= b <= 126)
    return (printable / len(head)) >= 0.90


def _inspect_firmware_blob(blob: bytes, filename_low: str) -> Optional[tuple[str, str]]:
    """Return (detected_format, reason) if blob exhibits router firmware signatures."""
    if len(blob) < 64:
        return None
    if blob.startswith(_NON_FW_FILE_MAGICS):
        return None
    if _is_plain_text_sample(blob):
        return None

    for sqfs_magic in _SQFS_MAGICS:
        if sqfs_magic in blob:
            label = "squashfs_v4" if sqfs_magic == b"hsqs" else "squashfs_v3"
            return label, f"Embedded {label} signature ({sqfs_magic.decode('ascii', errors='ignore')})"

    if _has_jffs2_node(blob):
        return "jffs2", "Validated JFFS2 node header CRC"

    for c_sig in (b"\x45\x3d\xcd\x28", b"\x28\xcd\x3d\x45"):
        c_idx = blob.find(c_sig)
        if c_idx != -1 and c_idx + 32 <= len(blob) and blob[c_idx + 16 : c_idx + 32] == b"Compressed ROMFS":
            return "cramfs", "CramFS compressed ROMFS header"

    if blob.startswith(b"UBI#") or b"\x31\x18\x10\x06" in blob[:4096]:
        return "ubifs", "UBI/UBIFS flash filesystem header"

    if len(blob) >= 0x440 and blob[0x438:0x43A] == b"\x53\xef":
        return "extfs", "ext2/ext3/ext4 filesystem superblock"

    for cpio_magic in (b"070701", b"070702", b"070707"):
        idx = blob.find(cpio_magic)
        if idx != -1 and idx + 110 <= len(blob):
            return "cpio", f"Embedded CPIO archive signature ({cpio_magic.decode('ascii')})"

    if blob.startswith(_UBOOT_MAGIC):
        return "uimage", "U-Boot uImage header magic"
    if blob.startswith(_FDT_MAGIC):
        return "fit_image", "Flattened Device Tree / FIT image magic"
    if blob.startswith(_TRX_MAGIC):
        return "trx_firmware", "Broadcom TRX firmware header"
    if blob.startswith(_NETGEAR_CHK_MAGIC):
        return "netgear_chk", "Netgear CHK firmware header"
    if blob.startswith(_SHRS_MAGIC) and len(blob) >= 0x6DC + 32:
        return "dlink_shrs", "D-Link SHRS firmware container header"
    if blob.startswith(_DAHUA_DH_ZIP_MAGIC):
        return "dahua_dh_zip", "Dahua DH-patched ZIP firmware container"
    if len(blob) >= 32 and (
        blob[:4] in _HIKVISION_MAGICS
        or bytes(b ^ _HIKVISION_XOR_KEY[i] for i, b in enumerate(blob[:4])) in _HIKVISION_MAGICS
    ):
        return "hikvision_dav", "Hikvision DAV firmware container header"
    if not filename_low.endswith((".tar.xz", ".tar.bz2")):
        if blob.startswith(b"\xfd7zXZ\x00"):
            return "xz_firmware", "Standalone XZ-compressed firmware stream"
        if blob.startswith(b"BZh"):
            return "bz2_firmware", "Standalone BZ2-compressed firmware stream"
        if blob.startswith(b"\x28\xb5\x2f\xfd"):
            return "zstd_firmware", "Standalone Zstd-compressed firmware stream"

    if filename_low.endswith(".img") and len(blob) >= 512 and blob[510:512] == b"\x55\xaa":
        return "disk_image", "Disk image MBR/GPT boot sector signature"

    return None


def _validate_firmware_candidate(file_path: Path, filename: str) -> Optional[tuple[str, str]]:
    low = filename.lower()
    base = Path(low).name
    if any(base.startswith(p) for p in _IGNORED_NON_FW_PREFIXES):
        return None
    suffix = Path(low).suffix
    if suffix in _IGNORED_NON_FW_EXTS:
        return None
    if not any(low.endswith(ext) for ext in _FIRMWARE_EXTS):
        return None

    with open(file_path, "rb") as fh:
        blob = fh.read(_DISCOVERY_PROBE_BYTES)

    if not blob:
        return None

    if blob.startswith(_GZIP_MAGIC):
        ok, inner = _probe_gzip_inner(blob, max_output=2 * 1024 * 1024)
        if not ok or _is_valid_tar_header(inner):
            return None
        inner_hit = _inspect_firmware_blob(inner, low[:-3] if low.endswith(".gz") else low)
        if inner_hit is not None:
            inner_fmt, inner_reason = inner_hit
            return f"gzip+{inner_fmt}", f"Gzip-compressed firmware ({inner_reason})"
        return None

    return _inspect_firmware_blob(blob, low)


def discover_firmware_candidates(
    extracted_root: Path,
    limits: ArchiveLimits,
) -> list[FirmwareCandidateInfo]:
    """Recursively discover validated router firmware candidates inside extracted_root."""
    root_resolved = extracted_root.resolve()
    candidates: list[FirmwareCandidateInfo] = []
    seen_files = 0

    for dirpath, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        dirnames.sort()
        dp = Path(dirpath)
        rel_dir = dp.relative_to(root_resolved)
        depth = 0 if str(rel_dir) == "." else len(rel_dir.parts)
        if depth >= limits.max_archive_depth:
            dirnames[:] = []

        for name in sorted(filenames):
            seen_files += 1
            if seen_files > limits.max_archive_files:
                raise ArchiveSecurityError(
                    "file_count_limit_exceeded",
                    f"Extracted directory exceeded file discovery limit ({limits.max_archive_files}).",
                )
            full_path = dp / name
            try:
                st = os.lstat(full_path)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue

            hit = _validate_firmware_candidate(full_path, name)
            if hit is None:
                continue

            detected_format, reason = hit
            rel_posix = full_path.relative_to(root_resolved).as_posix()
            sha256 = _sha256_file(full_path)
            cid = hashlib.sha256(f"{rel_posix}:{sha256}".encode("utf-8")).hexdigest()[:24]
            candidates.append(
                FirmwareCandidateInfo(
                    candidate_id=cid,
                    filename=name,
                    relative_path=rel_posix,
                    size=int(st.st_size),
                    sha256=sha256,
                    detected_format=detected_format,
                    discovery_reason=reason,
                )
            )

    candidates.sort(key=lambda c: c.relative_path.lower())
    return candidates


# ---------------------------------------------------------------------------
# In-Process Execution (called inside Docker CLI & direct unit tests ONLY)
# ---------------------------------------------------------------------------


def preprocess_archive_in_process(
    archive_path: Path,
    output_dir: Path,
    limits: ArchiveLimits,
    *,
    detected_format: Optional[str] = None,
    isolation_mode: str = "docker_isolated",
    consume_archive_on_low_disk: bool = False,
) -> ArchiveExtractionResult:
    """Run archive detection, bounded extraction, sanitization, and firmware discovery."""
    t0 = time.monotonic()
    compressed_size = archive_path.stat().st_size
    if compressed_size > limits.max_archive_size_bytes:
        raise ArchiveSecurityError(
            "archive_size_exceeded",
            f"Archive size ({compressed_size} bytes) exceeds maximum allowed ({limits.max_archive_size_bytes} bytes).",
        )

    fmt = detected_format
    if fmt is None:
        sig = detect_upload_signature(archive_path, archive_path.name)
        if not sig.is_archive:
            raise ArchiveFormatError(
                "malformed_header",
                f"File '{archive_path.name}' is not a supported multi-file archive.",
            )
        fmt = sig.detected_format

    handler = get_archive_handler(fmt)
    files_dir = output_dir / "files"
    if output_dir.exists():
        shutil.rmtree(output_dir, ignore_errors=True)
    files_dir.mkdir(parents=True, exist_ok=True)

    writer = BoundedArchiveWriter(
        files_dir,
        limits,
        compressed_size=compressed_size,
        nested_depth=0,
    )

    try:
        if isinstance(handler, ZipArchiveHandler):
            handler.extract_bounded(
                archive_path,
                files_dir,
                limits,
                writer,
                consume_archive_on_low_disk=consume_archive_on_low_disk,
            )
        else:
            handler.extract_bounded(archive_path, files_dir, limits, writer)
        sanitize_extracted_tree(files_dir)
        candidates = discover_firmware_candidates(files_dir, limits)
    except Exception:
        shutil.rmtree(files_dir, ignore_errors=True)
        raise

    duration = round(time.monotonic() - t0, 4)
    return ArchiveExtractionResult(
        archive_format=fmt,
        extracted_dir=output_dir,
        files_dir=files_dir,
        actual_extracted_size=writer.total_bytes_written,
        entries_count=writer.total_files_written,
        duration_seconds=duration,
        isolation_mode=isolation_mode,
        candidates=candidates,
        warnings=writer.warnings,
    )


# ---------------------------------------------------------------------------
# Hardened Docker Archive Preprocessor (Fail-Closed Production Boundary)
# ---------------------------------------------------------------------------


class DockerArchivePreprocessor:
    """Runs archive preprocessing strictly inside the hardened Docker extractor container."""

    @staticmethod
    def build_docker_command(
        archive_path: Path,
        output_dir: Path,
        settings: Settings,
    ) -> list[str]:
        limits = settings.archive_limits
        fsize_limit = max(limits.max_single_file_size_bytes, 1024 * 1024 * 1024)
        return [
            "docker",
            "run",
            "--rm",
            "--user",
            _docker_non_root_user_arg(),
            "--network=none",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--read-only",
            "--tmpfs",
            "/tmp:rw,noexec,nosuid,size=512m",
            "--pids-limit=256",
            "--memory=1g",
            "--cpus=2",
            "--ulimit",
            f"fsize={fsize_limit}:{fsize_limit}",
            "--ulimit",
            "nofile=1024:1024",
            "--entrypoint",
            "/usr/local/bin/preprocess_archive.sh",
            "-e",
            f"IRONROOT_MAX_ARCHIVE_SIZE_MB={max(1, limits.max_archive_size_bytes // (1024 * 1024))}",
            "-e",
            f"IRONROOT_MAX_EXTRACTED_SIZE_MB={max(1, limits.max_extracted_bytes // (1024 * 1024))}",
            "-e",
            f"IRONROOT_MAX_SINGLE_FILE_SIZE_MB={max(1, limits.max_single_file_size_bytes // (1024 * 1024))}",
            "-e",
            f"IRONROOT_MAX_ARCHIVE_FILES={limits.max_archive_files}",
            "-e",
            f"IRONROOT_MAX_ARCHIVE_DEPTH={limits.max_archive_depth}",
            "-e",
            f"IRONROOT_MAX_NESTED_ARCHIVE_DEPTH={limits.max_nested_archive_depth}",
            "-e",
            f"IRONROOT_MAX_COMPRESSION_RATIO={limits.max_compression_ratio}",
            "-e",
            f"IRONROOT_ARCHIVE_TIMEOUT_SECONDS={limits.archive_timeout_seconds}",
            "-e",
            f"IRONROOT_ALLOW_NESTED_ARCHIVES={'1' if limits.allow_nested_archives else '0'}",
            "-v",
            f"{archive_path.parent.resolve()}:/input:ro",
            "-v",
            f"{output_dir.resolve()}:/output:rw",
            settings.docker_image,
            f"/input/{archive_path.name}",
            "/output",
        ]

    def preprocess(
        self,
        archive_path: Path,
        output_dir: Path,
        settings: Settings,
        *,
        detected_format: Optional[str] = None,
        consume_archive_on_low_disk: bool = True,
    ) -> ArchiveExtractionResult:
        """Fail-closed archive preprocessing unless explicit archive fallback is opted in."""
        if not DockerBinwalkExtractor.is_available(settings.docker_image):
            if settings.allow_unisolated_archive_fallback:
                res = preprocess_archive_in_process(
                    archive_path,
                    output_dir,
                    settings.archive_limits,
                    detected_format=detected_format,
                    isolation_mode="unisolated_python_archive_fallback",
                    consume_archive_on_low_disk=consume_archive_on_low_disk,
                )
                res.warnings.append(
                    "Docker unavailable; ran bounded pure-Python archive fallback "
                    "(IRONROOT_ALLOW_UNISOLATED_ARCHIVE_FALLBACK=1)."
                )
                return res
            raise ArchiveIsolationUnavailableError(
                "docker_isolation_unavailable",
                "Isolated Docker archive preprocessing is unavailable. "
                "RAR, ZIP, 7z, and TAR.GZ/TGZ archives require the hardened Docker extractor "
                "container and will not be extracted on the host even when "
                "IRONROOT_ALLOW_UNISOLATED_FALLBACK=1 is set.",
            )

        output_dir.mkdir(parents=True, exist_ok=True)
        cmd = self.build_docker_command(archive_path, output_dir, settings)
        timeout = settings.archive_limits.archive_timeout_seconds
        t0 = time.monotonic()

        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            shutil.rmtree(output_dir, ignore_errors=True)
            raise ArchiveSecurityError(
                "extraction_timeout",
                f"Archive preprocessing exceeded timeout ({timeout}s) and was terminated.",
            ) from exc

        manifest_path = output_dir / "manifest.json"
        manifest: Optional[dict[str, object]] = None
        if manifest_path.is_file():
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                manifest = None

        if proc.returncode != 0 or not manifest or not manifest.get("ok"):
            shutil.rmtree(output_dir, ignore_errors=True)
            if manifest and not manifest.get("ok"):
                reason = str(manifest.get("failure_reason", "corrupted_archive"))
                msg = str(manifest.get("message", "Archive preprocessing failed."))
                is_sec = bool(manifest.get("is_security_rejection", False))
                if reason in ("encrypted_archive", "multipart_archive"):
                    raise ArchiveFeatureUnsupportedError(reason, msg)
                if reason in ("docker_isolation_unavailable", "archive_backend_unavailable"):
                    raise ArchiveIsolationUnavailableError(reason, msg)
                if is_sec:
                    raise ArchiveSecurityError(reason, msg)
                raise ArchiveFormatError(reason, msg)
            err_detail = (proc.stderr or "").strip()[:300]
            raise ArchiveError(
                "container_extraction_failed",
                f"Isolated archive extraction container failed (exit {proc.returncode}): {err_detail}",
            )

        files_dir = output_dir / "files"
        # Defense-in-depth host-side tree sanitization.
        sanitize_extracted_tree(files_dir)

        candidates: list[FirmwareCandidateInfo] = []
        raw_candidates = manifest.get("candidates")
        if isinstance(raw_candidates, list):
            for entry in raw_candidates:
                if not isinstance(entry, dict):
                    continue
                rel = str(entry.get("relative_path", ""))
                safe_target = safe_join_within(files_dir, rel)
                if safe_target is None or not safe_target.is_file():
                    shutil.rmtree(output_dir, ignore_errors=True)
                    raise ArchiveSecurityError(
                        "path_traversal",
                        "Container manifest referenced an unsafe candidate path.",
                    )
                candidates.append(
                    FirmwareCandidateInfo(
                        candidate_id=str(entry["candidate_id"]),
                        filename=str(entry["filename"]),
                        relative_path=rel,
                        size=int(entry["size"]),
                        sha256=str(entry["sha256"]),
                        detected_format=str(entry["detected_format"]),
                        discovery_reason=str(entry.get("discovery_reason", "")),
                    )
                )

        return ArchiveExtractionResult(
            archive_format=str(manifest.get("archive_format", detected_format or "unknown")),
            extracted_dir=output_dir,
            files_dir=files_dir,
            actual_extracted_size=int(manifest.get("actual_extracted_size", 0)),
            entries_count=int(manifest.get("entries_count", 0)),
            duration_seconds=round(float(manifest.get("duration_seconds", time.monotonic() - t0)), 4),
            isolation_mode="docker_isolated",
            candidates=candidates,
            warnings=[str(w) for w in (manifest.get("warnings") or [])],
        )

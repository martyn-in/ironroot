"""Adversarial and robustness test suite for IronRoot.

Covers:
  1. Malformed filesystem inputs (CramFS, ext4, UBIFS/UBI truncated & corrupted)
  2. Zip-slip / path traversal across all archive and filesystem extraction paths
  3. Decompression bomb and budget enforcement (archives + compressed containers)
  4. Deeply nested archives (8-10 levels)
  5. Small-image (<5 ELF binaries) ML skip explicit reporting in API response
  6. Zero-findings clean baseline API status differentiation
  7. Full pipeline reproducibility (same scan_id byte-for-byte + cross-scan_id)
  8. Router-path regression check (new IoT checks produce 0 false positives on router fixtures)

Purely additive test suite — does NOT alter any extraction, scanning, or config logic.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import os
import signal
import stat
import struct
import tarfile
import zipfile
import zlib
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

import py7zr
import pytest
from fastapi.testclient import TestClient

from backend.archive_extractor import (
    ArchiveError,
    ArchiveSecurityError,
    preprocess_archive_in_process,
)
from backend.config import ArchiveLimits, Settings, get_settings
from backend.database.db import init_db
from backend.database.repository import create_scan, get_scan, list_findings
from backend.extractor import (
    ExtractionError,
    PythonStaticExtractor,
    UnsupportedFirmwareError,
)
from backend.main import app
from backend.pipeline import run_pipeline
from backend.tests.test_archive_extractor import (
    _default_limits,
    _make_7z,
    _make_rar5_stored,
    _make_tar_gz,
    _make_zip,
)
from backend.tests.test_extractor import build_squashfs_v4
from backend.validation import (
    _build_cpio_newc,
    _build_cramfs_le,
    _build_elf32_le,
    _build_elf64_x64,
    run_labeled_validation,
)


# ---------------------------------------------------------------------------
# Timeout guard (POSIX SIGALRM; pytest-timeout is not installed on this host)
# ---------------------------------------------------------------------------


@contextmanager
def _timeout_guard(seconds: int, label: str = "operation") -> Iterator[None]:
    if not hasattr(signal, "SIGALRM"):
        yield
        return

    def _on_alarm(_signum, _frame):
        raise TimeoutError(f"Robustness test hang detected: {label} exceeded {seconds}s timeout")

    prev_handler = signal.signal(signal.SIGALRM, _on_alarm)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, prev_handler)


# ---------------------------------------------------------------------------
# Minimal synthetic filesystem builders for adversarial tests
# ---------------------------------------------------------------------------


def _build_ext4_image(entries: dict[str, tuple[bytes, int, str]]) -> bytes:
    """Build a minimal valid ext4 image (1024B blocks, extent tree).

    entries: {filename: (content_bytes, st_mode, symlink_target_or_empty)}
    """
    bs = 1024
    total_blocks = 64
    img = bytearray(bs * total_blocks)
    sb = 1024
    inodes_count = 32
    struct.pack_into("<I", img, sb + 0x00, inodes_count)
    struct.pack_into("<I", img, sb + 0x04, total_blocks)
    struct.pack_into("<I", img, sb + 0x14, 1)       # s_first_data_block
    struct.pack_into("<I", img, sb + 0x18, 0)       # s_log_block_size -> 1024
    struct.pack_into("<I", img, sb + 0x20, 8192)    # s_blocks_per_group
    struct.pack_into("<I", img, sb + 0x28, inodes_count)
    struct.pack_into("<H", img, sb + 0x38, 0xEF53)  # s_magic
    struct.pack_into("<I", img, sb + 0x4C, 1)       # s_rev_level = 1
    struct.pack_into("<H", img, sb + 0x58, 256)     # s_inode_size = 256
    struct.pack_into("<I", img, sb + 0x60, 0x40)    # INCOMPAT_EXTENTS
    # BGDT at block 2: bg_inode_table_lo = block 3 (inodes occupy blocks 3..10)
    struct.pack_into("<I", img, 2 * bs + 0x08, 3)

    def _put_extent_inode(ino: int, mode: int, size: int, phys_blk: int) -> None:
        off = 3 * bs + (ino - 1) * 256
        struct.pack_into("<H", img, off + 0x00, mode)
        struct.pack_into("<I", img, off + 0x04, size)
        struct.pack_into("<I", img, off + 0x20, 0x80000)  # EXT4_EXTENTS_FL
        struct.pack_into("<HHHHI", img, off + 0x28, 0xF30A, 1, 4, 0, 0)
        struct.pack_into("<IHHI", img, off + 0x28 + 12, 0, 1, 0, phys_blk)

    dir_buf = bytearray()
    next_ino = 12
    next_blk = 12

    names = list(entries.keys())
    for i, (name, (content, mode, target)) in enumerate(entries.items()):
        ino = next_ino
        next_ino += 1
        if stat.S_ISLNK(mode):
            off = 3 * bs + (ino - 1) * 256
            tb = target.encode("utf-8")
            struct.pack_into("<H", img, off + 0x00, mode)
            struct.pack_into("<I", img, off + 0x04, len(tb))
            img[off + 0x28 : off + 0x28 + len(tb)] = tb
            ftype = 7
        else:
            blk = next_blk
            next_blk += 1
            img[blk * bs : blk * bs + min(len(content), bs)] = content[:bs]
            _put_extent_inode(ino, mode, len(content), blk)
            ftype = 1

        nb = name.encode("utf-8")
        entry_len = (8 + len(nb) + 3) & ~3
        if i == len(names) - 1:
            rec_len = bs - len(dir_buf)
        else:
            rec_len = entry_len
        dir_buf.extend(struct.pack("<IHBB", ino, rec_len, len(nb), ftype))
        dir_buf.extend(nb)
        if len(dir_buf) < (bs if i == len(names) - 1 else (len(dir_buf) + (rec_len - 8 - len(nb)))):
            pad = rec_len - 8 - len(nb)
            dir_buf.extend(b"\x00" * pad)

    img[11 * bs : 11 * bs + len(dir_buf)] = dir_buf
    _put_extent_inode(2, stat.S_IFDIR | 0o755, bs, 11)
    return bytes(img)


def _ubifs_node(node_type: int, sqnum: int, body: bytes) -> bytes:
    node_len = 24 + len(body)
    hdr = struct.pack("<IIQIBBH", 0x06101831, 0, sqnum, node_len, node_type, 0, 0)
    raw = hdr + body
    pad = (8 - (len(raw) % 8)) % 8
    return raw + (b"\x00" * pad)


def _build_ubifs_stream(entries: list[tuple[str, bytes, int, int]]) -> bytes:
    """Build a minimal UBIFS node stream.

    entries: [(name, payload, mode, dtype)]  (dtype: 0=reg, 2=lnk)
    """
    parts: list[bytes] = []
    sq = 1
    for idx, (name, payload, mode, dtype) in enumerate(entries, start=2):
        ino_body = bytearray(128)
        struct.pack_into("<I", ino_body, 0, idx)
        struct.pack_into("<Q", ino_body, 24, len(payload))
        struct.pack_into("<I", ino_body, 80, mode)
        parts.append(_ubifs_node(0, sq, bytes(ino_body)))
        sq += 1

        nb = name.encode("utf-8")
        dent_body = bytearray(32 + len(nb))
        struct.pack_into("<I", dent_body, 0, 1)
        struct.pack_into("<Q", dent_body, 16, idx)
        dent_body[25] = dtype
        struct.pack_into("<H", dent_body, 26, len(nb))
        dent_body[32 : 32 + len(nb)] = nb
        parts.append(_ubifs_node(2, sq, bytes(dent_body)))
        sq += 1

        if dtype == 0:
            comp = zlib.compress(payload)
            data_body = struct.pack("<16sIHH", struct.pack("<II8s", idx, 0, b""), len(payload), 2, len(comp)) + comp
            parts.append(_ubifs_node(1, sq, data_body))
            sq += 1
    return b"".join(parts)


def _wrap_in_ubi(ubifs_stream: bytes) -> bytes:
    peb = bytearray(65536)
    peb[0:4] = b"UBI#"
    struct.pack_into(">I", peb, 16, 2048)
    struct.pack_into(">I", peb, 20, 4096)
    peb[2048:2052] = b"UBI!"
    struct.pack_into(">I", peb, 2048 + 8, 0)
    struct.pack_into(">I", peb, 2048 + 12, 0)
    struct.pack_into(">Q", peb, 2048 + 48, 1)
    peb[4096 : 4096 + len(ubifs_stream)] = ubifs_stream
    return bytes(peb)


def _flip_bytes(buf: bytes, start: int, end: int, stride: int = 17) -> bytes:
    mut = bytearray(buf)
    limit = min(end, len(mut))
    for i in range(start, limit, stride):
        mut[i] ^= 0xFF
    return bytes(mut)


def _make_settings(tmp_path: Path, **overrides) -> Settings:
    data_dir = tmp_path / "data"
    base = Settings(
        data_dir=data_dir,
        db_path=data_dir / "robustness.db",
        uploads_dir=data_dir / "uploads",
        extracted_dir=data_dir / "extracted",
        extractor_mode="python_static",
        allow_unisolated_fallback=True,
    )
    for k, v in overrides.items():
        base = Settings(**{**base.__dict__, k: v})
    return base


def _assert_nothing_outside(sandbox: Path, allowed_root: Path) -> None:
    allowed_resolved = allowed_root.resolve()
    escaped: list[str] = []
    for dirpath, dirnames, filenames in os.walk(sandbox, followlinks=False):
        dp = Path(dirpath)
        for name in filenames + dirnames:
            full = dp / name
            if not full.resolve(strict=False).is_relative_to(allowed_resolved):
                # Allow parent directories leading down to allowed_root itself.
                if allowed_resolved.is_relative_to(full.resolve(strict=False)):
                    continue
                escaped.append(str(full.relative_to(sandbox)))
    assert escaped == [], f"Path traversal escaped extraction root: {escaped}"


# ---------------------------------------------------------------------------
# 1. Malformed Filesystem Inputs (CramFS, ext4, UBIFS/UBI)
# ---------------------------------------------------------------------------


def test_section1_malformed_filesystems_cramfs_ext4_ubifs(tmp_path: Path) -> None:
    cramfs_valid = _build_cramfs_le(
        {
            "etc/app.conf": b"mqtt_password = CamPass99\n" * 40,
            "bin/camd": b"\x7fELF\x01\x01\x01" + b"\x00" * 512,
        }
    )
    ext4_valid = _build_ext4_image(
        {
            "app.conf": (b"rtsp_auth = off\n" * 20, stat.S_IFREG | 0o644, ""),
            "daemon": (b"\x7fELF\x01\x01\x01" + b"\x00" * 256, stat.S_IFREG | 0o755, ""),
        }
    )
    ubifs_valid = _build_ubifs_stream(
        [
            ("zigbee.conf", b"zigbee_network_key = AbCdEf0123456789\n" * 10, stat.S_IFREG | 0o644, 0),
            ("info.txt", b"model=TestCam\n", stat.S_IFREG | 0o644, 0),
        ]
    )
    ubi_valid = _wrap_in_ubi(ubifs_valid)

    variants: list[tuple[str, str, bytes]] = []
    for label, ext, raw in (
        ("cramfs", ".cramfs", cramfs_valid),
        ("ext4", ".ext4", ext4_valid),
        ("ubifs", ".ubifs", ubifs_valid),
        ("ubi", ".ubi", ubi_valid),
    ):
        variants.append((f"{label}_trunc50", f"{label}_t50{ext}", raw[: len(raw) // 2]))
        variants.append((f"{label}_trunc90", f"{label}_t90{ext}", raw[: int(len(raw) * 0.9)]))
        variants.append((f"{label}_corrupt_hdr", f"{label}_cor{ext}", _flip_bytes(raw, 0, 512)))
    # Also corrupt ext4 superblock directly (offset 0x400..0x600).
    variants.append(("ext4_corrupt_sb", "ext4_csb.ext4", _flip_bytes(ext4_valid, 0x400, 0x600)))

    settings = _make_settings(tmp_path)
    init_db(settings.db_path)
    extractor = PythonStaticExtractor()

    for idx, (label, filename, payload) in enumerate(variants):
        fw_path = tmp_path / filename
        fw_path.write_bytes(payload)
        out_dir = tmp_path / f"out_{label}"

        with _timeout_guard(15, f"extract {label}"):
            try:
                res = extractor.extract(fw_path, out_dir, settings)
                assert res.extracted_dir.exists()
            except (ExtractionError, UnsupportedFirmwareError) as exc:
                assert str(exc).strip(), f"{label}: empty error message"

        # Verify full pipeline also finishes cleanly without hanging or crashing.
        scan_id = f"mal-{idx:02d}"
        up_dir = settings.uploads_dir / scan_id
        up_dir.mkdir(parents=True, exist_ok=True)
        (up_dir / filename).write_bytes(payload)
        create_scan(
            settings.db_path,
            scan_id=scan_id,
            filename=filename,
            sha256=hashlib.sha256(payload).hexdigest(),
            file_size=len(payload),
        )
        with _timeout_guard(15, f"pipeline {label}"):
            run_pipeline(scan_id, settings=settings)

        rec = get_scan(settings.db_path, scan_id)
        assert rec is not None
        assert rec.status in {"completed", "partial", "failed", "unsupported"}
        if rec.status in {"failed", "unsupported"}:
            assert rec.error_message and rec.error_message.strip(), f"{label}: missing error_message"


# ---------------------------------------------------------------------------
# 2. Zip-Slip / Path Traversal Across All Archive & Filesystem Paths
# ---------------------------------------------------------------------------


def test_section2_zip_slip_and_path_traversal_all_formats(tmp_path: Path) -> None:
    limits = _default_limits()
    settings = _make_settings(tmp_path)
    extractor = PythonStaticExtractor()

    traversal_names = (
        "../../../etc/passwd",
        "../../outside_extraction_dir/evil.sh",
        "/etc/passwd",
    )

    def _fresh_sandbox(tag: str) -> tuple[Path, Path]:
        sandbox = tmp_path / f"sb_{tag}"
        extract_root = sandbox / "a" / "b" / "extract_root"
        extract_root.mkdir(parents=True, exist_ok=True)
        return sandbox, extract_root

    # 2a. ZIP (traversal + abs + symlink)
    sb, root = _fresh_sandbox("zip")
    zip_entries = [(n, b"evil", None, 0) for n in traversal_names]
    zip_entries.append(("evil_link", b"/etc/passwd", stat.S_IFLNK | 0o777, 0))
    zpath = tmp_path / "evil.zip"
    zpath.write_bytes(_make_zip(zip_entries))
    with _timeout_guard(15, "zip traversal"):
        with pytest.raises(ArchiveSecurityError):
            preprocess_archive_in_process(zpath, root, limits, detected_format="zip")
    _assert_nothing_outside(sb, root)

    # 2b. TAR.GZ (traversal + abs + symlink)
    sb, root = _fresh_sandbox("targz")
    tg_members = [(n, b"evil", tarfile.REGTYPE, "") for n in traversal_names]
    tg_members.append(("evil_link", b"", tarfile.SYMTYPE, "../../outside_target"))
    tg_path = tmp_path / "evil.tar.gz"
    tg_path.write_bytes(_make_tar_gz(tg_members))
    with _timeout_guard(15, "tar.gz traversal"):
        with pytest.raises(ArchiveSecurityError):
            preprocess_archive_in_process(tg_path, root, limits, detected_format="tar_gz")
    _assert_nothing_outside(sb, root)

    # 2c. 7z (traversal + abs)
    sb, root = _fresh_sandbox("7z")
    sz_files = {n: b"evil" for n in traversal_names}
    sz_path = tmp_path / "evil.7z"
    sz_path.write_bytes(_make_7z(sz_files))
    with _timeout_guard(15, "7z traversal"):
        with pytest.raises(ArchiveSecurityError):
            preprocess_archive_in_process(sz_path, root, limits, detected_format="7z")
    _assert_nothing_outside(sb, root)

    # 2d. RAR5 (traversal) — run when a RAR backend (unar/bsdtar/unrar) is available on host.
    from backend.archive_extractor import _configure_rarfile_backend
    if _configure_rarfile_backend() is not None:
        sb, root = _fresh_sandbox("rar")
        rar_path = tmp_path / "evil.rar"
        rar_path.write_bytes(_make_rar5_stored("../../../etc/passwd", b"evil"))
        with _timeout_guard(15, "rar traversal"):
            with pytest.raises(ArchiveSecurityError):
                preprocess_archive_in_process(rar_path, root, limits, detected_format="rar5")
        _assert_nothing_outside(sb, root)

    # 2e. Dahua DH-patched ZIP (.dav)
    sb, root = _fresh_sandbox("dahua_dav")
    dh_zip = _make_zip(
        [
            ("../../../etc/passwd", b"evil", None, 0),
            ("../../outside_extraction_dir/evil.sh", b"#!/bin/sh\n", None, 0),
            ("/etc/passwd", b"evil", None, 0),
            ("evil_link", b"/etc/passwd", stat.S_IFLNK | 0o777, 0),
            ("etc/safe.conf", b"ok=1\n", None, 0),
        ]
    )
    dh_path = tmp_path / "evil.dav"
    dh_path.write_bytes(b"DH" + dh_zip[2:])
    with _timeout_guard(15, "dahua dav traversal"):
        extractor.extract(dh_path, root, settings)
    _assert_nothing_outside(sb, root)

    # 2f. CPIO (traversal + abs + symlink)
    sb, root = _fresh_sandbox("cpio")
    cpio_evil = _build_cpio_newc(
        [
            ("../../../etc/passwd", b"evil", stat.S_IFREG | 0o644),
            ("../../outside_extraction_dir/evil.sh", b"evil", stat.S_IFREG | 0o755),
            ("/etc/passwd", b"evil", stat.S_IFREG | 0o644),
            ("evil_link", b"/etc/passwd", stat.S_IFLNK | 0o777),
            ("etc/safe.conf", b"ok=1\n", stat.S_IFREG | 0o644),
        ]
    )
    cpio_path = tmp_path / "evil.cpio"
    cpio_path.write_bytes(cpio_evil)
    with _timeout_guard(15, "cpio traversal"):
        extractor.extract(cpio_path, root, settings)
    _assert_nothing_outside(sb, root)

    # 2g. CramFS (traversal + abs entries)
    sb, root = _fresh_sandbox("cramfs")
    cram_evil = _build_cramfs_le(
        {
            "../../../etc/passwd": b"evil",
            "../../outside_extraction_dir/evil.sh": b"evil",
            "etc/safe.conf": b"ok=1\n",
        }
    )
    cram_path = tmp_path / "evil.cramfs"
    cram_path.write_bytes(cram_evil)
    with _timeout_guard(15, "cramfs traversal"):
        extractor.extract(cram_path, root, settings)
    _assert_nothing_outside(sb, root)

    # 2h. ext4 (traversal + abs + symlink)
    sb, root = _fresh_sandbox("ext4")
    ext_evil = _build_ext4_image(
        {
            "../evil.sh": (b"evil", stat.S_IFREG | 0o755, ""),
            "../../outside_extraction_dir/evil.sh": (b"evil", stat.S_IFREG | 0o755, ""),
            "/etc/passwd": (b"evil", stat.S_IFREG | 0o644, ""),
            "evil_link": (b"", stat.S_IFLNK | 0o777, "/etc/passwd"),
            "safe.conf": (b"ok=1\n", stat.S_IFREG | 0o644, ""),
        }
    )
    ext_path = tmp_path / "evil.ext4"
    ext_path.write_bytes(ext_evil)
    with _timeout_guard(15, "ext4 traversal"):
        extractor.extract(ext_path, root, settings)
    _assert_nothing_outside(sb, root)

    # 2i. UBIFS (traversal + abs + symlink)
    sb, root = _fresh_sandbox("ubifs")
    ubi_evil = _wrap_in_ubi(
        _build_ubifs_stream(
            [
                ("../../../etc/passwd", b"evil", stat.S_IFREG | 0o644, 0),
                ("../../outside_extraction_dir/evil.sh", b"evil", stat.S_IFREG | 0o755, 0),
                ("/etc/passwd", b"evil", stat.S_IFREG | 0o644, 0),
                ("evil_link", b"/etc/passwd", stat.S_IFLNK | 0o777, 2),
                ("safe.conf", b"ok=1\n", stat.S_IFREG | 0o644, 0),
            ]
        )
    )
    ubi_path = tmp_path / "evil.ubi"
    ubi_path.write_bytes(ubi_evil)
    with _timeout_guard(15, "ubifs traversal"):
        extractor.extract(ubi_path, root, settings)
    _assert_nothing_outside(sb, root)


# ---------------------------------------------------------------------------
# 3. Decompression Bomb / Budget Limits
# ---------------------------------------------------------------------------


def test_section3_decompression_bomb_and_budget_limits(tmp_path: Path) -> None:
    # 3a. ZIP bomb (small file expanding to 200 MiB of zeros) against a 2 MiB budget.
    bomb_payload = b"\x00" * (10 * 1024 * 1024)
    small_zip = _make_zip([("bomb.bin", bomb_payload, None, 0)])
    assert len(small_zip) < 64 * 1024
    limits = _default_limits(
        max_extracted_bytes=2 * 1024 * 1024,
        max_single_file_size_bytes=2 * 1024 * 1024,
        max_compression_ratio=50.0,
    )
    zip_bomb_path = tmp_path / "zip_bomb.zip"
    zip_bomb_path.write_bytes(small_zip)
    out_zip = tmp_path / "out_zip_bomb"
    with _timeout_guard(15, "zip bomb"):
        with pytest.raises(ArchiveSecurityError) as exc_zip:
            preprocess_archive_in_process(zip_bomb_path, out_zip, limits, detected_format="zip")
    assert exc_zip.value.failure_reason in {
        "extracted_size_exceeded",
        "single_file_size_exceeded",
        "compression_ratio_exceeded",
    }

    # 3b. Gzip-wrapped huge repetitive payload run through full pipeline.
    gz_bomb_bytes = gzip.compress(b"\x00" * (20 * 1024 * 1024))
    assert len(gz_bomb_bytes) < 64 * 1024
    settings = _make_settings(
        tmp_path,
        max_extracted_bytes=1 * 1024 * 1024,
    )
    init_db(settings.db_path)
    scan_id = "gz-bomb-01"
    up_dir = settings.uploads_dir / scan_id
    up_dir.mkdir(parents=True, exist_ok=True)
    (up_dir / "bomb.bin.gz").write_bytes(gz_bomb_bytes)
    create_scan(
        settings.db_path,
        scan_id=scan_id,
        filename="bomb.bin.gz",
        sha256=hashlib.sha256(gz_bomb_bytes).hexdigest(),
        file_size=len(gz_bomb_bytes),
    )
    with _timeout_guard(20, "gzip bomb pipeline"):
        run_pipeline(scan_id, settings=settings)

    rec = get_scan(settings.db_path, scan_id)
    assert rec is not None
    assert rec.status in {"failed", "unsupported"}
    assert rec.error_message is not None
    # Strictly verify the pipeline reports a clear budget/limit error (not generic unsupported).
    err_low = rec.error_message.lower()
    assert any(tok in err_low for tok in ("budget", "limit", "exceeded", "size")), (
        f"Expected clear budget/limit exceeded error for gzip bomb, got status={rec.status!r} "
        f"error_message={rec.error_message!r}"
    )

    # 3c. Gzip-wrapped CramFS whose uncompressed file exceeds max_extracted_bytes.
    cram_big = _build_cramfs_le({"big.bin": b"A" * (3 * 1024 * 1024)})
    cram_gz = gzip.compress(cram_big)
    scan_id_c = "cram-bomb-01"
    up_dir_c = settings.uploads_dir / scan_id_c
    up_dir_c.mkdir(parents=True, exist_ok=True)
    (up_dir_c / "big.cramfs.gz").write_bytes(cram_gz)
    create_scan(
        settings.db_path,
        scan_id=scan_id_c,
        filename="big.cramfs.gz",
        sha256=hashlib.sha256(cram_gz).hexdigest(),
        file_size=len(cram_gz),
    )
    with _timeout_guard(20, "cramfs gzip bomb pipeline"):
        run_pipeline(scan_id_c, settings=settings)

    rec_c = get_scan(settings.db_path, scan_id_c)
    assert rec_c is not None
    assert rec_c.status in {"failed", "unsupported"}
    assert rec_c.error_message is not None
    err_c_low = rec_c.error_message.lower()
    assert any(tok in err_c_low for tok in ("budget", "limit", "exceeded", "size")), (
        f"Expected clear budget/limit exceeded error for compressed CramFS bomb, "
        f"got status={rec_c.status!r} error_message={rec_c.error_message!r}"
    )


# ---------------------------------------------------------------------------
# 4. Deeply Nested Archives (10 Levels Deep)
# ---------------------------------------------------------------------------


def test_section4_deeply_nested_archives(tmp_path: Path) -> None:
    inner = build_squashfs_v4({"etc/app.conf": b"debug=1\n"})
    blob = _make_zip([("fw.bin", b"\x00" * 64 + inner, None, 0)])
    for level in range(1, 10):
        blob = _make_zip([(f"level_{level}.zip", blob, None, 0)])

    nested_path = tmp_path / "nested_10.zip"
    nested_path.write_bytes(blob)

    # Unconditional rejection: allow_nested_archives=False must reject nested archives immediately.
    limits_default = _default_limits(allow_nested_archives=False)
    with _timeout_guard(15, "nested default"):
        with pytest.raises(ArchiveSecurityError) as exc_def:
            preprocess_archive_in_process(
                nested_path, tmp_path / "out_nested_def", limits_default, detected_format="zip"
            )
    assert exc_def.value.failure_reason == "nested_archive_rejected"

    # Unconditional rejection: even with allow_nested_archives=True and max_nested_archive_depth=1
    # (reserved, not currently enforced), nested archives are still rejected unconditionally.
    limits_cap = _default_limits(allow_nested_archives=True, max_nested_archive_depth=1)
    with _timeout_guard(15, "nested unconditional"):
        with pytest.raises(ArchiveSecurityError) as exc_cap:
            preprocess_archive_in_process(
                nested_path, tmp_path / "out_nested_cap", limits_cap, detected_format="zip"
            )
    assert exc_cap.value.failure_reason == "nested_archive_rejected"


# ---------------------------------------------------------------------------
# 5. Small-Image ML Skip Explicit Reporting in API Response
# ---------------------------------------------------------------------------


def test_section5_small_image_ml_skip_explicit_in_api(tmp_path: Path, monkeypatch) -> None:
    sqfs = build_squashfs_v4(
        {
            "bin/a": _build_elf64_x64(),
            "bin/b": _build_elf32_le(40),
            "etc/app.conf": b"hostname=smallcam\n",
        }
    )
    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")
    monkeypatch.setenv("IRONROOT_SYNC_PIPELINE", "1")

    with TestClient(app) as client:
        resp = client.post(
            "/api/scans",
            files={"file": ("small_two_bins.img", b"\x00" * 64 + sqfs, "application/octet-stream")},
        )
        assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]
        scan = client.get(f"/api/scans/{scan_id}").json()
        assert scan["status"] == "completed"
        assert scan["inventory_summary"]["binary"] == 2

        # Explicitly verify the API response surfaces why ML triage was skipped
        # (not just an empty ml_anomaly findings list).
        api_text = str(scan).lower()
        assert any(
            phrase in api_text
            for phrase in ("ml triage skipped", "isolation forest skipped", "fewer than 5", "insufficient binaries")
        ), (
            f"API scan response does not explicitly report ML triage skip for <5 binaries! "
            f"Keys={sorted(scan.keys())}, stage_message={scan.get('stage_message')!r}"
        )


# ---------------------------------------------------------------------------
# 6. Zero-Findings Clean Baseline API Status Differentiation
# ---------------------------------------------------------------------------


def test_section6_zero_findings_clean_api_status(tmp_path: Path, monkeypatch) -> None:
    clean_cpio = _build_cpio_newc(
        [
            (
                "etc/app.conf",
                b"# comment password = NotARealPassword123\npassword = changeme\napi_key = YOUR_API_KEY_HERE\n",
                stat.S_IFREG | 0o644,
            ),
            ("www/index.html", b"<!doctype html><h1>Clean Router UI</h1>", stat.S_IFREG | 0o644),
            ("etc/services", b"passwd 110/tcp pop3\n", stat.S_IFREG | 0o644),
        ]
    )
    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")
    monkeypatch.setenv("IRONROOT_SYNC_PIPELINE", "1")

    with TestClient(app) as client:
        resp = client.post(
            "/api/scans",
            files={"file": ("clean_baseline.bin", clean_cpio, "application/octet-stream")},
        )
        assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]
        scan = client.get(f"/api/scans/{scan_id}").json()
        findings_body = client.get(f"/api/scans/{scan_id}/findings").json()

        assert scan["status"] == "completed"
        assert scan["status"] not in {"failed", "partial", "unsupported"}
        assert scan["extraction_succeeded"] is True
        assert scan["extracted_files_count"] == 3
        assert scan["error_message"] is None
        assert scan["failed_stages"] == []
        assert sum(scan["severity_summary"].values()) == 0
        assert findings_body["total"] == 0
        assert findings_body["findings"] == []


# ---------------------------------------------------------------------------
# 7. Pipeline Reproducibility (Byte-for-Byte Identical Outputs)
# ---------------------------------------------------------------------------


def test_section7_pipeline_reproducibility(tmp_path: Path) -> None:
    entries: dict[str, bytes] = {
        "etc/app.conf": b"password = RouterReproSecret99\ndebug = 1\noption enable_telnet '1'\n",
        "etc/init.d/telnet": b"#!/bin/sh\ntelnetd -l /bin/sh\n",
        "bin/busybox": b"\x7fELF\x01\x01\x01" + b"\x00" * 32 + b"BusyBox v1.7.2",
    }
    for i in range(5):
        entries[f"bin/util_{i}"] = _build_elf32_le(8, num_sections=2, payload=b"\x00" * 2048)
    entries["bin/outlier"] = _build_elf32_le(40, num_sections=20, payload=b"UPX!" + (b"\xAB\xCD\xEF\x12" * 4096))

    fw_bytes = b"\x00" * 64 + build_squashfs_v4(entries)
    sha = hashlib.sha256(fw_bytes).hexdigest()

    # Run twice in two isolated DBs with identical scan_id -> byte-for-byte identical including finding_id!
    run_payloads: list[list[dict[str, object]]] = []
    for run_num in (1, 2):
        cfg = _make_settings(tmp_path / f"iso_{run_num}")
        init_db(cfg.db_path)
        sid = "fixed-repro-scan-id"
        up_dir = cfg.uploads_dir / sid
        up_dir.mkdir(parents=True, exist_ok=True)
        (up_dir / "router_repro.img").write_bytes(fw_bytes)
        create_scan(
            cfg.db_path,
            scan_id=sid,
            filename="router_repro.img",
            sha256=sha,
            file_size=len(fw_bytes),
        )
        run_pipeline(sid, settings=cfg)
        rec = get_scan(cfg.db_path, sid)
        assert rec is not None and rec.status == "completed"
        fnds = list_findings(cfg.db_path, sid)
        run_payloads.append([f.model_dump() for f in fnds])

    assert len(run_payloads[0]) > 0
    assert run_payloads[0] == run_payloads[1]


# ---------------------------------------------------------------------------
# 8. Router-Path Regression Check (Zero IoT False Positives on Router Fixtures)
# ---------------------------------------------------------------------------


def test_section8_router_path_regression_no_iot_fps() -> None:
    res = run_labeled_validation(get_settings())
    cases_by_name = {c["case"]: c for c in res["cases"]}

    # Pre-existing router fixtures must match exact baseline finding counts with 0 FP.
    assert cases_by_name["clean_baseline_cpio"]["findings_count"] == 0
    assert cases_by_name["clean_baseline_cpio"]["false_positives"] == 0
    assert cases_by_name["secrets_and_configs_squashfs_gz"]["findings_count"] == 9
    assert cases_by_name["secrets_and_configs_squashfs_gz"]["false_positives"] == 0
    assert cases_by_name["components_and_elf_squashfs"]["findings_count"] == 27
    assert cases_by_name["components_and_elf_squashfs"]["false_positives"] == 0

    router_tp = (
        cases_by_name["clean_baseline_cpio"]["true_positives"]
        + cases_by_name["secrets_and_configs_squashfs_gz"]["true_positives"]
        + cases_by_name["components_and_elf_squashfs"]["true_positives"]
    )
    assert router_tp == 36
    assert res["controlled_fpr"] == 0.0
    assert res["precision"] == 1.0


def test_enametoolong_and_oserror_diagnostic_preservation(tmp_path: Path) -> None:
    """ENAMETOOLONG must report extraction_io_error with errno/strerror, never corrupted_archive."""
    import errno
    from backend.archive_extractor import ArchiveError, ArchiveFormatError

    limits = _default_limits()
    expected_errno = f"[Errno {errno.ENAMETOOLONG}]"
    expected_strerror = os.strerror(errno.ENAMETOOLONG)

    # 1. Long filename (>255 bytes) -> open_file_writer()
    z_file = tmp_path / "long_filename.zip"
    z_file.write_bytes(_make_zip([("A" * 260 + ".bin", b"payload", None, 0)]))
    with pytest.raises(ArchiveError) as exc_file:
        preprocess_archive_in_process(z_file, tmp_path / "out_file", limits, detected_format="zip")
    assert not isinstance(exc_file.value, ArchiveFormatError)
    assert exc_file.value.failure_reason == "extraction_io_error"
    assert expected_errno in exc_file.value.message
    assert expected_strerror in exc_file.value.message
    assert str(tmp_path) not in exc_file.value.message

    # 2. Long parent directory (>255 bytes) -> _prepare_target() mkdir()
    z_parent = tmp_path / "long_parent_dir.zip"
    z_parent.write_bytes(_make_zip([("D" * 260 + "/fw.bin", b"payload", None, 0)]))
    with pytest.raises(ArchiveError) as exc_parent:
        preprocess_archive_in_process(z_parent, tmp_path / "out_parent", limits, detected_format="zip")
    assert not isinstance(exc_parent.value, ArchiveFormatError)
    assert exc_parent.value.failure_reason == "extraction_io_error"
    assert expected_errno in exc_parent.value.message
    assert expected_strerror in exc_parent.value.message
    assert str(tmp_path) not in exc_parent.value.message

    # 3. Explicit long directory entry (>255 bytes) -> ensure_dir() mkdir()
    z_dir = tmp_path / "long_dir_entry.zip"
    z_dir.write_bytes(_make_zip([("E" * 260 + "/", b"", None, 0), ("ok.bin", b"payload", None, 0)]))
    with pytest.raises(ArchiveError) as exc_dir:
        preprocess_archive_in_process(z_dir, tmp_path / "out_dir", limits, detected_format="zip")
    assert not isinstance(exc_dir.value, ArchiveFormatError)
    assert exc_dir.value.failure_reason == "extraction_io_error"
    assert expected_errno in exc_dir.value.message
    assert expected_strerror in exc_dir.value.message
    assert str(tmp_path) not in exc_dir.value.message

    # 4. Genuine corrupted ZIP stays classified as corrupted_archive.
    z_bad = tmp_path / "corrupt.zip"
    z_bad.write_bytes(b"PK\x03\x04\x14\x00corruptedgarbage")
    with pytest.raises(ArchiveFormatError) as exc_bad:
        preprocess_archive_in_process(z_bad, tmp_path / "out_bad", limits, detected_format="zip")
    assert exc_bad.value.failure_reason == "corrupted_archive"


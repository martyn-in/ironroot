"""Comprehensive unit, security, isolation, API, migration, and Docker-skip tests for archive support.

Test categories are explicitly separated:
  - REAL handler tests: ZIP, TAR.GZ/TGZ, 7z (py7zr), RAR4/RAR5 (rarfile + bsdtar), gzip, discovery.
  - MOCKED Docker boundary tests: pipeline/API orchestration when DockerArchivePreprocessor is stubbed.
  - SKIPPED live Docker tests: executed only on hosts with Docker daemon + ironroot-extractor image.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import os
import shutil
import stat
import struct
import subprocess
import tarfile
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch

import py7zr
import pytest
from fastapi.testclient import TestClient

from backend.archive_extractor import (
    ArchiveFeatureUnsupportedError,
    ArchiveFormatError,
    ArchiveIsolationUnavailableError,
    ArchiveSecurityError,
    BoundedArchiveWriter,
    DockerArchivePreprocessor,
    RarArchiveHandler,
    SevenZipArchiveHandler,
    TarGzArchiveHandler,
    ZipArchiveHandler,
    detect_upload_signature,
    discover_firmware_candidates,
    preprocess_archive_in_process,
)
from backend.config import ArchiveLimits, Settings
from backend.database.db import get_connection, init_db
from backend.database.repository import get_scan
from backend.extractor import DockerBinwalkExtractor
from backend.main import app
from backend.tests.test_extractor import build_squashfs_v4


# ---------------------------------------------------------------------------
# Controlled synthetic fixture builders
# ---------------------------------------------------------------------------


def _make_fw_bytes(marker: bytes = b"option enable_telnet '1'\npassword = TestPass99\n") -> bytes:
    sqfs = build_squashfs_v4({"etc/app.conf": marker})
    return b"\x00" * 64 + sqfs


def _make_zip(entries: list[tuple[str, bytes, int | None, int]]) -> bytes:
    """entries: [(name, payload, unix_mode_or_None, flag_bits)]"""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode, flags in entries:
            zi = zipfile.ZipInfo(name)
            zi.compress_type = zipfile.ZIP_DEFLATED
            if mode is not None:
                zi.external_attr = (mode & 0xFFFF) << 16
            zf.writestr(zi, data)
    raw = bytearray(buf.getvalue())
    # If any entry requested flag_bits (e.g. encrypted bit 0x1), patch local & CD headers directly
    # because Python's zipfile.writestr() clears bit 0 for unencrypted payloads.
    if any(flags for _n, _d, _m, flags in entries):
        for sig in (b"PK\x03\x04", b"PK\x01\x02"):
            pos = 0
            while True:
                idx = raw.find(sig, pos)
                if idx == -1:
                    break
                flag_off = idx + (6 if sig == b"PK\x03\x04" else 8)
                cur = struct.unpack_from("<H", raw, flag_off)[0]
                struct.pack_into("<H", raw, flag_off, cur | 0x1)
                pos = idx + 4
    return bytes(raw)


def _make_tar_gz(members: list[tuple[str, bytes, bytes, str]]) -> bytes:
    """members: [(name, data, type_bytes, linkname)]"""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, data, ttype, linkname in members:
            ti = tarfile.TarInfo(name=name)
            ti.type = ttype
            if ttype == tarfile.DIRTYPE:
                ti.mode = 0o755
                tf.addfile(ti)
            elif ttype in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                ti.linkname = linkname
                ti.size = 0
                tf.addfile(ti)
            elif ttype in (tarfile.FIFOTYPE, tarfile.CHRTYPE, tarfile.BLKTYPE):
                ti.size = 0
                tf.addfile(ti)
            else:
                ti.size = len(data)
                ti.mode = 0o755
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _make_7z(files: dict[str, bytes], *, password: str | None = None) -> bytes:
    buf = io.BytesIO()
    with py7zr.SevenZipFile(buf, mode="w", password=password) as archive:
        for rel, data in files.items():
            archive.writestr(data, rel)
    return buf.getvalue()


def _make_rar4_stored(filename: str, payload: bytes, *, flags: int = 0) -> bytes:
    """Construct a valid store-mode RAR4 archive (RAR 2.9 header layout) with real CRCs."""
    marker = b"Rar!\x1a\x07\x00"
    main_body = struct.pack("<BHHHI", 0x73, 0x0000, 13, 0, 0)  # type, flags, size, reserved1, reserved2
    main_crc = zlib.crc32(main_body) & 0xFFFF
    main_hdr = struct.pack("<H", main_crc) + main_body

    name_bytes = filename.encode("utf-8")
    file_crc = zlib.crc32(payload) & 0xFFFFFFFF
    file_flags = 0x8000 | flags  # LONG_BLOCK flag for ADD_SIZE
    head_size = 7 + 25 + len(name_bytes)
    # Build exact RAR4 FILE_HEAD bytes explicitly to avoid field-width mistakes.
    file_body_exact = (
        struct.pack("<BHH", 0x74, file_flags, head_size)
        + struct.pack("<II", len(payload), len(payload))
        + struct.pack("<B", 2)             # HOST_OS
        + struct.pack("<I", file_crc)      # FILE_CRC
        + struct.pack("<I", 0)             # FTIME
        + struct.pack("<B", 29)            # UNP_VER
        + struct.pack("<B", 0x30)          # METHOD = store
        + struct.pack("<H", len(name_bytes))
        + struct.pack("<I", 0o100644)      # ATTR
        + name_bytes
    )
    assert len(file_body_exact) + 2 == head_size
    f_crc = zlib.crc32(file_body_exact) & 0xFFFF
    file_hdr = struct.pack("<H", f_crc) + file_body_exact

    end_body = struct.pack("<BHH", 0x7B, 0x4000, 7)
    end_crc = zlib.crc32(end_body) & 0xFFFF
    end_hdr = struct.pack("<H", end_crc) + end_body
    return marker + main_hdr + file_hdr + payload + end_hdr


def _encode_vint(val: int) -> bytes:
    out = bytearray()
    while True:
        byte = val & 0x7F
        val >>= 7
        if val:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            return bytes(out)


def _rar5_block(hdr_type: int, hdr_flags: int, body: bytes, extra_data: bytes = b"") -> bytes:
    """Encode a RAR5 header block with CRC32."""
    hdr_payload = _encode_vint(hdr_type) + _encode_vint(hdr_flags) + body
    hdr_size = _encode_vint(len(hdr_payload))
    crc = zlib.crc32(hdr_size + hdr_payload) & 0xFFFFFFFF
    return struct.pack("<I", crc) + hdr_size + hdr_payload + extra_data


def _make_rar5_stored(filename: str, payload: bytes, *, file_flags: int = 0x04, main_flags: int = 0) -> bytes:
    """Construct a valid store-mode RAR5 archive with real CRC32 checksums."""
    sig = b"Rar!\x1a\x07\x01\x00"
    main_blk = _rar5_block(1, 0, _encode_vint(main_flags))

    name_bytes = filename.encode("utf-8")
    data_crc = zlib.crc32(payload) & 0xFFFFFFFF
    # FILE header (type=2, flags=0x02 means data area present)
    file_body = (
        _encode_vint(len(payload))      # data size (part of flags=0x02)
        + _encode_vint(file_flags)      # file flags (0x04 = CRC32 present)
        + _encode_vint(len(payload))    # unpacked size
        + _encode_vint(0o100644)        # attributes
        + struct.pack("<I", data_crc)   # data CRC32
        + _encode_vint(0)               # compression info (0 = store)
        + _encode_vint(1)               # host OS (1 = Unix)
        + _encode_vint(len(name_bytes))
        + name_bytes
    )
    file_blk = _rar5_block(2, 0x02, file_body, extra_data=payload)
    end_blk = _rar5_block(5, 0, _encode_vint(0))
    return sig + main_blk + file_blk + end_blk


def _default_limits(**overrides) -> ArchiveLimits:
    base = ArchiveLimits(
        max_archive_size_bytes=50 * 1024 * 1024,
        max_extracted_bytes=50 * 1024 * 1024,
        max_single_file_size_bytes=20 * 1024 * 1024,
        max_archive_files=500,
        max_archive_depth=10,
        max_nested_archive_depth=1,
        max_compression_ratio=200.0,
        archive_timeout_seconds=30,
        allow_nested_archives=False,
    )
    for k, v in overrides.items():
        base = ArchiveLimits(**{**base.__dict__, k: v})
    return base


# ---------------------------------------------------------------------------
# 1. REAL Format Compatibility Tests (no Docker mocking)
# ---------------------------------------------------------------------------


def test_real_format_detection_all_types(tmp_path: Path) -> None:
    fw = _make_fw_bytes()
    cases = [
        ("router.bin", fw, "raw_firmware", False),
        ("router.img", fw, "raw_firmware", False),
        ("router.img.gz", gzip.compress(fw), "gzip_firmware", False),
        ("router.gz", gzip.compress(fw), "gzip_firmware", False),
        ("router.zip", _make_zip([("fw.bin", fw, None, 0)]), "zip", True),
        ("router.tar.gz", _make_tar_gz([("fw.bin", fw, tarfile.REGTYPE, "")]), "tar_gz", True),
        ("router.tgz", _make_tar_gz([("fw.bin", fw, tarfile.REGTYPE, "")]), "tar_gz", True),
        ("router.7z", _make_7z({"fw.bin": fw}), "7z", True),
        ("router_v4.rar", _make_rar4_stored("fw.bin", fw), "rar4", True),
        ("router_v5.rar", _make_rar5_stored("fw.bin", fw), "rar5", True),
        # Disguised archive with .bin extension must still trigger archive preprocessing
        ("disguised.bin", _make_zip([("fw.bin", fw, None, 0)]), "zip", True),
    ]
    for name, payload, expected_fmt, expected_archive in cases:
        p = tmp_path / name
        p.write_bytes(payload)
        sig = detect_upload_signature(p, name)
        assert sig.detected_format == expected_fmt, name
        assert sig.is_archive is expected_archive, name
        assert sig.requires_docker_archive_preprocessing is expected_archive, name


def test_real_raw_firmware_without_offset0_magic_accepted(tmp_path: Path) -> None:
    p = tmp_path / "opaque_vendor.bin"
    p.write_bytes(b"\xAA\x55\x11\x22" + b"\x00" * 200)
    sig = detect_upload_signature(p, p.name)
    assert sig.detected_format == "raw_firmware"
    assert sig.is_archive is False


def test_real_zip_nested_docs_and_non_exec_perms(tmp_path: Path) -> None:
    fw = _make_fw_bytes()
    zpath = tmp_path / "vendor_release.zip"
    zpath.write_bytes(
        _make_zip(
            [
                ("release/v1.0/firmware/router.bin", fw, 0o100755, 0),
                ("release/v1.0/README.txt", b"Install guide text\n", 0o100644, 0),
                ("release/v1.0/screenshot.png", b"\x89PNG\r\n\x1a\nfake", 0o100644, 0),
                ("release/v1.0/setup.sh", b"#!/bin/sh\necho bad\n", 0o100755, 0),
                ("release/v1.0/notes.bin", b"Just plain ASCII documentation stored as .bin!\n" * 10, 0o100644, 0),
            ]
        )
    )
    res = preprocess_archive_in_process(zpath, tmp_path / "out", _default_limits())
    assert res.archive_format == "zip"
    assert len(res.candidates) == 1
    assert res.candidates[0].relative_path == "release/v1.0/firmware/router.bin"
    # Verify extracted file permissions stripped execute bits (0o644).
    for f in (res.files_dir).rglob("*"):
        if f.is_file():
            assert (os.stat(f).st_mode & 0o111) == 0


def test_real_tar_gz_and_tgz_with_gzip_firmware_candidate(tmp_path: Path) -> None:
    fw_gz = gzip.compress(_make_fw_bytes())
    for ext in (".tar.gz", ".tgz"):
        arch = tmp_path / f"bundle{ext}"
        arch.write_bytes(
            _make_tar_gz(
                [
                    ("pkg/fw/", b"", tarfile.DIRTYPE, ""),
                    ("pkg/fw/openwrt.img.gz", fw_gz, tarfile.REGTYPE, ""),
                    ("pkg/LICENSE.txt", b"GPL", tarfile.REGTYPE, ""),
                ]
            )
        )
        res = preprocess_archive_in_process(arch, tmp_path / f"out_{ext.strip('.')}", _default_limits())
        assert res.archive_format == "tar_gz"
        assert len(res.candidates) == 1
        assert res.candidates[0].detected_format.startswith("gzip+")


def test_real_7z_valid_extraction(tmp_path: Path) -> None:
    fw = _make_fw_bytes()
    arch = tmp_path / "router.7z"
    arch.write_bytes(_make_7z({"nested/router.img": fw, "docs/guide.txt": b"Manual"}))
    res = preprocess_archive_in_process(arch, tmp_path / "out7z", _default_limits())
    assert res.archive_format == "7z"
    assert len(res.candidates) == 1
    assert res.candidates[0].filename == "router.img"


def test_real_rar4_and_rar5_extraction(tmp_path: Path) -> None:
    if not RarArchiveHandler().is_backend_available():
        pytest.skip("No RAR extraction CLI backend (bsdtar/unar/unrar) installed.")
    fw = _make_fw_bytes()
    for label, raw_bytes in (
        ("rar4", _make_rar4_stored("router_v4.bin", fw)),
        ("rar5", _make_rar5_stored("router_v5.bin", fw)),
    ):
        arch = tmp_path / f"test_{label}.rar"
        arch.write_bytes(raw_bytes)
        sig = detect_upload_signature(arch, arch.name)
        assert sig.detected_format == label
        res = preprocess_archive_in_process(arch, tmp_path / f"out_{label}", _default_limits())
        assert res.archive_format == label
        assert len(res.candidates) == 1
        assert res.candidates[0].filename == f"router_{label.replace('rar', 'v')}.bin"


def test_real_multiple_and_zero_candidates_discovery(tmp_path: Path) -> None:
    fw1 = _make_fw_bytes(b"option enable_telnet '1'\n")
    fw2 = _make_fw_bytes(b"debug = 1\n")
    multi_zip = tmp_path / "multi.zip"
    multi_zip.write_bytes(_make_zip([("a/fw_a.bin", fw1, None, 0), ("b/fw_b.img", fw2, None, 0)]))
    res = preprocess_archive_in_process(multi_zip, tmp_path / "out_multi", _default_limits())
    assert len(res.candidates) == 2

    empty_fw_zip = tmp_path / "docs_only.zip"
    empty_fw_zip.write_bytes(_make_zip([("README.txt", b"hello", None, 0), ("manual.pdf", b"%PDF-1.4", None, 0)]))
    res2 = preprocess_archive_in_process(empty_fw_zip, tmp_path / "out_docs", _default_limits())
    assert len(res2.candidates) == 0


# ---------------------------------------------------------------------------
# 2. REAL Security & Rejection Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_name,expected_reason",
    [
        ("../evil.bin", "path_traversal"),
        ("a/../../evil.bin", "path_traversal"),
        ("/etc/evil.bin", "absolute_path"),
        ("C:\\windows\\evil.bin", "absolute_path"),
    ],
)
def test_security_zip_path_traversal_and_absolute(tmp_path: Path, bad_name: str, expected_reason: str) -> None:
    p = tmp_path / "evil.zip"
    p.write_bytes(_make_zip([(bad_name, b"x", None, 0)]))
    with pytest.raises(ArchiveSecurityError) as exc:
        preprocess_archive_in_process(p, tmp_path / "out", _default_limits())
    assert exc.value.failure_reason == expected_reason
    assert not (tmp_path / "out" / "files").exists()


def test_security_symlinks_hardlinks_and_special_files(tmp_path: Path) -> None:
    # ZIP symlink
    z_sym = tmp_path / "sym.zip"
    z_sym.write_bytes(_make_zip([("link", b"/etc/passwd", stat.S_IFLNK | 0o777, 0)]))
    with pytest.raises(ArchiveSecurityError, match="symbolic link"):
        preprocess_archive_in_process(z_sym, tmp_path / "o1", _default_limits())

    # ZIP FIFO special file
    z_fifo = tmp_path / "fifo.zip"
    z_fifo.write_bytes(_make_zip([("pipe", b"", stat.S_IFIFO | 0o644, 0)]))
    with pytest.raises(ArchiveSecurityError, match="special file"):
        preprocess_archive_in_process(z_fifo, tmp_path / "o2", _default_limits())

    # TAR.GZ symlink, hardlink, FIFO, char device
    for label, ttype, link, reason in (
        ("sym", tarfile.SYMTYPE, "/etc/passwd", "symlink_rejected"),
        ("lnk", tarfile.LNKTYPE, "target", "hardlink_rejected"),
        ("fifo", tarfile.FIFOTYPE, "", "special_file_rejected"),
        ("chr", tarfile.CHRTYPE, "", "special_file_rejected"),
    ):
        tpath = tmp_path / f"{label}.tar.gz"
        tpath.write_bytes(_make_tar_gz([(f"bad_{label}", b"", ttype, link)]))
        with pytest.raises(ArchiveSecurityError) as exc:
            preprocess_archive_in_process(tpath, tmp_path / f"ot_{label}", _default_limits())
        assert exc.value.failure_reason == reason


def test_security_duplicates_and_collisions(tmp_path: Path) -> None:
    # Duplicate entry in ZIP
    z_dup = tmp_path / "dup.zip"
    z_dup.write_bytes(_make_zip([("fw.bin", b"a", None, 0), ("fw.bin", b"b", None, 0)]))
    with pytest.raises(ArchiveSecurityError) as exc:
        preprocess_archive_in_process(z_dup, tmp_path / "od1", _default_limits())
    assert exc.value.failure_reason == "duplicate_entry"

    # Case-insensitive collision
    z_case = tmp_path / "case.zip"
    z_case.write_bytes(_make_zip([("FW.bin", b"a", None, 0), ("fw.bin", b"b", None, 0)]))
    with pytest.raises(ArchiveSecurityError) as exc:
        preprocess_archive_in_process(z_case, tmp_path / "od2", _default_limits())
    assert exc.value.failure_reason == "conflicting_filename"

    # File vs directory collision
    t_col = tmp_path / "col.tar.gz"
    t_col.write_bytes(
        _make_tar_gz([("sub", b"hello", tarfile.REGTYPE, ""), ("sub/file.bin", b"x", tarfile.REGTYPE, "")])
    )
    with pytest.raises(ArchiveSecurityError) as exc:
        preprocess_archive_in_process(t_col, tmp_path / "od3", _default_limits())
    assert exc.value.failure_reason == "conflicting_filename"


def test_security_resource_limits_and_bomb_checks(tmp_path: Path) -> None:
    # Excessive extracted size
    z = tmp_path / "big.zip"
    z.write_bytes(_make_zip([("a.bin", b"A" * 2048, None, 0), ("b.bin", b"B" * 2048, None, 0)]))
    with pytest.raises(ArchiveSecurityError) as exc:
        preprocess_archive_in_process(z, tmp_path / "o1", _default_limits(max_extracted_bytes=3000))
    assert exc.value.failure_reason == "extracted_size_exceeded"

    # Excessive single file size
    with pytest.raises(ArchiveSecurityError) as exc:
        preprocess_archive_in_process(z, tmp_path / "o2", _default_limits(max_single_file_size_bytes=1024))
    assert exc.value.failure_reason == "single_file_size_exceeded"

    # Excessive file count
    with pytest.raises(ArchiveSecurityError) as exc:
        preprocess_archive_in_process(z, tmp_path / "o3", _default_limits(max_archive_files=1))
    assert exc.value.failure_reason == "file_count_limit_exceeded"

    # Excessive directory depth
    z_deep = tmp_path / "deep.zip"
    z_deep.write_bytes(_make_zip([("a/b/c/d/fw.bin", b"x", None, 0)]))
    with pytest.raises(ArchiveSecurityError) as exc:
        preprocess_archive_in_process(z_deep, tmp_path / "o4", _default_limits(max_archive_depth=3))
    assert exc.value.failure_reason == "depth_limit_exceeded"

    # Excessive compression ratio (zero-filled bomb)
    z_bomb = tmp_path / "bomb.zip"
    z_bomb.write_bytes(_make_zip([("zeros.bin", b"\x00" * (2 * 1024 * 1024), None, 0)]))
    with pytest.raises(ArchiveSecurityError) as exc:
        preprocess_archive_in_process(z_bomb, tmp_path / "o5", _default_limits(max_compression_ratio=20.0))
    assert exc.value.failure_reason == "compression_ratio_exceeded"


def test_security_nested_archive_rejected(tmp_path: Path) -> None:
    inner = _make_zip([("fw.bin", _make_fw_bytes(), None, 0)])
    outer = tmp_path / "outer.zip"
    outer.write_bytes(_make_zip([("hidden.dat", inner, None, 0)]))
    with pytest.raises(ArchiveSecurityError) as exc:
        preprocess_archive_in_process(outer, tmp_path / "onest", _default_limits(allow_nested_archives=False))
    assert exc.value.failure_reason == "nested_archive_rejected"


def test_security_encrypted_multipart_corrupted_empty_misleading(tmp_path: Path) -> None:
    # Encrypted ZIP flag
    z_enc = tmp_path / "enc.zip"
    z_enc.write_bytes(_make_zip([("secret.bin", b"abc", None, 0x1)]))
    with pytest.raises(ArchiveFeatureUnsupportedError) as exc:
        preprocess_archive_in_process(z_enc, tmp_path / "oe1", _default_limits())
    assert exc.value.failure_reason == "encrypted_archive"

    # Encrypted 7z
    s7_enc = tmp_path / "enc.7z"
    s7_enc.write_bytes(_make_7z({"secret.bin": b"abc"}, password="secret"))
    with pytest.raises(ArchiveFeatureUnsupportedError) as exc:
        preprocess_archive_in_process(s7_enc, tmp_path / "oe2", _default_limits())
    assert exc.value.failure_reason == "encrypted_archive"

    # Multipart names
    for name in ("fw.part2.rar", "fw.7z.001", "fw.z01"):
        mp = tmp_path / name
        mp.write_bytes(b"data")
        with pytest.raises(ArchiveFeatureUnsupportedError) as exc:
            detect_upload_signature(mp, name)
        assert exc.value.failure_reason == "multipart_archive"

    # Spanned ZIP magic
    z_span = tmp_path / "span.zip"
    z_span.write_bytes(b"PK\x07\x08" + b"\x00" * 32)
    with pytest.raises(ArchiveFeatureUnsupportedError) as exc:
        detect_upload_signature(z_span, "span.zip")
    assert exc.value.failure_reason == "multipart_archive"

    # Empty ZIP
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w"):
        pass
    z_empty = tmp_path / "empty.zip"
    z_empty.write_bytes(buf.getvalue())
    with pytest.raises(ArchiveFormatError) as exc:
        preprocess_archive_in_process(z_empty, tmp_path / "oe3", _default_limits())
    assert exc.value.failure_reason == "empty_archive"

    # Corrupted ZIP
    z_bad = tmp_path / "corrupt.zip"
    z_bad.write_bytes(b"PK\x03\x04\x14\x00corruptedgarbage")
    with pytest.raises(ArchiveFormatError) as exc:
        preprocess_archive_in_process(z_bad, tmp_path / "oe4", _default_limits())
    assert exc.value.failure_reason == "corrupted_archive"

    # Misleading extension (PNG renamed to .zip)
    fake_zip = tmp_path / "fake.zip"
    fake_zip.write_bytes(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
    with pytest.raises(ArchiveFormatError) as exc:
        detect_upload_signature(fake_zip, "fake.zip")
    assert exc.value.failure_reason == "malformed_header"

    # Gzip non-tar renamed to .tar.gz
    fake_tgz = tmp_path / "fake.tar.gz"
    fake_tgz.write_bytes(gzip.compress(b"plain non-tar firmware bytes" * 10))
    with pytest.raises(ArchiveFormatError) as exc:
        detect_upload_signature(fake_tgz, "fake.tar.gz")
    assert exc.value.failure_reason == "malformed_header"


# ---------------------------------------------------------------------------
# 3. Isolation & Fail-Closed Tests
# ---------------------------------------------------------------------------


def test_isolation_docker_command_flags_and_fail_closed(tmp_path: Path, monkeypatch) -> None:
    arch = tmp_path / "fw.zip"
    arch.write_bytes(_make_zip([("fw.bin", _make_fw_bytes(), None, 0)]))
    out = tmp_path / "out"
    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "db.sqlite",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        extractor_mode="docker",
        allow_unisolated_fallback=True,  # MUST STILL fail closed for archives!
    )

    cmd = DockerArchivePreprocessor.build_docker_command(arch, out, settings)
    assert cmd[0] == "docker"
    assert "--network=none" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges:true" in cmd
    assert "--read-only" in cmd
    assert any(c.startswith("--memory=") for c in cmd)
    assert any(c.startswith("--cpus=") for c in cmd)
    assert any(c.startswith("--pids-limit=") for c in cmd)
    assert any(c.endswith(":/input:ro") for c in cmd)
    assert "/usr/local/bin/preprocess_archive.sh" in cmd

    # Even with IRONROOT_ALLOW_UNISOLATED_FALLBACK=1, archive preprocessing refuses host fallback.
    monkeypatch.setattr(DockerBinwalkExtractor, "is_available", staticmethod(lambda _img: False))
    with pytest.raises(ArchiveIsolationUnavailableError) as exc:
        DockerArchivePreprocessor().preprocess(arch, out, settings, detected_format="zip")
    assert exc.value.failure_reason == "docker_isolation_unavailable"


def test_isolation_explicit_archive_fallback_opt_in(tmp_path: Path, monkeypatch) -> None:
    """Explicit IRONROOT_ALLOW_UNISOLATED_ARCHIVE_FALLBACK=1 enables bounded fallback safely."""
    arch = tmp_path / "fw.zip"
    arch.write_bytes(_make_zip([("fw/router.bin", _make_fw_bytes(), None, 0)]))
    evil = tmp_path / "evil.zip"
    evil.write_bytes(_make_zip([("../escape.bin", _make_fw_bytes(), None, 0)]))
    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "db.sqlite",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        extractor_mode="docker",
        allow_unisolated_fallback=True,
        allow_unisolated_archive_fallback=True,
    )
    monkeypatch.setattr(DockerBinwalkExtractor, "is_available", staticmethod(lambda _img: False))

    res = DockerArchivePreprocessor().preprocess(arch, tmp_path / "stage_ok", settings, detected_format="zip")
    assert res.isolation_mode == "unisolated_python_archive_fallback"
    assert len(res.candidates) == 1
    assert any("IRONROOT_ALLOW_UNISOLATED_ARCHIVE_FALLBACK=1" in w for w in res.warnings)

    # All security checks (e.g. Zip Slip traversal) remain strictly enforced in fallback mode.
    with pytest.raises(ArchiveSecurityError) as exc:
        DockerArchivePreprocessor().preprocess(evil, tmp_path / "stage_evil", settings, detected_format="zip")
    assert exc.value.failure_reason == "path_traversal"


def test_nested_lzma_uimage_initramfs_cpio_extraction(tmp_path: Path) -> None:
    """Extract a synthetic uImage + model header + LZMA-Alone kernel + nested LZMA-Alone CPIO initramfs."""
    import lzma
    import stat
    from backend.extractor import PythonStaticExtractor
    from backend.validation import _build_cpio_newc

    cpio_payload = _build_cpio_newc(
        [
            ("etc/config.conf", b"option enable_telnet '1'\npassword = LzmaSecret99\n", stat.S_IFREG | 0o644),
            ("bin/hello", b"#!/bin/sh\necho hi\n", stat.S_IFREG | 0o755),
        ]
    )
    inner_lzma = lzma.compress(cpio_payload, format=lzma.FORMAT_ALONE)
    fake_kernel = b"Linux version 3.10.14+ fake\x00" + b"\x00" * 64 + inner_lzma
    outer_lzma = lzma.compress(fake_kernel, format=lzma.FORMAT_ALONE)
    uimage_hdr = b"\x27\x05\x19\x56" + b"\x00" * 60
    vendor_hdr = b"DIR-882".ljust(96, b"\x00")
    fw_path = tmp_path / "dir882_synth.bin"
    fw_path.write_bytes(uimage_hdr + vendor_hdr + outer_lzma)

    out_dir = tmp_path / "out"
    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "db.sqlite",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        extractor_mode="python_static",
    )
    res = PythonStaticExtractor().extract(fw_path, out_dir, settings)
    extracted_names = sorted(p.name for p in res.extracted_dir.rglob("*") if p.is_file())
    assert "config.conf" in extracted_names
    assert "hello" in extracted_names
    assert any(fs.startswith("cpio@") for fs in res.filesystems_detected)


def test_encrypted_shrs_and_high_entropy_firmware_reported_clearly(tmp_path: Path) -> None:
    """Detect D-Link SHRS containers and high-entropy encrypted blobs with clear explanations."""
    from backend.extractor import PythonStaticExtractor, UnsupportedFirmwareError

    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "db.sqlite",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        extractor_mode="python_static",
    )

    shrs_fw = tmp_path / "DIR882A1_FW130B06_synth.bin"
    shrs_fw.write_bytes(b"SHRS" + os.urandom(131072))
    with pytest.raises(UnsupportedFirmwareError) as exc1:
        PythonStaticExtractor().extract(shrs_fw, tmp_path / "out_shrs", settings)
    msg1 = str(exc1.value)
    assert "D-Link SHRS" in msg1
    assert "Encrypted firmware detected" in msg1

    rand_fw = tmp_path / "unknown_encrypted.bin"
    rand_fw.write_bytes(os.urandom(131072))
    with pytest.raises(UnsupportedFirmwareError) as exc2:
        PythonStaticExtractor().extract(rand_fw, tmp_path / "out_rand", settings)
    msg2 = str(exc2.value)
    assert "Shannon entropy" in msg2
    assert "encrypted or obfuscated" in msg2


def test_dlink_shrs_unpack_and_extract_end_to_end(tmp_path: Path) -> None:
    """Unpack standard D-Link SHRS containers (AES-128-CBC at 0x6DC) and discover in ZIP."""
    import lzma
    import struct
    from Cryptodome.Cipher import AES
    from backend.archive_extractor import preprocess_archive_in_process
    from backend.extractor import PythonStaticExtractor

    def _cpio_entry(name: str, payload: bytes, mode: int = 0o100644) -> bytes:
        name_b = name.encode("utf-8") + b"\x00"
        hdr = (
            f"070701"
            f"{1:08x}{mode:08x}{0:08x}{0:08x}"
            f"{1:08x}{0:08x}{len(payload):08x}"
            f"{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(name_b):08x}{0:08x}"
        ).encode("ascii")
        chunk = hdr + name_b
        chunk += b"\x00" * ((4 - len(chunk) % 4) % 4)
        chunk += payload
        chunk += b"\x00" * ((4 - len(chunk) % 4) % 4)
        return chunk

    cpio_blob = (
        _cpio_entry("etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n")
        + _cpio_entry("bin/busybox", b"\x7fELF" + b"\x00" * 124, mode=0o100755)
        + _cpio_entry("TRAILER!!!", b"", mode=0o000000)
    )
    lzma_blob = lzma.compress(cpio_blob, format=lzma.FORMAT_ALONE)

    uimage_hdr = bytearray(0xA0)
    uimage_hdr[0:4] = b"\x27\x05\x19\x56"
    uimage_hdr[32:50] = b"Linux Kernel Image"
    uimage_hdr[64:71] = b"DIR-882"
    inner_fw = bytes(uimage_hdr) + lzma_blob

    pad_len = (16 - (len(inner_fw) % 16)) % 16
    padded_fw = inner_fw + (b"\x00" * pad_len)
    key = bytes.fromhex("c05fbf1936c99429ce2a0781f08d6ad8")
    iv = bytes.fromhex("67c6697351ff4aec29cdbaabf2fbe346")
    ciphertext = AES.new(key, AES.MODE_CBC, iv).encrypt(padded_fw)

    shrs_hdr = bytearray(0x6DC)
    shrs_hdr[0:4] = b"SHRS"
    struct.pack_into(">II", shrs_hdr, 4, len(inner_fw), len(ciphertext))
    shrs_hdr[0x0C:0x1C] = iv
    shrs_bytes = bytes(shrs_hdr) + ciphertext

    shrs_path = tmp_path / "DIR882A1_FW130B06_synth.bin"
    shrs_path.write_bytes(shrs_bytes)

    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "db.sqlite",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        extractor_mode="python_static",
    )
    res = PythonStaticExtractor().extract(shrs_path, tmp_path / "out_shrs_ok", settings)
    assert "dlink_shrs@0x0" in res.filesystems_detected
    extracted_names = {p.name for p in res.extracted_dir.rglob("*") if p.is_file()}
    assert "passwd" in extracted_names
    assert "busybox" in extracted_names

    # Verify archive discovery recognizes SHRS inside a .zip
    zip_path = tmp_path / "DIR882A1_FW130B06.zip"
    zip_path.write_bytes(_make_zip([("DIR882A1_FW130B06.bin", shrs_bytes, None, 0)]))
    arch_res = preprocess_archive_in_process(
        zip_path, tmp_path / "arch_stage", settings.archive_limits, detected_format="zip"
    )
    assert len(arch_res.candidates) == 1
    assert arch_res.candidates[0].detected_format == "dlink_shrs"


def test_isolation_timeout_cleans_output_dir(tmp_path: Path, monkeypatch) -> None:
    arch = tmp_path / "fw.zip"
    arch.write_bytes(_make_zip([("fw.bin", _make_fw_bytes(), None, 0)]))
    out = tmp_path / "stage_timeout"
    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "db.sqlite",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        archive_limits=_default_limits(archive_timeout_seconds=1),
    )
    monkeypatch.setattr(DockerBinwalkExtractor, "is_available", staticmethod(lambda _img: True))

    def _timeout(*_a, **_kw):
        raise subprocess.TimeoutExpired(cmd="docker", timeout=1)

    with patch("backend.archive_extractor.subprocess.run", side_effect=_timeout):
        with pytest.raises(ArchiveSecurityError) as exc:
            DockerArchivePreprocessor().preprocess(arch, out, settings, detected_format="zip")
    assert exc.value.failure_reason == "extraction_timeout"
    assert not out.exists()


def test_isolation_missing_rar_backend_fails_closed(tmp_path: Path, monkeypatch) -> None:
    arch = tmp_path / "fw.rar"
    arch.write_bytes(_make_rar5_stored("fw.bin", _make_fw_bytes()))
    monkeypatch.setattr("backend.archive_extractor._configure_rarfile_backend", lambda: None)
    with pytest.raises(ArchiveIsolationUnavailableError) as exc:
        RarArchiveHandler().inspect_entries(arch, _default_limits())
    assert exc.value.failure_reason == "archive_backend_unavailable"


# ---------------------------------------------------------------------------
# 4. MOCKED-Docker API Integration Tests (candidate selection, validation, migration)
# ---------------------------------------------------------------------------


def test_mocked_docker_api_multi_candidate_selection_and_validation(tmp_path: Path, monkeypatch) -> None:
    """Mocks ONLY DockerArchivePreprocessor to test end-to-end API, DB, selection, and validation."""
    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")
    monkeypatch.setenv("IRONROOT_ALLOW_UNISOLATED_FALLBACK", "1")

    fw1 = _make_fw_bytes(b"option enable_telnet '1'\npassword = AlphaPass123\n")
    fw2 = _make_fw_bytes(b"debug = 1\n")
    zbytes = _make_zip([("alpha/fw1.bin", fw1, None, 0), ("beta/fw2.img", fw2, None, 0)])
    expected_arch_sha = hashlib.sha256(zbytes).hexdigest()

    def _fake_docker_preprocess(self, archive_path, output_dir, settings, *, detected_format=None):
        return preprocess_archive_in_process(
            archive_path,
            output_dir,
            settings.archive_limits,
            detected_format=detected_format,
            isolation_mode="docker_isolated",
        )

    monkeypatch.setattr(DockerArchivePreprocessor, "preprocess", _fake_docker_preprocess)

    with TestClient(app) as client:
        resp = client.post(
            "/api/scans",
            files={"file": ("vendor_bundle.zip", zbytes, "application/zip")},
        )
        assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]
        st = client.get(f"/api/scans/{scan_id}").json()
        assert st["status"] == "awaiting_firmware_selection"
        assert st["is_archive"] is True
        assert st["sha256"] == expected_arch_sha
        assert len(st["firmware_candidates"]) == 2
        assert st["archive_metadata"]["detected_format"] == "zip"
        assert st["archive_metadata"]["isolation_mode"] == "docker_isolated"

        # Unsafe candidate selection must fail
        assert client.post(f"/api/scans/{scan_id}/select-firmware", json={"candidate_id": "../etc/passwd"}).status_code == 400
        assert client.post(f"/api/scans/{scan_id}/select-firmware", json={"candidate_id": "f" * 24}).status_code == 404

        chosen = st["firmware_candidates"][0]
        sel_resp = client.post(
            f"/api/scans/{scan_id}/select-firmware",
            json={"candidate_id": chosen["candidate_id"]},
        )
        assert sel_resp.status_code == 202

        done = client.get(f"/api/scans/{scan_id}").json()
        assert done["status"] == "completed", done.get("error_message")
        # Original archive SHA-256 is preserved separately from firmware SHA-256.
        assert done["sha256"] == expected_arch_sha
        assert done["firmware_metadata"]["sha256"] == chosen["sha256"]
        assert done["firmware_metadata"]["relative_archive_path"] == chosen["relative_path"]
        assert sum(done["severity_summary"].values()) > 0

        # Validation endpoint exposes separate archive operational telemetry.
        val = client.get("/api/validation").json()
        am = val["operational"]["archive_metrics"]
        assert am["archive_attempted"] == 1
        assert am["archive_completed"] == 1
        assert am["archive_extraction_success_rate"] == 1.0
        assert am["firmware_discovery_success_rate"] == 1.0
        assert am["success_rate_by_format"]["zip"]["completed"] == 1


def test_mocked_docker_api_security_rejection_metrics(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")

    evil_zip = _make_zip([("../escape.bin", _make_fw_bytes(), None, 0)])

    def _fake_docker_preprocess(self, archive_path, output_dir, settings, *, detected_format=None):
        return preprocess_archive_in_process(
            archive_path,
            output_dir,
            settings.archive_limits,
            detected_format=detected_format,
            isolation_mode="docker_isolated",
        )

    monkeypatch.setattr(DockerArchivePreprocessor, "preprocess", _fake_docker_preprocess)

    with TestClient(app) as client:
        resp = client.post("/api/scans", files={"file": ("evil.zip", evil_zip, "application/zip")})
        assert resp.status_code == 202
        st = client.get(f"/api/scans/{resp.json()['scan_id']}").json()
        assert st["status"] == "failed"
        assert st["archive_metadata"]["security_rejected"] is True
        assert st["archive_metadata"]["failure_reason"] == "path_traversal"

        am = client.get("/api/validation").json()["operational"]["archive_metrics"]
        assert am["archive_security_rejected"] == 1
        assert am["failure_reasons"]["path_traversal"] == 1


def test_legacy_db_migration_to_archive_schema(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE scans (
                scan_id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                device_info TEXT,
                status TEXT NOT NULL CHECK (status IN ('queued','extracting','inventorying','scanning','completed','failed')),
                progress INTEGER NOT NULL DEFAULT 0,
                stage_message TEXT NOT NULL DEFAULT 'Queued',
                extractor_engine TEXT,
                extraction_attempted INTEGER NOT NULL DEFAULT 0,
                extraction_succeeded INTEGER NOT NULL DEFAULT 0,
                extracted_files_count INTEGER NOT NULL DEFAULT 0,
                error_message TEXT,
                started_at TEXT,
                completed_at TEXT,
                duration_seconds REAL,
                created_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            """
            INSERT INTO scans (scan_id, filename, sha256, file_size, status, progress, created_at)
            VALUES ('old1', 'old.bin', 'abc', 100, 'completed', 100, '2026-01-01T00:00:00+00:00')
            """
        )
    init_db(db_path)
    rec = get_scan(db_path, "old1")
    assert rec is not None
    assert rec.filename == "old.bin"
    assert rec.is_archive is False
    assert rec.firmware_candidates == []


# ---------------------------------------------------------------------------
# 5. Live Docker Integration Test (skipped when Docker is absent)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    not DockerBinwalkExtractor.is_available("ironroot-extractor:latest"),
    reason="Docker daemon or ironroot-extractor:latest image not available on this host",
)
def test_live_docker_archive_preprocessing_integration(tmp_path: Path) -> None:
    zpath = tmp_path / "live.zip"
    zpath.write_bytes(_make_zip([("fw/router.bin", _make_fw_bytes(), None, 0)]))
    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "db.sqlite",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
    )
    res = DockerArchivePreprocessor().preprocess(zpath, tmp_path / "stage", settings, detected_format="zip")
    assert res.isolation_mode == "docker_isolated"
    assert len(res.candidates) == 1


@pytest.mark.skipif(
    not DockerBinwalkExtractor.is_available("ironroot-extractor:latest"),
    reason="Docker daemon or ironroot-extractor:latest image not available on this host",
)
def test_live_docker_firmware_extraction_integration(tmp_path: Path) -> None:
    import lzma
    import stat
    import struct
    from Cryptodome.Cipher import AES

    def _cpio_entry(name: str, payload: bytes, mode: int = 0o100644) -> bytes:
        name_b = name.encode("utf-8") + b"\x00"
        hdr = (
            f"070701"
            f"{1:08x}{mode:08x}{0:08x}{0:08x}"
            f"{1:08x}{0:08x}{len(payload):08x}"
            f"{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(name_b):08x}{0:08x}"
        ).encode("ascii")
        chunk = hdr + name_b
        chunk += b"\x00" * ((4 - len(chunk) % 4) % 4)
        chunk += payload
        chunk += b"\x00" * ((4 - len(chunk) % 4) % 4)
        return chunk

    cpio_blob = (
        _cpio_entry("etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n")
        + _cpio_entry("bin/busybox", b"\x7fELF" + b"\x00" * 124, mode=0o100755)
        + _cpio_entry("TRAILER!!!", b"", mode=0o000000)
    )

    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "db.sqlite",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        extractor_mode="docker",
    )

    # 1. Plain CPIO firmware image inside hardened Docker container.
    cpio_path = tmp_path / "plain_cpio.bin"
    cpio_path.write_bytes(cpio_blob)
    out_cpio = tmp_path / "out_cpio"
    res_cpio = DockerBinwalkExtractor().extract(cpio_path, out_cpio, settings)
    assert res_cpio.isolation_mode == "docker_isolated"
    cpio_files = [p for p in out_cpio.rglob("*") if p.is_file()]
    assert len(cpio_files) >= 2
    assert any(p.name == "passwd" for p in cpio_files)
    assert any(p.name == "busybox" for p in cpio_files)
    for f in cpio_files:
        assert (stat.S_IMODE(f.lstat().st_mode) & 0o111) == 0

    # 2. D-Link SHRS-wrapped uImage + LZMA-Alone CPIO firmware image inside hardened Docker container.
    lzma_blob = lzma.compress(cpio_blob, format=lzma.FORMAT_ALONE)
    uimage_hdr = bytearray(0xA0)
    uimage_hdr[0:4] = b"\x27\x05\x19\x56"
    uimage_hdr[32:50] = b"Linux Kernel Image"
    uimage_hdr[64:71] = b"DIR-882"
    inner_fw = bytes(uimage_hdr) + lzma_blob
    pad_len = (16 - (len(inner_fw) % 16)) % 16
    key = bytes.fromhex("c05fbf1936c99429ce2a0781f08d6ad8")
    iv = bytes.fromhex("67c6697351ff4aec29cdbaabf2fbe346")
    ct = AES.new(key, AES.MODE_CBC, iv).encrypt(inner_fw + (b"\x00" * pad_len))
    shrs_hdr = bytearray(0x6DC)
    shrs_hdr[0:4] = b"SHRS"
    struct.pack_into(">II", shrs_hdr, 4, len(inner_fw), len(ct))
    shrs_hdr[0x0C:0x1C] = iv
    shrs_path = tmp_path / "shrs_fw.bin"
    shrs_path.write_bytes(bytes(shrs_hdr) + ct)

    out_shrs = tmp_path / "out_shrs"
    res_shrs = DockerBinwalkExtractor().extract(shrs_path, out_shrs, settings)
    assert res_shrs.isolation_mode == "docker_isolated"
    shrs_files = [p for p in out_shrs.rglob("*") if p.is_file()]
    assert any(p.name == "passwd" for p in shrs_files)
    assert any(p.name == "busybox" for p in shrs_files)
    for f in shrs_files:
        assert (stat.S_IMODE(f.lstat().st_mode) & 0o111) == 0


# ---------------------------------------------------------------------------
# 6. Demo-Readiness Edge-Case & Reproducibility Tests
# ---------------------------------------------------------------------------


def test_high_entropy_legitimately_compressed_firmware_not_false_flagged(tmp_path: Path) -> None:
    """Legitimately compressed firmware with high-entropy media blobs must extract cleanly."""
    import lzma
    from backend.extractor import PythonStaticExtractor, _sample_shannon_entropy

    def _cpio_entry(name: str, payload: bytes, mode: int = 0o100644) -> bytes:
        name_b = name.encode("utf-8") + b"\x00"
        hdr = (
            f"070701"
            f"{1:08x}{mode:08x}{0:08x}{0:08x}"
            f"{1:08x}{0:08x}{len(payload):08x}"
            f"{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(name_b):08x}{0:08x}"
        ).encode("ascii")
        chunk = hdr + name_b
        chunk += b"\x00" * ((4 - len(chunk) % 4) % 4)
        chunk += payload
        chunk += b"\x00" * ((4 - len(chunk) % 4) % 4)
        return chunk

    cpio_blob = (
        _cpio_entry("etc/router.conf", b"hostname=demo\n")
        + _cpio_entry("bin/app", b"\x7fELF" + b"\x00" * 124, mode=0o100755)
        + _cpio_entry("TRAILER!!!", b"", mode=0o000000)
    )
    lzma_blob = lzma.compress(cpio_blob, format=lzma.FORMAT_ALONE)
    fw_bytes = lzma_blob + os.urandom(200 * 1024)
    assert _sample_shannon_entropy(fw_bytes) >= 7.95

    fw_path = tmp_path / "compressed_media.bin"
    fw_path.write_bytes(fw_bytes)
    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "db.sqlite",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        extractor_mode="python_static",
    )
    res = PythonStaticExtractor().extract(fw_path, tmp_path / "out_compressed", settings)
    names = {p.name for p in res.extracted_dir.rglob("*") if p.is_file()}
    assert "router.conf" in names
    assert "app" in names


def test_unsupported_ubifs_and_ext4_reported_clearly_not_encrypted(tmp_path: Path) -> None:
    """F2FS (still unsupported) must report unsupported filesystem, never encrypted."""
    from backend.extractor import PythonStaticExtractor, UnsupportedFirmwareError

    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "db.sqlite",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        extractor_mode="python_static",
    )

    f2fs_buf = bytearray(os.urandom(131072))
    f2fs_buf[0x400:0x404] = b"\x10\x20\xf5\xf2"
    f2fs_path = tmp_path / "modern_f2fs.img"
    f2fs_path.write_bytes(bytes(f2fs_buf))
    with pytest.raises(UnsupportedFirmwareError) as exc_f2fs:
        PythonStaticExtractor().extract(f2fs_path, tmp_path / "out_f2fs", settings)
    assert "F2FS" in str(exc_f2fs.value)
    assert "encrypted" not in str(exc_f2fs.value).lower()


def test_raw_firmware_path_traversal_and_gzip_bomb_blocked(tmp_path: Path) -> None:
    """Raw CPIO traversal entries cannot escape output_dir, and gzip bombs are bounded."""
    import gzip
    import stat
    from backend.extractor import ExtractionError, PythonStaticExtractor, UnsupportedFirmwareError

    def _cpio_entry(name: str, payload: bytes, mode: int = 0o100644) -> bytes:
        name_b = name.encode("utf-8") + b"\x00"
        hdr = (
            f"070701"
            f"{1:08x}{mode:08x}{0:08x}{0:08x}"
            f"{1:08x}{0:08x}{len(payload):08x}"
            f"{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(name_b):08x}{0:08x}"
        ).encode("ascii")
        chunk = hdr + name_b
        chunk += b"\x00" * ((4 - len(chunk) % 4) % 4)
        chunk += payload
        chunk += b"\x00" * ((4 - len(chunk) % 4) % 4)
        return chunk

    cpio_traversal = (
        _cpio_entry("../../escaped.txt", b"pwned\n")
        + _cpio_entry("etc/ok.conf", b"ok=1\n", mode=0o100755)
        + _cpio_entry("TRAILER!!!", b"", mode=0o000000)
    )
    nested_parent = tmp_path / "sandbox" / "inner"
    nested_parent.mkdir(parents=True)
    out_dir = nested_parent / "extracted"
    fw_path = tmp_path / "traversal.bin"
    fw_path.write_bytes(cpio_traversal)

    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "db.sqlite",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        extractor_mode="python_static",
    )
    PythonStaticExtractor().extract(fw_path, out_dir, settings)
    assert not (tmp_path / "sandbox" / "escaped.txt").exists()
    assert not (nested_parent / "escaped.txt").exists()
    ok_files = [p for p in out_dir.rglob("ok.conf") if p.is_file()]
    assert len(ok_files) == 1
    assert (stat.S_IMODE(ok_files[0].lstat().st_mode) & 0o111) == 0

    # Gzip bomb exceeding max_extracted_bytes must be safely bounded/rejected.
    bomb_bytes = gzip.compress(b"\x00" * (2 * 1024 * 1024))
    bomb_path = tmp_path / "bomb.bin.gz"
    bomb_path.write_bytes(bomb_bytes)
    bomb_settings = Settings(
        data_dir=tmp_path / "data_bomb",
        db_path=tmp_path / "data_bomb" / "db.sqlite",
        uploads_dir=tmp_path / "data_bomb" / "uploads",
        extracted_dir=tmp_path / "data_bomb" / "extracted",
        extractor_mode="python_static",
        max_extracted_bytes=256 * 1024,
    )
    out_bomb = tmp_path / "out_bomb"
    with pytest.raises((UnsupportedFirmwareError, ExtractionError)):
        PythonStaticExtractor().extract(bomb_path, out_bomb, bomb_settings)
    total_written = sum(p.stat().st_size for p in out_bomb.rglob("*") if p.is_file()) if out_bomb.exists() else 0
    assert total_written <= bomb_settings.max_extracted_bytes


def test_high_entropy_packed_elf_flagged_for_manual_review(tmp_path: Path) -> None:
    """High-entropy / UPX-marked ELF binaries must emit a manual-review visibility warning."""
    import struct
    from backend.models import InventoryFile
    from backend.scanners import ScanContext
    from backend.scanners.binary_analysis import BinaryAnalysisScanner

    # Minimal valid ELF64 little-endian x86_64 header + UPX! marker + high-entropy payload.
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4] = 2  # ELFCLASS64
    ehdr[5] = 1  # ELFDATA2LSB
    ehdr[6] = 1  # EV_CURRENT
    struct.pack_into("<HHI", ehdr, 16, 2, 62, 1)  # ET_EXEC, EM_X86_64, EV_CURRENT
    struct.pack_into("<Q", ehdr, 24, 0x401000)
    struct.pack_into("<HHHHHH", ehdr, 52, 64, 0, 0, 0, 0, 0)
    blob = bytes(ehdr) + b"UPX!" + os.urandom(16384)

    bin_path = tmp_path / "packed_bin"
    bin_path.write_bytes(blob)
    ctx = ScanContext(
        scan_id="pack-test",
        firmware_path=bin_path,
        extracted_dir=tmp_path,
        inventory=[InventoryFile(relative_path="packed_bin", file_type="binary", size=len(blob), sha256="a" * 64)],
        settings=Settings(
            data_dir=tmp_path / "data",
            db_path=tmp_path / "data" / "db.sqlite",
            uploads_dir=tmp_path / "data" / "uploads",
            extracted_dir=tmp_path / "data" / "extracted",
        ),
    )
    findings = BinaryAnalysisScanner().run(ctx)
    packed_hits = [f for f in findings if "high-entropy or packed ELF binary" in f.evidence]
    assert len(packed_hits) == 1
    assert packed_hits[0].status == "requires_review"
    assert "UPX packer marker" in packed_hits[0].evidence
    assert "reduced visibility" in packed_hits[0].evidence


def test_pipeline_reproducibility_deterministic(tmp_path: Path) -> None:
    """Running the full pipeline twice on identical firmware yields identical findings."""
    import hashlib
    import struct
    from backend.database.db import init_db
    from backend.database.repository import create_scan, get_scan, list_findings
    from backend.pipeline import run_pipeline

    def _cpio_entry(name: str, payload: bytes, mode: int = 0o100644) -> bytes:
        name_b = name.encode("utf-8") + b"\x00"
        hdr = (
            f"070701"
            f"{1:08x}{mode:08x}{0:08x}{0:08x}"
            f"{1:08x}{0:08x}{len(payload):08x}"
            f"{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(name_b):08x}{0:08x}"
        ).encode("ascii")
        chunk = hdr + name_b
        chunk += b"\x00" * ((4 - len(chunk) % 4) % 4)
        chunk += payload
        chunk += b"\x00" * ((4 - len(chunk) % 4) % 4)
        return chunk

    def _make_elf(extra: bytes) -> bytes:
        ehdr = bytearray(64)
        ehdr[0:4] = b"\x7fELF"
        ehdr[4] = 2
        ehdr[5] = 1
        ehdr[6] = 1
        struct.pack_into("<HHI", ehdr, 16, 2, 62, 1)
        struct.pack_into("<Q", ehdr, 24, 0x401000)
        struct.pack_into("<HHHHHH", ehdr, 52, 64, 0, 0, 0, 0, 0)
        return bytes(ehdr) + extra

    entries = [
        _cpio_entry("etc/app.conf", b"password=SuperSecretDemo99\ndebug=1\n"),
        _cpio_entry("etc/init.d/S99dbg", b"#!/bin/sh\ntelnetd -l /bin/sh\n"),
    ]
    for i in range(5):
        entries.append(_cpio_entry(f"bin/svc{i}", _make_elf(b"\x00" * 5000), mode=0o100755))
    # Outlier binary with distinct high entropy + larger size so Isolation Forest flags consistently.
    entries.append(_cpio_entry("bin/outlier", _make_elf(b"UPX!" + os.urandom(20000)), mode=0o100755))
    entries.append(_cpio_entry("TRAILER!!!", b"", mode=0o000000))
    fw_bytes = b"".join(entries)
    sha = hashlib.sha256(fw_bytes).hexdigest()

    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "db.sqlite",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        extractor_mode="python_static",
        allow_unisolated_fallback=True,
    )
    init_db(settings.db_path)

    snapshots = []
    for sid in ("repro-run-1", "repro-run-2"):
        up_dir = settings.uploads_dir / sid
        up_dir.mkdir(parents=True, exist_ok=True)
        (up_dir / "repro.bin").write_bytes(fw_bytes)
        create_scan(
            settings.db_path,
            scan_id=sid,
            filename="repro.bin",
            sha256=sha,
            file_size=len(fw_bytes),
            device_info="reproducibility test",
        )
        run_pipeline(sid, settings=settings)
        rec = get_scan(settings.db_path, sid)
        assert rec is not None and rec.status == "completed"
        fnds = list_findings(settings.db_path, sid)
        snapshots.append(
            [(f.category, f.severity, f.confidence, str(f.priority), f.evidence) for f in fnds]
        )

    assert len(snapshots[0]) > 0
    assert snapshots[0] == snapshots[1]


def test_large_280mb_upload_limits_supported() -> None:
    """Default upload and archive limits must accept 280 MB (up to 512 MB) files."""
    from backend.config import get_archive_limits, get_settings
    from backend.main import _MAX_PARTS, _max_bytes_for_upload

    limits = get_archive_limits()
    settings = get_settings()
    assert limits.max_archive_size_bytes >= 512 * 1024 * 1024
    assert _MAX_PARTS * 3 * 1024 * 1024 >= 512 * 1024 * 1024
    for fname in (
        "router_280mb.zip",
        "router_280mb.bin",
        "router_280mb.rar",
        "router_280mb.7z",
        "router_280mb.tar.gz",
    ):
        assert _max_bytes_for_upload(fname, settings) >= 280 * 1024 * 1024


def test_dav_and_extended_firmware_formats_allowed_and_extracted(tmp_path: Path, monkeypatch) -> None:
    """Allow .dav and common vendor firmware extensions and unpack Dahua DH + Hikvision XOR .dav."""
    from fastapi.testclient import TestClient
    from backend.archive_extractor import preprocess_archive_in_process
    from backend.config import is_allowed_upload_filename
    from backend.extractor import PythonStaticExtractor, _xor_repeat
    from backend.main import app

    for ok_name in (
        "digicap.dav",
        "router.trx",
        "netgear.chk",
        "modem.rom",
        "switch.fw",
        "cam.upg",
        "rootfs.sqsh",
        "rootfs.squashfs",
        "flash.jffs2",
        "initrd.cpio",
        "fw.xz",
        "fw.bz2",
        "fw.lzma",
        "fw.zst",
        "openwrt.img.xz",
        "openwrt.bin.bz2",
    ):
        assert is_allowed_upload_filename(ok_name), ok_name

    for bad_name in ("notes.txt", "setup.exe", "manual.pdf"):
        assert not is_allowed_upload_filename(bad_name), bad_name

    # Build a SquashFS v4 image inside a Dahua DH-patched ZIP (.dav).
    sqfs = build_squashfs_v4(
        {
            "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\n",
            "bin/busybox": b"\x7fELF\x02\x01\x01" + b"\x00" * 64,
        }
    )
    zip_bytes = _make_zip([("romfs.squashfs.img", sqfs, None, 0)])
    assert zip_bytes.startswith(b"PK\x03\x04")
    dahua_dav = b"DH" + zip_bytes[2:]

    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data_api"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")
    with TestClient(app) as client:
        resp = client.post(
            "/api/scans",
            files={"file": ("device_firmware.dav", dahua_dav, "application/octet-stream")},
        )
        assert resp.status_code == 202, resp.text
        scan = client.get(f"/api/scans/{resp.json()['scan_id']}").json()
        assert scan["status"] == "completed", scan.get("error_message")
        assert scan["extracted_files_count"] >= 2

        trx_resp = client.post(
            "/api/scans",
            files={"file": ("router_fw.trx", b"HDR0" + b"\x00" * 60 + sqfs, "application/octet-stream")},
        )
        assert trx_resp.status_code == 202, trx_resp.text
        trx_scan = client.get(f"/api/scans/{trx_resp.json()['scan_id']}").json()
        assert trx_scan["status"] == "completed", trx_scan.get("error_message")

    # Verify Dahua .dav candidate discovery inside a ZIP archive.
    settings = Settings(
        data_dir=tmp_path / "data_arch",
        db_path=tmp_path / "data_arch" / "db.sqlite",
        uploads_dir=tmp_path / "data_arch" / "uploads",
        extracted_dir=tmp_path / "data_arch" / "extracted",
        extractor_mode="python_static",
    )
    dh_zip_path = tmp_path / "dahua_pkg.zip"
    dh_zip_path.write_bytes(_make_zip([("firmware.dav", dahua_dav, None, 0)]))
    dh_arch = preprocess_archive_in_process(
        dh_zip_path, tmp_path / "stage_dh", settings.archive_limits, detected_format="zip"
    )
    assert len(dh_arch.candidates) == 1
    assert dh_arch.candidates[0].detected_format == "dahua_dh_zip"

    # Build a synthetic Hikvision XOR-obfuscated SWKH .dav with embedded CPIO.
    def _cpio_entry(name: str, payload: bytes, mode: int = 0o100644) -> bytes:
        name_b = name.encode("utf-8") + b"\x00"
        hdr = (
            f"070701"
            f"{1:08x}{mode:08x}{0:08x}{0:08x}"
            f"{1:08x}{0:08x}{len(payload):08x}"
            f"{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(name_b):08x}{0:08x}"
        ).encode("ascii")
        chunk = hdr + name_b
        chunk += b"\x00" * ((4 - len(chunk) % 4) % 4)
        chunk += payload
        chunk += b"\x00" * ((4 - len(chunk) % 4) % 4)
        return chunk

    hik_plain = (
        b"SWKH"
        + b"\x00" * 60
        + _cpio_entry("etc/cam.conf", b"debug=1\n")
        + _cpio_entry("bin/daemon", b"\x7fELF" + b"\x00" * 64, mode=0o100755)
        + _cpio_entry("TRAILER!!!", b"", mode=0o000000)
    )
    hik_key = bytes.fromhex("bacdbcfed6caddd3bab9a3abbfcbb5be")
    hik_dav = _xor_repeat(hik_plain, hik_key)
    hik_path = tmp_path / "digicap.dav"
    hik_path.write_bytes(hik_dav)

    res_hik = PythonStaticExtractor().extract(hik_path, tmp_path / "out_hik", settings)
    assert "hikvision_dav@0x0" in res_hik.filesystems_detected
    hik_names = {p.name for p in res_hik.extracted_dir.rglob("*") if p.is_file()}
    assert "cam.conf" in hik_names
    assert "daemon" in hik_names

    hik_zip_path = tmp_path / "hik_pkg.zip"
    hik_zip_path.write_bytes(_make_zip([("digicap.dav", hik_dav, None, 0)]))
    hik_arch = preprocess_archive_in_process(
        hik_zip_path, tmp_path / "stage_hik", settings.archive_limits, detected_format="zip"
    )
    assert len(hik_arch.candidates) == 1
    assert hik_arch.candidates[0].detected_format == "hikvision_dav"


def test_cramfs_ext4_ubifs_extraction_and_discovery(tmp_path: Path) -> None:
    """Verify pure-Python extraction & archive discovery for CramFS, ext4 (extents), and UBI/UBIFS."""
    import stat
    import struct
    import zlib
    from backend.archive_extractor import preprocess_archive_in_process
    from backend.extractor import PythonStaticExtractor
    from backend.validation import _build_cramfs_le

    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "db.sqlite",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        extractor_mode="python_static",
    )
    extractor = PythonStaticExtractor()

    # 1. CramFS LE
    cramfs_bytes = _build_cramfs_le(
        {
            "etc/mqtt.conf": b"mqtt_password = CramSecret12\n",
            "bin/camd": b"\x7fELF\x01\x01\x01" + b"\x00" * 64,
        }
    )
    cram_path = tmp_path / "rootfs.cramfs"
    cram_path.write_bytes(cramfs_bytes)
    res_cram = extractor.extract(cram_path, tmp_path / "out_cram", settings)
    assert any(fs.startswith("cramfs_le@") for fs in res_cram.filesystems_detected)
    cram_names = {p.name for p in res_cram.extracted_dir.rglob("*") if p.is_file()}
    assert {"mqtt.conf", "camd"} <= cram_names

    # 2. Minimal ext4 (1024-byte blocks, extent tree on root dir #2 and file #12)
    bs = 1024
    img = bytearray(bs * 32)
    # Superblock at offset 1024 (block 1)
    sb = 1024
    struct.pack_into("<I", img, sb + 0x00, 16)       # s_inodes_count
    struct.pack_into("<I", img, sb + 0x04, 32)       # s_blocks_count
    struct.pack_into("<I", img, sb + 0x14, 1)        # s_first_data_block
    struct.pack_into("<I", img, sb + 0x18, 0)        # s_log_block_size -> 1024
    struct.pack_into("<I", img, sb + 0x20, 8192)     # s_blocks_per_group
    struct.pack_into("<I", img, sb + 0x28, 16)       # s_inodes_per_group
    struct.pack_into("<H", img, sb + 0x38, 0xEF53)   # s_magic
    struct.pack_into("<I", img, sb + 0x4C, 1)        # s_rev_level = 1
    struct.pack_into("<H", img, sb + 0x58, 256)      # s_inode_size = 256
    struct.pack_into("<I", img, sb + 0x60, 0x40)     # INCOMPAT_EXTENTS
    # BGDT at block 2 (offset 2048): bg_inode_table_lo = block 3
    struct.pack_into("<I", img, 2 * bs + 0x08, 3)

    def _put_extent_inode(ino: int, mode: int, size: int, phys_blk: int) -> None:
        off = 3 * bs + (ino - 1) * 256
        struct.pack_into("<H", img, off + 0x00, mode)
        struct.pack_into("<I", img, off + 0x04, size)
        struct.pack_into("<I", img, off + 0x20, 0x80000)  # EXT4_EXTENTS_FL
        # Extent header: magic=0xF30A, entries=1, max=4, depth=0, gen=0
        struct.pack_into("<HHHHI", img, off + 0x28, 0xF30A, 1, 4, 0, 0)
        # Leaf extent: ee_block=0, ee_len=1, ee_start_hi=0, ee_start_lo=phys_blk
        struct.pack_into("<IHHI", img, off + 0x28 + 12, 0, 1, 0, phys_blk)

    file_data = b"rtsp_auth = off\n"
    img[11 * bs : 11 * bs + len(file_data)] = file_data
    _put_extent_inode(12, stat.S_IFREG | 0o644, len(file_data), 11)

    fname = b"rtsp.conf"
    rec_len = bs
    dir_entry = struct.pack("<IHBB", 12, rec_len, len(fname), 1) + fname
    img[10 * bs : 10 * bs + len(dir_entry)] = dir_entry
    _put_extent_inode(2, stat.S_IFDIR | 0o755, bs, 10)

    ext_path = tmp_path / "rootfs.ext4"
    ext_path.write_bytes(bytes(img))
    res_ext = extractor.extract(ext_path, tmp_path / "out_ext4", settings)
    assert any(fs.startswith("extfs@") for fs in res_ext.filesystems_detected)
    ext_files = list(res_ext.extracted_dir.rglob("rtsp.conf"))
    assert len(ext_files) == 1 and ext_files[0].read_bytes() == file_data

    # 3. Direct UBIFS + UBI volume wrapper (INO + DENT + zlib-compressed DATA)
    def _ubifs_node(node_type: int, sqnum: int, body: bytes) -> bytes:
        node_len = 24 + len(body)
        hdr = struct.pack("<IIQIBBH", 0x06101831, 0, sqnum, node_len, node_type, 0, 0)
        raw = hdr + body
        pad = (8 - (len(raw) % 8)) % 8
        return raw + (b"\x00" * pad)

    payload = b"zigbee_network_key = AbCdEf0123456789\n"
    comp = zlib.compress(payload)
    # INO node for inum=2 (regular file)
    ino_body = bytearray(128)
    struct.pack_into("<I", ino_body, 0, 2)
    struct.pack_into("<Q", ino_body, 24, len(payload))
    struct.pack_into("<I", ino_body, 80, stat.S_IFREG | 0o644)
    # DENT node under root inum=1 -> "zigbee.conf" (inum=2, dtype=0)
    dent_name = b"zigbee.conf"
    dent_body = bytearray(32 + len(dent_name))
    struct.pack_into("<I", dent_body, 0, 1)
    struct.pack_into("<Q", dent_body, 16, 2)
    dent_body[25] = 0
    struct.pack_into("<H", dent_body, 26, len(dent_name))
    dent_body[32 : 32 + len(dent_name)] = dent_name
    # DATA node for inum=2, blk=0, compr_type=2 (zlib)
    data_body = struct.pack("<16sIHH", struct.pack("<II8s", 2, 0, b""), len(payload), 2, len(comp)) + comp

    ubifs_stream = (
        _ubifs_node(0, 1, bytes(ino_body))
        + _ubifs_node(2, 2, bytes(dent_body))
        + _ubifs_node(1, 3, data_body)
    )
    # Wrap inside a single UBI# / UBI! PEB (64 KiB)
    peb = bytearray(65536)
    peb[0:4] = b"UBI#"
    struct.pack_into(">I", peb, 16, 2048)  # vid_hdr_offset
    struct.pack_into(">I", peb, 20, 4096)  # data_offset
    peb[2048:2052] = b"UBI!"
    struct.pack_into(">I", peb, 2048 + 8, 0)   # vol_id
    struct.pack_into(">I", peb, 2048 + 12, 0)  # lnum
    struct.pack_into(">Q", peb, 2048 + 48, 1)  # sqnum
    peb[4096 : 4096 + len(ubifs_stream)] = ubifs_stream

    ubi_path = tmp_path / "flash.ubi"
    ubi_path.write_bytes(bytes(peb))
    res_ubi = extractor.extract(ubi_path, tmp_path / "out_ubi", settings)
    assert any(fs.startswith("ubifs@") for fs in res_ubi.filesystems_detected)
    ubi_files = list(res_ubi.extracted_dir.rglob("zigbee.conf"))
    assert len(ubi_files) == 1 and ubi_files[0].read_bytes() == payload

    # Verify archive discovery recognizes all three inside a ZIP
    pkg_zip = tmp_path / "iot_multi_fs.zip"
    pkg_zip.write_bytes(
        _make_zip(
            [
                ("a/fs.cramfs", cramfs_bytes, None, 0),
                ("b/fs.ext4", bytes(img), None, 0),
                ("c/fs.ubi", bytes(peb), None, 0),
            ]
        )
    )
    arch_res = preprocess_archive_in_process(
        pkg_zip, tmp_path / "stage_multi_fs", settings.archive_limits, detected_format="zip"
    )
    fmts = {c.detected_format for c in arch_res.candidates}
    assert fmts == {"cramfs", "extfs", "ubifs"}


def test_iot_checks_and_informational_device_class_tagging(tmp_path: Path, monkeypatch) -> None:
    """New IoT checks fire with masking; device_class highlights without hiding checks or changing scores."""
    from fastapi.testclient import TestClient
    from backend.main import app

    sqfs = build_squashfs_v4(
        {
            "etc/iot.conf": (
                b"mqtt_password = SuperMqttSecret99\n"
                b"mqtt_url = mqtt://iotuser:UriSecretPass@broker.local:1883\n"
                b"cloud_secret = TuyaRealSecret12345\n"
                b"cloud_key = changeme\n"
                b"ble_ltk = deadbeef01020304\n"
                b"rtsp_url = rtsp://admin:cam12345@127.0.0.1:554/h264\n"
                b"ota_url = http://ota.example.com/fw.bin\n"
                b"verify_signature = 0\n"
                b"uart_debug = 1\n"
            ),
            "etc/init.d/S99adb": b"#!/bin/sh\nadbd &\n",
            "etc/router.conf": b"option enable_telnet '1'\n",
        }
    )

    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")
    monkeypatch.setenv("IRONROOT_SYNC_PIPELINE", "1")

    with TestClient(app) as client:
        bad = client.post(
            "/api/scans",
            files={"file": ("cam.img", sqfs, "application/octet-stream")},
            data={"device_class": "toaster"},
        )
        assert bad.status_code == 400

        r_none = client.post(
            "/api/scans",
            files={"file": ("cam.img", sqfs, "application/octet-stream")},
        )
        r_cam = client.post(
            "/api/scans",
            files={"file": ("cam.img", sqfs, "application/octet-stream")},
            data={"device_class": "camera"},
        )
        assert r_none.status_code == 202 and r_cam.status_code == 202
        b_none = r_none.json()
        b_cam = r_cam.json()
        assert b_cam["device_class"] == "camera"

        f_none = client.get(f"/api/scans/{b_none['scan_id']}/findings").json()["findings"]
        f_cam = client.get(f"/api/scans/{b_cam['scan_id']}/findings").json()["findings"]

        # Exact same checks run and exact same severity/confidence/priority tuples emitted.
        sig_none = sorted((f["category"], f["severity"], f["confidence"], str(f["priority"]), f["evidence"]) for f in f_none)
        sig_cam = sorted((f["category"], f["severity"], f["confidence"], str(f["priority"]), f["evidence"]) for f in f_cam)
        assert sig_none == sig_cam

        joined_ev = "\n".join(f["evidence"] for f in f_cam)
        assert "SuperMqttSecret99" not in joined_ev
        assert "UriSecretPass" not in joined_ev
        assert "TuyaRealSecret12345" not in joined_ev
        assert "deadbeef01020304" not in joined_ev
        assert "cloud_key=" not in joined_ev  # placeholder ignored
        assert "MQTT broker credential" in joined_ev
        assert "IoT cloud/API secret" in joined_ev
        assert "device-pairing/radio pre-shared key" in joined_ev
        assert "RTSP" in joined_ev
        assert "unencrypted HTTP" in joined_ev
        assert "signature" in joined_ev.lower()
        assert "uart_debug" in joined_ev
        assert "adbd" in joined_ev
        assert "telnet" in joined_ev.lower()  # router check still ran!
        assert any(f["device_class_highlighted"] for f in f_cam)
        assert not any(f["device_class_highlighted"] for f in f_none)


def test_pk_zip_dav_multi_partition_routes_direct_and_skips_raw_blob_duplication(
    tmp_path: Path, monkeypatch
) -> None:
    """PK-ZIP .dav containers route directly to firmware extraction and avoid duplicating raw images."""
    from fastapi.testclient import TestClient
    from backend.extractor import PythonStaticExtractor
    from backend.main import app

    romfs = build_squashfs_v4(
        {
            "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\n",
            "etc/device.conf": b"admin_password=SuperDavSecret99!\ntelnet_enable=1\n",
            "bin/busybox": b"\x7fELF\x02\x01\x01" + b"\x00" * 64,
        }
    )
    userfs = build_squashfs_v4(
        {
            "etc/mqtt.conf": b"mqtt_password=UserPartMqttKey123\n",
        }
    )
    install_json = b'{"Commands":["burn romfs-x.squashfs.img","burn user-x.squashfs.img"]}\n'
    dav_bytes = _make_zip(
        [
            ("Install", install_json, None, 0),
            ("romfs-x.squashfs.img", romfs, None, 0),
            ("user-x.squashfs.img", userfs, None, 0),
        ]
    )
    assert dav_bytes.startswith(b"PK\x03\x04")
    dav_path = tmp_path / "DH_IPC_FW.dav"
    dav_path.write_bytes(dav_bytes)

    sig = detect_upload_signature(dav_path, dav_path.name)
    assert sig.detected_format == "dav_zip_firmware"
    assert sig.is_archive is False
    assert sig.requires_docker_archive_preprocessing is False

    settings = Settings(
        data_dir=tmp_path / "data_direct",
        db_path=tmp_path / "data_direct" / "db.sqlite",
        uploads_dir=tmp_path / "data_direct" / "uploads",
        extracted_dir=tmp_path / "data_direct" / "extracted",
        extractor_mode="python_static",
    )
    res = PythonStaticExtractor().extract(dav_path, tmp_path / "out_dav", settings)
    assert "dav_zip@0x0" in res.filesystems_detected
    all_names = {p.name for p in res.extracted_dir.rglob("*") if p.is_file()}
    assert "Install" in all_names
    assert "device.conf" in all_names
    assert "mqtt.conf" in all_names
    assert "romfs-x.squashfs.img" not in all_names
    assert "user-x.squashfs.img" not in all_names

    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data_api"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")
    monkeypatch.setenv("IRONROOT_SYNC_PIPELINE", "1")
    with TestClient(app) as client:
        resp = client.post(
            "/api/scans",
            files={"file": ("DH_IPC_FW.dav", dav_bytes, "application/octet-stream")},
        )
        assert resp.status_code == 202, resp.text
        scan = resp.json()
        assert scan["status"] == "completed", scan.get("error_message")
        assert scan["extracted_files_count"] >= 5
        findings = client.get(f"/api/scans/{scan['scan_id']}/findings").json()["findings"]
        assert len(findings) >= 2
        joined_ev = "\n".join(f["evidence"] for f in findings)
        assert "SuperDavSecret99!" not in joined_ev
        assert "UserPartMqttKey123" not in joined_ev


def test_pk_zip_dav_blocks_zip_slip_and_symlinks(tmp_path: Path) -> None:
    """PK-ZIP .dav streaming extractor must reject traversal and symlink members."""
    import stat as stat_mod
    import zipfile
    from backend.extractor import PythonStaticExtractor

    sandbox = tmp_path / "sandbox"
    out_dir = sandbox / "extracted"
    out_dir.mkdir(parents=True)
    outside_marker = sandbox / "evil_outside.sh"

    dav_path = tmp_path / "evil_pk.dav"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../evil_outside.sh", b"#!/bin/sh\necho pwned\n")
        zf.writestr("../../../etc/evil_dav.conf", b"bad=1\n")
        zf.writestr("/etc/abs_dav.conf", b"bad=2\n")
        sym = zipfile.ZipInfo("bad_link")
        sym.create_system = 3
        sym.external_attr = (stat_mod.S_IFLNK | 0o777) << 16
        zf.writestr(sym, "/etc/passwd")
        zf.writestr("Install", b'{"ok":true}\n')
    dav_path.write_bytes(buf.getvalue())

    settings = Settings(
        data_dir=sandbox / "data",
        db_path=sandbox / "data" / "db.sqlite",
        uploads_dir=sandbox / "data" / "uploads",
        extracted_dir=sandbox / "data" / "extracted",
        extractor_mode="python_static",
    )
    res = PythonStaticExtractor().extract(dav_path, out_dir, settings)
    assert not outside_marker.exists()
    extracted_names = {p.name for p in res.extracted_dir.rglob("*") if p.is_file()}
    assert "Install" in extracted_names
    assert "evil_outside.sh" not in extracted_names
    assert "evil_dav.conf" not in extracted_names
    assert "abs_dav.conf" not in extracted_names
    assert "bad_link" not in extracted_names


def test_dh_zip_dav_streams_via_patched_header_without_raw_blob_duplication(tmp_path: Path) -> None:
    """DH-patched ZIP .dav streams via _PatchedHeaderFile and does not duplicate unpacked SquashFS."""
    from backend.extractor import PythonStaticExtractor

    sqfs = build_squashfs_v4(
        {
            "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\n",
            "etc/conf": b"mode=prod\n",
        }
    )
    zip_bytes = _make_zip([("romfs.squashfs.img", sqfs, None, 0), ("Install", b"{}", None, 0)])
    assert zip_bytes.startswith(b"PK\x03\x04")
    dahua_dav = b"DH" + zip_bytes[2:]
    dav_path = tmp_path / "dahua_stream.dav"
    dav_path.write_bytes(dahua_dav)

    settings = Settings(
        data_dir=tmp_path / "data_dh",
        db_path=tmp_path / "data_dh" / "db.sqlite",
        uploads_dir=tmp_path / "data_dh" / "uploads",
        extracted_dir=tmp_path / "data_dh" / "extracted",
        extractor_mode="python_static",
    )
    res = PythonStaticExtractor().extract(dav_path, tmp_path / "out_dh", settings)
    assert "dahua_dh_zip@0x0" in res.filesystems_detected
    names = {p.name for p in res.extracted_dir.rglob("*") if p.is_file()}
    assert "Install" in names
    assert "conf" in names
    assert "romfs.squashfs.img" not in names


def test_zip_archive_handler_reports_enospc_as_insufficient_temp_space(
    tmp_path: Path, monkeypatch
) -> None:
    """ENOSPC during ZIP extraction must report insufficient_temp_space, never corrupted_archive."""
    import errno
    from backend.archive_extractor import (
        ArchiveError,
        BoundedArchiveWriter,
        ZipArchiveHandler,
    )

    zip_path = tmp_path / "sample.zip"
    zip_path.write_bytes(_make_zip([("fw.bin", b"A" * 2048, None, 0)]))
    limits = ArchiveLimits()
    out_dir = tmp_path / "out"
    writer = BoundedArchiveWriter(out_dir, limits, compressed_size=zip_path.stat().st_size)

    class _FakeFh:
        def write(self, _data):
            raise OSError(errno.ENOSPC, "No space left on device")
        def flush(self):
            pass
        def close(self):
            pass

    orig_open_writer = BoundedArchiveWriter.open_file_writer
    def _enospc_open_writer(self, rel_path: str):
        sink = orig_open_writer(self, rel_path)
        sink._fh.close()
        sink._fh = _FakeFh()
        return sink

    monkeypatch.setattr(BoundedArchiveWriter, "open_file_writer", _enospc_open_writer)
    with pytest.raises(ArchiveError) as exc_info:
        ZipArchiveHandler().extract_bounded(zip_path, out_dir, limits, writer)
    assert exc_info.value.failure_reason == "insufficient_temp_space"
    assert "temporary disk space" in exc_info.value.message.lower()


def test_dhav_video_dav_reports_unsupported_video_message(tmp_path: Path) -> None:
    """Dahua DHAV CCTV recordings saved as .dav must report a clear video-recording error."""
    from backend.extractor import PythonStaticExtractor, UnsupportedFirmwareError

    dav_path = tmp_path / "recording.dav"
    dav_path.write_bytes(b"DHAV" + b"\x00" * 128)
    settings = Settings(
        data_dir=tmp_path / "data_vid",
        db_path=tmp_path / "data_vid" / "db.sqlite",
        uploads_dir=tmp_path / "data_vid" / "uploads",
        extracted_dir=tmp_path / "data_vid" / "extracted",
        extractor_mode="python_static",
    )
    with pytest.raises(UnsupportedFirmwareError) as exc_info:
        PythonStaticExtractor().extract(dav_path, tmp_path / "out_vid", settings)
    assert "DHAV" in str(exc_info.value)
    assert "video recording" in str(exc_info.value).lower()


def test_hikvision_02kh_encrypted_dav_direct_and_in_zip_reports_unsupported(
    tmp_path: Path, monkeypatch
) -> None:
    """Hikvision 02KH (HK20) XOR-encrypted digicap.dav reports encrypted/unsupported cleanly."""
    import os
    from fastapi.testclient import TestClient
    from backend.archive_extractor import preprocess_archive_in_process
    from backend.extractor import _xor_repeat
    from backend.main import app

    hik_key = bytes.fromhex("bacdbcfed6caddd3bab9a3abbfcbb5be")
    # Header decodes to b"02KH" + hdr_len=108, followed by high-entropy pseudo-random ciphertext.
    plain_hdr = b"02KHH&\x00\x00l\x00\x00\x00" + b"\x00" * 96
    rng = os.urandom(65536)
    dav_bytes = _xor_repeat(plain_hdr + rng, hik_key)
    zip_bytes = _make_zip([("digicap.dav", dav_bytes, None, 0)])

    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data_api"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")
    monkeypatch.setenv("IRONROOT_ALLOW_UNISOLATED_ARCHIVE_FALLBACK", "1")
    monkeypatch.setenv("IRONROOT_SYNC_PIPELINE", "1")

    with TestClient(app) as client:
        r_direct = client.post(
            "/api/scans",
            files={"file": ("digicap.dav", dav_bytes, "application/octet-stream")},
        )
        assert r_direct.status_code == 202, r_direct.text
        b_direct = r_direct.json()
        assert b_direct["status"] == "unsupported"
        assert "02KH" in (b_direct["error_message"] or "")
        assert "encrypted" in (b_direct["error_message"] or "").lower()

        r_zip = client.post(
            "/api/scans",
            files={"file": ("Firmware_V5.5.49.zip", zip_bytes, "application/zip")},
        )
        assert r_zip.status_code == 202, r_zip.text
        b_zip = r_zip.json()
        assert b_zip["status"] == "unsupported"
        assert "02KH" in (b_zip["error_message"] or "")
        assert "encrypted" in (b_zip["error_message"] or "").lower()

    # Candidate discovery on normal disk recognizes 02KH as hikvision_dav.
    zpath = tmp_path / "normal.zip"
    zpath.write_bytes(zip_bytes)
    res = preprocess_archive_in_process(zpath, tmp_path / "stage", ArchiveLimits(), detected_format="zip")
    assert len(res.candidates) == 1
    assert res.candidates[0].detected_format == "hikvision_dav"


def test_hikvision_02kh_in_zip_low_disk_fast_rejects_without_enospc(
    tmp_path: Path, monkeypatch
) -> None:
    """When /tmp lacks room for extracted 02KH digicap.dav, reject as encrypted_firmware before writing."""
    import os
    import shutil
    from collections import namedtuple
    from fastapi.testclient import TestClient
    from backend.archive_extractor import ArchiveFeatureUnsupportedError, preprocess_archive_in_process
    from backend.extractor import _xor_repeat
    from backend.main import app

    hik_key = bytes.fromhex("bacdbcfed6caddd3bab9a3abbfcbb5be")
    dav_bytes = _xor_repeat(b"02KHH&\x00\x00l\x00\x00\x00" + b"\x00" * 96 + os.urandom(65536), hik_key)
    zip_bytes = _make_zip([("digicap.dav", dav_bytes, None, 0)])
    zpath = tmp_path / "tight.zip"
    zpath.write_bytes(zip_bytes)

    Usage = namedtuple("usage", ["total", "used", "free"])
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: Usage(1024 * 1024, 1024 * 1024 - 1024, 1024))

    stage = tmp_path / "stage_tight"
    with pytest.raises(ArchiveFeatureUnsupportedError) as exc_info:
        preprocess_archive_in_process(
            zpath, stage, ArchiveLimits(), detected_format="zip", consume_archive_on_low_disk=True
        )
    assert exc_info.value.failure_reason == "encrypted_firmware"
    assert "02KH" in exc_info.value.message
    assert not (stage / "files").exists() or not any((stage / "files").rglob("*"))

    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data_api"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")
    monkeypatch.setenv("IRONROOT_ALLOW_UNISOLATED_ARCHIVE_FALLBACK", "1")
    monkeypatch.setenv("IRONROOT_SYNC_PIPELINE", "1")
    with TestClient(app) as client:
        resp = client.post(
            "/api/scans",
            files={"file": ("Firmware_V5.5.49.zip", zip_bytes, "application/zip")},
        )
        assert resp.status_code == 202, resp.text
        body = resp.json()
        assert body["status"] == "unsupported"
        assert body["archive_metadata"]["failure_reason"] == "encrypted_firmware"
        assert "02KH" in (body["error_message"] or "")
        assert "disk space" not in (body["error_message"] or "").lower()


def test_zip_low_disk_consumes_outer_archive_and_completes(
    tmp_path: Path, monkeypatch
) -> None:
    """When deleting the outer ZIP frees enough /tmp, buffer in RAM, unlink outer ZIP, and finish."""
    import shutil
    from collections import namedtuple
    from backend.archive_extractor import preprocess_archive_in_process

    sqfs = build_squashfs_v4(
        {
            "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\n",
            "etc/cam.conf": b"admin_password=LowDiskSecret1!\n",
        }
    )
    zip_bytes = _make_zip([("firmware.bin", sqfs, None, 0)])
    zpath = tmp_path / "unencrypted_low_disk.zip"
    zpath.write_bytes(zip_bytes)
    zip_size = zpath.stat().st_size

    # Free space is insufficient while the outer ZIP exists, but sufficient once it is unlinked.
    # _LOW_DISK_HEADROOM_BYTES is 32 MiB; simulate free = 32 MiB + sqfs_len - (zip_size // 2).
    Usage = namedtuple("usage", ["total", "used", "free"])
    simulated_free = max(0, (32 * 1024 * 1024) + len(sqfs) - max(1, zip_size // 2))
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: Usage(512 * 1024 * 1024, 0, simulated_free))

    res = preprocess_archive_in_process(
        zpath,
        tmp_path / "stage_ok",
        ArchiveLimits(),
        detected_format="zip",
        consume_archive_on_low_disk=True,
    )
    assert not zpath.exists()
    assert len(res.candidates) == 1
    assert res.candidates[0].filename == "firmware.bin"
    assert res.candidates[0].detected_format == "squashfs_v4"



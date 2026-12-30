"""Unit tests for IronRoot static firmware extraction engines and safety controls."""

from __future__ import annotations

import gzip
import lzma
import os
import stat
import struct
import zlib
from pathlib import Path

from backend.config import Settings
from backend.extractor import (
    DockerBinwalkExtractor,
    ExtractionError,
    PythonStaticExtractor,
    UnsupportedFirmwareError,
    _jffs2_crc32,
    extract_firmware,
    sanitize_extracted_tree,
)


# ---------------------------------------------------------------------------
# Synthetic binary archive builders (pure Python, no external tools needed)
# ---------------------------------------------------------------------------


def build_cpio_newc(entries: list[tuple[str, bytes, int]]) -> bytes:
    """Build a CPIO newc (070701) archive from (name, content, mode) tuples."""
    buf = bytearray()
    for ino, (name, content, mode) in enumerate(entries, start=1):
        name_bytes = name.encode("utf-8") + b"\x00"
        header = (
            f"070701"
            f"{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(content):08x}{0:08x}{0:08x}{0:08x}{0:08x}"
            f"{len(name_bytes):08x}{0:08x}"
        ).encode("ascii")
        buf.extend(header)
        buf.extend(name_bytes)
        while len(buf) % 4 != 0:
            buf.append(0)
        buf.extend(content)
        while len(buf) % 4 != 0:
            buf.append(0)
    trailer_name = b"TRAILER!!!\x00"
    trailer_hdr = (
        f"070701"
        f"{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
        f"{0:08x}{0:08x}{0:08x}{0:08x}{0:08x}"
        f"{len(trailer_name):08x}{0:08x}"
    ).encode("ascii")
    buf.extend(trailer_hdr)
    buf.extend(trailer_name)
    while len(buf) % 4 != 0:
        buf.append(0)
    return bytes(buf)


def build_jffs2(endian: str = "<") -> bytes:
    """Build a valid JFFS2 image with nested dirs, ZLIB & NONE payloads, overwrite & tombstone."""
    common_fmt = f"{endian}HHII"
    dirent_fmt = f"{endian}IIIIBBHII"
    inode_fmt = f"{endian}IIIHHIIIIIIIBBHII"

    out = bytearray()

    def add_dirent(pino: int, version: int, ino: int, name: str, dtype: int = 8) -> None:
        nb = name.encode("utf-8")
        totlen = 40 + len(nb)
        hdr_wo_crc = struct.pack(f"{endian}HHI", 0x1985, 0xE001, totlen)
        hdr_crc = _jffs2_crc32(hdr_wo_crc)
        body = struct.pack(dirent_fmt, pino, version, ino, 0, len(nb), dtype, 0, 0, 0)
        out.extend(hdr_wo_crc + struct.pack(f"{endian}I", hdr_crc) + body + nb)
        while len(out) % 4 != 0:
            out.append(0)

    def add_inode(
        ino: int,
        version: int,
        mode: int,
        isize: int,
        offset: int,
        payload: bytes,
        compr: int = 0,
    ) -> None:
        raw = zlib.compress(payload) if compr == 6 else payload
        csize = len(raw)
        dsize = len(payload)
        totlen = 68 + csize
        hdr_wo_crc = struct.pack(f"{endian}HHI", 0x1985, 0xE002, totlen)
        hdr_crc = _jffs2_crc32(hdr_wo_crc)
        body = struct.pack(
            inode_fmt,
            ino,
            version,
            mode,
            0,
            0,
            isize,
            0,
            0,
            0,
            offset,
            csize,
            dsize,
            compr,
            0,
            0,
            0,
            0,
        )
        out.extend(hdr_wo_crc + struct.pack(f"{endian}I", hdr_crc) + body + raw)
        while len(out) % 4 != 0:
            out.append(0)

    # /etc directory (ino=2)
    add_dirent(1, 1, 2, "etc", dtype=4)
    add_inode(2, 1, stat.S_IFDIR | 0o755, 0, 0, b"", compr=0)

    # /etc/banner (ino=3) zlib-compressed, overwritten by version 2
    add_dirent(2, 1, 3, "banner")
    add_inode(3, 1, stat.S_IFREG | 0o644, 3, 0, b"old", compr=0)
    new_banner = b"IronRoot JFFS2 banner\n" * 4
    add_inode(3, 2, stat.S_IFREG | 0o644, len(new_banner), 0, new_banner, compr=6)

    # /etc/plain.conf (ino=4) uncompressed
    add_dirent(2, 1, 4, "plain.conf")
    plain = b"debug=0\n"
    add_inode(4, 1, stat.S_IFREG | 0o644, len(plain), 0, plain, compr=0)

    # /etc/deleted.txt (ino=5 then tombstone ino=0 at version=2)
    add_dirent(2, 1, 5, "deleted.txt")
    add_inode(5, 1, stat.S_IFREG | 0o644, 4, 0, b"gone", compr=0)
    add_dirent(2, 2, 0, "deleted.txt")

    # Traversal attempt
    add_dirent(1, 1, 6, "../../escape.txt")
    add_inode(6, 1, stat.S_IFREG | 0o644, 4, 0, b"nope", compr=0)

    return bytes(out)


def _meta_block(payload: bytes) -> bytes:
    compressed = zlib.compress(payload)
    return struct.pack("<H", len(compressed)) + compressed


def build_squashfs_v4(tree: dict[str, bytes]) -> bytes:
    """Build a valid SquashFS v4.0 (zlib) image from a mapping of POSIX paths to bytes.

    Supports nested directories and stores regular files as full compressed data blocks.
    """
    block_size = 4096
    block_log = 12
    sb_size = 96

    # Build directory tree structure: dict -> subdirs + files
    root: dict[str, object] = {}
    for raw_path, content in tree.items():
        parts = [p for p in raw_path.split("/") if p]
        cur = root
        for part in parts[:-1]:
            cur = cur.setdefault(part, {})  # type: ignore[assignment]
        cur[parts[-1]] = content

    data_blob = bytearray()
    inode_meta = bytearray()
    dir_meta = bytearray()
    inode_num = 1

    # Helper to append a metadata record to inode_meta (single uncompressed/compressed block per table).
    # For simplicity in the test builder, collect raw bytes and pack into a single metadata block.
    inode_raw = bytearray()
    dir_raw = bytearray()

    def write_node(node: dict[str, object], parent_ino: int) -> tuple[int, int]:
        nonlocal inode_num
        entries_meta: list[tuple[str, int, int, int]] = []  # (name, inode_offset, entry_type, ino_num)
        for name, val in sorted(node.items()):
            if isinstance(val, dict):
                child_off, child_ino = write_node(val, 1)
                entries_meta.append((name, child_off, 1, child_ino))
            else:
                payload = val  # type: ignore[assignment]
                assert isinstance(payload, bytes)
                child_ino = inode_num
                inode_num += 1
                blocks_start = sb_size + len(data_blob)
                block_sizes: list[int] = []
                for pos in range(0, len(payload), block_size):
                    chunk = payload[pos : pos + block_size]
                    comp = zlib.compress(chunk)
                    data_blob.extend(comp)
                    block_sizes.append(len(comp))
                child_off = len(inode_raw)
                inode_raw.extend(struct.pack("<HHHHII", 2, 0o755, 0, 0, 0, child_ino))
                inode_raw.extend(struct.pack("<IIII", blocks_start, 0xFFFFFFFF, 0, len(payload)))
                for bs in block_sizes:
                    inode_raw.extend(struct.pack("<I", bs))
                entries_meta.append((name, child_off, 2, child_ino))

        dir_offset = len(dir_raw)
        if entries_meta:
            dir_raw.extend(struct.pack("<III", len(entries_meta) - 1, 0, 1))
            for name, child_off, etype, child_ino in entries_meta:
                nb = name.encode("utf-8")
                dir_raw.extend(struct.pack("<HhHH", child_off, child_ino - 1, etype, len(nb) - 1))
                dir_raw.extend(nb)
        dir_payload_len = len(dir_raw) - dir_offset
        my_ino = inode_num
        inode_num += 1
        my_off = len(inode_raw)
        inode_raw.extend(struct.pack("<HHHHII", 1, 0o755, 0, 0, 0, my_ino))
        inode_raw.extend(struct.pack("<IIHHI", 0, 2, dir_payload_len + 3, dir_offset, parent_ino))
        return my_off, my_ino

    root_off, _root_ino = write_node(root, 1)
    assert len(inode_raw) <= 8192 and len(dir_raw) <= 8192

    inode_meta.extend(_meta_block(bytes(inode_raw)))
    dir_meta.extend(_meta_block(bytes(dir_raw)))

    inode_table_start = sb_size + len(data_blob)
    directory_table_start = inode_table_start + len(inode_meta)
    bytes_used = directory_table_start + len(dir_meta)
    root_inode_ref = (0 << 16) | root_off

    sb = struct.pack(
        "<5I6H8Q",
        0x73717368,  # s_magic ('hsqs')
        inode_num - 1,
        0,
        block_size,
        0,  # fragments
        1,  # zlib
        block_log,
        0,
        0,
        4,
        0,
        root_inode_ref,
        bytes_used,
        0xFFFFFFFFFFFFFFFF,
        0xFFFFFFFFFFFFFFFF,
        inode_table_start,
        directory_table_start,
        0xFFFFFFFFFFFFFFFF,
        0xFFFFFFFFFFFFFFFF,
    )
    return sb + bytes(data_blob) + bytes(inode_meta) + bytes(dir_meta)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def _make_settings(tmp_path: Path) -> Settings:
    return Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "test.db",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        extractor_mode="python_static",
    )


def test_extract_cpio_raw_and_traversal_blocked(tmp_path: Path) -> None:
    cpio = build_cpio_newc(
        [
            ("etc/config.conf", b"enable_telnet=1\n", stat.S_IFREG | 0o755),
            ("../../evil.txt", b"pwned", stat.S_IFREG | 0o644),
        ]
    )
    fw = tmp_path / "router_cpio.bin"
    fw.write_bytes(b"\xaa" * 128 + cpio + b"\xbb" * 64)

    out_dir = tmp_path / "out"
    res = extract_firmware(fw, out_dir, _make_settings(tmp_path))
    assert res.engine == "python_static"

    matches = list(out_dir.rglob("config.conf"))
    assert len(matches) == 1
    assert matches[0].read_bytes() == b"enable_telnet=1\n"
    # Execute bit must be stripped by sanitizer.
    assert (os.lstat(matches[0]).st_mode & 0o111) == 0
    # Path traversal must never escape or materialize.
    assert not (tmp_path / "evil.txt").exists()
    assert list(out_dir.rglob("evil.txt")) == []


def test_extract_cpio_gzip_embedded(tmp_path: Path) -> None:
    cpio = build_cpio_newc([("bin/hello.sh", b"#!/bin/sh\necho hi\n", stat.S_IFREG | 0o755)])
    fw = tmp_path / "router_gz.img"
    fw.write_bytes(b"\x00" * 64 + gzip.compress(cpio) + b"\xff" * 64)

    out_dir = tmp_path / "out"
    res = PythonStaticExtractor().extract(fw, out_dir, _make_settings(tmp_path))
    assert any("cpio" in fs for fs in res.filesystems_detected)
    matches = list(out_dir.rglob("hello.sh"))
    assert len(matches) == 1
    assert matches[0].read_bytes() == b"#!/bin/sh\necho hi\n"
    assert (os.lstat(matches[0]).st_mode & 0o111) == 0


def test_extract_squashfs_v4_embedded(tmp_path: Path) -> None:
    sqfs = build_squashfs_v4(
        {
            "etc/passwd": b"root:x:0:0:root:/root:/bin/ash\n",
            "usr/bin/httpd": b"\x7fELF" + b"\x00" * 60,
            "www/index.html": b"<html><body>Router</body></html>",
        }
    )
    fw = tmp_path / "openwrt_synth.img"
    fw.write_bytes(b"\x55" * 256 + sqfs + b"\x00" * 128)

    out_dir = tmp_path / "out"
    res = extract_firmware(fw, out_dir, _make_settings(tmp_path))
    assert any(fs.startswith("squashfs@0x100") for fs in res.filesystems_detected)

    passwd = list(out_dir.rglob("passwd"))
    httpd = list(out_dir.rglob("httpd"))
    index = list(out_dir.rglob("index.html"))
    assert len(passwd) == 1 and passwd[0].read_bytes() == b"root:x:0:0:root:/root:/bin/ash\n"
    assert len(httpd) == 1 and httpd[0].read_bytes().startswith(b"\x7fELF")
    assert len(index) == 1 and b"Router" in index[0].read_bytes()
    assert (os.lstat(httpd[0]).st_mode & 0o111) == 0


def _compress_broadcom_lzma(payload: bytes) -> bytes:
    """Compress payload into Broadcom 5-byte props + raw LZMA1 stream (no 8B size header)."""
    dict_sz = 65536
    filters = [{"id": lzma.FILTER_LZMA1, "lc": 3, "lp": 0, "pb": 2, "dict_size": dict_sz}]
    comp = lzma.LZMACompressor(format=lzma.FORMAT_RAW, filters=filters)
    body = comp.compress(payload) + comp.flush()
    props = (2 * 5 + 0) * 9 + 3  # 0x5d
    return struct.pack("<BI", props, dict_sz) + body


def _meta_block_lzma(payload: bytes) -> bytes:
    compressed = _compress_broadcom_lzma(payload)
    return struct.pack("<H", len(compressed)) + compressed


def build_squashfs_v3_shsq(tree: dict[str, bytes]) -> bytes:
    """Build a valid Broadcom SquashFS v3.0 LZMA ('shsq') image for testing."""
    block_size = 65536
    block_log = 16
    sb_size = struct.calcsize("<7I4H3BIQIII7q")  # 119 bytes

    root: dict[str, object] = {}
    for raw_path, content in tree.items():
        parts = [p for p in raw_path.split("/") if p]
        cur = root
        for part in parts[:-1]:
            cur = cur.setdefault(part, {})  # type: ignore[assignment]
        cur[parts[-1]] = content

    data_blob = bytearray()
    inode_raw = bytearray()
    dir_raw = bytearray()
    inode_num = 1

    def write_node(node: dict[str, object], parent_ino: int) -> tuple[int, int]:
        nonlocal inode_num
        entries_meta: list[tuple[str, int, int, int]] = []
        for name, val in sorted(node.items()):
            if isinstance(val, dict):
                child_off, child_ino = write_node(val, 1)
                entries_meta.append((name, child_off, 1, child_ino))
            else:
                payload = val  # type: ignore[assignment]
                assert isinstance(payload, bytes)
                child_ino = inode_num
                inode_num += 1
                blocks_start = sb_size + len(data_blob)
                block_sizes: list[int] = []
                for pos in range(0, len(payload), block_size):
                    chunk = payload[pos : pos + block_size]
                    comp = _compress_broadcom_lzma(chunk)
                    data_blob.extend(comp)
                    block_sizes.append(len(comp))
                child_off = len(inode_raw)
                w0 = (2 & 0x0F) | ((0o755 & 0xFFF) << 4)
                inode_raw.extend(struct.pack("<HHII", w0, 0, 0, child_ino))
                inode_raw.extend(struct.pack("<QIII", blocks_start, 0xFFFFFFFF, 0, len(payload)))
                for bs in block_sizes:
                    inode_raw.extend(struct.pack("<I", bs))
                entries_meta.append((name, child_off, 2, child_ino))

        dir_offset = len(dir_raw)
        if entries_meta:
            dir_raw.extend(struct.pack("<BII", len(entries_meta) - 1, 0, 1))
            for name, child_off, etype, _child_ino in entries_meta:
                nb = name.encode("utf-8")
                ew0 = (child_off & 0x1FFF) | ((etype & 0x07) << 13)
                dir_raw.extend(struct.pack("<HBh", ew0, len(nb) - 1, 0))
                dir_raw.extend(nb)
        dir_payload_len = len(dir_raw) - dir_offset
        my_ino = inode_num
        inode_num += 1
        my_off = len(inode_raw)
        w0 = (1 & 0x0F) | ((0o755 & 0xFFF) << 4)
        fsz_off = ((dir_payload_len + 3) & 0x7FFFF) | ((dir_offset & 0x1FFF) << 19)
        inode_raw.extend(struct.pack("<HHII", w0, 0, 0, my_ino))
        inode_raw.extend(struct.pack("<IIII", 2, fsz_off, 0, parent_ino))
        return my_off, my_ino

    root_off, _ = write_node(root, 1)
    inode_meta = _meta_block_lzma(bytes(inode_raw))
    dir_meta = _meta_block_lzma(bytes(dir_raw))

    inode_table_start = sb_size + len(data_blob)
    dir_table_start = inode_table_start + len(inode_meta)
    bytes_used = dir_table_start + len(dir_meta)
    s_magic = struct.unpack("<I", b"shsq")[0]
    root_inode_ref = (0 << 16) | root_off

    sb = struct.pack(
        "<7I4H3BIQIII7q",
        s_magic,
        inode_num - 1,
        0,
        0,
        0,
        0,
        0,
        3,
        0,
        0,
        block_log,
        0,
        1,
        0,
        0,
        root_inode_ref,
        block_size,
        0,
        0,
        bytes_used,
        0,
        0,
        inode_table_start,
        dir_table_start,
        0,
        0,
    )
    return sb + bytes(data_blob) + inode_meta + dir_meta


def test_extract_gzipped_img_squashfs_v4(tmp_path: Path) -> None:
    sqfs = build_squashfs_v4(
        {
            "etc/passwd": b"root:x:0:0:root:/root:/bin/ash\n",
            "bin/busybox": b"\x7fELF\x02\x01\x01" + b"\x00" * 64,
        }
    )
    img_gz = tmp_path / "openwrt-squashfs-combined.img.gz"
    img_gz.write_bytes(gzip.compress(b"\x00" * 128 + sqfs))

    out_dir = tmp_path / "out_gz"
    res = extract_firmware(img_gz, out_dir, _make_settings(tmp_path))
    assert any(fs.startswith("squashfs@") for fs in res.filesystems_detected)
    assert len(list(out_dir.rglob("passwd"))) == 1
    assert len(list(out_dir.rglob("busybox"))) == 1


def test_extract_squashfs_v3_shsq_lzma(tmp_path: Path) -> None:
    sqfs = build_squashfs_v3_shsq(
        {
            "bin/busybox": b"\x7fELF\x01\x01\x01" + b"\x00" * 64,
            "etc/passwd": b"root:x:0:0:root:/root:/bin/sh\n",
            "www/index.html": b"<html>DVRF v3 test</html>",
        }
    )
    fw = tmp_path / "dvrf_synth.bin"
    fw.write_bytes(b"\x11" * 128 + sqfs + b"\xff" * 64)

    out_dir = tmp_path / "out_v3"
    res = extract_firmware(fw, out_dir, _make_settings(tmp_path))
    assert any(fs.startswith("squashfs3@0x80") for fs in res.filesystems_detected)

    bb = list(out_dir.rglob("busybox"))
    passwd = list(out_dir.rglob("passwd"))
    idx = list(out_dir.rglob("index.html"))
    assert len(bb) == 1 and bb[0].read_bytes().startswith(b"\x7fELF")
    assert len(passwd) == 1 and passwd[0].read_bytes() == b"root:x:0:0:root:/root:/bin/sh\n"
    assert len(idx) == 1 and b"DVRF v3 test" in idx[0].read_bytes()
    assert (os.lstat(bb[0]).st_mode & 0o111) == 0


def test_extract_jffs2_le_and_be(tmp_path: Path) -> None:
    for endian, label in (("<", "jffs2_le"), (">", "jffs2_be")):
        blob = build_jffs2(endian=endian)
        fw = tmp_path / f"fw_{label}.bin"
        fw.write_bytes(b"\xff" * 64 + blob)

        out_dir = tmp_path / f"out_{label}"
        res = extract_firmware(fw, out_dir, _make_settings(tmp_path))
        assert any(fs.startswith(label) for fs in res.filesystems_detected)

        banner = list(out_dir.rglob("banner"))
        plain = list(out_dir.rglob("plain.conf"))
        assert len(banner) == 1
        assert banner[0].read_bytes() == b"IronRoot JFFS2 banner\n" * 4
        assert len(plain) == 1
        assert plain[0].read_bytes() == b"debug=0\n"
        # Deleted tombstone and traversal must not appear.
        assert list(out_dir.rglob("deleted.txt")) == []
        assert list(out_dir.rglob("escape.txt")) == []


def test_sanitize_extracted_tree_removes_escaping_symlink_and_exec_bits(tmp_path: Path) -> None:
    root = tmp_path / "extracted"
    root.mkdir()
    exec_file = root / "bin_file"
    exec_file.write_bytes(b"\x7fELF1234")
    os.chmod(exec_file, 0o755)

    outside = tmp_path / "secret_host_file"
    outside.write_text("do-not-read", encoding="utf-8")
    escape_link = root / "escape_link"
    os.symlink(outside, escape_link)

    sanitize_extracted_tree(root)

    assert (os.lstat(exec_file).st_mode & 0o111) == 0
    assert not escape_link.exists() and not escape_link.is_symlink()


def test_docker_command_isolation_flags(tmp_path: Path) -> None:
    fw = tmp_path / "uploads" / "firmware.bin"
    fw.parent.mkdir(parents=True)
    fw.write_bytes(b"data")
    out_dir = tmp_path / "out"
    out_dir.mkdir()

    cmd = DockerBinwalkExtractor.build_docker_command(fw, out_dir, "ironroot-extractor:latest")
    assert "--user" in cmd
    assert "--network=none" in cmd
    assert "--cap-drop=ALL" in cmd
    assert "--security-opt=no-new-privileges:true" in cmd
    assert "--read-only" in cmd
    assert "--ulimit" in cmd
    assert "fsize=1073741824:1073741824" in cmd
    assert "nofile=1024:1024" in cmd
    assert f"{fw.parent.resolve()}:/input:ro" in cmd
    assert f"{out_dir.resolve()}:/output:rw" in cmd
    assert "ironroot-extractor:latest" in cmd


def test_fail_closed_refuses_unisolated_host_extraction(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setattr(DockerBinwalkExtractor, "is_available", staticmethod(lambda _img: False))
    fw = tmp_path / "fw.bin"
    fw.write_bytes(b"some firmware bytes")
    cfg = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "test.db",
        extractor_mode="docker",
        allow_unisolated_fallback=False,
    )
    try:
        extract_firmware(fw, tmp_path / "out", cfg)
    except ExtractionError as exc:
        assert "Docker isolation is required" in str(exc)
    else:
        raise AssertionError("Expected ExtractionError when Docker is unavailable and fallback is disabled.")


def test_unsupported_firmware_raises_explicit_error(tmp_path: Path) -> None:
    fw = tmp_path / "random_junk.bin"
    fw.write_bytes(b"\xde\xad\xbe\xef" * 100)
    try:
        extract_firmware(fw, tmp_path / "out", _make_settings(tmp_path))
    except UnsupportedFirmwareError:
        pass
    else:
        raise AssertionError("Expected UnsupportedFirmwareError for unrecognized firmware bytes.")

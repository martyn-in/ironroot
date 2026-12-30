"""Isolated static firmware extraction module.

Engine priority (when mode == 'auto'):
  1. DockerBinwalkExtractor  (hardened container, no network, no privileges, ro input)
  2. LocalBinwalkExtractor   (local binwalk CLI when Docker image is unavailable)
  3. PythonStaticExtractor   (pure-Python fallback: SquashFS v4, JFFS2 LE/BE, CPIO)

Safety invariant: extracted firmware files are never executed, booted, or imported.
"""

from __future__ import annotations

import bz2
import errno
import gzip
import io
import lzma
import math
import mmap
import os
import shutil
import stat
import struct
import subprocess
import tarfile
import zipfile
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

try:
    from compression import zstd as _zstd  # Python 3.14+ stdlib
except ImportError:
    _zstd = None  # type: ignore[assignment]

try:
    import zstandard as _zstandard  # Optional fallback on Python <= 3.13
except ImportError:
    _zstandard = None  # type: ignore[assignment]

try:
    from Cryptodome.Cipher import AES as _AES
except ImportError:
    try:
        from Crypto.Cipher import AES as _AES  # type: ignore[no-redef]
    except ImportError:
        _AES = None

from backend.config import Settings

_MAX_RECURSION_DEPTH = 2
_MAX_DECOMPRESSED_STREAM_BYTES = 512 * 1024 * 1024
_MAX_FILES_PER_ARCHIVE = 50_000


class ExtractionError(RuntimeError):
    """Raised when firmware extraction fails or violates safety constraints."""


class UnsupportedFirmwareError(ExtractionError):
    """Raised when a firmware image contains no supported filesystem or archive."""


@dataclass
class ExtractionResult:
    engine: str
    extracted_dir: Path
    isolation_mode: str = "docker_isolated"
    filesystems_detected: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class SafeWriteBudget:
    """Enforces cumulative byte and file-count limits to mitigate extraction bombs."""

    def __init__(self, max_bytes: int, max_files: int) -> None:
        self.max_bytes = max_bytes
        self.max_files = min(max_files, _MAX_FILES_PER_ARCHIVE)
        self.total_bytes = 0
        self.total_files = 0

    def reserve_file(self, byte_count: int) -> None:
        if byte_count < 0:
            raise ExtractionError("Negative file size encountered during extraction.")
        if self.total_files + 1 > self.max_files:
            raise ExtractionError(
                f"Extraction exceeded maximum file count limit ({self.max_files})."
            )
        if self.total_bytes + byte_count > self.max_bytes:
            raise ExtractionError(
                f"Extraction exceeded maximum extracted size limit ({self.max_bytes} bytes)."
            )
        self.total_files += 1
        self.total_bytes += byte_count

    def reserve_bytes(self, byte_count: int) -> None:
        if byte_count < 0:
            raise ExtractionError("Negative byte reservation encountered.")
        if self.total_bytes + byte_count > self.max_bytes:
            raise ExtractionError(
                f"Extraction exceeded maximum extracted size limit ({self.max_bytes} bytes)."
            )
        self.total_bytes += byte_count

    def remaining_bytes(self) -> int:
        return max(0, self.max_bytes - self.total_bytes)


def safe_join_within(root: Path, rel_path: str) -> Optional[Path]:
    """Resolve rel_path strictly within root; return None on traversal or invalid names."""
    if not rel_path or "\x00" in rel_path:
        return None
    normalized = rel_path.replace("\\", "/").lstrip("/")
    if not normalized:
        return None
    parts: list[str] = []
    for part in normalized.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            return None
        parts.append(part)
    if not parts:
        return None
    root_resolved = root.resolve()
    candidate = root_resolved.joinpath(*parts)
    try:
        resolved = candidate.resolve()
    except OSError:
        return None
    if not resolved.is_relative_to(root_resolved) or resolved == root_resolved:
        return None
    return resolved


def _safe_write_file(
    dest_root: Path,
    rel_path: str,
    payload: bytes,
    budget: SafeWriteBudget,
) -> bool:
    target = safe_join_within(dest_root, rel_path)
    if target is None:
        return False
    root_resolved = dest_root.resolve()
    rel_parts = target.relative_to(root_resolved).parts

    # In-flight safety: ensure no intermediate directory inside dest_root is a symlink.
    cur = root_resolved
    for part in rel_parts[:-1]:
        cur = cur / part
        if cur.is_symlink():
            return False
        if not cur.exists():
            cur.mkdir(mode=0o755, exist_ok=True)
        elif not cur.is_dir():
            return False

    if target.is_symlink():
        return False

    budget.reserve_file(len(payload))
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(target), flags, 0o644)
    except OSError:
        return False
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
    except OSError as exc:
        target.unlink(missing_ok=True)
        if exc.errno == errno.ENOSPC:
            raise
        return False
    except Exception:
        target.unlink(missing_ok=True)
        return False
    try:
        os.chmod(target, 0o644)
    except OSError:
        pass
    return True


def sanitize_extracted_tree(root: Path) -> None:
    """Harden extracted directory tree: strip execute bits, drop special files and escaping symlinks."""
    if not root.exists():
        return
    root_resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
        dp = Path(dirpath)
        for name in filenames + dirnames:
            full = dp / name
            try:
                st = os.lstat(full)
            except OSError:
                continue
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                try:
                    resolved = full.resolve(strict=False)
                except OSError:
                    full.unlink(missing_ok=True)
                    continue
                if not resolved.is_relative_to(root_resolved):
                    full.unlink(missing_ok=True)
            elif stat.S_ISFIFO(mode) or stat.S_ISSOCK(mode) or stat.S_ISBLK(mode) or stat.S_ISCHR(mode):
                full.unlink(missing_ok=True)
            elif stat.S_ISREG(mode):
                try:
                    os.chmod(full, 0o644)
                except OSError:
                    pass
            elif stat.S_ISDIR(mode):
                try:
                    os.chmod(full, 0o755)
                except OSError:
                    pass


def _count_regular_files(root: Path) -> int:
    count = 0
    for dirpath, _dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        for name in filenames:
            try:
                st = os.lstat(dp / name)
            except OSError:
                continue
            if stat.S_ISREG(st.st_mode):
                count += 1
    return count


# ---------------------------------------------------------------------------
# Engine 1: Hardened Docker Binwalk Extractor
# ---------------------------------------------------------------------------


def _docker_non_root_user_arg() -> str:
    """Return a non-root UID:GID matching the host owner on Linux bind mounts."""
    if hasattr(os, "getuid") and hasattr(os, "getgid"):
        uid = os.getuid()
        gid = os.getgid()
        if uid != 0:
            return f"{uid}:{gid}"
    return "10001:10001"


class DockerBinwalkExtractor:
    """Runs Binwalk + filesystem extractors inside a locked-down Docker container."""

    name = "docker_binwalk"

    @staticmethod
    def build_docker_command(
        firmware_path: Path,
        output_dir: Path,
        docker_image: str,
    ) -> list[str]:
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
            "fsize=1073741824:1073741824",
            "--ulimit",
            "nofile=1024:1024",
            "-v",
            f"{firmware_path.parent.resolve()}:/input:ro",
            "-v",
            f"{output_dir.resolve()}:/output:rw",
            docker_image,
            f"/input/{firmware_path.name}",
            "/output",
        ]

    @staticmethod
    def is_available(docker_image: str) -> bool:
        if shutil.which("docker") is None:
            return False
        try:
            info = subprocess.run(
                ["docker", "info"],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            if info.returncode != 0:
                return False
            img = subprocess.run(
                ["docker", "image", "inspect", docker_image],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=10,
                check=False,
            )
            return img.returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False

    def extract(
        self,
        firmware_path: Path,
        output_dir: Path,
        settings: Settings,
    ) -> ExtractionResult:
        if not self.is_available(settings.docker_image):
            raise ExtractionError(
                f"Docker runtime or image '{settings.docker_image}' is not available."
            )
        output_dir.mkdir(parents=True, exist_ok=True)
        cmd = self.build_docker_command(firmware_path, output_dir, settings.docker_image)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=settings.extraction_timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ExtractionError(
                f"Docker extraction timed out after {settings.extraction_timeout_seconds}s."
            ) from exc
        if proc.returncode != 0:
            raise ExtractionError(
                f"Docker extraction failed (exit {proc.returncode}): {proc.stderr.strip()[:500]}"
            )
        sanitize_extracted_tree(output_dir)
        return ExtractionResult(
            engine=self.name,
            extracted_dir=output_dir,
            isolation_mode="docker_isolated",
            filesystems_detected=["docker_binwalk"],
            warnings=[],
        )


# ---------------------------------------------------------------------------
# Engine 2: Local Binwalk Extractor (secondary fallback)
# ---------------------------------------------------------------------------


class LocalBinwalkExtractor:
    """Runs local binwalk CLI when Docker isolation is unavailable."""

    name = "local_binwalk"

    @staticmethod
    def is_available() -> bool:
        return shutil.which("binwalk") is not None

    def extract(
        self,
        firmware_path: Path,
        output_dir: Path,
        settings: Settings,
    ) -> ExtractionResult:
        if not self.is_available():
            raise ExtractionError("Local binwalk CLI is not installed.")
        output_dir.mkdir(parents=True, exist_ok=True)
        cmd = ["binwalk", "-e", "-M", "-C", str(output_dir.resolve()), str(firmware_path.resolve())]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=settings.extraction_timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise ExtractionError(
                f"Local binwalk extraction timed out after {settings.extraction_timeout_seconds}s."
            ) from exc
        if proc.returncode != 0:
            raise ExtractionError(
                f"Local binwalk failed (exit {proc.returncode}): {proc.stderr.strip()[:500]}"
            )
        sanitize_extracted_tree(output_dir)
        return ExtractionResult(
            engine=self.name,
            extracted_dir=output_dir,
            isolation_mode="unisolated_local_binwalk",
            filesystems_detected=["local_binwalk"],
            warnings=["Extraction ran via local binwalk without Docker container isolation."],
        )


# ---------------------------------------------------------------------------
# Engine 3: Pure-Python Static Extractor (SquashFS v4, JFFS2 LE/BE, CPIO)
# ---------------------------------------------------------------------------


def _jffs2_crc32(buf: bytes) -> int:
    """JFFS2 CRC-32 (init=0, no final XOR)."""
    return (zlib.crc32(buf, 0xFFFFFFFF) ^ 0xFFFFFFFF) & 0xFFFFFFFF


def _decompress_jffs2_rtime(src: bytes, dsize: int) -> bytes:
    """Decode JFFS2 RTIME-compressed payload."""
    out = bytearray()
    positions = [0] * 256
    i = 0
    src_len = len(src)
    while len(out) < dsize and i + 1 < src_len:
        val = src[i]
        repeat = src[i + 1]
        i += 2
        out.append(val)
        backpos = positions[val]
        positions[val] = len(out)
        if repeat:
            for _ in range(repeat):
                if len(out) >= dsize or backpos >= len(out):
                    break
                out.append(out[backpos])
                backpos += 1
    return bytes(out[:dsize])


def _decompress_lzma_flexible(raw: bytes, max_len: int) -> bytes:
    """Decompress standard LZMA_ALONE (13B header) or vendor SquashFS 5B-props raw LZMA1."""
    if len(raw) < 5:
        raise lzma.LZMAError("LZMA payload too short.")

    props = raw[0]
    dict_sz = struct.unpack_from("<I", raw, 1)[0]
    valid_props = props < 225 and 4096 <= dict_sz <= 64 * 1024 * 1024

    def _try_alone() -> bytes:
        dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
        return dec.decompress(raw, max_length=max_len)

    def _try_raw5() -> bytes:
        lc = props % 9
        rem = props // 9
        lp = rem % 5
        pb = rem // 5
        dec = lzma.LZMADecompressor(
            format=lzma.FORMAT_RAW,
            filters=[{"id": lzma.FILTER_LZMA1, "lc": lc, "lp": lp, "pb": pb, "dict_size": dict_sz}],
        )
        return dec.decompress(raw[5:], max_length=max_len)

    prefer_alone = False
    if len(raw) >= 13:
        declared_size = struct.unpack_from("<Q", raw, 5)[0]
        if (0 < declared_size <= max_len) or declared_size == 0xFFFFFFFFFFFFFFFF:
            prefer_alone = True

    attempts = (_try_alone, _try_raw5) if (prefer_alone or not valid_props) else (_try_raw5, _try_alone)
    last_exc: Optional[Exception] = None
    for fn in attempts:
        try:
            out = fn()
            if out or max_len == 0:
                return out
        except (lzma.LZMAError, ValueError) as exc:
            last_exc = exc
    if last_exc is not None:
        raise last_exc
    raise lzma.LZMAError("LZMA decompression produced empty output.")


def _squashfs_decompress(data: bytes, compression_id: int, max_len: int = 1024 * 1024) -> bytes:
    if compression_id == 1:  # zlib
        return zlib.decompress(data)
    if compression_id == 2:  # lzma
        try:
            return lzma.decompress(data, format=lzma.FORMAT_ALONE)
        except lzma.LZMAError:
            try:
                return _decompress_lzma_flexible(data, max_len)
            except lzma.LZMAError:
                return lzma.decompress(data, format=lzma.FORMAT_AUTO)
    if compression_id == 3:  # lzo
        import lzallright

        return lzallright.LZOCompressor().decompress(data, output_size_hint=max_len)
    if compression_id == 4:  # xz
        try:
            return lzma.decompress(data, format=lzma.FORMAT_XZ)
        except lzma.LZMAError:
            return lzma.decompress(data, format=lzma.FORMAT_AUTO)
    if compression_id == 5:  # lz4
        import lz4.block

        return lz4.block.decompress(data, uncompressed_size=max_len)
    if compression_id == 6:  # zstd
        if _zstd is not None:
            return _zstd.decompress(data)
        if _zstandard is not None:
            dctx = _zstandard.ZstdDecompressor()
            with dctx.stream_reader(io.BytesIO(data)) as reader:
                return reader.read(max_len + 1)[:max_len]
        raise ExtractionError("Zstandard decompression support is not available in this runtime.")
    raise ExtractionError(f"Unsupported SquashFS compression id: {compression_id}")


class _SquashFSv4Reader:
    """Minimal read-only SquashFS v4.0 static extractor (little-endian 'hsqs')."""

    SUPERBLOCK_FMT = "<5I6H8Q"
    SUPERBLOCK_SIZE = struct.calcsize(SUPERBLOCK_FMT)  # 96 bytes
    NO_FRAGMENT = 0xFFFFFFFF
    INVALID_FRAG_TABLE = 0xFFFFFFFFFFFFFFFF
    METADATA_UNCOMPRESSED = 0x8000
    DATA_UNCOMPRESSED = 0x01000000

    def __init__(self, blob: bytes, budget: SafeWriteBudget) -> None:
        self.blob = blob
        self.budget = budget
        self._meta_cache: dict[int, tuple[bytes, int]] = {}
        self._frag_cache: dict[int, bytes] = {}
        self._frag_entries: list[tuple[int, int]] = []
        self._visited_inodes: set[tuple[int, int]] = set()

        if len(blob) < self.SUPERBLOCK_SIZE:
            raise ValueError("Blob too small for SquashFS superblock.")
        fields = struct.unpack_from(self.SUPERBLOCK_FMT, blob, 0)
        (
            self.s_magic,
            self.inodes,
            _mkfs_time,
            self.block_size,
            self.fragments,
            self.compression_id,
            self.block_log,
            _flags,
            _no_ids,
            self.s_major,
            self.s_minor,
            self.root_inode,
            self.bytes_used,
            _id_table_start,
            _xattr_id_table_start,
            self.inode_table_start,
            self.directory_table_start,
            self.fragment_table_start,
            _lookup_table_start,
        ) = fields

        if self.s_magic != 0x73717368 or self.s_major != 4 or self.s_minor != 0:
            raise ValueError("Invalid SquashFS v4.0 magic or version.")
        if self.compression_id not in (1, 2, 3, 4, 5, 6):
            raise ValueError(f"Unsupported SquashFS compression: {self.compression_id}")
        if not (4096 <= self.block_size <= 1048576) or (1 << self.block_log) != self.block_size:
            raise ValueError("Invalid SquashFS block_size / block_log.")
        if self.inodes == 0:
            raise ValueError("Invalid SquashFS inode count.")
        if not (96 <= self.inode_table_start < self.directory_table_start <= len(blob)):
            raise ValueError("Invalid SquashFS table offsets.")
        if self.bytes_used > len(blob):
            raise ValueError("SquashFS bytes_used exceeds available image length.")

        self._load_fragment_table()

    def _read_metadata_block(self, abs_offset: int) -> tuple[bytes, int]:
        cached = self._meta_cache.get(abs_offset)
        if cached is not None:
            return cached
        if abs_offset < 0 or abs_offset + 2 > len(self.blob):
            raise ExtractionError("SquashFS metadata offset out of bounds.")
        (header,) = struct.unpack_from("<H", self.blob, abs_offset)
        uncompressed = bool(header & self.METADATA_UNCOMPRESSED)
        on_disk_len = header & 0x7FFF
        start = abs_offset + 2
        end = start + on_disk_len
        if on_disk_len == 0 or end > len(self.blob):
            raise ExtractionError("SquashFS metadata block truncated or invalid.")
        raw = self.blob[start:end]
        if uncompressed:
            decompressed = raw
        else:
            try:
                decompressed = _squashfs_decompress(raw, self.compression_id, max_len=8192)
            except Exception as exc:
                raise ExtractionError(f"SquashFS metadata decompression failed: {exc}") from exc
        if len(decompressed) > 16384:
            raise ExtractionError("SquashFS metadata block exceeded expected size.")
        result = (decompressed, end)
        self._meta_cache[abs_offset] = result
        return result

    def _read_metadata_bytes(
        self,
        table_start: int,
        block_offset: int,
        inner_offset: int,
        length: int,
    ) -> bytes:
        data, _next_block_off, _next_inner_off = self._read_metadata_bytes_with_pos(
            table_start, block_offset, inner_offset, length
        )
        return data

    def _read_metadata_bytes_with_pos(
        self,
        table_start: int,
        block_offset: int,
        inner_offset: int,
        length: int,
    ) -> tuple[bytes, int, int]:
        out = bytearray()
        cur_abs = table_start + block_offset
        cur_inner = inner_offset
        remaining = length
        while remaining > 0:
            block_data, next_abs = self._read_metadata_block(cur_abs)
            if cur_inner < len(block_data):
                avail = len(block_data) - cur_inner
                take = min(avail, remaining)
                out.extend(block_data[cur_inner : cur_inner + take])
                remaining -= take
                cur_inner += take
                if remaining == 0:
                    return bytes(out), cur_abs - table_start, cur_inner
                cur_inner = 0
            else:
                cur_inner -= len(block_data)
            cur_abs = next_abs
        return bytes(out), cur_abs - table_start, cur_inner

    def _load_fragment_table(self) -> None:
        if self.fragments == 0 or self.fragment_table_start == self.INVALID_FRAG_TABLE:
            return
        if self.fragment_table_start + 8 > len(self.blob):
            return
        num_meta = math.ceil(self.fragments / 512)
        if self.fragment_table_start + num_meta * 8 > len(self.blob):
            return
        ptrs = struct.unpack_from(f"<{num_meta}Q", self.blob, self.fragment_table_start)
        for ptr in ptrs:
            if len(self._frag_entries) >= self.fragments:
                break
            data, _ = self._read_metadata_block(ptr)
            entry_count = min(len(data) // 16, self.fragments - len(self._frag_entries))
            for idx in range(entry_count):
                start_block, size, _unused = struct.unpack_from("<QII", data, idx * 16)
                self._frag_entries.append((start_block, size))

    def _get_fragment_block(self, frag_index: int) -> bytes:
        cached = self._frag_cache.get(frag_index)
        if cached is not None:
            return cached
        if frag_index >= len(self._frag_entries):
            raise ExtractionError(f"SquashFS fragment index {frag_index} out of range.")
        start_block, size = self._frag_entries[frag_index]
        is_uncompressed = bool(size & self.DATA_UNCOMPRESSED)
        raw_size = size & 0x00FFFFFF
        if start_block + raw_size > len(self.blob):
            raise ExtractionError("SquashFS fragment data out of bounds.")
        raw = self.blob[start_block : start_block + raw_size]
        if is_uncompressed:
            decoded = raw
        else:
            try:
                decoded = _squashfs_decompress(raw, self.compression_id, max_len=self.block_size)
            except Exception as exc:
                raise ExtractionError(f"SquashFS fragment decompression failed: {exc}") from exc
        if len(decoded) > self.block_size * 2:
            raise ExtractionError("SquashFS fragment expanded beyond safe bound.")
        self._frag_cache[frag_index] = decoded
        return decoded

    def extract_to(self, dest_root: Path) -> int:
        dest_root.mkdir(parents=True, exist_ok=True)
        root_block = (self.root_inode >> 16) & 0xFFFFFFFF
        root_inner = self.root_inode & 0xFFFF
        return self._walk_inode(root_block, root_inner, "", dest_root)

    def _walk_inode(self, block_off: int, inner_off: int, rel_path: str, dest_root: Path) -> int:
        key = (block_off, inner_off)
        if key in self._visited_inodes:
            return 0
        self._visited_inodes.add(key)

        header, next_b, next_i = self._read_metadata_bytes_with_pos(
            self.inode_table_start, block_off, inner_off, 16
        )
        inode_type, _mode, _uid, _gid, _mtime, _ino_num = struct.unpack("<HHHHII", header)

        if inode_type == 1:  # Basic directory
            body = self._read_metadata_bytes(self.inode_table_start, next_b, next_i, 16)
            start_block, _nlink, file_size, dir_offset, _parent = struct.unpack("<IIHHI", body)
            dir_len = max(0, file_size - 3)
            return self._extract_dir(start_block, dir_offset, dir_len, rel_path, dest_root)

        if inode_type == 8:  # Extended directory
            body = self._read_metadata_bytes(self.inode_table_start, next_b, next_i, 24)
            _nlink, file_size, start_block, _parent, _i_count, dir_offset, _xattr = struct.unpack(
                "<IIIIHHI", body
            )
            dir_len = max(0, file_size - 3)
            return self._extract_dir(start_block, dir_offset, dir_len, rel_path, dest_root)

        if inode_type == 2:  # Basic regular file
            body, list_b, list_i = self._read_metadata_bytes_with_pos(
                self.inode_table_start, next_b, next_i, 16
            )
            blocks_start, frag_index, frag_offset, file_size = struct.unpack("<IIII", body)
            return self._extract_file(
                rel_path,
                dest_root,
                blocks_start,
                frag_index,
                frag_offset,
                file_size,
                list_b,
                list_i,
            )

        if inode_type == 9:  # Extended regular file
            body, list_b, list_i = self._read_metadata_bytes_with_pos(
                self.inode_table_start, next_b, next_i, 40
            )
            blocks_start, file_size, _sparse, _nlink, frag_index, frag_offset, _xattr = (
                struct.unpack("<QQQIIII", body)
            )
            return self._extract_file(
                rel_path,
                dest_root,
                blocks_start,
                frag_index,
                frag_offset,
                file_size,
                list_b,
                list_i,
            )

        # Skip symlinks (3, 10), device nodes (4, 5, 11, 12), FIFOs (6, 13), sockets (7, 14).
        return 0

    def _extract_dir(
        self,
        start_block: int,
        dir_offset: int,
        dir_len: int,
        rel_path: str,
        dest_root: Path,
    ) -> int:
        if rel_path:
            dir_target = safe_join_within(dest_root, rel_path)
            if dir_target is None:
                return 0
            dir_target.mkdir(parents=True, exist_ok=True)
        if dir_len <= 0:
            return 0
        raw_dir = self._read_metadata_bytes(
            self.directory_table_start, start_block, dir_offset, dir_len
        )
        pos = 0
        extracted = 0
        while pos + 12 <= len(raw_dir):
            count_minus_1, entry_start_block, _ino_base = struct.unpack_from("<III", raw_dir, pos)
            pos += 12
            if count_minus_1 >= 256:
                break
            for _ in range(count_minus_1 + 1):
                if pos + 8 > len(raw_dir):
                    return extracted
                entry_offset, _ino_offset, _etype, name_size_minus_1 = struct.unpack_from(
                    "<HhHH", raw_dir, pos
                )
                pos += 8
                name_len = name_size_minus_1 + 1
                if pos + name_len > len(raw_dir):
                    return extracted
                name = raw_dir[pos : pos + name_len].decode("utf-8", errors="replace")
                pos += name_len
                if name in ("", ".", ".."):
                    continue
                child_rel = f"{rel_path}/{name}" if rel_path else name
                if safe_join_within(dest_root, child_rel) is None:
                    continue
                extracted += self._walk_inode(entry_start_block, entry_offset, child_rel, dest_root)
        return extracted

    def _extract_file(
        self,
        rel_path: str,
        dest_root: Path,
        blocks_start: int,
        frag_index: int,
        frag_offset: int,
        file_size: int,
        inode_block_off: int,
        block_list_inner_off: int,
    ) -> int:
        if not rel_path:
            return 0
        if safe_join_within(dest_root, rel_path) is None:
            return 0
        if file_size > self.budget.remaining_bytes():
            raise ExtractionError(
                f"Extraction exceeded maximum extracted size limit ({self.budget.max_bytes} bytes)."
            )

        if frag_index == self.NO_FRAGMENT:
            num_blocks = (file_size + self.block_size - 1) // self.block_size if file_size > 0 else 0
        else:
            num_blocks = file_size // self.block_size

        block_sizes: tuple[int, ...] = ()
        if num_blocks > 0:
            raw_list = self._read_metadata_bytes(
                self.inode_table_start,
                inode_block_off,
                block_list_inner_off,
                num_blocks * 4,
            )
            block_sizes = struct.unpack(f"<{num_blocks}I", raw_list)

        buf = bytearray()
        cur_pos = blocks_start
        remaining = file_size
        for entry in block_sizes:
            raw_size = entry & 0x00FFFFFF
            is_uncompressed = bool(entry & self.DATA_UNCOMPRESSED)
            if raw_size == 0:
                chunk_len = min(self.block_size, remaining)
                buf.extend(b"\x00" * chunk_len)
                remaining -= chunk_len
                continue
            if cur_pos + raw_size > len(self.blob):
                raise ExtractionError("SquashFS file data block out of bounds.")
            raw_chunk = self.blob[cur_pos : cur_pos + raw_size]
            cur_pos += raw_size
            if is_uncompressed:
                chunk = raw_chunk
            else:
                try:
                    chunk = _squashfs_decompress(
                        raw_chunk, self.compression_id, max_len=self.block_size
                    )
                except Exception as exc:
                    raise ExtractionError(f"SquashFS data decompression failed: {exc}") from exc
            if len(chunk) > remaining:
                chunk = chunk[:remaining]
            buf.extend(chunk)
            remaining -= len(chunk)

        if frag_index != self.NO_FRAGMENT and remaining > 0:
            frag_data = self._get_fragment_block(frag_index)
            if frag_offset + remaining > len(frag_data):
                raise ExtractionError("SquashFS fragment slice out of bounds.")
            buf.extend(frag_data[frag_offset : frag_offset + remaining])

        return 1 if _safe_write_file(dest_root, rel_path, bytes(buf), self.budget) else 0


class _SquashFSv3Reader:
    """Read-only SquashFS v3.0/v3.1 static extractor (standard zlib & vendor Broadcom LZMA)."""

    SUPERBLOCK_FMT = "7I4H3BIQIII7q"
    SUPERBLOCK_SIZE = struct.calcsize("<" + SUPERBLOCK_FMT)  # 119 bytes
    NO_FRAGMENT = 0xFFFFFFFF
    METADATA_UNCOMPRESSED = 0x8000
    DATA_UNCOMPRESSED = 0x01000000

    MAGIC_SPECS: dict[bytes, tuple[str, bool]] = {
        b"hsqs": ("<", False),
        b"shsq": ("<", True),
        b"hsqt": ("<", True),
        b"sqsh": (">", False),
        b"qshs": (">", True),
        b"tqsh": (">", True),
    }

    def __init__(self, blob: bytes, budget: SafeWriteBudget, magic: bytes) -> None:
        self.blob = blob
        self.budget = budget
        self.endian, self.prefer_lzma = self.MAGIC_SPECS[magic]
        self._meta_cache: dict[int, tuple[bytes, int]] = {}
        self._frag_cache: dict[int, bytes] = {}
        self._frag_entries: list[tuple[int, int]] = []
        self._visited_inodes: set[tuple[int, int]] = set()

        if len(blob) < self.SUPERBLOCK_SIZE:
            raise ValueError("Blob too small for SquashFS v3 superblock.")

        fields = struct.unpack_from(f"{self.endian}{self.SUPERBLOCK_FMT}", blob, 0)
        (
            _s_magic,
            self.inodes,
            _bytes_used_2,
            _uid_start_2,
            _guid_start_2,
            _inode_table_start_2,
            _dir_table_start_2,
            self.s_major,
            self.s_minor,
            _block_size_1,
            self.block_log,
            _flags,
            _no_uids,
            _no_guids,
            _mkfs_time,
            self.root_inode,
            self.block_size,
            self.fragments,
            _frag_table_start_2,
            self.bytes_used,
            _uid_start,
            _guid_start,
            self.inode_table_start,
            self.directory_table_start,
            self.fragment_table_start,
            _lookup_table_start,
        ) = fields

        if self.s_major != 3 or self.s_minor not in (0, 1):
            raise ValueError("Invalid SquashFS v3 version.")
        if self.inodes == 0:
            raise ValueError("Invalid SquashFS v3 inode count.")
        if not (4096 <= self.block_size <= 1048576) or (1 << self.block_log) != self.block_size:
            raise ValueError("Invalid SquashFS v3 block_size / block_log.")
        if not (self.SUPERBLOCK_SIZE <= self.inode_table_start < self.directory_table_start <= len(blob)):
            raise ValueError("Invalid SquashFS v3 table offsets.")
        if not (0 < self.bytes_used <= len(blob)):
            raise ValueError("Invalid SquashFS v3 bytes_used.")

        self._load_fragment_table()

    def _decompress_block(self, raw: bytes, max_len: int) -> bytes:
        order = (
            (lambda: _decompress_lzma_flexible(raw, max_len), lambda: zlib.decompress(raw))
            if self.prefer_lzma
            else (lambda: zlib.decompress(raw), lambda: _decompress_lzma_flexible(raw, max_len))
        )
        last_exc: Optional[Exception] = None
        for fn in order:
            try:
                return fn()
            except Exception as exc:
                last_exc = exc
        raise ExtractionError(f"SquashFS v3 decompression failed: {last_exc}")

    def _read_metadata_block(self, abs_offset: int) -> tuple[bytes, int]:
        cached = self._meta_cache.get(abs_offset)
        if cached is not None:
            return cached
        if abs_offset < 0 or abs_offset + 2 > len(self.blob):
            raise ExtractionError("SquashFS v3 metadata offset out of bounds.")
        (header,) = struct.unpack_from(f"{self.endian}H", self.blob, abs_offset)
        uncompressed = bool(header & self.METADATA_UNCOMPRESSED)
        on_disk_len = header & 0x7FFF
        start = abs_offset + 2
        end = start + on_disk_len
        if on_disk_len == 0 or end > len(self.blob):
            raise ExtractionError("SquashFS v3 metadata block truncated or invalid.")
        raw = self.blob[start:end]
        decompressed = raw if uncompressed else self._decompress_block(raw, 8192)
        if len(decompressed) > 16384:
            raise ExtractionError("SquashFS v3 metadata block exceeded expected size.")
        result = (decompressed, end)
        self._meta_cache[abs_offset] = result
        return result

    def _read_metadata_bytes(
        self,
        table_start: int,
        block_offset: int,
        inner_offset: int,
        length: int,
    ) -> bytes:
        data, _nb, _ni = self._read_metadata_bytes_with_pos(
            table_start, block_offset, inner_offset, length
        )
        return data

    def _read_metadata_bytes_with_pos(
        self,
        table_start: int,
        block_offset: int,
        inner_offset: int,
        length: int,
    ) -> tuple[bytes, int, int]:
        out = bytearray()
        cur_abs = table_start + block_offset
        cur_inner = inner_offset
        remaining = length
        while remaining > 0:
            block_data, next_abs = self._read_metadata_block(cur_abs)
            if cur_inner < len(block_data):
                avail = len(block_data) - cur_inner
                take = min(avail, remaining)
                out.extend(block_data[cur_inner : cur_inner + take])
                remaining -= take
                cur_inner += take
                if remaining == 0:
                    return bytes(out), cur_abs - table_start, cur_inner
                cur_inner = 0
            else:
                cur_inner -= len(block_data)
            cur_abs = next_abs
        return bytes(out), cur_abs - table_start, cur_inner

    def _load_fragment_table(self) -> None:
        if self.fragments == 0 or self.fragment_table_start <= 0:
            return
        if self.fragment_table_start >= len(self.blob):
            return
        num_meta = math.ceil(self.fragments / 512)
        if self.fragment_table_start + num_meta * 8 > len(self.blob):
            return
        ptrs = struct.unpack_from(f"{self.endian}{num_meta}Q", self.blob, self.fragment_table_start)
        for ptr in ptrs:
            if len(self._frag_entries) >= self.fragments:
                break
            data, _ = self._read_metadata_block(ptr)
            entry_count = min(len(data) // 16, self.fragments - len(self._frag_entries))
            for idx in range(entry_count):
                start_block, size, _unused = struct.unpack_from(
                    f"{self.endian}QII", data, idx * 16
                )
                self._frag_entries.append((start_block, size))

    def _get_fragment_block(self, frag_index: int) -> bytes:
        cached = self._frag_cache.get(frag_index)
        if cached is not None:
            return cached
        if frag_index >= len(self._frag_entries):
            raise ExtractionError(f"SquashFS v3 fragment index {frag_index} out of range.")
        start_block, size = self._frag_entries[frag_index]
        is_uncompressed = bool(size & self.DATA_UNCOMPRESSED)
        raw_size = size & 0x00FFFFFF
        if start_block + raw_size > len(self.blob):
            raise ExtractionError("SquashFS v3 fragment data out of bounds.")
        raw = self.blob[start_block : start_block + raw_size]
        decoded = raw if is_uncompressed else self._decompress_block(raw, self.block_size)
        if len(decoded) > self.block_size * 2:
            raise ExtractionError("SquashFS v3 fragment expanded beyond safe bound.")
        self._frag_cache[frag_index] = decoded
        return decoded

    def extract_to(self, dest_root: Path) -> int:
        dest_root.mkdir(parents=True, exist_ok=True)
        root_block = (self.root_inode >> 16) & 0xFFFFFFFF
        root_inner = self.root_inode & 0xFFFF
        return self._walk_inode(root_block, root_inner, "", dest_root)

    def _walk_inode(self, block_off: int, inner_off: int, rel_path: str, dest_root: Path) -> int:
        key = (block_off, inner_off)
        if key in self._visited_inodes:
            return 0
        self._visited_inodes.add(key)

        header, next_b, next_i = self._read_metadata_bytes_with_pos(
            self.inode_table_start, block_off, inner_off, 12
        )
        w0, _w1, _mtime, _ino_num = struct.unpack(f"{self.endian}HHII", header)
        if self.endian == "<":
            inode_type = w0 & 0x0F
        else:
            inode_type = (w0 >> 12) & 0x0F

        if inode_type == 1:  # Basic directory (16B)
            body = self._read_metadata_bytes(self.inode_table_start, next_b, next_i, 16)
            _nlink, fsz_off, start_block, _parent = struct.unpack(f"{self.endian}IIII", body)
            if self.endian == "<":
                file_size = fsz_off & 0x7FFFF
                dir_offset = (fsz_off >> 19) & 0x1FFF
            else:
                file_size = (fsz_off >> 13) & 0x7FFFF
                dir_offset = fsz_off & 0x1FFF
            dir_len = max(0, file_size - 3)
            return self._extract_dir(start_block, dir_offset, dir_len, rel_path, dest_root)

        if inode_type == 8:  # Extended directory (19B)
            body = self._read_metadata_bytes(self.inode_table_start, next_b, next_i, 19)
            byteorder = "little" if self.endian == "<" else "big"
            val40 = int.from_bytes(body[4:9], byteorder)
            if self.endian == "<":
                file_size = val40 & 0x7FFFFFF
                dir_offset = (val40 >> 27) & 0x1FFF
            else:
                file_size = (val40 >> 13) & 0x7FFFFFF
                dir_offset = val40 & 0x1FFF
            (start_block,) = struct.unpack_from(f"{self.endian}I", body, 9)
            dir_len = max(0, file_size - 3)
            return self._extract_dir(start_block, dir_offset, dir_len, rel_path, dest_root)

        if inode_type == 2:  # Basic regular file (20B: QIII)
            body, list_b, list_i = self._read_metadata_bytes_with_pos(
                self.inode_table_start, next_b, next_i, 20
            )
            blocks_start, frag_index, frag_offset, file_size = struct.unpack(
                f"{self.endian}QIII", body
            )
            return self._extract_file(
                rel_path,
                dest_root,
                blocks_start,
                frag_index,
                frag_offset,
                file_size,
                list_b,
                list_i,
            )

        if inode_type == 9:  # Extended regular file (28B: IQIIQ)
            body, list_b, list_i = self._read_metadata_bytes_with_pos(
                self.inode_table_start, next_b, next_i, 28
            )
            _nlink, blocks_start, frag_index, frag_offset, file_size = struct.unpack(
                f"{self.endian}IQIIQ", body
            )
            return self._extract_file(
                rel_path,
                dest_root,
                blocks_start,
                frag_index,
                frag_offset,
                file_size,
                list_b,
                list_i,
            )

        return 0

    def _extract_dir(
        self,
        start_block: int,
        dir_offset: int,
        dir_len: int,
        rel_path: str,
        dest_root: Path,
    ) -> int:
        if rel_path:
            dir_target = safe_join_within(dest_root, rel_path)
            if dir_target is None:
                return 0
            dir_target.mkdir(parents=True, exist_ok=True)
        if dir_len <= 0:
            return 0
        raw_dir = self._read_metadata_bytes(
            self.directory_table_start, start_block, dir_offset, dir_len
        )
        pos = 0
        extracted = 0
        while pos + 9 <= len(raw_dir):
            count_minus_1, entry_start_block, _ino_base = struct.unpack_from(
                f"{self.endian}BII", raw_dir, pos
            )
            pos += 9
            for _ in range(count_minus_1 + 1):
                if pos + 5 > len(raw_dir):
                    return extracted
                w0, name_size_minus_1, _ino_delta = struct.unpack_from(
                    f"{self.endian}HBh", raw_dir, pos
                )
                pos += 5
                if self.endian == "<":
                    entry_offset = w0 & 0x1FFF
                else:
                    entry_offset = (w0 >> 3) & 0x1FFF
                name_len = name_size_minus_1 + 1
                if pos + name_len > len(raw_dir):
                    return extracted
                name = raw_dir[pos : pos + name_len].decode("utf-8", errors="replace")
                pos += name_len
                if name in ("", ".", ".."):
                    continue
                child_rel = f"{rel_path}/{name}" if rel_path else name
                if safe_join_within(dest_root, child_rel) is None:
                    continue
                extracted += self._walk_inode(entry_start_block, entry_offset, child_rel, dest_root)
        return extracted

    def _extract_file(
        self,
        rel_path: str,
        dest_root: Path,
        blocks_start: int,
        frag_index: int,
        frag_offset: int,
        file_size: int,
        inode_block_off: int,
        block_list_inner_off: int,
    ) -> int:
        if not rel_path:
            return 0
        if safe_join_within(dest_root, rel_path) is None:
            return 0
        if file_size > self.budget.remaining_bytes():
            raise ExtractionError(
                f"Extraction exceeded maximum extracted size limit ({self.budget.max_bytes} bytes)."
            )

        if frag_index == self.NO_FRAGMENT:
            num_blocks = (file_size + self.block_size - 1) // self.block_size if file_size > 0 else 0
        else:
            num_blocks = file_size // self.block_size

        block_sizes: tuple[int, ...] = ()
        if num_blocks > 0:
            raw_list = self._read_metadata_bytes(
                self.inode_table_start,
                inode_block_off,
                block_list_inner_off,
                num_blocks * 4,
            )
            block_sizes = struct.unpack(f"{self.endian}{num_blocks}I", raw_list)

        buf = bytearray()
        cur_pos = blocks_start
        remaining = file_size
        for entry in block_sizes:
            raw_size = entry & 0x00FFFFFF
            is_uncompressed = bool(entry & self.DATA_UNCOMPRESSED)
            if raw_size == 0:
                chunk_len = min(self.block_size, remaining)
                buf.extend(b"\x00" * chunk_len)
                remaining -= chunk_len
                continue
            if cur_pos + raw_size > len(self.blob):
                raise ExtractionError("SquashFS v3 file data block out of bounds.")
            raw_chunk = self.blob[cur_pos : cur_pos + raw_size]
            cur_pos += raw_size
            chunk = raw_chunk if is_uncompressed else self._decompress_block(raw_chunk, min(self.block_size, remaining))
            if len(chunk) > remaining:
                chunk = chunk[:remaining]
            buf.extend(chunk)
            remaining -= len(chunk)

        if frag_index != self.NO_FRAGMENT and remaining > 0:
            frag_data = self._get_fragment_block(frag_index)
            if frag_offset + remaining > len(frag_data):
                raise ExtractionError("SquashFS v3 fragment slice out of bounds.")
            buf.extend(frag_data[frag_offset : frag_offset + remaining])

        return 1 if _safe_write_file(dest_root, rel_path, bytes(buf), self.budget) else 0


def _extract_jffs2_at(
    data: bytes,
    start_offset: int,
    endian: str,
    dest_root: Path,
    budget: SafeWriteBudget,
) -> int:
    """Parse and extract a JFFS2 stream (LE or BE) starting at start_offset."""
    valid_types = {0xE001, 0xE002, 0xC003, 0x2004, 0x2005, 0xE008, 0xE009}
    common_fmt = f"{endian}HHII"
    dirent_fmt = f"{endian}IIIIBBHII"  # 28 bytes
    inode_fmt = f"{endian}IIIHHIIIIIIIBBHII"  # 56 bytes
    magic_bytes = b"\x85\x19" if endian == "<" else b"\x19\x85"

    # (pino, name) -> (version, ino)
    dirents: dict[tuple[int, str], tuple[int, int]] = {}
    # ino -> list of (version, mode, isize, offset, payload)
    inode_frags: dict[int, list[tuple[int, int, int, int, bytes]]] = {}

    pos = start_offset
    end = len(data)
    nodes_seen = 0

    while pos + 12 <= end:
        # Skip erased flash padding quickly.
        if data[pos : pos + 2] == b"\xff\xff":
            nxt = data.find(magic_bytes, pos + 2)
            if nxt == -1:
                break
            pos = nxt
            continue

        if data[pos : pos + 2] != magic_bytes:
            nxt = data.find(magic_bytes, pos + 1)
            if nxt == -1:
                break
            pos = nxt
            continue

        magic, nodetype, totlen, hdr_crc = struct.unpack_from(common_fmt, data, pos)
        if (
            magic != 0x1985
            or nodetype not in valid_types
            or totlen < 12
            or totlen > 65536
            or pos + totlen > end
            or hdr_crc != _jffs2_crc32(data[pos : pos + 8])
        ):
            pos += 2
            continue

        nodes_seen += 1
        if nodetype == 0xE001 and totlen >= 40:
            pino, version, ino, _mctime, nsize, _dtype, _unused, _ncrc, _name_crc = (
                struct.unpack_from(dirent_fmt, data, pos + 12)
            )
            if 40 + nsize <= totlen:
                name = data[pos + 40 : pos + 40 + nsize].decode("utf-8", errors="replace")
                key = (pino, name)
                prev = dirents.get(key)
                if prev is None or version >= prev[0]:
                    dirents[key] = (version, ino)
        elif nodetype == 0xE002 and totlen >= 68:
            (
                ino,
                version,
                mode,
                _uid,
                _gid,
                isize,
                _atime,
                _mtime,
                _ctime,
                offset,
                csize,
                dsize,
                compr,
                _usercompr,
                _flags,
                _data_crc,
                _node_crc,
            ) = struct.unpack_from(inode_fmt, data, pos + 12)
            if 68 + csize <= totlen and dsize <= 1024 * 1024:
                raw_payload = data[pos + 68 : pos + 68 + csize]
                decoded: Optional[bytes] = None
                try:
                    if compr == 0:  # NONE
                        decoded = raw_payload[:dsize] if dsize else raw_payload
                    elif compr == 1:  # ZERO
                        decoded = b"\x00" * dsize
                    elif compr == 2:  # RTIME
                        decoded = _decompress_jffs2_rtime(raw_payload, dsize)
                    elif compr == 6:  # ZLIB
                        decoded = zlib.decompress(raw_payload)
                except Exception:
                    decoded = None
                if decoded is not None:
                    inode_frags.setdefault(ino, []).append((version, mode, isize, offset, decoded))

        step = (totlen + 3) & ~3
        pos += step if step > 0 else 4

    if nodes_seen == 0 or not dirents:
        return 0

    # Group active directory entries (ino != 0) by parent inode.
    children: dict[int, list[tuple[str, int]]] = {}
    for (pino, name), (_ver, ino) in dirents.items():
        if ino == 0 or name in ("", ".", ".."):
            continue
        children.setdefault(pino, []).append((name, ino))

    extracted = 0
    visited_inos: set[int] = set()

    def _emit_tree(parent_ino: int, prefix: str) -> None:
        nonlocal extracted
        if parent_ino in visited_inos:
            return
        visited_inos.add(parent_ino)
        for name, ino in sorted(children.get(parent_ino, [])):
            rel_path = f"{prefix}/{name}" if prefix else name
            if safe_join_within(dest_root, rel_path) is None:
                continue
            frags = inode_frags.get(ino)
            if frags:
                frags_sorted = sorted(frags, key=lambda f: f[0])
                latest_mode = frags_sorted[-1][1]
                latest_isize = frags_sorted[-1][2]
                if stat.S_ISDIR(latest_mode):
                    dir_target = safe_join_within(dest_root, rel_path)
                    if dir_target is not None:
                        dir_target.mkdir(parents=True, exist_ok=True)
                    _emit_tree(ino, rel_path)
                elif stat.S_ISREG(latest_mode):
                    if latest_isize > budget.remaining_bytes():
                        raise ExtractionError(
                            f"Extraction exceeded maximum extracted size limit ({budget.max_bytes} bytes)."
                        )
                    buf = bytearray(latest_isize)
                    for _ver, _mode, _isize, offset, payload in frags_sorted:
                        end_off = offset + len(payload)
                        if end_off > budget.remaining_bytes():
                            raise ExtractionError(
                                f"Extraction exceeded maximum extracted size limit ({budget.max_bytes} bytes)."
                            )
                        if end_off > len(buf):
                            buf.extend(b"\x00" * (end_off - len(buf)))
                        buf[offset:end_off] = payload
                    final_bytes = bytes(buf[:latest_isize])
                    if _safe_write_file(dest_root, rel_path, final_bytes, budget):
                        extracted += 1
            elif ino in children:
                dir_target = safe_join_within(dest_root, rel_path)
                if dir_target is not None:
                    dir_target.mkdir(parents=True, exist_ok=True)
                _emit_tree(ino, rel_path)

    dest_root.mkdir(parents=True, exist_ok=True)
    _emit_tree(1, "")
    return extracted


def _extract_cpio_at(
    data: bytes,
    start_offset: int,
    dest_root: Path,
    budget: SafeWriteBudget,
) -> int:
    """Extract a CPIO archive (newc 070701, crc 070702, or odc 070707) from start_offset."""
    pos = start_offset
    end = len(data)
    extracted = 0
    dest_root.mkdir(parents=True, exist_ok=True)

    while pos + 6 <= end:
        magic = data[pos : pos + 6]
        if magic in (b"070701", b"070702"):
            if pos + 110 > end:
                break
            try:
                hdr_vals = [
                    int(data[pos + 6 + i * 8 : pos + 14 + i * 8].decode("ascii"), 16)
                    for i in range(13)
                ]
            except (UnicodeDecodeError, ValueError):
                break
            mode = hdr_vals[1]
            filesize = hdr_vals[6]
            namesize = hdr_vals[11]
            if namesize == 0 or namesize > 4096:
                break
            name_start = pos + 110
            name_end = name_start + namesize
            if name_end > end:
                break
            name = data[name_start:name_end].rstrip(b"\x00").decode("utf-8", errors="replace")
            data_start = pos + ((110 + namesize + 3) & ~3)
            data_end = data_start + filesize
            if data_end > end:
                break
            if name == "TRAILER!!!":
                break
            if stat.S_ISREG(mode):
                if _safe_write_file(dest_root, name, data[data_start:data_end], budget):
                    extracted += 1
            pos = data_start + ((filesize + 3) & ~3)
        elif magic == b"070707":
            if pos + 76 > end:
                break
            try:
                mode = int(data[pos + 18 : pos + 24].decode("ascii"), 8)
                namesize = int(data[pos + 59 : pos + 65].decode("ascii"), 8)
                filesize = int(data[pos + 65 : pos + 76].decode("ascii"), 8)
            except (UnicodeDecodeError, ValueError):
                break
            if namesize == 0 or namesize > 4096:
                break
            name_start = pos + 76
            name_end = name_start + namesize
            if name_end > end:
                break
            name = data[name_start:name_end].rstrip(b"\x00").decode("utf-8", errors="replace")
            data_start = name_end
            data_end = data_start + filesize
            if data_end > end:
                break
            if name == "TRAILER!!!":
                break
            if stat.S_ISREG(mode):
                if _safe_write_file(dest_root, name, data[data_start:data_end], budget):
                    extracted += 1
            pos = data_end
        else:
            break
    return extracted


def _extract_tar_bytes(blob: bytes, dest_root: Path, budget: SafeWriteBudget) -> int:
    extracted = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(blob), mode="r:*") as tf:
            for member in tf.getmembers():
                # In-flight safety: reject symlinks, hardlinks, FIFOs, devices, and traversal paths.
                if (
                    not member.isfile()
                    or member.issym()
                    or member.islnk()
                    or member.isdev()
                    or member.isfifo()
                ):
                    continue
                if safe_join_within(dest_root, member.name) is None:
                    continue
                if member.size < 0 or member.size > budget.remaining_bytes():
                    raise ExtractionError(
                        f"Extraction exceeded maximum extracted size limit ({budget.max_bytes} bytes)."
                    )
                fobj = tf.extractfile(member)
                if fobj is None:
                    continue
                payload = fobj.read(member.size)
                if _safe_write_file(dest_root, member.name, payload, budget):
                    extracted += 1
    except (tarfile.TarError, EOFError, OSError):
        return 0
    return extracted


def _decompress_gzip_bounded(data: bytes, max_output: int) -> Optional[bytes]:
    """Decompress a single- or multi-member gzip file with a strict output cap."""
    if not data.startswith(b"\x1f\x8b") or max_output <= 0:
        return None
    out = bytearray()
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(data), mode="rb") as gf:
            while True:
                remaining = max_output - len(out) + 1
                chunk = gf.read(min(1024 * 1024, remaining))
                if not chunk:
                    break
                out.extend(chunk)
                if len(out) > max_output:
                    raise ExtractionError(
                        f"Decompressed size exceeded maximum extraction limit of {max_output} bytes."
                    )
    except ExtractionError:
        raise
    except Exception:
        # Preserve partial valid output only if nothing came out -> None.
        return bytes(out) if out and len(out) <= max_output else None
    return bytes(out) if out else None


def _is_valid_lzma_alone_header(data: bytes, offset: int, max_output: int) -> bool:
    """Validate an embedded LZMA-Alone (.lzma) header (lc=3, lp=0, pb=2 -> 0x5D)."""
    if offset + 13 > len(data) or data[offset] != 0x5D:
        return False
    dict_size = struct.unpack_from("<I", data, offset + 1)[0]
    if not (4096 <= dict_size <= 64 * 1024 * 1024):
        return False
    is_pow2 = (dict_size & (dict_size - 1)) == 0
    is_three_pow2 = dict_size % 3 == 0 and ((dict_size // 3) & ((dict_size // 3) - 1)) == 0
    if not (is_pow2 or is_three_pow2):
        return False
    uncomp_size = struct.unpack_from("<Q", data, offset + 5)[0]
    if uncomp_size != 0xFFFFFFFFFFFFFFFF and not (64 <= uncomp_size <= max_output):
        return False
    return True


def _bounded_decompress_stream(
    data: bytes,
    offset: int,
    kind: str,
    max_output: int,
) -> Optional[bytes]:
    """Safely decompress a single embedded compressed stream with an upper output limit."""
    chunk = data[offset:]
    if not chunk:
        return None
    try:
        if kind == "gzip":
            dec = zlib.decompressobj(16 + zlib.MAX_WBITS)
            out = dec.decompress(chunk, max_output + 1)
        elif kind == "xz":
            dec = lzma.LZMADecompressor(format=lzma.FORMAT_XZ)
            out = dec.decompress(chunk, max_length=max_output + 1)
        elif kind == "lzma":
            dec = lzma.LZMADecompressor(format=lzma.FORMAT_ALONE)
            out = dec.decompress(chunk, max_length=max_output + 1)
        elif kind == "bz2":
            dec = bz2.BZ2Decompressor()
            out = dec.decompress(chunk, max_length=max_output + 1)
        elif kind == "zstd":
            if _zstd is not None:
                dec = _zstd.ZstdDecompressor()
                out = dec.decompress(chunk, max_length=max_output + 1)
            elif _zstandard is not None:
                dctx = _zstandard.ZstdDecompressor()
                with dctx.stream_reader(io.BytesIO(chunk)) as reader:
                    out = reader.read(max_output + 1)
            else:
                return None
        else:
            return None
    except Exception:
        return None
    if not out or len(out) > max_output:
        return None
    return out


def _sample_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy (0..8) over up to three 64 KiB slices (start/middle/end)."""
    n = len(data)
    if n == 0:
        return 0.0
    slice_len = 64 * 1024
    if n <= slice_len * 3:
        sample = data
    else:
        mid = max(0, (n - slice_len) // 2)
        sample = data[:slice_len] + data[mid : mid + slice_len] + data[n - slice_len :]
    counts = [0] * 256
    for b in sample:
        counts[b] += 1
    total = float(len(sample))
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log2(p)
    return ent


_SHRS_MAGIC = b"SHRS"
_DAHUA_DH_ZIP_MAGIC = b"DH\x03\x04"
_HIKVISION_XOR_KEY = bytes.fromhex("bacdbcfed6caddd3bab9a3abbfcbb5be")
_HIKVISION_MAGICS = (b"SWKH", b"HKWS", b"02KH")
_SHRS_KEYS = (bytes.fromhex("c05fbf1936c99429ce2a0781f08d6ad8"),)
_SHRS_DEFAULT_IV = bytes.fromhex("67c6697351ff4aec29cdbaabf2fbe346")
_SHRS_DEFAULT_OFFSETS = (0x6DC, 0x714)
_SHRS_PROBE_SQFS_MAGICS = (b"hsqs", b"sqsh", b"shsq", b"qshs", b"sqlz", b"hsqt")
_SHRS_PROBE_CPIO_MAGICS = (b"070701", b"070702", b"070707")
_SHRS_PROBE_PREFIXES = (
    b"\x27\x05\x19\x56",  # U-Boot uImage
    b"\xd0\x0d\xfe\xed",  # FDT / FIT image
    b"HDR0",  # Broadcom TRX
    b"*#$^",  # Netgear CHK
    b"\x1f\x8b\x08",  # gzip
    b"\xfd7zXZ\x00",  # xz
)


def _looks_like_decrypted_firmware(probe: bytes, max_output: int) -> bool:
    """Return True when a decrypted SHRS prefix matches known firmware/archive signatures."""
    if not probe:
        return False
    if probe.startswith(_SHRS_PROBE_PREFIXES):
        return True
    if b"Linux Kernel Image" in probe[:128]:
        return True
    if any(m in probe for m in _SHRS_PROBE_SQFS_MAGICS):
        return True
    if any(m in probe for m in _SHRS_PROBE_CPIO_MAGICS):
        return True
    pos = 0
    while True:
        idx = probe.find(b"\x5d\x00\x00", pos)
        if idx == -1:
            break
        if _is_valid_lzma_alone_header(probe, idx, max_output):
            return True
        pos = idx + 1
    return False


def _unwrap_dlink_shrs(data: bytes, max_output: int) -> Optional[bytes]:
    """Statically unwrap standard D-Link SHRS firmware containers via AES-128-CBC."""
    if _AES is None or not data.startswith(_SHRS_MAGIC):
        return None
    if len(data) < 0x6DC + 32 or max_output <= 0:
        return None

    declared_a, declared_b = struct.unpack_from(">II", data, 4)
    raw_offsets: list[int] = [0x6DC]
    for declared_len in (declared_a, declared_b):
        if 0 < declared_len < len(data):
            inferred = len(data) - declared_len
            if 0x100 <= inferred <= 0x2000:
                raw_offsets.append(inferred)
    raw_offsets.extend(_SHRS_DEFAULT_OFFSETS)
    candidate_offsets: list[int] = []
    for off in raw_offsets:
        if off not in candidate_offsets and off + 32 <= len(data):
            candidate_offsets.append(off)

    header_iv = data[0x0C:0x1C]
    candidate_ivs: list[bytes] = []
    if len(header_iv) == 16 and any(header_iv):
        candidate_ivs.append(header_iv)
    if _SHRS_DEFAULT_IV not in candidate_ivs:
        candidate_ivs.append(_SHRS_DEFAULT_IV)

    for offset in candidate_offsets:
        ct = data[offset:]
        if len(ct) < 32:
            continue
        probe_len = min(len(ct) - (len(ct) % 16), 4096)
        if probe_len < 16:
            continue
        for key in _SHRS_KEYS:
            for iv in candidate_ivs:
                try:
                    probe = _AES.new(key, _AES.MODE_CBC, iv).decrypt(ct[:probe_len])
                except Exception:
                    continue
                if not _looks_like_decrypted_firmware(probe, max_output):
                    continue
                usable_len = min(len(ct), max_output)
                usable_len -= usable_len % 16
                if usable_len < 16:
                    continue
                try:
                    dec = _AES.new(key, _AES.MODE_CBC, iv).decrypt(ct[:usable_len])
                except Exception:
                    continue
                for declared_len in (declared_a, declared_b):
                    if len(dec) - 64 <= declared_len <= len(dec):
                        dec = dec[:declared_len]
                        break
                return dec
    return None


_CRAMFS_MAGIC = 0x28CD3D45
_EXT_MAGIC = 0xEF53
_EXT4_EXTENTS_FL = 0x80000
_EXT4_EXTENT_MAGIC = 0xF30A
_UBIFS_NODE_MAGIC = 0x06101831
_UBI_EC_MAGIC = b"UBI#"
_UBI_VID_MAGIC = b"UBI!"


def _extract_cramfs_at(
    data: bytes,
    offset: int,
    endian: str,
    dest_root: Path,
    budget: SafeWriteBudget,
) -> int:
    """Statically extract a CramFS (LE or BE) filesystem image with full bounds checks."""
    if offset + 76 > len(data):
        return 0
    magic, fs_size, _flags, _future, sig = struct.unpack_from(f"{endian}4I16s", data, offset)
    if magic != _CRAMFS_MAGIC or sig != b"Compressed ROMFS":
        return 0
    img_end = offset + min(fs_size, len(data) - offset) if fs_size >= 76 else len(data)
    if img_end <= offset + 76:
        return 0

    def _unpack_inode(pos: int) -> tuple[int, int, int, int]:
        w0, w1, w2 = struct.unpack_from(f"{endian}3I", data, pos)
        if endian == "<":
            mode = w0 & 0xFFFF
            size = w1 & 0xFFFFFF
            namelen = (w2 & 0x3F) << 2
            off = ((w2 >> 6) & 0x03FFFFFF) << 2
        else:
            mode = (w0 >> 16) & 0xFFFF
            size = (w1 >> 8) & 0xFFFFFF
            namelen = ((w2 >> 26) & 0x3F) << 2
            off = (w2 & 0x03FFFFFF) << 2
        return mode, size, namelen, off

    root_mode, root_size, _root_nl, root_off = _unpack_inode(offset + 64)
    if not stat.S_ISDIR(root_mode) or root_off < 76:
        return 0

    extracted = 0
    visited_dirs: set[int] = set()
    stack: list[tuple[str, int, int]] = [("", root_off, root_size)]

    while stack:
        rel_dir, d_off, d_size = stack.pop()
        if d_off in visited_dirs or d_size == 0 or offset + d_off >= img_end:
            continue
        visited_dirs.add(d_off)
        cur = offset + d_off
        end = min(offset + d_off + d_size, img_end)

        while cur + 12 <= end:
            mode, size, namelen, child_off = _unpack_inode(cur)
            cur += 12
            if namelen == 0 or cur + namelen > end:
                break
            raw_name = data[cur : cur + namelen].split(b"\x00", 1)[0]
            cur += namelen
            if not raw_name:
                continue
            name = raw_name.decode("utf-8", errors="replace")
            if name in (".", ".."):
                continue
            rel_path = f"{rel_dir}/{name}" if rel_dir else name

            if stat.S_ISDIR(mode):
                if child_off >= 76 and child_off not in visited_dirs:
                    stack.append((rel_path, child_off, size))
            elif stat.S_ISREG(mode):
                if size == 0:
                    dest_root.mkdir(parents=True, exist_ok=True)
                    if _safe_write_file(dest_root, rel_path, b"", budget):
                        extracted += 1
                    continue
                if child_off < 76:
                    continue
                if size > budget.remaining_bytes():
                    raise ExtractionError(
                        f"Extraction exceeded maximum extracted size limit ({budget.max_bytes} bytes)."
                    )
                nblocks = (size + 4095) // 4096
                ptr_table = offset + child_off
                if ptr_table + nblocks * 4 > img_end:
                    continue
                block_ptrs = struct.unpack_from(f"{endian}{nblocks}I", data, ptr_table)
                out = bytearray()
                prev = child_off + nblocks * 4
                ok = True
                for ptr in block_ptrs:
                    is_uncomp = bool(ptr & 0x80000000)
                    blk_end = ptr & 0x03FFFFFF
                    if blk_end < prev or offset + blk_end > img_end:
                        ok = False
                        break
                    chunk = data[offset + prev : offset + blk_end]
                    prev = blk_end
                    if is_uncomp:
                        out.extend(chunk)
                    else:
                        try:
                            out.extend(zlib.decompress(chunk))
                        except zlib.error:
                            ok = False
                            break
                    if len(out) > size + 4096:
                        ok = False
                        break
                if ok:
                    dest_root.mkdir(parents=True, exist_ok=True)
                    if _safe_write_file(dest_root, rel_path, bytes(out[:size]), budget):
                        extracted += 1
    return extracted


def _extract_ext_at(
    data: bytes,
    offset: int,
    dest_root: Path,
    budget: SafeWriteBudget,
) -> int:
    """Statically extract an ext2/ext3/ext4 filesystem image (extent trees & indirect blocks)."""
    sb_off = offset + 1024
    if sb_off + 264 > len(data):
        return 0
    s_magic = struct.unpack_from("<H", data, sb_off + 0x38)[0]
    if s_magic != _EXT_MAGIC:
        return 0
    s_inodes_count = struct.unpack_from("<I", data, sb_off + 0x00)[0]
    s_blocks_count = struct.unpack_from("<I", data, sb_off + 0x04)[0]
    s_log_block_size = struct.unpack_from("<I", data, sb_off + 0x18)[0]
    s_inodes_per_group = struct.unpack_from("<I", data, sb_off + 0x28)[0]
    s_rev_level = struct.unpack_from("<I", data, sb_off + 0x4C)[0]
    s_inode_size = struct.unpack_from("<H", data, sb_off + 0x58)[0] if s_rev_level >= 1 else 128
    s_feature_incompat = struct.unpack_from("<I", data, sb_off + 0x60)[0]
    is_64bit = bool(s_feature_incompat & 0x80)
    raw_desc_size = struct.unpack_from("<H", data, sb_off + 0xFE)[0] if is_64bit else 32
    desc_size = raw_desc_size if (is_64bit and raw_desc_size >= 32) else 32

    if s_log_block_size > 6 or s_inodes_per_group == 0 or s_inode_size < 128 or s_inodes_count == 0:
        return 0
    block_size = 1024 << s_log_block_size
    if block_size < 1024 or block_size > 65536 or s_blocks_count == 0:
        return 0
    bgdt_off = offset + (2 if block_size == 1024 else 1) * block_size
    if bgdt_off + desc_size > len(data):
        return 0

    def _read_block(blk: int) -> bytes:
        if blk == 0:
            return b"\x00" * block_size
        start = offset + blk * block_size
        end = start + block_size
        if end > len(data):
            return b""
        return data[start:end]

    def _read_inode(ino: int) -> Optional[tuple[int, int, int, bytes]]:
        if ino < 1 or ino > s_inodes_count:
            return None
        group = (ino - 1) // s_inodes_per_group
        index = (ino - 1) % s_inodes_per_group
        gd_off = bgdt_off + group * desc_size
        if gd_off + desc_size > len(data):
            return None
        itable_lo = struct.unpack_from("<I", data, gd_off + 0x08)[0]
        itable_hi = struct.unpack_from("<I", data, gd_off + 0x28)[0] if (is_64bit and desc_size >= 64) else 0
        itable_blk = (itable_hi << 32) | itable_lo
        ino_off = offset + itable_blk * block_size + index * s_inode_size
        if ino_off + 128 > len(data):
            return None
        i_mode = struct.unpack_from("<H", data, ino_off + 0x00)[0]
        i_size_lo = struct.unpack_from("<I", data, ino_off + 0x04)[0]
        i_flags = struct.unpack_from("<I", data, ino_off + 0x20)[0]
        i_block = data[ino_off + 0x28 : ino_off + 0x28 + 60]
        i_size_hi = struct.unpack_from("<I", data, ino_off + 0x6C)[0] if stat.S_ISREG(i_mode) else 0
        size = (i_size_hi << 32) | i_size_lo
        return i_mode, size, i_flags, i_block

    def _read_extents(node_bytes: bytes, out_blocks: dict[int, int], max_size: int, depth_guard: int = 0) -> None:
        if len(node_bytes) < 12 or depth_guard > 6:
            return
        eh_magic, eh_entries, _eh_max, eh_depth = struct.unpack_from("<HHHH", node_bytes, 0)
        if eh_magic != _EXT4_EXTENT_MAGIC:
            return
        max_logical = (max_size + block_size - 1) // block_size
        for i in range(eh_entries):
            pos = 12 + i * 12
            if pos + 12 > len(node_bytes):
                break
            if eh_depth == 0:
                ee_block, ee_len, ee_start_hi, ee_start_lo = struct.unpack_from("<IHHI", node_bytes, pos)
                unwritten = ee_len > 32768
                count = (ee_len - 32768) if unwritten else ee_len
                phys = 0 if unwritten else ((ee_start_hi << 32) | ee_start_lo)
                for j in range(count):
                    lblk = ee_block + j
                    if lblk >= max_logical:
                        break
                    out_blocks[lblk] = 0 if unwritten else (phys + j)
            else:
                _ei_block, ei_leaf_lo, ei_leaf_hi, _unused = struct.unpack_from("<IIHH", node_bytes, pos)
                child_blk = (ei_leaf_hi << 32) | ei_leaf_lo
                child_data = _read_block(child_blk)
                if child_data:
                    _read_extents(child_data, out_blocks, max_size, depth_guard + 1)

    def _read_inode_data(i_size: int, i_flags: int, i_block: bytes) -> Optional[bytes]:
        if i_size == 0:
            return b""
        if i_size > min(budget.remaining_bytes(), 128 * 1024 * 1024):
            return None
        ptrs = struct.unpack_from("<15I", i_block, 0)
        out = bytearray()
        if i_flags & _EXT4_EXTENTS_FL:
            ext_map: dict[int, int] = {}
            _read_extents(i_block, ext_map, i_size)
            total_blks = (i_size + block_size - 1) // block_size
            for lblk in range(total_blks):
                blk = _read_block(ext_map.get(lblk, 0))
                if not blk:
                    return None
                out.extend(blk)
        else:
            ptrs_per_blk = block_size // 4
            blk_list: list[int] = list(ptrs[:12])
            if ptrs[12]:
                ind = _read_block(ptrs[12])
                if ind:
                    blk_list.extend(struct.unpack_from(f"<{ptrs_per_blk}I", ind, 0))
            if ptrs[13] and len(blk_list) * block_size < i_size:
                dind = _read_block(ptrs[13])
                if dind:
                    for sub in struct.unpack_from(f"<{ptrs_per_blk}I", dind, 0):
                        if not sub:
                            blk_list.extend([0] * ptrs_per_blk)
                            continue
                        sblk = _read_block(sub)
                        if sblk:
                            blk_list.extend(struct.unpack_from(f"<{ptrs_per_blk}I", sblk, 0))
                        if len(blk_list) * block_size >= i_size:
                            break
            for phys in blk_list:
                if len(out) >= i_size:
                    break
                blk = _read_block(phys)
                if not blk:
                    return None
                out.extend(blk)
        return bytes(out[:i_size])

    extracted = 0
    visited_inodes: set[int] = set()
    stack: list[tuple[str, int]] = [("", 2)]

    while stack:
        rel_dir, dir_ino = stack.pop()
        if dir_ino in visited_inodes:
            continue
        visited_inodes.add(dir_ino)
        inode = _read_inode(dir_ino)
        if inode is None:
            continue
        d_mode, d_size, d_flags, d_block = inode
        if not stat.S_ISDIR(d_mode):
            continue
        dir_bytes = _read_inode_data(d_size, d_flags, d_block)
        if not dir_bytes:
            continue

        pos = 0
        while pos + 8 <= len(dir_bytes):
            c_ino, rec_len, name_len, _ftype = struct.unpack_from("<IHBB", dir_bytes, pos)
            if rec_len < 8 or pos + rec_len > len(dir_bytes):
                break
            if c_ino != 0 and name_len > 0 and pos + 8 + name_len <= pos + rec_len:
                name = dir_bytes[pos + 8 : pos + 8 + name_len].decode("utf-8", errors="replace")
                if name not in (".", "..", "lost+found"):
                    rel_path = f"{rel_dir}/{name}" if rel_dir else name
                    child = _read_inode(c_ino)
                    if child is not None:
                        c_mode, c_size, c_flags, c_block = child
                        if stat.S_ISDIR(c_mode):
                            if c_ino not in visited_inodes:
                                stack.append((rel_path, c_ino))
                        elif stat.S_ISREG(c_mode):
                            payload = _read_inode_data(c_size, c_flags, c_block)
                            if payload is not None:
                                dest_root.mkdir(parents=True, exist_ok=True)
                                if _safe_write_file(dest_root, rel_path, payload, budget):
                                    extracted += 1
            pos += rec_len
    return extracted


def _unwrap_ubi_volumes(data: bytes, offset: int) -> list[bytes]:
    """Assemble UBI volume LEB streams from UBI# EC / UBI! VID headers."""
    if data[offset : offset + 4] != _UBI_EC_MAGIC or offset + 64 > len(data):
        return []
    # Infer PEB size from consecutive UBI# headers (fallback 128 KiB).
    peb_size = 128 * 1024
    next_ec = data.find(_UBI_EC_MAGIC, offset + 4096)
    if next_ec != -1:
        delta = next_ec - offset
        if delta in (16 * 1024, 32 * 1024, 64 * 1024, 128 * 1024, 256 * 1024, 512 * 1024, 1024 * 1024):
            peb_size = delta
    volumes: dict[int, dict[int, tuple[int, bytes]]] = {}
    pos = offset
    while pos + 64 <= len(data):
        if data[pos : pos + 4] != _UBI_EC_MAGIC:
            pos += peb_size
            continue
        vid_off = struct.unpack_from(">I", data, pos + 16)[0]
        data_off = struct.unpack_from(">I", data, pos + 20)[0]
        if vid_off < 64 or data_off <= vid_off or data_off >= peb_size:
            pos += peb_size
            continue
        vid_pos = pos + vid_off
        if vid_pos + 64 <= len(data) and data[vid_pos : vid_pos + 4] == _UBI_VID_MAGIC:
            vol_id = struct.unpack_from(">I", data, vid_pos + 8)[0]
            lnum = struct.unpack_from(">I", data, vid_pos + 12)[0]
            sqnum = struct.unpack_from(">Q", data, vid_pos + 48)[0]
            if vol_id < 0x7FF00000:
                leb = data[pos + data_off : min(pos + peb_size, len(data))]
                vol_map = volumes.setdefault(vol_id, {})
                prev = vol_map.get(lnum)
                if prev is None or sqnum >= prev[0]:
                    vol_map[lnum] = (sqnum, leb)
        pos += peb_size

    assembled: list[bytes] = []
    for vol_id in sorted(volumes):
        vol_map = volumes[vol_id]
        if not vol_map:
            continue
        buf = bytearray()
        for lnum in sorted(vol_map):
            buf.extend(vol_map[lnum][1])
        if buf:
            assembled.append(bytes(buf))
    return assembled


def _decompress_ubifs_data(raw: bytes, compr_type: int, uncomp_size: int) -> Optional[bytes]:
    if compr_type == 0:
        return raw[:uncomp_size]
    if compr_type == 2:
        try:
            return zlib.decompress(raw)[:uncomp_size]
        except zlib.error:
            return None
    if compr_type == 1:
        try:
            import lzallright  # already bundled in requirements.txt & Docker

            return lzallright.LZOCompressor().decompress(raw, output_size_hint=max(uncomp_size, 4096))[:uncomp_size]
        except Exception:
            return None
    return None


def _extract_ubifs_at(
    data: bytes,
    offset: int,
    dest_root: Path,
    budget: SafeWriteBudget,
) -> int:
    """Statically parse UBIFS nodes (INO/DENT/DATA) and reconstruct regular files."""
    if offset + 24 > len(data):
        return 0
    if struct.unpack_from("<I", data, offset)[0] != _UBIFS_NODE_MAGIC:
        return 0

    inodes: dict[int, tuple[int, int, int]] = {}  # inum -> (sqnum, mode, size)
    dents: dict[tuple[int, str], tuple[int, int, int]] = {}  # (parent, name) -> (sqnum, child_ino, dtype)
    data_blocks: dict[tuple[int, int], tuple[int, bytes]] = {}  # (inum, blk_idx) -> (sqnum, payload)

    pos = offset
    n = len(data)
    while pos + 24 <= n:
        magic = struct.unpack_from("<I", data, pos)[0]
        if magic != _UBIFS_NODE_MAGIC:
            nxt = data.find(b"\x31\x18\x10\x06", pos + 1)
            if nxt == -1:
                break
            pos = nxt
            continue
        _crc, sqnum, node_len, node_type, _group_type, _pad = struct.unpack_from("<IQIBBH", data, pos + 4)
        if node_len < 24 or pos + node_len > n:
            pos += 8
            continue

        if node_type == 0 and node_len >= 108:  # UBIFS_INO_NODE
            inum = struct.unpack_from("<I", data, pos + 24)[0]
            size = struct.unpack_from("<Q", data, pos + 48)[0]
            mode = struct.unpack_from("<I", data, pos + 104)[0]
            prev = inodes.get(inum)
            if prev is None or sqnum >= prev[0]:
                inodes[inum] = (sqnum, mode, size)
        elif node_type == 2 and node_len >= 56:  # UBIFS_DENT_NODE
            parent_inum = struct.unpack_from("<I", data, pos + 24)[0]
            child_inum = struct.unpack_from("<Q", data, pos + 40)[0]
            dtype = data[pos + 49]
            nlen = struct.unpack_from("<H", data, pos + 50)[0]
            if 56 + nlen <= node_len and nlen > 0:
                name = data[pos + 56 : pos + 56 + nlen].decode("utf-8", errors="replace")
                key = (parent_inum, name)
                prev_d = dents.get(key)
                if prev_d is None or sqnum >= prev_d[0]:
                    dents[key] = (sqnum, child_inum, dtype)
        elif node_type == 1 and node_len >= 48:  # UBIFS_DATA_NODE
            inum = struct.unpack_from("<I", data, pos + 24)[0]
            blk_idx = struct.unpack_from("<I", data, pos + 28)[0] & 0x1FFFFFFF
            uncomp_size = struct.unpack_from("<I", data, pos + 40)[0]
            compr_type = struct.unpack_from("<H", data, pos + 44)[0]
            raw_payload = data[pos + 48 : pos + node_len]
            if uncomp_size <= 65536:
                prev_b = data_blocks.get((inum, blk_idx))
                if prev_b is None or sqnum >= prev_b[0]:
                    dec = _decompress_ubifs_data(raw_payload, compr_type, uncomp_size)
                    if dec is not None:
                        data_blocks[(inum, blk_idx)] = (sqnum, dec)

        # UBIFS nodes are 8-byte aligned.
        step = (node_len + 7) & ~7
        pos += max(step, 8)

    if not dents:
        return 0

    children: dict[int, list[tuple[str, int, int]]] = {}
    for (parent_inum, name), (_sq, child_ino, dtype) in dents.items():
        if child_ino == 0 or name in (".", ".."):
            continue
        children.setdefault(parent_inum, []).append((name, child_ino, dtype))

    extracted = 0
    visited: set[int] = set()
    stack: list[tuple[str, int]] = [("", 1)]  # UBIFS root inode is 1

    while stack:
        rel_dir, cur_ino = stack.pop()
        if cur_ino in visited:
            continue
        visited.add(cur_ino)
        for name, child_ino, dtype in sorted(children.get(cur_ino, [])):
            rel_path = f"{rel_dir}/{name}" if rel_dir else name
            ino_meta = inodes.get(child_ino)
            mode = ino_meta[1] if ino_meta is not None else 0
            is_dir = dtype == 1 or stat.S_ISDIR(mode)
            is_reg = dtype == 0 or stat.S_ISREG(mode)
            if is_dir and not stat.S_ISLNK(mode):
                if child_ino not in visited:
                    stack.append((rel_path, child_ino))
            elif is_reg and not stat.S_ISLNK(mode):
                file_size = ino_meta[2] if ino_meta is not None else 0
                if file_size > min(budget.remaining_bytes(), 128 * 1024 * 1024):
                    continue
                blks = sorted(
                    ((bidx, payload) for (b_ino, bidx), (_sq, payload) in data_blocks.items() if b_ino == child_ino),
                    key=lambda x: x[0],
                )
                buf = bytearray()
                for _bidx, payload in blks:
                    buf.extend(payload)
                final_bytes = bytes(buf[:file_size]) if file_size > 0 else bytes(buf)
                dest_root.mkdir(parents=True, exist_ok=True)
                if _safe_write_file(dest_root, rel_path, final_bytes, budget):
                    extracted += 1
    return extracted


def _detect_unsupported_filesystem(data: bytes) -> Optional[str]:
    """Identify known unsupported router/IoT filesystems so they are never mislabeled as encrypted."""
    if data.startswith(b"DHAV"):
        return (
            "Unsupported file: Dahua DHAV CCTV video recording detected (not a firmware image)."
        )
    if len(data) >= 0x404 and data[0x400:0x404] == b"\x10\x20\xf5\xf2":
        return (
            "Unsupported filesystem detected (F2FS). IronRoot currently extracts SquashFS v3/v4, "
            "JFFS2, CPIO, UBIFS, CramFS, ext2/ext3/ext4, compressed streams, and standard vendor containers."
        )
    return None


def _xor_repeat(data: bytes, key: bytes) -> bytes:
    """Fast repeating-key XOR decoder using chunked integer XOR."""
    klen = len(key)
    if not data or klen == 0:
        return data
    n = len(data)
    if n <= 64:
        return bytes(b ^ key[i % klen] for i, b in enumerate(data))
    chunk_size = (65536 // klen) * klen
    keystream = key * (chunk_size // klen)
    key_int = int.from_bytes(keystream, "big")
    out = bytearray(n)
    for start in range(0, n, chunk_size):
        chunk = data[start : start + chunk_size]
        clen = len(chunk)
        if clen == chunk_size:
            val = int.from_bytes(chunk, "big") ^ key_int
            out[start : start + clen] = val.to_bytes(clen, "big")
        else:
            rem_key = (key * ((clen // klen) + 1))[:clen]
            val = int.from_bytes(chunk, "big") ^ int.from_bytes(rem_key, "big")
            out[start : start + clen] = val.to_bytes(clen, "big")
    return bytes(out)


def _is_hikvision_xor_dav(data: bytes) -> bool:
    """Return True if data starts with a Hikvision XOR-obfuscated SWKH/HKWS/02KH header."""
    return len(data) >= 32 and _xor_repeat(data[:4], _HIKVISION_XOR_KEY) in _HIKVISION_MAGICS


def _is_hikvision_02kh_dav(data: bytes) -> bool:
    """Return True if data starts with a Hikvision 02KH (HK20) header (raw or XOR-obfuscated)."""
    if len(data) < 32:
        return False
    return data.startswith(b"02KH") or _xor_repeat(data[:4], _HIKVISION_XOR_KEY) == b"02KH"


_PRIORITY_FW_NAME_TOKENS = (
    "romfs",
    "user",
    "web",
    "rootfs",
    "custom",
    "pd",
    "squashfs",
    "cramfs",
    "jffs2",
    "ubi",
    "ext",
)
_ZIP_FW_MEMBER_CAP = 256 * 1024 * 1024
_ZIP_FW_FREE_HEADROOM_BYTES = 32 * 1024 * 1024
_ZIP_FW_LOW_DISK_THRESHOLD = 300 * 1024 * 1024
_ZIP_FW_LOW_DISK_SKIP_BYTES = 32 * 1024 * 1024
_ZIP_FW_MAX_RATIO = 200.0
_ZIP_FW_RATIO_MIN_BYTES = 64 * 1024
_ZIP_FW_CHUNK_SIZE = 64 * 1024
_ZIP_FW_SMALL_MANIFEST_BYTES = 2 * 1024 * 1024


class _PatchedHeaderFile(io.RawIOBase):
    """Seekable read-only wrapper that patches byte offsets 0..1 from 'DH' to 'PK' without copying."""

    def __init__(self, raw_fh: io.BufferedReader | io.FileIO) -> None:
        super().__init__()
        self._raw = raw_fh
        self._pos = 0
        self._patch = b"PK"

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return self._pos

    def seek(self, offset: int, whence: int = io.SEEK_SET) -> int:
        new_pos = self._raw.seek(offset, whence)
        self._pos = new_pos
        return new_pos

    def read(self, size: int = -1) -> bytes:
        pos = self._pos
        data = self._raw.read(size)
        if not data:
            return data
        self._pos = pos + len(data)
        if pos < 2:
            buf = bytearray(data)
            for i in range(pos, min(2, pos + len(buf))):
                buf[i - pos] = self._patch[i]
            return bytes(buf)
        return data

    def readinto(self, b) -> int:
        data = self.read(len(b))
        n = len(data)
        b[:n] = data
        return n


def _zip_member_priority(info: zipfile.ZipInfo) -> tuple[int, int, str]:
    low = info.filename.lower()
    is_priority_fw = any(tok in low for tok in _PRIORITY_FW_NAME_TOKENS)
    is_small_manifest = info.file_size <= _ZIP_FW_SMALL_MANIFEST_BYTES
    if is_priority_fw:
        bucket = 0
    elif is_small_manifest:
        bucket = 1
    else:
        bucket = 2
    return (bucket, info.file_size, low)


def _extract_zip_firmware_stream_bounded(
    stream,
    archive_size: int,
    dest_root: Path,
    budget: SafeWriteBudget,
    scanner_fn,
    filesystems: list[str],
    warnings: list[str],
    *,
    encrypted_msg: str = "Encrypted ZIP-formatted .dav firmware container is not supported.",
) -> tuple[int, bool]:
    """Stream-extract a ZIP or DH-patched ZIP firmware container with minimal RAM and /tmp usage.

    Returns (extracted_count, had_zip_format_error).
    """
    extracted = 0
    member_idx = 0
    regular_count = 0
    encrypted_count = 0
    total_read = 0
    hit_enospc = False

    try:
        with zipfile.ZipFile(stream, mode="r") as zf:
            infos = [i for i in zf.infolist() if not i.is_dir()]
            infos.sort(key=_zip_member_priority)
            dest_root.mkdir(parents=True, exist_ok=True)

            for info in infos:
                unix_mode = (info.external_attr >> 16) & 0xFFFF
                if stat.S_ISLNK(unix_mode):
                    continue
                if unix_mode and (
                    stat.S_ISFIFO(unix_mode)
                    or stat.S_ISSOCK(unix_mode)
                    or stat.S_ISBLK(unix_mode)
                    or stat.S_ISCHR(unix_mode)
                ):
                    continue
                raw_norm = info.filename.replace("\\", "/")
                if (
                    raw_norm.startswith("/")
                    or (len(raw_norm) >= 2 and raw_norm[0].isalpha() and raw_norm[1] == ":")
                ):
                    continue
                if safe_join_within(dest_root, info.filename) is None:
                    continue

                regular_count += 1
                if info.flag_bits & 0x1:
                    encrypted_count += 1
                    continue

                remaining = budget.remaining_bytes()
                if remaining <= 0:
                    raise ExtractionError(
                        f"Extraction exceeded maximum extracted size limit ({budget.max_bytes} bytes)."
                    )
                member_cap = min(_ZIP_FW_MEMBER_CAP, remaining)
                if info.file_size > _ZIP_FW_MEMBER_CAP:
                    warnings.append(
                        f"Skipped oversized ZIP firmware member '{Path(info.filename).name}' "
                        f"({info.file_size} bytes > {_ZIP_FW_MEMBER_CAP} byte cap)."
                    )
                    continue

                buf = bytearray()
                skipped_member = False
                try:
                    with zf.open(info, "r") as member_fh:
                        while True:
                            chunk = member_fh.read(_ZIP_FW_CHUNK_SIZE)
                            if not chunk:
                                break
                            new_total_read = total_read + len(chunk)
                            if (
                                archive_size > 0
                                and new_total_read >= _ZIP_FW_RATIO_MIN_BYTES
                                and (new_total_read / archive_size) > _ZIP_FW_MAX_RATIO
                            ):
                                raise ExtractionError(
                                    f"Decompression ratio exceeded maximum allowed ({_ZIP_FW_MAX_RATIO:.0f}:1) "
                                    "during firmware container extraction."
                                )
                            if len(buf) + len(chunk) > member_cap:
                                if member_cap == remaining and remaining < _ZIP_FW_MEMBER_CAP:
                                    raise ExtractionError(
                                        f"Extraction exceeded maximum extracted size limit ({budget.max_bytes} bytes)."
                                    )
                                warnings.append(
                                    f"Skipped oversized ZIP firmware member '{Path(info.filename).name}' "
                                    f"(exceeded {_ZIP_FW_MEMBER_CAP} byte cap)."
                                )
                                skipped_member = True
                                break
                            buf.extend(chunk)
                            total_read = new_total_read
                except ExtractionError:
                    raise
                except NotImplementedError:
                    warnings.append(
                        f"Skipped member '{Path(info.filename).name}' (unsupported ZIP compression method)."
                    )
                    continue
                except RuntimeError as exc:
                    if "encrypted" in str(exc).lower() or "password" in str(exc).lower():
                        encrypted_count += 1
                        continue
                    warnings.append(
                        f"Skipped member '{Path(info.filename).name}' ({type(exc).__name__})."
                    )
                    continue
                except (zipfile.BadZipFile, zlib.error, EOFError, ValueError) as exc:
                    warnings.append(
                        f"Skipped corrupted member '{Path(info.filename).name}' ({type(exc).__name__})."
                    )
                    continue

                if skipped_member:
                    del buf
                    continue

                payload = bytes(buf)
                del buf

                member_idx += 1
                sub_count = 0
                if len(payload) >= 64:
                    sub_dest = dest_root / f"fw_member_{member_idx}"
                    try:
                        sub_count = scanner_fn(payload, sub_dest, budget, filesystems, depth=1)
                    except OSError as exc:
                        shutil.rmtree(sub_dest, ignore_errors=True)
                        if exc.errno == errno.ENOSPC:
                            hit_enospc = True
                            warnings.append(
                                "Reached temporary disk space headroom; scanned extracted files."
                            )
                            del payload
                            break
                        raise
                    if sub_count > 0:
                        extracted += sub_count
                        # Unpack-first: do NOT duplicate raw container/filesystem blobs on /tmp.
                        del payload
                        continue
                    shutil.rmtree(sub_dest, ignore_errors=True)

                # Non-filesystem member (manifest/config/raw binary): respect /tmp free headroom.
                try:
                    free_space = shutil.disk_usage(dest_root).free
                except OSError:
                    free_space = _ZIP_FW_LOW_DISK_THRESHOLD

                if (
                    free_space < _ZIP_FW_LOW_DISK_THRESHOLD
                    and len(payload) > _ZIP_FW_LOW_DISK_SKIP_BYTES
                ):
                    warnings.append(
                        f"Skipped opaque non-filesystem blob '{Path(info.filename).name}' "
                        f"({len(payload)} bytes) to preserve temporary disk headroom."
                    )
                    del payload
                    continue
                if free_space - len(payload) < _ZIP_FW_FREE_HEADROOM_BYTES:
                    warnings.append(
                        "Reached temporary disk space headroom; scanned extracted files."
                    )
                    hit_enospc = True
                    del payload
                    break

                try:
                    if _safe_write_file(dest_root, info.filename, payload, budget):
                        extracted += 1
                except OSError as exc:
                    if exc.errno == errno.ENOSPC:
                        hit_enospc = True
                        warnings.append(
                            "Reached temporary disk space headroom; scanned extracted files."
                        )
                        del payload
                        break
                    raise
                del payload
    except ExtractionError:
        raise
    except OSError as exc:
        if exc.errno == errno.ENOSPC:
            if extracted > 0:
                warnings.append(
                    "Reached temporary disk space headroom; scanned extracted files."
                )
                return extracted, False
            raise ExtractionError(
                "Insufficient temporary disk space during firmware extraction."
            ) from exc
        if extracted == 0:
            return 0, True
        return extracted, False
    except (zipfile.BadZipFile, NotImplementedError, zlib.error, EOFError, ValueError):
        return extracted, (extracted == 0)

    if regular_count > 0 and encrypted_count == regular_count and extracted == 0:
        raise UnsupportedFirmwareError(encrypted_msg)
    if hit_enospc and extracted == 0:
        raise ExtractionError("Insufficient temporary disk space during firmware extraction.")
    return extracted, False


def _extract_dh_zip_bounded(
    data: bytes,
    dest_root: Path,
    budget: SafeWriteBudget,
    scanner_fn,
    filesystems: list[str],
) -> int:
    """Statically unpack Dahua DH-patched ZIP firmware containers (.dav) with safety limits."""
    if not data.startswith(_DAHUA_DH_ZIP_MAGIC):
        return 0
    patched = b"PK" + data[2:]
    warnings: list[str] = []
    extracted, _had_err = _extract_zip_firmware_stream_bounded(
        io.BytesIO(patched),
        len(data),
        dest_root,
        budget,
        scanner_fn,
        filesystems,
        warnings,
    )
    return extracted


def _detect_encrypted_firmware(data: bytes) -> Optional[str]:
    """Identify known encrypted vendor containers or uniformly high-entropy blobs."""
    if _is_hikvision_02kh_dav(data):
        return (
            "Encrypted Hikvision 02KH (HK20) firmware container detected. IronRoot decoded "
            "the outer XOR header, but the inner firmware payload is vendor-encrypted. "
            "IronRoot performs static analysis on unencrypted firmware images and does not "
            "break vendor encryption."
        )
    if data.startswith(_HIKVISION_MAGICS) or _is_hikvision_xor_dav(data):
        return (
            "Encrypted or unsupported Hikvision DAV firmware container detected. IronRoot decoded "
            "the standard outer XOR header but could not extract an unencrypted inner filesystem."
        )
    if data.startswith(_SHRS_MAGIC):
        return (
            "Encrypted firmware detected (unrecognized or non-standard D-Link SHRS container). "
            "IronRoot unpacked standard public SHRS parameters but this image did not match a "
            "supported key/offset layout. Upload an unencrypted or standard SHRS build."
        )
    if data.startswith(b"encrpted_img"):
        return (
            "Encrypted firmware detected (proprietary vendor encrypted image). IronRoot performs "
            "static analysis on unencrypted firmware images and does not break vendor encryption."
        )
    if len(data) >= 65_536:
        ent = _sample_shannon_entropy(data)
        if ent >= 7.95:
            return (
                f"Firmware image appears encrypted or obfuscated (Shannon entropy {ent:.2f}/8.00, "
                "no plaintext filesystem or standard compression headers found). IronRoot performs "
                "static analysis on unencrypted firmware images and does not break vendor encryption."
            )
    return None


class PythonStaticExtractor:
    """Pure-Python static extractor supporting SquashFS v4, JFFS2 (LE/BE), and CPIO."""

    name = "python_static"

    def extract(
        self,
        firmware_path: Path,
        output_dir: Path,
        settings: Settings,
    ) -> ExtractionResult:
        output_dir.mkdir(parents=True, exist_ok=True)
        budget = SafeWriteBudget(
            max_bytes=settings.max_extracted_bytes,
            max_files=settings.max_extracted_files,
        )
        filesystems: list[str] = []
        warnings = [
            "Extraction ran via pure-Python static extractor (Docker/binwalk unavailable)."
        ]

        file_size = firmware_path.stat().st_size
        with open(firmware_path, "rb") as probe_fh:
            head = probe_fh.read(64)
            if _is_hikvision_02kh_dav(head):
                probe_fh.seek(0)
                sample = probe_fh.read(65536)
                if (
                    len(sample) >= 256
                    and _sample_shannon_entropy(sample[108:]) >= 7.95
                    and not any(
                        m in sample
                        for m in (b"hsqs", b"sqsh", b"070701", b"Compressed ROMFS", b"UBI#")
                    )
                ):
                    msg = _detect_encrypted_firmware(sample)
                    if msg:
                        raise UnsupportedFirmwareError(msg)

        is_dh_zip = head.startswith(_DAHUA_DH_ZIP_MAGIC)
        is_dav_pk_zip = firmware_path.name.lower().endswith(".dav") and head.startswith(b"PK\x03\x04")

        # Stream-extract Dahua DH-patched ZIP and PK-ZIP .dav containers without reading the
        # full file into RAM or duplicating raw partition blobs on /tmp.
        if is_dh_zip or is_dav_pk_zip:
            zip_dest = output_dir / ("dahua_dh_root" if is_dh_zip else "dav_zip_root")
            with open(firmware_path, "rb") as raw_fh:
                stream = io.BufferedReader(_PatchedHeaderFile(raw_fh)) if is_dh_zip else raw_fh
                zip_count, had_zip_err = _extract_zip_firmware_stream_bounded(
                    stream,
                    file_size,
                    zip_dest,
                    budget,
                    self._scan_blob,
                    filesystems,
                    warnings,
                )
            if zip_count > 0:
                fs_label = "dahua_dh_zip@0x0" if is_dh_zip else "dav_zip@0x0"
                filesystems.insert(0, fs_label)
                warnings.append(
                    "Unpacked Dahua DH-patched ZIP (.dav) firmware container statically."
                    if is_dh_zip
                    else "Unpacked ZIP-formatted (.dav) firmware container statically."
                )
                sanitize_extracted_tree(output_dir)
                return ExtractionResult(
                    engine=self.name,
                    extracted_dir=output_dir,
                    isolation_mode="unisolated_python_static",
                    filesystems_detected=filesystems,
                    warnings=warnings,
                )
            shutil.rmtree(zip_dest, ignore_errors=True)
            # Fall back to scanning embedded filesystems if non-standard ZIP wrapper failed.
            if had_zip_err and file_size > 0:
                if file_size <= 350 * 1024 * 1024:
                    data = firmware_path.read_bytes()
                    self._scan_blob(data, output_dir, budget, filesystems, depth=0)
                else:
                    with open(firmware_path, "rb") as mm_fh:
                        with mmap.mmap(mm_fh.fileno(), 0, access=mmap.ACCESS_READ) as mm:
                            self._scan_blob(mm, output_dir, budget, filesystems, depth=0)
                    data = head
            else:
                data = firmware_path.read_bytes() if file_size <= 350 * 1024 * 1024 else head
                if file_size <= 350 * 1024 * 1024:
                    self._scan_blob(data, output_dir, budget, filesystems, depth=0)
        else:
            data = firmware_path.read_bytes()
            # Handle top-level gzip-compressed firmware images (.img.gz, .bin.gz, .tar.gz, .gz)
            if data.startswith(b"\x1f\x8b"):
                max_out = min(_MAX_DECOMPRESSED_STREAM_BYTES, budget.remaining_bytes())
                decompressed = _decompress_gzip_bounded(data, max_out)
                if decompressed:
                    if decompressed.startswith(_SHRS_MAGIC):
                        shrs_cap = min(max(_MAX_DECOMPRESSED_STREAM_BYTES, 64 * 1024 * 1024), budget.remaining_bytes())
                        unwrapped = _unwrap_dlink_shrs(decompressed, shrs_cap)
                        if unwrapped:
                            decompressed = unwrapped
                            filesystems.append("dlink_shrs@0x0")
                            warnings.append(
                                "Unpacked D-Link SHRS firmware container statically before filesystem extraction."
                            )
                    gz_dest = output_dir / "gzip_root"
                    gz_count = self._scan_blob(decompressed, gz_dest, budget, filesystems, depth=0)
                    if gz_count == 0:
                        gz_count = _extract_tar_bytes(decompressed, gz_dest, budget)
                        if gz_count > 0:
                            filesystems.append("gzip+tar@0x0")
                    if gz_count == 0:
                        shutil.rmtree(gz_dest, ignore_errors=True)
                        self._scan_blob(data, output_dir, budget, filesystems, depth=0)
                else:
                    self._scan_blob(data, output_dir, budget, filesystems, depth=0)
            elif _is_hikvision_xor_dav(data):
                decode_cap = min(_MAX_DECOMPRESSED_STREAM_BYTES, len(data), budget.remaining_bytes())
                decoded = _xor_repeat(data[:decode_cap], _HIKVISION_XOR_KEY)
                hik_dest = output_dir / "hikvision_dav_root"
                hik_count = self._scan_blob(decoded, hik_dest, budget, filesystems, depth=0)
                if hik_count == 0:
                    shutil.rmtree(hik_dest, ignore_errors=True)
                    hik_count = self._scan_blob(data, output_dir, budget, filesystems, depth=0)
                if hik_count > 0:
                    filesystems.insert(0, "hikvision_dav@0x0")
                    warnings.append(
                        "Decoded Hikvision XOR-obfuscated .dav header statically before extraction."
                    )
            elif data.startswith(_SHRS_MAGIC):
                max_out = min(max(_MAX_DECOMPRESSED_STREAM_BYTES, 64 * 1024 * 1024), budget.remaining_bytes())
                unwrapped = _unwrap_dlink_shrs(data, max_out)
                if unwrapped:
                    shrs_dest = output_dir / "shrs_root"
                    shrs_count = self._scan_blob(unwrapped, shrs_dest, budget, filesystems, depth=0)
                    if shrs_count > 0:
                        filesystems.insert(0, "dlink_shrs@0x0")
                        warnings.append(
                            "Unpacked D-Link SHRS firmware container statically before filesystem extraction."
                        )
                    else:
                        shutil.rmtree(shrs_dest, ignore_errors=True)
                        self._scan_blob(data, output_dir, budget, filesystems, depth=0)
                else:
                    self._scan_blob(data, output_dir, budget, filesystems, depth=0)
            else:
                self._scan_blob(data, output_dir, budget, filesystems, depth=0)

        sanitize_extracted_tree(output_dir)

        if _count_regular_files(output_dir) == 0:
            unsup_msg = _detect_unsupported_filesystem(data)
            if unsup_msg is not None:
                raise UnsupportedFirmwareError(unsup_msg)
            enc_msg = _detect_encrypted_firmware(data)
            if enc_msg is not None:
                raise UnsupportedFirmwareError(enc_msg)
            raise UnsupportedFirmwareError(
                "Unsupported firmware format: no SquashFS, JFFS2, CPIO, UBIFS, CramFS, ext2/3/4, or extractable archive found."
            )
        return ExtractionResult(
            engine=self.name,
            extracted_dir=output_dir,
            isolation_mode="unisolated_python_static",
            filesystems_detected=filesystems,
            warnings=warnings,
        )

    def _scan_blob(
        self,
        data: bytes,
        output_dir: Path,
        budget: SafeWriteBudget,
        filesystems: list[str],
        depth: int,
    ) -> int:
        total_extracted = 0

        # 1. SquashFS v4.0 (little-endian 'hsqs')
        extracted_sqfs_offsets: set[int] = set()
        pos = 0
        while True:
            idx = data.find(b"hsqs", pos)
            if idx == -1:
                break
            try:
                reader = _SquashFSv4Reader(data[idx:], budget)
            except ValueError:
                pos = idx + 4
                continue
            dest = output_dir / f"squashfs_0x{idx:x}"
            try:
                count = reader.extract_to(dest)
            except ExtractionError:
                shutil.rmtree(dest, ignore_errors=True)
                pos = idx + 4
                continue
            if count > 0:
                extracted_sqfs_offsets.add(idx)
                filesystems.append(f"squashfs@0x{idx:x}")
                total_extracted += count
                advance = max(reader.bytes_used, 4)
                pos = idx + advance
            else:
                shutil.rmtree(dest, ignore_errors=True)
                pos = idx + 4

        # 1b. SquashFS v3.0 / v3.1 (standard + Broadcom/vendor LZMA magics)
        for sqfs_magic in _SquashFSv3Reader.MAGIC_SPECS:
            pos = 0
            while True:
                idx = data.find(sqfs_magic, pos)
                if idx == -1:
                    break
                if idx in extracted_sqfs_offsets:
                    pos = idx + 4
                    continue
                try:
                    v3_reader = _SquashFSv3Reader(data[idx:], budget, sqfs_magic)
                except ValueError:
                    pos = idx + 4
                    continue
                dest = output_dir / f"squashfs3_0x{idx:x}"
                try:
                    count = v3_reader.extract_to(dest)
                except ExtractionError:
                    shutil.rmtree(dest, ignore_errors=True)
                    pos = idx + 4
                    continue
                if count > 0:
                    extracted_sqfs_offsets.add(idx)
                    filesystems.append(f"squashfs3@0x{idx:x}")
                    total_extracted += count
                    advance = max(v3_reader.bytes_used, 4)
                    pos = idx + advance
                else:
                    shutil.rmtree(dest, ignore_errors=True)
                    pos = idx + 4

        # 2. JFFS2 (little-endian and big-endian)
        for endian, magic_bytes, label in (
            ("<", b"\x85\x19", "jffs2_le"),
            (">", b"\x19\x85", "jffs2_be"),
        ):
            idx = data.find(magic_bytes)
            while idx != -1:
                if idx + 12 <= len(data):
                    magic, nodetype, totlen, hdr_crc = struct.unpack_from(f"{endian}HHII", data, idx)
                    if (
                        magic == 0x1985
                        and nodetype in {0xE001, 0xE002, 0xC003, 0x2004, 0x2005, 0xE008, 0xE009}
                        and 12 <= totlen <= 65536
                        and idx + totlen <= len(data)
                        and hdr_crc == _jffs2_crc32(data[idx : idx + 8])
                    ):
                        dest = output_dir / f"{label}_0x{idx:x}"
                        count = _extract_jffs2_at(data, idx, endian, dest, budget)
                        if count > 0:
                            filesystems.append(f"{label}@0x{idx:x}")
                            total_extracted += count
                            break
                        shutil.rmtree(dest, ignore_errors=True)
                idx = data.find(magic_bytes, idx + 2)

        # 3. CPIO (newc, crc, odc)
        for magic_bytes in (b"070701", b"070702", b"070707"):
            pos = 0
            while True:
                idx = data.find(magic_bytes, pos)
                if idx == -1:
                    break
                dest = output_dir / f"cpio_0x{idx:x}"
                count = _extract_cpio_at(data, idx, dest, budget)
                if count > 0:
                    filesystems.append(f"cpio@0x{idx:x}")
                    total_extracted += count
                    break
                shutil.rmtree(dest, ignore_errors=True)
                pos = idx + 6

        # 3b. CramFS (little-endian and big-endian)
        for endian, magic_bytes, label in (
            ("<", b"\x45\x3d\xcd\x28", "cramfs_le"),
            (">", b"\x28\xcd\x3d\x45", "cramfs_be"),
        ):
            pos = 0
            while True:
                idx = data.find(magic_bytes, pos)
                if idx == -1:
                    break
                if idx + 76 <= len(data) and data[idx + 16 : idx + 32] == b"Compressed ROMFS":
                    dest = output_dir / f"{label}_0x{idx:x}"
                    count = _extract_cramfs_at(data, idx, endian, dest, budget)
                    if count > 0:
                        filesystems.append(f"{label}@0x{idx:x}")
                        total_extracted += count
                        break
                    shutil.rmtree(dest, ignore_errors=True)
                pos = idx + 4

        # 3c. ext2 / ext3 / ext4
        ext_pos = 0
        while True:
            sig_idx = data.find(b"\x53\xef", ext_pos)
            if sig_idx == -1:
                break
            fs_start = sig_idx - 0x438
            if fs_start >= 0 and fs_start + 1288 <= len(data):
                dest = output_dir / f"extfs_0x{fs_start:x}"
                count = _extract_ext_at(data, fs_start, dest, budget)
                if count > 0:
                    filesystems.append(f"extfs@0x{fs_start:x}")
                    total_extracted += count
                    break
                shutil.rmtree(dest, ignore_errors=True)
            ext_pos = sig_idx + 2

        # 3d. UBI / UBIFS
        ubi_idx = data.find(_UBI_EC_MAGIC)
        if ubi_idx != -1:
            vols = _unwrap_ubi_volumes(data, ubi_idx)
            for v_i, vol_bytes in enumerate(vols):
                node_idx = vol_bytes.find(b"\x31\x18\x10\x06")
                if node_idx != -1:
                    dest = output_dir / f"ubi_vol{v_i}_0x{ubi_idx:x}"
                    count = _extract_ubifs_at(vol_bytes, node_idx, dest, budget)
                    if count > 0:
                        filesystems.append(f"ubifs@ubi_vol{v_i}")
                        total_extracted += count
                    else:
                        shutil.rmtree(dest, ignore_errors=True)
        if not any(fs.startswith("ubifs@") for fs in filesystems):
            ubifs_idx = data.find(b"\x31\x18\x10\x06")
            if ubifs_idx != -1:
                dest = output_dir / f"ubifs_0x{ubifs_idx:x}"
                count = _extract_ubifs_at(data, ubifs_idx, dest, budget)
                if count > 0:
                    filesystems.append(f"ubifs@0x{ubifs_idx:x}")
                    total_extracted += count
                else:
                    shutil.rmtree(dest, ignore_errors=True)

        # 4. Compressed embedded streams (gzip, xz, lzma, bz2, zstd) -> recurse up to _MAX_RECURSION_DEPTH
        if depth < _MAX_RECURSION_DEPTH:
            stream_sigs = (
                ("gzip", b"\x1f\x8b\x08"),
                ("xz", b"\xfd7zXZ\x00"),
                ("lzma", b"\x5d\x00\x00"),
                ("bz2", b"BZh"),
                ("zstd", b"\x28\xb5\x2f\xfd"),
            )
            max_out = min(_MAX_DECOMPRESSED_STREAM_BYTES, budget.remaining_bytes())
            if max_out > 0:
                for kind, sig in stream_sigs:
                    pos = 0
                    attempts = 0
                    while attempts < 16:
                        idx = data.find(sig, pos)
                        if idx == -1:
                            break
                        if kind == "lzma" and not _is_valid_lzma_alone_header(data, idx, max_out):
                            pos = idx + 1
                            continue
                        attempts += 1
                        decompressed = _bounded_decompress_stream(data, idx, kind, max_out)
                        if decompressed:
                            sub_dest = output_dir / f"{kind}_0x{idx:x}"
                            sub_count = self._scan_blob(
                                decompressed, sub_dest, budget, filesystems, depth + 1
                            )
                            if sub_count == 0:
                                sub_count = _extract_tar_bytes(decompressed, sub_dest, budget)
                                if sub_count > 0:
                                    filesystems.append(f"{kind}+tar@0x{idx:x}")
                            if sub_count > 0:
                                total_extracted += sub_count
                                break
                            shutil.rmtree(sub_dest, ignore_errors=True)
                        pos = idx + len(sig)

        return total_extracted


# ---------------------------------------------------------------------------
# Capabilities & Public Entrypoint
# ---------------------------------------------------------------------------


def get_extractor_capabilities(settings: Settings) -> dict[str, object]:
    """Report available extraction engines for /api/health."""
    docker_avail = DockerBinwalkExtractor.is_available(settings.docker_image)
    archive_iso = (
        "unisolated_python_archive_fallback"
        if (not docker_avail and settings.allow_unisolated_archive_fallback)
        else "docker_required_fail_closed"
    )
    return {
        "configured_mode": settings.extractor_mode,
        "fail_closed_default": True,
        "allow_unisolated_fallback": settings.allow_unisolated_fallback,
        "allow_unisolated_archive_fallback": settings.allow_unisolated_archive_fallback,
        "docker_available": docker_avail,
        "docker_image": settings.docker_image,
        "local_binwalk_available": LocalBinwalkExtractor.is_available(),
        "python_static_available": True,
        "archive_preprocessing_isolation": archive_iso,
        "archive_preprocessing_available": docker_avail or settings.allow_unisolated_archive_fallback,
        "supported_archive_formats": ["rar", "zip", "7z", "tar.gz", "tgz"],
        "supported_firmware_formats": [
            "bin",
            "img",
            "dav",
            "trx",
            "chk",
            "rom",
            "fw",
            "fwp",
            "rfw",
            "upg",
            "stk",
            "dlf",
            "bix",
            "rmt",
            "enc",
            "sqsh",
            "squashfs",
            "cramfs",
            "jffs2",
            "ubi",
            "ubifs",
            "ext4",
            "ext3",
            "ext2",
            "cpio",
            "gz",
            "img.gz",
            "xz",
            "bz2",
            "lzma",
            "zst",
        ],
    }


def extract_firmware(
    firmware_path: Path,
    output_dir: Path,
    settings: Settings,
) -> ExtractionResult:
    """Extract a firmware image with fail-closed Docker isolation by default."""
    if not firmware_path.is_file():
        raise ExtractionError(f"Firmware file not found: {firmware_path}")

    mode = settings.extractor_mode
    if mode == "docker":
        if DockerBinwalkExtractor.is_available(settings.docker_image):
            result = DockerBinwalkExtractor().extract(firmware_path, output_dir, settings)
        elif settings.allow_unisolated_fallback:
            result = PythonStaticExtractor().extract(firmware_path, output_dir, settings)
            result.warnings.append(
                "Docker unavailable; ran unisolated pure-Python static fallback (IRONROOT_ALLOW_UNISOLATED_FALLBACK=1)."
            )
        else:
            raise ExtractionError(
                "Docker isolation is required but unavailable; refusing unisolated host extraction "
                "(set IRONROOT_ALLOW_UNISOLATED_FALLBACK=1 for local dev only)."
            )
    elif mode == "local_binwalk":
        result = LocalBinwalkExtractor().extract(firmware_path, output_dir, settings)
    elif mode == "python_static":
        result = PythonStaticExtractor().extract(firmware_path, output_dir, settings)
    elif mode == "auto":
        if DockerBinwalkExtractor.is_available(settings.docker_image):
            result = DockerBinwalkExtractor().extract(firmware_path, output_dir, settings)
        elif settings.allow_unisolated_fallback:
            result = PythonStaticExtractor().extract(firmware_path, output_dir, settings)
            result.warnings.append(
                "Docker unavailable; ran unisolated pure-Python static fallback (IRONROOT_ALLOW_UNISOLATED_FALLBACK=1)."
            )
        else:
            raise ExtractionError(
                "Docker isolation is required but unavailable; refusing unisolated host extraction "
                "(set IRONROOT_ALLOW_UNISOLATED_FALLBACK=1 for local dev only)."
            )
    else:
        raise ExtractionError(f"Unknown IRONROOT_EXTRACTOR_MODE: {mode}")

    sanitize_extracted_tree(output_dir)
    if _count_regular_files(output_dir) == 0:
        raise UnsupportedFirmwareError(
            "Unsupported firmware format: extraction completed with zero regular files."
        )
    return result

"""Isolated static firmware extraction module.

Engine priority (when mode == 'auto'):
  1. DockerBinwalkExtractor  (hardened container, no network, no privileges, ro input)
  2. LocalBinwalkExtractor   (local binwalk CLI when Docker image is unavailable)
  3. PythonStaticExtractor   (pure-Python fallback: SquashFS v4, JFFS2 LE/BE, CPIO)

Safety invariant: extracted firmware files are never executed, booted, or imported.
"""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import math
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
    except Exception:
        return False
    os.chmod(target, 0o644)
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
                    return None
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
_HIKVISION_MAGICS = (b"SWKH", b"HKWS")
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


def _detect_unsupported_filesystem(data: bytes) -> Optional[str]:
    """Identify known unsupported router filesystems so they are never mislabeled as encrypted."""
    head = data[:4096]
    if b"\x31\x18\x10\x06" in head:
        return (
            "Unsupported filesystem detected (UBIFS). IronRoot currently extracts SquashFS v3/v4, "
            "JFFS2, CPIO, gzip/LZMA/XZ/BZ2/Zstd streams, and standard D-Link SHRS containers."
        )
    if len(data) >= 0x440 and data[0x438:0x43A] == b"\x53\xef":
        return (
            "Unsupported filesystem detected (ext2/ext3/ext4). IronRoot currently extracts SquashFS v3/v4, "
            "JFFS2, CPIO, gzip/LZMA/XZ/BZ2/Zstd streams, and standard D-Link SHRS containers."
        )
    if len(data) >= 0x404 and data[0x400:0x404] == b"\x10\x20\xf5\xf2":
        return (
            "Unsupported filesystem detected (F2FS). IronRoot currently extracts SquashFS v3/v4, "
            "JFFS2, CPIO, gzip/LZMA/XZ/BZ2/Zstd streams, and standard D-Link SHRS containers."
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
    """Return True if data starts with a Hikvision XOR-obfuscated SWKH/HKWS header."""
    return len(data) >= 32 and _xor_repeat(data[:4], _HIKVISION_XOR_KEY) in _HIKVISION_MAGICS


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
    extracted = 0
    member_idx = 0
    try:
        with zipfile.ZipFile(io.BytesIO(patched), mode="r") as zf:
            dest_root.mkdir(parents=True, exist_ok=True)
            for info in zf.infolist():
                if info.is_dir():
                    continue
                unix_mode = info.external_attr >> 16
                if stat.S_ISLNK(unix_mode):
                    continue
                if safe_join_within(dest_root, info.filename) is None:
                    continue
                cap = min(budget.remaining_bytes(), 256 * 1024 * 1024)
                if cap <= 0:
                    raise ExtractionError(
                        f"Extraction exceeded maximum extracted size limit ({budget.max_bytes} bytes)."
                    )
                with zf.open(info, "r") as member_fh:
                    payload = member_fh.read(cap + 1)
                if len(payload) > cap:
                    raise ExtractionError(
                        f"Extraction exceeded maximum extracted size limit ({budget.max_bytes} bytes)."
                    )
                if _safe_write_file(dest_root, info.filename, payload, budget):
                    extracted += 1
                    member_idx += 1
                    if len(payload) >= 64:
                        sub_dest = dest_root / f"dh_member_{member_idx}"
                        sub_count = scanner_fn(payload, sub_dest, budget, filesystems, depth=1)
                        if sub_count > 0:
                            extracted += sub_count
                        else:
                            shutil.rmtree(sub_dest, ignore_errors=True)
    except ExtractionError:
        raise
    except (zipfile.BadZipFile, RuntimeError, OSError, ValueError):
        return extracted
    return extracted


def _detect_encrypted_firmware(data: bytes) -> Optional[str]:
    """Identify known encrypted vendor containers or uniformly high-entropy blobs."""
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
        data = firmware_path.read_bytes()
        budget = SafeWriteBudget(
            max_bytes=settings.max_extracted_bytes,
            max_files=settings.max_extracted_files,
        )
        filesystems: list[str] = []
        warnings = [
            "Extraction ran via pure-Python static extractor (Docker/binwalk unavailable)."
        ]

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
        elif data.startswith(_DAHUA_DH_ZIP_MAGIC):
            dh_dest = output_dir / "dahua_dh_root"
            dh_count = _extract_dh_zip_bounded(
                data, dh_dest, budget, self._scan_blob, filesystems
            )
            if dh_count > 0:
                filesystems.insert(0, "dahua_dh_zip@0x0")
                warnings.append(
                    "Unpacked Dahua DH-patched ZIP (.dav) firmware container statically."
                )
            else:
                shutil.rmtree(dh_dest, ignore_errors=True)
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
                "Unsupported firmware format: no SquashFS, JFFS2, CPIO, or extractable archive found."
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
            "jffs2",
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

"""Static file-tree walker and file classifier for extracted firmware."""

from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path

from backend.models import FileType, InventoryFile

_CHUNK_SIZE = 64 * 1024
_HEADER_SIZE = 4096

_SO_RE = re.compile(r"\.so(\.\d+)*$", re.IGNORECASE)

_LIBRARY_SUFFIXES = frozenset({".a", ".ko", ".dll", ".dylib"})

_BINARY_MAGICS = (
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",  # Mach-O 32 BE
    b"\xfe\xed\xfa\xcf",  # Mach-O 64 BE
    b"\xce\xfa\xed\xfe",  # Mach-O 32 LE
    b"\xcf\xfa\xed\xfe",  # Mach-O 64 LE
    b"MZ",                # PE
    b"\x27\x05\x19\x56",  # U-Boot uImage
    b"\x1bLua",           # Lua bytecode
    b"\xca\xfe\xba\xbe",  # Java class / Fat Mach-O
)

_BINARY_SUFFIXES = frozenset({".elf", ".exe", ".pyc", ".out"})

_WEB_SUFFIXES = frozenset(
    {
        ".html",
        ".htm",
        ".xhtml",
        ".css",
        ".js",
        ".mjs",
        ".cjs",
        ".jsx",
        ".ts",
        ".tsx",
        ".php",
        ".asp",
        ".aspx",
        ".jsp",
        ".cgi",
        ".svg",
        ".ico",
        ".woff",
        ".woff2",
        ".ttf",
        ".eot",
        ".png",
        ".jpg",
        ".jpeg",
        ".gif",
        ".webp",
    }
)

_CONFIG_BASENAMES = frozenset(
    {
        "passwd",
        "shadow",
        "group",
        "hosts",
        "fstab",
        "inittab",
        "profile",
        "crontab",
        "rc.local",
        "makefile",
        "readme",
        "license",
        "dropbear",
        "network",
        "wireless",
        "firewall",
        "system",
        "dhcp",
        "uhttpd",
    }
)

_CONFIG_SUFFIXES = frozenset(
    {
        ".conf",
        ".cfg",
        ".cnf",
        ".ini",
        ".json",
        ".yaml",
        ".yml",
        ".xml",
        ".toml",
        ".env",
        ".properties",
        ".txt",
        ".md",
        ".sh",
        ".ash",
        ".bash",
        ".rc",
        ".init",
        ".service",
        ".rules",
        ".pem",
        ".crt",
        ".cer",
        ".key",
        ".pub",
        ".csr",
        ".ovpn",
        ".lua",
        ".py",
        ".pl",
        ".awk",
        ".sed",
        ".sql",
        ".csv",
        ".log",
        ".list",
        ".control",
        ".status",
    }
)


def _is_likely_text(header: bytes) -> bool:
    if not header:
        return False
    if header.startswith(b"#!"):
        return True
    if b"\x00" in header:
        return False
    try:
        header.decode("utf-8")
    except UnicodeDecodeError:
        # Allow partial multibyte sequence at the header boundary.
        try:
            header[:-3].decode("utf-8")
        except UnicodeDecodeError:
            return False

    printable = 0
    for b in header:
        if b in (9, 10, 13) or 32 <= b <= 126 or b >= 0x80:
            printable += 1
    return (printable / len(header)) >= 0.85


def classify_file(path: Path, header: bytes) -> FileType:
    """Classify a single extracted file.

    Priority order prevents misclassifying ELF `.so` libraries or ELF `.cgi` executables.
    """
    name = path.name
    name_lower = name.lower()
    suffix = path.suffix.lower()
    parent_parts = {p.lower() for p in path.parts[:-1]}

    # 1. Library
    if _SO_RE.search(name_lower) or suffix in _LIBRARY_SUFFIXES:
        return "library"
    if (
        header.startswith(b"\x7fELF")
        and name_lower.startswith("lib")
        and bool(parent_parts & {"lib", "lib64"})
    ):
        return "library"

    # 2. Binary
    if any(header.startswith(magic) for magic in _BINARY_MAGICS) or suffix in _BINARY_SUFFIXES:
        return "binary"

    # 3. Web resource
    if suffix in _WEB_SUFFIXES:
        return "web_resource"

    # 4. Config / text
    if name_lower in _CONFIG_BASENAMES or suffix in _CONFIG_SUFFIXES or _is_likely_text(header):
        return "config_text"

    # 5. Other
    return "other"


def _hash_and_peek(path: Path) -> tuple[str, bytes]:
    digest = hashlib.sha256()
    header = b""
    with open(path, "rb") as fh:
        first = True
        while True:
            chunk = fh.read(_CHUNK_SIZE)
            if not chunk:
                break
            if first:
                header = chunk[:_HEADER_SIZE]
                first = False
            digest.update(chunk)
    return digest.hexdigest(), header


def build_inventory(extracted_dir: Path) -> list[InventoryFile]:
    """Walk extracted_dir safely (no symlink traversal) and classify every regular file."""
    if not extracted_dir.exists():
        return []

    root_resolved = extracted_dir.resolve()
    items: list[InventoryFile] = []

    for dirpath, _dirnames, filenames in os.walk(extracted_dir, followlinks=False):
        dp = Path(dirpath)
        for name in filenames:
            full_path = dp / name
            if os.path.islink(full_path):
                continue
            try:
                st = os.lstat(full_path)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            try:
                resolved = full_path.resolve()
            except OSError:
                continue
            if not resolved.is_relative_to(root_resolved):
                continue

            rel_path = full_path.relative_to(extracted_dir).as_posix()
            sha256_hex, header = _hash_and_peek(full_path)
            file_type = classify_file(Path(rel_path), header)
            items.append(
                InventoryFile(
                    relative_path=rel_path,
                    file_type=file_type,
                    size=st.st_size,
                    sha256=sha256_hex,
                )
            )

    items.sort(key=lambda item: item.relative_path)
    return items

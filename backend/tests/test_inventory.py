"""Unit tests for Stage 1 file tree inventory and classification."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path

from backend.inventory import build_inventory


def test_build_inventory_classifies_all_types_and_skips_symlinks(tmp_path: Path) -> None:
    root = tmp_path / "extracted"
    (root / "bin").mkdir(parents=True)
    (root / "lib").mkdir(parents=True)
    (root / "etc").mkdir(parents=True)
    (root / "www").mkdir(parents=True)

    samples = {
        "bin/busybox": (b"\x7fELF\x02\x01\x01" + b"\x00" * 50, "binary"),
        "www/status.cgi": (b"\x7fELF\x01\x01\x01" + b"\x00" * 50, "binary"),
        "lib/libcrypto.so.1.1": (b"\x7fELF\x02\x01\x01" + b"\x00" * 50, "library"),
        "lib/netfilter.ko": (b"\x7fELF\x02\x01\x01" + b"\x00" * 50, "library"),
        "etc/passwd": (b"root:x:0:0:root:/root:/bin/ash\n", "config_text"),
        "etc/app.conf": (b"port=80\ndebug=true\n", "config_text"),
        "bin/startup": (b"#!/bin/sh\n/usr/sbin/httpd\n", "config_text"),
        "www/index.html": (b"<html><body>Hello</body></html>", "web_resource"),
        "www/app.js": (b"console.log('hi');", "web_resource"),
        "www/style.css": (b"body { color: #fff; }", "web_resource"),
        "blob.dat": (bytes(range(256)), "other"),
    }

    for rel, (content, _expected_type) in samples.items():
        target = root / rel
        target.write_bytes(content)

    # Add an escaping symlink that must be ignored.
    outside = tmp_path / "host_secret.txt"
    outside.write_text("secret", encoding="utf-8")
    os.symlink(outside, root / "etc" / "symlink_escape.conf")

    inventory = build_inventory(root)
    by_path = {item.relative_path: item for item in inventory}

    assert set(by_path.keys()) == set(samples.keys())
    assert "etc/symlink_escape.conf" not in by_path

    for rel, (content, expected_type) in samples.items():
        rec = by_path[rel]
        assert rec.file_type == expected_type, f"{rel}: got {rec.file_type}, want {expected_type}"
        assert rec.size == len(content)
        assert rec.sha256 == hashlib.sha256(content).hexdigest()

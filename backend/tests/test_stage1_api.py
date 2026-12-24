"""End-to-end API tests for Stage 1 (Upload + Extraction + Inventory)."""

from __future__ import annotations

import gzip
import hashlib
from pathlib import Path

from fastapi.testclient import TestClient

from backend.main import app
from backend.tests.test_extractor import build_squashfs_v4


def test_health_endpoint(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")

    with TestClient(app) as client:
        resp = client.get("/api/health")
        assert resp.status_code == 200
        body = resp.json()
        assert body["status"] == "ok"
        assert body["extractor_capabilities"]["python_static_available"] is True


def test_upload_rejects_invalid_extension_and_empty_file(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")

    with TestClient(app) as client:
        bad_ext = client.post(
            "/api/scans",
            files={"file": ("notes.txt", b"hello", "text/plain")},
        )
        assert bad_ext.status_code == 400

        empty = client.post(
            "/api/scans",
            files={"file": ("empty.bin", b"", "application/octet-stream")},
        )
        assert empty.status_code == 400


def test_stage1_upload_extract_inventory_end_to_end(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")

    sqfs = build_squashfs_v4(
        {
            "bin/busybox": b"\x7fELF\x02\x01\x01" + b"\x00" * 64,
            "lib/libc.so.0": b"\x7fELF\x02\x01\x01" + b"\x00" * 64,
            "etc/passwd": b"root:x:0:0:root:/root:/bin/ash\n",
            "www/index.html": b"<!doctype html><h1>OpenWrt Test</h1>",
        }
    )
    fw_bytes = b"\x00" * 128 + sqfs
    expected_sha256 = hashlib.sha256(fw_bytes).hexdigest()

    with TestClient(app) as client:
        post_resp = client.post(
            "/api/scans",
            files={"file": ("openwrt_test.img", fw_bytes, "application/octet-stream")},
            data={"device_info": "OpenWrt x86 test image"},
        )
        assert post_resp.status_code == 202
        created = post_resp.json()
        scan_id = created["scan_id"]
        assert created["sha256"] == expected_sha256
        assert created["device_info"] == "OpenWrt x86 test image"

        # TestClient runs BackgroundTasks before returning from POST.
        status_resp = client.get(f"/api/scans/{scan_id}")
        assert status_resp.status_code == 200
        scan = status_resp.json()
        assert scan["status"] == "completed", scan.get("error_message")
        assert scan["progress"] == 100
        assert scan["extraction_attempted"] is True
        assert scan["extraction_succeeded"] is True
        assert scan["extracted_files_count"] == 4
        assert scan["duration_seconds"] is not None and scan["duration_seconds"] >= 0
        assert scan["inventory_summary"] == {
            "total": 4,
            "binary": 1,
            "config_text": 1,
            "library": 1,
            "web_resource": 1,
            "other": 0,
        }

        inv_resp = client.get(f"/api/scans/{scan_id}/inventory")
        assert inv_resp.status_code == 200
        inv = inv_resp.json()
        assert inv["total"] == 4
        assert len(inv["files"]) == 4

        inv_bin = client.get(f"/api/scans/{scan_id}/inventory?file_type=binary")
        assert inv_bin.status_code == 200
        assert inv_bin.json()["total"] == 1
        assert inv_bin.json()["files"][0]["relative_path"].endswith("bin/busybox")

        findings_resp = client.get(f"/api/scans/{scan_id}/findings")
        assert findings_resp.status_code == 200
        assert findings_resp.json()["scan_id"] == scan_id

        missing_resp = client.get("/api/scans/does-not-exist")
        assert missing_resp.status_code == 404


def test_gzip_firmware_upload_produces_real_findings(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")

    sqfs = build_squashfs_v4(
        {
            "bin/busybox": b"\x7fELF\x01\x01\x01" + b"\x00" * 32 + b"BusyBox v1.7.2",
            "etc/app.conf": b"option enable_telnet '1'\npassword = RouterPass42\n",
            "etc/init.d/telnet": b"#!/bin/sh\ntelnetd -l /bin/sh\n",
        }
    )
    gz_bytes = gzip.compress(b"\x00" * 64 + sqfs)

    with TestClient(app) as client:
        resp = client.post(
            "/api/scans",
            files={"file": ("openwrt-squashfs-combined.img.gz", gz_bytes, "application/gzip")},
            data={"device_info": "OpenWrt x86 gz test"},
        )
        assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]

        scan = client.get(f"/api/scans/{scan_id}").json()
        assert scan["status"] == "completed", scan.get("error_message")
        assert scan["extracted_files_count"] == 3
        assert sum(scan["severity_summary"].values()) > 0

        findings = client.get(f"/api/scans/{scan_id}/findings").json()["findings"]
        categories = {f["category"] for f in findings}
        assert "component_cve" in categories
        assert "insecure_config" in categories
        assert "secrets" in categories
        assert "yara_pattern" in categories
        assert all("RouterPass42" not in f["evidence"] for f in findings)

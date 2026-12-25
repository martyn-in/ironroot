"""Unit and API tests for Stage 5 (ML triage), Stage 6 (Risk scoring), and Stage 8 (Validation)."""

from __future__ import annotations

import json
import os
import struct
from pathlib import Path

from fastapi.testclient import TestClient

from backend.config import Settings
from backend.database.db import get_connection, init_db
from backend.database.repository import create_scan, get_scan
from backend.inventory import build_inventory
from backend.main import app
from backend.models import Finding
from backend.pipeline import run_pipeline, run_scanners_concurrent
from backend.scanners import ScanContext
from backend.scanners.ml_triage import MLTriageScanner, extract_binary_features
from backend.scanners.risk_scoring import (
    CATEGORY_REMEDIATIONS,
    RemediationEngine,
    RiskScorer,
    RiskScoringEngine,
)
from backend.tests.test_extractor import build_squashfs_v4
from backend.validation import (
    compute_extraction_success_rate,
    compute_fpr,
    compute_precision,
)


def _make_elf64(num_sections: int, payload: bytes) -> bytes:
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    shoff = 64 + len(payload)
    ehdr = e_ident + struct.pack(
        "<HHIQQQIHHHHHH",
        2,       # ET_EXEC
        62,      # EM_X86_64
        1,       # EV_CURRENT
        0x400000,
        0,       # e_phoff
        shoff,   # e_shoff
        0,
        64,      # e_ehsize
        56,
        0,
        64,      # e_shentsize
        num_sections,
        0,
    )
    shdrs = b"\x00" * (64 * num_sections)
    return ehdr + payload + shdrs


def test_stage5_ml_triage_flags_outlier_as_review_priority(tmp_path: Path) -> None:
    ext = tmp_path / "ext"
    bin_dir = ext / "bin"
    bin_dir.mkdir(parents=True)

    # 9 similar small, low-entropy ELFs
    for i in range(9):
        (bin_dir / f"util_{i}").write_bytes(_make_elf64(2, b"\x00" * 512))
    # 1 large, high-entropy ELF with many sections
    (bin_dir / "outlier_daemon").write_bytes(_make_elf64(24, os.urandom(32768)))

    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "ironroot.db",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
    )
    init_db(settings.db_path)

    feats = extract_binary_features(bin_dir / "outlier_daemon")
    assert feats["elf_section_count"] == 24
    assert feats["arch_name"] == "x64"
    assert float(feats["entropy"]) > 6.5

    inv = build_inventory(ext)
    ctx = ScanContext(
        scan_id="mltest01",
        firmware_path=tmp_path / "fw.img",
        extracted_dir=ext,
        inventory=inv,
        settings=settings,
    )
    findings = MLTriageScanner().run(ctx)
    assert len(findings) >= 1
    assert any("outlier_daemon" in f.evidence for f in findings)
    for f in findings:
        assert f.category == "ml_anomaly"
        assert f.severity == "unknown"
        assert f.confidence == "low"
        assert f.status == "requires_review"
        assert "review priority" in f.evidence.lower()
        assert "not a maliciousness verdict" in f.evidence.lower()


def test_stage5_ml_triage_skips_when_fewer_than_five_binaries(tmp_path: Path) -> None:
    ext = tmp_path / "ext"
    ext.mkdir()
    for i in range(4):
        (ext / f"b{i}").write_bytes(_make_elf64(2, b"\x00" * 128))
    inv = build_inventory(ext)
    ctx = ScanContext(
        scan_id="mlsmall",
        firmware_path=tmp_path / "fw.img",
        extracted_dir=ext,
        inventory=inv,
        settings=Settings(data_dir=tmp_path / "d", db_path=tmp_path / "d" / "x.db"),
    )
    assert MLTriageScanner().run(ctx) == []


def test_stage6_risk_scoring_keeps_fields_separate_and_sorts() -> None:
    raw = [
        Finding(
            finding_id="f-low",
            scan_id="s1",
            category="yara_pattern",
            severity="low",
            confidence="high",
            priority="",
            evidence="low item",
            status="requires_review",
            remediation="",
        ),
        Finding(
            finding_id="f-crit-high",
            scan_id="s1",
            category="secrets",
            severity="critical",
            confidence="high",
            priority="",
            evidence="crit item",
            status="requires_review",
            remediation="",
        ),
        Finding(
            finding_id="f-high-low",
            scan_id="s1",
            category="component_cve",
            severity="high",
            confidence="low",
            priority="",
            evidence="high low-conf item",
            status="requires_review",
            remediation="Custom remediation text.",
        ),
        Finding(
            finding_id="f-unknown",
            scan_id="s1",
            category="component_cve",
            severity="unknown",
            confidence="low",
            priority="",
            evidence="unscored item",
            status="requires_review",
            remediation="",
        ),
    ]

    scored = RiskScorer().apply(raw)
    assert [f.finding_id for f in scored] == ["f-crit-high", "f-high-low", "f-unknown", "f-low"]

    by_id = {f.finding_id: f for f in scored}
    assert by_id["f-crit-high"].severity == "critical"
    assert by_id["f-crit-high"].confidence == "high"
    assert by_id["f-crit-high"].priority == "P1 - Immediate"
    assert by_id["f-crit-high"].remediation == CATEGORY_REMEDIATIONS["secrets"]

    assert by_id["f-high-low"].priority == "P3 - Medium"
    assert by_id["f-high-low"].remediation == "Custom remediation text."

    assert by_id["f-unknown"].severity == "unknown"
    assert by_id["f-unknown"].priority == "P3 - Medium"

    assert by_id["f-low"].priority == "P4 - Low"

    # Also test Box 6 and Box 7 engines independently
    prio_only = RiskScoringEngine().score(raw)
    assert [f.finding_id for f in prio_only] == ["f-crit-high", "f-high-low", "f-unknown", "f-low"]
    assert prio_only[0].remediation == ""
    remediated = RemediationEngine().attach(prio_only)
    assert remediated[0].remediation == CATEGORY_REMEDIATIONS["secrets"]


def test_concurrent_scanner_execution_preserves_order(tmp_path: Path) -> None:
    class DummyScanner:
        def __init__(self, name: str, fid: str) -> None:
            self.name = name
            self._fid = fid

        def run(self, context: ScanContext) -> list[Finding]:
            return [
                Finding(
                    finding_id=self._fid,
                    scan_id=context.scan_id,
                    category="insecure_config",
                    severity="low",
                    confidence="low",
                    priority="",
                    evidence=f"from {self.name}",
                    status="requires_review",
                    remediation="",
                )
            ]

    ctx = ScanContext(
        scan_id="par01",
        firmware_path=tmp_path / "fw.img",
        extracted_dir=tmp_path,
        inventory=[],
        settings=Settings(data_dir=tmp_path / "d", db_path=tmp_path / "d" / "x.db"),
    )
    out, failed = run_scanners_concurrent(
        [DummyScanner("a", "f-a"), DummyScanner("b", "f-b"), DummyScanner("c", "f-c")],
        ctx,
    )
    assert [f.finding_id for f in out] == ["f-a", "f-b", "f-c"]
    assert failed == []


def test_legacy_db_migration_preserves_rows_and_enables_new_statuses(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    with get_connection(db_path) as conn:
        conn.executescript(
            """
            CREATE TABLE scans (
                scan_id TEXT PRIMARY KEY,
                filename TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                device_info TEXT,
                status TEXT NOT NULL CHECK (
                    status IN ('queued', 'extracting', 'inventorying', 'scanning', 'completed', 'failed')
                ),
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
            INSERT INTO scans (scan_id, filename, sha256, file_size, status, created_at)
            VALUES ('old1', 'old.bin', 'abc', 100, 'completed', '2026-01-01T00:00:00+00:00');
            """
        )

    init_db(db_path)
    rec = get_scan(db_path, "old1")
    assert rec is not None and rec.filename == "old.bin" and rec.failed_stages == []


def test_pipeline_unsupported_and_partial_states(tmp_path: Path, monkeypatch) -> None:
    cfg = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "ironroot.db",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        rules_dir=Path(__file__).resolve().parent.parent / "rules",
        extractor_mode="python_static",
    )
    init_db(cfg.db_path)

    # 1. Unsupported firmware -> status == 'unsupported'
    u_dir = cfg.uploads_dir / "unsup1"
    u_dir.mkdir(parents=True)
    (u_dir / "unknown.bin").write_bytes(b"\xde\xad\xbe\xef" * 64)
    create_scan(cfg.db_path, scan_id="unsup1", filename="unknown.bin", sha256="x", file_size=256)
    run_pipeline("unsup1", cfg)
    u_rec = get_scan(cfg.db_path, "unsup1")
    assert u_rec is not None and u_rec.status == "unsupported"

    # 2. One scanner raises -> status == 'partial', failed_stages populated, other findings kept
    class BoomScanner:
        name = "boom_scanner"

        def run(self, _ctx: ScanContext) -> list[Finding]:
            raise RuntimeError("simulated crash")

    import backend.pipeline as pl

    orig_defaults = pl.default_scanners
    monkeypatch.setattr(pl, "default_scanners", lambda: [*orig_defaults(), BoomScanner()])

    p_dir = cfg.uploads_dir / "part1"
    p_dir.mkdir(parents=True)
    sqfs = build_squashfs_v4({"etc/app.conf": b"option enable_telnet '1'\n"})
    (p_dir / "partial.img").write_bytes(b"\x00" * 64 + sqfs)
    create_scan(cfg.db_path, scan_id="part1", filename="partial.img", sha256="y", file_size=len(sqfs) + 64)
    run_pipeline("part1", cfg)
    p_rec = get_scan(cfg.db_path, "part1")
    assert p_rec is not None
    assert p_rec.status == "partial"
    assert p_rec.isolation_mode == "unisolated_python_static"
    assert any("boom_scanner" in s for s in p_rec.failed_stages)
    assert sum(p_rec.severity_summary.model_dump().values()) > 0


def test_stage8_validation_helpers_and_endpoint(tmp_path: Path, monkeypatch) -> None:
    assert compute_precision(0, 0) == "N/A"
    assert compute_precision(9, 1) == 0.9
    assert compute_fpr(0, 0) == "N/A"
    assert compute_fpr(0, 10) == 0.0
    assert compute_fpr(1, 9) == 0.1
    assert compute_extraction_success_rate(0, 0) == "N/A"
    assert compute_extraction_success_rate(3, 3) == 1.0

    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")

    with TestClient(app) as client:
        resp = client.get("/api/validation")
        assert resp.status_code == 200
        body = resp.json()

        # Unlabelled operational telemetry must NOT report FPR.
        op = body["operational"]
        assert "controlled_fpr" not in op
        assert "false_positive_rate" not in op

        bench = body["benchmark"]
        assert bench["extraction_attempted"] == 3
        assert bench["extraction_succeeded"] == 3
        assert bench["extraction_success_rate"] == 1.0
        assert bench["true_positive_count"] > 0
        assert isinstance(bench["precision"], float) and bench["precision"] >= 0.8
        assert bench["controlled_benign_units"] == 3
        assert bench["controlled_fpr"] == 0.0
        assert bench["scan_duration_seconds"] >= 0
        assert set(bench["architectures_verified"]) >= {"ARM", "MIPS", "x64"}

        ml_val = bench["ml_validation"]
        ds = ml_val["dataset"]
        assert ds["total_binaries"] == 20
        assert ds["labeled_outliers"] == 2
        assert ds["review_budget_k"] == 2
        comp = ml_val["comparison"]
        ml_row = comp["ml_isolation_forest"]
        assert ml_row["recall_at_k"] > comp["baseline_file_size"]["recall_at_k"]
        assert ml_row["recall_at_k"] > comp["baseline_alphabetical"]["recall_at_k"]
        assert ml_row["recall_at_k"] > comp["baseline_random_expected"]["recall_at_k"]


def test_chunked_upload_reassembly_and_cleanup(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")
    monkeypatch.setenv("IRONROOT_ALLOW_UNISOLATED_FALLBACK", "1")
    monkeypatch.setenv("IRONROOT_SYNC_PIPELINE", "1")
    monkeypatch.delenv("BLOB_READ_WRITE_TOKEN", raising=False)
    monkeypatch.delenv("VERCEL_BLOB_READ_WRITE_TOKEN", raising=False)
    monkeypatch.delenv("BLOB_STORE_ID", raising=False)

    sqfs = b"\x00" * 64 + build_squashfs_v4(
        {"etc/app.conf": b"option enable_telnet '1'\npassword = ChunkedSecret123\n"}
    )
    mid = len(sqfs) // 2
    part0, part1 = sqfs[:mid], sqfs[mid:]
    upload_id = "a" * 32

    with TestClient(app) as client:
        bad = client.put("/api/uploads/bad-id/parts/0", content=b"abc")
        assert bad.status_code == 400

        r0 = client.put(f"/api/uploads/{upload_id}/parts/0", content=part0)
        assert r0.status_code == 200 and r0.json()["size"] == len(part0)

        r1 = client.put(f"/api/uploads/{upload_id}/parts/1", content=part1)
        assert r1.status_code == 200 and r1.json()["size"] == len(part1)

        done = client.post(
            f"/api/uploads/{upload_id}/complete",
            json={"filename": "chunked_test.img", "total_parts": 2, "device_info": "chunk test"},
        )
        assert done.status_code == 202
        body = done.json()
        assert body["status"] == "completed"
        assert body["file_size"] == len(sqfs)
        assert body["extracted_files_count"] == 1
        assert isinstance(body["findings"], list) and len(body["findings"]) >= 1

        # Verify staging chunks and extracted artifacts were cleaned up.
        assert not (tmp_path / "data" / "uploads" / "_chunks" / upload_id).exists()
        assert not (tmp_path / "data" / "uploads" / body["scan_id"]).exists()
        assert not (tmp_path / "data" / "extracted" / body["scan_id"]).exists()

        # Verify cold read routes succeed.
        assert client.get(f"/api/scans/{body['scan_id']}").status_code == 200
        assert client.get(f"/api/scans/{body['scan_id']}/findings").status_code == 200


def test_pipeline_all_scanner_failure_matrix(tmp_path: Path, monkeypatch) -> None:
    """Verify full status matrix: 5/0=completed, 4/1..1/4=partial, 0/5=failed."""
    import backend.pipeline as pl

    cfg = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "matrix.db",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        extractor_mode="python_static",
    )
    init_db(cfg.db_path)
    sqfs = b"\x00" * 64 + build_squashfs_v4({"etc/app.conf": b"option enable_telnet '1'\n"})

    class OkScanner:
        def __init__(self, name: str) -> None:
            self.name = name

        def run(self, ctx: ScanContext) -> list[Finding]:
            return [
                Finding(
                    finding_id=f"ok-{ctx.scan_id}-{self.name}",
                    scan_id=ctx.scan_id,
                    category="insecure_config",
                    severity="high",
                    confidence="high",
                    priority="P2",
                    evidence=f"ok finding from {self.name}",
                    status="requires_review",
                    remediation="fix",
                )
            ]

    class FailScanner:
        def __init__(self, name: str) -> None:
            self.name = name

        def run(self, _ctx: ScanContext) -> list[Finding]:
            raise RuntimeError(f"{self.name} exploded")

    cases = [
        ("m_5_0", 5, 0, "completed"),
        ("m_4_1", 4, 1, "partial"),
        ("m_3_2", 3, 2, "partial"),
        ("m_2_3", 2, 3, "partial"),
        ("m_1_4", 1, 4, "partial"),
        ("m_0_5", 0, 5, "failed"),
    ]
    for scan_id, ok_count, fail_count, expected_status in cases:
        scanners = [OkScanner(f"ok_{i}") for i in range(ok_count)] + [
            FailScanner(f"fail_{i}") for i in range(fail_count)
        ]
        monkeypatch.setattr(pl, "default_scanners", lambda s=scanners: s)
        up = cfg.uploads_dir / scan_id
        up.mkdir(parents=True, exist_ok=True)
        (up / "fw.img").write_bytes(sqfs)
        create_scan(cfg.db_path, scan_id=scan_id, filename="fw.img", sha256="x", file_size=len(sqfs))
        run_pipeline(scan_id, cfg)
        rec = get_scan(cfg.db_path, scan_id)
        assert rec is not None
        assert rec.status == expected_status, f"{ok_count}/{fail_count} got {rec.status}"
        assert len(rec.failed_stages) == fail_count
        if expected_status == "failed":
            assert sum(rec.severity_summary.model_dump().values()) == 0
            assert rec.error_message and "All 5 security scanner module(s) failed" in rec.error_message
        else:
            assert sum(rec.severity_summary.model_dump().values()) == ok_count


def test_remediation_checklist_verification_and_priority_reason(tmp_path: Path, monkeypatch) -> None:
    monkeypatch.setenv("IRONROOT_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("IRONROOT_EXTRACTOR_MODE", "python_static")
    monkeypatch.setenv("IRONROOT_SYNC_PIPELINE", "1")

    sqfs = b"\x00" * 64 + build_squashfs_v4(
        {"etc/app.conf": b"option enable_telnet '1'\npassword = ChecklistSecret42\n"}
    )
    with TestClient(app) as client:
        resp = client.post("/api/scans", files={"file": ("chk.img", sqfs, "application/octet-stream")})
        assert resp.status_code == 202
        scan_id = resp.json()["scan_id"]
        findings = client.get(f"/api/scans/{scan_id}/findings").json()["findings"]
        assert len(findings) >= 2
        for f in findings:
            assert f["priority_reason"]
            assert isinstance(f["remediation_checklist"], list) and len(f["remediation_checklist"]) >= 2
            assert isinstance(f["verification_steps"], list) and len(f["verification_steps"]) >= 1

        val = client.get("/api/validation").json()["benchmark"]
        assert val.get("executed_at")
        assert val.get("benchmark_dataset", {}).get("firmware_cases") == 3
        assert val["ml_validation"].get("ml_limitations")

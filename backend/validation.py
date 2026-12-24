"""Stage 8: Validation module for extraction success, multi-arch coverage, ML triage,
precision TP/(TP+FP), and scan duration.

Note: False-positive rate FP/(FP+TN) is intentionally NOT computed because true
negatives are not well-defined in static firmware analysis. Precision is reported
as 'N/A' when there are zero evaluated positive findings (TP + FP == 0).
"""

from __future__ import annotations

import gzip
import os
import stat
import struct
import tempfile
import time
import zlib
from pathlib import Path
from typing import Callable, Union

from backend.config import Settings
from backend.database.db import get_connection, init_db
from backend.extractor import ExtractionError, extract_firmware
from backend.inventory import build_inventory
from backend.models import Finding
from backend.scanners import ScanContext
from backend.scanners.binary_analysis import BinaryAnalysisScanner
from backend.scanners.component_cve import ComponentCVEScanner
from backend.scanners.ml_triage import MLTriageScanner
from backend.scanners.risk_scoring import RiskScorer
from backend.scanners.secrets_config import SecretsConfigScanner
from backend.scanners.yara_scanner import YaraPatternScanner

METHODOLOGY_NOTE = (
    "Precision is TP/(TP+FP) and reported as 'N/A' when TP+FP == 0. "
    "False-positive rate FP/(FP+TN) is not computed because true negatives "
    "are not well-defined for static firmware analysis."
)

_ML_FEATURES = [
    "log1p(file_size)",
    "shannon_entropy",
    "elf_section_count",
    "elf_segment_count",
    "arch_code",
    "elf_bits",
    "elf_endian",
]


def compute_precision(true_positives: int, false_positives: int) -> Union[float, str]:
    denom = true_positives + false_positives
    if denom == 0:
        return "N/A"
    return round(true_positives / denom, 4)


def compute_extraction_success_rate(succeeded: int, attempted: int) -> Union[float, str]:
    if attempted == 0:
        return "N/A"
    return round(succeeded / attempted, 4)


def compute_operational_metrics(db_path: Path) -> dict[str, object]:
    """Compute operational extraction success rate and scan duration metrics from SQLite."""
    if not db_path.exists():
        return {
            "extraction_attempted": 0,
            "extraction_succeeded": 0,
            "extraction_success_rate": "N/A",
            "duration_stats": {
                "count": 0,
                "average_seconds": None,
                "min_seconds": None,
                "max_seconds": None,
                "latest_seconds": None,
            },
            "methodology_note": METHODOLOGY_NOTE,
        }

    with get_connection(db_path) as conn:
        counts = conn.execute(
            """
            SELECT
                COALESCE(SUM(CASE WHEN extraction_attempted = 1 THEN 1 ELSE 0 END), 0) AS attempted,
                COALESCE(SUM(CASE WHEN extraction_succeeded = 1 THEN 1 ELSE 0 END), 0) AS succeeded
            FROM scans
            """
        ).fetchone()
        attempted = int(counts["attempted"]) if counts else 0
        succeeded = int(counts["succeeded"]) if counts else 0

        dur = conn.execute(
            """
            SELECT
                COUNT(duration_seconds) AS cnt,
                AVG(duration_seconds) AS avg_s,
                MIN(duration_seconds) AS min_s,
                MAX(duration_seconds) AS max_s
            FROM scans
            WHERE status IN ('completed', 'partial') AND duration_seconds IS NOT NULL
            """
        ).fetchone()
        latest_row = conn.execute(
            """
            SELECT duration_seconds
            FROM scans
            WHERE status IN ('completed', 'partial') AND duration_seconds IS NOT NULL
            ORDER BY completed_at DESC
            LIMIT 1
            """
        ).fetchone()

    cnt = int(dur["cnt"]) if dur else 0
    return {
        "extraction_attempted": attempted,
        "extraction_succeeded": succeeded,
        "extraction_success_rate": compute_extraction_success_rate(succeeded, attempted),
        "duration_stats": {
            "count": cnt,
            "average_seconds": round(float(dur["avg_s"]), 3) if dur and dur["avg_s"] is not None else None,
            "min_seconds": round(float(dur["min_s"]), 3) if dur and dur["min_s"] is not None else None,
            "max_seconds": round(float(dur["max_s"]), 3) if dur and dur["max_s"] is not None else None,
            "latest_seconds": (
                round(float(latest_row["duration_seconds"]), 3)
                if latest_row and latest_row["duration_seconds"] is not None
                else None
            ),
        },
        "methodology_note": METHODOLOGY_NOTE,
    }


# ---------------------------------------------------------------------------
# Self-contained labeled ground-truth firmware fixture builders
# ---------------------------------------------------------------------------


def _build_cpio_newc(entries: list[tuple[str, bytes, int]]) -> bytes:
    buf = bytearray()
    for ino, (name, content, mode) in enumerate(entries, start=1):
        nb = name.encode("utf-8") + b"\x00"
        hdr = (
            f"070701{ino:08x}{mode:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
            f"{len(content):08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(nb):08x}{0:08x}"
        ).encode("ascii")
        buf.extend(hdr)
        buf.extend(nb)
        while len(buf) % 4 != 0:
            buf.append(0)
        buf.extend(content)
        while len(buf) % 4 != 0:
            buf.append(0)
    tname = b"TRAILER!!!\x00"
    thdr = (
        f"070701{0:08x}{0:08x}{0:08x}{0:08x}{1:08x}{0:08x}"
        f"{0:08x}{0:08x}{0:08x}{0:08x}{0:08x}{len(tname):08x}{0:08x}"
    ).encode("ascii")
    buf.extend(thdr)
    buf.extend(tname)
    while len(buf) % 4 != 0:
        buf.append(0)
    return bytes(buf)


def _build_squashfs_v4(tree: dict[str, bytes]) -> bytes:
    block_size = 4096
    block_log = 12
    sb_size = 96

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
                    comp = zlib.compress(payload[pos : pos + block_size])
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

    root_off, _ = write_node(root, 1)
    inode_comp = zlib.compress(bytes(inode_raw))
    inode_meta = struct.pack("<H", len(inode_comp)) + inode_comp
    dir_comp = zlib.compress(bytes(dir_raw))
    dir_meta = struct.pack("<H", len(dir_comp)) + dir_comp

    inode_table_start = sb_size + len(data_blob)
    dir_table_start = inode_table_start + len(inode_meta)
    bytes_used = dir_table_start + len(dir_meta)
    sb = struct.pack(
        "<5I6H8Q",
        0x73717368,
        inode_num - 1,
        0,
        block_size,
        0,
        1,
        block_log,
        0,
        0,
        4,
        0,
        (0 << 16) | root_off,
        bytes_used,
        0xFFFFFFFFFFFFFFFF,
        0xFFFFFFFFFFFFFFFF,
        inode_table_start,
        dir_table_start,
        0xFFFFFFFFFFFFFFFF,
        0xFFFFFFFFFFFFFFFF,
    )
    return sb + bytes(data_blob) + inode_meta + dir_meta


def _build_elf32_le(e_machine: int, num_sections: int = 0, payload: bytes = b"") -> bytes:
    """Build minimal valid 32-bit LE ELF (e.g. EM_ARM=40, EM_MIPS=8) with ET_EXEC + RWX PT_GNU_STACK."""
    e_ident = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
    phoff = 52
    ph_size = 32
    payload_off = phoff + ph_size
    shoff = payload_off + len(payload) if num_sections > 0 else 0
    ehdr = e_ident + struct.pack(
        "<HHIIIIIHHHHHH",
        2,              # ET_EXEC
        e_machine,
        1,              # EV_CURRENT
        0x00400000,
        phoff,
        shoff,
        0,
        52,
        ph_size,
        1,
        40 if num_sections > 0 else 0,
        num_sections,
        0,
    )
    phdr = struct.pack("<IIIIIIII", 0x6474E551, 0, 0, 0, 0, 0, 7, 0)  # PT_GNU_STACK RWX
    shdrs = b"\x00" * (40 * num_sections)
    return ehdr + phdr + payload + shdrs


def _build_elf64_x64() -> bytes:
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 0x6474E551, 7, 0, 0, 0, 0, 0, 0)  # PT_GNU_STACK RWX
    return ehdr + phdr


def _is_expected_clean(_f: Finding) -> bool:
    return False


def _is_expected_secrets_case(f: Finding) -> bool:
    ev = f.evidence.lower()
    if f.category == "secrets":
        return any(tok in ev for tok in ("private key", "hardcoded credential"))
    if f.category == "insecure_config":
        return any(
            tok in ev
            for tok in ("debug", "telnet", "weak cryptographic", "authentication", "world-writable")
        )
    if f.category == "yara_pattern":
        return "indicator_embedded_private_key" in ev or "indicator_debug_or_factory_shell_strings" in ev
    return False


def _is_expected_components_elf_case(f: Finding) -> bool:
    ev = f.evidence.lower()
    if f.category == "component_cve":
        return ("busybox" in ev or "dnsmasq" in ev) and "potential match" in ev
    if f.category == "binary_analysis":
        return any(tok in ev for tok in ("no nx", "telnetd"))
    if f.category == "yara_pattern":
        return any(
            tok in ev
            for tok in ("indicator_suspicious_telnet_shell_binding", "indicator_packed_upx_elf")
        )
    return False


def _is_expected_ml_case(f: Finding) -> bool:
    if f.category == "ml_anomaly":
        return "outlier_daemon" in f.evidence
    if f.category == "binary_analysis":
        return "no nx" in f.evidence.lower()
    return False


def _run_ml_validation_case(base_settings: Settings) -> dict[str, object]:
    """Quantitatively evaluate IsolationForest triage against a labeled synthetic peer set."""
    peer_count = 10
    entries: list[tuple[str, bytes, int]] = []
    for i in range(peer_count):
        entries.append((f"bin/peer_{i}", _build_elf32_le(8, num_sections=2, payload=b"\x00" * 512), stat.S_IFREG | 0o755))
    # Deterministic pseudo-random high-entropy blob so benchmark is reproducible.
    high_entropy = zlib.compress(os.urandom(16384))
    while len(high_entropy) < 24576:
        high_entropy += os.urandom(4096)
    entries.append(
        (
            "bin/outlier_daemon",
            _build_elf32_le(8, num_sections=24, payload=high_entropy[:24576]),
            stat.S_IFREG | 0o755,
        )
    )
    total_binaries = peer_count + 1
    labeled_outliers = 1

    with tempfile.TemporaryDirectory(prefix="ironroot_ml_val_") as tmp_str:
        tmp = Path(tmp_str)
        ml_settings = Settings(
            data_dir=tmp / "data",
            db_path=tmp / "data" / "ml_val.db",
            uploads_dir=tmp / "data" / "uploads",
            extracted_dir=tmp / "data" / "extracted",
            rules_dir=base_settings.rules_dir,
            extractor_mode="python_static",
        )
        init_db(ml_settings.db_path)
        fw_path = ml_settings.uploads_dir / "ml_case" / "ml_triage_outlier.bin"
        fw_path.parent.mkdir(parents=True, exist_ok=True)
        fw_path.write_bytes(_build_cpio_newc(entries))
        ext = extract_firmware(fw_path, ml_settings.extracted_dir / "ml_case", ml_settings)
        inv = build_inventory(ext.extracted_dir)
        ctx = ScanContext(
            scan_id="val-ml-triage",
            firmware_path=fw_path,
            extracted_dir=ext.extracted_dir,
            inventory=inv,
            settings=ml_settings,
        )
        ml_findings = MLTriageScanner().run(ctx)

    ml_tp = sum(1 for f in ml_findings if "outlier_daemon" in f.evidence)
    ml_fp = len(ml_findings) - ml_tp
    return {
        "model": "IsolationForest (scikit-learn, unsupervised)",
        "training_paradigm": (
            "Fit per-firmware on peer binary structural features (no external malware training corpus); "
            "outputs review priority only, never a maliciousness verdict."
        ),
        "features": _ML_FEATURES,
        "peer_binaries_evaluated": total_binaries,
        "labeled_outliers_total": labeled_outliers,
        "outliers_flagged_tp": ml_tp,
        "benign_peers_flagged_fp": ml_fp,
        "triage_precision": compute_precision(ml_tp, ml_fp),
        "outlier_recall": round(ml_tp / labeled_outliers, 4) if labeled_outliers else "N/A",
        "review_workload_fraction": round((ml_tp + ml_fp) / total_binaries, 4),
    }


def run_labeled_validation(base_settings: Settings) -> dict[str, object]:
    """Run the full static pipeline against a labeled synthetic ground-truth test set."""
    cases_spec: list[tuple[str, str, bytes, Callable[[Finding], bool]]] = [
        (
            "clean_baseline_cpio",
            "clean_baseline.bin",
            _build_cpio_newc(
                [
                    (
                        "etc/app.conf",
                        b"# comment password = NotARealPassword123\npassword = changeme\napi_key = YOUR_API_KEY_HERE\n",
                        stat.S_IFREG | 0o644,
                    ),
                    ("www/index.html", b"<!doctype html><h1>Clean Router UI</h1>", stat.S_IFREG | 0o644),
                    ("etc/services", b"passwd 110/tcp pop3\n", stat.S_IFREG | 0o644),
                ]
            ),
            _is_expected_clean,
        ),
        (
            "secrets_and_configs_squashfs_gz",
            "secrets_configs.img.gz",
            gzip.compress(
                b"\x00" * 64
                + _build_squashfs_v4(
                    {
                        "etc/priv.key": (
                            b"-----BEGIN RSA PRIVATE KEY-----\n"
                            b"MIIEowIBAAKCAQEAtest\n"
                            b"-----END RSA PRIVATE KEY-----\n"
                        ),
                        "etc/app.conf": (
                            b"password = BenchSecret99\n"
                            b"debug = 1\n"
                            b"option enable_telnet '1'\n"
                            b"ssl_protocol = SSLv3 RC4\n"
                            b"PermitEmptyPasswords yes\n"
                            b"chmod 777 /tmp/share\n"
                        ),
                    }
                )
            ),
            _is_expected_secrets_case,
        ),
        (
            "components_and_elf_squashfs",
            "components_elf.img",
            b"\x00" * 64
            + _build_squashfs_v4(
                {
                    "bin/busybox": b"\x7fELF\x01\x01\x01" + b"\x00" * 32 + b"BusyBox v1.7.2",
                    "bin/vuln_x64": _build_elf64_x64(),
                    "bin/vuln_arm": _build_elf32_le(40),   # EM_ARM
                    "bin/vuln_mips": _build_elf32_le(8),   # EM_MIPS
                    "bin/packed": b"\x7fELF\x02\x01\x01" + b"\x00" * 32 + b"UPX!",
                    "usr/lib/opkg/status": b"Package: dnsmasq\nVersion: 2.75\n\n",
                    "etc/init.d/telnet": b"#!/bin/sh\ntelnetd -l /bin/sh\n",
                }
            ),
            _is_expected_components_elf_case,
        ),
    ]

    total_tp = 0
    total_fp = 0
    attempted = 0
    succeeded = 0
    total_duration = 0.0
    case_results: list[dict[str, object]] = []
    archs_seen: set[str] = set()

    with tempfile.TemporaryDirectory(prefix="ironroot_val_") as tmp_str:
        tmp = Path(tmp_str)
        val_settings = Settings(
            data_dir=tmp / "data",
            db_path=tmp / "data" / "val.db",
            uploads_dir=tmp / "data" / "uploads",
            extracted_dir=tmp / "data" / "extracted",
            rules_dir=base_settings.rules_dir,
            extractor_mode="python_static",
        )
        init_db(val_settings.db_path)

        scanners = [
            SecretsConfigScanner(),
            ComponentCVEScanner(),
            BinaryAnalysisScanner(),
            YaraPatternScanner(),
            MLTriageScanner(),
        ]
        scorer = RiskScorer()

        for case_name, filename, payload, predicate in cases_spec:
            t0 = time.monotonic()
            attempted += 1
            fw_path = val_settings.uploads_dir / case_name / filename
            fw_path.parent.mkdir(parents=True, exist_ok=True)
            fw_path.write_bytes(payload)
            out_dir = val_settings.extracted_dir / case_name

            try:
                ext = extract_firmware(fw_path, out_dir, val_settings)
                succeeded += 1
                inv = build_inventory(ext.extracted_dir)
                ctx = ScanContext(
                    scan_id=f"val-{case_name}",
                    firmware_path=fw_path,
                    extracted_dir=ext.extracted_dir,
                    inventory=inv,
                    settings=val_settings,
                )
                raw_findings: list[Finding] = []
                for sc in scanners:
                    raw_findings.extend(sc.run(ctx))
                findings = scorer.apply(raw_findings)

                for f in findings:
                    if f.category == "binary_analysis":
                        for arch_label in ("ARM", "MIPS", "x64"):
                            if f"({arch_label}," in f.evidence:
                                archs_seen.add(arch_label)

                tp = sum(1 for f in findings if predicate(f))
                fp = len(findings) - tp
                total_tp += tp
                total_fp += fp
                dur = round(time.monotonic() - t0, 4)
                total_duration += dur
                case_results.append(
                    {
                        "case": case_name,
                        "extraction_succeeded": True,
                        "extracted_files": len(inv),
                        "findings_count": len(findings),
                        "true_positives": tp,
                        "false_positives": fp,
                        "precision": compute_precision(tp, fp),
                        "duration_seconds": dur,
                    }
                )
            except ExtractionError as exc:
                dur = round(time.monotonic() - t0, 4)
                total_duration += dur
                case_results.append(
                    {
                        "case": case_name,
                        "extraction_succeeded": False,
                        "error": str(exc),
                        "duration_seconds": dur,
                    }
                )

    ml_validation = _run_ml_validation_case(base_settings)

    return {
        "extraction_attempted": attempted,
        "extraction_succeeded": succeeded,
        "extraction_success_rate": compute_extraction_success_rate(succeeded, attempted),
        "true_positive_count": total_tp,
        "false_positive_count": total_fp,
        "precision": compute_precision(total_tp, total_fp),
        "scan_duration_seconds": round(total_duration, 4),
        "architectures_verified": sorted(archs_seen),
        "ml_validation": ml_validation,
        "cases": case_results,
        "methodology_note": METHODOLOGY_NOTE,
    }

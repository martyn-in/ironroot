"""Stage 8: Validation module for extraction success, multi-arch coverage, controlled-benchmark
FPR, precision TP/(TP+FP), same-budget ML-vs-baseline triage comparison, and scan duration.

Note: FPR = FP / (FP + TN) is reported strictly over explicitly labelled benign units in the
controlled synthetic benchmark. It is NOT computed for arbitrary unlabelled firmware scans where
true negatives cannot be reliably established.
"""

from __future__ import annotations

import gzip
import random
import stat
import struct
import tempfile
import time
import zlib
from pathlib import Path
from typing import Callable, Union

from backend.config import Settings
from backend.database.db import get_connection, init_db
from backend.database.repository import utc_now_iso
from backend.extractor import ExtractionError, extract_firmware
from backend.inventory import build_inventory
from backend.models import Finding
from backend.scanners import ScanContext
from backend.scanners.binary_analysis import BinaryAnalysisScanner
from backend.scanners.component_cve import ComponentCVEScanner
from backend.scanners.ml_triage import MLTriageScanner, rank_binaries_by_anomaly
from backend.scanners.risk_scoring import RiskScorer
from backend.scanners.secrets_config import SecretsConfigScanner
from backend.scanners.yara_scanner import YaraPatternScanner

METHODOLOGY_NOTE = (
    "Precision = TP / (TP + FP) ('N/A' when TP + FP == 0). "
    "Controlled-benchmark FPR = FP / (FP + TN) is reported strictly over explicitly labelled "
    "benign units in the synthetic benchmark; FPR is not computed for arbitrary unlabelled "
    "firmware scans where true negatives cannot be reliably established."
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


def compute_fpr(false_positives: int, true_negatives: int) -> Union[float, str]:
    denom = false_positives + true_negatives
    if denom == 0:
        return "N/A"
    return round(false_positives / denom, 4)


def compute_extraction_success_rate(succeeded: int, attempted: int) -> Union[float, str]:
    if attempted == 0:
        return "N/A"
    return round(succeeded / attempted, 4)


def _duration_summary(values: list[float], latest: float | None = None) -> dict[str, object]:
    if not values:
        return {
            "count": 0,
            "average_seconds": None,
            "min_seconds": None,
            "max_seconds": None,
            "latest_seconds": None,
        }
    return {
        "count": len(values),
        "average_seconds": round(sum(values) / len(values), 3),
        "min_seconds": round(min(values), 3),
        "max_seconds": round(max(values), 3),
        "latest_seconds": round(latest, 3) if latest is not None else round(values[-1], 3),
    }


def _empty_archive_metrics() -> dict[str, object]:
    return {
        "archive_attempted": 0,
        "archive_completed": 0,
        "archive_security_rejected": 0,
        "archive_unsupported": 0,
        "archive_failed": 0,
        "archive_extraction_success_rate": "N/A",
        "success_rate_by_format": {},
        "firmware_discovery_attempted": 0,
        "firmware_discovery_succeeded": 0,
        "firmware_discovery_success_rate": "N/A",
        "preprocessing_duration_stats": _duration_summary([]),
        "end_to_end_duration_stats": _duration_summary([]),
        "failure_reasons": {},
        "denominator_definitions": {
            "archive_extraction_success_rate": "archive_completed / archive_attempted (archives where preprocessing ran and discovered entries)",
            "firmware_discovery_success_rate": "firmware_discovery_succeeded / firmware_discovery_attempted (extracted archives with >= 1 valid firmware candidate)",
            "note": "Archive operational metrics are independent of security scanner precision/FPR.",
        },
    }


def compute_operational_metrics(db_path: Path) -> dict[str, object]:
    """Compute operational extraction success rate, archive telemetry, and scan duration from SQLite."""
    if not db_path.exists():
        return {
            "extraction_attempted": 0,
            "extraction_succeeded": 0,
            "extraction_success_rate": "N/A",
            "scans_completed": 0,
            "total_findings": 0,
            "duration_stats": _duration_summary([]),
            "archive_metrics": _empty_archive_metrics(),
            "methodology_note": (
                "Operational telemetry tracks extraction success rate, archive preprocessing, and "
                "scan duration only; FPR is omitted on unlabelled real-world firmware scans."
            ),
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

        completed_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM scans WHERE status IN ('completed', 'partial')"
        ).fetchone()
        scans_completed = int(completed_row["cnt"]) if completed_row else 0

        findings_row = conn.execute("SELECT COUNT(*) AS cnt FROM findings").fetchone()
        total_findings = int(findings_row["cnt"]) if findings_row else 0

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

        cols = {r["name"] for r in conn.execute("PRAGMA table_info(scans)").fetchall()}
        arch_rows = (
            conn.execute(
                """
                SELECT archive_format, status, archive_duration_seconds, archive_candidate_count,
                       archive_failure_reason, archive_security_rejected, duration_seconds, completed_at
                FROM scans
                WHERE is_archive = 1
                ORDER BY created_at ASC
                """
            ).fetchall()
            if "is_archive" in cols
            else []
        )

    arch_attempted = len(arch_rows)
    arch_completed = 0
    arch_sec_rejected = 0
    arch_unsupported = 0
    arch_failed = 0
    disc_attempted = 0
    disc_succeeded = 0
    prep_durations: list[float] = []
    e2e_durations: list[float] = []
    by_format: dict[str, dict[str, int | float | str]] = {}
    failure_reasons: dict[str, int] = {}

    for r in arch_rows:
        fmt = str(r["archive_format"] or "unknown")
        bucket = by_format.setdefault(
            fmt,
            {"attempted": 0, "completed": 0, "rejected": 0, "unsupported": 0, "failed": 0, "success_rate": "N/A"},
        )
        bucket["attempted"] = int(bucket["attempted"]) + 1

        reason = r["archive_failure_reason"]
        if reason:
            failure_reasons[str(reason)] = failure_reasons.get(str(reason), 0) + 1

        extracted_ok = r["archive_candidate_count"] is not None
        if extracted_ok:
            arch_completed += 1
            bucket["completed"] = int(bucket["completed"]) + 1
            disc_attempted += 1
            if int(r["archive_candidate_count"] or 0) > 0:
                disc_succeeded += 1

        if int(r["archive_security_rejected"] or 0) == 1:
            arch_sec_rejected += 1
            bucket["rejected"] = int(bucket["rejected"]) + 1
        elif r["status"] == "unsupported":
            arch_unsupported += 1
            bucket["unsupported"] = int(bucket["unsupported"]) + 1
        elif r["status"] == "failed":
            arch_failed += 1
            bucket["failed"] = int(bucket["failed"]) + 1

        if r["archive_duration_seconds"] is not None:
            prep_durations.append(float(r["archive_duration_seconds"]))
        if r["status"] in ("completed", "partial") and r["duration_seconds"] is not None:
            e2e_durations.append(float(r["duration_seconds"]))

    for bucket in by_format.values():
        bucket["success_rate"] = compute_extraction_success_rate(
            int(bucket["completed"]),
            int(bucket["attempted"]),
        )

    archive_metrics = {
        "archive_attempted": arch_attempted,
        "archive_completed": arch_completed,
        "archive_security_rejected": arch_sec_rejected,
        "archive_unsupported": arch_unsupported,
        "archive_failed": arch_failed,
        "archive_extraction_success_rate": compute_extraction_success_rate(arch_completed, arch_attempted),
        "success_rate_by_format": by_format,
        "firmware_discovery_attempted": disc_attempted,
        "firmware_discovery_succeeded": disc_succeeded,
        "firmware_discovery_success_rate": compute_extraction_success_rate(disc_succeeded, disc_attempted),
        "preprocessing_duration_stats": _duration_summary(prep_durations),
        "end_to_end_duration_stats": _duration_summary(e2e_durations),
        "failure_reasons": failure_reasons,
        "denominator_definitions": {
            "archive_extraction_success_rate": "archive_completed / archive_attempted (archives where preprocessing ran and completed extraction)",
            "firmware_discovery_success_rate": "firmware_discovery_succeeded / firmware_discovery_attempted (extracted archives with >= 1 valid firmware candidate)",
            "note": "Archive operational metrics are independent of security scanner precision/FPR.",
        },
    }

    cnt = int(dur["cnt"]) if dur else 0
    return {
        "extraction_attempted": attempted,
        "extraction_succeeded": succeeded,
        "extraction_success_rate": compute_extraction_success_rate(succeeded, attempted),
        "scans_completed": scans_completed,
        "total_findings": total_findings,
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
        "archive_metrics": archive_metrics,
        "methodology_note": (
            "Operational telemetry tracks extraction success rate, archive preprocessing, and "
            "scan duration only; FPR is omitted on unlabelled real-world firmware scans."
        ),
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
    if f.category == "ml_anomaly":
        return True
    return False


def _score_selection_at_k(
    selected_names: list[str],
    outlier_names: set[str],
    benign_count: int,
) -> dict[str, Union[int, float, str]]:
    tp = sum(1 for name in selected_names if name in outlier_names)
    fp = len(selected_names) - tp
    tn = benign_count - fp
    return {
        "tp_at_k": tp,
        "fp_at_k": fp,
        "tn_at_k": tn,
        "precision_at_k": compute_precision(tp, fp),
        "recall_at_k": round(tp / len(outlier_names), 4) if outlier_names else "N/A",
        "controlled_fpr_at_k": compute_fpr(fp, tn),
    }


def _run_ml_validation_case(base_settings: Settings) -> dict[str, object]:
    """Compare IsolationForest vs baselines on the exact same labelled dataset and review budget."""
    rng = random.Random(42)
    peer_count = 18
    outlier_names = {"m_packed_svc", "s_arch_odd"}
    review_budget_k = len(outlier_names)  # 2 out of 20 (10% review budget)

    entries: list[tuple[str, bytes, int]] = []
    for i in range(peer_count):
        # Varied benign sizes (1536..6144 B), low entropy, 2-4 sections, MIPS32 LE
        payload_len = 1536 + (i % 6) * 768
        low_entropy = (b"\x00\x00\x00\x00\x20\x00\x00\x00" * (payload_len // 8 + 1))[:payload_len]
        entries.append(
            (
                f"bin/b_peer_{i:02d}",
                _build_elf32_le(8, num_sections=2 + (i % 3), payload=low_entropy),
                stat.S_IFREG | 0o755,
            )
        )

    # Outlier 1: large, high-entropy, 24 sections, MIPS32 LE (mid-alphabetical)
    entries.append(
        (
            "bin/m_packed_svc",
            _build_elf32_le(8, num_sections=24, payload=rng.randbytes(24576)),
            stat.S_IFREG | 0o755,
        )
    )
    # Outlier 2: SMALLER than most benign peers, ARM32 LE (different arch), high entropy, 18 sections
    entries.append(
        (
            "bin/s_arch_odd",
            _build_elf32_le(40, num_sections=18, payload=rng.randbytes(1280)),
            stat.S_IFREG | 0o755,
        )
    )

    total_binaries = peer_count + len(outlier_names)
    labeled_outliers = len(outlier_names)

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
        fw_path = ml_settings.uploads_dir / "ml_case" / "ml_triage_benchmark.bin"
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
        ranked = rank_binaries_by_anomaly(ctx)

    # Extract basenames in each ranking strategy and take the exact same budget k
    ml_top_k = [Path(str(e["relative_path"])).name for e in ranked[:review_budget_k]]
    alpha_top_k = sorted(Path(str(e["relative_path"])).name for e in ranked)[:review_budget_k]
    size_top_k = [
        Path(str(e["relative_path"])).name
        for e in sorted(ranked, key=lambda x: (-int(x["features"]["file_size"]), str(x["relative_path"])))
    ][:review_budget_k]

    expected_random_tp = round(review_budget_k * labeled_outliers / total_binaries, 4)
    expected_random_fp = round(review_budget_k - expected_random_tp, 4)
    expected_random_tn = round(peer_count - expected_random_fp, 4)

    return {
        "model": "IsolationForest (scikit-learn, unsupervised)",
        "training_paradigm": (
            "Fit per-firmware on peer binary structural features (no external malware training corpus); "
            "outputs review priority only, never a maliciousness verdict."
        ),
        "features": _ML_FEATURES,
        "dataset": {
            "total_binaries": total_binaries,
            "labeled_outliers": labeled_outliers,
            "labeled_benign_peers": peer_count,
            "review_budget_k": review_budget_k,
            "review_workload_fraction": round(review_budget_k / total_binaries, 4),
        },
        "comparison": {
            "ml_isolation_forest": _score_selection_at_k(ml_top_k, outlier_names, peer_count),
            "baseline_file_size": _score_selection_at_k(size_top_k, outlier_names, peer_count),
            "baseline_alphabetical": _score_selection_at_k(alpha_top_k, outlier_names, peer_count),
            "baseline_random_expected": {
                "tp_at_k": expected_random_tp,
                "fp_at_k": expected_random_fp,
                "tn_at_k": expected_random_tn,
                "precision_at_k": round(labeled_outliers / total_binaries, 4),
                "recall_at_k": round(review_budget_k / total_binaries, 4),
                "controlled_fpr_at_k": round(expected_random_fp / peer_count, 4),
            },
        },
    }


_VALIDATION_CACHE: dict[tuple[str, tuple[tuple[str, int], ...]], dict[str, object]] = {}


def run_labeled_validation(base_settings: Settings) -> dict[str, object]:
    """Run the full static pipeline against a controlled labelled synthetic benchmark (cached)."""
    rules_dir = base_settings.rules_dir
    sig: tuple[tuple[str, int], ...] = ()
    if rules_dir.exists():
        sig = tuple(
            (p.name, p.stat().st_mtime_ns)
            for p in sorted(rules_dir.iterdir())
            if p.is_file() and p.suffix.lower() in (".yar", ".yara")
        )
    cache_key = (str(rules_dir.resolve()), sig)
    cached = _VALIDATION_CACHE.get(cache_key)
    if cached is not None:
        return cached

    clean_benign_files = ("etc/app.conf", "www/index.html", "etc/services")
    cases_spec: list[tuple[str, str, bytes, Callable[[Finding], bool], tuple[str, ...]]] = [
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
            clean_benign_files,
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
            (),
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
            (),
        ),
    ]

    total_tp = 0
    total_fp = 0
    controlled_benign_units = 0
    controlled_benign_fp = 0
    controlled_benign_tn = 0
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

        for case_name, filename, payload, predicate, benign_units in cases_spec:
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
                # Deduplicate findings before counting TP/FP to prevent double-counting.
                deduped: list[Finding] = []
                seen_keys: set[tuple[str, str, str]] = set()
                for f in findings:
                    key = (f.finding_id, f.category, f.evidence)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        deduped.append(f)
                findings = deduped

                for f in findings:
                    if f.category == "binary_analysis":
                        for arch_label in ("ARM", "MIPS", "x64"):
                            if f"({arch_label}," in f.evidence:
                                archs_seen.add(arch_label)

                tp = sum(1 for f in findings if predicate(f))
                fp = len(findings) - tp
                total_tp += tp
                total_fp += fp

                case_summary: dict[str, object] = {
                    "case": case_name,
                    "extraction_succeeded": True,
                    "extracted_files": len(inv),
                    "findings_count": len(findings),
                    "true_positives": tp,
                    "false_positives": fp,
                    "precision": compute_precision(tp, fp),
                }

                if benign_units:
                    flagged_units = sum(
                        1 for unit in benign_units if any(unit in f.evidence for f in findings)
                    )
                    tn_units = len(benign_units) - flagged_units
                    controlled_benign_units += len(benign_units)
                    controlled_benign_fp += flagged_units
                    controlled_benign_tn += tn_units
                    case_summary["controlled_benign_units"] = len(benign_units)
                    case_summary["controlled_true_negatives"] = tn_units
                    case_summary["controlled_fpr"] = compute_fpr(flagged_units, tn_units)

                dur = round(time.monotonic() - t0, 4)
                total_duration += dur
                case_summary["duration_seconds"] = dur
                case_results.append(case_summary)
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
    ml_validation["ml_limitations"] = (
        "Unsupervised Isolation Forest ranks relative structural outliers (review priority only, "
        "not a maliciousness verdict). Legitimately large, statically linked, or compressed "
        "vendor binaries may trigger false alarms, and small images (<5 binaries) are skipped."
    )

    result = {
        "executed_at": utc_now_iso(),
        "benchmark_dataset": {
            "description": (
                "Controlled synthetic labelled benchmark (3 firmware fixtures: clean CPIO baseline, "
                "secrets/config SquashFS.gz, multi-arch ARM/MIPS/x64 ELF + CVE SquashFS) plus a "
                "separate 20-binary ML-vs-baseline evaluation dataset."
            ),
            "firmware_cases": len(cases_spec),
            "ml_binaries": 20,
        },
        "extraction_attempted": attempted,
        "extraction_succeeded": succeeded,
        "extraction_success_rate": compute_extraction_success_rate(succeeded, attempted),
        "true_positive_count": total_tp,
        "false_positive_count": total_fp,
        "precision": compute_precision(total_tp, total_fp),
        "controlled_benign_units": controlled_benign_units,
        "controlled_true_negatives": controlled_benign_tn,
        "controlled_fpr": compute_fpr(controlled_benign_fp, controlled_benign_tn),
        "scan_duration_seconds": round(total_duration, 4),
        "architectures_verified": sorted(archs_seen),
        "ml_validation": ml_validation,
        "cases": case_results,
        "methodology_note": METHODOLOGY_NOTE,
    }
    _VALIDATION_CACHE[cache_key] = result
    return result

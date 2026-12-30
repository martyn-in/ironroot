"""Stage 5: unsupervised ML-assisted triage using scikit-learn Isolation Forest.

Outputs a review priority signal ONLY — never a maliciousness verdict.
"""

from __future__ import annotations

import hashlib
import math
from collections import Counter
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from backend.models import Finding
from backend.scanners import ScanContext

_MAX_READ_BYTES = 50 * 1024 * 1024
_MIN_BINARIES = 5
_MAX_FLAGGED = 15

_ARCH_CODES: dict[str, int] = {
    "x86": 1,
    "x64": 2,
    "ARM": 3,
    "AArch64": 4,
    "MIPS": 5,
    "PowerPC": 6,
    "RISC-V": 7,
}


def compute_shannon_entropy(data: bytes) -> float:
    """Compute Shannon entropy in bits/byte (0.0 to 8.0)."""
    total = len(data)
    if total == 0:
        return 0.0
    counts = Counter(data)
    entropy = 0.0
    for count in counts.values():
        p = count / total
        entropy -= p * math.log2(p)
    return round(entropy, 4)


def extract_binary_features(full_path: Path) -> dict[str, object]:
    """Extract static numerical features for a single binary file."""
    with open(full_path, "rb") as fh:
        data = fh.read(_MAX_READ_BYTES)

    file_size = len(data)
    entropy = compute_shannon_entropy(data)

    elf_section_count = 0
    elf_segment_count = 0
    arch_name = "non-ELF"
    arch_code = 0
    elf_bits = 0
    elf_endian = 0

    if data.startswith(b"\x7fELF"):
        try:
            with open(full_path, "rb") as fh:
                elf = ELFFile(fh)
                elf_section_count = elf.num_sections()
                elf_segment_count = elf.num_segments()
                arch_name = elf.get_machine_arch()
                arch_code = _ARCH_CODES.get(arch_name, 8)
                elf_bits = int(elf.elfclass)
                elf_endian = 1 if elf.little_endian else 2
        except (ELFError, OSError, ValueError):
            pass

    vector = [
        math.log1p(file_size),
        entropy,
        float(elf_section_count),
        float(elf_segment_count),
        float(arch_code),
        float(elf_bits),
        float(elf_endian),
    ]
    return {
        "file_size": file_size,
        "entropy": entropy,
        "elf_section_count": elf_section_count,
        "elf_segment_count": elf_segment_count,
        "arch_name": arch_name,
        "arch_code": arch_code,
        "elf_bits": elf_bits,
        "elf_endian": elf_endian,
        "vector": vector,
    }


def _make_finding_id(scan_id: str, rel_path: str) -> str:
    digest = hashlib.sha256(f"{scan_id}:ml_anomaly:{rel_path}".encode("utf-8")).hexdigest()[:12]
    return f"fnd-ml-{digest}"


def rank_binaries_by_anomaly(context: ScanContext) -> list[dict[str, object]]:
    """Rank all non-empty binary files in context by unsupervised Isolation Forest anomaly score."""
    root_resolved = context.extracted_dir.resolve()
    rows: list[tuple[str, dict[str, object]]] = []

    for item in context.inventory:
        if item.file_type != "binary" or item.size == 0:
            continue
        full_path = (context.extracted_dir / item.relative_path).resolve()
        if not full_path.is_relative_to(root_resolved) or not full_path.is_file():
            continue
        try:
            feats = extract_binary_features(full_path)
        except OSError:
            continue
        rows.append((item.relative_path, feats))

    if len(rows) < _MIN_BINARIES:
        return []

    x_raw = [feats["vector"] for _path, feats in rows]
    x_scaled = StandardScaler().fit_transform(x_raw)
    contamination = min(0.15, max(0.05, 3.0 / len(rows)))

    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42,
    )
    preds = model.fit_predict(x_scaled)
    normality = model.decision_function(x_scaled)

    ranked: list[dict[str, object]] = []
    for idx, (rel_path, feats) in enumerate(rows):
        ranked.append(
            {
                "relative_path": rel_path,
                "anomaly_score": round(-float(normality[idx]), 4),
                "predicted_outlier": int(preds[idx]) == -1,
                "features": feats,
            }
        )

    ranked.sort(key=lambda entry: (-float(entry["anomaly_score"]), str(entry["relative_path"])))
    return ranked


def count_eligible_binaries(context: ScanContext) -> int:
    """Count non-empty binary files eligible for Isolation Forest triage."""
    root_resolved = context.extracted_dir.resolve()
    count = 0
    for item in context.inventory:
        if item.file_type != "binary" or item.size == 0:
            continue
        full_path = (context.extracted_dir / item.relative_path).resolve()
        if not full_path.is_relative_to(root_resolved) or not full_path.is_file():
            continue
        count += 1
    return count


class MLTriageScanner:
    """Assigns unsupervised Isolation Forest anomaly review priorities to firmware binaries."""

    name = "ml_triage"

    def __init__(self) -> None:
        self.last_skip_reason: str | None = None

    def run(self, context: ScanContext) -> list[Finding]:
        self.last_skip_reason = None
        eligible_count = count_eligible_binaries(context)
        if eligible_count < _MIN_BINARIES:
            self.last_skip_reason = (
                f"ML triage skipped: fewer than {_MIN_BINARIES} eligible binaries found "
                f"({eligible_count} found)."
            )
            return []

        ranked = rank_binaries_by_anomaly(context)
        if not ranked:
            self.last_skip_reason = (
                f"ML triage skipped: fewer than {_MIN_BINARIES} eligible binaries could be "
                "analyzed."
            )
            return []
        flagged = [entry for entry in ranked if entry["predicted_outlier"]][:_MAX_FLAGGED]

        findings: list[Finding] = []
        for entry in flagged:
            score = float(entry["anomaly_score"])
            rel_path = str(entry["relative_path"])
            feats = entry["features"]
            assert isinstance(feats, dict)
            review_label = "P2 - High" if score >= 0.08 else "P3 - Medium"
            findings.append(
                Finding(
                    finding_id=_make_finding_id(context.scan_id, rel_path),
                    scan_id=context.scan_id,
                    category="ml_anomaly",
                    severity="unknown",
                    confidence="low",
                    priority=review_label,
                    evidence=(
                        f"Review priority (not a maliciousness verdict): Isolation Forest flagged "
                        f"{rel_path} as a structural outlier (anomaly_score={score:.4f}, "
                        f"review_priority={review_label}, size={feats['file_size']}B, "
                        f"entropy={feats['entropy']:.2f}, elf_sections={feats['elf_section_count']}, "
                        f"arch={feats['arch_name']})."
                    ),
                    status="requires_review",
                    remediation=(
                        "Prioritize this binary for manual static inspection due to unusual size, "
                        "entropy, ELF section count, or architecture relative to peer binaries in "
                        "the firmware. An Isolation Forest anomaly score indicates review priority "
                        "only, not maliciousness."
                    ),
                )
            )
        return findings

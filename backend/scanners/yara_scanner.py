"""Stage 4b: custom YARA pattern indicator scanner."""

from __future__ import annotations

import hashlib
from pathlib import Path

import yara

from backend.models import Finding, FindingConfidence, FindingSeverity
from backend.scanners import ScanContext

_MAX_SCAN_BYTES = 20 * 1024 * 1024
_VALID_SEVERITIES = frozenset({"critical", "high", "medium", "low", "unknown"})
_VALID_CONFIDENCES = frozenset({"high", "medium", "low"})
_PRIORITY_BY_SEVERITY: dict[FindingSeverity, str] = {
    "critical": "P1",
    "high": "P2",
    "medium": "P3",
    "low": "P4",
    "unknown": "P3",
}


def _make_finding_id(scan_id: str, rule_name: str, rel_path: str) -> str:
    digest = hashlib.sha256(f"{scan_id}:{rule_name}:{rel_path}".encode("utf-8")).hexdigest()[:12]
    return f"fnd-yra-{digest}"


_COMPILED_RULES_CACHE: dict[tuple[str, tuple[tuple[str, int], ...]], yara.Rules] = {}


def _load_compiled_rules(rules_dir: Path) -> yara.Rules | None:
    if not rules_dir.exists():
        return None

    rule_files = sorted(
        [p for p in rules_dir.iterdir() if p.is_file() and p.suffix.lower() in (".yar", ".yara")]
    )
    if not rule_files:
        return None

    sig = tuple((p.name, p.stat().st_mtime_ns) for p in rule_files)
    cache_key = (str(rules_dir.resolve()), sig)
    cached = _COMPILED_RULES_CACHE.get(cache_key)
    if cached is not None:
        return cached

    filepaths = {p.stem: str(p) for p in rule_files}
    compiled = yara.compile(filepaths=filepaths)
    _COMPILED_RULES_CACHE[cache_key] = compiled
    return compiled


class YaraPatternScanner:
    """Runs custom YARA rules and reports matches strictly as indicators requiring review."""

    name = "yara_pattern"

    def run(self, context: ScanContext) -> list[Finding]:
        try:
            compiled = _load_compiled_rules(context.settings.rules_dir)
        except yara.Error:
            return []
        if compiled is None:
            return []

        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        root_resolved = context.extracted_dir.resolve()

        for item in context.inventory:
            if item.size == 0 or item.size > _MAX_SCAN_BYTES:
                continue
            rel_path = item.relative_path
            full_path = (context.extracted_dir / rel_path).resolve()
            if not full_path.is_relative_to(root_resolved) or not full_path.is_file():
                continue

            try:
                matches = compiled.match(filepath=str(full_path), timeout=10)
            except (yara.Error, OSError):
                continue

            for m in matches:
                key = (rel_path, m.rule)
                if key in seen:
                    continue
                seen.add(key)

                meta = m.meta or {}
                raw_sev = str(meta.get("severity", "medium")).lower()
                raw_conf = str(meta.get("confidence", "low")).lower()
                severity: FindingSeverity = raw_sev if raw_sev in _VALID_SEVERITIES else "medium"  # type: ignore[assignment]
                confidence: FindingConfidence = raw_conf if raw_conf in _VALID_CONFIDENCES else "low"  # type: ignore[assignment]
                desc = str(meta.get("description", "Custom YARA indicator matched."))

                findings.append(
                    Finding(
                        finding_id=_make_finding_id(context.scan_id, m.rule, rel_path),
                        scan_id=context.scan_id,
                        category="yara_pattern",
                        severity=severity,
                        confidence=confidence,
                        priority=_PRIORITY_BY_SEVERITY.get(severity, "P3"),
                        evidence=(
                            f"Indicator (not a confirmed backdoor): YARA rule '{m.rule}' "
                            f"matched in {rel_path} — {desc}"
                        ),
                        status="requires_review",
                        remediation=(
                            "Treat this YARA hit as an indicator and manually inspect the file's "
                            "strings, startup references, and binary behavior to determine whether "
                            "it is benign, misconfigured, or unauthorized."
                        ),
                    )
                )

        return findings

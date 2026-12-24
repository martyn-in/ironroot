"""Stage 6 & 7: Risk Scoring Engine (separate severity, confidence, priority) and Remediation Engine."""

from __future__ import annotations

from backend.models import Finding, FindingCategory, FindingConfidence, FindingSeverity

CATEGORY_REMEDIATIONS: dict[FindingCategory, str] = {
    "secrets": (
        "Remove embedded credentials, tokens, and private keys from firmware builds. "
        "Rotate any exposed secrets and provision unique per-device credentials at manufacturing or first boot."
    ),
    "insecure_config": (
        "Harden service configuration files: disable debug mode and Telnet, enforce TLS 1.2+ "
        "with strong ciphers, require authentication, and apply least-privilege file permissions."
    ),
    "component_cve": (
        "Verify whether the detected software version contains vendor security backports for the "
        "listed CVE. If affected, upgrade to a patched release."
    ),
    "binary_analysis": (
        "Rebuild ELF binaries with exploit mitigations (-z noexecstack, -fstack-protector-strong, "
        "-fPIE -pie, -Wl,-z,relro,-z,now), audit unsafe C function calls, and remove debug listeners from startup scripts."
    ),
    "yara_pattern": (
        "Review the matched file manually—YARA hits are indicators requiring triage, not confirmed "
        "backdoors. Inspect strings, startup references, and binary behavior."
    ),
    "ml_anomaly": (
        "Prioritize this binary for manual static inspection due to unusual size, entropy, ELF "
        "section count, or architecture relative to peer binaries. Anomaly scores indicate review priority only."
    ),
}

_PRIORITY_MATRIX: dict[tuple[FindingSeverity, FindingConfidence], str] = {
    ("critical", "high"): "P1 - Immediate",
    ("critical", "medium"): "P1 - Immediate",
    ("critical", "low"): "P2 - High",
    ("high", "high"): "P2 - High",
    ("high", "medium"): "P2 - High",
    ("high", "low"): "P3 - Medium",
    ("medium", "high"): "P3 - Medium",
    ("medium", "medium"): "P3 - Medium",
    ("medium", "low"): "P4 - Low",
    ("low", "high"): "P4 - Low",
    ("low", "medium"): "P4 - Low",
    ("low", "low"): "P4 - Low",
    ("unknown", "high"): "P3 - Medium",
    ("unknown", "medium"): "P3 - Medium",
    ("unknown", "low"): "P3 - Medium",
}

_PRIORITY_RANK = {
    "P1 - Immediate": 0,
    "P1": 0,
    "P2 - High": 1,
    "P2": 1,
    "P3 - Medium": 2,
    "P3": 2,
    "P4 - Low": 3,
    "P4": 3,
}
_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "unknown": 3, "low": 4}
_CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}


def compute_priority(finding: Finding) -> str:
    """Compute review urgency from separate severity and confidence fields without collapsing them."""
    if finding.category == "ml_anomaly":
        raw = str(finding.priority)
        if raw in ("P2 - High", "P3 - Medium"):
            return raw
        return "P3 - Medium"
    return _PRIORITY_MATRIX.get((finding.severity, finding.confidence), "P3 - Medium")


def finding_sort_key(finding: Finding) -> tuple[int, int, int, str]:
    """Deterministic ordering: highest priority, then severity, then confidence."""
    prio_rank = _PRIORITY_RANK.get(str(finding.priority), 4)
    sev_rank = _SEVERITY_RANK.get(finding.severity, 5)
    conf_rank = _CONFIDENCE_RANK.get(finding.confidence, 3)
    return (prio_rank, sev_rank, conf_rank, finding.finding_id)


class RiskScoringEngine:
    """Box 6: assigns review priority while keeping severity, confidence, and priority separate."""

    def score(self, findings: list[Finding]) -> list[Finding]:
        prioritized = [
            finding.model_copy(update={"priority": compute_priority(finding)})
            for finding in findings
        ]
        prioritized.sort(key=finding_sort_key)
        return prioritized


class RemediationEngine:
    """Box 7: attaches plain-language remediation guidance per finding category."""

    def attach(self, findings: list[Finding]) -> list[Finding]:
        remediated: list[Finding] = []
        for finding in findings:
            guidance = (
                finding.remediation.strip()
                if finding.remediation and finding.remediation.strip()
                else CATEGORY_REMEDIATIONS[finding.category]
            )
            remediated.append(finding.model_copy(update={"remediation": guidance}))
        return remediated


class RiskScorer:
    """Convenience wrapper composing RiskScoringEngine and RemediationEngine."""

    def apply(self, findings: list[Finding]) -> list[Finding]:
        prioritized = RiskScoringEngine().score(findings)
        return RemediationEngine().attach(prioritized)

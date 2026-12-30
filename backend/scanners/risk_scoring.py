"""Stage 6 & 7: Risk Scoring Engine (separate severity, confidence, priority + reasoning)
and structured Developer Remediation Checklist Engine.
"""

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
        "Review the matched file manually — YARA hits are indicators requiring triage, not confirmed "
        "backdoors. Inspect strings, startup references, and binary behavior."
    ),
    "ml_anomaly": (
        "Prioritize this binary for manual static inspection due to unusual size, entropy, ELF "
        "section count, or architecture relative to peer binaries. Anomaly scores indicate review priority only."
    ),
}

CATEGORY_REMEDIATION_CHECKLISTS: dict[FindingCategory, list[str]] = {
    "secrets": [
        "Revoke and rotate the exposed credential, API token, or private key.",
        "Remove hardcoded secret values from firmware source trees and build overlays.",
        "Replace static values with unique per-device provisioning or secure keystore storage.",
        "Add secret-scanning checks to CI before generating future firmware images.",
    ],
    "insecure_config": [
        "Disable debug mode, Telnet, and unused remote management services in default configs.",
        "Enforce TLS 1.2+ with modern AEAD ciphers and remove SSLv3/TLS 1.0/RC4/DES entries.",
        "Require authentication on administrative services and remove empty/default credentials.",
        "Restrict overly permissive file modes (avoid world-writable 0777 configs and scripts).",
    ],
    "component_cve": [
        "Confirm the exact installed package version and build flags inside the firmware image.",
        "Check vendor security advisories for backported patches addressing the referenced CVE.",
        "Upgrade the component to a patched upstream or vendor-supported release if unpatched.",
        "Rebuild and rescan the firmware image to confirm the vulnerable version string is replaced.",
    ],
    "binary_analysis": [
        "Enable compiler/linker hardening: -z noexecstack, -fstack-protector-strong, -fPIE -pie, -Wl,-z,relro,-z,now.",
        "Audit call sites for flagged unsafe C APIs (strcpy, sprintf, gets, system, popen).",
        "Replace unsafe functions with bounds-checked APIs (snprintf, strlcpy, fgets, parameterized exec).",
        "Remove debug/shell listeners (telnetd, gdbserver, nc -l) from production startup scripts.",
    ],
    "yara_pattern": [
        "Inspect the flagged file's strings and surrounding configuration/startup references.",
        "Determine whether the matched pattern is expected vendor code, misconfiguration, or unauthorized.",
        "Document the triage conclusion before marking the indicator verified or remediated.",
    ],
    "ml_anomaly": [
        "Compare the flagged binary's size, entropy, and ELF sections against peer firmware binaries.",
        "Inspect whether high entropy indicates legitimate compression/assets or unexpected packing.",
        "Confirm the binary originates from an authorized build artifact and note the review outcome.",
    ],
}

CATEGORY_VERIFICATION_STEPS: dict[FindingCategory, list[str]] = {
    "secrets": [
        "Confirm the old secret/key no longer authenticates against backend or cloud services.",
        "Re-run IronRoot on the rebuilt firmware image and confirm the finding is resolved.",
    ],
    "insecure_config": [
        "Inspect the updated config/startup file to confirm insecure directives are absent.",
        "Re-run IronRoot on the rebuilt image to confirm the insecure_config rule no longer fires.",
    ],
    "component_cve": [
        "Verify package metadata and binary version strings reflect the patched version or document backport proof.",
        "Re-run IronRoot and confirm the CVE finding is cleared or explicitly marked verified.",
    ],
    "binary_analysis": [
        "Run readelf/checksec or rescan with IronRoot to verify NX, canary, PIE, and RELRO flags are present.",
        "Confirm startup scripts no longer launch telnetd, gdbserver, or netcat listeners.",
    ],
    "yara_pattern": [
        "Record manual static inspection evidence explaining why the indicator is benign or fixed.",
        "Re-run IronRoot if the matched file was modified or removed.",
    ],
    "ml_anomaly": [
        "Document manual review findings confirming the binary's provenance and purpose.",
        "Note that Isolation Forest scores are relative; resolving other binaries may shift rankings.",
    ],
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


def compute_priority_reason(finding: Finding, priority: str) -> str:
    """Provide human-readable reasoning behind the assigned review priority."""
    if finding.category == "ml_anomaly":
        return (
            f"Assigned {priority} review priority from unsupervised Isolation Forest outlier "
            "ranking; severity remains unknown (not a maliciousness verdict)."
        )
    base = (
        f"{finding.severity.capitalize()} severity × {finding.confidence.capitalize()} confidence "
        f"→ {priority}"
    )
    if finding.category == "component_cve":
        return f"{base} (version-only CVE match requires backport verification)."
    if finding.category == "yara_pattern":
        return f"{base} (YARA indicator requires manual confirmation)."
    return f"{base}."


_DEVICE_CLASS_KEYWORDS: dict[str, tuple[str, ...]] = {
    "camera": (
        "rtsp",
        "onvif",
        "mqtt",
        "cloud",
        "tuya",
        "ota",
        "verify_signature",
        "adbd",
        "uart",
        "dav",
        "private key",
        "password",
    ),
    "smart-plug": (
        "mqtt",
        "cloud",
        "tuya",
        "ble",
        "bluetooth",
        "zigbee",
        "pairing",
        "matter",
        "ota",
        "verify_signature",
        "weak cryptographic",
    ),
    "hub": (
        "zigbee",
        "ble",
        "bluetooth",
        "thread",
        "matter",
        "pairing",
        "mqtt",
        "cloud",
        "ota",
        "adbd",
        "uart",
        "telnet",
    ),
    "router": (
        "telnet",
        "dropbear",
        "dnsmasq",
        "miniupnpd",
        "snmp",
        "wep",
        "ssh",
        "busybox",
        "redirect_https",
        "ota",
    ),
}


def is_highlighted_for_device_class(finding: Finding, device_class: str | None) -> bool:
    """Purely informational highlight indicator; never alters severity, confidence, or priority."""
    if not device_class or device_class == "other":
        return False
    kws = _DEVICE_CLASS_KEYWORDS.get(device_class)
    if not kws:
        return False
    ev = finding.evidence.lower()
    return any(kw in ev for kw in kws)


def finding_sort_key(finding: Finding) -> tuple[int, int, int, int, str, str, str]:
    """Deterministic ordering independent of scan_id; highlights float within equal priority buckets."""
    prio_rank = _PRIORITY_RANK.get(str(finding.priority), 4)
    sev_rank = _SEVERITY_RANK.get(finding.severity, 5)
    conf_rank = _CONFIDENCE_RANK.get(finding.confidence, 3)
    hl_rank = 0 if finding.device_class_highlighted else 1
    return (prio_rank, sev_rank, conf_rank, hl_rank, finding.category, finding.evidence, finding.finding_id)


class RiskScoringEngine:
    """Assigns review priority and reasoning while keeping severity, confidence, and priority separate."""

    def score(self, findings: list[Finding], device_class: str | None = None) -> list[Finding]:
        prioritized: list[Finding] = []
        for finding in findings:
            priority = compute_priority(finding)
            reason = finding.priority_reason or compute_priority_reason(finding, priority)
            highlighted = is_highlighted_for_device_class(finding, device_class)
            prioritized.append(
                finding.model_copy(
                    update={
                        "priority": priority,
                        "priority_reason": reason,
                        "device_class_highlighted": highlighted,
                    }
                )
            )
        prioritized.sort(key=finding_sort_key)
        return prioritized


class RemediationEngine:
    """Attaches plain-language remediation, structured developer checklist, and verification steps."""

    def attach(self, findings: list[Finding]) -> list[Finding]:
        remediated: list[Finding] = []
        for finding in findings:
            guidance = (
                finding.remediation.strip()
                if finding.remediation and finding.remediation.strip()
                else CATEGORY_REMEDIATIONS[finding.category]
            )
            checklist = (
                finding.remediation_checklist
                if finding.remediation_checklist
                else list(CATEGORY_REMEDIATION_CHECKLISTS[finding.category])
            )
            verification = (
                finding.verification_steps
                if finding.verification_steps
                else list(CATEGORY_VERIFICATION_STEPS[finding.category])
            )
            remediated.append(
                finding.model_copy(
                    update={
                        "remediation": guidance,
                        "remediation_checklist": checklist,
                        "verification_steps": verification,
                    }
                )
            )
        return remediated


class RiskScorer:
    """Convenience wrapper composing RiskScoringEngine and RemediationEngine."""

    def apply(self, findings: list[Finding]) -> list[Finding]:
        prioritized = RiskScoringEngine().score(findings)
        return RemediationEngine().attach(prioritized)

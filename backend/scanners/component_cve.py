"""Stage 3: component inventory detection and local SQLite CVE matching."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Optional

from backend.database.db import get_connection
from backend.models import Finding, FindingConfidence, FindingSeverity
from backend.scanners import ScanContext

_MAX_BINARY_READ_BYTES = 16 * 1024 * 1024

_PRIORITY_BY_SEVERITY: dict[FindingSeverity, str] = {
    "critical": "P1",
    "high": "P2",
    "medium": "P3",
    "low": "P4",
    "unknown": "P3",
}

_COMPONENT_ALIASES = {
    "linux": "linux_kernel",
    "kernel": "linux_kernel",
    "uclibc-ng": "uclibc",
    "libuclibc": "uclibc",
    "libssl": "openssl",
    "libcrypto": "openssl",
    "libz": "zlib",
    "libexpat": "expat",
    "libcurl": "curl",
    "dropbear": "dropbear",
    "busybox": "busybox",
    "dnsmasq": "dnsmasq",
    "openssh": "openssh",
    "lighttpd": "lighttpd",
    "nginx": "nginx",
    "wpa_supplicant": "wpa_supplicant",
    "hostapd": "hostapd",
    "miniupnpd": "miniupnpd",
    "mbedtls": "mbedtls",
    "wolfssl": "wolfssl",
}

_BINARY_VERSION_PATTERNS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("busybox", re.compile(rb"BusyBox v(\d+\.\d+(?:\.\d+)?)")),
    ("openssl", re.compile(rb"OpenSSL (\d+\.\d+\.\d+[a-z]?)")),
    ("dropbear", re.compile(rb"dropbear[_/ ](\d{4}\.\d+)", re.IGNORECASE)),
    ("dnsmasq", re.compile(rb"dnsmasq-(\d+\.\d+(?:\.\d+)?)")),
    ("linux_kernel", re.compile(rb"Linux version (\d+\.\d+(?:\.\d+)?)")),
    ("uclibc", re.compile(rb"uClibc(?:-ng)?[- ](\d+\.\d+(?:\.\d+)*)")),
    ("openssh", re.compile(rb"OpenSSH_(\d+\.\d+(?:p\d+)?)")),
    ("lighttpd", re.compile(rb"lighttpd/(\d+\.\d+\.\d+)")),
    ("nginx", re.compile(rb"nginx/(\d+\.\d+\.\d+)")),
    ("curl", re.compile(rb"curl/(\d+\.\d+\.\d+)")),
    ("wpa_supplicant", re.compile(rb"wpa_supplicant v(\d+\.\d+(?:\.\d+)?)")),
    ("hostapd", re.compile(rb"hostapd v(\d+\.\d+(?:\.\d+)?)")),
    ("miniupnpd", re.compile(rb"MiniUPnPd/(\d+\.\d+(?:\.\d+)?)")),
    ("mbedtls", re.compile(rb"mbed TLS (\d+\.\d+\.\d+)")),
    ("wolfssl", re.compile(rb"wolfSSL (\d+\.\d+\.\d+)")),
    ("expat", re.compile(rb"expat_(\d+\.\d+\.\d+)")),
    ("zlib", re.compile(rb"deflate (\d+\.\d+\.\d+)")),
)

_METADATA_FILENAMES = ("opkg/status", "dpkg/status", "apk/db/installed")
_VERSION_TOKEN_RE = re.compile(r"^(\d+(?:\.\d+)*)([a-z]|p\d+)?$", re.IGNORECASE)


def _normalize_component(raw: str) -> str:
    low = raw.strip().lower()
    if low in _COMPONENT_ALIASES:
        return _COMPONENT_ALIASES[low]
    if low.startswith(("linux-image-", "linux-kernel")):
        return "linux_kernel"
    for key, canon in _COMPONENT_ALIASES.items():
        if key == "linux":
            continue
        if low.startswith(f"{key}-") or low == key:
            return canon
    return low


def _parse_version_tuple(version: str) -> Optional[tuple[int, ...]]:
    v = version.strip().split("-", 1)[0].split("+", 1)[0]
    m = _VERSION_TOKEN_RE.match(v)
    if not m:
        return None
    nums = [int(part) for part in m.group(1).split(".")]
    while len(nums) < 3:
        nums.append(0)
    suffix = (m.group(2) or "").lower()
    if suffix.startswith("p") and suffix[1:].isdigit():
        nums.append(int(suffix[1:]))
    elif len(suffix) == 1 and "a" <= suffix <= "z":
        nums.append(ord(suffix) - ord("a") + 1)
    else:
        nums.append(0)
    return tuple(nums)


def version_matches(version: str, spec: str) -> bool:
    """Evaluate comma-separated version constraints (<, <=, >, >=, ==) against version."""
    actual = _parse_version_tuple(version)
    if actual is None:
        return False
    for raw_clause in spec.split(","):
        clause = raw_clause.strip()
        if not clause:
            continue
        if clause.startswith("<="):
            op, target_str = "<=", clause[2:]
        elif clause.startswith(">="):
            op, target_str = ">=", clause[2:]
        elif clause.startswith("=="):
            op, target_str = "==", clause[2:]
        elif clause.startswith("<"):
            op, target_str = "<", clause[1:]
        elif clause.startswith(">"):
            op, target_str = ">", clause[1:]
        else:
            op, target_str = "==", clause
        target = _parse_version_tuple(target_str)
        if target is None:
            return False
        if op == "<" and not (actual < target):
            return False
        if op == "<=" and not (actual <= target):
            return False
        if op == ">" and not (actual > target):
            return False
        if op == ">=" and not (actual >= target):
            return False
        if op == "==" and not (actual == target):
            return False
    return True


def _detect_with_syft(extracted_dir: Path) -> list[tuple[str, str, str, str]]:
    """Run Syft if installed; return (component, version, source_kind, location)."""
    if shutil.which("syft") is None:
        return []
    detected: list[tuple[str, str, str, str]] = []
    try:
        proc = subprocess.run(
            ["syft", f"dir:{extracted_dir}", "-o", "json"],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        if proc.returncode != 0 or not proc.stdout:
            return []
        payload = json.loads(proc.stdout)
        for art in payload.get("artifacts", []):
            name = art.get("name") or ""
            ver = art.get("version") or ""
            if not name or not ver:
                continue
            locs = art.get("locations") or []
            loc_path = locs[0].get("path", "syft") if locs else "syft"
            detected.append((_normalize_component(name), ver, "syft", loc_path))
    except (OSError, subprocess.SubprocessError, json.JSONDecodeError):
        return []
    return detected


def _parse_package_metadata(text: str, rel_path: str) -> list[tuple[str, str, str, str]]:
    """Parse opkg/dpkg status and apk installed metadata files statically."""
    results: list[tuple[str, str, str, str]] = []
    cur_pkg: Optional[str] = None
    cur_ver: Optional[str] = None
    for line in text.splitlines():
        if not line.strip():
            if cur_pkg and cur_ver:
                results.append((_normalize_component(cur_pkg), cur_ver, "package_metadata", rel_path))
            cur_pkg, cur_ver = None, None
            continue
        if line.startswith("Package:"):
            cur_pkg = line.split(":", 1)[1].strip()
        elif line.startswith("Version:"):
            cur_ver = line.split(":", 1)[1].strip()
        elif line.startswith("P:"):
            cur_pkg = line[2:].strip()
        elif line.startswith("V:"):
            cur_ver = line[2:].strip()
    if cur_pkg and cur_ver:
        results.append((_normalize_component(cur_pkg), cur_ver, "package_metadata", rel_path))
    return results


def _make_finding_id(scan_id: str, cve_id: str, component: str, version: str) -> str:
    digest = hashlib.sha256(f"{scan_id}:{cve_id}:{component}:{version}".encode("utf-8")).hexdigest()[:12]
    return f"fnd-cve-{digest}"


class ComponentCVEScanner:
    """Identifies embedded software components and matches against the local SQLite CVE table."""

    name = "component_cve"

    def run(self, context: ScanContext) -> list[Finding]:
        root_resolved = context.extracted_dir.resolve()
        # (component, version) -> (source_kind, location)
        detected: dict[tuple[str, str], tuple[str, str]] = {}

        def record(component: str, version: str, source_kind: str, location: str) -> None:
            comp = _normalize_component(component)
            ver = version.strip()
            if not comp or not ver or _parse_version_tuple(ver) is None:
                return
            key = (comp, ver)
            prev = detected.get(key)
            # Prefer structured metadata/syft over raw binary string hits.
            if prev is None or (prev[0] == "binary_string" and source_kind != "binary_string"):
                detected[key] = (source_kind, location)

        # 1. Syft (optional external tool)
        for comp, ver, kind, loc in _detect_with_syft(context.extracted_dir):
            record(comp, ver, kind, loc)

        # 2. Package metadata & binary version strings
        for item in context.inventory:
            rel_path = item.relative_path
            rel_low = rel_path.lower()
            full_path = (context.extracted_dir / rel_path).resolve()
            if not full_path.is_relative_to(root_resolved) or not full_path.is_file():
                continue

            if item.file_type == "config_text" and (
                any(rel_low.endswith(meta) for meta in _METADATA_FILENAMES)
                or Path(rel_low).name in ("os-release", "openwrt_release")
            ):
                try:
                    text = full_path.read_text(encoding="utf-8", errors="ignore")
                except OSError:
                    continue
                for comp, ver, kind, loc in _parse_package_metadata(text, rel_path):
                    record(comp, ver, kind, loc)

            elif item.file_type in ("binary", "library") and item.size <= _MAX_BINARY_READ_BYTES:
                try:
                    blob = full_path.read_bytes()
                except OSError:
                    continue
                for comp, pat in _BINARY_VERSION_PATTERNS:
                    m = pat.search(blob)
                    if m:
                        record(comp, m.group(1).decode("ascii", errors="ignore"), "binary_string", rel_path)
                # Also infer uClibc filename versions such as libuClibc-0.9.33.2.so
                m_file = re.search(r"libuclibc-(\d+\.\d+(?:\.\d+)*)\.so", rel_low)
                if m_file:
                    record("uclibc", m_file.group(1), "binary_string", rel_path)

        if not detected:
            return []

        components = sorted({comp for comp, _ver in detected})
        placeholders = ",".join("?" for _ in components)
        with get_connection(context.settings.db_path) as conn:
            rows = conn.execute(
                f"""
                SELECT cve_id, component, version_spec, severity, source, description
                FROM cve_records
                WHERE component IN ({placeholders})
                """,
                components,
            ).fetchall()

        cves_by_component: dict[str, list[dict[str, str]]] = {}
        for row in rows:
            cves_by_component.setdefault(row["component"], []).append(dict(row))

        findings: list[Finding] = []
        seen_cves: set[tuple[str, str, str]] = set()
        for (comp, ver), (source_kind, location) in sorted(detected.items()):
            confidence: FindingConfidence = "medium" if source_kind in ("package_metadata", "syft") else "low"
            for rec in cves_by_component.get(comp, []):
                if not version_matches(ver, rec["version_spec"]):
                    continue
                dedup_key = (rec["cve_id"], comp, ver)
                if dedup_key in seen_cves:
                    continue
                seen_cves.add(dedup_key)
                severity: FindingSeverity = rec["severity"]  # Preserves 'unknown' explicitly!
                priority = _PRIORITY_BY_SEVERITY.get(severity, "P3")
                evidence = (
                    f"Potential match (version-only, requires verification): "
                    f"{rec['cve_id']} [{rec['source']}] for {comp} {ver} "
                    f"(affected {rec['version_spec']}, detected via {source_kind} in {location}). "
                    f"{rec['description']}"
                )
                findings.append(
                    Finding(
                        finding_id=_make_finding_id(context.scan_id, rec["cve_id"], comp, ver),
                        scan_id=context.scan_id,
                        category="component_cve",
                        severity=severity,
                        confidence=confidence,
                        priority=priority,
                        evidence=evidence,
                        status="requires_review",
                        remediation=(
                            f"Verify whether {comp} {ver} includes vendor security backports for "
                            f"{rec['cve_id']}; if vulnerable, upgrade to a patched version outside "
                            f"{rec['version_spec']}."
                        ),
                    )
                )

        return findings

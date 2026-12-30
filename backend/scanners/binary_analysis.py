"""Stage 4a: static ELF binary analysis (PyELFTools) and startup debug/shell service indicators."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from pathlib import Path

from elftools.common.exceptions import ELFError
from elftools.elf.elffile import ELFFile

from backend.models import Finding
from backend.scanners import ScanContext

_INSECURE_FUNCTIONS = frozenset(
    {"gets", "strcpy", "strcat", "sprintf", "vsprintf", "system", "popen", "mktemp", "tmpnam"}
)
_STARTUP_PATH_TOKENS = ("/etc/init.d/", "/etc/rc", "/etc/inittab", "/etc/inetd.conf")
_DEBUG_LISTENER_RE = re.compile(
    r"""(?i)\b(?:u?telnetd|gdbserver|adbd|dropbear\s+[^#\n]*-B|(?:nc|netcat)\s+(?:-[a-z]*l[a-z]*|-l))\b"""
)
_PF_X = 0x1


def _make_finding_id(scan_id: str, rule_id: str, rel_path: str) -> str:
    digest = hashlib.sha256(f"{scan_id}:{rule_id}:{rel_path}".encode("utf-8")).hexdigest()[:12]
    return f"fnd-bin-{digest}"


class BinaryAnalysisScanner:
    """Inspects ELF binaries via PyELFTools and checks startup scripts for debug/shell service indicators."""

    name = "binary_analysis"

    def run(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        root_resolved = context.extracted_dir.resolve()

        for item in context.inventory:
            rel_path = item.relative_path
            full_path = (context.extracted_dir / rel_path).resolve()
            if not full_path.is_relative_to(root_resolved) or not full_path.is_file():
                continue

            if item.file_type == "binary":
                findings.extend(self._analyze_elf(context.scan_id, rel_path, full_path))
            elif item.file_type == "config_text":
                low_path = f"/{rel_path.lower()}"
                if any(tok in low_path for tok in _STARTUP_PATH_TOKENS):
                    findings.extend(
                        self._check_startup_script(context.scan_id, rel_path, full_path)
                    )

        return findings

    def _analyze_elf(self, scan_id: str, rel_path: str, full_path: Path) -> list[Finding]:
        results: list[Finding] = []
        try:
            with open(full_path, "rb") as fh:
                magic = fh.read(4)
                if magic != b"\x7fELF":
                    return []
                fh.seek(0)
                elf = ELFFile(fh)
                arch = elf.get_machine_arch()
                bits = f"{elf.elfclass}-bit"
                endian = "LE" if elf.little_endian else "BE"
                e_type = elf["e_type"]

                has_gnu_stack = False
                stack_exec = False
                has_dynamic = False
                has_relro = False

                for seg in elf.iter_segments():
                    p_type = seg["p_type"]
                    if p_type == "PT_GNU_STACK":
                        has_gnu_stack = True
                        if seg["p_flags"] & _PF_X:
                            stack_exec = True
                    elif p_type == "PT_DYNAMIC":
                        has_dynamic = True
                    elif p_type == "PT_GNU_RELRO":
                        has_relro = True

                symbols: set[str] = set()
                has_sym_section = False
                has_upx = False
                for sec in elf.iter_sections():
                    if sec.name in ("UPX0", "UPX1"):
                        has_upx = True
                    if sec.name in (".dynsym", ".symtab"):
                        has_sym_section = True
                        for sym in sec.iter_symbols():
                            if sym.name:
                                symbols.add(sym.name)
                fh.seek(0)
                sample = fh.read(1024 * 1024)
                file_size = fh.seek(0, 2)
                if not has_upx and b"UPX!" in sample[:65536]:
                    has_upx = True
        except (ELFError, OSError, ValueError):
            return []

        entropy = 0.0
        if file_size >= 4096 and sample:
            counts = Counter(sample)
            total = float(len(sample))
            for count in counts.values():
                p = count / total
                entropy -= p * math.log2(p)

        missing: list[str] = []
        no_nx = (not has_gnu_stack) or stack_exec
        if no_nx:
            missing.append("no NX (executable or unspecified stack)")
        no_canary = has_sym_section and not (
            "__stack_chk_fail" in symbols or "__stack_chk_guard" in symbols
        )
        if no_canary:
            missing.append("no stack protector")
        if e_type == "ET_EXEC":
            missing.append("no PIE")
        if has_dynamic and not has_relro:
            missing.append("no RELRO")

        if missing:
            sev = "high" if (no_nx and no_canary) else "medium"
            prio = "P2" if sev == "high" else "P3"
            results.append(
                Finding(
                    finding_id=_make_finding_id(scan_id, "missing_protections", rel_path),
                    scan_id=scan_id,
                    category="binary_analysis",
                    severity=sev,
                    confidence="high",
                    priority=prio,
                    evidence=(
                        f"{rel_path} ({arch}, {bits} {endian}, {e_type}): "
                        f"missing protections: {', '.join(missing)}"
                    ),
                    status="requires_review",
                    remediation=(
                        "Rebuild firmware binaries with modern exploit mitigations enabled: "
                        "non-executable stack (-z noexecstack), stack protector (-fstack-protector-strong), "
                        "PIE (-fPIE -pie), and RELRO (-Wl,-z,relro,-z,now)."
                    ),
                )
            )

        unsafe_found = sorted(symbols & _INSECURE_FUNCTIONS)
        if unsafe_found:
            sev = "high" if ("gets" in unsafe_found or "system" in unsafe_found) else "medium"
            prio = "P2" if sev == "high" else "P3"
            results.append(
                Finding(
                    finding_id=_make_finding_id(scan_id, "insecure_functions", rel_path),
                    scan_id=scan_id,
                    category="binary_analysis",
                    severity=sev,
                    confidence="medium",
                    priority=prio,
                    evidence=(
                        f"{rel_path} ({arch}, {bits} {endian}): references insecure C function(s): "
                        f"{', '.join(unsafe_found)}"
                    ),
                    status="requires_review",
                    remediation=(
                        "Audit call sites of unsafe C functions and replace them with bounds-checked "
                        "alternatives (snprintf, strncpy/strlcpy, fgets) and parameterized exec APIs "
                        "instead of system()/popen()."
                    ),
                )
            )

        if has_upx or entropy >= 7.2:
            packer_note = ", UPX packer marker" if has_upx else ""
            results.append(
                Finding(
                    finding_id=_make_finding_id(scan_id, "packed_or_high_entropy", rel_path),
                    scan_id=scan_id,
                    category="binary_analysis",
                    severity="low",
                    confidence="low",
                    priority="P4",
                    evidence=(
                        f"{rel_path} ({arch}, {bits} {endian}): high-entropy or packed ELF binary "
                        f"(entropy={entropy:.2f}/8.00{packer_note}); static string and symbol analysis "
                        "may have reduced visibility — manual review recommended."
                    ),
                    status="requires_review",
                    remediation=(
                        "Inspect whether this binary is UPX-packed, compressed, or obfuscated; "
                        "unpack statically in an isolated environment if needed before completing "
                        "string, symbol, and CVE review."
                    ),
                )
            )

        return results

    def _check_startup_script(self, scan_id: str, rel_path: str, full_path: Path) -> list[Finding]:
        try:
            text = full_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return []

        for lineno, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            if _DEBUG_LISTENER_RE.search(stripped):
                return [
                    Finding(
                        finding_id=_make_finding_id(scan_id, "startup_debug_port", rel_path),
                        scan_id=scan_id,
                        category="binary_analysis",
                        severity="high",
                        confidence="high",
                        priority="P2",
                        evidence=(
                            f"{rel_path}:{lineno}: Startup script debug/shell service indicator "
                            f"(static config only, runtime state unverified) — {stripped[:120]}"
                        ),
                        status="requires_review",
                        remediation=(
                            "Remove telnetd, gdbserver, and netcat listeners from production startup scripts "
                            "and expose administrative access only over authenticated, encrypted channels."
                        ),
                    )
                ]
        return []

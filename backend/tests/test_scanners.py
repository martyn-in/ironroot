"""Unit tests for Stage 2, Stage 3, and Stage 4 static security scanners."""

from __future__ import annotations

import struct
from pathlib import Path

from backend.config import Settings
from backend.database.db import get_connection, init_db
from backend.inventory import build_inventory
from backend.scanners import ScanContext
from backend.scanners.binary_analysis import BinaryAnalysisScanner
from backend.scanners.component_cve import ComponentCVEScanner, version_matches
from backend.scanners.secrets_config import SecretsConfigScanner, is_placeholder, mask_secret
from backend.scanners.yara_scanner import YaraPatternScanner


def _make_context(tmp_path: Path, extracted_dir: Path) -> ScanContext:
    settings = Settings(
        data_dir=tmp_path / "data",
        db_path=tmp_path / "data" / "ironroot.db",
        uploads_dir=tmp_path / "data" / "uploads",
        extracted_dir=tmp_path / "data" / "extracted",
        rules_dir=Path(__file__).resolve().parent.parent / "rules",
    )
    init_db(settings.db_path)
    inventory = build_inventory(extracted_dir)
    return ScanContext(
        scan_id="testscan01",
        firmware_path=tmp_path / "dummy.img",
        extracted_dir=extracted_dir,
        inventory=inventory,
        settings=settings,
    )


def test_stage2_secrets_masking_placeholders_and_configs(tmp_path: Path) -> None:
    root = tmp_path / "ext"
    (root / "etc").mkdir(parents=True)
    (root / "etc" / "app.conf").write_text(
        "\n".join(
            [
                "password = SuperSecretPass99",
                "api_key = YOUR_API_KEY_HERE",
                "admin_pass = changeme",
                "debug = 1",
                "option enable_telnet '1'",
                "ssl_protocol = SSLv3 RC4",
                "PermitEmptyPasswords yes",
                "chmod 777 /tmp/cache",
            ]
        ),
        encoding="utf-8",
    )
    (root / "etc" / "priv.key").write_text(
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAtest\n-----END RSA PRIVATE KEY-----\n",
        encoding="utf-8",
    )
    (root / "etc" / "shadow").write_text(
        "root:$1$ab12$0123456789abcdef012345:17000:0:99999:7:::\n",
        encoding="utf-8",
    )

    assert is_placeholder("changeme")
    assert is_placeholder("${SECRET_VALUE}")
    assert not is_placeholder("SuperSecretPass99")
    assert "SuperSecretPass99" not in mask_secret("SuperSecretPass99")

    ctx = _make_context(tmp_path, root)
    findings = SecretsConfigScanner().run(ctx)

    all_evidence = "\n".join(f.evidence for f in findings)
    assert "SuperSecretPass99" not in all_evidence
    assert "0123456789abcdef012345" not in all_evidence
    assert "MIIEowIBAAKCAQEAtest" not in all_evidence

    assert any(f.category == "secrets" and f.severity == "critical" for f in findings)
    assert any(f.category == "secrets" and "hardcoded" in f.evidence.lower() for f in findings)
    assert not any("YOUR_API_KEY_HERE" in f.evidence or "api_key=" in f.evidence for f in findings)

    cfg_findings = [f for f in findings if f.category == "insecure_config"]
    assert any("debug" in f.evidence.lower() for f in cfg_findings)
    assert any("telnet" in f.evidence.lower() for f in cfg_findings)
    assert any("crypto" in f.evidence.lower() or "sslv3" in f.evidence.lower() for f in cfg_findings)
    assert any("authentication" in f.evidence.lower() for f in cfg_findings)
    assert any("world-writable" in f.evidence.lower() for f in cfg_findings)


def test_stage3_version_matching_and_cve_labeling(tmp_path: Path) -> None:
    assert version_matches("1.7.2", "<1.25.0")
    assert not version_matches("1.37.0", "<1.36.1")
    assert version_matches("1.1.1k", ">=1.1.1,<1.1.1l")
    assert not version_matches("1.1.1l", ">=1.1.1,<1.1.1l")

    root = tmp_path / "ext"
    (root / "bin").mkdir(parents=True)
    (root / "usr" / "lib" / "opkg").mkdir(parents=True)
    (root / "bin" / "busybox").write_bytes(b"\x7fELF\x01\x01\x01" + b"\x00" * 32 + b"BusyBox v1.7.2")
    (root / "usr" / "lib" / "opkg" / "status").write_text(
        "Package: dnsmasq\nVersion: 2.75\n\n",
        encoding="utf-8",
    )

    ctx = _make_context(tmp_path, root)
    with get_connection(ctx.settings.db_path) as conn:
        cnt = conn.execute("SELECT COUNT(*) AS cnt FROM cve_records").fetchone()["cnt"]
        assert cnt >= 40

    findings = ComponentCVEScanner().run(ctx)
    assert len(findings) >= 5
    assert any(f.severity == "unknown" for f in findings)
    assert any("[CVE List]" in f.evidence for f in findings)
    assert any("[NVD]" in f.evidence for f in findings)
    assert any(f.confidence == "medium" and "dnsmasq" in f.evidence for f in findings)
    assert any(f.confidence == "low" and "busybox" in f.evidence for f in findings)
    for f in findings:
        assert f.category == "component_cve"
        assert "potential match" in f.evidence.lower()
        assert "requires verification" in f.evidence.lower()
        assert "confirmed" not in f.evidence.lower()


def test_stage4_startup_script_and_yara_indicators(tmp_path: Path) -> None:
    root = tmp_path / "ext"
    (root / "etc" / "init.d").mkdir(parents=True)
    (root / "etc" / "init.d" / "telnet").write_text(
        "#!/bin/sh\n/usr/sbin/telnetd -l /bin/sh\n",
        encoding="utf-8",
    )
    (root / "bin").mkdir(parents=True)
    (root / "bin" / "packed").write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 32 + b"UPX!")

    ctx = _make_context(tmp_path, root)

    bin_findings = BinaryAnalysisScanner().run(ctx)
    startup_hits = [f for f in bin_findings if "telnetd" in f.evidence.lower()]
    assert len(startup_hits) == 1
    assert "indicator" in startup_hits[0].evidence.lower()
    assert "runtime state unverified" in startup_hits[0].evidence.lower()
    assert "active debug" not in startup_hits[0].evidence.lower()

    yara_findings = YaraPatternScanner().run(ctx)
    assert any("Indicator_Suspicious_Telnet_Shell_Binding" in f.evidence for f in yara_findings)
    assert any("Indicator_Packed_UPX_ELF" in f.evidence for f in yara_findings)
    for f in yara_findings:
        assert f.category == "yara_pattern"
        assert "indicator" in f.evidence.lower()
        assert "not a confirmed backdoor" in f.evidence.lower()
        assert f.status == "requires_review"


def test_stage4_pyelftools_real_dvrf_or_elf(tmp_path: Path) -> None:
    # Use minimal valid 64-bit ELF header if no real sample present.
    root = tmp_path / "ext"
    (root / "bin").mkdir(parents=True)
    # Build minimal valid ELF64 ET_EXEC with PT_GNU_STACK (RWX = PF_X set -> no NX)
    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 0x6474E551, 7, 0, 0, 0, 0, 0, 0)  # PT_GNU_STACK, RWX
    (root / "bin" / "vuln").write_bytes(ehdr + phdr)

    ctx = _make_context(tmp_path, root)
    findings = BinaryAnalysisScanner().run(ctx)
    assert len(findings) == 1
    assert "no NX" in findings[0].evidence
    assert "no PIE" in findings[0].evidence
    assert "x64" in findings[0].evidence


def test_stage4_pyelftools_multi_arch_arm_mips_x64(tmp_path: Path) -> None:
    root = tmp_path / "ext"
    (root / "bin").mkdir(parents=True)

    # ELF32 LE helper (EM_ARM=40, EM_MIPS=8)
    for name, em in (("app_arm", 40), ("app_mips", 8)):
        e_ident = b"\x7fELF\x01\x01\x01" + b"\x00" * 9
        ehdr = e_ident + struct.pack("<HHIIIIIHHHHHH", 2, em, 1, 0x400000, 52, 0, 0, 52, 32, 1, 0, 0, 0)
        phdr = struct.pack("<IIIIIIII", 0x6474E551, 0, 0, 0, 0, 0, 7, 0)
        (root / "bin" / name).write_bytes(ehdr + phdr)

    e_ident = b"\x7fELF\x02\x01\x01" + b"\x00" * 9
    ehdr = e_ident + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0x400000, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    phdr = struct.pack("<IIQQQQQQ", 0x6474E551, 7, 0, 0, 0, 0, 0, 0)
    (root / "bin" / "app_x64").write_bytes(ehdr + phdr)

    ctx = _make_context(tmp_path, root)
    findings = BinaryAnalysisScanner().run(ctx)
    all_ev = "\n".join(f.evidence for f in findings)
    assert "(ARM," in all_ev
    assert "(MIPS," in all_ev
    assert "(x64," in all_ev

"""Pre-seeded local CVE database (NVD & CVE List records) for Stage 3 matching."""

from __future__ import annotations

from pathlib import Path

from backend.database.db import get_connection

# (cve_id, component, version_spec, severity, source, description)
SEED_CVE_RECORDS: tuple[tuple[str, str, str, str, str, str], ...] = (
    # BusyBox
    ("CVE-2011-2716", "busybox", "<1.20.0", "medium", "NVD", "DHCP client hostname shell metacharacter injection in udhcpc."),
    ("CVE-2014-9645", "busybox", "<1.23.1", "medium", "NVD", "modprobe allows loading arbitrary kernel modules with path traversal."),
    ("CVE-2016-2147", "busybox", "<1.25.0", "critical", "NVD", "Integer overflow in DHCP client domain name decoding."),
    ("CVE-2016-2148", "busybox", "<1.25.0", "critical", "NVD", "Heap-based buffer overflow in OPTION_6RD parsing in udhcpc."),
    ("CVE-2017-15873", "busybox", "<1.28.0", "high", "NVD", "Integer overflow in get_next_block in bunzip2."),
    ("CVE-2017-16544", "busybox", "<1.28.0", "high", "NVD", "Insufficient sanitization in ash tab-completion allows command injection."),
    ("CVE-2018-1000517", "busybox", "<1.29.0", "high", "NVD", "Heap-based buffer overflow in wget chunked transfer encoding."),
    ("CVE-2021-28831", "busybox", "<1.33.1", "high", "NVD", "Invalid free/segfault via crafted gzip stream."),
    ("CVE-2021-42374", "busybox", ">=1.0.0,<1.34.0", "medium", "NVD", "Out-of-bounds read in lzma decompression."),
    ("CVE-2021-42386", "busybox", ">=1.0.0,<1.34.0", "high", "NVD", "Use-after-free in awk applet while evaluating crafted expressions."),
    ("CVE-2022-28391", "busybox", "<1.36.0", "high", "NVD", "Missing input validation in nslookup/netstat permits terminal injection."),
    ("CVE-2022-48174", "busybox", "<1.36.1", "critical", "NVD", "Stack overflow in ash evaluate_string during recursive arithmetic."),
    ("CVE-2023-42363", "busybox", "<=1.36.1", "medium", "NVD", "Use-after-free in awk copyvar function."),
    ("CVE-2023-42366", "busybox", "<=1.36.1", "unknown", "CVE List", "Heap buffer over-read in awk next_token; severity pending NVD scoring."),
    # OpenSSL
    ("CVE-2014-0160", "openssl", ">=1.0.1,<1.0.1g", "high", "NVD", "Heartbleed TLS heartbeat out-of-bounds memory disclosure."),
    ("CVE-2014-0224", "openssl", "<1.0.1h", "high", "NVD", "CCS Injection allows MITM decryption of TLS traffic."),
    ("CVE-2016-2107", "openssl", "<1.0.2h", "medium", "NVD", "AES-NI padding oracle in CBC decryption."),
    ("CVE-2020-1971", "openssl", ">=1.1.1,<1.1.1i", "medium", "NVD", "NULL pointer dereference in GENERAL_NAME_cmp."),
    ("CVE-2021-3449", "openssl", ">=1.1.1,<1.1.1k", "medium", "NVD", "NULL pointer dereference in signature_algorithms TLSv1.2 renegotiation."),
    ("CVE-2021-3711", "openssl", ">=1.1.1,<1.1.1l", "critical", "NVD", "SM2 decryption buffer overflow."),
    ("CVE-2022-0778", "openssl", ">=1.1.1,<1.1.1n", "high", "NVD", "Infinite loop in BN_mod_sqrt during certificate parsing."),
    ("CVE-2022-3602", "openssl", ">=3.0.0,<3.0.7", "high", "NVD", "X.509 email address buffer overflow in Punycode decoder."),
    ("CVE-2023-0286", "openssl", ">=3.0.0,<3.0.8", "high", "NVD", "X.400 address type confusion in GENERAL_NAME_cmp."),
    ("CVE-2024-0727", "openssl", ">=3.0.0,<3.0.13", "medium", "NVD", "NULL dereference when processing malformed PKCS#12 file."),
    # Dropbear SSH
    ("CVE-2016-7406", "dropbear", "<2016.74", "critical", "NVD", "Format string vulnerability in username handling."),
    ("CVE-2017-9078", "dropbear", "<2017.75", "high", "NVD", "Double free in GSSAPI/KEX failure cleanup."),
    ("CVE-2018-15599", "dropbear", "<=2018.76", "medium", "NVD", "Username enumeration via authentication timing/response."),
    ("CVE-2020-36254", "dropbear", "<2020.81", "high", "NVD", "Command injection vulnerability in scp client handling."),
    ("CVE-2021-36369", "dropbear", "<2022.82", "medium", "NVD", "Incorrect auth handling when non-interactive auth is disallowed."),
    # dnsmasq
    ("CVE-2017-14491", "dnsmasq", "<2.78", "critical", "NVD", "Heap-based buffer overflow in DNS response generation."),
    ("CVE-2017-14493", "dnsmasq", "<2.78", "critical", "NVD", "Stack-based buffer overflow in DHCPv6 parsing."),
    ("CVE-2020-25681", "dnsmasq", "<2.83", "high", "NVD", "DNSpooq heap-based buffer overflow in DNSSEC sort_rrset."),
    ("CVE-2021-3448", "dnsmasq", "<2.85", "medium", "NVD", "DNS cache poisoning via predictable source port handling."),
    ("CVE-2022-0934", "dnsmasq", "<2.87", "high", "NVD", "Single-byte non-zero write out-of-bounds in DHCPv6 server."),
    ("CVE-2023-28450", "dnsmasq", "<2.90", "high", "NVD", "Default maximum EDNS.0 UDP packet size enables DNS amplification."),
    # uClibc / uClibc-ng
    ("CVE-2016-2226", "uclibc", "<=0.9.33.2", "high", "NVD", "Integer overflow in DNS resolver parsing."),
    ("CVE-2017-9763", "uclibc", "<=0.9.33.2", "medium", "NVD", "Stack exhaustion / DoS via crafted DNS responses."),
    ("CVE-2022-30295", "uclibc", "<1.0.41", "high", "NVD", "DNS response parsing flaw permits cache poisoning."),
    # Linux kernel
    ("CVE-2016-5195", "linux_kernel", ">=2.6.22,<4.8.3", "high", "NVD", "Dirty COW copy-on-write local privilege escalation."),
    ("CVE-2024-50000", "linux_kernel", "<5.15.0", "unknown", "CVE List", "Kernel subsystem vulnerability record awaiting finalized NVD CVSS scoring and vendor backport verification."),
    ("CVE-2022-0847", "linux_kernel", ">=5.8.0,<5.16.11", "high", "NVD", "Dirty Pipe arbitrary file overwrite vulnerability."),
    # Other common embedded components
    ("CVE-2023-38408", "openssh", "<9.3p2", "critical", "NVD", "Remote code execution via forwarded ssh-agent PKCS#11 provider."),
    ("CVE-2022-41556", "lighttpd", "<1.4.67", "high", "NVD", "DoS via malicious request header parsing."),
    ("CVE-2021-23017", "nginx", ">=0.6.18,<1.20.1", "high", "NVD", "Off-by-one heap write in DNS resolver."),
    ("CVE-2023-38545", "curl", ">=7.69.0,<8.4.0", "critical", "NVD", "SOCKS5 heap buffer overflow during hostname resolution."),
    ("CVE-2019-9494", "wpa_supplicant", "<2.8", "high", "NVD", "SAE Dragonblood timing/cache side-channel attacks."),
    ("CVE-2019-16275", "hostapd", "<2.10", "medium", "NVD", "Insufficient source address validation in AP mode."),
    ("CVE-2019-12107", "miniupnpd", "<2.1.20190408", "medium", "NVD", "Use-after-free in upnp_event_prepare."),
    ("CVE-2022-25236", "expat", "<2.4.5", "critical", "NVD", "Namespace separator injection in XML parser."),
    ("CVE-2022-37434", "zlib", "<1.2.13", "critical", "NVD", "Heap buffer overflow via large gzip header extra field."),
    ("CVE-2024-28960", "mbedtls", "<3.6.0", "unknown", "CVE List", "Advisory entry awaiting finalized severity rating in local feed."),
    ("CVE-2022-39173", "wolfssl", "<5.5.1", "high", "NVD", "Heap buffer overflow during TLS 1.3 handshake."),
)


def seed_cve_database(db_path: Path) -> int:
    """Idempotently populate the local SQLite CVE table."""
    with get_connection(db_path) as conn:
        conn.executemany(
            """
            INSERT OR IGNORE INTO cve_records (
                cve_id, component, version_spec, severity, source, description
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            SEED_CVE_RECORDS,
        )
        row = conn.execute("SELECT COUNT(*) AS cnt FROM cve_records").fetchone()
        return int(row["cnt"]) if row else 0

"""Stage 2: static scanner for hardcoded secrets, weak crypto, and insecure configurations."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path

from backend.models import Finding, FindingCategory, FindingConfidence, FindingSeverity
from backend.scanners import ScanContext

_MAX_SCAN_BYTES = 2 * 1024 * 1024
_SCANNABLE_WEB_SUFFIXES = frozenset(
    {".php", ".cgi", ".js", ".mjs", ".asp", ".aspx", ".jsp", ".html", ".htm"}
)
_EXCLUDED_PATH_TOKENS = ("/doc/", "/docs/", "/man/", "/examples/", "/samples/")
_EXCLUDED_SUFFIXES = (".example", ".sample", ".tmpl", ".template", ".dist")
_EXCLUDED_BASENAMES = frozenset(
    {"readme", "readme.md", "readme.txt", "license", "license.txt", "changelog", "services", "protocols"}
)

_PLACEHOLDER_EXACT = frozenset(
    {
        "",
        "none",
        "null",
        "nil",
        "false",
        "true",
        "changeme",
        "example",
        "placeholder",
        "sample",
        "dummy",
        "todo",
        "replace_me",
        "your_password",
        "your_api_key",
        "your_token",
        "password",
        "secret",
        "token",
        "xxx",
        "xxxx",
        "redacted",
        "masked",
        "n/a",
        "required",
        "requisite",
        "sufficient",
        "optional",
        "include",
        "substack",
    }
)
_PLACEHOLDER_SUBSTRINGS = ("example", "placeholder", "changeme", "your_", "replace_me", "insert_here")

# Secret regexes
_PEM_KEY_RE = re.compile(r"-----BEGIN\s+(?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
_HARDCODED_PASS_RE = re.compile(
    r"""(?i)\b(password|passwd|wpa_psk|passphrase|db_pass|admin_pass|secret_key)\b\s*(?:=|:|\s)\s*["']?([^"'\s;#\r\n]+)["']?"""
)
_ASSIGNED_TOKEN_RE = re.compile(
    r"""(?i)\b(api_key|api_token|access_token|auth_token|bearer_token|client_secret)\b\s*(?:=|:)\s*["']?([^"'\s;#\r\n]+)["']?"""
)
_AWS_KEY_RE = re.compile(r"\b(AKIA[0-9A-Z]{16})\b")
_GH_TOKEN_RE = re.compile(r"\b(ghp_[A-Za-z0-9]{20,})\b")
_GOOGLE_API_KEY_RE = re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b")
_MQTT_CRED_RE = re.compile(
    r"""(?i)\b(mqtt_pass(?:word)?|mqtt_secret|mqtt_token|broker_pass(?:word)?|broker_secret)\b\s*(?:=|:|\s)\s*["']?([^"'\s;#\r\n]+)["']?"""
)
_MQTT_URL_CRED_RE = re.compile(
    r"""(?i)\b(mqtts?://)([^:\s/@"']+):([^@\s"']+)@"""
)
_IOT_CLOUD_KEY_RE = re.compile(
    r"""(?i)\b(tuya_secret|tuya_key|cloud_secret|cloud_key|cloud_token|device_secret|product_secret|iot_key|firebase_key|azure_sas|SharedAccessKey)\b\s*(?:=|:)\s*["']?([^"'\s;#\r\n]+)["']?"""
)
_PAIRING_KEY_RE = re.compile(
    r"""(?i)\b(ble_passkey|ble_ltk|bt_pin|bluetooth_pin|pairing_pin|pairing_key|zigbee_key|zigbee_network_key|zigbee_link_key|zstack_key|matter_pin|setup_pincode|thread_network_key|lora_appkey)\b\s*(?:=|:|\s)\s*["']?([^"'\s;#\r\n]+)["']?"""
)

# Insecure configuration regexes
_CONFIG_RULES: tuple[tuple[str, re.Pattern[str], FindingSeverity, FindingConfidence, str, str, str], ...] = (
    (
        "debug_mode_enabled",
        re.compile(
            r"""(?i)(?:^\s*(?:option\s+)?debug(?:_mode)?\s*(?:=|:|\s)\s*["']?(?:1|true|on|yes)["']?(?:\s|$|;|#)|"debug"\s*:\s*true)"""
        ),
        "medium",
        "medium",
        "P3",
        "Debug mode appears to be enabled",
        "Disable debug mode in production firmware builds so diagnostic endpoints, verbose logs, and stack traces are not exposed.",
    ),
    (
        "telnet_or_root_ssh_enabled",
        re.compile(
            r"""(?i)(?:\boption\s+enable_telnet\s+["']?1["']?|\bRootPasswordAuth\s+["']?on["']?|\bPermitRootLogin\s+["']?yes["']?|^\s*telnet\s+stream\s+tcp\b|^\s*[^#].*\b(?:u?telnetd)\b)"""
        ),
        "high",
        "high",
        "P2",
        "Telnet or unrestricted root password login enabled",
        "Disable unencrypted Telnet services and disallow direct root password logins over SSH; prefer key-based SSH authentication.",
    ),
    (
        "unencrypted_service_or_snmp_default",
        re.compile(
            r"""(?i)(?:^\s*rocommunity\s+public\b|^\s*rwcommunity\s+private\b|^\s*tftp\s+dgram\s+udp\b|\boption\s+redirect_https\s+["']?0["']?)"""
        ),
        "medium",
        "medium",
        "P3",
        "Unencrypted management service or default SNMP community string",
        "Replace default SNMP community strings with SNMPv3 authentication, disable unnecessary TFTP services, and enforce HTTPS redirects on web interfaces.",
    ),
    (
        "weak_crypto_or_cipher",
        re.compile(
            r"""(?i)(?:\b(?:SSLv2|SSLv3|TLSv1\.0|TLSv1\.1|RC4|3DES|DES-CBC|EXP-RC4|MD5)\b|\boption\s+encryption\s+["']?(?:none|wep)["']?)"""
        ),
        "high",
        "medium",
        "P2",
        "Weak cryptographic protocol, cipher, or Wi-Fi encryption configured",
        "Remove legacy protocols (SSLv2/v3, TLS 1.0/1.1), weak ciphers (RC4, DES/3DES, MD5), and WEP/open Wi-Fi modes; require TLS 1.2+ and WPA2-AES/WPA3.",
    ),
    (
        "auth_disabled",
        re.compile(
            r"""(?i)(?:\bPermitEmptyPasswords\s+["']?yes["']?|\bauth(?:entication)?\s*[:=]\s*["']?(?:none|off|false|0)["']?|\bnoauth\b|\boption\s+password\s+['"]['"])"""
        ),
        "critical",
        "high",
        "P1",
        "Authentication appears disabled or empty passwords are permitted",
        "Require authentication on all administrative and network services and disallow empty passwords.",
    ),
    (
        "excessive_permissions",
        re.compile(r"""(?i)(?:\bchmod\s+(?:-[a-z]+\s+)*(?:0?777|a\+rwx)\b|\bumask\s+0?000\b)"""),
        "medium",
        "medium",
        "P3",
        "World-writable file permissions or permissive umask configured",
        "Apply least-privilege permissions (for example 0644/0600 for configs and 0755/0700 for directories/scripts) and avoid umask 000.",
    ),
    (
        "rtsp_default_or_unauth",
        re.compile(
            r"""(?i)(?:\brtsp://(?:admin|root|user|guest):[^@\s"']+@|\b(?:rtsp|onvif)_auth\s*[:=]\s*["']?(?:0|false|off|none|disabled)["']?)"""
        ),
        "high",
        "high",
        "P2",
        "Default RTSP stream credentials or disabled RTSP/ONVIF authentication",
        "Require unique per-device RTSP/ONVIF credentials, disable anonymous stream access, and avoid embedding default stream URLs with passwords.",
    ),
    (
        "adb_debug_enabled",
        re.compile(
            r"""(?i)(?:\bservice\.adb\.tcp\.port\s*[:=]\s*["']?\d+|\bpersist\.service\.adb\.enable\s*[:=]\s*["']?1|\bro\.adb\.secure\s*[:=]\s*["']?0|\badbd\b)"""
        ),
        "high",
        "high",
        "P2",
        "ADB network/debug daemon indicator enabled",
        "Disable ADB in production IoT firmware builds and enforce authenticated, disabled-by-default service access.",
    ),
    (
        "uart_debug_shell",
        re.compile(
            r"""(?i)(?:\b(?:console|ttyS\d+|ttyAMA\d+|ttyUSB\d+)::(?:respawn|askfirst):.*(?:/bin/sh|/bin/ash|/bin/bash)|\buart_debug\s*[:=]\s*["']?(?:1|true|on|yes)["']?)"""
        ),
        "medium",
        "medium",
        "P3",
        "Interactive UART serial debug shell or uart_debug enabled",
        "Disable unauthenticated serial console shells in production images or require console login and hardware-level access restrictions.",
    ),
    (
        "ota_signature_verification_disabled",
        re.compile(
            r"""(?i)(?:\b(?:verify_signature|ota_verify|check_signature|sig_verify|verify_fw)\s*[:=]\s*["']?(?:0|false|off|no)["']?|\bskip_verify\s*[:=]\s*["']?(?:1|true|on|yes)["']?|\b(?:curl\s+[^#\n]*(?:-k|--insecure)|wget\s+[^#\n]*--no-check-certificate)[^#\n]*(?:ota|firmware|upgrade|update|sysupgrade|mtd))"""
        ),
        "high",
        "high",
        "P2",
        "OTA firmware update signature or TLS verification disabled",
        "Verify cryptographic firmware signatures (e.g. Ed25519/ECDSA/RSA-PSS) and strict TLS certificate validation before flashing any OTA image.",
    ),
    (
        "ota_unencrypted_http",
        re.compile(
            r"""(?i)\b(?:ota_url|firmware_url|upgrade_url|update_url|update_server|fw_url)\s*[:=]\s*["']?http://"""
        ),
        "high",
        "medium",
        "P2",
        "OTA firmware update configured over unencrypted HTTP",
        "Serve firmware updates exclusively over HTTPS with strict certificate pinning/validation alongside signed image verification.",
    ),
)


def mask_secret(val: str) -> str:
    """Mask sensitive material so raw credentials or keys never appear in findings."""
    if len(val) <= 6:
        return "[REDACTED]"
    stars = "*" * min(8, len(val) - 4)
    return f"{val[:2]}{stars}{val[-2:]}"


def is_placeholder(val: str) -> bool:
    """Distinguish placeholder/template values from plausible real secrets."""
    cleaned = val.strip().strip("\"'").strip()
    lower = cleaned.lower()
    if lower in _PLACEHOLDER_EXACT:
        return True
    if cleaned.startswith(("$", "%")) or (cleaned.startswith("<") and cleaned.endswith(">")):
        return True
    if cleaned.startswith("${") or cleaned.startswith("$("):
        return True
    if any(tok in lower for tok in _PLACEHOLDER_SUBSTRINGS):
        return True
    if len(set(lower)) == 1 and len(lower) >= 3:
        return True
    return False


def _is_comment_line(line: str) -> bool:
    stripped = line.lstrip()
    return stripped.startswith(("#", "//", ";"))


def _is_excluded_path(rel_path: str) -> bool:
    lower = f"/{rel_path.lower()}"
    name = Path(rel_path).name.lower()
    if name in _EXCLUDED_BASENAMES:
        return True
    if any(name.endswith(sfx) for sfx in _EXCLUDED_SUFFIXES):
        return True
    if any(tok in lower for tok in _EXCLUDED_PATH_TOKENS):
        return True
    return False


def _make_finding_id(scan_id: str, rel_path: str, rule_id: str) -> str:
    digest = hashlib.sha256(f"{scan_id}:{rule_id}:{rel_path}".encode("utf-8")).hexdigest()[:12]
    return f"fnd-sec-{digest}"


class SecretsConfigScanner:
    """Detects masked hardcoded secrets, weak crypto, and insecure configurations."""

    name = "secrets_config"

    def run(self, context: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple[str, str]] = set()
        root_resolved = context.extracted_dir.resolve()

        def emit(
            rel_path: str,
            rule_id: str,
            category: FindingCategory,
            severity: FindingSeverity,
            confidence: FindingConfidence,
            priority: str,
            evidence: str,
            remediation: str,
        ) -> None:
            key = (rel_path, rule_id)
            if key in seen:
                return
            seen.add(key)
            findings.append(
                Finding(
                    finding_id=_make_finding_id(context.scan_id, rel_path, rule_id),
                    scan_id=context.scan_id,
                    category=category,
                    severity=severity,
                    confidence=confidence,
                    priority=priority,
                    evidence=evidence,
                    status="requires_review",
                    remediation=remediation,
                )
            )

        for item in context.inventory:
            if item.size == 0 or item.size > _MAX_SCAN_BYTES:
                continue
            rel_path = item.relative_path
            if _is_excluded_path(rel_path):
                continue
            suffix = Path(rel_path).suffix.lower()
            if item.file_type != "config_text" and not (
                item.file_type == "web_resource" and suffix in _SCANNABLE_WEB_SUFFIXES
            ):
                continue

            full_path = (context.extracted_dir / rel_path).resolve()
            if not full_path.is_relative_to(root_resolved) or not full_path.is_file():
                continue

            try:
                text = full_path.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            base_name = Path(rel_path).name.lower()
            is_account_file = base_name in ("passwd", "shadow")

            for lineno, line in enumerate(text.splitlines(), start=1):
                if len(line) > 4096:
                    continue

                # 1. PEM private key (check even if commented inside config/script)
                pem_match = _PEM_KEY_RE.search(line)
                if pem_match:
                    emit(
                        rel_path,
                        "pem_private_key",
                        "secrets",
                        "critical",
                        "high",
                        "P1",
                        f"{rel_path}:{lineno}: Embedded private key header detected ({pem_match.group(0)})",
                        "Remove embedded private keys from firmware images; generate unique device keys during provisioning or store them in hardware-backed secure storage.",
                    )
                    continue

                if _is_comment_line(line):
                    continue

                # 2. /etc/passwd and /etc/shadow account checks
                if is_account_file and ":" in line:
                    parts = line.split(":")
                    if len(parts) >= 2:
                        user, pw_field = parts[0].strip(), parts[1].strip()
                        if user == "root" and pw_field == "":
                            emit(
                                rel_path,
                                "empty_root_password",
                                "secrets",
                                "critical",
                                "high",
                                "P1",
                                f"{rel_path}:{lineno}: Root account has an empty password field (root::...)",
                                "Lock the root account or enforce a strong password/key-based login before shipping firmware.",
                            )
                        elif pw_field.startswith("$1$"):
                            emit(
                                rel_path,
                                "weak_md5_password_hash",
                                "secrets",
                                "high",
                                "high",
                                "P2",
                                f"{rel_path}:{lineno}: Account '{user}' uses weak MD5-crypt ($1$) hash ({mask_secret(pw_field)})",
                                "Replace MD5-crypt password hashes with SHA-512 ($6$), yescrypt, or Argon2, and remove static default credentials.",
                            )
                        elif (
                            base_name == "passwd"
                            and pw_field not in ("", "x", "*", "!", "!!")
                            and not pw_field.startswith(("$", "!"))
                            and not is_placeholder(pw_field)
                        ):
                            emit(
                                rel_path,
                                "passwd_inline_credential",
                                "secrets",
                                "high",
                                "high",
                                "P2",
                                f"{rel_path}:{lineno}: Account '{user}' stores inline password/hash in passwd ({mask_secret(pw_field)})",
                                "Move password hashes to /etc/shadow with modern hashing and use unique per-device credentials.",
                            )
                    continue

                # 3. Hardcoded passwords / PSKs
                for match in _HARDCODED_PASS_RE.finditer(line):
                    key_name, raw_val = match.group(1), match.group(2)
                    if is_placeholder(raw_val) or len(raw_val) < 4:
                        continue
                    emit(
                        rel_path,
                        f"hardcoded_password_{key_name.lower()}",
                        "secrets",
                        "high",
                        "medium",
                        "P2",
                        f"{rel_path}:{lineno}: Hardcoded credential assignment {key_name}={mask_secret(raw_val)}",
                        "Remove hardcoded passwords and PSKs from firmware files; force unique credentials at first boot or load them from protected provisioning storage.",
                    )

                # 4. API tokens / cloud keys
                for match in _ASSIGNED_TOKEN_RE.finditer(line):
                    key_name, raw_val = match.group(1), match.group(2)
                    if is_placeholder(raw_val) or len(raw_val) < 8:
                        continue
                    emit(
                        rel_path,
                        f"api_token_{key_name.lower()}",
                        "secrets",
                        "high",
                        "medium",
                        "P2",
                        f"{rel_path}:{lineno}: Hardcoded token assignment {key_name}={mask_secret(raw_val)}",
                        "Revoke and rotate the exposed token and avoid embedding static API credentials inside firmware images.",
                    )

                for match in _AWS_KEY_RE.finditer(line):
                    raw_val = match.group(1)
                    emit(
                        rel_path,
                        "aws_access_key",
                        "secrets",
                        "high",
                        "high",
                        "P2",
                        f"{rel_path}:{lineno}: Possible AWS access key ID detected ({mask_secret(raw_val)})",
                        "Rotate the cloud access key immediately and replace static keys with short-lived, device-scoped credentials.",
                    )

                for match in _GH_TOKEN_RE.finditer(line):
                    raw_val = match.group(1)
                    emit(
                        rel_path,
                        "github_token",
                        "secrets",
                        "high",
                        "high",
                        "P2",
                        f"{rel_path}:{lineno}: Possible GitHub personal access token detected ({mask_secret(raw_val)})",
                        "Revoke the token immediately and remove source-control tokens from firmware builds.",
                    )

                for match in _GOOGLE_API_KEY_RE.finditer(line):
                    raw_val = match.group(1)
                    emit(
                        rel_path,
                        "google_api_key",
                        "secrets",
                        "high",
                        "high",
                        "P2",
                        f"{rel_path}:{lineno}: Possible Google/Firebase API key detected ({mask_secret(raw_val)})",
                        "Rotate and restrict the API key by device/service scope; avoid shipping static cloud keys inside firmware images.",
                    )

                # 4b. IoT MQTT broker credentials
                for match in _MQTT_CRED_RE.finditer(line):
                    key_name, raw_val = match.group(1), match.group(2)
                    if is_placeholder(raw_val) or len(raw_val) < 4:
                        continue
                    emit(
                        rel_path,
                        f"mqtt_credential_{key_name.lower()}",
                        "secrets",
                        "high",
                        "medium",
                        "P2",
                        f"{rel_path}:{lineno}: Hardcoded MQTT broker credential {key_name}={mask_secret(raw_val)}",
                        "Replace shared static MQTT credentials with unique per-device certificates or provisioned tokens.",
                    )

                for match in _MQTT_URL_CRED_RE.finditer(line):
                    scheme, user, raw_pw = match.group(1), match.group(2), match.group(3)
                    if is_placeholder(raw_pw):
                        continue
                    emit(
                        rel_path,
                        "mqtt_url_credential",
                        "secrets",
                        "high",
                        "high",
                        "P2",
                        f"{rel_path}:{lineno}: Hardcoded credentials in MQTT URI ({scheme}{user}:{mask_secret(raw_pw)}@...)",
                        "Remove embedded credentials from MQTT URIs and provision unique per-device authentication material.",
                    )

                # 4c. IoT cloud/device secrets
                for match in _IOT_CLOUD_KEY_RE.finditer(line):
                    key_name, raw_val = match.group(1), match.group(2)
                    if is_placeholder(raw_val) or len(raw_val) < 8:
                        continue
                    emit(
                        rel_path,
                        f"iot_cloud_key_{key_name.lower()}",
                        "secrets",
                        "high",
                        "medium",
                        "P2",
                        f"{rel_path}:{lineno}: Hardcoded IoT cloud/API secret {key_name}={mask_secret(raw_val)}",
                        "Rotate the exposed vendor/cloud secret and move to per-device provisioning or short-lived token exchange.",
                    )

                # 4d. Hardcoded BLE / Bluetooth / Zigbee / Thread / Matter pairing keys
                for match in _PAIRING_KEY_RE.finditer(line):
                    key_name, raw_val = match.group(1), match.group(2)
                    if is_placeholder(raw_val) or len(raw_val) < 4:
                        continue
                    emit(
                        rel_path,
                        f"iot_pairing_key_{key_name.lower()}",
                        "secrets",
                        "high",
                        "medium",
                        "P2",
                        f"{rel_path}:{lineno}: Hardcoded device-pairing/radio pre-shared key {key_name}={mask_secret(raw_val)}",
                        "Generate unique per-device pairing codes and rotate wireless network/link keys instead of embedding static shared keys.",
                    )

                # 5. Insecure configuration rules
                for rule_id, pattern, severity, confidence, priority, label, remediation in _CONFIG_RULES:
                    if pattern.search(line):
                        snippet = line.strip()[:120]
                        emit(
                            rel_path,
                            rule_id,
                            "insecure_config",
                            severity,
                            confidence,
                            priority,
                            f"{rel_path}:{lineno}: {label} — {snippet}",
                            remediation,
                        )

        return findings

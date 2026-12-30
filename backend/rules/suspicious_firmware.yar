rule Indicator_Embedded_Private_Key
{
    meta:
        description = "PEM private key header detected inside firmware file (indicator requiring review)"
        severity = "critical"
        confidence = "high"
        indicator_type = "secret_material"
    strings:
        $rsa = "-----BEGIN RSA PRIVATE KEY-----" ascii
        $ec = "-----BEGIN EC PRIVATE KEY-----" ascii
        $dsa = "-----BEGIN DSA PRIVATE KEY-----" ascii
        $pkcs8 = "-----BEGIN PRIVATE KEY-----" ascii
        $openssh = "-----BEGIN OPENSSH PRIVATE KEY-----" ascii
    condition:
        any of them
}

rule Indicator_Suspicious_Telnet_Shell_Binding
{
    meta:
        description = "References telnet daemon bound to a shell executable (indicator, not a confirmed backdoor)"
        severity = "high"
        confidence = "medium"
        indicator_type = "remote_shell"
    strings:
        $t1 = "telnetd -l /bin/sh" ascii nocase
        $t2 = "telnetd -l /bin/ash" ascii nocase
        $t3 = "utelnetd -l /bin/sh" ascii nocase
        $t4 = "telnetd -p" ascii nocase
    condition:
        any of them
}

rule Indicator_Reverse_Shell_Command_Pattern
{
    meta:
        description = "Shell redirection or netcat exec pattern associated with remote shells (indicator, not a confirmed backdoor)"
        severity = "high"
        confidence = "low"
        indicator_type = "reverse_shell"
    strings:
        $r1 = "/dev/tcp/" ascii
        $r2 = "nc -e /bin/sh" ascii nocase
        $r3 = "mkfifo /tmp/" ascii nocase
        $r4 = "bash -i >&" ascii
    condition:
        any of them
}

rule Indicator_Debug_Or_Factory_Shell_Strings
{
    meta:
        description = "Debug/factory shell or backdoor-like service strings present (indicator requiring manual verification)"
        severity = "medium"
        confidence = "low"
        indicator_type = "debug_artifact"
    strings:
        $d1 = "gdbserver" ascii nocase
        $d2 = "factory_mode" ascii nocase
        $d3 = "enable_telnet" ascii nocase
        $d4 = "debug_shell" ascii nocase
    condition:
        any of them
}

rule Indicator_Packed_UPX_ELF
{
    meta:
        description = "ELF file contains UPX packer markers (indicator complicating static analysis)"
        severity = "low"
        confidence = "medium"
        indicator_type = "packer"
    strings:
        $upx = "UPX!" ascii
    condition:
        uint32(0) == 0x464c457f and $upx
}

rule Indicator_Embedded_Root_Password_Hash
{
    meta:
        description = "Embedded root MD5-crypt/SHA shadow hash pattern detected (indicator requiring credential review)"
        severity = "high"
        confidence = "medium"
        indicator_type = "credential_hash"
    strings:
        $md5 = /root:\$1\$[A-Za-z0-9.\/]{1,8}\$[A-Za-z0-9.\/]{22}:/
        $sha = /root:\$6\$[A-Za-z0-9.\/]{1,16}\$[A-Za-z0-9.\/]{86}:/
    condition:
        any of them
}

rule Indicator_IoT_Pairing_Or_Cloud_Credential_Strings
{
    meta:
        description = "IoT pairing, MQTT, cloud secret, or default RTSP credential markers present (indicator requiring review)"
        severity = "medium"
        confidence = "low"
        indicator_type = "iot_credential"
    strings:
        $z1 = "zigbee_network_key" ascii nocase
        $b1 = "ble_ltk" ascii nocase
        $t1 = "tuya_device_secret" ascii nocase
        $m1 = "mqtt_password" ascii nocase
        $r1 = "rtsp://admin:" ascii nocase
    condition:
        any of them
}

rule Indicator_Insecure_OTA_Update_Pattern
{
    meta:
        description = "Insecure OTA firmware flashing pattern without signature or TLS check (indicator requiring review)"
        severity = "high"
        confidence = "medium"
        indicator_type = "insecure_ota"
    strings:
        $s1 = "sysupgrade -F" ascii nocase
        $s2 = "verify_signature=0" ascii nocase
        $s3 = "verify_signature = false" ascii nocase
        $s4 = "--no-check-certificate" ascii nocase
        $fw = "firmware" ascii nocase
    condition:
        $s1 or $s2 or $s3 or ($s4 and $fw)
}

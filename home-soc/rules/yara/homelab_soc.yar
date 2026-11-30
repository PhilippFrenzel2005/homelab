rule SOC_EICAR_Test_File {
    meta:
        description = "Detects standard EICAR anti-malware test file for SOC YARA hunt verification"
        author = "Homelab SOC"
        severity = "high"
        mitre = "T1204"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}

rule SOC_Linux_Reverse_Shell_Script {
    meta:
        description = "Detects interactive Linux reverse shell payloads in scripts or temp artifacts"
        author = "Homelab SOC"
        severity = "critical"
        mitre = "T1059.004"
    strings:
        $bash_tcp = "/dev/tcp/" ascii
        $bash_i = "bash -i >&" ascii
        $py_pty = "pty.spawn" ascii
        $py_sock = "socket.socket" ascii
        $nc_exec = "nc -e /bin/" ascii
        $mkfifo = "mkfifo /tmp/" ascii
    condition:
        filesize < 512KB and (
            $bash_i or
            $nc_exec or
            ($bash_tcp and $mkfifo) or
            ($py_pty and $py_sock)
        )
}

rule SOC_Credential_Harvester_OneLiner {
    meta:
        description = "Detects scripts attempting to harvest /etc/shadow, SSH private keys, or .env secrets for egress"
        author = "Homelab SOC"
        severity = "critical"
        mitre = "T1552.001"
    strings:
        $s1 = "/etc/shadow" ascii
        $s2 = "id_ed25519" ascii
        $s3 = "/opt/corp-app/.env" ascii
        $e1 = "curl " ascii
        $e2 = "wget " ascii
        $e3 = "base64" ascii
    condition:
        filesize < 256KB and (any of ($s*)) and (any of ($e*))
}

rule SOC_CryptoMiner_Stratum_Payload {
    meta:
        description = "Detects cryptominer stratum pool configuration or XMRig indicators"
        author = "Homelab SOC"
        severity = "high"
        mitre = "T1496"
    strings:
        $p1 = "stratum+tcp://" ascii nocase
        $p2 = "stratum+ssl://" ascii nocase
        $p3 = "donate-level" ascii
        $p4 = "randomx" ascii nocase
    condition:
        filesize < 2MB and (any of ($p1, $p2) or ($p3 and $p4))
}

# Homelab SOC Detection Engineering Guide: Sigma, YARA & Snort/Suricata Rules

**Prepared for:** Philipp's Homelab SOC (`daybreak.hmsrv` + `eclipse.hmsrv` + 4-VM AD/Linux Cyber Range)  
**Repository:** `/root/homelab-soc`  
**Platforms Covered:** Elastic Security (Kibana EQL), ClickHouse OCSF v1.3, GRR Rapid Response, YARA-Forge + `homelab_soc.yar`, Suricata 8.0 / Snort IDS on `br-soc-range`, and `PurpleForge` Continuous BAS Validation (`https://soc.frenzel.lol`).

---

## 1. How the Three Detection Languages Fit Together in Your Homelab SOC

A mature SOC never relies on a single telemetry layer. Each detection language sits at a distinct layer of the **Pyramid of Pain** and watches a different telemetry plane across your Cyber Range (`10.66.66.0/24`):

| Language | Telemetry Plane | Primary Engine in Homelab SOC | Best Used For | Deployment Path in `/root/homelab-soc` |
| :--- | :--- | :--- | :--- | :--- |
| **Sigma** | Host & Security Logs (Windows EVTX, Elastic Defend EDR, Linux Syslog/Audit) | `soc-dac` -> **Kibana EQL** (`elastic.frenzel.lol`) + **ClickHouse OCSF SQL** + VQL | Attacker TTPs: Kerberoasting, DCSync, AD CS Golden Cert, Pass-the-Hash, WinRM lateral shells, Linux persistence & exfil | `rules/sigma/*.yml` + `rules/fixtures/*.json` -> `uv run soc-dac deploy` |
| **YARA** | Files on Disk, Payloads, Scripts, Temp Drops & Process Memory | `soc-daily-yara-hunt.service` (`yarac` + **YARA-Forge Core** 5,000+ rules + custom rules) | Malware binaries, reverse shell scripts, credential harvesters, webshells, cryptominers, EICAR/canary files | `rules/yara/homelab_soc.yar` -> `/srv/soc/yara/custom/homelab_soc.yar` |
| **Snort / Suricata** | Live Network Packets & Application Protocols on `br-soc-range` | **Suricata 8.0.8** (`eclipse:soc-suricata`) -> Vector -> Elastic (`logs-suricata.eve`) + ClickHouse | C2 beacons, SMB/DCERPC (DCSync DRSUAPI, `ADMIN$`), AD CS `/certsrv/` ESC8 probes, Kerberos/LDAP sweeps, WinRM lateral movement | `rules/suricata/soc-range.rules` -> `eclipse:/srv/homelab/soc-stack/suricata/soc-range.rules` |

### Your Homelab Cyber Range IP & Host Reference

| Hostname | IP Address | OS / Role | Key Telemetry Sources |
| :--- | :--- | :--- | :--- |
| `win-dc01` | `10.66.66.10` | Windows Server 2022 AD DC (`corp.soc.lab`, AD CS CA) | Elastic Defend + Windows Security/System EVTX + GRR |
| `win-ws01` | `10.66.66.11` | Windows Server/Workstation (`corp.soc.lab`) | Elastic Defend + Windows Security/Process EVTX + GRR |
| `lin-srv01` | `10.66.66.12` | Ubuntu 24.04 App Target + Tetragon eBPF | Elastic Defend + Linux Syslog/Process + YARA + GRR |
| `purple-01` | `10.66.66.50` | Ubuntu 24.04 Red/Purple Adversary Box | Source of Impacket, Certipy, BloodHound, `PurpleForge` probes |
| `daybreak` | `192.168.178.129` | SIEM/SOAR/DFIR Control Plane | Kibana, Fleet, GRR, n8n, NocoBase, `soc-detector-bus`, Portal |
| `eclipse` | `192.168.178.130` | Data Lake & KVM Hypervisor | Elasticsearch, ClickHouse, Suricata (`br-soc-range`), Guacamole |

---

## 2. Writing Sigma Rules (SIEM & Endpoint Log Detections)

**Sigma** is the vendor-agnostic YAML standard for log-based behavioral detections. In your Homelab SOC, `uv run soc-dac` automatically compiles every Sigma rule in `rules/sigma/` into **Elastic Security EQL**, **ClickHouse OCSF SQL**, and **VQL**, validates them against positive and benign-twin test fixtures, and deploys them live to Kibana at a 1-minute evaluation cadence.

### 2.1 Anatomy of a Sigma Rule

Every Sigma rule has six core sections:

1. **Metadata (`title`, `id`, `status`, `description`, `level`, `author`, `falsepositives`)**:
   - Always generate a unique UUIDv4 for `id` (your `soc-dac` compiler creates Kibana rule ID `sigma-<id>`).
   - Valid `level` values: `informational`, `low` (risk 35), `medium` (risk 47), `high` (risk 73), `critical` (risk 95).
2. **MITRE ATT&CK `tags`**:
   - Format: `attack.<tactic_slug>` and `attack.t<id>` (e.g., `attack.credential_access`, `attack.t1558.003`).
   - Your SOC Command Center (`https://soc.frenzel.lol`) automatically parses these tags to render the **Active MITRE ATT&CK Detection Coverage** matrix.
3. **`logsource`**:
   - Tells `pySigma` which ECS field pipeline and Elastic index pattern to target:
     - Windows Security EVTX: `product: windows`, `service: security` (EventIDs `4624`, `4662`, `4728`, `4768`, `4769`)
     - Windows System EVTX: `product: windows`, `service: system` (EventID `7045` service install)
     - Windows Process Creation: `product: windows`, `category: process_creation` (`Image`, `ParentImage`, `CommandLine`, `User`)
     - Linux Process Creation: `product: linux`, `category: process_creation` (`Image`, `ParentImage`, `CommandLine`, `User`)
4. **Detection `selection_*` Blocks**:
   - Key-value conditions. Inside one selection block, **different fields are ANDed**, while **items in a list for the same field are ORed**.
5. **Field Modifiers**:
   - `|contains` — substring match (most common for `CommandLine`, `Properties`, `ImagePath`)
   - `|contains|all` — EVERY value in the list must appear in the same field (great for multi-flag commands!)
   - `|endswith` — suffix match (ideal for executables like `\\powershell.exe`, `\\wsmprovhost.exe`, or machine accounts `$`)
   - `|startswith` — prefix match (ideal for paths like `/etc/cron.d/` or `C:\\Windows\\Temp\\`)
   - `|base64` / `|base64offset` — matches Base64-encoded variants of a string
   - `|re` — regular expression match (use sparingly for EQL performance)
6. **`filter_*` Blocks & Boolean `condition`**:
   - Always exclude known-good noise (machine accounts ending in `$`, `SYSTEM` healthchecks, `backup-svc`, package managers).
   - Example: `condition: selection_secret and selection_egress and not filter_systemd_backup`

### 2.2 Homelab SOC Sigma Examples

#### Example A — Windows Security Log: Active Directory Kerberoasting (`T1558.003`)
Catches RC4 (`0x17`) Kerberos TGS requests against user service accounts while excluding machine accounts (`$`) and `krbtgt`:

```yaml
title: Active Directory Kerberoasting RC4 Ticket Request
id: 9b2f4c10-4111-4a22-9c33-000000000101
status: stable
description: Detects RC4-encrypted Kerberos TGS requests (0x17) targeting service accounts on win-dc01.
level: high
tags:
  - attack.credential_access
  - attack.t1558.003
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: "0x17"
  filter_machine:
    ServiceName|endswith: "$"
  filter_krbtgt:
    ServiceName: "krbtgt"
  condition: selection and not filter_machine and not filter_krbtgt
```

#### Example B — Windows Security Log: AD CS PKINIT Golden Certificate (`T1649` / `T1558`)
Detects forged certificate TGT requests (PKINIT `PreAuthType` `15` or `16`) for privileged accounts like `Administrator` or `svc_*`:

```yaml
title: AD CS PKINIT Certificate TGT Request for Privileged Account
id: 9b2f4c10-4111-4a22-9c33-000000000106
status: experimental
description: Detects Kerberos TGT requests using PKINIT certificate pre-authentication (PreAuthType 15/16) for privileged accounts.
level: critical
tags:
  - attack.credential_access
  - attack.t1649
  - attack.t1558
logsource:
  product: windows
  service: security
detection:
  selection_pkinit:
    EventID: 4768
    PreAuthType:
      - "15"
      - "16"
  selection_priv:
    TargetUserName|contains:
      - "admin"
      - "svc_"
      - "krbtgt"
  filter_machine:
    TargetUserName|endswith: "$"
  condition: selection_pkinit and selection_priv and not filter_machine
```

#### Example C — Windows Security Log: Pass-the-Hash NTLM Network Logon (`T1550.002`)
Detects NTLM Type-3 network logons originating from non-domain hosts such as `PURPLE-01` or Impacket scripts:

```yaml
title: Active Directory Pass-the-Hash NTLM Network Logon from Non-Domain Host
id: 9b2f4c10-4111-4a22-9c33-000000000107
status: experimental
description: Detects NTLM network logons (EventID 4624 LogonType 3) from non-domain workstations.
level: high
tags:
  - attack.lateral_movement
  - attack.t1550.002
logsource:
  product: windows
  service: security
detection:
  selection_ntlm:
    EventID: 4624
    LogonType: 3
    AuthenticationPackageName: "NTLM"
  filter_anonymous:
    TargetUserName: "ANONYMOUS LOGON"
  filter_domain_workstations:
    WorkstationName:
      - "WIN-DC01"
      - "WIN-WS01"
  filter_machine_account:
    TargetUserName|endswith: "$"
  condition: selection_ntlm and not filter_anonymous and not filter_domain_workstations and not filter_machine_account
```

#### Example D — Linux Process Creation: Cron / SSH Persistence Modification (`T1053.003` / `T1098.004`)
Combines two ANDed selections (target path + write primitive) while filtering out `dpkg`, `apt-get`, and `cloud-init`:

```yaml
title: Linux Cron Job or SSH Authorized Keys Persistence Modification
id: 9b2f4c10-4111-4a22-9c33-000000000112
status: experimental
description: Detects Linux shell commands writing persistence entries into /etc/cron*, /var/spool/cron, or SSH authorized_keys.
level: high
tags:
  - attack.persistence
  - attack.t1053.003
  - attack.t1098.004
logsource:
  product: linux
  category: process_creation
detection:
  selection_target:
    CommandLine|contains:
      - "/etc/cron.d/"
      - "/var/spool/cron"
      - "authorized_keys"
      - "crontab -"
  selection_write:
    CommandLine|contains:
      - "echo "
      - "tee "
      - "printf "
      - "cat "
      - ">>"
  filter_pkg_mgr:
    ParentImage|endswith:
      - "/dpkg"
      - "/apt-get"
      - "/cloud-init"
  condition: selection_target and selection_write and not filter_pkg_mgr
```

### 2.3 Fixture-Driven TDD & Deploying Sigma Rules in `homelab-soc`

For every rule `rules/sigma/NN_name.yml`, create a paired test fixture `rules/fixtures/NN_name.json` containing:
- `must_match`: at least 1–2 realistic attack log events that **must** trigger the rule.
- `must_ignore`: at least 2 benign-twin events (similar commands from legitimate accounts/parents) that **must NOT** trigger.

```json
{
  "rule_id": "9b2f4c10-4111-4a22-9c33-000000000112",
  "must_match": [
    {
      "ParentImage": "/bin/bash",
      "CommandLine": "/bin/sh -c 'echo \"ssh-ed25519 AAAAC3 attacker\" >> /home/socadmin/.ssh/authorized_keys'"
    }
  ],
  "must_ignore": [
    {
      "ParentImage": "/usr/bin/dpkg",
      "CommandLine": "sh -c 'cat /usr/share/pkg/cron > /etc/cron.d/logrotate'"
    }
  ]
}
```

**Local Build, Validate & Deploy Commands (on `daybreak`):**
```bash
cd /root/homelab-soc
# 1. Validate YAML schema, run all must_match/must_ignore fixtures, verify EQL/VQL compilation
uv run soc-dac check

# 2. Build compiled Elastic EQL + VQL + ClickHouse SQL bundle
uv run soc-dac build --out-dir /srv/soc/dac-build

# 3. Pre-flight validate EQL against live Elasticsearch and upsert all rules into Kibana
source /srv/soc/.env
ELASTIC_URL=http://192.168.178.130:9200 KIBANA_URL=http://127.0.0.1:5601 \
  uv run soc-dac deploy --build-dir /srv/soc/dac-build
```

---

## 3. Writing YARA Rules (File, Script & Memory Artifact Hunting)

**YARA** identifies malware families, post-exploitation tools, scripts, and suspicious byte sequences across files and process memory. In your Homelab SOC, `soc-daily-yara-hunt.service` (also triggerable on demand from `https://soc.frenzel.lol`) compiles **YARA-Forge Core** (~5,080 community rules) plus your custom `/srv/soc/yara/custom/homelab_soc.yar` into `.yarc` bytecode and scans `daybreak`, `eclipse`, `lin-srv01`, and `purple-01`.

### 3.1 Anatomy of a YARA Rule

Every YARA rule has three sections:

1. **`meta`** (descriptive only — not evaluated):
   - Always include `description`, `author`, `severity`, `mitre`, and `date` so Elastic Security & NocoBase alert triage has instant context.
2. **`strings`** (three pattern types):
   - **Text strings:** `$s1 = "pty.spawn" ascii wide nocase fullword`
     - `ascii` (1-byte chars), `wide` (UTF-16LE, critical for Windows PE binaries!), `nocase` (case-insensitive), `fullword` (prevents matching inside longer words), `xor` (matches single-byte XOR-obfuscated strings).
   - **Hex byte patterns:** `$mz = { 4D 5A ?? ?? 50 45 00 00 }`
     - Supports wildcards (`??`), jumps (`[2-6]`), and alternatives (`( 8B 45 | 89 45 )`).
   - **Regular expressions:** `$ip = /http:\/\/10\.66\.66\.50:[0-9]{2,5}\//`
     - Always anchor or pair regexes with a fast literal string to avoid slowing down scans!
3. **`condition`** (boolean logic — put cheapest checks FIRST!):
   - **Golden Performance Rule:** Always gate on `filesize` and magic bytes (`uint16(0) == 0x5A4D` for Windows PE, `uint32(0) == 0x464C457F` for Linux ELF) *before* evaluating heavy strings.
   - Useful operators: `all of ($s*)`, `2 of ($a*)`, `any of them`, `#s1 > 3` (occurrence count), `@s1 < 1024` (file offset), `pe.imphash()`, `math.entropy(0, filesize) >= 7.2`.

### 3.2 Homelab SOC YARA Examples

#### Example A — Linux Reverse Shell Script (`T1059.004`)
Uses `filesize < 512KB` first and requires multi-indicator correlation (`$py_pty and $py_sock`) to eliminate false positives on normal Python scripts:

```yara
rule SOC_Linux_Reverse_Shell_Script {
    meta:
        description = "Detects interactive Linux reverse shell payloads in scripts or temp artifacts"
        author = "Homelab SOC"
        severity = "critical"
        mitre = "T1059.004"
    strings:
        $bash_tcp = "/dev/tcp/" ascii
        $bash_i   = "bash -i >&" ascii
        $py_pty   = "pty.spawn" ascii
        $py_sock  = "socket.socket" ascii
        $nc_exec  = "nc -e /bin/" ascii
        $mkfifo   = "mkfifo /tmp/" ascii
    condition:
        filesize < 512KB and (
            $bash_i or
            $nc_exec or
            ($bash_tcp and $mkfifo) or
            ($py_pty and $py_sock)
        )
}
```

#### Example B — Windows PE Credential Dumper / Mimikatz-Style Binary (`T1003.001`)
Checks Windows PE magic header (`uint16(0) == 0x5A4D`) + `wide`/`ascii` strings so it never wastes time scanning non-PE files:

```yara
import "pe"

rule SOC_Windows_LSASS_CredDumper_PE {
    meta:
        description = "Detects Windows PE binaries referencing LSASS memory dumping APIs and Mimikatz/Sekurlsa markers"
        author = "Homelab SOC"
        severity = "critical"
        mitre = "T1003.001"
    strings:
        $api1 = "MiniDumpWriteDump" ascii wide
        $api2 = "LsaCallAuthenticationPackage" ascii wide
        $tgt  = "lsass.exe" ascii wide nocase
        $m1   = "sekurlsa::" ascii wide nocase
        $m2   = "kerberos::golden" ascii wide nocase
        $m3   = "lsadump::dcsync" ascii wide nocase
    condition:
        uint16(0) == 0x5A4D and
        filesize < 10MB and (
            any of ($m*) or
            ($tgt and all of ($api*))
        )
}
```

#### Example C — AD CS Forged PFX / Kerberos Ticket Drop Artifact (`T1649` / `T1558`)
Detects leftover Kerberos `.ccache` credential caches or Impacket/Certipy staging scripts dropped in `/tmp` or `/dev/shm`:

```yara
rule SOC_Kerberos_CCache_Or_ADCS_Tooling {
    meta:
        description = "Detects MIT Kerberos v4 ccache ticket files or Certipy/Impacket staging scripts in temp paths"
        author = "Homelab SOC"
        severity = "high"
        mitre = "T1558"
    strings:
        $ccache_magic = { 05 04 00 0C }
        $realm        = "CORP.SOC.LAB" ascii nocase
        $certipy1     = "certipy auth -pfx" ascii nocase
        $certipy2     = "certipy forge -ca-pfx" ascii nocase
        $impacket1    = "KRB5CCNAME=" ascii
        $impacket2    = "secretsdump.py" ascii nocase
    condition:
        filesize < 1MB and (
            ($ccache_magic at 0 and $realm) or
            any of ($certipy1, $certipy2) or
            ($impacket1 and $impacket2)
        )
}
```

### 3.3 Compiling, Testing & Deploying YARA Rules in Your SOC

```bash
# 1. Edit your custom ruleset (keep repo & /srv/soc in sync)
nano /root/homelab-soc/rules/yara/homelab_soc.yar
cp /root/homelab-soc/rules/yara/homelab_soc.yar /srv/soc/yara/custom/homelab_soc.yar

# 2. Verify syntax & compile with warnings enabled
yarac -w /srv/soc/yara/custom/homelab_soc.yar /tmp/test_homelab_soc.yarc

# 3. Test against a safe positive sample AND a clean directory (expect 0 FPs)
yara -s /srv/soc/yara/custom/homelab_soc.yar /tmp/sample_file
yara -r /srv/soc/yara/custom/homelab_soc.yar /etc/

# 4. Run full homelab hunt (or click "Run YARA Hunt" in https://soc.frenzel.lol)
systemctl start soc-daily-yara-hunt.service
journalctl -u soc-daily-yara-hunt.service -n 10 --no-pager
```

**False-Positive Hygiene Tip:** In `hunting/daily_ioc_yara_hunt.py`, `_is_excluded_yara_path()` excludes `/srv/soc/yara`, `/tmp/pytest-of-*`, and `purple-01`'s `/opt/atomic-red-team/` and `/opt/purple-lab/reports/` so lab documentation never floods Elastic with false CRITICAL alerts. Never write a YARA rule matching a single generic string like `"curl "` or `"powershell"` alone — always pair at least two orthogonal indicators plus a `filesize` bound.

---

## 4. Writing Snort & Suricata Rules (Network IDS on `br-soc-range`)

**Suricata** (running v8.0.8 on `eclipse` sniffing `br-soc-range`) is syntax-compatible with **Snort** rules and extends them with deep application-layer parsers (`smb`, `http`, `tls`, `dns`, `krb5`, `dcerpc`) and sticky buffers.

### 4.1 Anatomy of a Snort / Suricata Rule

Every rule has two parts: a **Rule Header** and **Rule Options** inside parentheses:

```text
<action> <protocol> <src_ip> <src_port> <direction> <dst_ip> <dst_port> (<option1>; <option2>; ...)
```

1. **Rule Header Fields:**
   - **Action:** `alert` (log & alert), `drop` (IPS inline block), `pass` (whitelist), `reject`.
   - **Protocol:** Classic Snort uses `tcp`, `udp`, `icmp`, `ip`. Suricata adds app-layer protocols: `http`, `smb`, `tls`, `dns`, `ssh`, `krb5`, `dcerpc`.
   - **IP / Port:** Single IP (`10.66.66.10`), CIDR (`10.66.66.0/24`), groups (`[10.66.66.10,10.66.66.11]`), negation (`!10.66.66.10`), or `any`.
   - **Direction:** `->` (unidirectional, preferred) or `<>` (bidirectional).

2. **Essential Rule Options:**
   - `msg:"[SOC-DaC] ...";` — Human-readable alert title shown in Elastic & NocoBase.
   - `flow:to_server,established;` — **CRITICAL for TCP/HTTP/SMB!** Restricts matching to established client-to-server streams (prevents spoofed/stateless noise).
   - `content:"...";` — Fast multi-pattern matcher (supports hex pipes `|35 42 51 e3|`). Add modifiers: `nocase;`, `depth:N;`, `offset:N;`, `distance:N;`, `within:N;`, `fast_pattern;`.
   - **Sticky Buffers (Suricata 5+ / Snort 3):** Scope subsequent `content:` checks to a parsed protocol field:
     - `http.uri; content:"/certsrv"; nocase;`
     - `http.host; content:"evil.local";`
     - `http.user_agent; content:"Impacket";`
     - `dns.query; content:"exfil.bad.tld";`
     - `tls.sni; content:"c2.example.com";`
   - `pcre:"/.../i";` — Perl-compatible regex (ALWAYS pair with a `content:` pre-filter so Suricata's MPM fast-path skips non-matching packets!).
   - `threshold:type limit, track by_src, count 1, seconds 30;` — Rate-limits noisy scans/bursts (like LDAP/BloodHound sweeps) so 1 scan generates 1 alert instead of 500!
   - `sid:9100009; rev:1;` — Unique Signature ID (reserve **`9100000–9199999`** for custom Homelab SOC rules; always bump `rev` when editing!).
   - `classtype:` & `metadata:` — Standardized category (`credential-theft`, `trojan-activity`, `attempted-admin`, `attempted-recon`) and ATT&CK metadata (`metadata:mitre_technique T1649;`).

### 4.2 Key Snort 2 vs. Snort 3 vs. Suricata Differences

| Feature | Snort 2 (Legacy) | Snort 3 | Suricata 8 (Your Homelab SOC) |
| :--- | :--- | :--- | :--- |
| Protocol header | `tcp` only (rely on ports) | `http`, `smb`, `ssl`, `dns` supported | `http`, `smb`, `tls`, `dns`, `krb5`, `ssh` native |
| HTTP URI matching | `content:"/certsrv"; http_uri;` (modifier *after* content) | `http_uri; content:"/certsrv";` (sticky buffer *before* content) | `http.uri; content:"/certsrv";` (dot-notation sticky buffer *before* content) |
| Thresholding | `detection_filter` / `threshold` | `detection_filter` | `threshold:type limit|threshold|both, ...` |
| Live config test | `snort -T -c snort.conf` | `snort -T -c snort.lua` | `suricata -T -S /var/lib/suricata/rules/soc-range.rules` |

### 4.3 Homelab SOC Suricata / Snort Examples

#### Example A — DCSync DRSUAPI RPC UUID over SMB (`T1003.006`, SID `9100001`)
Matches the raw little-endian binary UUID (`e3514235-4b06-11d1-ab04-00c04fc2dcd2`) for `DRSUAPI` replication calls over SMB to `win-dc01`:

```snort
alert smb any any -> 10.66.66.10 445 (msg:"[SOC-DaC] Potential DCSync / DRSUAPI RPC over SMB to win-dc01"; content:"|35 42 51 e3 06 4b d1 11 ab 04 00 c0 4f c2 dc d2|"; sid:9100001; rev:1; classtype:credential-theft; metadata:mitre_technique T1003.006;)
```

#### Example B — AD CS Web Enrollment `/certsrv/` ESC8 Probe (`T1649`, SID `9100004`)
Uses Suricata's `http` parser + `http.uri` sticky buffer to catch Certipy/ESC8 relay reconnaissance against `win-dc01`:

```snort
alert http 10.66.66.50 any -> 10.66.66.10 80 (msg:"[SOC-DaC] AD CS Web Enrollment /certsrv/ Probe from Adversary Host (ESC8/T1649)"; flow:to_server,established; http.uri; content:"/certsrv"; nocase; sid:9100004; rev:1; classtype:attempted-admin; metadata:mitre_technique T1649;)
```

#### Example C — Rate-Limited LDAP / BloodHound Enumeration Sweep (`T1087.002`, SID `9100006`)
Uses `threshold:type limit` to collapse rapid LDAP scans into at most 1 alert per 30 seconds per source IP:

```snort
alert tcp 10.66.66.50 any -> 10.66.66.10 389 (msg:"[SOC-DaC] Adversary LDAP Active Directory Enumeration Sweep to win-dc01 (T1087.002)"; flags:S; threshold:type limit, track by_src, count 1, seconds 30; sid:9100006; rev:1; classtype:attempted-recon; metadata:mitre_technique T1087.002;)
```

#### Example D — SMB `ADMIN$` Share / Remote Service Lateral Movement (`T1021.002`, SID `9100007`)
Matches UTF-16LE `\ADMIN$` (`|5c 00 41 00 44 00 4d 00 49 00 4e 00 24 00|`) inside established SMB sessions from `purple-01` to Windows targets:

```snort
alert smb 10.66.66.50 any -> [10.66.66.10,10.66.66.11] 445 (msg:"[SOC-DaC] Adversary SMB Admin Share or Remote Service Execution Attempt (T1021.002)"; flow:to_server,established; content:"|5c 00 41 00 44 00 4d 00 49 00 4e 00 24 00|"; sid:9100007; rev:1; classtype:attempted-admin; metadata:mitre_technique T1021.002;)
```

#### Example E — Equivalent Pure Snort 2/3 Rule Syntax (for Reference)
If porting a rule to a classic Snort 2 sensor (without `smb` or dot-notation buffers), rewrite `http.uri` as a modifier after `content`:

```snort
# Snort 2 syntax:
alert tcp 10.66.66.50 any -> 10.66.66.10 80 (msg:"[SOC-DaC] AD CS Web Enrollment Probe"; flow:to_server,established; content:"/certsrv"; nocase; http_uri; sid:9100004; rev:1;)

# Snort 3 syntax:
alert http 10.66.66.50 any -> 10.66.66.10 80 (msg:"[SOC-DaC] AD CS Web Enrollment Probe"; flow:to_server,established; http_uri; content:"/certsrv",nocase; sid:9100004; rev:1;)
```

### 4.4 Deploying & Testing Suricata Rules on `eclipse`

```bash
# 1. Edit rules in git repo on daybreak
nano /root/homelab-soc/rules/suricata/soc-range.rules

# 2. Copy to eclipse
scp /root/homelab-soc/rules/suricata/soc-range.rules \
    root@192.168.178.130:/srv/homelab/soc-stack/suricata/soc-range.rules

# 3. Always validate rule syntax BEFORE restarting Suricata!
ssh root@192.168.178.130 "docker exec soc-suricata suricata -T -S /var/lib/suricata/rules/soc-range.rules"

# 4. Restart Suricata to activate new rules
ssh root@192.168.178.130 "docker restart soc-suricata"
```

---

## 5. Continuous Validation with `PurpleForge` BAS (`uv run soc-purple`)

Writing a rule is only half the job — an untested rule is a guess. Your SOC now includes **PurpleForge**, an automated, non-destructive Breach & Attack Simulation engine that proves your Sigma, Suricata, Detector Bus, and GRR DFIR pipelines fire end-to-end and computes real **Mean Time to Detect (MTTD)**:

```bash
cd /root/homelab-soc

# List all safe allowlisted validation campaigns and ATT&CK techniques
uv run soc-purple list

# Run a 4-technique smoke test (~60s) across win-dc01, win-ws01, and lin-srv01
uv run soc-purple run --campaign quick_smoke

# Run the full 7-technique Active Directory + Linux validation suite
uv run soc-purple run --campaign full_soc_validation

# View recent validation scorecards & MTTDs
uv run soc-purple scorecard
```

You can also launch campaigns with one click from **`https://soc.frenzel.lol`** (**PurpleForge BAS** tab) and immediately watch verified MITRE ATT&CK tiles turn emerald (`VERIFIED • Xs`) on the **Active MITRE ATT&CK Detection Coverage** matrix.

---

## 6. Detection Engineering Quick Checklist

Before shipping any new rule to `main`:

1. **Map to MITRE ATT&CK:** Tag exact tactic + technique/sub-technique (`T1649`, `T1558.003`, etc.).
2. **Design for Low False Positives:**
   - *Sigma:* Add explicit `filter_*` blocks for machine accounts (`$`), `SYSTEM`, `backup-svc`, and package managers; write 2+ `must_ignore` benign twins.
   - *YARA:* Put `filesize` and magic-byte (`uint16`/`uint32`) guards first; combine 2+ distinct indicators.
   - *Suricata/Snort:* Always include `flow:to_server,established;` (for TCP/HTTP/SMB), use sticky buffers (`http.uri`, `dns.query`, `tls.sni`), and add `threshold` on noisy scan rules.
3. **Validate Syntax Offline:**
   - Sigma: `uv run soc-dac check && uv run pytest`
   - YARA: `yarac -w rules/yara/homelab_soc.yar /tmp/test.yarc`
   - Suricata: `suricata -T -S /var/lib/suricata/rules/soc-range.rules`
4. **Prove It Live:** Run `uv run soc-purple run --campaign quick_smoke` (or launch via `https://soc.frenzel.lol`) and confirm the alert lands in Elastic Security, NocoBase, and ClickHouse with clean MTTD.

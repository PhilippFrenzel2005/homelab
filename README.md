# Homelab Monorepo (`daybreak`, `eclipse` & `jumphost-vps`)

Single source of truth for Philipp's self-hosted **Home SOC & Cyber Range**, **ColabTrain (`ctrain`)**, and **AI Agents / Central MCP Gateway** infrastructure.

> **Companion Repositories:**
> - [`PhilippFrenzel2005/soc-detections`](https://github.com/PhilippFrenzel2005/soc-detections) — Detection-as-Code (**16 Sigma rules + fixtures**, **YARA**, and **Snort/Suricata** rules) with GitHub Actions CI validation & live auto-deployment to Kibana, `daybreak`/`eclipse`/range hosts, and Suricata.
> - [`PhilippFrenzel2005/purple-writeups`](https://github.com/PhilippFrenzel2005/purple-writeups) — Purple-team exercise writeups, ATT&CK kill chains, and correlated telemetry evidence.
> - [`PhilippFrenzel2005/diodemcp`](https://github.com/PhilippFrenzel2005/diodemcp) — Public provenance-aware INT8 ONNX taint firewall for MCP servers & AI coding agents.

---

## Architecture Overview

```mermaid
flowchart LR
    User["Analyst Browser / Tailscale"] --> Edge["jumphost-vps (Public Edge Caddy + Matrix)"]
    Edge -->|Tailscale WireGuard + Authelia SSO| DB["daybreak.hmsrv (Control Plane · 32 GB RAM)"]

    subgraph DB["daybreak.hmsrv (192.168.178.129 · TS 100.81.76.81)"]
        Portal["SOC Portal & Lab UI"]
        Keep["Keep Alert & Incident Mgmt"]
        Kibana["Kibana & Elastic Fleet"]
        N8N["n8n SOAR & AI Workers (7 WFs)"]
        PT["BloodHound · OpenCTI · Caldera · VECTR · GRR"]
        MCP["MCP Gateway :8800 (17 Streamable HTTP MCPs)"]
        Train["ColabTrain Studio & mcp-train"]
    end

    DB <-->|LAN + SSH| EC["eclipse.hmsrv (Data Lake & KVM · 32 GB RAM · NVMe)"]

    subgraph EC["eclipse.hmsrv (192.168.178.130)"]
        ES["Elasticsearch 8.17 + ClickHouse OCSF v1.3"]
        NIDS["Suricata 8 NIDS + Arkime Full PCAP"]
        CAPE["CAPEv2 Malware Sandbox"]
        Range["4-VM KVM Cyber Range (10.66.66.0/24): win-dc01 · win-ws01 · lin-srv01 · purple-01"]
    end

    DB -.->|rclone VFS| GDrive["Google Drive Lakehouse (20 TB)"]
    EC -.->|rclone VFS| GDrive
```

---

## Host & Cyber Range Inventory

| Host | Address | Specs / Role | Core Workloads |
| :--- | :--- | :--- | :--- |
| **`daybreak`** | `192.168.178.129` / TS `100.81.76.81` | Ubuntu 24.04 · 32 GB RAM · Control Plane | Keep, Kibana, Elastic Fleet, n8n SOAR, Authelia SSO, BloodHound CE, OpenCTI, Caldera, VECTR, GRR, Detector Bus, `elastic-to-ocsf`, SOC Portal, Beszel, Nocturne Chat, ColabTrain, `/srv/mcp` Gateway (`:8800`), GitHub Actions DaC Runners |
| **`eclipse`** | `192.168.178.130` | Ubuntu 24.04 · 32 GB RAM · 476 GB NVMe | Elasticsearch 8.17, ClickHouse (OCSF v1.3), Suricata 8 (`br-soc-range`), Arkime Capture/Viewer, CAPEv2 Sandbox, Apache Guacamole, KVM/libvirt Hypervisor |
| **`jumphost-vps`** | `31.70.110.25` / TS `100.75.214.44` | Ubuntu 24.04 · Public Edge VPS | Caddy TLS reverse proxy (`*.frenzel.lol` → `daybreak` over Tailscale + Authelia), Matrix / LiveKit / Mautrix bridges |
| **`win-dc01`** | `10.66.66.10` (KVM) | Windows Server 2022 AD DC + AD CS (`corp.soc.lab`) | Tier-0 protected Domain Controller, Elastic Defend, Windows Security/Sysmon EVTX, GRR |
| **`win-ws01`** | `10.66.66.11` (KVM) | Windows Workstation (`corp.soc.lab`) | Elastic Defend, Windows EVTX/Sysmon, GRR |
| **`lin-srv01`** | `10.66.66.12` (KVM) | Ubuntu 24.04 App Target | Elastic Defend, Cilium Tetragon eBPF, auditd, YARA hunt target, GRR |
| **`purple-01`** | `10.66.66.50` (KVM) | Ubuntu 24.04 Adversary / BAS Host | PurpleForge BAS, OpenCode Purple Assistant, Impacket/Certipy/BloodHound tooling |

---

## Live Services (`*.frenzel.lol`)

All SOC & admin portals sit behind **Authelia SSO** (`auth.frenzel.lol`) and Tailscale routing.

| Subdomain | Service | Purpose |
| :--- | :--- | :--- |
| `soc.frenzel.lol` / `lab.frenzel.lol` | SOC Command Center & Lab Workbench | Unified status overview, MITRE ATT&CK coverage matrix, PurpleForge BAS launcher |
| `keep.frenzel.lol` | **Keep** (Alert & Incident Management) | Single pane of glass for firing alerts, AI-correlated Incidents, **AI Investigator** Activity reports, and interactive Service Topology |
| `elastic.frenzel.lol` | Elastic Security / Kibana 8.17 | SIEM, EQL detection engine, Discover log search, Fleet agent management |
| `pcap.frenzel.lol` | Arkime Full PCAP Viewer | Packet capture & session graph search on `br-soc-range` |
| `bh.frenzel.lol` | BloodHound CE | Active Directory attack-path & Tier-0 exposure analysis |
| `cti.frenzel.lol` | OpenCTI | STIX threat intelligence platform (observables, indicators, ATT&CK patterns) |
| `cape.frenzel.lol` | CAPEv2 | Malware sandbox detonation & behavioral IOC extraction |
| `caldera.frenzel.lol` | MITRE Caldera | Adversary emulation operations & purple-team execution |
| `vectr.frenzel.lol` | VECTR | Purple-team campaign tracking & detection coverage scoring |
| `grr.frenzel.lol` | GRR Rapid Response | Endpoint DFIR & live triage (drilldown-only from Keep) |
| `n8n.frenzel.lol` | n8n SOAR & AI Agent Runtime | 7 active SOAR/AI workflows including autonomous Correlator & Investigator |
| `detector.frenzel.lol` | OCSF Detector Bus | Pluggable ClickHouse OCSF lineage & provenance verdicts |
| `range.frenzel.lol` | Apache Guacamole | Browser-based RDP/SSH console into KVM Cyber Range VMs |
| `code.frenzel.lol` | OpenCode SOC | Autonomous SOC operator web/API console |
| `train.frenzel.lol` | **ColabTrain** Web Studio | Google Colab A100/H100 GPU orchestrator, HuggingFace Drive hub & OpenAI-compatible `/v1` API |
| `beszel.frenzel.lol` | Beszel | Host CPU/RAM/disk/container telemetry across homelab nodes |
| `chat.frenzel.lol` / `matrix.frenzel.lol` | Nocturne Chat & Matrix/LiveKit | Self-hosted chat & bridges |

---

## Autonomous Alert-to-Incident SOC Pipeline

1. **Detection & Intake:** Elastic Security EQL rules (16 Sigma DaC rules), Suricata 8 NIDS (`soc-range.rules`), Tetragon eBPF, and Daily YARA/IOC Hunts (`5,080+` YARA-Forge + custom rules) push normalized alerts with Kibana/Arkime/GRR drilldowns via n8n (`01` / `02`) into **Keep**.
2. **AI Correlation (`07 - AI Incident Correlator -> Keep`):** Groups firing alerts into multi-alert Keep Incidents (`keep_create_incident` / `keep_attach_alerts_to_incident`) with burst deduplication and debounced follow-up triggers.
3. **AI Investigation (`08 - AI Incident Investigator -> Keep`):** Queries **6 live MCPs** (Keep, Elastic SIEM, Arkime PCAP, BloodHound AD, OpenCTI read-only, Homelab SOC OCSF/Verdicts), updates Keep **Service Topology** on discovered lateral connections, and posts a structured HTML report strictly under **Activity** as **`AI Investigator`** with a verbatim **`Checks Performed & Links`** audit table.
4. **Human-in-the-Loop Guardrails:** Every Incident stays open until manually resolved by the analyst (zero AI auto-close, zero AI auto-containment, hard Tier-0 protection on `win-dc01`, `daybreak`, `eclipse`).
5. **Closure Sync (`n8n-sync-incident-resolved` → `06` → `04`):** Resolving an Incident in Keep automatically resolves all linked alerts and closes the corresponding detection signals in Kibana Elastic Security.

---

## Repository Layout

```text
homelab/
├── home-soc/                    # Homelab SOC, Keep/n8n AI SOAR, PurpleForge & KVM Cyber Range
│   ├── packages/homelab_soc/    # Core SOC package (dac, dac_deploy, detector_bus, elastic_to_ocsf,
│   │                            #   lineage, mcp_keep, mcp_soc, mcp_soc_tools, purple_*, rangectl)
│   ├── integrations/            # Keep + n8n SOAR bootstrap (wire_n8n_keep.py), Kibana pivots, Elastic->n8n
│   ├── hunting/                 # Daily YARA-Forge + custom .yar + Feodo/OpenPhish IOC hunter
│   ├── purple-team/             # PurpleForge MTTD engine + Caldera/VECTR/BloodHound/OpenCTI configs
│   ├── purple-assistant/        # purple-01 (10.66.66.50) OpenCode Purple-Team AI
│   ├── grr/                     # Sanitized GRR Rapid Response DFIR stack
│   ├── portal/                  # SOC Command Center & Lab Workbench UI + FastAPI status API
│   ├── infra/                   # daybreak, eclipse cyber range, and Google Drive Parquet tiering
│   ├── docs/                    # Detection Engineering Guide & design specs/plans
│   └── tests/                   # 88 pytest tests
│
├── colab-train/                 # ColabTrain (https://train.frenzel.lol · ctrain CLI · mcp-train)
│   ├── web-studio/              # Obsidian Web Studio UI
│   ├── colab_train/             # FastAPI + /v1 OpenAI API, Colab OAuth/CCU runtime, Drive hub, CLI, MCP (16 tools)
│   ├── systemd/                 # colab-train.service & mcp-train.service
│   └── tests/                   # 32 pytest tests
│
├── ai-agents/                   # AI Agents, Custom Skills & Central MCP Infrastructure
│   ├── agy/                     # Antigravity custom plugins, rules & sanitized MCP configs
│   ├── opencode-soc/            # daybreak OpenCode SOC server
│   ├── skills/                  # Custom homelab skills (SKILL.md folders)
│   └── mcp-servers/             # Sanitized /srv/mcp Docker stack & 17-route nginx gateway (:8800)
│
├── scripts/                     # Sanitized external config sync helper (sync-external-configs.sh)
└── .github/workflows/           # Monorepo CI (home-soc + colab-train)
```

## Quick Verification
```bash
# Home SOC (88 tests + Sigma DaC check)
cd home-soc && uv sync --dev && uv run ruff check packages purple-team tests && uv run pytest -v && uv run soc-dac check

# ColabTrain (32 tests)
cd ../colab-train && uv sync --extra dev && uv run ruff check colab_train tests && uv run pytest -v

# Refresh sanitized external configs (/srv/mcp, Antigravity plugins/skills, OpenCode)
../scripts/sync-external-configs.sh
```

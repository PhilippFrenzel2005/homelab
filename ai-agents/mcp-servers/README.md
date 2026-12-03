# Homelab MCP Gateway (`/srv/mcp` on `daybreak`)

Central Docker Compose MCP stack and bearer-authenticated nginx Streamable HTTP gateway (`:8800`) serving `daybreak`, `eclipse`, n8n AI agents, and Tailscale clients.

## Gateway Routes (`:8800`)

### Core & Infrastructure (8)
- `/ssh/mcp` → `mcp-ssh` (root SSH across `daybreak`, `eclipse`, `jumphost-vps`)
- `/gworkspace/mcp` → `mcp-gworkspace` (Google Workspace)
- `/gcloud/mcp` → `mcp-gcloud` (Google Cloud)
- `/github/mcp` → `mcp-github` (GitHub MCP Server)
- `/browser/mcp` → `mcp-browser` (headful Chromium Playwright + noVNC `:8801`)
- `/train/mcp` → host `mcp-train.service` (`172.18.0.1:8806/mcp`)
- `/n8n/mcp` → `soc-n8n:5678/mcp-server/http`
- `/windows/mcp` → Windows desktop computer-use MCP

### SOC Suite (9)
- `/keep/mcp` → `mcp-keep` (Keep alerts, Incidents, AI Investigator Activity HTML reports & Service Topology)
- `/elastic/mcp` → `mcp-soc-tools` (Elasticsearch `logs-*`, host activity & Kibana alerts/rules with `ui_url`)
- `/arkime/mcp` → `mcp-soc-tools` (Arkime full PCAP sessions & host connections with `ui_url`)
- `/bloodhound/mcp` → `mcp-soc-tools` (BloodHound CE AD attack paths & read-only Cypher)
- `/opencti/mcp` → `mcp-soc-tools` (OpenCTI STIX observables, indicators, reports & ATT&CK patterns)
- `/cape/mcp` → `mcp-soc-tools` (CAPEv2 malware sandbox reports)
- `/caldera/mcp` → `mcp-soc-tools` (MITRE Caldera adversary emulation)
- `/vectr/mcp` → `mcp-soc-tools` (VECTR purple-team coverage)
- `/soc/mcp` → host `mcp-soc.service` (`172.18.0.1:8805/mcp` — ClickHouse OCSF, Detector Bus, PurpleForge)

## Setup
```bash
cp .env.example .env
chmod 600 .env
# Populate tokens in .env
docker compose up -d
```

# AI Agents & Central MCP Gateway (`homelab/ai-agents`)

All AI agent configurations, custom skills, rules, and the central **17-route `/srv/mcp` Streamable HTTP MCP Gateway** running on `daybreak:8800`.

> The Purple-Team range assistant running inside `purple-01` (`10.66.66.50`) lives under [`home-soc/purple-assistant/`](../home-soc/purple-assistant/).

## Central MCP Gateway (`daybreak:8800`)

| Group | Endpoint | Backend | Capabilities |
| :--- | :--- | :--- | :--- |
| **Core / Ops** | `/ssh/mcp` | `mcp-ssh` | Parallel root SSH & sync across `daybreak`, `eclipse`, `jumphost-vps` |
| **Core / Ops** | `/github/mcp` | `mcp-github` | GitHub repos, PRs, issues, Actions, releases |
| **Core / Ops** | `/gworkspace/mcp` | `mcp-gworkspace` | Google Drive, Docs, Slides, Sheets, Gmail, Calendar, Tasks |
| **Core / Ops** | `/gcloud/mcp` | `mcp-gcloud` | GCP CLI, Cloud Run, GCS, Cloud Observability |
| **Core / Ops** | `/browser/mcp` | `mcp-browser` | Persistent headful Chromium Playwright + Tailscale noVNC (`:8801`) |
| **Core / Ops** | `/n8n/mcp` | `soc-n8n:5678` | n8n workflows, executions, AI agents & data tables |
| **Core / Ops** | `/train/mcp` | `mcp-train.service` | ColabTrain GPU/TPU jobs, Drive AI models, in-VM execution & chat |
| **Core / Ops** | `/windows/mcp` | Windows host (`100.87.236.76`) | Windows desktop GUI computer-use MCP |
| **SOC Suite** | `/keep/mcp` | `mcp-keep` | Keep alerts, Incidents, AI Investigator Activity HTML reports, Service Topology (17 tools) |
| **SOC Suite** | `/elastic/mcp` | `mcp-soc-tools` | Elasticsearch `logs-*` search, host activity, Kibana alerts/rules with Discover `ui_url` |
| **SOC Suite** | `/arkime/mcp` | `mcp-soc-tools` | Arkime full PCAP session & host connection pivots with `ui_url` |
| **SOC Suite** | `/bloodhound/mcp` | `mcp-soc-tools` | BloodHound CE AD principals, Tier-0 attack paths & read-only Cypher |
| **SOC Suite** | `/opencti/mcp` | `mcp-soc-tools` | OpenCTI STIX observables, indicators, reports & MITRE ATT&CK patterns |
| **SOC Suite** | `/cape/mcp` | `mcp-soc-tools` | CAPEv2 malware detonation tasks & behavioral reports |
| **SOC Suite** | `/caldera/mcp` | `mcp-soc-tools` | MITRE Caldera agents, abilities & adversary emulation operations |
| **SOC Suite** | `/vectr/mcp` | `mcp-soc-tools` | VECTR purple-team campaigns & read-only GraphQL queries |
| **SOC Suite** | `/soc/mcp` | `mcp-soc.service` | ClickHouse `soc.ocsf_events` SQL, Detector Bus verdicts, endpoint lineage, PurpleForge & guarded containment |

## Folder Layout
- **`agy/`** — Antigravity (`agy`) custom homelab plugins (`browser-mcp`, `colab-cli`, `gcloud-mcp`, `github-mcp`, `gworkspace-mcp`, `homelab-ssh`, `n8n-mcp`, `train-mcp`, `windows-computer-use`), rules (`AGENTS.md`), and sanitized `mcp_config.json` templates (`<MCP_BEARER_TOKEN>`).
- **`opencode-soc/`** — `daybreak` OpenCode SOC operator server (`opencode-soc.service`, `https://code.frenzel.lol`).
- **`skills/`** — Consolidated directory of custom homelab skills (`SKILL.md` folders).
- **`mcp-servers/`** — Sanitized mirror of `/srv/mcp` (Docker Compose stack, nginx Streamable HTTP gateway, and custom MCP containers including `keep-mcp` and `soc-tools-mcp`). Synced via `scripts/sync-external-configs.sh`.

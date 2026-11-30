# Homelab SOC Operator Environment (`daybreak.hmsrv`)

You are running inside **OpenCode** on `daybreak.hmsrv` (`192.168.178.129`, Tailscale `100.81.76.81`) with full access to the Homelab Security Operations Center (SOC) across `daybreak`, `eclipse`, and the isolated KVM cyber range (`br-soc-range`).

## Host & Service Topology

### `daybreak.hmsrv` (`192.168.178.129` / Tailscale `100.81.76.81`) — SOC Control Plane & Agent Host
- **Code & Config:** `/root/homelab-soc` (GitOps Detection-as-Code, Sigma rules, `mcp-soc`), `/srv/soc` (Compose stack, Caddyfile, portal, hunting, GRR), `/srv/mcp` (MCP Gateway `:8800`), `/srv/gdrive` (Google Drive rclone mount).
- **Local SOC Services:**
  - Kibana / Elastic Security: `http://127.0.0.1:5601` (Tailscale `:8443` / `https://elastic.frenzel.lol`)
  - Elastic Fleet Server: `https://192.168.178.129:8220`
  - GRR Rapid Response Admin UI: `http://127.0.0.1:8899` (Tailscale `https://100.81.76.81:8889`, Fleetspeak `:4443`)
  - n8n SOAR: `http://127.0.0.1:5678` (Tailscale `:8447`)
  - NocoBase Case Management: `http://127.0.0.1:13000` (Tailscale `:8448`)
  - SOC Portal: `http://100.81.76.81:8440` (API on `127.0.0.1:8449`)
  - `mcp-soc` server: `http://172.18.0.1:8805/mcp` (proxied at `http://127.0.0.1:8800/soc/mcp`)

### `eclipse.hmsrv` (`192.168.178.130`) — Data Store & KVM Cyber Range Host
- Reachable directly via passwordless `ssh eclipse` (or the `homelab-ssh` MCP server).
- **Data & NIDS Services (`/srv/homelab/soc-stack`):**
  - Elasticsearch: `http://192.168.178.130:9200` (credentials in `/srv/homelab/soc-stack/.elastic_pw`)
  - ClickHouse OCSF Data Lake: `http://192.168.178.130:8123`
  - Suricata NIDS: `soc-suricata` inspecting `br-soc-range`
  - Apache Guacamole HTML5 Console: `http://192.168.178.130:8085/guacamole/` (Tailscale `:8445`)
- **Isolated KVM Cyber Range (`br-soc-range`: `10.66.66.0/24`, domain `corp.soc.lab`):**
  - `win-dc01` (`10.66.66.10`) — Windows Server 2022 AD DC (`corp.soc.lab`, Enterprise Root CA `corp-WIN-DC01-CA`, `CorpShares`, Elastic Agent/Defend, Sysmon, GRR)
  - `win-ws01` (`10.66.66.11`) — Domain-joined Windows Server 2022 workstation (Elastic Agent/Defend, Sysmon, GRR)
  - `lin-srv01` (`10.66.66.12`) — Ubuntu 24.04 app server (Cilium Tetragon eBPF, `auditd`)
  - `purple-01` (`10.66.66.50`) — Ubuntu 24.04 lab runner (`socadmin`/`root`, `/opt/purple-venv`, `/mnt/gdrive` -> `My Drive/01_Projects/purple-lab`)
  - Provisioning scripts & snapshots live on `eclipse` under `/srv/homelab/soc-range` (`clean-baseline`, `edr-baseline`, `pth-baseline`).

### `jumphost-vps` (`31.70.110.25` / Tailscale `100.75.214.44`)
- Public Caddy reverse proxy for `*.frenzel.lol` and Matrix/LiveKit stack.

## Connected MCP Servers
Configured globally in `/root/.config/opencode/opencode.json` via `mcp-gateway` (`http://127.0.0.1:8800`):
- `soc` — SOC SIEM/alerts/hunting tools (`mcp-soc`)
- `homelab-ssh` — Parallel root SSH & sync across `daybreak`, `eclipse`, `jumphost-vps`
- `gworkspace` — Google Drive, Docs, Sheets, Gmail, Calendar (`philippfrenzel2005@gmail.com`)
- `n8n` — n8n SOAR workflows & executions
- `github` — GitHub repositories, issues, PRs, Actions
- `browser` — Persistent headful Playwright Chromium (`:8801` VNC)

## Operational Safety Rules
- Never disable `ssh.service` or lock out `/root/.ssh/authorized_keys` on any host.
- Never weaken `/etc/nftables.d/soc-range.nft` containment on `eclipse` (range traffic must stay isolated from `192.168.178.0/24` and `100.64.0.0/10` except explicit telemetry pinholes).
- Keep all lab testing strictly inside `10.66.66.0/24` (`corp.soc.lab`).
- Confirm before destructive disk, firewall, snapshot-deletion, or container-pruning operations.

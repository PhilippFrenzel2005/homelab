---
name: homelab-servers
description: >-
  Homelab and VPS topology, /srv/mcp Docker stack on daybreak, storage layout, and root SSH
  operational workflows for daybreak (daybreak.hmsrv), eclipse (eclipse.hmsrv), and
  jumphost-vps (jumphost). Activate this skill whenever the user asks to inspect, manage,
  deploy, add MCP servers, troubleshoot, or sync files on their servers.
---

# Homelab & Jumphost Servers (`/srv/mcp`)

All three servers are configured for non-interactive `root` SSH (`BatchMode yes`), and `daybreak` hosts the central MCP Docker Compose stack in `/srv/mcp`.

## Server Inventory

| Alias | FQDN / Hostname | IP Address | Role & Key Workloads |
| :--- | :--- | :--- | :--- |
| `daybreak` | `daybreak.hmsrv` | `192.168.178.129` (Tailscale: `100.81.76.81`) | **MCP & Agent Host** — Ubuntu 24.04 LTS. Runs `antigravity-cli-daemon.service` (`agy` Remote Control), `google-colab-cli` (`/usr/local/bin/colab`), and `/srv/mcp` Docker Compose: `mcp-gateway` (`:8800`), `mcp-ssh`, `mcp-gworkspace`, `mcp-gcloud`, and `mcp-github`. |
| `eclipse` | `eclipse.hmsrv` | `192.168.178.130` | **Storage / Worker Node** — Ubuntu 24.04 LTS, 512 GB NVMe mounted at `/srv/homelab` (`/srv/homelab/backups`). Also has `/usr/local/bin/agy` (`agy acp`) + all plugins pointed at `daybreak:8800`. |
| `jumphost-vps` (`jumphost`) | `jumphost-vps` | `31.70.110.25` (Tailscale: `100.75.214.44`) | **Cloud Jumphost & Matrix/LiveKit VPS** — Ubuntu 24.04 LTS. Runs `caddy` (`:80`/`:443`), `tuwunel` Matrix server (`:6167`), and Docker containers (`mautrix-discord`, `mautrix-whatsapp`, `livekit`, `lk-jwt-service`). |

## Preferred Tool Workflow

1. **Quick Health Checks:** Call `ssh_host_overview` (`target: "all"` for all 3 servers, `"both"` for `daybreak` + `eclipse`, or `"jumphost-vps"`).
2. **Remote Root Commands:** Call `ssh_exec` (`host: "daybreak"`, `"eclipse"`, `"jumphost-vps"`, `"both"`, or `"all"`).
3. **Host-to-Host Copies:** Call `ssh_sync` to stream files/directories between any of the servers over root SSH.

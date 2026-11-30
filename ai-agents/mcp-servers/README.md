# Homelab MCP Gateway (`/srv/mcp` on `daybreak`)

Central Docker Compose MCP stack and bearer-authenticated nginx Streamable HTTP gateway (`:8800`) serving `daybreak`, `eclipse`, and Tailscale clients.

## Gateway Routes (`:8800`)
- `/ssh/mcp` -> `mcp-ssh` (root SSH across `daybreak`, `eclipse`, `jumphost-vps`)
- `/gworkspace/mcp` -> `mcp-gworkspace` (Google Workspace)
- `/gcloud/mcp` -> `mcp-gcloud` (Google Cloud)
- `/github/mcp` -> `mcp-github` (GitHub MCP Server)
- `/browser/mcp` -> `mcp-browser` (headful Chromium Playwright + noVNC)
- `/soc/mcp` -> host `mcp-soc.service` (`172.18.0.1:8805/mcp`)
- `/train/mcp` -> host `mcp-train.service` (`172.18.0.1:8806/mcp`)
- `/n8n/mcp` -> `soc-n8n:5678/mcp-server/http`
- `/windows/mcp` -> Windows desktop computer-use MCP

## Setup
```bash
cp .env.example .env
chmod 600 .env
# Populate tokens in .env
docker compose up -d
```

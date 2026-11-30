# AI Agents (`homelab/ai-agents`)

All AI agent configurations, custom skills, rules, and MCP servers running on `daybreak` (and synced to `eclipse`).

> The Purple-Team range assistant running inside `purple-01` (`10.66.66.50`) lives under [`home-soc/purple-assistant/`](../home-soc/purple-assistant/).

## Folder Layout
- **`agy/`** — Antigravity (`agy`) custom homelab plugins (`browser-mcp`, `colab-cli`, `gcloud-mcp`, `github-mcp`, `gworkspace-mcp`, `homelab-ssh`, `n8n-mcp`, `train-mcp`, `windows-computer-use`), rules (`AGENTS.md`), and sanitized `mcp_config.json` templates (`<MCP_BEARER_TOKEN>`).
- **`opencode-soc/`** — `daybreak` OpenCode SOC operator server (`opencode-soc.service`, Tailscale-only `http://100.81.76.81:8452`).
- **`skills/`** — Consolidated directory of all 9 custom homelab skills (`SKILL.md` folders).
- **`mcp-servers/`** — Sanitized central `/srv/mcp` Docker Compose stack, nginx Streamable HTTP gateway (`:8800`), and custom MCP containers (`browser-mcp`, `colab-mcp`, `gcloud-mcp`, `homelab-ssh`). Host MCP servers live in [`home-soc/packages/homelab_soc/mcp_soc.py`](../home-soc/packages/homelab_soc/mcp_soc.py) (`mcp-soc`) and [`colab-train/colab_train/mcp/mcp_server.py`](../colab-train/colab_train/mcp/mcp_server.py) (`mcp-train`).

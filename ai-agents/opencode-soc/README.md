# OpenCode SOC Server (`daybreak:8452`)

Tailscale-only OpenCode server (`opencode-soc.service`, listening on `http://100.81.76.81:8452`) running on `daybreak` with full SOC MCP tool access (`soc`, `homelab-ssh`, `gworkspace`, `n8n`, `github`, `browser`).

> Note: `code.frenzel.lol` (`:8451`) serves VS Code Server (`code-server`), while `opencode-soc.service` runs separately on Tailscale `:8452`.

## Files
- **`AGENTS.md`** — SOC host topology, MCP inventory, and safety rules (`/root/.config/opencode/AGENTS.md`).
- **`opencode.json.example`** — Sanitized MCP gateway configuration template (replace `<MCP_BEARER_TOKEN>`).
- **`opencode-soc.service`** — Systemd unit template (`WorkingDirectory=/root/homelab/home-soc`).

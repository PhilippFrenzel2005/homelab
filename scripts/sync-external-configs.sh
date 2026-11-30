#!/usr/bin/env bash
# Refresh sanitized external configs (Antigravity plugins/skills, /srv/mcp, OpenCode SOC, purple-01)
# into /root/homelab without ever copying .env files, bearer tokens, private keys, or runtime data.
set -euo pipefail

REPO_ROOT="/root/homelab"
AI="${REPO_ROOT}/ai-agents"

PLUGINS=(browser-mcp colab-cli gcloud-mcp github-mcp gworkspace-mcp homelab-ssh n8n-mcp train-mcp windows-computer-use)
for p in "${PLUGINS[@]}"; do
  mkdir -p "${AI}/agy/${p}"
  rsync -a --delete --exclude='skills/' "/root/.gemini/config/plugins/${p}/" "${AI}/agy/${p}/"
  if [ -f "${AI}/agy/${p}/mcp_config.json" ]; then
    sed -i -E 's/(Bearer )[A-Za-z0-9._-]+/\1<MCP_BEARER_TOKEN>/g' "${AI}/agy/${p}/mcp_config.json"
  fi
  if [ -d "/root/.gemini/config/plugins/${p}/skills" ]; then
    rsync -a "/root/.gemini/config/plugins/${p}/skills/" "${AI}/skills/"
  fi
done

cp /root/.config/opencode/AGENTS.md "${AI}/opencode-soc/AGENTS.md"
sed -E 's/(Bearer )[A-Za-z0-9._-]+/\1<MCP_BEARER_TOKEN>/g' /root/.config/opencode/opencode.json > "${AI}/opencode-soc/opencode.json.example"

rsync -a --delete --exclude='.git/' --exclude='.env' --exclude='data/' --exclude='__pycache__/' /srv/mcp/ "${AI}/mcp-servers/"

echo "[sync-external-configs] Sanitized configs synced into ${REPO_ROOT}"

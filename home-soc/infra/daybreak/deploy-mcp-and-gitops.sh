#!/usr/bin/env bash
# Deploy mcp-soc behind /srv/mcp gateway, install DiodeMCP policy, and enable GitOps sync timer.
set -euo pipefail

REPO_ROOT="/root/homelab-soc"
SOC_DIR="/srv/soc"
# shellcheck disable=SC1091
source "${SOC_DIR}/.env"

# 1. Systemd service for mcp-soc (bound strictly to 127.0.0.1 + docker bridge 172.17/18 via 0.0.0.0? No, bind to 127.0.0.1 & docker gateway!)
cat >/etc/systemd/system/mcp-soc.service <<EOF
[Unit]
Description=Homelab SOC MCP Server (mcp-soc)
After=network-online.target soc-detector-bus.service

[Service]
Type=simple
WorkingDirectory=${REPO_ROOT}
Environment=SOC_CLICKHOUSE_URL=http://192.168.178.130:8123
Environment=SOC_CLICKHOUSE_USER=soc_reader
Environment=SOC_CLICKHOUSE_PASSWORD=${CLICKHOUSE_READER_PASSWORD}
Environment=SOC_DETECTOR_BUS_URL=http://127.0.0.1:8905
Environment=SOC_CONTAINMENT_MODE=approval_required
Environment=SOC_RANGE_SSH_HOST=eclipse
ExecStart=${REPO_ROOT}/.venv/bin/mcp-soc --transport streamable-http --host 172.18.0.1 --port 8805
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

# 2. GitOps Detection-as-Code sync systemd timer (every 5 minutes)
chmod +x "${REPO_ROOT}/infra/daybreak/gitops-sync.sh"
cat >/etc/systemd/system/soc-gitops-sync.service <<EOF
[Unit]
Description=Homelab SOC Detection-as-Code GitOps Sync
After=network-online.target

[Service]
Type=oneshot
ExecStart=${REPO_ROOT}/infra/daybreak/gitops-sync.sh
EOF

cat >/etc/systemd/system/soc-gitops-sync.timer <<EOF
[Unit]
Description=Run Homelab SOC Detection-as-Code GitOps Sync every 5 minutes

[Timer]
OnBootSec=2min
OnUnitActiveSec=5min
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl daemon-reload
systemctl enable --now mcp-soc.service soc-gitops-sync.timer

# 3. Wire /soc/mcp into /srv/mcp/gateway/default.conf.template & host-gateway on mcp-gateway
if ! grep -q "location = /soc/mcp" /srv/mcp/gateway/default.conf.template; then
  python3 - <<'PY'
from pathlib import Path
p = Path("/srv/mcp/gateway/default.conf.template")
txt = p.read_text()
block = """
    location = /soc/mcp {
        if ($http_authorization != "Bearer ${MCP_BEARER_TOKEN}") {
            return 401 '{"error":"unauthorized"}\\n';
        }
        proxy_pass http://host.docker.internal:8805/mcp;
        proxy_http_version 1.1;
        proxy_set_header Authorization "";
        proxy_set_header Connection "";
        proxy_set_header Host "localhost:8805";
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_buffering off;
        proxy_cache off;
        chunked_transfer_encoding on;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
"""
idx = txt.rfind("}")
p.write_text(txt[:idx] + block)
PY
fi

if ! grep -q "host.docker.internal:host-gateway" /srv/mcp/compose.yaml; then
  python3 - <<'PY'
from pathlib import Path
p = Path("/srv/mcp/compose.yaml")
txt = p.read_text()
target = '    ports:\n      - "8800:8800"'
replacement = '    extra_hosts:\n      - "host.docker.internal:host-gateway"\n    ports:\n      - "8800:8800"'
if target in txt:
    p.write_text(txt.replace(target, replacement))
PY
fi

docker compose -f /srv/mcp/compose.yaml up -d mcp-gateway

# 4. Install DiodeMCP CLI tool from /root/diodemcp and activate Jev-Base-149M INT8 ONNX bundle
uv tool install --force /root/diodemcp
mkdir -p /root/.diodemcp/models/current
chmod 700 /root/.diodemcp
if [ -d /root/diodemcp/bundles/DiodeMCP-Jev-Base-149M ]; then
  cp -f /root/diodemcp/bundles/DiodeMCP-Jev-Base-149M/* /root/.diodemcp/models/current/
fi
cat >/root/.diodemcp/config.toml <<'EOF'
tier0_only = false

[untrusted_sources]
servers = ["mcp-soc"]
tools = ["ocsf_query_sql", "velo_run_readonly_vql", "soc_list_detector_verdicts", "soc_get_lineage_graph"]

[sensitive_mutations]
tools = ["velo_quarantine_host", "range_revert_vm_snapshot", "range_set_network_mode"]
EOF
chmod 600 /root/.diodemcp/config.toml
echo "MCP_SOC_AND_DIODEMCP_OK"

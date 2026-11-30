#!/usr/bin/env bash
# Pull-based GitOps Detection-as-Code sync for homelab-soc on daybreak.
set -euo pipefail

REPO_ROOT="/root/homelab"
SOC_REPO="${REPO_ROOT}/home-soc"
SOC_DIR="/srv/soc"

cd "${REPO_ROOT}"
git fetch origin main --quiet
LOCAL_SHA="$(git rev-parse HEAD)"
REMOTE_SHA="$(git rev-parse origin/main)"

if [ "${LOCAL_SHA}" = "${REMOTE_SHA}" ]; then
  exit 0
fi

echo "[gitops] Updating homelab-soc ${LOCAL_SHA:0:7} -> ${REMOTE_SHA:0:7}"
git merge --ff-only origin/main
cd "${SOC_REPO}"
uv sync --quiet
uv run soc-dac build --out-dir "${SOC_DIR}/dac-build"

# Copy updated DaC rules into running Wazuh Manager & reload
docker cp "${SOC_DIR}/dac-build/soc_dac_rules.xml" wazuh.manager:/var/ossec/etc/rules/soc_dac_rules.xml >/dev/null 2>&1 || true
docker exec wazuh.manager chown wazuh:wazuh /var/ossec/etc/rules/soc_dac_rules.xml >/dev/null 2>&1 || true
docker exec wazuh.manager /var/ossec/bin/wazuh-control restart >/dev/null 2>&1 || true
scp -q "${SOC_REPO}/rules/suricata/soc-range.rules" eclipse:/srv/homelab/soc-stack/suricata/soc-range.rules
ssh eclipse "docker kill -s USR2 soc-suricata >/dev/null 2>&1 || true"
systemctl restart soc-detector-bus.service
echo "[gitops] Sync complete at $(date -Is)"

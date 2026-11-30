#!/usr/bin/env bash
# Idempotent end-to-end deployment of the Homelab SOC stack across eclipse and daybreak.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SOC_DIR="/srv/soc"
mkdir -p "${SOC_DIR}/data" "${SOC_DIR}/certs"
touch "${SOC_DIR}/data/detector-verdicts.jsonl"

# 1. Generate persistent secrets once in /srv/soc/.env
if [ ! -f "${SOC_DIR}/.env" ]; then
  cat >"${SOC_DIR}/.env" <<EOF
CLICKHOUSE_WRITER_PASSWORD=$(openssl rand -hex 16)
CLICKHOUSE_READER_PASSWORD=$(openssl rand -hex 16)
GUAC_ADMIN_PASSWORD=$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 20)
VELO_ADMIN_PASSWORD=$(openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 20)
WAZUH_INDEXER_PASSWORD=SecretPassword
WAZUH_API_PASSWORD=MyS3cr37P450r.*-
EOF
  chmod 600 "${SOC_DIR}/.env"
fi
# shellcheck disable=SC1091
source "${SOC_DIR}/.env"

# 2. Build Detection-as-Code rules (Sigma -> Wazuh XML + ClickHouse Hunts)
cd "${REPO_ROOT}"
uv run soc-dac build --out-dir "${SOC_DIR}/dac-build"

# 3. Bootstrap official Wazuh 4.9.2 config & generate distributed SAN certs (eclipse <-> daybreak)
if [ ! -d "${SOC_DIR}/wazuh-docker" ]; then
  git clone --depth 1 --branch v4.9.2 https://github.com/wazuh/wazuh-docker.git "${SOC_DIR}/wazuh-docker"
fi

CERT_DIR="${SOC_DIR}/wazuh-docker/single-node/config/wazuh_indexer_ssl_certs"
if [ ! -f "${CERT_DIR}/root-ca.pem" ]; then
  cat >"${SOC_DIR}/wazuh-docker/single-node/config/certs.yml" <<EOF
nodes:
  indexer:
    - name: wazuh.indexer
      ip: "192.168.178.130"
  server:
    - name: wazuh.manager
      ip: "192.168.178.129"
  dashboard:
    - name: wazuh.dashboard
      ip: "127.0.0.1"
EOF
  docker run --rm \
    -v "${SOC_DIR}/wazuh-docker/single-node/config/certs.yml:/config/certs.yml" \
    -v "${CERT_DIR}:/certificates" \
    wazuh/wazuh-certs-generator:0.0.2
  cp "${CERT_DIR}/root-ca.pem" "${CERT_DIR}/root-ca-manager.pem"
fi

# Enable <logall_json>yes</logall_json> in Wazuh Manager so Vector captures 100% of raw OCSF events
MGR_CONF="${SOC_DIR}/wazuh-docker/single-node/config/wazuh_cluster/wazuh_manager.conf"
sed -i 's|<logall_json>no</logall_json>|<logall_json>yes</logall_json>|g' "${MGR_CONF}"

# 4. Prepare and deploy `eclipse` Storage, Sensor & Guacamole Stack (/srv/homelab/soc-stack)
ECLIPSE_STAGE="$(mktemp -d)"
mkdir -p "${ECLIPSE_STAGE}/certs" "${ECLIPSE_STAGE}/opensearch" "${ECLIPSE_STAGE}/clickhouse" "${ECLIPSE_STAGE}/guacamole" "${ECLIPSE_STAGE}/suricata"

cp -r "${CERT_DIR}/"* "${ECLIPSE_STAGE}/certs/"
cp "${SOC_DIR}/wazuh-docker/single-node/config/wazuh_indexer/wazuh.indexer.yml" "${ECLIPSE_STAGE}/opensearch/opensearch.yml"
cp "${SOC_DIR}/wazuh-docker/single-node/config/wazuh_indexer/internal_users.yml" "${ECLIPSE_STAGE}/opensearch/internal_users.yml"
cp "${REPO_ROOT}/infra/eclipse/soc-stack/clickhouse/init-ocsf.sql" "${ECLIPSE_STAGE}/clickhouse/init-ocsf.sql"
cp "${REPO_ROOT}/infra/eclipse/soc-stack/clickhouse/memory-cap.xml" "${ECLIPSE_STAGE}/clickhouse/memory-cap.xml"
cp "${REPO_ROOT}/infra/eclipse/soc-stack/vector.yaml" "${ECLIPSE_STAGE}/vector.yaml"
cp "${REPO_ROOT}/rules/suricata/soc-range.rules" "${ECLIPSE_STAGE}/suricata/soc-range.rules"

cat >"${ECLIPSE_STAGE}/clickhouse/users-soc.xml" <<EOF
<clickhouse>
  <users>
    <soc_writer>
      <password>${CLICKHOUSE_WRITER_PASSWORD}</password>
      <networks><ip>::/0</ip></networks>
      <profile>default</profile>
      <quota>default</quota>
      <access_management>0</access_management>
    </soc_writer>
    <soc_reader>
      <password>${CLICKHOUSE_READER_PASSWORD}</password>
      <networks><ip>::/0</ip></networks>
      <profile>readonly</profile>
      <quota>default</quota>
    </soc_reader>
  </users>
  <profiles>
    <readonly>
      <readonly>1</readonly>
    </readonly>
  </profiles>
</clickhouse>
EOF

GUAC_MD5="$(printf '%s' "${GUAC_ADMIN_PASSWORD}" | md5sum | awk '{print $1}')"
cat >"${ECLIPSE_STAGE}/guacamole/user-mapping.xml" <<EOF
<user-mapping>
  <authorize username="socadmin" password="${GUAC_MD5}" encoding="md5">
    <connection name="1. win-dc01 (AD Domain Controller - RDP)">
      <protocol>rdp</protocol>
      <param name="hostname">10.66.66.10</param>
      <param name="port">3389</param>
      <param name="username">Administrator</param>
      <param name="password">SocRangeAdmin!2026</param>
      <param name="domain">CORP</param>
      <param name="ignore-cert">true</param>
      <param name="security">any</param>
    </connection>
    <connection name="2. win-ws01 (Domain Workstation - RDP)">
      <protocol>rdp</protocol>
      <param name="hostname">10.66.66.11</param>
      <param name="port">3389</param>
      <param name="username">jdoe</param>
      <param name="password">CorpUser!2026</param>
      <param name="domain">CORP</param>
      <param name="ignore-cert">true</param>
      <param name="security">any</param>
    </connection>
    <connection name="3. lin-srv01 (Ubuntu eBPF Target - SSH)">
      <protocol>ssh</protocol>
      <param name="hostname">10.66.66.12</param>
      <param name="port">22</param>
      <param name="username">socadmin</param>
      <param name="password">SocRangeLab!2026</param>
    </connection>
    <connection name="4. purple-01 (Adversary Box - SSH)">
      <protocol>ssh</protocol>
      <param name="hostname">10.66.66.50</param>
      <param name="port">22</param>
      <param name="username">socadmin</param>
      <param name="password">SocRangeLab!2026</param>
    </connection>
  </authorize>
</user-mapping>
EOF

cat >"${ECLIPSE_STAGE}/compose.yaml" <<EOF
services:
  wazuh.indexer:
    image: wazuh/wazuh-indexer:4.9.2
    container_name: wazuh.indexer
    hostname: wazuh.indexer
    restart: unless-stopped
    ports:
      - "192.168.178.130:9200:9200"
      - "127.0.0.1:9200:9200"
    environment:
      - "OPENSEARCH_JAVA_OPTS=-Xms3072m -Xmx3072m"
    ulimits:
      memlock:
        soft: -1
        hard: -1
      nofile:
        soft: 65536
        hard: 65536
    volumes:
      - /srv/homelab/soc-data/opensearch:/var/lib/wazuh-indexer
      - ./certs/root-ca.pem:/usr/share/wazuh-indexer/certs/root-ca.pem:ro
      - ./certs/wazuh.indexer-key.pem:/usr/share/wazuh-indexer/certs/wazuh.indexer.key:ro
      - ./certs/wazuh.indexer.pem:/usr/share/wazuh-indexer/certs/wazuh.indexer.pem:ro
      - ./certs/admin.pem:/usr/share/wazuh-indexer/certs/admin.pem:ro
      - ./certs/admin-key.pem:/usr/share/wazuh-indexer/certs/admin-key.pem:ro
      - ./opensearch/opensearch.yml:/usr/share/wazuh-indexer/opensearch.yml:ro
      - ./opensearch/internal_users.yml:/usr/share/wazuh-indexer/opensearch-security/internal_users.yml:ro

  soc-clickhouse:
    image: clickhouse/clickhouse-server:24.8-alpine
    container_name: soc-clickhouse
    restart: unless-stopped
    ports:
      - "192.168.178.130:8123:8123"
      - "127.0.0.1:8123:8123"
    volumes:
      - /srv/homelab/soc-data/clickhouse:/var/lib/clickhouse
      - ./clickhouse/init-ocsf.sql:/docker-entrypoint-initdb.d/init-ocsf.sql:ro
      - ./clickhouse/memory-cap.xml:/etc/clickhouse-server/config.d/memory-cap.xml:ro
      - ./clickhouse/users-soc.xml:/etc/clickhouse-server/users.d/users-soc.xml:ro

  soc-guacd:
    image: guacamole/guacd:latest
    container_name: soc-guacd
    restart: unless-stopped

  soc-guacamole:
    image: guacamole/guacamole:latest
    container_name: soc-guacamole
    restart: unless-stopped
    depends_on:
      - soc-guacd
    environment:
      - GUACD_HOSTNAME=soc-guacd
      - GUACAMOLE_HOME=/etc/guacamole
    volumes:
      - ./guacamole/user-mapping.xml:/etc/guacamole/user-mapping.xml:ro
    ports:
      - "192.168.178.130:8085:8080"
      - "127.0.0.1:8085:8080"

  soc-suricata:
    image: jasonish/suricata:latest
    container_name: soc-suricata
    restart: unless-stopped
    network_mode: host
    cap_add:
      - NET_ADMIN
      - NET_RAW
      - SYS_NICE
    command: ["-i", "br-soc-range", "-S", "/var/lib/suricata/rules/soc-range.rules", "-l", "/var/log/suricata"]
    volumes:
      - /srv/homelab/soc-data/suricata:/var/log/suricata
      - ./suricata/soc-range.rules:/var/lib/suricata/rules/soc-range.rules

  eclipse-vector:
    image: timberio/vector:0.42.0-alpine
    container_name: eclipse-vector
    restart: unless-stopped
    network_mode: host
    environment:
      - CLICKHOUSE_WRITER_PASSWORD=${CLICKHOUSE_WRITER_PASSWORD}
    command: ["--config", "/etc/vector/vector.yaml"]
    volumes:
      - ./vector.yaml:/etc/vector/vector.yaml:ro
      - /srv/homelab/soc-data/suricata:/var/log/suricata:ro
EOF

ssh eclipse "mkdir -p /srv/homelab/soc-stack /srv/homelab/soc-data/{opensearch,clickhouse,suricata} && chown -R 1000:1000 /srv/homelab/soc-data/opensearch && sysctl -w vm.max_map_count=262144 >/dev/null && echo 'vm.max_map_count=262144' >/etc/sysctl.d/90-opensearch.conf"
scp -rq "${ECLIPSE_STAGE}/"* eclipse:/srv/homelab/soc-stack/
rm -rf "${ECLIPSE_STAGE}"

ssh eclipse "chmod 644 /srv/homelab/soc-stack/certs/*.pem && chmod 600 /srv/homelab/soc-stack/certs/*key.pem && chown -R 1000:1000 /srv/homelab/soc-stack/certs && cd /srv/homelab/soc-stack && docker compose up -d"

# Wait for Wazuh OpenSearch port 9200 on eclipse to respond
echo "[deploy] Waiting for eclipse Wazuh OpenSearch (192.168.178.130:9200) & ClickHouse (:8123)..."
for _ in $(seq 1 40); do
  if curl -sk https://192.168.178.130:9200 >/dev/null 2>&1 && curl -sf http://192.168.178.130:8123/ping >/dev/null 2>&1; then
    break
  fi
  sleep 3
done

# Initialize OpenSearch security index once if needed
ssh eclipse 'docker exec wazuh.indexer bash -c "export OPENSEARCH_JAVA_HOME=/usr/share/wazuh-indexer/jdk; /usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh -cd /usr/share/wazuh-indexer/opensearch-security/ -nhnv -cacert /usr/share/wazuh-indexer/certs/root-ca.pem -cert /usr/share/wazuh-indexer/certs/admin.pem -key /usr/share/wazuh-indexer/certs/admin-key.pem -p 9200 -icl" >/dev/null 2>&1 || true'

# 5. Deploy `soc-detector-bus` systemd service on daybreak (:8905)
cat >/etc/systemd/system/soc-detector-bus.service <<EOF
[Unit]
Description=Homelab SOC Pluggable OCSF Detector Bus
After=network-online.target

[Service]
Type=simple
WorkingDirectory=${REPO_ROOT}
ExecStart=${REPO_ROOT}/.venv/bin/soc-detector-bus --host 0.0.0.0 --port 8905 --lockfile ${REPO_ROOT}/detectors.lock.toml --verdict-log ${SOC_DIR}/data/detector-verdicts.jsonl
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
systemctl daemon-reload
systemctl enable --now soc-detector-bus.service

# 6. Deploy `daybreak` Wazuh Manager/Dashboard + GRR Rapid Response + Vector + Tailscale Caddy Portal
mkdir -p "${SOC_DIR}/portal"
cp "${REPO_ROOT}/infra/daybreak/portal/index.html" "${SOC_DIR}/portal/index.html"
cp "${REPO_ROOT}/infra/daybreak/vector.yaml" "${SOC_DIR}/vector.yaml"
cp "${REPO_ROOT}/infra/daybreak/Caddyfile" "${SOC_DIR}/Caddyfile"

cat >"${SOC_DIR}/compose.yaml" <<EOF
services:
  wazuh.manager:
    image: wazuh/wazuh-manager:4.9.2
    container_name: wazuh.manager
    hostname: wazuh.manager
    restart: unless-stopped
    extra_hosts:
      - "wazuh.indexer:192.168.178.130"
    ulimits:
      memlock:
        soft: -1
        hard: -1
      nofile:
        soft: 655360
        hard: 655360
    ports:
      - "192.168.178.129:1514:1514"
      - "192.168.178.129:1515:1515"
      - "127.0.0.1:55000:55000"
    environment:
      - INDEXER_URL=https://wazuh.indexer:9200
      - INDEXER_USERNAME=admin
      - INDEXER_PASSWORD=${WAZUH_INDEXER_PASSWORD}
      - FILEBEAT_SSL_VERIFICATION_MODE=full
      - SSL_CERTIFICATE_AUTHORITIES=/etc/ssl/root-ca.pem
      - SSL_CERTIFICATE=/etc/ssl/filebeat.pem
      - SSL_KEY=/etc/ssl/filebeat.key
      - API_USERNAME=wazuh-wui
      - API_PASSWORD=${WAZUH_API_PASSWORD}
    volumes:
      - wazuh_api_configuration:/var/ossec/api/configuration
      - wazuh_etc:/var/ossec/etc
      - wazuh_logs:/var/ossec/logs
      - wazuh_queue:/var/ossec/queue
      - wazuh_var_multigroups:/var/ossec/var/multigroups
      - wazuh_integrations:/var/ossec/integrations
      - wazuh_active_response:/var/ossec/active-response/bin
      - filebeat_etc:/etc/filebeat
      - filebeat_var:/var/lib/filebeat
      - ${CERT_DIR}/root-ca-manager.pem:/etc/ssl/root-ca.pem:ro
      - ${CERT_DIR}/wazuh.manager.pem:/etc/ssl/filebeat.pem:ro
      - ${CERT_DIR}/wazuh.manager-key.pem:/etc/ssl/filebeat.key:ro
      - ${MGR_CONF}:/wazuh-config-mount/etc/ossec.conf:ro
      - ${SOC_DIR}/dac-build/soc_dac_rules.xml:/wazuh-config-mount/etc/rules/soc_dac_rules.xml:ro

  wazuh.dashboard:
    image: wazuh/wazuh-dashboard:4.9.2
    container_name: wazuh.dashboard
    hostname: wazuh.dashboard
    restart: unless-stopped
    depends_on:
      - wazuh.manager
    extra_hosts:
      - "wazuh.indexer:192.168.178.130"
    ports:
      - "127.0.0.1:5601:5601"
    environment:
      - INDEXER_USERNAME=admin
      - INDEXER_PASSWORD=${WAZUH_INDEXER_PASSWORD}
      - WAZUH_API_URL=https://wazuh.manager
      - DASHBOARD_USERNAME=kibanaserver
      - DASHBOARD_PASSWORD=kibanaserver
      - API_USERNAME=wazuh-wui
      - API_PASSWORD=${WAZUH_API_PASSWORD}
    volumes:
      - ${CERT_DIR}/wazuh.dashboard.pem:/usr/share/wazuh-dashboard/certs/wazuh-dashboard.pem:ro
      - ${CERT_DIR}/wazuh.dashboard-key.pem:/usr/share/wazuh-dashboard/certs/wazuh-dashboard-key.pem:ro
      - ${CERT_DIR}/root-ca.pem:/usr/share/wazuh-dashboard/certs/root-ca.pem:ro
      - ${SOC_DIR}/wazuh-docker/single-node/config/wazuh_dashboard/opensearch_dashboards.yml:/usr/share/wazuh-dashboard/config/opensearch_dashboards.yml:ro
      - ${SOC_DIR}/wazuh-docker/single-node/config/wazuh_dashboard/wazuh.yml:/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml:ro
      - wazuh-dashboard-config:/usr/share/wazuh-dashboard/data/wazuh/config
      - wazuh-dashboard-custom:/usr/share/wazuh-dashboard/plugins/wazuh/public/assets/custom


  daybreak-vector:
    image: timberio/vector:0.42.0-alpine
    container_name: daybreak-vector
    restart: unless-stopped
    network_mode: host
    user: "0:0"
    depends_on:
      - wazuh.manager
    environment:
      - CLICKHOUSE_WRITER_PASSWORD=${CLICKHOUSE_WRITER_PASSWORD}
    command: ["--config", "/etc/vector/vector.yaml"]
    volumes:
      - ${SOC_DIR}/vector.yaml:/etc/vector/vector.yaml:ro
      - wazuh_logs:/var/lib/wazuh-logs:ro
      - ${SOC_DIR}/data:/srv/soc/data:ro

  soc-tailscale-portal:
    image: caddy:2-alpine
    container_name: soc-tailscale-portal
    restart: unless-stopped
    network_mode: host
    volumes:
      - ${SOC_DIR}/Caddyfile:/etc/caddy/Caddyfile:ro
      - ${SOC_DIR}/portal:/srv/soc/portal:ro
      - caddy_soc_data:/data

volumes:
  wazuh_api_configuration:
  wazuh_etc:
  wazuh_logs:
  wazuh_queue:
  wazuh_var_multigroups:
  wazuh_integrations:
  wazuh_active_response:
  filebeat_etc:
  filebeat_var:
  wazuh-dashboard-config:
  wazuh-dashboard-custom:
  caddy_soc_data:
EOF

chmod 644 "${CERT_DIR}/"*.pem
chmod 600 "${CERT_DIR}/"*key.pem
chown -R 1000:1000 "${CERT_DIR}" || true
docker compose -f "${SOC_DIR}/compose.yaml" up -d

echo "DEPLOY_SOC_CORE_OK"

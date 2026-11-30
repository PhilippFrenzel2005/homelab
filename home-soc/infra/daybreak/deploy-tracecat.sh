#!/usr/bin/env bash
# Deploy Tracecat Lite SOAR bound strictly to 127.0.0.1:8088 (proxied over Tailscale 100.81.76.81:8444).
set -euo pipefail

TC_DIR="/srv/soc/tracecat"
if [ ! -d "${TC_DIR}" ]; then
  git clone --depth 1 https://github.com/TracecatHQ/tracecat.git "${TC_DIR}"
fi

cd "${TC_DIR}"
if [ ! -f "${TC_DIR}/.env" ]; then
  cp .env.example .env
  FERNET_KEY="$(/root/homelab-soc/.venv/bin/python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
  SVC_KEY="$(openssl rand -hex 32)"
  SIGN_KEY="$(openssl rand -hex 32)"
  PG_PASS="$(openssl rand -hex 16)"
  MINIO_PASS="$(openssl rand -hex 16)"

  sed -i "s|^PUBLIC_APP_PORT=.*|PUBLIC_APP_PORT=8088|" .env
  sed -i "s|^PUBLIC_APP_URL=.*|PUBLIC_APP_URL=http://100.81.76.81:8444|" .env
  sed -i "s|^ADDRESS=.*|ADDRESS=0.0.0.0|" .env
  sed -i "s|^TRACECAT__DB_ENCRYPTION_KEY=.*|TRACECAT__DB_ENCRYPTION_KEY=${FERNET_KEY}|" .env
  sed -i "s|^TRACECAT__SERVICE_KEY=.*|TRACECAT__SERVICE_KEY=${SVC_KEY}|" .env
  sed -i "s|^TRACECAT__SIGNING_SECRET=.*|TRACECAT__SIGNING_SECRET=${SIGN_KEY}|" .env
  sed -i "s|^POSTGRES_PASSWORD=.*|POSTGRES_PASSWORD=${PG_PASS}|" .env || true
  sed -i "s|^MINIO_ROOT_PASSWORD=.*|MINIO_ROOT_PASSWORD=${MINIO_PASS}|" .env || true
  echo "TEMPORAL_UI_PORT=127.0.0.1:8089" >> .env
fi

# Bind Tracecat Caddy strictly to 127.0.0.1:8088 so nothing is exposed on 0.0.0.0
cat >"${TC_DIR}/docker-compose.bind.yml" <<EOF
services:
  caddy:
    ports: !override
      - "127.0.0.1:8088:8088"
  temporal:
    ports: !reset []
EOF

docker compose -f docker-compose.yml -f docker-compose.lite.yml -f docker-compose.bind.yml up -d
echo "TRACECAT_LITE_UP"

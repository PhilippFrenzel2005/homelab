#!/usr/bin/env bash
# Automated storage tiering for Homelab SOC -> 20 TB Google Drive Lakehouse (folder ID 1rllz31-zxW2Ni68rqIIKa8cwSBxYcOsE).
# Exports ClickHouse OCSF & detector verdicts to ZSTD Parquet, archives cold SIEM/NIDS/DFIR artifacts,
# and backs up KVM ISOs & golden cloud images from eclipse without touching daybreak's root SSD.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RCLONE_CONF="${RCLONE_CONF:-/root/.config/rclone/rclone.conf}"
SOC_DRIVE_FOLDER_ID="${SOC_DRIVE_FOLDER_ID:-1rllz31-zxW2Ni68rqIIKa8cwSBxYcOsE}"
REMOTE_ROOT="${REMOTE_ROOT:-gdrive:}"
ECLIPSE_HOST="${ECLIPSE_HOST:-eclipse}"
SYNC_ISOS="${SYNC_ISOS:-1}"
ISO_TRANSFERS="${ISO_TRANSFERS:-2}"

RCLONE_COMMON=(--config "${RCLONE_CONF}" --drive-root-folder-id "${SOC_DRIVE_FOLDER_ID}" --bind 0.0.0.0 --stats-one-line)

remote_sub() {
  local sub="$1"
  if [[ "${REMOTE_ROOT}" == *: ]]; then
    printf '%s%s' "${REMOTE_ROOT}" "${sub}"
  else
    printf '%s/%s' "${REMOTE_ROOT%/}" "${sub}"
  fi
}

log() {
  printf '[%s] [gdrive-tier] %s\n' "$(date -u +'%Y-%m-%dT%H:%M:%SZ')" "$*"
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --skip-isos)
      SYNC_ISOS=0
      shift
      ;;
    --date)
      TARGET_DATE="$2"
      shift 2
      ;;
    *)
      echo "Unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

# 1. Export ClickHouse soc.ocsf_events & soc.detector_verdicts -> ocsf-lake/YYYY-MM-DD/
log "Exporting ClickHouse OCSF events & detector verdicts to Parquet ($(remote_sub ocsf-lake)/)..."
if [[ -n "${TARGET_DATE:-}" ]]; then
  python3 "${SCRIPT_DIR}/export_ocsf_parquet.py" \
    --date "${TARGET_DATE}" \
    --remote-base "$(remote_sub ocsf-lake)" \
    --drive-root-folder-id "${SOC_DRIVE_FOLDER_ID}" \
    --rclone-conf "${RCLONE_CONF}"
else
  python3 "${SCRIPT_DIR}/export_ocsf_parquet.py" \
    --include-yesterday \
    --remote-base "$(remote_sub ocsf-lake)" \
    --drive-root-folder-id "${SOC_DRIVE_FOLDER_ID}" \
    --rclone-conf "${RCLONE_CONF}"
fi

# 2. Tier compressed cold Wazuh SIEM archives (.gz) -> wazuh-archives/
WAZUH_LOG_DIR="/var/lib/docker/volumes/soc_wazuh_logs/_data"
if [[ -d "${WAZUH_LOG_DIR}/archives" ]]; then
  log "Syncing compressed Wazuh archives to $(remote_sub wazuh-archives)/..."
  rclone copy "${RCLONE_COMMON[@]}" \
    --include "*.gz" \
    "${WAZUH_LOG_DIR}/archives" "$(remote_sub wazuh-archives/archives)"
fi
if [[ -d "${WAZUH_LOG_DIR}/alerts" ]]; then
  rclone copy "${RCLONE_COMMON[@]}" \
    --include "*.gz" \
    "${WAZUH_LOG_DIR}/alerts" "$(remote_sub wazuh-archives/alerts)"
fi


# 4. Tier rotated Suricata NIDS logs/PCAPs & VM Library ISOs directly from eclipse -> folder-ID root
run_on_eclipse_or_local() {
  if [[ "$(hostname -s)" == "eclipse" ]]; then
    bash -c "$1"
  else
    ssh -o BatchMode=yes "${ECLIPSE_HOST}" "$1"
  fi
}

log "Tiering rotated Suricata EVE/PCAP captures from eclipse to $(remote_sub suricata-pcaps)/..."
run_on_eclipse_or_local "if [[ -d /srv/homelab/soc-data/suricata ]]; then \
  rclone copy --config /root/.config/rclone/rclone.conf --drive-root-folder-id '${SOC_DRIVE_FOLDER_ID}' --bind 0.0.0.0 \
    --include '*.gz' --include '*.pcap' --include '*.pcap.*' \
    /srv/homelab/soc-data/suricata '$(remote_sub suricata-pcaps)'; \
fi"

if [[ "${SYNC_ISOS}" == "1" ]]; then
  log "Syncing /srv/homelab/isos/ from eclipse to $(remote_sub vm-library/isos)/..."
  run_on_eclipse_or_local "if [[ -d /srv/homelab/isos ]]; then \
    rclone copy --config /root/.config/rclone/rclone.conf --drive-root-folder-id '${SOC_DRIVE_FOLDER_ID}' --bind 0.0.0.0 \
      --transfers '${ISO_TRANSFERS}' --drive-chunk-size 64M \
      /srv/homelab/isos '$(remote_sub vm-library/isos)'; \
  fi"
fi

log "Tiering cycle completed cleanly."

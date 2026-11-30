# Homelab SOC — 20 TB Google Drive Lakehouse & Storage Tiering

This directory manages the integration of the 20 TB Google Drive Lakehouse (`gdrive:homelab-soc`), host-tailored `rclone` VFS mounts across `daybreak` and `eclipse`, host disk-hygiene policies, and automated ClickHouse OCSF Parquet + cold-artifact tiering.

## Lakehouse Directory Hierarchy (`gdrive:homelab-soc/`)

| Path | Purpose | Colab Mount Path |
| --- | --- | --- |
| `ocsf-lake/YYYY-MM-DD/` | Daily ZSTD-compressed ClickHouse `ocsf_events.parquet`, `detector_verdicts.parquet`, and SHA-256 `manifest.json` | `/content/drive/MyDrive/homelab-soc/ocsf-lake/` |
| `wazuh-archives/` | Rotated `.gz` cold SIEM archives & alert logs from `wazuh.manager` | `/content/drive/MyDrive/homelab-soc/wazuh-archives/` |
| `suricata-pcaps/` | Rotated Suricata EVE JSON `.gz` & PCAP captures from `eclipse` | `/content/drive/MyDrive/homelab-soc/suricata-pcaps/` |
| `vm-library/isos/` | Offloaded & backed-up KVM ISOs and golden cloud images (`win2022-eval.iso`, `virtio-win.iso`, `noble-server-cloudimg-amd64.img`) | `/content/drive/MyDrive/homelab-soc/vm-library/isos/` |
| `models/` | Colab `A100` training checkpoints & exported INT8 ONNX `DiodeModelBundle v1` vault | `/content/drive/MyDrive/homelab-soc/models/` |

## Host VFS Mount Profiles (`/srv/gdrive`)

- **`daybreak` (`systemd/rclone-gdrive-soc.daybreak.service`)**:
  `--vfs-cache-mode writes --vfs-cache-max-size 4G --dir-cache-time 5m` — protects `daybreak`'s 116 GB root SSD while allowing streaming writes and reads.
- **`eclipse` (`systemd/rclone-gdrive-soc.eclipse.service`)**:
  `--cache-dir /srv/homelab/rclone-cache --vfs-cache-mode full --vfs-cache-max-size 40G --dir-cache-time 5m` — backed by `eclipse`'s 476 GB NVMe (`/srv/homelab`).

## Secret-Free Credential Bootstrap

**Never commit `rclone.conf` or OAuth tokens to Git.** On `daybreak`, generate `/root/.config/rclone/rclone.conf` (`0600`) programmatically from the authorized Google Workspace OAuth JSON and sync to `eclipse`:

```bash
python3 /root/homelab-soc/infra/gdrive/bootstrap-rclone-conf.py
scp /root/.config/rclone/rclone.conf eclipse:/root/.config/rclone/rclone.conf
ssh eclipse "chmod 600 /root/.config/rclone/rclone.conf"
```

## Automated Tiering & Disk Hygiene

- **`export_ocsf_parquet.py`**: Queries ClickHouse (`soc.ocsf_events` & `soc.detector_verdicts`) over HTTP using `soc_reader` credentials from `/srv/soc/.env` (`CLICKHOUSE_READER_PASSWORD`), exports ZSTD-compressed Parquet partitions + SHA-256 `manifest.json`, and uploads them to `gdrive:homelab-soc/ocsf-lake/YYYY-MM-DD/`.
- **`tier-to-gdrive.sh`** (`soc-gdrive-tier.service` + `soc-gdrive-tier.timer` @ `03:15` daily):
  1. Exports today's and yesterday's ClickHouse OCSF & verdict partitions to Parquet.
  2. Syncs compressed Wazuh archives and GRR Rapid Response forensic bundles from `daybreak`.
  3. Syncs rotated Suricata EVE/PCAP captures and `/srv/homelab/isos/` directly from `eclipse` to Google Drive without staging through `daybreak`.
- **Disk Hygiene**:
  - `docker-daemon.json` -> `/etc/docker/daemon.json` (`json-file`, `max-size: 50m`, `max-file: 3`).
  - `homelab-soc.logrotate` -> `/etc/logrotate.d/homelab-soc` (daily rotation + compression for detector verdicts, Suricata EVE/fast/stats logs, and Wazuh manager logs).
  - Wazuh Manager `<vulnerability-detection><enabled>no</enabled></vulnerability-detection>` in `ossec.conf` to prevent multi-GB `vd_updater` feed bloat on `daybreak`.

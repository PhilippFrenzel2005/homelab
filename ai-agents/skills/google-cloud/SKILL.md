---
name: google-cloud
description: >-
  Manage Google Cloud projects, APIs, IAM, Compute, Vertex AI, Cloud Storage, Cloud Run, and
  Cloud Observability (Logging, Monitoring, Trace) via the central gcloud-mcp service in /srv/mcp
  on daybreak and host gcloud CLI. Activate this skill whenever the user wants to inspect, deploy,
  or manage Google Cloud Platform (GCP) resources or APIs.
---

# Central Google Cloud MCP (`gcloud-mcp` on `daybreak`)

The `mcp-gcloud` container runs inside `/srv/mcp` on `daybreak` behind `mcp-gateway` (`http://192.168.178.129:8800/gcloud/mcp`). Credentials live in `/srv/mcp/data/gcloud`, which is also symlinked to `/root/.config/gcloud` on `daybreak`.

## Bundled Official Google Cloud MCP Servers

1. **Core `gcloud` (`@google-cloud/gcloud-mcp`):** `run_gcloud_command` plus `gcloud_auth_status` (loaded eagerly).
2. **Cloud Run & Projects (`@google-cloud/cloud-run-mcp`, prefix `cloudrun_`):** `cloudrun_list_projects`, `cloudrun_create_project`, `cloudrun_list_services`, `cloudrun_get_service`, `cloudrun_get_service_log`, `cloudrun_deploy_container_image`, `cloudrun_deploy_file_contents`, `cloudrun_deploy_local_folder`.
3. **Cloud Storage (`@google-cloud/storage-mcp`, prefix `gcs_`):** `gcs_list_buckets`, `gcs_create_bucket`, `gcs_list_objects`, `gcs_read_object_content`, `gcs_write_object_safe`, `gcs_upload_object_safe`, `gcs_execute_insights_query`, etc.
4. **Cloud Observability (`@google-cloud/observability-mcp`, prefix `obs_`):** `obs_list_log_entries`, `obs_list_metric_descriptors`, `obs_list_time_series`, `obs_list_alerts`, `obs_list_traces`, `obs_get_trace`, `obs_list_group_stats`, etc.

Lazy tools have schemas under `<appDataDir>/mcp/gcloud-mcp_gcloud-mcp/<toolName>.json`; read the schema first before invoking via `call_mcp_tool`.

## One-Click VNC Authentication (`gcloud` + ADC)

- First call `gcloud_auth_status` to check if `authenticated` and `adc_configured` are `true`.
- If authentication is needed, run `/usr/local/bin/gcloud-vnc-login` on `daybreak` (in the background). It shares `mcp-colab`'s network namespace, opens the Google OAuth consent screen directly inside `daybreak`'s signed-in Chromium (`http://192.168.178.129:8801/vnc.html?autoconnect=1`), and writes both `gcloud` user credentials and Application Default Credentials (`application_default_credentials.json`) to `/srv/mcp/data/gcloud` as soon as the user clicks **Allow**.
- When setting a new active project (`gcloud config set project <PROJECT_ID>`), also run `gcloud auth application-default set-quota-project <PROJECT_ID>` so ADC-backed tools (`obs_*`, `gcs_*`, `cloudrun_*`) use that quota project.

## Safety Rules

- Confirm with the user before deleting projects, buckets, instances, Cloud Run services, or IAM bindings, or attaching billing to costly resources.

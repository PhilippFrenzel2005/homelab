# Home SOC (`homelab/home-soc`)

Tailscale-only Homelab Security Operations Center spanning `daybreak` (control plane) and `eclipse` (Elasticsearch, ClickHouse OCSF, Suricata NIDS, and 4-VM KVM AD/Linux cyber range).

## Folder Layout
- **`rules/`**
  - `sigma/` — 12 Sigma detection rules compiled via GitOps DaC to Elastic Security EQL & ClickHouse OCSF
  - `fixtures/` — Positive attack + benign-twin regression fixtures for every Sigma rule
  - `yara/` — `homelab_soc.yar` & daily IOC/YARA threat hunter
  - `suricata/` — `soc-range.rules` network IDS signatures for `br-soc-range`
  - `tetragon/` — Cilium Tetragon eBPF runtime tracing policies
- **`purple-team/`** — PurpleForge MTTD validation engine (`purpleforge/`), ClickHouse schema, and sanitized addons (`caldera`, `vectr`, `bloodhound`, `opencti`)
- **`purple-assistant/`** — OpenCode Purple-Team AI running inside `purple-01` (`10.66.66.50`): `AGENTS.md`, `opencode.json`, and `purple-gdrive.service`
- **`grr/`** — Sanitized GRR Rapid Response DFIR stack & configs
- **`portal/`** — SOC Command Center UI (`index.html`, `soc-core.js`) & status API (`portal_api.py`)
- **`integrations/`** — n8n SOAR, NocoBase Case Management, Kibana pivot dashboards, and Elastic-to-n8n bridge
- **`infra/`** — `daybreak`, `eclipse` KVM cyber range provisioning, and Google Drive Parquet tiering
- **`packages/homelab_soc/`** — Core Python package (`dac`, `dac_deploy`, `detector_bus`, `elastic_to_ocsf`, `mcp_soc`, `rangectl`)
- **`tests/`** — Unit, DaC, PurpleForge, and security guardrail tests

## Quick Test
```bash
cd home-soc
uv sync --dev
uv run ruff check packages purple-team tests
uv run pytest -v
uv run soc-dac check
```

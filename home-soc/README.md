# Home SOC (`homelab/home-soc`)

Homelab Security Operations Center spanning **`daybreak`** (SIEM/SOAR/DFIR/AI control plane), **`eclipse`** (Elasticsearch 8.17, ClickHouse OCSF v1.3, Suricata 8 NIDS, Arkime PCAP, CAPEv2, and 4-VM KVM AD/Linux cyber range), and **`jumphost-vps`** (Authelia-protected `*.frenzel.lol` edge).

> **Detection-as-Code Rules:** Canonical **Sigma (16 rules + fixtures)**, **YARA (`*.yar`)**, and **Snort/Suricata (`*.rules`)** rules live in [`PhilippFrenzel2005/soc-detections`](https://github.com/PhilippFrenzel2005/soc-detections) and auto-validate + auto-deploy on every push to `main` via GitHub Actions and the self-hosted `daybreak` runner.

## Key Capabilities
- **Keep Alert & Incident Management (`keep.frenzel.lol`):** Single pane of glass with clickable Kibana Alert, Kibana Discover, Arkime PCAP, and GRR drilldowns plus live Service Topology (`purple-01`, `win-ws01`, `win-dc01`, `lin-srv01`, `eclipse`, `daybreak`).
- **7 n8n SOAR & AI Workflows (`wire_n8n_keep.py`):**
  - `01` Elastic Security Alert Intake → Keep (+ async AI Correlator)
  - `02` Daily YARA & IOC Threat Hunt → Keep
  - `04` Sync Alert Status to Kibana Elastic (`POST /api/detection_engine/signals/status`)
  - `05` SOC AI Agent Chat (full 9-endpoint SOC MCP suite)
  - `06` Keep Adaptive Response Router (`sync_elastic`, `elastic_host_context`, `contain_host` with Tier-0 guardrail, `ai_correlate`, `ai_investigate`, `sync_incident_resolved`)
  - `07` AI Incident Correlator → Keep (autonomous alert grouping)
  - `08` AI Incident Investigator → Keep (6 live MCPs incl. read-only OpenCTI; posts formatted HTML reports with verbatim `Checks Performed & Links` under Activity as `AI Investigator`)
- **6 Native Keep YAML Workflows:** Auto status sync to Elastic, manual Elastic host context, Tier-0-guarded containment, manual AI correlation, auto/manual AI Incident investigation, and automatic Kibana closure sync on Incident resolution.
- **9-Endpoint SOC MCP Suite:** `/keep/mcp` (`mcp-keep`), `/elastic/mcp`, `/arkime/mcp`, `/bloodhound/mcp`, `/opencti/mcp`, `/cape/mcp`, `/caldera/mcp`, `/vectr/mcp` (`mcp-soc-tools`), and `/soc/mcp` (`mcp-soc.service`).
- **PurpleForge BAS & Detection Validation:** Automated non-destructive ATT&CK validation campaigns with real Mean Time to Detect (MTTD) scorecards.

## Folder Layout
- **`packages/homelab_soc/`** — Core Python package (`dac`, `dac_deploy`, `detector_bus`, `elastic_to_ocsf`, `lineage`, `mcp_keep`, `mcp_soc`, `mcp_soc_tools`, `purple_*`, `rangectl`)
- **`integrations/`** — Idempotent Keep + n8n SOAR bootstrap (`wire_n8n_keep.py`), Kibana pivots (`bootstrap_kibana_pivots.py`), and Elastic-to-n8n bridge (`elastic_to_n8n.py`)
- **`hunting/`** — Automated daily YARA-Forge (5,080+ rules) + custom `*.yar` + Abuse.ch Feodo/OpenPhish IOC threat hunter (`daily_ioc_yara_hunt.py`)
- **`purple-team/`** — PurpleForge MTTD engine (`purpleforge/`), ClickHouse schema, and sanitized addons (`caldera`, `vectr`, `bloodhound`, `opencti`)
- **`purple-assistant/`** — OpenCode Purple-Team AI running inside `purple-01` (`10.66.66.50`)
- **`grr/`** — Sanitized GRR Rapid Response DFIR stack & configs
- **`portal/`** — SOC Command Center (`index.html`), Lab Workbench (`lab/index.html`), and FastAPI status API (`portal_api.py`)
- **`infra/`** — `daybreak`, `eclipse` KVM cyber range provisioning, and Google Drive Parquet tiering
- **`docs/`** — [Detection Engineering Guide](docs/DETECTION_ENGINEERING_GUIDE.md) & architecture design specs
- **`tests/`** — 88 unit, MCP, Keep/n8n SOAR, DaC, PurpleForge, and security guardrail tests

## Quick Test
```bash
cd home-soc
uv sync --dev
uv run ruff check packages purple-team tests
uv run pytest -v
uv run soc-dac check
```

# Homelab Monorepo (`daybreak` & `eclipse`)

Single source of truth for the self-hosted **Home SOC**, **ColabTrain (`ctrain`)**, and **AI Agents / Skills / MCP** infrastructure.

> Public security tooling (`DiodeMCP` ONNX firewall & releases) remains in its own public repo: [`PhilippFrenzel2005/diodemcp`](https://github.com/PhilippFrenzel2005/diodemcp).

## Repository Layout

```text
homelab/
├── home-soc/                    # Tailscale-only Homelab SOC & KVM Cyber Range
│   ├── rules/
│   │   ├── sigma/               # 12 Sigma detection rules -> Elastic EQL & ClickHouse OCSF
│   │   ├── fixtures/            # Positive attack + benign-twin regression fixtures
│   │   ├── yara/                # homelab_soc.yar + daily IOC/YARA hunter
│   │   ├── suricata/            # soc-range.rules (NIDS)
│   │   └── tetragon/            # Cilium Tetragon eBPF policies
│   ├── purple-team/             # PurpleForge MTTD engine + Caldera/VECTR/BloodHound/OpenCTI
│   ├── purple-assistant/        # purple-01 (10.66.66.50) OpenCode Purple-Team AI
│   ├── grr/                     # Sanitized GRR Rapid Response DFIR stack
│   ├── portal/                  # SOC Command Center UI & API
│   ├── integrations/            # n8n SOAR, NocoBase, Kibana pivots, Elastic->OCSF
│   ├── infra/                   # daybreak, eclipse cyber range, Google Drive tiering
│   ├── packages/homelab_soc/    # Core SOC Python package (dac, detector_bus, mcp_soc, rangectl)
│   └── tests/                   # 30 pytest tests
│
├── colab-train/                 # ColabTrain (https://train.frenzel.lol · ctrain CLI · mcp-train)
│   ├── web-studio/              # Obsidian Web Studio UI (index.html)
│   ├── colab_train/
│   │   ├── api/                 # FastAPI Studio + OpenAI-compatible /v1 API
│   │   ├── runtime/             # Colab OAuth/CCU control plane, Jupyter WS bridge, GPU sidecar, runner
│   │   ├── models/              # Drive AI-Models hub, HuggingFace puller, Unsloth/TRL presets
│   │   ├── cli/                 # ctrain CLI
│   │   ├── mcp/                 # mcp-train Streamable HTTP MCP server (16 tools)
│   │   └── store/               # SQLite WAL job/log/metric/chat store
│   ├── systemd/                 # colab-train.service & mcp-train.service
│   └── tests/                   # 25 pytest tests
│
├── ai-agents/                   # AI Agents, Custom Skills & Central MCP Infrastructure
│   ├── agy/                     # Antigravity custom plugins, rules & sanitized MCP configs
│   ├── opencode-soc/            # daybreak OpenCode SOC server (Tailscale :8452)
│   ├── skills/                  # All 9 custom homelab skills (SKILL.md folders)
│   └── mcp-servers/             # Sanitized /srv/mcp Docker stack & nginx gateway (:8800)
│
├── scripts/                     # Sanitized config sync helpers
└── .github/workflows/           # Monorepo CI + Sigma -> Elastic Detection-as-Code
```

## Quick Verification
```bash
# Home SOC (30 tests + 12 Sigma DaC checks)
cd home-soc && uv sync --dev && uv run ruff check packages purple-team tests && uv run pytest -v && uv run soc-dac check

# ColabTrain (25 tests)
cd ../colab-train && uv sync --extra dev && uv run ruff check colab_train tests && uv run pytest -v
```

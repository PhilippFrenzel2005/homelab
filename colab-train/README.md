# ColabTrain (`homelab/colab-train` · `https://train.frenzel.lol`)

Self-hosted Google Colab GPU/TPU training orchestrator, Obsidian Web Studio, OpenAI-compatible per-VM inference API (`/v1/chat/completions`), `ctrain` CLI, and `mcp-train` Streamable HTTP MCP server.

## Folder Layout
- **`web-studio/`** — Single-page Obsidian Web Studio UI (`index.html`)
- **`colab_train/`**
  - `api/` — FastAPI Studio server + OpenAI-compatible `/v1/models` & `/v1/chat/completions` (`server.py`)
  - `runtime/` — In-process Colab OAuth/CCU control plane (`colab_control.py`), CLI wrapper (`colab_client.py`), persistent Jupyter WebSocket bridge + 2s GPU telemetry sidecar (`runtime_bridge.py`), and job lifecycle manager (`runner.py`)
  - `models/` — Google Drive `AI-Models` hub + HuggingFace puller (`model_hub.py`) and Unsloth/TRL fine-tuning presets (`presets.py`)
  - `cli/` — `ctrain` Typer CLI (`cli.py`)
  - `mcp/` — `mcp-train` Streamable HTTP MCP server (`mcp_server.py`, 16 tools)
  - `store/` — SQLite WAL job/log/metric/chat/artifact persistence (`store.py`)
- **`systemd/`** — `colab-train.service` & `mcp-train.service` unit templates
- **`tests/`** — 25 unit tests covering API, CLI, runtime bridge, presets, and MCP tools

## Development
```bash
cd colab-train
uv sync --extra dev
uv run ruff check colab_train tests
uv run pytest -v
```

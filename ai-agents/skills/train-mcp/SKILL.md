---
name: train-mcp
description: Control ColabTrain (https://train.frenzel.lol) GPU/TPU training jobs, interactive Colab VMs, Google Drive AI models, remote shell/Python execution, GPU telemetry, and in-VM model chat / OpenAI API keys via the central train-mcp server routed through /srv/mcp on daybreak. Activate whenever the user asks to launch, inspect, execute on, chat with, or stop ColabTrain jobs or AI models.
---

# ColabTrain MCP (`train-mcp`)

## Service Architecture
- **Web Studio & API:** `https://train.frenzel.lol` (`colab-train.service` on `daybreak` `127.0.0.1:8467`, backed by SQLite + persistent Jupyter WebSocket runtime bridge).
- **MCP Server:** `mcp-train.service` on `daybreak` (`172.18.0.1:8806/mcp`), proxied by `/srv/mcp` gateway at:
  - `http://127.0.0.1:8800/train/mcp` (from `daybreak`)
  - `http://192.168.178.129:8800/train/mcp` (from `eclipse` / LAN)
  - `http://100.81.76.81:8800/train/mcp` (over Tailscale)
- **OpenAI-Compatible Per-VM API:** Every job gets a scoped `sk-ctrain-...` Bearer key usable at `https://train.frenzel.lol/v1/models` and `https://train.frenzel.lol/v1/chat/completions` (streaming & non-streaming).

## Available MCP Tools
### Eager Tools
- `train_overview(force=False)` — Colab CCU balance, active sessions, hardware catalog (`A100`, `H100`, `G4`, `L4`, `T4`, `V6E1`, `V5E1`, `CPU`), presets, job counts, Drive status.
- `train_list_jobs(limit=50)` — List recent jobs and interactive VMs.
- `train_get_job(job_id, include_logs=True, max_log_chars=20000)` — Full job record (including `api_key`), GPU metrics, chat history, artifacts, and tail of logs.
- `train_launch_job(...)` — Launch a `script_repo`, `llm_preset`, `notebook`, or `interactive_vm` job.
- `train_stop_job(job_id)` — Stop a job and unassign its Colab VM.
- `train_exec(job_id, code, mode="auto")` — Execute shell (`!cmd` or `mode="shell"`) or Python code inside an active VM kernel.
- `train_chat(job_id, messages, model_dir="", max_new_tokens=512, temperature=0.7, enable_thinking=False)` — Chat with a model loaded in the VM (first call warms weights in VRAM).
- `train_list_models(force=False)` — List models in Google Drive (`My Drive/AI-Models`) and active HuggingFace pull tasks.
- `train_load_model(model_name, hardware="A100", high_mem=False, packages=None, session_name="")` — Provision a Colab VM with a Drive model mounted at `/content/models/<model_name>`.

### Lazy Tools
- `train_pull_hf_model(repo_id, target_name="", hf_token="")` — Pull a HuggingFace model repo into Google Drive (`My Drive/AI-Models`).
- `train_sample_gpu(job_id)` — Trigger a live GPU telemetry sample (`nvidia-smi` sidecar).
- `train_interrupt_job(job_id)` — Send an interrupt signal to the job's Jupyter kernel.
- `train_list_sessions(force=False)` — List live Colab control-plane assignments directly.
- `train_stop_session(session_ref)` — Stop/unassign a session by session name or Colab endpoint ID.
- `train_rotate_api_key(job_id)` — Rotate a job's `sk-ctrain-...` OpenAI API key.
- `train_browse_files(root="workspace"|"gdrive", path="")` — Browse local `/root` workspace or Google Drive models directory.

## Operational Notes
- Always check `train_overview` or `train_list_sessions` before launching new GPU VMs so you don't duplicate an already-running session.
- Remember to stop VMs (`train_stop_job` or `train_stop_session`) when done to avoid burning Colab Compute Units idle.

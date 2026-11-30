"""MCP server (`mcp-train`) exposing ColabTrain (`https://train.frenzel.lol`) over stdio or Streamable HTTP."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

import httpx
import uvicorn
from mcp.server.mcpserver import MCPServer
from mcp.server.mcpserver.exceptions import ToolError

DEFAULT_API_URL = "http://127.0.0.1:8467"
DEFAULT_TOKEN_PATH = Path("/etc/colab-train/token")


def _load_api_token(explicit_token: str | None = None) -> str:
    if explicit_token is not None and explicit_token.strip():
        return explicit_token.strip()
    env_tok = os.environ.get("COLAB_TRAIN_TOKEN", "").strip()
    if env_tok:
        return env_tok
    token_path = Path(os.environ.get("COLAB_TRAIN_TOKEN_PATH", str(DEFAULT_TOKEN_PATH)))
    if token_path.exists():
        val = token_path.read_text(encoding="utf-8").strip()
        if val:
            return val
    return ""


def _extract_error_detail(resp: httpx.Response) -> str:
    try:
        payload = resp.json()
        if isinstance(payload, dict):
            if "detail" in payload:
                detail = payload["detail"]
                return detail if isinstance(detail, str) else json.dumps(detail)
            err = payload.get("error")
            if isinstance(err, dict) and err.get("message"):
                return str(err["message"])
            if isinstance(err, str):
                return err
    except ValueError:
        pass
    text = resp.text.strip()
    return text[:500] if text else f"HTTP {resp.status_code}"


def build_mcp_train_server(
    *,
    api_url: str | None = None,
    token: str | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> MCPServer:
    """Create and register all ColabTrain MCP tools."""
    base_url = (api_url or os.environ.get("COLAB_TRAIN_API_URL") or DEFAULT_API_URL).rstrip("/")
    api_token = _load_api_token(token)

    mcp = MCPServer("mcp-train")

    async def _call_api(
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        headers: dict[str, str] = {"Accept": "application/json"}
        if api_token:
            headers["X-Ctrain-Token"] = api_token
        client_kwargs: dict[str, Any] = {
            "base_url": base_url,
            "headers": headers,
            "timeout": timeout,
        }
        if transport is not None:
            client_kwargs["transport"] = transport
        try:
            async with httpx.AsyncClient(**client_kwargs) as client:
                resp = await client.request(method, path, params=params, json=json_body)
        except httpx.HTTPError as exc:
            raise ToolError(f"ColabTrain API error: {exc}") from exc
        if resp.status_code >= 400:
            raise ToolError(f"HTTP {resp.status_code}: {_extract_error_detail(resp)}")
        data = resp.json()
        return data if isinstance(data, dict) else {"data": data}

    @mcp.tool()
    async def train_overview(force: bool = False) -> str:
        """Get ColabTrain overview: Colab CCU usage, active VM sessions, hardware catalog, presets, Drive status, and job counts."""
        data = await _call_api("GET", "/api/overview", params={"force": str(force).lower()})
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_list_jobs(limit: int = 50) -> str:
        """List recent ColabTrain jobs and interactive VMs (status, hardware, GPU telemetry, session, OpenAI API key)."""
        clamped = max(1, min(int(limit), 200))
        data = await _call_api("GET", "/api/jobs", params={"limit": clamped})
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_get_job(
        job_id: str,
        include_logs: bool = True,
        max_log_chars: int = 20000,
    ) -> str:
        """Get full details for a ColabTrain job: status, config, GPU metrics, chat history, artifacts, OpenAI API key, and logs."""
        jid = quote(job_id.strip(), safe="")
        data = await _call_api(
            "GET",
            f"/api/jobs/{jid}",
            params={"include_logs": str(include_logs).lower()},
        )
        if include_logs and max_log_chars > 0:
            logs = str(data.get("logs") or "")
            if len(logs) > max_log_chars:
                data["logs"] = logs[-max_log_chars:]
                data["logs_truncated"] = True
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_launch_job(
        mode: Literal["script_repo", "llm_preset", "notebook", "interactive_vm"] = "interactive_vm",
        hardware: str = "A100",
        name: str = "",
        preset: str = "",
        high_mem: bool = False,
        auto_stop: bool | None = None,
        drive_sync: bool = True,
        session_name: str = "",
        script_path: str = "",
        notebook_path: str = "",
        sync_dir: str = "",
        requirements_path: str = "",
        dataset_path: str = "",
        drive_model: str = "",
        packages: list[str] | None = None,
        script_args: str = "",
        startup_cmd: str = "",
        env: dict[str, str] | None = None,
        preset_params: dict[str, Any] | None = None,
    ) -> str:
        """Launch a ColabTrain job or interactive GPU VM (script/repo, LLM preset, notebook, or interactive VM)."""
        payload: dict[str, Any] = {
            "name": name,
            "mode": mode,
            "preset": preset,
            "hardware": hardware,
            "high_mem": high_mem,
            "auto_stop": auto_stop,
            "drive_sync": drive_sync,
            "session_name": session_name,
            "script_path": script_path,
            "notebook_path": notebook_path,
            "sync_dir": sync_dir,
            "requirements_path": requirements_path,
            "dataset_path": dataset_path,
            "drive_model": drive_model,
            "packages": list(packages or []),
            "script_args": script_args,
            "startup_cmd": startup_cmd,
            "env": dict(env or {}),
            "preset_params": dict(preset_params or {}),
        }
        data = await _call_api("POST", "/api/jobs", json_body=payload)
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_stop_job(job_id: str) -> str:
        """Stop a running or ready ColabTrain job and release its Colab VM."""
        jid = quote(job_id.strip(), safe="")
        data = await _call_api("POST", f"/api/jobs/{jid}/stop", timeout=90.0)
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_exec(
        job_id: str,
        code: str,
        mode: Literal["auto", "shell", "python"] = "auto",
        timeout: float = 360.0,
    ) -> str:
        """Execute shell (!cmd or mode='shell') or Python code inside an active ColabTrain VM kernel."""
        jid = quote(job_id.strip(), safe="")
        data = await _call_api(
            "POST",
            f"/api/jobs/{jid}/exec",
            json_body={"code": code, "mode": mode},
            timeout=max(10.0, float(timeout)),
        )
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_chat(
        job_id: str,
        messages: list[dict[str, str]],
        model_dir: str = "",
        max_new_tokens: int = 512,
        temperature: float = 0.7,
        enable_thinking: bool = False,
        timeout: float = 600.0,
    ) -> str:
        """Chat with the HuggingFace/Drive model loaded on a ready ColabTrain VM. Messages use {'role': 'system'|'user'|'assistant', 'content': '...'}."""
        jid = quote(job_id.strip(), safe="")
        payload = {
            "messages": messages,
            "model_dir": model_dir,
            "max_new_tokens": int(max_new_tokens),
            "temperature": float(temperature),
            "enable_thinking": bool(enable_thinking),
        }
        data = await _call_api(
            "POST",
            f"/api/jobs/{jid}/chat",
            json_body=payload,
            timeout=max(30.0, float(timeout)),
        )
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_list_models(force: bool = False) -> str:
        """List AI models stored in Google Drive (My Drive/AI-Models) and any active HuggingFace download tasks."""
        data = await _call_api("GET", "/api/ai-models", params={"force": str(force).lower()})
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_load_model(
        model_name: str,
        hardware: str = "A100",
        high_mem: bool = False,
        auto_fallback: bool = True,
        packages: list[str] | None = None,
        session_name: str = "",
    ) -> str:
        """Provision a Colab GPU VM with a Google Drive AI model mounted at /content/models/<model_name> and an OpenAI-compatible API key."""
        mname = quote(model_name.strip(), safe="")
        payload = {
            "hardware": hardware,
            "high_mem": high_mem,
            "auto_fallback": auto_fallback,
            "packages": list(packages) if packages is not None else ["transformers", "accelerate"],
            "session_name": session_name,
        }
        data = await _call_api("POST", f"/api/ai-models/{mname}/load", json_body=payload)
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_pull_hf_model(
        repo_id: str,
        target_name: str = "",
        hf_token: str = "",
    ) -> str:
        """Download a HuggingFace model repository directly into Google Drive (My Drive/AI-Models) on eclipse."""
        payload = {
            "repo_id": repo_id,
            "target_name": target_name,
            "hf_token": hf_token,
        }
        data = await _call_api("POST", "/api/ai-models/pull", json_body=payload)
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_sample_gpu(job_id: str) -> str:
        """Sample live GPU utilization, VRAM usage, temperature, and power draw from a running ColabTrain VM."""
        jid = quote(job_id.strip(), safe="")
        data = await _call_api("POST", f"/api/jobs/{jid}/gpu", timeout=30.0)
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_interrupt_job(job_id: str) -> str:
        """Send an interrupt signal to the Jupyter kernel of a running ColabTrain job."""
        jid = quote(job_id.strip(), safe="")
        data = await _call_api("POST", f"/api/jobs/{jid}/interrupt", timeout=30.0)
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_list_sessions(force: bool = False) -> str:
        """List live Google Colab runtime assignments and CCU usage directly from the Colab control plane."""
        data = await _call_api("GET", "/api/sessions", params={"force": str(force).lower()})
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_stop_session(session_ref: str) -> str:
        """Stop/unassign a Colab runtime session by session name or Colab endpoint ID."""
        ref = quote(session_ref.strip(), safe="")
        data = await _call_api("POST", f"/api/sessions/{ref}/stop", timeout=90.0)
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_rotate_api_key(job_id: str) -> str:
        """Rotate the OpenAI-compatible API key (`sk-ctrain-...`) for a ColabTrain job."""
        jid = quote(job_id.strip(), safe="")
        data = await _call_api("POST", f"/api/jobs/{jid}/api-key/rotate")
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_queue_gpu(
        hardware_pool: list[str],
        high_mem: bool = False,
        max_wait_min: int = 120,
        name: str = "",
        session_name: str = "",
    ) -> str:
        """Queue for one or more acceptable Colab GPUs (e.g. ['G4', 'A100', 'H100']) and keep polling until one is allocated."""
        payload = {
            "hardware_pool": hardware_pool,
            "high_mem": high_mem,
            "max_wait_min": int(max_wait_min),
            "name": name,
            "session_name": session_name,
        }
        data = await _call_api("POST", "/api/gpu/queue", json_body=payload)
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_host_model(
        job_id: str,
        drive_model: str,
        packages: list[str] | None = None,
    ) -> str:
        """Pull and host a Google Drive AI model on an already-ready Colab GPU VM (unlocks Chat & OpenAI /v1 API)."""
        jid = quote(job_id.strip(), safe="")
        payload = {
            "drive_model": drive_model,
            "packages": list(packages) if packages is not None else ["transformers", "accelerate"],
        }
        data = await _call_api("POST", f"/api/jobs/{jid}/host-model", json_body=payload)
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_run_on_vm(
        job_id: str,
        mode: Literal["llm_preset", "script_repo", "notebook"] = "llm_preset",
        preset: str = "",
        preset_params: dict[str, Any] | None = None,
        script_path: str = "",
        notebook_path: str = "",
        sync_dir: str = "",
        requirements_path: str = "",
        dataset_path: str = "",
        drive_model: str = "",
        packages: list[str] | None = None,
        script_args: str = "",
        env: dict[str, str] | None = None,
        drive_sync: bool = True,
        auto_stop: bool = False,
    ) -> str:
        """Run a training workload (LLM fine-tune preset, script/repo, or notebook) directly on an already-ready Colab GPU VM."""
        jid = quote(job_id.strip(), safe="")
        payload = {
            "mode": mode,
            "preset": preset,
            "preset_params": dict(preset_params or {}),
            "script_path": script_path,
            "notebook_path": notebook_path,
            "sync_dir": sync_dir,
            "requirements_path": requirements_path,
            "dataset_path": dataset_path,
            "drive_model": drive_model,
            "packages": list(packages or []),
            "script_args": script_args,
            "env": dict(env or {}),
            "drive_sync": drive_sync,
            "auto_stop": auto_stop,
        }
        data = await _call_api("POST", f"/api/jobs/{jid}/run", json_body=payload)
        return json.dumps(data, indent=2)

    @mcp.tool()
    async def train_browse_files(
        root: Literal["workspace", "gdrive"] = "workspace",
        path: str = "",
    ) -> str:
        """Browse files in the local workspace (/root) or Google Drive models directory."""
        data = await _call_api("GET", "/api/browse", params={"root": root, "path": path})
        return json.dumps(data, indent=2)

    return mcp


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run the ColabTrain MCP server (mcp-train).")
    parser.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8806)
    args = parser.parse_args(argv)

    mcp = build_mcp_train_server()
    if args.transport == "streamable-http":
        uvicorn.run(mcp.streamable_http_app(), host=args.host, port=args.port)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()

"""Unit tests for the ColabTrain MCP server (`colab_train.mcp.mcp_server`)."""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import pytest

from colab_train.api.server import create_app
from colab_train.mcp.mcp_server import build_mcp_train_server
from colab_train.runtime.colab_client import SessionInfo, UsageInfo


class _StubColab:
    def get_usage(self, timeout: int = 20) -> UsageInfo:
        return UsageInfo(balance_cu=500.0, usage_rate_per_hr=1.5, active_assignments=0, ok=True)

    def list_sessions(self, config_path: Path | None = None, timeout: int = 25) -> list[SessionInfo]:
        return []

    def stop_session(self, session_name: str, **kwargs):
        class _R:
            returncode = 0
            stdout = "stopped"
            stderr = ""

        return _R()


def _extract_tool_text(call_result: object) -> str:
    if hasattr(call_result, "content"):
        content_blocks = call_result.content  # type: ignore[attr-defined]
    elif isinstance(call_result, tuple):
        content_blocks = call_result[0]
    else:
        content_blocks = call_result
    if isinstance(content_blocks, list) and content_blocks:
        first = content_blocks[0]
        if hasattr(first, "text"):
            return str(first.text)
    return str(call_result)


def test_mcp_train_tools_end_to_end(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "demo.py").write_text("print('hi')\n", encoding="utf-8")
    gd = tmp_path / "gdrive"
    gd.mkdir()
    ai_dir = tmp_path / "ai-models"
    (ai_dir / "Qwen3.5-4B").mkdir(parents=True)
    (ai_dir / "Qwen3.5-4B" / "config.json").write_text('{"model_type":"qwen3"}', encoding="utf-8")

    app = create_app(
        state_dir=tmp_path / "state",
        gdrive_dir=gd,
        ai_models_dir=ai_dir,
        rclone_conf=tmp_path / "missing.conf",
        client=_StubColab(),  # type: ignore[arg-type]
        token="mcp-test-token",
        workspace_root=ws,
    )
    job = app.state.store.create_job(
        name="use-Qwen3.5-4B",
        mode="interactive_vm",
        hardware="A100",
        high_mem=False,
        auto_stop=False,
        drive_sync=False,
        config={"drive_model": "Qwen3.5-4B"},
        session_name="ai-qwen3.5",
    )
    app.state.store.append_log(job["id"], "x" * 200)

    transport = httpx.ASGITransport(app=app)
    mcp = build_mcp_train_server(
        api_url="http://testserver",
        token="mcp-test-token",
        transport=transport,
    )

    async def _run() -> None:
        tools = await mcp.list_tools()
        names = {t.name for t in tools}
        expected = {
            "train_overview",
            "train_list_jobs",
            "train_get_job",
            "train_launch_job",
            "train_stop_job",
            "train_exec",
            "train_chat",
            "train_list_models",
            "train_load_model",
            "train_pull_hf_model",
            "train_sample_gpu",
            "train_interrupt_job",
            "train_list_sessions",
            "train_stop_session",
            "train_rotate_api_key",
            "train_browse_files",
        }
        assert expected.issubset(names)

        ov = json.loads(_extract_tool_text(await mcp.call_tool("train_overview", {"force": False})))
        assert ov["usage"]["balance_cu"] == 500.0
        assert ov["counts"]["ai_models"] == 1

        models = json.loads(_extract_tool_text(await mcp.call_tool("train_list_models", {})))
        assert models["models"][0]["name"] == "Qwen3.5-4B"

        jobs = json.loads(_extract_tool_text(await mcp.call_tool("train_list_jobs", {"limit": 10})))
        assert len(jobs["jobs"]) == 1
        assert jobs["jobs"][0]["id"] == job["id"]

        detail = json.loads(
            _extract_tool_text(
                await mcp.call_tool(
                    "train_get_job",
                    {"job_id": job["id"], "include_logs": True, "max_log_chars": 50},
                )
            )
        )
        assert detail["job"]["id"] == job["id"]
        assert detail["logs_truncated"] is True
        assert len(detail["logs"]) == 50

        rot = json.loads(_extract_tool_text(await mcp.call_tool("train_rotate_api_key", {"job_id": job["id"]})))
        assert rot["ok"] is True
        assert rot["api_key"].startswith("sk-ctrain-")
        assert rot["api_key"] != job["api_key"]

        browse = json.loads(
            _extract_tool_text(await mcp.call_tool("train_browse_files", {"root": "workspace", "path": ""}))
        )
        assert any(e["name"] == "demo.py" for e in browse["entries"])

        with pytest.raises(Exception, match="HTTP 404: Job not found"):
            await mcp.call_tool("train_get_job", {"job_id": "nonexistent-id"})

    asyncio.run(_run())

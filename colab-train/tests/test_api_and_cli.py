"""API and CLI tests for ColabTrain FastAPI server and ctrain Typer commands."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient
from typer.testing import CliRunner

from colab_train.api.server import create_app
from colab_train.cli.cli import app as cli_app
from colab_train.runtime.colab_client import SessionInfo, UsageInfo


class _StubColab:
    def get_usage(self, timeout: int = 20) -> UsageInfo:
        return UsageInfo(balance_cu=812.02, usage_rate_per_hr=0.0, active_assignments=0, ok=True)

    def list_sessions(self, config_path: Path | None = None, timeout: int = 25) -> list[SessionInfo]:
        return []

    def stop_session(self, session_name: str, **kwargs):
        class _R:
            returncode = 0
            stdout = "stopped"
            stderr = ""

        return _R()


def test_api_auth_gating_browse_sandbox_and_upload(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "train.py").write_text("print('ok')\n", encoding="utf-8")
    gd = tmp_path / "gdrive"
    gd.mkdir()
    (gd / "adapter.bin").write_bytes(b"abc")
    ai_dir = tmp_path / "ai-models"
    (ai_dir / "Qwen3.8-27B-FP8").mkdir(parents=True)
    (ai_dir / "Qwen3.8-27B-FP8" / "config.json").write_text('{"model_type":"qwen3"}', encoding="utf-8")
    (ai_dir / "Qwen3.8-27B-FP8" / "model.safetensors").write_bytes(b"0" * 1024)

    app = create_app(
        state_dir=tmp_path / "state",
        gdrive_dir=gd,
        ai_models_dir=ai_dir,
        rclone_conf=tmp_path / "missing.conf",
        client=_StubColab(),  # type: ignore[arg-type]
        token="test-secret-token",
        workspace_root=ws,
    )
    tc = TestClient(app)

    assert tc.get("/healthz").json()["status"] == "ok"
    ov = tc.get("/api/overview").json()
    assert ov["usage"]["balance_cu"] == 812.02
    assert len(ov["hardware"]) == 8
    assert len(ov["presets"]) == 5
    assert ov["counts"]["ai_models"] == 1

    # AI Models library listing & auth gating on pull/load
    aim = tc.get("/api/ai-models").json()
    assert aim["models"][0]["name"] == "Qwen3.8-27B-FP8"
    assert "safetensors" in aim["models"][0]["formats"]
    assert tc.post("/api/ai-models/pull", json={"repo_id": "Qwen/Qwen3.5-4B"}).status_code == 403
    assert tc.post("/api/ai-models/Qwen3.8-27B-FP8/load", json={"hardware": "A100"}).status_code == 403

    # Mutating endpoint rejects unauthenticated requests
    r_unauth = tc.post("/api/jobs", json={"mode": "interactive_vm", "hardware": "CPU"})
    assert r_unauth.status_code == 403

    # Upload succeeds with Authelia Remote-User: philipp OR local X-Ctrain-Token
    r_up = tc.post(
        "/api/jobs/upload",
        headers={"Remote-User": "philipp"},
        files={"file": ("demo.py", b"print(1)\n", "text/x-python")},
        data={"kind": "script"},
    )
    assert r_up.status_code == 201
    assert r_up.json()["ok"] is True
    assert Path(r_up.json()["path"]).read_text() == "print(1)\n"

    # Browse workspace works & blocks path traversal
    br = tc.get("/api/browse?root=workspace").json()
    assert any(e["name"] == "train.py" for e in br["entries"])
    assert tc.get("/api/browse?root=workspace&path=../../etc").status_code == 403

    # GDrive browse & download
    br_gd = tc.get("/api/browse?root=gdrive").json()
    assert any(e["name"] == "adapter.bin" for e in br_gd["entries"])
    dl = tc.get("/api/gdrive/download/adapter.bin")
    assert dl.status_code == 200
    assert dl.content == b"abc"

    # OpenAI-compatible /v1 API key auth + rotation
    assert tc.get("/v1/models").status_code == 401
    assert tc.get("/v1/models", headers={"Authorization": "Bearer sk-ctrain-wrong"}).status_code == 401

    store = app.state.store
    rec = store.create_job(
        name="use-Qwen3.5-4B",
        mode="interactive_vm",
        hardware="L4",
        high_mem=False,
        auto_stop=False,
        drive_sync=False,
        config={"drive_model": "Qwen3.5-4B"},
        session_name="ai-qwen",
    )
    api_key = rec["api_key"]
    assert api_key.startswith("sk-ctrain-")
    m_resp = tc.get("/v1/models", headers={"Authorization": f"Bearer {api_key}"})
    assert m_resp.status_code == 200
    assert m_resp.json()["data"][0]["id"] == "Qwen3.5-4B"

    # Rotate key invalidates old key
    rot = tc.post(f"/api/jobs/{rec['id']}/api-key/rotate", headers={"Remote-User": "philipp"})
    assert rot.status_code == 200
    new_key = rot.json()["api_key"]
    assert new_key != api_key
    assert tc.get("/v1/models", headers={"Authorization": f"Bearer {api_key}"}).status_code == 401
    assert tc.get("/v1/models", headers={"Authorization": f"Bearer {new_key}"}).status_code == 200

    # GPU-first queue & live-VM action auth gating / validation
    assert tc.post("/api/gpu/queue", json={"hardware_pool": ["G4", "A100"]}).status_code == 403
    assert tc.post(f"/api/jobs/{rec['id']}/host-model", json={"drive_model": "Qwen3.8-27B-FP8"}).status_code == 403
    assert tc.post(f"/api/jobs/{rec['id']}/run", json={"mode": "llm_preset", "preset": "llm-unsloth-qlora"}).status_code == 403
    # Job in queued state rejects host-model / run with 400 (not ready)
    r_hm = tc.post(
        f"/api/jobs/{rec['id']}/host-model",
        headers={"Remote-User": "philipp"},
        json={"drive_model": "Qwen3.8-27B-FP8"},
    )
    assert r_hm.status_code == 400
    assert "not ready" in r_hm.json()["detail"].lower()


def test_cli_hardware_preset_and_init(tmp_path: Path) -> None:
    runner = CliRunner()
    res_hw = runner.invoke(cli_app, ["hardware"])
    assert res_hw.exit_code == 0
    assert "H100" in res_hw.stdout
    assert "V6E1" in res_hw.stdout
    assert "CPU" in res_hw.stdout

    res_pre = runner.invoke(cli_app, ["preset", "list"])
    assert res_pre.exit_code == 0
    assert "llm-unsloth-qlora" in res_pre.stdout

    recipe = tmp_path / "ctrain.yaml"
    res_init = runner.invoke(cli_app, ["init", str(recipe)])
    assert res_init.exit_code == 0
    assert recipe.exists()
    assert "hardware: A100" in recipe.read_text(encoding="utf-8")

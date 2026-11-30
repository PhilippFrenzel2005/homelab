"""Tests for workspace packaging, metric extraction, LLM preset codegen, and mocked JobManager."""

from __future__ import annotations

import json
import subprocess
import tarfile
import time
from pathlib import Path
from typing import Any

from colab_train.models.presets import generate_llm_training_script
from colab_train.runtime.runner import JobManager, extract_metrics_from_line, pack_workspace_tarball
from colab_train.store.store import JobStore


def test_pack_workspace_tarball_excludes_venvs_and_git(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "train.py").write_text("print('hi')\n", encoding="utf-8")
    (repo / ".venv" / "bin").mkdir(parents=True)
    (repo / ".venv" / "bin" / "python").write_text("x", encoding="utf-8")
    (repo / ".git").mkdir()
    (repo / ".git" / "HEAD").write_text("ref", encoding="utf-8")
    (repo / "__pycache__").mkdir()
    (repo / "__pycache__" / "a.pyc").write_bytes(b"123")

    out_tar = tmp_path / "out.tar.gz"
    count = pack_workspace_tarball(repo, out_tar)
    assert count == 1
    with tarfile.open(out_tar, "r:gz") as tf:
        names = tf.getnames()
    assert names == ["src/train.py"]


def test_extract_metrics_from_json_and_text_lines() -> None:
    m1 = extract_metrics_from_line('{"step": 50, "loss": 0.412, "lr": 0.0002}')
    assert m1 == {"step": 50.0, "loss": 0.412, "lr": 0.0002}

    m2 = extract_metrics_from_line("Epoch 3 | step=120 | train_loss=0.331 | eval_loss: 0.39 | accuracy=0.91")
    assert m2 is not None
    assert m2["epoch"] == 3.0
    assert m2["step"] == 120.0
    assert m2["loss"] == 0.331
    assert m2["eval_loss"] == 0.39
    assert m2["accuracy"] == 0.91

    assert extract_metrics_from_line("Loading tokenizer...") is None


def test_generate_llm_scripts_are_valid_python() -> None:
    for pid in ("llm-unsloth-qlora", "llm-hf-trl-lora"):
        code = generate_llm_training_script(
            pid,
            {"base_model": "Qwen/Qwen2.5-3B-Instruct", "dataset": "yahma/alpaca-cleaned", "lora_r": 8},
        )
        compile(code, f"<{pid}>", "exec")
        assert "/content/outputs/lora-adapter" in code
        assert "/content/.ctrain/metrics.jsonl" in code


class _FakeColabClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []
        self.stopped: list[str] = []

    def create_session(self, session_name: str, hardware: str = "A100", **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(("create", (session_name, hardware, kwargs)))
        return subprocess.CompletedProcess([], 0, stdout="created\n", stderr="")

    def get_url(self, session_name: str, **kwargs: Any) -> str:
        return f"https://colab.research.google.com/#session={session_name}"

    def upload(self, session_name: str, local_path: Path | str, remote_path: str, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(("upload", (str(local_path), remote_path)))
        return subprocess.CompletedProcess([], 0, stdout="", stderr="")

    def download(self, session_name: str, remote_path: str, local_path: Path | str, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(("download", remote_path))
        with tarfile.open(local_path, "w:gz") as tf:
            tmp = Path(str(local_path) + ".model.bin")
            tmp.write_bytes(b"weights-v1")
            tf.add(tmp, arcname="model.bin")
            tmp.unlink()
        return subprocess.CompletedProcess([], 0, stdout="", stderr="")

    def install(self, session_name: str, packages: list[str] | None = None, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.calls.append(("install", packages))
        return subprocess.CompletedProcess([], 0, stdout="", stderr="")

    def exec_code(self, session_name: str, code: str, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        if "nvidia-smi" in code and "HW=" in code:
            return subprocess.CompletedProcess([], 0, stdout="HW=NVIDIA L4, 23034 MiB\n", stderr="")
        if "POLL_JSON=" in code:
            payload = {
                "chunk": "Epoch 1 step=10 loss=0.512\n",
                "new_off": 26,
                "new_metrics": [json.dumps({"step": 10, "loss": 0.512})],
                "m_total": 1,
                "exit_code": 0,
                "gpu_util": 88.0,
                "vram_used_mb": 12000.0,
                "vram_total_mb": 23034.0,
            }
            return subprocess.CompletedProcess([], 0, stdout="POLL_JSON=" + json.dumps(payload) + "\n", stderr="")
        if "PACKED=" in code:
            return subprocess.CompletedProcess([], 0, stdout="PACKED=1\n", stderr="")
        if "GPU_JSON=" in code:
            return subprocess.CompletedProcess(
                [],
                0,
                stdout='GPU_JSON={"gpu_util": 42.0, "vram_used_mb": 9200.0, "vram_total_mb": 23034.0, "gpu_temp_c": 51.0}\n',
                stderr="",
            )
        if "CHAT_JSON=" in code:
            payload = {
                "ok": True,
                "reply": "Hello from Qwen3.5-4B!",
                "model_dir": "/content/models/Qwen3.5-4B",
                "load_sec": 4.2,
                "gen_sec": 0.9,
                "tokens_generated": 6,
                "gpu_samples": [{"gpu_util": 91.0, "vram_used_mb": 9800.0, "vram_total_mb": 23034.0}],
            }
            return subprocess.CompletedProcess([], 0, stdout="CHAT_JSON=" + json.dumps(payload) + "\n", stderr="")
        return subprocess.CompletedProcess([], 0, stdout="LAUNCHED_PID=123\n", stderr="")

    def stop_session(self, session_name: str, **kwargs: Any) -> subprocess.CompletedProcess[str]:
        self.stopped.append(session_name)
        return subprocess.CompletedProcess([], 0, stdout="stopped", stderr="")


def test_job_manager_end_to_end_mocked_with_drive_sync_and_auto_stop(tmp_path: Path) -> None:
    store = JobStore(state_dir=tmp_path / "state")
    gdrive = tmp_path / "gdrive"
    gdrive.mkdir()
    script = tmp_path / "train.py"
    script.write_text("print('training')\n", encoding="utf-8")

    fake = _FakeColabClient()
    mgr = JobManager(store=store, client=fake, gdrive_models_dir=gdrive, poll_interval_sec=0.05)  # type: ignore[arg-type]
    job = mgr.submit_job(
        {
            "name": "smoke-l4",
            "mode": "script_repo",
            "hardware": "L4",
            "auto_stop": True,
            "drive_sync": True,
            "script_path": str(script),
        }
    )

    deadline = time.monotonic() + 5.0
    final = None
    while time.monotonic() < deadline:
        final = store.get_job(job["id"])
        if final and final["status"] in ("completed", "failed") and job["id"] not in mgr._threads:
            break
        time.sleep(0.05)

    assert final is not None
    assert final["status"] == "completed"
    assert final["exit_code"] == 0
    assert final["gpu_detected"] == "NVIDIA L4, 23034 MiB"
    assert final["artifacts_count"] == 1
    assert (gdrive / job["id"] / "model.bin").read_bytes() == b"weights-v1"
    assert fake.stopped == [job["session_name"]]
    metrics = store.read_metrics(job["id"])
    assert any(m.get("loss") == 0.512 for m in metrics)
    assert any(m.get("gpu_util") == 88.0 for m in metrics)


def test_gpu_sampling_and_chat_on_job_record_metrics(tmp_path: Path) -> None:
    store = JobStore(state_dir=tmp_path / "state")
    fake = _FakeColabClient()
    mgr = JobManager(store=store, client=fake, gdrive_models_dir=tmp_path / "gd")  # type: ignore[arg-type]
    rec = store.create_job(
        name="use-Qwen3.5-4B",
        mode="interactive_vm",
        hardware="L4",
        high_mem=False,
        auto_stop=False,
        drive_sync=False,
        config={"drive_model": "Qwen3.5-4B"},
        session_name="ai-qwen3.5-4b",
    )
    store.session_config_path(rec["id"]).write_text("{}", encoding="utf-8")
    store.update_job(rec["id"], status="ready")

    sample = mgr.sample_gpu_metrics(rec["id"])
    assert sample is not None
    assert sample["gpu_util"] == 42.0
    assert sample["vram_used_mb"] == 9200.0

    chat = mgr.chat_on_job(rec["id"], [{"role": "user", "content": "hi"}])
    assert chat["ok"] is True
    assert chat["reply"] == "Hello from Qwen3.5-4B!"
    metrics = store.read_metrics(rec["id"])
    assert any(m.get("gpu_util") == 42.0 for m in metrics)
    assert any(m.get("gpu_util") == 91.0 for m in metrics)
    # Chat persisted to chat.jsonl
    persisted = store.read_chat(rec["id"])
    assert len(persisted) == 2
    assert persisted[0]["role"] == "user"
    assert persisted[1]["role"] == "assistant"


def test_classify_exec_input_and_preflight_validation(tmp_path: Path) -> None:
    import pytest

    from colab_train.models.model_hub import sanitize_model_name, validate_hf_repo
    from colab_train.runtime.runner import classify_exec_input

    assert classify_exec_input("!shell echo hello") == ("shell", "echo hello")
    assert classify_exec_input("!nvidia-smi") == ("shell", "nvidia-smi")
    assert classify_exec_input("$ ls -la") == ("shell", "ls -la")
    assert classify_exec_input("nvidia-smi") == ("shell", "nvidia-smi")
    assert classify_exec_input("ls -la /content") == ("shell", "ls -la /content")
    assert classify_exec_input("print(1 + 1)") == ("python", "print(1 + 1)")
    assert classify_exec_input("echo hi", mode="python") == ("python", "echo hi")
    assert classify_exec_input("foo bar", mode="shell") == ("shell", "foo bar")

    # Path traversal guards
    with pytest.raises(ValueError):
        sanitize_model_name("..")
    with pytest.raises(ValueError):
        sanitize_model_name(".")
    with pytest.raises(ValueError):
        validate_hf_repo("../evil")

    # Pre-flight validation rejects missing script before creating a job or provisioning a VM
    store = JobStore(state_dir=tmp_path / "state")
    fake = _FakeColabClient()
    mgr = JobManager(store=store, client=fake, gdrive_models_dir=tmp_path / "gd")  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="script_path"):
        mgr.submit_job({"mode": "script_repo", "hardware": "A100", "script_path": "/nonexistent/train.py"})
    assert store.list_jobs() == []
    assert fake.calls == []


def test_detect_model_runtime_packages(tmp_path: Path) -> None:
    from colab_train.runtime.runner import _detect_model_runtime_packages

    # FP8 + hybrid linear attention (Qwen3-Coder-Next-FP8 style)
    m_fp8 = tmp_path / "Qwen3-Coder-Next-FP8"
    m_fp8.mkdir()
    (m_fp8 / "config.json").write_text(
        json.dumps({
            "model_type": "qwen3_next",
            "quantization_config": {"quant_method": "fp8", "weight_block_size": [128, 128]},
            "layer_types": ["linear_attention", "full_attention"],
        }),
        encoding="utf-8",
    )
    pkgs = _detect_model_runtime_packages("Qwen3-Coder-Next-FP8", local_models_root=tmp_path)
    assert "kernels>=0.17.2,<0.18.0" in pkgs
    assert "flash-linear-attention" in pkgs

    # Plain bf16 model needs no extra kernels
    m_plain = tmp_path / "Qwen2.5-7B"
    m_plain.mkdir()
    (m_plain / "config.json").write_text(json.dumps({"model_type": "qwen2"}), encoding="utf-8")
    assert _detect_model_runtime_packages("Qwen2.5-7B", local_models_root=tmp_path) == []
    assert _detect_model_runtime_packages("Missing-Model", local_models_root=tmp_path) == []


def test_chat_script_syntax_and_streamer_finally(tmp_path: Path) -> None:
    store = JobStore(state_dir=tmp_path / "state")
    fake = _FakeColabClient()
    mgr = JobManager(store=store, client=fake, gdrive_models_dir=tmp_path / "gd")  # type: ignore[arg-type]
    script = mgr._build_chat_script(
        "/content/models/Qwen3-Coder-Next-FP8",
        [{"role": "user", "content": "hi"}],
        max_new_tokens=64,
        temperature=0.7,
        enable_thinking=False,
        streaming=True,
    )
    compile(script, "<chat_script>", "exec")
    assert "finally:" in script
    assert "_streamer.end()" in script
    assert "_ensure_model_kernels(_req_dir)" in script


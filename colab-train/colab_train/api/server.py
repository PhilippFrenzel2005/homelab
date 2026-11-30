"""FastAPI daemon & Obsidian Web Studio server for ColabTrain (`https://train.frenzel.lol`)."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import uvicorn
from fastapi import Depends, FastAPI, File, Form, Header, HTTPException, Query, Request, Response, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from colab_train.models.model_hub import (
    DEFAULT_AI_MODELS_DIR,
    DEFAULT_RCLONE_CONF,
    DEFAULT_RCLONE_REMOTE,
    ModelPullManager,
    list_drive_ai_models,
    sanitize_model_name,
)
from colab_train.models.presets import PRESET_CATALOG
from colab_train.runtime.colab_client import HARDWARE_CATALOG, ColabClient
from colab_train.runtime.colab_control import ColabControlPlane, enrich_sessions_with_jobs
from colab_train.runtime.runner import JobManager
from colab_train.runtime.runtime_bridge import KernelBusyError, RuntimeBridge, RuntimeLostError
from colab_train.store.store import DEFAULT_GDRIVE_MODELS_DIR, DEFAULT_STATE_DIR, JobStore

WEB_DIR = Path(__file__).resolve().parents[2] / "web-studio"
TOKEN_PATH = Path(os.environ.get("COLAB_TRAIN_TOKEN_PATH", "/etc/colab-train/token"))
WORKSPACE_ROOT = Path(os.environ.get("COLAB_TRAIN_WORKSPACE_ROOT", "/root")).resolve()
MAX_UPLOAD_BYTES = 256 * 1024 * 1024  # 256 MiB


def ensure_local_token(token_path: Path = TOKEN_PATH) -> str:
    env_tok = os.environ.get("COLAB_TRAIN_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if token_path.exists():
        val = token_path.read_text(encoding="utf-8").strip()
        if val:
            return val
    token_path.parent.mkdir(parents=True, exist_ok=True)
    tok = secrets.token_urlsafe(32)
    token_path.write_text(tok + "\n", encoding="utf-8")
    os.chmod(token_path, 0o600)
    return tok


class JobCreateRequest(BaseModel):
    name: str = ""
    mode: str = Field(default="script_repo", pattern="^(script_repo|llm_preset|notebook|interactive_vm)$")
    preset: str = ""
    hardware: str = "A100"
    fallback_hardware: list[str] = Field(default_factory=list)
    high_mem: bool = False
    auto_stop: bool | None = None
    drive_sync: bool = True
    session_name: str = ""
    script_path: str = ""
    notebook_path: str = ""
    sync_dir: str = ""
    requirements_path: str = ""
    dataset_path: str = ""
    drive_model: str = ""
    packages: list[str] = Field(default_factory=list)
    script_args: str = ""
    startup_cmd: str = ""
    env: dict[str, str] = Field(default_factory=dict)
    preset_params: dict[str, Any] = Field(default_factory=dict)


class ModelPullRequest(BaseModel):
    repo_id: str = Field(..., min_length=3, max_length=200)
    target_name: str = ""
    hf_token: str = ""


class ModelLoadRequest(BaseModel):
    hardware: str = "A100"
    high_mem: bool = False
    auto_fallback: bool = True
    fallback_hardware: list[str] = Field(default_factory=list)
    packages: list[str] = Field(default_factory=lambda: ["transformers", "accelerate"])
    session_name: str = ""


class GpuQueueRequest(BaseModel):
    hardware_pool: list[str] = Field(..., min_length=1, max_length=8)
    high_mem: bool = False
    max_wait_min: int = Field(default=120, ge=1, le=720)
    name: str = ""
    session_name: str = ""


class HostModelRequest(BaseModel):
    drive_model: str = Field(..., min_length=1, max_length=200)
    packages: list[str] = Field(default_factory=lambda: ["transformers", "accelerate"])


class RunOnJobRequest(BaseModel):
    mode: str = Field(default="llm_preset", pattern="^(script_repo|llm_preset|notebook)$")
    preset: str = ""
    preset_params: dict[str, Any] = Field(default_factory=dict)
    script_path: str = ""
    notebook_path: str = ""
    sync_dir: str = ""
    requirements_path: str = ""
    dataset_path: str = ""
    drive_model: str = ""
    packages: list[str] = Field(default_factory=list)
    script_args: str = ""
    env: dict[str, str] = Field(default_factory=dict)
    drive_sync: bool = True
    auto_stop: bool = False


class ExecRequest(BaseModel):
    code: str = Field(..., min_length=1, max_length=32768)
    mode: str = Field(default="auto", pattern="^(auto|shell|python)$")


class ChatMessage(BaseModel):
    role: str = Field(..., pattern="^(system|user|assistant)$")
    content: str = Field(..., min_length=1, max_length=32768)


class ChatRequest(BaseModel):
    messages: list[ChatMessage] = Field(..., min_length=1, max_length=100)
    model_dir: str = ""
    max_new_tokens: int = Field(default=512, ge=16, le=4096)
    temperature: float = Field(default=0.7, ge=0.0, le=2.0)
    enable_thinking: bool = False


class OpenAIMessage(BaseModel):
    role: str = Field(..., min_length=1, max_length=32)
    content: str | list[dict[str, Any]] = ""


class OpenAIChatCompletionRequest(BaseModel):
    model: str = ""
    messages: list[OpenAIMessage] = Field(..., min_length=1, max_length=200)
    max_tokens: int | None = Field(default=None, ge=1, le=4096)
    max_completion_tokens: int | None = Field(default=None, ge=1, le=4096)
    temperature: float = Field(default=0.7, ge=0.0, le=2.0)
    stream: bool = False
    enable_thinking: bool = False


_V1_CORS_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Authorization, Content-Type",
}


def _openai_error(status_code: int, message: str, err_type: str = "invalid_request_error") -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        content={"error": {"message": message, "type": err_type}},
        headers=_V1_CORS_HEADERS,
    )


def _normalize_openai_messages(msgs: list[OpenAIMessage]) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    for m in msgs:
        role = m.role.strip().lower()
        if role == "developer":
            role = "system"
        if role not in ("system", "user", "assistant"):
            role = "user"
        if isinstance(m.content, list):
            parts = [str(p.get("text") or "") for p in m.content if isinstance(p, dict) and p.get("type") in ("text", "input_text")]
            text = "\n".join(p for p in parts if p)
        else:
            text = str(m.content or "")
        if text.strip():
            out.append({"role": role, "content": text})
    return out


def _safe_resolve_under(base: Path, rel: str) -> Path:
    base_res = base.resolve()
    cleaned = (rel or "").lstrip("/")
    target = (base_res / cleaned).resolve()
    if target != base_res and base_res not in target.parents:
        raise HTTPException(status_code=403, detail="Path escapes allowed root")
    return target


def _dir_size_and_count(root: Path) -> tuple[int, int]:
    if not root.exists():
        return 0, 0
    total = 0
    cnt = 0
    try:
        for p in root.rglob("*"):
            if p.is_file():
                try:
                    total += p.stat().st_size
                    cnt += 1
                except OSError:
                    continue
    except OSError:
        return total, cnt
    return total, cnt


def _find_job_by_session_or_endpoint(store: JobStore, ref: str) -> dict[str, Any] | None:
    target = ref.strip()
    if not target:
        return None
    jobs = store.list_jobs(limit=100)
    # Match active/ready job by session_name first
    for j in jobs:
        if j["status"] not in ("completed", "failed", "stopped") and j["session_name"] == target:
            return j
    # Match by endpoint recorded in isolated session JSON
    if store.sessions_dir.exists():
        for cfg_file in store.sessions_dir.glob("*.json"):
            try:
                raw = json.loads(cfg_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(raw, dict):
                continue
            for sname, info in raw.items():
                if not isinstance(info, dict):
                    continue
                if target in (sname, str(info.get("name") or ""), str(info.get("endpoint") or "")):
                    job = store.get_job(cfg_file.stem)
                    if job:
                        return job
    return None


def create_app(
    *,
    state_dir: Path = DEFAULT_STATE_DIR,
    gdrive_dir: Path = DEFAULT_GDRIVE_MODELS_DIR,
    ai_models_dir: Path = DEFAULT_AI_MODELS_DIR,
    rclone_conf: Path = DEFAULT_RCLONE_CONF,
    ai_models_remote: str = DEFAULT_RCLONE_REMOTE,
    client: ColabClient | None = None,
    token: str | None = None,
    workspace_root: Path = WORKSPACE_ROOT,
) -> FastAPI:
    store = JobStore(state_dir=state_dir)
    use_native_runtime = client is None
    colab = client or ColabClient()
    control = ColabControlPlane() if use_native_runtime else None
    bridge = RuntimeBridge(control) if control is not None else None
    manager = JobManager(
        store=store,
        client=colab,
        gdrive_models_dir=gdrive_dir,
        rclone_conf=rclone_conf,
        ai_models_remote=ai_models_remote,
        control=control,
        bridge=bridge,
    )
    pull_mgr = ModelPullManager(rclone_conf=rclone_conf, rclone_remote=ai_models_remote)
    local_token = token or ensure_local_token()
    shutdown_ev = threading.Event()

    # Fallback cache for mocked client tests (real runtime uses control.get_snapshot)
    usage_lock = threading.Lock()
    usage_cache: dict[str, Any] = {"ts": 0.0, "usage": None, "sessions": []}
    drive_lock = threading.Lock()
    drive_cache: dict[str, Any] = {"ts": 0.0, "gd_ok": False, "gd_bytes": 0, "gd_files": 0, "ai_models": []}

    def _get_live_colab(force: bool = False) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        if control is not None:
            usage_obj, assignments = control.get_snapshot(force=force)
            jobs = store.list_jobs(limit=100)
            sessions = enrich_sessions_with_jobs(assignments, store.sessions_dir, jobs)
            return usage_obj.to_dict(), [item.to_dict() for item in sessions]

        with usage_lock:
            now = time.monotonic()
            if not force and usage_cache["usage"] is not None and (now - usage_cache["ts"]) < 15.0:
                return usage_cache["usage"], usage_cache["sessions"]
            u = colab.get_usage().to_dict()
            s = [item.to_dict() for item in colab.list_sessions()]
            if u.get("ok") or usage_cache["usage"] is None:
                usage_cache["usage"] = u
            usage_cache["sessions"] = s
            usage_cache["ts"] = time.monotonic()
            return usage_cache["usage"], usage_cache["sessions"]

    def _invalidate_colab_cache() -> None:
        if control is not None:
            control.invalidate_cache()
        with usage_lock:
            usage_cache["ts"] = 0.0

    def _get_drive_summary(force: bool = False) -> tuple[bool, int, int, list[dict[str, Any]]]:
        with drive_lock:
            now = time.monotonic()
            if not force and drive_cache["ts"] > 0 and (now - drive_cache["ts"]) < 30.0:
                return (
                    drive_cache["gd_ok"],
                    drive_cache["gd_bytes"],
                    drive_cache["gd_files"],
                    list(drive_cache["ai_models"]),
                )
            gd_ok = gdrive_dir.exists()
            gd_bytes, gd_files = _dir_size_and_count(gdrive_dir) if gd_ok else (0, 0)
            ai_models = list_drive_ai_models(
                ai_models_dir=ai_models_dir,
                rclone_conf=rclone_conf,
                rclone_remote=ai_models_remote,
            )
            drive_cache.update(
                {
                    "ts": time.monotonic(),
                    "gd_ok": gd_ok,
                    "gd_bytes": gd_bytes,
                    "gd_files": gd_files,
                    "ai_models": ai_models,
                }
            )
            return gd_ok, gd_bytes, gd_files, list(ai_models)

    def require_operator(
        remote_user: str | None = Header(default=None, alias="Remote-User"),
        x_ctrain_token: str | None = Header(default=None, alias="X-Ctrain-Token"),
    ) -> str:
        if remote_user and remote_user.strip().lower() == "philipp":
            return "philipp"
        if x_ctrain_token and secrets.compare_digest(x_ctrain_token.strip(), local_token):
            return "local-cli"
        raise HTTPException(status_code=403, detail="Authelia SSO (philipp) or valid X-Ctrain-Token required")

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        if use_native_runtime:
            manager.recover_on_startup()
        try:
            yield
        finally:
            shutdown_ev.set()
            manager.shutdown()

    app = FastAPI(title="ColabTrain Studio API", version="0.2.0", lifespan=lifespan)
    app.state.store = store
    app.state.manager = manager
    app.state.client = colab
    app.state.control = control
    app.state.bridge = bridge

    @app.get("/", response_class=HTMLResponse)
    def root_ui() -> HTMLResponse:
        idx = WEB_DIR / "index.html"
        if not idx.exists():
            return HTMLResponse("<h1>ColabTrain API Online</h1>", status_code=200)
        return HTMLResponse(
            idx.read_text(encoding="utf-8"),
            headers={"Cache-Control": "no-store"},
        )

    @app.get("/healthz")
    def healthz() -> dict[str, Any]:
        return {"status": "ok", "service": "colab-train"}

    @app.get("/api/overview")
    def overview(force: bool = Query(default=False)) -> dict[str, Any]:
        usage, sessions = _get_live_colab(force=force)
        status_counts = store.get_status_counts()
        running_states = {"queued", "provisioning", "syncing", "installing", "running", "collecting", "ready"}
        total_jobs = sum(status_counts.values())
        active_jobs = sum(status_counts.get(s, 0) for s in running_states)
        completed_jobs = status_counts.get("completed", 0)
        failed_jobs = status_counts.get("failed", 0)

        gd_ok, gd_bytes, gd_files, ai_models = _get_drive_summary(force=force)
        active_vms = max(len(sessions), int(usage.get("active_assignments") or 0))
        return {
            "usage": usage,
            "sessions": sessions,
            "hardware": HARDWARE_CATALOG,
            "presets": PRESET_CATALOG,
            "ai_models": ai_models,
            "counts": {
                "total_jobs": total_jobs,
                "active_jobs": active_jobs,
                "completed_jobs": completed_jobs,
                "failed_jobs": failed_jobs,
                "active_sessions": active_vms,
                "ai_models": len(ai_models),
            },
            "gdrive": {
                "ok": gd_ok,
                "path": str(gdrive_dir),
                "files_count": gd_files,
                "size_mb": round(gd_bytes / (1024 * 1024), 2),
            },
        }

    @app.get("/api/ai-models")
    def get_ai_models(force: bool = Query(default=False)) -> dict[str, Any]:
        if force:
            with drive_lock:
                drive_cache["ts"] = 0.0
        models = list_drive_ai_models(
            ai_models_dir=ai_models_dir,
            rclone_conf=rclone_conf,
            rclone_remote=ai_models_remote,
        )
        return {
            "drive_folder": "My Drive/AI-Models",
            "local_mount": str(ai_models_dir),
            "models": models,
            "pulls": pull_mgr.list_tasks(),
        }

    @app.post("/api/ai-models/pull", status_code=202)
    def pull_hf_model(req: ModelPullRequest, _op: str = Depends(require_operator)) -> dict[str, Any]:
        try:
            task = pull_mgr.start_pull(req.repo_id, target_name=req.target_name, hf_token=req.hf_token)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        with drive_lock:
            drive_cache["ts"] = 0.0
        return {"ok": True, "task": task}

    @app.post("/api/ai-models/{model_name}/load", status_code=201)
    def load_ai_model_into_colab(
        model_name: str,
        req: ModelLoadRequest,
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        try:
            safe_name = sanitize_model_name(model_name)
            slug = safe_name[:12].lower().strip("-.") or "model"
            sess = req.session_name.strip() or f"ai-{slug}-{secrets.token_hex(2)}"
            fb_list = list(req.fallback_hardware)
            if req.auto_fallback and not fb_list and req.hardware.strip().upper() != "CPU":
                # Choose VRAM-compatible GPU fallbacks based on model size on Drive
                _, _, _, known_models = _get_drive_summary(force=False)
                size_gb = next(
                    (float(m.get("size_gb") or 0) for m in known_models if m.get("name") == safe_name),
                    0.0,
                )
                pool = ["G4", "A100", "H100"] if size_gb >= 20.0 else ["A100", "G4", "H100", "L4", "T4"]
                primary_up = req.hardware.strip().upper()
                fb_list = [g for g in pool if g != primary_up]
            job = manager.submit_job(
                {
                    "name": f"use-{safe_name}",
                    "mode": "interactive_vm",
                    "preset": "interactive-vm",
                    "hardware": req.hardware,
                    "fallback_hardware": fb_list,
                    "high_mem": req.high_mem,
                    "auto_stop": False,
                    "drive_sync": False,
                    "drive_model": safe_name,
                    "packages": req.packages,
                    "session_name": sess,
                }
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        _invalidate_colab_cache()
        return {"ok": True, "job": job}

    @app.post("/api/gpu/queue", status_code=201)
    def queue_gpu_vm(req: GpuQueueRequest, _op: str = Depends(require_operator)) -> dict[str, Any]:
        pool = [h.strip() for h in req.hardware_pool if h and h.strip()]
        if not pool:
            raise HTTPException(status_code=400, detail="Select at least one hardware target")
        primary = pool[0]
        fallbacks = pool[1:]
        label = req.name.strip() or f"gpu-{'-'.join(p.lower() for p in pool[:3])}"
        sess = req.session_name.strip() or f"gpu-{secrets.token_hex(3)}"
        try:
            job = manager.submit_job(
                {
                    "name": label,
                    "mode": "interactive_vm",
                    "preset": "interactive-vm",
                    "hardware": primary,
                    "fallback_hardware": fallbacks,
                    "high_mem": req.high_mem,
                    "auto_stop": False,
                    "drive_sync": True,
                    "queue_until_ready": True,
                    "max_wait_sec": req.max_wait_min * 60,
                    "queue_poll_sec": 15.0,
                    "session_name": sess,
                }
            )
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        _invalidate_colab_cache()
        return {"ok": True, "job": job}

    @app.post("/api/jobs/{job_id}/host-model", status_code=202)
    def host_model_on_job(
        job_id: str,
        req: HostModelRequest,
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        try:
            job = manager.host_model_on_job(job_id, req.drive_model, packages=req.packages)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except KernelBusyError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (ValueError, RuntimeError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"ok": True, "job": job}

    @app.post("/api/jobs/{job_id}/run", status_code=202)
    def run_workload_on_job(
        job_id: str,
        req: RunOnJobRequest,
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        try:
            job = manager.run_workload_on_job(job_id, req.model_dump())
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except KernelBusyError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (ValueError, RuntimeError, FileNotFoundError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return {"ok": True, "job": job}

    @app.get("/api/presets")
    def list_presets() -> dict[str, Any]:
        return {"presets": PRESET_CATALOG, "hardware": HARDWARE_CATALOG}

    @app.get("/api/jobs")
    def list_jobs(limit: int = Query(default=50, ge=1, le=200)) -> dict[str, Any]:
        return {"jobs": store.list_jobs(limit=limit)}

    @app.post("/api/jobs", status_code=201)
    def create_job(req: JobCreateRequest, _op: str = Depends(require_operator)) -> dict[str, Any]:
        payload = req.model_dump()
        if payload["auto_stop"] is None:
            payload["auto_stop"] = req.mode != "interactive_vm"
        try:
            job = manager.submit_job(payload)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        _invalidate_colab_cache()
        return {"ok": True, "job": job}

    @app.post("/api/jobs/upload", status_code=201)
    def upload_file(
        file: UploadFile = File(...),
        kind: str = Form(default="script"),
        _op: str = Depends(require_operator),
    ) -> dict[str, Any]:
        fname = Path(file.filename or "upload.py").name
        if not fname or fname in (".", ".."):
            raise HTTPException(status_code=400, detail="Invalid filename")
        dest_dir = store.uploads_dir / f"{int(time.time())}-{secrets.token_hex(3)}"
        dest_dir.mkdir(parents=True, exist_ok=True)
        dest_path = dest_dir / fname
        total = 0
        with dest_path.open("wb") as out:
            while True:
                chunk = file.file.read(1024 * 1024)
                if not chunk:
                    break
                total += len(chunk)
                if total > MAX_UPLOAD_BYTES:
                    out.close()
                    dest_path.unlink(missing_ok=True)
                    raise HTTPException(status_code=413, detail="Uploaded file exceeds 256 MB limit")
                out.write(chunk)
        return {
            "ok": True,
            "kind": kind,
            "filename": fname,
            "path": str(dest_path),
            "size_bytes": total,
        }

    @app.get("/api/jobs/{job_id}")
    def get_job(
        job_id: str,
        include_logs: bool = Query(default=True),
    ) -> dict[str, Any]:
        job = store.get_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job not found")
        log_text, next_off = store.read_logs(job_id, offset=0) if include_logs else ("", 0)
        return {
            "job": job,
            "logs": log_text,
            "log_offset": next_off,
            "metrics": store.read_metrics(job_id, limit=400),
            "chat": store.read_chat(job_id, limit=200),
            "artifacts": store.list_artifacts(job_id),
        }

    @app.get("/api/jobs/{job_id}/metrics")
    def get_job_metrics(job_id: str, limit: int = Query(default=400, ge=1, le=2000)) -> dict[str, Any]:
        if not store.get_job_status(job_id):
            raise HTTPException(status_code=404, detail="Job not found")
        return {"metrics": store.read_metrics(job_id, limit=limit)}

    @app.get("/api/jobs/{job_id}/logs")
    async def stream_job_logs(
        job_id: str,
        request: Request,
        offset: int = Query(default=0, ge=0),
        follow: bool = Query(default=True),
        stop_on_ready: bool = Query(default=False),
    ) -> StreamingResponse:
        if not await asyncio.to_thread(store.get_job_status, job_id):
            raise HTTPException(status_code=404, detail="Job not found")

        async def _gen():
            cur = offset
            terminal = {"completed", "failed", "stopped"}
            if stop_on_ready:
                terminal = terminal | {"ready"}
            while not shutdown_ev.is_set():
                if await request.is_disconnected():
                    break
                chunk, cur = await asyncio.to_thread(store.read_logs, job_id, cur)
                if chunk:
                    yield f"data: {json.dumps({'offset': cur, 'chunk': chunk})}\n\n"
                st = await asyncio.to_thread(store.get_job_status, job_id)
                if not follow or not st or st in terminal:
                    chunk2, cur = await asyncio.to_thread(store.read_logs, job_id, cur)
                    if chunk2:
                        yield f"data: {json.dumps({'offset': cur, 'chunk': chunk2})}\n\n"
                    yield f"event: done\ndata: {json.dumps({'status': st or 'unknown'})}\n\n"
                    break
                await asyncio.sleep(1.0)

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.post("/api/jobs/{job_id}/stop")
    def stop_job(job_id: str, _op: str = Depends(require_operator)) -> dict[str, Any]:
        job = manager.stop_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job not found")
        _invalidate_colab_cache()
        return {"ok": True, "job": job}

    @app.post("/api/jobs/{job_id}/interrupt")
    def interrupt_job(job_id: str, _op: str = Depends(require_operator)) -> dict[str, Any]:
        if not store.get_job_status(job_id):
            raise HTTPException(status_code=404, detail="Job not found")
        ok = manager.interrupt_job(job_id)
        return {"ok": ok}

    @app.post("/api/jobs/{job_id}/exec")
    def exec_on_job(job_id: str, req: ExecRequest, _op: str = Depends(require_operator)) -> dict[str, Any]:
        try:
            res = manager.exec_on_job(job_id, req.code, mode=req.mode)
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except KernelBusyError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (ValueError, RuntimeError, TimeoutError, RuntimeLostError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return res

    @app.post("/api/jobs/{job_id}/gpu")
    def sample_job_gpu(job_id: str, _op: str = Depends(require_operator)) -> dict[str, Any]:
        job = store.get_job(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job not found")
        if job["status"] not in ("ready", "running", "syncing", "installing"):
            return {
                "ok": False,
                "busy": False,
                "error": f"Job is not active (status={job['status']})",
                "sample": None,
                "metrics": store.read_metrics(job_id, limit=400),
            }
        status, sample = manager._sample_gpu_internal(job_id, skip_if_busy=True, ensure_sidecar=True)
        return {
            "ok": status in ("ok", "unchanged") and sample is not None,
            "busy": status == "busy",
            "error": "" if status in ("ok", "unchanged") else ("Kernel busy" if status == "busy" else "GPU telemetry unavailable"),
            "sample": sample,
            "metrics": store.read_metrics(job_id, limit=400),
        }

    @app.post("/api/jobs/{job_id}/chat")
    def chat_on_job(job_id: str, req: ChatRequest, _op: str = Depends(require_operator)) -> dict[str, Any]:
        try:
            res = manager.chat_on_job(
                job_id,
                [m.model_dump() for m in req.messages],
                model_dir=req.model_dir,
                max_new_tokens=req.max_new_tokens,
                temperature=req.temperature,
                enable_thinking=req.enable_thinking,
            )
        except KeyError as exc:
            raise HTTPException(status_code=404, detail=str(exc)) from exc
        except KernelBusyError as exc:
            raise HTTPException(status_code=409, detail=str(exc)) from exc
        except (ValueError, RuntimeError, TimeoutError, RuntimeLostError) as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        return res

    @app.post("/api/jobs/{job_id}/chat/stream")
    def stream_chat_on_job(job_id: str, req: ChatRequest, _op: str = Depends(require_operator)) -> StreamingResponse:
        if not store.get_job_status(job_id):
            raise HTTPException(status_code=404, detail="Job not found")
        msgs = [m.model_dump() for m in req.messages]

        def _gen():
            try:
                for evt in manager.stream_chat_on_job(
                    job_id,
                    msgs,
                    model_dir=req.model_dir,
                    max_new_tokens=req.max_new_tokens,
                    temperature=req.temperature,
                    enable_thinking=req.enable_thinking,
                ):
                    if shutdown_ev.is_set():
                        break
                    if evt.get("type") == "ping":
                        yield ": keepalive\n\n"
                    else:
                        yield f"data: {json.dumps(evt, ensure_ascii=False)}\n\n"
            except Exception as exc:
                yield f"data: {json.dumps({'type': 'error', 'error': str(exc)}, ensure_ascii=False)}\n\n"

        return StreamingResponse(
            _gen(),
            media_type="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    @app.delete("/api/jobs/{job_id}/chat")
    def clear_job_chat(job_id: str, _op: str = Depends(require_operator)) -> dict[str, Any]:
        if not store.get_job_status(job_id):
            raise HTTPException(status_code=404, detail="Job not found")
        store.clear_chat(job_id)
        return {"ok": True}

    @app.post("/api/jobs/{job_id}/api-key/rotate")
    def rotate_job_api_key(job_id: str, _op: str = Depends(require_operator)) -> dict[str, Any]:
        job = store.rotate_api_key(job_id)
        if not job:
            raise HTTPException(status_code=404, detail="Job not found")
        return {"ok": True, "api_key": job["api_key"], "job": job}

    def _auth_v1_job(authorization: str | None) -> dict[str, Any] | JSONResponse:
        if not authorization or not authorization.lower().startswith("bearer "):
            return _openai_error(401, "Missing Authorization: Bearer <api_key> header", "authentication_error")
        key = authorization.split(" ", 1)[1].strip()
        job = store.get_job_by_api_key(key)
        if not job:
            return _openai_error(401, "Invalid API key", "authentication_error")
        return job

    def _job_model_id(job: dict[str, Any]) -> str:
        dm = str((job.get("config") or {}).get("drive_model") or "").strip()
        return dm or job["name"] or job["id"]

    @app.options("/v1/{_rest:path}")
    def v1_cors_preflight(_rest: str) -> Response:
        return Response(status_code=204, headers=_V1_CORS_HEADERS)

    @app.get("/v1/models")
    def v1_list_models(authorization: str | None = Header(default=None, alias="Authorization")) -> JSONResponse:
        job_or_err = _auth_v1_job(authorization)
        if isinstance(job_or_err, JSONResponse):
            return job_or_err
        job = job_or_err
        mid = _job_model_id(job)
        return JSONResponse(
            content={
                "object": "list",
                "data": [
                    {
                        "id": mid,
                        "object": "model",
                        "created": int(time.time()),
                        "owned_by": "colab-train",
                        "job_id": job["id"],
                        "status": job["status"],
                        "hardware": job.get("gpu_detected") or job.get("hardware") or "",
                    }
                ],
            },
            headers=_V1_CORS_HEADERS,
        )

    @app.post("/v1/chat/completions")
    def v1_chat_completions(
        req: OpenAIChatCompletionRequest,
        authorization: str | None = Header(default=None, alias="Authorization"),
    ) -> Any:
        job_or_err = _auth_v1_job(authorization)
        if isinstance(job_or_err, JSONResponse):
            return job_or_err
        job = job_or_err
        if job["status"] != "ready":
            return _openai_error(503, f"Colab model runtime is not ready (status={job['status']})", "server_error")

        norm_msgs = _normalize_openai_messages(req.messages)
        if not norm_msgs:
            return _openai_error(400, "messages must contain at least one non-empty text message")

        max_tok = req.max_completion_tokens or req.max_tokens or 512
        model_id = req.model.strip() or _job_model_id(job)
        comp_id = f"chatcmpl-{secrets.token_hex(12)}"
        created = int(time.time())

        if req.stream:
            def _stream_gen():
                try:
                    for evt in manager.stream_chat_on_job(
                        job["id"],
                        norm_msgs,
                        max_new_tokens=max_tok,
                        temperature=req.temperature,
                        enable_thinking=req.enable_thinking,
                        persist=False,
                    ):
                        if shutdown_ev.is_set():
                            break
                        et = evt.get("type")
                        if et == "ping":
                            yield ": keepalive\n\n"
                        elif et == "delta":
                            chunk_obj = {
                                "id": comp_id,
                                "object": "chat.completion.chunk",
                                "created": created,
                                "model": model_id,
                                "choices": [{"index": 0, "delta": {"content": evt.get("text", "")}, "finish_reason": None}],
                            }
                            yield f"data: {json.dumps(chunk_obj, ensure_ascii=False)}\n\n"
                        elif et == "done":
                            end_obj = {
                                "id": comp_id,
                                "object": "chat.completion.chunk",
                                "created": created,
                                "model": model_id,
                                "choices": [{"index": 0, "delta": {}, "finish_reason": "stop"}],
                            }
                            yield f"data: {json.dumps(end_obj, ensure_ascii=False)}\n\n"
                            yield "data: [DONE]\n\n"
                        elif et == "error":
                            err_obj = {"error": {"message": evt.get("error", "Generation failed"), "type": "server_error"}}
                            yield f"data: {json.dumps(err_obj, ensure_ascii=False)}\n\n"
                            yield "data: [DONE]\n\n"
                except Exception as exc:
                    err_obj = {"error": {"message": str(exc), "type": "server_error"}}
                    yield f"data: {json.dumps(err_obj, ensure_ascii=False)}\n\n"
                    yield "data: [DONE]\n\n"

            return StreamingResponse(
                _stream_gen(),
                media_type="text/event-stream",
                headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no", **_V1_CORS_HEADERS},
            )

        try:
            res = manager.chat_on_job(
                job["id"],
                norm_msgs,
                max_new_tokens=max_tok,
                temperature=req.temperature,
                enable_thinking=req.enable_thinking,
                persist=False,
            )
        except KernelBusyError as exc:
            return _openai_error(429, str(exc), "rate_limit_error")
        except (ValueError, RuntimeError, TimeoutError, RuntimeLostError) as exc:
            return _openai_error(500, str(exc), "server_error")

        if not res.get("ok"):
            return _openai_error(500, str(res.get("error") or "Generation failed"), "server_error")

        toks = int(res.get("tokens_generated") or 0)
        return JSONResponse(
            content={
                "id": comp_id,
                "object": "chat.completion",
                "created": created,
                "model": model_id,
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": res.get("reply", "")},
                        "finish_reason": "stop",
                    }
                ],
                "usage": {
                    "prompt_tokens": 0,
                    "completion_tokens": toks,
                    "total_tokens": toks,
                },
            },
            headers=_V1_CORS_HEADERS,
        )

    @app.get("/api/jobs/{job_id}/artifacts")
    def list_artifacts(job_id: str) -> dict[str, Any]:
        if not store.get_job_status(job_id):
            raise HTTPException(status_code=404, detail="Job not found")
        return {"artifacts": store.list_artifacts(job_id)}

    @app.get("/api/jobs/{job_id}/artifacts/{rel_path:path}")
    def download_artifact(job_id: str, rel_path: str) -> FileResponse:
        if not store.get_job_status(job_id):
            raise HTTPException(status_code=404, detail="Job not found")
        adir = store.artifacts_dir(job_id)
        target = _safe_resolve_under(adir, rel_path)
        if not target.is_file():
            raise HTTPException(status_code=404, detail="Artifact file not found")
        return FileResponse(target, filename=target.name)

    @app.get("/api/sessions")
    def list_sessions(force: bool = Query(default=False)) -> dict[str, Any]:
        usage, sessions = _get_live_colab(force=force)
        return {"usage": usage, "sessions": sessions}

    @app.post("/api/sessions/{session_ref}/stop")
    def stop_session(session_ref: str, _op: str = Depends(require_operator)) -> dict[str, Any]:
        # 1. If this matches a managed ColabTrain job (by session name or endpoint), stop the job cleanly
        matched_job = _find_job_by_session_or_endpoint(store, session_ref)
        if matched_job is not None:
            manager.stop_job(matched_job["id"])
            _invalidate_colab_cache()
            return {
                "ok": True,
                "session": session_ref,
                "job_id": matched_job["id"],
                "output": f"Stopped managed job {matched_job['id']}",
            }

        # 2. Directly unassign external/orphan Colab endpoint via control plane
        if control is not None:
            ok, msg = control.unassign_endpoint(session_ref)
            _invalidate_colab_cache()
            if not ok:
                raise HTTPException(status_code=400, detail=msg)
            return {"ok": True, "session": session_ref, "output": msg}

        # 3. CLI fallback for mocked tests
        proc = colab.stop_session(session_ref)
        combined = f"{proc.stdout}\n{proc.stderr}".strip()
        ok = proc.returncode == 0 and "not found." not in combined.lower()
        _invalidate_colab_cache()
        if not ok:
            raise HTTPException(status_code=404, detail=combined or f"Session {session_ref!r} not found")
        return {"ok": True, "session": session_ref, "output": combined}

    @app.get("/api/browse")
    def browse_files(
        root: str = Query(default="workspace", pattern="^(workspace|gdrive)$"),
        path: str = Query(default=""),
    ) -> dict[str, Any]:
        base = workspace_root if root == "workspace" else gdrive_dir
        if not base.exists():
            return {"root": root, "base": str(base), "path": "", "parent": "", "entries": [], "truncated": False}
        target = _safe_resolve_under(base, path)
        if not target.is_dir():
            raise HTTPException(status_code=400, detail="Not a directory")

        entries: list[dict[str, Any]] = []
        skip_names = {".git", ".venv", "__pycache__", "node_modules", ".cache"}
        try:
            raw_items = sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower()))
        except OSError as exc:
            raise HTTPException(status_code=500, detail=str(exc)) from exc
        filtered = [c for c in raw_items if not (c.name in skip_names or (c.name.startswith(".") and root == "workspace"))]
        truncated = len(filtered) > 120
        for child in filtered[:120]:
            rel = str(child.relative_to(base.resolve()))
            try:
                st = child.stat()
                size = 0 if child.is_dir() else st.st_size
                mtime = st.st_mtime
            except OSError:
                size = 0
                mtime = 0.0
            entries.append(
                {
                    "name": child.name,
                    "rel_path": rel,
                    "abs_path": str(child),
                    "is_dir": child.is_dir(),
                    "size_bytes": size,
                    "mtime": mtime,
                }
            )
        rel_cur = "" if target == base.resolve() else str(target.relative_to(base.resolve()))
        parent = "" if not rel_cur else ("" if str(Path(rel_cur).parent) == "." else str(Path(rel_cur).parent))
        return {
            "root": root,
            "base": str(base.resolve()),
            "path": rel_cur,
            "parent": parent,
            "entries": entries,
            "truncated": truncated,
        }

    @app.get("/api/gdrive/download/{rel_path:path}")
    def download_gdrive_file(rel_path: str) -> FileResponse:
        if not gdrive_dir.exists():
            raise HTTPException(status_code=404, detail="Google Drive mount not available")
        target = _safe_resolve_under(gdrive_dir, rel_path)
        if not target.is_file():
            raise HTTPException(status_code=404, detail="File not found")
        return FileResponse(target, filename=target.name)

    return app


def main() -> None:
    host = os.environ.get("COLAB_TRAIN_HOST", "127.0.0.1")
    port = int(os.environ.get("COLAB_TRAIN_PORT", "8467"))
    uvicorn.run(
        "colab_train.api.server:create_app",
        factory=True,
        host=host,
        port=port,
        log_level="info",
        timeout_graceful_shutdown=3,
    )


if __name__ == "__main__":
    main()

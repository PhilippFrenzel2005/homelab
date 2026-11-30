"""Google Drive AI-Models library manager and zero-disk HuggingFace -> Drive streamer."""

from __future__ import annotations

import json
import os
import re
import shlex
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

DEFAULT_AI_MODELS_DIR = Path(os.environ.get("COLAB_TRAIN_AI_MODELS_DIR", "/srv/ai-models"))
DEFAULT_RCLONE_CONF = Path(os.environ.get("COLAB_TRAIN_RCLONE_CONF", "/root/.config/rclone/rclone.conf"))
DEFAULT_RCLONE_REMOTE = os.environ.get("COLAB_TRAIN_AI_MODELS_REMOTE", "gdrive:AI-Models").rstrip("/")
DEFAULT_RCLONE_SSH_HOST = os.environ.get("COLAB_TRAIN_RCLONE_SSH_HOST", "").strip()
DEFAULT_HF_TOKEN_PATH = Path(os.environ.get("COLAB_TRAIN_HF_TOKEN_PATH", "/etc/colab-train/hf_token"))


def resolve_hf_token(explicit: str = "", *, token_path: Path | None = None) -> str:
    """Resolve HF token from explicit value, HF_TOKEN env var, or /etc/colab-train/hf_token."""
    if explicit and explicit.strip():
        return explicit.strip()
    env_tok = os.environ.get("HF_TOKEN", "").strip() or os.environ.get("HUGGING_FACE_HUB_TOKEN", "").strip()
    if env_tok:
        return env_tok
    path = token_path or DEFAULT_HF_TOKEN_PATH
    try:
        if path.is_file():
            val = path.read_text(encoding="utf-8").strip()
            if val:
                return val
    except OSError:
        pass
    return ""

_SAFE_MODEL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
_SAFE_HF_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$")


def sanitize_model_name(name: str) -> str:
    cleaned = name.strip().strip("/").split("/")[-1]
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", cleaned).strip("-.")
    if not cleaned or cleaned in (".", "..") or ".." in cleaned or not _SAFE_MODEL_NAME_RE.match(cleaned):
        raise ValueError(f"Invalid model folder name: {name!r}")
    return cleaned


def validate_hf_repo(repo_id: str) -> str:
    val = repo_id.strip()
    if not _SAFE_HF_REPO_RE.match(val) or ".." in val:
        raise ValueError(f"Invalid HuggingFace repo ID (expected org/model): {repo_id!r}")
    return val


def list_drive_ai_models(
    ai_models_dir: Path = DEFAULT_AI_MODELS_DIR,
    rclone_conf: Path = DEFAULT_RCLONE_CONF,
    rclone_remote: str = DEFAULT_RCLONE_REMOTE,
) -> list[dict[str, Any]]:
    """List model folders in Google Drive AI-Models (prefers mounted VFS, falls back to rclone lsjson)."""
    models: list[dict[str, Any]] = []
    try:
        entries = list(ai_models_dir.iterdir()) if ai_models_dir.exists() else []
    except OSError:
        entries = []
    if entries:
        for child in sorted(entries, key=lambda p: p.name.lower()):
            if child.name.startswith(".") or not child.is_dir():
                continue
            try:
                files = [p for p in child.rglob("*") if p.is_file()]
            except OSError:
                files = []
            total_bytes = 0
            formats: set[str] = set()
            has_config = False
            for f in files:
                try:
                    total_bytes += f.stat().st_size
                except OSError:
                    pass
                suf = f.suffix.lower()
                if suf == ".safetensors":
                    formats.add("safetensors")
                elif suf == ".gguf":
                    formats.add("gguf")
                elif suf in (".bin", ".pt", ".pth"):
                    formats.add("pytorch")
                elif suf == ".onnx":
                    formats.add("onnx")
                if f.name == "config.json":
                    has_config = True
            meta_file = child / ".ctrain_source.json"
            source_repo = ""
            if meta_file.exists():
                try:
                    source_repo = str(json.loads(meta_file.read_text(encoding="utf-8")).get("repo_id") or "")
                except (OSError, ValueError):
                    pass
            models.append(
                {
                    "name": child.name,
                    "drive_path": f"My Drive/AI-Models/{child.name}",
                    "local_path": str(child),
                    "colab_path": f"/content/models/{child.name}",
                    "files_count": len(files),
                    "size_bytes": total_bytes,
                    "size_gb": round(total_bytes / (1024**3), 2),
                    "formats": sorted(formats) or (["hf-folder"] if has_config else ["files"]),
                    "hf_compatible": has_config or ("safetensors" in formats),
                    "source_repo": source_repo,
                }
            )
        return models

    # Fallback via rclone lsjson when mount isn't populated
    if rclone_conf.exists():
        try:
            proc = subprocess.run(
                ["rclone", "--config", str(rclone_conf), "lsjson", rclone_remote],
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            proc = None
        if proc and proc.returncode == 0:
            try:
                for entry in json.loads(proc.stdout):
                    if entry.get("IsDir"):
                        name = str(entry["Name"])
                        models.append(
                            {
                                "name": name,
                                "drive_path": f"My Drive/AI-Models/{name}",
                                "local_path": str(ai_models_dir / name),
                                "colab_path": f"/content/models/{name}",
                                "files_count": 0,
                                "size_bytes": 0,
                                "size_gb": None,
                                "formats": ["drive-folder"],
                                "hf_compatible": True,
                                "source_repo": "",
                            }
                        )
            except ValueError:
                pass
    return models


_LINK_NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')


def fetch_hf_repo_files(repo_id: str, hf_token: str = "", revision: str = "main") -> list[dict[str, Any]]:
    """Query HuggingFace Hub API for all files & sizes in a model repository (following pagination)."""
    repo = validate_hf_repo(repo_id)
    tok = resolve_hf_token(hf_token)
    headers = {"Authorization": f"Bearer {tok}"} if tok else {}
    next_url: str | None = f"https://huggingface.co/api/models/{repo}/tree/{revision}?recursive=true"
    items: list[dict[str, Any]] = []
    with httpx.Client(timeout=30.0, follow_redirects=True) as client:
        while next_url:
            resp = client.get(next_url, headers=headers)
            resp.raise_for_status()
            batch = resp.json()
            if isinstance(batch, list):
                items.extend(batch)
            link_hdr = resp.headers.get("Link") or ""
            m = _LINK_NEXT_RE.search(link_hdr)
            next_url = m.group(1) if m else None
    files: list[dict[str, Any]] = []
    for it in items:
        if it.get("type") != "file":
            continue
        path = str(it.get("path") or "")
        if not path or path.startswith(".git"):
            continue
        size = int((it.get("lfs") or {}).get("size") or it.get("size") or 0)
        files.append({"path": path, "size": size})
    return files


def stream_hf_repo_to_drive(
    repo_id: str,
    *,
    target_name: str = "",
    hf_token: str = "",
    revision: str = "main",
    rclone_conf: Path = DEFAULT_RCLONE_CONF,
    rclone_remote: str = DEFAULT_RCLONE_REMOTE,
    progress_cb: Any = None,
) -> dict[str, Any]:
    """Stream every file in a HuggingFace repo directly into Google Drive AI-Models via `rclone rcat` (0 local disk)."""
    repo = validate_hf_repo(repo_id)
    folder = sanitize_model_name(target_name or repo.split("/")[-1])
    tok = resolve_hf_token(hf_token)
    files = fetch_hf_repo_files(repo, hf_token=tok, revision=revision)
    if not files:
        raise RuntimeError(f"No downloadable files found in HuggingFace repo {repo}")

    total_bytes = sum(f["size"] for f in files)
    done_bytes = 0
    headers = {"Authorization": f"Bearer {tok}"} if tok else {}
    ssh_host = DEFAULT_RCLONE_SSH_HOST

    if progress_cb:
        progress_cb(
            {
                "stage": "streaming",
                "current_file": f"Starting {len(files)} files…",
                "file_index": 0,
                "files_total": len(files),
                "bytes_done": 0,
                "bytes_total": total_bytes,
            }
        )

    mkdir_cmd = ["rclone", "mkdir", f"{rclone_remote}/{folder}"]
    if ssh_host:
        subprocess.run(
            ["ssh", "-o", "BatchMode=yes", ssh_host, shlex.join(mkdir_cmd)],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )
    else:
        subprocess.run(
            ["rclone", "--config", str(rclone_conf), "mkdir", f"{rclone_remote}/{folder}"],
            check=True,
            capture_output=True,
            text=True,
            timeout=30,
        )

    done_lock = threading.Lock()
    done_files = 0
    last_cb_ts = [0.0]

    def _emit_progress(cur_file: str, *, force: bool = False) -> None:
        if not progress_cb:
            return
        now = time.monotonic()
        if not force and (now - last_cb_ts[0]) < 1.0:
            return
        last_cb_ts[0] = now
        progress_cb(
            {
                "stage": "streaming",
                "current_file": cur_file,
                "file_index": done_files,
                "files_total": len(files),
                "bytes_done": done_bytes,
                "bytes_total": total_bytes,
            }
        )

    def _stream_one(finfo: dict[str, Any]) -> None:
        nonlocal done_bytes, done_files
        rel = finfo["path"]
        fsize = int(finfo.get("size") or 0)
        dl_url = f"https://huggingface.co/{repo}/resolve/{revision}/{quote(rel, safe='/')}"
        remote_dest = f"{rclone_remote}/{folder}/{rel}"
        with done_lock:
            _emit_progress(rel, force=False)
        if ssh_host:
            rc_args = [
                "rclone",
                "copyurl",
                "--drive-chunk-size",
                "64M",
            ]
            if hf_token:
                rc_args.extend(["--header", f"Authorization: Bearer {hf_token}"])
            rc_args.extend([dl_url, remote_dest])
            proc = subprocess.run(
                ["ssh", "-o", "BatchMode=yes", ssh_host, shlex.join(rc_args)],
                capture_output=True,
                text=True,
                timeout=1800,
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(f"rclone copyurl failed for {rel}: {(proc.stderr or proc.stdout)[:300]}")
            with done_lock:
                done_bytes += fsize
        else:
            with httpx.Client(timeout=httpx.Timeout(60.0, read=1200.0), follow_redirects=True) as client:
                rcat = subprocess.Popen(
                    ["rclone", "--config", str(rclone_conf), "rcat", "--drive-chunk-size", "64M", remote_dest],
                    stdin=subprocess.PIPE,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                )
                assert rcat.stdin is not None
                err_chunks: list[bytes] = []

                def _drain_err() -> None:
                    if rcat.stderr:
                        err_chunks.append(rcat.stderr.read())

                err_t = threading.Thread(target=_drain_err, daemon=True)
                err_t.start()
                try:
                    with client.stream("GET", dl_url, headers=headers) as resp:
                        resp.raise_for_status()
                        for chunk in resp.iter_bytes(chunk_size=2 * 1024 * 1024):
                            rcat.stdin.write(chunk)
                            with done_lock:
                                done_bytes += len(chunk)
                                _emit_progress(rel, force=False)
                    rcat.stdin.close()
                    rcat.wait(timeout=600)
                    err_t.join(timeout=5.0)
                    if rcat.returncode != 0:
                        err_b = b"".join(err_chunks)
                        raise RuntimeError(f"rclone rcat failed for {rel}: {err_b.decode('utf-8', errors='replace')[:300]}")
                except Exception:
                    rcat.kill()
                    rcat.wait(timeout=10)
                    raise
        with done_lock:
            done_files += 1
            _emit_progress(rel, force=True)

    with ThreadPoolExecutor(max_workers=4) as pool:
        futs = [pool.submit(_stream_one, finfo) for finfo in files]
        try:
            for fut in as_completed(futs):
                fut.result()
        except Exception:
            for f in futs:
                f.cancel()
            raise

    # Write provenance metadata file
    meta = json.dumps(
        {
            "repo_id": repo,
            "revision": revision,
            "folder": folder,
            "files_count": len(files),
            "bytes_total": total_bytes,
            "pulled_at": datetime.now(UTC).isoformat(),
        },
        indent=2,
    ).encode("utf-8")
    meta_cmd = ["rclone", "rcat", f"{rclone_remote}/{folder}/.ctrain_source.json"]
    try:
        if ssh_host:
            subprocess.run(
                ["ssh", "-o", "BatchMode=yes", ssh_host, shlex.join(meta_cmd)],
                input=meta,
                capture_output=True,
                timeout=30,
                check=False,
            )
        else:
            subprocess.run(
                ["rclone", "--config", str(rclone_conf), "rcat", f"{rclone_remote}/{folder}/.ctrain_source.json"],
                input=meta,
                capture_output=True,
                timeout=30,
                check=False,
            )
    except (OSError, subprocess.SubprocessError):
        pass

    return {
        "ok": True,
        "repo_id": repo,
        "name": folder,
        "drive_path": f"My Drive/AI-Models/{folder}",
        "files_count": len(files),
        "bytes_total": total_bytes,
    }


class ModelPullManager:
    """Tracks asynchronous HuggingFace -> Google Drive AI-Models pull tasks."""

    def __init__(
        self,
        rclone_conf: Path = DEFAULT_RCLONE_CONF,
        rclone_remote: str = DEFAULT_RCLONE_REMOTE,
    ) -> None:
        self.rclone_conf = rclone_conf
        self.rclone_remote = rclone_remote
        self._lock = threading.Lock()
        self._tasks: dict[str, dict[str, Any]] = {}

    def start_pull(self, repo_id: str, target_name: str = "", hf_token: str = "") -> dict[str, Any]:
        repo = validate_hf_repo(repo_id)
        folder = sanitize_model_name(target_name or repo.split("/")[-1])
        with self._lock:
            for existing in self._tasks.values():
                if existing.get("status") == "running" and existing.get("name") == folder:
                    raise ValueError(f"Pull already running for {folder}")
        tid = f"pull-{uuid.uuid4().hex[:8]}"
        task: dict[str, Any] = {
            "id": tid,
            "repo_id": repo,
            "name": folder,
            "status": "running",
            "current_file": "Listing HuggingFace repo…",
            "file_index": 0,
            "files_total": 0,
            "bytes_done": 0,
            "bytes_total": 0,
            "error": "",
            "started_at": datetime.now(UTC).isoformat(),
            "finished_at": "",
        }
        with self._lock:
            self._tasks[tid] = task

        def _worker() -> None:
            def _on_prog(p: dict[str, Any]) -> None:
                with self._lock:
                    task.update(p)

            try:
                res = stream_hf_repo_to_drive(
                    repo,
                    target_name=folder,
                    hf_token=hf_token,
                    rclone_conf=self.rclone_conf,
                    rclone_remote=self.rclone_remote,
                    progress_cb=_on_prog,
                )
                with self._lock:
                    task.update(
                        {
                            "status": "completed",
                            "bytes_done": res["bytes_total"],
                            "bytes_total": res["bytes_total"],
                            "files_total": res["files_count"],
                            "file_index": res["files_count"],
                            "current_file": "Done",
                            "finished_at": datetime.now(UTC).isoformat(),
                        }
                    )
            except Exception as exc:
                with self._lock:
                    task.update(
                        {
                            "status": "failed",
                            "error": str(exc),
                            "finished_at": datetime.now(UTC).isoformat(),
                        }
                    )

        threading.Thread(target=_worker, daemon=True, name=f"ctrain-{tid}").start()
        return dict(task)

    def list_tasks(self) -> list[dict[str, Any]]:
        with self._lock:
            return [dict(v) for v in reversed(list(self._tasks.values()))]

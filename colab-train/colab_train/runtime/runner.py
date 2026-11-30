"""Fault-tolerant background Colab job supervisor, runtime bridge integration, chat, and GPU telemetry."""

from __future__ import annotations

import json
import os
import queue
import re
import shlex
import shutil
import tarfile
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from colab_train.models.model_hub import (
    DEFAULT_RCLONE_CONF,
    DEFAULT_RCLONE_REMOTE,
    resolve_hf_token,
    sanitize_model_name,
)
from colab_train.models.presets import PRESET_BY_ID, generate_llm_training_script
from colab_train.runtime.colab_client import HARDWARE_BY_ID, ColabClient, normalize_hardware
from colab_train.runtime.colab_control import ColabControlPlane
from colab_train.runtime.runtime_bridge import (
    KernelBusyError,
    RuntimeBridge,
    RuntimeLostError,
    strip_ansi,
)
from colab_train.store.store import DEFAULT_GDRIVE_MODELS_DIR, JobStore, utc_now

TAR_EXCLUDE_PARTS: frozenset[str] = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "node_modules",
        ".ipynb_checkpoints",
    }
)

_METRIC_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("loss", re.compile(r"(?:['\"]?train_loss['\"]?|['\"]?loss['\"]?)\s*[:=]\s*([0-9]+(?:\.[0-9]+)?(?:[eE][+-]?\d+)?)", re.IGNORECASE)),
    ("eval_loss", re.compile(r"['\"]?eval_loss['\"]?\s*[:=]\s*([0-9]+(?:\.[0-9]+)?(?:[eE][+-]?\d+)?)", re.IGNORECASE)),
    ("accuracy", re.compile(r"(?:['\"]?accuracy['\"]?|['\"]?val_acc['\"]?|['\"]?acc['\"]?)\s*[:=]\s*([0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)),
    ("lr", re.compile(r"(?:['\"]?learning_rate['\"]?|['\"]?lr['\"]?)\s*[:=]\s*([0-9]+(?:\.[0-9]+)?(?:[eE][+-]?\d+)?)", re.IGNORECASE)),
    ("epoch", re.compile(r"['\"]?epoch['\"]?\s*[:=\s]\s*([0-9]+(?:\.[0-9]+)?)", re.IGNORECASE)),
    ("step", re.compile(r"['\"]?step['\"]?\s*[:=\s]\s*(\d+)", re.IGNORECASE)),
]

_COMMON_SHELL_CMDS: frozenset[str] = frozenset(
    {
        "nvidia-smi", "ls", "ll", "pwd", "df", "free", "ps", "cat", "head", "tail",
        "grep", "rg", "find", "pip", "pip3", "uv", "python", "python3", "git",
        "bash", "sh", "echo", "env", "printenv", "cd", "mkdir", "rm", "cp", "mv",
        "du", "top", "htop", "which", "uname", "whoami", "id", "curl", "wget",
        "rclone", "huggingface-cli", "hf", "chmod", "chown", "tar", "unzip", "zip",
        "kill", "pkill", "lsblk", "lscpu", "uptime", "date", "wc", "sort", "awk",
        "sed", "touch", "tree", "apt", "apt-get", "dpkg", "hostname", "ip", "ss",
    }
)

_ACTIVE_EXEC_STATES: frozenset[str] = frozenset({"ready", "running", "syncing", "installing", "collecting"})
_INFLIGHT_STATES: frozenset[str] = frozenset({"queued", "provisioning", "syncing", "installing", "running", "collecting"})
_NON_GPU_HW: frozenset[str] = frozenset({"CPU", "V5E1", "V6E1"})


def pack_workspace_tarball(src_dir: Path, out_tar: Path) -> int:
    """Create a gzip tarball of src_dir excluding caches/venvs/.git using pruned os.walk."""
    count = 0
    src_dir = src_dir.resolve()
    with tarfile.open(out_tar, "w:gz") as tf:
        for root, dirnames, filenames in os.walk(src_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in TAR_EXCLUDE_PARTS)
            root_p = Path(root)
            for fname in sorted(filenames):
                fp = root_p / fname
                rel = fp.relative_to(src_dir)
                if fp.is_file():
                    tf.add(fp, arcname=str(rel))
                    count += 1
    return count


def extract_metrics_from_line(line: str) -> dict[str, float] | None:
    """Extract numeric training metrics from either JSONL or standard PyTorch/HF log lines."""
    s = line.strip()
    if not s:
        return None
    if s.startswith("{") and s.endswith("}"):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                out: dict[str, float] = {}
                for k in (
                    "step",
                    "epoch",
                    "loss",
                    "eval_loss",
                    "accuracy",
                    "lr",
                    "gpu_util",
                    "vram_used_mb",
                    "vram_total_mb",
                    "gpu_temp_c",
                    "gpu_power_w",
                ):
                    if k in obj and isinstance(obj[k], (int, float)):
                        out[k] = float(obj[k])
                if out:
                    return out
        except ValueError:
            pass
    extracted: dict[str, float] = {}
    for key, pat in _METRIC_PATTERNS:
        m = pat.search(s)
        if m:
            try:
                extracted[key] = float(m.group(1))
            except ValueError:
                continue
    return extracted or None


def classify_exec_input(code: str, mode: str = "auto") -> tuple[str, str]:
    """Return `(resolved_mode, cleaned_code)` where resolved_mode is `'shell'` or `'python'`."""
    raw = code.strip()
    m = (mode or "auto").strip().lower()
    if m == "python":
        return "python", raw
    if m == "shell":
        cleaned = _strip_shell_prefix(raw)
        return "shell", cleaned

    # Auto mode
    if raw.startswith("!shell ") or raw == "!shell":
        return "shell", raw[6:].strip()
    if raw.startswith("!") or raw.startswith("$ "):
        return "shell", _strip_shell_prefix(raw)

    # Single-line common shell command heuristic (avoid mistaking Python calls like `print(...)`)
    if "\n" not in raw:
        first_tok = raw.split()[0] if raw.split() else ""
        if first_tok in _COMMON_SHELL_CMDS and "(" not in first_tok:
            return "shell", raw
    return "python", raw


def _strip_shell_prefix(cmd: str) -> str:
    s = cmd.strip()
    if s.startswith("!shell "):
        return s[7:].strip()
    if s.startswith("!"):
        return s[1:].strip()
    if s.startswith("$ "):
        return s[2:].strip()
    return s


def _build_shell_wrapper(shell_cmd: str) -> str:
    return (
        "import subprocess\n"
        f"_r = subprocess.run({shell_cmd!r}, shell=True, cwd='/content', capture_output=True, text=True)\n"
        "if _r.stdout:\n"
        "    print(_r.stdout, end='', flush=True)\n"
        "if _r.stderr:\n"
        "    import sys\n"
        "    print(_r.stderr, end='', file=sys.stderr, flush=True)\n"
        "print(f'\\n__CTRAIN_SHELL_RC__={_r.returncode}', flush=True)\n"
    )


def _sync_artifacts_to_drive(artifacts_dir: Path, job_id: str, gdrive_root: Path) -> str:
    if not artifacts_dir.exists() or not any(artifacts_dir.rglob("*")):
        return ""
    if not gdrive_root.exists():
        return ""
    dest = gdrive_root / job_id
    dest.mkdir(parents=True, exist_ok=True)
    for item in artifacts_dir.rglob("*"):
        if item.is_file():
            rel = item.relative_to(artifacts_dir)
            target = dest / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(item, target)
    return str(dest)


def _detect_model_runtime_packages(model_name: str, local_models_root: Path = Path("/srv/ai-models")) -> list[str]:
    """Inspect a local model's config.json (if present) and return extra runtime kernel packages needed."""
    safe = sanitize_model_name(model_name) if model_name else ""
    if not safe:
        return []
    cfg_file = local_models_root / safe / "config.json"
    if not cfg_file.is_file():
        return []
    try:
        cfg = json.loads(cfg_file.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(cfg, dict):
        return []
    extra: list[str] = []
    qcfg = cfg.get("quantization_config") or {}
    qmethod = str(qcfg.get("quant_method") or "").lower() if isinstance(qcfg, dict) else ""
    if "fp8" in qmethod:
        extra.append("kernels>=0.17.2,<0.18.0")
    model_type = str(cfg.get("model_type") or "").lower()
    layer_types = cfg.get("layer_types") or []
    has_lin_attn = isinstance(layer_types, list) and any("linear_attention" in str(t).lower() for t in layer_types)
    if has_lin_attn or model_type in ("qwen3_next", "qwen3_5"):
        extra.append("flash-linear-attention")
    return extra


def _is_gpu_hardware(hw: str) -> bool:
    up = (hw or "").strip().upper()
    if up in _NON_GPU_HW or up.startswith("TPU") or up.startswith("CPU"):
        return False
    meta = HARDWARE_BY_ID.get(up)
    if meta:
        return meta["kind"] == "gpu"
    return True


def _read_endpoint_from_config(cfg_path: Path, session_name: str) -> str:
    if not cfg_path.exists():
        return ""
    try:
        raw = json.loads(cfg_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            return ""
        entry = raw.get(session_name) or (next(iter(raw.values())) if raw else None)
        if isinstance(entry, dict):
            return str(entry.get("endpoint") or "").strip()
    except (OSError, ValueError):
        pass
    return ""


class JobManager:
    """Orchestrates Colab training runs, persistent runtime exec/chat, live GPU telemetry, and cleanup."""

    def __init__(
        self,
        store: JobStore,
        client: ColabClient | None = None,
        gdrive_models_dir: Path = DEFAULT_GDRIVE_MODELS_DIR,
        rclone_conf: Path = DEFAULT_RCLONE_CONF,
        ai_models_remote: str = DEFAULT_RCLONE_REMOTE,
        poll_interval_sec: float = 12.0,
        control: ColabControlPlane | None = None,
        bridge: RuntimeBridge | None = None,
    ) -> None:
        self.store = store
        self.client = client or ColabClient()
        self.control = control
        self.bridge = bridge
        self.gdrive_models_dir = Path(gdrive_models_dir)
        self.rclone_conf = Path(rclone_conf)
        self.ai_models_remote = ai_models_remote.rstrip("/")
        self.poll_interval_sec = poll_interval_sec
        self._stop_events: dict[str, threading.Event] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._active_procs: dict[str, Any] = {}
        self._kernel_locks: dict[str, threading.Lock] = {}
        self._gpu_monitors: dict[str, threading.Event] = {}
        self._last_sidecar_ts: dict[str, str] = {}
        self._lock = threading.Lock()

    def _kernel_lock(self, job_id: str) -> threading.Lock:
        with self._lock:
            lk = self._kernel_locks.get(job_id)
            if lk is None:
                lk = threading.Lock()
                self._kernel_locks[job_id] = lk
            return lk

    def _stop_gpu_monitor(self, job_id: str) -> None:
        with self._lock:
            ev = self._gpu_monitors.pop(job_id, None)
            if ev is not None:
                ev.set()

    def shutdown(self) -> None:
        """Stop all background monitors and close persistent runtime connections cleanly."""
        with self._lock:
            for ev in self._gpu_monitors.values():
                ev.set()
            self._gpu_monitors.clear()
        if self.bridge is not None:
            self.bridge.close_all()
        if self.control is not None:
            self.control.close()

    def _start_gpu_monitor(self, job_id: str, interval_sec: float = 6.0) -> None:
        job = self.store.get_job(job_id)
        if not job or not _is_gpu_hardware(job.get("hardware", "")):
            return
        with self._lock:
            if job_id in self._gpu_monitors:
                return
            ev = threading.Event()
            self._gpu_monitors[job_id] = ev

        def _loop() -> None:
            consecutive_failures = 0
            sidecar_bootstrapped = False
            try:
                while not ev.is_set():
                    cur = self.store.get_job(job_id)
                    if not cur or cur["status"] not in ("ready", "running", "syncing", "installing"):
                        break
                    try:
                        status, _sample = self._sample_gpu_internal(
                            job_id,
                            skip_if_busy=True,
                            ensure_sidecar=(not sidecar_bootstrapped),
                        )
                        if status == "ok":
                            sidecar_bootstrapped = True
                            consecutive_failures = 0
                        elif status in ("busy", "unchanged"):
                            # Kernel busy or same sidecar tick — never count as failure!
                            consecutive_failures = 0
                        elif status == "lost":
                            self.store.append_log(job_id, "[ctrain] Colab runtime assignment is no longer active.")
                            if cur["status"] == "ready":
                                self.store.update_job(job_id, status="stopped", finished_at=utc_now())
                            break
                        else:
                            consecutive_failures += 1
                            if consecutive_failures >= 10:
                                # Back off rather than dying permanently while VM may recover
                                ev.wait(30.0)
                                consecutive_failures = 5
                                continue
                    except Exception:
                        consecutive_failures += 1
                    ev.wait(interval_sec)
            finally:
                with self._lock:
                    self._gpu_monitors.pop(job_id, None)

        t = threading.Thread(target=_loop, daemon=True, name=f"ctrain-gpu-{job_id}")
        t.start()

    def recover_on_startup(self) -> dict[str, int]:
        """Resume GPU monitors for ready VMs and clean up orphaned in-flight jobs after restart."""
        resumed = 0
        cleaned = 0
        for job in self.store.list_jobs(limit=100):
            st = job.get("status")
            jid = job["id"]
            if st == "ready" and job.get("mode") == "interactive_vm":
                cfg_path = self.store.session_config_path(jid)
                if cfg_path.exists():
                    self._start_gpu_monitor(jid)
                    resumed += 1
            elif st in _INFLIGHT_STATES:
                self.store.append_log(jid, "[ctrain] Daemon restarted while job was in progress.")
                self.store.update_job(
                    jid,
                    status="failed",
                    error="Daemon restarted while job was in progress",
                    finished_at=utc_now(),
                )
                cleaned += 1
        return {"resumed_monitors": resumed, "cleaned_inflight": cleaned}

    def resume_active_monitors(self) -> int:
        return self.recover_on_startup()["resumed_monitors"]

    def _sample_gpu_internal(
        self,
        job_id: str,
        *,
        skip_if_busy: bool = False,
        ensure_sidecar: bool = False,
    ) -> tuple[str, dict[str, Any] | None]:
        """Return `(status, sample)` where status is `'ok' | 'unchanged' | 'busy' | 'lost' | 'error'`."""
        job = self.store.get_job(job_id)
        if not job:
            return "error", None
        if not _is_gpu_hardware(job.get("hardware", "")):
            return "error", None
        cfg_path = self.store.session_config_path(job_id)
        if not cfg_path.exists():
            return "error", None

        # Fast zero-contention path: pure HTTP Contents API read of VM GPU sidecar
        if self.bridge is not None:
            rt = self.bridge.get(job_id, job["session_name"], cfg_path)
            try:
                sample = rt.read_gpu_sidecar()
                if sample is None and ensure_sidecar:
                    rt.ensure_gpu_sidecar()
                    time.sleep(0.8)
                    sample = rt.read_gpu_sidecar()
                if sample is not None:
                    ts = str(sample.get("ts") or "")
                    if skip_if_busy and ts and self._last_sidecar_ts.get(job_id) == ts:
                        return "unchanged", sample
                    if ts:
                        self._last_sidecar_ts[job_id] = ts
                    self.store.append_metric(job_id, sample)
                    return "ok", sample
            except RuntimeLostError:
                return "lost", None
            except Exception:
                pass

            # Fallback to quick kernel probe only if sidecar isn't ready yet
            try:
                res = rt.execute(
                    "import json, subprocess\n"
                    "out = subprocess.check_output(['nvidia-smi', '--query-gpu=utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw', '--format=csv,noheader,nounits'], text=True).strip().splitlines()[0]\n"
                    "p = [x.strip() for x in out.split(',')]\n"
                    "def _f(v):\n"
                    "    try: return float(v)\n"
                    "    except Exception: return None\n"
                    "print('GPU_JSON=' + json.dumps({k: v for k, v in {'gpu_util': _f(p[0]), 'vram_used_mb': _f(p[1]), 'vram_total_mb': _f(p[2]), 'gpu_temp_c': _f(p[3]) if len(p)>3 else None, 'gpu_power_w': _f(p[4]) if len(p)>4 else None}.items() if v is not None}))\n",
                    idle_timeout=15.0,
                    total_timeout=20.0,
                    lock_timeout=0.0 if skip_if_busy else 3.0,
                )
            except KernelBusyError:
                return "busy", None
            except RuntimeLostError:
                return "lost", None
            except Exception:
                return "error", None

            for ln in res.stdout.splitlines():
                if ln.startswith("GPU_JSON="):
                    try:
                        data = json.loads(ln[9:])
                    except ValueError:
                        return "error", None
                    if data.get("gpu_util") is not None:
                        self.store.append_metric(job_id, data)
                        return "ok", data
            return "error", None

        # Subprocess fallback (used by mocked unit tests when bridge is None)
        klock = self._kernel_lock(job_id)
        acquired = klock.acquire(blocking=not skip_if_busy)
        if not acquired:
            return "busy", None
        try:
            probe = (
                "import json, subprocess\n"
                "try:\n"
                "    out = subprocess.check_output([\n"
                "        'nvidia-smi',\n"
                "        '--query-gpu=utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw',\n"
                "        '--format=csv,noheader,nounits',\n"
                "    ], text=True).strip().splitlines()[0]\n"
                "    parts = [p.strip() for p in out.split(',')]\n"
                "    def _f(v):\n"
                "        try:\n"
                "            return float(v)\n"
                "        except Exception:\n"
                "            return None\n"
                "    print('GPU_JSON=' + json.dumps({\n"
                "        'gpu_util': _f(parts[0]),\n"
                "        'vram_used_mb': _f(parts[1]),\n"
                "        'vram_total_mb': _f(parts[2]),\n"
                "        'gpu_temp_c': _f(parts[3]) if len(parts) > 3 else None,\n"
                "        'gpu_power_w': _f(parts[4]) if len(parts) > 4 else None,\n"
                "    }))\n"
                "except Exception as e:\n"
                "    print('GPU_ERR=' + str(e))\n"
            )
            res = self.client.exec_code(
                job["session_name"],
                probe,
                config_path=cfg_path,
                timeout=30,
                retries=1,
                check=False,
            )
            combined = f"{res.stdout}\n{res.stderr}"
            if "appears to be lost" in combined or ("not found" in combined.lower() and "session" in combined.lower()):
                return "lost", None
            for ln in res.stdout.splitlines():
                if ln.startswith("GPU_JSON="):
                    try:
                        data = json.loads(ln[9:])
                    except ValueError:
                        return "error", None
                    if data.get("gpu_util") is not None:
                        clean = {k: v for k, v in data.items() if v is not None}
                        self.store.append_metric(job_id, clean)
                        return "ok", clean
            return "error", None
        except Exception:
            return "error", None
        finally:
            klock.release()

    def sample_gpu_metrics(self, job_id: str, *, skip_if_busy: bool = False) -> dict[str, Any] | None:
        """Probe GPU metrics on an active Colab VM and record a telemetry sample."""
        job = self.store.get_job(job_id)
        if job and job.get("status") == "ready" and job.get("mode") == "interactive_vm":
            self._start_gpu_monitor(job_id)
        status, sample = self._sample_gpu_internal(job_id, skip_if_busy=skip_if_busy, ensure_sidecar=True)
        return sample if status in ("ok", "unchanged") else None

    def _validate_job_spec(self, spec: dict[str, Any], mode: str, preset: str) -> None:
        sync_dir_raw = str(spec.get("sync_dir") or "").strip()
        if sync_dir_raw and not Path(sync_dir_raw).expanduser().is_dir():
            raise ValueError(f"sync_dir does not exist: {sync_dir_raw}")
        req_raw = str(spec.get("requirements_path") or "").strip()
        if req_raw and not Path(req_raw).expanduser().is_file():
            raise ValueError(f"requirements_path not found: {req_raw}")
        ds_raw = str(spec.get("dataset_path") or "").strip()
        if ds_raw and not Path(ds_raw).expanduser().is_file():
            raise ValueError(f"dataset_path not found: {ds_raw}")
        dm_raw = str(spec.get("drive_model") or "").strip()
        if dm_raw:
            sanitize_model_name(dm_raw)

        if mode == "script_repo":
            sp_raw = str(spec.get("script_path") or "").strip()
            if not sp_raw:
                raise ValueError("script_path is required for script_repo mode")
            sp = Path(sp_raw).expanduser()
            if sync_dir_raw and not sp.is_absolute():
                cand = (Path(sync_dir_raw).expanduser().resolve() / sp_raw.removeprefix("./")).resolve()
                if not cand.is_file():
                    raise ValueError(f"script_path not found inside sync_dir: {sp_raw}")
            elif not sp.is_file():
                raise ValueError(f"script_path not found: {sp_raw}")
        elif mode == "notebook":
            nb_raw = str(spec.get("notebook_path") or "").strip()
            if not nb_raw:
                raise ValueError("notebook_path is required for notebook mode")
            if not Path(nb_raw).expanduser().is_file():
                raise ValueError(f"notebook_path not found: {nb_raw}")
        elif mode == "llm_preset":
            pp = dict(spec.get("preset_params") or spec)
            base_model = str(pp.get("base_model") or "").strip()
            dataset = str(pp.get("dataset") or "").strip()
            if not base_model and not dm_raw:
                raise ValueError("base_model or drive_model is required for llm_preset mode")
            if not dataset:
                raise ValueError("dataset is required for llm_preset mode")
            if dataset.startswith("/") and not Path(dataset).is_file():
                raise ValueError(f"dataset file not found: {dataset}")

    def submit_job(self, spec: dict[str, Any]) -> dict[str, Any]:
        mode = str(spec.get("mode") or "script_repo").strip()
        if mode not in ("script_repo", "llm_preset", "notebook", "interactive_vm"):
            raise ValueError(f"Unsupported mode: {mode!r}")
        hardware = normalize_hardware(str(spec.get("hardware") or "A100"))
        preset = str(spec.get("preset") or "").strip()
        if mode == "llm_preset" and preset not in ("llm-unsloth-qlora", "llm-hf-trl-lora"):
            preset = "llm-unsloth-qlora"
        self._validate_job_spec(spec, mode, preset)

        high_mem = bool(spec.get("high_mem", False)) and bool(HARDWARE_BY_ID[hardware]["high_mem_ok"])
        auto_stop = bool(spec.get("auto_stop", mode != "interactive_vm"))
        drive_sync = bool(spec.get("drive_sync", True))
        name = str(
            spec.get("name")
            or preset
            or Path(str(spec.get("script_path") or spec.get("notebook_path") or "colab-job")).stem
            or "colab-job"
        ).strip()[:80]
        session_name = str(spec.get("session_name") or "").strip()

        rec = self.store.create_job(
            name=name,
            mode=mode,
            preset=preset,
            hardware=hardware,
            high_mem=high_mem,
            auto_stop=auto_stop,
            drive_sync=drive_sync,
            config=spec,
            session_name=session_name,
        )
        job_id = rec["id"]
        stop_ev = threading.Event()
        with self._lock:
            self._stop_events[job_id] = stop_ev
            t = threading.Thread(target=self._run_job_thread, args=(job_id, stop_ev), daemon=True, name=f"ctrain-{job_id}")
            self._threads[job_id] = t
            t.start()
        return rec

    def _release_vm(self, job_id: str, session_name: str, cfg_path: Path) -> None:
        if self.bridge is not None:
            self.bridge.close_job(job_id)
        ep = _read_endpoint_from_config(cfg_path, session_name)
        if ep and self.control is not None:
            ok, msg = self.control.unassign_endpoint(ep)
            if ok:
                return
            self.store.append_log(job_id, f"[ctrain] Direct unassign fallback ({msg}); trying colab stop...")
        self.client.stop_session(session_name, config_path=cfg_path if cfg_path.exists() else None)

    def stop_job(self, job_id: str) -> dict[str, Any] | None:
        job = self.store.get_job(job_id)
        if not job:
            return None
        self._stop_gpu_monitor(job_id)
        with self._lock:
            ev = self._stop_events.get(job_id)
            if ev:
                ev.set()
            proc = self._active_procs.pop(job_id, None)
            if proc is not None:
                try:
                    proc.kill()
                except OSError:
                    pass
        if job["status"] in ("completed", "failed", "stopped"):
            return job
        self.store.append_log(job_id, "[ctrain] Stop requested by user — releasing Colab VM...")
        cfg_path = self.store.session_config_path(job_id)
        try:
            self._release_vm(job_id, job["session_name"], cfg_path)
            self.store.append_log(job_id, "[ctrain] Colab VM released.")
        except Exception as exc:
            self.store.append_log(job_id, f"[ctrain] Stop warning: {exc}")
        return self.store.update_job(job_id, status="stopped", finished_at=utc_now())

    def interrupt_job(self, job_id: str) -> bool:
        job = self.store.get_job(job_id)
        if not job or self.bridge is None:
            return False
        cfg_path = self.store.session_config_path(job_id)
        if not cfg_path.exists():
            return False
        rt = self.bridge.get(job_id, job["session_name"], cfg_path)
        return rt.interrupt()

    def exec_on_job(self, job_id: str, code: str, *, mode: str = "auto") -> dict[str, Any]:
        job = self.store.get_job(job_id)
        if not job:
            raise KeyError(f"Job {job_id!r} not found")
        if job["status"] not in _ACTIVE_EXEC_STATES:
            raise ValueError(f"Job {job_id} is not active (status={job['status']})")
        cfg_path = self.store.session_config_path(job_id)
        if not cfg_path.exists():
            raise ValueError(f"Session config missing for job {job_id}")

        resolved_mode, cleaned = classify_exec_input(code, mode)
        if not cleaned:
            raise ValueError("Command is empty")

        payload = _build_shell_wrapper(cleaned) if resolved_mode == "shell" else cleaned

        if self.bridge is not None:
            rt = self.bridge.get(job_id, job["session_name"], cfg_path)
            res = rt.execute(payload, idle_timeout=90.0, total_timeout=180.0, lock_timeout=5.0)
            stdout, stderr, ok, exit_code = res.stdout, res.stderr, res.ok, res.exit_code
        else:
            klock = self._kernel_lock(job_id)
            if not klock.acquire(timeout=5.0):
                raise KernelBusyError("Kernel busy with another operation")
            try:
                proc = self.client.exec_code(
                    job["session_name"],
                    payload,
                    config_path=cfg_path,
                    timeout=120,
                    retries=1,
                    check=False,
                )
            finally:
                klock.release()
            stdout = strip_ansi(proc.stdout)
            stderr = strip_ansi(proc.stderr)
            ok = proc.returncode == 0
            exit_code = proc.returncode

        if resolved_mode == "shell":
            rc_m = re.search(r"__CTRAIN_SHELL_RC__=(-?\d+)", stdout)
            if rc_m:
                exit_code = int(rc_m.group(1))
                ok = exit_code == 0
                stdout = re.sub(r"\n?__CTRAIN_SHELL_RC__=-?\d+\n?", "", stdout)

        # Persist to run.log so reload/SSE keeps exec history
        prefix = "$" if resolved_mode == "shell" else ">>>"
        log_chunk = f"{prefix} {cleaned}\n{stdout}{stderr}".rstrip("\n")
        self.store.append_log(job_id, log_chunk)

        return {
            "ok": ok,
            "mode": resolved_mode,
            "exit_code": exit_code,
            "stdout": stdout,
            "stderr": stderr,
        }

    def _build_chat_script(
        self,
        target_model_dir: str,
        messages: list[dict[str, str]],
        *,
        max_new_tokens: int,
        temperature: float,
        enable_thinking: bool,
        streaming: bool,
    ) -> str:
        msgs_json = json.dumps(messages, ensure_ascii=False)
        return f"""\
import importlib, json, os, subprocess, sys, threading, time
from pathlib import Path

if not os.environ.get('HF_TOKEN'):
    os.environ.setdefault('HF_HUB_DISABLE_IMPLICIT_TOKEN', '1')

import torch, transformers
from transformers import AutoConfig, AutoModelForCausalLM, AutoTokenizer, TextIteratorStreamer

_req_dir = {target_model_dir!r}
if not _req_dir:
    _root = Path('/content/models')
    _dirs = sorted([p for p in _root.iterdir() if p.is_dir()]) if _root.exists() else []
    if not _dirs:
        raise FileNotFoundError('No model directory found under /content/models')
    _req_dir = str(_dirs[0])
if not Path(_req_dir).is_dir():
    raise FileNotFoundError(f'Model directory not found: {{_req_dir}}')

_streaming = {bool(streaming)!r}
def _emit(obj):
    print('\\n__CTRAIN_EVT__' + json.dumps(obj, ensure_ascii=False), flush=True)

def _ensure_model_kernels(_mdir):
    _cf = Path(_mdir) / 'config.json'
    if not _cf.is_file():
        return
    try:
        _c = json.loads(_cf.read_text(encoding='utf-8'))
    except Exception:
        return
    _need = []
    _qc = _c.get('quantization_config') or {{}}
    _qm = str(_qc.get('quant_method') or '').lower() if isinstance(_qc, dict) else ''
    _need_kernels = 'fp8' in _qm
    if _need_kernels:
        import transformers.utils.import_utils as _iu
        if not _iu.is_kernels_available():
            _need.append('kernels>=0.17.2,<0.18.0')
    _mtype = str(_c.get('model_type') or '').lower()
    _ltypes = _c.get('layer_types') or []
    _need_fla = (isinstance(_ltypes, list) and any('linear_attention' in str(t).lower() for t in _ltypes)) or _mtype in ('qwen3_next', 'qwen3_5')
    if _need_fla and importlib.util.find_spec('fla') is None:
        _need.append('flash-linear-attention')
    if _need:
        if _streaming:
            _emit({{'type': 'status', 'text': f"Installing runtime kernels ({{', '.join(_need)}})…"}})
        subprocess.run([sys.executable, '-m', 'pip', 'install', '-q', *_need], check=True)
        importlib.invalidate_caches()
        if _need_kernels:
            import transformers.utils.import_utils as _iu
            if hasattr(_iu.is_kernels_available, 'cache_clear'):
                _iu.is_kernels_available.cache_clear()
            import transformers.integrations.hub_kernels as _hk
            importlib.reload(_hk)
            try:
                import transformers.integrations.finegrained_fp8 as _ffp8
                _ffp8.lazy_load_kernel = _hk.lazy_load_kernel
                _ffp8._FINEGRAINED_FP8 = None
            except Exception:
                pass

_cache = globals().setdefault('_CTRAIN_CHAT_CACHE', {{}})
_load_sec = 0.0
if _cache.get('model_dir') != _req_dir:
    _ensure_model_kernels(_req_dir)
    if _streaming:
        _emit({{'type': 'status', 'text': f'Loading {{Path(_req_dir).name}} into GPU VRAM…'}})
    _t0 = time.monotonic()
    if _cache.get('model') is not None:
        del _cache['model']
        if torch.cuda.is_available():
            torch.cuda.empty_cache()
    _tok = AutoTokenizer.from_pretrained(_req_dir, trust_remote_code=True)
    _cfg = AutoConfig.from_pretrained(_req_dir, trust_remote_code=True)
    _archs = getattr(_cfg, 'architectures', None) or []
    _cls = None
    for _a in _archs:
        _cls = getattr(transformers, _a, None)
        if _cls is not None:
            break
    if _cls is None:
        _cls = AutoModelForCausalLM
    try:
        _model = _cls.from_pretrained(_req_dir, device_map='auto', dtype='auto', trust_remote_code=True)
    except TypeError:
        _model = _cls.from_pretrained(_req_dir, device_map='auto', torch_dtype='auto', trust_remote_code=True)
    _model.eval()
    _cache.clear()
    _cache.update({{'model_dir': _req_dir, 'tok': _tok, 'model': _model}})
    _load_sec = round(time.monotonic() - _t0, 2)
else:
    _tok = _cache['tok']
    _model = _cache['model']

if _streaming:
    _emit({{'type': 'status', 'text': 'Generating…'}})

_messages = json.loads({msgs_json!r})
_enable_thinking = {bool(enable_thinking)!r}
if hasattr(_tok, 'apply_chat_template'):
    try:
        _prompt_text = _tok.apply_chat_template(
            _messages, tokenize=False, add_generation_prompt=True, enable_thinking=_enable_thinking
        )
    except TypeError:
        _prompt_text = _tok.apply_chat_template(_messages, tokenize=False, add_generation_prompt=True)
else:
    _prompt_text = '\\n'.join(f"{{m.get('role','user')}}: {{m.get('content','')}}" for m in _messages) + '\\nassistant:'

_inputs = _tok([_prompt_text], return_tensors='pt')
_dev = getattr(_model, 'device', None) or next(_model.parameters()).device
_inputs = {{k: v.to(_dev) for k, v in _inputs.items()}}
_temp = {float(temperature)!r}
_gen_kwargs = {{'max_new_tokens': {int(max_new_tokens)!r}}}
if _temp > 0.0:
    _gen_kwargs.update({{'do_sample': True, 'temperature': _temp, 'top_p': 0.9}})
else:
    _gen_kwargs['do_sample'] = False

_t_gen = time.monotonic()
_chunks = []
_tok_count = 0
if _streaming:
    _streamer = TextIteratorStreamer(_tok, skip_prompt=True, skip_special_tokens=True)
    _gen_kwargs['streamer'] = _streamer
    _gen_err = []
    def _run_gen():
        try:
            with torch.inference_mode():
                _model.generate(**_inputs, **_gen_kwargs)
        except Exception as _e:
            _gen_err.append(_e)
        finally:
            try:
                _streamer.end()
            except Exception:
                pass
    _gt = threading.Thread(target=_run_gen, daemon=True)
    _gt.start()
    for _piece in _streamer:
        if _piece:
            _chunks.append(_piece)
            _emit({{'type': 'delta', 'text': _piece}})
    _gt.join()
    if _gen_err:
        raise _gen_err[0]
    _reply = ''.join(_chunks).strip()
    _tok_count = len(_tok.encode(_reply, add_special_tokens=False)) if _reply else 0
else:
    with torch.inference_mode():
        _out = _model.generate(**_inputs, **_gen_kwargs)
    _new_ids = _out[0][_inputs['input_ids'].shape[1]:]
    _tok_count = int(len(_new_ids))
    _reply = _tok.decode(_new_ids, skip_special_tokens=True).strip()

_gen_sec = round(time.monotonic() - _t_gen, 2)
print('\\nCHAT_JSON=' + json.dumps({{
    'ok': True,
    'reply': _reply,
    'model_dir': _req_dir,
    'load_sec': _load_sec,
    'gen_sec': _gen_sec,
    'tokens_generated': _tok_count,
}}, ensure_ascii=False), flush=True)
"""

    def _prepare_chat_target(self, job_id: str, messages: list[dict[str, str]], model_dir: str) -> tuple[dict[str, Any], Path, str]:
        job = self.store.get_job(job_id)
        if not job:
            raise KeyError(f"Job {job_id!r} not found")
        if job["status"] != "ready":
            raise ValueError(f"Job {job_id} is not ready (status={job['status']})")
        cfg_path = self.store.session_config_path(job_id)
        if not cfg_path.exists():
            raise RuntimeError(f"Session config not found for job {job_id}")
        if not messages:
            raise ValueError("messages must not be empty")
        cfg = job.get("config") or {}
        dm = str(cfg.get("drive_model") or "").strip()
        target_model_dir = model_dir.strip() or (f"/content/models/{sanitize_model_name(dm)}" if dm else "")
        return job, cfg_path, target_model_dir

    def _format_chat_meta(self, data: dict[str, Any], gpu_sample: dict[str, Any] | None) -> str:
        parts: list[str] = []
        if data.get("tokens_generated") is not None:
            parts.append(f"{data['tokens_generated']} tok")
        if data.get("gen_sec") is not None:
            parts.append(f"{data['gen_sec']}s")
        if data.get("load_sec"):
            parts.append(f"loaded {data['load_sec']}s")
        if gpu_sample and gpu_sample.get("vram_used_mb") is not None:
            parts.append(f"VRAM {round(float(gpu_sample['vram_used_mb']))} MB")
        return " · ".join(parts)

    def chat_on_job(
        self,
        job_id: str,
        messages: list[dict[str, str]],
        *,
        model_dir: str = "",
        max_new_tokens: int = 512,
        temperature: float = 0.7,
        enable_thinking: bool = False,
        persist: bool = True,
    ) -> dict[str, Any]:
        """Run multi-turn chat against a Drive-loaded model cached warm in the Colab GPU kernel."""
        job, cfg_path, target_model_dir = self._prepare_chat_target(job_id, messages, model_dir)
        chat_code = self._build_chat_script(
            target_model_dir,
            messages,
            max_new_tokens=max_new_tokens,
            temperature=temperature,
            enable_thinking=enable_thinking,
            streaming=False,
        )

        if self.bridge is not None:
            rt = self.bridge.get(job_id, job["session_name"], cfg_path)
            res = rt.execute(chat_code, idle_timeout=300.0, total_timeout=600.0, lock_timeout=5.0)
            stdout, stderr, rc = res.stdout, res.stderr, res.exit_code
        else:
            klock = self._kernel_lock(job_id)
            if not klock.acquire(timeout=5.0):
                raise KernelBusyError("Kernel busy with another operation")
            try:
                proc = self.client.exec_code(
                    job["session_name"],
                    chat_code,
                    config_path=cfg_path,
                    timeout=360,
                    retries=1,
                    check=False,
                )
            finally:
                klock.release()
            stdout, stderr, rc = proc.stdout, proc.stderr, proc.returncode

        for ln in reversed(stdout.splitlines()):
            if ln.startswith("CHAT_JSON="):
                try:
                    data = json.loads(ln[10:])
                except ValueError:
                    break
                for smp in data.get("gpu_samples") or []:
                    if isinstance(smp, dict) and smp.get("gpu_util") is not None:
                        self.store.append_metric(job_id, smp)
                gpu_smp = self.sample_gpu_metrics(job_id, skip_if_busy=True)
                if persist and messages:
                    last_u = messages[-1]
                    if last_u.get("role") == "user":
                        self.store.append_chat_message(job_id, "user", str(last_u.get("content") or ""))
                    self.store.append_chat_message(
                        job_id,
                        "assistant",
                        str(data.get("reply") or ""),
                        meta=self._format_chat_meta(data, gpu_smp),
                    )
                if gpu_smp and not data.get("gpu_samples"):
                    data["gpu_samples"] = [gpu_smp]
                return data

        err_text = strip_ansi((stderr or stdout or f"Chat execution failed (rc={rc})").strip())
        tail = "\n".join(err_text.splitlines()[-8:])
        return {"ok": False, "error": tail}

    def stream_chat_on_job(
        self,
        job_id: str,
        messages: list[dict[str, str]],
        *,
        model_dir: str = "",
        max_new_tokens: int = 512,
        temperature: float = 0.7,
        enable_thinking: bool = False,
        persist: bool = True,
    ) -> Iterator[dict[str, Any]]:
        """Yield live SSE events (`status`, `delta`, `done`, `error`) while streaming tokens from Colab."""
        job, cfg_path, target_model_dir = self._prepare_chat_target(job_id, messages, model_dir)
        if self.bridge is None:
            res = self.chat_on_job(
                job_id,
                messages,
                model_dir=model_dir,
                max_new_tokens=max_new_tokens,
                temperature=temperature,
                enable_thinking=enable_thinking,
                persist=persist,
            )
            if res.get("ok"):
                yield {"type": "delta", "text": res.get("reply", "")}
                yield {"type": "done", **res}
            else:
                yield {"type": "error", "error": res.get("error", "Chat failed")}
            return

        chat_code = self._build_chat_script(
            target_model_dir,
            messages,
            max_new_tokens=max_new_tokens,
            temperature=temperature,
            enable_thinking=enable_thinking,
            streaming=True,
        )
        ev_q: queue.Queue[dict[str, Any] | None] = queue.Queue()
        buf = [""]
        final_data: list[dict[str, Any]] = []

        def _on_output(stream_name: str, chunk: str) -> None:
            if stream_name != "stdout":
                return
            buf[0] += chunk
            while "\n" in buf[0]:
                line, buf[0] = buf[0].split("\n", 1)
                if line.startswith("__CTRAIN_EVT__"):
                    try:
                        ev_q.put(json.loads(line[14:]))
                    except ValueError:
                        pass
                elif line.startswith("CHAT_JSON="):
                    try:
                        final_data.append(json.loads(line[10:]))
                    except ValueError:
                        pass

        def _worker() -> None:
            try:
                rt = self.bridge.get(job_id, job["session_name"], cfg_path)
                res = rt.execute(
                    chat_code,
                    idle_timeout=300.0,
                    total_timeout=600.0,
                    lock_timeout=5.0,
                    on_output=_on_output,
                )
                # Flush trailing line without newline
                if buf[0].strip().startswith("CHAT_JSON="):
                    try:
                        final_data.append(json.loads(buf[0].strip()[10:]))
                    except ValueError:
                        pass
                if final_data:
                    data = final_data[-1]
                    gpu_smp = self.sample_gpu_metrics(job_id, skip_if_busy=True)
                    meta = self._format_chat_meta(data, gpu_smp)
                    data["meta"] = meta
                    if persist:
                        if messages and messages[-1].get("role") == "user":
                            self.store.append_chat_message(job_id, "user", str(messages[-1].get("content") or ""))
                        self.store.append_chat_message(job_id, "assistant", str(data.get("reply") or ""), meta=meta)
                    ev_q.put({"type": "done", **data})
                else:
                    err = strip_ansi((res.stderr or res.stdout or "Chat execution failed").strip())
                    tail = "\n".join(err.splitlines()[-8:])
                    ev_q.put({"type": "error", "error": tail})
            except Exception as exc:
                ev_q.put({"type": "error", "error": str(exc)})
            finally:
                ev_q.put(None)

        threading.Thread(target=_worker, daemon=True, name=f"ctrain-chat-{job_id}").start()

        while True:
            try:
                item = ev_q.get(timeout=8.0)
            except queue.Empty:
                yield {"type": "ping"}
                continue
            if item is None:
                break
            yield item

    def _run_kernel_code(
        self,
        job_id: str,
        session: str,
        cfg_path: Path,
        code: str,
        *,
        timeout: int = 300,
        check: bool = True,
        on_line: Any = None,
        on_proc: Any = None,
    ) -> tuple[bool, str, str]:
        """Run code on Colab via persistent RuntimeBridge when available, else ColabClient."""
        if self.bridge is not None:
            rt = self.bridge.get(job_id, session, cfg_path)
            line_buf = [""]

            def _on_out(_stream: str, chunk: str) -> None:
                if not on_line:
                    return
                line_buf[0] += chunk
                while "\n" in line_buf[0]:
                    ln, line_buf[0] = line_buf[0].split("\n", 1)
                    if ln.strip():
                        on_line(strip_ansi(ln))

            res = rt.execute(
                code,
                idle_timeout=float(timeout),
                total_timeout=float(max(timeout, 60)) + 60.0,
                lock_timeout=30.0,
                on_output=_on_out if on_line else None,
            )
            if on_line and line_buf[0].strip():
                on_line(strip_ansi(line_buf[0]))
            if check and not res.ok:
                err_tail = (res.stderr or res.stdout or res.error_value or "Remote execution failed").strip().splitlines()
                raise RuntimeError(err_tail[-1][:300] if err_tail else "Remote execution failed")
            return res.ok, res.stdout, res.stderr

        proc = self.client.exec_code(
            session,
            code,
            config_path=cfg_path,
            timeout=timeout,
            retries=1,
            check=check,
            on_line=on_line,
            on_proc=on_proc,
        )
        return proc.returncode == 0, proc.stdout, proc.stderr

    def _detect_hardware(self, job_id: str, session: str, cfg_path: Path, on_proc: Any = None) -> str:
        probe = (
            "import subprocess, os\n"
            "try:\n"
            "    out = subprocess.check_output(['nvidia-smi', '--query-gpu=name,memory.total', '--format=csv,noheader'], text=True).strip()\n"
            "    print('HW=' + out)\n"
            "except Exception:\n"
            "    tpu = os.environ.get('COLAB_TPU_ADDR') or os.environ.get('TPU_NAME') or ''\n"
            "    print('HW=' + (f'TPU ({tpu})' if tpu else 'CPU Runtime'))\n"
        )
        _ok, stdout, _stderr = self._run_kernel_code(
            job_id, session, cfg_path, probe, timeout=90, check=False, on_proc=on_proc
        )
        for ln in stdout.splitlines():
            if ln.startswith("HW="):
                return ln[3:].strip()
        return ""

    def _set_active_proc(self, job_id: str, proc: Any) -> None:
        with self._lock:
            if proc is None:
                self._active_procs.pop(job_id, None)
            else:
                self._active_procs[job_id] = proc

    def _load_drive_model_into_vm(self, job_id: str, session: str, cfg_path: Path, drive_model: str) -> str:
        """Pull a model folder from Google Drive AI-Models directly into /content/models/<model> inside Colab."""
        model_name = sanitize_model_name(drive_model)
        remote_dir = f"/content/models/{model_name}"
        if not self.rclone_conf.exists():
            raise FileNotFoundError(f"rclone config not found on host: {self.rclone_conf}")
        self.store.append_log(
            job_id,
            f"[ctrain] Pulling '{model_name}' from Google Drive ({self.ai_models_remote}/{model_name}) -> {remote_dir}...",
        )

        def on_proc(p: Any) -> None:
            self._set_active_proc(job_id, p)

        if self.bridge is not None:
            self.bridge.get(job_id, session, cfg_path).upload_file(self.rclone_conf, "/content/.ctrain/.rclone.conf")
        else:
            self.client.upload(session, self.rclone_conf, "/content/.ctrain/.rclone.conf", config_path=cfg_path, on_proc=on_proc)
        pull_code = f"""\
import os, shutil, subprocess
from pathlib import Path

conf = Path('/content/.ctrain/.rclone.conf')
dst = Path({remote_dir!r})
dst.mkdir(parents=True, exist_ok=True)
try:
    os.chmod(conf, 0o600)
    if shutil.which('rclone') is None:
        print('Installing rclone...', flush=True)
        subprocess.check_call('apt-get -qq update && apt-get -qq install -y rclone', shell=True)
    cmd = [
        'rclone', '--config', str(conf), 'copy',
        '--transfers', '8', '--fast-list', '--stats', '5s', '--stats-one-line', '-v',
        {f'{self.ai_models_remote}/{model_name}'!r}, str(dst),
    ]
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    assert p.stdout is not None
    for line in p.stdout:
        line = line.strip()
        if line:
            print(line, flush=True)
    rc = p.wait()
    if rc != 0:
        raise RuntimeError(f'rclone copy exited with rc={{rc}}')
    files = [p for p in dst.rglob('*') if p.is_file()]
    total_gb = sum(p.stat().st_size for p in files) / (1024**3)
    print(f'MODEL_LOADED={{len(files)}} files ({{total_gb:.2f}} GB) at {{dst}}', flush=True)
finally:
    conf.unlink(missing_ok=True)

helper = Path('/content/use_model.py')
_ = helper.write_text('''#!/usr/bin/env python3
\"\"\"Quick inference helper for Drive-loaded model at {remote_dir}.\"\"\"
import sys, torch, transformers
from transformers import AutoConfig, AutoModelForCausalLM, AutoTokenizer

MODEL_DIR = {remote_dir!r}
prompt = " ".join(sys.argv[1:]) or "Explain what you can do in 3 concise bullet points."
print(f"Loading {{MODEL_DIR}}...", flush=True)
tok = AutoTokenizer.from_pretrained(MODEL_DIR, trust_remote_code=True)
cfg = AutoConfig.from_pretrained(MODEL_DIR, trust_remote_code=True)
cls = next((getattr(transformers, a, None) for a in (getattr(cfg, "architectures", None) or []) if getattr(transformers, a, None)), AutoModelForCausalLM)
try:
    model = cls.from_pretrained(MODEL_DIR, device_map="auto", dtype="auto", trust_remote_code=True)
except TypeError:
    model = cls.from_pretrained(MODEL_DIR, device_map="auto", torch_dtype="auto", trust_remote_code=True)
messages = [{{"role": "user", "content": prompt}}]
text = tok.apply_chat_template(messages, tokenize=False, add_generation_prompt=True) if hasattr(tok, "apply_chat_template") else prompt
inputs = tok([text], return_tensors="pt").to(model.device)
out = model.generate(**inputs, max_new_tokens=256)
print(tok.decode(out[0][inputs.input_ids.shape[1]:], skip_special_tokens=True))
''', encoding='utf-8')
"""
        self._run_kernel_code(
            job_id,
            session,
            cfg_path,
            pull_code,
            timeout=1200,
            check=True,
            on_line=lambda ln: self.store.append_log(job_id, f"[ctrain] {ln}"),
            on_proc=on_proc,
        )
        return remote_dir

    def _collect_outputs(self, job_id: str, session: str, cfg_path: Path, drive_sync: bool) -> None:
        self.store.update_job(job_id, status="collecting")
        self.store.append_log(job_id, "[ctrain] Archiving /content/outputs for download...")
        pack_code = (
            "import tarfile\n"
            "from pathlib import Path\n"
            "out = Path('/content/outputs')\n"
            "files = [p for p in out.rglob('*') if p.is_file()] if out.exists() else []\n"
            "if files:\n"
            "    with tarfile.open('/content/.ctrain_outputs.tar.gz', 'w:gz') as tf:\n"
            "        for p in sorted(files):\n"
            "            tf.add(p, arcname=str(p.relative_to(out)))\n"
            "    print(f'PACKED={len(files)}')\n"
            "else:\n"
            "    print('PACKED=0')\n"
        )

        def on_proc(p: Any) -> None:
            self._set_active_proc(job_id, p)

        _ok, stdout, _stderr = self._run_kernel_code(
            job_id, session, cfg_path, pack_code, timeout=180, check=False, on_proc=on_proc
        )
        packed = 0
        for ln in stdout.splitlines():
            if ln.startswith("PACKED="):
                try:
                    packed = int(ln.split("=", 1)[1].strip())
                except ValueError:
                    packed = 0
        if packed > 0:
            adir = self.store.artifacts_dir(job_id)
            with tempfile.TemporaryDirectory() as tmpd:
                local_tar = Path(tmpd) / "outputs.tar.gz"
                self.client.download(session, "/content/.ctrain_outputs.tar.gz", local_tar, config_path=cfg_path, on_proc=on_proc)
                with tarfile.open(local_tar, "r:gz") as tf:
                    tf.extractall(adir, filter="data")
            self.store.append_log(job_id, f"[ctrain] Downloaded {packed} artifact file(s) to {adir}")
            if drive_sync:
                dpath = _sync_artifacts_to_drive(adir, job_id, self.gdrive_models_dir)
                if dpath:
                    self.store.update_job(job_id, drive_path=dpath)
                    self.store.append_log(job_id, f"[ctrain] Mirrored artifacts to Google Drive: {dpath}")
        else:
            self.store.append_log(job_id, "[ctrain] No files written to /content/outputs.")

    def _run_job_thread(self, job_id: str, stop_ev: threading.Event) -> None:
        job = self.store.get_job(job_id)
        if not job:
            return
        cfg = job.get("config") or {}
        mode = job["mode"]
        session = job["session_name"]
        cfg_path = self.store.session_config_path(job_id)
        auto_stop = bool(job["auto_stop"])
        drive_sync = bool(job["drive_sync"])
        vm_created = False

        try:
            # 1. Provision Colab VM (either persistent GPU queue or immediate assign)
            queue_mode = bool(cfg.get("queue_until_ready"))
            max_wait_sec = float(cfg.get("max_wait_sec") or 7200.0)
            queue_poll_sec = float(cfg.get("queue_poll_sec") or 15.0)
            fb_hw: list[str] = [str(x).strip() for x in (cfg.get("fallback_hardware") or []) if str(x).strip()]
            pool_list = [job["hardware"], *fb_hw]

            self.store.update_job(job_id, status="queued" if queue_mode else "provisioning", started_at=utc_now())
            if queue_mode:
                self.store.append_log(
                    job_id,
                    f"[ctrain] Queuing for Colab GPU pool={pool_list} high_mem={job['high_mem']} (max wait {int(max_wait_sec // 60)}m)...",
                )
            else:
                fb_note = f" fallback={fb_hw}" if fb_hw else ""
                self.store.append_log(
                    job_id,
                    f"[ctrain] Provisioning Colab VM session={session} hardware={job['hardware']} high_mem={job['high_mem']}{fb_note}...",
                )

            def _set_proc(p: Any) -> None:
                self._set_active_proc(job_id, p)

            def _log_line(ln: str) -> None:
                if ln.strip():
                    self.store.append_log(job_id, f"[colab] {ln}")

            url = ""
            if self.control is not None:
                assigned = self.control.assign_runtime(
                    session,
                    job["hardware"],
                    high_mem=bool(job["high_mem"]),
                    cfg_path=cfg_path,
                    fallback_hardware=fb_hw,
                    retries_per_hw=2 if fb_hw else 4,
                    retry_backoff_sec=3.0,
                    queue_until_ready=queue_mode,
                    max_wait_sec=max_wait_sec,
                    queue_poll_sec=queue_poll_sec,
                    stop_event=stop_ev,
                    on_line=_log_line,
                )
                vm_created = True
                url = self.control.colab_web_url(assigned.endpoint)
                actual_hw = "CPU" if assigned.accelerator.upper() == "NONE" else assigned.accelerator.upper()
                if actual_hw and actual_hw != job["hardware"]:
                    job["hardware"] = actual_hw
                    self.store.update_job(job_id, hardware=actual_hw)
            else:
                self.client.create_session(
                    session,
                    job["hardware"],
                    high_mem=bool(job["high_mem"]),
                    config_path=cfg_path,
                    on_line=_log_line,
                    on_proc=_set_proc,
                )
                vm_created = True
                url = self.client.get_url(session, config_path=cfg_path)
            self.store.update_job(job_id, status="provisioning")
            hw_detected = self._detect_hardware(job_id, session, cfg_path, on_proc=_set_proc)
            self.store.update_job(job_id, colab_url=url, gpu_detected=hw_detected or job["hardware"])
            self.store.append_log(job_id, f"[ctrain] Allocated runtime: {hw_detected or job['hardware']}")
            if url:
                self.store.append_log(job_id, f"[ctrain] Colab Web UI: {url}")

            if stop_ev.is_set():
                return

            # 2. Sync workspace / script / dataset
            self.store.update_job(job_id, status="syncing")
            self._run_kernel_code(
                job_id,
                session,
                cfg_path,
                "from pathlib import Path\n"
                "Path('/content/outputs').mkdir(parents=True, exist_ok=True)\n"
                "Path('/content/.ctrain').mkdir(parents=True, exist_ok=True)\n",
                timeout=60,
                on_proc=_set_proc,
            )

            # Start detached VM-side GPU sidecar & host REST monitor immediately for GPU runtimes
            if _is_gpu_hardware(job["hardware"]):
                if self.bridge is not None:
                    self.bridge.get(job_id, session, cfg_path).ensure_gpu_sidecar()
                self._start_gpu_monitor(job_id)

            sync_dir_raw = str(cfg.get("sync_dir") or "").strip()
            if sync_dir_raw:
                sync_dir = Path(sync_dir_raw).expanduser().resolve()
                if not sync_dir.is_dir():
                    raise FileNotFoundError(f"sync_dir does not exist: {sync_dir}")
                with tempfile.TemporaryDirectory() as tmpd:
                    tar_p = Path(tmpd) / "workspace.tar.gz"
                    nfiles = pack_workspace_tarball(sync_dir, tar_p)
                    self.store.append_log(job_id, f"[ctrain] Uploading workspace {sync_dir} ({nfiles} files, {tar_p.stat().st_size:,} B)...")
                    self.client.upload(session, tar_p, "/content/.ctrain/workspace.tar.gz", config_path=cfg_path, on_proc=_set_proc)
                self._run_kernel_code(
                    job_id,
                    session,
                    cfg_path,
                    "import tarfile\nfrom pathlib import Path\n"
                    "Path('/content/work').mkdir(parents=True, exist_ok=True)\n"
                    "with tarfile.open('/content/.ctrain/workspace.tar.gz', 'r:gz') as tf:\n"
                    "    tf.extractall('/content/work', filter='data')\n"
                    "Path('/content/.ctrain/workspace.tar.gz').unlink(missing_ok=True)\n",
                    timeout=180,
                    on_proc=_set_proc,
                )

            dataset_path_raw = str(cfg.get("dataset_path") or "").strip()
            if dataset_path_raw and Path(dataset_path_raw).expanduser().is_file():
                dp = Path(dataset_path_raw).expanduser().resolve()
                remote_ds = f"/content/data/{dp.name}"
                self._run_kernel_code(
                    job_id, session, cfg_path, "from pathlib import Path; Path('/content/data').mkdir(exist_ok=True)", timeout=45, on_proc=_set_proc
                )
                self.store.append_log(job_id, f"[ctrain] Uploading dataset {dp.name} ({dp.stat().st_size:,} B)...")
                self.client.upload(session, dp, remote_ds, config_path=cfg_path, on_proc=_set_proc)

            drive_model_raw = str(cfg.get("drive_model") or "").strip()
            loaded_model_dir = ""
            if drive_model_raw:
                loaded_model_dir = self._load_drive_model_into_vm(job_id, session, cfg_path, drive_model_raw)

            # 3. Install dependencies
            packages: list[str] = [str(p).strip() for p in (cfg.get("packages") or []) if str(p).strip()]
            req_path_raw = str(cfg.get("requirements_path") or "").strip()
            if drive_model_raw:
                for p in _detect_model_runtime_packages(drive_model_raw):
                    if p not in packages:
                        packages.append(p)
            if mode == "llm_preset":
                preset_meta = PRESET_BY_ID.get(job["preset"], {})
                for p in preset_meta.get("default_packages") or []:
                    if p not in packages:
                        packages.append(p)

            if packages or req_path_raw:
                self.store.update_job(job_id, status="installing")
                req_file = Path(req_path_raw).expanduser().resolve() if req_path_raw else None
                if req_file and not req_file.is_file():
                    raise FileNotFoundError(f"requirements_path not found: {req_file}")
                self.store.append_log(
                    job_id,
                    f"[ctrain] Installing dependencies (req={req_file.name if req_file else 'none'}, packages={packages})...",
                )
                if self.bridge is not None:
                    pip_args: list[str] = []
                    if req_file:
                        remote_req = f"/content/.ctrain/{req_file.name}"
                        self.bridge.get(job_id, session, cfg_path).upload_file(req_file, remote_req)
                        pip_args.extend(["-r", remote_req])
                    pip_args.extend(packages)
                    install_code = (
                        "import shutil, subprocess, sys\n"
                        f"pkg_args = {pip_args!r}\n"
                        "cmds = [['uv', 'pip', 'install', '--system', *pkg_args], [sys.executable, '-m', 'pip', 'install', *pkg_args]]\n"
                        "if shutil.which('uv') is None:\n"
                        "    cmds = cmds[1:]\n"
                        "last_rc = 1\n"
                        "for cmd in cmds:\n"
                        "    print('Running: ' + ' '.join(cmd), flush=True)\n"
                        "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)\n"
                        "    assert p.stdout is not None\n"
                        "    for ln in p.stdout:\n"
                        "        ln = ln.rstrip()\n"
                        "        if ln:\n"
                        "            print(ln, flush=True)\n"
                        "    last_rc = p.wait()\n"
                        "    if last_rc == 0:\n"
                        "        print('Package installation complete.', flush=True)\n"
                        "        break\n"
                        "if last_rc != 0:\n"
                        "    raise RuntimeError(f'Package installation failed (rc={last_rc})')\n"
                    )
                    self._run_kernel_code(
                        job_id,
                        session,
                        cfg_path,
                        install_code,
                        timeout=600,
                        check=True,
                        on_line=_log_line,
                        on_proc=_set_proc,
                    )
                else:
                    self.client.install(
                        session,
                        packages=packages or None,
                        requirements_file=req_file,
                        config_path=cfg_path,
                        on_line=_log_line,
                        on_proc=_set_proc,
                    )

            if stop_ev.is_set():
                return

            # 4. Execute by mode
            if mode == "interactive_vm":
                startup = str(cfg.get("startup_cmd") or "").strip()
                if startup:
                    self.store.append_log(job_id, f"[ctrain] Running startup command: {startup}")
                    _ok, sout, serr = self._run_kernel_code(
                        job_id,
                        session,
                        cfg_path,
                        _build_shell_wrapper(startup),
                        timeout=120,
                        check=False,
                        on_proc=_set_proc,
                    )
                    cleaned_out = re.sub(r"\n?__CTRAIN_SHELL_RC__=-?\d+\n?", "", f"{sout}{serr}").strip()
                    if cleaned_out:
                        self.store.append_log(job_id, cleaned_out)
                self.store.update_job(job_id, status="ready")
                self._start_gpu_monitor(job_id)
                if loaded_model_dir:
                    self.store.append_log(
                        job_id,
                        f"[ctrain] Model ready at {loaded_model_dir} — chat in Run Inspector or run: python3 /content/use_model.py \"Hello!\"",
                    )
                self.store.append_log(
                    job_id,
                    f"[ctrain] Interactive VM is READY. Attach via Web UI or run: colab --auth=adc --config {cfg_path} ssh -s {session}",
                )
                auto_stop = False
                return

            if mode == "notebook":
                nb_raw = str(cfg.get("notebook_path") or "").strip()
                nb_path = Path(nb_raw).expanduser().resolve()
                if not nb_path.is_file():
                    raise FileNotFoundError(f"Notebook not found: {nb_path}")
                self.store.update_job(job_id, status="running")
                self.store.append_log(job_id, f"[ctrain] Executing notebook {nb_path.name}...")
                nb_res = self.client.exec_file(
                    session,
                    nb_path,
                    config_path=cfg_path,
                    on_line=lambda ln: self.store.append_log(job_id, ln),
                    on_proc=_set_proc,
                )
                out_nb = nb_path.with_name(f"{nb_path.stem}_output.ipynb")
                adir = self.store.artifacts_dir(job_id)
                if out_nb.exists():
                    shutil.copy2(out_nb, adir / out_nb.name)
                    self.store.append_log(job_id, f"[ctrain] Captured executed notebook: {out_nb.name}")
                self._collect_outputs(job_id, session, cfg_path, drive_sync)
                if drive_sync and out_nb.exists():
                    dpath = _sync_artifacts_to_drive(adir, job_id, self.gdrive_models_dir)
                    if dpath:
                        self.store.update_job(job_id, drive_path=dpath)
                final_status = "completed" if nb_res.returncode == 0 else "failed"
                self.store.update_job(
                    job_id,
                    status=final_status,
                    exit_code=nb_res.returncode,
                    finished_at=utc_now(),
                    error="" if nb_res.returncode == 0 else f"Notebook exited with rc={nb_res.returncode}",
                )
                return

            # script_repo or llm_preset -> upload target script and run detached with live telemetry polling
            run_cwd = "/content/work" if sync_dir_raw else "/content"
            if mode == "llm_preset":
                pp = dict(cfg.get("preset_params") or cfg)
                if loaded_model_dir:
                    pp["base_model"] = loaded_model_dir
                # Upload local dataset file if preset_params["dataset"] points to a host path
                pp_ds = str(pp.get("dataset") or "").strip()
                if pp_ds and Path(pp_ds).expanduser().is_file():
                    dp = Path(pp_ds).expanduser().resolve()
                    remote_ds = f"/content/data/{dp.name}"
                    self._run_kernel_code(
                        job_id, session, cfg_path, "from pathlib import Path; Path('/content/data').mkdir(exist_ok=True)", timeout=45, on_proc=_set_proc
                    )
                    self.store.append_log(job_id, f"[ctrain] Uploading preset dataset {dp.name} ({dp.stat().st_size:,} B)...")
                    self.client.upload(session, dp, remote_ds, config_path=cfg_path, on_proc=_set_proc)
                    pp["dataset"] = remote_ds
                script_text = generate_llm_training_script(job["preset"], pp)
                local_gen = self.store.run_dir(job_id) / "generated_train.py"
                local_gen.write_text(script_text, encoding="utf-8")
                self.client.upload(session, local_gen, "/content/.ctrain/train.py", config_path=cfg_path, on_proc=_set_proc)
                remote_script = "/content/.ctrain/train.py"
            else:
                sp_raw = str(cfg.get("script_path") or "").strip()
                if not sp_raw:
                    raise ValueError("script_path is required for script_repo mode")
                sp_local = Path(sp_raw).expanduser()
                if sync_dir_raw:
                    sync_dir_res = Path(sync_dir_raw).expanduser().resolve()
                    if not sp_local.is_absolute():
                        remote_script = f"/content/work/{sp_raw.removeprefix('./')}"
                    else:
                        try:
                            rel_sp = sp_local.resolve().relative_to(sync_dir_res)
                            remote_script = f"/content/work/{rel_sp.as_posix()}"
                        except ValueError:
                            if not sp_local.is_file():
                                raise FileNotFoundError(f"script_path not found: {sp_raw}") from None
                            self.client.upload(session, sp_local.resolve(), f"/content/.ctrain/{sp_local.name}", config_path=cfg_path, on_proc=_set_proc)
                            remote_script = f"/content/.ctrain/{sp_local.name}"
                elif sp_local.is_file():
                    self.client.upload(session, sp_local.resolve(), f"/content/.ctrain/{sp_local.name}", config_path=cfg_path, on_proc=_set_proc)
                    remote_script = f"/content/.ctrain/{sp_local.name}"
                else:
                    raise FileNotFoundError(f"script_path not found: {sp_raw}")

            script_args = shlex.split(str(cfg.get("script_args") or ""))
            extra_env = {str(k): str(v) for k, v in (cfg.get("env") or {}).items() if str(k).strip()}
            default_hf_tok = resolve_hf_token()
            if default_hf_tok and "HF_TOKEN" not in extra_env:
                extra_env["HF_TOKEN"] = default_hf_tok
            if loaded_model_dir:
                extra_env["CTRAIN_MODEL_DIR"] = loaded_model_dir
                extra_env["CTRAIN_MODEL_NAME"] = Path(loaded_model_dir).name
            cmd_list = ["python3", "-u", remote_script, *script_args]
            launch_code = (
                "import json, os, subprocess\n"
                "from pathlib import Path\n"
                "Path('/content/.ctrain').mkdir(parents=True, exist_ok=True)\n"
                "for fn in ('run.log', 'metrics.jsonl', 'exit_code.txt'):\n"
                "    (Path('/content/.ctrain') / fn).unlink(missing_ok=True)\n"
                f"env = {{**os.environ, **{json.dumps(extra_env)!s}, 'CTRAIN_METRICS_PATH': '/content/.ctrain/metrics.jsonl', 'CTRAIN_OUTPUT_DIR': '/content/outputs'}}\n"
                f"cmd = {json.dumps(cmd_list)}\n"
                f"cwd = {json.dumps(run_cwd)}\n"
                "wrapper = (\n"
                "    'import json, os, subprocess, sys; '\n"
                "    'fh = open(\"/content/.ctrain/run.log\", \"w\", encoding=\"utf-8\"); '\n"
                "    'p = subprocess.run(' + repr(cmd) + ', cwd=' + repr(cwd) + ', stdout=fh, stderr=subprocess.STDOUT); '\n"
                "    'fh.close(); '\n"
                "    'open(\"/content/.ctrain/exit_code.txt\", \"w\").write(str(p.returncode))'\n"
                ")\n"
                "proc = subprocess.Popen([os.sys.executable, '-c', wrapper], env=env, start_new_session=True)\n"
                "Path('/content/.ctrain/pid.txt').write_text(str(proc.pid))\n"
                "print(f'LAUNCHED_PID={proc.pid}')\n"
            )
            self.store.update_job(job_id, status="running")
            self.store.append_log(job_id, f"[ctrain] Launching detached process: {' '.join(cmd_list)} (cwd={run_cwd})")
            self._run_kernel_code(job_id, session, cfg_path, launch_code, timeout=90, on_proc=_set_proc)

            # 5. Live telemetry & log polling loop
            log_offset = 0
            metric_lines_seen = 0
            consecutive_poll_errors = 0
            while not stop_ev.is_set():
                poll_code = (
                    "import json, subprocess\n"
                    "from pathlib import Path\n"
                    f"log_off = {log_offset}\n"
                    f"m_seen = {metric_lines_seen}\n"
                    "lp = Path('/content/.ctrain/run.log')\n"
                    "chunk = ''\n"
                    "new_off = log_off\n"
                    "if lp.exists():\n"
                    "    data = lp.read_bytes()\n"
                    "    if len(data) > log_off:\n"
                    "        chunk = data[log_off:log_off+65536].decode('utf-8', errors='replace')\n"
                    "        new_off = log_off + len(data[log_off:log_off+65536])\n"
                    "mp = Path('/content/.ctrain/metrics.jsonl')\n"
                    "mlines = mp.read_text(encoding='utf-8', errors='replace').splitlines() if mp.exists() else []\n"
                    "new_metrics = mlines[m_seen:]\n"
                    "ec_p = Path('/content/.ctrain/exit_code.txt')\n"
                    "exit_code = int(ec_p.read_text().strip()) if ec_p.exists() and ec_p.read_text().strip() else None\n"
                    "gpu_util = vram_used = vram_total = gpu_temp = gpu_power = None\n"
                    "try:\n"
                    "    g = subprocess.check_output(['nvidia-smi', '--query-gpu=utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw', '--format=csv,noheader,nounits'], text=True).strip().splitlines()[0]\n"
                    "    parts = [x.strip() for x in g.split(',')]\n"
                    "    def _f(v):\n"
                    "        try: return float(v)\n"
                    "        except Exception: return None\n"
                    "    gpu_util, vram_used, vram_total = _f(parts[0]), _f(parts[1]), _f(parts[2])\n"
                    "    gpu_temp = _f(parts[3]) if len(parts) > 3 else None\n"
                    "    gpu_power = _f(parts[4]) if len(parts) > 4 else None\n"
                    "except Exception:\n"
                    "    pass\n"
                    "print('POLL_JSON=' + json.dumps({'chunk': chunk, 'new_off': new_off, 'new_metrics': new_metrics, 'm_total': len(mlines), 'exit_code': exit_code, 'gpu_util': gpu_util, 'vram_used_mb': vram_used, 'vram_total_mb': vram_total, 'gpu_temp_c': gpu_temp, 'gpu_power_w': gpu_power}))\n"
                )
                try:
                    _ok, p_stdout, p_stderr = self._run_kernel_code(
                        job_id, session, cfg_path, poll_code, timeout=60, check=False, on_proc=_set_proc
                    )
                except RuntimeLostError as exc:
                    raise RuntimeError(str(exc)) from exc
                except KernelBusyError:
                    stop_ev.wait(self.poll_interval_sec)
                    continue
                except Exception:
                    consecutive_poll_errors += 1
                    if consecutive_poll_errors >= 5:
                        raise RuntimeError("Lost connection to Colab runtime during training poll") from None
                    stop_ev.wait(self.poll_interval_sec)
                    continue

                if "appears to be lost" in f"{p_stdout}\n{p_stderr}":
                    raise RuntimeError("Colab runtime session was lost during training")

                payload: dict[str, Any] | None = None
                for ln in p_stdout.splitlines():
                    if ln.startswith("POLL_JSON="):
                        try:
                            payload = json.loads(ln[10:])
                        except ValueError:
                            payload = None
                        break
                if payload:
                    consecutive_poll_errors = 0
                    log_offset = int(payload.get("new_off") or log_offset)
                    metric_lines_seen = int(payload.get("m_total") or metric_lines_seen)
                    chunk = str(payload.get("chunk") or "")
                    if chunk:
                        self.store.append_log(job_id, chunk)
                        for cln in chunk.splitlines():
                            parsed_m = extract_metrics_from_line(cln)
                            if parsed_m:
                                self.store.append_metric(job_id, parsed_m)
                    for ml in payload.get("new_metrics") or []:
                        parsed_m = extract_metrics_from_line(str(ml))
                        if parsed_m:
                            self.store.append_metric(job_id, parsed_m)
                    if payload.get("gpu_util") is not None:
                        gpu_m = {
                            "gpu_util": payload["gpu_util"],
                            "vram_used_mb": payload["vram_used_mb"],
                            "vram_total_mb": payload["vram_total_mb"],
                        }
                        if payload.get("gpu_temp_c") is not None:
                            gpu_m["gpu_temp_c"] = payload["gpu_temp_c"]
                        if payload.get("gpu_power_w") is not None:
                            gpu_m["gpu_power_w"] = payload["gpu_power_w"]
                        self.store.append_metric(job_id, gpu_m)
                    ec = payload.get("exit_code")
                    if ec is not None:
                        self._collect_outputs(job_id, session, cfg_path, drive_sync)
                        final_status = "completed" if int(ec) == 0 else "failed"
                        self.store.update_job(
                            job_id,
                            status=final_status,
                            exit_code=int(ec),
                            finished_at=utc_now(),
                            error="" if int(ec) == 0 else f"Training script exited with code {ec}",
                        )
                        self.store.append_log(job_id, f"[ctrain] Run finished with status={final_status} (exit_code={ec})")
                        break
                else:
                    consecutive_poll_errors += 1
                    if consecutive_poll_errors >= 5:
                        raise RuntimeError("Colab runtime stopped responding to training polls")
                stop_ev.wait(self.poll_interval_sec)

        except Exception as exc:
            if stop_ev.is_set():
                return
            self.store.append_log(job_id, f"[ctrain] ERROR: {exc}")
            self.store.update_job(job_id, status="failed", error=str(exc), finished_at=utc_now())
            auto_stop = True
        finally:
            if vm_created and auto_stop and not stop_ev.is_set():
                self._stop_gpu_monitor(job_id)
                self.store.append_log(job_id, f"[ctrain] Auto-stop enabled — releasing Colab VM session={session}...")
                try:
                    self._release_vm(job_id, session, cfg_path)
                    self.store.append_log(job_id, "[ctrain] Colab VM released.")
                except Exception as exc:
                    self.store.append_log(job_id, f"[ctrain] Auto-stop warning: {exc}")
            with self._lock:
                self._stop_events.pop(job_id, None)
                self._threads.pop(job_id, None)

    def _ensure_ready_for_action(self, job_id: str) -> tuple[dict[str, Any], Path]:
        job = self.store.get_job(job_id)
        if not job:
            raise KeyError(f"Job {job_id!r} not found")
        if job["status"] != "ready":
            raise ValueError(f"GPU VM is not ready (status={job['status']})")
        cfg_path = self.store.session_config_path(job_id)
        if not cfg_path.exists():
            raise RuntimeError(f"Session config not found for job {job_id}")
        with self._lock:
            existing_t = self._threads.get(job_id)
            if existing_t is not None and existing_t.is_alive():
                raise KernelBusyError("Another operation is already running on this GPU VM")
        return job, cfg_path

    def host_model_on_job(
        self,
        job_id: str,
        drive_model: str,
        *,
        packages: list[str] | None = None,
    ) -> dict[str, Any]:
        """Pull & prepare a Google Drive AI model directly on an already-ready GPU VM."""
        job, cfg_path = self._ensure_ready_for_action(job_id)
        safe_model = sanitize_model_name(drive_model)
        pkgs = [str(p).strip() for p in (packages if packages is not None else ["transformers", "accelerate"]) if str(p).strip()]
        for extra_pkg in _detect_model_runtime_packages(safe_model):
            if extra_pkg not in pkgs:
                pkgs.append(extra_pkg)
        session = job["session_name"]

        new_cfg = dict(job.get("config") or {})
        new_cfg["drive_model"] = safe_model
        new_cfg["packages"] = pkgs
        updated = self.store.update_job(job_id, status="syncing", error="", config=new_cfg)
        assert updated is not None

        stop_ev = threading.Event()
        t = threading.Thread(
            target=self._host_model_thread,
            args=(job_id, session, cfg_path, safe_model, pkgs, stop_ev),
            daemon=True,
            name=f"ctrain-host-{job_id}",
        )
        with self._lock:
            self._stop_events[job_id] = stop_ev
            self._threads[job_id] = t
        t.start()
        return updated

    def _host_model_thread(
        self,
        job_id: str,
        session: str,
        cfg_path: Path,
        model_name: str,
        packages: list[str],
        stop_ev: threading.Event,
    ) -> None:
        def _set_proc(p: Any) -> None:
            self._set_active_proc(job_id, p)

        def _log_line(ln: str) -> None:
            if ln.strip():
                self.store.append_log(job_id, f"[colab] {ln}")

        try:
            remote_dir = self._load_drive_model_into_vm(job_id, session, cfg_path, model_name)
            if stop_ev.is_set():
                return
            if packages:
                self.store.update_job(job_id, status="installing")
                self.store.append_log(job_id, f"[ctrain] Ensuring dependencies ({packages})...")
                if self.bridge is not None:
                    install_code = (
                        "import shutil, subprocess, sys\n"
                        f"pkg_args = {packages!r}\n"
                        "cmds = [['uv', 'pip', 'install', '--system', *pkg_args], [sys.executable, '-m', 'pip', 'install', '-q', *pkg_args]]\n"
                        "if shutil.which('uv') is None:\n"
                        "    cmds = cmds[1:]\n"
                        "last_rc = 1\n"
                        "for cmd in cmds:\n"
                        "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)\n"
                        "    assert p.stdout is not None\n"
                        "    for ln in p.stdout:\n"
                        "        ln = ln.rstrip()\n"
                        "        if ln:\n"
                        "            print(ln, flush=True)\n"
                        "    last_rc = p.wait()\n"
                        "    if last_rc == 0:\n"
                        "        break\n"
                        "if last_rc != 0:\n"
                        "    raise RuntimeError(f'Package installation failed (rc={last_rc})')\n"
                    )
                    self._run_kernel_code(job_id, session, cfg_path, install_code, timeout=600, check=True, on_line=_log_line, on_proc=_set_proc)
                else:
                    self.client.install(session, packages=packages, config_path=cfg_path, on_line=_log_line, on_proc=_set_proc)
            if stop_ev.is_set():
                return
            self.store.append_log(job_id, f"[ctrain] Model '{model_name}' ready at {remote_dir} — Chat & OpenAI /v1 API active.")
            self.store.update_job(job_id, status="ready", error="")
            self._start_gpu_monitor(job_id)
        except Exception as exc:
            if stop_ev.is_set():
                return
            self.store.append_log(job_id, f"[ctrain] ERROR hosting model: {exc}")
            # Keep the live GPU VM usable in ready state so user can retry or switch tasks
            self.store.update_job(job_id, status="ready", error=str(exc))
        finally:
            with self._lock:
                self._stop_events.pop(job_id, None)
                self._threads.pop(job_id, None)

    def run_workload_on_job(self, job_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        """Run a training workload (llm_preset, script_repo, or notebook) directly on an already-ready GPU VM."""
        job, cfg_path = self._ensure_ready_for_action(job_id)
        mode = str(payload.get("mode") or "llm_preset").strip()
        if mode not in ("llm_preset", "script_repo", "notebook"):
            raise ValueError(f"Unsupported workload mode: {mode!r}")

        preset = str(payload.get("preset") or "").strip()
        if mode == "llm_preset" and preset not in PRESET_BY_ID:
            raise ValueError(f"Unknown preset {preset!r}. Available: {', '.join(PRESET_BY_ID)}")

        # Pre-flight validate paths
        validate_payload = {**payload, "mode": mode, "preset": preset}
        self._validate_job_payload(validate_payload)

        merged_cfg = dict(job.get("config") or {})
        for k in (
            "preset", "preset_params", "script_path", "notebook_path", "sync_dir",
            "requirements_path", "dataset_path", "drive_model", "packages", "script_args", "env",
        ):
            if k in payload and payload[k] is not None:
                merged_cfg[k] = payload[k]
        auto_stop = bool(payload.get("auto_stop", False))
        drive_sync = bool(payload.get("drive_sync", True))
        session = job["session_name"]

        updated = self.store.update_job(
            job_id,
            status="syncing",
            mode=mode,
            preset=preset,
            auto_stop=auto_stop,
            drive_sync=drive_sync,
            error="",
            exit_code=None,
            config=merged_cfg,
        )
        assert updated is not None

        stop_ev = threading.Event()
        t = threading.Thread(
            target=self._run_workload_on_live_vm_thread,
            args=(job_id, session, cfg_path, mode, preset, merged_cfg, drive_sync, auto_stop, stop_ev),
            daemon=True,
            name=f"ctrain-run-{job_id}",
        )
        with self._lock:
            self._stop_events[job_id] = stop_ev
            self._threads[job_id] = t
        t.start()
        return updated

    def _run_workload_on_live_vm_thread(
        self,
        job_id: str,
        session: str,
        cfg_path: Path,
        mode: str,
        preset: str,
        cfg: dict[str, Any],
        drive_sync: bool,
        auto_stop: bool,
        stop_ev: threading.Event,
    ) -> None:
        def _set_proc(p: Any) -> None:
            self._set_active_proc(job_id, p)

        def _log_line(ln: str) -> None:
            if ln.strip():
                self.store.append_log(job_id, f"[colab] {ln}")

        def _upload(local_p: Path, remote_p: str) -> None:
            if self.bridge is not None and local_p.stat().st_size <= 8 * 1024 * 1024:
                self.bridge.get(job_id, session, cfg_path).upload_file(local_p, remote_p)
            else:
                self.client.upload(session, local_p, remote_p, config_path=cfg_path, on_proc=_set_proc)

        try:
            self.store.append_log(job_id, f"[ctrain] Starting {mode} workload on live VM session={session}...")
            self._run_kernel_code(
                job_id,
                session,
                cfg_path,
                "from pathlib import Path\nPath('/content/outputs').mkdir(parents=True, exist_ok=True)\nPath('/content/.ctrain').mkdir(parents=True, exist_ok=True)\n",
                timeout=60,
                on_proc=_set_proc,
            )

            sync_dir_raw = str(cfg.get("sync_dir") or "").strip()
            if sync_dir_raw:
                sync_dir = Path(sync_dir_raw).expanduser().resolve()
                with tempfile.TemporaryDirectory() as tmpd:
                    tar_p = Path(tmpd) / "workspace.tar.gz"
                    nfiles = pack_workspace_tarball(sync_dir, tar_p)
                    self.store.append_log(job_id, f"[ctrain] Uploading workspace {sync_dir} ({nfiles} files)...")
                    _upload(tar_p, "/content/.ctrain/workspace.tar.gz")
                self._run_kernel_code(
                    job_id,
                    session,
                    cfg_path,
                    "import tarfile\nfrom pathlib import Path\nPath('/content/work').mkdir(parents=True, exist_ok=True)\n"
                    "with tarfile.open('/content/.ctrain/workspace.tar.gz', 'r:gz') as tf:\n"
                    "    tf.extractall('/content/work', filter='data')\n"
                    "Path('/content/.ctrain/workspace.tar.gz').unlink(missing_ok=True)\n",
                    timeout=180,
                    on_proc=_set_proc,
                )

            dataset_path_raw = str(cfg.get("dataset_path") or "").strip()
            if dataset_path_raw and Path(dataset_path_raw).expanduser().is_file():
                dp = Path(dataset_path_raw).expanduser().resolve()
                self._run_kernel_code(job_id, session, cfg_path, "from pathlib import Path; Path('/content/data').mkdir(exist_ok=True)", timeout=45, on_proc=_set_proc)
                self.store.append_log(job_id, f"[ctrain] Uploading dataset {dp.name}...")
                _upload(dp, f"/content/data/{dp.name}")

            drive_model_raw = str(cfg.get("drive_model") or "").strip()
            loaded_model_dir = ""
            if drive_model_raw:
                loaded_model_dir = self._load_drive_model_into_vm(job_id, session, cfg_path, drive_model_raw)

            packages: list[str] = [str(p).strip() for p in (cfg.get("packages") or []) if str(p).strip()]
            req_path_raw = str(cfg.get("requirements_path") or "").strip()
            if mode == "llm_preset":
                for p in (PRESET_BY_ID.get(preset, {}).get("default_packages") or []):
                    if p not in packages:
                        packages.append(p)

            if packages or req_path_raw:
                self.store.update_job(job_id, status="installing")
                req_file = Path(req_path_raw).expanduser().resolve() if req_path_raw else None
                self.store.append_log(job_id, f"[ctrain] Installing dependencies (req={req_file.name if req_file else 'none'}, packages={packages})...")
                if self.bridge is not None:
                    pip_args: list[str] = []
                    if req_file:
                        remote_req = f"/content/.ctrain/{req_file.name}"
                        _upload(req_file, remote_req)
                        pip_args.extend(["-r", remote_req])
                    pip_args.extend(packages)
                    install_code = (
                        "import shutil, subprocess, sys\n"
                        f"pkg_args = {pip_args!r}\n"
                        "cmds = [['uv', 'pip', 'install', '--system', *pkg_args], [sys.executable, '-m', 'pip', 'install', *pkg_args]]\n"
                        "if shutil.which('uv') is None:\n    cmds = cmds[1:]\n"
                        "last_rc = 1\n"
                        "for cmd in cmds:\n"
                        "    print('Running: ' + ' '.join(cmd), flush=True)\n"
                        "    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)\n"
                        "    assert p.stdout is not None\n"
                        "    for ln in p.stdout:\n"
                        "        ln = ln.rstrip()\n"
                        "        if ln: print(ln, flush=True)\n"
                        "    last_rc = p.wait()\n"
                        "    if last_rc == 0: break\n"
                        "if last_rc != 0: raise RuntimeError(f'Package installation failed (rc={last_rc})')\n"
                    )
                    self._run_kernel_code(job_id, session, cfg_path, install_code, timeout=600, check=True, on_line=_log_line, on_proc=_set_proc)
                else:
                    self.client.install(session, packages=packages or None, requirements_file=req_file, config_path=cfg_path, on_line=_log_line, on_proc=_set_proc)

            if stop_ev.is_set():
                return

            if mode == "notebook":
                nb_path = Path(str(cfg.get("notebook_path") or "")).expanduser().resolve()
                self.store.update_job(job_id, status="running")
                self.store.append_log(job_id, f"[ctrain] Executing notebook {nb_path.name}...")
                nb_res = self.client.run_notebook(
                    session, nb_path, config_path=cfg_path,
                    on_line=lambda ln: self.store.append_log(job_id, ln), on_proc=_set_proc,
                )
                out_nb = nb_path.with_name(f"{nb_path.stem}_output.ipynb")
                adir = self.store.artifacts_dir(job_id)
                if out_nb.exists():
                    shutil.copy2(out_nb, adir / out_nb.name)
                self._collect_outputs(job_id, session, cfg_path, drive_sync)
                next_st = ("completed" if nb_res.returncode == 0 else "failed") if auto_stop else "ready"
                self.store.update_job(
                    job_id, status=next_st, exit_code=nb_res.returncode,
                    error="" if nb_res.returncode == 0 else f"Notebook exited with rc={nb_res.returncode}",
                    finished_at=utc_now() if auto_stop else "",
                )
                return

            run_cwd = "/content/work" if sync_dir_raw else "/content"
            if mode == "llm_preset":
                pp = dict(cfg.get("preset_params") or cfg)
                if loaded_model_dir:
                    pp["base_model"] = loaded_model_dir
                pp_ds = str(pp.get("dataset") or "").strip()
                if pp_ds and Path(pp_ds).expanduser().is_file():
                    dp = Path(pp_ds).expanduser().resolve()
                    self._run_kernel_code(job_id, session, cfg_path, "from pathlib import Path; Path('/content/data').mkdir(exist_ok=True)", timeout=45, on_proc=_set_proc)
                    _upload(dp, f"/content/data/{dp.name}")
                    pp["dataset"] = f"/content/data/{dp.name}"
                script_text = generate_llm_training_script(preset, pp)
                local_gen = self.store.run_dir(job_id) / "generated_train.py"
                local_gen.write_text(script_text, encoding="utf-8")
                _upload(local_gen, "/content/.ctrain/train.py")
                remote_script = "/content/.ctrain/train.py"
            else:
                sp_raw = str(cfg.get("script_path") or "").strip()
                sp_local = Path(sp_raw).expanduser()
                if sync_dir_raw:
                    sync_dir_res = Path(sync_dir_raw).expanduser().resolve()
                    if not sp_local.is_absolute():
                        remote_script = f"/content/work/{sp_raw.removeprefix('./')}"
                    else:
                        try:
                            rel = sp_local.resolve().relative_to(sync_dir_res)
                            remote_script = f"/content/work/{rel}"
                        except ValueError:
                            _upload(sp_local.resolve(), f"/content/.ctrain/{sp_local.name}")
                            remote_script = f"/content/.ctrain/{sp_local.name}"
                else:
                    _upload(sp_local.resolve(), f"/content/.ctrain/{sp_local.name}")
                    remote_script = f"/content/.ctrain/{sp_local.name}"

            script_args = shlex.split(str(cfg.get("script_args") or ""))
            extra_env = {str(k): str(v) for k, v in (cfg.get("env") or {}).items() if str(k).strip()}
            default_hf_tok = resolve_hf_token()
            if default_hf_tok and "HF_TOKEN" not in extra_env:
                extra_env["HF_TOKEN"] = default_hf_tok
            if loaded_model_dir:
                extra_env["CTRAIN_MODEL_DIR"] = loaded_model_dir
                extra_env["CTRAIN_MODEL_NAME"] = Path(loaded_model_dir).name

            cmd_list = ["python3", "-u", remote_script, *script_args]
            launch_code = (
                "import json, os, subprocess\nfrom pathlib import Path\n"
                "Path('/content/.ctrain').mkdir(parents=True, exist_ok=True)\n"
                "for fn in ('run.log', 'metrics.jsonl', 'exit_code.txt'):\n"
                "    (Path('/content/.ctrain') / fn).unlink(missing_ok=True)\n"
                f"env = {{**os.environ, **{json.dumps(extra_env)!s}, 'CTRAIN_METRICS_PATH': '/content/.ctrain/metrics.jsonl', 'CTRAIN_OUTPUT_DIR': '/content/outputs'}}\n"
                f"cmd = {json.dumps(cmd_list)}\n"
                f"cwd = {json.dumps(run_cwd)}\n"
                "wrapper = (\n"
                "    'import json, os, subprocess, sys; '\n"
                "    'fh = open(\"/content/.ctrain/run.log\", \"w\", encoding=\"utf-8\"); '\n"
                "    'p = subprocess.run(' + repr(cmd) + ', cwd=' + repr(cwd) + ', stdout=fh, stderr=subprocess.STDOUT); '\n"
                "    'fh.close(); '\n"
                "    'open(\"/content/.ctrain/exit_code.txt\", \"w\").write(str(p.returncode))'\n"
                ")\n"
                "proc = subprocess.Popen([os.sys.executable, '-c', wrapper], env=env, start_new_session=True)\n"
                "Path('/content/.ctrain/pid.txt').write_text(str(proc.pid))\n"
                "print(f'LAUNCHED_PID={proc.pid}')\n"
            )
            self.store.update_job(job_id, status="running")
            self.store.append_log(job_id, f"[ctrain] Launching training: {' '.join(cmd_list)} (cwd={run_cwd})")
            self._run_kernel_code(job_id, session, cfg_path, launch_code, timeout=90, on_proc=_set_proc)

            log_offset = 0
            metric_lines_seen = 0
            consecutive_poll_errors = 0
            while not stop_ev.is_set():
                poll_code = (
                    "import json, subprocess\nfrom pathlib import Path\n"
                    f"off = {log_offset}\nm_seen = {metric_lines_seen}\n"
                    "lp = Path('/content/.ctrain/run.log')\nmp = Path('/content/.ctrain/metrics.jsonl')\nep = Path('/content/.ctrain/exit_code.txt')\n"
                    "chunk = ''\nnew_off = off\n"
                    "if lp.exists():\n    data = lp.read_bytes()\n    if len(data) > off:\n"
                    "        chunk = data[off:off+65536].decode('utf-8', errors='replace')\n        new_off = off + len(data[off:off+65536])\n"
                    "new_m = []\nm_total = m_seen\n"
                    "if mp.exists():\n    lines = mp.read_text(encoding='utf-8', errors='replace').splitlines()\n"
                    "    m_total = len(lines)\n    if m_total > m_seen: new_m = lines[m_seen:m_seen+200]\n"
                    "ec = int(ep.read_text().strip()) if ep.exists() and ep.read_text().strip() else None\n"
                    "gpu = {}\n"
                    "try:\n    g = subprocess.check_output(['nvidia-smi','--query-gpu=utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw','--format=csv,noheader,nounits'],text=True,timeout=4).strip().splitlines()[0].split(',')\n"
                    "    gpu = {'gpu_util': float(g[0]), 'vram_used_mb': float(g[1]), 'vram_total_mb': float(g[2]), 'gpu_temp_c': float(g[3]), 'gpu_power_w': float(g[4])}\n"
                    "except Exception: pass\n"
                    "print('POLL_JSON=' + json.dumps({'chunk': chunk, 'new_off': new_off, 'new_metrics': new_m, 'm_total': m_total, 'exit_code': ec, **gpu}))\n"
                )
                _p_ok, p_stdout, p_stderr = self._run_kernel_code(job_id, session, cfg_path, poll_code, timeout=60, check=False, on_proc=_set_proc)
                if "appears to be lost" in f"{p_stdout}\n{p_stderr}":
                    raise RuntimeError("Colab runtime session was lost during training")
                polled: dict[str, Any] | None = None
                for ln in p_stdout.splitlines():
                    if ln.startswith("POLL_JSON="):
                        try:
                            polled = json.loads(ln[10:])
                        except ValueError:
                            polled = None
                        break
                if polled:
                    consecutive_poll_errors = 0
                    log_offset = int(polled.get("new_off") or log_offset)
                    metric_lines_seen = int(polled.get("m_total") or metric_lines_seen)
                    chunk = str(polled.get("chunk") or "")
                    if chunk:
                        self.store.append_log(job_id, chunk)
                        for cln in chunk.splitlines():
                            parsed_m = extract_metrics_from_line(cln)
                            if parsed_m:
                                self.store.append_metric(job_id, parsed_m)
                    for ml in polled.get("new_metrics") or []:
                        parsed_m = extract_metrics_from_line(str(ml))
                        if parsed_m:
                            self.store.append_metric(job_id, parsed_m)
                    if polled.get("gpu_util") is not None:
                        self.store.append_metric(job_id, {k: polled[k] for k in ("gpu_util", "vram_used_mb", "vram_total_mb", "gpu_temp_c", "gpu_power_w") if polled.get(k) is not None})
                    ec = polled.get("exit_code")
                    if ec is not None:
                        self._collect_outputs(job_id, session, cfg_path, drive_sync)
                        ec_int = int(ec)
                        next_st = ("completed" if ec_int == 0 else "failed") if auto_stop else "ready"
                        self.store.update_job(
                            job_id, status=next_st, exit_code=ec_int,
                            finished_at=utc_now() if auto_stop else "",
                            error="" if ec_int == 0 else f"Training script exited with code {ec_int}",
                        )
                        self.store.append_log(job_id, f"[ctrain] Training finished (exit_code={ec_int}) — VM status={next_st}.")
                        break
                else:
                    consecutive_poll_errors += 1
                    if consecutive_poll_errors >= 5:
                        raise RuntimeError("Colab runtime stopped responding to training polls")
                stop_ev.wait(self.poll_interval_sec)
        except Exception as exc:
            if stop_ev.is_set():
                return
            self.store.append_log(job_id, f"[ctrain] ERROR running workload: {exc}")
            self.store.update_job(job_id, status="failed" if auto_stop else "ready", error=str(exc), finished_at=utc_now() if auto_stop else "")
        finally:
            if auto_stop and not stop_ev.is_set():
                self._stop_gpu_monitor(job_id)
                self.store.append_log(job_id, f"[ctrain] Auto-stop enabled — releasing Colab VM session={session}...")
                try:
                    self._release_vm(job_id, session, cfg_path)
                    self.store.append_log(job_id, "[ctrain] Colab VM released.")
                except Exception as exc:
                    self.store.append_log(job_id, f"[ctrain] Auto-stop warning: {exc}")
            with self._lock:
                self._stop_events.pop(job_id, None)
                self._threads.pop(job_id, None)

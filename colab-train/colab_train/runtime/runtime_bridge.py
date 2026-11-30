"""Persistent direct Jupyter runtime bridge for Colab VMs (WebSocket exec/chat + REST GPU sidecar)."""

from __future__ import annotations

import base64
import json
import os
import re
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx
from websockets.exceptions import ConnectionClosed, WebSocketException
from websockets.sync.client import ClientConnection
from websockets.sync.client import connect as ws_connect

from colab_train.runtime.colab_control import ColabControlPlane

_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_SIDECAR_SCRIPT = r"""
import json, os, subprocess, time
from datetime import datetime, timezone
from pathlib import Path

out_dir = Path('/content/.ctrain')
out_dir.mkdir(parents=True, exist_ok=True)
pid_file = out_dir / 'gpu_sidecar.pid'
if pid_file.exists():
    try:
        old_pid = int(pid_file.read_text().strip())
        os.kill(old_pid, 0)
        print(f'GPU_SIDECAR_ALREADY_RUNNING={old_pid}')
        raise SystemExit(0)
    except Exception:
        pass

daemon_code = '''
import json, os, subprocess, time
from datetime import datetime, timezone
from pathlib import Path

out_path = Path('/content/.ctrain/gpu.json')
tmp_path = Path('/content/.ctrain/gpu.json.tmp')
Path('/content/.ctrain/gpu_sidecar.pid').write_text(str(os.getpid()))

while True:
    try:
        raw = subprocess.check_output([
            'nvidia-smi',
            '--query-gpu=utilization.gpu,memory.used,memory.total,temperature.gpu,power.draw',
            '--format=csv,noheader,nounits',
        ], text=True, timeout=5).strip().splitlines()[0]
        parts = [p.strip() for p in raw.split(',')]
        def _f(v):
            try:
                return float(v)
            except Exception:
                return None
        sample = {
            'ts': datetime.now(timezone.utc).isoformat(),
            'gpu_util': _f(parts[0]),
            'vram_used_mb': _f(parts[1]),
            'vram_total_mb': _f(parts[2]),
            'gpu_temp_c': _f(parts[3]) if len(parts) > 3 else None,
            'gpu_power_w': _f(parts[4]) if len(parts) > 4 else None,
        }
        sample = {k: v for k, v in sample.items() if v is not None}
        tmp_path.write_text(json.dumps(sample), encoding='utf-8')
        os.replace(tmp_path, out_path)
    except Exception:
        pass
    time.sleep(2.0)
'''
script_path = out_dir / 'gpu_sidecar.py'
script_path.write_text(daemon_code, encoding='utf-8')
p = subprocess.Popen(
    ['python3', str(script_path)],
    stdin=subprocess.DEVNULL,
    stdout=subprocess.DEVNULL,
    stderr=subprocess.DEVNULL,
    start_new_session=True,
)
print(f'GPU_SIDECAR_STARTED={p.pid}')
""".strip()


def strip_ansi(text: str) -> str:
    return _ANSI_RE.sub("", text)


class KernelBusyError(RuntimeError):
    """Raised when another exec/chat operation already holds the job's kernel."""


class RuntimeLostError(RuntimeError):
    """Raised when the Colab assignment no longer exists."""


@dataclass
class ExecResult:
    ok: bool
    exit_code: int
    stdout: str
    stderr: str
    error_name: str = ""
    error_value: str = ""


class _JobRuntime:
    """Single persistent HTTP + WebSocket connection bound to one Colab job."""

    def __init__(
        self,
        job_id: str,
        session_name: str,
        cfg_path: Path,
        control: ColabControlPlane,
    ) -> None:
        self.job_id = job_id
        self.session_name = session_name
        self.cfg_path = cfg_path
        self.control = control
        self.exec_lock = threading.Lock()
        self._conn_lock = threading.Lock()
        self._ws: ClientConnection | None = None
        self._chdir_done = False

        self._http = httpx.Client(
            transport=httpx.HTTPTransport(local_address="0.0.0.0", retries=1),
            timeout=httpx.Timeout(15.0, connect=8.0),
        )

    def _read_session_entry(self) -> tuple[dict[str, Any], dict[str, Any]]:
        if not self.cfg_path.exists():
            raise FileNotFoundError(f"Session config not found: {self.cfg_path}")
        raw = json.loads(self.cfg_path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict) or not raw:
            raise RuntimeLostError(f"Session config is empty for job {self.job_id}")
        entry = raw.get(self.session_name)
        if not isinstance(entry, dict):
            # Fall back to first session entry in the isolated per-job file
            first_key = next(iter(raw))
            entry = raw[first_key]
            self.session_name = first_key
        if not isinstance(entry, dict) or not entry.get("url"):
            raise RuntimeLostError(f"Invalid session metadata for job {self.job_id}")
        return raw, entry

    def _write_session_entry(self, raw: dict[str, Any]) -> None:
        tmp = self.cfg_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(raw, indent=2), encoding="utf-8")
        os.replace(tmp, self.cfg_path)

    def _ensure_valid_proxy(self, *, force_refresh: bool = False) -> dict[str, Any]:
        raw, entry = self._read_session_entry()
        needs_refresh = force_refresh or not entry.get("token")
        exp_raw = str(entry.get("token_expires_at") or "").strip()
        if not needs_refresh and exp_raw:
            try:
                exp_dt = datetime.fromisoformat(exp_raw.replace("Z", "+00:00"))
                if (exp_dt - datetime.now(UTC)).total_seconds() < 300:
                    needs_refresh = True
            except ValueError:
                pass

        if needs_refresh:
            ep = str(entry.get("endpoint") or "").strip()
            if not ep:
                raise RuntimeLostError(f"Session {self.session_name} missing endpoint for token refresh")
            fresh = self.control.refresh_endpoint_proxy(ep)
            if fresh is None:
                raise RuntimeLostError(f"Colab assignment {ep} is no longer active")
            entry["token"] = fresh.proxy_token
            entry["url"] = fresh.proxy_url or entry["url"]
            entry["token_expires_at"] = fresh.token_expires_at
            raw[self.session_name] = entry
            self._write_session_entry(raw)
        return entry

    def _headers(self, token: str) -> dict[str, str]:
        return {
            "X-Colab-Runtime-Proxy-Token": token,
            "X-Colab-Client-Agent": "colab-cli",
        }

    def _ensure_kernel(self, entry: dict[str, Any]) -> dict[str, Any]:
        base_url = entry["url"].rstrip("/")
        token = entry["token"]
        kid = str(entry.get("kernel_id") or "").strip()
        sid = str(entry.get("session_id") or "").strip() or str(uuid.uuid4())

        if kid:
            resp = self._http.get(f"{base_url}/api/kernels/{kid}", headers=self._headers(token))
            if resp.status_code == 401:
                entry = self._ensure_valid_proxy(force_refresh=True)
                base_url, token = entry["url"].rstrip("/"), entry["token"]
                resp = self._http.get(f"{base_url}/api/kernels/{kid}", headers=self._headers(token))
            if resp.status_code == 200:
                if not entry.get("session_id"):
                    raw, cur = self._read_session_entry()
                    cur["session_id"] = sid
                    raw[self.session_name] = cur
                    self._write_session_entry(raw)
                    entry = cur
                return entry
            if resp.status_code != 404:
                raise RuntimeError(f"Kernel check failed (HTTP {resp.status_code})")

        # Start a new python3 kernel if missing or expired
        resp = self._http.post(
            f"{base_url}/api/kernels",
            headers=self._headers(token),
            json={"name": "python3"},
            timeout=25.0,
        )
        if resp.status_code == 401:
            entry = self._ensure_valid_proxy(force_refresh=True)
            base_url, token = entry["url"].rstrip("/"), entry["token"]
            resp = self._http.post(
                f"{base_url}/api/kernels",
                headers=self._headers(token),
                json={"name": "python3"},
                timeout=25.0,
            )
        if resp.status_code not in (200, 201):
            raise RuntimeError(f"Failed to create Colab kernel (HTTP {resp.status_code})")
        new_kid = str(resp.json()["id"])
        raw, cur = self._read_session_entry()
        cur["kernel_id"] = new_kid
        cur["session_id"] = sid
        raw[self.session_name] = cur
        self._write_session_entry(raw)
        self._chdir_done = False
        return cur

    def _close_ws_locked(self) -> None:
        if self._ws is not None:
            try:
                self._ws.close()
            except Exception:
                pass
            self._ws = None

    def _get_ws(self, *, reconnect: bool = False) -> ClientConnection:
        with self._conn_lock:
            if reconnect:
                self._close_ws_locked()
            if self._ws is not None:
                return self._ws

            last_err: Exception | None = None
            for attempt in range(2):
                try:
                    entry = self._ensure_valid_proxy(force_refresh=(attempt > 0))
                    entry = self._ensure_kernel(entry)
                    base_ws = entry["url"].rstrip("/").replace("https://", "wss://").replace("http://", "ws://")
                    kid = entry["kernel_id"]
                    sid = entry["session_id"]
                    tok = entry["token"]
                    ws_url = f"{base_ws}/api/kernels/{kid}/channels?session_id={sid}&colab-runtime-proxy-token={tok}"
                    ws = ws_connect(
                        ws_url,
                        additional_headers=self._headers(tok),
                        open_timeout=20,
                        close_timeout=5,
                        ping_interval=25,
                        ping_timeout=20,
                        max_size=16 * 1024 * 1024,
                    )
                    self._ws = ws
                    return ws
                except Exception as exc:
                    last_err = exc
                    self._close_ws_locked()
                    if isinstance(exc, RuntimeLostError):
                        raise
                    if attempt == 0:
                        time.sleep(1.0)
            assert last_err is not None
            raise last_err

    def interrupt(self) -> bool:
        try:
            entry = self._ensure_valid_proxy()
            kid = str(entry.get("kernel_id") or "").strip()
            if not kid:
                return False
            base_url = entry["url"].rstrip("/")
            resp = self._http.post(
                f"{base_url}/api/kernels/{kid}/interrupt",
                headers=self._headers(entry["token"]),
                timeout=10.0,
            )
            return resp.status_code in (200, 204)
        except Exception:
            return False

    def execute(
        self,
        code: str,
        *,
        idle_timeout: float = 60.0,
        total_timeout: float = 300.0,
        lock_timeout: float = 5.0,
        on_output: Callable[[str, str], None] | None = None,
        store_history: bool = False,
    ) -> ExecResult:
        acquired = self.exec_lock.acquire(timeout=lock_timeout) if lock_timeout > 0 else self.exec_lock.acquire(blocking=False)
        if not acquired:
            raise KernelBusyError("Kernel busy with another operation")
        try:
            if not self._chdir_done:
                self._chdir_done = True
                try:
                    self._execute_once(
                        "import os; os.makedirs('/content', exist_ok=True); os.chdir('/content')",
                        idle_timeout=15.0,
                        total_timeout=20.0,
                        on_output=None,
                        store_history=False,
                    )
                except Exception:
                    self._chdir_done = False
            return self._execute_once(
                code,
                idle_timeout=idle_timeout,
                total_timeout=total_timeout,
                on_output=on_output,
                store_history=store_history,
            )
        finally:
            self.exec_lock.release()

    def _execute_once(
        self,
        code: str,
        *,
        idle_timeout: float,
        total_timeout: float,
        on_output: Callable[[str, str], None] | None,
        store_history: bool,
    ) -> ExecResult:
        for attempt in range(2):
            ws = self._get_ws(reconnect=(attempt > 0))
            _, entry = self._read_session_entry()
            msg_id = str(uuid.uuid4())
            req = {
                "header": {
                    "msg_id": msg_id,
                    "username": "ctrain",
                    "session": entry.get("session_id") or str(uuid.uuid4()),
                    "msg_type": "execute_request",
                    "version": "5.3",
                },
                "parent_header": {},
                "metadata": {},
                "content": {
                    "code": code,
                    "silent": False,
                    "store_history": store_history,
                    "user_expressions": {},
                    "allow_stdin": False,
                    "stop_on_error": True,
                },
                "buffers": [],
                "channel": "shell",
            }
            try:
                ws.send(json.dumps(req))
            except (ConnectionClosed, WebSocketException, OSError):
                with self._conn_lock:
                    self._close_ws_locked()
                if attempt == 0:
                    continue
                raise

            stdout_parts: list[str] = []
            stderr_parts: list[str] = []
            error_name = ""
            error_value = ""
            got_idle = False
            got_reply = False
            reply_status = "ok"

            start_t = time.monotonic()
            last_msg_t = start_t
            total_deadline = start_t + total_timeout

            while not (got_idle and got_reply):
                now = time.monotonic()
                if now >= total_deadline:
                    self.interrupt()
                    raise TimeoutError(f"Execution timed out after {int(total_timeout)}s")
                idle_left = (last_msg_t + idle_timeout) - now
                if idle_left <= 0:
                    self.interrupt()
                    raise TimeoutError(f"No kernel output for {int(idle_timeout)}s")
                slice_wait = min(2.0, idle_left, total_deadline - now)
                try:
                    raw_msg = ws.recv(timeout=max(0.1, slice_wait))
                except TimeoutError:
                    continue
                except (ConnectionClosed, WebSocketException, OSError) as exc:
                    with self._conn_lock:
                        self._close_ws_locked()
                    if attempt == 0 and not stdout_parts and not stderr_parts:
                        break
                    raise RuntimeError(f"Kernel WebSocket disconnected: {exc}") from exc

                if isinstance(raw_msg, bytes):
                    raw_msg = raw_msg.decode("utf-8", errors="replace")
                try:
                    msg = json.loads(raw_msg)
                except ValueError:
                    continue

                mtype = msg.get("msg_type") or msg.get("header", {}).get("msg_type", "")
                content = msg.get("content") or {}
                parent_id = (msg.get("parent_header") or {}).get("msg_id")

                if mtype == "status" and content.get("execution_state") in ("dead", "restarting"):
                    with self._conn_lock:
                        self._close_ws_locked()
                    raise RuntimeError(f"Colab kernel {content.get('execution_state')} during execution")

                if parent_id != msg_id:
                    continue

                last_msg_t = time.monotonic()

                if mtype == "stream":
                    sname = content.get("name", "stdout")
                    text = str(content.get("text") or "")
                    if sname == "stderr":
                        stderr_parts.append(text)
                    else:
                        stdout_parts.append(text)
                    if on_output and text:
                        on_output(sname, text)
                elif mtype in ("execute_result", "display_data"):
                    data = content.get("data") or {}
                    plain = data.get("text/plain")
                    if plain is not None:
                        line = f"{plain}\n"
                        stdout_parts.append(line)
                        if on_output:
                            on_output("stdout", line)
                elif mtype == "error":
                    error_name = str(content.get("ename") or "Error")
                    error_value = str(content.get("evalue") or "")
                    tb_lines = content.get("traceback") or []
                    tb_clean = strip_ansi("\n".join(tb_lines)) if tb_lines else f"{error_name}: {error_value}"
                    if not tb_clean.endswith("\n"):
                        tb_clean += "\n"
                    stderr_parts.append(tb_clean)
                    if on_output:
                        on_output("stderr", tb_clean)
                elif mtype == "status" and content.get("execution_state") == "idle":
                    got_idle = True
                elif mtype == "execute_reply":
                    got_reply = True
                    reply_status = str(content.get("status") or "ok")
                    if reply_status == "error" and not error_name:
                        error_name = str(content.get("ename") or "Error")
                        error_value = str(content.get("evalue") or "")
                        if not stderr_parts:
                            err_line = f"{error_name}: {error_value}\n"
                            stderr_parts.append(err_line)
                            if on_output:
                                on_output("stderr", err_line)
            else:
                ok = (reply_status == "ok") and not error_name
                return ExecResult(
                    ok=ok,
                    exit_code=0 if ok else 1,
                    stdout=strip_ansi("".join(stdout_parts)),
                    stderr=strip_ansi("".join(stderr_parts)),
                    error_name=error_name,
                    error_value=error_value,
                )

        raise RuntimeError("Kernel execution failed after reconnect")

    def upload_file(self, local_path: Path, remote_path: str) -> None:
        """Upload a file directly over IPv4 via Jupyter Contents REST API (no colab subprocess)."""
        rel = remote_path.lstrip("/")
        b64_content = base64.b64encode(local_path.read_bytes()).decode("ascii")
        parent = str(Path(rel).parent)
        for attempt in range(2):
            entry = self._ensure_valid_proxy(force_refresh=(attempt > 0))
            base_url = entry["url"].rstrip("/")
            hdrs = self._headers(entry["token"])
            if parent and parent != ".":
                # Ensure parent directory chain exists
                cur = ""
                for part in Path(parent).parts:
                    cur = f"{cur}/{part}" if cur else part
                    self._http.put(
                        f"{base_url}/api/contents/{quote(cur, safe='/')}",
                        headers=hdrs,
                        json={"type": "directory"},
                        timeout=15.0,
                    )
            resp = self._http.put(
                f"{base_url}/api/contents/{quote(rel, safe='/')}",
                headers=hdrs,
                json={"type": "file", "format": "base64", "content": b64_content},
                timeout=120.0,
            )
            if resp.status_code == 401 and attempt == 0:
                continue
            if resp.status_code not in (200, 201):
                raise RuntimeError(f"Jupyter upload to {remote_path} failed (HTTP {resp.status_code})")
            return

    def read_gpu_sidecar(self) -> dict[str, Any] | None:
        """Read `/content/.ctrain/gpu.json` via Jupyter Contents REST API (bypasses kernel!)."""
        for attempt in range(2):
            entry = self._ensure_valid_proxy(force_refresh=(attempt > 0))
            base_url = entry["url"].rstrip("/")
            url = f"{base_url}/api/contents/content/.ctrain/gpu.json"
            resp = self._http.get(
                url,
                params={"content": "1", "type": "file"},
                headers=self._headers(entry["token"]),
                timeout=8.0,
            )
            if resp.status_code == 401 and attempt == 0:
                continue
            if resp.status_code == 404:
                return None
            if resp.status_code != 200:
                raise RuntimeError(f"Contents GPU read failed (HTTP {resp.status_code})")
            payload = resp.json()
            raw_content = payload.get("content")
            if not isinstance(raw_content, str) or not raw_content.strip():
                return None
            data = json.loads(raw_content)
            if isinstance(data, dict) and data.get("gpu_util") is not None:
                return data
            return None
        return None

    def ensure_gpu_sidecar(self) -> bool:
        """Start detached GPU telemetry sidecar on the Colab VM if not already running."""
        try:
            res = self.execute(_SIDECAR_SCRIPT, idle_timeout=20.0, total_timeout=30.0, lock_timeout=3.0)
            return res.ok
        except Exception:
            return False

    def close(self) -> None:
        with self._conn_lock:
            self._close_ws_locked()
        try:
            self._http.close()
        except Exception:
            pass


class RuntimeBridge:
    """Registry of persistent `_JobRuntime` connections keyed by job_id."""

    def __init__(self, control: ColabControlPlane) -> None:
        self.control = control
        self._lock = threading.Lock()
        self._runtimes: dict[str, _JobRuntime] = {}

    def get(self, job_id: str, session_name: str, cfg_path: Path) -> _JobRuntime:
        with self._lock:
            rt = self._runtimes.get(job_id)
            if rt is None:
                rt = _JobRuntime(job_id, session_name, cfg_path, self.control)
                self._runtimes[job_id] = rt
            return rt

    def close_job(self, job_id: str) -> None:
        with self._lock:
            rt = self._runtimes.pop(job_id, None)
        if rt is not None:
            rt.close()

    def close_all(self) -> None:
        with self._lock:
            items = list(self._runtimes.values())
            self._runtimes.clear()
        for rt in items:
            rt.close()

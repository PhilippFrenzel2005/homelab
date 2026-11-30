"""Typed wrapper around google-colab-cli (`colab --auth=adc`) with isolated session configs."""

from __future__ import annotations

import os
import re
import subprocess
import threading
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

COLAB_BIN = os.environ.get("COLAB_CLI_BIN", "/usr/local/bin/colab")

# All Google Colab hardware targets supported by google-colab-cli v0.8.0
HARDWARE_CATALOG: list[dict[str, Any]] = [
    {"id": "H100", "label": "NVIDIA H100", "kind": "gpu", "flag": ("--gpu", "H100"), "vram": "80 GB", "vram_gb": 80, "high_mem_ok": False, "tier": "Pro+ / PayG"},
    {"id": "A100", "label": "NVIDIA A100", "kind": "gpu", "flag": ("--gpu", "A100"), "vram": "40–80 GB", "vram_gb": 40, "high_mem_ok": True, "tier": "Pro / Pro+"},
    {"id": "G4", "label": "NVIDIA G4 (RTX PRO 6000)", "kind": "gpu", "flag": ("--gpu", "G4"), "vram": "96 GB", "vram_gb": 96, "high_mem_ok": False, "tier": "Pro+"},
    {"id": "L4", "label": "NVIDIA L4", "kind": "gpu", "flag": ("--gpu", "L4"), "vram": "24 GB", "vram_gb": 24, "high_mem_ok": False, "tier": "Pro"},
    {"id": "T4", "label": "NVIDIA T4", "kind": "gpu", "flag": ("--gpu", "T4"), "vram": "16 GB", "vram_gb": 16, "high_mem_ok": True, "tier": "Standard"},
    {"id": "V6E1", "label": "Google TPU v6e-1", "kind": "tpu", "flag": ("--tpu", "V6E1"), "vram": "32 GB HBM", "vram_gb": 32, "high_mem_ok": False, "tier": "TPU"},
    {"id": "V5E1", "label": "Google TPU v5e-1", "kind": "tpu", "flag": ("--tpu", "V5E1"), "vram": "16 GB HBM", "vram_gb": 16, "high_mem_ok": False, "tier": "TPU"},
    {"id": "CPU", "label": "CPU Runtime", "kind": "cpu", "flag": None, "vram": "System RAM", "vram_gb": 0, "high_mem_ok": True, "tier": "Standard"},
]

HARDWARE_BY_ID: dict[str, dict[str, Any]] = {h["id"]: h for h in HARDWARE_CATALOG}


@dataclass
class UsageInfo:
    balance_cu: float | None = None
    usage_rate_per_hr: float | None = None
    active_assignments: int = 0
    raw_output: str = ""
    ok: bool = False
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SessionInfo:
    name: str
    hardware: str = ""
    state: str = "active"
    orphan: bool = False
    raw_line: str = ""
    endpoint: str = ""
    shape: str = ""
    variant: str = ""
    job_id: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_hardware(hw: str | None) -> str:
    val = (hw or "A100").strip().upper()
    if val in ("TPU_V6E1", "V6E-1", "V6E"):
        val = "V6E1"
    elif val in ("TPU_V5E1", "V5E-1", "V5E"):
        val = "V5E1"
    if val not in HARDWARE_BY_ID:
        supported = ", ".join(HARDWARE_BY_ID)
        raise ValueError(f"Unsupported hardware {hw!r}. Supported: {supported}")
    return val


def build_new_session_args(
    session_name: str,
    hardware: str = "A100",
    *,
    high_mem: bool = False,
    config_path: Path | None = None,
    auth_mode: str = "adc",
) -> list[str]:
    hw_id = normalize_hardware(hardware)
    hw_meta = HARDWARE_BY_ID[hw_id]
    args: list[str] = [f"--auth={auth_mode}"]
    if config_path is not None:
        args.extend(["--config", str(config_path)])
    args.extend(["new", "-s", session_name])
    if hw_meta["flag"]:
        args.extend(hw_meta["flag"])
    if high_mem and hw_meta["high_mem_ok"]:
        args.append("--high-mem")
    return args


def parse_usage_output(stdout: str, stderr: str = "", rc: int = 0) -> UsageInfo:
    combined = f"{stdout}\n{stderr}".strip()
    if rc != 0:
        return UsageInfo(ok=False, raw_output=combined, error=_extract_error_summary(combined))

    bal_m = re.search(r"Current balance:\s*([0-9]+(?:\.[0-9]+)?)", combined, re.IGNORECASE)
    rate_m = re.search(r"Usage rate:\s*([0-9]+(?:\.[0-9]+)?)", combined, re.IGNORECASE)
    act_m = re.search(r"Active assignments:\s*(\d+)", combined, re.IGNORECASE)
    if not (bal_m or rate_m or act_m):
        return UsageInfo(ok=False, raw_output=combined, error="Unrecognized colab usage output")

    return UsageInfo(
        balance_cu=float(bal_m.group(1)) if bal_m else None,
        usage_rate_per_hr=float(rate_m.group(1)) if rate_m else None,
        active_assignments=int(act_m.group(1)) if act_m else 0,
        raw_output=stdout.strip(),
        ok=True,
    )


_BRACKET_SESS_RE = re.compile(r"^\[([^\]]+)\]\s+(\S+)$")


def parse_sessions_output(stdout: str) -> list[SessionInfo]:
    sessions: list[SessionInfo] = []
    for raw in stdout.splitlines():
        line = raw.strip()
        if not line:
            continue
        if line.startswith("[colab]") or "No active sessions" in line:
            continue
        if set(line) <= set("-─═│|┼+ "):
            continue
        low = line.lower()
        if low.startswith("session") and ("hardware" in low or "accelerator" in low or "status" in low):
            continue

        # Real colab-cli format:
        #   [?] gpu-l4-s-abc | Hardware: L4 | Shape: Standard | Variant: GPU
        #   [my-sess] gpu-a100-s-xyz | Hardware: A100 | Shape: High-RAM | Variant: GPU | Status: IDLE
        if "│" in line or "|" in line:
            parts = [p.strip() for p in re.split(r"[│|]", line) if p.strip()]
            if parts:
                m = _BRACKET_SESS_RE.match(parts[0])
                if m:
                    label, ep = m.group(1).strip(), m.group(2).strip()
                    orphan = label == "?"
                    meta: dict[str, str] = {}
                    for seg in parts[1:]:
                        if ":" in seg:
                            k, v = seg.split(":", 1)
                            meta[k.strip().lower()] = v.strip()
                    sessions.append(
                        SessionInfo(
                            name=ep if orphan else label,
                            endpoint=ep,
                            hardware=meta.get("hardware", ""),
                            shape=meta.get("shape", ""),
                            variant=meta.get("variant", ""),
                            state=meta.get("status", "active"),
                            orphan=orphan,
                            raw_line=line,
                        )
                    )
                    continue

        orphan = "[?]" in line
        cleaned = line.replace("[?]", "").strip()
        if "│" in cleaned or "|" in cleaned:
            parts = [p.strip() for p in re.split(r"[│|]", cleaned) if p.strip()]
        else:
            parts = re.split(r"\s{2,}", cleaned)
        if not parts:
            continue
        name = parts[0].strip()
        if not name or name.lower() in ("name", "session"):
            continue
        hw = parts[1].strip() if len(parts) > 1 else ""
        st = parts[2].strip() if len(parts) > 2 else "active"
        sessions.append(SessionInfo(name=name, hardware=hw, state=st, orphan=orphan, raw_line=line))
    return sessions


_LOG_FILTER_TOKENS = ("WARNING", "ERROR", "Error", "Exception", "503", "502", "500", "400", "401", "403", "429", "retrying", "[colab]")
_LOG_IGNORE_SUBSTRINGS = (
    "Failed to obtain valid ADC credentials",
    "Trying to refresh ADC credentials",
    "urllib3.connectionpool",
)


def _should_emit_debug_line(line: str) -> bool:
    stripped = line.strip()
    if not stripped or stripped.startswith("<"):
        return False
    if any(ign in stripped for ign in _LOG_IGNORE_SUBSTRINGS):
        return False
    return any(tok in stripped for tok in _LOG_FILTER_TOKENS)


def _extract_error_summary(output: str) -> str:
    lines = [
        ln.strip()
        for ln in output.splitlines()
        if ln.strip()
        and not ln.strip().startswith("<")
        and not any(ign in ln for ign in _LOG_IGNORE_SUBSTRINGS)
    ]
    for ln in reversed(lines):
        if any(k in ln for k in ("ERROR", "Error", "Exception", "503", "502", "429", "403", "401", "400", "failed", "not found")):
            return ln[:300]
    return (lines[-1] if lines else "no output")[:300]


class ColabClient:
    """Subprocess client wrapping `/usr/local/bin/colab --auth=adc`."""

    def __init__(self, colab_bin: str = COLAB_BIN, auth_mode: str = "adc") -> None:
        self.colab_bin = colab_bin
        self.auth_mode = auth_mode

    def _base_args(self, config_path: Path | None = None) -> list[str]:
        args = [self.colab_bin, f"--auth={self.auth_mode}"]
        if config_path is not None:
            config_path.parent.mkdir(parents=True, exist_ok=True)
            args.extend(["--config", str(config_path)])
        return args

    def run_cmd(
        self,
        subargs: list[str],
        *,
        config_path: Path | None = None,
        input_text: str | None = None,
        timeout: int = 300,
        retries: int = 1,
        check: bool = False,
        logtostderr: bool = False,
        filter_debug_logs: bool = False,
        on_line: Any = None,
        on_proc: Any = None,
    ) -> subprocess.CompletedProcess[str]:
        prefix = self._base_args(config_path)
        if logtostderr:
            prefix.append("--logtostderr")
        cmd = prefix + subargs
        env = {**os.environ, "HOME": os.environ.get("HOME", "/root"), "NO_COLOR": "1"}
        env.setdefault("COLAB_CLI_ASSIGN_RETRIES", "4")
        env.setdefault("COLAB_CLI_RETRY_BACKOFF", "5")
        last_exc: Exception | None = None

        for attempt in range(1, max(1, retries) + 1):
            timed_out = threading.Event()
            proc: subprocess.Popen[str] | None = None
            timer: threading.Timer | None = None
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdin=subprocess.PIPE if input_text is not None else subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT if on_line is not None else subprocess.PIPE,
                    text=True,
                    env=env,
                )
                if on_proc:
                    on_proc(proc)

                def _kill_on_timeout(
                    p: subprocess.Popen[str] = proc,
                    ev: threading.Event = timed_out,
                ) -> None:
                    ev.set()
                    try:
                        p.kill()
                    except OSError:
                        pass

                timer = threading.Timer(timeout, _kill_on_timeout)
                timer.daemon = True
                timer.start()

                if on_line is not None:
                    stdin_thread: threading.Thread | None = None
                    if input_text is not None and proc.stdin is not None:
                        def _feed_stdin(pipe=proc.stdin, payload=input_text) -> None:
                            try:
                                pipe.write(payload)
                            except (BrokenPipeError, OSError):
                                pass
                            finally:
                                try:
                                    pipe.close()
                                except OSError:
                                    pass

                        stdin_thread = threading.Thread(target=_feed_stdin, daemon=True)
                        stdin_thread.start()
                    lines: list[str] = []
                    assert proc.stdout is not None
                    for raw in proc.stdout:
                        line = raw.rstrip("\r\n")
                        lines.append(line)
                        if not filter_debug_logs or _should_emit_debug_line(line):
                            on_line(line)
                    if stdin_thread is not None:
                        stdin_thread.join(timeout=2.0)
                    rc = proc.wait()
                    stdout_str = "\n".join(lines)
                    stderr_str = ""
                else:
                    stdout_str, stderr_str = proc.communicate(input=input_text)
                    rc = proc.returncode

                if timed_out.is_set():
                    raise RuntimeError(f"colab {subargs[0]} timed out after {timeout}s")

                if check and rc != 0:
                    summary = _extract_error_summary(f"{stderr_str}\n{stdout_str}")
                    raise RuntimeError(f"colab {subargs[0]} failed (rc={rc}): {summary}")
                return subprocess.CompletedProcess(cmd, rc, stdout=stdout_str, stderr=stderr_str)
            except (OSError, RuntimeError) as exc:
                last_exc = exc
                if attempt < retries:
                    time.sleep(2 * attempt)
            finally:
                if timer is not None:
                    timer.cancel()
                if on_proc:
                    on_proc(None)

        assert last_exc is not None
        raise last_exc

    def get_usage(self, timeout: int = 20) -> UsageInfo:
        try:
            proc = self.run_cmd(["usage"], timeout=timeout)
            return parse_usage_output(proc.stdout, proc.stderr, proc.returncode)
        except Exception as exc:
            return UsageInfo(ok=False, error=str(exc))

    def list_sessions(self, config_path: Path | None = None, timeout: int = 25) -> list[SessionInfo]:
        try:
            proc = self.run_cmd(["sessions"], config_path=config_path, timeout=timeout)
            if proc.returncode != 0:
                return []
            return parse_sessions_output(proc.stdout)
        except Exception:
            return []

    def create_session(
        self,
        session_name: str,
        hardware: str = "A100",
        *,
        high_mem: bool = False,
        config_path: Path | None = None,
        timeout: int = 300,
        on_line: Any = None,
        on_proc: Any = None,
    ) -> subprocess.CompletedProcess[str]:
        full = build_new_session_args(
            session_name,
            hardware,
            high_mem=high_mem,
            config_path=config_path,
            auth_mode=self.auth_mode,
        )
        idx = full.index("new")
        return self.run_cmd(
            full[idx:],
            config_path=config_path,
            timeout=timeout,
            retries=1,
            check=True,
            logtostderr=True,
            filter_debug_logs=True,
            on_line=on_line,
            on_proc=on_proc,
        )

    def stop_session(
        self,
        session_name: str,
        *,
        config_path: Path | None = None,
        timeout: int = 60,
    ) -> subprocess.CompletedProcess[str]:
        return self.run_cmd(["stop", "-s", session_name], config_path=config_path, timeout=timeout, retries=2)

    def get_url(self, session_name: str, *, config_path: Path | None = None) -> str:
        proc = self.run_cmd(["url", "-s", session_name], config_path=config_path, timeout=30)
        if proc.returncode != 0:
            return ""
        m = re.search(r"https://colab\.research\.google\.com/\S+", proc.stdout + "\n" + proc.stderr)
        return m.group(0).strip() if m else ""

    def upload(
        self,
        session_name: str,
        local_path: Path | str,
        remote_path: str,
        *,
        config_path: Path | None = None,
        timeout: int = 300,
        on_line: Any = None,
        on_proc: Any = None,
    ) -> subprocess.CompletedProcess[str]:
        return self.run_cmd(
            ["upload", "-s", session_name, str(local_path), remote_path],
            config_path=config_path,
            timeout=timeout,
            retries=2,
            check=True,
            on_line=on_line,
            on_proc=on_proc,
        )

    def download(
        self,
        session_name: str,
        remote_path: str,
        local_path: Path | str,
        *,
        config_path: Path | None = None,
        timeout: int = 300,
        on_line: Any = None,
        on_proc: Any = None,
    ) -> subprocess.CompletedProcess[str]:
        return self.run_cmd(
            ["download", "-s", session_name, remote_path, str(local_path)],
            config_path=config_path,
            timeout=timeout,
            retries=2,
            check=True,
            on_line=on_line,
            on_proc=on_proc,
        )

    def install(
        self,
        session_name: str,
        packages: list[str] | None = None,
        *,
        requirements_file: Path | str | None = None,
        config_path: Path | None = None,
        timeout: int = 600,
        on_line: Any = None,
        on_proc: Any = None,
    ) -> subprocess.CompletedProcess[str]:
        pip_args: list[str] = []
        if requirements_file:
            req_path = Path(requirements_file)
            remote_req = f"/content/.ctrain/{req_path.name}"
            self.upload(
                session_name,
                req_path,
                remote_req,
                config_path=config_path,
                on_proc=on_proc,
            )
            pip_args.extend(["-r", remote_req])
        if packages:
            pip_args.extend(packages)
        if not pip_args:
            return subprocess.CompletedProcess([], 0, stdout="", stderr="")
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
        return self.exec_code(
            session_name,
            install_code,
            config_path=config_path,
            timeout=timeout,
            retries=1,
            check=True,
            on_line=on_line,
            on_proc=on_proc,
        )

    def exec_code(
        self,
        session_name: str,
        code: str,
        *,
        config_path: Path | None = None,
        timeout: int = 300,
        retries: int = 2,
        check: bool = True,
        on_line: Any = None,
        on_proc: Any = None,
    ) -> subprocess.CompletedProcess[str]:
        return self.run_cmd(
            ["exec", "-s", session_name, "--timeout", str(timeout)],
            config_path=config_path,
            input_text=code,
            timeout=timeout + 30,
            retries=retries,
            check=check,
            on_line=on_line,
            on_proc=on_proc,
        )

    def exec_file(
        self,
        session_name: str,
        file_path: Path | str,
        *,
        config_path: Path | None = None,
        timeout: int = 3600,
        on_line: Any = None,
        on_proc: Any = None,
    ) -> subprocess.CompletedProcess[str]:
        return self.run_cmd(
            ["exec", "-s", session_name, "--timeout", str(timeout), "-f", str(file_path)],
            config_path=config_path,
            timeout=timeout + 30,
            retries=1,
            check=False,
            on_line=on_line,
            on_proc=on_proc,
        )

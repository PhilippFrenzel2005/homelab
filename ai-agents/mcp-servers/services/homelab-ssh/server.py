#!/usr/bin/env python3
"""Streamable HTTP Homelab Root SSH MCP server hosted on daybreak."""

from __future__ import annotations

import concurrent.futures
import shlex
import subprocess
import time
from typing import Literal

from fastmcp import FastMCP

mcp = FastMCP(name="homelab-ssh")
HOMELAB_HOSTS = ("daybreak", "eclipse")
ALL_HOSTS = ("daybreak", "eclipse", "jumphost-vps")

OVERVIEW_SCRIPT = r"""
echo "=== HOST ==="
hostname -f 2>/dev/null || hostname
id -un
grep PRETTY_NAME /etc/os-release 2>/dev/null | cut -d= -f2 | tr -d '"'
uname -sr
uptime
echo "=== MEMORY ==="
free -h
echo "=== DISK ==="
df -hT -x tmpfs -x devtmpfs -x overlay -x efivarfs
echo "=== FAILED_UNITS ==="
systemctl --failed --no-pager --no-legend 2>/dev/null || true
echo "=== DOCKER ==="
if command -v docker >/dev/null 2>&1; then
  docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}' 2>/dev/null || true
else
  echo "(docker not installed)"
fi
echo "=== TAILSCALE ==="
if command -v tailscale >/dev/null 2>&1; then
  tailscale status 2>&1 || true
else
  echo "(tailscale not installed)"
fi
""".strip()


def _validate_token(value: str, label: str) -> str:
    val = value.strip()
    if not val or val.startswith("-") or any(c.isspace() for c in val):
        raise ValueError(f"Invalid {label}: {value!r}")
    return val


def _run_ssh_single(
    host: str,
    command: str,
    user: str | None = None,
    cwd: str | None = None,
    stdin_data: str | None = None,
    timeout_seconds: int = 60,
) -> dict:
    host = _validate_token(host, "host")
    timeout = max(1, min(int(timeout_seconds), 600))

    remote_cmd = f"cd -- {shlex.quote(cwd)} && {command}" if cwd else command
    wrapped = f"bash -c {shlex.quote(remote_cmd)}"

    cmd = ["/usr/bin/ssh", "-o", "BatchMode=yes"]
    if user:
        cmd.extend(["-l", _validate_token(user, "user")])
    cmd.extend([host, wrapped])

    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            input=stdin_data.encode("utf-8") if stdin_data is not None else None,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            stdin=subprocess.DEVNULL if stdin_data is None else None,
        )
        elapsed = round(time.monotonic() - start, 2)
        return {
            "host": host,
            "exit_code": proc.returncode,
            "duration_seconds": elapsed,
            "stdout": proc.stdout.decode("utf-8", errors="replace"),
            "stderr": proc.stderr.decode("utf-8", errors="replace"),
            "timed_out": False,
        }
    except subprocess.TimeoutExpired as exc:
        elapsed = round(time.monotonic() - start, 2)
        return {
            "host": host,
            "exit_code": -1,
            "duration_seconds": elapsed,
            "stdout": (exc.stdout or b"").decode("utf-8", errors="replace"),
            "stderr": (exc.stderr or b"").decode("utf-8", errors="replace") + f"\nTimed out after {timeout}s.",
            "timed_out": True,
        }


def _format_exec_result(res: dict) -> str:
    parts = [f"[{res['host']}] exit_code={res['exit_code']} ({res['duration_seconds']}s)"]
    if res["stdout"]:
        parts.append(res["stdout"].rstrip("\n"))
    if res["stderr"]:
        parts.append(f"--- stderr ---\n{res['stderr'].rstrip()}")
    return "\n".join(parts)


@mcp.tool
def ssh_exec(
    host: str,
    command: str,
    user: str | None = None,
    cwd: str | None = None,
    stdin: str | None = None,
    timeout_seconds: int = 60,
) -> str:
    """Execute a shell command over root SSH on 'daybreak', 'eclipse', or 'both' (parallel)."""
    if not command.strip():
        raise ValueError("Parameter 'command' must not be empty.")
    h_low = host.strip().lower()
    targets = list(ALL_HOSTS) if h_low == "all" else (list(HOMELAB_HOSTS) if h_low == "both" else [host.strip()])
    if len(targets) == 1:
        res = _run_ssh_single(targets[0], command, user=user, cwd=cwd, stdin_data=stdin, timeout_seconds=timeout_seconds)
        if res["timed_out"]:
            raise RuntimeError(_format_exec_result(res))
        return _format_exec_result(res)

    with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets)) as pool:
        futs = {pool.submit(_run_ssh_single, h, command, user, cwd, stdin, timeout_seconds): h for h in targets}
        ordered = {futs[f]: f.result() for f in concurrent.futures.as_completed(futs)}
    return "\n\n".join(_format_exec_result(ordered[h]) for h in targets)


@mcp.tool
def ssh_host_overview(
    target: Literal["all", "both", "daybreak", "eclipse", "jumphost-vps", "jumphost"] = "all",
) -> str:
    """Collect a parallel root health snapshot (OS, uptime, memory, disk, failed units, Docker, Tailscale)."""
    targets = list(ALL_HOSTS) if target == "all" else (list(HOMELAB_HOSTS) if target == "both" else [target])
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets)) as pool:
        futs = {pool.submit(_run_ssh_single, h, OVERVIEW_SCRIPT, None, None, None, 25): h for h in targets}
        ordered = {futs[f]: f.result() for f in concurrent.futures.as_completed(futs)}
    return "\n\n".join(_format_exec_result(ordered[h]) for h in targets)


@mcp.tool
def ssh_sync(
    src_host: str,
    src_path: str,
    dst_host: str,
    dst_path: str,
    recursive: bool = True,
    timeout_seconds: int = 180,
) -> str:
    """Copy a file or directory between remote hosts (e.g. daybreak -> eclipse) over root SSH."""
    src_h = _validate_token(src_host, "src_host")
    dst_h = _validate_token(dst_host, "dst_host")
    timeout = max(1, min(int(timeout_seconds), 600))
    flag = "-r " if recursive else ""
    # Execute scp from src_host or relay via ssh+tar stream so hosts don't need direct keys to each other
    tar_Sync = (
        f"ssh -o BatchMode=yes {shlex.quote(src_h)} "
        f"{shlex.quote(f'tar -C $(dirname -- {shlex.quote(src_path)}) -cf - $(basename -- {shlex.quote(src_path)})')} "
        f"| ssh -o BatchMode=yes {shlex.quote(dst_h)} "
        f"{shlex.quote(f'mkdir -p -- {shlex.quote(dst_path)} && tar -C {shlex.quote(dst_path)} -xf -')}"
    )
    start = time.monotonic()
    proc = subprocess.run(["bash", "-o", "pipefail", "-c", tar_Sync], stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=timeout)
    elapsed = round(time.monotonic() - start, 2)
    if proc.returncode != 0:
        raise RuntimeError(f"ssh_sync failed (exit {proc.returncode}, {elapsed}s):\n{proc.stderr.decode('utf-8', errors='replace')}")
    return f"Synced {src_h}:{src_path} -> {dst_h}:{dst_path}/ in {elapsed}s."


if __name__ == "__main__":
    mcp.run(transport="streamable-http", host="0.0.0.0", port=8000, path="/mcp", show_banner=False)

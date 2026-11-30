"""Ergonomic CLI (`ctrain`) for launching and monitoring Google Colab AI training jobs."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

import httpx
import typer
import yaml
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from colab_train.models.presets import PRESET_BY_ID, PRESET_CATALOG, SAMPLE_CTRAIN_YAML
from colab_train.runtime.colab_client import HARDWARE_CATALOG, ColabClient, normalize_hardware

app = typer.Typer(
    name="ctrain",
    help="Accessible CLI for Google Colab AI training (synced with https://train.frenzel.lol).",
    no_args_is_help=True,
)
preset_app = typer.Typer(help="List and launch built-in training presets.")
vm_app = typer.Typer(help="Manage interactive Colab GPU/TPU/CPU VMs.")
models_app = typer.Typer(help="Manage AI models in Google Drive (My Drive/AI-Models) and load them into Colab.")
app.add_typer(preset_app, name="preset")
app.add_typer(vm_app, name="vm")
app.add_typer(models_app, name="models")

console = Console()
DEFAULT_API_URL = os.environ.get("COLAB_TRAIN_API_URL", "http://127.0.0.1:8467").rstrip("/")
DEFAULT_TOKEN_PATH = Path(os.environ.get("COLAB_TRAIN_TOKEN_PATH", "/etc/colab-train/token"))


def _api_headers() -> dict[str, str]:
    tok = os.environ.get("COLAB_TRAIN_TOKEN", "").strip()
    if not tok and DEFAULT_TOKEN_PATH.exists():
        try:
            tok = DEFAULT_TOKEN_PATH.read_text(encoding="utf-8").strip()
        except OSError:
            tok = ""
    return {"X-Ctrain-Token": tok} if tok else {}


def _api_request(method: str, path: str, *, json_body: dict[str, Any] | None = None, timeout: float = 30.0) -> dict[str, Any]:
    url = f"{DEFAULT_API_URL}{path}"
    try:
        with httpx.Client(timeout=timeout) as client:
            resp = client.request(method, url, json=json_body, headers=_api_headers())
        if resp.status_code >= 400:
            detail = resp.text[:300]
            try:
                detail = str(resp.json().get("detail") or detail)
            except ValueError:
                pass
            console.print(f"[red]API error ({resp.status_code}):[/red] {detail}")
            raise typer.Exit(1)
        return resp.json()
    except httpx.ConnectError:
        console.print(f"[red]Cannot reach colab-train daemon at {DEFAULT_API_URL}.[/red] Is `colab-train.service` running?")
        raise typer.Exit(1) from None


def _resolve_hw(gpu: str | None, tpu: str | None, cpu: bool) -> str:
    if cpu:
        return "CPU"
    if tpu:
        return normalize_hardware(tpu)
    return normalize_hardware(gpu or "A100")


def _parse_kv_env(items: list[str]) -> dict[str, str]:
    out: dict[str, str] = {}
    for item in items:
        if "=" not in item:
            raise typer.BadParameter(f"Invalid --env entry (expected KEY=VALUE): {item!r}")
        k, v = item.split("=", 1)
        if not k.strip():
            raise typer.BadParameter(f"Empty --env key in: {item!r}")
        out[k.strip()] = v.strip()
    return out


@app.command("budget")
def budget() -> None:
    """Show live Google Colab compute-unit balance, burn rate, and active VMs."""
    url = f"{DEFAULT_API_URL}/api/overview?force=1"
    try:
        with httpx.Client(timeout=30.0) as client:
            resp = client.get(url, headers=_api_headers())
        resp.raise_for_status()
        data = resp.json()
        usage = data["usage"]
        sessions = data["sessions"]
    except httpx.HTTPError:
        c = ColabClient()
        usage = c.get_usage().to_dict()
        sessions = [s.to_dict() for s in c.list_sessions()]

    bal = usage.get("balance_cu")
    rate = usage.get("usage_rate_per_hr")
    act = usage.get("active_assignments", 0)
    console.print(
        Panel.fit(
            f"[bold cyan]Balance:[/bold cyan] {bal if bal is not None else '—'} compute units\n"
            f"[bold cyan]Burn rate:[/bold cyan] {rate if rate is not None else '—'} CU/hr\n"
            f"[bold cyan]Active VMs:[/bold cyan] {act} (sessions visible: {len(sessions)})",
            title="Google Colab Compute Budget",
        )
    )


@app.command("hardware")
def hardware_list() -> None:
    """List all supported Colab GPU, TPU, and CPU runtime options."""
    table = Table(title="Available Colab Hardware Targets")
    table.add_column("ID", style="bold cyan")
    table.add_column("Accelerator")
    table.add_column("Memory")
    table.add_column("High-RAM")
    table.add_column("Tier")
    for h in HARDWARE_CATALOG:
        table.add_row(h["id"], h["label"], h["vram"], "yes" if h["high_mem_ok"] else "no", h["tier"])
    console.print(table)


@app.command("init")
def init_recipe(path: Path = typer.Argument(Path("ctrain.yaml"), help="Destination YAML recipe path.")) -> None:
    """Scaffold a starter ctrain.yaml training recipe in the current directory."""
    if path.exists():
        console.print(f"[yellow]{path} already exists.[/yellow]")
        raise typer.Exit(1)
    path.write_text(SAMPLE_CTRAIN_YAML, encoding="utf-8")
    console.print(f"[green]Created {path}[/green] — edit it and run: [bold]ctrain run {path}[/bold]")


@app.command("run")
def run_job(
    target: Path = typer.Argument(..., help="Python script (.py), Jupyter notebook (.ipynb), or ctrain.yaml recipe."),
    gpu: str | None = typer.Option(None, "--gpu", "-g", help="GPU: H100, A100, G4, L4, T4."),
    tpu: str | None = typer.Option(None, "--tpu", help="TPU: V6E1, V5E1."),
    cpu: bool = typer.Option(False, "--cpu", help="Use CPU runtime."),
    high_mem: bool = typer.Option(False, "--high-mem", help="Request high-RAM machine shape."),
    sync: Path | None = typer.Option(None, "--sync", "-d", help="Local directory/repo to pack & upload to /content/work."),
    req: Path | None = typer.Option(None, "--req", "-r", help="Path to requirements.txt."),
    pip: list[str] = typer.Option([], "--pip", "-p", help="Extra pip packages (repeatable)."),
    dataset: Path | None = typer.Option(None, "--dataset", help="Local or /srv/gdrive dataset file to upload."),
    drive_model: str = typer.Option("", "--drive-model", "-M", help="Model folder from My Drive/AI-Models to preload at /content/models/<name>."),
    args: str = typer.Option("", "--args", help="CLI arguments forwarded to the training script."),
    env: list[str] = typer.Option([], "--env", "-e", help="Environment variables KEY=VALUE (repeatable)."),
    name: str = typer.Option("", "--name", "-n", help="Job display name."),
    keep: bool = typer.Option(False, "--keep", help="Keep Colab VM alive after run finishes."),
    no_drive_sync: bool = typer.Option(False, "--no-drive-sync", help="Do not mirror artifacts to /srv/gdrive/models."),
    detach: bool = typer.Option(False, "--detach", help="Return immediately without streaming live logs."),
) -> None:
    """Launch a script, notebook, or YAML recipe on Google Colab."""
    if not target.exists():
        console.print(f"[red]Target not found:[/red] {target}")
        raise typer.Exit(1)

    if target.suffix.lower() in (".yaml", ".yml"):
        raw = yaml.safe_load(target.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict):
            console.print("[red]Invalid YAML recipe.[/red]")
            raise typer.Exit(1)
        payload = {**raw}
        if gpu or tpu or cpu:
            payload["hardware"] = _resolve_hw(gpu, tpu, cpu)
        if high_mem:
            payload["high_mem"] = True
        if keep:
            payload["auto_stop"] = False
        if no_drive_sync:
            payload["drive_sync"] = False
        if name:
            payload["name"] = name
        if sync:
            payload["sync_dir"] = str(sync.resolve())
        if req:
            payload["requirements_path"] = str(req.resolve())
        if pip:
            payload["packages"] = list(payload.get("packages") or []) + list(pip)
        if dataset:
            payload["dataset_path"] = str(dataset.resolve())
        if drive_model:
            payload["drive_model"] = drive_model.strip()
        if args:
            payload["script_args"] = args
        if env:
            payload["env"] = {**(payload.get("env") or {}), **_parse_kv_env(env)}
        # Resolve relative paths against YAML file parent
        base = target.resolve().parent
        for k in ("script_path", "notebook_path", "sync_dir", "requirements_path", "dataset_path"):
            v = str(payload.get(k) or "").strip()
            if v and not Path(v).is_absolute():
                if k == "script_path" and payload.get("sync_dir"):
                    continue
                payload[k] = str((base / v).resolve())
    else:
        hw = _resolve_hw(gpu, tpu, cpu)
        is_nb = target.suffix.lower() == ".ipynb"
        payload = {
            "name": name or target.stem,
            "mode": "notebook" if is_nb else "script_repo",
            "hardware": hw,
            "high_mem": high_mem,
            "auto_stop": not keep,
            "drive_sync": not no_drive_sync,
            "script_path": "" if is_nb else str(target.resolve()),
            "notebook_path": str(target.resolve()) if is_nb else "",
            "sync_dir": str(sync.resolve()) if sync else "",
            "requirements_path": str(req.resolve()) if req else "",
            "dataset_path": str(dataset.resolve()) if dataset else "",
            "drive_model": drive_model.strip(),
            "packages": list(pip),
            "script_args": args,
            "env": _parse_kv_env(env),
        }

    res = _api_request("POST", "/api/jobs", json_body=payload)
    job = res["job"]
    console.print(
        f"[green]Submitted job[/green] [bold cyan]{job['id']}[/bold cyan] "
        f"({job['mode']} on [bold]{job['hardware']}[/bold]) — Web UI: https://train.frenzel.lol"
    )
    if not detach:
        logs(job["id"], follow=True, stop_on_ready=True)


@preset_app.command("list")
def preset_list() -> None:
    """Show available training presets."""
    table = Table(title="ColabTrain Presets")
    table.add_column("ID", style="bold cyan")
    table.add_column("Category")
    table.add_column("Default HW")
    table.add_column("Description")
    for p in PRESET_CATALOG:
        table.add_row(p["id"], p["category"], p["default_hardware"], p["desc"])
    console.print(table)


@preset_app.command("run")
def preset_run(
    preset_id: str = typer.Argument(..., help="Preset ID (e.g. llm-unsloth-qlora, llm-hf-trl-lora)."),
    gpu: str | None = typer.Option(None, "--gpu", "-g", help="GPU override (H100, A100, G4, L4, T4)."),
    tpu: str | None = typer.Option(None, "--tpu", help="TPU override (V6E1, V5E1)."),
    cpu: bool = typer.Option(False, "--cpu", help="Use CPU runtime."),
    high_mem: bool = typer.Option(False, "--high-mem", help="Request high-RAM shape."),
    drive_model: str = typer.Option("", "--drive-model", "-M", help="Preload model from My Drive/AI-Models."),
    model: str = typer.Option("", "--model", "-m", help="Base model ID (HF Hub)."),
    dataset: str = typer.Option("", "--dataset", help="HF dataset ID or local JSONL/Parquet path."),
    epochs: float | None = typer.Option(None, "--epochs", help="Training epochs."),
    max_steps: int | None = typer.Option(None, "--max-steps", help="Max optimizer steps (-1 for full epochs)."),
    lora_r: int | None = typer.Option(None, "--lora-r", help="LoRA rank r."),
    lr: float | None = typer.Option(None, "--lr", help="Learning rate."),
    name: str = typer.Option("", "--name", "-n", help="Job name."),
    keep: bool = typer.Option(False, "--keep", help="Keep Colab VM running after training."),
    detach: bool = typer.Option(False, "--detach", help="Return immediately."),
) -> None:
    """Launch a built-in LLM fine-tuning preset on Colab."""
    if preset_id not in PRESET_BY_ID:
        console.print(f"[red]Unknown preset {preset_id!r}.[/red]")
        raise typer.Exit(1)
    meta = PRESET_BY_ID[preset_id]
    if meta["mode"] != "llm_preset":
        console.print(f"[red]Preset {preset_id!r} uses mode {meta['mode']!r}, not llm_preset.[/red]")
        raise typer.Exit(1)
    params = dict(meta["params"])
    if model:
        params["base_model"] = model
    if dataset:
        params["dataset"] = dataset
    if epochs is not None:
        params["epochs"] = epochs
    if max_steps is not None:
        params["max_steps"] = max_steps
    if lora_r is not None:
        params["lora_r"] = lora_r
    if lr is not None:
        params["learning_rate"] = lr
    hw = _resolve_hw(gpu or meta["default_hardware"], tpu, cpu)
    payload = {
        "name": name or f"{preset_id}-{Path(params.get('base_model', 'model')).name}",
        "mode": meta["mode"],
        "preset": preset_id,
        "hardware": hw,
        "high_mem": high_mem,
        "auto_stop": not keep,
        "drive_sync": True,
        "drive_model": drive_model.strip(),
        "preset_params": params,
    }
    res = _api_request("POST", "/api/jobs", json_body=payload)
    job = res["job"]
    console.print(f"[green]Launched preset[/green] [bold cyan]{job['id']}[/bold cyan] ({preset_id} on {job['hardware']})")
    if not detach:
        logs(job["id"], follow=True, stop_on_ready=True)


@vm_app.command("up")
def vm_up(
    gpu: str | None = typer.Option(None, "--gpu", "-g", help="GPU: H100, A100, G4, L4, T4."),
    tpu: str | None = typer.Option(None, "--tpu", help="TPU: V6E1, V5E1."),
    cpu: bool = typer.Option(False, "--cpu", help="CPU runtime."),
    high_mem: bool = typer.Option(False, "--high-mem", help="High-RAM machine shape."),
    name: str = typer.Option("interactive-vm", "--name", "-n", help="Session name."),
    pip: list[str] = typer.Option([], "--pip", "-p", help="Pre-install pip packages."),
    detach: bool = typer.Option(False, "--detach", help="Return immediately without streaming logs."),
) -> None:
    """Provision an interactive Colab VM (auto-stop OFF) and print the Colab Web URL."""
    hw = _resolve_hw(gpu, tpu, cpu)
    res = _api_request(
        "POST",
        "/api/jobs",
        json_body={
            "name": name,
            "mode": "interactive_vm",
            "preset": "interactive-vm",
            "hardware": hw,
            "high_mem": high_mem,
            "auto_stop": False,
            "drive_sync": False,
            "session_name": name,
            "packages": list(pip),
        },
    )
    job = res["job"]
    console.print(f"[green]Provisioning interactive VM[/green] [bold cyan]{job['id']}[/bold cyan] ({hw})")
    if not detach:
        logs(job["id"], follow=True, stop_on_ready=True)


@models_app.command("ls")
def models_ls() -> None:
    """List AI models stored in Google Drive (My Drive/AI-Models)."""
    data = _api_request("GET", "/api/ai-models")
    models = data.get("models") or []
    table = Table(title=f"Google Drive AI Models ({data.get('drive_folder', 'My Drive/AI-Models')})")
    table.add_column("Model", style="bold cyan")
    table.add_column("Size")
    table.add_column("Files")
    table.add_column("Formats")
    table.add_column("Colab Path")
    for m in models:
        sz = f"{m['size_gb']:.2f} GB" if m.get("size_gb") is not None else "—"
        table.add_row(
            m["name"],
            sz,
            str(m["files_count"]) if m.get("files_count") else "—",
            ", ".join(m.get("formats") or []),
            m["colab_path"],
        )
    console.print(table)
    pulls = [p for p in (data.get("pulls") or []) if p.get("status") == "running"]
    if pulls:
        for p in pulls:
            gb_done = (p.get("bytes_done") or 0) / (1024**3)
            gb_tot = (p.get("bytes_total") or 0) / (1024**3)
            console.print(f"[yellow]Pulling[/yellow] {p['repo_id']} -> {p['name']}: {gb_done:.2f}/{gb_tot:.2f} GB ({p.get('current_file')})")


@models_app.command("pull")
def models_pull(
    repo_id: str = typer.Argument(..., help="HuggingFace model repo ID (e.g. Qwen/Qwen3.8-27B-FP8)."),
    name: str = typer.Option("", "--name", "-n", help="Target folder name inside My Drive/AI-Models."),
    hf_token: str = typer.Option("", "--hf-token", envvar="HF_TOKEN", help="Optional HuggingFace token for gated models."),
) -> None:
    """Stream any HuggingFace model directly into Google Drive (My Drive/AI-Models) with 0 local disk usage."""
    res = _api_request("POST", "/api/ai-models/pull", json_body={"repo_id": repo_id, "target_name": name, "hf_token": hf_token})
    t = res["task"]
    console.print(f"[green]Started Drive stream[/green] [bold cyan]{t['id']}[/bold cyan]: {t['repo_id']} -> My Drive/AI-Models/{t['name']}")


@models_app.command("load")
def models_load(
    model_name: str = typer.Argument(..., help="Model folder name in My Drive/AI-Models (e.g. Qwen3.8-27B-FP8)."),
    gpu: str | None = typer.Option("A100", "--gpu", "-g", help="GPU: H100, A100, G4, L4, T4."),
    tpu: str | None = typer.Option(None, "--tpu", help="TPU: V6E1, V5E1."),
    cpu: bool = typer.Option(False, "--cpu", help="Use CPU runtime."),
    high_mem: bool = typer.Option(False, "--high-mem", help="Request high-RAM shape."),
    detach: bool = typer.Option(False, "--detach", help="Return immediately without streaming logs."),
) -> None:
    """Provision a Colab VM, pull a model from Google Drive AI-Models to /content/models/<name>, and prepare it for use."""
    hw = _resolve_hw(gpu, tpu, cpu)
    res = _api_request(
        "POST",
        f"/api/ai-models/{model_name}/load",
        json_body={"hardware": hw, "high_mem": high_mem},
    )
    job = res["job"]
    console.print(
        f"[green]Loading {model_name} into Colab[/green] [bold cyan]{job['id']}[/bold cyan] ({hw}) — "
        "will mount at /content/models/" + model_name
    )
    if not detach:
        logs(job["id"], follow=True, stop_on_ready=True)


@app.command("ls")
def list_jobs(limit: int = typer.Option(20, "--limit", "-n")) -> None:
    """List recent ColabTrain jobs and live status."""
    data = _api_request("GET", f"/api/jobs?limit={limit}")
    table = Table(title="ColabTrain Jobs")
    table.add_column("Job ID", style="bold cyan")
    table.add_column("Name")
    table.add_column("Mode")
    table.add_column("Hardware")
    table.add_column("Status")
    table.add_column("Artifacts")
    for j in data["jobs"]:
        st = j["status"]
        color = {"completed": "green", "running": "cyan", "ready": "green", "failed": "red", "stopped": "yellow"}.get(st, "white")
        table.add_row(j["id"], j["name"], j["mode"], j["gpu_detected"] or j["hardware"], f"[{color}]{st}[/{color}]", str(j["artifacts_count"]))
    console.print(table)


@app.command("logs")
def logs(
    job_id: str,
    follow: bool = typer.Option(False, "--follow", "-f"),
    stop_on_ready: bool = typer.Option(False, "--stop-on-ready"),
) -> None:
    """Print or stream live logs for a job."""
    if not follow:
        data = _api_request("GET", f"/api/jobs/{job_id}")
        console.print(data.get("logs") or "(no logs yet)")
        return
    url = f"{DEFAULT_API_URL}/api/jobs/{job_id}/logs?follow=true&stop_on_ready={'true' if stop_on_ready else 'false'}"
    try:
        with httpx.Client(timeout=None) as client, client.stream("GET", url, headers=_api_headers()) as resp:
            if resp.status_code >= 400:
                console.print(f"[red]Failed to stream logs (HTTP {resp.status_code})[/red]")
                raise typer.Exit(1)
            for line in resp.iter_lines():
                if line.startswith("data: "):
                    try:
                        ev = json.loads(line[6:])
                        if "chunk" in ev:
                            print(ev["chunk"], end="", flush=True)
                    except ValueError:
                        continue
    except KeyboardInterrupt:
        return
    except httpx.HTTPError as exc:
        console.print(f"[red]Log stream interrupted:[/red] {exc}")
        raise typer.Exit(1) from None


@app.command("watch")
def watch(job_id: str) -> None:
    """Live terminal dashboard showing GPU util, VRAM, latest loss, and tail logs."""
    terminal = {"completed", "failed", "stopped"}
    try:
        with Live(console=console, refresh_per_second=1) as live:
            while True:
                data = _api_request("GET", f"/api/jobs/{job_id}")
                j = data["job"]
                m = j.get("latest_metric") or {}
                tail = "\n".join((data.get("logs") or "").splitlines()[-14:])
                gpu_line = (
                    f"GPU Util: {m.get('gpu_util', '—')}% · VRAM: {m.get('vram_used_mb', '—')}/{m.get('vram_total_mb', '—')} MB"
                    if "gpu_util" in m
                    else "GPU telemetry pending…"
                )
                loss_line = f"Step: {m.get('step', '—')} · Epoch: {m.get('epoch', '—')} · Loss: {m.get('loss', '—')}"
                live.update(
                    Panel(
                        f"[bold]{j['name']}[/bold] ({j['id']}) — Status: [bold cyan]{j['status']}[/bold cyan]\n"
                        f"Hardware: {j['gpu_detected'] or j['hardware']} · Auto-Stop: {j['auto_stop']}\n"
                        f"{gpu_line}\n{loss_line}\n\n[dim]{tail}[/dim]",
                        title="ctrain watch",
                    )
                )
                if j["status"] in terminal:
                    break
                time.sleep(2.5)
    except KeyboardInterrupt:
        return


@app.command("stop")
def stop(job_id: str) -> None:
    """Stop a running job and release its Colab VM."""
    res = _api_request("POST", f"/api/jobs/{job_id}/stop")
    console.print(f"[yellow]Stopped[/yellow] {job_id} (status={res['job']['status']})")


@app.command("pull")
def pull(job_id: str, dest: Path = typer.Argument(Path("./artifacts"), help="Local destination directory.")) -> None:
    """Download all collected artifacts for a job."""
    data = _api_request("GET", f"/api/jobs/{job_id}/artifacts")
    arts = data.get("artifacts") or []
    if not arts:
        console.print("[yellow]No artifacts found for this job.[/yellow]")
        return
    dest_res = dest.resolve()
    dest_res.mkdir(parents=True, exist_ok=True)
    try:
        with httpx.Client(timeout=180.0) as client:
            for a in arts:
                out = (dest_res / a["path"]).resolve()
                if dest_res not in out.parents:
                    console.print(f"[red]Skipping unsafe artifact path:[/red] {a['path']}")
                    continue
                out.parent.mkdir(parents=True, exist_ok=True)
                with client.stream("GET", f"{DEFAULT_API_URL}/api/jobs/{job_id}/artifacts/{a['path']}", headers=_api_headers()) as r:
                    r.raise_for_status()
                    with out.open("wb") as fh:
                        for chunk in r.iter_bytes(chunk_size=1024 * 1024):
                            fh.write(chunk)
                console.print(f"[green]Downloaded[/green] {out} ({a['size_bytes']:,} B)")
    except httpx.HTTPError as exc:
        console.print(f"[red]Artifact download failed:[/red] {exc}")
        raise typer.Exit(1) from None


if __name__ == "__main__":
    app()

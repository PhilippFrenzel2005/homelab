"""PurpleForge BAS Campaign Orchestrator, Persistence & `soc-purple` CLI."""

from __future__ import annotations

import argparse
import fcntl
import json
import os
import shlex
import subprocess
import sys
import uuid
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path

import httpx

from purpleforge.catalog import (
    PURPLE_CAMPAIGNS,
    PURPLE_TECHNIQUES,
    resolve_campaign_steps,
)
from purpleforge.contracts import (
    PurpleCampaignRun,
    PurpleStepResult,
    PurpleTechniqueSpec,
)
from purpleforge.scorer import (
    build_arkime_pcap_url,
    load_recent_purple_runs,
    verify_step_detections,
)

ENV_PATH = Path("/srv/soc/.env")
DEFAULT_RUNS_JSONL = Path("/srv/soc/data/purple-runs.jsonl")
DEFAULT_LOCK_PATH = Path("/tmp/soc-purpleforge.lock")
DEFAULT_GDRIVE_DIR = Path("/srv/gdrive/purple-reports")


def _load_soc_env() -> dict[str, str]:
    env: dict[str, str] = {}
    if ENV_PATH.exists():
        for raw in ENV_PATH.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def build_probe_ssh_command(spec: PurpleTechniqueSpec, command: str, *, eclipse_host: str) -> list[str]:
    """Construct the exact SSH invocation to execute an allowlisted probe safely."""
    if spec.executor == "local_canary":
        return ["bash", "-c", command]
    target_ip = "10.66.66.50" if spec.executor == "purple_ssh" else "10.66.66.12"
    inner = (
        f"ssh -o StrictHostKeyChecking=no -o ConnectTimeout=6 -o BatchMode=yes "
        f"socadmin@{target_ip} {shlex.quote(command)}"
    )
    return [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=6",
        eclipse_host,
        inner,
    ]


def _run_probe_cmd(
    spec: PurpleTechniqueSpec,
    command: str,
    *,
    eclipse_host: str,
    timeout_sec: int,
) -> tuple[int, str]:
    argv = build_probe_ssh_command(spec, command, eclipse_host=eclipse_host)
    try:
        proc = subprocess.run(
            argv,
            capture_output=True,
            text=True,
            timeout=timeout_sec,
            check=False,
        )
        out = (proc.stdout + ("\n" + proc.stderr if proc.stderr else "")).strip()
        return proc.returncode, out[:600]
    except (subprocess.SubprocessError, OSError) as exc:
        return 124, f"probe_exec_error: {exc}"


def _trigger_grr_proof_flow(host_name: str, *, grr_url: str) -> tuple[str, str]:
    """Best-effort read-only GRR ListProcesses flow on detected endpoint."""
    try:
        with httpx.Client(timeout=6.0) as client:
            r = client.get(f"{grr_url.rstrip('/')}/api/v2/clients", params={"query": "."})
            if r.status_code != 200:
                return "", ""
            raw = r.text.lstrip()
            if raw.startswith(")]}'"):
                raw = raw.split("\n", 1)[1] if "\n" in raw else "{}"
            items = json.loads(raw).get("items") or []
            needle = host_name.lower()
            cid = next(
                (
                    str(c.get("clientId"))
                    for c in items
                    if needle in str((c.get("osInfo") or {}).get("fqdn") or "").lower()
                    or needle in str((c.get("osInfo") or {}).get("node") or "").lower()
                ),
                "",
            )
            if not cid:
                return "", ""
            csrf = r.cookies.get("csrftoken", "")
            pr = client.post(
                f"{grr_url.rstrip('/')}/api/v2/clients/{cid}/flows",
                headers={"X-CSRFToken": csrf, "Content-Type": "application/json"},
                json={"flow": {"name": "ListProcesses"}},
            )
            if pr.status_code != 200:
                return "", ""
            praw = pr.text.lstrip()
            if praw.startswith(")]}'"):
                praw = praw.split("\n", 1)[1] if "\n" in praw else "{}"
            fid = str(json.loads(praw).get("flowId") or "")
            if not fid:
                return "", ""
            return fid, f"https://grr.frenzel.lol/v2/clients/{cid}/flows/{fid}"
    except (httpx.HTTPError, ValueError, OSError):
        return "", ""


def _persist_to_clickhouse(run: PurpleCampaignRun, env: dict[str, str]) -> None:
    ch_url = os.environ.get("SOC_CLICKHOUSE_URL", "http://192.168.178.130:8123").rstrip("/")
    ch_pw = env.get("CLICKHOUSE_WRITER_PASSWORD") or os.environ.get("CLICKHOUSE_WRITER_PASSWORD", "")
    if not ch_pw:
        return
    auth = ("soc_writer", ch_pw)
    run_row = {
        "run_id": run.run_id,
        "campaign_id": run.campaign_id,
        "campaign_name": run.campaign_name,
        "triggered_by": run.triggered_by,
        "status": run.status,
        "total_steps": run.total_steps,
        "detected_count": run.detected_count,
        "telemetry_only_count": run.telemetry_only_count,
        "missed_count": run.missed_count,
        "overall_score_pct": run.overall_score_pct,
        "median_mttd_sec": run.median_mttd_sec if run.median_mttd_sec is not None else -1.0,
        "summary_json": run.model_dump_json(),
    }
    step_rows = [
        {
            "run_id": run.run_id,
            "step_id": s.step_id,
            "technique_id": s.technique_id,
            "tactic": s.tactic,
            "name": s.name,
            "target_host": s.target_host,
            "status": s.status,
            "telemetry_hits": s.telemetry_hits,
            "suricata_hits": s.suricata_hits,
            "bus_verdict_hits": s.bus_verdict_hits,
            "siem_alert_hits": s.siem_alert_hits,
            "telemetry_mttd_sec": s.telemetry_mttd_sec if s.telemetry_mttd_sec is not None else -1.0,
            "siem_mttd_sec": s.siem_mttd_sec if s.siem_mttd_sec is not None else -1.0,
            "matched_rules": s.matched_rules,
            "kibana_alert_url": s.kibana_alert_url,
            "grr_flow_id": s.grr_flow_id,
        }
        for s in run.steps
    ]
    try:
        with httpx.Client(auth=auth, timeout=6.0) as client:
            client.post(
                f"{ch_url}/",
                params={"query": "INSERT INTO soc.purple_runs FORMAT JSONEachRow"},
                content=(json.dumps(run_row) + "\n").encode("utf-8"),
            )
            if step_rows:
                payload = "\n".join(json.dumps(r) for r in step_rows) + "\n"
                client.post(
                    f"{ch_url}/",
                    params={"query": "INSERT INTO soc.purple_results FORMAT JSONEachRow"},
                    content=payload.encode("utf-8"),
                )
    except httpx.HTTPError:
        return


def _persist_run(
    run: PurpleCampaignRun,
    *,
    env: dict[str, str],
    runs_jsonl: Path,
    gdrive_dir: Path,
) -> None:
    try:
        if os.path.ismount("/srv/gdrive") and gdrive_dir.parent.exists():
            gdrive_dir.mkdir(parents=True, exist_ok=True)
            report_file = gdrive_dir / f"purple-{run.run_id}.json"
            run.report_path = str(report_file)
            report_file.write_text(
                json.dumps(run.to_summary_dict(), indent=2), encoding="utf-8"
            )
    except OSError:
        pass

    runs_jsonl.parent.mkdir(parents=True, exist_ok=True)
    with runs_jsonl.open("a", encoding="utf-8") as fh:
        fh.write(run.model_dump_json() + "\n")

    _persist_to_clickhouse(run, env)


def run_purple_campaign(
    *,
    campaign_id: str | None = "quick_smoke",
    step_ids: list[str] | None = None,
    triggered_by: str = "cli",
    dry_run: bool = False,
    enable_grr_proof: bool = True,
    runs_jsonl: Path = DEFAULT_RUNS_JSONL,
    lock_path: Path = DEFAULT_LOCK_PATH,
    gdrive_dir: Path = DEFAULT_GDRIVE_DIR,
    on_progress: Callable[[PurpleCampaignRun], None] | None = None,
) -> PurpleCampaignRun:
    """Execute a safe, lock-guarded PurpleForge validation campaign end-to-end."""
    cid, cname, specs = resolve_campaign_steps(campaign_id=campaign_id, step_ids=step_ids)
    run_id = f"pf-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:6]}"
    run = PurpleCampaignRun(
        run_id=run_id,
        campaign_id=cid,
        campaign_name=cname,
        triggered_by=triggered_by,
        status="running",
        steps=[
            PurpleStepResult(
                run_id=run_id,
                step_id=s.step_id,
                technique_id=s.technique_id,
                tactic=s.tactic,
                name=s.name,
                target_host=s.target_host,
                status="pending",
                why_it_works=s.why_it_works,
                detection_hint=s.detection_hint,
            )
            for s in specs
        ],
    )
    run.recompute_metrics()

    env = _load_soc_env()
    es_url = os.environ.get("SOC_ELASTIC_URL", "http://192.168.178.130:9200")
    api_key = env.get("ELASTIC_API_KEY") or os.environ.get("ELASTIC_API_KEY", "")
    es_headers = {"Authorization": f"ApiKey {api_key}"} if api_key else {}
    bus_url = os.environ.get("SOC_DETECTOR_BUS_URL", "http://127.0.0.1:8905")
    grr_url = os.environ.get("SOC_GRR_API_URL", "http://127.0.0.1:8899")
    eclipse_host = os.environ.get("SOC_ECLIPSE_SSH", "root@192.168.178.130")

    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("w", encoding="utf-8") as lock_fh:
        try:
            fcntl.flock(lock_fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise RuntimeError("Another PurpleForge BAS campaign is already running") from exc

        try:
            if on_progress:
                on_progress(run)

            for idx, spec in enumerate(specs):
                step_res = run.steps[idx]
                step_res.status = "running"
                t0 = datetime.now(UTC)
                step_res.started_at = t0.isoformat()
                step_res.arkime_pcap_url = build_arkime_pcap_url(spec.target_host, t0)
                if on_progress:
                    on_progress(run)

                rendered_cmd = spec.command.replace("{run_id}", run_id)
                rendered_cleanup = spec.cleanup_command.replace("{run_id}", run_id)

                if dry_run:
                    step_res.probe_exit_code = 0
                    step_res.probe_stdout_snippet = f"[dry-run] {rendered_cmd[:200]}"
                    step_res.status = "telemetry_only"
                    step_res.finished_at = datetime.now(UTC).isoformat()
                    run.recompute_metrics()
                    if on_progress:
                        on_progress(run)
                    continue

                try:
                    rc, out = _run_probe_cmd(
                        spec,
                        rendered_cmd,
                        eclipse_host=eclipse_host,
                        timeout_sec=spec.timeout_sec,
                    )
                    step_res.probe_exit_code = rc
                    step_res.probe_stdout_snippet = out
                finally:
                    if rendered_cleanup:
                        _run_probe_cmd(
                            spec,
                            rendered_cleanup,
                            eclipse_host=eclipse_host,
                            timeout_sec=15,
                        )

                verify_step_detections(
                    spec=spec,
                    result=step_res,
                    t0=t0,
                    es_url=es_url,
                    es_headers=es_headers,
                    bus_url=bus_url,
                )

                if (
                    enable_grr_proof
                    and step_res.status == "detected"
                    and spec.grr_auto_triage_host
                ):
                    fid, furl = _trigger_grr_proof_flow(
                        spec.grr_auto_triage_host, grr_url=grr_url
                    )
                    step_res.grr_flow_id = fid
                    step_res.grr_ui_url = furl

                run.recompute_metrics()
                if on_progress:
                    on_progress(run)

            run.status = "completed"
            run.finished_at = datetime.now(UTC).isoformat()
            run.recompute_metrics()
            if not dry_run:
                _persist_run(run, env=env, runs_jsonl=runs_jsonl, gdrive_dir=gdrive_dir)
            if on_progress:
                on_progress(run)
            return run
        except Exception:
            run.status = "failed"
            run.finished_at = datetime.now(UTC).isoformat()
            run.recompute_metrics()
            if on_progress:
                on_progress(run)
            raise


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="soc-purple",
        description="PurpleForge Autonomous BAS & Continuous Detection Validation CLI",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="List available safe Purple-Team campaigns and ATT&CK techniques")

    p_run = sub.add_parser("run", help="Run a safe Purple-Team detection validation campaign")
    p_run.add_argument("--campaign", default="quick_smoke", choices=sorted(PURPLE_CAMPAIGNS))
    p_run.add_argument("--steps", help="Comma-separated allowlisted step IDs (overrides --campaign)")
    p_run.add_argument("--dry-run", action="store_true", help="Print & simulate without executing SSH probes")
    p_run.add_argument("--no-grr", action="store_true", help="Skip automatic GRR ListProcesses proof flows")

    p_sc = sub.add_parser("scorecard", help="Display recent PurpleForge validation scorecards")
    p_sc.add_argument("--limit", type=int, default=5)

    args = parser.parse_args(argv)

    if args.cmd == "list":
        print("=== PurpleForge Campaigns ===")
        for c in PURPLE_CAMPAIGNS.values():
            print(f"  {c.campaign_id:<22} {c.name} [{', '.join(c.step_ids)}]")
        print("\n=== Allowlisted Non-Destructive Techniques ===")
        for t in PURPLE_TECHNIQUES.values():
            print(f"  {t.step_id:<30} {t.technique_id:<10} {t.tactic:<18} target={t.target_host}")
        return 0

    if args.cmd == "scorecard":
        runs = load_recent_purple_runs(str(DEFAULT_RUNS_JSONL), limit=args.limit)
        print(json.dumps(runs, indent=2))
        return 0

    if args.cmd == "run":
        step_ids = [s.strip() for s in args.steps.split(",") if s.strip()] if args.steps else None
        run = run_purple_campaign(
            campaign_id=args.campaign,
            step_ids=step_ids,
            triggered_by="cli",
            dry_run=args.dry_run,
            enable_grr_proof=not args.no_grr,
        )
        print(json.dumps(run.to_summary_dict(), indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())

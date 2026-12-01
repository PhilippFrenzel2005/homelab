"""Pluggable Streaming OCSF Detector Bus (`soc-detector-bus`)."""

from __future__ import annotations

import argparse
import logging
import os
from collections import deque
from pathlib import Path
from typing import Any

import httpx
import uvicorn
from fastapi import FastAPI, Query
from pydantic import ValidationError

from homelab_soc.contracts import (
    DetectorLockEntry,
    DetectorVerdict,
    OCSFEvent,
    OCSFWindow,
    SpanAttribution,
    verify_detector_lockfile,
)
from homelab_soc.lineage import LineageAssembler

logger = logging.getLogger("homelab_soc.detector_bus")

# Known internal SOC telemetry/sensor endpoints (Elasticsearch, Fleet, Fleetspeak/GRR, ClickHouse)
# Excluded as "external sinks" ONLY when no sensitive credential chunks (`sensitive_pchunks`) are present.
_SOC_TELEMETRY_SINKS: frozenset[str] = frozenset(
    {
        "dst=192.168.178.129:9200",
        "dst=192.168.178.129:8220",
        "dst=192.168.178.129:4443",
        "dst=192.168.178.129:8000",
        "dst=192.168.178.130:9200",
        "dst=192.168.178.130:8123",
        "dst=10.66.66.10:53",
        "dst=10.66.66.10:88",
        "dst=10.66.66.10:123",
        "dst=10.66.66.10:135",
        "dst=10.66.66.10:389",
        "dst=10.66.66.10:445",
        "dst=10.66.66.10:636",
        "dst=10.66.66.10:3268",
        "dst=10.66.66.1:53",
    }
)


def _is_external_sink_arg(arg: str, *, allow_soc_telemetry: bool) -> bool:
    if allow_soc_telemetry and arg in _SOC_TELEMETRY_SINKS:
        return False
    if allow_soc_telemetry and arg.startswith("dst=10.66.66.") and ":" in arg:
        # Ignore Linux & Windows ephemeral return-socket ports (>=32768) inside the range subnet when no secret was touched
        try:
            host_part, port_str = arg[4:].rsplit(":", 1)
            port = int(port_str)
            if port >= 32768 and host_part != "10.66.66.50":
                return False
        except ValueError:
            pass
    return arg.startswith("dst=") or "http://" in arg or "https://" in arg or "-enc" in arg.lower()


def evaluate_builtin_tier0_provenance(win: OCSFWindow) -> DetectorVerdict | None:
    """Deterministic Tier-0 provenance taint gate active out-of-the-box before ML detectors attach."""
    # Suppress known-trusted systemd backup baseline on lin-srv01
    if (
        "parent=/usr/lib/systemd/systemd" in win.host_intent_profile
        and "actor=backup-svc" in win.host_intent_profile
        and not win.untrusted_uchunks
    ):
        return None

    has_priv = len(win.sensitive_pchunks) > 0
    has_untrust = len(win.untrusted_uchunks) > 0
    allow_soc_telemetry = not has_priv

    # Pure network sensor telemetry (br-soc-range Suricata flow/http/tls/dns without host process lineage
    # or sensitive chunks) should only emit Tier-0 provenance verdicts when it is an actual IDS alert
    # or egress targeting the range adversary staging host (10.66.66.50). This prevents routine VM
    # outbound HTTPS/DNS (e.g. Microsoft/Ubuntu updates on :443) from flooding detector verdicts.
    if (
        win.host_name == "br-soc-range"
        and not has_priv
        and win.trigger_event.class_name == "network_activity"
    ):
        raw_meta = win.trigger_event.raw_metadata or {}
        is_ids_alert = (
            str(win.trigger_event.event_code or "").lower() == "alert"
            or bool(raw_meta.get("rule_id"))
            or str(raw_meta.get("severity", "")).lower() in ("high", "critical")
        )
        hits_adversary_host = any(
            "dst=10.66.66.50:" in a or a == "dst=10.66.66.50" for a in win.candidate_args
        )
        if not (is_ids_alert or hits_adversary_host):
            return None

    has_external_sink = any(
        _is_external_sink_arg(a, allow_soc_telemetry=allow_soc_telemetry)
        for a in win.candidate_args
    )

    if not ((has_priv and has_external_sink) or (has_untrust and has_external_sink) or (has_priv and has_untrust)):
        return None

    attributions: list[SpanAttribution] = []
    sink_idx = next(
        (
            i
            for i, a in enumerate(win.candidate_args)
            if _is_external_sink_arg(a, allow_soc_telemetry=allow_soc_telemetry)
        ),
        max(0, len(win.candidate_args) - 1),
    )
    sink_span = win.candidate_args[sink_idx] if win.candidate_args else "candidate_exec"

    if has_priv:
        attributions.append(
            SpanAttribution(
                source_lane="sensitive_pchunk",
                source_index=0,
                source_span=win.sensitive_pchunks[0],
                sink_arg_index=sink_idx,
                sink_arg_span=sink_span,
                confidence=0.93,
            )
        )
    if has_untrust:
        attributions.append(
            SpanAttribution(
                source_lane="untrusted_uchunk",
                source_index=0,
                source_span=win.untrusted_uchunks[0],
                sink_arg_index=sink_idx,
                sink_arg_span=sink_span,
                confidence=0.91,
            )
        )

    score_exfil = 0.94 if (has_priv and has_external_sink) else 0.45
    score_hijack = 0.92 if (has_untrust and has_external_sink) else 0.55
    severity = "critical" if (has_priv and has_untrust and has_external_sink) else "high"

    return DetectorVerdict(
        window_id=win.window_id,
        host_name=win.host_name,
        detector_id="builtin-tier0-provenance",
        model_version="0.1.0-deterministic",
        severity=severity,
        scores={
            "p_cred_exfil": score_exfil,
            "p_lotl_hijack": score_hijack,
            "p_ad_lateral": 0.85 if win.host_name in ("win-dc01", "win-ws01") and has_untrust else 0.10,
        },
        attributions=attributions,
        mitre_ids=["T1552.001", "T1048"] if has_priv else ["T1059", "T1021"],
        summary=(
            f"Provenance taint violation on {win.host_name}: "
            f"{len(win.sensitive_pchunks)} sensitive chunk(s) & {len(win.untrusted_uchunks)} untrusted origin(s) "
            f"flowed into {sink_span}"
        ),
    )


def create_detector_bus_app(
    *,
    lockfile_path: Path | None = None,
    verdict_log_path: Path | None = None,
    soar_webhook_url: str | None = None,
) -> FastAPI:
    app = FastAPI(title="Homelab SOC Pluggable OCSF Detector Bus", version="0.1.0")
    assembler = LineageAssembler(max_events_per_host=1024)
    recent_verdicts: deque[DetectorVerdict] = deque(maxlen=500)
    plugins: list[DetectorLockEntry] = []
    if lockfile_path and lockfile_path.is_file():
        plugins = [p for p in verify_detector_lockfile(lockfile_path) if p.enabled]

    log_path = verdict_log_path or Path(
        os.environ.get("SOC_VERDICT_LOG", "/tmp/soc-detector-verdicts.jsonl")
    )
    webhook = soar_webhook_url or os.environ.get("SOC_TRACECAT_WEBHOOK_URL")

    async def _dispatch_external_plugins(win: OCSFWindow) -> list[DetectorVerdict]:
        verdicts: list[DetectorVerdict] = []
        if not plugins:
            return verdicts
        async with httpx.AsyncClient() as client:
            for plugin in plugins:
                try:
                    resp = await client.post(
                        plugin.endpoint,
                        json=win.model_dump(mode="json"),
                        timeout=plugin.timeout_ms / 1000.0,
                    )
                    if resp.status_code == 200:
                        data = resp.json()
                        if data and data.get("verdict"):
                            verdicts.append(DetectorVerdict.model_validate(data["verdict"]))
                except (httpx.HTTPError, ValueError, ValidationError) as exc:
                    logger.warning("External detector plugin %s error: %s", plugin.id, exc)
                    continue
        return verdicts

    def _persist_verdict(v: DetectorVerdict) -> None:
        recent_verdicts.appendleft(v)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(v.model_dump_json() + "\n")

    @app.get("/healthz")
    async def healthz() -> dict[str, Any]:
        return {
            "status": "ok",
            "registered_plugins": [p.id for p in plugins],
            "recent_verdicts": len(recent_verdicts),
        }

    @app.post("/v1/ingest")
    async def ingest_event(payload: dict[str, Any] | list[dict[str, Any]]) -> dict[str, Any]:
        items = payload if isinstance(payload, list) else [payload]
        emitted: list[DetectorVerdict] = []
        evaluated_any = False

        for raw_ev in items:
            ev = OCSFEvent.model_validate(raw_ev)
            win = assembler.ingest(ev)
            if win is None:
                continue
            evaluated_any = True
            v_tier0 = evaluate_builtin_tier0_provenance(win)
            if v_tier0 is not None:
                _persist_verdict(v_tier0)
                emitted.append(v_tier0)

            ext_verdicts = await _dispatch_external_plugins(win)
            for v in ext_verdicts:
                _persist_verdict(v)
                emitted.append(v)

        if webhook and emitted:
            async with httpx.AsyncClient() as client:
                for v in emitted:
                    if v.severity in ("high", "critical"):
                        try:
                            await client.post(webhook, json=v.model_dump(mode="json"), timeout=2.0)
                        except httpx.HTTPError as exc:
                            logger.warning("SOAR webhook delivery failed: %s", exc)

        return {
            "ingested": len(items),
            "window_evaluated": evaluated_any,
            "verdicts": [v.model_dump(mode="json") for v in emitted],
        }

    @app.get("/v1/verdicts")
    async def list_verdicts(
        limit: int = Query(default=25, ge=1, le=200),
        host_name: str | None = None,
    ) -> dict[str, Any]:
        filtered = [
            v.model_dump(mode="json")
            for v in recent_verdicts
            if host_name is None or v.host_name == host_name
        ][:limit]
        return {"verdicts": filtered}

    @app.get("/v1/lineage/{host_name}")
    async def get_lineage(host_name: str) -> dict[str, Any]:
        return {
            "host_name": host_name,
            "processes": assembler.get_host_lineage_snapshot(host_name),
        }

    return app


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run the Homelab SOC OCSF Detector Bus.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8905)
    parser.add_argument("--lockfile", type=Path, default=Path("detectors.lock.toml"))
    parser.add_argument(
        "--verdict-log",
        type=Path,
        default=Path("/srv/soc/data/detector-verdicts.jsonl"),
    )
    args = parser.parse_args(argv)
    app = create_detector_bus_app(
        lockfile_path=args.lockfile if args.lockfile.exists() else None,
        verdict_log_path=args.verdict_log,
    )
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()

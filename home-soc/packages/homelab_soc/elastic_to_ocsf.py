"""Real-time Elastic Security ECS -> ClickHouse OCSF v1.3 + Detector Bus bridge (`elastic-to-ocsf`).

Closes the Windows & Elastic Defend EDR telemetry split-brain by tailing Elasticsearch
(`logs-endpoint.events.*`, `logs-system.security-*`, `logs-system.system-*`,
`logs-windows.sysmon_operational-*`, `logs-soc.yara_hunt-*`), normalizing ECS documents
into OCSF v1.3 rows, batch-inserting into ClickHouse `soc.ocsf_events`, and forwarding
high-signal endpoint events to `soc-detector-bus` (`/v1/ingest`).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

_FRAC_RE = re.compile(r"\.(\d+)(?=(?:[Zz]|[+-]\d{2}:\d{2})?$)")


def parse_iso_timestamp(ts: str) -> tuple[datetime, int] | None:
    """Parse an ISO-8601 timestamp into a sortable `(utc_datetime_sec, nanoseconds)` tuple.

    Handles variable-length fractional seconds (e.g. `.2Z`, `.234Z`, `.2021909Z`)
    and arbitrary UTC offsets without lexicographical string comparison bugs.
    """
    if not ts:
        return None
    raw = ts.strip()
    ns = 0
    m = _FRAC_RE.search(raw)
    if m:
        ns = int((m.group(1) + "000000000")[:9])
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return (dt.astimezone(UTC).replace(microsecond=0), ns)


def is_newer_timestamp(candidate: str, current: str) -> bool:
    """Return True iff ISO-8601 `candidate` represents a strictly newer instant than `current`."""
    cand_key = parse_iso_timestamp(candidate)
    if cand_key is None:
        return False
    curr_key = parse_iso_timestamp(current)
    if curr_key is None:
        return True
    return cand_key > curr_key

ENV_PATH = Path("/srv/soc/.env")
DEFAULT_CURSOR_PATH = Path("/srv/soc/data/elastic_ocsf_cursor.json")
DEFAULT_ES_URL = "http://192.168.178.130:9200"
DEFAULT_CH_URL = "http://192.168.178.130:8123"
DEFAULT_BUS_URL = "http://127.0.0.1:8905"

TARGET_INDICES = (
    "logs-endpoint.events.process-*,"
    "logs-endpoint.events.file-*,"
    "logs-endpoint.events.network-*,"
    "logs-endpoint.events.security-*,"
    "logs-system.security-*,"
    "logs-system.system-*,"
    "logs-windows.sysmon_operational-*,"
    "logs-windows.powershell_operational-*,"
    "logs-winlog.winlog-*,"
    "logs-tetragon.events-*,"
    "logs-soc.yara_hunt-*"
)


def _load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    if ENV_PATH.exists():
        for raw in ENV_PATH.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def _deep_get(doc: dict[str, Any], *paths: str, default: Any = "") -> Any:
    for path in paths:
        if path in doc and doc[path] not in (None, ""):
            return doc[path]
        cur: Any = doc
        ok = True
        for part in path.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                ok = False
                break
        if ok and cur not in (None, ""):
            return cur
    return default


def _classify_ocsf(dataset: str, categories: Any) -> str:
    ds = dataset.lower()
    cats = [str(c).lower() for c in (categories if isinstance(categories, list) else [categories or ""])]
    if "yara" in ds or "security" in ds and "endpoint.events.security" in ds:
        return "security_finding"
    if "process" in ds or "process" in cats:
        return "process_activity"
    if "file" in ds or "file" in cats:
        return "file_activity"
    if "network" in ds or "network" in cats:
        return "network_activity"
    if "authentication" in cats or "system.security" in ds:
        return "authentication"
    return "system_activity"


def ecs_doc_to_ocsf_row(doc_id: str, src: dict[str, Any]) -> dict[str, Any]:
    """Normalize an Elasticsearch ECS document into a ClickHouse `soc.ocsf_events` row."""
    dataset = str(_deep_get(src, "event.dataset", default=""))
    categories = _deep_get(src, "event.category", default=[])
    class_name = _classify_ocsf(dataset, categories)

    ts_raw = str(_deep_get(src, "@timestamp", default=""))
    try:
        dt = datetime.fromisoformat(ts_raw) if ts_raw else datetime.now(UTC)
        dt = dt.astimezone(UTC)
    except ValueError:
        dt = datetime.now(UTC)

    event_code = str(_deep_get(src, "event.code", "winlog.event_id", "event.action", default=""))
    if isinstance(event_code, list):
        event_code = str(event_code[0]) if event_code else ""

    severity = str(_deep_get(src, "event.severity_label", "kibana.alert.severity", default="informational")).lower()
    if severity not in ("informational", "low", "medium", "high", "critical"):
        severity = "high" if "yara" in dataset.lower() else "informational"

    host_name = str(_deep_get(src, "host.name", "host.hostname", default="unknown")).split(".")[0]
    actor_user = str(_deep_get(src, "user.name", "winlog.event_data.SubjectUserName", default=""))
    target_user = str(_deep_get(src, "user.target.name", "winlog.event_data.TargetUserName", default=""))

    process_uid = str(_deep_get(src, "process.entity_id", "process.pid", default=""))
    parent_uid = str(_deep_get(src, "process.parent.entity_id", "process.parent.pid", default=""))
    process_path = str(_deep_get(src, "process.executable", "process.name", default=""))
    parent_path = str(_deep_get(src, "process.parent.executable", "process.parent.name", default=""))
    cmd_line = str(_deep_get(src, "process.command_line", "message", default=""))[:1024]
    file_path = str(_deep_get(src, "file.path", default=""))
    src_ip = str(_deep_get(src, "source.ip", "winlog.event_data.IpAddress", default=""))
    dst_ip = str(_deep_get(src, "destination.ip", default=""))
    try:
        dst_port = int(_deep_get(src, "destination.port", default=0) or 0)
        if not (0 <= dst_port <= 65535):
            dst_port = 0
    except (ValueError, TypeError):
        dst_port = 0

    rule_id = str(_deep_get(src, "rule.id", default=""))
    rule_title = str(_deep_get(src, "rule.name", default=""))

    compact_raw = {
        "dataset": dataset,
        "event_code": event_code,
        "host": host_name,
        "action": _deep_get(src, "event.action", default=""),
        "process": process_path,
        "cmd": cmd_line[:300],
        "file": file_path,
    }

    return {
        "event_uid": f"es-{doc_id}",
        "time_dt": dt.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3],
        "class_name": class_name,
        "event_code": event_code[:64],
        "severity": severity,
        "rule_id": rule_id[:128],
        "rule_title": rule_title[:256],
        "host_name": host_name[:128],
        "actor_user": actor_user[:128],
        "target_user": target_user[:128],
        "process_uid": process_uid[:128],
        "parent_process_uid": parent_uid[:128],
        "process_path": process_path[:512],
        "parent_process_path": parent_path[:512],
        "cmd_line": cmd_line,
        "file_path": file_path[:512],
        "src_ip": src_ip[:64],
        "dst_ip": dst_ip[:64],
        "dst_port": dst_port,
        "raw_json": json.dumps(compact_raw, separators=(",", ":")),
    }


def _load_cursor(path: Path, *, backfill_hours: int = 2) -> str:
    if path.exists():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            ts = str(data.get("last_ts") or "")
            if ts:
                return ts
        except (ValueError, OSError):
            pass
    return (datetime.now(UTC) - timedelta(hours=backfill_hours)).isoformat()


def _save_cursor(path: Path, last_ts: str, total_ingested: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "last_ts": last_ts,
                "total_ingested": total_ingested,
                "updated_at": datetime.now(UTC).isoformat(),
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def _fetch_batch(
    es_client: httpx.Client,
    *,
    es_url: str,
    since_iso: str,
    batch_size: int = 250,
) -> list[dict[str, Any]]:
    query = {
        "size": batch_size,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "query": {"range": {"@timestamp": {"gt": since_iso}}},
        "_source": [
            "@timestamp",
            "event.dataset",
            "event.category",
            "event.code",
            "event.action",
            "event.severity_label",
            "host.name",
            "host.hostname",
            "user.name",
            "user.target.name",
            "winlog.event_id",
            "winlog.event_data.SubjectUserName",
            "winlog.event_data.TargetUserName",
            "winlog.event_data.IpAddress",
            "process.entity_id",
            "process.pid",
            "process.executable",
            "process.name",
            "process.command_line",
            "process.parent.entity_id",
            "process.parent.pid",
            "process.parent.executable",
            "process.parent.name",
            "file.path",
            "source.ip",
            "destination.ip",
            "destination.port",
            "rule.id",
            "rule.name",
            "message",
        ],
    }
    resp = es_client.post(
        f"{es_url.rstrip('/')}/{TARGET_INDICES}/_search",
        params={"ignore_unavailable": "true", "allow_no_indices": "true"},
        json=query,
    )
    resp.raise_for_status()
    return list((resp.json().get("hits") or {}).get("hits") or [])


def run_once(
    *,
    es_url: str,
    es_headers: dict[str, str],
    ch_url: str,
    ch_auth: tuple[str, str] | None,
    bus_url: str,
    cursor_path: Path,
    batch_size: int = 250,
    max_batches: int = 10,
    skip_bus: bool = False,
) -> int:
    last_ts = _load_cursor(cursor_path)
    total_written = 0

    with httpx.Client(headers=es_headers, timeout=15.0, verify=False) as es_client, httpx.Client(
        auth=ch_auth, timeout=15.0
    ) as ch_client, httpx.Client(timeout=5.0) as bus_client:
        for _ in range(max_batches):
            hits = _fetch_batch(es_client, es_url=es_url, since_iso=last_ts, batch_size=batch_size)
            if not hits:
                break

            rows: list[dict[str, Any]] = []
            bus_events: list[dict[str, Any]] = []
            newest_ts = last_ts
            newest_key = parse_iso_timestamp(last_ts)

            for h in hits:
                src = h.get("_source") or {}
                ts = str(src.get("@timestamp") or "")
                ts_key = parse_iso_timestamp(ts)
                if ts_key is not None and (newest_key is None or ts_key > newest_key):
                    newest_ts = ts
                    newest_key = ts_key
                row = ecs_doc_to_ocsf_row(str(h.get("_id") or ""), src)
                rows.append(row)
                if row["class_name"] in ("process_activity", "file_activity", "network_activity") and (
                    row["process_path"] or row["file_path"] or row["dst_ip"]
                ):
                    bus_events.append(
                        {
                            "event_uid": row["event_uid"],
                            "class_name": row["class_name"],
                            "event_code": row["event_code"],
                            "severity": row["severity"],
                            "host_name": row["host_name"],
                            "actor_user": row["actor_user"],
                            "target_user": row["target_user"],
                            "process_uid": row["process_uid"],
                            "parent_process_uid": row["parent_process_uid"],
                            "process_path": row["process_path"],
                            "parent_process_path": row["parent_process_path"],
                            "cmd_line": row["cmd_line"],
                            "file_path": row["file_path"],
                            "src_ip": row["src_ip"],
                            "dst_ip": row["dst_ip"],
                            "dst_port": row["dst_port"],
                        }
                    )

            payload = "\n".join(json.dumps(r) for r in rows) + "\n"
            ch_resp = ch_client.post(
                f"{ch_url.rstrip('/')}/",
                params={"query": "INSERT INTO soc.ocsf_events FORMAT JSONEachRow"},
                content=payload.encode("utf-8"),
            )
            ch_resp.raise_for_status()

            if bus_events and not skip_bus:
                for i in range(0, len(bus_events), 50):
                    try:
                        bus_client.post(f"{bus_url.rstrip('/')}/v1/ingest", json=bus_events[i : i + 50])
                    except httpx.HTTPError:
                        break

            total_written += len(rows)
            last_ts = newest_ts
            _save_cursor(cursor_path, last_ts, total_written)
            if len(hits) < batch_size:
                break

    return total_written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Elastic Security ECS -> ClickHouse OCSF & Detector Bus Bridge")
    parser.add_argument("--once", action="store_true", help="Run one sync cycle and exit")
    parser.add_argument("--interval", type=float, default=15.0, help="Polling interval in seconds")
    parser.add_argument("--batch-size", type=int, default=250, help="Documents per Elasticsearch/ClickHouse batch")
    parser.add_argument("--max-batches", type=int, default=0, help="Max batches per cycle (0 = default)")
    parser.add_argument("--skip-bus", action="store_true", help="Skip forwarding to detector bus (useful for historical catch-up)")
    parser.add_argument("--cursor", type=Path, default=DEFAULT_CURSOR_PATH)
    args = parser.parse_args(argv)

    env = _load_env()
    es_url = os.environ.get("SOC_ELASTIC_URL", DEFAULT_ES_URL)
    api_key = env.get("ELASTIC_API_KEY") or os.environ.get("ELASTIC_API_KEY", "")
    es_headers = {"Authorization": f"ApiKey {api_key}"} if api_key else {}
    ch_url = os.environ.get("SOC_CLICKHOUSE_URL", DEFAULT_CH_URL)
    ch_pw = env.get("CLICKHOUSE_WRITER_PASSWORD") or os.environ.get("CLICKHOUSE_WRITER_PASSWORD", "")
    ch_auth = ("soc_writer", ch_pw) if ch_pw else None
    bus_url = os.environ.get("SOC_DETECTOR_BUS_URL", DEFAULT_BUS_URL)

    if args.once:
        n = run_once(
            es_url=es_url,
            es_headers=es_headers,
            ch_url=ch_url,
            ch_auth=ch_auth,
            bus_url=bus_url,
            cursor_path=args.cursor,
            batch_size=args.batch_size,
            max_batches=args.max_batches or 20,
            skip_bus=args.skip_bus,
        )
        print(f"[elastic-to-ocsf] Synced {n} ECS events -> ClickHouse OCSF & Detector Bus", flush=True)
        return 0

    print(f"[elastic-to-ocsf] Daemon started (interval={args.interval}s, cursor={args.cursor})", flush=True)
    while True:
        try:
            n = run_once(
                es_url=es_url,
                es_headers=es_headers,
                ch_url=ch_url,
                ch_auth=ch_auth,
                bus_url=bus_url,
                cursor_path=args.cursor,
                batch_size=args.batch_size,
                max_batches=args.max_batches or 20,
            )
            if n > 0:
                print(f"[elastic-to-ocsf] Forwarded {n} ECS events -> ClickHouse OCSF", flush=True)
        except (httpx.HTTPError, OSError, ValueError) as exc:
            sys.stderr.write(f"[elastic-to-ocsf] Cycle error: {exc}\n")
            sys.stderr.flush()
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())

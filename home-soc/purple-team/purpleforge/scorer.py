"""Multi-layer detection verification & MTTD scoring engine for PurpleForge."""

from __future__ import annotations

import json
import time
import urllib.parse
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx

from purpleforge.contracts import PurpleStepResult, PurpleTechniqueSpec

HOST_IP_MAP: dict[str, str] = {
    "win-dc01": "10.66.66.10",
    "win-ws01": "10.66.66.11",
    "lin-srv01": "10.66.66.12",
    "purple-01": "10.66.66.50",
}


def build_arkime_pcap_url(target_host: str, t0: datetime, window_sec: int = 120) -> str:
    """Build a 1-click Arkime PCAP session pivot URL scoped to the step host and UTC window."""
    ip = HOST_IP_MAP.get(target_host.lower(), "")
    start_s = int((t0 - timedelta(seconds=10)).timestamp())
    stop_s = int((t0 + timedelta(seconds=window_sec)).timestamp())
    expr = f"ip=={ip}" if ip else ""
    params = urllib.parse.urlencode({"expression": expr, "startTime": start_s, "stopTime": stop_s})
    return f"https://pcap.frenzel.lol/sessions?{params}"


def _iso_minus(dt: datetime, seconds: int) -> str:
    return (dt - timedelta(seconds=seconds)).astimezone(UTC).isoformat()


def _parse_iso(ts: str) -> datetime | None:
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts)
    except ValueError:
        return None


def _mttd_seconds(t0: datetime, event_ts: str | None) -> float | None:
    dt = _parse_iso(event_ts or "")
    if dt is None:
        return None
    delta = (dt - t0).total_seconds()
    return round(max(0.1, delta), 2)


def query_elastic_telemetry(
    client: httpx.Client,
    *,
    es_url: str,
    spec: PurpleTechniqueSpec,
    t0: datetime,
    run_id: str,
) -> tuple[int, int, str | None, list[str]]:
    """Query Elasticsearch `logs-*` for raw telemetry & Suricata EVE hits since t0."""
    since = _iso_minus(t0, 2)
    should_clauses: list[dict[str, Any]] = []
    if spec.expected_suricata_sids:
        should_clauses.append(
            {"terms": {"suricata.eve.alert.signature_id": spec.expected_suricata_sids}}
        )
    for term in spec.expected_telemetry_terms:
        expanded = term.replace("{run_id}", run_id)
        should_clauses.append({"query_string": {"query": f'"{expanded}"'}})

    if not should_clauses:
        return 0, 0, None, []

    body = {
        "size": 50,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "query": {
            "bool": {
                "filter": [{"range": {"@timestamp": {"gte": since}}}],
                "should": should_clauses,
                "minimum_should_match": 1,
            }
        },
        "_source": [
            "@timestamp",
            "host.name",
            "suricata.eve.alert.signature",
            "suricata.eve.alert.signature_id",
            "process.command_line",
        ],
    }
    try:
        resp = client.post(f"{es_url.rstrip('/')}/logs-*/_search", json=body)
        if resp.status_code != 200:
            return 0, 0, None, []
        data = resp.json()
    except (httpx.HTTPError, ValueError):
        return 0, 0, None, []

    hits = (data.get("hits") or {}).get("hits") or []
    total_obj = (data.get("hits") or {}).get("total")
    total_hits = int(total_obj.get("value", len(hits))) if isinstance(total_obj, dict) else len(hits)

    suricata_hits = 0
    matched_sigs: list[str] = []
    first_ts: str | None = None
    for h in hits:
        src = h.get("_source") or {}
        if first_ts is None and src.get("@timestamp"):
            first_ts = str(src["@timestamp"])
        suri_alert = ((src.get("suricata") or {}).get("eve") or {}).get("alert") or {}
        sig_id = suri_alert.get("signature_id")
        sig_name = str(suri_alert.get("signature") or "")
        if sig_id in spec.expected_suricata_sids:
            suricata_hits += 1
            if sig_name and sig_name not in matched_sigs:
                matched_sigs.append(sig_name)

    return total_hits, suricata_hits, first_ts, matched_sigs


def query_elastic_alerts(
    client: httpx.Client,
    *,
    es_url: str,
    spec: PurpleTechniqueSpec,
    t0: datetime,
) -> tuple[int, str | None, list[str], str]:
    """Query Elasticsearch `.alerts-security.alerts-default` for step-isolated SIEM alerts since t0."""
    since = t0.astimezone(UTC).isoformat()
    body = {
        "size": 30,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "query": {"range": {"@timestamp": {"gte": since}}},
        "_source": [
            "@timestamp",
            "host.name",
            "source.ip",
            "destination.ip",
            "kibana.alert.rule.name",
            "kibana.alert.url",
            "suricata.eve.alert.signature",
            "suricata.eve.alert.signature_id",
            "process.command_line",
        ],
    }
    try:
        resp = client.post(
            f"{es_url.rstrip('/')}/.alerts-security.alerts-default/_search",
            json=body,
        )
        if resp.status_code != 200:
            return 0, None, [], ""
        data = resp.json()
    except (httpx.HTTPError, ValueError):
        return 0, None, [], ""

    matched_count = 0
    first_ts: str | None = None
    matched_rules: list[str] = []
    first_url = ""
    needles = [s.lower() for s in spec.expected_rule_substrings]
    target_ip = HOST_IP_MAP.get(spec.target_host.lower(), "")

    for h in (data.get("hits") or {}).get("hits") or []:
        src = h.get("_source") or {}
        ka = (src.get("kibana") or {}).get("alert") or {}
        rname = str(
            src.get("kibana.alert.rule.name") or (ka.get("rule") or {}).get("name") or ""
        )
        suri_alert = ((src.get("suricata") or {}).get("eve") or {}).get("alert") or {}
        sig_id = suri_alert.get("signature_id")
        sig_name = str(suri_alert.get("signature") or "")

        # Cross-step isolation: ensure alert host or src/dst IP aligns with current step target
        alert_host = str((src.get("host") or {}).get("name") or "").split(".")[0].lower()
        src_ip = str((src.get("source") or {}).get("ip") or "")
        dst_ip = str((src.get("destination") or {}).get("ip") or "")
        if alert_host and alert_host != "br-soc-range" and alert_host != spec.target_host.lower():
            continue
        if alert_host == "br-soc-range" and target_ip and target_ip not in (src_ip, dst_ip):
            continue

        is_rule_match = any(n in rname.lower() or n in sig_name.lower() for n in needles)
        is_sid_match = bool(spec.expected_suricata_sids and sig_id in spec.expected_suricata_sids)
        if not (is_rule_match or is_sid_match):
            continue

        matched_count += 1
        if first_ts is None and src.get("@timestamp"):
            first_ts = str(src["@timestamp"])
        label = sig_name or rname
        if label and label not in matched_rules:
            matched_rules.append(label)
        if not first_url:
            doc_id = str(h.get("_id") or "")
            idx = str(h.get("_index") or ".internal.alerts-security.alerts-default-000001")
            first_url = str(
                src.get("kibana.alert.url")
                or ka.get("url")
                or (
                    "https://elastic.frenzel.lol/app/security/alerts"
                    f"?flyout=(preview:!(),right:(id:document-details-right,params:(id:'{doc_id}',indexName:{idx},scopeId:alerts-page)))"
                )
            )

    return matched_count, first_ts, matched_rules, first_url


def query_detector_bus(
    client: httpx.Client,
    *,
    bus_url: str,
    spec: PurpleTechniqueSpec,
    t0: datetime,
) -> tuple[int, str | None, list[str]]:
    """Check `soc-detector-bus` `/v1/verdicts` for matching provenance verdicts since t0."""
    if not spec.expected_bus_mitre:
        return 0, None, []
    try:
        resp = client.get(f"{bus_url.rstrip('/')}/v1/verdicts", params={"limit": 30})
        if resp.status_code != 200:
            return 0, None, []
        verdicts = resp.json().get("verdicts") or []
    except (httpx.HTTPError, ValueError):
        return 0, None, []

    expected_set = {m.upper() for m in spec.expected_bus_mitre}
    hits = 0
    first_ts: str | None = None
    labels: list[str] = []
    for v in verdicts:
        v_ts = str(v.get("created_at") or v.get("timestamp") or "")
        v_dt = _parse_iso(v_ts)
        if v_dt is not None and v_dt < (t0 - timedelta(seconds=5)):
            continue
        m_ids = {str(x).upper() for x in (v.get("mitre_ids") or [])}
        if m_ids & expected_set:
            hits += 1
            if first_ts is None:
                first_ts = v_ts or datetime.now(UTC).isoformat()
            did = str(v.get("detector_id") or "detector-bus")
            if did not in labels:
                labels.append(f"detector-bus:{did}")
    return hits, first_ts, labels


def score_step_layers(
    *,
    result: PurpleStepResult,
    telemetry_hits: int,
    suricata_hits: int,
    bus_hits: int,
    siem_hits: int,
    t0: datetime,
    telemetry_ts: str | None = None,
    bus_ts: str | None = None,
    siem_ts: str | None = None,
    matched_rules: list[str] | None = None,
    kibana_url: str = "",
) -> PurpleStepResult:
    """Compute final verdict (`detected` / `telemetry_only` / `missed`) and MTTD metrics."""
    result.telemetry_hits = max(result.telemetry_hits, telemetry_hits)
    result.suricata_hits = max(result.suricata_hits, suricata_hits)
    result.bus_verdict_hits = max(result.bus_verdict_hits, bus_hits)
    result.siem_alert_hits = max(result.siem_alert_hits, siem_hits)

    if telemetry_ts and result.telemetry_mttd_sec is None:
        result.telemetry_mttd_sec = _mttd_seconds(t0, telemetry_ts)
    if bus_ts and result.bus_mttd_sec is None:
        result.bus_mttd_sec = _mttd_seconds(t0, bus_ts)
    if siem_ts and result.siem_mttd_sec is None:
        result.siem_mttd_sec = _mttd_seconds(t0, siem_ts)

    for r in matched_rules or []:
        if r and r not in result.matched_rules:
            result.matched_rules.append(r)
    if kibana_url and not result.kibana_alert_url:
        result.kibana_alert_url = kibana_url

    if result.siem_alert_hits > 0 or result.bus_verdict_hits > 0:
        result.status = "detected"
    elif result.suricata_hits > 0:
        # Honest separation: network IDS saw it, but host/SIEM behavioral rule did not fire yet
        result.status = "detected_network_only"
        if result.siem_mttd_sec is None and result.telemetry_mttd_sec is not None:
            result.siem_mttd_sec = result.telemetry_mttd_sec
    elif result.telemetry_hits > 0:
        result.status = "telemetry_only"
    else:
        result.status = "missed"
    return result


def verify_step_detections(
    *,
    spec: PurpleTechniqueSpec,
    result: PurpleStepResult,
    t0: datetime,
    es_url: str,
    es_headers: dict[str, str],
    bus_url: str,
    poll_interval_sec: float = 4.0,
) -> PurpleStepResult:
    """Poll Elasticsearch, Suricata EVE, and Detector Bus until detection fires or verify window expires."""
    deadline = time.monotonic() + spec.verify_window_sec
    with httpx.Client(headers=es_headers, timeout=6.0, verify=False) as es_client, httpx.Client(
        timeout=4.0
    ) as bus_client:
        while True:
            tel_hits, suri_hits, tel_ts, suri_sigs = query_elastic_telemetry(
                es_client, es_url=es_url, spec=spec, t0=t0, run_id=result.run_id
            )
            siem_hits, siem_ts, siem_rules, k_url = query_elastic_alerts(
                es_client, es_url=es_url, spec=spec, t0=t0
            )
            bus_hits, bus_ts, bus_labels = query_detector_bus(
                bus_client, bus_url=bus_url, spec=spec, t0=t0
            )

            combined_rules = [*siem_rules, *suri_sigs, *bus_labels]
            score_step_layers(
                result=result,
                telemetry_hits=tel_hits,
                suricata_hits=suri_hits,
                bus_hits=bus_hits,
                siem_hits=siem_hits,
                t0=t0,
                telemetry_ts=tel_ts,
                bus_ts=bus_ts,
                siem_ts=siem_ts,
                matched_rules=combined_rules,
                kibana_url=k_url,
            )

            # Stop early as soon as SIEM alert fires, or after Suricata/Bus detection + short wait for Kibana
            if siem_hits > 0:
                break
            if (suri_hits > 0 or bus_hits > 0) and (time.monotonic() + 18.0 >= deadline):
                break
            if time.monotonic() >= deadline:
                break
            time.sleep(min(poll_interval_sec, max(0.5, deadline - time.monotonic())))

    result.finished_at = datetime.now(UTC).isoformat()
    return result


def load_recent_purple_runs(jsonl_path: str, limit: int = 15) -> list[dict[str, Any]]:
    """Read recent persisted PurpleForge campaign runs from JSONL (newest first)."""
    try:
        with open(jsonl_path, encoding="utf-8") as fh:
            lines = [ln.strip() for ln in fh if ln.strip()]
    except OSError:
        return []
    out: list[dict[str, Any]] = []
    for ln in reversed(lines[-limit:]):
        try:
            out.append(json.loads(ln))
        except ValueError:
            continue
    return out

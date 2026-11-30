"""Real-time deduplicated Elastic Security SIEM -> n8n SOAR -> NocoBase alert forwarder.

Polls Elasticsearch `.alerts-security.alerts-default` every 5s using `ELASTIC_API_KEY`,
deduplicates by `kibana.alert.uuid` (persisted on disk), and POSTs structured ECS alerts
into n8n's `01 - Elastic Security Alert Intake -> NocoBase` webhook.
"""

from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ENV_PATH = Path("/srv/soc/.env")
STATE_PATH = Path("/srv/soc/data/elastic_n8n_seen.json")
ES_URL = "http://192.168.178.130:9200"
POLL_INTERVAL_SEC = 5.0
MAX_SEEN = 5000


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


def _load_seen() -> list[str]:
    if STATE_PATH.exists():
        try:
            data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
            if isinstance(data, list):
                return [str(x) for x in data[-MAX_SEEN:]]
        except (ValueError, OSError):
            return []
    return []


def _save_seen(seen: list[str]) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    STATE_PATH.write_text(json.dumps(seen[-MAX_SEEN:]), encoding="utf-8")


def _extract_mitre(alert: dict[str, Any]) -> tuple[list[str], list[str]]:
    tactics: list[str] = []
    techniques: list[str] = []
    threats = (
        alert.get("kibana.alert.rule.threat")
        or alert.get("kibana", {}).get("alert", {}).get("rule", {}).get("threat")
        or []
    )
    if not isinstance(threats, list):
        return tactics, techniques
    for item in threats:
        if not isinstance(item, dict):
            continue
        tac = item.get("tactic") or {}
        if isinstance(tac, dict) and tac.get("name"):
            tactics.append(str(tac["name"]))
        for tech in item.get("technique") or []:
            if isinstance(tech, dict) and tech.get("id"):
                techniques.append(str(tech["id"]))
    return tactics, techniques


def _build_payload(src: dict[str, Any], doc_id: str, index_name: str = ".internal.alerts-security.alerts-default-000001") -> dict[str, Any]:
    kibana_alert = src.get("kibana", {}).get("alert", {})
    rule_obj = kibana_alert.get("rule", {})
    rule_name = str(
        src.get("kibana.alert.rule.name")
        or rule_obj.get("name")
        or src.get("signal", {}).get("rule", {}).get("name")
        or "Elastic Security Detection Alert"
    )
    severity = str(
        src.get("kibana.alert.severity")
        or kibana_alert.get("severity")
        or "medium"
    ).lower()
    if severity not in ("informational", "low", "medium", "high", "critical"):
        severity = "medium"
    priority = severity if severity in ("low", "medium", "high", "critical") else "medium"
    risk_score = src.get("kibana.alert.risk_score") or kibana_alert.get("risk_score") or 50
    host_name = str((src.get("host") or {}).get("name") or "unknown-host")
    ts = str(src.get("@timestamp") or "")
    msg = str(src.get("message") or "")
    src_ip = str((src.get("source") or {}).get("ip") or "")
    dst_ip = str((src.get("destination") or {}).get("ip") or "")
    tactics, techniques = _extract_mitre(src)

    kibana_alert_url = str(
        src.get("kibana.alert.url")
        or kibana_alert.get("url")
        or (
            "https://elastic.frenzel.lol/app/security/alerts"
            f"?flyout=(preview:!(),right:(id:document-details-right,params:(id:'{doc_id}',indexName:{index_name},scopeId:alerts-page)))"
        )
    )
    summary = f"[Elastic {severity.upper()} | Risk {risk_score}] {rule_name} ({host_name})"
    lines = [
        f"**Rule:** {rule_name} (Severity: `{severity}`, Risk Score: `{risk_score}`)",
        f"**Host:** `{host_name}`",
        f"**Timestamp:** `{ts}`",
        f"**Investigate in Kibana:** {kibana_alert_url}",
    ]
    if techniques:
        lines.append(
            f"**MITRE ATT&CK:** {', '.join(techniques)}"
            + (f" ({', '.join(tactics)})" if tactics else "")
        )
    if src_ip or dst_ip:
        lines.append(f"**Network:** `{src_ip or 'n/a'}` -> `{dst_ip or 'n/a'}`")
    if msg:
        lines.append(f"\n**Event Message:**\n```\n{msg[:2000]}\n```")

    return {
        "source": "elastic_security",
        "alert_id": doc_id,
        "alert_index": index_name,
        "kibana_alert_url": kibana_alert_url,
        "summary": summary[:240],
        "description": "\n".join(lines),
        "severity": severity,
        "priority": priority,
        "risk_score": risk_score,
        "rule_name": rule_name,
        "host_name": host_name,
        "mitre_techniques": techniques,
        "mitre_tactics": tactics,
        "timestamp": ts,
        "message": msg[:4000],
        "raw_alert": src,
    }


def _fetch_recent_alerts(api_key: str) -> list[dict[str, Any]]:
    query = {
        "size": 50,
        "sort": [{"@timestamp": {"order": "asc"}}],
        "query": {"range": {"@timestamp": {"gte": "now-15m"}}},
    }
    req = urllib.request.Request(
        f"{ES_URL}/.alerts-security.alerts-default/_search",
        data=json.dumps(query).encode("utf-8"),
        headers={
            "Authorization": f"ApiKey {api_key}",
            "Content-Type": "application/json",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return list(data.get("hits", {}).get("hits", []))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return []
        sys.stderr.write(f"[elastic-to-n8n] ES query HTTP {exc.code}\n")
        return []
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        sys.stderr.write(f"[elastic-to-n8n] ES query error: {exc}\n")
        return []


def _post_n8n(webhook_url: str, payload: dict[str, Any]) -> bool:
    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "elastic-to-n8n/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status < 300
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        sys.stderr.write(f"[elastic-to-n8n] n8n webhook error: {exc}\n")
        return False


def main() -> None:
    env = _load_env()
    api_key = env.get("ELASTIC_API_KEY", "")
    webhook_url = env.get("N8N_ELASTIC_WEBHOOK_URL", "http://127.0.0.1:5678/webhook/soc-elastic-alert")
    if not api_key or not webhook_url:
        sys.stderr.write("[elastic-to-n8n] Missing ELASTIC_API_KEY or N8N_ELASTIC_WEBHOOK_URL in /srv/soc/.env\n")
        raise SystemExit(1)

    seen_list = _load_seen()
    seen_set = set(seen_list)
    print(f"[elastic-to-n8n] Started -> {webhook_url} (loaded {len(seen_set)} seen alerts)", flush=True)

    while True:
        hits = _fetch_recent_alerts(api_key)
        dirty = False
        for hit in hits:
            src = hit.get("_source") or {}
            uid = str(
                src.get("kibana.alert.uuid")
                or (src.get("kibana") or {}).get("alert", {}).get("uuid")
                or hit.get("_id")
            )
            if not uid or uid in seen_set:
                continue
            idx_name = str(hit.get("_index") or ".internal.alerts-security.alerts-default-000001")
            payload = _build_payload(src, uid, idx_name)
            if _post_n8n(webhook_url, payload):
                seen_set.add(uid)
                seen_list.append(uid)
                dirty = True
                print(f"[elastic-to-n8n] Forwarded alert {uid}: {payload['summary']}", flush=True)
        if dirty:
            _save_seen(seen_list)
        time.sleep(POLL_INTERVAL_SEC)


if __name__ == "__main__":
    main()

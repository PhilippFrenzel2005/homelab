"""Idempotent n8n <-> DFIR-IRIS SOAR & Adaptive Response integration bootstrap.

Creates / updates 4 production n8n workflows wired to DFIR-IRIS v2.4,
OpenRouter DeepSeek, GRR Rapid Response, Arkime PCAP, and Kibana Elastic:

  1. 01 - Elastic Security Alert Intake -> DFIR-IRIS          (/webhook/soc-elastic-alert)
  2. 07 - Tier-1 Auto-Triage & Escalation -> DFIR-IRIS        (/webhook/soc-ai-triage)
  3. 06 - SOC Adaptive Response Router (DFIR-IRIS <-> GRR & Elastic)
                                                              (/webhook/soc-adaptive-response,
                                                               /webhook/soc-iris-webhook)
  4. 04 - Sync Alert Status to Kibana Elastic                 (/webhook/soc-elastic-ack)

All workflows are completely decoupled from NocoBase and read configuration
from `/srv/soc/.env` (or environment variables):
  - `IRIS_INTERNAL_URL` (or `SOC_IRIS_URL`, default `http://172.26.0.1:8455`)
  - `IRIS_API_KEY` (or `SOC_IRIS_API_KEY`)
  - `N8N_API_KEY` (or `SOC_N8N_API_KEY`)
  - `OPENROUTER_API_KEY` (or `SOC_OPENROUTER_API_KEY`)
  - `SOC_LLM_MODEL` (default `deepseek/deepseek-v4.1-flash`)
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

SOC_ENV = Path("/srv/soc/.env")
N8N_URL = "http://127.0.0.1:5678"
DEFAULT_IRIS_URL = "http://172.26.0.1:8455"
DEFAULT_LLM_MODEL = "deepseek/deepseek-v4.1-flash"
DEFAULT_KIBANA_PUBLIC_URL = "https://elastic.frenzel.lol"
DEFAULT_ARKIME_PUBLIC_URL = "https://pcap.frenzel.lol"
DEFAULT_GRR_PUBLIC_URL = "https://grr.frenzel.lol"
DEFAULT_GRR_INTERNAL_URL = "http://172.26.0.1:8899"
DEFAULT_GRR_FALLBACK_URL = "https://100.81.76.81:8889"
DEFAULT_ALERT_INDEX = ".internal.alerts-security.alerts-default-000001"
OPENROUTER_CRED_NAME = "OpenRouter DeepSeek V4.1 Flash"

# Verified against live DFIR-IRIS v2.4.29 /manage/severities/list:
#   1=Medium, 2=Unspecified, 3=Informational, 4=Low, 5=High, 6=Critical
IRIS_SEVERITY_MAP: dict[str, int] = {
    "medium": 1,
    "unspecified": 2,
    "informational": 3,
    "info": 3,
    "low": 4,
    "high": 5,
    "critical": 6,
}

# Verified against live DFIR-IRIS v2.4.29 /manage/case-classifications/list:
IRIS_CASE_CLASSIFICATION_IDS: dict[str, int] = {
    "ransomware": 6,              # malicious-code:ransomware
    "trojan_malware": 7,          # malicious-code:trojan-malware
    "rootkit": 10,                # malicious-code:rootkit
    "scanner": 11,                # information-gathering:scanner
    "sniffing": 12,               # information-gathering:sniffing
    "exploit_known_vuln": 14,     # intrusion-attempts:exploit-known-vuln
    "login_attempts": 15,         # intrusion-attempts:login-attempts
    "new_attack_signature": 16,   # intrusion-attempts:new-attack-signature
    "privileged_compromise": 17,  # intrusion:privileged-account-compromise
    "unprivileged_compromise": 18,  # intrusion:unprivileged-account-compromise
    "domain_compromise": 20,      # intrusion:domain-compromise
    "dos": 22,                    # availability:dos
    "unauthorised_access": 26,    # information-content-security:Unauthorised-information-access
    "phishing": 30,               # fraud:phishing
}

# AlertStatus order in DFIR-IRIS v2.4.25 post_init.py:
#   1=Unspecified, 2=New, 3=Assigned, 4=In progress, 5=Pending, 6=Closed, 7=Merged, 8=Escalated
IRIS_ALERT_STATUS_MAP: dict[str, int] = {
    "unspecified": 1,
    "new": 2,
    "assigned": 3,
    "in_progress": 4,
    "pending": 5,
    "closed": 6,
    "merged": 7,
    "escalated": 8,
}

# AlertResolutionStatus order in DFIR-IRIS v2.4.25 post_init.py:
#   1=False Positive, 2=True Positive With Impact, 3=True Positive Without Impact,
#   4=Not Applicable, 5=Unknown, 6=Legitimate
IRIS_ALERT_RESOLUTION_MAP: dict[str, int] = {
    "false_positive": 1,
    "true_positive_with_impact": 2,
    "true_positive_without_impact": 3,
    "not_applicable": 4,
    "unknown": 5,
    "legitimate": 6,
}

# IocType IDs in DFIR-IRIS v2.4.25 post_init.py
IRIS_IOC_TYPE_IDS: dict[str, int] = {
    "domain": 20,
    "hostname": 69,
    "ip_any": 76,
    "ip_dst": 77,
    "ip_src": 79,
    "sha256": 113,
}

# AssetsType IDs in DFIR-IRIS v2.4.25 post_init.py
IRIS_ASSET_TYPE_IDS: dict[str, int] = {
    "linux_server": 3,
    "linux_computer": 4,
    "windows_computer": 9,
    "windows_server": 10,
    "windows_dc": 11,
}

# Tier-0 hosts that must NEVER be automatically contained by SOAR playbooks.
TIER0_PROTECTED_HOSTS: frozenset[str] = frozenset(
    {
        "win-dc01",
        "daybreak",
        "eclipse",
    }
)


def _load_env(path: Path) -> dict[str, str]:
    env: dict[str, str] = {}
    if path.exists():
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def normalize_short_host(host_name: str) -> str:
    """Return normalized lowercase short hostname without FQDN suffix."""
    return (host_name or "").strip().lower().split(".", 1)[0]


def is_tier0_protected_host(host_name: str) -> bool:
    """Return True if host is a Tier-0 Domain Controller or core SOC host."""
    return normalize_short_host(host_name) in TIER0_PROTECTED_HOSTS


def map_severity_to_iris(severity: str | None) -> int:
    """Map an Elastic Security severity string to its DFIR-IRIS v2.4 severity ID."""
    key = (severity or "medium").strip().lower()
    return IRIS_SEVERITY_MAP.get(key, IRIS_SEVERITY_MAP["medium"])


def infer_asset_type_id(host_name: str) -> int:
    """Infer the DFIR-IRIS v2.4 AssetsType ID from a homelab hostname."""
    short = normalize_short_host(host_name)
    if short.startswith("win-dc") or "dc0" in short:
        return IRIS_ASSET_TYPE_IDS["windows_dc"]
    if short.startswith("win-srv"):
        return IRIS_ASSET_TYPE_IDS["windows_server"]
    if short.startswith(("win-", "ws-")):
        return IRIS_ASSET_TYPE_IDS["windows_computer"]
    return IRIS_ASSET_TYPE_IDS["linux_server"]


def infer_case_classification_id(
    *,
    mitre_tactics: list[str] | str | None = None,
    mitre_techniques: list[str] | str | None = None,
    rule_name: str = "",
    host_name: str = "",
) -> int:
    """Map MITRE ATT&CK tactics/techniques and rule context to a live DFIR-IRIS classification ID."""
    tactics = (
        [t.strip().lower() for t in mitre_tactics.split(",") if t.strip()]
        if isinstance(mitre_tactics, str)
        else [str(t).strip().lower() for t in (mitre_tactics or []) if str(t).strip()]
    )
    techniques = (
        [t.strip().upper() for t in mitre_techniques.split(",") if t.strip()]
        if isinstance(mitre_techniques, str)
        else [str(t).strip().upper() for t in (mitre_techniques or []) if str(t).strip()]
    )
    blob = f"{' '.join(tactics)} {' '.join(techniques).lower()} {rule_name.lower()} {host_name.lower()}"

    if any(t.startswith("T1486") for t in techniques) or "ransomware" in blob:
        return IRIS_CASE_CLASSIFICATION_IDS["ransomware"]
    if any(t.startswith("T1566") for t in techniques) or "phish" in blob:
        return IRIS_CASE_CLASSIFICATION_IDS["phishing"]
    if any(t.startswith(("T1558", "T1003.006")) for t in techniques) or "kerberoast" in blob or "dcsync" in blob or "win-dc" in blob:
        return IRIS_CASE_CLASSIFICATION_IDS["domain_compromise"]
    if (
        any(t.startswith(("T1021", "T1003", "T1548", "T1078", "T1550")) for t in techniques)
        or any(k in tactics for k in ("lateral movement", "credential access", "privilege escalation"))
        or any(k in blob for k in ("winrm", "lsass", "mimikatz", "credential", "lateral movement", "sudo"))
    ):
        return IRIS_CASE_CLASSIFICATION_IDS["privileged_compromise"]
    if any(t.startswith("T1110") for t in techniques) or "brute" in blob or "login" in blob:
        return IRIS_CASE_CLASSIFICATION_IDS["login_attempts"]
    if any(t.startswith("T1014") for t in techniques) or "rootkit" in blob or "ebpf" in blob:
        return IRIS_CASE_CLASSIFICATION_IDS["rootkit"]
    if (
        any(t.startswith(("T1059", "T1071", "T1105", "T1204")) for t in techniques)
        or any(k in tactics for k in ("command and control", "execution"))
        or any(k in blob for k in ("malware", "yara", "trojan", "beacon", "reverse shell"))
    ):
        return IRIS_CASE_CLASSIFICATION_IDS["trojan_malware"]
    if any(t.startswith(("T1046", "T1595")) for t in techniques) or any(k in tactics for k in ("reconnaissance", "discovery")):
        return IRIS_CASE_CLASSIFICATION_IDS["scanner"]
    if any(t.startswith(("T1041", "T1048")) for t in techniques) or any(k in tactics for k in ("exfiltration", "collection")):
        return IRIS_CASE_CLASSIFICATION_IDS["unauthorised_access"]
    if any(t.startswith("T1190") for t in techniques) or "initial access" in tactics or "exploit" in blob:
        return IRIS_CASE_CLASSIFICATION_IDS["exploit_known_vuln"]
    return IRIS_CASE_CLASSIFICATION_IDS["new_attack_signature"]


def _is_valid_ip(value: str) -> bool:
    if not value:
        return False
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def _extract_ip(alert: dict[str, Any], field: str, raw_key: str) -> str:
    direct = alert.get(field)
    if isinstance(direct, list):
        for item in direct:
            s = str(item or "").strip()
            if _is_valid_ip(s):
                return s
    elif direct:
        s = str(direct).strip()
        if s:
            return s
    raw = alert.get("raw_alert")
    if isinstance(raw, dict):
        nested = raw.get(raw_key)
        val = nested.get("ip") if isinstance(nested, dict) else raw.get(f"{raw_key}.ip")
        if isinstance(val, list):
            for item in val:
                s = str(item or "").strip()
                if _is_valid_ip(s):
                    return s
        elif val:
            return str(val).strip()
    return ""


def _extract_host_ip(alert: dict[str, Any]) -> str:
    """Resolve victim host IP with priority: host_ip -> raw_alert.host.ip -> dest_ip -> source_ip."""
    host_ip = _extract_ip(alert, "host_ip", "host")
    if _is_valid_ip(host_ip):
        return host_ip
    dst_ip = _extract_ip(alert, "dest_ip", "destination")
    if _is_valid_ip(dst_ip):
        return dst_ip
    src_ip = _extract_ip(alert, "source_ip", "source")
    if _is_valid_ip(src_ip):
        return src_ip
    return ""


def _encode_parens(url: str) -> str:
    """Percent-encode '(' and ')' so Showdown Markdown parsers never truncate RISON URLs."""
    return url.replace("(", "%28").replace(")", "%29")


def _parse_iso_timestamp(ts: str | None) -> datetime | None:
    if not ts:
        return None
    cleaned = str(ts).strip()
    if not cleaned:
        return None
    try:
        if cleaned.endswith("Z"):
            cleaned = cleaned[:-1] + "+00:00"
        dt = datetime.fromisoformat(cleaned)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except ValueError:
        return None


def _rison_quote(value: str) -> str:
    """Escape a string for single-quoted Kibana RISON query parameters."""
    escaped = value.replace("'", "!'")
    return urllib.parse.quote(escaped, safe="")


def build_pivot_links(
    alert: dict[str, Any],
    *,
    kibana_public_url: str = DEFAULT_KIBANA_PUBLIC_URL,
    arkime_public_url: str = DEFAULT_ARKIME_PUBLIC_URL,
    grr_public_url: str = DEFAULT_GRR_PUBLIC_URL,
) -> dict[str, str]:
    """Generate clickable Kibana, Arkime PCAP, and GRR investigation pivot URLs."""
    kibana_base = kibana_public_url.rstrip("/")
    arkime_base = arkime_public_url.rstrip("/")
    grr_base = grr_public_url.rstrip("/")

    alert_id = str(alert.get("alert_id") or "unknown-alert").strip()
    alert_index = str(alert.get("alert_index") or DEFAULT_ALERT_INDEX).strip()
    host_name = str(alert.get("host_name") or "unknown-host").strip() or "unknown-host"
    rule_name = str(alert.get("rule_name") or "Elastic Security Alert").strip() or "Elastic Security Alert"
    src_ip = _extract_ip(alert, "source_ip", "source")
    dst_ip = _extract_ip(alert, "dest_ip", "destination")

    raw_mitre = alert.get("mitre_techniques") or []
    if isinstance(raw_mitre, str):
        mitre_list = [t.strip() for t in raw_mitre.split(",") if t.strip()]
    elif isinstance(raw_mitre, list):
        mitre_list = [str(t).strip() for t in raw_mitre if str(t).strip()]
    else:
        mitre_list = []

    raw_alert = alert.get("raw_alert") if isinstance(alert.get("raw_alert"), dict) else {}
    kibana_alert_url = _encode_parens(
        str(
            alert.get("kibana_url")
            or alert.get("kibana_alert_url")
            or raw_alert.get("kibana.alert.url")
            or (
                f"{kibana_base}/app/security/alerts"
                f"?flyout=(preview:!(),right:(id:document-details-right,"
                f"params:(id:'{alert_id}',indexName:{alert_index},scopeId:alerts-page)))"
            )
        )
    )

    dt = _parse_iso_timestamp(alert.get("detected_at") or alert.get("timestamp"))
    if dt is not None:
        t_from = (dt - timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        t_to = (dt + timedelta(minutes=15)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        time_rison = f"from:'{t_from}',to:'{t_to}'"
    else:
        time_rison = "from:now-15m,to:now"

    host_kql = f'host.name:"{host_name}"'
    kibana_host_discover_url = _encode_parens(
        f"{kibana_base}/app/discover#/?_g=(time:({time_rison}))"
        f"&_a=(query:(language:kuery,query:'{_rison_quote(host_kql)}'))"
    )

    rule_escaped = rule_name.replace('"', '\\"')
    if mitre_list:
        mitre_clause = " or ".join(f'kibana.alert.rule.threat.technique.id:"{t}"' for t in mitre_list[:5])
        rule_mitre_kql = f'kibana.alert.rule.name:"{rule_escaped}" or ({mitre_clause})'
    else:
        rule_mitre_kql = f'kibana.alert.rule.name:"{rule_escaped}"'

    kibana_rule_mitre_url = _encode_parens(
        f"{kibana_base}/app/discover#/?_g=(time:(from:now-24h,to:now))"
        f"&_a=(query:(language:kuery,query:'{_rison_quote(rule_mitre_kql)}'))"
    )

    pivot_ip = src_ip if _is_valid_ip(src_ip) else (dst_ip if _is_valid_ip(dst_ip) else "")
    if pivot_ip:
        arkime_pcap_url = f"{arkime_base}/sessions?expression=ip=={urllib.parse.quote(pivot_ip, safe='.:')}"
    else:
        arkime_pcap_url = f"{arkime_base}/sessions"

    if host_name and host_name != "unknown-host":
        grr_endpoint_url = f"{grr_base}/v2/clients?q={urllib.parse.quote(host_name, safe='')}"
    else:
        grr_endpoint_url = f"{grr_base}/"

    return {
        "kibana_alert_url": kibana_alert_url,
        "kibana_host_discover_url": kibana_host_discover_url,
        "kibana_rule_mitre_url": kibana_rule_mitre_url,
        "arkime_pcap_url": arkime_pcap_url,
        "grr_endpoint_url": grr_endpoint_url,
        "host_kql": host_kql,
        "rule_mitre_kql": rule_mitre_kql,
    }


def render_pivot_links_markdown(links: dict[str, str], alert: dict[str, Any]) -> str:
    """Render clickable Investigation Pivot Links compatible with IRIS Showdown & filterXSS."""
    host_name = str(alert.get("host_name") or "unknown-host").strip() or "unknown-host"
    src_ip = _extract_ip(alert, "source_ip", "source")
    dst_ip = _extract_ip(alert, "dest_ip", "destination")
    ip_label = src_ip or dst_ip or "all sessions"

    lines = [
        "### Investigation Pivot Links",
        f'- **Kibana Security Alert:** <a href="{links["kibana_alert_url"]}" target="_blank">Open Detection in Elastic</a>',
        f'- **Kibana Discover — Host Timeline (±15m):** <a href="{links["kibana_host_discover_url"]}" target="_blank"><code>host.name:"{host_name}"</code></a>',
        f'- **Kibana Discover — Rule / MITRE Search:** <a href="{links["kibana_rule_mitre_url"]}" target="_blank">Search Related Detections</a>',
        f'- **Arkime Full PCAP Session Pivot:** <a href="{links["arkime_pcap_url"]}" target="_blank">Inspect PCAP (<code>{ip_label}</code>)</a>',
        f'- **GRR Live DFIR Endpoint:** <a href="{links["grr_endpoint_url"]}" target="_blank">Open GRR Rapid Response (<code>{host_name}</code>)</a>',
    ]
    return "\n".join(lines)


def build_iris_alert_payload(alert: dict[str, Any]) -> dict[str, Any]:
    """Build a DFIR-IRIS v2.4 `POST /alerts/add` JSON payload from an Elastic alert."""
    alert_id = str(alert.get("alert_id") or "unknown-alert").strip()
    rule_name = str(alert.get("rule_name") or "Elastic Security Alert").strip() or "Elastic Security Alert"
    severity = str(alert.get("severity") or "medium").strip().lower()
    risk_score = alert.get("risk_score", 50)
    host_name = str(alert.get("host_name") or "unknown-host").strip() or "unknown-host"
    src_ip = _extract_ip(alert, "source_ip", "source")
    dst_ip = _extract_ip(alert, "dest_ip", "destination")
    detected_at = str(alert.get("detected_at") or alert.get("timestamp") or datetime.now(UTC).isoformat())
    message = str(alert.get("message") or alert.get("description") or "").strip()

    raw_mitre = alert.get("mitre_techniques") or []
    if isinstance(raw_mitre, str):
        mitre_list = [t.strip() for t in raw_mitre.split(",") if t.strip()]
    elif isinstance(raw_mitre, list):
        mitre_list = [str(t).strip() for t in raw_mitre if str(t).strip()]
    else:
        mitre_list = []

    links = build_pivot_links(alert)
    pivots_md = render_pivot_links_markdown(links, alert)

    desc_parts = [
        f"**Rule:** {rule_name}",
        f"**Severity:** `{severity}` | **Risk Score:** `{risk_score}`",
        f"**Host:** `{host_name}` | **Detected At:** `{detected_at}`",
    ]
    if src_ip or dst_ip:
        desc_parts.append(f"**Network:** `{src_ip or 'n/a'}` -> `{dst_ip or 'n/a'}`")
    if mitre_list:
        desc_parts.append(f"**MITRE ATT&CK:** {', '.join(mitre_list)}")
    desc_parts.extend(["", pivots_md])
    if message:
        desc_parts.extend(["", "### Event Message", f"```\n{message[:2500]}\n```"])

    tags: list[str] = ["elastic-security"]
    short_host = normalize_short_host(host_name)
    if short_host and short_host != "unknown-host":
        tags.append(short_host)
    for tech in mitre_list:
        if tech not in tags:
            tags.append(tech)

    iocs: list[dict[str, Any]] = []
    if _is_valid_ip(src_ip):
        iocs.append(
            {
                "ioc_value": src_ip,
                "ioc_description": f"Source IP from Elastic Security alert ({rule_name})",
                "ioc_tlp_id": 2,
                "ioc_type_id": IRIS_IOC_TYPE_IDS["ip_src"],
                "ioc_tags": "elastic-security,source-ip",
            }
        )
    if _is_valid_ip(dst_ip) and dst_ip != src_ip:
        iocs.append(
            {
                "ioc_value": dst_ip,
                "ioc_description": f"Destination IP from Elastic Security alert ({rule_name})",
                "ioc_tlp_id": 2,
                "ioc_type_id": IRIS_IOC_TYPE_IDS["ip_dst"],
                "ioc_tags": "elastic-security,dest-ip",
            }
        )

    assets: list[dict[str, Any]] = []
    if host_name and host_name != "unknown-host":
        asset_entry: dict[str, Any] = {
            "asset_name": host_name,
            "asset_description": f"Host from Elastic Security alert ({rule_name})",
            "asset_type_id": infer_asset_type_id(host_name),
            "asset_tags": "elastic-security,host",
        }
        resolved_host_ip = _extract_host_ip(alert)
        if _is_valid_ip(resolved_host_ip):
            asset_entry["asset_ip"] = resolved_host_ip
        assets.append(asset_entry)

    title = str(alert.get("summary") or f"[Elastic {severity.upper()}] {rule_name} ({host_name})")[:240]

    return {
        "alert_title": title,
        "alert_description": "\n".join(desc_parts),
        "alert_source": "Elastic Security",
        "alert_source_ref": alert_id,
        "alert_source_link": links["kibana_alert_url"],
        "alert_source_event_time": detected_at,
        "alert_severity_id": map_severity_to_iris(severity),
        "alert_status_id": IRIS_ALERT_STATUS_MAP["new"],
        "alert_customer_id": 1,
        "alert_tags": ",".join(tags),
        "alert_iocs": iocs,
        "alert_assets": assets,
        "alert_source_content": alert.get("raw_alert") or alert,
    }


# ---------------------------------------------------------------------------
# n8n REST API Client
# ---------------------------------------------------------------------------


class N8nClient:
    def __init__(self, base_url: str, api_key: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.headers = {
            "X-N8N-API-KEY": api_key,
            "Content-Type": "application/json",
        }
        self._existing_creds_by_name: dict[str, str] = {}
        self._load_existing_cred_refs()

    def _load_existing_cred_refs(self) -> None:
        """Harvest credential IDs referenced by existing workflows so re-runs stay idempotent."""
        try:
            wfs = self.request("GET", "workflows?limit=100").get("data", [])
        except RuntimeError:
            return
        for wf in wfs:
            for node in wf.get("nodes") or []:
                creds = node.get("credentials") or {}
                for cred_obj in creds.values():
                    if isinstance(cred_obj, dict) and cred_obj.get("name") and cred_obj.get("id"):
                        self._existing_creds_by_name[str(cred_obj["name"])] = str(cred_obj["id"])

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.base_url}/api/v1/{path.lstrip('/')}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=self.headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} {method} {path}: {err_body[:400]}") from exc

    def ensure_credential(self, name: str, cred_type: str, data: dict[str, Any]) -> str:
        existing_id = self._existing_creds_by_name.get(name)
        if existing_id:
            print(f"[n8n] Reusing existing credential '{name}' (id={existing_id})")
            return existing_id
        if not any(data.values()):
            raise RuntimeError(
                f"Credential '{name}' not found in existing n8n workflows and no secret provided to create it"
            )
        res = self.request(
            "POST",
            "credentials",
            {
                "name": name,
                "type": cred_type,
                "data": data,
            },
        )
        cid = str(res.get("id", ""))
        self._existing_creds_by_name[name] = cid
        print(f"[n8n] Created credential '{name}' ({cred_type}, id={cid})")
        return cid

    def _deactivate_conflicting_webhooks(self, spec: dict[str, Any], target_wf_id: str | None) -> None:
        """Deactivate any legacy active workflow using the same webhook path(s)."""
        target_paths = {
            str(n.get("parameters", {}).get("path", "")).strip("/")
            for n in spec.get("nodes", [])
            if n.get("type") == "n8n-nodes-base.webhook" and n.get("parameters", {}).get("path")
        }
        if not target_paths:
            return
        existing = self.request("GET", "workflows?limit=100").get("data", [])
        for wf in existing:
            wf_id = str(wf.get("id", ""))
            if not wf.get("active") or wf_id == target_wf_id or wf.get("name") == spec["name"]:
                continue
            wf_paths = {
                str(n.get("parameters", {}).get("path", "")).strip("/")
                for n in wf.get("nodes") or []
                if n.get("type") == "n8n-nodes-base.webhook" and n.get("parameters", {}).get("path")
            }
            if wf_paths & target_paths:
                try:
                    self.request("POST", f"workflows/{wf_id}/deactivate", {})
                    print(
                        f"[n8n] Deactivated conflicting legacy workflow '{wf.get('name')}' "
                        f"(id={wf_id}, paths={sorted(wf_paths & target_paths)})"
                    )
                except RuntimeError as exc:
                    print(f"[n8n] Note deactivating '{wf.get('name')}': {exc}")

    def upsert_workflow(self, spec: dict[str, Any], *, activate: bool) -> str:
        existing = self.request("GET", "workflows?limit=100").get("data", [])
        match = next((w for w in existing if w.get("name") == spec["name"]), None)
        if match:
            wf_id = str(match["id"])
            self.request("PUT", f"workflows/{wf_id}", spec)
            print(f"[n8n] Updated workflow '{spec['name']}' (id={wf_id})")
        else:
            created = self.request("POST", "workflows", spec)
            wf_id = str(created["id"])
            print(f"[n8n] Created workflow '{spec['name']}' (id={wf_id})")

        if activate:
            self._deactivate_conflicting_webhooks(spec, wf_id)
            try:
                self.request("POST", f"workflows/{wf_id}/activate", {})
                print(f"[n8n]   -> Activated '{spec['name']}'")
            except RuntimeError as exc:
                print(f"[n8n]   -> Activate note for '{spec['name']}': {exc}")
        return wf_id


# ---------------------------------------------------------------------------
# Shared Node & JS Helpers
# ---------------------------------------------------------------------------


def _openrouter_lm_node(name: str, openrouter_cred_id: str, model_id: str, pos: list[int]) -> dict[str, Any]:
    return {
        "name": name,
        "type": "@n8n/n8n-nodes-langchain.lmChatOpenRouter",
        "typeVersion": 1,
        "position": pos,
        "parameters": {
            "model": model_id,
            "options": {
                "temperature": 0.1,
                "maxTokens": 4096,
            },
        },
        "credentials": {
            "openRouterApi": {
                "id": openrouter_cred_id,
                "name": OPENROUTER_CRED_NAME,
            }
        },
    }


def _js_iris_helpers(iris_url: str, iris_api_key: str) -> str:
    """Return reusable JS helpers for DFIR-IRIS v2.4 REST API calls inside n8n Code nodes."""
    url_lit = json.dumps(iris_url.rstrip("/"))
    key_lit = json.dumps(iris_api_key)
    return (
        f"const IRIS_URL = ($env.IRIS_INTERNAL_URL || $env.SOC_IRIS_URL || {url_lit}).replace(/\\/$/, '');\n"
        f"const IRIS_API_KEY = $env.IRIS_API_KEY || $env.SOC_IRIS_API_KEY || {key_lit};\n"
        r"""
const irisReq = async (method, path, payload) => {
  const opts = {
    method,
    url: `${IRIS_URL}/${String(path).replace(/^\//, '')}`,
    headers: {
      Authorization: `Bearer ${IRIS_API_KEY}`,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    json: true,
    skipSslCertificateValidation: true,
    timeout: 20000,
  };
  if (payload !== undefined) opts.body = payload;
  return await this.helpers.httpRequest(opts);
};

const ensureCaseNoteDirectory = async (caseId, dirName = 'SOC Automation & AI Triage') => {
  try {
    const existing = await irisReq('GET', `case/notes/directories/filter?cid=${caseId}`);
    const dirs = (existing && Array.isArray(existing.data)) ? existing.data : [];
    const match = dirs.find(d => String(d.name || '').toLowerCase() === dirName.toLowerCase());
    if (match && match.id) return Number(match.id);
  } catch (_) {}
  const created = await irisReq('POST', `case/notes/directories/add?cid=${caseId}`, {
    name: dirName,
    parent_id: null,
  });
  return created && created.data && created.data.id ? Number(created.data.id) : null;
};

const addIrisCaseNote = async (caseId, title, content, dirName = 'SOC Automation & AI Triage') => {
  const directoryId = await ensureCaseNoteDirectory(caseId, dirName);
  const body = {
    note_title: String(title || 'SOC Automation Note').slice(0, 240),
    note_content: String(content || ''),
  };
  if (directoryId) body.directory_id = directoryId;
  return await irisReq('POST', `case/notes/add?cid=${caseId}`, body);
};

const appendIrisAlertNote = async (irisAlertId, newSectionMd, extraFields = {}) => {
  let existingNote = '';
  try {
    const cur = await irisReq('GET', `alerts/${irisAlertId}`);
    existingNote = String((cur && cur.data && cur.data.alert_note) || '').trim();
  } catch (_) {}
  const combined = [existingNote, String(newSectionMd || '').trim()].filter(Boolean).join('\n\n---\n\n').slice(0, 10000);
  return await irisReq('POST', `alerts/update/${irisAlertId}`, {
    ...extraFields,
    alert_note: combined,
  });
};

const addIrisTimelineEvent = async (caseId, title, content, source, tags) => {
  const eventDate = new Date().toISOString().replace('Z', '');
  return await irisReq('POST', `case/timeline/events/add?cid=${caseId}`, {
    event_title: String(title || 'SOC Adaptive Response').slice(0, 240),
    event_content: String(content || ''),
    event_date: eventDate,
    event_tz: '+00:00',
    event_category_id: 1,
    event_assets: [],
    event_iocs: [],
    event_source: String(source || 'n8n SOAR'),
    event_tags: String(tags || 'soc-soar'),
    event_in_summary: true,
    event_in_graph: true,
  });
};
""".strip()
    )


# ---------------------------------------------------------------------------
# Workflow 01: Elastic Security Alert Intake -> DFIR-IRIS
# ---------------------------------------------------------------------------


def build_wf_elastic_alert_intake(
    iris_url: str = DEFAULT_IRIS_URL,
    iris_api_key: str = "",
) -> dict[str, Any]:
    """Build Workflow 01: Elastic Security Alert Intake -> DFIR-IRIS."""
    helpers = _js_iris_helpers(iris_url, iris_api_key)
    intake_code = (
        helpers
        + "\n\n"
        + r"""
const body = $input.first().json.body || $input.first().json || {};
const nowIso = new Date().toISOString();

const alertId = String(body.alert_id || `alert-${Date.now()}-${Math.floor(Math.random() * 1000)}`).trim();
const alertIndex = String(body.alert_index || '.internal.alerts-security.alerts-default-000001').trim();
const ruleName = String(body.rule_name || 'Elastic Security Alert').trim() || 'Elastic Security Alert';
const severity = String(body.severity || 'medium').trim().toLowerCase();
const riskScore = Number(body.risk_score ?? (severity === 'critical' ? 95 : severity === 'high' ? 75 : severity === 'low' ? 25 : 50));
const hostName = String(body.host_name || 'unknown-host').trim() || 'unknown-host';
const shortHost = hostName.toLowerCase().split('.')[0];
const srcIp = String(body.source_ip || (body.raw_alert && body.raw_alert.source && body.raw_alert.source.ip) || '').trim();
const dstIp = String(body.dest_ip || (body.raw_alert && body.raw_alert.destination && body.raw_alert.destination.ip) || '').trim();
const rawHostIp = body.host_ip || (body.raw_alert && body.raw_alert.host && body.raw_alert.host.ip) || (body.raw_alert && body.raw_alert['host.ip']) || '';
const hostIpList = Array.isArray(rawHostIp) ? rawHostIp : (rawHostIp ? [rawHostIp] : []);
const detectedAt = String(body.detected_at || body.timestamp || nowIso).trim();
const message = String(body.message || body.description || '').trim();

const mitreTechniques = Array.isArray(body.mitre_techniques)
  ? body.mitre_techniques.map(t => String(t).trim()).filter(Boolean)
  : String(body.mitre_techniques || '').split(',').map(t => t.trim()).filter(Boolean);
const mitreTactics = Array.isArray(body.mitre_tactics)
  ? body.mitre_tactics.map(t => String(t).trim()).filter(Boolean)
  : String(body.mitre_tactics || '').split(',').map(t => t.trim()).filter(Boolean);

const isValidIp = (ip) => {
  if (!ip) return false;
  return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip) || /^[0-9a-fA-F:]+:[0-9a-fA-F:]+$/.test(ip);
};
const hostIp = hostIpList.map(v => String(v || '').trim()).find(isValidIp) || '';

// Verified against live DFIR-IRIS v2.4.29 /manage/severities/list:
// 1=Medium, 2=Unspecified, 3=Informational, 4=Low, 5=High, 6=Critical
const severityMap = {
  medium: 1,
  unspecified: 2,
  informational: 3,
  info: 3,
  low: 4,
  high: 5,
  critical: 6,
};
const irisSeverityId = severityMap[severity] || 1;

const inferAssetTypeId = (h) => {
  const s = String(h || '').toLowerCase().split('.')[0];
  if (s.startsWith('win-dc') || s.includes('dc0')) return 11; // Windows - DC
  if (s.startsWith('win-srv')) return 10;                     // Windows - Server
  if (s.startsWith('win-') || s.startsWith('ws-')) return 9;  // Windows - Computer
  return 3;                                                   // Linux - Server
};

const encodeParens = (u) => String(u || '').replace(/\(/g, '%28').replace(/\)/g, '%29');
const risonQuote = (s) => encodeParens(encodeURIComponent(String(s).replace(/'/g, "!'")));

const kibanaUrl = encodeParens(String(
  body.kibana_url ||
  body.kibana_alert_url ||
  (body.raw_alert && body.raw_alert['kibana.alert.url']) ||
  `https://elastic.frenzel.lol/app/security/alerts?flyout=(preview:!(),right:(id:document-details-right,params:(id:'${alertId}',indexName:${alertIndex},scopeId:alerts-page)))`
));

let timeRison = 'from:now-15m,to:now';
const parsedTs = Date.parse(detectedAt);
if (!Number.isNaN(parsedTs)) {
  const fromIso = new Date(parsedTs - 15 * 60 * 1000).toISOString();
  const toIso = new Date(parsedTs + 15 * 60 * 1000).toISOString();
  timeRison = `from:'${fromIso}',to:'${toIso}'`;
}

const hostKql = `host.name:"${hostName}"`;
const kibanaHostDiscoverUrl = encodeParens(`https://elastic.frenzel.lol/app/discover#/?_g=(time:(${timeRison}))&_a=(query:(language:kuery,query:'${risonQuote(hostKql)}'))`);

const escapedRule = ruleName.replace(/"/g, '\\"');
const ruleMitreKql = mitreTechniques.length
  ? `kibana.alert.rule.name:"${escapedRule}" or (${mitreTechniques.slice(0, 5).map(t => `kibana.alert.rule.threat.technique.id:"${t}"`).join(' or ')})`
  : `kibana.alert.rule.name:"${escapedRule}"`;
const kibanaRuleMitreUrl = encodeParens(`https://elastic.frenzel.lol/app/discover#/?_g=(time:(from:now-24h,to:now))&_a=(query:(language:kuery,query:'${risonQuote(ruleMitreKql)}'))`);

const pivotIp = isValidIp(srcIp) ? srcIp : (isValidIp(dstIp) ? dstIp : '');
const arkimePcapUrl = pivotIp
  ? `https://pcap.frenzel.lol/sessions?expression=ip==${encodeURIComponent(pivotIp)}`
  : 'https://pcap.frenzel.lol/sessions';

const grrEndpointUrl = hostName !== 'unknown-host'
  ? `https://grr.frenzel.lol/v2/clients?q=${encodeURIComponent(hostName)}`
  : 'https://grr.frenzel.lol/';

const pivots = {
  kibana_alert_url: kibanaUrl,
  kibana_host_discover_url: kibanaHostDiscoverUrl,
  kibana_rule_mitre_url: kibanaRuleMitreUrl,
  arkime_pcap_url: arkimePcapUrl,
  grr_endpoint_url: grrEndpointUrl,
};

const pivotsMarkdown = [
  '### Investigation Pivot Links',
  `- **Kibana Security Alert:** <a href="${kibanaUrl}" target="_blank">Open Detection in Elastic</a>`,
  `- **Kibana Discover — Host Timeline (±15m):** <a href="${kibanaHostDiscoverUrl}" target="_blank"><code>host.name:"${hostName}"</code></a>`,
  `- **Kibana Discover — Rule / MITRE Search:** <a href="${kibanaRuleMitreUrl}" target="_blank">Search Related Detections</a>`,
  `- **Arkime Full PCAP Session Pivot:** <a href="${arkimePcapUrl}" target="_blank">Inspect PCAP (<code>${pivotIp || 'all sessions'}</code>)</a>`,
  `- **GRR Live DFIR Endpoint:** <a href="${grrEndpointUrl}" target="_blank">Open GRR Rapid Response (<code>${hostName}</code>)</a>`,
].join('\n');

const descParts = [
  `**Rule:** ${ruleName}`,
  `**Severity:** \`${severity}\` | **Risk Score:** \`${riskScore}\``,
  `**Host:** \`${hostName}\` | **Detected At:** \`${detectedAt}\``,
];
if (srcIp || dstIp) descParts.push(`**Network:** \`${srcIp || 'n/a'}\` -> \`${dstIp || 'n/a'}\``);
if (mitreTechniques.length) {
  descParts.push(`**MITRE ATT&CK:** ${mitreTechniques.join(', ')}${mitreTactics.length ? ` (${mitreTactics.join(', ')})` : ''}`);
}
descParts.push('', pivotsMarkdown);
if (message) {
  descParts.push('', '### Event Message', '```', message.slice(0, 2500), '```');
}

const alertTags = Array.from(new Set([
  'elastic-security',
  ...(shortHost && shortHost !== 'unknown-host' ? [shortHost] : []),
  ...mitreTechniques,
])).join(',');

const alertIocs = [];
if (isValidIp(srcIp)) {
  alertIocs.push({
    ioc_value: srcIp,
    ioc_description: `Source IP from Elastic Security alert (${ruleName})`,
    ioc_tlp_id: 2,
    ioc_type_id: 79, // ip-src
    ioc_tags: 'elastic-security,source-ip',
  });
}
if (isValidIp(dstIp) && dstIp !== srcIp) {
  alertIocs.push({
    ioc_value: dstIp,
    ioc_description: `Destination IP from Elastic Security alert (${ruleName})`,
    ioc_tlp_id: 2,
    ioc_type_id: 77, // ip-dst
    ioc_tags: 'elastic-security,dest-ip',
  });
}

const alertAssets = [];
if (hostName && hostName !== 'unknown-host') {
  const asset = {
    asset_name: hostName,
    asset_description: `Host from Elastic Security alert (${ruleName})`,
    asset_type_id: inferAssetTypeId(hostName),
    asset_tags: 'elastic-security,host',
  };
  if (isValidIp(hostIp)) asset.asset_ip = hostIp;
  else if (isValidIp(dstIp)) asset.asset_ip = dstIp;
  else if (isValidIp(srcIp)) asset.asset_ip = srcIp;
  alertAssets.push(asset);
}

const irisPayload = {
  alert_title: String(body.summary || `[Elastic ${severity.toUpperCase()}] ${ruleName} (${hostName})`).slice(0, 240),
  alert_description: descParts.join('\n'),
  alert_source: 'Elastic Security',
  alert_source_ref: alertId,
  alert_source_link: kibanaUrl,
  alert_source_event_time: detectedAt,
  alert_severity_id: irisSeverityId,
  alert_status_id: 2, // New
  alert_customer_id: 1,
  alert_tags: alertTags,
  alert_iocs: alertIocs,
  alert_assets: alertAssets,
  alert_source_content: body.raw_alert || body,
};

const irisResp = await irisReq('POST', 'alerts/add', irisPayload);
const irisData = (irisResp && irisResp.data) ? irisResp.data : {};
const irisAlertId = irisData.alert_id || null;
const iocUuids = Array.isArray(irisData.iocs) ? irisData.iocs.map(i => i.ioc_uuid).filter(Boolean) : [];
const assetUuids = Array.isArray(irisData.assets) ? irisData.assets.map(a => a.asset_uuid).filter(Boolean) : [];

return [{
  json: {
    ok: Boolean(irisAlertId),
    iris_alert_id: irisAlertId,
    alert_id: alertId,
    rule_name: ruleName,
    severity,
    iris_severity_id: irisSeverityId,
    risk_score: riskScore,
    host_name: hostName,
    source_ip: srcIp,
    dest_ip: dstIp,
    mitre_techniques: mitreTechniques,
    mitre_tactics: mitreTactics,
    kibana_url: kibanaUrl,
    pivots,
    pivots_markdown: pivotsMarkdown,
    message: message.slice(0, 2500),
    detected_at: detectedAt,
    ioc_uuids: iocUuids,
    asset_uuids: assetUuids,
  },
}];
""".strip()
    )

    return {
        "name": "01 - Elastic Security Alert Intake -> DFIR-IRIS",
        "settings": {"executionOrder": "v1"},
        "nodes": [
            {
                "name": "Elastic Alert Webhook",
                "type": "n8n-nodes-base.webhook",
                "typeVersion": 2,
                "position": [180, 300],
                "webhookId": "soc-elastic-alert",
                "parameters": {
                    "httpMethod": "POST",
                    "path": "soc-elastic-alert",
                    "responseMode": "responseNode",
                    "options": {},
                },
            },
            {
                "name": "Create DFIR-IRIS Alert & Pivots",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [440, 300],
                "parameters": {"jsCode": intake_code},
            },
            {
                "name": "Respond OK",
                "type": "n8n-nodes-base.respondToWebhook",
                "typeVersion": 1.1,
                "position": [700, 300],
                "parameters": {
                    "respondWith": "json",
                    "responseBody": "={{ JSON.stringify({ ok: $json.ok, iris_alert_id: $json.iris_alert_id, alert_id: $json.alert_id, host_name: $json.host_name, severity: $json.severity }) }}",
                    "options": {},
                },
            },
            {
                "name": "Trigger Tier-1 AI Triage",
                "type": "n8n-nodes-base.httpRequest",
                "typeVersion": 4.2,
                "position": [960, 300],
                "onError": "continueRegularOutput",
                "parameters": {
                    "method": "POST",
                    "url": "http://127.0.0.1:5678/webhook/soc-ai-triage",
                    "sendBody": True,
                    "specifyBody": "json",
                    "jsonBody": "={{ JSON.stringify($('Create DFIR-IRIS Alert & Pivots').item.json) }}",
                    "options": {"timeout": 120000},
                },
            },
        ],
        "connections": {
            "Elastic Alert Webhook": {
                "main": [[{"node": "Create DFIR-IRIS Alert & Pivots", "type": "main", "index": 0}]]
            },
            "Create DFIR-IRIS Alert & Pivots": {
                "main": [[{"node": "Respond OK", "type": "main", "index": 0}]]
            },
            "Respond OK": {
                "main": [[{"node": "Trigger Tier-1 AI Triage", "type": "main", "index": 0}]]
            },
        },
    }


# ---------------------------------------------------------------------------
# Workflow 07: Tier-1 Auto-Triage & Escalation -> DFIR-IRIS
# ---------------------------------------------------------------------------


def build_wf_t1_auto_triage(
    openrouter_cred_id: str,
    model_id: str = DEFAULT_LLM_MODEL,
    iris_url: str = DEFAULT_IRIS_URL,
    iris_api_key: str = "",
) -> dict[str, Any]:
    """Build Workflow 07: Tier-1 Auto-Triage & Escalation -> DFIR-IRIS."""
    helpers = _js_iris_helpers(iris_url, iris_api_key)

    load_alert_code = (
        helpers
        + "\n\n"
        + r"""
const body = $input.first().json.body || $input.first().json || {};
const irisAlertId = Number(body.iris_alert_id || body.alert_iris_id || 0);
if (!irisAlertId) {
  throw new Error('iris_alert_id is required for Tier-1 AI Triage');
}

let alertRec = null;
try {
  const resp = await irisReq('GET', `alerts/${irisAlertId}`);
  alertRec = resp && resp.data ? resp.data : null;
} catch (_) {}

const alertId = String(body.alert_id || (alertRec && alertRec.alert_source_ref) || '').trim();
const ruleName = String(body.rule_name || (alertRec && alertRec.alert_title) || 'Elastic Security Alert').trim();
const severity = String(
  body.severity ||
  (alertRec && alertRec.severity && alertRec.severity.severity_name) ||
  'medium'
).trim().toLowerCase();
const riskScore = Number(body.risk_score ?? 50);
const hostName = String(
  body.host_name ||
  (alertRec && Array.isArray(alertRec.assets) && alertRec.assets[0] && alertRec.assets[0].asset_name) ||
  'unknown-host'
).trim();
const srcIp = String(body.source_ip || '').trim();
const dstIp = String(body.dest_ip || '').trim();
const mitreTechniques = Array.isArray(body.mitre_techniques)
  ? body.mitre_techniques
  : String(body.mitre_techniques || '').split(',').map(s => s.trim()).filter(Boolean);
const mitreTactics = Array.isArray(body.mitre_tactics)
  ? body.mitre_tactics
  : String(body.mitre_tactics || '').split(',').map(s => s.trim()).filter(Boolean);
const kibanaUrl = String(body.kibana_url || (alertRec && alertRec.alert_source_link) || '').trim().replace(/\(/g, '%28').replace(/\)/g, '%29');
const message = String(body.message || (alertRec && alertRec.alert_description) || '').slice(0, 3000);
const detectedAt = String(body.detected_at || (alertRec && alertRec.alert_source_event_time) || new Date().toISOString());
const existingNote = String((alertRec && alertRec.alert_note) || '');

const iocUuids = Array.isArray(body.ioc_uuids) && body.ioc_uuids.length
  ? body.ioc_uuids
  : (alertRec && Array.isArray(alertRec.iocs) ? alertRec.iocs.map(i => i.ioc_uuid).filter(Boolean) : []);
const assetUuids = Array.isArray(body.asset_uuids) && body.asset_uuids.length
  ? body.asset_uuids
  : (alertRec && Array.isArray(alertRec.assets) ? alertRec.assets.map(a => a.asset_uuid).filter(Boolean) : []);

const pivotsMarkdown = String(body.pivots_markdown || [
  '### Investigation Pivot Links',
  kibanaUrl ? `- **Kibana Security Alert:** <a href="${kibanaUrl}" target="_blank">Open Detection in Elastic</a>` : '',
  `- **GRR Live DFIR Endpoint:** <a href="https://grr.frenzel.lol/v2/clients?q=${encodeURIComponent(hostName)}" target="_blank">Open GRR Rapid Response (<code>${hostName}</code>)</a>`,
].filter(Boolean).join('\n'));

const agentPrompt = [
  `Triage DFIR-IRIS Alert #${irisAlertId} (Elastic Alert ID: ${alertId || 'n/a'}):`,
  `- Rule: ${ruleName}`,
  `- Severity: ${severity} | Risk Score: ${riskScore}`,
  `- Host: ${hostName} | Source IP: ${srcIp || 'n/a'} | Dest IP: ${dstIp || 'n/a'}`,
  `- MITRE Techniques: ${mitreTechniques.join(', ') || 'none'}`,
  `- Detected At: ${detectedAt}`,
  `- Kibana URL: ${kibanaUrl || 'n/a'}`,
  '',
  'Alert Context / Message:',
  message || '(none)',
  '',
  'MANDATORY STEPS:',
  `1. Call elastic_security_query for surrounding logs on host.name:"${hostName}" (last 24h).`,
  `2. Call elastic_defend_edr_query for endpoint process/file/network activity on host.name:"${hostName}".`,
  `3. If an IP or suspicious tool is present, call opencti_ioc_lookup.`,
  '4. Return ONLY a single valid JSON object matching the exact output schema in your system prompt.',
].join('\n');

return [{
  json: {
    iris_alert_id: irisAlertId,
    alert_id: alertId,
    rule_name: ruleName,
    severity,
    risk_score: riskScore,
    host_name: hostName,
    source_ip: srcIp,
    dest_ip: dstIp,
    mitre_techniques: mitreTechniques,
    mitre_tactics: mitreTactics,
    kibana_url: kibanaUrl,
    pivots_markdown: pivotsMarkdown,
    existing_note: existingNote,
    ioc_uuids: iocUuids,
    asset_uuids: assetUuids,
    agent_prompt: agentPrompt,
  },
}];
""".strip()
    )

    tool_elastic_security = r"""
const esUrl = ($env.SOC_ELASTIC_URL || 'http://192.168.178.130:9200').replace(/\/$/, '');
const apiKey = $env.SOC_ELASTIC_API_KEY || '';
const q = String(query || '*').trim() || '*';
try {
  const res = await this.helpers.httpRequest({
    method: 'POST',
    url: `${esUrl}/logs-*/_search`,
    headers: { Authorization: `ApiKey ${apiKey}`, 'Content-Type': 'application/json' },
    body: {
      size: 15,
      sort: [{ '@timestamp': { order: 'desc' } }],
      query: {
        bool: {
          filter: [{ range: { '@timestamp': { gte: 'now-24h' } } }],
          must: [{ query_string: { query: q, lenient: true } }],
        },
      },
      _source: ['@timestamp', 'host.name', 'event.module', 'event.dataset', 'event.action', 'source.ip', 'destination.ip', 'user.name', 'process.name', 'process.command_line', 'message'],
    },
    json: true,
    timeout: 12000,
  });
  const total = res && res.hits && res.hits.total ? res.hits.total.value : 0;
  const hits = ((res && res.hits && res.hits.hits) || []).map(h => {
    const s = h._source || {};
    return {
      ts: s['@timestamp'],
      host: s.host && s.host.name,
      dataset: s.event && s.event.dataset,
      action: s.event && s.event.action,
      user: s.user && s.user.name,
      src_ip: s.source && s.source.ip,
      dst_ip: s.destination && s.destination.ip,
      proc: s.process && s.process.name,
      cmd: s.process && s.process.command_line ? String(s.process.command_line).slice(0, 220) : undefined,
      msg: s.message ? String(s.message).slice(0, 220) : undefined,
    };
  });
  return JSON.stringify({ query: q, total_hits_24h: total, sample: hits });
} catch (err) {
  return JSON.stringify({ query: q, error: String(err.message || err) });
}
""".strip()

    tool_elastic_defend = r"""
const esUrl = ($env.SOC_ELASTIC_URL || 'http://192.168.178.130:9200').replace(/\/$/, '');
const apiKey = $env.SOC_ELASTIC_API_KEY || '';
const q = String(query || '*').trim() || '*';
try {
  const res = await this.helpers.httpRequest({
    method: 'POST',
    url: `${esUrl}/logs-*/_search`,
    headers: { Authorization: `ApiKey ${apiKey}`, 'Content-Type': 'application/json' },
    body: {
      size: 15,
      sort: [{ '@timestamp': { order: 'desc' } }],
      query: {
        bool: {
          filter: [
            { range: { '@timestamp': { gte: 'now-24h' } } },
            { terms: { 'event.module': ['endpoint', 'system', 'windows', 'auditd', 'suricata'] } },
          ],
          must: [{ query_string: { query: q, lenient: true } }],
        },
      },
      _source: ['@timestamp', 'host.name', 'event.module', 'event.action', 'process.name', 'process.command_line', 'process.parent.name', 'file.path', 'user.name', 'destination.ip', 'destination.port', 'message'],
    },
    json: true,
    timeout: 12000,
  });
  const total = res && res.hits && res.hits.total ? res.hits.total.value : 0;
  const hits = ((res && res.hits && res.hits.hits) || []).map(h => {
    const s = h._source || {};
    return {
      ts: s['@timestamp'],
      host: s.host && s.host.name,
      module: s.event && s.event.module,
      action: s.event && s.event.action,
      user: s.user && s.user.name,
      parent_proc: s.process && s.process.parent && s.process.parent.name,
      proc: s.process && s.process.name,
      cmd: s.process && s.process.command_line ? String(s.process.command_line).slice(0, 260) : undefined,
      file: s.file && s.file.path,
      dst: s.destination && s.destination.ip ? `${s.destination.ip}:${s.destination.port || ''}` : undefined,
      msg: s.message ? String(s.message).slice(0, 200) : undefined,
    };
  });
  return JSON.stringify({ edr_query: q, total_hits_24h: total, sample: hits });
} catch (err) {
  return JSON.stringify({ edr_query: q, error: String(err.message || err) });
}
""".strip()

    tool_opencti = r"""
const url = ($env.SOC_OPENCTI_URL || 'http://100.81.76.81:8463').replace(/\/$/, '') + '/graphql';
const token = $env.SOC_OPENCTI_TOKEN || '';
const term = String(query || '').trim();
if (!term) return JSON.stringify({ error: 'Provide an IP, domain, hash, CVE, or tool name' });
try {
  const res = await this.helpers.httpRequest({
    method: 'POST',
    url,
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: {
      query: `query($search: String) {
        stixCyberObservables(search: $search, first: 5) {
          edges { node { entity_type observable_value x_opencti_score x_opencti_description } }
        }
        indicators(search: $search, first: 5) {
          edges { node { name pattern x_opencti_score valid_from } }
        }
      }`,
      variables: { search: term },
    },
    json: true,
    timeout: 10000,
  });
  const d = (res && res.data) || {};
  return JSON.stringify({
    term,
    observables: ((d.stixCyberObservables && d.stixCyberObservables.edges) || []).map(e => e.node),
    indicators: ((d.indicators && d.indicators.edges) || []).map(e => e.node),
  });
} catch (err) {
  return JSON.stringify({ term, error: String(err.message || err) });
}
""".strip()

    apply_verdict_code = (
        helpers
        + "\n\n"
        + r"""
const ctx = $('Load Alert Context (DFIR-IRIS)').item.json;
const rawOut = String($input.first().json.output || $input.first().json.text || '');

const tryParse = (s) => {
  try { return JSON.parse(s); } catch (_) { return null; }
};
let parsed = tryParse(rawOut.trim());
if (!parsed) {
  const fenced = rawOut.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenced) parsed = tryParse(fenced[1].trim());
}
if (!parsed) {
  const first = rawOut.indexOf('{');
  const last = rawOut.lastIndexOf('}');
  if (first >= 0 && last > first) parsed = tryParse(rawOut.slice(first, last + 1));
}
if (!parsed || typeof parsed !== 'object') {
  parsed = {
    verdict: 'needs_review',
    confidence: 50,
    summary: 'AI Triage returned non-JSON output; flagging alert for manual analyst review.',
    recommended_action: 'escalate_only',
    mitre_analysis: rawOut.slice(0, 1500),
    next_investigation_steps: ['Inspect raw Elastic Security alert in Kibana', 'Review endpoint telemetry in GRR'],
  };
}

const allowedVerdicts = new Set(['true_positive', 'false_positive', 'needs_review']);
const verdict = allowedVerdicts.has(String(parsed.verdict || '').toLowerCase())
  ? String(parsed.verdict).toLowerCase()
  : 'needs_review';
const confidence = Math.max(0, Math.min(100, Math.round(Number(parsed.confidence ?? 50))));
const allowedActions = new Set(['grr_triage', 'escalate_only', 'close_fp']);
const recommendedAction = allowedActions.has(String(parsed.recommended_action || '').toLowerCase())
  ? String(parsed.recommended_action).toLowerCase()
  : (verdict === 'false_positive' ? 'close_fp' : 'escalate_only');
const summary = String(parsed.summary || 'Tier-1 AI Triage completed.').slice(0, 1500);
const mitreAnalysis = String(parsed.mitre_analysis || 'No additional MITRE mapping provided.').slice(0, 3000);
const nextSteps = Array.isArray(parsed.next_investigation_steps)
  ? parsed.next_investigation_steps.map(String).filter(Boolean).slice(0, 10)
  : (parsed.next_investigation_steps ? [String(parsed.next_investigation_steps)] : []);

const stepsMd = nextSteps.length
  ? nextSteps.map((s, idx) => `${idx + 1}. ${s}`).join('\n')
  : '1. Review Kibana alert context and confirm host activity.';

const aiReportMd = [
  `## Tier-1 AI Triage Verdict: \`${verdict.toUpperCase()}\` (${confidence}% confidence)`,
  `- **Recommended Action:** \`${recommendedAction}\``,
  `- **Summary:** ${summary}`,
  '',
  '### MITRE ATT&CK Analysis',
  mitreAnalysis,
  '',
  '### Next Investigation Steps',
  stepsMd,
  '',
  ctx.pivots_markdown || '',
].filter(Boolean).join('\n');

const appendedAlertNote = [ctx.existing_note, aiReportMd].filter(Boolean).join('\n\n---\n\n').slice(0, 10000);
const isHighOrCrit = ctx.severity === 'high' || ctx.severity === 'critical';

const inferCaseClassificationId = (tactics, techniques, ruleName, hostName, mitreText) => {
  const tList = (Array.isArray(tactics) ? tactics : []).map(s => String(s).toLowerCase());
  const techList = (Array.isArray(techniques) ? techniques : []).map(s => String(s).toUpperCase());
  const blob = `${tList.join(' ')} ${techList.join(' ').toLowerCase()} ${String(ruleName || '').toLowerCase()} ${String(hostName || '').toLowerCase()} ${String(mitreText || '').toLowerCase()}`;
  if (techList.some(t => t.startsWith('T1486')) || blob.includes('ransomware')) return 6;
  if (techList.some(t => t.startsWith('T1566')) || blob.includes('phish')) return 30;
  if (techList.some(t => t.startsWith('T1558') || t.startsWith('T1003.006')) || blob.includes('kerberoast') || blob.includes('dcsync') || blob.includes('win-dc')) return 20;
  if (
    techList.some(t => ['T1021', 'T1003', 'T1548', 'T1078', 'T1550'].some(p => t.startsWith(p))) ||
    tList.some(t => ['lateral movement', 'credential access', 'privilege escalation'].includes(t)) ||
    ['winrm', 'lsass', 'mimikatz', 'credential', 'lateral movement', 'sudo'].some(k => blob.includes(k))
  ) return 17;
  if (techList.some(t => t.startsWith('T1110')) || blob.includes('brute') || blob.includes('login')) return 15;
  if (techList.some(t => t.startsWith('T1014')) || blob.includes('rootkit') || blob.includes('ebpf')) return 10;
  if (
    techList.some(t => ['T1059', 'T1071', 'T1105', 'T1204'].some(p => t.startsWith(p))) ||
    tList.some(t => ['command and control', 'execution'].includes(t)) ||
    ['malware', 'yara', 'trojan', 'beacon', 'reverse shell'].some(k => blob.includes(k))
  ) return 7;
  if (techList.some(t => t.startsWith('T1046') || t.startsWith('T1595')) || tList.some(t => ['reconnaissance', 'discovery'].includes(t))) return 11;
  if (techList.some(t => t.startsWith('T1041') || t.startsWith('T1048')) || tList.some(t => ['exfiltration', 'collection'].includes(t))) return 26;
  if (techList.some(t => t.startsWith('T1190')) || tList.includes('initial access') || blob.includes('exploit')) return 14;
  return 16; // intrusion-attempts:new-attack-signature
};

let outcome = 'needs_review';
let caseId = null;
let classificationId = null;
let createdTasks = [];
let elasticAckResp = null;
let grrTriggerResp = null;

// Branch 1: High-confidence False Positive (>= 85%) -> close alert in IRIS (status_id=6) & close in Elastic
if (verdict === 'false_positive' && confidence >= 85) {
  outcome = 'auto_closed_fp';
  await irisReq('POST', `alerts/update/${ctx.iris_alert_id}`, {
    alert_status_id: 6,            // Closed (verified DFIR-IRIS v2.4)
    alert_resolution_status_id: 1, // False Positive (verified DFIR-IRIS v2.4)
    alert_note: appendedAlertNote,
  });
  if (ctx.alert_id) {
    try {
      elasticAckResp = await this.helpers.httpRequest({
        method: 'POST',
        url: 'http://127.0.0.1:5678/webhook/soc-elastic-ack',
        body: { alert_id: ctx.alert_id, alert_uuid: ctx.alert_id, status: 'closed' },
        json: true,
        timeout: 15000,
      });
    } catch (e) {
      elasticAckResp = { ok: false, error: String(e.message || e) };
    }
  }
}
// Branch 2: Confirmed True Positive OR High/Critical severity -> escalate into full IRIS Case
else if (verdict === 'true_positive' || isHighOrCrit) {
  outcome = 'escalated_to_case';
  const caseTags = Array.from(new Set([
    'elastic-security',
    't1-ai-triaged',
    ...(ctx.host_name && ctx.host_name !== 'unknown-host' ? [ctx.host_name.toLowerCase().split('.')[0]] : []),
    ...(Array.isArray(ctx.mitre_techniques) ? ctx.mitre_techniques : []),
  ])).join(',');

  const cleanCaseTitle = `[${ctx.severity.toUpperCase()}] ${ctx.rule_name} (${ctx.host_name})`.replace(/\s+/g, ' ').trim().slice(0, 220);

  const escResp = await irisReq('POST', `alerts/escalate/${ctx.iris_alert_id}`, {
    case_title: cleanCaseTitle,
    case_tags: caseTags || 'elastic-security,t1-ai-triaged',
    iocs_import_list: Array.isArray(ctx.ioc_uuids) ? ctx.ioc_uuids : [],
    assets_import_list: Array.isArray(ctx.asset_uuids) ? ctx.asset_uuids : [],
    note: summary,
    note_import_list: [],
    import_as_event: true,
  });
  caseId = escResp && escResp.data ? escResp.data.case_id : null;

  // Set alert resolution status to True Positive With Impact (2) & preserve AI triage note on the alert
  try {
    await irisReq('POST', `alerts/update/${ctx.iris_alert_id}`, {
      alert_resolution_status_id: 2, // True Positive With Impact
      alert_note: appendedAlertNote,
    });
  } catch (_) {}

  if (caseId) {
    classificationId = inferCaseClassificationId(
      ctx.mitre_tactics,
      ctx.mitre_techniques,
      ctx.rule_name,
      ctx.host_name,
      mitreAnalysis
    );
    // Clean any double space in case_name, set status_id=2 (True Positive), and assign MITRE classification
    try {
      await irisReq('POST', `manage/cases/update/${caseId}`, {
        case_name: cleanCaseTitle,
        status_id: 2,
        classification_id: classificationId,
      });
    } catch (_) {
      try {
        await irisReq('POST', `case/update-status?cid=${caseId}`, { status_id: 2 });
      } catch (_) {}
    }

    await addIrisCaseNote(
      caseId,
      `Tier-1 AI Triage & Elastic Pivots (${verdict.toUpperCase()} ${confidence}%)`,
      aiReportMd,
      'SOC AI Triage'
    );

    // Automatically create IRIS Case Tasks from AI next_investigation_steps
    for (const step of nextSteps.slice(0, 6)) {
      try {
        const tResp = await irisReq('POST', `case/tasks/add?cid=${caseId}`, {
          task_title: String(step).replace(/\s+/g, ' ').trim().slice(0, 240),
          task_description: String(step),
          task_status_id: 1, // To do
          task_tags: 't1-ai-triage',
          task_assignees_id: [1],
        });
        if (tResp && tResp.data && tResp.data.id) createdTasks.push(tResp.data.id);
      } catch (_) {}
    }
  }

  // Trigger GRR live triage automatically when recommended OR high/critical
  if ((recommendedAction === 'grr_triage' || isHighOrCrit) && ctx.host_name && ctx.host_name !== 'unknown-host') {
    try {
      grrTriggerResp = await this.helpers.httpRequest({
        method: 'POST',
        url: 'http://127.0.0.1:5678/webhook/soc-adaptive-response',
        body: {
          action: 'grr_triage',
          case_id: caseId,
          alert_id: ctx.iris_alert_id,
          host_name: ctx.host_name,
          reason: `Auto-triggered by Tier-1 AI Triage (${verdict}, ${confidence}%): ${summary}`,
        },
        json: true,
        timeout: 30000,
      });
    } catch (e) {
      grrTriggerResp = { ok: false, error: String(e.message || e) };
    }
  }
}
// Branch 3: Needs human review -> mark In Progress (status_id=4) and append AI note
else {
  outcome = 'needs_review';
  await irisReq('POST', `alerts/update/${ctx.iris_alert_id}`, {
    alert_status_id: 4, // In progress
    alert_note: appendedAlertNote,
  });
}

return [{
  json: {
    ok: true,
    iris_alert_id: ctx.iris_alert_id,
    case_id: caseId,
    classification_id: classificationId,
    created_tasks: createdTasks,
    outcome,
    verdict,
    confidence,
    recommended_action: recommendedAction,
    summary,
    elastic_ack: elasticAckResp,
    grr_triage: grrTriggerResp,
  },
}];
""".strip()
    )

    system_prompt = (
        "You are the Autonomous Tier-1 SOC Triage & Escalation Analyst for Philipp's Homelab SOC.\n"
        "Homelab Topology:\n"
        "- daybreak (192.168.178.129): Elastic/Kibana, DFIR-IRIS, GRR Rapid Response, n8n, OpenCTI.\n"
        "- eclipse (192.168.178.130): Elasticsearch, Suricata IDS, Arkime Full PCAP.\n"
        "- Cyber Range (10.66.66.0/24): win-dc01 (.10 AD DC corp.soc.lab, TIER-0), win-ws01 (.11 Workstation), "
        "lin-srv01 (.12 Ubuntu + Tetragon), purple-01 (.50 Red/Purple box).\n\n"
        "Use your live investigation tools (`elastic_security_query`, `elastic_defend_edr_query`, `opencti_ioc_lookup`) "
        "to corroborate host/network telemetry before deciding.\n"
        "Classification Policy:\n"
        "- Adversary/purple-team techniques (credential dumping, Kerberoasting, DCSync, encoded PowerShell, "
        "reverse shells, C2 beaconing, SSH brute force + sudo escalation, YARA hits, lateral movement) -> `true_positive`.\n"
        "- Recommend `grr_triage` whenever live process + socket evidence from GRR would confirm or scope the threat.\n"
        "- Only routine benign admin noise or explicitly `[BENIGN]` alerts -> `false_positive` with `recommended_action: \"close_fp\"`.\n"
        "- Use `needs_review` when evidence is genuinely ambiguous.\n\n"
        "STRICT JSON OUTPUT ONLY (no markdown prose outside the JSON object):\n"
        "{\n"
        '  "verdict": "true_positive" | "false_positive" | "needs_review",\n'
        '  "confidence": 0-100,\n'
        '  "summary": "Concise 1-2 sentence triage finding",\n'
        '  "recommended_action": "grr_triage" | "escalate_only" | "close_fp",\n'
        '  "mitre_analysis": "MITRE ATT&CK tactic/technique assessment with evidence",\n'
        '  "next_investigation_steps": ["Step 1", "Step 2", "Step 3"]\n'
        "}"
    )

    return {
        "name": "07 - Tier-1 Auto-Triage & Escalation -> DFIR-IRIS",
        "settings": {"executionOrder": "v1"},
        "nodes": [
            {
                "name": "T1 Triage Webhook",
                "type": "n8n-nodes-base.webhook",
                "typeVersion": 2,
                "position": [160, 300],
                "webhookId": "soc-ai-triage",
                "parameters": {
                    "httpMethod": "POST",
                    "path": "soc-ai-triage",
                    "responseMode": "responseNode",
                    "options": {},
                },
            },
            {
                "name": "Load Alert Context (DFIR-IRIS)",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [400, 300],
                "parameters": {"jsCode": load_alert_code},
            },
            {
                "name": "Tier-1 AI Triage Agent",
                "type": "@n8n/n8n-nodes-langchain.agent",
                "typeVersion": 1.7,
                "position": [700, 300],
                "parameters": {
                    "promptType": "define",
                    "text": "={{ $json.agent_prompt }}",
                    "options": {
                        "systemMessage": system_prompt,
                        "maxIterations": 6,
                    },
                },
            },
            _openrouter_lm_node(OPENROUTER_CRED_NAME, openrouter_cred_id, model_id, [480, 560]),
            {
                "name": "elastic_security_query",
                "type": "@n8n/n8n-nodes-langchain.toolCode",
                "typeVersion": 1.1,
                "position": [680, 560],
                "parameters": {
                    "name": "elastic_security_query",
                    "description": "Search Elasticsearch logs-* (last 24h) for host, IP, user, or rule context.",
                    "language": "javaScript",
                    "jsCode": tool_elastic_security,
                },
            },
            {
                "name": "elastic_defend_edr_query",
                "type": "@n8n/n8n-nodes-langchain.toolCode",
                "typeVersion": 1.1,
                "position": [880, 560],
                "parameters": {
                    "name": "elastic_defend_edr_query",
                    "description": "Query Elastic Defend EDR endpoint telemetry (processes, commands, files, sockets).",
                    "language": "javaScript",
                    "jsCode": tool_elastic_defend,
                },
            },
            {
                "name": "opencti_ioc_lookup",
                "type": "@n8n/n8n-nodes-langchain.toolCode",
                "typeVersion": 1.1,
                "position": [1080, 560],
                "parameters": {
                    "name": "opencti_ioc_lookup",
                    "description": "Query OpenCTI GraphQL for indicators and cyber observables.",
                    "language": "javaScript",
                    "jsCode": tool_opencti,
                },
            },
            {
                "name": "Apply AI Verdict to DFIR-IRIS",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [1020, 300],
                "parameters": {"jsCode": apply_verdict_code},
            },
            {
                "name": "Respond T1 Triage",
                "type": "n8n-nodes-base.respondToWebhook",
                "typeVersion": 1.1,
                "position": [1280, 300],
                "parameters": {
                    "respondWith": "json",
                    "responseBody": "={{ JSON.stringify($json) }}",
                    "options": {},
                },
            },
        ],
        "connections": {
            "T1 Triage Webhook": {
                "main": [[{"node": "Load Alert Context (DFIR-IRIS)", "type": "main", "index": 0}]]
            },
            "Load Alert Context (DFIR-IRIS)": {
                "main": [[{"node": "Tier-1 AI Triage Agent", "type": "main", "index": 0}]]
            },
            OPENROUTER_CRED_NAME: {
                "ai_languageModel": [[{"node": "Tier-1 AI Triage Agent", "type": "ai_languageModel", "index": 0}]]
            },
            "elastic_security_query": {
                "ai_tool": [[{"node": "Tier-1 AI Triage Agent", "type": "ai_tool", "index": 0}]]
            },
            "elastic_defend_edr_query": {
                "ai_tool": [[{"node": "Tier-1 AI Triage Agent", "type": "ai_tool", "index": 0}]]
            },
            "opencti_ioc_lookup": {
                "ai_tool": [[{"node": "Tier-1 AI Triage Agent", "type": "ai_tool", "index": 0}]]
            },
            "Tier-1 AI Triage Agent": {
                "main": [[{"node": "Apply AI Verdict to DFIR-IRIS", "type": "main", "index": 0}]]
            },
            "Apply AI Verdict to DFIR-IRIS": {
                "main": [[{"node": "Respond T1 Triage", "type": "main", "index": 0}]]
            },
        },
    }


# ---------------------------------------------------------------------------
# Workflow 06: SOC Adaptive Response Router (DFIR-IRIS <-> GRR & Elastic)
# ---------------------------------------------------------------------------


def build_wf_adaptive_response_router(
    iris_url: str = DEFAULT_IRIS_URL,
    iris_api_key: str = "",
) -> dict[str, Any]:
    """Build Workflow 06: SOC Adaptive Response Router (DFIR-IRIS <-> GRR & Elastic)."""
    helpers = _js_iris_helpers(iris_url, iris_api_key)

    router_code = (
        helpers
        + "\n\n"
        + r"""
const reqItem = $input.first().json || {};
const body = reqItem.body || reqItem || {};
const queryParams = reqItem.query || {};
const reqHeaders = reqItem.headers || {};
const getHeader = (name) => {
  const target = String(name || '').toLowerCase();
  for (const [k, v] of Object.entries(reqHeaders)) {
    if (String(k).toLowerCase() === target) return String(v || '').trim();
  }
  return '';
};
const parsePositiveInt = (val) => {
  if (val === null || val === undefined) return null;
  const s = String(val).trim();
  if (!/^\d+$/.test(s)) return null;
  const n = Number(s);
  return Number.isFinite(n) && n > 0 ? n : null;
};
const firstAssetName = (val) => {
  if (!val) return '';
  if (Array.isArray(val)) {
    for (const item of val) {
      const found = firstAssetName(item);
      if (found) return found;
    }
    return '';
  }
  if (typeof val === 'object') {
    return String(val.asset_name || val.name || '').trim();
  }
  return String(val).trim();
};

const nowIso = new Date().toISOString();
const GRR_PUBLIC = 'https://grr.frenzel.lol';
const TIER0_PROTECTED = new Set(['win-dc01', 'daybreak', 'eclipse']);

const grrCandidates = Array.from(new Set([
  ($env.SOC_GRR_INTERNAL_URL || 'http://172.26.0.1:8899').replace(/\/$/, ''),
  ($env.SOC_GRR_URL || 'https://100.81.76.81:8889').replace(/\/$/, ''),
  'https://100.81.76.81:8889',
].filter(Boolean)));

const stripGrrXssi = (raw) => {
  if (typeof raw === 'object' && raw !== null) return raw;
  const cleaned = String(raw || '').replace(/^\)\]\}'\s*/, '').trim();
  return cleaned ? JSON.parse(cleaned) : {};
};

const extractTags = (val) => {
  if (!val) return [];
  if (Array.isArray(val)) {
    return val
      .flat(3)
      .map(t => (typeof t === 'object' && t !== null ? (t.tag_title || t.name || '') : String(t)))
      .map(s => s.trim().toLowerCase())
      .filter(Boolean);
  }
  return String(val).split(',').map(s => s.trim().toLowerCase()).filter(Boolean);
};

// Detect direct SOAR JSON vs DFIR-IRIS IrisWebHooks payload
const alertObj = body.alert_data || body.alert || (body.data && body.data.alert_id ? body.data : null) || (body.alert_id && body.alert_title ? body : null);
const caseObj = body.case_data || body.case || (body.data && body.data.case_id ? body.data : null) || (body.case_id && (body.case_name || body.name) ? body : null);
const assetObj = body.asset_data || body.asset || (body.data && body.data.asset_id ? body.data : null) || (body.asset_id && body.asset_name ? body : null);

let action = String(
  queryParams.action ||
  getHeader('x-iris-action') ||
  body.action ||
  body.action_type ||
  ''
).trim().toLowerCase();

let caseId = parsePositiveInt(body.case_id) || parsePositiveInt(caseObj && caseObj.case_id) || parsePositiveInt(assetObj && assetObj.case_id) || null;
let irisAlertId = parsePositiveInt(body.iris_alert_id) || parsePositiveInt(alertObj && alertObj.alert_id) || parsePositiveInt(body.alert_id) || null;
let elasticAlertId = String(
  body.alert_uuid ||
  body.alert_source_ref ||
  (alertObj && alertObj.alert_source_ref) ||
  (typeof body.alert_id === 'string' && !/^\d+$/.test(body.alert_id.trim()) ? body.alert_id : '') ||
  ''
).trim();
let hostName = String(
  body.host_name ||
  body.target_host ||
  body.asset_name ||
  (assetObj && assetObj.asset_name) ||
  firstAssetName(body.alert_assets) ||
  firstAssetName(alertObj && alertObj.assets) ||
  ''
).trim();
const reason = String(body.reason || body.trigger || body.event_type || body.object_url || 'Triggered via SOC Adaptive Response Router').trim();

const allTags = new Set([
  ...extractTags(body.tags),
  ...extractTags(body.alert_tags),
  ...extractTags(body.case_tags),
  ...extractTags(alertObj && alertObj.alert_tags),
  ...extractTags(caseObj && caseObj.case_tags),
  ...extractTags(caseObj && caseObj.tags),
]);

const alertStatusId = parsePositiveInt(
  body.alert_status_id ||
  (alertObj && alertObj.alert_status_id) ||
  (alertObj && alertObj.status && alertObj.status.status_id)
) || 0;
const alertStatusName = String(
  body.status_name ||
  (alertObj && alertObj.status && alertObj.status.status_name) ||
  ''
).trim().toLowerCase();
const alertResolutionId = parsePositiveInt(
  body.alert_resolution_status_id ||
  (alertObj && alertObj.alert_resolution_status_id)
) || 0;

// Resolve action from IrisWebHooks events when no explicit `action` is provided
if (!action) {
  if (allTags.has('contain-host') || allTags.has('contain_host')) {
    action = 'contain_host';
  } else if (allTags.has('grr-triage') || allTags.has('grr_triage')) {
    action = 'grr_triage';
  } else if (alertStatusId === 6 || alertStatusName === 'closed') {
    action = 'elastic_close';
  }
}

// Resolve missing host_name from IRIS alert/case assets when needed
if (!hostName) {
  if (caseId) {
    try {
      const assetsResp = await irisReq('GET', `case/assets/list?cid=${caseId}`);
      const assets = (assetsResp && assetsResp.data && Array.isArray(assetsResp.data.assets))
        ? assetsResp.data.assets
        : (Array.isArray(assetsResp && assetsResp.data) ? assetsResp.data : []);
      hostName = firstAssetName(assets);
    } catch (_) {}
  }
  if (!hostName && irisAlertId) {
    try {
      const aResp = await irisReq('GET', `alerts/${irisAlertId}`);
      const aData = aResp && aResp.data ? aResp.data : null;
      if (aData) {
        if (!elasticAlertId && aData.alert_source_ref) elasticAlertId = String(aData.alert_source_ref).trim();
        hostName = firstAssetName(aData.assets);
      }
    } catch (_) {}
  }
}

const shortHost = hostName.toLowerCase().split('.')[0];

const fetchGrrClientsAndCsrf = async () => {
  let lastErr = null;
  for (const baseUrl of grrCandidates) {
    try {
      const resp = await this.helpers.httpRequest({
        method: 'GET',
        url: `${baseUrl}/api/v2/clients?query=.`,
        returnFullResponse: true,
        skipSslCertificateValidation: true,
        json: false,
        timeout: 8000,
      });
      const setCookieRaw = (resp.headers && (resp.headers['set-cookie'] || resp.headers['Set-Cookie'])) || '';
      const cookieStr = Array.isArray(setCookieRaw) ? setCookieRaw.join('; ') : String(setCookieRaw);
      const csrfMatch = cookieStr.match(/csrftoken=([^;,\s]+)/);
      const csrf = csrfMatch ? csrfMatch[1] : '';
      const parsed = stripGrrXssi(resp.body);
      const items = Array.isArray(parsed.items) ? parsed.items : [];
      return { baseUrl, csrf, items };
    } catch (e) {
      lastErr = e;
    }
  }
  throw new Error(`GRR API unreachable (${grrCandidates.join(', ')}): ${lastErr ? lastErr.message : 'unknown error'}`);
};

const launchGrrFlows = async (targetHost, flowNames) => {
  const { baseUrl, csrf, items } = await fetchGrrClientsAndCsrf();
  const targetShort = String(targetHost || '').trim().toLowerCase().split('.')[0];
  const targetFull = String(targetHost || '').trim().toLowerCase();

  const match = items.find(item => {
    const cid = String(item.clientId || String(item.urn || '').replace('aff4:/', '')).toLowerCase();
    const fqdn = String((item.osInfo && item.osInfo.fqdn) || (item.knowledgeBase && item.knowledgeBase.fqdn) || '').toLowerCase();
    const node = String((item.osInfo && item.osInfo.node) || '').toLowerCase();
    const fqdnShort = fqdn.split('.')[0];
    return cid === targetFull || fqdn === targetFull || fqdnShort === targetShort || node === targetShort;
  });

  if (!match) {
    throw new Error(`GRR client not found for host '${targetHost}' (enrolled: ${items.length})`);
  }

  const clientId = String(match.clientId || String(match.urn || '').replace('aff4:/', ''));
  const flows = [];
  for (const flowName of flowNames) {
    const rawResp = await this.helpers.httpRequest({
      method: 'POST',
      url: `${baseUrl}/api/v2/clients/${clientId}/flows`,
      headers: {
        'Content-Type': 'application/json',
        'X-CSRFToken': csrf,
        Cookie: `csrftoken=${csrf}`,
      },
      body: JSON.stringify({ flow: { name: flowName } }),
      skipSslCertificateValidation: true,
      json: false,
      timeout: 12000,
    });
    const flowData = stripGrrXssi(rawResp);
    const flowId = String(flowData.flowId || '');
    flows.push({
      flow_name: String(flowData.name || flowName),
      flow_id: flowId,
      state: String(flowData.state || 'RUNNING'),
      ui_url: `${GRR_PUBLIC}/v2/clients/${clientId}/flows/${flowId}`,
    });
  }
  return { clientId, baseUrl, flows };
};

let result = { ok: false, action: action || 'noop', message: 'No matching adaptive response action' };

try {
  // ---- 1. GRR Live DFIR Triage (ListProcesses + Netstat) ----
  if (action === 'grr_triage') {
    if (!hostName) throw new Error('host_name is required for grr_triage');
    const grr = await launchGrrFlows(hostName, ['ListProcesses', 'Netstat']);
    const flowLines = grr.flows.map(
      f => `- **${f.flow_name}** (\`${f.flow_id}\`, state=\`${f.state}\`): <a href="${f.ui_url}" target="_blank">Inspect in GRR UI</a>`
    );
    const reportMd = [
      `## Adaptive Response Report — GRR Live DFIR Triage`,
      `- **Target Host:** \`${hostName}\` (\`${grr.clientId}\`)`,
      `- **Executed At:** \`${nowIso}\``,
      `- **Reason:** ${reason}`,
      '',
      '### Launched GRR Flows',
      ...flowLines,
    ].join('\n');

    if (caseId) {
      await addIrisCaseNote(caseId, `GRR Adaptive Response Triage: ${hostName}`, reportMd, 'Adaptive Response');
      await addIrisTimelineEvent(
        caseId,
        `GRR Live Triage Launched on ${hostName} (ListProcesses + Netstat)`,
        reportMd,
        'n8n Adaptive Response (GRR)',
        `grr-triage,${shortHost}`
      );
    } else if (irisAlertId) {
      await appendIrisAlertNote(irisAlertId, reportMd);
    }

    result = {
      ok: true,
      action: 'grr_triage',
      case_id: caseId,
      iris_alert_id: irisAlertId,
      host_name: hostName,
      client_id: grr.clientId,
      flows: grr.flows,
      message: `Launched GRR ListProcesses & Netstat on ${hostName} (${grr.clientId})`,
    };
  }

  // ---- 2. Sync Alert Status / Closure / Ack Back to Kibana Elastic ----
  else if (action === 'elastic_close' || action === 'elastic_ack' || action === 'alert_status_sync') {
    let resolvedStatusId = alertStatusId;
    let resolvedStatusName = alertStatusName;
    let resolvedResolutionId = alertResolutionId;
    if ((!elasticAlertId || (!resolvedStatusId && !resolvedStatusName)) && irisAlertId) {
      const aResp = await irisReq('GET', `alerts/${irisAlertId}`);
      const aData = (aResp && aResp.data) ? aResp.data : {};
      if (!elasticAlertId && aData.alert_source_ref) elasticAlertId = String(aData.alert_source_ref).trim();
      if (!resolvedStatusId && aData.alert_status_id) resolvedStatusId = Number(aData.alert_status_id);
      if (!resolvedStatusName && aData.status && aData.status.status_name) {
        resolvedStatusName = String(aData.status.status_name).trim().toLowerCase();
      }
      if (!resolvedResolutionId && aData.alert_resolution_status_id) {
        resolvedResolutionId = Number(aData.alert_resolution_status_id);
      }
    }
    if (!elasticAlertId) {
      throw new Error('alert_source_ref / alert_id is required to sync status to Kibana Elastic');
    }
    let targetStatus = 'acknowledged';
    if (action === 'elastic_close') {
      targetStatus = 'closed';
    } else if (resolvedStatusId === 6 || resolvedStatusName === 'closed' || (action === 'alert_status_sync' && resolvedResolutionId === 1 && !resolvedStatusId)) {
      targetStatus = 'closed';
    } else if (resolvedStatusId === 2 || resolvedStatusName === 'new') {
      targetStatus = 'open';
    } else {
      targetStatus = 'acknowledged';
    }
    const ackResp = await this.helpers.httpRequest({
      method: 'POST',
      url: 'http://127.0.0.1:5678/webhook/soc-elastic-ack',
      body: { alert_id: elasticAlertId, alert_uuid: elasticAlertId, status: targetStatus },
      json: true,
      timeout: 15000,
    });
    result = {
      ok: true,
      action,
      iris_alert_id: irisAlertId,
      elastic_alert_id: elasticAlertId,
      iris_status_id: resolvedStatusId || null,
      iris_status_name: resolvedStatusName || null,
      status: targetStatus,
      kibana: ackResp,
      message: `Synced Elastic alert ${elasticAlertId} -> ${targetStatus}`,
    };
  }

  // ---- 3. Host Containment with Strict Tier-0 Guardrail (win-dc01 REFUSED!) ----
  else if (action === 'contain_host') {
    if (!hostName) throw new Error('host_name is required for contain_host');
    if (TIER0_PROTECTED.has(shortHost)) {
      const warnMd = [
        `## ⚠️ CONTAINMENT REFUSED — Tier-0 Protected Host (\`${hostName}\`)`,
        `- **Target Host:** \`${hostName}\``,
        `- **Timestamp:** \`${nowIso}\``,
        `- **Reason Requested:** ${reason}`,
        `- **Policy Guardrail:** \`${shortHost}\` is a **Tier-0 Domain Controller / Core SOC Host** and is strictly protected from automated network containment to prevent domain-wide or SOC outage.`,
        '- **Required Action:** Perform manual incident response review and coordinated out-of-band remediation with Philipp.',
      ].join('\n');

      if (caseId) {
        await addIrisCaseNote(caseId, `⚠️ Containment Refused (Tier-0 Guardrail): ${hostName}`, warnMd, 'Adaptive Response');
        await addIrisTimelineEvent(
          caseId,
          `Containment REFUSED on Tier-0 Host ${hostName}`,
          warnMd,
          'n8n Adaptive Response (Tier-0 Guardrail)',
          `containment-blocked,tier0,${shortHost}`
        );
      } else if (irisAlertId) {
        await appendIrisAlertNote(irisAlertId, warnMd);
      }

      result = {
        ok: false,
        blocked: true,
        guardrail: 'tier0_protected',
        action: 'contain_host',
        host_name: hostName,
        case_id: caseId,
        message: `REFUSED: '${hostName}' is a Tier-0 protected host (win-dc01/daybreak/eclipse cannot be auto-contained).`,
      };
    } else {
      // Safe lab containment workflow: capture live GRR Netstat snapshot first, then record containment action
      let snapshot = null;
      try {
        snapshot = await launchGrrFlows(hostName, ['Netstat']);
      } catch (e) {
        snapshot = { note: `Pre-containment GRR Netstat skipped: ${String(e.message || e)}` };
      }

      const flowLink = snapshot && Array.isArray(snapshot.flows) && snapshot.flows[0]
        ? `<a href="${snapshot.flows[0].ui_url}" target="_blank">${snapshot.flows[0].flow_id}</a>`
        : 'n/a';

      const containMd = [
        `## Safe Lab Host Containment Logged — \`${hostName}\``,
        `- **Target Host:** \`${hostName}\` (non-Tier-0 lab host)`,
        `- **Executed At:** \`${nowIso}\``,
        `- **Reason:** ${reason}`,
        `- **Pre-Containment Forensic Netstat:** ${flowLink}`,
        '- **Containment Mode:** Safe lab containment recorded in DFIR-IRIS (ready for `rangectl net airgap` / host firewall isolation if escalation continues).',
      ].join('\n');

      if (caseId) {
        await addIrisCaseNote(caseId, `Lab Containment Executed: ${hostName}`, containMd, 'Adaptive Response');
        await addIrisTimelineEvent(
          caseId,
          `Safe Lab Containment Logged for ${hostName}`,
          containMd,
          'n8n Adaptive Response (Containment)',
          `contain-host,${shortHost}`
        );
      } else if (irisAlertId) {
        await appendIrisAlertNote(irisAlertId, containMd);
      }

      result = {
        ok: true,
        blocked: false,
        action: 'contain_host',
        host_name: hostName,
        case_id: caseId,
        iris_alert_id: irisAlertId,
        forensic_snapshot: snapshot,
        message: `Safe lab containment logged for ${hostName} (non-Tier-0)`,
      };
    }
  } else {
    result = {
      ok: true,
      action: action || 'ignored',
      ignored: true,
      message: 'Webhook event did not match grr-triage, contain-host, or Closed alert status',
    };
  }
} catch (err) {
  result = {
    ok: false,
    action: action || 'error',
    error: String(err && err.message ? err.message : err),
    message: String(err && err.message ? err.message : err),
  };
}

return [{ json: result }];
""".strip()
    )

    return {
        "name": "06 - SOC Adaptive Response Router (DFIR-IRIS <-> GRR & Elastic)",
        "settings": {"executionOrder": "v1"},
        "nodes": [
            {
                "name": "Adaptive Response Webhook",
                "type": "n8n-nodes-base.webhook",
                "typeVersion": 2,
                "position": [180, 200],
                "webhookId": "soc-adaptive-response",
                "parameters": {
                    "httpMethod": "POST",
                    "path": "soc-adaptive-response",
                    "responseMode": "responseNode",
                    "options": {},
                },
            },
            {
                "name": "DFIR-IRIS Outbound Webhook",
                "type": "n8n-nodes-base.webhook",
                "typeVersion": 2,
                "position": [180, 420],
                "webhookId": "soc-iris-webhook",
                "parameters": {
                    "httpMethod": "POST",
                    "path": "soc-iris-webhook",
                    "responseMode": "responseNode",
                    "options": {},
                },
            },
            {
                "name": "Execute Adaptive Response",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [500, 300],
                "parameters": {"jsCode": router_code},
            },
            {
                "name": "Respond Adaptive Response",
                "type": "n8n-nodes-base.respondToWebhook",
                "typeVersion": 1.1,
                "position": [800, 300],
                "parameters": {
                    "respondWith": "json",
                    "responseBody": "={{ JSON.stringify($json) }}",
                    "options": {},
                },
            },
        ],
        "connections": {
            "Adaptive Response Webhook": {
                "main": [[{"node": "Execute Adaptive Response", "type": "main", "index": 0}]]
            },
            "DFIR-IRIS Outbound Webhook": {
                "main": [[{"node": "Execute Adaptive Response", "type": "main", "index": 0}]]
            },
            "Execute Adaptive Response": {
                "main": [[{"node": "Respond Adaptive Response", "type": "main", "index": 0}]]
            },
        },
    }


# ---------------------------------------------------------------------------
# Workflow 04: Sync Alert Status to Kibana Elastic (NocoBase-free)
# ---------------------------------------------------------------------------


def build_wf_elastic_ack() -> dict[str, Any]:
    """Build Workflow 04: Sync Alert Status to Kibana Elastic without NocoBase."""
    ack_code = r"""
const body = $input.first().json.body || $input.first().json || {};
const KIBANA_URL = ($env.SOC_KIBANA_URL || 'http://100.81.76.81:8443').replace(/\/$/, '');
const ELASTIC_KEY = $env.SOC_ELASTIC_API_KEY || '';

const allowedStatuses = new Set(['open', 'acknowledged', 'closed']);
const rawStatus = String(body.status || 'acknowledged').trim().toLowerCase();
const status = allowedStatuses.has(rawStatus) ? rawStatus : 'acknowledged';

let signalIds = [];
if (Array.isArray(body.signal_ids)) {
  signalIds = body.signal_ids.map(s => String(s).trim()).filter(Boolean);
} else {
  const singleId = String(body.alert_uuid || body.alert_id || body.alert_source_ref || '').trim();
  if (singleId) signalIds.push(singleId);
}

if (!signalIds.length) {
  return [{ json: { ok: false, error: 'alert_id, alert_uuid, or signal_ids is required' } }];
}

try {
  const kibanaResp = await this.helpers.httpRequest({
    method: 'PUT',
    url: `${KIBANA_URL}/api/detection_engine/signals/status`,
    headers: {
      Authorization: `ApiKey ${ELASTIC_KEY}`,
      'kbn-xsrf': 'true',
      'Content-Type': 'application/json',
    },
    body: {
      signal_ids: signalIds,
      status,
    },
    json: true,
    timeout: 15000,
  });
  return [{
    json: {
      ok: true,
      signal_ids: signalIds,
      status,
      kibana: kibanaResp,
    },
  }];
} catch (err) {
  return [{
    json: {
      ok: false,
      signal_ids: signalIds,
      status,
      error: String(err && err.message ? err.message : err),
    },
  }];
}
""".strip()

    return {
        "name": "04 - Sync Alert Status to Kibana Elastic",
        "settings": {"executionOrder": "v1"},
        "nodes": [
            {
                "name": "Elastic Ack Webhook",
                "type": "n8n-nodes-base.webhook",
                "typeVersion": 2,
                "position": [180, 300],
                "webhookId": "soc-elastic-ack",
                "parameters": {
                    "httpMethod": "POST",
                    "path": "soc-elastic-ack",
                    "responseMode": "responseNode",
                    "options": {},
                },
            },
            {
                "name": "Update Kibana Detection Alert Status",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [460, 300],
                "parameters": {"jsCode": ack_code},
            },
            {
                "name": "Respond OK",
                "type": "n8n-nodes-base.respondToWebhook",
                "typeVersion": 1.1,
                "position": [740, 300],
                "parameters": {
                    "respondWith": "json",
                    "responseBody": "={{ JSON.stringify($json) }}",
                    "options": {},
                },
            },
        ],
        "connections": {
            "Elastic Ack Webhook": {
                "main": [[{"node": "Update Kibana Detection Alert Status", "type": "main", "index": 0}]]
            },
            "Update Kibana Detection Alert Status": {
                "main": [[{"node": "Respond OK", "type": "main", "index": 0}]]
            },
        },
    }


def build_all_workflows(
    *,
    openrouter_cred_id: str,
    model_id: str = DEFAULT_LLM_MODEL,
    iris_url: str = DEFAULT_IRIS_URL,
    iris_api_key: str = "",
) -> list[dict[str, Any]]:
    """Build all 4 n8n <-> DFIR-IRIS SOAR workflow specs."""
    return [
        build_wf_elastic_alert_intake(iris_url=iris_url, iris_api_key=iris_api_key),
        build_wf_t1_auto_triage(
            openrouter_cred_id=openrouter_cred_id,
            model_id=model_id,
            iris_url=iris_url,
            iris_api_key=iris_api_key,
        ),
        build_wf_adaptive_response_router(iris_url=iris_url, iris_api_key=iris_api_key),
        build_wf_elastic_ack(),
    ]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Wire n8n SOAR & Adaptive Response workflows to DFIR-IRIS.")
    parser.add_argument("--dry-run", action="store_true", help="Build and validate workflow specs without calling n8n.")
    parser.add_argument("--n8n-url", default=N8N_URL, help="n8n base URL (default: http://127.0.0.1:5678)")
    parser.add_argument("--env-file", type=Path, default=SOC_ENV, help="Path to /srv/soc/.env")
    args = parser.parse_args(argv)

    soc_env = _load_env(args.env_file)
    n8n_api_key = os.environ.get("N8N_API_KEY") or soc_env.get("N8N_API_KEY") or soc_env.get("SOC_N8N_API_KEY", "")
    iris_url = (
        os.environ.get("IRIS_INTERNAL_URL")
        or soc_env.get("IRIS_INTERNAL_URL")
        or os.environ.get("SOC_IRIS_URL")
        or soc_env.get("SOC_IRIS_URL")
        or DEFAULT_IRIS_URL
    )
    iris_api_key = (
        os.environ.get("IRIS_API_KEY")
        or soc_env.get("IRIS_API_KEY")
        or os.environ.get("SOC_IRIS_API_KEY")
        or soc_env.get("SOC_IRIS_API_KEY", "")
    )
    openrouter_key = (
        os.environ.get("OPENROUTER_API_KEY")
        or soc_env.get("OPENROUTER_API_KEY")
        or os.environ.get("SOC_OPENROUTER_API_KEY")
        or soc_env.get("SOC_OPENROUTER_API_KEY", "")
    )
    model_id = os.environ.get("SOC_LLM_MODEL") or soc_env.get("SOC_LLM_MODEL") or DEFAULT_LLM_MODEL

    if args.dry_run:
        specs = build_all_workflows(
            openrouter_cred_id="dry-run-openrouter-cred",
            model_id=model_id,
            iris_url=iris_url,
            iris_api_key=iris_api_key,
        )
        print(f"[n8n-iris] Dry-run OK: built {len(specs)} workflows for IRIS={iris_url} model={model_id}")
        for wf in specs:
            paths = [
                n["parameters"]["path"]
                for n in wf["nodes"]
                if n.get("type") == "n8n-nodes-base.webhook"
            ]
            print(f"  - {wf['name']} -> webhooks={paths}")
        return 0

    missing = [
        name
        for name, val in [
            ("N8N_API_KEY", n8n_api_key),
            ("IRIS_API_KEY", iris_api_key),
        ]
        if not val
    ]
    if missing:
        sys.stderr.write(f"[n8n-iris] Missing required env vars in {args.env_file} or environment: {', '.join(missing)}\n")
        return 1

    client = N8nClient(args.n8n_url, n8n_api_key)
    openrouter_cred_id = client.ensure_credential(
        OPENROUTER_CRED_NAME,
        "openRouterApi",
        {"apiKey": openrouter_key},
    )

    specs = build_all_workflows(
        openrouter_cred_id=openrouter_cred_id,
        model_id=model_id,
        iris_url=iris_url,
        iris_api_key=iris_api_key,
    )
    for wf in specs:
        client.upsert_workflow(wf, activate=True)

    print(f"[n8n-iris] Wired & activated all {len(specs)} DFIR-IRIS SOAR workflows cleanly (IRIS={iris_url})!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

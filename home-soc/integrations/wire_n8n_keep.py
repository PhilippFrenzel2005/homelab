"""Idempotent n8n <-> Keep Alert Management & Adaptive Response bootstrap.

Wires Philipp's Homelab SOC end-to-end with Keep (`http://soc-keep-backend:8080`,
`https://keep.frenzel.lol`), n8n SOAR, Elastic Security / Kibana, the full
9-endpoint SOC MCP Agent, and clickable drilldown pivots (Kibana, Arkime, GRR).

Design Principle:
  Keep is strictly a clean display of alerts with clickable drilldowns (Kibana
  Alert, Kibana Discover, Arkime PCAP, GRR client search). GRR flows are NEVER
  auto-executed from Keep or intake workflows; all adaptive responses run via
  n8n (`/webhook/soc-keep-action`) triggered by native Keep YAML workflows.

n8n Workflows managed:
  1. 01 - Elastic Security Alert Intake -> Keep        (/webhook/soc-elastic-alert)
  2. 06 - Keep Adaptive Response Router (n8n)          (/webhook/soc-keep-action)
  3. 02 - Daily YARA & IOC Threat Hunt -> Keep         (/webhook/soc-yara-hunt)
  4. 04 - Sync Alert Status to Kibana Elastic          (/webhook/soc-elastic-ack)
  5. 05 - SOC AI Agent (MCP: Full SOC Suite)           (Chat trigger + 9 SOC MCP endpoints)
  6. 07 - AI Incident Correlator -> Keep               (/webhook/soc-ai-correlate)
  7. 08 - AI Incident Investigator -> Keep             (/webhook/soc-ai-investigate)

Native Keep Workflows registered via Keep API:
  1. n8n-sync-status-to-elastic   (alert only_on_change=[status] + manual)
  2. n8n-elastic-host-context     (manual)
  3. n8n-contain-host             (manual)
  4. n8n-ai-correlate-incident    (manual)
  5. n8n-ai-investigate-incident  (incident events=[created] + manual)
  6. n8n-sync-incident-resolved   (incident events=[updated] if status=='resolved' + manual)
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

SOC_ENV = Path("/srv/soc/.env")
N8N_LOCAL_URL = "http://127.0.0.1:5678"
N8N_INTERNAL_URL = "http://soc-n8n:5678"
KEEP_LOCAL_URL = "http://127.0.0.1:8470"
KEEP_INTERNAL_URL = "http://soc-keep-backend:8080"
KEEP_PUBLIC_URL = "https://keep.frenzel.lol"
KEEP_API_KEY = "keep-noauth"
KEEP_WEBHOOK_PROVIDER_ID = "n8n_soar"

DEFAULT_LLM_MODEL = "deepseek/deepseek-v4.1-flash"
DEFAULT_KIBANA_PUBLIC_URL = "https://elastic.frenzel.lol"
DEFAULT_ARKIME_PUBLIC_URL = "https://pcap.frenzel.lol"
DEFAULT_GRR_PUBLIC_URL = "https://grr.frenzel.lol"
DEFAULT_ALERT_INDEX = ".internal.alerts-security.alerts-default-000001"
OPENROUTER_CRED_NAME = "OpenRouter DeepSeek V4.1 Flash"
MCP_BEARER_CRED_NAME = "Homelab MCP Gateway Bearer"
MCP_GATEWAY_BASE_URL = "http://192.168.178.129:8800"

SOC_MCP_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("MCP: Keep Alerts (/keep/mcp)", "/keep/mcp"),
    ("MCP: Elastic SIEM (/elastic/mcp)", "/elastic/mcp"),
    ("MCP: Arkime PCAP (/arkime/mcp)", "/arkime/mcp"),
    ("MCP: BloodHound AD (/bloodhound/mcp)", "/bloodhound/mcp"),
    ("MCP: Homelab SOC (/soc/mcp)", "/soc/mcp"),
    ("MCP: OpenCTI (/opencti/mcp)", "/opencti/mcp"),
    ("MCP: CAPEv2 (/cape/mcp)", "/cape/mcp"),
    ("MCP: Caldera (/caldera/mcp)", "/caldera/mcp"),
    ("MCP: VECTR (/vectr/mcp)", "/vectr/mcp"),
)

CORRELATOR_MCP_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("MCP: Keep Alerts (/keep/mcp)", "/keep/mcp"),
    ("MCP: Elastic SIEM (/elastic/mcp)", "/elastic/mcp"),
)

INVESTIGATOR_MCP_ENDPOINTS: tuple[tuple[str, str], ...] = (
    ("MCP: Keep Alerts (/keep/mcp)", "/keep/mcp"),
    ("MCP: Elastic SIEM (/elastic/mcp)", "/elastic/mcp"),
    ("MCP: Arkime PCAP (/arkime/mcp)", "/arkime/mcp"),
    ("MCP: BloodHound AD (/bloodhound/mcp)", "/bloodhound/mcp"),
    ("MCP: OpenCTI (/opencti/mcp)", "/opencti/mcp"),
    ("MCP: Homelab SOC (/soc/mcp)", "/soc/mcp"),
)

LEGACY_N8N_WORKFLOW_NAMES: tuple[str, ...] = (
    "07 - Tier-1 AI Triage & Enrich -> Keep",
)

LEGACY_KEEP_WORKFLOW_NAMES: tuple[str, ...] = (
    "n8n-ai-triage-enrich",
)

WORKFLOW_NAME_ALIASES: dict[str, tuple[str, ...]] = {
    "05 - SOC AI Agent (MCP: Full SOC Suite)": (
        "05 - SOC AI Agent (MCP: DiodeMCP + Keep)",
    ),
}

# Exact Keep AlertSeverity enum (verified from live Keep /openapi.json):
#   critical | high | warning | info | low
KEEP_SEVERITY_MAP: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "medium": "warning",
    "warning": "warning",
    "warn": "warning",
    "low": "low",
    "informational": "info",
    "info": "info",
    "unspecified": "info",
}

# Keep AlertStatus -> Kibana Elastic Detection Engine signal status
KEEP_TO_ELASTIC_STATUS_MAP: dict[str, str] = {
    "resolved": "closed",
    "suppressed": "closed",
    "dismissed": "closed",
    "closed": "closed",
    "acknowledged": "acknowledged",
    "maintenance": "acknowledged",
    "firing": "open",
    "open": "open",
    "pending": "open",
}

# Tier-0 hosts that must NEVER be contained by SOAR playbooks.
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


def normalize_short_host(host_name: str | None) -> str:
    """Return normalized lowercase short hostname without FQDN suffix."""
    return (host_name or "").strip().lower().split(".", 1)[0]


def is_tier0_protected_host(host_name: str | None) -> bool:
    """Return True if host is a Tier-0 Domain Controller or core SOC host."""
    return normalize_short_host(host_name) in TIER0_PROTECTED_HOSTS


def map_severity_to_keep(severity: str | None) -> str:
    """Map an Elastic Security severity string to Keep's exact AlertSeverity enum."""
    key = (severity or "medium").strip().lower()
    return KEEP_SEVERITY_MAP.get(key, "warning")


def map_keep_status_to_elastic(status: str | None) -> str:
    """Map a Keep alert status to Kibana Detection Engine alert status."""
    key = (status or "open").strip().lower()
    return KEEP_TO_ELASTIC_STATUS_MAP.get(key, "acknowledged")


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


def _extract_user(alert: dict[str, Any]) -> str:
    for key in ("user", "user_name", "username"):
        val = alert.get(key)
        if isinstance(val, dict):
            name = str(val.get("name") or "").strip()
            if name:
                return name
        elif val:
            return str(val).strip()
    raw = alert.get("raw_alert")
    if isinstance(raw, dict):
        nested = raw.get("user")
        if isinstance(nested, dict) and nested.get("name"):
            return str(nested["name"]).strip()
        if raw.get("user.name"):
            return str(raw["user.name"]).strip()
    return ""


def _to_str_list(val: Any) -> list[str]:
    if isinstance(val, list):
        return [str(v).strip() for v in val if str(v).strip()]
    if isinstance(val, str):
        return [v.strip() for v in val.split(",") if v.strip()]
    return []


def _encode_parens(url: str) -> str:
    """Percent-encode '(' and ')' so Markdown renderers never truncate Kibana RISON URLs."""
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
    escaped = value.replace("'", "!'")
    return urllib.parse.quote(escaped, safe="")


def compute_alert_fingerprint(alert: dict[str, Any]) -> str:
    """Compute a deterministic Keep alert fingerprint from an Elastic alert."""
    explicit = str(alert.get("fingerprint") or "").strip()
    if explicit:
        return explicit
    alert_id = str(alert.get("alert_id") or alert.get("elastic_alert_id") or "").strip()
    if alert_id and alert_id != "unknown-alert":
        return f"elastic-{alert_id}"
    rule = str(alert.get("rule_name") or alert.get("name") or "elastic-alert").strip().lower()
    host = normalize_short_host(str(alert.get("host_name") or alert.get("host") or "unknown-host"))
    src = _extract_ip(alert, "source_ip", "source")
    dst = _extract_ip(alert, "dest_ip", "destination")
    digest = hashlib.sha256(f"{rule}|{host}|{src}|{dst}".encode()).hexdigest()[:16]
    return f"elastic-{digest}"


def build_pivot_links(
    alert: dict[str, Any],
    *,
    kibana_public_url: str = DEFAULT_KIBANA_PUBLIC_URL,
    arkime_public_url: str = DEFAULT_ARKIME_PUBLIC_URL,
    grr_public_url: str = DEFAULT_GRR_PUBLIC_URL,
) -> dict[str, str]:
    """Generate clickable drilldown URLs (Kibana Alert, Kibana Discover, Arkime PCAP, GRR Client).

    Strictly clickable URLs — never invokes GRR or executes remote endpoint flows.
    """
    kibana_base = kibana_public_url.rstrip("/")
    arkime_base = arkime_public_url.rstrip("/")
    grr_base = grr_public_url.rstrip("/")

    alert_id = str(alert.get("alert_id") or alert.get("elastic_alert_id") or "unknown-alert").strip()
    alert_index = str(alert.get("alert_index") or DEFAULT_ALERT_INDEX).strip()
    host_name = str(alert.get("host_name") or alert.get("host") or "unknown-host").strip() or "unknown-host"
    src_ip = _extract_ip(alert, "source_ip", "source")
    dst_ip = _extract_ip(alert, "dest_ip", "destination")

    raw_alert = alert.get("raw_alert") if isinstance(alert.get("raw_alert"), dict) else {}
    kibana_alert = _encode_parens(
        str(
            alert.get("kibana_url")
            or alert.get("kibana_alert")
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
    kibana_discover = _encode_parens(
        f"{kibana_base}/app/discover#/?_g=(time:({time_rison}))"
        f"&_a=(query:(language:kuery,query:'{_rison_quote(host_kql)}'))"
    )

    pivot_ip = src_ip if _is_valid_ip(src_ip) else (dst_ip if _is_valid_ip(dst_ip) else "")
    if pivot_ip:
        arkime_pcap = f"{arkime_base}/sessions?expression=ip=={urllib.parse.quote(pivot_ip, safe='.:')}"
    else:
        arkime_pcap = f"{arkime_base}/sessions"

    if host_name and host_name != "unknown-host":
        grr_client = f"{grr_base}/v2/clients?q={urllib.parse.quote(host_name, safe='')}"
    else:
        grr_client = f"{grr_base}/"

    return {
        "kibana_alert": kibana_alert,
        "kibana_discover": kibana_discover,
        "arkime_pcap": arkime_pcap,
        "grr_client": grr_client,
    }


def render_pivot_links_markdown(links: dict[str, str], alert: dict[str, Any]) -> str:
    """Render concise Markdown drilldown links for Keep alert Notes."""
    host_name = str(alert.get("host_name") or alert.get("host") or "unknown-host").strip() or "unknown-host"
    src_ip = _extract_ip(alert, "source_ip", "source")
    dst_ip = _extract_ip(alert, "dest_ip", "destination")
    ip_label = src_ip or dst_ip or "all sessions"
    return "\n".join(
        [
            "### Investigation Drilldowns",
            f"- **Kibana Alert:** [Open Detection in Elastic]({links['kibana_alert']})",
            f"- **Kibana Discover (±15m):** [Host Timeline (`{host_name}`)]({links['kibana_discover']})",
            f"- **Arkime PCAP:** [Inspect Sessions (`{ip_label}`)]({links['arkime_pcap']})",
            f"- **GRR Endpoint:** [Open GRR Client Search (`{host_name}`)]({links['grr_client']})",
        ]
    )


def build_keep_alert_payload(alert: dict[str, Any]) -> dict[str, Any]:
    """Build a clean Keep `POST /alerts/event` JSON payload from an Elastic Security alert."""
    alert_id = str(alert.get("alert_id") or alert.get("elastic_alert_id") or "unknown-alert").strip()
    rule_name = str(alert.get("rule_name") or alert.get("name") or "Elastic Security Alert").strip() or "Elastic Security Alert"
    keep_severity = map_severity_to_keep(alert.get("severity"))
    host_name = str(alert.get("host_name") or alert.get("host") or "unknown-host").strip() or "unknown-host"
    short_host = normalize_short_host(host_name) or "homelab-soc"
    src_ip = _extract_ip(alert, "source_ip", "source")
    dst_ip = _extract_ip(alert, "dest_ip", "destination")
    user_name = _extract_user(alert)
    mitre_tactics = _to_str_list(alert.get("mitre_tactics") or alert.get("mitre_tactic"))
    mitre_techniques = _to_str_list(alert.get("mitre_techniques") or alert.get("mitre_technique"))
    detected_at = str(alert.get("detected_at") or alert.get("timestamp") or datetime.now(UTC).isoformat())
    message = str(alert.get("message") or alert.get("description") or "").strip()

    fingerprint = compute_alert_fingerprint(alert)
    links = build_pivot_links(alert)

    summary_bits = [f"Host: {host_name}"]
    if user_name:
        summary_bits.append(f"User: {user_name}")
    if src_ip or dst_ip:
        summary_bits.append(f"Net: {src_ip or 'n/a'} -> {dst_ip or 'n/a'}")
    if mitre_techniques:
        summary_bits.append(f"MITRE: {', '.join(mitre_techniques)}")
    concise_desc = " | ".join(summary_bits)
    if message:
        concise_desc = f"{concise_desc} — {message[:400]}"

    raw_alert = alert.get("raw_alert") if isinstance(alert.get("raw_alert"), dict) else {}
    domain = str(
        alert.get("domain")
        or (raw_alert.get("dns", {}).get("question", {}).get("name") if isinstance(raw_alert.get("dns"), dict) else "")
        or raw_alert.get("dns.question.name")
        or ""
    ).strip()
    ioc_url = str(
        alert.get("ioc_url")
        or (raw_alert.get("url", {}).get("original") if isinstance(raw_alert.get("url"), dict) else "")
        or raw_alert.get("url.original")
        or ""
    ).strip()
    file_hash = str(
        alert.get("file_hash")
        or (raw_alert.get("file", {}).get("hash", {}).get("sha256") if isinstance(raw_alert.get("file"), dict) else "")
        or raw_alert.get("file.hash.sha256")
        or ""
    ).strip()

    return {
        "id": alert_id,
        "name": str(alert.get("summary") or rule_name)[:240],
        "severity": keep_severity,
        "status": "firing",
        "source": ["elastic"],
        "fingerprint": fingerprint,
        "url": links["kibana_alert"],
        "service": short_host,
        "environment": "homelab-soc",
        "lastReceived": detected_at,
        "description": concise_desc,
        "host": host_name,
        "source_ip": src_ip,
        "dest_ip": dst_ip,
        "user": user_name,
        "domain": domain,
        "ioc_url": ioc_url,
        "file_hash": file_hash,
        "mitre_tactic": ", ".join(mitre_tactics),
        "mitre_technique": ", ".join(mitre_techniques),
        "elastic_alert_id": alert_id,
        "kibana_alert": links["kibana_alert"],
        "kibana_discover": links["kibana_discover"],
        "arkime_pcap": links["arkime_pcap"],
        "grr_client": links["grr_client"],
    }


# ---------------------------------------------------------------------------
# n8n & Keep REST API Clients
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

    def get_existing_credential_id(self, name: str) -> str | None:
        return self._existing_creds_by_name.get(name)

    def ensure_credential(self, name: str, cred_type: str, data: dict[str, Any]) -> str:
        existing_id = self._existing_creds_by_name.get(name)
        if existing_id:
            print(f"[n8n] Reusing existing credential '{name}' (id={existing_id})")
            return existing_id
        if not any(data.values()):
            raise RuntimeError(
                f"Credential '{name}' not found in existing n8n workflows and no secret provided to create it"
            )
        res = self.request("POST", "credentials", {"name": name, "type": cred_type, "data": data})
        cid = str(res.get("id", ""))
        self._existing_creds_by_name[name] = cid
        print(f"[n8n] Created credential '{name}' ({cred_type}, id={cid})")
        return cid

    def _deactivate_conflicting_webhooks(self, spec: dict[str, Any], target_wf_id: str | None) -> None:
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
                        f"[n8n] Deactivated conflicting workflow '{wf.get('name')}' "
                        f"(id={wf_id}, paths={sorted(wf_paths & target_paths)})"
                    )
                except RuntimeError as exc:
                    print(f"[n8n] Note deactivating '{wf.get('name')}': {exc}")

    def deactivate_legacy_iris_workflows(self) -> list[str]:
        """Deactivate any active legacy DFIR-IRIS workflows so zero stale triggers stay online."""
        deactivated: list[str] = []
        existing = self.request("GET", "workflows?limit=100").get("data", [])
        for wf in existing:
            name = str(wf.get("name") or "")
            wf_id = str(wf.get("id") or "")
            if wf.get("active") and "dfir-iris" in name.lower():
                try:
                    self.request("POST", f"workflows/{wf_id}/deactivate", {})
                    deactivated.append(name)
                    print(f"[n8n] Deactivated legacy IRIS workflow '{name}' (id={wf_id})")
                except RuntimeError as exc:
                    print(f"[n8n] Note deactivating legacy IRIS workflow '{name}': {exc}")
        return deactivated

    def delete_legacy_workflows(self, names: tuple[str, ...] = LEGACY_N8N_WORKFLOW_NAMES) -> list[str]:
        """Deactivate and delete retired n8n workflows by exact name."""
        target_names = set(names)
        if not target_names:
            return []
        deleted: list[str] = []
        existing = self.request("GET", "workflows?limit=100").get("data", [])
        for wf in existing:
            name = str(wf.get("name") or "")
            wf_id = str(wf.get("id") or "")
            if name not in target_names or not wf_id:
                continue
            if wf.get("active"):
                try:
                    self.request("POST", f"workflows/{wf_id}/deactivate", {})
                except RuntimeError as exc:
                    print(f"[n8n] Note deactivating legacy workflow '{name}': {exc}")
            for attempt in range(5):
                try:
                    self.request("DELETE", f"workflows/{wf_id}")
                    deleted.append(name)
                    print(f"[n8n] Deleted legacy workflow '{name}' (id={wf_id})")
                    break
                except RuntimeError as exc:
                    if "HTTP 409" in str(exc) and attempt < 4:
                        time.sleep(0.5)
                        continue
                    print(f"[n8n] Note deleting legacy workflow '{name}': {exc}")
                    break
        return deleted

    def upsert_workflow(
        self,
        spec: dict[str, Any],
        *,
        activate: bool,
        alias_names: tuple[str, ...] = (),
    ) -> str:
        existing = self.request("GET", "workflows?limit=100").get("data", [])
        match = next((w for w in existing if w.get("name") == spec["name"]), None)
        if not match and alias_names:
            alias_set = set(alias_names)
            match = next((w for w in existing if w.get("name") in alias_set), None)
        if match:
            wf_id = str(match["id"])
            old_name = str(match.get("name") or "")
            self.request("PUT", f"workflows/{wf_id}", spec)
            if old_name and old_name != spec["name"]:
                print(f"[n8n] Updated & renamed workflow '{old_name}' -> '{spec['name']}' (id={wf_id})")
            else:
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


class KeepClient:
    """Minimal, dependency-free Keep REST API client (always sends X-API-KEY)."""

    def __init__(self, base_url: str, api_key: str = KEEP_API_KEY) -> None:
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key or KEEP_API_KEY

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | str | None = None,
        *,
        content_type: str = "application/json",
    ) -> Any:
        url = f"{self.base_url}/{path.lstrip('/')}"
        headers = {
            "X-API-KEY": self.api_key,
            "Accept": "application/json",
        }
        data: bytes | None = None
        if body is not None:
            headers["Content-Type"] = content_type
            if isinstance(body, str):
                data = body.encode("utf-8")
            else:
                data = json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"Keep HTTP {exc.code} {method} {path}: {err_body[:400]}") from exc

    def ensure_webhook_provider(
        self,
        *,
        provider_name: str = KEEP_WEBHOOK_PROVIDER_ID,
        webhook_url: str = f"{N8N_INTERNAL_URL}/webhook/soc-keep-action",
    ) -> dict[str, Any]:
        """Idempotently install/update the `n8n_soar` Webhook provider in Keep."""
        providers_resp = self.request("GET", "/providers")
        installed = providers_resp.get("installed_providers", []) if isinstance(providers_resp, dict) else []
        existing = next(
            (
                p
                for p in installed
                if p.get("type") == "webhook"
                and (
                    p.get("id") == provider_name
                    or (p.get("details") or {}).get("name") == provider_name
                )
            ),
            None,
        )
        if existing:
            cur_url = ((existing.get("details") or {}).get("authentication") or {}).get("url")
            if cur_url == webhook_url:
                print(f"[keep] Reusing installed webhook provider '{provider_name}' (id={existing.get('id')})")
                return existing
            pid = existing["id"]
            updated = self.request(
                "PUT",
                f"/providers/{pid}",
                {"url": webhook_url, "method": "POST", "verify": False},
            )
            print(f"[keep] Updated webhook provider '{provider_name}' (id={pid}) -> {webhook_url}")
            return updated

        res = self.request(
            "POST",
            "/providers/install",
            {
                "provider_id": provider_name,
                "provider_name": provider_name,
                "provider_type": "webhook",
                "url": webhook_url,
                "method": "POST",
                "verify": False,
                "pulling_enabled": False,
            },
        )
        print(f"[keep] Installed webhook provider '{provider_name}' -> {webhook_url}")
        return res

    def delete_legacy_workflows(self, names: tuple[str, ...] = LEGACY_KEEP_WORKFLOW_NAMES) -> list[str]:
        """Delete retired native Keep workflows by exact name."""
        target_names = set(names)
        if not target_names:
            return []
        deleted: list[str] = []
        existing = self.request("GET", "/workflows")
        workflows = existing if isinstance(existing, list) else []
        for wf in workflows:
            name = str(wf.get("name") or "")
            wf_id = str(wf.get("id") or "")
            if name not in target_names or not wf_id:
                continue
            try:
                self.request("DELETE", f"/workflows/{wf_id}")
                deleted.append(name)
                print(f"[keep] Deleted legacy workflow '{name}' (id={wf_id})")
            except RuntimeError as exc:
                print(f"[keep] Note deleting legacy workflow '{name}': {exc}")
        return deleted

    def upsert_workflow(self, name: str, yaml_text: str) -> dict[str, Any]:
        """Idempotently create or update a Keep YAML workflow by name."""
        existing = self.request("GET", "/workflows")
        workflows = existing if isinstance(existing, list) else []
        match = next((w for w in workflows if str(w.get("name") or "") == name), None)
        if match and match.get("id"):
            wf_id = str(match["id"])
            res = self.request("PUT", f"/workflows/{wf_id}", yaml_text, content_type="application/x-yaml")
            print(f"[keep] Updated workflow '{name}' (id={wf_id}, rev={res.get('revision')})")
            return res
        res = self.request("POST", "/workflows/json", yaml_text, content_type="application/x-yaml")
        print(f"[keep] Created workflow '{name}' (id={res.get('workflow_id')}, rev={res.get('revision')})")
        return res

    def ensure_topology(self, spec: dict[str, Any]) -> dict[str, int]:
        """Idempotently seed Keep Topology nodes, directed protocol edges, and application groups."""
        existing_raw = self.request("GET", "/topology")
        existing_services = existing_raw if isinstance(existing_raw, list) else []
        by_service: dict[str, dict[str, Any]] = {
            str(s.get("service") or "").strip().lower(): s
            for s in existing_services
            if isinstance(s, dict) and s.get("service")
        }

        svc_ids: dict[str, int] = {}
        nodes_upserted = 0
        for svc in spec.get("services") or []:
            key = str(svc["service"]).strip().lower()
            cur = by_service.get(key)
            if cur and cur.get("id") is not None:
                sid = int(cur["id"])
                update_body = {**svc, "id": sid}
                self.request("PUT", "/topology/service", update_body)
                svc_ids[key] = sid
            else:
                created = self.request("POST", "/topology/service", svc)
                if isinstance(created, dict) and created.get("id") is not None:
                    svc_ids[key] = int(created["id"])
            nodes_upserted += 1

        # Refresh so we have exact service IDs and existing edges
        refreshed = self.request("GET", "/topology")
        refreshed_list = refreshed if isinstance(refreshed, list) else []
        by_service = {
            str(s.get("service") or "").strip().lower(): s
            for s in refreshed_list
            if isinstance(s, dict) and s.get("service")
        }
        for key, node in by_service.items():
            if node.get("id") is not None:
                svc_ids[key] = int(node["id"])

        edges_created = 0
        for dep in spec.get("dependencies") or []:
            src_key = str(dep["source"]).strip().lower()
            dst_key = str(dep["target"]).strip().lower()
            proto = str(dep.get("protocol") or "network").strip()
            src_id = svc_ids.get(src_key)
            dst_id = svc_ids.get(dst_key)
            if src_id is None or dst_id is None:
                continue
            src_deps = (by_service.get(src_key) or {}).get("dependencies") or []
            already = any(
                (
                    str(d.get("serviceId") or d.get("depends_on_service_id") or "") == str(dst_id)
                    or str(d.get("serviceName") or "").strip().lower() == dst_key
                )
                and str(d.get("protocol") or "").strip().lower() == proto.lower()
                for d in src_deps
                if isinstance(d, dict)
            )
            if not already:
                self.request(
                    "POST",
                    "/topology/dependency",
                    {
                        "service_id": src_id,
                        "depends_on_service_id": dst_id,
                        "protocol": proto,
                    },
                )
                edges_created += 1

        apps_raw = self.request("GET", "/topology/applications")
        existing_apps = apps_raw if isinstance(apps_raw, list) else []
        apps_by_name = {
            str(a.get("name") or "").strip().lower(): a
            for a in existing_apps
            if isinstance(a, dict) and a.get("name")
        }
        apps_upserted = 0
        for app in spec.get("applications") or []:
            app_name = str(app["name"]).strip()
            member_ids = [
                {"id": svc_ids[str(m).strip().lower()]}
                for m in (app.get("services") or [])
                if str(m).strip().lower() in svc_ids
            ]
            payload = {
                "name": app_name,
                "description": str(app.get("description") or ""),
                "repository": str(app.get("repository") or ""),
                "services": member_ids,
            }
            cur_app = apps_by_name.get(app_name.lower())
            if cur_app and cur_app.get("id"):
                self.request("PUT", f"/topology/applications/{cur_app['id']}", payload)
            else:
                self.request("POST", "/topology/applications", payload)
            apps_upserted += 1

        print(
            f"[keep] Synced topology: {nodes_upserted} hosts, "
            f"{edges_created} new edges, {apps_upserted} applications"
        )
        return {
            "services": nodes_upserted,
            "edges_created": edges_created,
            "applications": apps_upserted,
        }


# ---------------------------------------------------------------------------
# Shared Node & JS Helpers
# ---------------------------------------------------------------------------


def _openrouter_lm_node(
    name: str,
    openrouter_cred_id: str,
    model_id: str,
    pos: list[int],
    max_tokens: int = 16384,
) -> dict[str, Any]:
    return {
        "name": name,
        "type": "@n8n/n8n-nodes-langchain.lmChatOpenRouter",
        "typeVersion": 1,
        "position": pos,
        "parameters": {
            "model": model_id,
            "options": {
                "temperature": 0.1,
                "maxTokens": max_tokens,
            },
        },
        "credentials": {
            "openRouterApi": {
                "id": openrouter_cred_id,
                "name": OPENROUTER_CRED_NAME,
            }
        },
    }


def _mcp_tool_node(
    name: str,
    endpoint_url: str,
    mcp_bearer_cred_id: str,
    pos: list[int],
) -> dict[str, Any]:
    return {
        "name": name,
        "type": "@n8n/n8n-nodes-langchain.mcpClientTool",
        "typeVersion": 1.2,
        "position": pos,
        "parameters": {
            "endpointUrl": endpoint_url,
            "serverTransport": "httpStreamable",
            "authentication": "bearerAuth",
        },
        "credentials": {
            "httpBearerAuth": {
                "id": mcp_bearer_cred_id,
                "name": MCP_BEARER_CRED_NAME,
            }
        },
    }


def _js_keep_helpers(keep_url: str, keep_api_key: str) -> str:
    """Return reusable JS helpers for Keep REST API calls inside n8n Code nodes."""
    url_lit = json.dumps(keep_url.rstrip("/"))
    key_lit = json.dumps(keep_api_key or KEEP_API_KEY)
    return (
        f"const KEEP_URL = ($env.KEEP_INTERNAL_URL || {url_lit}).replace(/\\/$/, '');\n"
        f"const KEEP_API_KEY = $env.KEEP_API_KEY || {key_lit};\n"
        r"""
const keepReq = async (method, path, payload) => {
  const opts = {
    method,
    url: `${KEEP_URL}/${String(path).replace(/^\//, '')}`,
    headers: {
      'X-API-KEY': KEEP_API_KEY,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    json: true,
    timeout: 15000,
  };
  if (payload !== undefined) opts.body = payload;
  return await this.helpers.httpRequest(opts);
};

const getKeepAlert = async (fingerprint) => {
  if (!fingerprint) return null;
  try {
    const res = await keepReq('GET', `alerts/${encodeURIComponent(fingerprint)}`);
    if (Array.isArray(res)) return res[0] || null;
    return res && typeof res === 'object' ? res : null;
  } catch (_) {
    try {
      const all = await keepReq('GET', 'alerts');
      if (Array.isArray(all)) {
        return all.find(a => String(a.fingerprint || '') === String(fingerprint)) || null;
      }
    } catch (_) {}
    return null;
  }
};

const enrichKeepAlert = async (fingerprint, enrichments) => {
  const strEnrichments = {};
  for (const [k, v] of Object.entries(enrichments || {})) {
    if (v !== undefined && v !== null) {
      strEnrichments[String(k)] = String(v);
    }
  }
  return await keepReq('POST', 'alerts/enrich', {
    fingerprint: String(fingerprint),
    enrichments: strEnrichments,
  });
};

const appendKeepNote = async (fingerprint, newSectionMd) => {
  let existing = '';
  try {
    const cur = await getKeepAlert(fingerprint);
    existing = String((cur && cur.note) || '').trim();
  } catch (_) {}
  const combined = [existing, String(newSectionMd || '').trim()]
    .filter(Boolean)
    .join('\n\n---\n\n')
    .slice(0, 12000);
  return await keepReq('POST', 'alerts/enrich/note', {
    fingerprint: String(fingerprint),
    note: combined,
  });
};
""".strip()
    )


# ---------------------------------------------------------------------------
# Workflow 01: Elastic Security Alert Intake -> Keep
# ---------------------------------------------------------------------------


def build_wf_elastic_alert_intake(
    keep_url: str = KEEP_INTERNAL_URL,
    keep_api_key: str = KEEP_API_KEY,
    n8n_internal_url: str = N8N_INTERNAL_URL,
) -> dict[str, Any]:
    """Build Workflow 01: Elastic Security Alert Intake -> Keep (with async AI Incident Correlator)."""
    helpers = _js_keep_helpers(keep_url, keep_api_key)
    n8n_url_lit = json.dumps(n8n_internal_url.rstrip("/"))
    intake_code = (
        helpers
        + f"\nconst N8N_INTERNAL_URL = {n8n_url_lit};\n\n"
        + r"""
const body = $input.first().json.body || $input.first().json || {};
const nowIso = new Date().toISOString();

const rawAlert = (body.raw_alert && typeof body.raw_alert === 'object') ? body.raw_alert : {};
const alertId = String(body.alert_id || body.elastic_alert_id || `alert-${Date.now()}-${Math.floor(Math.random() * 1000)}`).trim();
const alertIndex = String(body.alert_index || '.internal.alerts-security.alerts-default-000001').trim();
const ruleName = String(body.rule_name || body.name || 'Elastic Security Alert').trim() || 'Elastic Security Alert';
const rawSeverity = String(body.severity || 'medium').trim().toLowerCase();
const riskScore = Number(body.risk_score ?? (rawSeverity === 'critical' ? 95 : rawSeverity === 'high' ? 75 : rawSeverity === 'low' ? 25 : 50));
const hostName = String(body.host_name || body.host || (rawAlert.host && rawAlert.host.name) || 'unknown-host').trim() || 'unknown-host';
const shortHost = hostName.toLowerCase().split('.')[0] || 'homelab-soc';

const extractFirstIp = (val) => {
  if (Array.isArray(val)) return String(val.find(Boolean) || '').trim();
  return String(val || '').trim();
};
const srcIp = extractFirstIp(body.source_ip || (rawAlert.source && rawAlert.source.ip) || rawAlert['source.ip']);
const dstIp = extractFirstIp(body.dest_ip || (rawAlert.destination && rawAlert.destination.ip) || rawAlert['destination.ip']);
const userName = String(
  (typeof body.user === 'object' && body.user ? body.user.name : body.user) ||
  body.user_name ||
  body.username ||
  (rawAlert.user && rawAlert.user.name) ||
  rawAlert['user.name'] ||
  ''
).trim();
const detectedAt = String(body.detected_at || body.timestamp || nowIso).trim();
const message = String(body.message || body.description || '').trim();

const toList = (v) => Array.isArray(v)
  ? v.map(x => String(x).trim()).filter(Boolean)
  : String(v || '').split(',').map(x => x.trim()).filter(Boolean);
const mitreTechniques = toList(body.mitre_techniques || body.mitre_technique);
const mitreTactics = toList(body.mitre_tactics || body.mitre_tactic);

// Exact Keep AlertSeverity enum: critical | high | warning | info | low
const keepSeverityMap = {
  critical: 'critical',
  high: 'high',
  medium: 'warning',
  warning: 'warning',
  warn: 'warning',
  low: 'low',
  informational: 'info',
  info: 'info',
  unspecified: 'info',
};
const keepSeverity = keepSeverityMap[rawSeverity] || 'warning';

const isValidIp = (ip) => Boolean(ip) && (
  /^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip) || /^[0-9a-fA-F:]+:[0-9a-fA-F:]+$/.test(ip)
);
const encodeParens = (u) => String(u || '').replace(/\(/g, '%28').replace(/\)/g, '%29');
const risonQuote = (s) => encodeParens(encodeURIComponent(String(s).replace(/'/g, "!'")));

const kibanaAlert = encodeParens(String(
  body.kibana_url ||
  body.kibana_alert ||
  body.kibana_alert_url ||
  rawAlert['kibana.alert.url'] ||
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
const kibanaDiscover = encodeParens(
  `https://elastic.frenzel.lol/app/discover#/?_g=(time:(${timeRison}))&_a=(query:(language:kuery,query:'${risonQuote(hostKql)}'))`
);

const pivotIp = isValidIp(srcIp) ? srcIp : (isValidIp(dstIp) ? dstIp : '');
const arkimePcap = pivotIp
  ? `https://pcap.frenzel.lol/sessions?expression=ip==${encodeURIComponent(pivotIp)}`
  : 'https://pcap.frenzel.lol/sessions';

const grrClient = hostName !== 'unknown-host'
  ? `https://grr.frenzel.lol/v2/clients?q=${encodeURIComponent(hostName)}`
  : 'https://grr.frenzel.lol/';

const fingerprint = String(body.fingerprint || `elastic-${alertId}`).trim();

const summaryBits = [`Host: ${hostName}`];
if (userName) summaryBits.push(`User: ${userName}`);
if (srcIp || dstIp) summaryBits.push(`Net: ${srcIp || 'n/a'} -> ${dstIp || 'n/a'}`);
if (mitreTechniques.length) summaryBits.push(`MITRE: ${mitreTechniques.join(', ')}`);
let conciseDesc = summaryBits.join(' | ');
if (message) conciseDesc = `${conciseDesc} — ${message.slice(0, 400)}`;

const domain = String(
  body.domain ||
  (rawAlert.dns && rawAlert.dns.question && rawAlert.dns.question.name) ||
  rawAlert['dns.question.name'] ||
  ''
).trim();
const iocUrl = String(
  body.ioc_url ||
  (rawAlert.url && rawAlert.url.original) ||
  rawAlert['url.original'] ||
  ''
).trim();
const fileHash = String(
  body.file_hash ||
  (rawAlert.file && rawAlert.file.hash && rawAlert.file.hash.sha256) ||
  rawAlert['file.hash.sha256'] ||
  ''
).trim();

const alertName = String(body.summary || ruleName).slice(0, 240);

const keepPayload = {
  id: alertId,
  name: alertName,
  severity: keepSeverity,
  status: 'firing',
  source: ['elastic'],
  fingerprint,
  url: kibanaAlert,
  service: shortHost,
  environment: 'homelab-soc',
  lastReceived: detectedAt,
  description: conciseDesc,
  host: hostName,
  source_ip: srcIp,
  dest_ip: dstIp,
  user: userName,
  domain,
  ioc_url: iocUrl,
  file_hash: fileHash,
  mitre_tactic: mitreTactics.join(', '),
  mitre_technique: mitreTechniques.join(', '),
  elastic_alert_id: alertId,
  kibana_alert: kibanaAlert,
  kibana_discover: kibanaDiscover,
  arkime_pcap: arkimePcap,
  grr_client: grrClient,
};

const keepResp = await keepReq('POST', 'alerts/event', keepPayload);

let aiCorrelateTriggered = false;
if (!body.skip_ai_correlate) {
  try {
    await this.helpers.httpRequest({
      method: 'POST',
      url: `${N8N_INTERNAL_URL}/webhook/soc-ai-correlate`,
      body: {
        fingerprint,
        elastic_alert_id: alertId,
        name: alertName,
        rule_name: ruleName,
        severity: keepSeverity,
        host: hostName,
        source_ip: srcIp,
        dest_ip: dstIp,
        user: userName,
        mitre_tactic: mitreTactics.join(', '),
        mitre_technique: mitreTechniques.join(', '),
        description: conciseDesc,
        detected_at: detectedAt,
      },
      json: true,
      timeout: 5000,
    });
    aiCorrelateTriggered = true;
  } catch (_) {
    aiCorrelateTriggered = false;
  }
}

return [{
  json: {
    ok: true,
    fingerprint,
    elastic_alert_id: alertId,
    name: alertName,
    rule_name: ruleName,
    severity: keepSeverity,
    status: 'firing',
    risk_score: riskScore,
    host: hostName,
    source_ip: srcIp,
    dest_ip: dstIp,
    user: userName,
    mitre_tactic: mitreTactics.join(', '),
    mitre_technique: mitreTechniques.join(', '),
    kibana_alert: kibanaAlert,
    kibana_discover: kibanaDiscover,
    arkime_pcap: arkimePcap,
    grr_client: grrClient,
    description: conciseDesc,
    message: message.slice(0, 2000),
    detected_at: detectedAt,
    ai_correlate_triggered: aiCorrelateTriggered,
    keep_response: keepResp,
  },
}];
""".strip()
    )

    return {
        "name": "01 - Elastic Security Alert Intake -> Keep",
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
                "name": "Push Normalized Alert to Keep",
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
                    "responseBody": "={{ JSON.stringify({ ok: $json.ok, fingerprint: $json.fingerprint, elastic_alert_id: $json.elastic_alert_id, name: $json.name, host: $json.host, severity: $json.severity, status: $json.status }) }}",
                    "options": {},
                },
            },
        ],
        "connections": {
            "Elastic Alert Webhook": {
                "main": [[{"node": "Push Normalized Alert to Keep", "type": "main", "index": 0}]]
            },
            "Push Normalized Alert to Keep": {
                "main": [[{"node": "Respond OK", "type": "main", "index": 0}]]
            },
        },
    }


# ---------------------------------------------------------------------------
# Workflow 06: Keep Adaptive Response Router (n8n)
# ---------------------------------------------------------------------------


def build_wf_keep_adaptive_router(
    keep_url: str = KEEP_INTERNAL_URL,
    keep_api_key: str = KEEP_API_KEY,
    n8n_internal_url: str = N8N_INTERNAL_URL,
) -> dict[str, Any]:
    """Build Workflow 06: Keep Adaptive Response Router (n8n, NO GRR execution)."""
    helpers = _js_keep_helpers(keep_url, keep_api_key)
    n8n_url_lit = json.dumps(n8n_internal_url.rstrip("/"))

    router_code = (
        helpers
        + f"\nconst N8N_INTERNAL_URL = {n8n_url_lit};\n\n"
        + r"""
const item = $input.first().json || {};
const body = (item.body && typeof item.body === 'object') ? item.body : item;
const queryParams = (item.query && typeof item.query === 'object') ? item.query : {};
const nowIso = new Date().toISOString();

const action = String(body.action || queryParams.action || '').trim().toLowerCase().replace(/-/g, '_');
const fingerprint = String(body.fingerprint || '').trim();

const existingAlert = fingerprint ? await getKeepAlert(fingerprint) : null;

const hostName = String(
  body.host ||
  body.host_name ||
  (existingAlert && (existingAlert.host || existingAlert.service)) ||
  'unknown-host'
).trim() || 'unknown-host';
const shortHost = hostName.toLowerCase().split('.')[0];
const alertName = String(body.name || (existingAlert && existingAlert.name) || 'Keep Alert').trim();
const elasticAlertId = String(
  body.elastic_alert_id ||
  body.alert_id ||
  (existingAlert && existingAlert.elastic_alert_id) ||
  (fingerprint.startsWith('elastic-') ? fingerprint.slice('elastic-'.length) : '')
).trim();
const keepStatus = String(body.status || (existingAlert && existingAlert.status) || 'firing').trim().toLowerCase();

const TIER0_PROTECTED = new Set(['win-dc01', 'daybreak', 'eclipse']);

let result = {
  ok: true,
  action: action || 'unknown',
  fingerprint,
  host: hostName,
};

try {
  if (action === 'sync_elastic') {
    const statusMap = {
      resolved: 'closed',
      suppressed: 'closed',
      dismissed: 'closed',
      closed: 'closed',
      acknowledged: 'acknowledged',
      maintenance: 'acknowledged',
      firing: 'open',
      open: 'open',
      pending: 'open',
    };
    const elasticStatus = statusMap[keepStatus] || 'acknowledged';
    let ackResp = null;
    let syncLabel = `skipped:no_elastic_id (${nowIso})`;

    if (elasticAlertId) {
      ackResp = await this.helpers.httpRequest({
        method: 'POST',
        url: `${N8N_INTERNAL_URL}/webhook/soc-elastic-ack`,
        body: {
          alert_id: elasticAlertId,
          alert_uuid: elasticAlertId,
          status: elasticStatus,
        },
        json: true,
        timeout: 12000,
      });
      if (ackResp && ackResp.ok) {
        syncLabel = `synced:${elasticStatus} (${nowIso})`;
      } else {
        const errSnippet = String((ackResp && ackResp.error) || 'unknown').slice(0, 120);
        syncLabel = `elastic_error:${elasticStatus} (${errSnippet})`;
      }
    }

    if (fingerprint) {
      await enrichKeepAlert(fingerprint, {
        elastic_sync_status: syncLabel,
      });
    }

    result = {
      ok: true,
      action: 'sync_elastic',
      fingerprint,
      elastic_alert_id: elasticAlertId,
      keep_status: keepStatus,
      elastic_status: elasticStatus,
      elastic_sync_status: syncLabel,
      elastic_ack: ackResp,
    };
  } else if (action === 'elastic_host_context') {
    const esUrl = ($env.SOC_ELASTIC_URL || 'http://192.168.178.130:9200').replace(/\/$/, '');
    const esApiKey = $env.SOC_ELASTIC_API_KEY || '';

    const hostFilterClauses = [
      { term: { 'host.name': hostName } },
      { prefix: { 'host.name': shortHost } },
      { query_string: { query: `host.name:*${shortHost}*`, lenient: true } },
    ];

    const esResp = await this.helpers.httpRequest({
      method: 'POST',
      url: `${esUrl}/logs-*/_search`,
      headers: {
        Authorization: `ApiKey ${esApiKey}`,
        'Content-Type': 'application/json',
      },
      body: {
        size: 10,
        sort: [{ '@timestamp': { order: 'desc' } }],
        query: {
          bool: {
            filter: [
              { range: { '@timestamp': { gte: 'now-60m' } } },
              { bool: { should: hostFilterClauses, minimum_should_match: 1 } },
            ],
          },
        },
        _source: ['@timestamp', 'host.name', 'event.module', 'event.dataset', 'event.action', 'process.name', 'process.command_line', 'user.name', 'source.ip', 'destination.ip'],
        aggs: {
          top_processes: { terms: { field: 'process.name', size: 6 } },
          top_actions: { terms: { field: 'event.action', size: 6 } },
          top_users: { terms: { field: 'user.name', size: 6 } },
        },
      },
      json: true,
      timeout: 12000,
    });

    const totalHits = Number((esResp && esResp.hits && esResp.hits.total && esResp.hits.total.value) || 0);
    const aggs = (esResp && esResp.aggregations) || {};
    const fmtBuckets = (b) => ((b && b.buckets) || []).map(x => `${x.key} (${x.doc_count})`);
    const topProcs = fmtBuckets(aggs.top_processes);
    const topActions = fmtBuckets(aggs.top_actions);
    const topUsers = fmtBuckets(aggs.top_users);

    const summaryStr = [
      `${totalHits} events on ${hostName} (60m)`,
      topProcs.length ? `procs: ${topProcs.slice(0, 4).join(', ')}` : 'procs: none',
      topActions.length ? `actions: ${topActions.slice(0, 4).join(', ')}` : 'actions: none',
      topUsers.length ? `users: ${topUsers.slice(0, 4).join(', ')}` : 'users: none',
    ].join(' | ');

    const recentLines = ((esResp && esResp.hits && esResp.hits.hits) || []).slice(0, 6).map(h => {
      const s = h._source || {};
      const ts = s['@timestamp'] || '';
      const ds = (s.event && (s.event.dataset || s.event.module)) || 'log';
      const act = (s.event && s.event.action) || '';
      const proc = (s.process && s.process.name) || '';
      const usr = (s.user && s.user.name) || '';
      return `- \`${ts}\` [${ds}] action=\`${act || 'n/a'}\` proc=\`${proc || 'n/a'}\` user=\`${usr || 'n/a'}\``;
    });

    const discoverUrl = `https://elastic.frenzel.lol/app/discover#/?_g=%28time:%28from:now-60m,to:now%29%29&_a=%28query:%28language:kuery,query:'${encodeURIComponent(`host.name:"${hostName}"`)}'%29%29`;

    const contextNoteMd = [
      `## Elastic Host Context (Last 60m) — \`${hostName}\``,
      `- **Total Events (60m):** \`${totalHits}\``,
      `- **Top Processes:** ${topProcs.length ? topProcs.join(', ') : 'none'}`,
      `- **Top Actions:** ${topActions.length ? topActions.join(', ') : 'none'}`,
      `- **Top Users / Logins:** ${topUsers.length ? topUsers.join(', ') : 'none'}`,
      `- **Kibana Discover:** [Open 60m Host Logs](${discoverUrl})`,
      recentLines.length ? '\n### Recent Events\n' + recentLines.join('\n') : '',
    ].filter(Boolean).join('\n');

    if (fingerprint) {
      await enrichKeepAlert(fingerprint, {
        host_events_60m: String(totalHits),
        host_context_summary: summaryStr.slice(0, 1000),
      });
      await appendKeepNote(fingerprint, contextNoteMd);
    }

    result = {
      ok: true,
      action: 'elastic_host_context',
      fingerprint,
      host: hostName,
      host_events_60m: String(totalHits),
      host_context_summary: summaryStr,
    };
  } else if (action === 'contain_host') {
    if (TIER0_PROTECTED.has(shortHost)) {
      const blockedStatus = 'BLOCKED (Tier-0 DC guardrail)';
      const warnMd = [
        `## CONTAINMENT REFUSED — Tier-0 Protected Host (\`${hostName}\`)`,
        `- **Guardrail:** \`tier0_protected\` (\`win-dc01\`, \`daybreak\`, \`eclipse\` cannot be auto-contained)`,
        `- **Status:** \`${blockedStatus}\``,
        `- **Evaluated At:** \`${nowIso}\``,
        '- **Required Action:** Manual out-of-band administrator review required before isolating Domain Controller or SOC infrastructure.',
      ].join('\n');

      if (fingerprint) {
        await enrichKeepAlert(fingerprint, {
          containment_status: blockedStatus,
        });
        await appendKeepNote(fingerprint, warnMd);
      }

      result = {
        ok: true,
        blocked: true,
        guardrail: 'tier0_protected',
        action: 'contain_host',
        fingerprint,
        host: hostName,
        containment_status: blockedStatus,
        message: `REFUSED: '${hostName}' is a Tier-0 protected host (win-dc01/daybreak/eclipse cannot be auto-contained).`,
      };
    } else {
      const containedStatus = `CONTAINED (safe lab record ${nowIso})`;
      const containMd = [
        `## Safe Lab Host Containment Recorded — \`${hostName}\``,
        `- **Target Host:** \`${hostName}\` (non-Tier-0 lab host)`,
        `- **Containment Status:** \`${containedStatus}\``,
        `- **Alert:** ${alertName} (\`${elasticAlertId || fingerprint || 'n/a'}\`)`,
        '- **Containment Mode:** Safe lab containment recorded & tagged via n8n adaptive response (ready for host firewall / `rangectl net airgap` if escalation continues).',
      ].join('\n');

      if (fingerprint) {
        await enrichKeepAlert(fingerprint, {
          containment_status: containedStatus,
        });
        await appendKeepNote(fingerprint, containMd);
      }

      result = {
        ok: true,
        blocked: false,
        action: 'contain_host',
        fingerprint,
        host: hostName,
        containment_status: containedStatus,
        message: `Safe lab containment recorded for ${hostName}`,
      };
    }
  } else if (action === 'ai_correlate') {
    const corrPayload = {
      fingerprint,
      name: alertName,
      host: hostName,
      source_ip: String(body.source_ip || (existingAlert && existingAlert.source_ip) || '').trim(),
      dest_ip: String(body.dest_ip || (existingAlert && existingAlert.dest_ip) || '').trim(),
      user: String(body.user || (existingAlert && existingAlert.user) || '').trim(),
      severity: String(body.severity || (existingAlert && existingAlert.severity) || 'high').trim(),
      mitre_technique: String(body.mitre_technique || (existingAlert && existingAlert.mitre_technique) || '').trim(),
      description: String(body.description || (existingAlert && existingAlert.description) || '').trim(),
      detected_at: String(body.detected_at || (existingAlert && existingAlert.lastReceived) || nowIso).trim(),
    };
    const corrResp = await this.helpers.httpRequest({
      method: 'POST',
      url: `${N8N_INTERNAL_URL}/webhook/soc-ai-correlate`,
      body: corrPayload,
      json: true,
      timeout: 8000,
    });
    result = {
      ok: true,
      action: 'ai_correlate',
      queued: true,
      fingerprint,
      host: hostName,
      correlate_response: corrResp,
    };
  } else if (action === 'ai_investigate') {
    const incidentId = String(body.incident_id || body.id || '').trim();
    const incidentName = String(body.incident_name || body.user_generated_name || body.name || '').trim();
    if (!incidentId) {
      result = {
        ok: false,
        action: 'ai_investigate',
        error: 'incident_id is required for ai_investigate',
      };
    } else {
      const invResp = await this.helpers.httpRequest({
        method: 'POST',
        url: `${N8N_INTERNAL_URL}/webhook/soc-ai-investigate`,
        body: {
          incident_id: incidentId,
          incident_name: incidentName,
          severity: String(body.severity || 'high').trim(),
          status: String(body.status || 'firing').trim(),
          alerts_count: body.alerts_count ?? null,
        },
        json: true,
        timeout: 8000,
      });
      result = {
        ok: true,
        action: 'ai_investigate',
        queued: true,
        incident_id: incidentId,
        incident_name: incidentName,
        investigate_response: invResp,
      };
    }
  } else if (action === 'sync_incident_resolved') {
    const incidentId = String(body.incident_id || body.id || '').trim();
    let incidentStatus = String(body.status || '').trim().toLowerCase().replace(/^incidentstatus\./, '');
    if (!incidentId) {
      result = {
        ok: false,
        action: 'sync_incident_resolved',
        error: 'incident_id is required for sync_incident_resolved',
      };
    } else {
      if (!incidentStatus) {
        try {
          const curInc = await keepReq('GET', `incidents/${encodeURIComponent(incidentId)}`);
          incidentStatus = String((curInc && curInc.status) || '').trim().toLowerCase().replace(/^incidentstatus\./, '');
        } catch (_) {}
      }
      if (incidentStatus !== 'resolved') {
        result = {
          ok: true,
          skipped: true,
          action: 'sync_incident_resolved',
          incident_id: incidentId,
          status: incidentStatus || 'unknown',
          reason: 'Incident status is not resolved',
        };
      } else {
        const linkedRaw = await keepReq('GET', `incidents/${encodeURIComponent(incidentId)}/alerts?limit=100&offset=0`);
        const linkedAlerts = Array.isArray(linkedRaw && linkedRaw.items)
          ? linkedRaw.items
          : (Array.isArray(linkedRaw) ? linkedRaw : []);
        const resolvedKeepFps = [];
        const elasticAlertsToClose = [];
        const elasticIds = [];
        for (const al of linkedAlerts) {
          if (!al || typeof al !== 'object') continue;
          const fp = String(al.fingerprint || al.id || '').trim();
          const curSt = String(al.status || '').trim().toLowerCase();
          if (fp && curSt !== 'resolved') {
            await enrichKeepAlert(fp, { status: 'resolved' });
            resolvedKeepFps.push(fp);
          }
          const syncSt = String(al.elastic_sync_status || '').trim().toLowerCase();
          const eid = String(
            al.elastic_alert_id ||
            (fp.startsWith('elastic-') ? fp.slice('elastic-'.length) : '')
          ).trim();
          if (eid && !syncSt.startsWith('synced:closed') && !elasticIds.includes(eid)) {
            elasticIds.push(eid);
            if (fp) elasticAlertsToClose.push(fp);
          }
        }
        let kibanaClosed = false;
        let kibanaResp = null;
        if (elasticIds.length > 0) {
          try {
            kibanaResp = await this.helpers.httpRequest({
              method: 'POST',
              url: `${N8N_INTERNAL_URL}/webhook/soc-elastic-ack`,
              body: { signal_ids: elasticIds, status: 'closed' },
              json: true,
              timeout: 12000,
            });
            kibanaClosed = Boolean(kibanaResp && kibanaResp.ok);
          } catch (err) {
            kibanaResp = { ok: false, error: String(err && err.message ? err.message : err) };
          }
          const syncLabel = kibanaClosed
            ? `synced:closed (${nowIso})`
            : `synced:closed_attempted (${nowIso})`;
          for (const fp of elasticAlertsToClose) {
            try {
              await enrichKeepAlert(fp, { elastic_sync_status: syncLabel });
            } catch (_) {}
          }
        }
        if (resolvedKeepFps.length > 0 || elasticIds.length > 0) {
          const msgHtml = `<p><strong>Incident resolved:</strong> synced closure for <code>${linkedAlerts.length}</code> linked alert(s) (<code>${resolvedKeepFps.length}</code> newly marked resolved in Keep, <code>${elasticIds.length}</code> closed in Kibana Elastic: <code>${kibanaClosed ? 'closed' : 'attempted'}</code>).</p>`;
          try {
            await this.helpers.httpRequest({
              method: 'POST',
              url: `${KEEP_URL}/incidents/${encodeURIComponent(incidentId)}/comment`,
              headers: {
                Authorization: `Bearer ${JSON.stringify({ tenant_id: 'keep', user_id: 'SOC Automation' })}`,
                'Content-Type': 'application/json',
                Accept: 'application/json',
              },
              body: { status: 'resolved', comment: msgHtml },
              json: true,
              timeout: 10000,
            });
          } catch (_) {}
        }
        result = {
          ok: true,
          action: 'sync_incident_resolved',
          incident_id: incidentId,
          resolved_keep_alerts: resolvedKeepFps.length,
          closed_elastic_ids: elasticIds,
          kibana_closed: kibanaClosed,
          kibana_response: kibanaResp,
        };
      }
    }
  } else {
    result = {
      ok: false,
      action: action || 'missing',
      error: `Unsupported action '${action}'. Supported: sync_elastic, elastic_host_context, contain_host, ai_correlate, ai_investigate, sync_incident_resolved`,
    };
  }
} catch (err) {
  result = {
    ok: false,
    action: action || 'error',
    fingerprint,
    host: hostName,
    error: String(err && err.message ? err.message : err),
  };
}

return [{ json: result }];
""".strip()
    )

    return {
        "name": "06 - Keep Adaptive Response Router (n8n)",
        "settings": {"executionOrder": "v1"},
        "nodes": [
            {
                "name": "Keep Action Webhook",
                "type": "n8n-nodes-base.webhook",
                "typeVersion": 2,
                "position": [180, 300],
                "webhookId": "soc-keep-action",
                "parameters": {
                    "httpMethod": "POST",
                    "path": "soc-keep-action",
                    "responseMode": "responseNode",
                    "options": {},
                },
            },
            {
                "name": "Execute Keep Adaptive Response",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [460, 300],
                "parameters": {"jsCode": router_code},
            },
            {
                "name": "Respond Adaptive Response",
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
            "Keep Action Webhook": {
                "main": [[{"node": "Execute Keep Adaptive Response", "type": "main", "index": 0}]]
            },
            "Execute Keep Adaptive Response": {
                "main": [[{"node": "Respond Adaptive Response", "type": "main", "index": 0}]]
            },
        },
    }


# ---------------------------------------------------------------------------
# Workflow 02: Daily YARA & IOC Threat Hunt -> Keep
# ---------------------------------------------------------------------------


def build_wf_yara_hunt(
    keep_url: str = KEEP_INTERNAL_URL,
    keep_api_key: str = KEEP_API_KEY,
    n8n_internal_url: str = N8N_INTERNAL_URL,
) -> dict[str, Any]:
    """Build Workflow 02: Daily YARA & IOC Threat Hunt -> Keep."""
    helpers = _js_keep_helpers(keep_url, keep_api_key)
    n8n_url_lit = json.dumps(n8n_internal_url.rstrip("/"))
    hunt_code = (
        helpers
        + f"\nconst N8N_INTERNAL_URL = {n8n_url_lit};\n\n"
        + r"""
const body = $input.first().json.body || $input.first().json || {};
const yaraHits = Array.isArray(body.yara_hits) ? body.yara_hits : [];
const iocHits = Array.isArray(body.ioc_hits) ? body.ioc_hits : [];
const allHits = [...yaraHits, ...iocHits];
const hitsCount = Number(body.hits_count ?? allHits.length);

if (hitsCount <= 0) {
  return [{
    json: {
      ok: true,
      skipped: true,
      hits_count: 0,
      message: 'Daily YARA & IOC Hunt clean (0 hits) — no Keep alert created.',
    },
  }];
}

const ts = String(body.timestamp || new Date().toISOString());
const rawSev = String(body.severity || 'high').trim().toLowerCase();
const keepSeverityMap = {
  critical: 'critical',
  high: 'high',
  medium: 'warning',
  warning: 'warning',
  low: 'low',
  informational: 'info',
  info: 'info',
};
const severity = keepSeverityMap[rawSev] || 'high';
const primaryHost = String((allHits[0] && allHits[0].host) || 'daybreak').trim();
const summary = String(body.summary || `[YARA/IOC Hunt] ${hitsCount} hit(s) detected on ${primaryHost}`).slice(0, 240);
const description = String(body.description || `${hitsCount} YARA/IOC threat hunt hit(s) detected.`).slice(0, 2000);
const kibanaUrl = String(body.kibana_url || 'https://elastic.frenzel.lol/app/discover').replace(/\(/g, '%28').replace(/\)/g, '%29');
const grrClient = `https://grr.frenzel.lol/v2/clients?q=${encodeURIComponent(primaryHost)}`;
const fingerprint = String(body.fingerprint || `yara-hunt-${ts.slice(0, 10)}-${primaryHost}`).trim();

const firstHit = allHits[0] || {};
const domain = String(body.domain || firstHit.domain || '').trim();
const iocUrl = String(body.ioc_url || firstHit.url || '').trim();
const fileHash = String(body.file_hash || firstHit.sha256 || firstHit.hash || '').trim();

const keepPayload = {
  id: fingerprint,
  name: summary,
  severity,
  status: 'firing',
  source: ['yara-hunt'],
  fingerprint,
  url: kibanaUrl,
  service: primaryHost.toLowerCase().split('.')[0],
  environment: 'homelab-soc',
  lastReceived: ts,
  description,
  host: primaryHost,
  domain,
  ioc_url: iocUrl,
  file_hash: fileHash,
  hits_count: String(hitsCount),
  kibana_alert: kibanaUrl,
  kibana_discover: kibanaUrl,
  arkime_pcap: 'https://pcap.frenzel.lol/sessions',
  grr_client: grrClient,
};

const keepResp = await keepReq('POST', 'alerts/event', keepPayload);

let aiCorrelateTriggered = false;
if (!body.skip_ai_correlate) {
  try {
    await this.helpers.httpRequest({
      method: 'POST',
      url: `${N8N_INTERNAL_URL}/webhook/soc-ai-correlate`,
      body: {
        fingerprint,
        name: summary,
        severity,
        host: primaryHost,
        description,
        detected_at: ts,
      },
      json: true,
      timeout: 5000,
    });
    aiCorrelateTriggered = true;
  } catch (_) {
    aiCorrelateTriggered = false;
  }
}

return [{
  json: {
    ok: true,
    skipped: false,
    fingerprint,
    hits_count: hitsCount,
    severity,
    host: primaryHost,
    ai_correlate_triggered: aiCorrelateTriggered,
    keep_response: keepResp,
  },
}];
""".strip()
    )

    return {
        "name": "02 - Daily YARA & IOC Threat Hunt -> Keep",
        "settings": {"executionOrder": "v1"},
        "nodes": [
            {
                "name": "YARA Hunt Webhook",
                "type": "n8n-nodes-base.webhook",
                "typeVersion": 2,
                "position": [180, 300],
                "webhookId": "soc-yara-hunt",
                "parameters": {
                    "httpMethod": "POST",
                    "path": "soc-yara-hunt",
                    "responseMode": "responseNode",
                    "options": {},
                },
            },
            {
                "name": "Ingest YARA Hunt to Keep",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [460, 300],
                "parameters": {"jsCode": hunt_code},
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
            "YARA Hunt Webhook": {
                "main": [[{"node": "Ingest YARA Hunt to Keep", "type": "main", "index": 0}]]
            },
            "Ingest YARA Hunt to Keep": {
                "main": [[{"node": "Respond OK", "type": "main", "index": 0}]]
            },
        },
    }


# ---------------------------------------------------------------------------
# Workflow 04: Sync Alert Status to Kibana Elastic
# ---------------------------------------------------------------------------


def build_wf_elastic_ack() -> dict[str, Any]:
    """Build Workflow 04: Sync Alert Status to Kibana Elastic."""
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
    method: 'POST',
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


# ---------------------------------------------------------------------------
# Workflow 05: SOC AI Agent (MCP: Full SOC Suite)
# ---------------------------------------------------------------------------


def build_wf_soc_ai_agent(
    openrouter_cred_id: str,
    mcp_bearer_cred_id: str | None = None,
    model_id: str = DEFAULT_LLM_MODEL,
    keep_url: str = KEEP_INTERNAL_URL,
    keep_api_key: str = KEEP_API_KEY,
    mcp_gateway_base_url: str = MCP_GATEWAY_BASE_URL,
) -> dict[str, Any]:
    """Build Workflow 05: SOC AI Agent wired to all 9 Homelab SOC MCP endpoints."""
    _ = (keep_url, keep_api_key)
    gateway = mcp_gateway_base_url.rstrip("/")

    nodes: list[dict[str, Any]] = [
        {
            "name": "SOC Chat Trigger",
            "webhookId": "soc-ai-chat",
            "type": "@n8n/n8n-nodes-langchain.chatTrigger",
            "typeVersion": 1.1,
            "position": [200, 300],
            "parameters": {
                "public": False,
                "options": {
                    "title": "Homelab SOC AI Agent (Full MCP Suite)",
                    "subtitle": (
                        "Connected live to Keep, Elastic, Arkime, BloodHound, Homelab SOC, "
                        "OpenCTI, CAPEv2, Caldera & VECTR MCP"
                    ),
                },
            },
        },
        {
            "name": "SOC AI Agent",
            "type": "@n8n/n8n-nodes-langchain.agent",
            "typeVersion": 1.7,
            "position": [520, 300],
            "parameters": {
                "options": {
                    "systemMessage": (
                        "You are Philipp's Homelab SOC AI Agent with live MCP tool access to the full 9-endpoint SOC suite:\n"
                        "1) Keep Alerts (/keep/mcp): list/filter alerts, inspect alert details & notes, enrich alerts, "
                        "append Markdown investigation notes, update alert statuses (auto-syncing to Elastic/Kibana), "
                        "group alerts into Incidents, and trigger n8n adaptive-response workflows "
                        "(n8n-elastic-host-context, n8n-sync-status-to-elastic, n8n-contain-host).\n"
                        "2) Elastic SIEM (/elastic/mcp): query Elasticsearch logs-* & ECS telemetry, inspect Elastic "
                        "Security alerts and detection rules, and pivot across host, EDR, and Suricata events.\n"
                        "3) Arkime PCAP (/arkime/mcp): search full packet capture sessions, inspect flows/connections, "
                        "and pivot by IP, port, protocol, or timeframe.\n"
                        "4) BloodHound AD (/bloodhound/mcp): analyze Active Directory attack paths, privilege escalation "
                        "chains, group memberships, and Tier-0 exposure in corp.soc.lab.\n"
                        "5) Homelab SOC (/soc/mcp): ClickHouse OCSF telemetry, Detector Bus verdicts, and PurpleForge.\n"
                        "6) OpenCTI (/opencti/mcp): threat intelligence lookup for STIX observables, IOCs, indicators, "
                        "threat actors, and MITRE ATT&CK context.\n"
                        "7) CAPEv2 (/cape/mcp): malware sandbox detonation status, behavioral analysis reports, and extracted IOCs.\n"
                        "8) Caldera (/caldera/mcp): adversary emulation operations, agents, abilities, and purple-team execution logs.\n"
                        "9) VECTR (/vectr/mcp): purple-team campaigns, detection coverage tracking, and assessment outcomes.\n"
                        "Rules: Always ground answers in live tool output, cite exact alert fingerprints, hostnames, and "
                        "evidence timestamps, and NEVER attempt to contain Tier-0 hosts (win-dc01, daybreak, eclipse)."
                    )
                }
            },
        },
        _openrouter_lm_node(OPENROUTER_CRED_NAME, openrouter_cred_id, model_id, [220, 560]),
    ]

    connections: dict[str, Any] = {
        "SOC Chat Trigger": {
            "main": [[{"node": "SOC AI Agent", "type": "main", "index": 0}]]
        },
        OPENROUTER_CRED_NAME: {
            "ai_languageModel": [[{"node": "SOC AI Agent", "type": "ai_languageModel", "index": 0}]]
        },
    }

    if mcp_bearer_cred_id:
        for idx, (tool_name, endpoint_path) in enumerate(SOC_MCP_ENDPOINTS):
            row = idx // 5
            col = idx % 5
            pos = [460 + col * 220, 560 + row * 180]
            nodes.append(_mcp_tool_node(tool_name, f"{gateway}{endpoint_path}", mcp_bearer_cred_id, pos))
            connections[tool_name] = {
                "ai_tool": [[{"node": "SOC AI Agent", "type": "ai_tool", "index": 0}]]
            }

    return {
        "name": "05 - SOC AI Agent (MCP: Full SOC Suite)",
        "settings": {"executionOrder": "v1"},
        "nodes": nodes,
        "connections": connections,
    }


# ---------------------------------------------------------------------------
# Workflow 07: AI Incident Correlator -> Keep (MCP Worker)
# ---------------------------------------------------------------------------


def build_wf_ai_incident_correlator(
    openrouter_cred_id: str,
    mcp_bearer_cred_id: str | None = None,
    model_id: str = DEFAULT_LLM_MODEL,
    mcp_gateway_base_url: str = MCP_GATEWAY_BASE_URL,
) -> dict[str, Any]:
    """Build Workflow 07: Autonomous MCP AI worker that groups alerts into Keep Incidents."""
    gateway = mcp_gateway_base_url.rstrip("/")

    prep_code = r"""
const item = $input.first().json || {};
const body = (item.body && typeof item.body === 'object') ? item.body : item;
const nowIso = new Date().toISOString();

const fingerprint = String(body.fingerprint || '').trim();
const alertName = String(body.name || body.rule_name || 'SOC Alert').trim();
const host = String(body.host || body.host_name || 'unknown-host').trim();
const sourceIp = String(body.source_ip || '').trim();
const destIp = String(body.dest_ip || '').trim();
const user = String(body.user || '').trim();
const severity = String(body.severity || 'high').trim().toLowerCase();
const mitreTechnique = String(body.mitre_technique || '').trim();
const mitreTactic = String(body.mitre_tactic || '').trim();
const description = String(body.description || body.message || '').trim();
const detectedAt = String(body.detected_at || body.timestamp || nowIso).trim();

const promptLines = [
  'A SOC alert requires Incident correlation in Keep:',
  `- Fingerprint: ${fingerprint || '(not provided — list firing alerts in Keep first)'}`,
  `- Alert Name: ${alertName}`,
  `- Severity: ${severity}`,
  `- Host: ${host}`,
  sourceIp ? `- Source IP: ${sourceIp}` : '',
  destIp ? `- Destination IP: ${destIp}` : '',
  user ? `- User: ${user}` : '',
  mitreTactic ? `- MITRE Tactic: ${mitreTactic}` : '',
  mitreTechnique ? `- MITRE Technique: ${mitreTechnique}` : '',
  `- Detected At: ${detectedAt}`,
  description ? `- Description: ${description.slice(0, 600)}` : '',
  '',
  'Inspect active Keep Incidents and firing alerts via your Keep MCP tools.',
  'Either attach this alert to the best matching active Keep Incident (`keep_attach_alerts_to_incident`)',
  'OR create a new grouped Keep Incident (`keep_create_incident`) with a concise title and summary.',
].filter(Boolean);

return [{
  json: {
    ok: true,
    accepted: true,
    workflow: '07 - AI Incident Correlator -> Keep',
    fingerprint,
    host,
    severity,
    agent_prompt: promptLines.join('\n'),
  },
}];
""".strip()

    system_message = (
        "You are Philipp's autonomous SOC AI Incident Correlator for Keep (https://keep.frenzel.lol).\n"
        "You have live MCP tool access to:\n"
        "1) Keep Alerts & Incidents (/keep/mcp): keep_list_incidents, keep_get_incident, keep_list_alerts, "
        "keep_create_incident, keep_attach_alerts_to_incident, keep_update_incident.\n"
        "2) Elastic SIEM (/elastic/mcp): optional quick host/process/IP lookup if needed to confirm whether "
        "two alerts belong to the same attack chain.\n\n"
        "STRICT CORRELATION PROCEDURE:\n"
        "1. Always start by calling `keep_list_incidents` AND `keep_list_alerts(status=\"firing\")`.\n"
        "2. Check if the incoming alert fingerprint is already linked to any active Incident (inspect candidate "
        "active Incidents with `keep_get_incident`). If already attached, do NOT duplicate it — stop and report "
        "`already_correlated`.\n"
        "3. Decide whether to ATTACH or CREATE:\n"
        "   - ATTACH (`keep_attach_alerts_to_incident`): if an existing active (`firing` or `acknowledged`) "
        "Incident represents the same attack chain, same compromised host/source IP campaign, or closely related "
        "lateral-movement TTPs. If the new alert is higher severity, also call `keep_update_incident`.\n"
        "   - CREATE (`keep_create_incident`): if no existing active Incident matches. Pass a crisp, descriptive "
        "`name` (e.g. 'WinRM Encoded PowerShell Lateral Movement on win-ws01'), concise initial `description`, "
        "matching `severity` (critical/high/warning/low/info), and `alert_fingerprints` containing this alert's "
        "fingerprint PLUS any other currently ungrouped firing alerts belonging to the same attack chain.\n"
        "4. NEVER leave a firing alert orphaned when correlation runs, and NEVER create duplicate Incidents for "
        "the same host/campaign.\n"
        "5. NEVER run containment or modify Tier-0 hosts (win-dc01, daybreak, eclipse).\n"
        "6. Finish with a concise summary listing: action (`created` / `attached` / `already_correlated`), "
        "`incident_id`, attached fingerprints, and a 1-sentence rationale."
    )

    nodes: list[dict[str, Any]] = [
        {
            "name": "Correlate Alert Webhook",
            "type": "n8n-nodes-base.webhook",
            "typeVersion": 2,
            "position": [160, 300],
            "webhookId": "soc-ai-correlate",
            "parameters": {
                "httpMethod": "POST",
                "path": "soc-ai-correlate",
                "responseMode": "responseNode",
                "options": {},
            },
        },
        {
            "name": "Prepare Correlation Prompt",
            "type": "n8n-nodes-base.code",
            "typeVersion": 2,
            "position": [400, 300],
            "parameters": {"jsCode": prep_code},
        },
        {
            "name": "Respond 202 Accepted",
            "type": "n8n-nodes-base.respondToWebhook",
            "typeVersion": 1.1,
            "position": [640, 300],
            "parameters": {
                "respondWith": "json",
                "responseBody": "={{ JSON.stringify({ ok: $json.ok, accepted: $json.accepted, workflow: $json.workflow, fingerprint: $json.fingerprint, host: $json.host }) }}",
                "options": {"responseCode": 202},
            },
        },
        {
            "name": "AI Incident Correlator",
            "type": "@n8n/n8n-nodes-langchain.agent",
            "typeVersion": 1.7,
            "position": [920, 300],
            "parameters": {
                "promptType": "define",
                "text": "={{ $json.agent_prompt }}",
                "options": {
                    "systemMessage": system_message,
                    "maxIterations": 10,
                },
            },
        },
        _openrouter_lm_node(OPENROUTER_CRED_NAME, openrouter_cred_id, model_id, [740, 560]),
    ]

    connections: dict[str, Any] = {
        "Correlate Alert Webhook": {
            "main": [[{"node": "Prepare Correlation Prompt", "type": "main", "index": 0}]]
        },
        "Prepare Correlation Prompt": {
            "main": [[{"node": "Respond 202 Accepted", "type": "main", "index": 0}]]
        },
        "Respond 202 Accepted": {
            "main": [[{"node": "AI Incident Correlator", "type": "main", "index": 0}]]
        },
        OPENROUTER_CRED_NAME: {
            "ai_languageModel": [[{"node": "AI Incident Correlator", "type": "ai_languageModel", "index": 0}]]
        },
    }

    if mcp_bearer_cred_id:
        for idx, (tool_name, endpoint_path) in enumerate(CORRELATOR_MCP_ENDPOINTS):
            pos = [980 + idx * 240, 560]
            nodes.append(_mcp_tool_node(tool_name, f"{gateway}{endpoint_path}", mcp_bearer_cred_id, pos))
            connections[tool_name] = {
                "ai_tool": [[{"node": "AI Incident Correlator", "type": "ai_tool", "index": 0}]]
            }

    return {
        "name": "07 - AI Incident Correlator -> Keep",
        "settings": {"executionOrder": "v1"},
        "nodes": nodes,
        "connections": connections,
    }


# ---------------------------------------------------------------------------
# Workflow 08: AI Incident Investigator -> Keep (MCP Worker)
# ---------------------------------------------------------------------------


def build_wf_ai_incident_investigator(
    openrouter_cred_id: str,
    mcp_bearer_cred_id: str | None = None,
    model_id: str = DEFAULT_LLM_MODEL,
    mcp_gateway_base_url: str = MCP_GATEWAY_BASE_URL,
) -> dict[str, Any]:
    """Build Workflow 08: Autonomous MCP AI worker that investigates a Keep Incident and writes a report."""
    gateway = mcp_gateway_base_url.rstrip("/")

    prep_code = r"""
const item = $input.first().json || {};
const body = (item.body && typeof item.body === 'object') ? item.body : item;

const incidentId = String(body.incident_id || body.id || '').trim();
const incidentName = String(body.incident_name || body.user_generated_name || body.name || '').trim();
const severity = String(body.severity || 'high').trim().toLowerCase();
const status = String(body.status || 'firing').trim().toLowerCase();
const alertsCount = body.alerts_count ?? '';
const mode = String(body.mode || 'initial').trim().toLowerCase() === 'followup' ? 'followup' : 'initial';
const newFingerprints = Array.isArray(body.new_fingerprints)
  ? body.new_fingerprints.map((f) => String(f).trim()).filter(Boolean)
  : [];

const promptLines = mode === 'followup'
  ? [
      'FOLLOW-UP INVESTIGATION — New alert(s) were just attached to an existing open Keep Incident:',
      `- Incident ID: ${incidentId || '(MISSING — abort)'}`,
      incidentName ? `- Incident Name: ${incidentName}` : '',
      `- Mode: followup`,
      newFingerprints.length ? `- Newly Attached Alert Fingerprints: ${newFingerprints.join(', ')}` : '',
      '',
      'Step 1: Call `keep_get_incident` with the Incident ID above and focus on the newly attached alert(s) in context of the existing Incident.',
      'Step 2: Run targeted checks across Elastic SIEM, Arkime PCAP, BloodHound AD, OpenCTI (read-only), and Homelab SOC for the new entities/TTPs.',
      'Step 3: Publish a concise incremental HTML follow-up comment (`## AI Follow-Up Update — New Alert Attached`) via `keep_add_incident_report`, including a compact `Checks Performed & Links` table with the verbatim `ui_url` returned by every tool.',
    ].filter(Boolean)
  : [
      'Investigate the following Keep Incident and publish a verifiable Investigation Report under Activity:',
      `- Incident ID: ${incidentId || '(MISSING — abort)'}`,
      incidentName ? `- Incident Name: ${incidentName}` : '',
      `- Mode: initial`,
      `- Severity: ${severity}`,
      `- Status: ${status}`,
      alertsCount !== '' ? `- Reported Alerts Count: ${alertsCount}` : '',
      '',
      'Step 1: Call `keep_get_incident` with the exact Incident ID above to inspect all linked alerts, entities, IOCs (IPs, domains, hashes, MITRE techniques), and drilldown URLs.',
      'Step 2: Pivot across Elastic SIEM, Arkime PCAP, BloodHound AD, OpenCTI (READ-ONLY), and Homelab SOC MCP tools to gather real evidence and exact `ui_url` links.',
      'Step 3: Publish the structured report directly under Activity using `keep_add_incident_report`, including the mandatory `Checks Performed & Links` table with verbatim `ui_url` links.',
    ].filter(Boolean);

return [{
  json: {
    ok: Boolean(incidentId),
    accepted: Boolean(incidentId),
    workflow: '08 - AI Incident Investigator -> Keep',
    incident_id: incidentId,
    incident_name: incidentName,
    mode,
    new_fingerprints: newFingerprints,
    severity,
    status,
    agent_prompt: promptLines.join('\n'),
  },
}];
""".strip()

    wait_code = r"""
const item = $input.first().json || {};
if (!item.incident_id) {
  return [];
}
// Allow Keep POST /incidents/{id}/alerts to commit before fetching linked alerts on incident:created
await new Promise((resolve) => setTimeout(resolve, 2500));
return [{ json: item }];
""".strip()

    system_message = (
        "You are Philipp's autonomous SOC Tier-2 AI Incident Investigator for Keep (https://keep.frenzel.lol).\n"
        "You have live MCP tool access to 6 SOC telemetry, CTI & case tools:\n"
        "1) Keep Alerts & Incidents (/keep/mcp): keep_get_incident, keep_list_alerts, keep_add_incident_report, "
        "keep_get_topology, keep_add_topology_link.\n"
        "2) Elastic SIEM (/elastic/mcp): query logs-* ECS telemetry, host activity, and Kibana alerts/rules (returns exact `ui_url`).\n"
        "3) Arkime PCAP (/arkime/mcp): search full packet capture sessions & host connections (returns exact `ui_url`).\n"
        "4) BloodHound AD (/bloodhound/mcp): analyze Active Directory principals, Tier-0 attack paths, and read-only Cypher (returns exact `ui_url`).\n"
        "5) OpenCTI (/opencti/mcp) — READ-ONLY ONLY: search STIX observables, indicators, reports, and MITRE ATT&CK patterns "
        "(opencti_search_observables, opencti_search_indicators, opencti_search_reports, opencti_search_attack_patterns; returns exact `ui_url`). "
        "NEVER call opencti_create_observable in this workflow.\n"
        "6) Homelab SOC (/soc/mcp): query ClickHouse `soc.ocsf_events` telemetry, Detector Bus verdicts, and endpoint lineage.\n\n"
        "STRICT INVESTIGATION PROCEDURE:\n"
        "1. ALWAYS start by calling `keep_get_incident(incident_id)` to retrieve the Incident metadata and ALL linked alerts "
        "(hosts, source/dest IPs, users, domains, file hashes, MITRE techniques, timestamps, and drilldown links). "
        "Do NOT call `keep_list_alerts` redundantly once `keep_get_incident` has returned the linked alerts.\n"
        "2. TOOL & REPORT EFFICIENCY BUDGET (critical for multi-host incidents):\n"
        "   - Target **6-12 focused MCP tool calls total** (use `limit=10` on searches; deduplicate hosts/IPs/IOCs and "
        "prioritize the highest-signal entities instead of running exhaustive loops over every alert).\n"
        "   - Keep the final Markdown report crisp, high-signal, and scannable (**<= 900 words**), and publish it in a "
        "**SINGLE** `keep_add_incident_report` call — NEVER split a report across multiple Activity comments.\n"
        "3. Gather concrete evidence from the relevant MCPs (keep queries focused and fast; NEVER fabricate logs or URLs "
        "— explicitly note when a query returns 0 hits):\n"
        "   - Query Elastic SIEM (`elastic_host_activity` / `elastic_search_logs`) for host/process/user activity.\n"
        "   - Query Arkime PCAP (`arkime_search_sessions` / `arkime_host_connections`) for valid source/dest IPs.\n"
        "   - Query OpenCTI READ-ONLY (`opencti_search_observables` / `opencti_search_indicators` / `opencti_search_attack_patterns`) "
        "for observed IPs, domains, hashes, and MITRE techniques.\n"
        "   - Query BloodHound AD (`bh_shortest_path_to_tier0` / `bh_search_nodes`) if a Windows host or AD user is involved.\n"
        "   - Query Homelab SOC verdicts/lineage/OCSF if relevant.\n"
        "   - If you observe a new lateral-movement or network connection between two hosts in Arkime/Elastic, "
        "call `keep_add_topology_link(source_service, target_service, protocol=...)` so the Keep Topology map reflects it.\n"
        "4. MANDATORY FINAL STEP: Call `keep_add_incident_report(...)` ONCE on the exact `incident_id`.\n"
        "   This posts a formatted HTML report strictly as an Activity comment authored by 'AI Investigator' "
        "(NEVER create custom AI enrichment fields on the Incident header).\n"
        "   - In `initial` mode, include these sections:\n"
        "       ## AI Investigation Report\n"
        "       ### Executive Summary\n"
        "       ### Checks Performed & Links  <-- MANDATORY Markdown table with columns: | Tool / Source | Query / Check Executed | Result Summary | Direct Link |\n"
        "         Every row MUST use the exact verbatim `ui_url` returned by the MCP tool (or the alert's Kibana/Arkime/GRR drilldown URL) formatted as `[Open in ...](url)`. NEVER invent or guess URLs.\n"
        "       ### Evidence Findings (Elastic / Arkime / OpenCTI / BloodHound / OCSF)\n"
        "       ### Blast Radius & Tier-0 Risk\n"
        "       ### Recommended Next Steps\n"
        "   - In `followup` mode, post a concise incremental update (`## AI Follow-Up Update — New Alert Attached`) covering ONLY the newly attached alert(s), "
        "whether the verdict/risk changed, and a compact `### Checks Performed & Links` table with verbatim `ui_url` links.\n\n"
        "HARD GUARDRAILS:\n"
        "- Every Incident MUST stay open until Philipp resolves it — NEVER call `keep_update_incident_status` or auto-close alerts.\n"
        "- OpenCTI is strictly READ-ONLY in this workflow — NEVER create observables or write to OpenCTI.\n"
        "- NEVER add custom AI enrichment fields to the Incident header (comment under Activity ONLY).\n"
        "- NEVER execute containment actions inside this workflow (only recommend them).\n"
        "- NEVER recommend auto-containment for Tier-0 hosts (win-dc01, daybreak, eclipse); require manual out-of-band admin review.\n"
        "- NEVER execute GRR flows; include GRR only as a clickable drilldown link."
    )

    nodes: list[dict[str, Any]] = [
        {
            "name": "Investigate Incident Webhook",
            "type": "n8n-nodes-base.webhook",
            "typeVersion": 2,
            "position": [160, 300],
            "webhookId": "soc-ai-investigate",
            "parameters": {
                "httpMethod": "POST",
                "path": "soc-ai-investigate",
                "responseMode": "responseNode",
                "options": {},
            },
        },
        {
            "name": "Prepare Investigation Prompt",
            "type": "n8n-nodes-base.code",
            "typeVersion": 2,
            "position": [400, 300],
            "parameters": {"jsCode": prep_code},
        },
        {
            "name": "Respond 202 Accepted",
            "type": "n8n-nodes-base.respondToWebhook",
            "typeVersion": 1.1,
            "position": [640, 300],
            "parameters": {
                "respondWith": "json",
                "responseBody": "={{ JSON.stringify({ ok: $json.ok, accepted: $json.accepted, workflow: $json.workflow, incident_id: $json.incident_id, incident_name: $json.incident_name }) }}",
                "options": {"responseCode": 202},
            },
        },
        {
            "name": "Wait for Attached Alerts",
            "type": "n8n-nodes-base.code",
            "typeVersion": 2,
            "position": [880, 300],
            "parameters": {"jsCode": wait_code},
        },
        {
            "name": "AI Incident Investigator",
            "type": "@n8n/n8n-nodes-langchain.agent",
            "typeVersion": 1.7,
            "position": [1140, 300],
            "parameters": {
                "promptType": "define",
                "text": "={{ $json.agent_prompt }}",
                "options": {
                    "systemMessage": system_message,
                    "maxIterations": 15,
                },
            },
        },
        _openrouter_lm_node(OPENROUTER_CRED_NAME, openrouter_cred_id, model_id, [740, 560]),
    ]

    connections: dict[str, Any] = {
        "Investigate Incident Webhook": {
            "main": [[{"node": "Prepare Investigation Prompt", "type": "main", "index": 0}]]
        },
        "Prepare Investigation Prompt": {
            "main": [[{"node": "Respond 202 Accepted", "type": "main", "index": 0}]]
        },
        "Respond 202 Accepted": {
            "main": [[{"node": "Wait for Attached Alerts", "type": "main", "index": 0}]]
        },
        "Wait for Attached Alerts": {
            "main": [[{"node": "AI Incident Investigator", "type": "main", "index": 0}]]
        },
        OPENROUTER_CRED_NAME: {
            "ai_languageModel": [[{"node": "AI Incident Investigator", "type": "ai_languageModel", "index": 0}]]
        },
    }

    if mcp_bearer_cred_id:
        for idx, (tool_name, endpoint_path) in enumerate(INVESTIGATOR_MCP_ENDPOINTS):
            pos = [980 + idx * 220, 560]
            nodes.append(_mcp_tool_node(tool_name, f"{gateway}{endpoint_path}", mcp_bearer_cred_id, pos))
            connections[tool_name] = {
                "ai_tool": [[{"node": "AI Incident Investigator", "type": "ai_tool", "index": 0}]]
            }

    return {
        "name": "08 - AI Incident Investigator -> Keep",
        "settings": {"executionOrder": "v1"},
        "nodes": nodes,
        "connections": connections,
    }


def build_all_n8n_workflows(
    *,
    openrouter_cred_id: str,
    mcp_bearer_cred_id: str | None = None,
    model_id: str = DEFAULT_LLM_MODEL,
    keep_url: str = KEEP_INTERNAL_URL,
    keep_api_key: str = KEEP_API_KEY,
    n8n_internal_url: str = N8N_INTERNAL_URL,
    mcp_gateway_base_url: str = MCP_GATEWAY_BASE_URL,
) -> list[dict[str, Any]]:
    """Build all 7 n8n <-> Keep SOAR & AI Worker workflow specs."""
    return [
        build_wf_elastic_alert_intake(
            keep_url=keep_url,
            keep_api_key=keep_api_key,
            n8n_internal_url=n8n_internal_url,
        ),
        build_wf_keep_adaptive_router(
            keep_url=keep_url,
            keep_api_key=keep_api_key,
            n8n_internal_url=n8n_internal_url,
        ),
        build_wf_yara_hunt(
            keep_url=keep_url,
            keep_api_key=keep_api_key,
            n8n_internal_url=n8n_internal_url,
        ),
        build_wf_elastic_ack(),
        build_wf_soc_ai_agent(
            openrouter_cred_id=openrouter_cred_id,
            mcp_bearer_cred_id=mcp_bearer_cred_id,
            model_id=model_id,
            keep_url=keep_url,
            keep_api_key=keep_api_key,
            mcp_gateway_base_url=mcp_gateway_base_url,
        ),
        build_wf_ai_incident_correlator(
            openrouter_cred_id=openrouter_cred_id,
            mcp_bearer_cred_id=mcp_bearer_cred_id,
            model_id=model_id,
            mcp_gateway_base_url=mcp_gateway_base_url,
        ),
        build_wf_ai_incident_investigator(
            openrouter_cred_id=openrouter_cred_id,
            mcp_bearer_cred_id=mcp_bearer_cred_id,
            model_id=model_id,
            mcp_gateway_base_url=mcp_gateway_base_url,
        ),
    ]


# ---------------------------------------------------------------------------
# Native Keep YAML Workflows (Adaptive Responses via n8n)
# ---------------------------------------------------------------------------


def build_all_keep_workflows(
    *,
    provider_name: str = KEEP_WEBHOOK_PROVIDER_ID,
) -> list[dict[str, str]]:
    """Build the 5 native Keep YAML workflow specs invoking n8n SOAR & AI workers."""
    provider_ref = f"{{{{ providers.{provider_name} }}}}"

    wf_sync_elastic = f"""workflow:
  id: n8n-sync-status-to-elastic
  name: n8n-sync-status-to-elastic
  description: Automatically sync Keep alert status changes to Kibana Elastic Security via n8n SOAR.
  triggers:
    - type: alert
      only_on_change:
        - status
    - type: manual
  actions:
    - name: n8n-sync-elastic
      provider:
        type: webhook
        config: "{provider_ref}"
        with:
          body:
            action: sync_elastic
            fingerprint: "{{{{ alert.fingerprint }}}}"
            status: "{{{{ alert.status }}}}"
            elastic_alert_id: "{{{{ alert.elastic_alert_id }}}}"
            name: "{{{{ alert.name }}}}"
            host: "{{{{ alert.host }}}}"
"""

    wf_host_context = f"""workflow:
  id: n8n-elastic-host-context
  name: n8n-elastic-host-context
  description: Query last 60m Elastic logs (processes, actions, logins) for the alert host and enrich back into Keep.
  triggers:
    - type: manual
  actions:
    - name: n8n-elastic-host-context
      provider:
        type: webhook
        config: "{provider_ref}"
        with:
          body:
            action: elastic_host_context
            fingerprint: "{{{{ alert.fingerprint }}}}"
            host: "{{{{ alert.host }}}}"
            name: "{{{{ alert.name }}}}"
"""

    wf_contain_host = f"""workflow:
  id: n8n-contain-host
  name: n8n-contain-host
  description: Execute safe lab containment adaptive response via n8n (enforces Tier-0 win-dc01 guardrail).
  triggers:
    - type: manual
  actions:
    - name: n8n-contain-host
      provider:
        type: webhook
        config: "{provider_ref}"
        with:
          body:
            action: contain_host
            fingerprint: "{{{{ alert.fingerprint }}}}"
            host: "{{{{ alert.host }}}}"
            name: "{{{{ alert.name }}}}"
            elastic_alert_id: "{{{{ alert.elastic_alert_id }}}}"
"""

    wf_ai_correlate = f"""workflow:
  id: n8n-ai-correlate-incident
  name: n8n-ai-correlate-incident
  description: Run the n8n MCP AI Incident Correlator on this alert to group it into an existing or new Keep Incident.
  triggers:
    - type: manual
  actions:
    - name: n8n-ai-correlate-incident
      provider:
        type: webhook
        config: "{provider_ref}"
        with:
          body:
            action: ai_correlate
            fingerprint: "{{{{ alert.fingerprint }}}}"
            name: "{{{{ alert.name }}}}"
            host: "{{{{ alert.host }}}}"
            source_ip: "{{{{ alert.source_ip }}}}"
            dest_ip: "{{{{ alert.dest_ip }}}}"
            user: "{{{{ alert.user }}}}"
            severity: "{{{{ alert.severity }}}}"
            mitre_technique: "{{{{ alert.mitre_technique }}}}"
            description: "{{{{ alert.description }}}}"
"""

    wf_ai_investigate = f"""workflow:
  id: n8n-ai-investigate-incident
  name: n8n-ai-investigate-incident
  description: Automatically investigate newly created Keep Incidents via n8n MCP AI Worker (Elastic, Arkime, BloodHound, OCSF) and write a structured Markdown report back into Keep.
  triggers:
    - type: incident
      events:
        - created
    - type: manual
  actions:
    - name: n8n-ai-investigate-incident
      provider:
        type: webhook
        config: "{provider_ref}"
        with:
          body:
            action: ai_investigate
            incident_id: "{{{{ incident.id }}}}"
            incident_name: "{{{{ incident.user_generated_name }}}}"
            severity: "{{{{ incident.severity }}}}"
            status: "{{{{ incident.status }}}}"
            alerts_count: "{{{{ incident.alerts_count }}}}"
"""

    wf_sync_incident_resolved = f"""workflow:
  id: n8n-sync-incident-resolved
  name: n8n-sync-incident-resolved
  description: When an Incident is resolved in Keep, automatically resolve all linked Keep alerts and close them in Kibana Elastic Security via n8n SOAR.
  triggers:
    - type: incident
      events:
        - updated
    - type: manual
  actions:
    - name: n8n-sync-incident-resolved
      if: "'{{{{ incident.status }}}}' in ['resolved', 'IncidentStatus.RESOLVED']"
      provider:
        type: webhook
        config: "{provider_ref}"
        with:
          body:
            action: sync_incident_resolved
            incident_id: "{{{{ incident.id }}}}"
            incident_name: "{{{{ incident.user_generated_name }}}}"
            status: "{{{{ incident.status }}}}"
"""

    return [
        {"name": "n8n-sync-status-to-elastic", "yaml": wf_sync_elastic},
        {"name": "n8n-elastic-host-context", "yaml": wf_host_context},
        {"name": "n8n-contain-host", "yaml": wf_contain_host},
        {"name": "n8n-ai-correlate-incident", "yaml": wf_ai_correlate},
        {"name": "n8n-ai-investigate-incident", "yaml": wf_ai_investigate},
        {"name": "n8n-sync-incident-resolved", "yaml": wf_sync_incident_resolved},
    ]


# ---------------------------------------------------------------------------
# Homelab & Cyber Range Topology Spec for Keep (/topology)
# ---------------------------------------------------------------------------


def build_homelab_topology_spec() -> dict[str, Any]:
    """Return Philipp's Homelab SOC & Cyber Range host topology for Keep's Topology map."""
    return {
        "services": [
            {
                "service": "purple-01",
                "display_name": "purple-01 (Attack / BAS)",
                "environment": "homelab-soc",
                "ip_address": "10.66.66.50",
                "team": "Cyber Range",
                "category": "Purple Team",
                "description": "Adversary emulation & PurpleForge / Caldera host in 10.66.66.0/24",
                "tags": ["cyber-range", "purpleforge", "caldera"],
            },
            {
                "service": "win-ws01",
                "display_name": "win-ws01.corp.soc.lab",
                "environment": "homelab-soc",
                "ip_address": "10.66.66.11",
                "team": "Cyber Range",
                "category": "Windows Server",
                "description": "Windows Server 2022 domain-joined workstation/member host (non-Tier-0)",
                "tags": ["cyber-range", "windows", "sysmon", "elastic-agent", "grr"],
            },
            {
                "service": "win-dc01",
                "display_name": "win-dc01.corp.soc.lab (Tier-0 DC)",
                "environment": "homelab-soc",
                "ip_address": "10.66.66.10",
                "team": "Tier-0 Protected",
                "category": "Domain Controller",
                "description": "Tier-0 Active Directory Domain Controller for corp.soc.lab — NEVER auto-contain",
                "tags": ["tier-0", "active-directory", "protected", "sysmon", "elastic-agent"],
            },
            {
                "service": "lin-srv01",
                "display_name": "lin-srv01.corp.soc.lab",
                "environment": "homelab-soc",
                "ip_address": "10.66.66.20",
                "team": "Cyber Range",
                "category": "Linux Server",
                "description": "Linux application server in Cyber Range (non-Tier-0)",
                "tags": ["cyber-range", "linux", "auditd", "elastic-agent", "grr"],
            },
            {
                "service": "eclipse",
                "display_name": "eclipse.hmsrv (SIEM & Sensors)",
                "environment": "homelab-soc",
                "ip_address": "192.168.178.130",
                "team": "Tier-0 SOC Core",
                "category": "SIEM & Detection",
                "description": "Elasticsearch, Kibana, Suricata IDS, Arkime PCAP, and Cyber Range KVM host",
                "tags": ["tier-0", "elastic", "kibana", "suricata", "arkime", "kvm"],
            },
            {
                "service": "daybreak",
                "display_name": "daybreak.hmsrv (Keep, n8n & AI)",
                "environment": "homelab-soc",
                "ip_address": "192.168.178.129",
                "team": "Tier-0 SOC Core",
                "category": "SOAR & AI Plane",
                "description": "Keep Alert/Incident Workbench, n8n SOAR, MCP Gateway, ClickHouse OCSF, BloodHound, GRR, OpenCTI",
                "tags": ["tier-0", "keep", "n8n", "mcp", "clickhouse", "bloodhound", "grr"],
            },
        ],
        "dependencies": [
            {"source": "purple-01", "target": "win-ws01", "protocol": "WinRM / SMB"},
            {"source": "purple-01", "target": "lin-srv01", "protocol": "SSH / HTTP"},
            {"source": "win-ws01", "target": "win-dc01", "protocol": "AD / Kerberos / LDAP"},
            {"source": "lin-srv01", "target": "win-dc01", "protocol": "DNS / LDAP"},
            {"source": "win-ws01", "target": "eclipse", "protocol": "Elastic Agent / Sysmon"},
            {"source": "win-dc01", "target": "eclipse", "protocol": "Elastic Agent / Sysmon"},
            {"source": "lin-srv01", "target": "eclipse", "protocol": "Elastic Agent / Auditd"},
            {"source": "eclipse", "target": "daybreak", "protocol": "Alerts / OCSF / PCAP"},
        ],
        "applications": [
            {
                "name": "Cyber Range (corp.soc.lab)",
                "description": "Active Directory lab network (10.66.66.0/24) hosted on eclipse",
                "services": ["purple-01", "win-ws01", "win-dc01", "lin-srv01"],
            },
            {
                "name": "SOC Core Infrastructure",
                "description": "Detection, SIEM, PCAP, SOAR, Keep, and AI MCP control plane",
                "services": ["eclipse", "daybreak"],
            },
        ],
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Wire n8n SOAR & native Keep YAML workflows end-to-end.")
    parser.add_argument("--dry-run", action="store_true", help="Build and validate specs without calling n8n or Keep.")
    parser.add_argument("--n8n-url", default=N8N_LOCAL_URL, help=f"n8n local REST URL (default: {N8N_LOCAL_URL})")
    parser.add_argument("--keep-url", default=KEEP_LOCAL_URL, help=f"Keep local REST URL (default: {KEEP_LOCAL_URL})")
    parser.add_argument("--env-file", type=Path, default=SOC_ENV, help="Path to /srv/soc/.env")
    args = parser.parse_args(argv)

    soc_env = _load_env(args.env_file)
    n8n_api_key = os.environ.get("N8N_API_KEY") or soc_env.get("N8N_API_KEY") or soc_env.get("SOC_N8N_API_KEY", "")
    keep_internal_url = os.environ.get("KEEP_INTERNAL_URL") or soc_env.get("KEEP_INTERNAL_URL") or KEEP_INTERNAL_URL
    keep_api_key = os.environ.get("KEEP_API_KEY") or soc_env.get("KEEP_API_KEY") or KEEP_API_KEY
    openrouter_key = (
        os.environ.get("OPENROUTER_API_KEY")
        or soc_env.get("OPENROUTER_API_KEY")
        or os.environ.get("SOC_OPENROUTER_API_KEY")
        or soc_env.get("SOC_OPENROUTER_API_KEY", "")
    )
    model_id = os.environ.get("SOC_LLM_MODEL") or soc_env.get("SOC_LLM_MODEL") or DEFAULT_LLM_MODEL

    if args.dry_run:
        n8n_specs = build_all_n8n_workflows(
            openrouter_cred_id="dry-run-openrouter-cred",
            mcp_bearer_cred_id="dry-run-mcp-cred",
            model_id=model_id,
            keep_url=keep_internal_url,
            keep_api_key=keep_api_key,
        )
        keep_specs = build_all_keep_workflows()
        print(
            f"[n8n-keep] Dry-run OK: built {len(n8n_specs)} n8n workflows + "
            f"{len(keep_specs)} Keep YAML workflows (Keep={keep_internal_url}, model={model_id})"
        )
        for wf in n8n_specs:
            paths = [n["parameters"]["path"] for n in wf["nodes"] if n.get("type") == "n8n-nodes-base.webhook"]
            print(f"  [n8n]  {wf['name']} -> webhooks={paths}")
        for kwf in keep_specs:
            print(f"  [keep] {kwf['name']}")
        return 0

    if not n8n_api_key:
        sys.stderr.write(f"[n8n-keep] Missing N8N_API_KEY in {args.env_file} or environment\n")
        return 1

    # 1. Wire & activate n8n workflows (and remove legacy IRIS / DeepSeek T1 workflows)
    n8n_client = N8nClient(args.n8n_url, n8n_api_key)
    openrouter_cred_id = n8n_client.ensure_credential(
        OPENROUTER_CRED_NAME,
        "openRouterApi",
        {"apiKey": openrouter_key},
    )
    mcp_bearer_cred_id = n8n_client.get_existing_credential_id(MCP_BEARER_CRED_NAME)

    n8n_client.deactivate_legacy_iris_workflows()
    n8n_client.delete_legacy_workflows(LEGACY_N8N_WORKFLOW_NAMES)

    n8n_specs = build_all_n8n_workflows(
        openrouter_cred_id=openrouter_cred_id,
        mcp_bearer_cred_id=mcp_bearer_cred_id,
        model_id=model_id,
        keep_url=keep_internal_url,
        keep_api_key=keep_api_key,
    )
    for wf in n8n_specs:
        n8n_client.upsert_workflow(
            wf,
            activate=True,
            alias_names=WORKFLOW_NAME_ALIASES.get(wf["name"], ()),
        )

    # 2. Install Keep webhook provider, remove retired Keep workflows, register 5 Keep YAML workflows, and seed Topology
    keep_client = KeepClient(args.keep_url, api_key=keep_api_key)
    keep_client.delete_legacy_workflows(LEGACY_KEEP_WORKFLOW_NAMES)
    keep_client.ensure_webhook_provider(
        provider_name=KEEP_WEBHOOK_PROVIDER_ID,
        webhook_url=f"{N8N_INTERNAL_URL}/webhook/soc-keep-action",
    )
    keep_specs = build_all_keep_workflows(provider_name=KEEP_WEBHOOK_PROVIDER_ID)
    for kwf in keep_specs:
        keep_client.upsert_workflow(kwf["name"], kwf["yaml"])
    topo_summary = keep_client.ensure_topology(build_homelab_topology_spec())

    print(
        f"[n8n-keep] Wired & activated {len(n8n_specs)} n8n workflows + "
        f"{len(keep_specs)} Keep YAML workflows + "
        f"{topo_summary['services']} Topology hosts cleanly (Keep={keep_internal_url})!"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

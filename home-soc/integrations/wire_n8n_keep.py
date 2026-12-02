"""Idempotent n8n <-> Keep Alert Management & Adaptive Response bootstrap.

Wires Philipp's Homelab SOC end-to-end with Keep (`http://soc-keep-backend:8080`,
`https://keep.frenzel.lol`), n8n SOAR, Elastic Security / Kibana, OpenRouter
DeepSeek Tier-1 AI Triage, and clickable drilldown pivots (Kibana, Arkime, GRR).

Design Principle:
  Keep is strictly a clean display of alerts with clickable drilldowns (Kibana
  Alert, Kibana Discover, Arkime PCAP, GRR client search). GRR flows are NEVER
  auto-executed from Keep or intake workflows; all adaptive responses run via
  n8n (`/webhook/soc-keep-action`) triggered by native Keep YAML workflows.

n8n Workflows managed:
  1. 01 - Elastic Security Alert Intake -> Keep        (/webhook/soc-elastic-alert)
  2. 07 - Tier-1 AI Triage & Enrich -> Keep            (/webhook/soc-ai-triage)
  3. 06 - Keep Adaptive Response Router (n8n)          (/webhook/soc-keep-action)
  4. 02 - Daily YARA & IOC Threat Hunt -> Keep         (/webhook/soc-yara-hunt)
  5. 04 - Sync Alert Status to Kibana Elastic          (/webhook/soc-elastic-ack)
  6. 05 - SOC AI Agent (MCP: DiodeMCP + Keep)          (Chat trigger + Keep tool)

Native Keep Workflows registered via Keep API:
  1. n8n-sync-status-to-elastic   (alert only_on_change=[status] + manual)
  2. n8n-ai-triage-enrich         (manual)
  3. n8n-elastic-host-context     (manual)
  4. n8n-contain-host             (manual)
"""

from __future__ import annotations

import argparse
import hashlib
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

    return {
        "id": alert_id,
        "name": str(alert.get("summary") or rule_name)[:240],
        "severity": keep_severity,
        "status": "firing",
        "source": ["elastic-security"],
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
    """Build Workflow 01: Elastic Security Alert Intake -> Keep."""
    helpers = _js_keep_helpers(keep_url, keep_api_key)
    intake_code = (
        helpers
        + "\n\n"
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

const alertName = String(body.summary || ruleName).slice(0, 240);

const keepPayload = {
  id: alertId,
  name: alertName,
  severity: keepSeverity,
  status: 'firing',
  source: ['elastic-security'],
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
  mitre_tactic: mitreTactics.join(', '),
  mitre_technique: mitreTechniques.join(', '),
  elastic_alert_id: alertId,
  kibana_alert: kibanaAlert,
  kibana_discover: kibanaDiscover,
  arkime_pcap: arkimePcap,
  grr_client: grrClient,
};

const keepResp = await keepReq('POST', 'alerts/event', keepPayload);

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
            {
                "name": "Trigger Tier-1 AI Triage",
                "type": "n8n-nodes-base.httpRequest",
                "typeVersion": 4.2,
                "position": [960, 300],
                "onError": "continueRegularOutput",
                "parameters": {
                    "method": "POST",
                    "url": f"{n8n_internal_url.rstrip('/')}/webhook/soc-ai-triage",
                    "sendBody": True,
                    "specifyBody": "json",
                    "jsonBody": "={{ JSON.stringify($('Push Normalized Alert to Keep').item.json) }}",
                    "options": {"timeout": 120000},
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
            "Respond OK": {
                "main": [[{"node": "Trigger Tier-1 AI Triage", "type": "main", "index": 0}]]
            },
        },
    }


# ---------------------------------------------------------------------------
# Workflow 07: Tier-1 AI Triage & Enrich -> Keep
# ---------------------------------------------------------------------------


def build_wf_t1_ai_triage(
    openrouter_cred_id: str,
    model_id: str = DEFAULT_LLM_MODEL,
    keep_url: str = KEEP_INTERNAL_URL,
    keep_api_key: str = KEEP_API_KEY,
    n8n_internal_url: str = N8N_INTERNAL_URL,
) -> dict[str, Any]:
    """Build Workflow 07: Tier-1 AI Triage & Enrich -> Keep."""
    helpers = _js_keep_helpers(keep_url, keep_api_key)
    n8n_url_lit = json.dumps(n8n_internal_url.rstrip("/"))

    load_alert_code = (
        helpers
        + "\n\n"
        + r"""
const body = $input.first().json.body || $input.first().json || {};
const fingerprint = String(body.fingerprint || '').trim();
if (!fingerprint) {
  throw new Error('fingerprint is required for Tier-1 AI Triage');
}

const existingAlert = await getKeepAlert(fingerprint);

const elasticAlertId = String(body.elastic_alert_id || body.alert_id || (existingAlert && existingAlert.elastic_alert_id) || '').trim();
const name = String(body.name || body.rule_name || (existingAlert && existingAlert.name) || 'Elastic Security Alert').trim();
const severity = String(body.severity || (existingAlert && existingAlert.severity) || 'warning').trim().toLowerCase();
const host = String(body.host || body.host_name || (existingAlert && existingAlert.host) || 'unknown-host').trim();
const srcIp = String(body.source_ip || (existingAlert && existingAlert.source_ip) || '').trim();
const dstIp = String(body.dest_ip || (existingAlert && existingAlert.dest_ip) || '').trim();
const userName = String(body.user || (existingAlert && existingAlert.user) || '').trim();
const mitreTactic = String(body.mitre_tactic || (existingAlert && existingAlert.mitre_tactic) || '').trim();
const mitreTechnique = String(body.mitre_technique || (existingAlert && existingAlert.mitre_technique) || '').trim();
const description = String(body.message || body.description || (existingAlert && existingAlert.description) || '').slice(0, 2500);
const detectedAt = String(body.detected_at || (existingAlert && existingAlert.lastReceived) || new Date().toISOString());

const encodeParens = (u) => String(u || '').replace(/\(/g, '%28').replace(/\)/g, '%29');
const kibanaAlert = encodeParens(String(body.kibana_alert || (existingAlert && (existingAlert.kibana_alert || existingAlert.url)) || 'https://elastic.frenzel.lol/app/security/alerts'));
const kibanaDiscover = encodeParens(String(body.kibana_discover || (existingAlert && existingAlert.kibana_discover) || `https://elastic.frenzel.lol/app/discover#/?_g=(time:(from:now-15m,to:now))&_a=(query:(language:kuery,query:'${encodeURIComponent(`host.name:"${host}"`)}'))`));
const arkimePcap = String(body.arkime_pcap || (existingAlert && existingAlert.arkime_pcap) || (srcIp ? `https://pcap.frenzel.lol/sessions?expression=ip==${encodeURIComponent(srcIp)}` : 'https://pcap.frenzel.lol/sessions'));
const grrClient = String(body.grr_client || (existingAlert && existingAlert.grr_client) || (host !== 'unknown-host' ? `https://grr.frenzel.lol/v2/clients?q=${encodeURIComponent(host)}` : 'https://grr.frenzel.lol/'));

const agentPrompt = [
  `Triage Keep Alert (fingerprint: ${fingerprint}, Elastic Alert ID: ${elasticAlertId || 'n/a'}):`,
  `- Alert Name: ${name}`,
  `- Severity: ${severity}`,
  `- Host: ${host} | User: ${userName || 'n/a'} | Source IP: ${srcIp || 'n/a'} | Dest IP: ${dstIp || 'n/a'}`,
  `- MITRE Tactic: ${mitreTactic || 'none'} | MITRE Technique: ${mitreTechnique || 'none'}`,
  `- Detected At: ${detectedAt}`,
  '',
  'Alert Description / Message:',
  description || '(none)',
  '',
  'MANDATORY STEPS:',
  `1. Call elastic_security_query for surrounding logs on host.name:"${host}" (last 24h).`,
  `2. Call elastic_defend_edr_query for endpoint process/file/network activity on host.name:"${host}".`,
  '3. If an IP, domain, or tool name is present, call opencti_ioc_lookup.',
  '4. Return ONLY a single valid JSON object matching the exact output schema in your system prompt.',
].join('\n');

return [{
  json: {
    fingerprint,
    elastic_alert_id: elasticAlertId,
    name,
    severity,
    host,
    source_ip: srcIp,
    dest_ip: dstIp,
    user: userName,
    mitre_tactic: mitreTactic,
    mitre_technique: mitreTechnique,
    description,
    detected_at: detectedAt,
    kibana_alert: kibanaAlert,
    kibana_discover: kibanaDiscover,
    arkime_pcap: arkimePcap,
    grr_client: grrClient,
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
        + f"\nconst N8N_INTERNAL_URL = {n8n_url_lit};\n\n"
        + r"""
const ctx = $('Load Alert Context (Keep)').item.json;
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
    recommended_action: 'investigate',
    mitre_analysis: rawOut.slice(0, 1200),
    next_investigation_steps: ['Inspect Elastic Security alert in Kibana', 'Review host timeline in Kibana Discover'],
  };
}

const allowedVerdicts = new Set(['true_positive', 'false_positive', 'needs_review']);
const verdictLower = allowedVerdicts.has(String(parsed.verdict || '').toLowerCase())
  ? String(parsed.verdict).toLowerCase()
  : 'needs_review';
const verdictUpper = verdictLower.toUpperCase();
const confidence = Math.max(0, Math.min(100, Math.round(Number(parsed.confidence ?? 50))));
const allowedActions = new Set(['investigate', 'escalate', 'contain_host', 'close_fp']);
const rawAction = String(parsed.recommended_action || '').toLowerCase();
const recommendedAction = allowedActions.has(rawAction)
  ? rawAction
  : (verdictLower === 'false_positive' ? 'close_fp' : 'investigate');
const summary = String(parsed.summary || 'Tier-1 AI Triage completed.').slice(0, 1200);
const mitreAnalysis = String(parsed.mitre_analysis || 'No additional MITRE mapping provided.').slice(0, 2000);
const nextSteps = Array.isArray(parsed.next_investigation_steps)
  ? parsed.next_investigation_steps.map(String).filter(Boolean).slice(0, 8)
  : (parsed.next_investigation_steps ? [String(parsed.next_investigation_steps)] : []);

const stepsMd = nextSteps.length
  ? nextSteps.map((s, idx) => `${idx + 1}. ${s}`).join('\n')
  : '1. Review Kibana alert details and surrounding host activity.';

const ipLabel = ctx.source_ip || ctx.dest_ip || 'all sessions';
const triageNoteMd = [
  `## Tier-1 AI Triage: \`${verdictUpper}\` (${confidence}% confidence)`,
  `- **Recommended Action:** \`${recommendedAction}\``,
  `- **Summary:** ${summary}`,
  '',
  '### MITRE ATT&CK Analysis',
  mitreAnalysis,
  '',
  '### Next Investigation Steps',
  stepsMd,
  '',
  '### Investigation Drilldowns',
  `- **Kibana Alert:** [Open Detection in Elastic](${ctx.kibana_alert})`,
  `- **Kibana Discover (±15m):** [Host Timeline (\`${ctx.host}\`)](${ctx.kibana_discover})`,
  `- **Arkime PCAP:** [Inspect Sessions (\`${ipLabel}\`)](${ctx.arkime_pcap})`,
  `- **GRR Endpoint:** [Open GRR Client Search (\`${ctx.host}\`)](${ctx.grr_client})`,
].join('\n');

// 1. Enrich Keep alert fields (all string values per Keep EnrichAlertRequestBody)
await enrichKeepAlert(ctx.fingerprint, {
  ai_verdict: verdictUpper,
  ai_confidence: `${confidence}%`,
  ai_summary: summary,
  ai_recommended_action: recommendedAction,
  ai_triage_status: `completed (${new Date().toISOString()})`,
});

// 2. Write concise Markdown triage note + clickable drilldown links
await appendKeepNote(ctx.fingerprint, triageNoteMd);

let autoResolved = false;
let elasticAckResp = null;

// 3. Auto-resolve high-confidence FALSE_POSITIVE (>= 85%) in Keep & sync closed to Elastic
if (verdictLower === 'false_positive' && confidence >= 85) {
  autoResolved = true;
  await keepReq('POST', 'alerts/event', {
    id: ctx.elastic_alert_id || ctx.fingerprint,
    name: ctx.name,
    severity: ctx.severity || 'info',
    status: 'resolved',
    source: ['elastic-security'],
    fingerprint: ctx.fingerprint,
    url: ctx.kibana_alert,
    description: ctx.description,
    host: ctx.host,
    elastic_alert_id: ctx.elastic_alert_id,
    kibana_alert: ctx.kibana_alert,
    kibana_discover: ctx.kibana_discover,
    arkime_pcap: ctx.arkime_pcap,
    grr_client: ctx.grr_client,
  });

  if (ctx.elastic_alert_id) {
    try {
      elasticAckResp = await this.helpers.httpRequest({
        method: 'POST',
        url: `${N8N_INTERNAL_URL}/webhook/soc-elastic-ack`,
        body: {
          alert_id: ctx.elastic_alert_id,
          alert_uuid: ctx.elastic_alert_id,
          status: 'closed',
        },
        json: true,
        timeout: 15000,
      });
    } catch (e) {
      elasticAckResp = { ok: false, error: String(e.message || e) };
    }
  }
}

return [{
  json: {
    ok: true,
    fingerprint: ctx.fingerprint,
    elastic_alert_id: ctx.elastic_alert_id,
    verdict: verdictUpper,
    confidence,
    recommended_action: recommendedAction,
    summary,
    auto_resolved: autoResolved,
    elastic_ack: elasticAckResp,
  },
}];
""".strip()
    )

    system_prompt = (
        "You are the Autonomous Tier-1 SOC Triage Analyst for Philipp's Homelab SOC (Keep Alerting + Elastic).\n"
        "Homelab Topology:\n"
        "- daybreak (192.168.178.129): Elastic/Kibana, Keep Alert Console, GRR Rapid Response, n8n, OpenCTI.\n"
        "- eclipse (192.168.178.130): Elasticsearch, Suricata IDS, Arkime Full PCAP.\n"
        "- Cyber Range (10.66.66.0/24): win-dc01 (.10 AD DC corp.soc.lab, TIER-0), win-ws01 (.11 Workstation), "
        "lin-srv01 (.12 Ubuntu + Tetragon), purple-01 (.50 Red/Purple box).\n\n"
        "Use your live investigation tools (`elastic_security_query`, `elastic_defend_edr_query`, `opencti_ioc_lookup`) "
        "to corroborate host/network telemetry before deciding.\n"
        "Classification Policy:\n"
        "- Adversary/purple-team techniques (credential dumping, Kerberoasting, DCSync, encoded PowerShell, "
        "WinRM lateral movement, reverse shells, C2 beaconing, SSH brute force + sudo escalation, YARA hits) -> `true_positive`.\n"
        "- Only routine benign admin noise or explicitly `[BENIGN]` alerts -> `false_positive` with `recommended_action: \"close_fp\"`.\n"
        "- Use `needs_review` when evidence is genuinely ambiguous.\n\n"
        "STRICT JSON OUTPUT ONLY (no markdown prose outside the JSON object):\n"
        "{\n"
        '  "verdict": "true_positive" | "false_positive" | "needs_review",\n'
        '  "confidence": 0-100,\n'
        '  "summary": "Concise 1-2 sentence triage finding",\n'
        '  "recommended_action": "investigate" | "escalate" | "contain_host" | "close_fp",\n'
        '  "mitre_analysis": "MITRE ATT&CK tactic/technique assessment with evidence",\n'
        '  "next_investigation_steps": ["Step 1", "Step 2", "Step 3"]\n'
        "}"
    )

    return {
        "name": "07 - Tier-1 AI Triage & Enrich -> Keep",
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
                "name": "Load Alert Context (Keep)",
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
                "name": "Enrich Keep Alert with AI Verdict",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [1020, 300],
                "parameters": {"jsCode": apply_verdict_code},
            },
            {
                "name": "Respond AI Triage",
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
                "main": [[{"node": "Load Alert Context (Keep)", "type": "main", "index": 0}]]
            },
            "Load Alert Context (Keep)": {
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
                "main": [[{"node": "Enrich Keep Alert with AI Verdict", "type": "main", "index": 0}]]
            },
            "Enrich Keep Alert with AI Verdict": {
                "main": [[{"node": "Respond AI Triage", "type": "main", "index": 0}]]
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
  trigger_ai_triage: false,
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
      trigger_ai_triage: false,
    };
  } else if (action === 'ai_retriage') {
    if (!fingerprint) {
      throw new Error('fingerprint is required for ai_retriage');
    }
    await enrichKeepAlert(fingerprint, {
      ai_triage_status: `queued (${nowIso})`,
    });
    result = {
      ok: true,
      action: 'ai_retriage',
      queued: true,
      fingerprint,
      elastic_alert_id: elasticAlertId,
      name: alertName,
      severity: String(body.severity || (existingAlert && existingAlert.severity) || 'warning'),
      host: hostName,
      source_ip: String(body.source_ip || (existingAlert && existingAlert.source_ip) || ''),
      dest_ip: String(body.dest_ip || (existingAlert && existingAlert.dest_ip) || ''),
      user: String(body.user || (existingAlert && existingAlert.user) || ''),
      mitre_tactic: String(body.mitre_tactic || (existingAlert && existingAlert.mitre_tactic) || ''),
      mitre_technique: String(body.mitre_technique || (existingAlert && existingAlert.mitre_technique) || ''),
      description: String(body.description || (existingAlert && existingAlert.description) || ''),
      trigger_ai_triage: true,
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
      trigger_ai_triage: false,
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
        trigger_ai_triage: false,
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
        trigger_ai_triage: false,
      };
    }
  } else {
    result = {
      ok: false,
      action: action || 'missing',
      error: `Unsupported action '${action}'. Supported: sync_elastic, ai_retriage, elastic_host_context, contain_host`,
      trigger_ai_triage: false,
    };
  }
} catch (err) {
  result = {
    ok: false,
    action: action || 'error',
    fingerprint,
    host: hostName,
    error: String(err && err.message ? err.message : err),
    trigger_ai_triage: false,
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
            {
                "name": "Should Trigger AI Re-Triage",
                "type": "n8n-nodes-base.if",
                "typeVersion": 2,
                "position": [1000, 300],
                "parameters": {
                    "conditions": {
                        "options": {
                            "caseSensitive": True,
                            "leftValue": "",
                            "typeValidation": "strict",
                        },
                        "conditions": [
                            {
                                "id": "cond-ai-retriage",
                                "leftValue": "={{ $('Execute Keep Adaptive Response').item.json.trigger_ai_triage }}",
                                "rightValue": True,
                                "operator": {
                                    "type": "boolean",
                                    "operation": "equals",
                                },
                            }
                        ],
                        "combinator": "and",
                    },
                    "options": {},
                },
            },
            {
                "name": "Trigger Tier-1 AI Triage",
                "type": "n8n-nodes-base.httpRequest",
                "typeVersion": 4.2,
                "position": [1260, 220],
                "onError": "continueRegularOutput",
                "parameters": {
                    "method": "POST",
                    "url": f"{n8n_internal_url.rstrip('/')}/webhook/soc-ai-triage",
                    "sendBody": True,
                    "specifyBody": "json",
                    "jsonBody": "={{ JSON.stringify($('Execute Keep Adaptive Response').item.json) }}",
                    "options": {"timeout": 120000},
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
            "Respond Adaptive Response": {
                "main": [[{"node": "Should Trigger AI Re-Triage", "type": "main", "index": 0}]]
            },
            "Should Trigger AI Re-Triage": {
                "main": [
                    [{"node": "Trigger Tier-1 AI Triage", "type": "main", "index": 0}],
                    [],
                ]
            },
        },
    }


# ---------------------------------------------------------------------------
# Workflow 02: Daily YARA & IOC Threat Hunt -> Keep
# ---------------------------------------------------------------------------


def build_wf_yara_hunt(
    keep_url: str = KEEP_INTERNAL_URL,
    keep_api_key: str = KEEP_API_KEY,
) -> dict[str, Any]:
    """Build Workflow 02: Daily YARA & IOC Threat Hunt -> Keep."""
    helpers = _js_keep_helpers(keep_url, keep_api_key)
    hunt_code = (
        helpers
        + "\n\n"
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
  hits_count: String(hitsCount),
  kibana_alert: kibanaUrl,
  kibana_discover: kibanaUrl,
  arkime_pcap: 'https://pcap.frenzel.lol/sessions',
  grr_client: grrClient,
};

const keepResp = await keepReq('POST', 'alerts/event', keepPayload);

return [{
  json: {
    ok: true,
    skipped: false,
    fingerprint,
    hits_count: hitsCount,
    severity,
    host: primaryHost,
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
# Workflow 05: SOC AI Agent (MCP: DiodeMCP + Keep)
# ---------------------------------------------------------------------------


def build_wf_soc_ai_agent(
    openrouter_cred_id: str,
    mcp_bearer_cred_id: str | None = None,
    model_id: str = DEFAULT_LLM_MODEL,
    keep_url: str = KEEP_INTERNAL_URL,
    keep_api_key: str = KEEP_API_KEY,
) -> dict[str, Any]:
    """Build Workflow 05: SOC AI Agent wired to DiodeMCP + Keep (no DFIR-IRIS)."""
    url_lit = json.dumps(keep_url.rstrip("/"))
    key_lit = json.dumps(keep_api_key or KEEP_API_KEY)
    keep_tool_code = (
        f"const KEEP_URL = ($env.KEEP_INTERNAL_URL || {url_lit}).replace(/\\/$/, '');\n"
        f"const KEEP_API_KEY = $env.KEEP_API_KEY || {key_lit};\n"
        r"""
const raw = String(query || 'alerts').trim().replace(/^\//, '');
const allowed = ['alerts', 'workflows', 'providers'];
if (!allowed.some(p => raw === p || raw.startsWith(`${p}/`) || raw.startsWith(`${p}?`))) {
  return JSON.stringify({ error: 'Allowed read-only Keep endpoints: alerts, alerts/<fingerprint>, workflows, providers' });
}
try {
  const res = await this.helpers.httpRequest({
    method: 'GET',
    url: `${KEEP_URL}/${raw}`,
    headers: { 'X-API-KEY': KEEP_API_KEY, Accept: 'application/json' },
    json: true,
    timeout: 12000,
  });
  return JSON.stringify(res).slice(0, 6000);
} catch (err) {
  return JSON.stringify({ endpoint: raw, error: String(err.message || err) });
}
""".strip()
    )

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
                    "title": "Homelab SOC MCP Agent (DeepSeek V4.1 Flash)",
                    "subtitle": "Connected live to DiodeMCP (/soc/mcp) & Keep Alerts",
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
                        "You are Philipp's Homelab SOC AI Agent (DeepSeek V4.1 Flash) with live tool access to:\n"
                        "1) Homelab SOC MCP (/soc/mcp): ClickHouse OCSF telemetry, Detector verdicts, PurpleForge.\n"
                        "2) keep_alerts_query: Live Keep REST API (list/inspect alerts, enrichments, notes, workflows).\n"
                        "Always ground answers in live tool data and include exact alert fingerprints and hostnames."
                    )
                }
            },
        },
        _openrouter_lm_node(OPENROUTER_CRED_NAME, openrouter_cred_id, model_id, [360, 560]),
        {
            "name": "keep_alerts_query",
            "type": "@n8n/n8n-nodes-langchain.toolCode",
            "typeVersion": 1.1,
            "position": [820, 560],
            "parameters": {
                "name": "keep_alerts_query",
                "description": "Read-only query against live Keep REST API (e.g. 'alerts', 'alerts/<fingerprint>', 'workflows').",
                "language": "javaScript",
                "jsCode": keep_tool_code,
            },
        },
    ]

    connections: dict[str, Any] = {
        "SOC Chat Trigger": {
            "main": [[{"node": "SOC AI Agent", "type": "main", "index": 0}]]
        },
        OPENROUTER_CRED_NAME: {
            "ai_languageModel": [[{"node": "SOC AI Agent", "type": "ai_languageModel", "index": 0}]]
        },
        "keep_alerts_query": {
            "ai_tool": [[{"node": "SOC AI Agent", "type": "ai_tool", "index": 0}]]
        },
    }

    if mcp_bearer_cred_id:
        nodes.append(
            {
                "name": "MCP: Homelab SOC (/soc/mcp)",
                "type": "@n8n/n8n-nodes-langchain.mcpClientTool",
                "typeVersion": 1.2,
                "position": [580, 560],
                "parameters": {
                    "endpointUrl": "http://192.168.178.129:8800/soc/mcp",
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
        )
        connections["MCP: Homelab SOC (/soc/mcp)"] = {
            "ai_tool": [[{"node": "SOC AI Agent", "type": "ai_tool", "index": 0}]]
        }

    return {
        "name": "05 - SOC AI Agent (MCP: DiodeMCP + Keep)",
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
) -> list[dict[str, Any]]:
    """Build all 6 n8n <-> Keep SOAR workflow specs."""
    return [
        build_wf_elastic_alert_intake(
            keep_url=keep_url,
            keep_api_key=keep_api_key,
            n8n_internal_url=n8n_internal_url,
        ),
        build_wf_t1_ai_triage(
            openrouter_cred_id=openrouter_cred_id,
            model_id=model_id,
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
        ),
        build_wf_elastic_ack(),
        build_wf_soc_ai_agent(
            openrouter_cred_id=openrouter_cred_id,
            mcp_bearer_cred_id=mcp_bearer_cred_id,
            model_id=model_id,
            keep_url=keep_url,
            keep_api_key=keep_api_key,
        ),
    ]


# ---------------------------------------------------------------------------
# Native Keep YAML Workflows (Adaptive Responses via n8n)
# ---------------------------------------------------------------------------


def build_all_keep_workflows(
    *,
    provider_name: str = KEEP_WEBHOOK_PROVIDER_ID,
) -> list[dict[str, str]]:
    """Build the 4 native Keep YAML workflow specs invoking n8n adaptive responses."""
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

    wf_ai_triage = f"""workflow:
  id: n8n-ai-triage-enrich
  name: n8n-ai-triage-enrich
  description: On-demand DeepSeek Tier-1 AI triage and Keep alert enrichment via n8n SOAR.
  triggers:
    - type: manual
  actions:
    - name: n8n-ai-retriage
      provider:
        type: webhook
        config: "{provider_ref}"
        with:
          body:
            action: ai_retriage
            fingerprint: "{{{{ alert.fingerprint }}}}"
            elastic_alert_id: "{{{{ alert.elastic_alert_id }}}}"
            name: "{{{{ alert.name }}}}"
            severity: "{{{{ alert.severity }}}}"
            host: "{{{{ alert.host }}}}"
            source_ip: "{{{{ alert.source_ip }}}}"
            dest_ip: "{{{{ alert.dest_ip }}}}"
            user: "{{{{ alert.user }}}}"
            mitre_tactic: "{{{{ alert.mitre_tactic }}}}"
            mitre_technique: "{{{{ alert.mitre_technique }}}}"
            description: "{{{{ alert.description }}}}"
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

    return [
        {"name": "n8n-sync-status-to-elastic", "yaml": wf_sync_elastic},
        {"name": "n8n-ai-triage-enrich", "yaml": wf_ai_triage},
        {"name": "n8n-elastic-host-context", "yaml": wf_host_context},
        {"name": "n8n-contain-host", "yaml": wf_contain_host},
    ]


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

    # 1. Wire & activate n8n workflows (and deactivate legacy IRIS workflows)
    n8n_client = N8nClient(args.n8n_url, n8n_api_key)
    openrouter_cred_id = n8n_client.ensure_credential(
        OPENROUTER_CRED_NAME,
        "openRouterApi",
        {"apiKey": openrouter_key},
    )
    mcp_bearer_cred_id = n8n_client.get_existing_credential_id(MCP_BEARER_CRED_NAME)

    n8n_client.deactivate_legacy_iris_workflows()

    n8n_specs = build_all_n8n_workflows(
        openrouter_cred_id=openrouter_cred_id,
        mcp_bearer_cred_id=mcp_bearer_cred_id,
        model_id=model_id,
        keep_url=keep_internal_url,
        keep_api_key=keep_api_key,
    )
    for wf in n8n_specs:
        n8n_client.upsert_workflow(wf, activate=True)

    # 2. Install Keep webhook provider + register/update 4 native Keep YAML workflows
    keep_client = KeepClient(args.keep_url, api_key=keep_api_key)
    keep_client.ensure_webhook_provider(
        provider_name=KEEP_WEBHOOK_PROVIDER_ID,
        webhook_url=f"{N8N_INTERNAL_URL}/webhook/soc-keep-action",
    )
    keep_specs = build_all_keep_workflows(provider_name=KEEP_WEBHOOK_PROVIDER_ID)
    for kwf in keep_specs:
        keep_client.upsert_workflow(kwf["name"], kwf["yaml"])

    print(
        f"[n8n-keep] Wired & activated {len(n8n_specs)} n8n workflows + "
        f"{len(keep_specs)} Keep YAML workflows cleanly (Keep={keep_internal_url})!"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

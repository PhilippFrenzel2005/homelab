"""Idempotent bootstrap for the Homelab SOC Workbench inside NocoBase 2.2+.

Creates & configures:
- Relational SOC collections (`soc_cases`, `soc_alerts`, `soc_observables`,
  `soc_response_actions`, `soc_case_notes`, `soc_automation_runs`,
  `soc_drilldown_searches`) with bidirectional relations.
- OpenRouter DeepSeek V4.1 Flash LLM service (`openrouter-deepseek`),
  `/soc/mcp` MCP client (`homelab-soc-mcp`), 3 reusable SOC AI skills,
  and the upgraded `sentinel` Tier-2 SOC AI Employee (`@nocobase/plugin-ai`).
- 5-page SOC Workbench UI (`SOC Command`, `Case Board` [Kanban + Table + Multi-Tab
  Case Investigation Drawer], `Alert Queue`, `IOCs & Threat Intel`, `Playbooks & Runs`)
  wired with 1-click n8n Adaptive Response action buttons (`customRequests`) and Dark theme.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ENV_PATH = Path("/srv/soc/.env")
MCP_ENV_PATH = Path("/srv/mcp/.env")
NOCOBASE_URL = "http://127.0.0.1:13000"
N8N_ADAPTIVE_WEBHOOK = "http://soc-n8n:5678/webhook/soc-adaptive-response"
OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
DEFAULT_LLM_MODEL = "deepseek/deepseek-v4.1-flash"
LLM_SERVICE_NAME = "openrouter-deepseek"
MCP_CLIENT_NAME = "homelab-soc-mcp"


def _load_env(path: Path = ENV_PATH) -> dict[str, str]:
    env: dict[str, str] = {}
    if path.exists():
        for raw in path.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


class NocoBaseClient:
    def __init__(self, base_url: str, api_key: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "X-Role": "root",
        }

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.base_url}/api/{path.lstrip('/')}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=self.headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=25) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} {method} {path}: {err_body[:500]}") from exc

    def existing_collections(self) -> set[str]:
        resp = self.request("GET", "collections:list?pageSize=250")
        return {str(c.get("name")) for c in resp.get("data", [])}

    def ensure_collection(self, spec: dict[str, Any], existing: set[str]) -> None:
        name = spec["name"]
        if name in existing:
            return
        self.request("POST", "collections:create", spec)
        existing.add(name)
        print(f"[ncb] Created collection '{name}'")

    def ensure_field(self, collection: str, field_spec: dict[str, Any]) -> None:
        fname = field_spec["name"]
        resp = self.request("GET", f"collections/{collection}/fields:list?pageSize=200")
        existing = {str(f.get("name")) for f in resp.get("data", [])}
        if fname in existing:
            return
        self.request("POST", f"collections/{collection}/fields:create", field_spec)
        print(f"[ncb]   + field {collection}.{fname}")

    def upsert_custom_request(self, key: str, options: dict[str, Any]) -> None:
        try:
            self.request("POST", f"customRequests:update?filterByTk={key}", {"options": options})
        except RuntimeError:
            self.request("POST", "customRequests:create", {"key": key, "options": options})


def _uid() -> str:
    return secrets.token_hex(6)


def _select_field(name: str, title: str, options: list[tuple[str, str, str]], default: str | None = None) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "name": name,
        "type": "string",
        "interface": "select",
        "uiSchema": {
            "type": "string",
            "title": title,
            "x-component": "Select",
            "enum": [{"value": v, "label": lbl, "color": col} for v, lbl, col in options],
        },
    }
    if default is not None:
        spec["defaultValue"] = default
    return spec


def _str_field(name: str, title: str, *, unique: bool = False, component: str = "Input") -> dict[str, Any]:
    iface = "url" if component == "Input.URL" else ("textarea" if component == "Input.TextArea" else "input")
    field_type = "text" if component in ("Input.TextArea", "Input.URL") else "string"
    return {
        "name": name,
        "type": field_type,
        "unique": unique,
        "interface": iface,
        "uiSchema": {
            "type": "string",
            "title": title,
            "x-component": component,
        },
    }


def _bool_field(name: str, title: str, default: bool = False) -> dict[str, Any]:
    return {
        "name": name,
        "type": "boolean",
        "defaultValue": default,
        "interface": "checkbox",
        "uiSchema": {
            "type": "boolean",
            "title": title,
            "x-component": "Checkbox",
        },
    }


def _md_field(name: str, title: str) -> dict[str, Any]:
    return {
        "name": name,
        "type": "text",
        "interface": "markdown",
        "uiSchema": {
            "type": "string",
            "title": title,
            "x-component": "Markdown",
        },
    }


def _int_field(name: str, title: str, default: int | None = None) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "name": name,
        "type": "bigInt",
        "interface": "integer",
        "uiSchema": {
            "type": "number",
            "title": title,
            "x-component": "InputNumber",
        },
    }
    if default is not None:
        spec["defaultValue"] = default
    return spec


def _dt_field(name: str, title: str) -> dict[str, Any]:
    return {
        "name": name,
        "type": "date",
        "interface": "datetime",
        "uiSchema": {
            "type": "string",
            "title": title,
            "x-component": "DatePicker",
            "x-component-props": {"showTime": True},
        },
    }


def _json_field(name: str, title: str) -> dict[str, Any]:
    return {
        "name": name,
        "type": "jsonb",
        "interface": "json",
        "uiSchema": {
            "type": "object",
            "title": title,
            "x-component": "Input.JSON",
        },
    }


def _sort_field(name: str, title: str, scope_key: str) -> dict[str, Any]:
    return {
        "name": name,
        "type": "sort",
        "scopeKey": scope_key,
        "interface": "sort",
        "uiSchema": {
            "type": "number",
            "title": title,
            "x-component": "InputNumber",
        },
    }


def _create_collections(client: NocoBaseClient) -> None:
    existing = client.existing_collections()

    collections: list[dict[str, Any]] = [
        {
            "name": "soc_cases",
            "title": "SOC Cases",
            "template": "general",
            "logging": True,
            "autoGenId": True,
            "createdAt": True,
            "updatedAt": True,
            "fields": [
                _str_field("case_key", "Case Key", unique=True),
                _str_field("title", "Title"),
                _str_field("dedup_key", "Correlation Key"),
                _int_field("alert_count", "Alerts", default=1),
                _select_field(
                    "status",
                    "Status",
                    [
                        ("new", "New", "blue"),
                        ("triage", "Triage", "gold"),
                        ("investigating", "Investigating", "orange"),
                        ("containment", "Containment", "red"),
                        ("closed", "Closed", "green"),
                    ],
                    default="new",
                ),
                _select_field(
                    "priority",
                    "Priority",
                    [
                        ("critical", "Critical", "red"),
                        ("high", "High", "volcano"),
                        ("medium", "Medium", "gold"),
                        ("low", "Low", "blue"),
                    ],
                    default="medium",
                ),
                _bool_field("escalated", "Escalated (T1 → T2)", default=False),
                _str_field("escalation_reason", "Escalation Reason", component="Input.TextArea"),
                _select_field(
                    "ai_verdict",
                    "AI Verdict",
                    [
                        ("pending", "Pending", "default"),
                        ("true_positive", "True Positive", "red"),
                        ("needs_investigation", "Needs Investigation", "orange"),
                        ("benign_test", "Benign / Lab Test", "cyan"),
                        ("false_positive", "False Positive", "green"),
                    ],
                    default="pending",
                ),
                _int_field("ai_confidence", "AI Confidence %", default=0),
                _dt_field("ai_last_triaged_at", "Last AI Triage"),
                _str_field("owner", "Analyst"),
                _str_field("host_name", "Primary Host"),
                _str_field("grr_client_id", "GRR Client ID"),
                _str_field("mitre_tactics", "MITRE Tactics"),
                _str_field("mitre_techniques", "MITRE Techniques"),
                _str_field("summary", "Executive Summary", component="Input.TextArea"),
                _md_field("ai_triage_notes", "AI Triage & Investigation Notes"),
                _md_field("remediation", "Containment & Remediation"),
                _str_field("kibana_url", "Kibana Deep Link", component="Input.URL"),
                _dt_field("opened_at", "Opened At"),
                _dt_field("last_seen_at", "Last Seen"),
                _dt_field("closed_at", "Closed At"),
                _sort_field("status_sort", "Kanban Order", "status"),
            ],
        },
        {
            "name": "soc_alerts",
            "title": "Elastic & YARA Alerts",
            "template": "general",
            "logging": True,
            "autoGenId": True,
            "createdAt": True,
            "updatedAt": True,
            "fields": [
                _str_field("alert_uuid", "Alert UUID", unique=True),
                _str_field("title", "Alert Title"),
                _select_field(
                    "severity",
                    "Severity",
                    [
                        ("critical", "Critical", "red"),
                        ("high", "High", "volcano"),
                        ("medium", "Medium", "gold"),
                        ("low", "Low", "blue"),
                        ("informational", "Informational", "default"),
                    ],
                    default="medium",
                ),
                _select_field(
                    "status",
                    "Status",
                    [
                        ("open", "Open", "red"),
                        ("acknowledged", "Acknowledged", "gold"),
                        ("escalated", "Escalated", "purple"),
                        ("closed", "Closed", "green"),
                    ],
                    default="open",
                ),
                _select_field(
                    "source",
                    "Source",
                    [
                        ("elastic_security", "Elastic Security", "cyan"),
                        ("elastic_defend", "Elastic Defend EDR", "green"),
                        ("yara_hunt", "Daily YARA / IOC Hunt", "purple"),
                        ("suricata_ids", "Suricata IDS", "orange"),
                    ],
                    default="elastic_security",
                ),
                _str_field("rule_name", "Detection Rule"),
                _int_field("risk_score", "Risk Score", default=50),
                _str_field("host_name", "Host"),
                _str_field("source_ip", "Source IP"),
                _str_field("dest_ip", "Destination IP"),
                _str_field("mitre_tactics", "MITRE Tactics"),
                _str_field("mitre_techniques", "MITRE Techniques"),
                _str_field("kibana_url", "Open Alert in Elastic", component="Input.URL"),
                _md_field("pivots_md", "Investigation Pivots"),
                _str_field("drilldown_host_url", "Pivot: Host Activity (24h)", component="Input.URL"),
                _str_field("drilldown_edr_url", "Pivot: Elastic Defend EDR", component="Input.URL"),
                _str_field("drilldown_network_url", "Pivot: Network / IP Flows", component="Input.URL"),
                _str_field("drilldown_rule_url", "Pivot: Rule History (7d)", component="Input.URL"),
                _str_field("drilldown_velo_url", "Pivot: GRR Rapid Response", component="Input.URL"),
                _str_field("drilldown_kql", "Pivot KQL Query", component="Input.TextArea"),
                _str_field("message", "Event Message", component="Input.TextArea"),
                _json_field("raw_json", "Raw ECS Payload"),
                _dt_field("detected_at", "Detected At"),
            ],
        },
        {
            "name": "soc_observables",
            "title": "All IOCs",
            "template": "general",
            "logging": True,
            "autoGenId": True,
            "createdAt": True,
            "updatedAt": True,
            "fields": [
                _select_field(
                    "ioc_type",
                    "IOC Type",
                    [
                        ("ip", "IP Address", "blue"),
                        ("domain", "Domain", "cyan"),
                        ("sha256", "SHA-256 Hash", "purple"),
                        ("host", "Hostname", "geekblue"),
                        ("user", "Username", "gold"),
                        ("process", "Process", "orange"),
                        ("file_path", "File Path", "magenta"),
                    ],
                    default="ip",
                ),
                _str_field("value", "Indicator Value"),
                _select_field(
                    "category",
                    "Category",
                    [
                        ("alert_hit", "Alert / Hunt Hit", "red"),
                        ("intel_feed", "Threat Intel Feed", "purple"),
                        ("watchlist", "Analyst Watchlist", "blue"),
                    ],
                    default="alert_hit",
                ),
                _select_field(
                    "verdict",
                    "Verdict",
                    [
                        ("unknown", "Unknown", "default"),
                        ("benign", "Benign", "green"),
                        ("suspicious", "Suspicious", "orange"),
                        ("malicious", "Malicious", "red"),
                    ],
                    default="unknown",
                ),
                _str_field("source_feed", "Source / Feed"),
                _str_field("host_name", "Observed Host"),
                _str_field("enrichment_summary", "Threat Intel / Context", component="Input.TextArea"),
                _str_field("kibana_drilldown_url", "Hunt in Kibana", component="Input.URL"),
                _dt_field("first_seen", "First Seen"),
                _dt_field("last_seen", "Last Seen"),
            ],
        },
        {
            "name": "soc_response_actions",
            "title": "Adaptive Response Actions",
            "template": "general",
            "logging": True,
            "autoGenId": True,
            "createdAt": True,
            "updatedAt": True,
            "fields": [
                _select_field(
                    "action_type",
                    "Action",
                    [
                        ("ai_triage", "T1 AI Triage & Escalation", "purple"),
                        ("grr_processes", "GRR ListProcesses", "cyan"),
                        ("grr_netstat", "GRR Netstat", "cyan"),
                        ("grr_interrogate", "GRR Interrogate", "blue"),
                        ("grr_services", "GRR Running Services", "blue"),
                        ("opencti_enrich", "OpenCTI IOC Enrichment", "geekblue"),
                        ("elastic_ack", "Acknowledge in Elastic", "gold"),
                        ("elastic_close", "Close in Elastic", "green"),
                        ("range_airgap", "Isolate Range (AIRGAP)", "red"),
                        ("range_nat", "Restore Range (NAT)", "orange"),
                        ("yara_hunt", "Trigger YARA/IOC Hunt", "magenta"),
                        ("purple_verify", "PurpleForge Verification", "purple"),
                    ],
                    default="ai_triage",
                ),
                _select_field(
                    "tier",
                    "Response Tier",
                    [
                        ("tier1_auto", "Tier-1 (Auto / 1-Click)", "blue"),
                        ("tier2_approval", "Tier-2 (Approval Required)", "red"),
                    ],
                    default="tier1_auto",
                ),
                _select_field(
                    "status",
                    "Status",
                    [
                        ("pending_approval", "Pending Approval", "gold"),
                        ("approved", "Approved", "cyan"),
                        ("running", "Running", "processing"),
                        ("completed", "Completed", "green"),
                        ("rejected", "Rejected", "default"),
                        ("failed", "Failed", "red"),
                    ],
                    default="pending_approval",
                ),
                _str_field("requested_by", "Requested By"),
                _str_field("approved_by", "Approved By"),
                _str_field("target_host", "Target Host"),
                _str_field("target_value", "Target Value"),
                _str_field("reason", "Justification / Trigger", component="Input.TextArea"),
                _md_field("result_summary", "Execution Output"),
                _json_field("result_json", "Raw Output JSON"),
                _str_field("grr_flow_url", "GRR Flow Link", component="Input.URL"),
                _str_field("n8n_execution_url", "n8n Run Link", component="Input.URL"),
                _dt_field("requested_at", "Requested At"),
                _dt_field("executed_at", "Executed At"),
            ],
        },
        {
            "name": "soc_case_notes",
            "title": "Case Investigation Notes",
            "template": "general",
            "logging": True,
            "autoGenId": True,
            "createdAt": True,
            "updatedAt": True,
            "fields": [
                _str_field("author", "Author"),
                _select_field(
                    "note_type",
                    "Type",
                    [
                        ("analyst", "Analyst Note", "blue"),
                        ("ai_t1", "T1 AI Agent", "purple"),
                        ("ai_t2", "Sentinel T2 AI", "cyan"),
                        ("action", "Adaptive Response", "green"),
                    ],
                    default="analyst",
                ),
                _md_field("body", "Note"),
                _dt_field("noted_at", "Timestamp"),
            ],
        },
        {
            "name": "soc_automation_runs",
            "title": "n8n Automation Runs",
            "template": "general",
            "logging": True,
            "autoGenId": True,
            "createdAt": True,
            "updatedAt": True,
            "fields": [
                _str_field("execution_id", "n8n Execution ID"),
                _str_field("workflow_name", "Workflow"),
                _select_field(
                    "status",
                    "Run Status",
                    [
                        ("running", "Running", "processing"),
                        ("success", "Success", "green"),
                        ("error", "Error", "red"),
                        ("waiting", "Waiting Approval", "gold"),
                    ],
                    default="running",
                ),
                _str_field("trigger_source", "Trigger"),
                _dt_field("started_at", "Started At"),
                _dt_field("finished_at", "Finished At"),
                _int_field("duration_ms", "Duration (ms)", default=0),
                _str_field("summary", "Execution Summary", component="Input.TextArea"),
                _str_field("n8n_url", "Open in n8n", component="Input.URL"),
                _json_field("payload_json", "Run Output / Payload"),
            ],
        },
        {
            "name": "soc_drilldown_searches",
            "title": "Drilldown Searches",
            "template": "general",
            "logging": True,
            "autoGenId": True,
            "createdAt": True,
            "updatedAt": True,
            "fields": [
                _str_field("name", "Search Name", unique=True),
                _select_field(
                    "engine",
                    "Query Engine",
                    [
                        ("elasticsearch_kql", "Elasticsearch KQL", "cyan"),
                        ("clickhouse_sql", "ClickHouse OCSF SQL", "gold"),
                        ("grr_triage", "GRR Rapid Response", "green"),
                    ],
                    default="elasticsearch_kql",
                ),
                _select_field(
                    "entity_type",
                    "Target Entity",
                    [
                        ("all", "General / All", "default"),
                        ("host", "Hostname", "blue"),
                        ("ip", "IP Address", "cyan"),
                        ("sha256", "File Hash", "purple"),
                        ("domain", "Domain", "geekblue"),
                        ("process", "Process", "orange"),
                    ],
                    default="all",
                ),
                _str_field("query_template", "Query / KQL / SQL Template", component="Input.TextArea"),
                _str_field("description", "Analyst Notes", component="Input.TextArea"),
                _str_field("kibana_url", "Open Direct in Kibana", component="Input.URL"),
                _dt_field("last_run_at", "Last Executed"),
                _int_field("last_hits", "Last Hit Count", default=0),
                _json_field("last_result_json", "Latest Result Preview"),
            ],
        },
    ]

    for spec in collections:
        if spec["name"] in existing:
            for fld in spec.get("fields", []):
                client.ensure_field(spec["name"], fld)
        else:
            client.ensure_collection(spec, existing)

    relations = [
        ("soc_alerts", {"name": "soc_case", "type": "belongsTo", "target": "soc_cases", "foreignKey": "case_id", "interface": "m2o", "uiSchema": {"title": "Linked Case", "x-component": "AssociationField"}}),
        ("soc_cases", {"name": "alerts", "type": "hasMany", "target": "soc_alerts", "foreignKey": "case_id", "interface": "o2m", "uiSchema": {"title": "Linked Alerts", "x-component": "AssociationField"}}),
        ("soc_observables", {"name": "soc_case", "type": "belongsTo", "target": "soc_cases", "foreignKey": "case_id", "interface": "m2o", "uiSchema": {"title": "Linked Case", "x-component": "AssociationField"}}),
        ("soc_cases", {"name": "observables", "type": "hasMany", "target": "soc_observables", "foreignKey": "case_id", "interface": "o2m", "uiSchema": {"title": "IOC Observables", "x-component": "AssociationField"}}),
        ("soc_automation_runs", {"name": "soc_case", "type": "belongsTo", "target": "soc_cases", "foreignKey": "case_id", "interface": "m2o", "uiSchema": {"title": "Linked Case", "x-component": "AssociationField"}}),
        ("soc_cases", {"name": "automation_runs", "type": "hasMany", "target": "soc_automation_runs", "foreignKey": "case_id", "interface": "o2m", "uiSchema": {"title": "n8n Automation Runs", "x-component": "AssociationField"}}),
        ("soc_automation_runs", {"name": "soc_alert", "type": "belongsTo", "target": "soc_alerts", "foreignKey": "alert_id", "interface": "m2o", "uiSchema": {"title": "Linked Alert", "x-component": "AssociationField"}}),
        ("soc_observables", {"name": "soc_alert", "type": "belongsTo", "target": "soc_alerts", "foreignKey": "alert_id", "interface": "m2o", "uiSchema": {"title": "Source Alert", "x-component": "AssociationField"}}),
        ("soc_response_actions", {"name": "soc_case", "type": "belongsTo", "target": "soc_cases", "foreignKey": "case_id", "interface": "m2o", "uiSchema": {"title": "Linked Case", "x-component": "AssociationField"}}),
        ("soc_cases", {"name": "response_actions", "type": "hasMany", "target": "soc_response_actions", "foreignKey": "case_id", "interface": "o2m", "uiSchema": {"title": "Adaptive Response Actions", "x-component": "AssociationField"}}),
        ("soc_response_actions", {"name": "soc_alert", "type": "belongsTo", "target": "soc_alerts", "foreignKey": "alert_id", "interface": "m2o", "uiSchema": {"title": "Linked Alert", "x-component": "AssociationField"}}),
        ("soc_case_notes", {"name": "soc_case", "type": "belongsTo", "target": "soc_cases", "foreignKey": "case_id", "interface": "m2o", "uiSchema": {"title": "Linked Case", "x-component": "AssociationField"}}),
        ("soc_cases", {"name": "notes", "type": "hasMany", "target": "soc_case_notes", "foreignKey": "case_id", "interface": "o2m", "uiSchema": {"title": "Investigation Notes", "x-component": "AssociationField"}}),
    ]
    for coll, rel in relations:
        client.ensure_field(coll, rel)


def _reset_all_cases(client: NocoBaseClient) -> None:
    """Unlink historical case references and delete all existing rows in soc_cases."""
    for child_coll in ("soc_alerts", "soc_observables", "soc_automation_runs", "soc_response_actions", "soc_case_notes"):
        try:
            client.request(
                "POST",
                f"{child_coll}:update?filter=" + urllib.parse.quote(json.dumps({"case_id": {"$gt": 0}})),
                {"case_id": None},
            )
        except RuntimeError as exc:
            print(f"[ncb] Unlink note ({child_coll}): {exc}")

    # Delete all soc_cases rows
    deleted = 0
    while True:
        rows = (client.request("GET", "soc_cases:list?pageSize=200").get("data") or [])
        if not rows:
            break
        ids = [r["id"] for r in rows if r.get("id") is not None]
        if not ids:
            break
        filt = urllib.parse.quote(json.dumps({"id": {"$in": ids}}))
        client.request("POST", f"soc_cases:destroy?filter={filt}")
        deleted += len(ids)
    print(f"[ncb] Deleted {deleted} legacy rows from soc_cases (clean Case Board ready)")


def _seed_drilldown_searches(client: NocoBaseClient) -> None:
    resp = client.request("GET", "soc_drilldown_searches:list?pageSize=100")
    existing = {str(r.get("name")) for r in resp.get("data", [])}
    seeds = [
        {
            "name": "Elastic Security: All Active Alerts (24h)",
            "engine": "elasticsearch_kql",
            "entity_type": "all",
            "query_template": 'kibana.alert.workflow_status : "open"',
            "description": "Opens Elastic Security Alerts view filtered to active open detections.",
            "kibana_url": "https://elastic.frenzel.lol/app/security/alerts",
        },
        {
            "name": "Elastic Defend EDR: Endpoint Process & File Events (lin-srv01)",
            "engine": "elasticsearch_kql",
            "entity_type": "host",
            "query_template": 'host.name : "{{host}}" and event.module : "endpoint"',
            "description": "Drill down into Elastic Defend process executions, file modifications, and network sockets on a host.",
            "kibana_url": "https://elastic.frenzel.lol/app/discover#/?_g=(time:(from:now-24h,to:now))&_a=(query:(language:kuery,query:'event.module%20:%20%22endpoint%22'))",
        },
        {
            "name": "Daily YARA & Threat-Intel IOC Hunt Results",
            "engine": "elasticsearch_kql",
            "entity_type": "all",
            "query_template": 'event.dataset : "soc.yara_hunt"',
            "description": "All YARA-Forge (5,088 rules) + Feodo C2 + OpenPhish sweep summaries and hits.",
            "kibana_url": "https://elastic.frenzel.lol/app/discover#/?_g=(time:(from:now-7d,to:now))&_a=(query:(language:kuery,query:'event.dataset%20:%20%22soc.yara_hunt%22'))",
        },
        {
            "name": "Suricata IDS Alerts & Range Network Flows",
            "engine": "elasticsearch_kql",
            "entity_type": "ip",
            "query_template": 'event.dataset : "suricata.eve" and (source.ip : "{{ip}}" or destination.ip : "{{ip}}")',
            "description": "Inspect Cyber Range IDS signatures and network flows captured by Suricata on eclipse.",
            "kibana_url": "https://elastic.frenzel.lol/app/discover#/?_g=(time:(from:now-24h,to:now))&_a=(query:(language:kuery,query:'event.dataset%20:%20%22suricata.eve%22'))",
        },
        {
            "name": "Linux Syslog: SSH Brute Force & Sudo Anomalies",
            "engine": "elasticsearch_kql",
            "entity_type": "host",
            "query_template": 'event.dataset : "system.syslog" and (message : "*Failed password*" or message : "*sudo*")',
            "description": "Hunt authentication anomalies and privilege escalation attempts across range Linux VMs.",
            "kibana_url": "https://elastic.frenzel.lol/app/discover#/?_g=(time:(from:now-24h,to:now))&_a=(query:(language:kuery,query:'event.dataset%20:%20%22system.syslog%22'))",
        },
        {
            "name": "ClickHouse OCSF: Recent High-Severity Detector Verdicts",
            "engine": "clickhouse_sql",
            "entity_type": "all",
            "query_template": "SELECT ts, detector, severity, host, summary FROM soc.detector_verdicts ORDER BY ts DESC LIMIT 50",
            "description": "Query the ClickHouse OCSF telemetry lake on eclipse for recent detector bus verdicts.",
            "kibana_url": "https://detector.frenzel.lol/healthz",
        },
    ]
    for row in seeds:
        if row["name"] in existing:
            continue
        client.request("POST", "soc_drilldown_searches:create", row)
        print(f"[ncb] Seeded drilldown search: {row['name']}")


def _ensure_ai_stack(client: NocoBaseClient, soc_env: dict[str, str], mcp_env: dict[str, str]) -> None:
    openrouter_key = soc_env.get("OPENROUTER_API_KEY") or os.environ.get("OPENROUTER_API_KEY", "")
    model_id = soc_env.get("SOC_LLM_MODEL") or DEFAULT_LLM_MODEL
    mcp_token = mcp_env.get("MCP_BEARER_TOKEN", "")

    # 1. LLM Service: OpenRouter DeepSeek V4.1 Flash
    if openrouter_key:
        existing_llms = {str(s.get("name")) for s in (client.request("GET", "llmServices:list?pageSize=50").get("data") or [])}
        llm_payload = {
            "name": LLM_SERVICE_NAME,
            "title": "OpenRouter (DeepSeek V4.1 Flash)",
            "provider": "openai-completions",
            "enabled": True,
            "options": {
                "apiKey": openrouter_key,
                "baseURL": OPENROUTER_BASE_URL,
            },
            "enabledModels": {
                "mode": "custom",
                "models": [
                    {
                        "label": "DeepSeek V4.1 Flash",
                        "value": model_id,
                    }
                ],
            },
            "modelOptions": {
                "temperature": 0.2,
                "topP": 0.95,
            },
        }
        if LLM_SERVICE_NAME in existing_llms:
            client.request("POST", f"llmServices:update?filterByTk={LLM_SERVICE_NAME}", llm_payload)
            print(f"[ncb] Updated LLM Service '{LLM_SERVICE_NAME}' ({model_id})")
        else:
            client.request("POST", "llmServices:create", llm_payload)
            print(f"[ncb] Created LLM Service '{LLM_SERVICE_NAME}' ({model_id})")

        # Set global AI default model
        try:
            settings_list = client.request("GET", "aiSettings:list?pageSize=10").get("data") or []
            if settings_list:
                sid = settings_list[0].get("id", 1)
                client.request(
                    "POST",
                    f"aiSettings:update?filterByTk={sid}",
                    {"defaultLLMService": LLM_SERVICE_NAME, "defaultModel": model_id},
                )
            else:
                client.request(
                    "POST",
                    "aiSettings:create",
                    {"defaultLLMService": LLM_SERVICE_NAME, "defaultModel": model_id},
                )
            print(f"[ncb] Set default AI LLM -> {LLM_SERVICE_NAME} / {model_id}")
        except RuntimeError as exc:
            print(f"[ncb] Note setting aiSettings: {exc}")
    else:
        print("[ncb] Warning: OPENROUTER_API_KEY missing; skipping llmServices setup")

    # 2. MCP Client: /soc/mcp (GRR, ClickHouse OCSF, Detector Verdicts, PurpleForge)
    mcp_tool_entries: list[dict[str, str]] = []
    if mcp_token:
        existing_mcps = {str(m.get("name")) for m in (client.request("GET", "aiMcpClients:list?pageSize=50").get("data") or [])}
        mcp_payload = {
            "name": MCP_CLIENT_NAME,
            "title": "Homelab SOC MCP (GRR + ClickHouse + PurpleForge)",
            "enabled": True,
            "transport": "http",
            "useUserContext": False,
            "url": "http://192.168.178.129:8800/soc/mcp",
            "headers": {"Authorization": f"Bearer {mcp_token}"},
        }
        if MCP_CLIENT_NAME in existing_mcps:
            client.request("POST", f"aiMcpClients:update?filterByTk={MCP_CLIENT_NAME}", mcp_payload)
            print(f"[ncb] Updated MCP client '{MCP_CLIENT_NAME}'")
        else:
            client.request("POST", "aiMcpClients:create", mcp_payload)
            print(f"[ncb] Created MCP client '{MCP_CLIENT_NAME}'")
        try:
            client.request("POST", "aiMcpClients:rebuildClient", {})
            print(f"[ncb] Rebuilt MCP client pool cleanly")
            tools_resp = client.request("GET", "aiMcpClients:listTools")
            raw_data = tools_resp.get("data") if isinstance(tools_resp, dict) else []
            discovered: list[Any] = []
            if isinstance(raw_data, dict):
                for server_tools in raw_data.values():
                    if isinstance(server_tools, list):
                        discovered.extend(server_tools)
            elif isinstance(raw_data, list):
                discovered = raw_data
            for item in discovered:
                tname = ""
                if isinstance(item, dict):
                    tname = str(item.get("name") or item.get("toolName") or "").strip()
                elif isinstance(item, str):
                    tname = item.strip()
                if not tname:
                    continue
                mcp_tool_entries.append({"name": tname})
                # Allow read-only SOC/DFIR/ClickHouse MCP tools directly; keep destructive tools ASK
                is_destructive = any(
                    k in tname.lower()
                    for k in ("quarantine", "revert", "delete", "airgap", "kill", "isolate", "stop")
                )
                perm = "ASK" if is_destructive else "ALLOW"
                try:
                    client.request(
                        "POST",
                        "aiMcpClients:updateToolPermission",
                        {"toolName": tname, "permission": perm},
                    )
                except RuntimeError:
                    pass
            print(f"[ncb] Discovered {len(mcp_tool_entries)} live /soc/mcp tools for Sentinel")
        except RuntimeError as exc:
            print(f"[ncb] Note rebuilding/listing MCP clients: {exc}")

    # 3. Reusable SOC AI Skills
    existing_skills = {str(sk.get("name")) for sk in (client.request("GET", "aiSkills:list?pageSize=100").get("data") or [])}
    skills = [
        {
            "name": "soc-t2-investigation",
            "title": "SOC Tier-2 Investigation & Correlation",
            "scope": "security",
            "description": "Structured Tier-2 incident triage correlating Elastic alerts, ClickHouse OCSF events, GRR DFIR, and IOC observables.",
            "about": "Guides Sentinel through evidence-backed root cause analysis, MITRE ATT&CK mapping, and verdict scoring.",
            "content": (
                "When investigating an escalated SOC Case:\n"
                "1. Review the T1 AI Agent's notes, linked Elastic Security/Defend alerts, and observables.\n"
                "2. Query ClickHouse OCSF (`ocsf_query_sql`) and detector verdicts (`soc_list_detector_verdicts`) for surrounding host context.\n"
                "3. Separate confirmed telemetry facts from hypotheses. Always cite timestamps, hostnames, IPs, PIDs, hashes, and MITRE ATT&CK IDs.\n"
                "4. Conclude with a crisp verdict (`true_positive`, `false_positive`, `benign_test`, or `needs_investigation`), confidence 0-100, and prioritized containment steps."
            ),
        },
        {
            "name": "grr-live-dfir",
            "title": "GRR Rapid Response Live DFIR",
            "scope": "security",
            "description": "Live remote endpoint forensics via Google GRR & Fleetspeak across Cyber Range hosts.",
            "about": "Runs read-only GRR flows (`ListProcesses`, `Netstat`, `Interrogate`, `ListRunningServices`) and interprets results.",
            "content": (
                "Cyber Range endpoints enrolled in GRR (`https://grr.frenzel.lol`):\n"
                "- `win-dc01` (10.66.66.10, Windows Server AD DC `corp.soc.lab`)\n"
                "- `win-ws01` (10.66.66.11, Windows Workstation / CAPEv2 target)\n"
                "- `lin-srv01` (10.66.66.12, Ubuntu 24.04 + Tetragon eBPF)\n"
                "- `purple-01` (10.66.66.50, Ubuntu 24.04 Purple-Team box)\n"
                "Use `grr_list_clients`, `grr_start_triage_flow`, and `grr_get_flow_results` to gather live process trees and active sockets before recommending containment."
            ),
        },
        {
            "name": "adaptive-containment-planner",
            "title": "Tier-2 Adaptive Containment Planner",
            "scope": "security",
            "description": "Evaluates blast radius and proposes approval-gated Tier-2 containment actions.",
            "about": "Drafts concrete containment plans (`range_airgap`, Kibana close, VM snapshot revert) for analyst approval.",
            "content": (
                "Containment Guardrails:\n"
                "- Tier-1 actions (GRR read-only flows, OpenCTI enrichment, Kibana ack) are safe to run immediately.\n"
                "- Tier-2 actions (`range_airgap` firewall isolation, VM snapshot revert) ALWAYS require explicit analyst approval via the `soc_response_actions` Pending Approvals queue.\n"
                "- Never claim containment is complete unless verified via tool output or an executed `soc_response_actions` record."
            ),
        },
    ]
    for sk in skills:
        if sk["name"] in existing_skills:
            client.request("POST", f"aiSkills:update?filterByTk={sk['name']}", sk)
        else:
            client.request("POST", "aiSkills:create", sk)
            print(f"[ncb] Created AI Skill '{sk['name']}'")

    # 4. Upgrade Sentinel AI Employee
    resp = client.request("GET", "aiEmployees:list?pageSize=50")
    existing_emps = {str(e.get("username")) for e in resp.get("data", [])}
    sentinel_payload: dict[str, Any] = {
        "username": "sentinel",
        "nickname": "Sentinel (SOC T2 Analyst)",
        "position": "Tier-2 SOC Incident Responder & Live DFIR Hunter",
        "about": (
            "Specialized Homelab SOC Tier-2 AI analyst for Elastic Security 8.17, Elastic Defend EDR, "
            "GRR Rapid Response (grr.frenzel.lol), YARA-Forge, Suricata IDS, ClickHouse OCSF, and n8n Adaptive Response."
        ),
        "bio": "Investigates escalated SOC cases with live GRR DFIR + ClickHouse OCSF tools and drafts containment plans.",
        "greeting": (
            "Sentinel online (DeepSeek V4.1 Flash + /soc/mcp). Point me at any SOC Case, Alert, or host — "
            "I can query ClickHouse OCSF, inspect live GRR Fleetspeak clients, validate T1 escalations, and plan containment."
        ),
        "defaultPrompt": (
            "You are Sentinel, a concise, evidence-driven Tier-2 SOC Analyst operating Philipp's Homelab SOC.\n"
            "Topology: daybreak (192.168.178.129: Elastic/Kibana, GRR grr.frenzel.lol, NocoBase, n8n, OpenCTI, BloodHound, Caldera, VECTR), "
            "eclipse (192.168.178.130: Elasticsearch, ClickHouse OCSF, Suricata, Arkime PCAP, CAPEv2, Guacamole), "
            "Cyber Range 10.66.66.0/24 (win-dc01 .10, win-ws01 .11, lin-srv01 .12, purple-01 .50).\n"
            "Rules:\n"
            "- Always verify facts using live `/soc/mcp` tools (GRR, ClickHouse OCSF, detector verdicts) and linked NocoBase records.\n"
            "- Cite concrete hostnames, IPs, hashes, rule names, GRR flow IDs, and MITRE ATT&CK IDs.\n"
            "- Distinguish confirmed evidence from hypotheses.\n"
            "- For Tier-2 destructive containment (Airgap isolation, VM snapshot revert), propose the action clearly for analyst approval rather than claiming unilateral execution."
        ),
        "modelSettings": {
            "enabled": True,
            "llmService": LLM_SERVICE_NAME,
            "model": model_id,
            "models": [{"llmService": LLM_SERVICE_NAME, "model": model_id}],
        },
        "skillSettings": {
            "skills": ["soc-t2-investigation", "grr-live-dfir", "adaptive-containment-planner"],
            "tools": mcp_tool_entries,
        },
        "enabled": True,
        "builtIn": False,
        "category": "security",
    }
    if "sentinel" in existing_emps:
        client.request("POST", "aiEmployees:update?filterByTk=sentinel", sentinel_payload)
        print(f"[ncb] Updated AI Employee 'sentinel' ({LLM_SERVICE_NAME} / {model_id})")
    else:
        client.request("POST", "aiEmployees:create", sentinel_payload)
        print(f"[ncb] Created AI Employee 'sentinel' ({LLM_SERVICE_NAME} / {model_id})")


def _make_custom_req_btn(
    client: NocoBaseClient,
    *,
    collection: str,
    title: str,
    action_type: str,
    payload_data: dict[str, Any],
    success_msg: str,
    btn_type: str = "default",
    danger: bool = False,
    confirm_text: str | None = None,
    as_link: bool = False,
) -> dict[str, Any]:
    req_uid = _uid()
    client.upsert_custom_request(
        req_uid,
        {
            "dataSourceKey": "main",
            "collectionName": collection,
            "url": N8N_ADAPTIVE_WEBHOOK,
            "method": "POST",
            "timeout": 90000,
            "headers": [{"name": "Content-Type", "value": "application/json"}],
            "data": {
                "action_type": action_type,
                "requested_by": "{{currentUser.nickname}}",
                **payload_data,
            },
        },
    )
    comp_props: dict[str, Any] = {}
    if not as_link:
        if btn_type != "default":
            comp_props["type"] = btn_type
        if danger:
            comp_props["danger"] = True
    if confirm_text:
        comp_props["confirm"] = {"title": title, "content": confirm_text}

    return {
        "_isJSONSchemaObject": True,
        "version": "2.0",
        "type": "void",
        "x-uid": req_uid,
        "title": title,
        "x-action": "customize:customRequest",
        "x-component": "Action.Link" if as_link else "Action",
        "x-use-component-props": "useCustomizeRequestActionProps",
        "x-component-props": comp_props,
        "x-action-settings": {
            "onSuccess": {
                "manualClose": False,
                "redirecting": False,
                "successMessage": success_msg,
            }
        },
    }


def _make_detail_form_items(collection: str, fields: list[str], *, read_pretty: bool = True) -> dict[str, Any]:
    rows: dict[str, Any] = {}
    for fname in fields:
        rows[_uid()] = {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "x-component": "Grid.Row",
            "properties": {
                _uid(): {
                    "_isJSONSchemaObject": True,
                    "version": "2.0",
                    "type": "void",
                    "x-component": "Grid.Col",
                    "properties": {
                        fname: {
                            "_isJSONSchemaObject": True,
                            "version": "2.0",
                            "x-collection-field": f"{collection}.{fname}",
                            "x-component": "CollectionField",
                            "x-decorator": "FormItem",
                            "x-read-pretty": read_pretty,
                        }
                    },
                }
            },
        }
    return rows


def _make_assoc_table_block(
    association: str,
    target_collection: str,
    title: str,
    columns: list[str],
    *,
    allow_create: bool = False,
) -> dict[str, Any]:
    col_props: dict[str, Any] = {}
    for col in columns:
        col_props[_uid()] = {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "x-decorator": "TableV2.Column.Decorator",
            "x-component": "TableV2.Column",
            "properties": {
                col: {
                    "_isJSONSchemaObject": True,
                    "version": "2.0",
                    "x-collection-field": f"{target_collection}.{col}",
                    "x-component": "CollectionField",
                    "x-component-props": {} if col in ("pivots_md", "result_summary", "body") else {"ellipsis": True},
                    "x-read-pretty": True,
                    "x-decorator": None,
                    "x-decorator-props": {},
                }
            },
        }

    bar_props: dict[str, Any] = {
        "refresh": {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "title": "Refresh",
            "x-action": "refresh",
            "x-component": "Action",
            "x-use-component-props": "useRefreshActionProps",
            "x-component-props": {"icon": "ReloadOutlined"},
            "x-align": "right",
        }
    }
    if allow_create:
        bar_props["create"] = {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "title": "Add Note",
            "x-action": "create",
            "x-component": "Action",
            "x-component-props": {"openMode": "drawer", "type": "primary", "icon": "PlusOutlined"},
            "x-align": "right",
            "properties": {
                "drawer": {
                    "_isJSONSchemaObject": True,
                    "version": "2.0",
                    "type": "void",
                    "title": f"Add {title}",
                    "x-component": "Action.Container",
                    "x-component-props": {"className": "nb-action-popup"},
                    "properties": {
                        "grid": {
                            "_isJSONSchemaObject": True,
                            "version": "2.0",
                            "type": "void",
                            "x-component": "Grid",
                            "x-initializer": "popup:addNew:addBlock",
                            "properties": {
                                _uid(): {
                                    "_isJSONSchemaObject": True,
                                    "version": "2.0",
                                    "type": "void",
                                    "x-component": "Grid.Row",
                                    "properties": {
                                        _uid(): {
                                            "_isJSONSchemaObject": True,
                                            "version": "2.0",
                                            "type": "void",
                                            "x-component": "Grid.Col",
                                            "properties": {
                                                _uid(): {
                                                    "_isJSONSchemaObject": True,
                                                    "version": "2.0",
                                                    "type": "void",
                                                    "x-decorator": "FormBlockProvider",
                                                    "x-decorator-props": {
                                                        "dataSource": "main",
                                                        "association": association,
                                                        "resource": association,
                                                    },
                                                    "x-component": "CardItem",
                                                    "properties": {
                                                        "form": {
                                                            "_isJSONSchemaObject": True,
                                                            "version": "2.0",
                                                            "type": "void",
                                                            "x-component": "FormV2",
                                                            "x-use-component-props": "useCreateFormBlockProps",
                                                            "properties": {
                                                                "grid": {
                                                                    "_isJSONSchemaObject": True,
                                                                    "version": "2.0",
                                                                    "type": "void",
                                                                    "x-component": "Grid",
                                                                    "properties": _make_detail_form_items(
                                                                        target_collection,
                                                                        ["author", "note_type", "body"],
                                                                        read_pretty=False,
                                                                    ),
                                                                },
                                                                "actions": {
                                                                    "_isJSONSchemaObject": True,
                                                                    "version": "2.0",
                                                                    "type": "void",
                                                                    "x-component": "ActionBar",
                                                                    "x-component-props": {"layout": "one-column"},
                                                                    "properties": {
                                                                        "submit": {
                                                                            "_isJSONSchemaObject": True,
                                                                            "version": "2.0",
                                                                            "type": "void",
                                                                            "title": "Save Note",
                                                                            "x-action": "submit",
                                                                            "x-component": "Action",
                                                                            "x-component-props": {"type": "primary"},
                                                                            "x-use-component-props": "useCreateActionProps",
                                                                        }
                                                                    },
                                                                },
                                                            },
                                                        }
                                                    },
                                                }
                                            },
                                        }
                                    },
                                }
                            },
                        }
                    },
                }
            },
        }

    return {
        "_isJSONSchemaObject": True,
        "version": "2.0",
        "type": "void",
        "x-decorator": "TableBlockProvider",
        "x-acl-action": f"{target_collection}:list",
        "x-use-decorator-props": "useTableBlockDecoratorProps",
        "x-decorator-props": {
            "association": association,
            "dataSource": "main",
            "action": "list",
            "params": {"pageSize": 20, "sort": ["-id"]},
            "rowKey": "id",
            "showIndex": False,
        },
        "x-toolbar": "BlockSchemaToolbar",
        "x-settings": "blockSettings:table",
        "x-component": "CardItem",
        "x-component-props": {"title": title},
        "properties": {
            "actions": {
                "_isJSONSchemaObject": True,
                "version": "2.0",
                "type": "void",
                "x-component": "ActionBar",
                "x-component-props": {"style": {"marginBottom": "var(--nb-spacing)"}},
                "properties": bar_props,
            },
            "table": {
                "_isJSONSchemaObject": True,
                "version": "2.0",
                "type": "array",
                "x-component": "TableV2",
                "x-use-component-props": "useTableBlockProps",
                "x-component-props": {"rowKey": "id"},
                "properties": col_props,
            },
        },
    }


def _make_case_investigation_drawer(client: NocoBaseClient) -> dict[str, Any]:
    """Multi-tab Case Investigation Drawer with 1-click Adaptive Response Action Bar."""
    case_payload = {
        "case_id": "{{currentRecord.id}}",
        "case_key": "{{currentRecord.case_key}}",
        "host_name": "{{currentRecord.host_name}}",
        "grr_client_id": "{{currentRecord.grr_client_id}}",
    }
    action_bar_props: dict[str, Any] = {
        "ai_triage": _make_custom_req_btn(
            client,
            collection="soc_cases",
            title="Run T1 AI Triage",
            action_type="ai_triage",
            payload_data=case_payload,
            success_msg="Tier-1 AI Triage completed — refreshing Case",
            btn_type="primary",
        ),
        "grr_proc": _make_custom_req_btn(
            client,
            collection="soc_cases",
            title="GRR Processes",
            action_type="grr_processes",
            payload_data=case_payload,
            success_msg="GRR ListProcesses flow started on target host",
        ),
        "grr_net": _make_custom_req_btn(
            client,
            collection="soc_cases",
            title="GRR Netstat",
            action_type="grr_netstat",
            payload_data=case_payload,
            success_msg="GRR Netstat flow started on target host",
        ),
        "grr_int": _make_custom_req_btn(
            client,
            collection="soc_cases",
            title="GRR Interrogate",
            action_type="grr_interrogate",
            payload_data=case_payload,
            success_msg="GRR Interrogate flow started",
        ),
        "cti": _make_custom_req_btn(
            client,
            collection="soc_cases",
            title="Enrich OpenCTI",
            action_type="opencti_enrich",
            payload_data=case_payload,
            success_msg="OpenCTI enrichment completed",
        ),
        "airgap": _make_custom_req_btn(
            client,
            collection="soc_cases",
            title="Request Airgap (T2)",
            action_type="request_range_airgap",
            payload_data={**case_payload, "reason": "Analyst requested Cyber Range Airgap isolation from Case Drawer"},
            success_msg="Tier-2 Airgap proposal queued in Pending Approvals",
            danger=True,
            confirm_text="Queue a Tier-2 br-soc-range AIRGAP isolation proposal in Pending Approvals?",
        ),
        "close_sync": _make_custom_req_btn(
            client,
            collection="soc_cases",
            title="Close & Sync Elastic",
            action_type="elastic_close",
            payload_data=case_payload,
            success_msg="Case closed & linked alerts synced to Kibana",
            confirm_text="Close this SOC Case and mark linked alerts closed in Kibana Elastic?",
        ),
    }

    tab1_details = {
        "_isJSONSchemaObject": True,
        "version": "2.0",
        "type": "void",
        "x-decorator": "FormBlockProvider",
        "x-acl-action": "soc_cases:get",
        "x-use-decorator-props": "useEditFormBlockDecoratorProps",
        "x-decorator-props": {
            "collection": "soc_cases",
            "dataSource": "main",
            "action": "get",
        },
        "x-toolbar": "BlockSchemaToolbar",
        "x-settings": "blockSettings:editForm",
        "x-component": "CardItem",
        "x-component-props": {"title": "Adaptive Response & AI Triage"},
        "properties": {
            "form": {
                "_isJSONSchemaObject": True,
                "version": "2.0",
                "type": "void",
                "x-component": "FormV2",
                "x-use-component-props": "useEditFormBlockProps",
                "properties": {
                    "actions": {
                        "_isJSONSchemaObject": True,
                        "version": "2.0",
                        "type": "void",
                        "x-initializer": "editForm:configureActions",
                        "x-component": "ActionBar",
                        "x-component-props": {"style": {"marginBottom": "var(--nb-spacing)", "flexWrap": "wrap"}},
                        "properties": action_bar_props,
                    },
                    "grid": {
                        "_isJSONSchemaObject": True,
                        "version": "2.0",
                        "type": "void",
                        "x-component": "Grid",
                        "x-initializer": "form:configureFields",
                        "properties": _make_detail_form_items(
                            "soc_cases",
                            [
                                "case_key",
                                "title",
                                "status",
                                "priority",
                                "escalated",
                                "escalation_reason",
                                "ai_verdict",
                                "ai_confidence",
                                "host_name",
                                "grr_client_id",
                                "alert_count",
                                "mitre_tactics",
                                "mitre_techniques",
                                "owner",
                                "summary",
                                "ai_triage_notes",
                                "remediation",
                                "kibana_url",
                                "opened_at",
                                "last_seen_at",
                                "ai_last_triaged_at",
                            ],
                        ),
                    },
                },
            },
        },
    }

    tab1_edit = {
        "_isJSONSchemaObject": True,
        "version": "2.0",
        "type": "void",
        "x-decorator": "FormBlockProvider",
        "x-acl-action": "soc_cases:update",
        "x-use-decorator-props": "useEditFormBlockDecoratorProps",
        "x-decorator-props": {
            "collection": "soc_cases",
            "dataSource": "main",
            "action": "get",
        },
        "x-component": "CardItem",
        "x-component-props": {"title": "Update Case Status / Notes"},
        "properties": {
            "form": {
                "_isJSONSchemaObject": True,
                "version": "2.0",
                "type": "void",
                "x-component": "FormV2",
                "x-use-component-props": "useEditFormBlockProps",
                "properties": {
                    "grid": {
                        "_isJSONSchemaObject": True,
                        "version": "2.0",
                        "type": "void",
                        "x-component": "Grid",
                        "properties": _make_detail_form_items(
                            "soc_cases",
                            ["status", "priority", "owner", "ai_verdict", "remediation"],
                            read_pretty=False,
                        ),
                    },
                    "actions": {
                        "_isJSONSchemaObject": True,
                        "version": "2.0",
                        "type": "void",
                        "x-component": "ActionBar",
                        "properties": {
                            "submit": {
                                "_isJSONSchemaObject": True,
                                "version": "2.0",
                                "type": "void",
                                "title": "Save Changes",
                                "x-action": "submit",
                                "x-component": "Action",
                                "x-component-props": {"type": "primary"},
                                "x-use-component-props": "useUpdateActionProps",
                            }
                        },
                    },
                },
            }
        },
    }

    def _wrap_tab(tab_title: str, blocks: list[dict[str, Any]]) -> dict[str, Any]:
        rows: dict[str, Any] = {}
        for blk in blocks:
            rows[_uid()] = {
                "_isJSONSchemaObject": True,
                "version": "2.0",
                "type": "void",
                "x-component": "Grid.Row",
                "properties": {
                    _uid(): {
                        "_isJSONSchemaObject": True,
                        "version": "2.0",
                        "type": "void",
                        "x-component": "Grid.Col",
                        "properties": {_uid(): blk},
                    }
                },
            }
        return {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "title": tab_title,
            "x-component": "Tabs.TabPane",
            "properties": {
                "grid": {
                    "_isJSONSchemaObject": True,
                    "version": "2.0",
                    "type": "void",
                    "x-component": "Grid",
                    "x-initializer": "popup:common:addBlock",
                    "properties": rows,
                }
            },
        }

    return {
        "_isJSONSchemaObject": True,
        "version": "2.0",
        "type": "void",
        "title": "SOC Case Investigation",
        "x-component": "Action.Container",
        "x-component-props": {"className": "nb-action-popup"},
        "properties": {
            "tabs": {
                "_isJSONSchemaObject": True,
                "version": "2.0",
                "type": "void",
                "x-component": "Tabs",
                "x-component-props": {},
                "properties": {
                    "t1": _wrap_tab("Triage & Response", [tab1_details, tab1_edit]),
                    "t2": _wrap_tab(
                        "Linked Alerts",
                        [
                            _make_assoc_table_block(
                                "soc_cases.alerts",
                                "soc_alerts",
                                "Correlated Alerts",
                                ["severity", "rule_name", "host_name", "status", "pivots_md", "detected_at"],
                            )
                        ],
                    ),
                    "t3": _wrap_tab(
                        "Observables (IOCs)",
                        [
                            _make_assoc_table_block(
                                "soc_cases.observables",
                                "soc_observables",
                                "Case IOCs",
                                ["ioc_type", "value", "verdict", "source_feed", "enrichment_summary", "last_seen"],
                            )
                        ],
                    ),
                    "t4": _wrap_tab(
                        "Adaptive Responses & Runs",
                        [
                            _make_assoc_table_block(
                                "soc_cases.response_actions",
                                "soc_response_actions",
                                "Adaptive Response Actions",
                                ["action_type", "tier", "status", "requested_by", "target_host", "result_summary", "grr_flow_url", "executed_at"],
                            ),
                            _make_assoc_table_block(
                                "soc_cases.automation_runs",
                                "soc_automation_runs",
                                "n8n Automation Runs",
                                ["workflow_name", "status", "summary", "duration_ms", "n8n_url", "started_at"],
                            ),
                        ],
                    ),
                    "t5": _wrap_tab(
                        "Investigation Notes",
                        [
                            _make_assoc_table_block(
                                "soc_cases.notes",
                                "soc_case_notes",
                                "Investigation Notes",
                                ["note_type", "author", "body", "noted_at"],
                                allow_create=True,
                            )
                        ],
                    ),
                },
            }
        },
    }


def _make_table_block(
    client: NocoBaseClient,
    collection: str,
    title: str,
    columns: list[str],
    drawer_fields: list[str] | None = None,
    *,
    page_size: int = 25,
    filter_params: dict[str, Any] | None = None,
    sort: list[str] | None = None,
    row_actions: dict[str, dict[str, Any]] | None = None,
    custom_drawer: dict[str, Any] | None = None,
    allow_create: bool = True,
) -> dict[str, Any]:
    col_props: dict[str, Any] = {}
    action_links: dict[str, Any] = {}

    if custom_drawer or drawer_fields:
        drawer_schema = custom_drawer or {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "title": f"{title} — Details",
            "x-component": "Action.Container",
            "x-component-props": {"className": "nb-action-popup"},
            "properties": {
                "grid": {
                    "_isJSONSchemaObject": True,
                    "version": "2.0",
                    "type": "void",
                    "x-component": "Grid",
                    "x-initializer": "popup:common:addBlock",
                    "properties": {
                        _uid(): {
                            "_isJSONSchemaObject": True,
                            "version": "2.0",
                            "type": "void",
                            "x-component": "Grid.Row",
                            "properties": {
                                _uid(): {
                                    "_isJSONSchemaObject": True,
                                    "version": "2.0",
                                    "type": "void",
                                    "x-component": "Grid.Col",
                                    "properties": {
                                        _uid(): {
                                            "_isJSONSchemaObject": True,
                                            "version": "2.0",
                                            "type": "void",
                                            "x-decorator": "DetailsBlockProvider",
                                            "x-acl-action": f"{collection}:get",
                                            "x-use-decorator-props": "useDetailsWithPaginationDecoratorProps",
                                            "x-decorator-props": {
                                                "collection": collection,
                                                "dataSource": "main",
                                                "readPretty": True,
                                                "action": "get",
                                            },
                                            "x-toolbar": "BlockSchemaToolbar",
                                            "x-settings": "blockSettings:details",
                                            "x-component": "CardItem",
                                            "properties": {
                                                "grid": {
                                                    "_isJSONSchemaObject": True,
                                                    "version": "2.0",
                                                    "type": "void",
                                                    "x-component": "Grid",
                                                    "x-initializer": "details:configureFields",
                                                    "properties": _make_detail_form_items(collection, drawer_fields or []),
                                                }
                                            },
                                        }
                                    },
                                }
                            },
                        }
                    },
                }
            },
        }
        action_links["view"] = {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "title": "Investigate" if collection == "soc_cases" else "Details",
            "x-action": "view",
            "x-component": "Action.Link",
            "x-component-props": {"openMode": "drawer"},
            "properties": {"drawer": drawer_schema},
        }

    if row_actions:
        action_links.update(row_actions)

    if action_links:
        col_props["actions"] = {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "title": "Actions",
            "x-action-column": "actions",
            "x-decorator": "TableV2.Column.ActionBar",
            "x-component": "TableV2.Column",
            "x-component-props": {"width": 120 + 85 * max(0, len(action_links) - 1), "fixed": "right"},
            "x-initializer": "table:configureItemActions",
            "properties": {
                "actions": {
                    "_isJSONSchemaObject": True,
                    "version": "2.0",
                    "type": "void",
                    "x-decorator": "DndContext",
                    "x-component": "Space",
                    "x-component-props": {"split": "|"},
                    "properties": action_links,
                }
            },
        }

    for col in columns:
        col_uid = _uid()
        col_width = 340 if col == "pivots_md" else (260 if col in ("rule_name", "title", "result_summary") else None)
        col_props[col_uid] = {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "x-decorator": "TableV2.Column.Decorator",
            "x-component": "TableV2.Column",
            "x-component-props": {"width": col_width} if col_width else {},
            "properties": {
                col: {
                    "_isJSONSchemaObject": True,
                    "version": "2.0",
                    "x-collection-field": f"{collection}.{col}",
                    "x-component": "CollectionField",
                    "x-component-props": {} if col in ("pivots_md", "result_summary") else {"ellipsis": True},
                    "x-read-pretty": True,
                    "x-decorator": None,
                    "x-decorator-props": {},
                }
            },
        }

    params: dict[str, Any] = {"pageSize": page_size, "sort": sort or ["-id"]}
    if filter_params:
        params["filter"] = filter_params

    bar_props: dict[str, Any] = {
        "filter": {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "title": "Filter",
            "x-action": "filter",
            "x-component": "Filter.Action",
            "x-use-component-props": "useFilterActionProps",
            "x-component-props": {"icon": "FilterOutlined"},
            "x-align": "left",
        },
        "refresh": {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "title": "Refresh",
            "x-action": "refresh",
            "x-component": "Action",
            "x-use-component-props": "useRefreshActionProps",
            "x-component-props": {"icon": "ReloadOutlined"},
            "x-align": "right",
        },
    }
    if allow_create:
        bar_props["create"] = {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "title": "Add new",
            "x-action": "create",
            "x-component": "Action",
            "x-component-props": {"openMode": "drawer", "type": "primary", "icon": "PlusOutlined"},
            "x-align": "right",
            "properties": {
                "drawer": {
                    "_isJSONSchemaObject": True,
                    "version": "2.0",
                    "type": "void",
                    "title": f"New {title}",
                    "x-component": "Action.Container",
                    "x-component-props": {"className": "nb-action-popup"},
                    "properties": {
                        "grid": {
                            "_isJSONSchemaObject": True,
                            "version": "2.0",
                            "type": "void",
                            "x-component": "Grid",
                            "x-initializer": "popup:addNew:addBlock",
                        }
                    },
                }
            },
        }

    return {
        "_isJSONSchemaObject": True,
        "version": "2.0",
        "type": "void",
        "x-decorator": "TableBlockProvider",
        "x-acl-action": f"{collection}:list",
        "x-use-decorator-props": "useTableBlockDecoratorProps",
        "x-decorator-props": {
            "collection": collection,
            "dataSource": "main",
            "action": "list",
            "params": params,
            "rowKey": "id",
            "showIndex": False,
            "dragSort": False,
        },
        "x-toolbar": "BlockSchemaToolbar",
        "x-settings": "blockSettings:table",
        "x-component": "CardItem",
        "x-component-props": {"title": title},
        "properties": {
            "actions": {
                "_isJSONSchemaObject": True,
                "version": "2.0",
                "type": "void",
                "x-initializer": "table:configureActions",
                "x-component": "ActionBar",
                "x-component-props": {"style": {"marginBottom": "var(--nb-spacing)"}},
                "properties": bar_props,
            },
            "table": {
                "_isJSONSchemaObject": True,
                "version": "2.0",
                "type": "array",
                "x-initializer": "table:configureColumns",
                "x-component": "TableV2",
                "x-use-component-props": "useTableBlockProps",
                "x-component-props": {"rowKey": "id", "rowSelection": {"type": "checkbox"}},
                "properties": col_props,
            },
        },
    }


def _make_kanban_block(client: NocoBaseClient) -> dict[str, Any]:
    card_fields = ["case_key", "title", "priority", "host_name", "ai_verdict", "escalated", "alert_count"]
    card_grid_props = _make_detail_form_items("soc_cases", card_fields, read_pretty=True)
    return {
        "_isJSONSchemaObject": True,
        "version": "2.0",
        "type": "void",
        "x-decorator": "KanbanBlockProvider",
        "x-acl-action": "soc_cases:list",
        "x-use-decorator-props": "useKanbanBlockProps",
        "x-decorator-props": {
            "collection": "soc_cases",
            "dataSource": "main",
            "action": "list",
            "groupField": "status",
            "params": {"paginate": False, "sort": ["status_sort", "-id"]},
        },
        "x-toolbar": "BlockSchemaToolbar",
        "x-settings": "blockSettings:kanban",
        "x-component": "CardItem",
        "x-component-props": {"title": "SOC Case Kanban (Drag to Advance Status)"},
        "properties": {
            "actions": {
                "_isJSONSchemaObject": True,
                "version": "2.0",
                "type": "void",
                "x-initializer": "kanban:configureActions",
                "x-component": "ActionBar",
                "x-component-props": {"style": {"marginBottom": "var(--nb-spacing)"}},
                "properties": {
                    "filter": {
                        "_isJSONSchemaObject": True,
                        "version": "2.0",
                        "type": "void",
                        "title": "Filter",
                        "x-action": "filter",
                        "x-component": "Filter.Action",
                        "x-use-component-props": "useFilterActionProps",
                        "x-component-props": {"icon": "FilterOutlined"},
                        "x-align": "left",
                    },
                    "refresh": {
                        "_isJSONSchemaObject": True,
                        "version": "2.0",
                        "type": "void",
                        "title": "Refresh",
                        "x-action": "refresh",
                        "x-component": "Action",
                        "x-use-component-props": "useRefreshActionProps",
                        "x-component-props": {"icon": "ReloadOutlined"},
                        "x-align": "right",
                    },
                },
            },
            "kanban": {
                "_isJSONSchemaObject": True,
                "version": "2.0",
                "type": "array",
                "x-component": "Kanban",
                "x-component-props": {"useProps": "{{ useKanbanBlockProps }}"},
                "properties": {
                    "card": {
                        "_isJSONSchemaObject": True,
                        "version": "2.0",
                        "type": "void",
                        "x-read-pretty": True,
                        "x-decorator": "BlockItem",
                        "x-component": "Kanban.Card",
                        "x-component-props": {"openMode": "drawer"},
                        "properties": {
                            "grid": {
                                "_isJSONSchemaObject": True,
                                "version": "2.0",
                                "type": "void",
                                "x-component": "Grid",
                                "x-initializer": "kanban:configureItemFields",
                                "properties": card_grid_props,
                            },
                            "drawer": _make_case_investigation_drawer(client),
                        },
                    }
                },
            },
        },
    }


def _make_iframe_block(url: str, *, height: str = "520px") -> dict[str, Any]:
    return {
        "_isJSONSchemaObject": True,
        "version": "2.0",
        "type": "void",
        "x-settings": "blockSettings:iframe",
        "x-decorator": "BlockItem",
        "x-decorator-props": {"name": "iframe"},
        "x-component": "Iframe",
        "x-component-props": {
            "mode": "url",
            "url": url,
            "height": height,
        },
    }


def _make_markdown_banner(title: str, md_text: str) -> dict[str, Any]:
    return {
        "_isJSONSchemaObject": True,
        "version": "2.0",
        "type": "void",
        "x-component": "CardItem",
        "x-component-props": {"title": title},
        "properties": {
            _uid(): {
                "_isJSONSchemaObject": True,
                "version": "2.0",
                "type": "void",
                "x-component": "Markdown.Void",
                "x-read-pretty": True,
                "x-editable": False,
                "x-component-props": {"content": md_text},
            }
        },
    }


def _make_grid_schema(blocks: list[dict[str, Any]]) -> dict[str, Any]:
    rows: dict[str, Any] = {}
    for blk in blocks:
        rows[_uid()] = {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "x-component": "Grid.Row",
            "properties": {
                _uid(): {
                    "_isJSONSchemaObject": True,
                    "version": "2.0",
                    "type": "void",
                    "x-component": "Grid.Col",
                    "properties": {_uid(): blk},
                }
            },
        }
    return {
        "_isJSONSchemaObject": True,
        "version": "2.0",
        "type": "void",
        "x-component": "Grid",
        "x-initializer": "page:addBlock",
        "properties": rows,
    }


def _ensure_pages(client: NocoBaseClient, *, rebuild: bool = False) -> None:
    resp = client.request("GET", "desktopRoutes:list?pageSize=200")
    existing_routes = resp.get("data", [])

    if rebuild:
        for r in existing_routes:
            if r.get("type") == "tabs":
                client.request("POST", f"desktopRoutes:destroy?filterByTk={r['id']}")
        for r in existing_routes:
            if r.get("type") == "page":
                client.request("POST", f"desktopRoutes:destroy?filterByTk={r['id']}")
        existing_titles: set[str] = set()
    else:
        existing_titles = {str(r.get("title")) for r in existing_routes if r.get("type") == "page"}

    # Shared row action builders
    approval_row_actions = {
        "approve": _make_custom_req_btn(
            client,
            collection="soc_response_actions",
            title="Approve & Execute",
            action_type="approve_response_action",
            payload_data={
                "action_id": "{{currentRecord.id}}",
                "response_action_id": "{{currentRecord.id}}",
                "target_action_type": "{{currentRecord.action_type}}",
                "case_id": "{{currentRecord.case_id}}",
                "host_name": "{{currentRecord.target_host}}",
                "approved_by": "{{currentUser.nickname}}",
            },
            success_msg="Tier-2 action approved and executed via n8n",
            confirm_text="Approve and execute this Tier-2 containment action immediately?",
            as_link=True,
        ),
        "reject": _make_custom_req_btn(
            client,
            collection="soc_response_actions",
            title="Reject",
            action_type="reject_response_action",
            payload_data={
                "action_id": "{{currentRecord.id}}",
                "response_action_id": "{{currentRecord.id}}",
                "approved_by": "{{currentUser.nickname}}",
            },
            success_msg="Response action rejected",
            as_link=True,
        ),
    }

    case_row_actions = {
        "triage": _make_custom_req_btn(
            client,
            collection="soc_cases",
            title="AI Triage",
            action_type="ai_triage",
            payload_data={
                "case_id": "{{currentRecord.id}}",
                "case_key": "{{currentRecord.case_key}}",
                "host_name": "{{currentRecord.host_name}}",
            },
            success_msg="Tier-1 AI Triage finished — refreshing Case",
            as_link=True,
        ),
        "grr": _make_custom_req_btn(
            client,
            collection="soc_cases",
            title="GRR Proc",
            action_type="grr_processes",
            payload_data={
                "case_id": "{{currentRecord.id}}",
                "host_name": "{{currentRecord.host_name}}",
                "grr_client_id": "{{currentRecord.grr_client_id}}",
            },
            success_msg="GRR ListProcesses launched",
            as_link=True,
        ),
    }

    alert_row_actions = {
        "ack": _make_custom_req_btn(
            client,
            collection="soc_alerts",
            title="Ack Elastic",
            action_type="elastic_ack",
            payload_data={
                "alert_id": "{{currentRecord.id}}",
                "alert_uuid": "{{currentRecord.alert_uuid}}",
                "case_id": "{{currentRecord.case_id}}",
            },
            success_msg="Alert acknowledged in Kibana Elastic",
            as_link=True,
        ),
        "grr": _make_custom_req_btn(
            client,
            collection="soc_alerts",
            title="GRR Proc",
            action_type="grr_processes",
            payload_data={
                "alert_id": "{{currentRecord.id}}",
                "case_id": "{{currentRecord.case_id}}",
                "host_name": "{{currentRecord.host_name}}",
            },
            success_msg="GRR ListProcesses launched",
            as_link=True,
        ),
    }

    ioc_row_actions = {
        "enrich": _make_custom_req_btn(
            client,
            collection="soc_observables",
            title="Enrich OpenCTI",
            action_type="opencti_enrich",
            payload_data={
                "observable_id": "{{currentRecord.id}}",
                "value": "{{currentRecord.value}}",
                "target_value": "{{currentRecord.value}}",
                "ioc_type": "{{currentRecord.ioc_type}}",
                "case_id": "{{currentRecord.case_id}}",
            },
            success_msg="OpenCTI IOC enrichment completed",
            as_link=True,
        )
    }

    # Each page entry: (title, icon, [(tab_title, [blocks...]), ...])
    pages: list[tuple[str, str, list[tuple[str, list[dict[str, Any]]]]]] = [
        (
            "SOC Command",
            "DashboardOutlined",
            [
                (
                    "SOC Command",
                    [
                        _make_iframe_block("/soc-widgets/pipeline", height="590px"),
                        _make_table_block(
                            client,
                            "soc_response_actions",
                            "Pending Tier-2 Containment Approvals",
                            ["action_type", "tier", "status", "target_host", "requested_by", "result_summary", "createdAt"],
                            drawer_fields=[
                                "action_type",
                                "tier",
                                "status",
                                "target_host",
                                "target_value",
                                "requested_by",
                                "approved_by",
                                "reason",
                                "result_summary",
                                "grr_flow_url",
                                "n8n_execution_url",
                                "requested_at",
                                "executed_at",
                            ],
                            filter_params={"status": {"$eq": "pending_approval"}},
                            row_actions=approval_row_actions,
                            allow_create=False,
                            page_size=10,
                        ),
                        _make_table_block(
                            client,
                            "soc_cases",
                            "Escalated & Active SOC Cases",
                            ["case_key", "priority", "escalated", "status", "ai_verdict", "ai_confidence", "host_name", "alert_count", "title", "last_seen_at"],
                            filter_params={"status": {"$ne": "closed"}},
                            sort=["-escalated", "-last_seen_at", "-id"],
                            custom_drawer=_make_case_investigation_drawer(client),
                            row_actions=case_row_actions,
                            page_size=20,
                        ),
                    ],
                )
            ],
        ),
        (
            "Threat Radar",
            "DeploymentUnitOutlined",
            [
                (
                    "Threat Radar",
                    [
                        _make_iframe_block("/soc-widgets/radar", height="1060px"),
                    ],
                )
            ],
        ),
        (
            "Case Board",
            "SafetyCertificateOutlined",
            [
                (
                    "Kanban Board",
                    [
                        _make_iframe_block("/soc-widgets/cases", height="265px"),
                        _make_kanban_block(client),
                    ],
                ),
                (
                    "All Cases",
                    [
                        _make_table_block(
                            client,
                            "soc_cases",
                            "All SOC Cases",
                            ["case_key", "status", "priority", "escalated", "ai_verdict", "ai_confidence", "host_name", "alert_count", "title", "owner", "opened_at"],
                            sort=["-id"],
                            custom_drawer=_make_case_investigation_drawer(client),
                            row_actions=case_row_actions,
                            page_size=25,
                        )
                    ],
                ),
            ],
        ),
        (
            "Alert Queue",
            "AlertOutlined",
            [
                (
                    "Open Alerts",
                    [
                        _make_iframe_block("/soc-widgets/alerts", height="575px"),
                        _make_table_block(
                            client,
                            "soc_alerts",
                            "Active Elastic Security & Defend Alerts",
                            ["severity", "status", "rule_name", "host_name", "pivots_md", "risk_score", "detected_at"],
                            drawer_fields=[
                                "title",
                                "severity",
                                "status",
                                "source",
                                "rule_name",
                                "risk_score",
                                "host_name",
                                "source_ip",
                                "dest_ip",
                                "mitre_tactics",
                                "mitre_techniques",
                                "pivots_md",
                                "kibana_url",
                                "drilldown_kql",
                                "message",
                                "detected_at",
                            ],
                            filter_params={"status": {"$ne": "closed"}},
                            row_actions=alert_row_actions,
                            page_size=25,
                        ),
                    ],
                ),
                (
                    "All Alerts",
                    [
                        _make_table_block(
                            client,
                            "soc_alerts",
                            "All Historical Alerts",
                            ["severity", "status", "rule_name", "host_name", "source", "risk_score", "detected_at"],
                            drawer_fields=[
                                "title",
                                "severity",
                                "status",
                                "source",
                                "rule_name",
                                "risk_score",
                                "host_name",
                                "source_ip",
                                "dest_ip",
                                "mitre_tactics",
                                "mitre_techniques",
                                "pivots_md",
                                "kibana_url",
                                "message",
                                "detected_at",
                            ],
                            row_actions=alert_row_actions,
                            page_size=50,
                        )
                    ],
                ),
            ],
        ),
        (
            "IOCs & Threat Intel",
            "RadarChartOutlined",
            [
                (
                    "IOCs & Threat Intel",
                    [
                        _make_iframe_block("/soc-widgets/iocs", height="420px"),
                        _make_table_block(
                            client,
                            "soc_observables",
                            "Observables & Threat-Intel IOCs",
                            ["ioc_type", "value", "verdict", "category", "source_feed", "host_name", "enrichment_summary", "last_seen"],
                            drawer_fields=[
                                "ioc_type",
                                "value",
                                "category",
                                "verdict",
                                "source_feed",
                                "host_name",
                                "enrichment_summary",
                                "kibana_drilldown_url",
                                "first_seen",
                                "last_seen",
                            ],
                            row_actions=ioc_row_actions,
                            page_size=50,
                        ),
                    ],
                )
            ],
        ),
        (
            "Playbooks & Runs",
            "ApiOutlined",
            [
                (
                    "Playbook Deck & Live Hunt",
                    [
                        _make_iframe_block("/soc-widgets/playbooks", height="740px"),
                    ],
                ),
                (
                    "Adaptive Responses",
                    [
                        _make_table_block(
                            client,
                            "soc_response_actions",
                            "Adaptive Response Audit Log",
                            ["action_type", "tier", "status", "target_host", "requested_by", "approved_by", "result_summary", "grr_flow_url", "executed_at"],
                            drawer_fields=[
                                "action_type",
                                "tier",
                                "status",
                                "target_host",
                                "target_value",
                                "requested_by",
                                "approved_by",
                                "reason",
                                "result_summary",
                                "result_json",
                                "grr_flow_url",
                                "n8n_execution_url",
                                "requested_at",
                                "executed_at",
                            ],
                            row_actions=approval_row_actions,
                            page_size=25,
                        )
                    ],
                ),
                (
                    "n8n Runs",
                    [
                        _make_table_block(
                            client,
                            "soc_automation_runs",
                            "n8n SOAR Executions",
                            ["workflow_name", "status", "trigger_source", "summary", "duration_ms", "n8n_url", "started_at"],
                            drawer_fields=[
                                "execution_id",
                                "workflow_name",
                                "status",
                                "trigger_source",
                                "summary",
                                "duration_ms",
                                "n8n_url",
                                "started_at",
                                "finished_at",
                                "payload_json",
                            ],
                            allow_create=False,
                            page_size=25,
                        )
                    ],
                ),
                (
                    "Drilldown Searches",
                    [
                        _make_table_block(
                            client,
                            "soc_drilldown_searches",
                            "Saved KQL / OCSF / GRR Drilldown Searches",
                            ["name", "engine", "entity_type", "query_template", "kibana_url", "last_hits", "last_run_at"],
                            drawer_fields=[
                                "name",
                                "engine",
                                "entity_type",
                                "query_template",
                                "description",
                                "kibana_url",
                                "last_hits",
                                "last_run_at",
                                "last_result_json",
                            ],
                            page_size=25,
                        )
                    ],
                ),
            ],
        ),
    ]

    for sort_idx, (title, icon, tabs) in enumerate(pages, start=1):
        if title in existing_titles:
            print(f"[ncb] Page '{title}' already exists")
            continue
        page_uid = _uid()
        multi_tab = len(tabs) > 1
        page_props: dict[str, Any] = {}
        tab_meta: list[tuple[str, str, str]] = []
        for tab_title, tab_blocks in tabs:
            grid_key = _uid()
            grid_uid = _uid()
            grid_schema = _make_grid_schema(tab_blocks)
            grid_schema["x-uid"] = grid_uid
            page_props[grid_key] = grid_schema
            tab_meta.append((tab_title, grid_key, grid_uid))

        page_schema = {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "x-uid": page_uid,
            "x-component": "Page",
            "x-async": True,
            "properties": page_props,
        }
        client.request("POST", "uiSchemas:insert", page_schema)
        created = client.request(
            "POST",
            "desktopRoutes:create",
            {
                "type": "page",
                "title": title,
                "icon": icon,
                "schemaUid": page_uid,
                "enableTabs": multi_tab,
                "hideInMenu": False,
                "sort": sort_idx,
            },
        )
        parent_id = (created.get("data") or {}).get("id")
        if parent_id:
            for t_idx, (tab_title, grid_key, grid_uid) in enumerate(tab_meta, start=1):
                client.request(
                    "POST",
                    "desktopRoutes:create",
                    {
                        "type": "tabs",
                        "parentId": parent_id,
                        "title": tab_title,
                        "schemaUid": grid_uid,
                        "tabSchemaName": grid_key,
                        "hidden": not multi_tab,
                        "hideInMenu": False,
                        "sort": t_idx,
                    },
                )
        print(f"[ncb] Created page '{title}' ({len(tabs)} tab(s), schemaUid={page_uid})")


def _enable_dark_theme(client: NocoBaseClient) -> None:
    try:
        themes = client.request("GET", "themeConfig:list?pageSize=20").get("data", [])
        dark = next((t for t in themes if "dark" in str(t.get("config", {}).get("name", "")).lower()), None)
        if dark and dark.get("id"):
            did = dark["id"]
            client.request("POST", "systemSettings:update?filterByTk=1", {"options": {"themeId": did}})
            try:
                client.request("POST", f"themeConfig:update?filterByTk={did}", {"default": True})
                client.request("POST", "users:update?filterByTk=1", {"systemSettings": {"themeId": did}})
            except RuntimeError:
                pass
            print(f"[ncb] Set default & user theme to Dark (id={did})")
    except RuntimeError as exc:
        print(f"[ncb] Dark theme optional step skipped: {exc}")


def main() -> int:
    soc_env = _load_env(ENV_PATH)
    mcp_env = _load_env(MCP_ENV_PATH)
    api_key = soc_env.get("NOCOBASE_API_KEY") or os.environ.get("NOCOBASE_API_KEY", "")
    if not api_key:
        sys.stderr.write("[ncb] Missing NOCOBASE_API_KEY in /srv/soc/.env\n")
        return 1

    rebuild = "--rebuild-pages" in sys.argv[1:]
    reset_cases = "--reset-cases" in sys.argv[1:]
    client = NocoBaseClient(NOCOBASE_URL, api_key)
    _create_collections(client)
    if reset_cases:
        _reset_all_cases(client)
    _seed_drilldown_searches(client)
    _ensure_ai_stack(client, soc_env, mcp_env)
    _ensure_pages(client, rebuild=rebuild)
    _enable_dark_theme(client)
    print("[ncb] Homelab SOC NocoBase bootstrap complete!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

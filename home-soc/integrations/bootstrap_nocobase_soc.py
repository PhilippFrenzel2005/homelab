"""Idempotent bootstrap for the Homelab SOC Workbench inside NocoBase 2.2+.

Creates:
- 5 relational SOC collections (`soc_cases`, `soc_alerts`, `soc_observables`,
  `soc_automation_runs`, `soc_drilldown_searches`) with full bidirectional relations.
- 6 ready-to-use Elasticsearch / ClickHouse drilldown search templates.
- A custom `sentinel` SOC Analyst AI Employee (`@nocobase/plugin-ai`).
- Clean NocoBase sidebar pages + dark theme configuration.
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
NOCOBASE_URL = "http://127.0.0.1:13000"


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
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} {method} {path}: {err_body[:400]}") from exc

    def existing_collections(self) -> set[str]:
        resp = self.request("GET", "collections:list?pageSize=200")
        return {str(c.get("name")) for c in resp.get("data", [])}

    def ensure_collection(self, spec: dict[str, Any], existing: set[str]) -> None:
        name = spec["name"]
        if name in existing:
            print(f"[ncb] Collection '{name}' already exists — skipping create")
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
                _str_field("owner", "Analyst"),
                _str_field("host_name", "Primary Host"),
                _str_field("summary", "Executive Summary", component="Input.TextArea"),
                _md_field("ai_triage_notes", "AI Triage & Investigation Notes"),
                _md_field("remediation", "Containment & Remediation"),
                _str_field("kibana_url", "Kibana Deep Link", component="Input.URL"),
                _dt_field("opened_at", "Opened At"),
                _dt_field("closed_at", "Closed At"),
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

    # Bidirectional relational links
    relations = [
        (
            "soc_alerts",
            {
                "name": "soc_case",
                "type": "belongsTo",
                "target": "soc_cases",
                "foreignKey": "case_id",
                "interface": "m2o",
                "uiSchema": {"title": "Linked Case", "x-component": "AssociationField"},
            },
        ),
        (
            "soc_cases",
            {
                "name": "alerts",
                "type": "hasMany",
                "target": "soc_alerts",
                "foreignKey": "case_id",
                "interface": "o2m",
                "uiSchema": {"title": "Linked Alerts", "x-component": "AssociationField"},
            },
        ),
        (
            "soc_observables",
            {
                "name": "soc_case",
                "type": "belongsTo",
                "target": "soc_cases",
                "foreignKey": "case_id",
                "interface": "m2o",
                "uiSchema": {"title": "Linked Case", "x-component": "AssociationField"},
            },
        ),
        (
            "soc_cases",
            {
                "name": "observables",
                "type": "hasMany",
                "target": "soc_observables",
                "foreignKey": "case_id",
                "interface": "o2m",
                "uiSchema": {"title": "IOC Observables", "x-component": "AssociationField"},
            },
        ),
        (
            "soc_automation_runs",
            {
                "name": "soc_case",
                "type": "belongsTo",
                "target": "soc_cases",
                "foreignKey": "case_id",
                "interface": "m2o",
                "uiSchema": {"title": "Linked Case", "x-component": "AssociationField"},
            },
        ),
        (
            "soc_cases",
            {
                "name": "automation_runs",
                "type": "hasMany",
                "target": "soc_automation_runs",
                "foreignKey": "case_id",
                "interface": "o2m",
                "uiSchema": {"title": "n8n Automation Runs", "x-component": "AssociationField"},
            },
        ),
        (
            "soc_automation_runs",
            {
                "name": "soc_alert",
                "type": "belongsTo",
                "target": "soc_alerts",
                "foreignKey": "alert_id",
                "interface": "m2o",
                "uiSchema": {"title": "Linked Alert", "x-component": "AssociationField"},
            },
        ),
        (
            "soc_observables",
            {
                "name": "soc_alert",
                "type": "belongsTo",
                "target": "soc_alerts",
                "foreignKey": "alert_id",
                "interface": "m2o",
                "uiSchema": {"title": "Source Alert", "x-component": "AssociationField"},
            },
        ),
    ]
    for coll, rel in relations:
        client.ensure_field(coll, rel)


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


def _ensure_ai_employee(client: NocoBaseClient) -> None:
    resp = client.request("GET", "aiEmployees:list?pageSize=50")
    existing = {str(e.get("username")) for e in resp.get("data", [])}
    if "sentinel" in existing:
        print("[ncb] AI Employee 'sentinel' already exists")
        return
    payload = {
        "username": "sentinel",
        "nickname": "Sentinel (SOC Analyst)",
        "position": "Tier-2 SOC Incident Responder & Threat Hunter",
        "about": (
            "Specialized Homelab SOC AI analyst for Elastic Security 8.17, Elastic Defend EDR, "
            "YARA-Forge (5,088 rules), Suricata IDS, GRR, and n8n SOAR automation triage."
        ),
        "bio": "Triages Elastic alerts, correlates IOC observables, reviews n8n runs, and drafts containment playbooks.",
        "greeting": (
            "Sentinel online. Point me at an Elastic alert, SOC Case, or n8n automation run — "
            "I can triage root cause, map MITRE ATT&CK, extract IOCs, and propose containment steps."
        ),
        "defaultPrompt": (
            "You are Sentinel, a concise, evidence-driven Tier-2 SOC Analyst operating Philipp's Homelab SOC "
            "(hosts: daybreak, eclipse, win-dc01, win-ws01, lin-srv01, purple-01; SIEM: Elastic Security 8.17 + "
            "Elastic Defend EDR; SOAR: n8n; Live EDR: GRR; Lake: ClickHouse OCSF). "
            "Always cite concrete observables (hostnames, IPs, SHA256, rule names, MITRE ATT&CK IDs), distinguish "
            "confirmed facts from hypotheses, check linked soc_automation_runs for n8n enrichment results, and "
            "recommend specific Kibana KQL or GRR drilldown pivots before suggesting destructive containment."
        ),
        "enabled": True,
        "builtIn": False,
        "category": "security",
    }
    try:
        client.request("POST", "aiEmployees:create", payload)
        print("[ncb] Created AI Employee 'sentinel'")
    except RuntimeError as exc:
        print(f"[ncb] Note: aiEmployees:create returned {exc}")


def _make_detail_form_items(collection: str, fields: list[str]) -> dict[str, Any]:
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
                            "x-read-pretty": True,
                        }
                    },
                }
            },
        }
    return rows


def _make_table_block(
    collection: str,
    title: str,
    columns: list[str],
    drawer_fields: list[str] | None = None,
    *,
    page_size: int = 25,
) -> dict[str, Any]:
    col_props: dict[str, Any] = {}
    if drawer_fields:
        col_props["actions"] = {
            "_isJSONSchemaObject": True,
            "version": "2.0",
            "type": "void",
            "title": "Actions",
            "x-action-column": "actions",
            "x-decorator": "TableV2.Column.ActionBar",
            "x-component": "TableV2.Column",
            "x-component-props": {"width": 110, "fixed": "right"},
            "x-initializer": "table:configureItemActions",
            "properties": {
                "actions": {
                    "_isJSONSchemaObject": True,
                    "version": "2.0",
                    "type": "void",
                    "x-decorator": "DndContext",
                    "x-component": "Space",
                    "x-component-props": {"split": "|"},
                    "properties": {
                        "view": {
                            "_isJSONSchemaObject": True,
                            "version": "2.0",
                            "type": "void",
                            "title": "Details" if collection == "soc_alerts" else "View",
                            "x-action": "view",
                            "x-component": "Action.Link",
                            "x-component-props": {"openMode": "drawer"},
                            "properties": {
                                "drawer": {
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
                                                                            "properties": _make_detail_form_items(collection, drawer_fields),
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
                    },
                }
            },
        }

    for col in columns:
        col_uid = _uid()
        col_width = 360 if col == "pivots_md" else (280 if col == "rule_name" else None)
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
                    "x-component-props": {} if col == "pivots_md" else {"ellipsis": True},
                    "x-read-pretty": True,
                    "x-decorator": None,
                    "x-decorator-props": {},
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
            "params": {"pageSize": page_size, "sort": ["-id"]},
            "rowKey": "id",
            "showIndex": True,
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
                    "create": {
                        "_isJSONSchemaObject": True,
                        "version": "2.0",
                        "type": "void",
                        "title": "Add new",
                        "x-action": "create",
                        "x-component": "Action",
                        "x-component-props": {
                            "openMode": "drawer",
                            "type": "primary",
                            "icon": "PlusOutlined",
                        },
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
                    },
                },
            },
            "table": {
                "_isJSONSchemaObject": True,
                "version": "2.0",
                "type": "array",
                "x-initializer": "table:configureColumns",
                "x-component": "TableV2",
                "x-use-component-props": "useTableBlockProps",
                "x-component-props": {
                    "rowKey": "id",
                    "rowSelection": {"type": "checkbox"},
                },
                "properties": col_props,
            },
        },
    }


def _make_multi_block_page_schema(blocks: list[dict[str, Any]]) -> dict[str, Any]:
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
        "x-component": "Page",
        "x-async": True,
        "properties": {
            _uid(): {
                "_isJSONSchemaObject": True,
                "version": "2.0",
                "type": "void",
                "x-component": "Grid",
                "x-initializer": "page:addBlock",
                "properties": rows,
            }
        },
    }


def _ensure_pages(client: NocoBaseClient, *, rebuild: bool = False) -> None:
    resp = client.request("GET", "desktopRoutes:list?pageSize=100")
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

    pages: list[tuple[str, str, list[dict[str, Any]]]] = [
        (
            "Elastic Alerts",
            "AlertOutlined",
            [
                _make_table_block(
                    "soc_alerts",
                    "Elastic Security & Defend Alerts",
                    [
                        "severity",
                        "rule_name",
                        "host_name",
                        "pivots_md",
                        "status",
                        "risk_score",
                        "detected_at",
                    ],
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
                ),
            ],
        ),
        (
            "SOC Cases",
            "SafetyCertificateOutlined",
            [
                _make_table_block(
                    "soc_cases",
                    "SOC Cases",
                    ["case_key", "title", "status", "priority", "host_name", "owner", "kibana_url", "opened_at"],
                    drawer_fields=[
                        "case_key",
                        "title",
                        "status",
                        "priority",
                        "host_name",
                        "owner",
                        "summary",
                        "ai_triage_notes",
                        "remediation",
                        "kibana_url",
                        "opened_at",
                        "closed_at",
                    ],
                )
            ],
        ),
        (
            "All IOCs",
            "RadarChartOutlined",
            [
                _make_table_block(
                    "soc_observables",
                    "All IOCs (Alert Hits + Live Threat-Intel Feeds)",
                    [
                        "ioc_type",
                        "value",
                        "category",
                        "verdict",
                        "source_feed",
                        "host_name",
                        "enrichment_summary",
                        "kibana_drilldown_url",
                        "last_seen",
                    ],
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
                    page_size=50,
                )
            ],
        ),
        (
            "n8n Automations",
            "ApiOutlined",
            [
                _make_table_block(
                    "soc_automation_runs",
                    "n8n Automation Runs",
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
                )
            ],
        ),
    ]

    for sort_idx, (title, icon, blocks) in enumerate(pages, start=1):
        if title in existing_titles:
            print(f"[ncb] Page '{title}' already exists")
            continue
        page_uid = _uid()
        schema = _make_multi_block_page_schema(blocks)
        schema["x-uid"] = page_uid
        grid_key = next(iter(schema["properties"]))
        grid_uid = _uid()
        schema["properties"][grid_key]["x-uid"] = grid_uid
        client.request("POST", "uiSchemas:insert", schema)
        created = client.request(
            "POST",
            "desktopRoutes:create",
            {
                "type": "page",
                "title": title,
                "icon": icon,
                "schemaUid": page_uid,
                "enableTabs": False,
                "hideInMenu": False,
                "sort": sort_idx,
            },
        )
        parent_id = (created.get("data") or {}).get("id")
        if parent_id:
            client.request(
                "POST",
                "desktopRoutes:create",
                {
                    "type": "tabs",
                    "parentId": parent_id,
                    "title": title,
                    "schemaUid": grid_uid,
                    "tabSchemaName": grid_key,
                    "hidden": True,
                    "hideInMenu": False,
                },
            )
        print(f"[ncb] Created page '{title}' (schemaUid={page_uid}, gridUid={grid_uid})")


def _enable_dark_theme(client: NocoBaseClient) -> None:
    try:
        themes = client.request("GET", "themeConfig:list?pageSize=20").get("data", [])
        dark = next((t for t in themes if "dark" in str(t.get("config", {}).get("name", "")).lower()), None)
        if dark and dark.get("id"):
            client.request("POST", "systemSettings:update?filterByTk=1", {"options": {"themeId": dark["id"]}})
            print(f"[ncb] Set default theme to Dark (id={dark['id']})")
    except RuntimeError as exc:
        print(f"[ncb] Dark theme optional step skipped: {exc}")


def main() -> int:
    env = _load_env()
    api_key = env.get("NOCOBASE_API_KEY") or os.environ.get("NOCOBASE_API_KEY", "")
    if not api_key:
        sys.stderr.write("[ncb] Missing NOCOBASE_API_KEY in /srv/soc/.env\n")
        return 1

    rebuild = "--rebuild-pages" in sys.argv[1:]
    client = NocoBaseClient(NOCOBASE_URL, api_key)
    _create_collections(client)
    _seed_drilldown_searches(client)
    _ensure_ai_employee(client)
    _ensure_pages(client, rebuild=rebuild)
    _enable_dark_theme(client)
    print("[ncb] Homelab SOC NocoBase bootstrap complete!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

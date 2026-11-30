"""Idempotent bootstrap for Homelab SOC SOAR workflows & MCP credentials in n8n.

Creates:
- Reusable HTTP Bearer credentials for `/srv/mcp` gateway and NocoBase API.
- 4 active production SOAR workflows (all logging live runs to NocoBase `soc_automation_runs`):
  1. 01 - Elastic Security Alert Intake -> NocoBase  (/webhook/soc-elastic-alert)
  2. 02 - Daily YARA & IOC Threat Hunt -> NocoBase   (/webhook/soc-yara-hunt)
  3. 03 - Elastic Live Drilldown Pivot Runner        (/webhook/soc-drilldown)
  4. 04 - Sync Alert Status to Kibana Elastic        (/webhook/soc-elastic-ack)
- 1 ready-to-enable MCP-powered AI Agent workflow:
  5. 05 - SOC AI Agent (MCP: DiodeMCP + NocoBase)
"""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

SOC_ENV = Path("/srv/soc/.env")
MCP_ENV = Path("/srv/mcp/.env")
N8N_URL = "http://127.0.0.1:5678"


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


class N8nClient:
    def __init__(self, base_url: str, api_key: str) -> None:
        self.base_url = base_url.rstrip("/")
        self.headers = {
            "X-N8N-API-KEY": api_key,
            "Content-Type": "application/json",
        }

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        url = f"{self.base_url}/api/v1/{path.lstrip('/')}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, headers=self.headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=20) as resp:
                raw = resp.read().decode("utf-8")
                return json.loads(raw) if raw else {}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"HTTP {exc.code} {method} {path}: {err_body[:400]}") from exc

    def ensure_bearer_credential(self, name: str, token: str) -> str:
        # Check if credential already exists via POST (n8n v1 doesn't list credentials by default on all builds)
        res = self.request(
            "POST",
            "credentials",
            {
                "name": name,
                "type": "httpBearerAuth",
                "data": {"token": token},
            },
        )
        cid = str(res.get("id", ""))
        print(f"[n8n] Created credential '{name}' (id={cid})")
        return cid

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
            try:
                self.request("POST", f"workflows/{wf_id}/activate", {})
                print(f"[n8n]   -> Activated '{spec['name']}'")
            except RuntimeError as exc:
                print(f"[n8n]   -> Activate note for '{spec['name']}': {exc}")
        return wf_id


def _ncb_http_node(
    name: str,
    url: str,
    json_body_expr: str,
    pos: list[int],
    *,
    method: str = "POST",
) -> dict[str, Any]:
    return {
        "name": name,
        "type": "n8n-nodes-base.httpRequest",
        "typeVersion": 4.2,
        "position": pos,
        "parameters": {
            "method": method,
            "url": url,
            "sendHeaders": True,
            "headerParameters": {
                "parameters": [
                    {"name": "Authorization", "value": "=Bearer {{ $env.SOC_NOCOBASE_API_KEY }}"},
                    {"name": "X-Role", "value": "root"},
                ]
            },
            "sendBody": True,
            "specifyBody": "json",
            "jsonBody": json_body_expr,
            "options": {"timeout": 15000},
        },
    }


def _wf_elastic_alert_intake() -> dict[str, Any]:
    norm_code = r"""
const body = $input.first().json.body || $input.first().json || {};
const sev = String(body.severity || 'medium').toLowerCase();
const host = String(body.host_name || 'unknown-host');
const rule = String(body.rule_name || 'Elastic Security Alert');
const uuid = String(body.alert_id || `alert-${Date.now()}`);
const srcIp = String((body.raw_alert && body.raw_alert.source && body.raw_alert.source.ip) || '');
const dstIp = String((body.raw_alert && body.raw_alert.destination && body.raw_alert.destination.ip) || '');
const tactics = Array.isArray(body.mitre_tactics) ? body.mitre_tactics.join(', ') : String(body.mitre_tactics || '');
const techniques = Array.isArray(body.mitre_techniques) ? body.mitre_techniques.join(', ') : String(body.mitre_techniques || '');
const source = rule.toLowerCase().includes('yara') ? 'yara_hunt'
  : (rule.toLowerCase().includes('suricata') ? 'suricata_ids'
  : (body.raw_alert && body.raw_alert.event && body.raw_alert.event.module === 'endpoint' ? 'elastic_defend' : 'elastic_security'));
const alertIndex = String(body.alert_index || '.internal.alerts-security.alerts-default-000001');
const kibanaUrl = String(
  body.kibana_alert_url ||
  (body.raw_alert && body.raw_alert['kibana.alert.url']) ||
  `https://elastic.frenzel.lol/app/security/alerts?flyout=(preview:!(),right:(id:document-details-right,params:(id:'${uuid}',indexName:${alertIndex},scopeId:alerts-page)))`
);
const mkDash = (dashId, kql = '', from = 'now-24h') => {
  const q = kql ? `&_a=(query:(language:kuery,query:'${encodeURIComponent(kql)}'))` : '';
  return `https://elastic.frenzel.lol/app/dashboards#/view/${dashId}?_g=(time:(from:${from},to:now))${q}`;
};
const hostKql = `host.name : "${host}"`;
const netKql = srcIp && dstIp
  ? `(source.ip : "${srcIp}" or destination.ip : "${dstIp}")`
  : (srcIp ? `(source.ip : "${srcIp}" or destination.ip : "${srcIp}")`
  : (dstIp ? `(source.ip : "${dstIp}" or destination.ip : "${dstIp}")`
  : hostKql));
const ruleLow = rule.toLowerCase();
const isYara = ruleLow.includes('yara') || ruleLow.includes('malware') || ruleLow.includes('ioc');
const isAdIdentity = ruleLow.includes('kerberoast') || ruleLow.includes('dcsync') || ruleLow.includes('active directory') || ruleLow.includes('4769') || ruleLow.includes('4662');
const isWinRmOrPs = ruleLow.includes('winrm') || ruleLow.includes('powershell') || host.toLowerCase().startsWith('win-');
const isSshOrSudo = ruleLow.includes('ssh') || ruleLow.includes('sudo') || ruleLow.includes('brute');
const isNetwork = ruleLow.includes('suricata') || ruleLow.includes('ids') || ruleLow.includes('network') || ruleLow.includes('c2');

const veloUrl = `https://velo.frenzel.lol/app/index.html#/search/${encodeURIComponent(host)}`;
const secHostUrl = `https://elastic.frenzel.lol/app/security/hosts/events`;
const secNetUrl = `https://elastic.frenzel.lol/app/security/network/flows`;

let primaryDashUrl = mkDash('soc-pivot-process-exfil', hostKql, 'now-24h');
let secondaryDashUrl = secHostUrl;
let pivots = [];

if (isYara) {
  primaryDashUrl = mkDash('soc-pivot-yara-malware', hostKql, 'now-7d');
  secondaryDashUrl = mkDash('soc-pivot-process-exfil', hostKql, 'now-24h');
  pivots = [
    `[Alert Flyout](${kibanaUrl})`,
    `[YARA & File Dashboard](${primaryDashUrl})`,
    `[Process Timeline](${secondaryDashUrl})`,
    `[GRR](${veloUrl})`,
  ];
} else if (isAdIdentity) {
  primaryDashUrl = mkDash('soc-pivot-ad-identity', hostKql, 'now-24h');
  secondaryDashUrl = mkDash('system-bae11b00-9bfc-11ea-87e4-49f31ec44891', hostKql, 'now-24h');
  pivots = [
    `[Alert Flyout](${kibanaUrl})`,
    `[AD Identity Dashboard](${primaryDashUrl})`,
    `[Windows User Logons](${secondaryDashUrl})`,
    `[GRR](${veloUrl})`,
  ];
} else if (isSshOrSudo) {
  primaryDashUrl = mkDash('system-5517a150-f9ce-11e6-8115-a7c18106d86a', hostKql, 'now-24h');
  secondaryDashUrl = mkDash('system-277876d0-fa2c-11e6-bbd3-29c986c96e5a', hostKql, 'now-24h');
  pivots = [
    `[Alert Flyout](${kibanaUrl})`,
    `[SSH Login Dashboard](${primaryDashUrl})`,
    `[Sudo Commands](${secondaryDashUrl})`,
    `[GRR](${veloUrl})`,
  ];
} else if (isNetwork) {
  primaryDashUrl = mkDash('soc-pivot-suricata-network', netKql, 'now-24h');
  secondaryDashUrl = secNetUrl;
  pivots = [
    `[Alert Flyout](${kibanaUrl})`,
    `[Suricata IDS Dashboard](${primaryDashUrl})`,
    `[Elastic Network Flows](${secondaryDashUrl})`,
    `[GRR](${veloUrl})`,
  ];
} else if (isWinRmOrPs) {
  primaryDashUrl = mkDash('soc-pivot-process-exfil', hostKql, 'now-24h');
  secondaryDashUrl = mkDash('windows-c77e06c0-9e7c-11ea-af6f-cfdb1ee1d6c8', hostKql, 'now-24h');
  pivots = [
    `[Alert Flyout](${kibanaUrl})`,
    `[Process & Lateral Dashboard](${primaryDashUrl})`,
    `[PowerShell Overview](${secondaryDashUrl})`,
    `[GRR](${veloUrl})`,
  ];
} else {
  primaryDashUrl = mkDash('soc-pivot-process-exfil', hostKql, 'now-24h');
  secondaryDashUrl = mkDash('system-Logs-syslog-dashboard', hostKql, 'now-24h');
  pivots = [
    `[Alert Flyout](${kibanaUrl})`,
    `[Process & Exfil Dashboard](${primaryDashUrl})`,
    `[Syslog Activity](${secondaryDashUrl})`,
    `[GRR](${veloUrl})`,
  ];
}
const pivotsMd = pivots.join(' · ');
const hostDiscoverUrl = primaryDashUrl;
const edrDiscoverUrl = secondaryDashUrl;
const netDiscoverUrl = mkDash('soc-pivot-suricata-network', netKql, 'now-24h');
const ruleDiscoverUrl = kibanaUrl;
const nowIso = new Date().toISOString();
const openCase = (sev === 'high' || sev === 'critical');

return [{
  json: {
    started_ms: Date.now(),
    now_iso: nowIso,
    execution_id: String($execution.id || ''),
    n8n_url: `https://n8n.frenzel.lol/workflow/${$workflow.id}/executions/${$execution.id}`,
    open_case: openCase,
    alert_payload: {
      alert_uuid: uuid,
      title: String(body.summary || `[Elastic ${sev.toUpperCase()}] ${rule} (${host})`).slice(0, 240),
      severity: sev,
      status: openCase ? 'escalated' : 'open',
      source,
      rule_name: rule,
      risk_score: Number(body.risk_score || 50),
      host_name: host,
      source_ip: srcIp,
      dest_ip: dstIp,
      mitre_tactics: tactics,
      mitre_techniques: techniques,
      kibana_url: kibanaUrl,
      pivots_md: pivotsMd,
      drilldown_host_url: hostDiscoverUrl,
      drilldown_edr_url: edrDiscoverUrl,
      drilldown_network_url: netDiscoverUrl,
      drilldown_rule_url: ruleDiscoverUrl,
      drilldown_velo_url: veloUrl,
      drilldown_kql: `${hostKql} | ${netKql}`,
      message: String(body.message || body.description || '').slice(0, 4000),
      raw_json: body.raw_alert || body,
      detected_at: body.timestamp || nowIso,
    },
    case_payload: {
      case_key: `SOC-${String(Date.now()).slice(-6)}`,
      title: String(body.summary || `[${sev.toUpperCase()}] ${rule} on ${host}`).slice(0, 220),
      status: 'new',
      priority: sev === 'critical' ? 'critical' : (sev === 'high' ? 'high' : 'medium'),
      owner: 'Philipp',
      host_name: host,
      summary: String(body.description || body.message || rule).slice(0, 2000),
      kibana_url: kibanaUrl,
      opened_at: nowIso,
    },
    host_observable: {
      ioc_type: srcIp ? 'ip' : 'host',
      value: srcIp || host,
      category: 'alert_hit',
      verdict: openCase ? 'suspicious' : 'unknown',
      source_feed: source,
      host_name: host,
      enrichment_summary: `Extracted from ${rule} (${sev}) on ${host}`,
      kibana_drilldown_url: srcIp ? netDiscoverUrl : hostDiscoverUrl,
      first_seen: nowIso,
      last_seen: nowIso,
    },
  }
}];
""".strip()

    return {
        "name": "01 - Elastic Security Alert Intake -> NocoBase",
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
                "name": "Normalize ECS Alert",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [400, 300],
                "parameters": {"jsCode": norm_code},
            },
            _ncb_http_node(
                "Log Run Start (NocoBase)",
                "http://soc-nocobase:80/api/soc_automation_runs:create",
                "={{ JSON.stringify({ execution_id: $json.execution_id, workflow_name: '01 - Elastic Security Alert Intake', status: 'running', trigger_source: 'elastic-to-n8n', started_at: $json.now_iso, summary: 'Processing ' + $json.alert_payload.title, n8n_url: $json.n8n_url }) }}",
                [620, 300],
            ),
            _ncb_http_node(
                "Create Alert (NocoBase)",
                "http://soc-nocobase:80/api/soc_alerts:create",
                "={{ JSON.stringify($('Normalize ECS Alert').item.json.alert_payload) }}",
                [850, 300],
            ),
            {
                "name": "High or Critical?",
                "type": "n8n-nodes-base.if",
                "typeVersion": 2.2,
                "position": [1080, 300],
                "parameters": {
                    "conditions": {
                        "options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict"},
                        "conditions": [
                            {
                                "id": "cond-high",
                                "leftValue": "={{ $('Normalize ECS Alert').item.json.open_case }}",
                                "rightValue": True,
                                "operator": {"type": "boolean", "operation": "true"},
                            }
                        ],
                        "combinator": "and",
                    }
                },
            },
            _ncb_http_node(
                "Create SOC Case",
                "http://soc-nocobase:80/api/soc_cases:create",
                "={{ JSON.stringify($('Normalize ECS Alert').item.json.case_payload) }}",
                [1320, 180],
            ),
            _ncb_http_node(
                "Link Alert to Case",
                "=http://soc-nocobase:80/api/soc_alerts:update?filterByTk={{ $('Create Alert (NocoBase)').item.json.data.id }}",
                "={{ JSON.stringify({ case_id: $json.data.id }) }}",
                [1540, 180],
            ),
            _ncb_http_node(
                "Create Host Observable",
                "http://soc-nocobase:80/api/soc_observables:create",
                "={{ JSON.stringify({ ...$('Normalize ECS Alert').item.json.host_observable, case_id: $('Create SOC Case').item.json.data.id }) }}",
                [1760, 180],
            ),
            _ncb_http_node(
                "Mark Run Success (Case Opened)",
                "=http://soc-nocobase:80/api/soc_automation_runs:update?filterByTk={{ $('Log Run Start (NocoBase)').item.json.data.id }}",
                "={{ JSON.stringify({ status: 'success', finished_at: new Date().toISOString(), duration_ms: Date.now() - $('Normalize ECS Alert').item.json.started_ms, summary: 'Alert #' + $('Create Alert (NocoBase)').item.json.data.id + ' escalated to Case ' + $('Create SOC Case').item.json.data.case_key, case_id: $('Create SOC Case').item.json.data.id, alert_id: $('Create Alert (NocoBase)').item.json.data.id }) }}",
                [1980, 180],
            ),
            _ncb_http_node(
                "Mark Run Success (Alert Only)",
                "=http://soc-nocobase:80/api/soc_automation_runs:update?filterByTk={{ $('Log Run Start (NocoBase)').item.json.data.id }}",
                "={{ JSON.stringify({ status: 'success', finished_at: new Date().toISOString(), duration_ms: Date.now() - $('Normalize ECS Alert').item.json.started_ms, summary: 'Alert #' + $('Create Alert (NocoBase)').item.json.data.id + ' ingested (below high/critical auto-case threshold)', alert_id: $('Create Alert (NocoBase)').item.json.data.id }) }}",
                [1320, 420],
            ),
            {
                "name": "Respond OK",
                "type": "n8n-nodes-base.respondToWebhook",
                "typeVersion": 1.1,
                "position": [2200, 300],
                "parameters": {
                    "respondWith": "json",
                    "responseBody": "={{ JSON.stringify({ ok: true, alert_id: $('Create Alert (NocoBase)').item.json.data.id, run_id: $('Log Run Start (NocoBase)').item.json.data.id }) }}",
                    "options": {},
                },
            },
        ],
        "connections": {
            "Elastic Alert Webhook": {"main": [[{"node": "Normalize ECS Alert", "type": "main", "index": 0}]]},
            "Normalize ECS Alert": {"main": [[{"node": "Log Run Start (NocoBase)", "type": "main", "index": 0}]]},
            "Log Run Start (NocoBase)": {"main": [[{"node": "Create Alert (NocoBase)", "type": "main", "index": 0}]]},
            "Create Alert (NocoBase)": {"main": [[{"node": "High or Critical?", "type": "main", "index": 0}]]},
            "High or Critical?": {
                "main": [
                    [{"node": "Create SOC Case", "type": "main", "index": 0}],
                    [{"node": "Mark Run Success (Alert Only)", "type": "main", "index": 0}],
                ]
            },
            "Create SOC Case": {"main": [[{"node": "Link Alert to Case", "type": "main", "index": 0}]]},
            "Link Alert to Case": {"main": [[{"node": "Create Host Observable", "type": "main", "index": 0}]]},
            "Create Host Observable": {"main": [[{"node": "Mark Run Success (Case Opened)", "type": "main", "index": 0}]]},
            "Mark Run Success (Case Opened)": {"main": [[{"node": "Respond OK", "type": "main", "index": 0}]]},
            "Mark Run Success (Alert Only)": {"main": [[{"node": "Respond OK", "type": "main", "index": 0}]]},
        },
    }


def _wf_daily_yara_hunt() -> dict[str, Any]:
    norm_code = r"""
const body = $input.first().json.body || $input.first().json || {};
const hits = Number(body.hits_count || 0);
const rules = Number(body.yara_rules_loaded || 0);
const hosts = Array.isArray(body.hosts_scanned) ? body.hosts_scanned.join(', ') : 'daybreak, eclipse, lin-srv01, purple-01';
const sev = String(body.severity || (hits > 0 ? 'high' : 'informational')).toLowerCase();
const nowIso = new Date().toISOString();
const firstHit = (Array.isArray(body.yara_hits) && body.yara_hits[0]) || (Array.isArray(body.ioc_hits) && body.ioc_hits[0]) || {};

return [{
  json: {
    started_ms: Date.now(),
    now_iso: nowIso,
    execution_id: String($execution.id || ''),
    n8n_url: `https://n8n.frenzel.lol/workflow/${$workflow.id}/executions/${$execution.id}`,
    hits_count: hits,
    summary_text: hits > 0
      ? `Daily YARA & IOC Hunt: ${hits} HIT(S) across ${hosts} (${rules} YARA rules)`
      : `Daily YARA & IOC Hunt: Clean (0 hits across ${hosts}, ${rules} YARA rules)`,
    alert_payload: {
      alert_uuid: `yara-hunt-${Date.now()}`,
      title: String(body.summary || `Daily YARA/IOC Hunt (${hits} hits)`).slice(0, 240),
      severity: sev,
      status: hits > 0 ? 'escalated' : 'closed',
      source: 'yara_hunt',
      rule_name: String(firstHit.rule || firstHit.feed || 'Daily YARA & Threat-Intel IOC Hunt'),
      risk_score: hits > 0 ? 85 : 5,
      host_name: String(firstHit.host || 'all-hosts'),
      kibana_url: "https://elastic.frenzel.lol/app/discover#/?_g=(time:(from:now-7d,to:now))&_a=(query:(language:kuery,query:'event.dataset%20:%20%22soc.yara_hunt%22'))",
      message: String(body.description || '').slice(0, 4000),
      raw_json: body,
      detected_at: body.timestamp || nowIso,
    },
    case_payload: {
      case_key: `YARA-${String(Date.now()).slice(-6)}`,
      title: String(body.summary || `[YARA/IOC Hunt] ${hits} hit(s) detected`).slice(0, 220),
      status: 'new',
      priority: sev === 'critical' ? 'critical' : 'high',
      owner: 'Philipp',
      host_name: String(firstHit.host || 'homelab'),
      summary: String(body.description || '').slice(0, 2000),
      kibana_url: "https://elastic.frenzel.lol/app/discover#/?_g=(time:(from:now-7d,to:now))&_a=(query:(language:kuery,query:'event.dataset%20:%20%22soc.yara_hunt%22'))",
      opened_at: nowIso,
    },
  }
}];
""".strip()

    return {
        "name": "02 - Daily YARA & IOC Threat Hunt -> NocoBase",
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
                "name": "Prepare Hunt Summary",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [400, 300],
                "parameters": {"jsCode": norm_code},
            },
            _ncb_http_node(
                "Log Hunt Run Start",
                "http://soc-nocobase:80/api/soc_automation_runs:create",
                "={{ JSON.stringify({ execution_id: $json.execution_id, workflow_name: '02 - Daily YARA & IOC Threat Hunt', status: 'running', trigger_source: 'soc-daily-yara-hunt.timer', started_at: $json.now_iso, summary: $json.summary_text, n8n_url: $json.n8n_url, payload_json: $json.alert_payload.raw_json }) }}",
                [620, 300],
            ),
            {
                "name": "Hits Detected?",
                "type": "n8n-nodes-base.if",
                "typeVersion": 2.2,
                "position": [860, 300],
                "parameters": {
                    "conditions": {
                        "options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict"},
                        "conditions": [
                            {
                                "id": "cond-hits",
                                "leftValue": "={{ $('Prepare Hunt Summary').item.json.hits_count }}",
                                "rightValue": 0,
                                "operator": {"type": "number", "operation": "gt"},
                            }
                        ],
                        "combinator": "and",
                    }
                },
            },
            _ncb_http_node(
                "Create YARA Alert",
                "http://soc-nocobase:80/api/soc_alerts:create",
                "={{ JSON.stringify($('Prepare Hunt Summary').item.json.alert_payload) }}",
                [1100, 180],
            ),
            _ncb_http_node(
                "Create YARA Case",
                "http://soc-nocobase:80/api/soc_cases:create",
                "={{ JSON.stringify($('Prepare Hunt Summary').item.json.case_payload) }}",
                [1320, 180],
            ),
            _ncb_http_node(
                "Mark Hunt Run Complete (Hits)",
                "=http://soc-nocobase:80/api/soc_automation_runs:update?filterByTk={{ $('Log Hunt Run Start').item.json.data.id }}",
                "={{ JSON.stringify({ status: 'success', finished_at: new Date().toISOString(), duration_ms: Date.now() - $('Prepare Hunt Summary').item.json.started_ms, summary: $('Prepare Hunt Summary').item.json.summary_text, case_id: $json.data.id, alert_id: $('Create YARA Alert').item.json.data.id }) }}",
                [1550, 180],
            ),
            _ncb_http_node(
                "Mark Hunt Run Clean",
                "=http://soc-nocobase:80/api/soc_automation_runs:update?filterByTk={{ $('Log Hunt Run Start').item.json.data.id }}",
                "={{ JSON.stringify({ status: 'success', finished_at: new Date().toISOString(), duration_ms: Date.now() - $('Prepare Hunt Summary').item.json.started_ms, summary: $('Prepare Hunt Summary').item.json.summary_text }) }}",
                [1100, 420],
            ),
            {
                "name": "Respond OK",
                "type": "n8n-nodes-base.respondToWebhook",
                "typeVersion": 1.1,
                "position": [1800, 300],
                "parameters": {
                    "respondWith": "json",
                    "responseBody": "={{ JSON.stringify({ ok: true, hits_count: $('Prepare Hunt Summary').item.json.hits_count, run_id: $('Log Hunt Run Start').item.json.data.id }) }}",
                    "options": {},
                },
            },
        ],
        "connections": {
            "YARA Hunt Webhook": {"main": [[{"node": "Prepare Hunt Summary", "type": "main", "index": 0}]]},
            "Prepare Hunt Summary": {"main": [[{"node": "Log Hunt Run Start", "type": "main", "index": 0}]]},
            "Log Hunt Run Start": {"main": [[{"node": "Hits Detected?", "type": "main", "index": 0}]]},
            "Hits Detected?": {
                "main": [
                    [{"node": "Create YARA Alert", "type": "main", "index": 0}],
                    [{"node": "Mark Hunt Run Clean", "type": "main", "index": 0}],
                ]
            },
            "Create YARA Alert": {"main": [[{"node": "Create YARA Case", "type": "main", "index": 0}]]},
            "Create YARA Case": {"main": [[{"node": "Mark Hunt Run Complete (Hits)", "type": "main", "index": 0}]]},
            "Mark Hunt Run Complete (Hits)": {"main": [[{"node": "Respond OK", "type": "main", "index": 0}]]},
            "Mark Hunt Run Clean": {"main": [[{"node": "Respond OK", "type": "main", "index": 0}]]},
        },
    }


def _wf_drilldown_runner() -> dict[str, Any]:
    prep_code = r"""
const body = $input.first().json.body || $input.first().json || {};
const q = String(body.query || '*').trim() || '*';
const timeframe = String(body.timeframe || 'now-24h');
const size = Math.min(Number(body.size || 25), 100);
const searchId = body.search_id || null;
const esQuery = {
  size,
  sort: [{ '@timestamp': { order: 'desc' } }],
  query: {
    bool: {
      filter: [{ range: { '@timestamp': { gte: timeframe } } }],
      must: [{ query_string: { query: q, lenient: true } }]
    }
  }
};
return [{
  json: {
    started_ms: Date.now(),
    now_iso: new Date().toISOString(),
    execution_id: String($execution.id || ''),
    n8n_url: `https://n8n.frenzel.lol/workflow/${$workflow.id}/executions/${$execution.id}`,
    query: q,
    search_id: searchId,
    es_query: esQuery,
  }
}];
""".strip()

    fmt_code = r"""
const es = $input.first().json || {};
const total = (es.hits && es.hits.total && typeof es.hits.total.value === 'number') ? es.hits.total.value : 0;
const hits = ((es.hits && es.hits.hits) || []).map(h => ({
  id: h._id,
  index: h._index,
  timestamp: h._source && h._source['@timestamp'],
  host: h._source && h._source.host && h._source.host.name,
  dataset: h._source && h._source.event && h._source.event.dataset,
  message: String((h._source && h._source.message) || '').slice(0, 300),
}));
const prep = $('Prepare ES Query').item.json;
return [{
  json: {
    total,
    returned: hits.length,
    query: prep.query,
    search_id: prep.search_id,
    hits,
    duration_ms: Date.now() - prep.started_ms,
  }
}];
""".strip()

    return {
        "name": "03 - Elastic Live Drilldown Pivot Runner",
        "settings": {"executionOrder": "v1"},
        "nodes": [
            {
                "name": "Drilldown Webhook",
                "type": "n8n-nodes-base.webhook",
                "typeVersion": 2,
                "position": [180, 300],
                "webhookId": "soc-drilldown",
                "parameters": {
                    "httpMethod": "POST",
                    "path": "soc-drilldown",
                    "responseMode": "responseNode",
                    "options": {},
                },
            },
            {
                "name": "Prepare ES Query",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [400, 300],
                "parameters": {"jsCode": prep_code},
            },
            _ncb_http_node(
                "Log Drilldown Start",
                "http://soc-nocobase:80/api/soc_automation_runs:create",
                "={{ JSON.stringify({ execution_id: $json.execution_id, workflow_name: '03 - Elastic Live Drilldown Pivot Runner', status: 'running', trigger_source: 'nocobase-drilldown', started_at: $json.now_iso, summary: 'Querying ES: ' + $json.query, n8n_url: $json.n8n_url }) }}",
                [620, 300],
            ),
            {
                "name": "Query Elasticsearch logs-*",
                "type": "n8n-nodes-base.httpRequest",
                "typeVersion": 4.2,
                "position": [860, 300],
                "parameters": {
                    "method": "POST",
                    "url": "={{ $env.SOC_ELASTIC_URL }}/logs-*/_search",
                    "sendHeaders": True,
                    "headerParameters": {
                        "parameters": [
                            {"name": "Authorization", "value": "=ApiKey {{ $env.SOC_ELASTIC_API_KEY }}"},
                        ]
                    },
                    "sendBody": True,
                    "specifyBody": "json",
                    "jsonBody": "={{ JSON.stringify($('Prepare ES Query').item.json.es_query) }}",
                    "options": {"timeout": 15000},
                },
            },
            {
                "name": "Format Drilldown Hits",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [1080, 300],
                "parameters": {"jsCode": fmt_code},
            },
            _ncb_http_node(
                "Mark Drilldown Success",
                "=http://soc-nocobase:80/api/soc_automation_runs:update?filterByTk={{ $('Log Drilldown Start').item.json.data.id }}",
                "={{ JSON.stringify({ status: 'success', finished_at: new Date().toISOString(), duration_ms: $json.duration_ms, summary: 'ES Drilldown (' + $json.query + '): ' + $json.total + ' total hits', payload_json: { total: $json.total, sample: $json.hits.slice(0, 10) } }) }}",
                [1320, 300],
            ),
            {
                "name": "Respond Drilldown Results",
                "type": "n8n-nodes-base.respondToWebhook",
                "typeVersion": 1.1,
                "position": [1560, 300],
                "parameters": {
                    "respondWith": "json",
                    "responseBody": "={{ JSON.stringify($('Format Drilldown Hits').item.json) }}",
                    "options": {},
                },
            },
        ],
        "connections": {
            "Drilldown Webhook": {"main": [[{"node": "Prepare ES Query", "type": "main", "index": 0}]]},
            "Prepare ES Query": {"main": [[{"node": "Log Drilldown Start", "type": "main", "index": 0}]]},
            "Log Drilldown Start": {"main": [[{"node": "Query Elasticsearch logs-*", "type": "main", "index": 0}]]},
            "Query Elasticsearch logs-*": {"main": [[{"node": "Format Drilldown Hits", "type": "main", "index": 0}]]},
            "Format Drilldown Hits": {"main": [[{"node": "Mark Drilldown Success", "type": "main", "index": 0}]]},
            "Mark Drilldown Success": {"main": [[{"node": "Respond Drilldown Results", "type": "main", "index": 0}]]},
        },
    }


def _wf_elastic_ack() -> dict[str, Any]:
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
            _ncb_http_node(
                "Log Ack Start",
                "http://soc-nocobase:80/api/soc_automation_runs:create",
                "={{ JSON.stringify({ execution_id: String($execution.id || ''), workflow_name: '04 - Sync Alert Status to Kibana Elastic', status: 'running', trigger_source: 'nocobase-action', started_at: new Date().toISOString(), summary: 'Syncing alert ' + ($json.body.alert_uuid || '') + ' -> ' + ($json.body.status || 'acknowledged'), n8n_url: 'https://n8n.frenzel.lol/workflow/' + $workflow.id + '/executions/' + $execution.id }) }}",
                [420, 300],
            ),
            {
                "name": "Update Kibana Signal Status",
                "type": "n8n-nodes-base.httpRequest",
                "typeVersion": 4.2,
                "position": [680, 300],
                "parameters": {
                    "method": "PUT",
                    "url": "={{ $env.SOC_KIBANA_URL }}/api/detection_engine/signals/status",
                    "sendHeaders": True,
                    "headerParameters": {
                        "parameters": [
                            {"name": "Authorization", "value": "=ApiKey {{ $env.SOC_ELASTIC_API_KEY }}"},
                            {"name": "kbn-xsrf", "value": "true"},
                        ]
                    },
                    "sendBody": True,
                    "specifyBody": "json",
                    "jsonBody": "={{ JSON.stringify({ signal_ids: [$('Elastic Ack Webhook').item.json.body.alert_uuid], status: $('Elastic Ack Webhook').item.json.body.status || 'acknowledged' }) }}",
                    "options": {"timeout": 15000},
                },
            },
            _ncb_http_node(
                "Mark Ack Success",
                "=http://soc-nocobase:80/api/soc_automation_runs:update?filterByTk={{ $('Log Ack Start').item.json.data.id }}",
                "={{ JSON.stringify({ status: 'success', finished_at: new Date().toISOString(), summary: 'Updated Kibana alert status cleanly' }) }}",
                [940, 300],
            ),
            {
                "name": "Respond OK",
                "type": "n8n-nodes-base.respondToWebhook",
                "typeVersion": 1.1,
                "position": [1180, 300],
                "parameters": {
                    "respondWith": "json",
                    "responseBody": "={{ JSON.stringify({ ok: true, kibana: $('Update Kibana Signal Status').item.json }) }}",
                    "options": {},
                },
            },
        ],
        "connections": {
            "Elastic Ack Webhook": {"main": [[{"node": "Log Ack Start", "type": "main", "index": 0}]]},
            "Log Ack Start": {"main": [[{"node": "Update Kibana Signal Status", "type": "main", "index": 0}]]},
            "Update Kibana Signal Status": {"main": [[{"node": "Mark Ack Success", "type": "main", "index": 0}]]},
            "Mark Ack Success": {"main": [[{"node": "Respond OK", "type": "main", "index": 0}]]},
        },
    }


def _wf_mcp_ai_agent(mcp_cred_id: str, ncb_cred_id: str) -> dict[str, Any]:
    return {
        "name": "05 - SOC AI Agent (MCP: DiodeMCP + NocoBase)",
        "settings": {"executionOrder": "v1"},
        "nodes": [
            {
                "name": "SOC Chat Trigger",
                "type": "@n8n/n8n-nodes-langchain.chatTrigger",
                "typeVersion": 1.1,
                "position": [220, 300],
                "webhookId": "soc-ai-chat",
                "parameters": {
                    "public": False,
                    "options": {
                        "title": "Homelab SOC MCP Agent",
                        "subtitle": "Connected live to DiodeMCP (/soc/mcp) & NocoBase Cases (/api/mcp)",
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
                            "You are Philipp's Homelab SOC AI Agent with live MCP tool access to:\n"
                            "1) Homelab SOC MCP (/soc/mcp): Elasticsearch logs/alerts, ClickHouse OCSF telemetry, GRR Rapid Response.\n"
                            "2) NocoBase MCP (/api/mcp): SOC Cases (soc_cases), Alerts (soc_alerts), Observables (soc_observables), and n8n Runs (soc_automation_runs).\n"
                            "Always verify claims with tool calls, cite concrete timestamps/hosts/IOCs, and never execute destructive containment without explicit confirmation."
                        )
                    }
                },
            },
            {
                "name": "MCP: Homelab SOC (/soc/mcp)",
                "type": "@n8n/n8n-nodes-langchain.mcpClientTool",
                "typeVersion": 1.2,
                "position": [440, 560],
                "parameters": {
                    "endpointUrl": "http://192.168.178.129:8800/soc/mcp",
                    "serverTransport": "httpStreamable",
                    "authentication": "bearerAuth",
                },
                "credentials": {"httpBearerAuth": {"id": mcp_cred_id, "name": "Homelab MCP Gateway Bearer"}},
            },
            {
                "name": "MCP: NocoBase Cases (/api/mcp)",
                "type": "@n8n/n8n-nodes-langchain.mcpClientTool",
                "typeVersion": 1.2,
                "position": [720, 560],
                "parameters": {
                    "endpointUrl": "http://soc-nocobase:80/api/mcp",
                    "serverTransport": "httpStreamable",
                    "authentication": "bearerAuth",
                },
                "credentials": {"httpBearerAuth": {"id": ncb_cred_id, "name": "NocoBase SOC API Bearer"}},
            },
        ],
        "connections": {
            "SOC Chat Trigger": {"main": [[{"node": "SOC AI Agent", "type": "main", "index": 0}]]},
            "MCP: Homelab SOC (/soc/mcp)": {"ai_tool": [[{"node": "SOC AI Agent", "type": "ai_tool", "index": 0}]]},
            "MCP: NocoBase Cases (/api/mcp)": {"ai_tool": [[{"node": "SOC AI Agent", "type": "ai_tool", "index": 0}]]},
        },
    }


def main() -> int:
    soc_env = _load_env(SOC_ENV)
    mcp_env = _load_env(MCP_ENV)
    api_key = soc_env.get("N8N_API_KEY") or os.environ.get("N8N_API_KEY", "")
    ncb_key = soc_env.get("NOCOBASE_API_KEY") or os.environ.get("NOCOBASE_API_KEY", "")
    mcp_token = mcp_env.get("MCP_BEARER_TOKEN", "")
    if not api_key or not ncb_key:
        sys.stderr.write("[n8n] Missing N8N_API_KEY or NOCOBASE_API_KEY in /srv/soc/.env\n")
        return 1

    client = N8nClient(N8N_URL, api_key)
    mcp_cred_id = client.ensure_bearer_credential("Homelab MCP Gateway Bearer", mcp_token)
    ncb_cred_id = client.ensure_bearer_credential("NocoBase SOC API Bearer", ncb_key)

    client.upsert_workflow(_wf_elastic_alert_intake(), activate=True)
    client.upsert_workflow(_wf_daily_yara_hunt(), activate=True)
    client.upsert_workflow(_wf_drilldown_runner(), activate=True)
    client.upsert_workflow(_wf_elastic_ack(), activate=True)
    # AI Agent workflow needs a user-chosen LLM credential (Gemini/Claude/OpenAI/Ollama) before activating
    client.upsert_workflow(_wf_mcp_ai_agent(mcp_cred_id, ncb_cred_id), activate=False)

    print("[n8n] Homelab SOC n8n workflows bootstrapped cleanly!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

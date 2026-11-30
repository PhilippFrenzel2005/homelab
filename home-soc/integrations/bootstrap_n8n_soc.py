"""Idempotent bootstrap for Homelab SOC SOAR & AI workflows in n8n.

Creates / updates:
- Reusable credentials:
  - Homelab MCP Gateway Bearer (httpBearerAuth)
  - NocoBase SOC API Bearer (httpBearerAuth)
  - OpenRouter DeepSeek V4.1 Flash (openRouterApi)
- 7 active production SOAR & AI workflows (all logging runs to NocoBase `soc_automation_runs`):
  1. 01 - Elastic Security Alert Intake -> NocoBase     (/webhook/soc-elastic-alert)
     Correlates alerts into deduplicated Cases by (host_name, rule_family), resolves GRR client ID,
     and auto-triggers Workflow 07 (Tier-1 AI Triage & Escalation Agent) on new/escalated High/Critical Cases.
  2. 02 - Daily YARA & IOC Threat Hunt -> NocoBase      (/webhook/soc-yara-hunt)
  3. 03 - Elastic Live Drilldown Pivot Runner           (/webhook/soc-drilldown)
  4. 04 - Sync Alert Status to Kibana Elastic           (/webhook/soc-elastic-ack)
  5. 05 - SOC AI Agent (MCP: DiodeMCP + NocoBase)       (Chat Trigger + OpenRouter DeepSeek V4.1 Flash)
  6. 06 - SOC Adaptive Response Router                  (/webhook/soc-adaptive-response)
     Handles all 1-click NocoBase SOC buttons (Tier-1 immediate + Tier-2 approval-gated containment).
  7. 07 - Tier-1 Auto-Triage & Escalation Agent         (/webhook/soc-ai-triage)
     Auto-running OpenRouter DeepSeek V4.1 Flash agent with live Elastic Security, Elastic Defend EDR,
     OpenCTI GraphQL, and Internet Threat-Intel lookup tools; escalates threats to Tier-2 Sentinel + Philipp.
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

SOC_ENV = Path("/srv/soc/.env")
MCP_ENV = Path("/srv/mcp/.env")
N8N_URL = "http://127.0.0.1:5678"
DEFAULT_LLM_MODEL = "deepseek/deepseek-v4.1-flash"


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


def compute_dedup_key(host_name: str, rule_name: str) -> str:
    """Deterministic correlation key for grouping alerts into deduplicated SOC Cases.

    Normalizes hostnames (lowercase, strips FQDN suffix) and strips dynamic
    tokens (IPs, UUIDs, PIDs, numeric suffixes) from the rule name.
    """
    host = (host_name or "unknown-host").strip().lower().split(".", 1)[0]
    rule = (rule_name or "elastic-alert").strip().lower()
    rule = re.sub(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", "", rule)
    rule = re.sub(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", "", rule)
    rule = re.sub(r"\b\d+\b", "", rule)
    rule = re.sub(r"[^a-z0-9]+", "-", rule).strip("-")
    if not rule:
        rule = "generic-alert"
    return f"{host}::{rule[:80]}"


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


def _openrouter_lm_node(name: str, openrouter_cred_id: str, model_id: str, pos: list[int]) -> dict[str, Any]:
    return {
        "name": name,
        "type": "@n8n/n8n-nodes-langchain.lmChatOpenRouter",
        "typeVersion": 1,
        "position": pos,
        "parameters": {
            "model": model_id,
            "options": {
                "temperature": 0.15,
                "maxTokens": 4096,
            },
        },
        "credentials": {
            "openRouterApi": {
                "id": openrouter_cred_id,
                "name": "OpenRouter DeepSeek V4.1 Flash",
            }
        },
    }


# ---------------------------------------------------------------------------
# Workflow 01: Correlated Elastic Alert Intake + Auto Tier-1 Triage Trigger
# ---------------------------------------------------------------------------

def _wf_elastic_alert_intake() -> dict[str, Any]:
    intake_code = r"""
const body = $input.first().json.body || $input.first().json || {};
const startedMs = Date.now();
const nowIso = new Date().toISOString();
const executionId = String($execution.id || '');
const n8nUrl = `https://n8n.frenzel.lol/workflow/${$workflow.id}/executions/${$execution.id}`;

const NCB_BASE = ($env.SOC_NOCOBASE_URL || 'http://soc-nocobase:80').replace(/\/$/, '');
const NCB_KEY = $env.SOC_NOCOBASE_API_KEY || '';
const PORTAL_URL = ($env.SOC_PORTAL_URL || 'http://100.81.76.81:8440').replace(/\/$/, '');

const ncbReq = async (method, path, payload) => {
  const opts = {
    method,
    url: `${NCB_BASE}/api/${path}`,
    headers: {
      Authorization: `Bearer ${NCB_KEY}`,
      'X-Role': 'root',
      'Content-Type': 'application/json',
    },
    json: true,
    timeout: 15000,
  };
  if (payload !== undefined) opts.body = payload;
  return await this.helpers.httpRequest(opts);
};

const sev = String(body.severity || 'medium').toLowerCase();
const host = String(body.host_name || 'unknown-host').trim() || 'unknown-host';
const rule = String(body.rule_name || 'Elastic Security Alert').trim() || 'Elastic Security Alert';
const uuid = String(body.alert_id || `alert-${Date.now()}-${Math.floor(Math.random() * 1000)}`);
const srcIp = String((body.raw_alert && body.raw_alert.source && body.raw_alert.source.ip) || body.source_ip || '');
const dstIp = String((body.raw_alert && body.raw_alert.destination && body.raw_alert.destination.ip) || body.dest_ip || '');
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

const grrUrl = `https://grr.frenzel.lol/v2/clients?q=${encodeURIComponent(host)}`;
const secHostUrl = 'https://elastic.frenzel.lol/app/security/hosts/events';
const secNetUrl = 'https://elastic.frenzel.lol/app/security/network/flows';

let primaryDashUrl = mkDash('soc-pivot-process-exfil', hostKql, 'now-24h');
let secondaryDashUrl = secHostUrl;
let pivots = [];

if (isYara) {
  primaryDashUrl = mkDash('soc-pivot-yara-malware', hostKql, 'now-7d');
  secondaryDashUrl = mkDash('soc-pivot-process-exfil', hostKql, 'now-24h');
  pivots = [`[Alert Flyout](${kibanaUrl})`, `[YARA & File Dashboard](${primaryDashUrl})`, `[Process Timeline](${secondaryDashUrl})`, `[GRR](${grrUrl})`];
} else if (isAdIdentity) {
  primaryDashUrl = mkDash('soc-pivot-ad-identity', hostKql, 'now-24h');
  secondaryDashUrl = mkDash('system-bae11b00-9bfc-11ea-87e4-49f31ec44891', hostKql, 'now-24h');
  pivots = [`[Alert Flyout](${kibanaUrl})`, `[AD Identity Dashboard](${primaryDashUrl})`, `[Windows User Logons](${secondaryDashUrl})`, `[GRR](${grrUrl})`];
} else if (isSshOrSudo) {
  primaryDashUrl = mkDash('system-5517a150-f9ce-11e6-8115-a7c18106d86a', hostKql, 'now-24h');
  secondaryDashUrl = mkDash('system-277876d0-fa2c-11e6-bbd3-29c986c96e5a', hostKql, 'now-24h');
  pivots = [`[Alert Flyout](${kibanaUrl})`, `[SSH Login Dashboard](${primaryDashUrl})`, `[Sudo Commands](${secondaryDashUrl})`, `[GRR](${grrUrl})`];
} else if (isNetwork) {
  primaryDashUrl = mkDash('soc-pivot-suricata-network', netKql, 'now-24h');
  secondaryDashUrl = secNetUrl;
  pivots = [`[Alert Flyout](${kibanaUrl})`, `[Suricata IDS Dashboard](${primaryDashUrl})`, `[Elastic Network Flows](${secondaryDashUrl})`, `[GRR](${grrUrl})`];
} else if (isWinRmOrPs) {
  primaryDashUrl = mkDash('soc-pivot-process-exfil', hostKql, 'now-24h');
  secondaryDashUrl = mkDash('windows-c77e06c0-9e7c-11ea-af6f-cfdb1ee1d6c8', hostKql, 'now-24h');
  pivots = [`[Alert Flyout](${kibanaUrl})`, `[Process & Lateral Dashboard](${primaryDashUrl})`, `[PowerShell Overview](${secondaryDashUrl})`, `[GRR](${grrUrl})`];
} else {
  primaryDashUrl = mkDash('soc-pivot-process-exfil', hostKql, 'now-24h');
  secondaryDashUrl = mkDash('system-Logs-syslog-dashboard', hostKql, 'now-24h');
  pivots = [`[Alert Flyout](${kibanaUrl})`, `[Process & Exfil Dashboard](${primaryDashUrl})`, `[Syslog Activity](${secondaryDashUrl})`, `[GRR](${grrUrl})`];
}

// Compute correlation dedup_key: shortHost::normalizedRuleFamily
const shortHost = host.toLowerCase().split('.')[0];
const ruleFamily = rule.toLowerCase()
  .replace(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/g, '')
  .replace(/\b\d{1,3}(?:\.\d{1,3}){3}\b/g, '')
  .replace(/\b\d+\b/g, '')
  .replace(/[^a-z0-9]+/g, '-')
  .replace(/^-+|-+$/g, '')
  .slice(0, 80) || 'generic-alert';
const dedupKey = `${shortHost}::${ruleFamily}`;

const openCase = (sev === 'high' || sev === 'critical');
const sevRank = { low: 1, medium: 2, high: 3, critical: 4 };
const targetPrio = sev === 'critical' ? 'critical' : (sev === 'high' ? 'high' : 'medium');

// 1. Log run start
const runStart = await ncbReq('POST', 'soc_automation_runs:create', {
  execution_id: executionId,
  workflow_name: '01 - Elastic Security Alert Intake',
  status: 'running',
  trigger_source: 'elastic-to-n8n',
  started_at: nowIso,
  summary: `Processing [${sev.toUpperCase()}] ${rule} on ${host}`,
  n8n_url: n8nUrl,
});
const runId = runStart && runStart.data ? runStart.data.id : null;

// 2. Create or fetch existing alert by alert_uuid
const alertPayload = {
  alert_uuid: uuid,
  title: String(body.summary || `[Elastic ${sev.toUpperCase()}] ${rule} (${host})`).slice(0, 240),
  severity: sev,
  status: openCase ? 'escalated' : 'open',
  source,
  rule_name: rule,
  risk_score: Number(body.risk_score || (sev === 'critical' ? 95 : sev === 'high' ? 75 : 45)),
  host_name: host,
  source_ip: srcIp,
  dest_ip: dstIp,
  mitre_tactics: tactics,
  mitre_techniques: techniques,
  kibana_url: kibanaUrl,
  pivots_md: pivots.join(' · '),
  drilldown_host_url: primaryDashUrl,
  drilldown_edr_url: secondaryDashUrl,
  drilldown_network_url: mkDash('soc-pivot-suricata-network', netKql, 'now-24h'),
  drilldown_rule_url: kibanaUrl,
  drilldown_velo_url: grrUrl,
  drilldown_kql: `${hostKql} | ${netKql}`,
  message: String(body.message || body.description || '').slice(0, 4000),
  raw_json: body.raw_alert || body,
  detected_at: body.timestamp || nowIso,
};

let alertId = null;
try {
  const createdAlert = await ncbReq('POST', 'soc_alerts:create', alertPayload);
  alertId = createdAlert && createdAlert.data ? createdAlert.data.id : null;
} catch (err) {
  // Duplicate alert_uuid — look up existing alert
  const f = encodeURIComponent(JSON.stringify({ alert_uuid: { $eq: uuid } }));
  const existingAlerts = await ncbReq('GET', `soc_alerts:list?filter=${f}&pageSize=1`);
  if (existingAlerts && existingAlerts.data && existingAlerts.data[0]) {
    alertId = existingAlerts.data[0].id;
  } else {
    throw err;
  }
}

let caseId = null;
let caseKey = null;
let correlated = false;
let triggerT1Triage = false;

if (openCase) {
  // 3. Look up an existing open (non-closed) Case by dedup_key
  const caseFilter = encodeURIComponent(JSON.stringify({
    $and: [
      { dedup_key: { $eq: dedupKey } },
      { status: { $ne: 'closed' } },
    ],
  }));
  const existingCasesResp = await ncbReq('GET', `soc_cases:list?filter=${caseFilter}&sort[]=-id&pageSize=1`);
  const existingCase = existingCasesResp && existingCasesResp.data && existingCasesResp.data[0];

  if (existingCase) {
    correlated = true;
    caseId = existingCase.id;
    caseKey = existingCase.case_key;
    const prevCount = Number(existingCase.alert_count || 1);
    const prevRank = sevRank[String(existingCase.priority || 'medium').toLowerCase()] || 2;
    const newRank = sevRank[targetPrio] || 3;
    const nextPriority = newRank > prevRank ? targetPrio : existingCase.priority;
    if (newRank > prevRank) {
      triggerT1Triage = true;
    }

    const mergeCsv = (a, b) => {
      const set = new Set([...String(a || '').split(','), ...String(b || '').split(',')].map(s => s.trim()).filter(Boolean));
      return Array.from(set).join(', ');
    };

    await ncbReq('POST', `soc_cases:update?filterByTk=${caseId}`, {
      alert_count: prevCount + 1,
      last_seen_at: nowIso,
      priority: nextPriority,
      mitre_tactics: mergeCsv(existingCase.mitre_tactics, tactics),
      mitre_techniques: mergeCsv(existingCase.mitre_techniques, techniques),
    });
  } else {
    // Resolve GRR client_id from portal_api /api/ops (best-effort)
    let grrClientId = '';
    try {
      const ops = await this.helpers.httpRequest({
        method: 'GET',
        url: `${PORTAL_URL}/api/ops`,
        headers: { 'Remote-User': 'philipp' },
        json: true,
        timeout: 4000,
      });
      const eps = (ops && Array.isArray(ops.endpoints)) ? ops.endpoints : [];
      const matchEp = eps.find(ep => {
        const n = String(ep.name || '').toLowerCase();
        const fqdn = String((ep.grr && ep.grr.fqdn) || '').toLowerCase();
        const ip = String(ep.ip || '');
        return n === shortHost || fqdn === host.toLowerCase() || fqdn.startsWith(shortHost + '.') || (srcIp && ip === srcIp);
      });
      if (matchEp && matchEp.grr && matchEp.grr.client_id) {
        grrClientId = String(matchEp.grr.client_id);
      }
    } catch (_) {}

    const newKey = `SOC-${String(Date.now()).slice(-6)}`;
    const createdCase = await ncbReq('POST', 'soc_cases:create', {
      case_key: newKey,
      title: String(body.summary || `[${sev.toUpperCase()}] ${rule} on ${host}`).slice(0, 220),
      dedup_key: dedupKey,
      alert_count: 1,
      status: 'new',
      priority: targetPrio,
      escalated: false,
      ai_verdict: 'pending',
      ai_confidence: 0,
      owner: 'Philipp',
      host_name: host,
      grr_client_id: grrClientId,
      mitre_tactics: tactics,
      mitre_techniques: techniques,
      summary: String(body.description || body.message || rule).slice(0, 2000),
      kibana_url: kibanaUrl,
      opened_at: nowIso,
      last_seen_at: nowIso,
    });
    caseId = createdCase && createdCase.data ? createdCase.data.id : null;
    caseKey = createdCase && createdCase.data ? createdCase.data.case_key : newKey;
    triggerT1Triage = Boolean(caseId);
  }

  // 4. Link alert to case
  if (alertId && caseId) {
    await ncbReq('POST', `soc_alerts:update?filterByTk=${alertId}`, { case_id: caseId });
  }

  // 5. Upsert deduped Observable on this Case
  const obsVal = srcIp || host;
  const obsType = srcIp ? 'ip' : 'host';
  if (caseId && obsVal) {
    const obsFilter = encodeURIComponent(JSON.stringify({
      $and: [{ case_id: { $eq: caseId } }, { value: { $eq: obsVal } }],
    }));
    const existingObs = await ncbReq('GET', `soc_observables:list?filter=${obsFilter}&pageSize=1`);
    if (existingObs && existingObs.data && existingObs.data[0]) {
      await ncbReq('POST', `soc_observables:update?filterByTk=${existingObs.data[0].id}`, {
        last_seen: nowIso,
      });
    } else {
      await ncbReq('POST', 'soc_observables:create', {
        ioc_type: obsType,
        value: obsVal,
        category: 'alert_hit',
        verdict: 'suspicious',
        source_feed: source,
        host_name: host,
        enrichment_summary: `Extracted from ${rule} (${sev}) on ${host}`,
        kibana_drilldown_url: srcIp ? mkDash('soc-pivot-suricata-network', netKql, 'now-24h') : primaryDashUrl,
        first_seen: nowIso,
        last_seen: nowIso,
        case_id: caseId,
        alert_id: alertId,
      });
    }
  }
}

// 6. Mark run success
if (runId) {
  const summaryMsg = openCase
    ? (correlated
        ? `Alert #${alertId} correlated into existing Case ${caseKey} (dedup_key=${dedupKey})`
        : `Alert #${alertId} opened new Case ${caseKey} (dedup_key=${dedupKey}); auto-triggering T1 AI Agent`)
    : `Alert #${alertId} ingested (below high/critical auto-case threshold)`;
  await ncbReq('POST', `soc_automation_runs:update?filterByTk=${runId}`, {
    status: 'success',
    finished_at: new Date().toISOString(),
    duration_ms: Date.now() - startedMs,
    summary: summaryMsg,
    case_id: caseId,
    alert_id: alertId,
  });
}

return [{
  json: {
    ok: true,
    alert_id: alertId,
    case_id: caseId,
    case_key: caseKey,
    dedup_key: dedupKey,
    correlated,
    trigger_t1_triage: triggerT1Triage,
    run_id: runId,
  },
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
                "name": "Normalize & Correlate Alert",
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
                    "responseBody": "={{ JSON.stringify($json) }}",
                    "options": {},
                },
            },
            {
                "name": "Trigger T1 AI Triage?",
                "type": "n8n-nodes-base.if",
                "typeVersion": 2.2,
                "position": [940, 300],
                "parameters": {
                    "conditions": {
                        "options": {"caseSensitive": True, "leftValue": "", "typeValidation": "strict"},
                        "conditions": [
                            {
                                "id": "cond-t1",
                                "leftValue": "={{ $json.trigger_t1_triage }}",
                                "rightValue": True,
                                "operator": {"type": "boolean", "operation": "true"},
                            }
                        ],
                        "combinator": "and",
                    }
                },
            },
            {
                "name": "Invoke Tier-1 Auto-Triage Agent",
                "type": "n8n-nodes-base.httpRequest",
                "typeVersion": 4.2,
                "position": [1200, 220],
                "onError": "continueRegularOutput",
                "parameters": {
                    "method": "POST",
                    "url": "http://127.0.0.1:5678/webhook/soc-ai-triage",
                    "sendBody": True,
                    "specifyBody": "json",
                    "jsonBody": "={{ JSON.stringify({ case_id: $json.case_id, trigger: 'auto_intake' }) }}",
                    "options": {"timeout": 120000},
                },
            },
        ],
        "connections": {
            "Elastic Alert Webhook": {"main": [[{"node": "Normalize & Correlate Alert", "type": "main", "index": 0}]]},
            "Normalize & Correlate Alert": {"main": [[{"node": "Respond OK", "type": "main", "index": 0}]]},
            "Respond OK": {"main": [[{"node": "Trigger T1 AI Triage?", "type": "main", "index": 0}]]},
            "Trigger T1 AI Triage?": {
                "main": [
                    [{"node": "Invoke Tier-1 Auto-Triage Agent", "type": "main", "index": 0}],
                    [],
                ]
            },
        },
    }


# ---------------------------------------------------------------------------
# Workflow 02: Daily YARA & IOC Threat Hunt -> NocoBase
# ---------------------------------------------------------------------------

def _wf_daily_yara_hunt() -> dict[str, Any]:
    norm_code = r"""
const body = $input.first().json.body || $input.first().json || {};
const hits = Number(body.hits_count || 0);
const rules = Number(body.yara_rules_loaded || 0);
const hosts = Array.isArray(body.hosts_scanned) ? body.hosts_scanned.join(', ') : 'daybreak, eclipse, lin-srv01, purple-01';
const sev = String(body.severity || (hits > 0 ? 'high' : 'informational')).toLowerCase();
const nowIso = new Date().toISOString();
const firstHit = (Array.isArray(body.yara_hits) && body.yara_hits[0]) || (Array.isArray(body.ioc_hits) && body.ioc_hits[0]) || {};
const hitHost = String(firstHit.host || 'homelab');
const ruleName = String(firstHit.rule || firstHit.feed || 'Daily YARA & Threat-Intel IOC Hunt');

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
      rule_name: ruleName,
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
      dedup_key: `${hitHost.toLowerCase().split('.')[0]}::yara-hunt`,
      alert_count: Math.max(hits, 1),
      status: 'new',
      priority: sev === 'critical' ? 'critical' : 'high',
      escalated: false,
      ai_verdict: 'pending',
      ai_confidence: 0,
      owner: 'Philipp',
      host_name: hitHost,
      summary: String(body.description || '').slice(0, 2000),
      kibana_url: "https://elastic.frenzel.lol/app/discover#/?_g=(time:(from:now-7d,to:now))&_a=(query:(language:kuery,query:'event.dataset%20:%20%22soc.yara_hunt%22'))",
      opened_at: nowIso,
      last_seen_at: nowIso,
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


# ---------------------------------------------------------------------------
# Workflow 03: Elastic Live Drilldown Pivot Runner
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Workflow 04: Sync Alert Status to Kibana Elastic
# ---------------------------------------------------------------------------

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


# ---------------------------------------------------------------------------
# Workflow 05: SOC AI Agent (MCP: DiodeMCP + NocoBase + OpenRouter DeepSeek)
# ---------------------------------------------------------------------------

def _wf_mcp_ai_agent(mcp_cred_id: str, ncb_cred_id: str, openrouter_cred_id: str, model_id: str) -> dict[str, Any]:
    return {
        "name": "05 - SOC AI Agent (MCP: DiodeMCP + NocoBase)",
        "settings": {"executionOrder": "v1"},
        "nodes": [
            {
                "name": "SOC Chat Trigger",
                "type": "@n8n/n8n-nodes-langchain.chatTrigger",
                "typeVersion": 1.1,
                "position": [200, 300],
                "webhookId": "soc-ai-chat",
                "parameters": {
                    "public": False,
                    "options": {
                        "title": "Homelab SOC MCP Agent (DeepSeek V4.1 Flash)",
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
                            "You are Philipp's Homelab SOC AI Agent (DeepSeek V4.1 Flash) with live MCP tool access to:\n"
                            "1) Homelab SOC MCP (/soc/mcp): ClickHouse OCSF telemetry, Detector verdicts, GRR Rapid Response (grr.frenzel.lol), PurpleForge.\n"
                            "2) NocoBase MCP (/api/mcp): SOC Cases (soc_cases), Alerts (soc_alerts), Observables (soc_observables), Response Actions (soc_response_actions), and n8n Runs.\n"
                            "Always verify claims with live tool calls, cite concrete timestamps/hosts/IOCs, and never execute destructive containment without explicit analyst confirmation."
                        )
                    }
                },
            },
            _openrouter_lm_node("OpenRouter DeepSeek V4.1 Flash", openrouter_cred_id, model_id, [360, 560]),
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
                "credentials": {"httpBearerAuth": {"id": mcp_cred_id, "name": "Homelab MCP Gateway Bearer"}},
            },
            {
                "name": "MCP: NocoBase Cases (/api/mcp)",
                "type": "@n8n/n8n-nodes-langchain.mcpClientTool",
                "typeVersion": 1.2,
                "position": [800, 560],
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
            "OpenRouter DeepSeek V4.1 Flash": {"ai_languageModel": [[{"node": "SOC AI Agent", "type": "ai_languageModel", "index": 0}]]},
            "MCP: Homelab SOC (/soc/mcp)": {"ai_tool": [[{"node": "SOC AI Agent", "type": "ai_tool", "index": 0}]]},
            "MCP: NocoBase Cases (/api/mcp)": {"ai_tool": [[{"node": "SOC AI Agent", "type": "ai_tool", "index": 0}]]},
        },
    }


# ---------------------------------------------------------------------------
# Workflow 06: SOC Adaptive Response Router (/webhook/soc-adaptive-response)
# ---------------------------------------------------------------------------

def _wf_adaptive_response_router() -> dict[str, Any]:
    router_code = r"""
const body = $input.first().json.body || $input.first().json || {};
const startedMs = Date.now();
const nowIso = new Date().toISOString();
const executionId = String($execution.id || '');
const n8nUrl = `https://n8n.frenzel.lol/workflow/${$workflow.id}/executions/${$execution.id}`;

const NCB_BASE = ($env.SOC_NOCOBASE_URL || 'http://soc-nocobase:80').replace(/\/$/, '');
const NCB_KEY = $env.SOC_NOCOBASE_API_KEY || '';
const PORTAL_URL = ($env.SOC_PORTAL_URL || 'http://100.81.76.81:8440').replace(/\/$/, '');
const OPENCTI_URL = ($env.SOC_OPENCTI_URL || 'http://100.81.76.81:8463').replace(/\/$/, '');
const OPENCTI_TOKEN = $env.SOC_OPENCTI_TOKEN || '';
const KIBANA_URL = ($env.SOC_KIBANA_URL || 'http://100.81.76.81:8443').replace(/\/$/, '');
const ELASTIC_KEY = $env.SOC_ELASTIC_API_KEY || '';

const ncbReq = async (method, path, payload) => {
  const opts = {
    method,
    url: `${NCB_BASE}/api/${path}`,
    headers: {
      Authorization: `Bearer ${NCB_KEY}`,
      'X-Role': 'root',
      'Content-Type': 'application/json',
    },
    json: true,
    timeout: 15000,
  };
  if (payload !== undefined) opts.body = payload;
  return await this.helpers.httpRequest(opts);
};

const cleanId = (v) => {
  if (v === null || v === undefined || v === '' || String(v).includes('{{')) return null;
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : null;
};
const cleanStr = (v) => {
  if (v === null || v === undefined) return '';
  const s = String(v).trim();
  return s.includes('{{') ? '' : s;
};

const actionType = cleanStr(body.action_type).toLowerCase();
const requestedBy = cleanStr(body.requested_by) || 'Philipp';
let caseId = cleanId(body.case_id);
let alertId = cleanId(body.alert_id);
let actionId = cleanId(body.action_id);
let observableId = cleanId(body.observable_id);
let hostName = cleanStr(body.host_name);
let grrClientId = cleanStr(body.grr_client_id);

// Hydrate case context if case_id provided
let caseRec = null;
if (caseId) {
  try {
    const r = await ncbReq('GET', `soc_cases:get?filterByTk=${caseId}&appends[]=alerts&appends[]=observables`);
    caseRec = r && r.data ? r.data : null;
    if (caseRec) {
      if (!hostName) hostName = cleanStr(caseRec.host_name);
      if (!grrClientId) grrClientId = cleanStr(caseRec.grr_client_id);
    }
  } catch (_) {}
}

// Log automation run start
const runStart = await ncbReq('POST', 'soc_automation_runs:create', {
  execution_id: executionId,
  workflow_name: '06 - SOC Adaptive Response Router',
  status: 'running',
  trigger_source: `nocobase-button:${actionType || 'unknown'}`,
  started_at: nowIso,
  summary: `Action '${actionType}' requested by ${requestedBy}` + (hostName ? ` on ${hostName}` : ''),
  n8n_url: n8nUrl,
  case_id: caseId,
  alert_id: alertId,
});
const runId = runStart && runStart.data ? runStart.data.id : null;

const finishRun = async (status, summary, payloadJson) => {
  if (!runId) return;
  try {
    await ncbReq('POST', `soc_automation_runs:update?filterByTk=${runId}`, {
      status,
      finished_at: new Date().toISOString(),
      duration_ms: Date.now() - startedMs,
      summary: String(summary || '').slice(0, 500),
      payload_json: payloadJson || {},
      case_id: caseId,
      alert_id: alertId,
    });
  } catch (_) {}
};

const addCaseNote = async (noteType, content) => {
  if (!caseId) return;
  try {
    await ncbReq('POST', 'soc_case_notes:create', {
      case_id: caseId,
      author: requestedBy,
      note_type: noteType,
      content,
    });
  } catch (_) {}
};

const resolveGrrClientId = async (targetHost, explicitClientId) => {
  if (explicitClientId && /^C\.[0-9a-f]{16}$/i.test(explicitClientId)) return explicitClientId;
  const ops = await this.helpers.httpRequest({
    method: 'GET',
    url: `${PORTAL_URL}/api/ops`,
    headers: { 'Remote-User': 'philipp' },
    json: true,
    timeout: 6000,
  });
  const eps = (ops && Array.isArray(ops.endpoints)) ? ops.endpoints : [];
  const short = String(targetHost || '').toLowerCase().split('.')[0];
  const ep = eps.find(e => {
    const n = String(e.name || '').toLowerCase();
    const fqdn = String((e.grr && e.grr.fqdn) || '').toLowerCase();
    const ip = String(e.ip || '');
    return n === short || fqdn === String(targetHost || '').toLowerCase() || fqdn.startsWith(short + '.') || ip === targetHost;
  });
  return (ep && ep.grr && ep.grr.client_id) ? String(ep.grr.client_id) : '';
};

let result = { ok: false, action_type: actionType, message: 'Unhandled action_type' };

try {
  // ---- 1. Re-run Tier-1 AI Triage ----
  if (actionType === 'ai_triage') {
    if (!caseId) throw new Error('case_id is required for ai_triage');
    const triageResp = await this.helpers.httpRequest({
      method: 'POST',
      url: 'http://127.0.0.1:5678/webhook/soc-ai-triage',
      body: { case_id: caseId, trigger: 'manual_button', requested_by: requestedBy },
      json: true,
      timeout: 110000,
    });
    const act = await ncbReq('POST', 'soc_response_actions:create', {
      action_type: 'ai_triage',
      tier: 'tier1_immediate',
      status: 'completed',
      target_host: hostName || 'case',
      requested_by: requestedBy,
      executed_at: new Date().toISOString(),
      result_summary: `T1 Verdict: ${triageResp.verdict || 'completed'} (${triageResp.confidence || 0}%, escalated=${Boolean(triageResp.escalated)})`,
      result_json: triageResp,
      case_id: caseId,
    });
    result = {
      ok: true,
      action_type: 'ai_triage',
      action_id: act && act.data ? act.data.id : null,
      triage: triageResp,
      message: `T1 AI Triage completed: ${triageResp.verdict} (${triageResp.confidence}%)`,
    };
  }

  // ---- 2. Tier-1 Live GRR DFIR Flows ----
  else if (['grr_processes', 'grr_netstat', 'grr_interrogate', 'grr_services'].includes(actionType)) {
    const flowMap = {
      grr_processes: 'ListProcesses',
      grr_netstat: 'Netstat',
      grr_interrogate: 'Interrogate',
      grr_services: 'ListRunningServices',
    };
    const flowName = flowMap[actionType];
    const resolvedCid = await resolveGrrClientId(hostName, grrClientId);
    if (!resolvedCid) {
      throw new Error(`Could not resolve GRR client_id for host '${hostName || 'unknown'}' (is the host enrolled in GRR?)`);
    }
    const flowResp = await this.helpers.httpRequest({
      method: 'POST',
      url: `${PORTAL_URL}/api/actions/grr-triage`,
      headers: { 'Remote-User': 'philipp', 'Content-Type': 'application/json' },
      body: { client_id: resolvedCid, flow_name: flowName },
      json: true,
      timeout: 15000,
    });
    if (!flowResp || !flowResp.ok) {
      throw new Error(`GRR flow failed: ${JSON.stringify(flowResp)}`);
    }
    if (caseId && !grrClientId) {
      await ncbReq('POST', `soc_cases:update?filterByTk=${caseId}`, { grr_client_id: resolvedCid });
    }
    const flowUrl = String(flowResp.ui_url || `https://grr.frenzel.lol/v2/clients/${resolvedCid}/flows/${flowResp.flow_id}`);
    const summary = `GRR ${flowName} started on ${hostName || resolvedCid} (flow ${flowResp.flow_id}, state=${flowResp.state})`;
    const act = await ncbReq('POST', 'soc_response_actions:create', {
      action_type: actionType,
      tier: 'tier1_immediate',
      status: 'completed',
      target_host: hostName || resolvedCid,
      requested_by: requestedBy,
      executed_at: new Date().toISOString(),
      result_summary: summary,
      grr_flow_url: flowUrl,
      result_json: flowResp,
      case_id: caseId,
      alert_id: alertId,
    });
    await addCaseNote('grr_dfir', `### GRR Live DFIR: ${flowName}\n- **Host:** \`${hostName || resolvedCid}\` (\`${resolvedCid}\`)\n- **Flow ID:** \`${flowResp.flow_id}\`\n- **Inspect Results:** [Open in GRR Admin UI](${flowUrl})`);
    result = {
      ok: true,
      action_type: actionType,
      action_id: act && act.data ? act.data.id : null,
      client_id: resolvedCid,
      flow_id: flowResp.flow_id,
      grr_flow_url: flowUrl,
      message: summary,
    };
  }

  // ---- 3. OpenCTI Threat-Intel Enrichment ----
  else if (actionType === 'opencti_enrich') {
    const targets = [];
    const directVal = cleanStr(body.value);
    if (observableId || directVal) {
      targets.push({ id: observableId, value: directVal });
    } else if (caseRec && Array.isArray(caseRec.observables) && caseRec.observables.length) {
      for (const o of caseRec.observables.slice(0, 10)) {
        targets.push({ id: o.id, value: o.value });
      }
    } else if (hostName) {
      targets.push({ id: null, value: hostName });
    }
    const enrichments = [];
    for (const t of targets) {
      if (!t.value) continue;
      let hitSummary = 'No matching OpenCTI indicators found';
      let verdict = null;
      let rawHits = [];
      try {
        const gql = await this.helpers.httpRequest({
          method: 'POST',
          url: `${OPENCTI_URL}/graphql`,
          headers: {
            Authorization: `Bearer ${OPENCTI_TOKEN}`,
            'Content-Type': 'application/json',
          },
          body: {
            query: `query($search: String) {
              stixCyberObservables(search: $search, first: 5) {
                edges { node { id entity_type observable_value x_opencti_score x_opencti_description } }
              }
              indicators(search: $search, first: 5) {
                edges { node { id name pattern x_opencti_score valid_from } }
              }
            }`,
            variables: { search: t.value },
          },
          json: true,
          timeout: 10000,
        });
        const obsEdges = (gql && gql.data && gql.data.stixCyberObservables && gql.data.stixCyberObservables.edges) || [];
        const indEdges = (gql && gql.data && gql.data.indicators && gql.data.indicators.edges) || [];
        rawHits = [...obsEdges.map(e => e.node), ...indEdges.map(e => e.node)];
        if (rawHits.length > 0) {
          const maxScore = Math.max(...rawHits.map(h => Number(h.x_opencti_score || 0)));
          verdict = maxScore >= 70 ? 'malicious' : (maxScore >= 30 ? 'suspicious' : 'unknown');
          hitSummary = `OpenCTI: ${rawHits.length} hit(s), max score ${maxScore}/100 (${rawHits.map(h => h.name || h.observable_value).slice(0, 3).join(', ')})`;
        }
      } catch (e) {
        hitSummary = `OpenCTI query error: ${e.message}`;
      }
      if (t.id) {
        const patch = { enrichment_summary: hitSummary, last_seen: nowIso };
        if (verdict) patch.verdict = verdict;
        await ncbReq('POST', `soc_observables:update?filterByTk=${t.id}`, patch);
      }
      enrichments.push({ value: t.value, summary: hitSummary, hits: rawHits.length });
    }
    const summary = `OpenCTI enriched ${enrichments.length} observable(s): ` + enrichments.map(e => `${e.value} (${e.hits} hits)`).join('; ');
    const act = await ncbReq('POST', 'soc_response_actions:create', {
      action_type: 'opencti_enrich',
      tier: 'tier1_immediate',
      status: 'completed',
      target_host: hostName || directVal || 'observables',
      requested_by: requestedBy,
      executed_at: new Date().toISOString(),
      result_summary: summary,
      result_json: { enrichments },
      case_id: caseId,
    });
    await addCaseNote('enrichment', `### OpenCTI Threat-Intel Enrichment\n${enrichments.map(e => `- \`${e.value}\`: ${e.summary}`).join('\n')}`);
    result = { ok: true, action_type: 'opencti_enrich', action_id: act && act.data ? act.data.id : null, enrichments, message: summary };
  }

  // ---- 4. Kibana Alert Ack / Close ----
  else if (actionType === 'elastic_ack' || actionType === 'elastic_close') {
    const targetStatus = actionType === 'elastic_close' ? 'closed' : 'acknowledged';
    const signalUuids = [];
    const alertIdsToUpdate = [];
    const directUuid = cleanStr(body.alert_uuid);
    if (directUuid) signalUuids.push(directUuid);
    if (alertId) alertIdsToUpdate.push(alertId);
    if (caseRec && Array.isArray(caseRec.alerts)) {
      for (const a of caseRec.alerts) {
        if (a.alert_uuid && !signalUuids.includes(a.alert_uuid)) signalUuids.push(a.alert_uuid);
        if (a.id && !alertIdsToUpdate.includes(a.id)) alertIdsToUpdate.push(a.id);
      }
    }
    let kibanaRes = { skipped: true };
    if (signalUuids.length > 0 && ELASTIC_KEY) {
      try {
        kibanaRes = await this.helpers.httpRequest({
          method: 'PUT',
          url: `${KIBANA_URL}/api/detection_engine/signals/status`,
          headers: {
            Authorization: `ApiKey ${ELASTIC_KEY}`,
            'kbn-xsrf': 'true',
            'Content-Type': 'application/json',
          },
          body: { signal_ids: signalUuids, status: targetStatus },
          json: true,
          timeout: 12000,
        });
      } catch (e) {
        kibanaRes = { note: `Kibana sync note (synthetic/non-Kibana UUIDs are fine): ${e.message}` };
      }
    }
    for (const aid of alertIdsToUpdate) {
      await ncbReq('POST', `soc_alerts:update?filterByTk=${aid}`, { status: targetStatus });
    }
    if (actionType === 'elastic_close' && caseId) {
      await ncbReq('POST', `soc_cases:update?filterByTk=${caseId}`, { status: 'closed', closed_at: nowIso });
    }
    const summary = `Synced ${alertIdsToUpdate.length} alert(s) to '${targetStatus}'` + (actionType === 'elastic_close' && caseId ? ` & closed Case #${caseId}` : '');
    const act = await ncbReq('POST', 'soc_response_actions:create', {
      action_type: actionType,
      tier: 'tier1_immediate',
      status: 'completed',
      target_host: hostName || 'elastic',
      requested_by: requestedBy,
      executed_at: new Date().toISOString(),
      result_summary: summary,
      result_json: kibanaRes,
      case_id: caseId,
      alert_id: alertId,
    });
    await addCaseNote('analyst', `**${requestedBy}** ran \`${actionType}\`: ${summary}`);
    result = { ok: true, action_type: actionType, action_id: act && act.data ? act.data.id : null, message: summary };
  }

  // ---- 5. YARA Hunt & PurpleForge Verification ----
  else if (actionType === 'yara_hunt') {
    const resp = await this.helpers.httpRequest({
      method: 'POST',
      url: `${PORTAL_URL}/api/actions/yara-hunt`,
      headers: { 'Remote-User': 'philipp', 'Content-Type': 'application/json' },
      body: {},
      json: true,
      timeout: 10000,
    });
    const act = await ncbReq('POST', 'soc_response_actions:create', {
      action_type: 'yara_hunt',
      tier: 'tier1_immediate',
      status: 'completed',
      target_host: hostName || 'all-hosts',
      requested_by: requestedBy,
      executed_at: new Date().toISOString(),
      result_summary: `Triggered soc-daily-yara-hunt.service (5,088 YARA-Forge rules + Feodo/OpenPhish IOCs)`,
      result_json: resp,
      case_id: caseId,
    });
    result = { ok: true, action_type: 'yara_hunt', action_id: act && act.data ? act.data.id : null, message: 'YARA & IOC Hunt triggered cleanly' };
  }

  else if (actionType === 'purple_verify') {
    const campaignId = cleanStr(body.campaign_id) || 'quick_smoke';
    const resp = await this.helpers.httpRequest({
      method: 'POST',
      url: `${PORTAL_URL}/api/actions/purple-run`,
      headers: { 'Remote-User': 'philipp', 'Content-Type': 'application/json' },
      body: { campaign_id: campaignId },
      json: true,
      timeout: 15000,
    });
    const act = await ncbReq('POST', 'soc_response_actions:create', {
      action_type: 'purple_verify',
      tier: 'tier1_immediate',
      status: 'completed',
      target_host: hostName || 'cyber-range',
      requested_by: requestedBy,
      executed_at: new Date().toISOString(),
      result_summary: `Launched PurpleForge verification campaign '${campaignId}'`,
      result_json: resp,
      case_id: caseId,
    });
    result = { ok: true, action_type: 'purple_verify', action_id: act && act.data ? act.data.id : null, message: `PurpleForge '${campaignId}' started` };
  }

  // ---- 6. Tier-2 Approval Gate: Request Cyber Range Airgap (NEVER executes directly!) ----
  else if (actionType === 'request_range_airgap' || actionType === 'range_airgap') {
    const reason = cleanStr(body.reason) || `Requested by ${requestedBy} from NocoBase SOC Workbench`;
    const act = await ncbReq('POST', 'soc_response_actions:create', {
      action_type: 'range_airgap',
      tier: 'tier2_approval',
      status: 'pending_approval',
      target_host: hostName || 'cyber-range (br-soc-range)',
      requested_by: requestedBy,
      result_summary: `PENDING APPROVAL: ${reason}. Click 'Approve & Execute' in Pending Tier-2 Approvals to switch br-soc-range to AIRGAP.`,
      result_json: { gated: true, requested_mode: 'airgap', reason },
      case_id: caseId,
      alert_id: alertId,
    });
    await addCaseNote('containment', `### Tier-2 Containment Proposal Queued (Pending Approval)\n- **Action:** \`range_airgap\` (Isolate Cyber Range)\n- **Requested By:** ${requestedBy}\n- **Reason:** ${reason}\n- **Status:** Awaiting explicit approval in NocoBase.`);
    result = {
      ok: true,
      action_type: 'range_airgap',
      pending_approval: true,
      executed: false,
      action_id: act && act.data ? act.data.id : null,
      message: 'Tier-2 Cyber Range Airgap queued for analyst approval (not executed yet).',
    };
  }

  // ---- 7. Approve & Execute a Pending Tier-2 Response Action ----
  else if (actionType === 'approve_response_action') {
    if (!actionId) throw new Error('action_id is required to approve a Tier-2 response action');
    const recResp = await ncbReq('GET', `soc_response_actions:get?filterByTk=${actionId}`);
    const actRec = recResp && recResp.data ? recResp.data : null;
    if (!actRec) throw new Error(`Response action #${actionId} not found`);
    if (actRec.status !== 'pending_approval') {
      throw new Error(`Refusing execution: action #${actionId} has status '${actRec.status}', expected 'pending_approval'`);
    }
    if (!caseId && actRec.case_id) caseId = actRec.case_id;

    await ncbReq('POST', `soc_response_actions:update?filterByTk=${actionId}`, {
      status: 'running',
      approved_by: requestedBy,
      approved_at: nowIso,
    });

    let execRes = {};
    let execSummary = '';
    if (actRec.action_type === 'range_airgap' || actRec.action_type === 'range_nat') {
      const mode = actRec.action_type === 'range_airgap' ? 'airgap' : 'nat';
      execRes = await this.helpers.httpRequest({
        method: 'POST',
        url: `${PORTAL_URL}/api/actions/range-mode`,
        headers: { 'Remote-User': 'philipp', 'Content-Type': 'application/json' },
        body: { mode },
        json: true,
        timeout: 20000,
      });
      if (!execRes || !execRes.ok) {
        throw new Error(`rangectl net ${mode} failed: ${JSON.stringify(execRes)}`);
      }
      execSummary = `Approved by ${requestedBy}: Cyber Range switched to ${mode.toUpperCase()} (${execRes.detail || 'ok'})`;
      if (caseId && mode === 'airgap') {
        await ncbReq('POST', `soc_cases:update?filterByTk=${caseId}`, { status: 'containment' });
      }
    } else {
      execSummary = `Approved by ${requestedBy}: marked '${actRec.action_type}' executed.`;
    }

    await ncbReq('POST', `soc_response_actions:update?filterByTk=${actionId}`, {
      status: 'completed',
      executed_at: new Date().toISOString(),
      result_summary: execSummary,
      result_json: execRes,
    });
    await addCaseNote('containment', `### Tier-2 Containment Approved & Executed\n- **Action:** \`${actRec.action_type}\` (#${actionId})\n- **Approved By:** ${requestedBy}\n- **Result:** ${execSummary}`);
    result = { ok: true, action_type: actRec.action_type, action_id: actionId, status: 'completed', message: execSummary };
  }

  // ---- 8. Reject a Pending Tier-2 Response Action ----
  else if (actionType === 'reject_response_action') {
    if (!actionId) throw new Error('action_id is required to reject a pending action');
    const recResp = await ncbReq('GET', `soc_response_actions:get?filterByTk=${actionId}`);
    const actRec = recResp && recResp.data ? recResp.data : null;
    if (!actRec) throw new Error(`Response action #${actionId} not found`);
    if (actRec.status !== 'pending_approval') {
      throw new Error(`Action #${actionId} is '${actRec.status}', not 'pending_approval'`);
    }
    if (!caseId && actRec.case_id) caseId = actRec.case_id;
    await ncbReq('POST', `soc_response_actions:update?filterByTk=${actionId}`, {
      status: 'rejected',
      approved_by: requestedBy,
      approved_at: nowIso,
      result_summary: `Rejected by ${requestedBy} at ${nowIso}`,
    });
    await addCaseNote('containment', `**${requestedBy}** rejected pending Tier-2 action #${actionId} (\`${actRec.action_type}\`).`);
    result = { ok: true, action_type: actRec.action_type, action_id: actionId, status: 'rejected', message: `Rejected pending action #${actionId}` };
  }

  // ---- 9. Analyst Override: Promote / Reopen Case to Tier-2 Pending ----
  else if (actionType === 'escalate_to_t2') {
    if (!caseId) throw new Error('case_id is required for escalate_to_t2');
    const reason = cleanStr(body.reason) || `Manually escalated to Tier-2 by ${requestedBy}`;
    await ncbReq('POST', `soc_cases:update?filterByTk=${caseId}`, {
      status: 'investigating',
      escalated: true,
      closed_at: null,
      escalation_reason: reason,
    });
    await addCaseNote('analyst', `**${requestedBy}** escalated Case #${caseId} to Tier-2 Pending: ${reason}`);
    result = { ok: true, action_type: 'escalate_to_t2', case_id: caseId, message: `Case #${caseId} escalated to Tier-2 Pending` };
  }

  else {
    throw new Error(`Unsupported adaptive response action_type: '${actionType}'`);
  }

  await finishRun('success', result.message, result);
} catch (err) {
  const errMsg = String(err && err.message ? err.message : err);
  if (actionId && actionType === 'approve_response_action') {
    try {
      await ncbReq('POST', `soc_response_actions:update?filterByTk=${actionId}`, {
        status: 'failed',
        result_summary: `Execution failed: ${errMsg}`,
      });
    } catch (_) {}
  }
  await finishRun('error', `Action '${actionType}' failed: ${errMsg}`, { error: errMsg });
  result = { ok: false, action_type: actionType, error: errMsg, message: errMsg };
}

return [{ json: result }];
""".strip()

    return {
        "name": "06 - SOC Adaptive Response Router",
        "settings": {"executionOrder": "v1"},
        "nodes": [
            {
                "name": "Adaptive Response Webhook",
                "type": "n8n-nodes-base.webhook",
                "typeVersion": 2,
                "position": [180, 300],
                "webhookId": "soc-adaptive-response",
                "parameters": {
                    "httpMethod": "POST",
                    "path": "soc-adaptive-response",
                    "responseMode": "responseNode",
                    "options": {},
                },
            },
            {
                "name": "Execute Adaptive Response",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [480, 300],
                "parameters": {"jsCode": router_code},
            },
            {
                "name": "Respond Adaptive Action",
                "type": "n8n-nodes-base.respondToWebhook",
                "typeVersion": 1.1,
                "position": [780, 300],
                "parameters": {
                    "respondWith": "json",
                    "responseBody": "={{ JSON.stringify($json) }}",
                    "options": {},
                },
            },
        ],
        "connections": {
            "Adaptive Response Webhook": {"main": [[{"node": "Execute Adaptive Response", "type": "main", "index": 0}]]},
            "Execute Adaptive Response": {"main": [[{"node": "Respond Adaptive Action", "type": "main", "index": 0}]]},
        },
    }


# ---------------------------------------------------------------------------
# Workflow 07: Tier-1 Auto-Triage & Escalation Agent (/webhook/soc-ai-triage)
# ---------------------------------------------------------------------------

def _wf_t1_auto_triage_agent(openrouter_cred_id: str, model_id: str) -> dict[str, Any]:
    load_case_code = r"""
const body = $input.first().json.body || $input.first().json || {};
const startedMs = Date.now();
const nowIso = new Date().toISOString();
const executionId = String($execution.id || '');
const n8nUrl = `https://n8n.frenzel.lol/workflow/${$workflow.id}/executions/${$execution.id}`;

const NCB_BASE = ($env.SOC_NOCOBASE_URL || 'http://soc-nocobase:80').replace(/\/$/, '');
const NCB_KEY = $env.SOC_NOCOBASE_API_KEY || '';
const caseId = Number(body.case_id);
if (!caseId) throw new Error('case_id is required for Tier-1 AI Triage');

const ncbReq = async (method, path, payload) => {
  const opts = {
    method,
    url: `${NCB_BASE}/api/${path}`,
    headers: {
      Authorization: `Bearer ${NCB_KEY}`,
      'X-Role': 'root',
      'Content-Type': 'application/json',
    },
    json: true,
    timeout: 15000,
  };
  if (payload !== undefined) opts.body = payload;
  return await this.helpers.httpRequest(opts);
};

const caseResp = await ncbReq('GET', `soc_cases:get?filterByTk=${caseId}&appends[]=alerts&appends[]=observables&appends[]=response_actions&appends[]=notes`);
const c = caseResp && caseResp.data ? caseResp.data : null;
if (!c) throw new Error(`SOC Case #${caseId} not found`);

const runStart = await ncbReq('POST', 'soc_automation_runs:create', {
  execution_id: executionId,
  workflow_name: '07 - Tier-1 Auto-Triage & Escalation Agent',
  status: 'running',
  trigger_source: String(body.trigger || 'auto_intake'),
  started_at: nowIso,
  summary: `Tier-1 AI Triage started for ${c.case_key || '#' + caseId} (${c.host_name || 'unknown'})`,
  n8n_url: n8nUrl,
  case_id: caseId,
});
const runId = runStart && runStart.data ? runStart.data.id : null;

const alertsSummary = (c.alerts || []).slice(0, 15).map(a => ({
  id: a.id,
  alert_uuid: a.alert_uuid,
  severity: a.severity,
  source: a.source,
  rule_name: a.rule_name,
  host_name: a.host_name,
  source_ip: a.source_ip,
  dest_ip: a.dest_ip,
  mitre_tactics: a.mitre_tactics,
  mitre_techniques: a.mitre_techniques,
  message: String(a.message || '').slice(0, 500),
  detected_at: a.detected_at,
}));

const obsSummary = (c.observables || []).slice(0, 15).map(o => ({
  type: o.ioc_type,
  value: o.value,
  verdict: o.verdict,
  source: o.source_feed,
  enrichment: o.enrichment_summary,
}));

const agentPrompt = [
  `Investigate SOC Case ${c.case_key} (ID: ${c.id}):`,
  `- Title: ${c.title}`,
  `- Priority: ${c.priority} | Current Status: ${c.status} | Correlated Alert Count: ${c.alert_count || alertsSummary.length}`,
  `- Primary Host: ${c.host_name || 'unknown'} | GRR Client ID: ${c.grr_client_id || 'not resolved'}`,
  `- MITRE: tactics=[${c.mitre_tactics || ''}] techniques=[${c.mitre_techniques || ''}]`,
  `- Summary: ${c.summary || ''}`,
  ``,
  `Linked Alerts (${alertsSummary.length}):`,
  JSON.stringify(alertsSummary, null, 2),
  ``,
  `Linked Observables (${obsSummary.length}):`,
  JSON.stringify(obsSummary, null, 2),
  ``,
  `MANDATORY INVESTIGATION STEPS:`,
  `1. Call elastic_security_query for surrounding host/IP logs on '${c.host_name || 'unknown'}' (last 24h).`,
  `2. Call elastic_defend_edr_query for Elastic Defend EDR endpoint events (process/file/network) on '${c.host_name || 'unknown'}'.`,
  `3. Call opencti_ioc_lookup for the primary IP, hash, or host/tool indicator if relevant.`,
  `4. Call internet_threat_lookup for any CVE, suspicious binary/LOLBin, MITRE technique, or external IP/domain.`,
  `5. Return ONLY a single valid JSON object matching the exact output schema in your system prompt.`,
].join('\n');

return [{
  json: {
    case_id: caseId,
    case_key: c.case_key || `SOC-${caseId}`,
    case_status: c.status || 'new',
    host_name: c.host_name || '',
    existing_tactics: c.mitre_tactics || '',
    existing_techniques: c.mitre_techniques || '',
    run_id: runId,
    started_ms: startedMs,
    agent_prompt: agentPrompt,
  },
}];
""".strip()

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
      _source: ['@timestamp', 'host.name', 'event.module', 'event.category', 'event.action', 'process.name', 'process.executable', 'process.command_line', 'process.parent.name', 'process.hash.sha256', 'file.path', 'user.name', 'destination.ip', 'destination.port', 'message'],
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
      category: s.event && s.event.category,
      action: s.event && s.event.action,
      user: s.user && s.user.name,
      parent_proc: s.process && s.process.parent && s.process.parent.name,
      proc: s.process && s.process.name,
      exe: s.process && s.process.executable,
      cmd: s.process && s.process.command_line ? String(s.process.command_line).slice(0, 260) : undefined,
      sha256: s.process && s.process.hash && s.process.hash.sha256,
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
        attackPatterns(search: $search, first: 3) {
          edges { node { name x_mitre_id description } }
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
    attack_patterns: ((d.attackPatterns && d.attackPatterns.edges) || []).map(e => ({
      id: e.node.x_mitre_id,
      name: e.node.name,
      desc: String(e.node.description || '').slice(0, 220),
    })),
  });
} catch (err) {
  return JSON.stringify({ term, error: String(err.message || err) });
}
""".strip()

    tool_internet_intel = r"""
const term = String(query || '').trim();
if (!term) return JSON.stringify({ error: 'Provide a CVE, MITRE technique, IP, hash, domain, or security term' });
const out = { query: term, sources: {} };

// 1. NVD CVE lookup if query contains CVE-YYYY-NNNN
const cveMatch = term.match(/CVE-\d{4}-\d{4,7}/i);
if (cveMatch) {
  try {
    const nvd = await this.helpers.httpRequest({
      method: 'GET',
      url: `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${encodeURIComponent(cveMatch[0].toUpperCase())}`,
      json: true,
      timeout: 8000,
    });
    const v = nvd && nvd.vulnerabilities && nvd.vulnerabilities[0] && nvd.vulnerabilities[0].cve;
    if (v) {
      const desc = (v.descriptions || []).find(d => d.lang === 'en');
      out.sources.nvd = {
        id: v.id,
        published: v.published,
        description: desc ? String(desc.value).slice(0, 500) : '',
      };
    }
  } catch (e) {
    out.sources.nvd = { error: String(e.message || e) };
  }
}

// 2. ThreatFox IOC lookup for IPs / hashes / domains
if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(term) || /^[a-f0-9]{32,64}$/i.test(term) || /^[a-z0-9.-]+\.[a-z]{2,}$/i.test(term)) {
  try {
    const tf = await this.helpers.httpRequest({
      method: 'POST',
      url: 'https://threatfox-api.abuse.ch/api/v1/',
      body: { query: 'search_ioc', search_term: term },
      json: true,
      timeout: 7000,
    });
    out.sources.threatfox = {
      query_status: tf && tf.query_status,
      hits: Array.isArray(tf && tf.data) ? tf.data.slice(0, 3).map(h => ({
        malware: h.malware_printable,
        threat_type: h.threat_type,
        confidence: h.confidence_level,
        first_seen: h.first_seen,
      })) : [],
    };
  } catch (e) {
    out.sources.threatfox = { note: String(e.message || e) };
  }
}

// 3. DuckDuckGo Instant Answer & Wikipedia Summary for general threat/LOLBin/MITRE web research
try {
  const ddg = await this.helpers.httpRequest({
    method: 'GET',
    url: `https://api.duckduckgo.com/?q=${encodeURIComponent(term)}&format=json&no_html=1&skip_disambig=1`,
    json: true,
    timeout: 7000,
  });
  out.sources.duckduckgo = {
    heading: ddg && ddg.Heading,
    abstract: ddg && ddg.AbstractText ? String(ddg.AbstractText).slice(0, 500) : '',
    abstract_url: ddg && ddg.AbstractURL,
    related: ((ddg && ddg.RelatedTopics) || []).slice(0, 4).map(r => r.Text).filter(Boolean),
  };
} catch (e) {
  out.sources.duckduckgo = { error: String(e.message || e) };
}

try {
  const wiki = await this.helpers.httpRequest({
    method: 'GET',
    url: `https://en.wikipedia.org/w/api.php?action=query&list=search&srsearch=${encodeURIComponent(term)}&srlimit=3&format=json`,
    headers: { 'User-Agent': 'HomelabSOC-T1-Agent/1.0' },
    json: true,
    timeout: 7000,
  });
  const sr = (wiki && wiki.query && wiki.query.search) || [];
  out.sources.wikipedia_search = sr.map(s => ({
    title: s.title,
    snippet: String(s.snippet || '').replace(/<[^>]+>/g, '').slice(0, 220),
  }));
} catch (_) {}

return JSON.stringify(out);
""".strip()

    apply_verdict_code = r"""
const ctx = $('Load Case Context (NocoBase)').item.json;
const rawOut = String($input.first().json.output || $input.first().json.text || '');
const nowIso = new Date().toISOString();

const NCB_BASE = ($env.SOC_NOCOBASE_URL || 'http://soc-nocobase:80').replace(/\/$/, '');
const NCB_KEY = $env.SOC_NOCOBASE_API_KEY || '';
const ncbReq = async (method, path, payload) => {
  const opts = {
    method,
    url: `${NCB_BASE}/api/${path}`,
    headers: {
      Authorization: `Bearer ${NCB_KEY}`,
      'X-Role': 'root',
      'Content-Type': 'application/json',
    },
    json: true,
    timeout: 15000,
  };
  if (payload !== undefined) opts.body = payload;
  return await this.helpers.httpRequest(opts);
};

// Robustly extract JSON object from LLM output
let parsed = null;
const tryParse = (s) => {
  try { return JSON.parse(s); } catch (_) { return null; }
};
parsed = tryParse(rawOut.trim());
if (!parsed) {
  const fenced = rawOut.match(/```(?:json)?\s*([\s\S]*?)```/i);
  if (fenced) parsed = tryParse(fenced[1].trim());
}
if (!parsed) {
  const firstBrace = rawOut.indexOf('{');
  const lastBrace = rawOut.lastIndexOf('}');
  if (firstBrace >= 0 && lastBrace > firstBrace) {
    parsed = tryParse(rawOut.slice(firstBrace, lastBrace + 1));
  }
}
if (!parsed || typeof parsed !== 'object') {
  parsed = {
    verdict: 'needs_investigation',
    confidence: 50,
    escalate: true,
    escalation_reason: 'T1 AI Agent produced unstructured output; escalating to Tier-2 Sentinel for review.',
    triage_markdown: rawOut.slice(0, 6000) || 'No triage text produced.',
    remediation_markdown: 'Review raw alerts in Kibana and run live GRR triage.',
    recommended_tier2_actions: [],
  };
}

const allowedVerdicts = new Set(['true_positive', 'needs_investigation', 'benign_test', 'false_positive']);
const verdict = allowedVerdicts.has(String(parsed.verdict || '').toLowerCase())
  ? String(parsed.verdict).toLowerCase()
  : 'needs_investigation';
const confidence = Math.max(0, Math.min(100, Math.round(Number(parsed.confidence || 50))));
// Policy: escalate ONLY confirmed true_positive; auto-close ALL benign_test / false_positive; keep needs_investigation in T1 review
const isBenign = (verdict === 'benign_test' || verdict === 'false_positive');
const escalate = (verdict === 'true_positive');
const t1Summary = String(parsed.t1_summary || parsed.escalation_reason || '').slice(0, 1500);
const toolsUsed = Array.isArray(parsed.tools_used) ? parsed.tools_used.map(String).slice(0, 8) : ['elastic_security', 'elastic_defend_edr', 'opencti', 'internet_intel'];
const triageMd = String(parsed.triage_markdown || rawOut).slice(0, 12000);
const remediationMd = String(parsed.remediation_markdown || '').slice(0, 6000);

const mergeCsv = (a, b) => {
  const set = new Set([...String(a || '').split(','), ...String(b || '').split(',')].map(s => s.trim()).filter(Boolean));
  return Array.from(set).join(', ');
};

let nextStatus = ctx.case_status || 'new';
let closedAt = null;
if (isBenign) {
  nextStatus = 'closed';
  closedAt = nowIso;
} else if (escalate) {
  if (nextStatus !== 'containment') nextStatus = 'investigating';
} else {
  if (nextStatus !== 'containment' && nextStatus !== 'closed') nextStatus = 'triage';
}

const casePatch = {
  status: nextStatus,
  escalated: escalate,
  escalation_reason: t1Summary,
  ai_verdict: verdict,
  ai_confidence: confidence,
  ai_last_triaged_at: nowIso,
  ai_triage_notes: triageMd,
  remediation: remediationMd,
  mitre_tactics: mergeCsv(ctx.existing_tactics, parsed.mitre_tactics),
  mitre_techniques: mergeCsv(ctx.existing_techniques, parsed.mitre_techniques),
};
if (closedAt) casePatch.closed_at = closedAt;

await ncbReq('POST', `soc_cases:update?filterByTk=${ctx.case_id}`, casePatch);

// Add chronological T1 investigation note
const actionBadge = escalate ? 'ESCALATED TO TIER-2' : (isBenign ? 'AUTO-CLOSED BY TIER-1' : 'HELD IN TIER-1 REVIEW');
const noteBody = [
  `### Tier-1 AI Verdict: \`${verdict}\` (${confidence}%) — **${actionBadge}**`,
  t1Summary ? `> **TL;DR:** ${t1Summary}` : '',
  toolsUsed.length ? `**Tools Checked:** ${toolsUsed.map(t => '`' + t + '`').join(' · ')}` : '',
  '',
  triageMd,
].filter(Boolean).join('\n');

await ncbReq('POST', 'soc_case_notes:create', {
  case_id: ctx.case_id,
  author: 'Tier-1 AI Agent (DeepSeek V4.1 Flash)',
  note_type: 'ai_t1',
  content: noteBody,
});

// Queue recommended Tier-2 approval-gated containment proposals (never execute automatically!)
const queuedActions = [];
const recT2 = Array.isArray(parsed.recommended_tier2_actions) ? parsed.recommended_tier2_actions : [];
if (escalate && recT2.length > 0) {
  const pendFilter = encodeURIComponent(JSON.stringify({
    $and: [{ case_id: { $eq: ctx.case_id } }, { status: { $eq: 'pending_approval' } }],
  }));
  const existingPend = await ncbReq('GET', `soc_response_actions:list?filter=${pendFilter}&pageSize=20`);
  const existingTypes = new Set(((existingPend && existingPend.data) || []).map(a => a.action_type));

  for (const item of recT2.slice(0, 3)) {
    const rawType = typeof item === 'string' ? item : String(item.action_type || '');
    const atype = ['range_airgap', 'range_nat'].includes(rawType) ? rawType : 'range_airgap';
    const reason = typeof item === 'object' && item.reason ? String(item.reason) : t1Summary || 'Recommended by Tier-1 AI Agent';
    if (existingTypes.has(atype)) continue;
    existingTypes.add(atype);
    const created = await ncbReq('POST', 'soc_response_actions:create', {
      action_type: atype,
      tier: 'tier2_approval',
      status: 'pending_approval',
      target_host: ctx.host_name || 'cyber-range',
      requested_by: 'Tier-1 AI Agent (DeepSeek V4.1 Flash)',
      result_summary: `T1 Proposal (Pending Approval): ${reason}`,
      result_json: { proposed_by: 't1_ai_agent', verdict, confidence, reason },
      case_id: ctx.case_id,
    });
    if (created && created.data && created.data.id) {
      queuedActions.push({ id: created.data.id, action_type: atype, reason });
    }
  }
}

if (ctx.run_id) {
  await ncbReq('POST', `soc_automation_runs:update?filterByTk=${ctx.run_id}`, {
    status: 'success',
    finished_at: new Date().toISOString(),
    duration_ms: Date.now() - ctx.started_ms,
    summary: `${ctx.case_key} (${ctx.host_name}): ${verdict} (${confidence}%) -> ${actionBadge}`,
    payload_json: { verdict, confidence, escalated: escalate, auto_closed: isBenign, t1_summary: t1Summary, tools_used: toolsUsed, queued_tier2_actions: queuedActions },
    case_id: ctx.case_id,
  });
}

return [{
  json: {
    ok: true,
    case_id: ctx.case_id,
    case_key: ctx.case_key,
    verdict,
    confidence,
    escalated: escalate,
    auto_closed: isBenign,
    t1_summary: t1Summary,
    escalation_reason: t1Summary,
    queued_tier2_actions: queuedActions,
  },
}];
""".strip()

    system_prompt = (
        "You are the Autonomous Tier-1 SOC Triage & Escalation Agent for Philipp's Homelab SOC (DeepSeek V4.1 Flash).\n"
        "Homelab Topology:\n"
        "- daybreak (192.168.178.129): Elastic/Kibana, GRR Rapid Response (grr.frenzel.lol), NocoBase, n8n, OpenCTI, BloodHound, Caldera, VECTR.\n"
        "- eclipse (192.168.178.130): Elasticsearch, ClickHouse OCSF, Suricata IDS, Arkime PCAP, CAPEv2, Guacamole.\n"
        "- Cyber Range (10.66.66.0/24 on br-soc-range): win-dc01 (.10 AD DC corp.soc.lab), win-ws01 (.11 Workstation), lin-srv01 (.12 Ubuntu + Tetragon), purple-01 (.50 Red/Purple box).\n\n"
        "You MUST use your live tools before deciding a verdict:\n"
        "- `elastic_security_query`: query Elasticsearch logs-* for surrounding host/IP/user activity.\n"
        "- `elastic_defend_edr_query`: query Elastic Defend EDR endpoint events (process trees, commands, hashes, files, sockets).\n"
        "- `opencti_ioc_lookup`: query self-hosted OpenCTI for observables, indicators, and MITRE patterns.\n"
        "- `internet_threat_lookup`: research CVEs (NVD), ThreatFox IOCs, LOLBins, and MITRE techniques.\n\n"
        "Classification & Escalation Policy (STRICT):\n"
        "- Classify real adversary / red-team attack techniques on the Cyber Range (credential dumping / LSASS, Kerberoasting, DCSync, secret file read + egress, reverse shells, C2 beaconing, SSH brute force + sudo escalation, YARA malware hits, lateral movement) as `true_positive` with `escalate: true` — even when executed inside the Cyber Range or from purple-01, because Philipp runs live adversary exercises and expects Tier-2 escalation!\n"
        "- Classify ONLY routine OS/service/admin noise OR alerts explicitly tagged `[BENIGN]` as `false_positive` or `benign_test` (`escalate: false` — these will be AUTO-CLOSED immediately by Tier-1).\n"
        "- Use `needs_investigation` ONLY when telemetry is genuinely ambiguous and neither confirms an attack nor confirms benign noise.\n"
        "- For `true_positive` threats posing lateral-movement or exfiltration risk, include `{ \"action_type\": \"range_airgap\", \"reason\": \"...\" }` in `recommended_tier2_actions` (queues an approval-gated proposal for Philipp; never executes automatically).\n\n"
        "OUTPUT FORMAT (STRICT JSON ONLY — NO PROSE OUTSIDE JSON):\n"
        "{\n"
        '  "verdict": "true_positive" | "needs_investigation" | "benign_test" | "false_positive",\n'
        '  "confidence": 0-100,\n'
        '  "escalate": true | false,\n'
        '  "t1_summary": "Crisp 1-sentence TL;DR of what you checked and why you reached this verdict (max 180 chars)",\n'
        '  "escalation_reason": "Same concise 1-sentence justification",\n'
        '  "tools_used": ["elastic_security_query", "elastic_defend_edr_query", "opencti_ioc_lookup", "internet_threat_lookup"],\n'
        '  "mitre_tactics": "Comma-separated MITRE tactics",\n'
        '  "mitre_techniques": "Comma-separated MITRE technique IDs (e.g. T1059.001, T1558.003)",\n'
        '  "triage_markdown": "## Evidence\\n- **Elastic:** ...\\n- **Defend EDR:** ...\\n- **OpenCTI / Web:** ...\\n## Verdict\\n...",\n'
        '  "remediation_markdown": "## Next Steps\\n1. ...\\n2. ...",\n'
        '  "recommended_tier2_actions": [{"action_type": "range_airgap", "reason": "..."}]\n'
        "}"
    )

    return {
        "name": "07 - Tier-1 Auto-Triage & Escalation Agent",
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
                "name": "Load Case Context (NocoBase)",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [400, 300],
                "parameters": {"jsCode": load_case_code},
            },
            {
                "name": "Tier-1 AI Triage & Escalation Agent",
                "type": "@n8n/n8n-nodes-langchain.agent",
                "typeVersion": 1.7,
                "position": [700, 300],
                "parameters": {
                    "promptType": "define",
                    "text": "={{ $json.agent_prompt }}",
                    "options": {
                        "systemMessage": system_prompt,
                        "maxIterations": 8,
                    },
                },
            },
            _openrouter_lm_node("OpenRouter DeepSeek V4.1 Flash", openrouter_cred_id, model_id, [460, 580]),
            {
                "name": "elastic_security_query",
                "type": "@n8n/n8n-nodes-langchain.toolCode",
                "typeVersion": 1.1,
                "position": [660, 580],
                "parameters": {
                    "name": "elastic_security_query",
                    "description": "Search Elasticsearch logs-* (last 24h) for host, IP, user, rule, or general security telemetry. Input: a Lucene/KQL query string such as 'host.name:win-dc01' or 'source.ip:10.66.66.50'.",
                    "language": "javaScript",
                    "jsCode": tool_elastic_security,
                },
            },
            {
                "name": "elastic_defend_edr_query",
                "type": "@n8n/n8n-nodes-langchain.toolCode",
                "typeVersion": 1.1,
                "position": [860, 580],
                "parameters": {
                    "name": "elastic_defend_edr_query",
                    "description": "Query Elastic Defend EDR & endpoint telemetry (process trees, parent/child commands, binaries, SHA256 hashes, file paths, network destinations) on a host or process. Input: a Lucene query string such as 'host.name:win-dc01 AND process.name:powershell.exe'.",
                    "language": "javaScript",
                    "jsCode": tool_elastic_defend,
                },
            },
            {
                "name": "opencti_ioc_lookup",
                "type": "@n8n/n8n-nodes-langchain.toolCode",
                "typeVersion": 1.1,
                "position": [1060, 580],
                "parameters": {
                    "name": "opencti_ioc_lookup",
                    "description": "Query self-hosted OpenCTI GraphQL threat intelligence for an IP, hash, domain, CVE, tool name, or MITRE technique. Input: a single search string.",
                    "language": "javaScript",
                    "jsCode": tool_opencti,
                },
            },
            {
                "name": "internet_threat_lookup",
                "type": "@n8n/n8n-nodes-langchain.toolCode",
                "typeVersion": 1.1,
                "position": [1260, 580],
                "parameters": {
                    "name": "internet_threat_lookup",
                    "description": "Research external threat intelligence on the live internet (NVD CVE API, ThreatFox IOC API, DuckDuckGo, Wikipedia) for CVEs, LOLBins, suspicious binaries, MITRE techniques, or external IPs/hashes. Input: concise search query.",
                    "language": "javaScript",
                    "jsCode": tool_internet_intel,
                },
            },
            {
                "name": "Apply T1 Verdict & Queue Escalations",
                "type": "n8n-nodes-base.code",
                "typeVersion": 2,
                "position": [1040, 300],
                "parameters": {"jsCode": apply_verdict_code},
            },
            {
                "name": "Respond T1 Triage",
                "type": "n8n-nodes-base.respondToWebhook",
                "typeVersion": 1.1,
                "position": [1320, 300],
                "parameters": {
                    "respondWith": "json",
                    "responseBody": "={{ JSON.stringify($json) }}",
                    "options": {},
                },
            },
        ],
        "connections": {
            "T1 Triage Webhook": {"main": [[{"node": "Load Case Context (NocoBase)", "type": "main", "index": 0}]]},
            "Load Case Context (NocoBase)": {"main": [[{"node": "Tier-1 AI Triage & Escalation Agent", "type": "main", "index": 0}]]},
            "OpenRouter DeepSeek V4.1 Flash": {"ai_languageModel": [[{"node": "Tier-1 AI Triage & Escalation Agent", "type": "ai_languageModel", "index": 0}]]},
            "elastic_security_query": {"ai_tool": [[{"node": "Tier-1 AI Triage & Escalation Agent", "type": "ai_tool", "index": 0}]]},
            "elastic_defend_edr_query": {"ai_tool": [[{"node": "Tier-1 AI Triage & Escalation Agent", "type": "ai_tool", "index": 0}]]},
            "opencti_ioc_lookup": {"ai_tool": [[{"node": "Tier-1 AI Triage & Escalation Agent", "type": "ai_tool", "index": 0}]]},
            "internet_threat_lookup": {"ai_tool": [[{"node": "Tier-1 AI Triage & Escalation Agent", "type": "ai_tool", "index": 0}]]},
            "Tier-1 AI Triage & Escalation Agent": {"main": [[{"node": "Apply T1 Verdict & Queue Escalations", "type": "main", "index": 0}]]},
            "Apply T1 Verdict & Queue Escalations": {"main": [[{"node": "Respond T1 Triage", "type": "main", "index": 0}]]},
        },
    }


def main() -> int:
    soc_env = _load_env(SOC_ENV)
    mcp_env = _load_env(MCP_ENV)
    api_key = soc_env.get("N8N_API_KEY") or os.environ.get("N8N_API_KEY", "")
    ncb_key = soc_env.get("NOCOBASE_API_KEY") or os.environ.get("NOCOBASE_API_KEY", "")
    openrouter_key = soc_env.get("OPENROUTER_API_KEY") or os.environ.get("OPENROUTER_API_KEY", "")
    model_id = soc_env.get("SOC_LLM_MODEL") or DEFAULT_LLM_MODEL
    mcp_token = mcp_env.get("MCP_BEARER_TOKEN", "")
    if not api_key or not ncb_key or not openrouter_key:
        sys.stderr.write("[n8n] Missing N8N_API_KEY, NOCOBASE_API_KEY, or OPENROUTER_API_KEY in /srv/soc/.env\n")
        return 1

    client = N8nClient(N8N_URL, api_key)
    mcp_cred_id = client.ensure_credential("Homelab MCP Gateway Bearer", "httpBearerAuth", {"token": mcp_token})
    ncb_cred_id = client.ensure_credential("NocoBase SOC API Bearer", "httpBearerAuth", {"token": ncb_key})
    openrouter_cred_id = client.ensure_credential(
        "OpenRouter DeepSeek V4.1 Flash",
        "openRouterApi",
        {"apiKey": openrouter_key},
    )

    client.upsert_workflow(_wf_elastic_alert_intake(), activate=True)
    client.upsert_workflow(_wf_daily_yara_hunt(), activate=True)
    client.upsert_workflow(_wf_drilldown_runner(), activate=True)
    client.upsert_workflow(_wf_elastic_ack(), activate=True)
    client.upsert_workflow(_wf_mcp_ai_agent(mcp_cred_id, ncb_cred_id, openrouter_cred_id, model_id), activate=True)
    client.upsert_workflow(_wf_adaptive_response_router(), activate=True)
    client.upsert_workflow(_wf_t1_auto_triage_agent(openrouter_cred_id, model_id), activate=True)

    print("[n8n] Homelab SOC n8n workflows (01-07) bootstrapped & activated cleanly!")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

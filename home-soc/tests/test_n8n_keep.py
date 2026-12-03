"""Unit tests for the n8n <-> Keep Alerting & Adaptive Response integration."""

from __future__ import annotations

import importlib.util
import json
import urllib.parse
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
WIRE_SCRIPT = ROOT / "integrations" / "wire_n8n_keep.py"
YARA_SCRIPT = ROOT / "hunting" / "daily_ioc_yara_hunt.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sample_alert(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "alert_id": "sig-winrm-ws01-9988",
        "rule_name": "Suspicious WinRM Encoded PowerShell Execution",
        "severity": "high",
        "risk_score": 82,
        "host_name": "win-ws01.corp.soc.lab",
        "source_ip": "10.66.66.50",
        "dest_ip": "10.66.66.11",
        "user": "CORP\\jdoe",
        "mitre_techniques": ["T1021.006", "T1059.001"],
        "mitre_tactics": ["Lateral Movement", "Execution"],
        "kibana_url": "https://elastic.frenzel.lol/app/security/alerts/sig-winrm-ws01-9988",
        "message": "wsmprovhost.exe spawned powershell.exe -EncodedCommand from purple-01",
        "detected_at": "2026-12-02T17:30:00Z",
    }
    base.update(overrides)
    return base


def test_keep_severity_and_status_mappings() -> None:
    mod = _load_module("wire_n8n_keep", WIRE_SCRIPT)

    # Exact Keep AlertSeverity enum: critical | high | warning | info | low
    assert mod.map_severity_to_keep("critical") == "critical"
    assert mod.map_severity_to_keep("HIGH") == "high"
    assert mod.map_severity_to_keep("medium") == "warning"
    assert mod.map_severity_to_keep("warning") == "warning"
    assert mod.map_severity_to_keep("low") == "low"
    assert mod.map_severity_to_keep("informational") == "info"
    assert mod.map_severity_to_keep("info") == "info"
    assert mod.map_severity_to_keep("unknown") == "warning"

    # Keep AlertStatus -> Elastic Detection Engine status
    assert mod.map_keep_status_to_elastic("resolved") == "closed"
    assert mod.map_keep_status_to_elastic("suppressed") == "closed"
    assert mod.map_keep_status_to_elastic("dismissed") == "closed"
    assert mod.map_keep_status_to_elastic("acknowledged") == "acknowledged"
    assert mod.map_keep_status_to_elastic("firing") == "open"


def test_build_pivot_links_and_keep_payload_are_clean_drilldowns_only() -> None:
    mod = _load_module("wire_n8n_keep", WIRE_SCRIPT)
    alert = _sample_alert()
    links = mod.build_pivot_links(alert)

    assert set(links.keys()) == {"kibana_alert", "kibana_discover", "arkime_pcap", "grr_client"}
    assert links["kibana_alert"] == "https://elastic.frenzel.lol/app/security/alerts/sig-winrm-ws01-9988"
    assert "(" not in links["kibana_discover"] and ")" not in links["kibana_discover"]
    assert "2026-12-02T17:15:00.000Z" in links["kibana_discover"]
    assert "2026-12-02T17:45:00.000Z" in links["kibana_discover"]
    assert 'host.name:"win-ws01.corp.soc.lab"' in urllib.parse.unquote(links["kibana_discover"])
    assert links["arkime_pcap"] == "https://pcap.frenzel.lol/sessions?expression=ip==10.66.66.50"
    assert links["grr_client"] == "https://grr.frenzel.lol/v2/clients?q=win-ws01.corp.soc.lab"

    md = mod.render_pivot_links_markdown(links, alert)
    assert "Investigation Drilldowns" in md
    assert links["kibana_alert"] in md
    assert links["arkime_pcap"] in md
    assert links["grr_client"] in md

    payload = mod.build_keep_alert_payload(
        _sample_alert(
            domain="c2.evil.test",
            ioc_url="http://c2.evil.test/stage2.ps1",
            file_hash="a" * 64,
        )
    )
    assert payload["name"] == "Suspicious WinRM Encoded PowerShell Execution"
    assert payload["severity"] == "high"
    assert payload["status"] == "firing"
    assert payload["source"] == ["elastic"]
    assert payload["fingerprint"] == "elastic-sig-winrm-ws01-9988"
    assert payload["url"] == links["kibana_alert"]
    assert payload["domain"] == "c2.evil.test"
    assert payload["ioc_url"] == "http://c2.evil.test/stage2.ps1"
    assert payload["file_hash"] == "a" * 64
    assert payload["host"] == "win-ws01.corp.soc.lab"
    assert payload["source_ip"] == "10.66.66.50"
    assert payload["dest_ip"] == "10.66.66.11"
    assert payload["user"] == "CORP\\jdoe"
    assert payload["mitre_tactic"] == "Lateral Movement, Execution"
    assert payload["mitre_technique"] == "T1021.006, T1059.001"
    assert payload["elastic_alert_id"] == "sig-winrm-ws01-9988"
    assert payload["kibana_alert"] == links["kibana_alert"]
    assert payload["kibana_discover"] == links["kibana_discover"]
    assert payload["arkime_pcap"] == links["arkime_pcap"]
    assert payload["grr_client"] == links["grr_client"]

    # Deterministic fingerprint even without explicit alert_id
    fp1 = mod.compute_alert_fingerprint({"rule_name": "Test Rule", "host_name": "win-ws01", "source_ip": "10.66.66.50"})
    fp2 = mod.compute_alert_fingerprint({"rule_name": "Test Rule", "host_name": "win-ws01", "source_ip": "10.66.66.50"})
    assert fp1 == fp2 and fp1.startswith("elastic-")


def test_tier0_guardrail_protects_dc_and_soc_core() -> None:
    mod = _load_module("wire_n8n_keep", WIRE_SCRIPT)
    assert mod.is_tier0_protected_host("win-dc01") is True
    assert mod.is_tier0_protected_host("WIN-DC01.corp.soc.lab") is True
    assert mod.is_tier0_protected_host("daybreak") is True
    assert mod.is_tier0_protected_host("eclipse.hmsrv") is True
    assert mod.is_tier0_protected_host("win-ws01.corp.soc.lab") is False
    assert mod.is_tier0_protected_host("lin-srv01") is False
    assert mod.is_tier0_protected_host("purple-01") is False


def test_all_n8n_workflows_valid_no_iris_no_grr_execution() -> None:
    mod = _load_module("wire_n8n_keep", WIRE_SCRIPT)
    assert not hasattr(mod, "build_wf_t1_ai_triage")
    assert "07 - Tier-1 AI Triage & Enrich -> Keep" in mod.LEGACY_N8N_WORKFLOW_NAMES
    assert "n8n-ai-triage-enrich" in mod.LEGACY_KEEP_WORKFLOW_NAMES

    workflows = mod.build_all_n8n_workflows(
        openrouter_cred_id="cred-openrouter-test",
        mcp_bearer_cred_id="cred-mcp-test",
        model_id="deepseek/deepseek-v4.1-flash",
    )
    assert len(workflows) == 7
    by_name = {wf["name"]: wf for wf in workflows}

    assert "07 - Tier-1 AI Triage & Enrich -> Keep" not in by_name
    wf1 = by_name["01 - Elastic Security Alert Intake -> Keep"]
    wf6 = by_name["06 - Keep Adaptive Response Router (n8n)"]
    wf2 = by_name["02 - Daily YARA & IOC Threat Hunt -> Keep"]
    wf4 = by_name["04 - Sync Alert Status to Kibana Elastic"]
    wf5 = by_name["05 - SOC AI Agent (MCP: Full SOC Suite)"]
    wf7 = by_name["07 - AI Incident Correlator -> Keep"]
    wf8 = by_name["08 - AI Incident Investigator -> Keep"]

    # 1. Zero DFIR-IRIS, NocoBase, GRR flow execution, or legacy DeepSeek T1 references in ANY workflow
    for wf in workflows:
        serialized = json.dumps(wf)
        lowered = serialized.lower()
        assert "dfir-iris" not in lowered, f"Found DFIR-IRIS in {wf['name']}"
        assert "soc-iris" not in lowered, f"Found soc-iris in {wf['name']}"
        assert "nocobase" not in lowered, f"Found NocoBase in {wf['name']}"
        assert "listprocesses" not in lowered, f"GRR ListProcesses execution must not exist in {wf['name']}"
        assert "netstat" not in lowered, f"GRR Netstat execution must not exist in {wf['name']}"
        assert "/api/v2/clients" not in lowered, f"GRR REST API call must not exist in {wf['name']}"
        assert "soc-ai-triage" not in lowered, f"Found legacy soc-ai-triage in {wf['name']}"
        assert "ai_retriage" not in lowered, f"Found legacy ai_retriage in {wf['name']}"
        assert "n8n-ai-triage-enrich" not in lowered, f"Found legacy n8n-ai-triage-enrich in {wf['name']}"

    # 2. Graph connection integrity
    for wf in workflows:
        node_names = {n["name"] for n in wf["nodes"]}
        for src_node, conn_types in wf["connections"].items():
            assert src_node in node_names, f"Unknown source node {src_node} in {wf['name']}"
            for branches in conn_types.values():
                for targets in branches:
                    for edge in targets:
                        assert edge["node"] in node_names, f"Unknown target node {edge['node']} in {wf['name']}"

    # 3. Exact webhook paths (zero soc-ai-triage)
    def _webhook_paths(wf: dict[str, Any]) -> set[str]:
        return {
            n["parameters"]["path"]
            for n in wf["nodes"]
            if n["type"] == "n8n-nodes-base.webhook"
        }

    assert _webhook_paths(wf1) == {"soc-elastic-alert"}
    assert _webhook_paths(wf6) == {"soc-keep-action"}
    assert _webhook_paths(wf2) == {"soc-yara-hunt"}
    assert _webhook_paths(wf4) == {"soc-elastic-ack"}
    assert _webhook_paths(wf7) == {"soc-ai-correlate"}
    assert _webhook_paths(wf8) == {"soc-ai-investigate"}

    # 4. Workflow 01 pushes clean alerts + drilldowns to Keep /alerts/event and triggers async AI correlation
    assert [n["name"] for n in wf1["nodes"]] == [
        "Elastic Alert Webhook",
        "Push Normalized Alert to Keep",
        "Respond OK",
    ]
    wf1_json = json.dumps(wf1)
    for token in (
        "soc-keep-backend:8080",
        "X-API-KEY",
        "alerts/event",
        "source: ['elastic']",
        "kibana_alert",
        "kibana_discover",
        "arkime_pcap",
        "grr_client",
        "domain",
        "ioc_url",
        "file_hash",
        "/webhook/soc-ai-correlate",
    ):
        assert token in wf1_json, f"Expected {token!r} in Workflow 01"
    assert "soc-ai-triage" not in wf1_json

    # 5. Workflow 06 supports adaptive responses + AI worker triggers + Resolve closure sync + Tier-0 guardrail
    assert [n["name"] for n in wf6["nodes"]] == [
        "Keep Action Webhook",
        "Execute Keep Adaptive Response",
        "Respond Adaptive Response",
    ]
    wf6_json = json.dumps(wf6)
    for token in (
        "sync_elastic",
        "elastic_host_context",
        "contain_host",
        "ai_correlate",
        "ai_investigate",
        "sync_incident_resolved",
        "incidentstatus",
        "synced:closed",
        "SOC Automation",
        "elastic_sync_status",
        "host_events_60m",
        "host_context_summary",
        "containment_status",
        "BLOCKED (Tier-0 DC guardrail)",
        "win-dc01",
        "now-60m",
        "/webhook/soc-elastic-ack",
        "/webhook/soc-ai-correlate",
        "/webhook/soc-ai-investigate",
    ):
        assert token in wf6_json, f"Expected {token!r} in Workflow 06"
    assert "ai_retriage" not in wf6_json
    assert "soc-ai-triage" not in wf6_json

    # 6. Workflow 02 posts YARA hits directly into Keep with source yara-hunt, IOC fields, and async AI correlation
    wf2_json = json.dumps(wf2)
    assert "yara-hunt" in wf2_json
    assert "alerts/event" in wf2_json
    assert "file_hash" in wf2_json
    assert "/webhook/soc-ai-correlate" in wf2_json
    assert "soc-ai-triage" not in wf2_json

    # 7. Workflow 04 uses POST /api/detection_engine/signals/status (Kibana 8.17+)
    wf4_json = json.dumps(wf4)
    assert "method: 'POST'" in wf4_json
    assert "/api/detection_engine/signals/status" in wf4_json

    # 8. Workflow 05 wires all 9 SOC MCP endpoints on http://192.168.178.129:8800
    expected_mcp_nodes = {
        "MCP: Keep Alerts (/keep/mcp)": "http://192.168.178.129:8800/keep/mcp",
        "MCP: Elastic SIEM (/elastic/mcp)": "http://192.168.178.129:8800/elastic/mcp",
        "MCP: Arkime PCAP (/arkime/mcp)": "http://192.168.178.129:8800/arkime/mcp",
        "MCP: BloodHound AD (/bloodhound/mcp)": "http://192.168.178.129:8800/bloodhound/mcp",
        "MCP: Homelab SOC (/soc/mcp)": "http://192.168.178.129:8800/soc/mcp",
        "MCP: OpenCTI (/opencti/mcp)": "http://192.168.178.129:8800/opencti/mcp",
        "MCP: CAPEv2 (/cape/mcp)": "http://192.168.178.129:8800/cape/mcp",
        "MCP: Caldera (/caldera/mcp)": "http://192.168.178.129:8800/caldera/mcp",
        "MCP: VECTR (/vectr/mcp)": "http://192.168.178.129:8800/vectr/mcp",
    }
    mcp_nodes = {
        n["name"]: n
        for n in wf5["nodes"]
        if n["type"] == "@n8n/n8n-nodes-langchain.mcpClientTool"
    }
    assert len(mcp_nodes) == 9
    assert set(mcp_nodes.keys()) == set(expected_mcp_nodes.keys())
    for node_name, expected_url in expected_mcp_nodes.items():
        node = mcp_nodes[node_name]
        assert node["parameters"]["endpointUrl"] == expected_url
        assert node["parameters"]["serverTransport"] == "httpStreamable"
        assert node["parameters"]["authentication"] == "bearerAuth"
        assert node["credentials"]["httpBearerAuth"]["name"] == "Homelab MCP Gateway Bearer"
        assert wf5["connections"][node_name] == {
            "ai_tool": [[{"node": "SOC AI Agent", "type": "ai_tool", "index": 0}]]
        }

    agent_node = next(n for n in wf5["nodes"] if n["name"] == "SOC AI Agent")
    sys_msg = agent_node["parameters"]["options"]["systemMessage"]
    for path in (
        "/keep/mcp",
        "/elastic/mcp",
        "/arkime/mcp",
        "/bloodhound/mcp",
        "/soc/mcp",
        "/opencti/mcp",
        "/cape/mcp",
        "/caldera/mcp",
        "/vectr/mcp",
    ):
        assert path in sys_msg, f"Expected {path} documented in Workflow 05 systemMessage"

    # 9. Workflow 07 (AI Incident Correlator) responds 202 before Agent and wires Keep + Elastic MCPs
    wf7_mcps = {
        n["name"]: n["parameters"]["endpointUrl"]
        for n in wf7["nodes"]
        if n["type"] == "@n8n/n8n-nodes-langchain.mcpClientTool"
    }
    assert wf7_mcps == {
        "MCP: Keep Alerts (/keep/mcp)": "http://192.168.178.129:8800/keep/mcp",
        "MCP: Elastic SIEM (/elastic/mcp)": "http://192.168.178.129:8800/elastic/mcp",
    }
    wf7_agent = next(n for n in wf7["nodes"] if n["name"] == "AI Incident Correlator")
    assert wf7_agent["parameters"]["promptType"] == "define"
    assert wf7_agent["parameters"]["text"] == "={{ $json.agent_prompt }}"
    assert "keep_attach_alerts_to_incident" in wf7_agent["parameters"]["options"]["systemMessage"]
    assert "keep_create_incident" in wf7_agent["parameters"]["options"]["systemMessage"]
    assert wf7["connections"]["Respond 202 Accepted"]["main"][0][0]["node"] == "AI Incident Correlator"

    # 10. Workflow 08 (AI Incident Investigator) responds 202, waits for alerts, wires 6 MCPs (incl. OpenCTI read-only), supports follow-up mode & audit table
    wf8_mcps = {
        n["name"]: n["parameters"]["endpointUrl"]
        for n in wf8["nodes"]
        if n["type"] == "@n8n/n8n-nodes-langchain.mcpClientTool"
    }
    assert wf8_mcps == {
        "MCP: Keep Alerts (/keep/mcp)": "http://192.168.178.129:8800/keep/mcp",
        "MCP: Elastic SIEM (/elastic/mcp)": "http://192.168.178.129:8800/elastic/mcp",
        "MCP: Arkime PCAP (/arkime/mcp)": "http://192.168.178.129:8800/arkime/mcp",
        "MCP: BloodHound AD (/bloodhound/mcp)": "http://192.168.178.129:8800/bloodhound/mcp",
        "MCP: OpenCTI (/opencti/mcp)": "http://192.168.178.129:8800/opencti/mcp",
        "MCP: Homelab SOC (/soc/mcp)": "http://192.168.178.129:8800/soc/mcp",
    }
    wf8_prep = next(n for n in wf8["nodes"] if n["name"] == "Prepare Investigation Prompt")
    assert "followup" in wf8_prep["parameters"]["jsCode"]
    assert "new_fingerprints" in wf8_prep["parameters"]["jsCode"]
    wf8_agent = next(n for n in wf8["nodes"] if n["name"] == "AI Incident Investigator")
    assert wf8_agent["parameters"]["promptType"] == "define"
    assert wf8_agent["parameters"]["text"] == "={{ $json.agent_prompt }}"
    wf8_sys = wf8_agent["parameters"]["options"]["systemMessage"]
    for token in (
        "keep_get_incident",
        "keep_add_incident_report",
        "OpenCTI (/opencti/mcp)",
        "READ-ONLY",
        "Checks Performed & Links",
        "ui_url",
        "open until Philipp",
        "TOOL & REPORT EFFICIENCY BUDGET",
        "SINGLE",
    ):
        assert token in wf8_sys, f"Expected {token!r} in Workflow 08 systemMessage"
    assert wf8["connections"]["Respond 202 Accepted"]["main"][0][0]["node"] == "Wait for Attached Alerts"
    assert wf8["connections"]["Wait for Attached Alerts"]["main"][0][0]["node"] == "AI Incident Investigator"

    # 11. All OpenRouter LLM nodes allocate >= 16384 maxTokens so reasoning + tool-call JSON never truncates
    for ai_wf in (wf5, wf7, wf8):
        lm_nodes = [
            n for n in ai_wf["nodes"]
            if n["type"] == "@n8n/n8n-nodes-langchain.lmChatOpenRouter"
        ]
        assert len(lm_nodes) == 1, f"Expected 1 OpenRouter LM node in {ai_wf['name']}"
        assert lm_nodes[0]["parameters"]["options"]["maxTokens"] >= 16384, (
            f"maxTokens too low in {ai_wf['name']} (risk of finish_reason=length mid-tool-call)"
        )


def test_native_keep_yaml_workflows_parse_cleanly() -> None:
    mod = _load_module("wire_n8n_keep", WIRE_SCRIPT)
    keep_wfs = mod.build_all_keep_workflows()
    assert len(keep_wfs) == 6
    by_name = {w["name"]: yaml.safe_load(w["yaml"]) for w in keep_wfs}

    expected_alert_wfs = {
        "n8n-sync-status-to-elastic": "sync_elastic",
        "n8n-elastic-host-context": "elastic_host_context",
        "n8n-contain-host": "contain_host",
        "n8n-ai-correlate-incident": "ai_correlate",
    }
    assert "n8n-ai-triage-enrich" not in by_name
    assert set(by_name.keys()) == set(expected_alert_wfs.keys()) | {
        "n8n-ai-investigate-incident",
        "n8n-sync-incident-resolved",
    }

    for name, expected_action in expected_alert_wfs.items():
        doc = by_name[name]
        assert "workflow" in doc
        wf = doc["workflow"]
        assert wf["id"] == name
        assert wf["name"] == name
        actions = wf["actions"]
        assert len(actions) == 1
        prov = actions[0]["provider"]
        assert prov["type"] == "webhook"
        assert prov["config"] == "{{ providers.n8n_soar }}"
        body = prov["with"]["body"]
        assert body["action"] == expected_action
        assert body["fingerprint"] == "{{ alert.fingerprint }}"

    # Verify sync workflow has both alert (only_on_change=[status]) and manual triggers
    sync_triggers = by_name["n8n-sync-status-to-elastic"]["workflow"]["triggers"]
    trigger_types = {t["type"] for t in sync_triggers}
    assert trigger_types == {"alert", "manual"}
    alert_trigger = next(t for t in sync_triggers if t["type"] == "alert")
    assert alert_trigger["only_on_change"] == ["status"]

    # Verify incident investigator workflow triggers ONLY on incident:created + manual (never updated -> no loop!)
    inv_wf = by_name["n8n-ai-investigate-incident"]["workflow"]
    inv_triggers = inv_wf["triggers"]
    assert {t["type"] for t in inv_triggers} == {"incident", "manual"}
    inc_trigger = next(t for t in inv_triggers if t["type"] == "incident")
    assert inc_trigger["events"] == ["created"]
    inv_body = inv_wf["actions"][0]["provider"]["with"]["body"]
    assert inv_body["action"] == "ai_investigate"
    assert inv_body["incident_id"] == "{{ incident.id }}"

    # Verify incident resolved closure sync workflow triggers on incident:updated with strict resolved guard
    res_wf = by_name["n8n-sync-incident-resolved"]["workflow"]
    res_triggers = res_wf["triggers"]
    assert {t["type"] for t in res_triggers} == {"incident", "manual"}
    res_inc_trigger = next(t for t in res_triggers if t["type"] == "incident")
    assert res_inc_trigger["events"] == ["updated"]
    res_action = res_wf["actions"][0]
    assert "IncidentStatus.RESOLVED" in str(res_action.get("if") or "")
    assert "'resolved'" in str(res_action.get("if") or "")
    res_body = res_action["provider"]["with"]["body"]
    assert res_body["action"] == "sync_incident_resolved"
    assert res_body["incident_id"] == "{{ incident.id }}"
    assert res_body["status"] == "{{ incident.status }}"


def test_daily_yara_hunt_builds_keep_payload_without_iris() -> None:
    yara_mod = _load_module("daily_ioc_yara_hunt", YARA_SCRIPT)
    src = YARA_SCRIPT.read_text(encoding="utf-8").lower()
    assert "dfir-iris" not in src
    assert "iris_api_key" not in src
    assert "soc-ai-triage" not in src

    payload = yara_mod._build_keep_alert_payload(
        summary="[YARA/IOC Hunt] 1 hit(s) detected (Suspicious_Reverse_Shell on lin-srv01)",
        description="YARA hit on lin-srv01",
        severity="critical",
        yara_hits=[{"kind": "yara", "host": "lin-srv01", "rule": "Suspicious_Reverse_Shell", "file_path": "/tmp/x"}],
        ioc_hits=[],
        report={"yara_rules_loaded": 5000},
        ts="2026-12-02T17:00:00+00:00",
    )
    assert payload["source"] == ["yara-hunt"]
    assert payload["severity"] == "critical"
    assert payload["status"] == "firing"
    assert payload["host"] == "lin-srv01"
    assert payload["hits_count"] == "1"
    assert payload["grr_client"] == "https://grr.frenzel.lol/v2/clients?q=lin-srv01"


def test_cli_dry_run_exits_cleanly(tmp_path: Path, capsys) -> None:
    mod = _load_module("wire_n8n_keep", WIRE_SCRIPT)
    fake_env = tmp_path / ".env"
    fake_env.write_text("KEEP_INTERNAL_URL=http://soc-keep-backend:8080\nSOC_LLM_MODEL=deepseek/deepseek-v4.1-flash\n", encoding="utf-8")
    rc = mod.main(["--dry-run", "--env-file", str(fake_env)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Dry-run OK: built 7 n8n workflows + 6 Keep YAML workflows" in out
    assert "soc-keep-action" in out
    assert "soc-ai-correlate" in out
    assert "soc-ai-investigate" in out
    assert "n8n-sync-status-to-elastic" in out
    assert "n8n-ai-correlate-incident" in out
    assert "n8n-ai-investigate-incident" in out
    assert "n8n-sync-incident-resolved" in out
    assert "soc-ai-triage" not in out
    assert "n8n-ai-triage-enrich" not in out


def test_homelab_topology_spec_covers_range_and_soc_core() -> None:
    mod = _load_module("wire_n8n_keep", WIRE_SCRIPT)
    topo = mod.build_homelab_topology_spec()
    service_names = {s["service"] for s in topo["services"]}
    assert service_names == {"purple-01", "win-ws01", "win-dc01", "lin-srv01", "eclipse", "daybreak"}
    assert len(topo["dependencies"]) >= 8
    for dep in topo["dependencies"]:
        assert dep["source"] in service_names
        assert dep["target"] in service_names
    app_names = {a["name"] for a in topo["applications"]}
    assert app_names == {"Cyber Range (corp.soc.lab)", "SOC Core Infrastructure"}

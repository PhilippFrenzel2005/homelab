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

    payload = mod.build_keep_alert_payload(alert)
    assert payload["name"] == "Suspicious WinRM Encoded PowerShell Execution"
    assert payload["severity"] == "high"
    assert payload["status"] == "firing"
    assert payload["source"] == ["elastic"]
    assert payload["fingerprint"] == "elastic-sig-winrm-ws01-9988"
    assert payload["url"] == links["kibana_alert"]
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
    workflows = mod.build_all_n8n_workflows(
        openrouter_cred_id="cred-openrouter-test",
        mcp_bearer_cred_id="cred-mcp-test",
        model_id="deepseek/deepseek-v4.1-flash",
    )
    assert len(workflows) == 6
    by_name = {wf["name"]: wf for wf in workflows}

    wf1 = by_name["01 - Elastic Security Alert Intake -> Keep"]
    wf7 = by_name["07 - Tier-1 AI Triage & Enrich -> Keep"]
    wf6 = by_name["06 - Keep Adaptive Response Router (n8n)"]
    wf2 = by_name["02 - Daily YARA & IOC Threat Hunt -> Keep"]
    wf4 = by_name["04 - Sync Alert Status to Kibana Elastic"]
    wf5 = by_name["05 - SOC AI Agent (MCP: DiodeMCP + Keep)"]

    # 1. Zero DFIR-IRIS, NocoBase, or GRR flow execution references in ANY workflow
    for wf in workflows:
        serialized = json.dumps(wf)
        lowered = serialized.lower()
        assert "dfir-iris" not in lowered, f"Found DFIR-IRIS in {wf['name']}"
        assert "soc-iris" not in lowered, f"Found soc-iris in {wf['name']}"
        assert "nocobase" not in lowered, f"Found NocoBase in {wf['name']}"
        assert "listprocesses" not in lowered, f"GRR ListProcesses execution must not exist in {wf['name']}"
        assert "netstat" not in lowered, f"GRR Netstat execution must not exist in {wf['name']}"
        assert "/api/v2/clients" not in lowered, f"GRR REST API call must not exist in {wf['name']}"

    # 2. Graph connection integrity
    for wf in workflows:
        node_names = {n["name"] for n in wf["nodes"]}
        for src_node, conn_types in wf["connections"].items():
            assert src_node in node_names, f"Unknown source node {src_node} in {wf['name']}"
            for branches in conn_types.values():
                for targets in branches:
                    for edge in targets:
                        assert edge["node"] in node_names, f"Unknown target node {edge['node']} in {wf['name']}"

    # 3. Exact webhook paths
    def _webhook_paths(wf: dict[str, Any]) -> set[str]:
        return {
            n["parameters"]["path"]
            for n in wf["nodes"]
            if n["type"] == "n8n-nodes-base.webhook"
        }

    assert _webhook_paths(wf1) == {"soc-elastic-alert"}
    assert _webhook_paths(wf7) == {"soc-ai-triage"}
    assert _webhook_paths(wf6) == {"soc-keep-action"}
    assert _webhook_paths(wf2) == {"soc-yara-hunt"}
    assert _webhook_paths(wf4) == {"soc-elastic-ack"}

    # 4. Workflow 01 pushes to Keep /alerts/event with X-API-KEY and triggers 07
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
        "http://soc-n8n:5678/webhook/soc-ai-triage",
    ):
        assert token in wf1_json, f"Expected {token!r} in Workflow 01"

    # 5. Workflow 07 runs DeepSeek AI triage, enriches Keep fields + note, auto-resolves FP >= 85%
    wf7_json = json.dumps(wf7)
    for token in (
        "deepseek/deepseek-v4.1-flash",
        "alerts/enrich",
        "alerts/enrich/note",
        "ai_verdict",
        "ai_confidence",
        "ai_summary",
        "ai_recommended_action",
        "false_positive",
        "confidence >= 85",
        "status: 'resolved'",
        "/webhook/soc-elastic-ack",
    ):
        assert token in wf7_json, f"Expected {token!r} in Workflow 07"

    # 6. Workflow 06 supports all 4 adaptive responses + Tier-0 DC guardrail + async ai_retriage
    wf6_json = json.dumps(wf6)
    for token in (
        "sync_elastic",
        "ai_retriage",
        "elastic_host_context",
        "contain_host",
        "elastic_sync_status",
        "host_events_60m",
        "host_context_summary",
        "containment_status",
        "BLOCKED (Tier-0 DC guardrail)",
        "win-dc01",
        "now-60m",
        "/webhook/soc-elastic-ack",
        "/webhook/soc-ai-triage",
    ):
        assert token in wf6_json, f"Expected {token!r} in Workflow 06"

    # 7. Workflow 02 posts YARA hits into Keep with source yara-hunt
    wf2_json = json.dumps(wf2)
    assert "yara-hunt" in wf2_json
    assert "alerts/event" in wf2_json

    # 8. Workflow 04 uses POST /api/detection_engine/signals/status (Kibana 8.17+)
    wf4_json = json.dumps(wf4)
    assert "method: 'POST'" in wf4_json
    assert "/api/detection_engine/signals/status" in wf4_json

    # 9. Workflow 05 wires Keep MCP (/keep/mcp) and Homelab SOC MCP (/soc/mcp)
    wf5_json = json.dumps(wf5)
    assert "MCP: Keep Alerts (/keep/mcp)" in wf5_json
    assert "http://192.168.178.129:8800/keep/mcp" in wf5_json
    assert "http://192.168.178.129:8800/soc/mcp" in wf5_json


def test_native_keep_yaml_workflows_parse_cleanly() -> None:
    mod = _load_module("wire_n8n_keep", WIRE_SCRIPT)
    keep_wfs = mod.build_all_keep_workflows()
    assert len(keep_wfs) == 4
    by_name = {w["name"]: yaml.safe_load(w["yaml"]) for w in keep_wfs}

    expected = {
        "n8n-sync-status-to-elastic": "sync_elastic",
        "n8n-ai-triage-enrich": "ai_retriage",
        "n8n-elastic-host-context": "elastic_host_context",
        "n8n-contain-host": "contain_host",
    }
    assert set(by_name.keys()) == set(expected.keys())

    for name, expected_action in expected.items():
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


def test_daily_yara_hunt_builds_keep_payload_without_iris() -> None:
    yara_mod = _load_module("daily_ioc_yara_hunt", YARA_SCRIPT)
    src = YARA_SCRIPT.read_text(encoding="utf-8").lower()
    assert "dfir-iris" not in src
    assert "iris_api_key" not in src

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
    assert "Dry-run OK: built 6 n8n workflows + 4 Keep YAML workflows" in out
    assert "soc-keep-action" in out
    assert "n8n-sync-status-to-elastic" in out

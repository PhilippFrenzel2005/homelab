"""Unit tests for the n8n <-> DFIR-IRIS SOAR & Adaptive Response integration."""

from __future__ import annotations

import importlib.util
import json
import urllib.parse
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
WIRE_SCRIPT = ROOT / "integrations" / "wire_n8n_iris.py"


def _load_wire_module():
    spec = importlib.util.spec_from_file_location("wire_n8n_iris", WIRE_SCRIPT)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _sample_alert(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "alert_id": "sig-9f8e7d6c-1234",
        "rule_name": "Suspicious Kerberoasting Activity",
        "severity": "high",
        "risk_score": 82,
        "host_name": "win-dc01.corp.soc.lab",
        "source_ip": "10.66.66.50",
        "dest_ip": "10.66.66.10",
        "mitre_techniques": ["T1558.003", "T1059.001"],
        "mitre_tactics": ["Credential Access", "Execution"],
        "kibana_url": "https://elastic.frenzel.lol/app/security/alerts/sig-9f8e7d6c-1234",
        "message": "Rubeus kerberoast ticket request detected from purple-01",
        "detected_at": "2026-12-02T14:30:00Z",
    }
    base.update(overrides)
    return base


def test_build_pivot_links_generates_kibana_arkime_and_grr_urls() -> None:
    mod = _load_wire_module()
    alert = _sample_alert()
    links = mod.build_pivot_links(alert)

    # 1. Kibana Security Alert direct link
    assert links["kibana_alert_url"] == "https://elastic.frenzel.lol/app/security/alerts/sig-9f8e7d6c-1234"

    # 2. Kibana Discover Host Timeline (±15m around 14:30:00Z -> 14:15:00Z .. 14:45:00Z)
    host_url = links["kibana_host_discover_url"]
    assert host_url.startswith("https://elastic.frenzel.lol/app/discover#/?")
    assert "(" not in host_url and ")" not in host_url
    assert "%28" in host_url and "%29" in host_url
    assert "2026-12-02T14:15:00.000Z" in host_url
    assert "2026-12-02T14:45:00.000Z" in host_url
    assert 'host.name:"win-dc01.corp.soc.lab"' in urllib.parse.unquote(host_url)

    # 3. Kibana Discover Rule / MITRE Search
    rule_url = links["kibana_rule_mitre_url"]
    assert "(" not in rule_url and ")" not in rule_url
    decoded_rule = urllib.parse.unquote(rule_url)
    assert 'kibana.alert.rule.name:"Suspicious Kerberoasting Activity"' in decoded_rule
    assert 'kibana.alert.rule.threat.technique.id:"T1558.003"' in decoded_rule
    assert 'kibana.alert.rule.threat.technique.id:"T1059.001"' in decoded_rule

    # 4. Arkime Full PCAP Session Pivot
    assert links["arkime_pcap_url"] == "https://pcap.frenzel.lol/sessions?expression=ip==10.66.66.50"

    # 5. GRR Live DFIR Endpoint
    assert links["grr_endpoint_url"] == "https://grr.frenzel.lol/v2/clients?q=win-dc01.corp.soc.lab"

    # Rendered pivot links use target="_blank" anchor tags compatible with Showdown + filterXSS
    md = mod.render_pivot_links_markdown(links, alert)
    assert "### Investigation Pivot Links" in md
    assert f'<a href="{links["kibana_alert_url"]}" target="_blank">' in md
    assert f'<a href="{links["kibana_host_discover_url"]}" target="_blank">' in md
    assert f'<a href="{links["kibana_rule_mitre_url"]}" target="_blank">' in md
    assert f'<a href="{links["arkime_pcap_url"]}" target="_blank">' in md
    assert f'<a href="{links["grr_endpoint_url"]}" target="_blank">' in md


def test_build_pivot_links_fallbacks_when_optional_fields_missing() -> None:
    mod = _load_wire_module()
    alert = _sample_alert(
        kibana_url="",
        source_ip="",
        dest_ip="10.66.66.12",
        detected_at="",
        host_name="unknown-host",
        mitre_techniques=[],
    )
    links = mod.build_pivot_links(alert)
    assert links["kibana_alert_url"].startswith("https://elastic.frenzel.lol/app/security/alerts?flyout=")
    assert "(" not in links["kibana_alert_url"] and ")" not in links["kibana_alert_url"]
    assert "sig-9f8e7d6c-1234" in links["kibana_alert_url"]
    assert "from:now-15m,to:now" in links["kibana_host_discover_url"]
    assert links["arkime_pcap_url"] == "https://pcap.frenzel.lol/sessions?expression=ip==10.66.66.12"
    assert links["grr_endpoint_url"] == "https://grr.frenzel.lol/"

    no_ip_links = mod.build_pivot_links(_sample_alert(source_ip="not-an-ip", dest_ip=""))
    assert no_ip_links["arkime_pcap_url"] == "https://pcap.frenzel.lol/sessions"


def test_severity_and_iris_alert_payload_mapping() -> None:
    mod = _load_wire_module()

    # Verified live DFIR-IRIS v2.4.29 Severity IDs:
    # 1=Medium, 2=Unspecified, 3=Informational, 4=Low, 5=High, 6=Critical
    assert mod.map_severity_to_iris("medium") == 1
    assert mod.map_severity_to_iris("unspecified") == 2
    assert mod.map_severity_to_iris("informational") == 3
    assert mod.map_severity_to_iris("info") == 3
    assert mod.map_severity_to_iris("low") == 4
    assert mod.map_severity_to_iris("HIGH") == 5
    assert mod.map_severity_to_iris("critical") == 6
    assert mod.map_severity_to_iris("unknown-sev") == 1

    # Case classification inference against live IRIS v2.4.29 IDs
    assert mod.infer_case_classification_id(mitre_techniques=["T1021.006"], mitre_tactics=["Lateral Movement"]) == 17
    assert mod.infer_case_classification_id(mitre_techniques=["T1558.003"], host_name="win-dc01") == 20
    assert mod.infer_case_classification_id(mitre_techniques=["T1059.001"], rule_name="YARA Malware Hit") == 7

    # Verified DFIR-IRIS v2.4 AlertStatus IDs
    assert mod.IRIS_ALERT_STATUS_MAP["new"] == 2
    assert mod.IRIS_ALERT_STATUS_MAP["in_progress"] == 4
    assert mod.IRIS_ALERT_STATUS_MAP["closed"] == 6
    assert mod.IRIS_ALERT_STATUS_MAP["escalated"] == 8

    # Asset type inference
    assert mod.infer_asset_type_id("win-dc01.corp.soc.lab") == 11
    assert mod.infer_asset_type_id("win-ws01.corp.soc.lab") == 9
    assert mod.infer_asset_type_id("lin-srv01") == 3

    payload = mod.build_iris_alert_payload(_sample_alert(severity="critical"))
    assert payload["alert_source"] == "Elastic Security"
    assert payload["alert_source_ref"] == "sig-9f8e7d6c-1234"
    assert payload["alert_source_link"] == "https://elastic.frenzel.lol/app/security/alerts/sig-9f8e7d6c-1234"
    assert payload["alert_severity_id"] == 6
    assert payload["alert_status_id"] == 2
    assert payload["alert_customer_id"] == 1
    assert "Investigation Pivot Links" in payload["alert_description"]
    assert "https://pcap.frenzel.lol/sessions?expression=ip==10.66.66.50" in payload["alert_description"]

    tags = set(payload["alert_tags"].split(","))
    assert {"elastic-security", "win-dc01", "T1558.003", "T1059.001"}.issubset(tags)

    ioc_values = {i["ioc_value"]: i["ioc_type_id"] for i in payload["alert_iocs"]}
    assert ioc_values == {"10.66.66.50": 79, "10.66.66.10": 77}

    assert len(payload["alert_assets"]) == 1
    assert payload["alert_assets"][0]["asset_name"] == "win-dc01.corp.soc.lab"
    assert payload["alert_assets"][0]["asset_type_id"] == 11
    # Victim asset IP must prefer dest_ip (10.66.66.10) over attacker source_ip (10.66.66.50)
    assert payload["alert_assets"][0]["asset_ip"] == "10.66.66.10"

    # Explicit host_ip / raw_alert.host.ip takes highest priority over dest_ip & source_ip
    p_host = mod.build_iris_alert_payload(_sample_alert(raw_alert={"host": {"ip": ["10.66.66.11"]}}))
    assert p_host["alert_assets"][0]["asset_ip"] == "10.66.66.11"


def test_tier0_containment_guardrail_protects_win_dc01() -> None:
    mod = _load_wire_module()
    assert mod.is_tier0_protected_host("win-dc01") is True
    assert mod.is_tier0_protected_host("WIN-DC01.corp.soc.lab") is True
    assert mod.is_tier0_protected_host("daybreak") is True
    assert mod.is_tier0_protected_host("eclipse.hmsrv") is True
    assert mod.is_tier0_protected_host("win-ws01.corp.soc.lab") is False
    assert mod.is_tier0_protected_host("lin-srv01") is False
    assert mod.is_tier0_protected_host("purple-01") is False


def test_all_four_workflows_have_valid_webhooks_no_nocobase_and_tier0_guardrails() -> None:
    mod = _load_wire_module()
    workflows = mod.build_all_workflows(
        openrouter_cred_id="cred-openrouter-test",
        model_id="deepseek/deepseek-v4.1-flash",
        iris_url="http://172.26.0.1:8455",
        iris_api_key="test-iris-key",
    )
    assert len(workflows) == 4

    by_name = {wf["name"]: wf for wf in workflows}
    wf1 = by_name["01 - Elastic Security Alert Intake -> DFIR-IRIS"]
    wf7 = by_name["07 - Tier-1 Auto-Triage & Escalation -> DFIR-IRIS"]
    wf6 = by_name["06 - SOC Adaptive Response Router (DFIR-IRIS <-> GRR & Elastic)"]
    wf4 = by_name["04 - Sync Alert Status to Kibana Elastic"]

    # 1. Zero NocoBase references in ANY workflow
    for wf in workflows:
        serialized = json.dumps(wf).lower()
        assert "soc-nocobase" not in serialized, f"Found soc-nocobase in {wf['name']}"
        assert "nocobase" not in serialized, f"Found nocobase in {wf['name']}"
        assert "8449" not in serialized, f"Found NocoBase port 8449 in {wf['name']}"

    # 2. Verify graph integrity (every connection references defined node names)
    for wf in workflows:
        node_names = {n["name"] for n in wf["nodes"]}
        for src_node, conn_types in wf["connections"].items():
            assert src_node in node_names, f"Unknown source node {src_node} in {wf['name']}"
            for branches in conn_types.values():
                for targets in branches:
                    for edge in targets:
                        assert edge["node"] in node_names, f"Unknown target node {edge['node']} in {wf['name']}"

    # 3. Verify webhook paths
    def _webhook_paths(wf: dict[str, Any]) -> set[str]:
        return {
            n["parameters"]["path"]
            for n in wf["nodes"]
            if n["type"] == "n8n-nodes-base.webhook"
        }

    assert _webhook_paths(wf1) == {"soc-elastic-alert"}
    assert _webhook_paths(wf7) == {"soc-ai-triage"}
    assert _webhook_paths(wf6) == {"soc-adaptive-response", "soc-iris-webhook"}
    assert _webhook_paths(wf4) == {"soc-elastic-ack"}

    # 4. Workflow 01 checks (IRIS /alerts/add + async trigger to 07 + pivot links + severity map + host_ip)
    wf1_json = json.dumps(wf1)
    assert "alerts/add" in wf1_json
    assert "/webhook/soc-ai-triage" in wf1_json
    assert "pcap.frenzel.lol/sessions?expression=ip==" in wf1_json
    assert "grr.frenzel.lol" in wf1_json
    assert "medium: 1" in wf1_json
    assert "encodeParens" in wf1_json
    assert "|| dirs[0]" not in wf1_json

    # 5. Workflow 07 checks (OpenRouter DeepSeek + strict JSON + FP close + escalate + status_id=2 + tasks + GRR trigger)
    lm_nodes = [n for n in wf7["nodes"] if n["type"] == "@n8n/n8n-nodes-langchain.lmChatOpenRouter"]
    assert len(lm_nodes) == 1
    assert lm_nodes[0]["parameters"]["model"] == "deepseek/deepseek-v4.1-flash"
    assert lm_nodes[0]["credentials"]["openRouterApi"]["id"] == "cred-openrouter-test"
    wf7_json = json.dumps(wf7)
    for token in (
        "true_positive",
        "false_positive",
        "needs_review",
        "recommended_action",
        "grr_triage",
        "alerts/update/",
        "alert_status_id: 6",
        "alert_resolution_status_id: 2",
        "alerts/escalate/",
        "manage/cases/update/",
        "status_id: 2",
        "classification_id",
        "case/tasks/add?cid=",
        "task_status_id: 1",
        "case/notes/add?cid=",
        "/webhook/soc-elastic-ack",
        "/webhook/soc-adaptive-response",
    ):
        assert token in wf7_json, f"Expected {token!r} in Workflow 07"
    assert "|| dirs[0]" not in wf7_json

    # 6. Workflow 06 checks (query/header action + alert_status_sync + asset_name/alert_assets + non-destructive note append + Tier-0)
    wf6_code = next(n["parameters"]["jsCode"] for n in wf6["nodes"] if n["type"] == "n8n-nodes-base.code")
    for token in (
        "/api/v2/clients?query=.",
        "csrftoken",
        "X-CSRFToken",
        "ListProcesses",
        "Netstat",
        "case/notes/add?cid=",
        "case/timeline/events/add?cid=",
        "appendIrisAlertNote",
        "queryParams.action",
        "x-iris-action",
        "alert_status_sync",
        "body.asset_name",
        "body.alert_assets",
        "parsePositiveInt",
        "https://grr.frenzel.lol",
        "grr-triage",
        "contain-host",
        "win-dc01",
        "tier0_protected",
        "CONTAINMENT REFUSED",
        "/webhook/soc-elastic-ack",
    ):
        assert token in wf6_code, f"Expected {token!r} in Workflow 06 router code"
    assert "|| dirs[0]" not in wf6_code

    # 7. Workflow 04 checks (Kibana Detection Engine API)
    wf4_code = next(n["parameters"]["jsCode"] for n in wf4["nodes"] if n["type"] == "n8n-nodes-base.code")
    assert "/api/detection_engine/signals/status" in wf4_code
    assert "kbn-xsrf" in wf4_code


def test_cli_dry_run_exits_cleanly(tmp_path: Path, capsys) -> None:
    mod = _load_wire_module()
    fake_env = tmp_path / ".env"
    fake_env.write_text("IRIS_INTERNAL_URL=http://172.26.0.1:8455\nSOC_LLM_MODEL=deepseek/deepseek-v4.1-flash\n", encoding="utf-8")
    rc = mod.main(["--dry-run", "--env-file", str(fake_env)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "Dry-run OK: built 4 workflows" in out
    assert "soc-elastic-alert" in out
    assert "soc-iris-webhook" in out

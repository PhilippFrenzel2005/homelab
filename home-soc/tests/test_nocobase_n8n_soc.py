"""Unit tests for NocoBase SOC Workbench & n8n Adaptive Response bootstraps."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
N8N_BOOTSTRAP = ROOT / "integrations" / "bootstrap_n8n_soc.py"
NCB_BOOTSTRAP = ROOT / "integrations" / "bootstrap_nocobase_soc.py"


def _load_module(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_compute_dedup_key_normalizes_host_and_dynamic_tokens() -> None:
    mod = _load_module("bootstrap_n8n_soc", N8N_BOOTSTRAP)
    k1 = mod.compute_dedup_key("win-dc01.corp.soc.lab", "Suspicious PowerShell Kerberoasting 10.66.66.50")
    k2 = mod.compute_dedup_key("WIN-DC01", "Suspicious PowerShell Kerberoasting 10.66.66.99 #42")
    assert k1 == k2 == "win-dc01::suspicious-powershell-kerberoasting"


def test_n8n_workflows_have_expected_webhooks_and_openrouter_model() -> None:
    mod = _load_module("bootstrap_n8n_soc", N8N_BOOTSTRAP)
    wf1 = mod._wf_elastic_alert_intake()
    wf5 = mod._wf_mcp_ai_agent("mcp-id", "ncb-id", "or-id", "deepseek/deepseek-v4.1-flash")
    wf6 = mod._wf_adaptive_response_router()
    wf7 = mod._wf_t1_auto_triage_agent("or-id", "deepseek/deepseek-v4.1-flash")

    assert any(n["parameters"].get("path") == "soc-elastic-alert" for n in wf1["nodes"])
    assert any(n["parameters"].get("path") == "soc-adaptive-response" for n in wf6["nodes"])
    assert any(n["parameters"].get("path") == "soc-ai-triage" for n in wf7["nodes"])

    # Ensure both AI workflows bind OpenRouter DeepSeek V4.1 Flash
    for wf in (wf5, wf7):
        lm_nodes = [n for n in wf["nodes"] if n["type"] == "@n8n/n8n-nodes-langchain.lmChatOpenRouter"]
        assert len(lm_nodes) == 1
        assert lm_nodes[0]["parameters"]["model"] == "deepseek/deepseek-v4.1-flash"

    # Ensure T1 Auto-Triage Agent has all 4 live investigation tools
    tool_names = {
        n["parameters"]["name"]
        for n in wf7["nodes"]
        if n["type"] == "@n8n/n8n-nodes-langchain.toolCode"
    }
    assert tool_names == {
        "elastic_security_query",
        "elastic_defend_edr_query",
        "opencti_ioc_lookup",
        "internet_threat_lookup",
    }

    # Ensure Workflow 01 uses grrUrl (and zero broken veloUrl references)
    intake_js = wf1["nodes"][1]["parameters"]["jsCode"]
    assert "veloUrl" not in intake_js
    assert "grr.frenzel.lol" in intake_js


def test_nocobase_bootstrap_defaults_to_deepseek_v4_1_flash() -> None:
    mod = _load_module("bootstrap_nocobase_soc", NCB_BOOTSTRAP)
    assert mod.DEFAULT_LLM_MODEL == "deepseek/deepseek-v4.1-flash"
    assert mod.N8N_ADAPTIVE_WEBHOOK == "http://soc-n8n:5678/webhook/soc-adaptive-response"
    banner = mod._make_markdown_banner("Test", "**Hello**")
    inner = next(iter(banner["properties"].values()))
    assert inner["x-component"] == "Markdown.Void"
    assert inner["x-read-pretty"] is True
    iframe = mod._make_iframe_block("/soc-widgets/pipeline", height="590px")
    assert iframe["x-component"] == "Iframe"
    assert iframe["x-component-props"]["url"] == "/soc-widgets/pipeline"


def test_soc_widgets_render_live_pipeline_and_radar_html() -> None:
    widgets = _load_module("soc_widgets", ROOT / "portal" / "soc_widgets.py")
    ops_html = widgets.render_ops_desk_html()
    pipe_html = widgets.render_pipeline_widget_html()
    radar_html = widgets.render_radar_widget_html()
    cases_html = widgets.render_cases_widget_html()
    alerts_html = widgets.render_alerts_widget_html()
    iocs_html = widgets.render_iocs_widget_html()
    playbooks_html = widgets.render_playbooks_widget_html()
    assert "/soc-portal-api/soc-workbench/ops-desk" in ops_html
    assert "Tier-1 · AI Analyst" in ops_html
    assert "Tier-2 · Escalations" in ops_html
    assert "escalate_to_t2" in ops_html
    assert "/soc-portal-api/soc-workbench/live" in pipe_html
    assert "/soc-portal-api/actions/simulate-t1-alert" in pipe_html
    assert "deepseek-v4.1-flash" in pipe_html
    assert "/soc-portal-api/actions/grr-triage" in radar_html
    assert "MITRE ATT&amp;CK" in radar_html
    assert "Case Flow" in cases_html
    assert "Open Signals" in alerts_html
    assert "/soc-portal-api/actions/ioc-lookup" in iocs_html
    assert "/soc-portal-api/actions/drilldown-run" in playbooks_html


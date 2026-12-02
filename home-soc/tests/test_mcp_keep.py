"""Unit tests for the keep-mcp FastMCP server."""

from __future__ import annotations

import json
from typing import Any

import pytest
from homelab_soc.mcp_keep import build_keep_mcp_server, is_tier0_protected


class FakeKeepClient:
    """In-memory mock of KeepClient for deterministic MCP tool testing."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str, Any]] = []
        self.alerts: dict[str, dict[str, Any]] = {
            "fp-ws01": {
                "id": "e1",
                "fingerprint": "fp-ws01",
                "name": "Suspicious WinRM PowerShell",
                "status": "firing",
                "severity": "high",
                "host": "win-ws01.corp.soc.lab",
                "source": ["elastic"],
                "source_ip": "10.66.66.50",
                "dest_ip": "10.66.66.11",
                "mitre_technique": "T1021.006",
                "note": "Initial AI triage note",
                "kibana_alert": "https://elastic.frenzel.lol/app/security/alerts",
                "kibana_discover": "https://elastic.frenzel.lol/app/discover",
                "arkime_pcap": "https://pcap.frenzel.lol/sessions?expression=ip==10.66.66.50",
                "grr_client": "https://grr.frenzel.lol/v2/clients?q=win-ws01",
            },
            "fp-dc01": {
                "id": "e2",
                "fingerprint": "fp-dc01",
                "name": "Kerberoasting on DC",
                "status": "firing",
                "severity": "critical",
                "host": "win-dc01.corp.soc.lab",
                "source": ["elastic"],
            },
        }
        self.workflows: list[dict[str, Any]] = [
            {
                "id": "wf-ctx",
                "name": "n8n-elastic-host-context",
                "description": "Fetch 60m Elastic host context",
                "disabled": False,
                "triggers": [{"type": "manual"}],
                "last_execution_status": "success",
            },
            {
                "id": "wf-contain",
                "name": "n8n-contain-host",
                "description": "Contain non-Tier0 host",
                "disabled": False,
                "triggers": [{"type": "manual"}],
                "last_execution_status": "success",
            },
        ]

        self.incidents: dict[str, dict[str, Any]] = {
            "inc-1": {
                "id": "inc-1",
                "user_generated_name": "AD Kill Chain",
                "user_summary": "Initial summary",
                "status": "firing",
                "severity": "high",
                "alerts_count": 1,
                "enrichments": {},
            }
        }
        self.incident_comments: list[tuple[str, str]] = []

    def request(self, method: str, path: str, body: Any = None) -> Any:
        self.calls.append((method, path, body))
        if method == "GET" and path == "/alerts":
            return list(self.alerts.values())
        if method == "GET" and path.startswith("/alerts/"):
            fp = path.split("/alerts/", 1)[1]
            return self.alerts[fp]
        if method == "POST" and path == "/alerts/enrich":
            fp = body["fingerprint"]
            self.alerts[fp].update(body["enrichments"])
            return {"status": "ok"}
        if method == "POST" and path == "/alerts/enrich/note":
            fp = body["fingerprint"]
            self.alerts[fp]["note"] = body["note"]
            return {"status": "ok"}
        if method == "GET" and path == "/workflows":
            return self.workflows
        if method == "POST" and path.startswith("/workflows/") and path.endswith("/run"):
            return {"workflow_execution_id": "exec-123", "status": "running"}
        if method == "GET" and path.startswith("/workflows/") and path.endswith("/runs"):
            return {"items": [{"id": "exec-123", "status": "success", "triggered_by": "manual"}]}
        if method == "GET" and path.startswith("/incidents?"):
            return {"items": list(self.incidents.values())}
        if method == "GET" and path.startswith("/incidents/") and "/alerts" in path:
            return {"items": [self.alerts["fp-ws01"]]}
        if method == "GET" and path.startswith("/incidents/"):
            iid = path.split("/incidents/", 1)[1]
            return self.incidents[iid]
        if method == "PUT" and path.startswith("/incidents/"):
            iid = path.split("/incidents/", 1)[1]
            self.incidents[iid].update(body)
            return self.incidents[iid]
        if method == "POST" and path == "/incidents":
            self.incidents["inc-new"] = {"id": "inc-new", **body}
            return self.incidents["inc-new"]
        if method == "POST" and path.startswith("/incidents/") and path.endswith("/alerts"):
            return {"attached": body}
        if method == "POST" and path.startswith("/incidents/") and path.endswith("/comment"):
            iid = path.split("/incidents/", 1)[1].split("/", 1)[0]
            self.incident_comments.append((iid, body.get("comment", "")))
            return {"ok": True}
        if method == "POST" and path.startswith("/incidents/") and path.endswith("/enrich"):
            iid = path.split("/incidents/", 1)[1].split("/", 1)[0]
            self.incidents[iid].setdefault("enrichments", {}).update(body.get("enrichments", {}))
            return {"ok": True}
        if method == "POST" and path.startswith("/incidents/") and path.endswith("/status"):
            iid = path.split("/incidents/", 1)[1].split("/", 1)[0]
            self.incidents[iid]["status"] = body["status"]
            return {"ok": True}
        raise AssertionError(f"Unhandled mock request: {method} {path}")


async def _call(mcp: Any, name: str, args: dict[str, Any]) -> dict[str, Any]:
    res = await mcp.call_tool(name, args)
    # FastMCP 2.x returns ToolResult with .content list of TextContent
    content = getattr(res, "content", res)
    if isinstance(content, tuple):
        content = content[0]
    text = content[0].text if isinstance(content, list) else str(content)
    return json.loads(text)


def test_tier0_guardrail_helper() -> None:
    assert is_tier0_protected("win-dc01.corp.soc.lab") is True
    assert is_tier0_protected("WIN-DC01") is True
    assert is_tier0_protected("daybreak") is True
    assert is_tier0_protected("eclipse.hmsrv") is True
    assert is_tier0_protected("win-ws01.corp.soc.lab") is False
    assert is_tier0_protected("lin-srv01") is False


@pytest.mark.asyncio
async def test_keep_mcp_registers_all_tools_and_lists_filtered_alerts() -> None:
    client = FakeKeepClient()
    mcp = build_keep_mcp_server(client)
    tools = await mcp.list_tools()
    tool_names = {t.name for t in tools}
    assert {
        "keep_list_alerts",
        "keep_get_alert",
        "keep_enrich_alert",
        "keep_add_note",
        "keep_update_alert_status",
        "keep_list_workflows",
        "keep_run_workflow",
        "keep_get_workflow_runs",
        "keep_list_incidents",
        "keep_create_incident",
        "keep_get_incident",
        "keep_attach_alerts_to_incident",
        "keep_update_incident",
        "keep_add_incident_report",
        "keep_update_incident_status",
    }.issubset(tool_names)

    listed = await _call(mcp, "keep_list_alerts", {"severity": "high"})
    assert listed["total_in_keep"] == 2
    assert listed["returned"] == 1
    assert listed["alerts"][0]["fingerprint"] == "fp-ws01"
    assert listed["alerts"][0]["drilldowns"]["arkime_pcap"].startswith("https://pcap.frenzel.lol")


@pytest.mark.asyncio
async def test_keep_mcp_enrich_note_append_and_status_update() -> None:
    client = FakeKeepClient()
    mcp = build_keep_mcp_server(client)

    enriched = await _call(
        mcp,
        "keep_enrich_alert",
        {"fingerprint": "fp-ws01", "enrichments": {"ai_confidence": 94, "ai_verdict": "TRUE_POSITIVE"}},
    )
    assert enriched["ok"] is True
    assert client.alerts["fp-ws01"]["ai_confidence"] == "94"

    noted = await _call(
        mcp,
        "keep_add_note",
        {"fingerprint": "fp-ws01", "note": "Verified lateral movement", "append": True},
    )
    assert noted["ok"] is True
    assert "Initial AI triage note" in client.alerts["fp-ws01"]["note"]
    assert "Verified lateral movement" in client.alerts["fp-ws01"]["note"]

    updated = await _call(
        mcp,
        "keep_update_alert_status",
        {"fingerprint": "fp-ws01", "status": "acknowledged", "reason": "Investigating now"},
    )
    assert updated["ok"] is True
    assert client.alerts["fp-ws01"]["status"] == "acknowledged"
    assert "Investigating now" in client.alerts["fp-ws01"]["note"]


@pytest.mark.asyncio
async def test_keep_mcp_workflow_execution_and_tier0_guardrail() -> None:
    client = FakeKeepClient()
    mcp = build_keep_mcp_server(client)

    blocked = await _call(
        mcp,
        "keep_run_workflow",
        {"workflow": "n8n-contain-host", "fingerprint": "fp-dc01"},
    )
    assert blocked["ok"] is False
    assert blocked["blocked"] is True
    assert blocked["guardrail"] == "tier0_protected"
    assert not any(path.endswith("/run") for _, path, _ in client.calls)

    allowed = await _call(
        mcp,
        "keep_run_workflow",
        {"workflow": "n8n-elastic-host-context", "fingerprint": "fp-ws01"},
    )
    assert allowed["ok"] is True
    assert allowed["workflow_id"] == "wf-ctx"
    assert allowed["execution"]["workflow_execution_id"] == "exec-123"

    runs = await _call(mcp, "keep_get_workflow_runs", {"workflow": "n8n-elastic-host-context"})
    assert runs["runs"][0]["status"] == "success"


@pytest.mark.asyncio
async def test_keep_mcp_create_incident_with_alerts() -> None:
    client = FakeKeepClient()
    mcp = build_keep_mcp_server(client)

    created = await _call(
        mcp,
        "keep_create_incident",
        {
            "name": "Purple Team WinRM Chain",
            "description": "Correlated lateral movement",
            "severity": "high",
            "alert_fingerprints": ["fp-ws01", "fp-dc01"],
        },
    )
    assert created["ok"] is True
    assert created["incident_id"] == "inc-new"
    assert created["attached_fingerprints"] == ["fp-ws01", "fp-dc01"]


@pytest.mark.asyncio
async def test_keep_mcp_incident_report_attach_and_status() -> None:
    client = FakeKeepClient()
    mcp = build_keep_mcp_server(client)

    detail = await _call(mcp, "keep_get_incident", {"incident_id": "inc-1"})
    assert detail["id"] == "inc-1"
    assert len(detail["alerts"]) == 1

    attached = await _call(
        mcp,
        "keep_attach_alerts_to_incident",
        {"incident_id": "inc-1", "alert_fingerprints": ["fp-dc01"]},
    )
    assert attached["ok"] is True

    rep = await _call(
        mcp,
        "keep_add_incident_report",
        {
            "incident_id": "inc-1",
            "report_markdown": "## Investigation Report\nConfirmed lateral movement via WinRM.",
            "executive_summary": "Confirmed WinRM lateral movement from purple-01 to win-ws01.",
            "verdict": "TRUE_POSITIVE",
            "confidence": "94%",
            "recommended_action": "contain_non_dc_host",
            "blast_radius": "win-ws01 only (no Tier-0 path)",
            "mitre_techniques": "T1021.006, T1059.001",
            "affected_hosts": "win-ws01.corp.soc.lab",
        },
    )
    assert rep["ok"] is True
    assert len(client.incident_comments) == 1
    assert "Confirmed lateral movement" in client.incident_comments[0][1]
    assert client.incidents["inc-1"]["user_summary"].startswith("[TRUE_POSITIVE · 94%]")
    assert client.incidents["inc-1"]["enrichments"]["ai_verdict"] == "TRUE_POSITIVE"
    put_inc_calls = [body for method, path, body in client.calls if method == "PUT" and path.startswith("/incidents/")]
    assert put_inc_calls and all("severity" not in (b or {}) for b in put_inc_calls)

    st = await _call(
        mcp,
        "keep_update_incident_status",
        {"incident_id": "inc-1", "status": "acknowledged", "comment": "Analyst reviewing report"},
    )
    assert st["ok"] is True
    assert client.incidents["inc-1"]["status"] == "acknowledged"

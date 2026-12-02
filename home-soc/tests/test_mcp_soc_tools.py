"""Unit tests for the unified 7-tool Home SOC MCP server (`mcp_soc_tools.py`)."""

from __future__ import annotations

import json
import urllib.parse
from typing import Any

import pytest
from homelab_soc.mcp_soc_tools import (
    MCP_SLUGS,
    _kibana_discover_url,
    build_all_mcp_servers,
    build_arkime_mcp,
    build_bloodhound_mcp,
    build_caldera_mcp,
    build_cape_mcp,
    build_elastic_mcp,
    build_opencti_mcp,
    build_soc_tools_app,
    build_vectr_mcp,
    validate_readonly_cypher,
    validate_readonly_graphql,
)
from starlette.testclient import TestClient

EXPECTED_TOOLS: dict[str, set[str]] = {
    "elastic": {
        "elastic_search_logs",
        "elastic_host_activity",
        "elastic_list_indices",
        "kibana_list_alerts",
        "kibana_update_alert_status",
        "kibana_list_rules",
        "kibana_get_rule",
        "kibana_list_fleet_agents",
    },
    "arkime": {
        "arkime_search_sessions",
        "arkime_unique_values",
        "arkime_host_connections",
        "arkime_get_session",
    },
    "bloodhound": {
        "bh_list_domains",
        "bh_search_nodes",
        "bh_get_node",
        "bh_shortest_path_to_tier0",
        "bh_cypher_readonly",
    },
    "opencti": {
        "opencti_status",
        "opencti_search_observables",
        "opencti_search_indicators",
        "opencti_search_reports",
        "opencti_search_attack_patterns",
        "opencti_create_observable",
    },
    "cape": {
        "cape_list_tasks",
        "cape_get_task",
        "cape_get_report",
        "cape_search_hash",
        "cape_submit_url",
    },
    "caldera": {
        "caldera_health",
        "caldera_list_agents",
        "caldera_list_abilities",
        "caldera_list_adversaries",
        "caldera_list_operations",
    },
    "vectr": {
        "vectr_list_assessments",
        "vectr_list_campaigns",
        "vectr_list_test_cases",
        "vectr_graphql_query",
    },
}


async def _call(mcp: Any, name: str, args: dict[str, Any] | None = None) -> dict[str, Any]:
    res = await mcp.call_tool(name, args or {})
    content = getattr(res, "content", res)
    if isinstance(content, tuple):
        content = content[0]
    text = content[0].text if isinstance(content, list) else str(content)
    return json.loads(text)


# ---------------------------------------------------------------------------
# Fake Clients
# ---------------------------------------------------------------------------


class FakeElasticKibanaClient:
    def __init__(self) -> None:
        self.es_calls: list[tuple[str, str, Any]] = []
        self.kibana_calls: list[tuple[str, str, Any]] = []

    def es_request(self, method: str, path: str, body: Any = None) -> Any:
        self.es_calls.append((method, path, body))
        if path.startswith("/_cat/indices/"):
            return [
                {"index": ".ds-logs-suricata.eve-000001", "health": "green", "status": "open", "docs.count": "1200", "store.size": "12mb"},
            ]
        if path.startswith("/.alerts-security.alerts-*/_search"):
            return {
                "hits": {
                    "total": {"value": 1},
                    "hits": [
                        {
                            "_id": "doc-1",
                            "_source": {
                                "@timestamp": "2026-12-02T19:10:45Z",
                                "kibana.alert.uuid": "alert-uuid-1",
                                "kibana.alert.rule.name": "Suspicious WinRM PowerShell",
                                "kibana.alert.severity": "high",
                                "kibana.alert.workflow_status": "open",
                                "kibana.alert.rule.threat": [
                                    {"tactic": {"name": "Lateral Movement"}, "technique": [{"id": "T1021.006", "name": "WinRM"}]}
                                ],
                                "host": {"name": "win-ws01"},
                                "source": {"ip": "10.66.66.50"},
                                "user": {"name": "jdoe"},
                            },
                        }
                    ],
                }
            }
        if body and body.get("aggs"):
            return {
                "hits": {"total": {"value": 42}},
                "aggregations": {
                    "datasets": {"buckets": [{"key": "windows.sysmon", "doc_count": 30}]},
                    "processes": {"buckets": [{"key": "powershell.exe", "doc_count": 12}]},
                    "actions": {"buckets": [{"key": "process_started", "doc_count": 15}]},
                    "users": {"buckets": [{"key": "jdoe", "doc_count": 20}]},
                    "destination_ips": {"buckets": [{"key": "10.66.66.10", "doc_count": 8}]},
                },
            }
        return {
            "hits": {
                "total": {"value": 1},
                "hits": [
                    {
                        "_source": {
                            "@timestamp": "2026-12-02T19:15:00Z",
                            "host": {"name": "win-ws01"},
                            "event": {"dataset": "windows.sysmon", "action": "process_started"},
                            "process": {"name": "powershell.exe", "command_line": "powershell -enc AAA"},
                            "user": {"name": "jdoe"},
                            "source": {"ip": "10.66.66.50"},
                            "destination": {"ip": "10.66.66.11"},
                            "message": "Process started",
                        }
                    }
                ],
            }
        }

    def kibana_request(self, method: str, path: str, body: Any = None) -> Any:
        self.kibana_calls.append((method, path, body))
        if path == "/api/detection_engine/signals/status":
            return {"status": "ok", "updated": 1}
        if path.startswith("/api/detection_engine/rules/_find"):
            return {
                "total": 1,
                "data": [
                    {"id": "1", "rule_id": "rule-winrm", "name": "WinRM Lateral", "enabled": True, "severity": "high", "risk_score": 73, "type": "query", "tags": ["SOC-DaC"]}
                ],
            }
        if path.startswith("/api/detection_engine/rules?"):
            return {
                "id": "1",
                "rule_id": "rule-winrm",
                "name": "WinRM Lateral",
                "description": "Detects WinRM execution",
                "enabled": True,
                "severity": "high",
                "risk_score": 73,
                "type": "query",
                "index": ["logs-*"],
                "query": "process.name: wsmprovhost.exe",
                "language": "kuery",
                "interval": "5m",
                "tags": ["SOC-DaC"],
            }
        if path.startswith("/api/fleet/agents"):
            return {
                "list": [
                    {
                        "id": "ag-1",
                        "status": "online",
                        "active": True,
                        "policy_id": "soc-windows-edr-policy",
                        "last_checkin": "2026-12-02T20:00:00Z",
                        "local_metadata": {
                            "host": {"hostname": "win-ws01", "ip": ["10.66.66.11"]},
                            "os": {"full": "Windows 11 Pro"},
                        },
                    }
                ]
            }
        raise AssertionError(f"Unhandled Kibana request: {method} {path}")


class FakeArkimeClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    def request(self, path: str, params: dict[str, Any] | None = None) -> Any:
        self.calls.append((path, params))
        if path == "/api/sessions":
            return {
                "recordsTotal": 1,
                "recordsFiltered": 1,
                "data": [
                    {
                        "id": "sess-123",
                        "node": "eclipse",
                        "firstPacket": 1796165101692,
                        "source": {"ip": "10.66.66.12", "port": 51234},
                        "destination": {"ip": "10.66.66.10", "port": 445},
                        "protocol": ["tcp", "smb"],
                        "network": {"bytes": 4096},
                        "http": {"uri": ["/payload"]},
                        "dns": {"host": ["dc01.corp.soc.lab"]},
                        "tls": {"srcSni": ["c2.example.test"]},
                    }
                ],
            }
        if path == "/api/unique":
            return {"_raw_text": "tcp, 100\nsmb, 42\ndns, 19\n", "status": 200}
        if path == "/api/connections":
            return {
                "nodes": [{"id": "10.66.66.12", "sessions": 5, "network.bytes": 4096, "network.packets": 20}],
                "links": [{"source": 0, "target": 1, "value": 5, "network.bytes": 4096}],
            }
        if path.endswith("/packets"):
            return {"_raw_text": "<div>GET /payload HTTP/1.1</div>", "status": 200}
        raise AssertionError(f"Unhandled Arkime path: {path}")


class FakeBloodHoundClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, Any]] = []

    def request(self, method: str, path: str, body: Any = None) -> Any:
        self.calls.append((method, path, body))
        if path == "/api/v2/available-domains":
            return {"data": [{"type": "active-directory", "name": "CORP.SOC.LAB", "id": "S-1-5-21-1"}]}
        if path.startswith("/api/v2/search"):
            return {"data": [{"objectid": "S-1-5-21-1-500", "type": "User", "name": "ADMINISTRATOR@CORP.SOC.LAB"}]}
        if path.startswith("/api/v2/users/"):
            return {"data": {"kinds": ["User", "Base"], "props": {"name": "ADMINISTRATOR@CORP.SOC.LAB"}}}
        if path == "/api/v2/graphs/cypher":
            return {
                "data": {
                    "nodes": {
                        "1": {"label": "JDOE@CORP.SOC.LAB", "kind": "User", "objectId": "S-1-1", "isTierZero": False},
                        "2": {"label": "DOMAIN ADMINS@CORP.SOC.LAB", "kind": "Group", "objectId": "S-1-2", "isTierZero": True},
                    },
                    "edges": [{"source": "1", "target": "2", "kind": "GenericAll"}],
                }
            }
        raise AssertionError(f"Unhandled BloodHound call: {method} {path}")


class FakeOpenCTIClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    def graphql(self, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        self.calls.append((query, variables))
        if "about" in query:
            return {
                "about": {"version": "7.261127.0"},
                "stixCyberObservables": {"pageInfo": {"globalCount": 12}},
                "indicators": {"pageInfo": {"globalCount": 5}},
                "reports": {"pageInfo": {"globalCount": 2}},
            }
        if "stixCyberObservableAdd" in query:
            return {
                "stixCyberObservableAdd": {
                    "id": "obs-1",
                    "entity_type": "IPv4-Addr",
                    "observable_value": "203.0.113.5",
                    "x_opencti_description": (variables or {}).get("desc", ""),
                }
            }
        if "stixCyberObservables" in query:
            return {
                "stixCyberObservables": {
                    "edges": [{"node": {"id": "obs-1", "entity_type": "IPv4-Addr", "observable_value": "203.0.113.5"}}]
                }
            }
        if "indicators" in query:
            return {
                "indicators": {
                    "edges": [{"node": {"id": "ind-1", "name": "C2 IP", "pattern": "[ipv4-addr:value = '203.0.113.5']"}}]
                }
            }
        if "attackPatterns" in query:
            return {
                "attackPatterns": {
                    "edges": [
                        {
                            "node": {
                                "id": "ap-1021",
                                "name": "Windows Remote Management",
                                "x_mitre_id": "T1021.006",
                                "description": "Adversaries may use Valid Accounts to interact with remote systems using WinRM.",
                            }
                        }
                    ]
                }
            }
        if "reports" in query:
            return {
                "reports": {
                    "edges": [{"node": {"id": "rep-1", "name": "APT Lab Report", "description": "Summary", "confidence": 85}}]
                }
            }
        raise AssertionError(f"Unhandled OpenCTI query: {query}")


class FakeCapeClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str, Any]] = []

    def request(self, method: str, path: str, form_fields: dict[str, str] | None = None) -> Any:
        self.calls.append((method, path, form_fields))
        if path.startswith("/apiv2/tasks/list/"):
            return {"data": [{"id": 7, "status": "reported", "category": "file", "target": "evil.exe"}]}
        if path == "/apiv2/tasks/view/7/":
            return {"data": {"id": 7, "status": "reported", "target": "evil.exe"}}
        if path == "/apiv2/tasks/get/report/7/json/":
            return {
                "malscore": 8.4,
                "info": {"category": "file", "package": "exe", "duration": 60},
                "signatures": [{"name": "creates_runkey", "severity": 3, "description": "Persistence", "ttp": ["T1547.001"]}],
                "network": {
                    "domains": [{"domain": "bad.example", "ip": "203.0.113.9"}],
                    "hosts": [{"ip": "203.0.113.9"}],
                    "http": [{"method": "GET", "uri": "/beacon", "host": "bad.example"}],
                    "dns": [{"request": "bad.example"}],
                },
                "dropped": [{"name": "stage2.dll", "size": 12345, "type": "PE32", "sha256": "a" * 64}],
                "target": {"file": {"yara": [{"name": "CobaltStrike_Beacon", "meta": {"author": "soc"}}]}},
            }
        if path.startswith("/apiv2/tasks/search/"):
            return {"data": [{"id": 7, "status": "reported"}]}
        if path == "/apiv2/tasks/create/url/":
            return {"error": False, "data": {"task_ids": [8]}}
        raise AssertionError(f"Unhandled CAPE path: {path}")


class FakeCalderaClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    def request(self, method: str, path: str, body: Any = None) -> Any:
        self.calls.append((method, path))
        if path == "/api/v2/health":
            return {"application": "Caldera", "version": "5.2.0", "access": "RED", "plugins": [{"name": "atomic", "enabled": True}]}
        if path == "/api/v2/agents":
            return [{"paw": "abc123", "host": "win-ws01", "username": "jdoe", "platform": "windows", "group": "red", "privilege": "User", "trusted": True}]
        if path == "/api/v2/abilities":
            return [
                {"ability_id": "ab-1", "name": "Kerberoast", "tactic": "credential-access", "technique_id": "T1558.003", "technique_name": "Kerberoasting", "description": "Request TGS"},
                {"ability_id": "ab-2", "name": "Whoami", "tactic": "discovery", "technique_id": "T1033", "technique_name": "System Owner", "description": "Run whoami"},
            ]
        if path == "/api/v2/adversaries":
            return [{"adversary_id": "adv-1", "name": "AD Hunter", "description": "Enumerate AD", "atomic_ordering": ["ab-1", "ab-2"], "objective": "obj-1"}]
        if path == "/api/v2/operations":
            return [{"id": "op-1", "name": "Purple Run 1", "state": "finished", "group": "red", "adversary": {"name": "AD Hunter"}, "chain": [1, 2]}]
        raise AssertionError(f"Unhandled Caldera path: {path}")


class FakeVectrClient:
    def __init__(self) -> None:
        self.calls: list[tuple[str, Any]] = []

    def list_databases(self) -> list[str]:
        return ["TSI_DEMO"]

    def graphql(self, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        self.calls.append((query, variables))
        if "assessments(" in query:
            return {"assessments": {"nodes": [{"id": "10", "name": "2026 Q1 TSI", "description": "Demo"}]}}
        if "campaigns(" in query:
            return {"campaigns": {"nodes": [{"id": "133", "name": "Collection", "description": "Campaign"}]}}
        if "testcases(" in query:
            return {
                "testcases": {
                    "nodes": [
                        {"id": "572", "name": "Remote Assist", "mitreId": "T1219", "techniqueName": "Remote Access", "outcome": {"name": "Blocked"}, "attackSuccess": False}
                    ]
                }
            }
        return {"databases": [{"id": 4, "name": "TSI_DEMO"}]}


# ---------------------------------------------------------------------------
# Tests: Tool Registration (36 tools across 7 MCPs)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_all_seven_mcps_register_exact_36_tools() -> None:
    servers = build_all_mcp_servers(
        elastic_client=FakeElasticKibanaClient(),  # type: ignore[arg-type]
        arkime_client=FakeArkimeClient(),  # type: ignore[arg-type]
        bloodhound_client=FakeBloodHoundClient(),  # type: ignore[arg-type]
        opencti_client=FakeOpenCTIClient(),  # type: ignore[arg-type]
        cape_client=FakeCapeClient(),  # type: ignore[arg-type]
        caldera_client=FakeCalderaClient(),  # type: ignore[arg-type]
        vectr_client=FakeVectrClient(),  # type: ignore[arg-type]
    )
    assert tuple(servers.keys()) == MCP_SLUGS
    total_tools = 0
    for slug, expected in EXPECTED_TOOLS.items():
        tools = await servers[slug].list_tools()
        names = {t.name for t in tools}
        assert names == expected, f"Mismatch on {slug}: {names ^ expected}"
        total_tools += len(names)
    assert total_tools == 37


def test_kibana_discover_url_escapes_rison_quotes_and_parens() -> None:
    url = _kibana_discover_url("host.name:'win-ws01' AND (process.name:powershell.exe)", 60)
    assert url.startswith("https://elastic.frenzel.lol/app/discover#/")
    assert "(" not in url and ")" not in url
    assert "now-60m" in url


# ---------------------------------------------------------------------------
# Tests: Guardrails (BloodHound Cypher & VECTR GraphQL)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_query",
    [
        "CREATE (n:User {name: 'evil'}) RETURN n",
        "MATCH (n) MERGE (n)-[:Owns]->(m) RETURN n",
        "MATCH (n:User) DELETE n",
        "MATCH (n:User) DETACH DELETE n",
        "MATCH (n:User) SET n.highvalue = true RETURN n",
        "MATCH (n:User) REMOVE n.admincount RETURN n",
        "DROP INDEX idx_users",
        "CALL dbms.components() YIELD name RETURN name",
        "LOAD CSV FROM 'file:///etc/passwd' AS row RETURN row",
    ],
)
def test_bloodhound_readonly_cypher_blocks_writes(bad_query: str) -> None:
    err = validate_readonly_cypher(bad_query)
    assert err is not None
    assert "REFUSED" in err


def test_bloodhound_readonly_cypher_allows_safe_match() -> None:
    assert validate_readonly_cypher("MATCH (u:User) WHERE u.name CONTAINS 'SET_ADMIN' RETURN u LIMIT 5") is None
    assert validate_readonly_cypher("// DELETE comment\nMATCH (n) RETURN count(n)") is None


@pytest.mark.parametrize(
    "bad_gql",
    [
        "mutation { deleteAssessment(id: \"1\") { id } }",
        "  MUTATION CreateCamp { createCampaign(input: {}) { id } }",
        "subscription { assessmentUpdated { id } }",
    ],
)
def test_vectr_readonly_graphql_blocks_mutations(bad_gql: str) -> None:
    err = validate_readonly_graphql(bad_gql)
    assert err is not None
    assert "REFUSED" in err


def test_vectr_readonly_graphql_allows_queries() -> None:
    assert validate_readonly_graphql("{ databases { id name } }") is None
    assert validate_readonly_graphql('# mutation comment\nquery { organizations { nodes { name } } }') is None


# ---------------------------------------------------------------------------
# Tests: Tool Logic & Response Parsing for All 7 Services
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_elastic_and_kibana_tools() -> None:
    client = FakeElasticKibanaClient()
    mcp = build_elastic_mcp(client)  # type: ignore[arg-type]

    logs = await _call(mcp, "elastic_search_logs", {"query": "powershell", "host": "win-ws01"})
    assert logs["total"] == 1
    assert logs["hits"][0]["process.name"] == "powershell.exe"
    assert logs["ui_url"].startswith("https://elastic.frenzel.lol/app/discover#/")
    assert "(" not in logs["ui_url"] and ")" not in logs["ui_url"]

    act = await _call(mcp, "elastic_host_activity", {"host": "win-ws01.corp.soc.lab"})
    assert act["total_docs"] == 42
    assert act["top_processes"][0] == {"key": "powershell.exe", "count": 12}
    assert act["ui_url"].startswith("https://elastic.frenzel.lol/app/discover#/")
    assert "host.name:win-ws01*" in urllib.parse.unquote(act["ui_url"])
    # Verify resilient bool.should host matching (exact + short prefix + wildcard)
    act_query = client.es_calls[1][2]["query"]["bool"]["filter"]
    should_block = next(f["bool"]["should"] for f in act_query if "bool" in f and "should" in f["bool"])
    assert any(c == {"prefix": {"host.name": "win-ws01"}} for c in should_block)
    assert any("query_string" in c and "win-ws01" in c["query_string"]["query"] for c in should_block)

    idx = await _call(mcp, "elastic_list_indices", {"pattern": "logs-*"})
    assert idx["indices"][0]["docs_count"] == 1200

    alerts = await _call(mcp, "kibana_list_alerts", {"status": "open"})
    assert alerts["alerts"][0]["alert_id"] == "alert-uuid-1"
    assert alerts["alerts"][0]["mitre"] == ["Lateral Movement: T1021.006 WinRM"]
    assert alerts["ui_url"].startswith("https://elastic.frenzel.lol/app/security/alerts")
    assert alerts["alerts"][0]["ui_url"].startswith("https://elastic.frenzel.lol/app/security/alerts")

    upd = await _call(mcp, "kibana_update_alert_status", {"alert_id": "alert-uuid-1", "status": "acknowledged"})
    assert upd["ok"] is True
    bad_upd = await _call(mcp, "kibana_update_alert_status", {"alert_id": "alert-uuid-1", "status": "deleted"})
    assert "error" in bad_upd

    rules = await _call(mcp, "kibana_list_rules", {"enabled_only": True, "search": "WinRM"})
    assert rules["rules"][0]["rule_id"] == "rule-winrm"

    rule = await _call(mcp, "kibana_get_rule", {"rule_id": "rule-winrm"})
    assert rule["query"] == "process.name: wsmprovhost.exe"
    assert rule["ui_url"] == "https://elastic.frenzel.lol/app/security/rules/id/rule-winrm"

    agents = await _call(mcp, "kibana_list_fleet_agents")
    assert agents["agents"][0]["hostname"] == "win-ws01"


@pytest.mark.asyncio
async def test_arkime_tools() -> None:
    client = FakeArkimeClient()
    mcp = build_arkime_mcp(client)  # type: ignore[arg-type]

    sess = await _call(mcp, "arkime_search_sessions", {"expression": "ip==10.66.66.12"})
    assert sess["returned"] == 1
    assert sess["sessions"][0]["tls.sni"] == ["c2.example.test"]
    assert sess["ui_url"].startswith("https://pcap.frenzel.lol/sessions?expression=")

    uniq = await _call(mcp, "arkime_unique_values", {"field": "protocols"})
    assert uniq["values"][0] == {"value": "tcp", "count": 100}

    conns = await _call(mcp, "arkime_host_connections", {"ip": "10.66.66.12"})
    assert conns["node_count"] == 1 and conns["link_count"] == 1
    assert conns["ui_url"].startswith("https://pcap.frenzel.lol/sessions?expression=ip%3D%3D10.66.66.12")

    detail = await _call(mcp, "arkime_get_session", {"node": "eclipse", "session_id": "sess-123"})
    assert "GET /payload HTTP/1.1" in detail["packet_preview"]
    assert detail["ui_url"] == "https://pcap.frenzel.lol/sessions?expression=id%3D%3Dsess-123"


@pytest.mark.asyncio
async def test_bloodhound_tools_and_guardrail() -> None:
    client = FakeBloodHoundClient()
    mcp = build_bloodhound_mcp(client)  # type: ignore[arg-type]

    doms = await _call(mcp, "bh_list_domains")
    assert doms["domains"][0]["name"] == "CORP.SOC.LAB"

    found = await _call(mcp, "bh_search_nodes", {"query": "ADMIN", "kind": "User"})
    assert found["nodes"][0]["objectid"] == "S-1-5-21-1-500"
    assert found["ui_url"].startswith("https://ad.frenzel.lol/ui/explore")

    node = await _call(mcp, "bh_get_node", {"object_id": "S-1-5-21-1-500", "kind": "User"})
    assert node["endpoint"] == "/api/v2/users/S-1-5-21-1-500"
    assert node["ui_url"].startswith("https://ad.frenzel.lol/ui/explore")

    path = await _call(mcp, "bh_shortest_path_to_tier0", {"start_node_name": "jdoe"})
    assert path["node_count"] == 2 and path["edge_count"] == 1
    assert path["ui_url"].startswith("https://ad.frenzel.lol/ui/explore")

    blocked = await _call(mcp, "bh_cypher_readonly", {"query": "MATCH (n) DETACH DELETE n"})
    assert blocked["ok"] is False and blocked["blocked"] is True
    assert not any(c[1] == "/api/v2/graphs/cypher" and "DETACH" in str(c[2]) for c in client.calls)

    ok_q = await _call(mcp, "bh_cypher_readonly", {"query": "MATCH (n:User) RETURN n LIMIT 5"})
    assert ok_q["ok"] is True and ok_q["node_count"] == 2
    assert ok_q["ui_url"].startswith("https://ad.frenzel.lol/ui/explore")


@pytest.mark.asyncio
async def test_bloodhound_404_cypher_returns_zero_paths_cleanly() -> None:
    class NotFoundBHClient(FakeBloodHoundClient):
        def request(self, method: str, path: str, body: Any = None) -> Any:
            if path == "/api/v2/graphs/cypher":
                raise RuntimeError(
                    'BloodHound POST /api/v2/graphs/cypher failed (404): {"http_status":404,"errors":[{"message":"resource not found"}]}'
                )
            return super().request(method, path, body)

    mcp = build_bloodhound_mcp(NotFoundBHClient())  # type: ignore[arg-type]
    path = await _call(mcp, "bh_shortest_path_to_tier0", {"start_node_name": "jdoe"})
    assert path["ok"] is True
    assert path["paths_found"] == 0
    assert path["node_count"] == 0
    assert path["edge_count"] == 0
    assert path["ui_url"].startswith("https://ad.frenzel.lol/ui/explore")

    cy = await _call(mcp, "bh_cypher_readonly", {"query": "MATCH (n:User {name:'NONE'}) RETURN n"})
    assert cy["ok"] is True
    assert cy["node_count"] == 0
    assert cy["ui_url"].startswith("https://ad.frenzel.lol/ui/explore")


@pytest.mark.asyncio
async def test_opencti_tools() -> None:
    client = FakeOpenCTIClient()
    mcp = build_opencti_mcp(client)  # type: ignore[arg-type]

    st = await _call(mcp, "opencti_status")
    assert st["version"] == "7.261127.0" and st["observables_count"] == 12

    obs = await _call(mcp, "opencti_search_observables", {"search": "203.0.113.5"})
    assert obs["observables"][0]["observable_value"] == "203.0.113.5"
    assert obs["ui_url"].startswith("https://cti.frenzel.lol/dashboard/search/knowledge/")
    assert obs["observables"][0]["ui_url"] == "https://cti.frenzel.lol/dashboard/observations/observables/obs-1"

    inds = await _call(mcp, "opencti_search_indicators", {"search": "203.0.113.5"})
    assert inds["indicators"][0]["name"] == "C2 IP"
    assert inds["ui_url"].startswith("https://cti.frenzel.lol/dashboard/search/knowledge/")
    assert inds["indicators"][0]["ui_url"] == "https://cti.frenzel.lol/dashboard/observations/indicators/ind-1"

    reps = await _call(mcp, "opencti_search_reports", {"search": "APT"})
    assert reps["reports"][0]["name"] == "APT Lab Report"
    assert reps["ui_url"].startswith("https://cti.frenzel.lol/dashboard/")
    assert reps["reports"][0]["ui_url"] == "https://cti.frenzel.lol/dashboard/analyses/reports/rep-1"

    aps = await _call(mcp, "opencti_search_attack_patterns", {"search": "T1021.006"})
    assert aps["count"] == 1
    assert aps["attack_patterns"][0]["x_mitre_id"] == "T1021.006"
    assert aps["attack_patterns"][0]["ui_url"] == "https://cti.frenzel.lol/dashboard/techniques/attack_patterns/ap-1021"
    assert aps["ui_url"].startswith("https://cti.frenzel.lol/dashboard/search/knowledge/")

    created = await _call(
        mcp,
        "opencti_create_observable",
        {"observable_type": "IPv4-Addr", "value": "203.0.113.5", "description": "Lab C2"},
    )
    assert created["ok"] is True
    assert created["observable"]["id"] == "obs-1"
    assert created["ui_url"] == "https://cti.frenzel.lol/dashboard/observations/observables/obs-1"


@pytest.mark.asyncio
async def test_cape_tools() -> None:
    client = FakeCapeClient()
    mcp = build_cape_mcp(client)  # type: ignore[arg-type]

    tasks = await _call(mcp, "cape_list_tasks", {"limit": 10})
    assert tasks["tasks"][0]["id"] == 7

    task = await _call(mcp, "cape_get_task", {"task_id": 7})
    assert task["data"]["target"] == "evil.exe"

    rep = await _call(mcp, "cape_get_report", {"task_id": 7})
    assert rep["malscore"] == 8.4
    assert rep["yara"][0]["name"] == "CobaltStrike_Beacon"
    assert rep["dropped"][0]["name"] == "stage2.dll"

    sha256_res = await _call(mcp, "cape_search_hash", {"hash_value": "a" * 64})
    assert sha256_res["algorithm"] == "sha256"
    assert client.calls[-1][1] == f"/apiv2/tasks/search/sha256/{'a' * 64}/"

    md5_res = await _call(mcp, "cape_search_hash", {"hash_value": "b" * 32})
    assert md5_res["algorithm"] == "md5"

    sub = await _call(mcp, "cape_submit_url", {"url": "https://bad.example/drop.exe", "timeout": 120})
    assert sub["ok"] is True
    assert client.calls[-1][2] == {"url": "https://bad.example/drop.exe", "timeout": "120"}


@pytest.mark.asyncio
async def test_caldera_tools() -> None:
    client = FakeCalderaClient()
    mcp = build_caldera_mcp(client)  # type: ignore[arg-type]

    h = await _call(mcp, "caldera_health")
    assert h["version"] == "5.2.0" and "atomic" in h["enabled_plugins"]

    ag = await _call(mcp, "caldera_list_agents")
    assert ag["agents"][0]["paw"] == "abc123"

    ab = await _call(mcp, "caldera_list_abilities", {"tactic": "credential-access", "search": "kerb"})
    assert ab["total_matching"] == 1 and ab["abilities"][0]["technique_id"] == "T1558.003"

    adv = await _call(mcp, "caldera_list_adversaries")
    assert adv["adversaries"][0]["ability_count"] == 2

    ops = await _call(mcp, "caldera_list_operations")
    assert ops["operations"][0]["adversary_name"] == "AD Hunter"


@pytest.mark.asyncio
async def test_vectr_tools_and_guardrail() -> None:
    client = FakeVectrClient()
    mcp = build_vectr_mcp(client)  # type: ignore[arg-type]

    ass = await _call(mcp, "vectr_list_assessments")
    assert ass["assessments"][0]["name"] == "2026 Q1 TSI"

    camps = await _call(mcp, "vectr_list_campaigns")
    assert camps["campaigns"][0]["name"] == "Collection"

    tcs = await _call(mcp, "vectr_list_test_cases")
    assert tcs["test_cases"][0]["outcome"] == "Blocked"

    blocked = await _call(mcp, "vectr_graphql_query", {"query": "mutation { deleteAssessment(id: \"10\") { id } }"})
    assert blocked["ok"] is False and blocked["blocked"] is True

    ok = await _call(mcp, "vectr_graphql_query", {"query": "{ databases { id name } }"})
    assert ok["ok"] is True


# ---------------------------------------------------------------------------
# Tests: Unified Starlette ASGI Routing & StreamableHTTP Lifespan
# ---------------------------------------------------------------------------


def test_starlette_app_mounts_healthz_and_all_7_mcp_endpoints_without_redirects() -> None:
    servers = build_all_mcp_servers(
        elastic_client=FakeElasticKibanaClient(),  # type: ignore[arg-type]
        arkime_client=FakeArkimeClient(),  # type: ignore[arg-type]
        bloodhound_client=FakeBloodHoundClient(),  # type: ignore[arg-type]
        opencti_client=FakeOpenCTIClient(),  # type: ignore[arg-type]
        cape_client=FakeCapeClient(),  # type: ignore[arg-type]
        caldera_client=FakeCalderaClient(),  # type: ignore[arg-type]
        vectr_client=FakeVectrClient(),  # type: ignore[arg-type]
    )
    app = build_soc_tools_app(servers)

    init_payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "pytest", "version": "1.0"},
        },
    }
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }

    with TestClient(app, base_url="http://localhost:8807") as http:
        hz = http.get("/healthz")
        assert hz.status_code == 200
        assert hz.json() == {"status": "ok", "mcps": list(MCP_SLUGS)}

        for slug in MCP_SLUGS:
            resp = http.post(f"/{slug}/mcp", json=init_payload, headers=headers, follow_redirects=False)
            assert resp.status_code == 200, f"/{slug}/mcp returned {resp.status_code}: {resp.text[:300]}"
            assert "serverInfo" in resp.text

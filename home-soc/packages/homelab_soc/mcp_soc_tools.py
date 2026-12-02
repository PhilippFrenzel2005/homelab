"""Unified multi-MCP server hosting 7 Home SOC tool MCP endpoints in one lightweight ASGI app.

Endpoints exposed by the Starlette app:
  - /elastic/mcp     (Elasticsearch + Kibana Security / Fleet — 8 tools)
  - /arkime/mcp      (Arkime Full PCAP Viewer — 4 tools)
  - /bloodhound/mcp  (BloodHound CE AD Attack Paths — 5 tools)
  - /opencti/mcp     (OpenCTI Threat Intelligence GraphQL — 6 tools)
  - /cape/mcp        (CAPEv2 Malware Sandbox — 5 tools)
  - /caldera/mcp     (MITRE Caldera Adversary Emulation — 5 tools)
  - /vectr/mcp       (VECTR Purple-Team Assessment Tracking — 4 tools)
  - /healthz         (Health check JSON)
"""

from __future__ import annotations

import base64
import contextlib
import http.client
import json
import os
import re
import socket
import ssl
import threading
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import AsyncIterator
from typing import Any

import uvicorn
from mcp.server.mcpserver import MCPServer
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Mount, Route

MCP_SLUGS: tuple[str, ...] = (
    "elastic",
    "arkime",
    "bloodhound",
    "opencti",
    "cape",
    "caldera",
    "vectr",
)

VALID_KIBANA_ALERT_STATUSES = {"open", "acknowledged", "closed"}

DEFAULT_KIBANA_PUBLIC_URL = os.environ.get("SOC_KIBANA_PUBLIC_URL", "https://elastic.frenzel.lol").rstrip("/")
DEFAULT_ARKIME_PUBLIC_URL = os.environ.get("SOC_ARKIME_PUBLIC_URL", "https://pcap.frenzel.lol").rstrip("/")
DEFAULT_BLOODHOUND_PUBLIC_URL = os.environ.get("SOC_BLOODHOUND_PUBLIC_URL", "https://ad.frenzel.lol").rstrip("/")
DEFAULT_OPENCTI_PUBLIC_URL = os.environ.get("SOC_OPENCTI_PUBLIC_URL", "https://cti.frenzel.lol").rstrip("/")


def _encode_parens(url: str) -> str:
    """Percent-encode '(' and ')' so Markdown/HTML renderers never truncate RISON URLs."""
    return url.replace("(", "%28").replace(")", "%29")


def _rison_quote(value: str) -> str:
    escaped = value.replace("'", "!'")
    return urllib.parse.quote(escaped, safe="")


def _kibana_discover_url(
    kql_query: str,
    minutes: int = 60,
    kibana_public_url: str | None = None,
) -> str:
    """Build a RISON-safe, parenthesis-encoded Kibana Discover deep-link URL."""
    base = (kibana_public_url or DEFAULT_KIBANA_PUBLIC_URL).rstrip("/")
    mins = max(1, min(int(minutes), 43200))
    q = (kql_query or "").strip() or "*"
    return _encode_parens(
        f"{base}/app/discover#/?_g=(time:(from:now-{mins}m,to:now))"
        f"&_a=(query:(language:kuery,query:'{_rison_quote(q)}'))"
    )


def _kql_host_predicate(host: str) -> str:
    """Build a KQL host predicate matching both FQDN and short hostnames in logs-*."""
    host_clean = (host or "").strip()
    short_host = host_clean.lower().split(".", 1)[0]
    if short_host and short_host != host_clean.lower() and not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", host_clean):
        return f'(host.name:"{host_clean}" or host.name:{short_host}*)'
    return f'host.name:"{host_clean}"'


def _host_filter_clause(host: str) -> dict[str, Any]:
    """Match exact host.name, short lowercase prefix, and wildcard host.name in Elasticsearch."""
    host_clean = (host or "").strip()
    short_host = host_clean.lower().split(".", 1)[0]
    return {
        "bool": {
            "should": [
                {"term": {"host.name": host_clean}},
                {"prefix": {"host.name": short_host}},
                {"query_string": {"query": f"host.name:*{short_host}*", "lenient": True}},
            ],
            "minimum_should_match": 1,
        }
    }

_BH_KIND_ENDPOINTS: dict[str, str] = {
    "base": "base",
    "user": "users",
    "users": "users",
    "computer": "computers",
    "computers": "computers",
    "group": "groups",
    "groups": "groups",
    "domain": "domains",
    "domains": "domains",
    "gpo": "gpos",
    "gpos": "gpos",
    "ou": "ous",
    "ous": "ous",
    "container": "containers",
    "containers": "containers",
}

_CYPHER_FORBIDDEN_RE = re.compile(
    r"\b(?:CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|FOREACH)\b"
    r"|\bCALL\s+dbms\b"
    r"|\bLOAD\s+CSV\b",
    re.IGNORECASE,
)

_GRAPHQL_FORBIDDEN_RE = re.compile(r"\b(?:mutation|subscription)\b", re.IGNORECASE)


# ---------------------------------------------------------------------------
# Shared Helpers & Guardrails
# ---------------------------------------------------------------------------


def _dig(doc: dict[str, Any], dotted_key: str) -> Any:
    """Retrieve a field from either flat dotted keys or nested dicts."""
    if not isinstance(doc, dict):
        return None
    if dotted_key in doc:
        return doc[dotted_key]
    cur: Any = doc
    for part in dotted_key.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def _truncate(val: Any, max_len: int = 400) -> str:
    if val is None:
        return ""
    text = str(val)
    if len(text) <= max_len:
        return text
    return text[: max_len - 3] + "..."


def _strip_cypher_comments_and_strings(query: str) -> str:
    """Remove Cypher comments and string literals so read-only keyword checks stay accurate."""
    cleaned = re.sub(r"/\*.*?\*/", " ", query, flags=re.DOTALL)
    cleaned = re.sub(r"//[^\n]*", " ", cleaned)
    cleaned = re.sub(r"'(?:\\.|[^'\\])*'", "''", cleaned)
    cleaned = re.sub(r'"(?:\\.|[^"\\])*"', '""', cleaned)
    return cleaned


def validate_readonly_cypher(query: str) -> str | None:
    """Return an error reason if a Cypher query contains mutating/unsafe clauses, else None."""
    q = (query or "").strip()
    if not q:
        return "Cypher query is required."
    stripped = _strip_cypher_comments_and_strings(q)
    match = _CYPHER_FORBIDDEN_RE.search(stripped)
    if match:
        return (
            f"REFUSED: Cypher query contains forbidden write/admin clause '{match.group(0)}'. "
            "Only read-only MATCH/RETURN queries are permitted."
        )
    return None


def _strip_graphql_comments_and_strings(query: str) -> str:
    """Remove GraphQL comments and string literals before read-only validation."""
    cleaned = re.sub(r'"""[\s\S]*?"""', '""', query)
    cleaned = re.sub(r'"(?:\\.|[^"\\])*"', '""', cleaned)
    cleaned = re.sub(r"#[^\n]*", " ", cleaned)
    return cleaned


def validate_readonly_graphql(query: str) -> str | None:
    """Return an error reason if a GraphQL document attempts a mutation/subscription, else None."""
    q = (query or "").strip()
    if not q:
        return "GraphQL query is required."
    stripped = _strip_graphql_comments_and_strings(q)
    match = _GRAPHQL_FORBIDDEN_RE.search(stripped)
    if match:
        return (
            f"REFUSED: GraphQL operation '{match.group(0)}' is blocked by the read-only guardrail. "
            "Only read-only queries are permitted."
        )
    return None


def _build_multipart_form(fields: dict[str, str]) -> tuple[bytes, str]:
    """Encode simple text fields as multipart/form-data using only stdlib."""
    boundary = f"----soc-mcp-{uuid.uuid4().hex}"
    parts: list[bytes] = []
    for name, value in fields.items():
        parts.append(f"--{boundary}\r\n".encode())
        parts.append(f'Content-Disposition: form-data; name="{name}"\r\n\r\n'.encode())
        parts.append(f"{value}\r\n".encode())
    parts.append(f"--{boundary}--\r\n".encode())
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def _http_request(
    url: str,
    *,
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: bytes | None = None,
    timeout: int = 20,
    service: str = "HTTP",
) -> Any:
    """Execute a stdlib HTTP request and parse JSON when possible."""
    req = urllib.request.Request(url, data=body, headers=headers or {}, method=method.upper())
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            stripped = raw.strip()
            if not stripped:
                return {"ok": True, "status": resp.status}
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                return {"_raw_text": raw, "status": resp.status}
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")[:600]
        raise RuntimeError(f"{service} {method.upper()} {url} failed ({exc.code}): {err_body}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"{service} {method.upper()} {url} unreachable: {exc.reason}") from exc


# ---------------------------------------------------------------------------
# 1. Elasticsearch & Kibana Client + MCP (8 tools)
# ---------------------------------------------------------------------------


class ElasticKibanaClient:
    """Thin stdlib client for Elasticsearch + Kibana Security / Fleet REST APIs."""

    def __init__(
        self,
        es_url: str | None = None,
        kibana_url: str | None = None,
        username: str | None = None,
        password: str | None = None,
        timeout: int = 20,
    ) -> None:
        self.es_url = (es_url or os.environ.get("ELASTIC_URL") or "http://192.168.178.130:9200").rstrip("/")
        self.kibana_url = (kibana_url or os.environ.get("KIBANA_URL") or "http://127.0.0.1:5601").rstrip("/")
        self.username = username or os.environ.get("ELASTIC_USER") or "elastic"
        self.password = password if password is not None else os.environ.get("ELASTIC_PASSWORD", "")
        self.timeout = timeout

    def _auth_header(self) -> str:
        token = base64.b64encode(f"{self.username}:{self.password}".encode()).decode("ascii")
        return f"Basic {token}"

    def es_request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        url = f"{self.es_url}/{path.lstrip('/')}"
        headers = {"Authorization": self._auth_header(), "Accept": "application/json"}
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        return _http_request(url, method=method, headers=headers, body=data, timeout=self.timeout, service="Elastic")

    def kibana_request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        url = f"{self.kibana_url}/{path.lstrip('/')}"
        headers = {
            "Authorization": self._auth_header(),
            "kbn-xsrf": "true",
            "Accept": "application/json",
        }
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        return _http_request(url, method=method, headers=headers, body=data, timeout=self.timeout, service="Kibana")


def _compact_log_hit(hit: dict[str, Any]) -> dict[str, Any]:
    src = hit.get("_source") or {}
    return {
        "@timestamp": _dig(src, "@timestamp") or "",
        "host.name": _dig(src, "host.name") or "",
        "event.dataset": _dig(src, "event.dataset") or "",
        "event.action": _dig(src, "event.action") or "",
        "process.name": _dig(src, "process.name") or "",
        "process.command_line": _truncate(_dig(src, "process.command_line"), 300),
        "user.name": _dig(src, "user.name") or "",
        "source.ip": _dig(src, "source.ip") or "",
        "destination.ip": _dig(src, "destination.ip") or "",
        "message": _truncate(_dig(src, "message"), 300),
    }


def _extract_mitre(src: dict[str, Any]) -> list[str]:
    threats = _dig(src, "kibana.alert.rule.threat") or []
    if not isinstance(threats, list):
        return []
    out: list[str] = []
    for entry in threats:
        if not isinstance(entry, dict):
            continue
        tactic = entry.get("tactic") or {}
        tactic_name = tactic.get("name") if isinstance(tactic, dict) else ""
        techniques = entry.get("technique") or []
        if isinstance(techniques, list) and techniques:
            for tech in techniques:
                if not isinstance(tech, dict):
                    continue
                tid = tech.get("id") or ""
                tname = tech.get("name") or ""
                label = " ".join(p for p in (tid, tname) if p)
                if tactic_name and label:
                    out.append(f"{tactic_name}: {label}")
                elif label:
                    out.append(label)
        elif tactic_name:
            out.append(str(tactic_name))
    return out[:6]


def build_elastic_mcp(client: ElasticKibanaClient | None = None) -> MCPServer:
    """Build the Elasticsearch + Kibana Security/Fleet MCPServer (8 tools)."""
    es = client or ElasticKibanaClient()
    mcp = MCPServer(
        "elastic-mcp",
        instructions=(
            "Tools for searching Elasticsearch telemetry logs, summarizing host activity, inspecting indices, "
            "and managing Kibana Security alerts, detection rules, and Elastic Fleet agents."
        ),
    )

    @mcp.tool()
    def elastic_search_logs(
        query: str,
        index_pattern: str = "logs-*",
        minutes: int = 60,
        host: str | None = None,
        limit: int = 25,
    ) -> str:
        """Search Elasticsearch logs with query_string, time window, and optional host filter."""
        limit = max(1, min(int(limit), 100))
        minutes = max(1, min(int(minutes), 43200))
        idx = urllib.parse.quote((index_pattern or "logs-*").strip(), safe="*-,._")
        filters: list[dict[str, Any]] = [
            {"range": {"@timestamp": {"gte": f"now-{minutes}m", "lte": "now"}}},
        ]
        if host and host.strip():
            filters.append(_host_filter_clause(host.strip()))

        must: list[dict[str, Any]] = []
        if query and query.strip() and query.strip() != "*":
            must.append({"query_string": {"query": query.strip()}})
        else:
            must.append({"match_all": {}})

        body = {
            "size": limit,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "_source": [
                "@timestamp",
                "host.name",
                "event.dataset",
                "event.action",
                "process.name",
                "process.command_line",
                "user.name",
                "source.ip",
                "destination.ip",
                "message",
            ],
            "query": {"bool": {"must": must, "filter": filters}},
        }
        res = es.es_request("POST", f"/{idx}/_search", body)
        hits_obj = res.get("hits") or {}
        total_raw = hits_obj.get("total")
        total = total_raw.get("value", 0) if isinstance(total_raw, dict) else int(total_raw or 0)
        hits = [_compact_log_hit(h) for h in (hits_obj.get("hits") or []) if isinstance(h, dict)]
        kql_parts: list[str] = []
        if host and host.strip():
            kql_parts.append(_kql_host_predicate(host.strip()))
        if query and query.strip() and query.strip() != "*":
            kql_parts.append(f"({query.strip()})" if kql_parts else query.strip())
        discover_url = _kibana_discover_url(" AND ".join(kql_parts) if kql_parts else "*", minutes=minutes)
        return json.dumps(
            {
                "index_pattern": index_pattern,
                "minutes": minutes,
                "host": host,
                "total": total,
                "returned": len(hits),
                "ui_url": discover_url,
                "hits": hits,
            },
            indent=2,
        )

    @mcp.tool()
    def elastic_host_activity(host: str, minutes: int = 60) -> str:
        """Summarize recent Elasticsearch telemetry activity for a host using top aggregations."""
        host_clean = (host or "").strip()
        if not host_clean:
            return json.dumps({"error": "host is required"})
        minutes = max(1, min(int(minutes), 43200))
        body = {
            "size": 0,
            "query": {
                "bool": {
                    "filter": [
                        {"range": {"@timestamp": {"gte": f"now-{minutes}m", "lte": "now"}}},
                        _host_filter_clause(host_clean),
                    ]
                }
            },
            "aggs": {
                "datasets": {"terms": {"field": "event.dataset", "size": 10}},
                "processes": {"terms": {"field": "process.name", "size": 10}},
                "actions": {"terms": {"field": "event.action", "size": 10}},
                "users": {"terms": {"field": "user.name", "size": 10}},
                "destination_ips": {"terms": {"field": "destination.ip", "size": 10}},
            },
        }
        res = es.es_request("POST", "/logs-*/_search", body)
        total_raw = (res.get("hits") or {}).get("total")
        total = total_raw.get("value", 0) if isinstance(total_raw, dict) else int(total_raw or 0)
        aggs = res.get("aggregations") or {}

        def _buckets(name: str) -> list[dict[str, Any]]:
            return [
                {"key": b.get("key"), "count": b.get("doc_count", 0)}
                for b in (aggs.get(name) or {}).get("buckets", [])
                if isinstance(b, dict)
            ]

        return json.dumps(
            {
                "host": host_clean,
                "minutes": minutes,
                "total_docs": total,
                "ui_url": _kibana_discover_url(_kql_host_predicate(host_clean), minutes=minutes),
                "top_event_datasets": _buckets("datasets"),
                "top_processes": _buckets("processes"),
                "top_event_actions": _buckets("actions"),
                "top_users": _buckets("users"),
                "top_destination_ips": _buckets("destination_ips"),
            },
            indent=2,
        )

    @mcp.tool()
    def elastic_list_indices(pattern: str = "logs-*") -> str:
        """List Elasticsearch indices matching a pattern sorted by document count descending."""
        pat = urllib.parse.quote((pattern or "logs-*").strip(), safe="*-,._")
        rows = es.es_request("GET", f"/_cat/indices/{pat}?format=json&s=docs.count:desc")
        if not isinstance(rows, list):
            return json.dumps({"error": "Unexpected _cat/indices response", "raw": str(rows)[:300]})
        indices = [
            {
                "index": r.get("index"),
                "health": r.get("health"),
                "status": r.get("status"),
                "docs_count": int(r["docs.count"]) if str(r.get("docs.count", "")).isdigit() else 0,
                "store_size": r.get("store.size"),
            }
            for r in rows[:100]
            if isinstance(r, dict)
        ]
        return json.dumps({"pattern": pattern, "count": len(indices), "indices": indices}, indent=2)

    @mcp.tool()
    def kibana_list_alerts(
        status: str = "open",
        host: str | None = None,
        limit: int = 25,
    ) -> str:
        """List Elastic Security alerts from .alerts-security.alerts-* filtered by status and host."""
        limit = max(1, min(int(limit), 100))
        filters: list[dict[str, Any]] = []
        st = (status or "").strip().lower()
        if st and st != "all":
            filters.append({"term": {"kibana.alert.workflow_status": st}})
        if host and host.strip():
            filters.append(_host_filter_clause(host.strip()))

        body: dict[str, Any] = {
            "size": limit,
            "sort": [{"@timestamp": {"order": "desc"}}],
            "query": {"bool": {"filter": filters}} if filters else {"match_all": {}},
        }
        res = es.es_request("POST", "/.alerts-security.alerts-*/_search", body)
        hits_obj = res.get("hits") or {}
        total_raw = hits_obj.get("total")
        total = total_raw.get("value", 0) if isinstance(total_raw, dict) else int(total_raw or 0)

        alerts: list[dict[str, Any]] = []
        for h in hits_obj.get("hits") or []:
            if not isinstance(h, dict):
                continue
            src = h.get("_source") or {}
            aid = str(_dig(src, "kibana.alert.uuid") or h.get("_id") or "")
            idx_name = str(h.get("_index") or ".internal.alerts-security.alerts-default-000001")
            alert_url = _encode_parens(
                f"{DEFAULT_KIBANA_PUBLIC_URL}/app/security/alerts"
                f"?flyout=(preview:!(),right:(id:document-details-right,"
                f"params:(id:'{aid}',indexName:{idx_name},scopeId:alerts-page)))"
            )
            alerts.append(
                {
                    "alert_id": aid,
                    "rule_name": _dig(src, "kibana.alert.rule.name") or "",
                    "severity": _dig(src, "kibana.alert.severity") or "",
                    "status": _dig(src, "kibana.alert.workflow_status") or "",
                    "host": _dig(src, "host.name") or "",
                    "source_ip": _dig(src, "source.ip") or "",
                    "user": _dig(src, "user.name") or "",
                    "mitre": _extract_mitre(src),
                    "@timestamp": _dig(src, "@timestamp") or "",
                    "ui_url": alert_url,
                }
            )
        return json.dumps(
            {
                "status_filter": status,
                "host": host,
                "total": total,
                "returned": len(alerts),
                "ui_url": f"{DEFAULT_KIBANA_PUBLIC_URL}/app/security/alerts",
                "alerts": alerts,
            },
            indent=2,
        )

    @mcp.tool()
    def kibana_update_alert_status(alert_id: str, status: str) -> str:
        """Update a Kibana Security alert's workflow status (open, acknowledged, closed)."""
        aid = (alert_id or "").strip()
        st = (status or "").strip().lower()
        if not aid:
            return json.dumps({"error": "alert_id is required"})
        if st not in VALID_KIBANA_ALERT_STATUSES:
            return json.dumps(
                {"error": f"Invalid status '{st}'. Valid statuses: {sorted(VALID_KIBANA_ALERT_STATUSES)}"}
            )
        res = es.kibana_request(
            "POST",
            "/api/detection_engine/signals/status",
            {"ids": [aid], "status": st},
        )
        return json.dumps({"ok": True, "alert_id": aid, "status": st, "response": res}, indent=2)

    @mcp.tool()
    def kibana_list_rules(
        enabled_only: bool = True,
        search: str | None = None,
        limit: int = 50,
    ) -> str:
        """List Kibana Security detection rules with optional enabled-only and name search filters."""
        limit = max(1, min(int(limit), 100))
        params: dict[str, str] = {"per_page": str(limit), "page": "1"}
        if enabled_only:
            params["filter"] = "alert.attributes.enabled:true"
        if search and search.strip():
            params["search"] = search.strip()
        qs = urllib.parse.urlencode(params)
        res = es.kibana_request("GET", f"/api/detection_engine/rules/_find?{qs}")
        data = res.get("data") if isinstance(res, dict) else []
        rules = [
            {
                "id": r.get("id"),
                "rule_id": r.get("rule_id"),
                "name": r.get("name"),
                "enabled": r.get("enabled"),
                "severity": r.get("severity"),
                "risk_score": r.get("risk_score"),
                "type": r.get("type"),
                "tags": (r.get("tags") or [])[:8],
            }
            for r in (data or [])
            if isinstance(r, dict)
        ]
        return json.dumps(
            {
                "total": res.get("total", len(rules)) if isinstance(res, dict) else len(rules),
                "returned": len(rules),
                "rules": rules,
            },
            indent=2,
        )

    @mcp.tool()
    def kibana_get_rule(rule_id: str) -> str:
        """Get full details for a Kibana detection rule by its rule_id."""
        rid = (rule_id or "").strip()
        if not rid:
            return json.dumps({"error": "rule_id is required"})
        qs = urllib.parse.urlencode({"rule_id": rid})
        res = es.kibana_request("GET", f"/api/detection_engine/rules?{qs}")
        if not isinstance(res, dict):
            return json.dumps({"error": f"Unexpected rule response for '{rid}'"})
        return json.dumps(
            {
                "id": res.get("id"),
                "rule_id": res.get("rule_id"),
                "name": res.get("name"),
                "description": _truncate(res.get("description"), 600),
                "enabled": res.get("enabled"),
                "severity": res.get("severity"),
                "risk_score": res.get("risk_score"),
                "type": res.get("type"),
                "index": res.get("index"),
                "query": _truncate(res.get("query"), 1200),
                "language": res.get("language"),
                "interval": res.get("interval"),
                "tags": res.get("tags") or [],
                "ui_url": f"{DEFAULT_KIBANA_PUBLIC_URL}/app/security/rules/id/{urllib.parse.quote(str(res.get('rule_id') or rid), safe='')}",
            },
            indent=2,
        )

    @mcp.tool()
    def kibana_list_fleet_agents() -> str:
        """List enrolled Elastic Fleet agents and their online/health status."""
        res = es.kibana_request("GET", "/api/fleet/agents?perPage=100")
        raw_agents = res.get("list") if isinstance(res, dict) else []
        agents = []
        for a in raw_agents or []:
            if not isinstance(a, dict):
                continue
            lm = a.get("local_metadata") or {}
            host_meta = lm.get("host") if isinstance(lm, dict) else {}
            os_meta = lm.get("os") if isinstance(lm, dict) else {}
            agents.append(
                {
                    "id": a.get("id"),
                    "hostname": (host_meta or {}).get("hostname") or a.get("hostname") or "",
                    "status": a.get("status"),
                    "active": a.get("active"),
                    "policy_id": a.get("policy_id"),
                    "last_checkin": a.get("last_checkin"),
                    "os": (os_meta or {}).get("full") or (os_meta or {}).get("name") or "",
                    "ips": ((host_meta or {}).get("ip") or [])[:4],
                }
            )
        return json.dumps({"count": len(agents), "agents": agents}, indent=2)

    return mcp


# ---------------------------------------------------------------------------
# 2. Arkime Full PCAP Client + MCP (4 tools)
# ---------------------------------------------------------------------------


class ArkimeClient:
    """Thin stdlib client for Arkime Viewer REST API."""

    def __init__(
        self,
        base_url: str | None = None,
        remote_user: str | None = None,
        timeout: int = 20,
    ) -> None:
        self.base_url = (base_url or os.environ.get("ARKIME_URL") or "http://192.168.178.130:8005").rstrip("/")
        self.remote_user = remote_user or os.environ.get("ARKIME_USER") or "philipp"
        self.timeout = timeout

    def request(self, path: str, params: dict[str, Any] | None = None) -> Any:
        url = f"{self.base_url}/{path.lstrip('/')}"
        if params:
            clean = {k: str(v) for k, v in params.items() if v is not None and str(v) != ""}
            if clean:
                url = f"{url}?{urllib.parse.urlencode(clean)}"
        headers = {"Remote-User": self.remote_user, "Accept": "application/json, text/plain"}
        return _http_request(url, method="GET", headers=headers, timeout=self.timeout, service="Arkime")


def _summarize_arkime_session(s: dict[str, Any]) -> dict[str, Any]:
    src = s.get("source") or {}
    dst = s.get("destination") or {}
    http_obj = s.get("http") or {}
    dns_obj = s.get("dns") or {}
    tls_obj = s.get("tls") or {}
    return {
        "id": s.get("id") or s.get("rootId") or "",
        "node": s.get("node") or "",
        "firstPacket": s.get("firstPacket"),
        "source": {"ip": src.get("ip", ""), "port": src.get("port")},
        "destination": {"ip": dst.get("ip", ""), "port": dst.get("port")},
        "protocol": s.get("protocol") or [],
        "totBytes": _dig(s, "network.bytes") or s.get("totBytes") or s.get("totDataBytes") or 0,
        "http.uri": (http_obj.get("uri") or [])[:5] if isinstance(http_obj, dict) else [],
        "dns.host": (dns_obj.get("host") or [])[:5] if isinstance(dns_obj, dict) else [],
        "tls.sni": (tls_obj.get("srcSni") or tls_obj.get("sni") or [])[:5] if isinstance(tls_obj, dict) else [],
    }


def build_arkime_mcp(client: ArkimeClient | None = None) -> MCPServer:
    """Build the Arkime Full PCAP MCPServer (4 tools)."""
    ark = client or ArkimeClient()
    mcp = MCPServer(
        "arkime-mcp",
        instructions="Tools for searching Arkime full-packet-capture (PCAP) sessions, unique field values, and host network connections.",
    )

    @mcp.tool()
    def arkime_search_sessions(
        expression: str = "",
        hours: int = 24,
        length: int = 25,
    ) -> str:
        """Search Arkime PCAP sessions using Arkime expression syntax."""
        length = max(1, min(int(length), 100))
        hours = int(hours)
        params: dict[str, Any] = {"date": hours, "length": length}
        if expression and expression.strip():
            params["expression"] = expression.strip()
        res = ark.request("/api/sessions", params=params)
        raw_sessions = res.get("data") if isinstance(res, dict) else []
        sessions = [_summarize_arkime_session(s) for s in (raw_sessions or []) if isinstance(s, dict)]
        ark_qs: dict[str, Any] = {"date": hours}
        if expression and expression.strip():
            ark_qs = {"expression": expression.strip(), "date": hours}
        return json.dumps(
            {
                "expression": expression,
                "hours": hours,
                "recordsTotal": res.get("recordsTotal", len(sessions)) if isinstance(res, dict) else len(sessions),
                "recordsFiltered": res.get("recordsFiltered", len(sessions)) if isinstance(res, dict) else len(sessions),
                "returned": len(sessions),
                "ui_url": f"{DEFAULT_ARKIME_PUBLIC_URL}/sessions?{urllib.parse.urlencode(ark_qs)}",
                "sessions": sessions,
            },
            indent=2,
        )

    @mcp.tool()
    def arkime_unique_values(
        field: str,
        expression: str = "",
        hours: int = 24,
        counts: bool = True,
    ) -> str:
        """Get unique values (and optional counts) for an Arkime field such as protocols, dns.host, or ip.dst."""
        fld = (field or "").strip()
        if not fld:
            return json.dumps({"error": "field is required"})
        params: dict[str, Any] = {"exp": fld, "date": int(hours), "counts": "1" if counts else "0"}
        if expression and expression.strip():
            params["expression"] = expression.strip()
        res = ark.request("/api/unique", params=params)
        items: list[dict[str, Any]] = []
        if isinstance(res, dict) and "_raw_text" in res:
            for line in str(res["_raw_text"]).splitlines():
                line = line.strip()
                if not line:
                    continue
                if counts and "," in line:
                    val, cnt = line.rsplit(",", 1)
                    cnt_s = cnt.strip()
                    items.append({"value": val.strip(), "count": int(cnt_s) if cnt_s.isdigit() else cnt_s})
                else:
                    items.append({"value": line})
                if len(items) >= 100:
                    break
        elif isinstance(res, list):
            items = [{"value": x} for x in res[:100]]
        else:
            return json.dumps({"field": fld, "raw": res}, indent=2)
        return json.dumps({"field": fld, "expression": expression, "hours": hours, "count": len(items), "values": items}, indent=2)

    @mcp.tool()
    def arkime_host_connections(ip: str, hours: int = 24, length: int = 30) -> str:
        """List network connection graph nodes and links for a specific IP address in Arkime."""
        ip_clean = (ip or "").strip()
        if not ip_clean:
            return json.dumps({"error": "ip is required"})
        length = max(1, min(int(length), 100))
        res = ark.request(
            "/api/connections",
            params={"expression": f"ip=={ip_clean}", "date": int(hours), "length": length},
        )
        if not isinstance(res, dict):
            return json.dumps({"error": "Unexpected Arkime /api/connections response"})
        nodes = [
            {
                "id": n.get("id"),
                "sessions": n.get("sessions"),
                "bytes": n.get("network.bytes") or n.get("totDataBytes") or 0,
                "packets": n.get("network.packets") or 0,
            }
            for n in (res.get("nodes") or [])[:50]
            if isinstance(n, dict)
        ]
        links = [
            {
                "source": lk.get("source"),
                "target": lk.get("target"),
                "value": lk.get("value"),
                "bytes": lk.get("network.bytes") or lk.get("totDataBytes") or 0,
            }
            for lk in (res.get("links") or [])[:80]
            if isinstance(lk, dict)
        ]
        return json.dumps(
            {
                "ip": ip_clean,
                "hours": hours,
                "node_count": len(nodes),
                "link_count": len(links),
                "ui_url": f"{DEFAULT_ARKIME_PUBLIC_URL}/sessions?{urllib.parse.urlencode({'expression': f'ip=={ip_clean}', 'date': int(hours)})}",
                "nodes": nodes,
                "links": links,
            },
            indent=2,
        )

    @mcp.tool()
    def arkime_get_session(node: str, session_id: str) -> str:
        """Fetch full session metadata and packet preview for a specific Arkime session ID."""
        sid = (session_id or "").strip()
        nd = (node or "").strip()
        if not sid:
            return json.dumps({"error": "session_id is required"})
        meta_res = ark.request("/api/sessions", params={"expression": f"id=={sid}", "date": -1, "length": 1})
        raw_sessions = meta_res.get("data") if isinstance(meta_res, dict) else []
        session_info = _summarize_arkime_session(raw_sessions[0]) if raw_sessions else None
        effective_node = nd or (session_info.get("node") if session_info else "")

        packet_preview = ""
        if effective_node:
            try:
                enc_node = urllib.parse.quote(effective_node, safe="")
                enc_sid = urllib.parse.quote(sid, safe="")
                pkt_res = ark.request(f"/api/session/{enc_node}/{enc_sid}/packets", params={"packets": 50})
                if isinstance(pkt_res, dict) and "_raw_text" in pkt_res:
                    # Strip HTML tags lightly for compact LLM preview
                    text = re.sub(r"<[^>]+>", " ", str(pkt_res["_raw_text"]))
                    packet_preview = _truncate(re.sub(r"\s+", " ", text).strip(), 1500)
                else:
                    packet_preview = _truncate(json.dumps(pkt_res), 1500)
            except RuntimeError as exc:
                packet_preview = f"Packet fetch unavailable: {exc}"

        return json.dumps(
            {
                "node": effective_node,
                "session_id": sid,
                "ui_url": f"{DEFAULT_ARKIME_PUBLIC_URL}/sessions?{urllib.parse.urlencode({'expression': f'id=={sid}'})}",
                "session": session_info,
                "packet_preview": packet_preview,
            },
            indent=2,
        )

    return mcp


# ---------------------------------------------------------------------------
# 3. BloodHound CE Client + MCP (5 tools)
# ---------------------------------------------------------------------------


class BloodHoundClient:
    """Thin stdlib client for BloodHound CE REST/Cypher API with JWT caching & auto-refresh."""

    def __init__(
        self,
        base_url: str | None = None,
        username: str | None = None,
        password: str | None = None,
        timeout: int = 20,
    ) -> None:
        self.base_url = (base_url or os.environ.get("BLOODHOUND_URL") or "http://127.0.0.1:8460").rstrip("/")
        self.username = username or os.environ.get("BH_ADMIN_EMAIL") or ""
        self.password = password if password is not None else os.environ.get("BH_ADMIN_PASSWORD", "")
        self.timeout = timeout
        self._lock = threading.Lock()
        self._token: str | None = None

    def _login(self) -> str:
        payload = json.dumps(
            {"login_method": "secret", "username": self.username, "secret": self.password}
        ).encode("utf-8")
        res = _http_request(
            f"{self.base_url}/api/v2/login",
            method="POST",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            body=payload,
            timeout=self.timeout,
            service="BloodHound",
        )
        token = (res.get("data") or {}).get("session_token") if isinstance(res, dict) else None
        if not token:
            raise RuntimeError("BloodHound login succeeded without returning data.session_token")
        self._token = str(token)
        return self._token

    def _get_token(self, force_refresh: bool = False) -> str:
        with self._lock:
            if force_refresh or not self._token:
                return self._login()
            return self._token

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        url = f"{self.base_url}/{path.lstrip('/')}"
        data = json.dumps(body).encode("utf-8") if body is not None else None

        for attempt in range(2):
            token = self._get_token(force_refresh=(attempt == 1))
            headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
            if data is not None:
                headers["Content-Type"] = "application/json"
            req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    raw = resp.read().decode("utf-8", errors="replace").strip()
                    return json.loads(raw) if raw else {"ok": True}
            except urllib.error.HTTPError as exc:
                if exc.code == 401 and attempt == 0:
                    continue
                err_body = exc.read().decode("utf-8", errors="replace")[:600]
                raise RuntimeError(f"BloodHound {method.upper()} {path} failed ({exc.code}): {err_body}") from exc
            except urllib.error.URLError as exc:
                raise RuntimeError(f"BloodHound {method.upper()} {path} unreachable: {exc.reason}") from exc
        raise RuntimeError(f"BloodHound {method.upper()} {path} failed after token refresh")


def _summarize_bh_graph(res: dict[str, Any]) -> dict[str, Any]:
    data = res.get("data") if isinstance(res, dict) else {}
    if not isinstance(data, dict):
        return {"nodes": [], "edges": []}
    raw_nodes = data.get("nodes") or {}
    raw_edges = data.get("edges") or []
    nodes = [
        {
            "id": nid,
            "label": n.get("label") or "",
            "kind": n.get("kind") or "",
            "objectId": n.get("objectId") or "",
            "isTierZero": bool(n.get("isTierZero")),
        }
        for nid, n in (raw_nodes.items() if isinstance(raw_nodes, dict) else [])
        if isinstance(n, dict)
    ][:60]
    edges = [
        {
            "source": e.get("source"),
            "target": e.get("target"),
            "kind": e.get("kind") or e.get("label") or "",
        }
        for e in (raw_edges if isinstance(raw_edges, list) else [])
        if isinstance(e, dict)
    ][:100]
    return {"node_count": len(nodes), "edge_count": len(edges), "nodes": nodes, "edges": edges}


def build_bloodhound_mcp(client: BloodHoundClient | None = None) -> MCPServer:
    """Build the BloodHound CE MCPServer (5 tools)."""
    bh = client or BloodHoundClient()
    mcp = MCPServer(
        "bloodhound-mcp",
        instructions="Tools for querying BloodHound CE Active Directory domains, principals, Tier-0 attack paths, and read-only Cypher.",
    )

    @mcp.tool()
    def bh_list_domains() -> str:
        """List Active Directory domains known to BloodHound CE."""
        res = bh.request("GET", "/api/v2/available-domains")
        domains = res.get("data") if isinstance(res, dict) else []
        return json.dumps({"count": len(domains or []), "domains": domains or []}, indent=2)

    @mcp.tool()
    def bh_search_nodes(
        query: str,
        kind: str | None = None,
        limit: int = 25,
    ) -> str:
        """Search BloodHound CE graph nodes by name/objectid with optional node kind filter."""
        q = (query or "").strip()
        if not q:
            return json.dumps({"error": "query is required"})
        limit = max(1, min(int(limit), 100))
        params: dict[str, str] = {"q": q, "limit": str(limit)}
        if kind and kind.strip():
            params["type"] = kind.strip()
        res = bh.request("GET", f"/api/v2/search?{urllib.parse.urlencode(params)}")
        nodes = res.get("data") if isinstance(res, dict) else []
        bh_url = f"{DEFAULT_BLOODHOUND_PUBLIC_URL}/ui/explore?{urllib.parse.urlencode({'searchType': 'node', 'primarySearch': q})}"
        return json.dumps(
            {"query": q, "kind": kind, "count": len(nodes or []), "ui_url": bh_url, "nodes": (nodes or [])[:limit]},
            indent=2,
        )

    @mcp.tool()
    def bh_get_node(object_id: str, kind: str = "Base") -> str:
        """Fetch details and relationship counts for a BloodHound node by object_id and kind (Base/User/Computer/Group/Domain)."""
        oid = (object_id or "").strip()
        if not oid:
            return json.dumps({"error": "object_id is required"})
        ep = _BH_KIND_ENDPOINTS.get((kind or "Base").strip().lower(), "base")
        enc_oid = urllib.parse.quote(oid, safe="")
        res = bh.request("GET", f"/api/v2/{ep}/{enc_oid}")
        bh_url = f"{DEFAULT_BLOODHOUND_PUBLIC_URL}/ui/explore?{urllib.parse.urlencode({'searchType': 'node', 'primarySearch': oid})}"
        return json.dumps(
            {"object_id": oid, "kind": kind, "endpoint": f"/api/v2/{ep}/{oid}", "ui_url": bh_url, "data": res.get("data", res)},
            indent=2,
        )

    @mcp.tool()
    def bh_shortest_path_to_tier0(start_node_name: str) -> str:
        """Find shortest attack paths (up to 8 hops) from a named principal to any Tier-0 node."""
        raw_name = (start_node_name or "").strip()
        if not raw_name:
            return json.dumps({"error": "start_node_name is required"})
        # BloodHound CE /api/v2/graphs/cypher does not support user-specified $params; escape safely.
        safe_name = raw_name.replace("\\", "\\\\").replace("'", "\\'").replace("\n", " ").replace("\r", " ")
        cypher = (
            f"MATCH (n) WHERE toUpper(n.name) CONTAINS toUpper('{safe_name}') "
            "MATCH (t:Tag_Tier_Zero) WHERE n <> t "
            "MATCH p=shortestPath((n)-[*1..8]->(t)) "
            "RETURN p LIMIT 10"
        )
        bh_url = f"{DEFAULT_BLOODHOUND_PUBLIC_URL}/ui/explore?{urllib.parse.urlencode({'searchType': 'cypher', 'cypherSearch': cypher})}"
        try:
            res = bh.request("POST", "/api/v2/graphs/cypher", {"query": cypher, "include_properties": True})
            summary = _summarize_bh_graph(res)
            paths_found = summary.get("edge_count", 0)
        except RuntimeError as exc:
            msg = str(exc)
            if "failed (404)" in msg or "HTTP 404" in msg or '"http_status":404' in msg:
                summary = {"node_count": 0, "edge_count": 0, "nodes": [], "edges": []}
                paths_found = 0
            else:
                raise
        return json.dumps(
            {"ok": True, "start_node_name": raw_name, "cypher": cypher, "paths_found": paths_found, "ui_url": bh_url, **summary},
            indent=2,
        )

    @mcp.tool()
    def bh_cypher_readonly(query: str) -> str:
        """Execute a strictly read-only Cypher query against BloodHound CE (rejects CREATE/MERGE/DELETE/SET/DROP/CALL dbms/LOAD CSV)."""
        err = validate_readonly_cypher(query)
        if err:
            return json.dumps({"ok": False, "blocked": True, "guardrail": "bloodhound_readonly_cypher", "error": err}, indent=2)
        q_clean = query.strip()
        bh_url = f"{DEFAULT_BLOODHOUND_PUBLIC_URL}/ui/explore?{urllib.parse.urlencode({'searchType': 'cypher', 'cypherSearch': q_clean})}"
        try:
            res = bh.request("POST", "/api/v2/graphs/cypher", {"query": q_clean, "include_properties": True})
            summary = _summarize_bh_graph(res)
        except RuntimeError as exc:
            msg = str(exc)
            if "failed (404)" in msg or "HTTP 404" in msg or '"http_status":404' in msg:
                summary = {"node_count": 0, "edge_count": 0, "nodes": [], "edges": []}
            else:
                raise
        return json.dumps({"ok": True, "ui_url": bh_url, **summary}, indent=2)

    return mcp


# ---------------------------------------------------------------------------
# 4. OpenCTI GraphQL Client + MCP (5 tools)
# ---------------------------------------------------------------------------


class OpenCTIClient:
    """Thin stdlib GraphQL client for OpenCTI."""

    def __init__(
        self,
        graphql_url: str | None = None,
        token: str | None = None,
        timeout: int = 20,
    ) -> None:
        self.graphql_url = (graphql_url or os.environ.get("OPENCTI_URL") or "http://127.0.0.1:8463/graphql").rstrip("/")
        self.token = token if token is not None else os.environ.get("OPENCTI_ADMIN_TOKEN", "")
        self.timeout = timeout

    def graphql(self, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"query": query}
        if variables:
            payload["variables"] = variables
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
        }
        res = _http_request(
            self.graphql_url,
            method="POST",
            headers=headers,
            body=json.dumps(payload).encode("utf-8"),
            timeout=self.timeout,
            service="OpenCTI",
        )
        if not isinstance(res, dict):
            raise TypeError(f"Unexpected OpenCTI response: {type(res).__name__}")
        if res.get("errors"):
            raise RuntimeError(f"OpenCTI GraphQL error: {res['errors']}")
        return res.get("data") or {}


def build_opencti_mcp(client: OpenCTIClient | None = None) -> MCPServer:
    """Build the OpenCTI Threat Intelligence MCPServer (5 tools)."""
    octi = client or OpenCTIClient()
    mcp = MCPServer(
        "opencti-mcp",
        instructions="Tools for querying OpenCTI platform status, STIX cyber observables, indicators, reports, and creating new observables.",
    )

    @mcp.tool()
    def opencti_status() -> str:
        """Return OpenCTI version and global counts of observables, indicators, and reports."""
        data = octi.graphql(
            "{ about { version } "
            "stixCyberObservables { pageInfo { globalCount } } "
            "indicators { pageInfo { globalCount } } "
            "reports { pageInfo { globalCount } } }"
        )
        return json.dumps(
            {
                "version": (data.get("about") or {}).get("version"),
                "observables_count": ((data.get("stixCyberObservables") or {}).get("pageInfo") or {}).get("globalCount", 0),
                "indicators_count": ((data.get("indicators") or {}).get("pageInfo") or {}).get("globalCount", 0),
                "reports_count": ((data.get("reports") or {}).get("pageInfo") or {}).get("globalCount", 0),
            },
            indent=2,
        )

    @mcp.tool()
    def opencti_search_observables(search: str, limit: int = 20) -> str:
        """Search OpenCTI STIX cyber observables (IPs, domains, hashes, URLs)."""
        limit = max(1, min(int(limit), 100))
        q = """
        query SearchObservables($search: String, $first: Int) {
          stixCyberObservables(search: $search, first: $first) {
            edges {
              node {
                id
                entity_type
                observable_value
                x_opencti_score
                x_opencti_description
                created_at
              }
            }
          }
        }
        """
        s_clean = (search or "").strip()
        data = octi.graphql(q, {"search": s_clean, "first": limit})
        edges = (data.get("stixCyberObservables") or {}).get("edges") or []
        items = []
        for e in edges:
            node = e.get("node") if isinstance(e, dict) else None
            if isinstance(node, dict):
                item = dict(node)
                if item.get("id"):
                    item["ui_url"] = f"{DEFAULT_OPENCTI_PUBLIC_URL}/dashboard/observations/observables/{item['id']}"
                items.append(item)
        search_url = (
            f"{DEFAULT_OPENCTI_PUBLIC_URL}/dashboard/search/knowledge/{urllib.parse.quote(s_clean, safe='')}"
            if s_clean
            else f"{DEFAULT_OPENCTI_PUBLIC_URL}/dashboard/observations/observables"
        )
        return json.dumps({"search": search, "count": len(items), "ui_url": search_url, "observables": items}, indent=2)

    @mcp.tool()
    def opencti_search_indicators(search: str, limit: int = 20) -> str:
        """Search OpenCTI threat indicators (STIX patterns, scores, validity)."""
        limit = max(1, min(int(limit), 100))
        q = """
        query SearchIndicators($search: String, $first: Int) {
          indicators(search: $search, first: $first) {
            edges {
              node {
                id
                name
                pattern
                pattern_type
                x_opencti_score
                valid_from
                created_at
              }
            }
          }
        }
        """
        s_clean = (search or "").strip()
        data = octi.graphql(q, {"search": s_clean, "first": limit})
        edges = (data.get("indicators") or {}).get("edges") or []
        items = []
        for e in edges:
            node = e.get("node") if isinstance(e, dict) else None
            if isinstance(node, dict):
                item = dict(node)
                if item.get("id"):
                    item["ui_url"] = f"{DEFAULT_OPENCTI_PUBLIC_URL}/dashboard/observations/indicators/{item['id']}"
                items.append(item)
        search_url = (
            f"{DEFAULT_OPENCTI_PUBLIC_URL}/dashboard/search/knowledge/{urllib.parse.quote(s_clean, safe='')}"
            if s_clean
            else f"{DEFAULT_OPENCTI_PUBLIC_URL}/dashboard/observations/indicators"
        )
        return json.dumps({"search": search, "count": len(items), "ui_url": search_url, "indicators": items}, indent=2)

    @mcp.tool()
    def opencti_search_reports(search: str = "", limit: int = 15) -> str:
        """Search OpenCTI threat intelligence reports."""
        limit = max(1, min(int(limit), 50))
        q = """
        query SearchReports($search: String, $first: Int) {
          reports(search: $search, first: $first) {
            edges {
              node {
                id
                name
                description
                published
                report_types
                confidence
                created_at
              }
            }
          }
        }
        """
        s_clean = (search or "").strip()
        variables: dict[str, Any] = {"first": limit}
        if s_clean:
            variables["search"] = s_clean
        data = octi.graphql(q, variables)
        edges = (data.get("reports") or {}).get("edges") or []
        items = []
        for e in edges:
            node = e.get("node") if isinstance(e, dict) else None
            if isinstance(node, dict):
                item = dict(node)
                item["description"] = _truncate(item.get("description"), 400)
                if item.get("id"):
                    item["ui_url"] = f"{DEFAULT_OPENCTI_PUBLIC_URL}/dashboard/analyses/reports/{item['id']}"
                items.append(item)
        search_url = (
            f"{DEFAULT_OPENCTI_PUBLIC_URL}/dashboard/search/knowledge/{urllib.parse.quote(s_clean, safe='')}"
            if s_clean
            else f"{DEFAULT_OPENCTI_PUBLIC_URL}/dashboard/analyses/reports"
        )
        return json.dumps({"search": search, "count": len(items), "ui_url": search_url, "reports": items}, indent=2)

    @mcp.tool()
    def opencti_search_attack_patterns(search: str, limit: int = 15) -> str:
        """Search OpenCTI MITRE ATT&CK attack patterns by technique ID (e.g. T1021.006) or name."""
        limit = max(1, min(int(limit), 50))
        s_clean = (search or "").strip()
        q = """
        query SearchAttackPatterns($search: String, $first: Int) {
          attackPatterns(search: $search, first: $first) {
            edges {
              node {
                id
                name
                x_mitre_id
                description
              }
            }
          }
        }
        """
        variables: dict[str, Any] = {"first": limit}
        if s_clean:
            variables["search"] = s_clean
        data = octi.graphql(q, variables)
        edges = (data.get("attackPatterns") or {}).get("edges") or []
        items = []
        for e in edges:
            node = e.get("node") if isinstance(e, dict) else None
            if isinstance(node, dict):
                item = dict(node)
                item["description"] = _truncate(item.get("description"), 300)
                if item.get("id"):
                    item["ui_url"] = f"{DEFAULT_OPENCTI_PUBLIC_URL}/dashboard/techniques/attack_patterns/{item['id']}"
                items.append(item)
        search_url = (
            f"{DEFAULT_OPENCTI_PUBLIC_URL}/dashboard/search/knowledge/{urllib.parse.quote(s_clean, safe='')}"
            if s_clean
            else f"{DEFAULT_OPENCTI_PUBLIC_URL}/dashboard/techniques/attack_patterns"
        )
        return json.dumps({"search": search, "count": len(items), "ui_url": search_url, "attack_patterns": items}, indent=2)

    @mcp.tool()
    def opencti_create_observable(
        observable_type: str,
        value: str,
        description: str = "",
    ) -> str:
        """Create a STIX cyber observable in OpenCTI (IPv4-Addr, Domain-Name, Url, or StixFile SHA-256)."""
        otype_raw = (observable_type or "").strip()
        val = (value or "").strip()
        if not otype_raw or not val:
            return json.dumps({"error": "observable_type and value are required"})

        norm = otype_raw.lower().replace("_", "-")
        if norm in ("ipv4-addr", "ipv4", "ip"):
            mutation = """
            mutation CreateIPv4($desc: String, $ipv4: IPv4AddrAddInput) {
              stixCyberObservableAdd(type: "IPv4-Addr", x_opencti_description: $desc, IPv4Addr: $ipv4) {
                id entity_type observable_value x_opencti_description
              }
            }
            """
            variables = {"desc": description, "ipv4": {"value": val}}
        elif norm in ("domain-name", "domain"):
            mutation = """
            mutation CreateDomain($desc: String, $domain: DomainNameAddInput) {
              stixCyberObservableAdd(type: "Domain-Name", x_opencti_description: $desc, DomainName: $domain) {
                id entity_type observable_value x_opencti_description
              }
            }
            """
            variables = {"desc": description, "domain": {"value": val}}
        elif norm in ("url",):
            mutation = """
            mutation CreateUrl($desc: String, $url: UrlAddInput) {
              stixCyberObservableAdd(type: "Url", x_opencti_description: $desc, Url: $url) {
                id entity_type observable_value x_opencti_description
              }
            }
            """
            variables = {"desc": description, "url": {"value": val}}
        elif norm in ("stixfile", "file", "sha256", "sha-256"):
            mutation = """
            mutation CreateFile($desc: String, $file: StixFileAddInput) {
              stixCyberObservableAdd(type: "StixFile", x_opencti_description: $desc, StixFile: $file) {
                id entity_type observable_value x_opencti_description
              }
            }
            """
            variables = {"desc": description, "file": {"hashes": [{"algorithm": "SHA-256", "hash": val}]}}
        else:
            return json.dumps(
                {
                    "error": (
                        f"Unsupported observable_type '{otype_raw}'. "
                        "Supported: IPv4-Addr, Domain-Name, Url, StixFile."
                    )
                }
            )

        data = octi.graphql(mutation, variables)
        created = data.get("stixCyberObservableAdd")
        obs_url = (
            f"{DEFAULT_OPENCTI_PUBLIC_URL}/dashboard/observations/observables/{created['id']}"
            if isinstance(created, dict) and created.get("id")
            else f"{DEFAULT_OPENCTI_PUBLIC_URL}/dashboard/observations/observables"
        )
        return json.dumps({"ok": True, "ui_url": obs_url, "observable": created}, indent=2)

    return mcp


# ---------------------------------------------------------------------------
# 5. CAPEv2 Malware Sandbox Client + MCP (5 tools)
# ---------------------------------------------------------------------------


class CapeClient:
    """Thin stdlib client for CAPEv2 REST APIv2."""

    def __init__(self, base_url: str | None = None, timeout: int = 25) -> None:
        self.base_url = (base_url or os.environ.get("CAPE_URL") or "http://192.168.178.130:8000").rstrip("/")
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        form_fields: dict[str, str] | None = None,
    ) -> Any:
        url = f"{self.base_url}/{path.lstrip('/')}"
        headers: dict[str, str] = {"Accept": "application/json"}
        body: bytes | None = None
        if form_fields is not None:
            body, content_type = _build_multipart_form(form_fields)
            headers["Content-Type"] = content_type
        return _http_request(url, method=method, headers=headers, body=body, timeout=self.timeout, service="CAPEv2")


def _summarize_cape_report(report: dict[str, Any], task_id: int) -> dict[str, Any]:
    """Compact CAPEv2 JSON report so it never overflows LLM context."""
    info = report.get("info") or {}
    sigs = [
        {
            "name": s.get("name"),
            "severity": s.get("severity"),
            "description": _truncate(s.get("description"), 200),
            "ttp": s.get("ttp") or [],
        }
        for s in (report.get("signatures") or [])[:20]
        if isinstance(s, dict)
    ]
    net = report.get("network") or {}
    net_summary = {
        "domains": [
            {"domain": d.get("domain"), "ip": d.get("ip")}
            for d in (net.get("domains") or [])[:20]
            if isinstance(d, dict)
        ],
        "hosts": [
            h.get("ip") if isinstance(h, dict) else str(h)
            for h in (net.get("hosts") or [])[:20]
        ],
        "http": [
            {"method": h.get("method"), "uri": _truncate(h.get("uri"), 150), "host": h.get("host")}
            for h in (net.get("http") or [])[:15]
            if isinstance(h, dict)
        ],
        "dns_count": len(net.get("dns") or []),
    }
    dropped = [
        {
            "name": d.get("name"),
            "size": d.get("size"),
            "type": _truncate(d.get("type"), 100),
            "sha256": d.get("sha256"),
        }
        for d in (report.get("dropped") or [])[:15]
        if isinstance(d, dict)
    ]
    target_file = (report.get("target") or {}).get("file") or {}
    yara_matches = [
        {"name": y.get("name"), "meta": y.get("meta")}
        for y in (target_file.get("yara") or report.get("yara") or [])[:20]
        if isinstance(y, dict)
    ]
    return {
        "task_id": task_id,
        "malscore": report.get("malscore", info.get("score")),
        "category": info.get("category"),
        "package": info.get("package"),
        "duration": info.get("duration"),
        "signatures_count": len(report.get("signatures") or []),
        "signatures": sigs,
        "network": net_summary,
        "dropped_count": len(report.get("dropped") or []),
        "dropped": dropped,
        "yara": yara_matches,
    }


def build_cape_mcp(client: CapeClient | None = None) -> MCPServer:
    """Build the CAPEv2 Malware Sandbox MCPServer (5 tools)."""
    cape = client or CapeClient()
    mcp = MCPServer(
        "cape-mcp",
        instructions="Tools for inspecting CAPEv2 malware detonation tasks, summarized sandbox reports, hash searches, and URL submissions.",
    )

    @mcp.tool()
    def cape_list_tasks(limit: int = 20) -> str:
        """List recent CAPEv2 sandbox analysis tasks."""
        limit = max(1, min(int(limit), 100))
        res = cape.request("GET", f"/apiv2/tasks/list/{limit}/")
        tasks = res.get("data") if isinstance(res, dict) else []
        trimmed = [
            {
                "id": t.get("id"),
                "status": t.get("status"),
                "category": t.get("category"),
                "target": _truncate(t.get("target"), 200),
                "package": t.get("package"),
                "added_on": t.get("added_on"),
                "completed_on": t.get("completed_on"),
            }
            for t in (tasks or [])
            if isinstance(t, dict)
        ]
        return json.dumps({"count": len(trimmed), "tasks": trimmed}, indent=2)

    @mcp.tool()
    def cape_get_task(task_id: int) -> str:
        """Get metadata and execution status for a specific CAPEv2 task ID."""
        tid = int(task_id)
        res = cape.request("GET", f"/apiv2/tasks/view/{tid}/")
        return json.dumps({"task_id": tid, "data": res.get("data", res) if isinstance(res, dict) else res}, indent=2)

    @mcp.tool()
    def cape_get_report(task_id: int) -> str:
        """Fetch and summarize a CAPEv2 JSON report (malscore, signatures, network, dropped files, YARA)."""
        tid = int(task_id)
        res = cape.request("GET", f"/apiv2/tasks/get/report/{tid}/json/")
        if not isinstance(res, dict):
            return json.dumps({"error": f"Unexpected CAPEv2 report response for task {tid}"})
        return json.dumps(_summarize_cape_report(res, tid), indent=2)

    @mcp.tool()
    def cape_search_hash(hash_value: str) -> str:
        """Search CAPEv2 historical tasks by MD5 (32), SHA-1 (40), or SHA-256 (64) hex hash."""
        h = (hash_value or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]+", h):
            return json.dumps({"error": "hash_value must be a hexadecimal MD5, SHA-1, or SHA-256 digest"})
        algo_by_len = {32: "md5", 40: "sha1", 64: "sha256"}
        algo = algo_by_len.get(len(h))
        if not algo:
            return json.dumps({"error": f"Unsupported hash length {len(h)}; expected 32 (MD5), 40 (SHA-1), or 64 (SHA-256)."})
        res = cape.request("GET", f"/apiv2/tasks/search/{algo}/{h}/")
        return json.dumps({"algorithm": algo, "hash": h, "data": res.get("data", res) if isinstance(res, dict) else res}, indent=2)

    @mcp.tool()
    def cape_submit_url(url: str, timeout: int = 120) -> str:
        """Submit a suspicious URL to CAPEv2 sandbox for dynamic detonation."""
        target_url = (url or "").strip()
        if not target_url or not target_url.startswith(("http://", "https://")):
            return json.dumps({"error": "url must start with http:// or https://"})
        timeout = max(30, min(int(timeout), 600))
        res = cape.request(
            "POST",
            "/apiv2/tasks/create/url/",
            form_fields={"url": target_url, "timeout": str(timeout)},
        )
        return json.dumps({"ok": True, "url": target_url, "timeout": timeout, "response": res}, indent=2)

    return mcp


# ---------------------------------------------------------------------------
# 6. MITRE Caldera Client + MCP (5 tools)
# ---------------------------------------------------------------------------


class CalderaClient:
    """Thin stdlib client for MITRE Caldera v2 REST API."""

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        timeout: int = 20,
    ) -> None:
        self.base_url = (base_url or os.environ.get("CALDERA_URL") or "http://127.0.0.1:8461").rstrip("/")
        self.api_key = api_key if api_key is not None else os.environ.get("CALDERA_API_KEY", "")
        self.timeout = timeout

    def request(self, method: str, path: str, body: dict[str, Any] | None = None) -> Any:
        url = f"{self.base_url}/{path.lstrip('/')}"
        headers = {"KEY": self.api_key, "Accept": "application/json"}
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"
        return _http_request(url, method=method, headers=headers, body=data, timeout=self.timeout, service="Caldera")


def build_caldera_mcp(client: CalderaClient | None = None) -> MCPServer:
    """Build the MITRE Caldera MCPServer (5 tools)."""
    cal = client or CalderaClient()
    mcp = MCPServer(
        "caldera-mcp",
        instructions="Tools for inspecting MITRE Caldera health, active Sandcat agents, ATT&CK abilities, adversary profiles, and operations.",
    )

    @mcp.tool()
    def caldera_health() -> str:
        """Check MITRE Caldera server health, version, access level, and enabled plugins."""
        res = cal.request("GET", "/api/v2/health")
        if not isinstance(res, dict):
            return json.dumps({"raw": res})
        plugins = [
            p.get("name")
            for p in (res.get("plugins") or [])
            if isinstance(p, dict) and p.get("enabled")
        ]
        return json.dumps(
            {
                "application": res.get("application"),
                "version": res.get("version"),
                "access": res.get("access"),
                "enabled_plugins": plugins,
            },
            indent=2,
        )

    @mcp.tool()
    def caldera_list_agents() -> str:
        """List deployed Caldera agents (paw, host, platform, group, privilege, last_seen)."""
        res = cal.request("GET", "/api/v2/agents")
        agents = [
            {
                "paw": a.get("paw"),
                "host": a.get("host"),
                "username": a.get("username"),
                "platform": a.get("platform"),
                "group": a.get("group"),
                "privilege": a.get("privilege"),
                "trusted": a.get("trusted"),
                "last_seen": a.get("last_seen"),
            }
            for a in (res if isinstance(res, list) else [])
            if isinstance(a, dict)
        ]
        return json.dumps({"count": len(agents), "agents": agents}, indent=2)

    @mcp.tool()
    def caldera_list_abilities(
        tactic: str | None = None,
        search: str | None = None,
        limit: int = 30,
    ) -> str:
        """List MITRE Caldera ATT&CK abilities filtered by tactic or keyword search."""
        limit = max(1, min(int(limit), 100))
        res = cal.request("GET", "/api/v2/abilities")
        tactic_f = (tactic or "").strip().lower()
        search_f = (search or "").strip().lower()
        out: list[dict[str, Any]] = []
        total_matching = 0
        for ab in (res if isinstance(res, list) else []):
            if not isinstance(ab, dict):
                continue
            if tactic_f and str(ab.get("tactic", "")).lower() != tactic_f:
                continue
            if search_f:
                blob = " ".join(
                    str(ab.get(k, "")) for k in ("ability_id", "name", "description", "tactic", "technique_id", "technique_name")
                ).lower()
                if search_f not in blob:
                    continue
            total_matching += 1
            if len(out) < limit:
                out.append(
                    {
                        "ability_id": ab.get("ability_id"),
                        "name": ab.get("name"),
                        "tactic": ab.get("tactic"),
                        "technique_id": ab.get("technique_id"),
                        "technique_name": ab.get("technique_name"),
                        "description": _truncate(ab.get("description"), 220),
                    }
                )
        return json.dumps({"total_matching": total_matching, "returned": len(out), "abilities": out}, indent=2)

    @mcp.tool()
    def caldera_list_adversaries(limit: int = 30) -> str:
        """List Caldera adversary profiles and their ability counts."""
        limit = max(1, min(int(limit), 100))
        res = cal.request("GET", "/api/v2/adversaries")
        all_adv = res if isinstance(res, list) else []
        out = [
            {
                "adversary_id": a.get("adversary_id"),
                "name": a.get("name"),
                "description": _truncate(a.get("description"), 240),
                "ability_count": len(a.get("atomic_ordering") or []),
                "objective": a.get("objective"),
            }
            for a in all_adv[:limit]
            if isinstance(a, dict)
        ]
        return json.dumps({"total": len(all_adv), "returned": len(out), "adversaries": out}, indent=2)

    @mcp.tool()
    def caldera_list_operations(limit: int = 20) -> str:
        """List Caldera adversary emulation operations and their current state."""
        limit = max(1, min(int(limit), 100))
        res = cal.request("GET", "/api/v2/operations")
        all_ops = res if isinstance(res, list) else []
        out = [
            {
                "id": op.get("id"),
                "name": op.get("name"),
                "state": op.get("state"),
                "group": op.get("group"),
                "start": op.get("start"),
                "adversary_name": (op.get("adversary") or {}).get("name") if isinstance(op.get("adversary"), dict) else "",
                "chain_length": len(op.get("chain") or []),
            }
            for op in all_ops[:limit]
            if isinstance(op, dict)
        ]
        return json.dumps({"total": len(all_ops), "returned": len(out), "operations": out}, indent=2)

    return mcp


# ---------------------------------------------------------------------------
# 7. VECTR Purple-Team Client + MCP (4 tools)
# ---------------------------------------------------------------------------


class _SNIHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to an internal IP:port while presenting an explicit TLS SNI hostname."""

    def __init__(
        self,
        host: str,
        port: int,
        sni_host: str,
        context: ssl.SSLContext,
        timeout: int = 20,
    ) -> None:
        super().__init__(host, port, context=context, timeout=timeout)
        self._sni_host = sni_host

    def connect(self) -> None:
        raw_sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_host)


class VectrClient:
    """Thin stdlib client for VECTR GraphQL via localhost HTTPS + SNI + cached vectr_jwt cookie."""

    def __init__(
        self,
        host: str | None = None,
        port: int | None = None,
        sni_host: str | None = None,
        username: str | None = None,
        password: str | None = None,
        timeout: int = 20,
    ) -> None:
        self.host = host or os.environ.get("VECTR_HOST") or "127.0.0.1"
        self.port = int(port or os.environ.get("VECTR_PORT") or "8462")
        self.sni_host = sni_host or os.environ.get("VECTR_SNI_HOST") or "vectr.frenzel.lol"
        self.username = username or os.environ.get("VECTR_ADMIN_USER") or ""
        self.password = password if password is not None else os.environ.get("VECTR_ADMIN_PASSWORD", "")
        self.timeout = timeout
        self._ssl_ctx = ssl._create_unverified_context()
        self._lock = threading.Lock()
        self._cookies: dict[str, str] = {}

    def _raw_request(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
    ) -> tuple[int, list[tuple[str, str]], str]:
        conn = _SNIHTTPSConnection(self.host, self.port, self.sni_host, context=self._ssl_ctx, timeout=self.timeout)
        req_headers = {"Host": self.sni_host}
        if headers:
            req_headers.update(headers)
        try:
            conn.request(method.upper(), path, body=body, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, resp.getheaders(), raw
        finally:
            conn.close()

    @staticmethod
    def _merge_cookies(hdrs: list[tuple[str, str]], jar: dict[str, str]) -> None:
        for k, v in hdrs:
            if k.lower() == "set-cookie":
                kv = v.split(";", 1)[0]
                if "=" in kv:
                    ck, cv = kv.split("=", 1)
                    jar[ck.strip()] = cv.strip()

    def _login(self) -> str:
        jar: dict[str, str] = {}
        status1, hdrs1, html = self._raw_request("GET", "/auth/login")
        if status1 >= 400:
            raise RuntimeError(f"VECTR GET /auth/login failed ({status1})")
        self._merge_cookies(hdrs1, jar)

        act_match = re.search(r'<form[^>]*action="([^"]+)"', html)
        if not act_match:
            raise RuntimeError("VECTR login form action not found on /auth/login")
        act_parsed = urllib.parse.urlparse(act_match.group(1))
        act_path = act_parsed.path + (f"?{act_parsed.query}" if act_parsed.query else "")

        csrf_match = re.search(r'name="_csrf"[^>]*value="([^"]+)"', html) or re.search(
            r'value="([^"]+)"[^>]*name="_csrf"', html
        )
        form_data: dict[str, str] = {"username": self.username, "password": self.password}
        if csrf_match:
            form_data["_csrf"] = csrf_match.group(1)

        cookie_hdr = "; ".join(f"{k}={v}" for k, v in jar.items())
        status2, hdrs2, _ = self._raw_request(
            "POST",
            act_path,
            headers={"Content-Type": "application/x-www-form-urlencoded", "Cookie": cookie_hdr},
            body=urllib.parse.urlencode(form_data).encode("utf-8"),
        )
        self._merge_cookies(hdrs2, jar)

        # Follow up to 3 login redirects (e.g., 303 /auth/connect/<token> -> 302 setting vectr_jwt)
        cur_status, cur_hdrs = status2, hdrs2
        for _ in range(3):
            if cur_status not in (301, 302, 303, 307, 308):
                break
            loc = next((v for k, v in cur_hdrs if k.lower() == "location"), None)
            if not loc:
                break
            parsed = urllib.parse.urlparse(loc)
            next_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
            cookie_hdr = "; ".join(f"{k}={v}" for k, v in jar.items())
            cur_status, cur_hdrs, _ = self._raw_request("GET", next_path, headers={"Cookie": cookie_hdr})
            self._merge_cookies(cur_hdrs, jar)
            if "vectr_jwt" in jar:
                break

        if "vectr_jwt" not in jar:
            raise RuntimeError("VECTR login completed without issuing vectr_jwt cookie")
        self._cookies = jar
        return jar["vectr_jwt"]

    def _cookie_header(self, force_refresh: bool = False) -> str:
        with self._lock:
            if force_refresh or "vectr_jwt" not in self._cookies:
                self._login()
            return "; ".join(f"{k}={v}" for k, v in self._cookies.items())

    def graphql(self, query: str, variables: dict[str, Any] | None = None) -> dict[str, Any]:
        payload: dict[str, Any] = {"query": query}
        if variables:
            payload["variables"] = variables
        body = json.dumps(payload).encode("utf-8")

        for attempt in range(2):
            cookie_hdr = self._cookie_header(force_refresh=(attempt == 1))
            status, _, raw = self._raw_request(
                "POST",
                "/sra-purpletools-rest/graphql",
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json",
                    "Cookie": cookie_hdr,
                },
                body=body,
            )
            if status in (401, 403) and attempt == 0:
                continue
            if status >= 400:
                raise RuntimeError(f"VECTR GraphQL failed ({status}): {raw[:500]}")
            parsed = json.loads(raw) if raw.strip() else {}
            if parsed.get("errors"):
                raise RuntimeError(f"VECTR GraphQL error: {parsed['errors']}")
            return parsed.get("data") or {}
        raise RuntimeError("VECTR GraphQL failed after session refresh")

    def list_databases(self) -> list[str]:
        data = self.graphql("{ databases { id name } }")
        dbs = data.get("databases") or []
        return [str(d["name"]) for d in dbs if isinstance(d, dict) and d.get("name")]


def build_vectr_mcp(client: VectrClient | None = None) -> MCPServer:
    """Build the VECTR Purple-Team MCPServer (4 tools)."""
    vectr = client or VectrClient()
    mcp = MCPServer(
        "vectr-mcp",
        instructions="Tools for querying VECTR purple-team assessments, campaigns, test cases, and read-only GraphQL.",
    )

    def _target_dbs(db: str | None) -> list[str]:
        if db and db.strip():
            return [db.strip()]
        return vectr.list_databases()

    @mcp.tool()
    def vectr_list_assessments(limit: int = 20, db: str | None = None) -> str:
        """List VECTR purple-team assessments across all databases (or a specific db)."""
        limit = max(1, min(int(limit), 100))
        dbs = _target_dbs(db)
        items: list[dict[str, Any]] = []
        q = """
        query ListAssessments($db: String!, $first: Int) {
          assessments(db: $db, first: $first) {
            nodes { id name description createTime updateTime }
          }
        }
        """
        for db_name in dbs:
            remaining = limit - len(items)
            if remaining <= 0:
                break
            data = vectr.graphql(q, {"db": db_name, "first": remaining})
            for node in (data.get("assessments") or {}).get("nodes") or []:
                if isinstance(node, dict):
                    items.append({"db": db_name, **node, "description": _truncate(node.get("description"), 240)})
        return json.dumps({"databases": dbs, "count": len(items), "assessments": items}, indent=2)

    @mcp.tool()
    def vectr_list_campaigns(limit: int = 20, db: str | None = None) -> str:
        """List VECTR purple-team campaigns across all databases (or a specific db)."""
        limit = max(1, min(int(limit), 100))
        dbs = _target_dbs(db)
        items: list[dict[str, Any]] = []
        q = """
        query ListCampaigns($db: String!, $first: Int) {
          campaigns(db: $db, first: $first) {
            nodes { id name description createTime updateTime }
          }
        }
        """
        for db_name in dbs:
            remaining = limit - len(items)
            if remaining <= 0:
                break
            data = vectr.graphql(q, {"db": db_name, "first": remaining})
            for node in (data.get("campaigns") or {}).get("nodes") or []:
                if isinstance(node, dict):
                    items.append({"db": db_name, **node, "description": _truncate(node.get("description"), 240)})
        return json.dumps({"databases": dbs, "count": len(items), "campaigns": items}, indent=2)

    @mcp.tool()
    def vectr_list_test_cases(limit: int = 25, db: str | None = None) -> str:
        """List VECTR purple-team test cases with MITRE ATT&CK IDs and detection outcomes."""
        limit = max(1, min(int(limit), 100))
        dbs = _target_dbs(db)
        items: list[dict[str, Any]] = []
        q = """
        query ListTestCases($db: String!, $first: Int) {
          testcases(db: $db, first: $first) {
            nodes {
              id
              name
              mitreId
              techniqueName
              attackSuccess
              outcome { name }
              description
            }
          }
        }
        """
        for db_name in dbs:
            remaining = limit - len(items)
            if remaining <= 0:
                break
            data = vectr.graphql(q, {"db": db_name, "first": remaining})
            for node in (data.get("testcases") or {}).get("nodes") or []:
                if isinstance(node, dict):
                    outcome_obj = node.get("outcome")
                    outcome_name = outcome_obj.get("name") if isinstance(outcome_obj, dict) else outcome_obj
                    items.append(
                        {
                            "db": db_name,
                            "id": node.get("id"),
                            "name": node.get("name"),
                            "mitreId": node.get("mitreId"),
                            "techniqueName": node.get("techniqueName"),
                            "outcome": outcome_name,
                            "attackSuccess": node.get("attackSuccess"),
                            "description": _truncate(node.get("description"), 240),
                        }
                    )
        return json.dumps({"databases": dbs, "count": len(items), "test_cases": items}, indent=2)

    @mcp.tool()
    def vectr_graphql_query(query: str, variables: dict[str, Any] | None = None) -> str:
        """Run a read-only GraphQL query against VECTR (mutations are blocked by default for safety)."""
        err = validate_readonly_graphql(query)
        if err:
            return json.dumps({"ok": False, "blocked": True, "guardrail": "vectr_readonly_graphql", "error": err}, indent=2)
        data = vectr.graphql(query.strip(), variables=variables)
        return json.dumps({"ok": True, "data": data}, indent=2)

    return mcp


# ---------------------------------------------------------------------------
# Unified Starlette ASGI App hosting all 7 StreamableHTTP MCP endpoints
# ---------------------------------------------------------------------------


def build_all_mcp_servers(
    *,
    elastic_client: ElasticKibanaClient | None = None,
    arkime_client: ArkimeClient | None = None,
    bloodhound_client: BloodHoundClient | None = None,
    opencti_client: OpenCTIClient | None = None,
    cape_client: CapeClient | None = None,
    caldera_client: CalderaClient | None = None,
    vectr_client: VectrClient | None = None,
) -> dict[str, MCPServer]:
    """Build and return all 7 SOC MCPServer instances keyed by URL slug."""
    return {
        "elastic": build_elastic_mcp(elastic_client),
        "arkime": build_arkime_mcp(arkime_client),
        "bloodhound": build_bloodhound_mcp(bloodhound_client),
        "opencti": build_opencti_mcp(opencti_client),
        "cape": build_cape_mcp(cape_client),
        "caldera": build_caldera_mcp(caldera_client),
        "vectr": build_vectr_mcp(vectr_client),
    }


def build_soc_tools_app(
    servers: dict[str, MCPServer] | None = None,
) -> Starlette:
    """Mount all 7 MCPServer StreamableHTTP apps at /<slug>/mcp + GET /healthz."""
    mcp_servers = servers or build_all_mcp_servers()
    sub_apps: dict[str, Starlette] = {
        slug: srv.streamable_http_app(streamable_http_path="/mcp", host="0.0.0.0")
        for slug, srv in mcp_servers.items()
    }

    async def healthz(_request: Request) -> JSONResponse:
        return JSONResponse({"status": "ok", "mcps": list(MCP_SLUGS)})

    routes: list[Route | Mount] = [Route("/healthz", endpoint=healthz, methods=["GET"])]
    for slug in MCP_SLUGS:
        routes.append(Mount(f"/{slug}", app=sub_apps[slug]))

    @contextlib.asynccontextmanager
    async def lifespan(_app: Starlette) -> AsyncIterator[None]:
        async with contextlib.AsyncExitStack() as stack:
            for slug in MCP_SLUGS:
                sub = sub_apps[slug]
                await stack.enter_async_context(sub.router.lifespan_context(sub))
            yield

    return Starlette(routes=routes, lifespan=lifespan)


def main() -> None:
    host = os.environ.get("MCP_HOST", "0.0.0.0")
    port = int(os.environ.get("MCP_PORT", "8807"))
    app = build_soc_tools_app()
    uvicorn.run(app, host=host, port=port)


if __name__ == "__main__":
    main()

"""`mcp-soc` FastMCP Server: Read-only OCSF ClickHouse SQL, GRR DFIR Triage & Policy-Gated Containment."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import re
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Literal

import httpx
import uvicorn
from mcp.server.mcpserver import MCPServer

from homelab_soc.purple_catalog import PURPLE_CAMPAIGNS, PURPLE_TECHNIQUES
from homelab_soc.purple_runner import DEFAULT_RUNS_JSONL, run_purple_campaign
from homelab_soc.purple_scorer import load_recent_purple_runs
from homelab_soc.rangectl import (
    RANGE_VMS,
    build_snapshot_reset_commands,
    render_nftables_rules,
)

ContainmentMode = Literal["approval_required", "lab_auto"]

TIER0_PROTECTED_HOSTS: frozenset[str] = frozenset({"win-dc01", "daybreak", "eclipse"})

_FORBIDDEN_CH_SQL_RE = re.compile(
    r"\b(DROP|TRUNCATE|ALTER|INSERT|DELETE|UPDATE|CREATE|ATTACH|DETACH|RENAME|OPTIMIZE|"
    r"SYSTEM|KILL|GRANT|REVOKE|SET|INTO\s+OUTFILE)\b|"
    r"\b(url|file|remote|remoteSecure|s3|hdfs|jdbc|odbc|mysql|postgresql)\s*\(",
    re.IGNORECASE,
)

ALLOWED_GRR_TRIAGE_FLOWS: frozenset[str] = frozenset(
    {
        "ListProcesses",
        "Netstat",
        "Interrogate",
        "CollectDistroInfo",
        "CollectHardwareInfo",
        "CollectInstalledSoftware",
        "ListRunningServices",
        "ListNamedPipesFlow",
        "ListContainers",
    }
)

_GRR_CLIENT_ID_RE = re.compile(r"^C\.[0-9a-fA-F]{16}$")
_GRR_FLOW_ID_RE = re.compile(r"^[0-9a-fA-F]{8,32}$")


class SecurityPolicyError(ValueError):
    """Raised when an AI agent query or containment action violates SOC least-privilege policy."""


def sanitize_readonly_clickhouse_sql(sql: str, *, max_rows: int = 200) -> str:
    cleaned = sql.strip()
    if not cleaned:
        raise SecurityPolicyError("Empty SQL query")
    if ";" in cleaned.rstrip(";"):
        raise SecurityPolicyError("Multi-statement SQL queries are forbidden")
    cleaned = cleaned.rstrip(";").strip()
    cleaned = re.sub(r"\s+FORMAT\s+[A-Za-z0-9_]+\s*$", "", cleaned, flags=re.IGNORECASE).strip()

    upper = cleaned.upper()
    if not upper.startswith(("SELECT ", "WITH ")):
        raise SecurityPolicyError("Only read-only SELECT / WITH queries are permitted")
    if _FORBIDDEN_CH_SQL_RE.search(cleaned):
        raise SecurityPolicyError(f"Forbidden SQL keyword or external table function in query: {cleaned!r}")
    if "SOC." not in upper:
        raise SecurityPolicyError("Queries must target tables in the `soc.*` OCSF schema")

    if not re.search(r"\bLIMIT\s+\d+\b", upper):
        cleaned = f"{cleaned} LIMIT {max_rows}"
    return cleaned


def validate_grr_triage_flow(flow_name: str) -> str:
    """Allow only read-only forensic triage flows in GRR Rapid Response."""
    cleaned = flow_name.strip()
    if cleaned not in ALLOWED_GRR_TRIAGE_FLOWS:
        raise SecurityPolicyError(
            f"Disallowed GRR flow {cleaned!r}; allowed read-only triage flows: "
            f"{', '.join(sorted(ALLOWED_GRR_TRIAGE_FLOWS))}"
        )
    return cleaned


def _strip_grr_xssi(raw: str) -> dict[str, Any]:
    text = raw.lstrip()
    if text.startswith(")]}'"):
        text = text.split("\n", 1)[1] if "\n" in text else "{}"
    parsed = json.loads(text) if text.strip() else {}
    return parsed if isinstance(parsed, dict) else {"data": parsed}


@dataclass
class ApprovalTicket:
    approval_id: str
    action: str
    target: str
    reason: str
    created_epoch: float = field(default_factory=time.time)
    approved: bool = False
    consumed: bool = False


class ContainmentGate:
    """Enforces Human-Approved vs. Lab-Auto containment and protects Tier-0 assets (`win-dc01`)."""

    def __init__(self, *, mode: ContainmentMode = "approval_required") -> None:
        if mode not in ("approval_required", "lab_auto"):
            raise ValueError(f"Unsupported containment mode: {mode!r}")
        self.mode: ContainmentMode = mode
        self._tickets: dict[str, ApprovalTicket] = {}

    def authorize_or_queue(
        self,
        *,
        action: str,
        target: str,
        reason: str,
        approval_id: str | None = None,
    ) -> dict[str, Any]:
        target_norm = target.strip().lower()

        if approval_id:
            ticket = self._tickets.get(approval_id)
            if ticket is None or not ticket.approved or ticket.consumed:
                raise SecurityPolicyError(f"Invalid, unapproved, or consumed approval_id {approval_id!r}")
            if ticket.action != action or ticket.target != target_norm:
                raise SecurityPolicyError("Approval ticket parameters do not match requested action/target")
            ticket.consumed = True
            return {"status": "authorized", "approval_id": approval_id, "mode": self.mode}

        if target_norm in TIER0_PROTECTED_HOSTS and self.mode == "lab_auto":
            raise SecurityPolicyError(
                f"Tier-0 asset {target_norm!r} cannot be auto-contained without explicit human approval"
            )

        if self.mode == "lab_auto":
            return {"status": "authorized", "mode": "lab_auto", "target": target_norm}

        aid = f"apr_{uuid.uuid4().hex[:10]}"
        self._tickets[aid] = ApprovalTicket(
            approval_id=aid, action=action, target=target_norm, reason=reason
        )
        return {
            "status": "pending_human_approval",
            "approval_id": aid,
            "action": action,
            "target": target_norm,
            "reason": reason,
        }

    def approve_ticket(self, approval_id: str) -> dict[str, Any]:
        ticket = self._tickets.get(approval_id)
        if ticket is None:
            raise SecurityPolicyError(f"Unknown approval_id {approval_id!r}")
        ticket.approved = True
        return {
            "status": "approved",
            "approval_id": ticket.approval_id,
            "action": ticket.action,
            "target": ticket.target,
        }

    def list_pending(self) -> list[dict[str, Any]]:
        return [
            {
                "approval_id": t.approval_id,
                "action": t.action,
                "target": t.target,
                "reason": t.reason,
                "approved": t.approved,
                "consumed": t.consumed,
            }
            for t in self._tickets.values()
            if not t.consumed
        ]


def build_mcp_soc_server() -> MCPServer:
    mode_env = os.environ.get("SOC_CONTAINMENT_MODE", "approval_required")
    gate = ContainmentGate(mode="lab_auto" if mode_env == "lab_auto" else "approval_required")
    ch_url = os.environ.get("SOC_CLICKHOUSE_URL", "http://192.168.178.130:8123")
    ch_user = os.environ.get("SOC_CLICKHOUSE_USER", "soc_reader")
    ch_pass = os.environ.get("SOC_CLICKHOUSE_PASSWORD", "")
    bus_url = os.environ.get("SOC_DETECTOR_BUS_URL", "http://127.0.0.1:8905")
    grr_url = os.environ.get("SOC_GRR_API_URL", "http://127.0.0.1:8899").rstrip("/")
    range_host = os.environ.get("SOC_RANGE_SSH_HOST", "eclipse")

    mcp = MCPServer("mcp-soc")

    @mcp.tool()
    async def ocsf_query_sql(sql: str) -> str:
        """Execute a read-only ClickHouse SQL query against the `soc.*` OCSF telemetry tables."""
        try:
            safe_sql = sanitize_readonly_clickhouse_sql(sql)
        except SecurityPolicyError as exc:
            return json.dumps(
                {
                    "ok": False,
                    "error": str(exc),
                    "hint": "Query table soc.ocsf_events (read-only SELECT only)",
                },
                indent=2,
            )
        query_with_fmt = f"{safe_sql} FORMAT JSONEachRow"
        auth = (ch_user, ch_pass) if ch_pass else None
        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(ch_url, content=query_with_fmt.encode("utf-8"), auth=auth)
                resp.raise_for_status()
                rows = [line for line in resp.text.splitlines() if line.strip()]
                return json.dumps({"ok": True, "row_count": len(rows), "rows": [json.loads(r) for r in rows]}, indent=2)
        except httpx.HTTPStatusError as exc:
            return json.dumps(
                {
                    "ok": False,
                    "status_code": exc.response.status_code,
                    "error": exc.response.text[:400],
                    "hint": "Query table soc.ocsf_events (read-only SELECT only; run SELECT * FROM soc.ocsf_events LIMIT 1 to inspect column names)",
                },
                indent=2,
            )
        except httpx.HTTPError as exc:
            return json.dumps(
                {
                    "ok": False,
                    "error": str(exc)[:400],
                    "hint": "Query table soc.ocsf_events (read-only SELECT only)",
                },
                indent=2,
            )

    @mcp.tool()
    async def soc_list_detector_verdicts(limit: int = 20, host_name: str = "") -> str:
        """Fetch recent attributed verdicts from `soc-detector-bus` (Tier-0 + Build-By-Me Jev models)."""
        params: dict[str, Any] = {"limit": min(max(limit, 1), 100)}
        if host_name.strip():
            params["host_name"] = host_name.strip()
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{bus_url}/v1/verdicts", params=params)
            resp.raise_for_status()
            return json.dumps(resp.json(), indent=2)

    @mcp.tool()
    async def soc_get_lineage_graph(host_name: str) -> str:
        """Retrieve the active in-memory process & sensitive-asset lineage graph for an endpoint."""
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.get(f"{bus_url}/v1/lineage/{host_name.strip()}")
            resp.raise_for_status()
            return json.dumps(resp.json(), indent=2)

    @mcp.tool()
    async def soc_quarantine_host(
        host_name: str, reason: str, approval_id: str = ""
    ) -> str:
        """Policy-gated containment: network-quarantine a compromised cyber range endpoint."""
        decision = gate.authorize_or_queue(
            action="soc_quarantine_host",
            target=host_name,
            reason=reason,
            approval_id=approval_id or None,
        )
        if decision["status"] != "authorized":
            return json.dumps(decision, indent=2)

        vm = RANGE_VMS.get(host_name.strip().lower())
        if vm is None:
            raise SecurityPolicyError(f"Unknown range endpoint {host_name!r}")

        # Enforce immediate bridge-level quarantine drop on eclipse for that VM's IP while preserving GRR/Elastic telemetry.
        quarantine_cmd = (
            f"nft add rule inet soc_range forward ip saddr {vm.ip} ip daddr != 192.168.178.129 counter drop"
        )
        proc = await asyncio.to_thread(
            subprocess.run,
            ["ssh", range_host, quarantine_cmd],
            capture_output=True,
            text=True,
            check=False,
        )
        return json.dumps(
            {
                "status": "quarantined" if proc.returncode == 0 else "error",
                "host_name": host_name,
                "vm_ip": vm.ip,
                "detail": proc.stderr.strip() or "Isolated at br-soc-range (GRR/Elastic telemetry preserved)",
            },
            indent=2,
        )

    @mcp.tool()
    async def range_revert_vm_snapshot(
        vm_name: str, reason: str, snapshot: str = "clean-baseline", approval_id: str = ""
    ) -> str:
        """Policy-gated recovery: revert a range VM on `eclipse` back to its clean golden snapshot."""
        decision = gate.authorize_or_queue(
            action="range_revert_vm_snapshot",
            target=vm_name,
            reason=reason,
            approval_id=approval_id or None,
        )
        if decision["status"] != "authorized":
            return json.dumps(decision, indent=2)

        cmd = build_snapshot_reset_commands([vm_name.strip().lower()], snapshot=snapshot)[0]
        proc = await asyncio.to_thread(
            subprocess.run, ["ssh", range_host, *cmd], capture_output=True, text=True, check=False
        )
        return json.dumps(
            {"status": "reverted" if proc.returncode == 0 else "error", "vm": vm_name, "stderr": proc.stderr},
            indent=2,
        )

    @mcp.tool()
    async def grr_list_clients(query: str = ".") -> str:
        """List enrolled GRR Rapid Response DFIR clients (hostname, client ID, OS, last seen)."""
        async with httpx.AsyncClient(timeout=8.0) as client:
            resp = await client.get(f"{grr_url}/api/v2/clients", params={"query": query.strip() or "."})
            resp.raise_for_status()
            data = _strip_grr_xssi(resp.text)
            clients = []
            for item in data.get("items") or []:
                os_info = item.get("osInfo") or {}
                clients.append(
                    {
                        "client_id": item.get("clientId"),
                        "fqdn": os_info.get("fqdn") or os_info.get("node"),
                        "system": os_info.get("system"),
                        "release": os_info.get("release"),
                        "last_seen_us": item.get("lastSeenAt"),
                        "ui_url": f"https://grr.frenzel.lol/v2/clients/{item.get('clientId')}",
                    }
                )
            return json.dumps({"count": len(clients), "clients": clients}, indent=2)

    @mcp.tool()
    async def grr_start_triage_flow(
        client_id_or_host: str, flow_name: str = "ListProcesses"
    ) -> str:
        """Start an allowlisted read-only GRR Rapid Response forensic triage flow on an endpoint."""
        safe_flow = validate_grr_triage_flow(flow_name)
        target = client_id_or_host.strip()
        async with httpx.AsyncClient(timeout=10.0) as client:
            bootstrap = await client.get(f"{grr_url}/api/v2/clients", params={"query": "."})
            bootstrap.raise_for_status()
            csrf = bootstrap.cookies.get("csrftoken", "")
            client_id = target
            if not _GRR_CLIENT_ID_RE.match(client_id):
                items = _strip_grr_xssi(bootstrap.text).get("items") or []
                needle = target.lower()
                matched = next(
                    (
                        str(c.get("clientId"))
                        for c in items
                        if needle in str((c.get("osInfo") or {}).get("fqdn") or "").lower()
                        or needle in str((c.get("osInfo") or {}).get("node") or "").lower()
                    ),
                    "",
                )
                if not matched:
                    raise SecurityPolicyError(f"Unknown GRR client or hostname: {target!r}")
                client_id = matched

            resp = await client.post(
                f"{grr_url}/api/v2/clients/{client_id}/flows",
                headers={"X-CSRFToken": csrf, "Content-Type": "application/json"},
                json={"flow": {"name": safe_flow}},
            )
            resp.raise_for_status()
            flow = _strip_grr_xssi(resp.text)
            fid = flow.get("flowId")
            return json.dumps(
                {
                    "client_id": client_id,
                    "flow_id": fid,
                    "flow_name": flow.get("name", safe_flow),
                    "state": flow.get("state"),
                    "ui_url": f"https://grr.frenzel.lol/v2/clients/{client_id}/flows/{fid}",
                },
                indent=2,
            )

    @mcp.tool()
    async def grr_get_flow_results(
        client_id: str, flow_id: str, count: int = 50
    ) -> str:
        """Poll a GRR Rapid Response flow's state and fetch its forensic triage results."""
        cid = client_id.strip()
        fid = flow_id.strip()
        if not _GRR_CLIENT_ID_RE.match(cid) or not _GRR_FLOW_ID_RE.match(fid):
            raise SecurityPolicyError("Invalid GRR client_id or flow_id format")
        capped = min(max(count, 1), 200)
        async with httpx.AsyncClient(timeout=10.0) as client:
            meta_r = await client.get(f"{grr_url}/api/v2/clients/{cid}/flows/{fid}")
            meta_r.raise_for_status()
            meta = _strip_grr_xssi(meta_r.text)
            res_r = await client.get(
                f"{grr_url}/api/v2/clients/{cid}/flows/{fid}/results",
                params={"count": capped},
            )
            res_r.raise_for_status()
            res = _strip_grr_xssi(res_r.text)
            items = [i.get("payload", i) for i in (res.get("items") or [])]
            return json.dumps(
                {
                    "client_id": cid,
                    "flow_id": fid,
                    "flow_name": meta.get("name"),
                    "state": meta.get("state"),
                    "total_count": int(res.get("totalCount") or len(items)),
                    "returned": len(items),
                    "results": items,
                },
                indent=2,
            )

    @mcp.tool()
    async def purple_list_campaigns() -> str:
        """List allowlisted non-destructive PurpleForge BAS validation campaigns & MITRE techniques."""
        return json.dumps(
            {
                "campaigns": [c.model_dump(mode="json") for c in PURPLE_CAMPAIGNS.values()],
                "techniques": [
                    {
                        "step_id": t.step_id,
                        "technique_id": t.technique_id,
                        "tactic": t.tactic,
                        "name": t.name,
                        "target_host": t.target_host,
                        "non_destructive": t.non_destructive,
                        "safety_note": t.safety_note,
                    }
                    for t in PURPLE_TECHNIQUES.values()
                ],
            },
            indent=2,
        )

    @mcp.tool()
    async def purple_get_scorecard(limit: int = 10) -> str:
        """Read recent PurpleForge BAS detection validation scorecards and per-technique MTTD metrics."""
        capped = min(max(limit, 1), 50)
        runs = load_recent_purple_runs(str(DEFAULT_RUNS_JSONL), limit=capped)
        verified: dict[str, dict[str, Any]] = {}
        for r in reversed(runs):
            for s in r.get("steps") or []:
                tid = str(s.get("technique_id") or "")
                if tid:
                    verified[tid] = {
                        "status": s.get("status"),
                        "mttd_sec": s.get("siem_mttd_sec") or s.get("telemetry_mttd_sec"),
                        "last_tested": s.get("finished_at") or r.get("finished_at"),
                        "matched_rules": s.get("matched_rules") or [],
                    }
        return json.dumps(
            {
                "runs_count": len(runs),
                "latest_run": runs[0] if runs else None,
                "verified_techniques": verified,
            },
            indent=2,
        )

    @mcp.tool()
    async def purple_run_validation(
        campaign_id: str = "quick_smoke", dry_run: bool = False
    ) -> str:
        """Run an allowlisted non-destructive PurpleForge detection validation campaign and return MTTD scorecard."""
        cid = campaign_id.strip()
        if cid not in PURPLE_CAMPAIGNS:
            raise SecurityPolicyError(
                f"Disallowed campaign_id {cid!r}; allowed: {', '.join(sorted(PURPLE_CAMPAIGNS))}"
            )
        run = await asyncio.to_thread(
            run_purple_campaign,
            campaign_id=cid,
            triggered_by="mcp-soc",
            dry_run=dry_run,
        )
        return json.dumps(run.to_summary_dict(), indent=2)

    @mcp.tool()
    async def range_set_network_mode(mode: Literal["nat", "airgap"]) -> str:
        """Switch the `eclipse` cyber range firewall between `nat` (updates) and `airgap` (detonation)."""
        rules = render_nftables_rules(mode=mode)
        proc = await asyncio.to_thread(
            subprocess.run,
            ["ssh", range_host, "cat > /etc/nftables.d/soc-range.nft && nft -f /etc/nftables.d/soc-range.nft"],
            input=rules,
            capture_output=True,
            text=True,
            check=False,
        )
        return json.dumps({"status": "ok" if proc.returncode == 0 else "error", "mode": mode}, indent=2)

    return mcp


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run the mcp-soc FastMCP server.")
    parser.add_argument("--transport", choices=["stdio", "streamable-http"], default="stdio")
    parser.add_argument("--host", default="0.0.0.0")
    parser.add_argument("--port", type=int, default=8000)
    args = parser.parse_args(argv)

    mcp = build_mcp_soc_server()
    if args.transport == "streamable-http":
        uvicorn.run(mcp.streamable_http_app(), host=args.host, port=args.port)
    else:
        mcp.run(transport="stdio")


if __name__ == "__main__":
    main()

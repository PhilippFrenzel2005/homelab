"""`keep-mcp` FastMCP Server: Alert triage, enrichment, notes, incidents, and n8n adaptive workflows in Keep."""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.parse
import urllib.request
from datetime import UTC, datetime
from typing import Any

import uvicorn
from mcp.server.mcpserver import MCPServer

DEFAULT_KEEP_URL = os.environ.get("KEEP_INTERNAL_URL", "http://soc-keep-backend:8080").rstrip("/")
DEFAULT_KEEP_API_KEY = os.environ.get("KEEP_API_KEY", "keep-noauth")
DEFAULT_KEEP_PUBLIC_URL = os.environ.get("KEEP_PUBLIC_URL", "https://keep.frenzel.lol").rstrip("/")

VALID_STATUSES = {"firing", "acknowledged", "resolved", "suppressed"}
VALID_SEVERITIES = {"critical", "high", "warning", "info", "low"}
TIER0_PROTECTED_PREFIXES = ("win-dc01", "daybreak", "eclipse")


def is_tier0_protected(host: str | None) -> bool:
    """Return True if host is a protected Tier-0 Domain Controller or SOC core node."""
    norm = (host or "").strip().lower()
    if not norm:
        return False
    short = norm.split(".", 1)[0]
    return any(short == p or norm.startswith(p + ".") for p in TIER0_PROTECTED_PREFIXES)


class KeepClient:
    """Thin stdlib HTTP client for Keep's REST API."""

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        timeout: int = 15,
    ) -> None:
        self.base_url = (base_url or os.environ.get("KEEP_INTERNAL_URL") or DEFAULT_KEEP_URL).rstrip("/")
        self.api_key = api_key or os.environ.get("KEEP_API_KEY") or DEFAULT_KEEP_API_KEY
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        body: dict[str, Any] | list[Any] | None = None,
    ) -> Any:
        url = f"{self.base_url}/{path.lstrip('/')}"
        headers = {
            "X-API-KEY": self.api_key,
            "Accept": "application/json",
        }
        data: bytes | None = None
        if body is not None:
            data = json.dumps(body).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method.upper())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                raw = resp.read().decode("utf-8", errors="replace").strip()
                if not raw:
                    return {"ok": True, "status": resp.status}
                try:
                    return json.loads(raw)
                except json.JSONDecodeError:
                    return {"ok": True, "status": resp.status, "text": raw[:1000]}
        except urllib.error.HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")[:500]
            raise RuntimeError(f"Keep API {method.upper()} {path} failed ({exc.code}): {err_body}") from exc
        except urllib.error.URLError as exc:
            raise RuntimeError(f"Keep API {method.upper()} {path} unreachable: {exc.reason}") from exc


def summarize_alert(alert: dict[str, Any], include_note: bool = False) -> dict[str, Any]:
    """Return a compact, LLM-friendly representation of a Keep alert."""
    summary: dict[str, Any] = {
        "fingerprint": alert.get("fingerprint") or alert.get("id") or "",
        "name": alert.get("name") or "",
        "status": alert.get("status") or "",
        "severity": alert.get("severity") or "",
        "source": alert.get("source") or [],
        "host": alert.get("host") or alert.get("service") or "",
        "source_ip": alert.get("source_ip") or "",
        "dest_ip": alert.get("dest_ip") or "",
        "user": alert.get("user") or "",
        "mitre_tactic": alert.get("mitre_tactic") or "",
        "mitre_technique": alert.get("mitre_technique") or "",
        "lastReceived": alert.get("lastReceived") or "",
        "description": str(alert.get("description") or "")[:400],
        "ai_verdict": alert.get("ai_verdict") or "",
        "ai_confidence": alert.get("ai_confidence") or "",
        "ai_recommended_action": alert.get("ai_recommended_action") or "",
        "ai_summary": str(alert.get("ai_summary") or "")[:500],
        "elastic_sync_status": alert.get("elastic_sync_status") or "",
        "containment_status": alert.get("containment_status") or "",
        "host_events_60m": alert.get("host_events_60m") or "",
        "drilldowns": {
            "kibana_alert": alert.get("kibana_alert") or alert.get("url") or "",
            "kibana_discover": alert.get("kibana_discover") or "",
            "arkime_pcap": alert.get("arkime_pcap") or "",
            "grr_client": alert.get("grr_client") or "",
        },
        "keep_url": f"{DEFAULT_KEEP_PUBLIC_URL}/alerts/feed",
    }
    if include_note:
        summary["note"] = str(alert.get("note") or "")[:6000]
        summary["host_context_summary"] = str(alert.get("host_context_summary") or "")[:1000]
        summary["elastic_alert_id"] = alert.get("elastic_alert_id") or alert.get("id") or ""
        summary["enriched_fields"] = alert.get("enriched_fields") or []
    return summary


def resolve_workflow(client: KeepClient, workflow_id_or_name: str) -> dict[str, Any]:
    """Resolve a Keep workflow by exact UUID, name, or case-insensitive substring."""
    key = (workflow_id_or_name or "").strip()
    if not key:
        raise ValueError("workflow_id_or_name is required")
    workflows = client.request("GET", "/workflows")
    if not isinstance(workflows, list):
        raise TypeError(f"Unexpected /workflows response: {type(workflows).__name__}")

    key_l = key.lower()
    for wf in workflows:
        if str(wf.get("id", "")).lower() == key_l or str(wf.get("name", "")).lower() == key_l:
            return wf
    for wf in workflows:
        if key_l in str(wf.get("name", "")).lower():
            return wf
    available = [f"{wf.get('name')} ({wf.get('id')})" for wf in workflows]
    raise ValueError(f"Workflow '{key}' not found. Available: {', '.join(available)}")


def build_keep_mcp_server(client: KeepClient | None = None) -> MCPServer:
    """Build and return the configured MCPServer for Keep."""
    keep = client or KeepClient()
    mcp = MCPServer(
        "keep-mcp",
        instructions=(
            "Tools for managing alerts, AI triage enrichments, Markdown investigation notes, "
            "incidents, and n8n adaptive-response workflows in Philipp's Keep SOC alert workbench."
        ),
    )

    @mcp.tool()
    def keep_list_alerts(
        status: str | None = None,
        severity: str | None = None,
        host: str | None = None,
        query: str | None = None,
        limit: int = 25,
    ) -> str:
        """List alerts in Keep with optional filters (status, severity, host, free-text query)."""
        limit = max(1, min(int(limit), 100))
        alerts = keep.request("GET", "/alerts")
        if not isinstance(alerts, list):
            return json.dumps({"error": "Unexpected Keep /alerts payload", "raw": str(alerts)[:300]})

        status_f = (status or "").strip().lower()
        sev_f = (severity or "").strip().lower()
        host_f = (host or "").strip().lower()
        q_f = (query or "").strip().lower()

        filtered: list[dict[str, Any]] = []
        for a in alerts:
            if not isinstance(a, dict):
                continue
            if status_f and str(a.get("status", "")).lower() != status_f:
                continue
            if sev_f and str(a.get("severity", "")).lower() != sev_f:
                continue
            a_host = str(a.get("host") or a.get("service") or "").lower()
            if host_f and host_f not in a_host:
                continue
            if q_f:
                blob = " ".join(
                    str(a.get(k, ""))
                    for k in ("fingerprint", "name", "description", "host", "source_ip", "user", "ai_summary", "mitre_technique")
                ).lower()
                if q_f not in blob:
                    continue
            filtered.append(summarize_alert(a, include_note=False))
            if len(filtered) >= limit:
                break

        return json.dumps(
            {
                "total_in_keep": len(alerts),
                "returned": len(filtered),
                "alerts": filtered,
            },
            indent=2,
        )

    @mcp.tool()
    def keep_get_alert(fingerprint: str) -> str:
        """Fetch full details of a single Keep alert including enrichments, drilldowns, and Markdown note."""
        fp = (fingerprint or "").strip()
        if not fp:
            return json.dumps({"error": "fingerprint is required"})
        encoded = urllib.parse.quote(fp, safe="")
        alert = keep.request("GET", f"/alerts/{encoded}")
        if not isinstance(alert, dict):
            return json.dumps({"error": f"Alert '{fp}' not found"})
        return json.dumps(summarize_alert(alert, include_note=True), indent=2)

    @mcp.tool()
    def keep_enrich_alert(fingerprint: str, enrichments: dict[str, Any]) -> str:
        """Enrich a Keep alert with key-value fields (e.g., ai_verdict, ai_confidence, ai_summary)."""
        fp = (fingerprint or "").strip()
        if not fp:
            return json.dumps({"error": "fingerprint is required"})
        if not isinstance(enrichments, dict) or not enrichments:
            return json.dumps({"error": "enrichments must be a non-empty JSON object"})

        # Keep EnrichAlertRequestBody requires string values
        str_enrichments = {
            str(k).strip(): (json.dumps(v) if isinstance(v, (dict, list)) else str(v))
            for k, v in enrichments.items()
            if str(k).strip()
        }
        res = keep.request("POST", "/alerts/enrich", {"fingerprint": fp, "enrichments": str_enrichments})
        return json.dumps(
            {
                "ok": True,
                "fingerprint": fp,
                "enriched_keys": sorted(str_enrichments.keys()),
                "response": res,
            },
            indent=2,
        )

    @mcp.tool()
    def keep_add_note(fingerprint: str, note: str, append: bool = True) -> str:
        """Add or append a Markdown investigation note onto a Keep alert."""
        fp = (fingerprint or "").strip()
        text = (note or "").strip()
        if not fp or not text:
            return json.dumps({"error": "fingerprint and note are required"})

        final_note = text
        if append:
            try:
                encoded = urllib.parse.quote(fp, safe="")
                existing = keep.request("GET", f"/alerts/{encoded}")
                prev = str(existing.get("note") or "").strip() if isinstance(existing, dict) else ""
                if prev:
                    final_note = f"{prev}\n\n---\n\n{text}"
            except RuntimeError:
                pass

        res = keep.request("POST", "/alerts/enrich/note", {"fingerprint": fp, "note": final_note})
        return json.dumps({"ok": True, "fingerprint": fp, "appended": append, "note_length": len(final_note), "response": res}, indent=2)

    @mcp.tool()
    def keep_update_alert_status(
        fingerprint: str,
        status: str,
        reason: str | None = None,
    ) -> str:
        """Update a Keep alert's status (firing, acknowledged, resolved, suppressed). Automatically triggers n8n Elastic sync."""
        fp = (fingerprint or "").strip()
        st = (status or "").strip().lower()
        if not fp:
            return json.dumps({"error": "fingerprint is required"})
        if st not in VALID_STATUSES:
            return json.dumps({"error": f"Invalid status '{st}'. Allowed: {sorted(VALID_STATUSES)}"})

        enrich_res = keep.request("POST", "/alerts/enrich", {"fingerprint": fp, "enrichments": {"status": st}})
        note_res = None
        if reason and reason.strip():
            note_res = json.loads(
                keep_add_note(fp, f"**Status changed to `{st}` (via AI Agent):** {reason.strip()}", append=True)
            )
        return json.dumps(
            {
                "ok": True,
                "fingerprint": fp,
                "status": st,
                "elastic_sync": "triggered automatically via Keep workflow n8n-sync-status-to-elastic",
                "enrich_response": enrich_res,
                "note_updated": bool(note_res),
            },
            indent=2,
        )

    @mcp.tool()
    def keep_list_workflows() -> str:
        """List all Keep adaptive-response workflows (including n8n playbooks) and their last status."""
        workflows = keep.request("GET", "/workflows")
        if not isinstance(workflows, list):
            return json.dumps({"error": "Unexpected /workflows payload"})
        items = [
            {
                "id": wf.get("id"),
                "name": wf.get("name"),
                "description": wf.get("description"),
                "disabled": wf.get("disabled"),
                "triggers": [t.get("type") for t in (wf.get("triggers") or []) if isinstance(t, dict)],
                "last_execution_status": wf.get("last_execution_status"),
                "last_execution_time": wf.get("last_execution_time"),
            }
            for wf in workflows
            if isinstance(wf, dict)
        ]
        return json.dumps({"count": len(items), "workflows": items}, indent=2)

    @mcp.tool()
    def keep_run_workflow(workflow: str, fingerprint: str) -> str:
        """Run a Keep adaptive-response workflow (by name or UUID) against a specific alert fingerprint.

        Examples: 'n8n-elastic-host-context', 'n8n-ai-triage-enrich', 'n8n-sync-status-to-elastic', 'n8n-contain-host'.
        Enforces Tier-0 guardrail blocking automated containment of win-dc01, daybreak, and eclipse.
        """
        fp = (fingerprint or "").strip()
        if not fp:
            return json.dumps({"error": "fingerprint is required"})
        try:
            wf = resolve_workflow(keep, workflow)
        except ValueError as exc:
            return json.dumps({"error": str(exc)})

        encoded = urllib.parse.quote(fp, safe="")
        alert = keep.request("GET", f"/alerts/{encoded}")
        if not isinstance(alert, dict):
            return json.dumps({"error": f"Alert '{fp}' not found"})

        wf_name = str(wf.get("name") or "")
        host = str(alert.get("host") or alert.get("service") or "")
        if "contain" in wf_name.lower() and is_tier0_protected(host):
            return json.dumps(
                {
                    "ok": False,
                    "blocked": True,
                    "guardrail": "tier0_protected",
                    "host": host,
                    "workflow": wf_name,
                    "message": (
                        f"REFUSED: '{host}' is a Tier-0 protected host (win-dc01/daybreak/eclipse). "
                        "Automated containment is forbidden; require manual out-of-band review."
                    ),
                },
                indent=2,
            )

        wf_id = wf["id"]
        res = keep.request(
            "POST",
            f"/workflows/{wf_id}/run",
            {"type": "alert", "body": alert},
        )
        return json.dumps(
            {
                "ok": True,
                "workflow_id": wf_id,
                "workflow_name": wf_name,
                "fingerprint": fp,
                "host": host,
                "execution": res,
            },
            indent=2,
        )

    @mcp.tool()
    def keep_get_workflow_runs(workflow: str, limit: int = 10) -> str:
        """Check recent execution history and status of a Keep adaptive-response workflow."""
        limit = max(1, min(int(limit), 50))
        try:
            wf = resolve_workflow(keep, workflow)
        except ValueError as exc:
            return json.dumps({"error": str(exc)})

        wf_id = wf["id"]
        data = keep.request("GET", f"/workflows/{wf_id}/runs")
        runs = data.get("items", data) if isinstance(data, dict) else data
        if not isinstance(runs, list):
            runs = []
        trimmed = [
            {
                "id": r.get("id"),
                "status": r.get("status"),
                "triggered_by": r.get("triggered_by"),
                "started": r.get("started"),
                "execution_time": r.get("execution_time"),
                "error": r.get("error"),
            }
            for r in runs[:limit]
            if isinstance(r, dict)
        ]
        return json.dumps({"workflow_id": wf_id, "workflow_name": wf.get("name"), "runs": trimmed}, indent=2)

    @mcp.tool()
    def keep_list_incidents(limit: int = 20) -> str:
        """List grouped Incidents in Keep."""
        limit = max(1, min(int(limit), 50))
        data = keep.request("GET", f"/incidents?limit={limit}&offset=0")
        items = data.get("items", data) if isinstance(data, dict) else data
        if not isinstance(items, list):
            items = []
        trimmed = [
            {
                "id": inc.get("id"),
                "name": inc.get("user_generated_name") or inc.get("ai_generated_name") or "",
                "status": inc.get("status"),
                "severity": inc.get("severity"),
                "alerts_count": inc.get("alerts_count"),
                "summary": str(inc.get("user_summary") or inc.get("generated_summary") or "")[:400],
                "creation_time": inc.get("creation_time"),
            }
            for inc in items[:limit]
            if isinstance(inc, dict)
        ]
        return json.dumps({"count": len(trimmed), "incidents": trimmed}, indent=2)

    @mcp.tool()
    def keep_create_incident(
        name: str,
        description: str,
        severity: str = "high",
        alert_fingerprints: list[str] | None = None,
    ) -> str:
        """Create a Keep Incident and optionally attach related alert fingerprints to it."""
        clean_name = (name or "").strip()
        if not clean_name:
            return json.dumps({"error": "name is required"})
        sev = (severity or "high").strip().lower()
        if sev not in VALID_SEVERITIES:
            sev = "high"

        inc = keep.request(
            "POST",
            "/incidents",
            {
                "user_generated_name": clean_name,
                "user_summary": (description or "").strip(),
                "severity": sev,
                "status": "firing",
            },
        )
        inc_id = inc.get("id") if isinstance(inc, dict) else None
        attached: list[str] = []
        if inc_id and alert_fingerprints:
            fps = [str(f).strip() for f in alert_fingerprints if str(f).strip()]
            if fps:
                keep.request("POST", f"/incidents/{inc_id}/alerts", fps)
                attached = fps

        return json.dumps(
            {
                "ok": True,
                "incident_id": inc_id,
                "name": clean_name,
                "severity": sev,
                "attached_fingerprints": attached,
                "url": f"{DEFAULT_KEEP_PUBLIC_URL}/incidents/{inc_id}" if inc_id else f"{DEFAULT_KEEP_PUBLIC_URL}/incidents",
            },
            indent=2,
        )

    @mcp.tool()
    def keep_get_incident(incident_id: str) -> str:
        """Fetch full details of a Keep Incident plus all linked alerts and enrichments."""
        iid = (incident_id or "").strip()
        if not iid:
            return json.dumps({"error": "incident_id is required"})
        enc = urllib.parse.quote(iid, safe="")
        inc = keep.request("GET", f"/incidents/{enc}")
        if not isinstance(inc, dict):
            return json.dumps({"error": f"Incident '{iid}' not found"})

        linked_raw = keep.request("GET", f"/incidents/{enc}/alerts?limit=50&offset=0")
        alert_items = linked_raw.get("items", linked_raw) if isinstance(linked_raw, dict) else linked_raw
        linked_alerts = [
            summarize_alert(a, include_note=True)
            for a in (alert_items if isinstance(alert_items, list) else [])
            if isinstance(a, dict)
        ]

        return json.dumps(
            {
                "id": inc.get("id"),
                "name": inc.get("user_generated_name") or inc.get("ai_generated_name") or "",
                "status": inc.get("status"),
                "severity": inc.get("severity"),
                "alerts_count": inc.get("alerts_count") or len(linked_alerts),
                "user_summary": inc.get("user_summary") or "",
                "generated_summary": inc.get("generated_summary") or "",
                "enrichments": inc.get("enrichments") or {},
                "creation_time": inc.get("creation_time"),
                "url": f"{DEFAULT_KEEP_PUBLIC_URL}/incidents/{inc.get('id') or iid}",
                "alerts": linked_alerts,
            },
            indent=2,
        )

    @mcp.tool()
    def keep_attach_alerts_to_incident(incident_id: str, alert_fingerprints: list[str]) -> str:
        """Attach one or more alert fingerprints to an existing Keep Incident."""
        iid = (incident_id or "").strip()
        fps = [str(f).strip() for f in (alert_fingerprints or []) if str(f).strip()]
        if not iid or not fps:
            return json.dumps({"error": "incident_id and non-empty alert_fingerprints are required"})
        enc = urllib.parse.quote(iid, safe="")
        res = keep.request("POST", f"/incidents/{enc}/alerts", fps)
        return json.dumps(
            {
                "ok": True,
                "incident_id": iid,
                "attached_fingerprints": fps,
                "url": f"{DEFAULT_KEEP_PUBLIC_URL}/incidents/{iid}",
                "response": res,
            },
            indent=2,
        )

    @mcp.tool()
    def keep_update_incident(
        incident_id: str,
        name: str | None = None,
        summary: str | None = None,
        severity: str | None = None,
    ) -> str:
        """Update an existing Keep Incident's title, executive summary (user_summary), or severity."""
        iid = (incident_id or "").strip()
        if not iid:
            return json.dumps({"error": "incident_id is required"})
        enc = urllib.parse.quote(iid, safe="")
        current = keep.request("GET", f"/incidents/{enc}")
        if not isinstance(current, dict):
            return json.dumps({"error": f"Incident '{iid}' not found"})

        new_name = (name or "").strip() or current.get("user_generated_name") or current.get("ai_generated_name") or "SOC Incident"
        new_summary = summary.strip() if summary is not None else (current.get("user_summary") or "")
        new_sev = (severity or "").strip().lower()
        if new_sev not in VALID_SEVERITIES:
            new_sev = str(current.get("severity") or "high").lower()
            if new_sev not in VALID_SEVERITIES:
                new_sev = "high"

        res = keep.request(
            "PUT",
            f"/incidents/{enc}",
            {
                "user_generated_name": new_name,
                "user_summary": new_summary,
            },
        )
        if severity and (severity or "").strip().lower() in VALID_SEVERITIES:
            keep.request(
                "POST",
                f"/incidents/{enc}/severity",
                {"severity": new_sev},
            )
        return json.dumps(
            {
                "ok": True,
                "incident_id": iid,
                "name": new_name,
                "severity": new_sev,
                "summary_length": len(new_summary),
                "url": f"{DEFAULT_KEEP_PUBLIC_URL}/incidents/{iid}",
                "response": res,
            },
            indent=2,
        )

    @mcp.tool()
    def keep_add_incident_report(
        incident_id: str,
        report_markdown: str,
        executive_summary: str | None = None,
        verdict: str | None = None,
        confidence: str | None = None,
        recommended_action: str | None = None,
        blast_radius: str | None = None,
        mitre_techniques: str | None = None,
        affected_hosts: str | None = None,
    ) -> str:
        """Publish an AI Investigation Report onto a Keep Incident.

        Writes the full Markdown report into the Incident Activity/Comments timeline, updates the
        Incident Overview summary (user_summary), and enriches structured AI verdict fields.
        """
        iid = (incident_id or "").strip()
        body_md = (report_markdown or "").strip()
        if not iid or not body_md:
            return json.dumps({"error": "incident_id and report_markdown are required"})
        enc = urllib.parse.quote(iid, safe="")
        current = keep.request("GET", f"/incidents/{enc}")
        if not isinstance(current, dict):
            return json.dumps({"error": f"Incident '{iid}' not found"})

        cur_status = str(current.get("status") or "firing").lower()
        if cur_status not in VALID_STATUSES:
            cur_status = "firing"

        # 1. Post full Markdown report to Incident Activity/Comments
        comment_res = keep.request(
            "POST",
            f"/incidents/{enc}/comment",
            {"status": cur_status, "comment": body_md},
        )

        # 2. Update Incident Overview summary (user_summary) so key findings appear immediately at top of page
        summary_text = (executive_summary or "").strip()
        if not summary_text:
            first_lines = [ln.strip() for ln in body_md.splitlines() if ln.strip()][:5]
            summary_text = " ".join(first_lines)[:800]
        if verdict:
            badge = f"[{verdict.strip().upper()}" + (f" · {confidence.strip()}" if confidence else "") + "] "
            if not summary_text.startswith("["):
                summary_text = badge + summary_text

        cur_name = current.get("user_generated_name") or current.get("ai_generated_name") or "SOC Incident"
        keep.request(
            "PUT",
            f"/incidents/{enc}",
            {
                "user_generated_name": cur_name,
                "user_summary": summary_text[:4000],
            },
        )

        # 3. Enrich structured metadata fields on the Incident
        enrich_fields: dict[str, str] = {
            "report_generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        for k, v in (
            ("ai_verdict", verdict),
            ("ai_confidence", confidence),
            ("recommended_action", recommended_action),
            ("blast_radius", blast_radius),
            ("mitre_techniques", mitre_techniques),
            ("affected_hosts", affected_hosts),
        ):
            if v is not None and str(v).strip():
                enrich_fields[k] = str(v).strip()

        enrich_res = keep.request(
            "POST",
            f"/incidents/{enc}/enrich",
            {"enrichments": enrich_fields, "force": True},
        )

        return json.dumps(
            {
                "ok": True,
                "incident_id": iid,
                "url": f"{DEFAULT_KEEP_PUBLIC_URL}/incidents/{iid}",
                "report_length": len(body_md),
                "summary_updated": True,
                "enriched_keys": sorted(enrich_fields.keys()),
                "comment_response": comment_res,
                "enrich_response": enrich_res,
            },
            indent=2,
        )

    @mcp.tool()
    def keep_update_incident_status(
        incident_id: str,
        status: str,
        comment: str | None = None,
    ) -> str:
        """Update a Keep Incident's status (firing, acknowledged, resolved) with an optional comment."""
        iid = (incident_id or "").strip()
        st = (status or "").strip().lower()
        if not iid:
            return json.dumps({"error": "incident_id is required"})
        if st not in VALID_STATUSES:
            return json.dumps({"error": f"Invalid status '{st}'. Allowed: {sorted(VALID_STATUSES)}"})
        enc = urllib.parse.quote(iid, safe="")
        payload: dict[str, Any] = {"status": st}
        if comment and comment.strip():
            payload["comment"] = comment.strip()
        res = keep.request("POST", f"/incidents/{enc}/status", payload)
        return json.dumps(
            {
                "ok": True,
                "incident_id": iid,
                "status": st,
                "url": f"{DEFAULT_KEEP_PUBLIC_URL}/incidents/{iid}",
                "response": res,
            },
            indent=2,
        )

    return mcp


def main() -> None:
    host = os.environ.get("MCP_HOST", "0.0.0.0")
    port = int(os.environ.get("MCP_PORT", "8000"))
    server = build_keep_mcp_server()
    uvicorn.run(server.streamable_http_app(), host=host, port=port)


if __name__ == "__main__":
    main()

"""`keep-mcp` FastMCP Server: Alert triage, enrichment, notes, incidents, and n8n adaptive workflows in Keep."""

from __future__ import annotations

import html
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any

import uvicorn
from mcp.server.mcpserver import MCPServer

DEFAULT_KEEP_URL = os.environ.get("KEEP_INTERNAL_URL", "http://soc-keep-backend:8080").rstrip("/")
DEFAULT_KEEP_API_KEY = os.environ.get("KEEP_API_KEY", "keep-noauth")
DEFAULT_KEEP_PUBLIC_URL = os.environ.get("KEEP_PUBLIC_URL", "https://keep.frenzel.lol").rstrip("/")
DEFAULT_N8N_INTERNAL_URL = os.environ.get("N8N_INTERNAL_URL", "http://soc-n8n:5678").rstrip("/")
DEFAULT_AI_AUTHOR = os.environ.get("KEEP_AI_AUTHOR", "AI Investigator")
DEFAULT_KEEP_TENANT_ID = os.environ.get("KEEP_TENANT_ID", "keep")
FOLLOWUP_COOLDOWN_SECONDS = 20.0

VALID_STATUSES = {"firing", "acknowledged", "resolved", "suppressed"}
VALID_SEVERITIES = {"critical", "high", "warning", "info", "low"}
TIER0_PROTECTED_PREFIXES = ("win-dc01", "daybreak", "eclipse")


def _inline_md_to_html(text: str) -> str:
    """Convert inline Markdown (code, images, links, bold, italic) to safe HTML."""
    code_slots: list[str] = []

    def _stash_code(m: re.Match[str]) -> str:
        code_slots.append(f"<code>{html.escape(m.group(1))}</code>")
        return f"\x00CODE{len(code_slots) - 1}\x00"

    s = re.sub(r"`([^`\n]+)`", _stash_code, text)
    s = html.escape(s)

    # Images ![alt](https://...)
    s = re.sub(
        r"!\[([^\]]*)\]\((https?://[^\s)]+)\)",
        r'<img src="\2" alt="\1" />',
        s,
    )
    # Links [label](https://...)
    s = re.sub(
        r"\[([^\]]+)\]\((https?://[^\s)]+)\)",
        r'<a href="\2">\1</a>',
        s,
    )
    # Bold & italic
    s = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", s)
    s = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"<em>\1</em>", s)

    for idx, snippet in enumerate(code_slots):
        s = s.replace(f"\x00CODE{idx}\x00", snippet)
    return s


def markdown_to_keep_html(content: str) -> str:
    """Convert Markdown (or already-HTML) report content to sanitized Keep Activity HTML.

    Keep's IncidentActivityItem only enables HTML rendering when the comment contains `<p>`
    (or `<span class="mention">`), so the returned HTML always contains at least one `<p>`.
    """
    raw = (content or "").strip()
    if not raw:
        return ""

    # Preserve already-structured HTML while guaranteeing `<p>` triggers Keep's HTML renderer
    if re.search(r"<(p|h[1-6]|table|ul|ol|div|details)\b", raw, flags=re.IGNORECASE):
        return raw if re.search(r"<p\b", raw, flags=re.IGNORECASE) else f"<p></p>\n{raw}"

    lines = raw.splitlines()
    out: list[str] = []
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.strip()

        if not stripped:
            i += 1
            continue

        # Fenced code block
        if stripped.startswith("```"):
            code_lines: list[str] = []
            i += 1
            while i < n and not lines[i].strip().startswith("```"):
                code_lines.append(lines[i])
                i += 1
            if i < n:
                i += 1
            out.append(f"<pre><code>{html.escape(chr(10).join(code_lines))}</code></pre>")
            continue

        # Horizontal rule
        if re.fullmatch(r"[-*_]{3,}", stripped):
            out.append("<hr />")
            i += 1
            continue

        # Headings
        hm = re.match(r"^(#{1,4})\s+(.*)$", stripped)
        if hm:
            lvl = min(len(hm.group(1)) + 1, 4)
            out.append(f"<h{lvl}>{_inline_md_to_html(hm.group(2).strip())}</h{lvl}>")
            i += 1
            continue

        # Markdown table
        if "|" in stripped and i + 1 < n and re.match(r"^\s*\|?[\s:|-]+\|[\s:|-]*$", lines[i + 1].strip()):
            def _split_row(row: str) -> list[str]:
                inner = row.strip().strip("|")
                return [c.strip() for c in inner.split("|")]

            headers = _split_row(stripped)
            i += 2
            body_rows: list[list[str]] = []
            while i < n and "|" in lines[i].strip():
                body_rows.append(_split_row(lines[i]))
                i += 1
            th_html = "".join(f"<th>{_inline_md_to_html(h)}</th>" for h in headers)
            tr_html = "".join(
                "<tr>" + "".join(f"<td>{_inline_md_to_html(c)}</td>" for c in r) + "</tr>"
                for r in body_rows
            )
            out.append(f"<table><thead><tr>{th_html}</tr></thead><tbody>{tr_html}</tbody></table>")
            continue

        # Unordered list
        if re.match(r"^[-*+]\s+", stripped):
            items: list[str] = []
            while i < n and re.match(r"^\s*[-*+]\s+", lines[i]):
                item_txt = re.sub(r"^\s*[-*+]\s+", "", lines[i]).strip()
                items.append(f"<li>{_inline_md_to_html(item_txt)}</li>")
                i += 1
            out.append(f"<ul>{''.join(items)}</ul>")
            continue

        # Ordered list
        if re.match(r"^\d+\.\s+", stripped):
            items = []
            while i < n and re.match(r"^\s*\d+\.\s+", lines[i]):
                item_txt = re.sub(r"^\s*\d+\.\s+", "", lines[i]).strip()
                items.append(f"<li>{_inline_md_to_html(item_txt)}</li>")
                i += 1
            out.append(f"<ol>{''.join(items)}</ol>")
            continue

        # Paragraph
        para_lines: list[str] = []
        while i < n:
            cur = lines[i].strip()
            if (
                not cur
                or cur.startswith("```")
                or re.match(r"^#{1,4}\s+", cur)
                or re.match(r"^[-*+]\s+", cur)
                or re.match(r"^\d+\.\s+", cur)
                or re.fullmatch(r"[-*_]{3,}", cur)
            ):
                break
            para_lines.append(cur)
            i += 1
        out.append(f"<p>{'<br />'.join(_inline_md_to_html(p) for p in para_lines)}</p>")

    html_out = "\n".join(out)
    if "<p>" not in html_out and "<p " not in html_out:
        html_out = f"<p></p>\n{html_out}"
    return html_out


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
        *,
        as_user: str | None = None,
    ) -> Any:
        url = f"{self.base_url}/{path.lstrip('/')}"
        headers = {
            "Accept": "application/json",
        }
        if as_user and as_user.strip():
            # Keep's NoAuthVerifier reads JSON Bearer token {"tenant_id": ..., "user_id": ...}
            bearer_payload = json.dumps(
                {"tenant_id": DEFAULT_KEEP_TENANT_ID, "user_id": as_user.strip()}
            )
            headers["Authorization"] = f"Bearer {bearer_payload}"
        else:
            headers["X-API-KEY"] = self.api_key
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
        "domain": alert.get("domain") or "",
        "ioc_url": alert.get("ioc_url") or "",
        "file_hash": alert.get("file_hash") or "",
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


def _default_followup_webhook(payload: dict[str, Any]) -> bool:
    """Fire best-effort async POST to n8n Workflow 08 for follow-up incident investigation."""
    url = f"{DEFAULT_N8N_INTERNAL_URL}/webhook/soc-ai-investigate"
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Accept": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return 200 <= int(getattr(resp, "status", 200)) < 300
    except (urllib.error.URLError, TimeoutError, OSError):
        return False


def build_keep_mcp_server(
    client: KeepClient | None = None,
    *,
    followup_callback: Callable[[dict[str, Any]], bool] | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> MCPServer:
    """Build and return the configured MCPServer for Keep."""
    keep = client or KeepClient()
    dispatch_followup = followup_callback or _default_followup_webhook
    last_followup_by_incident: dict[str, float] = {}
    state_lock = threading.Lock()

    def _linked_fingerprints(iid: str) -> set[str]:
        try:
            enc_id = urllib.parse.quote(str(iid), safe="")
            linked_raw = keep.request("GET", f"/incidents/{enc_id}/alerts?limit=100&offset=0")
            linked_items = linked_raw.get("items", linked_raw) if isinstance(linked_raw, dict) else linked_raw
            return {
                str(a.get("fingerprint") or a.get("id") or "").strip()
                for a in (linked_items if isinstance(linked_items, list) else [])
                if isinstance(a, dict)
            }
        except (RuntimeError, ValueError, TypeError):
            return set()

    def _trigger_followup(iid: str, fps: list[str], *, enabled: bool) -> tuple[bool, bool]:
        """Return (triggered, debounced) enforcing FOLLOWUP_COOLDOWN_SECONDS per Incident."""
        if not enabled or not iid or not fps:
            return False, False
        with state_lock:
            now_ts = float(clock())
            prev = last_followup_by_incident.get(iid)
            if prev is not None and (now_ts - prev) < FOLLOWUP_COOLDOWN_SECONDS:
                return False, True
        ok = bool(
            dispatch_followup(
                {
                    "incident_id": iid,
                    "mode": "followup",
                    "new_fingerprints": fps,
                }
            )
        )
        if ok:
            with state_lock:
                last_followup_by_incident[iid] = float(clock())
        return ok, False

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
        """List grouped Incidents in Keep (newest first)."""
        limit = max(1, min(int(limit), 50))
        data = keep.request("GET", f"/incidents?limit={limit}&offset=0&sorting=-creation_time")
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
        """Create a Keep Incident and optionally attach related alert fingerprints to it.

        Deduplicates against open (firing/acknowledged) Incidents sharing the same name or any
        overlapping alert fingerprint so racing bursts never create duplicate Incidents.
        """
        clean_name = (name or "").strip()
        if not clean_name:
            return json.dumps({"error": "name is required"})
        sev = (severity or "high").strip().lower()
        if sev not in VALID_SEVERITIES:
            sev = "high"
        fps = [str(f).strip() for f in (alert_fingerprints or []) if str(f).strip()]

        # Dedup guard against racing bursts creating duplicate open Incidents
        with state_lock:
            try:
                existing_raw = keep.request("GET", "/incidents?limit=50&offset=0&sorting=-creation_time")
                existing_items = existing_raw.get("items", existing_raw) if isinstance(existing_raw, dict) else existing_raw
            except (RuntimeError, ValueError, TypeError):
                existing_items = []

            open_statuses = {"firing", "acknowledged"}
            name_l = clean_name.lower()
            fp_set = set(fps)
            dedup_match: dict[str, Any] | None = None
            dedup_existing_fps: set[str] = set()
            for cand in existing_items if isinstance(existing_items, list) else []:
                if not isinstance(cand, dict):
                    continue
                if str(cand.get("status") or "").lower() not in open_statuses:
                    continue
                cand_name = str(cand.get("user_generated_name") or cand.get("ai_generated_name") or "").strip().lower()
                if cand_name == name_l:
                    dedup_match = cand
                    if cand.get("id"):
                        dedup_existing_fps = _linked_fingerprints(str(cand["id"]))
                    break
                if fp_set and cand.get("id"):
                    linked_fps = _linked_fingerprints(str(cand["id"]))
                    if fp_set & linked_fps:
                        dedup_match = cand
                        dedup_existing_fps = linked_fps
                        break

            if dedup_match and dedup_match.get("id"):
                existing_id = str(dedup_match["id"])
                new_fps = [f for f in fps if f not in dedup_existing_fps]
                attached: list[str] = []
                if fps:
                    enc_existing = urllib.parse.quote(existing_id, safe="")
                    keep.request("POST", f"/incidents/{enc_existing}/alerts", fps)
                    attached = fps
                dedup_result = (existing_id, dedup_match, attached, new_fps)
            else:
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
                attached = []
                if inc_id:
                    last_followup_by_incident[str(inc_id)] = float(clock())
                    if fps:
                        enc_new = urllib.parse.quote(str(inc_id), safe="")
                        keep.request("POST", f"/incidents/{enc_new}/alerts", fps)
                        attached = fps
                dedup_result = None

        if dedup_result is not None:
            existing_id, dedup_match, attached, new_fps = dedup_result
            followup_triggered, followup_debounced = _trigger_followup(existing_id, new_fps, enabled=bool(new_fps))
            return json.dumps(
                {
                    "ok": True,
                    "deduplicated": True,
                    "incident_id": existing_id,
                    "name": dedup_match.get("user_generated_name") or clean_name,
                    "severity": dedup_match.get("severity") or sev,
                    "attached_fingerprints": attached,
                    "followup_triggered": followup_triggered,
                    "followup_debounced": followup_debounced,
                    "url": f"{DEFAULT_KEEP_PUBLIC_URL}/incidents/{existing_id}",
                },
                indent=2,
            )

        return json.dumps(
            {
                "ok": True,
                "deduplicated": False,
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
    def keep_attach_alerts_to_incident(
        incident_id: str,
        alert_fingerprints: list[str],
        trigger_investigation: bool = True,
    ) -> str:
        """Attach one or more alert fingerprints to an existing Keep Incident.

        When trigger_investigation is True (default), triggers an async incremental follow-up
        investigation in n8n Workflow 08 with a 20-second per-incident burst cooldown.
        """
        iid = (incident_id or "").strip()
        fps = [str(f).strip() for f in (alert_fingerprints or []) if str(f).strip()]
        if not iid or not fps:
            return json.dumps({"error": "incident_id and non-empty alert_fingerprints are required"})
        enc = urllib.parse.quote(iid, safe="")
        existing_fps = _linked_fingerprints(iid)
        new_fps = [f for f in fps if f not in existing_fps]
        res = keep.request("POST", f"/incidents/{enc}/alerts", fps)
        followup_triggered, followup_debounced = _trigger_followup(
            iid,
            new_fps,
            enabled=bool(trigger_investigation) and bool(new_fps),
        )
        return json.dumps(
            {
                "ok": True,
                "incident_id": iid,
                "attached_fingerprints": fps,
                "new_fingerprints": new_fps,
                "followup_triggered": followup_triggered,
                "followup_debounced": followup_debounced,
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
        verdict: str | None = None,
        confidence: str | None = None,
        author: str = DEFAULT_AI_AUTHOR,
    ) -> str:
        """Publish an AI Investigation Report as a rich HTML comment under the Incident's Activity tab.

        Posts strictly as the configured AI user (default: 'AI Investigator') and NEVER adds custom AI
        enrichment fields to the Incident header. Supports Markdown or sanitized HTML (headings, tables,
        clickable drilldown links, code blocks, collapsible <details>, and hosted <img src="https://...">).
        """
        iid = (incident_id or "").strip()
        raw_body = (report_markdown or "").strip()
        if not iid or not raw_body:
            return json.dumps({"error": "incident_id and report_markdown are required"})
        enc = urllib.parse.quote(iid, safe="")
        current = keep.request("GET", f"/incidents/{enc}")
        if not isinstance(current, dict):
            return json.dumps({"error": f"Incident '{iid}' not found"})

        cur_status = str(current.get("status") or "firing").lower()
        if cur_status not in VALID_STATUSES:
            cur_status = "firing"

        report_html = markdown_to_keep_html(raw_body)
        if verdict and verdict.strip():
            verdict_clean = html.escape(verdict.strip().upper())
            conf_clean = f" ({html.escape(confidence.strip())} confidence)" if confidence and confidence.strip() else ""
            ts_str = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
            header_html = f"<p><strong>Verdict:</strong> <code>{verdict_clean}</code>{conf_clean} &middot; <em>{ts_str}</em></p>"
            if verdict_clean not in report_html[:220]:
                report_html = f"{header_html}\n{report_html}"

        comment_author = (author or DEFAULT_AI_AUTHOR).strip() or DEFAULT_AI_AUTHOR
        comment_res = keep.request(
            "POST",
            f"/incidents/{enc}/comment",
            {"status": cur_status, "comment": report_html},
            as_user=comment_author,
        )

        return json.dumps(
            {
                "ok": True,
                "incident_id": iid,
                "author": comment_author,
                "url": f"{DEFAULT_KEEP_PUBLIC_URL}/incidents/{iid}/activity",
                "report_length": len(report_html),
                "format": "html",
                "comment_response": comment_res,
            },
            indent=2,
        )

    @mcp.tool()
    def keep_get_topology() -> str:
        """Fetch Keep's live service/host Topology nodes and directed dependencies."""
        raw = keep.request("GET", "/topology")
        services = raw if isinstance(raw, list) else []
        compact = [
            {
                "id": s.get("id"),
                "service": s.get("service"),
                "display_name": s.get("display_name"),
                "ip_address": s.get("ip_address"),
                "environment": s.get("environment"),
                "team": s.get("team"),
                "tags": s.get("tags") or [],
                "dependencies": s.get("dependencies") or [],
            }
            for s in services
            if isinstance(s, dict)
        ]
        return json.dumps({"count": len(compact), "services": compact}, indent=2)

    @mcp.tool()
    def keep_add_topology_link(
        source_service: str,
        target_service: str,
        protocol: str = "observed",
        source_ip: str | None = None,
        target_ip: str | None = None,
    ) -> str:
        """Add or ensure a directed host/service link in Keep's Topology map (e.g. lateral movement)."""
        src = (source_service or "").strip().lower().split(".", 1)[0]
        dst = (target_service or "").strip().lower().split(".", 1)[0]
        proto = (protocol or "observed").strip() or "observed"
        if not src or not dst or src == dst:
            return json.dumps({"error": "Distinct source_service and target_service are required"})

        raw = keep.request("GET", "/topology")
        services = raw if isinstance(raw, list) else []
        by_name = {
            str(s.get("service") or "").strip().lower(): s
            for s in services
            if isinstance(s, dict) and s.get("service")
        }

        def _ensure_node(name: str, ip: str | None) -> int:
            existing = by_name.get(name)
            if existing and existing.get("id") is not None:
                return int(existing["id"])
            payload: dict[str, Any] = {
                "service": name,
                "display_name": name,
                "environment": "homelab-soc",
                "team": "Tier-0 Protected" if is_tier0_protected(name) else "Discovered Host",
            }
            if ip and ip.strip():
                payload["ip_address"] = ip.strip()
            created = keep.request("POST", "/topology/service", payload)
            if isinstance(created, dict) and created.get("id") is not None:
                by_name[name] = created
                return int(created["id"])
            refreshed = keep.request("GET", "/topology")
            for item in refreshed if isinstance(refreshed, list) else []:
                if isinstance(item, dict) and str(item.get("service") or "").strip().lower() == name:
                    by_name[name] = item
                    return int(item["id"])
            raise RuntimeError(f"Failed to create topology node '{name}'")

        src_id = _ensure_node(src, source_ip)
        dst_id = _ensure_node(dst, target_ip)

        src_node = by_name.get(src) or {}
        for dep in src_node.get("dependencies") or []:
            if not isinstance(dep, dict):
                continue
            dep_sid = str(dep.get("serviceId") or dep.get("depends_on_service_id") or "")
            dep_name = str(dep.get("serviceName") or "").strip().lower()
            dep_proto = str(dep.get("protocol") or "").strip().lower()
            if (dep_sid == str(dst_id) or dep_name == dst) and dep_proto == proto.lower():
                return json.dumps(
                    {
                        "ok": True,
                        "already_exists": True,
                        "source": src,
                        "target": dst,
                        "protocol": proto,
                        "topology_url": f"{DEFAULT_KEEP_PUBLIC_URL}/topology",
                    },
                    indent=2,
                )

        res = keep.request(
            "POST",
            "/topology/dependency",
            {
                "service_id": src_id,
                "depends_on_service_id": dst_id,
                "protocol": proto,
            },
        )
        return json.dumps(
            {
                "ok": True,
                "already_exists": False,
                "source": src,
                "target": dst,
                "protocol": proto,
                "topology_url": f"{DEFAULT_KEEP_PUBLIC_URL}/topology",
                "response": res,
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

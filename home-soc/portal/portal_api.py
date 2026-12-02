"""Live telemetry, DFIR & operations API for the Homelab SOC Command Center Dashboard."""

from __future__ import annotations

import base64
import http.client
import http.cookiejar
import importlib.util
import json
import os
import re
import socket
import ssl
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any


def _load_soc_widgets():
    try:
        from . import soc_widgets  # type: ignore[import-not-found]
        return soc_widgets
    except ImportError:
        widget_path = Path(__file__).resolve().parent / "soc_widgets.py"
        spec = importlib.util.spec_from_file_location("soc_widgets", widget_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


def _load_workbench_db():
    try:
        from . import workbench_db  # type: ignore[import-not-found]
        return workbench_db
    except ImportError:
        db_path = Path(__file__).resolve().parent / "workbench_db.py"
        if not db_path.is_file():
            return None
        spec = importlib.util.spec_from_file_location("workbench_db", db_path)
        assert spec and spec.loader
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        return mod


_WB_DB = _load_workbench_db()
_SOC_WIDGETS = _load_soc_widgets()
render_ops_desk_html = _SOC_WIDGETS.render_ops_desk_html
render_pipeline_widget_html = _SOC_WIDGETS.render_pipeline_widget_html
render_radar_widget_html = _SOC_WIDGETS.render_radar_widget_html
render_cases_widget_html = _SOC_WIDGETS.render_cases_widget_html
render_alerts_widget_html = _SOC_WIDGETS.render_alerts_widget_html
render_iocs_widget_html = _SOC_WIDGETS.render_iocs_widget_html
render_playbooks_widget_html = _SOC_WIDGETS.render_playbooks_widget_html

ENV_PATH = Path("/srv/soc/.env")
GRR_BASE_URL = os.environ.get("SOC_GRR_API_URL", "http://127.0.0.1:8899").rstrip("/")
GRR_PUBLIC_URL = os.environ.get("SOC_GRR_PUBLIC_URL", "https://grr.frenzel.lol").rstrip("/")
KEEP_BASE_URL = os.environ.get("SOC_KEEP_API_URL", "http://127.0.0.1:8470").rstrip("/")
KEEP_PUBLIC_URL = "https://keep.frenzel.lol/alerts/feed"
KEEP_API_KEY = os.environ.get("SOC_KEEP_API_KEY", "keep-noauth")
RANGECTL_BIN = "/root/homelab/home-soc/.venv/bin/rangectl"
PURPLE_BIN = "/root/homelab/home-soc/.venv/bin/soc-purple"
PURPLE_RUNS_JSONL = Path("/srv/soc/data/purple-runs.jsonl")
SIGMA_DIR = (
    Path("/root/soc-detections/sigma")
    if Path("/root/soc-detections/sigma").is_dir()
    else Path("/root/homelab/home-soc/rules/sigma")
)
GDRIVE_HUNT_DIR = Path("/srv/gdrive/hunt-reports")
COLAB_TRAIN_TOKEN_PATH = Path("/etc/colab-train/token")

ALLOWED_PURPLE_CAMPAIGNS: dict[str, dict[str, str]] = {
    "quick_smoke": {
        "id": "quick_smoke",
        "name": "Quick SOC Smoke (4 Techniques)",
        "desc": "AD LDAP Recon, AD CS ESC8, WinRM Lateral, Linux Secret Exfil",
    },
    "ad_killchain_safe": {
        "id": "ad_killchain_safe",
        "name": "Nov-28 AD Kill-Chain Safe (5 Techniques)",
        "desc": "LDAP Recon, AD CS ESC8, Kerberos KDC, WinRM Lateral, SMB ADMIN$",
    },
    "linux_ebpf_exfil": {
        "id": "linux_ebpf_exfil",
        "name": "Linux Exfil & Persistence (2 Techniques)",
        "desc": "Linux .env Exfil Canary + Cron Persistence Canary on lin-srv01",
    },
    "windows_behavioral": {
        "id": "windows_behavioral",
        "name": "Windows & AD Behavioral Suite (6 Techniques)",
        "desc": "AD LDAP, AD CS ESC8, Kerberos, WinRM, SMB Admin Share, WinRM/PCAP Canary",
    },
    "full_soc_validation": {
        "id": "full_soc_validation",
        "name": "Full SOC ATT&CK Validation (7 Techniques)",
        "desc": "All allowlisted AD, Network IDS, and Linux endpoint validations",
    },
}

_PURPLE_RUN_LOCK = threading.Lock()
_PURPLE_ACTIVE: dict[str, Any] = {"running": False, "campaign_id": "", "started_at": "", "last_error": ""}

CACHE_TTL_SEC = 8.0
OPS_CACHE_TTL_SEC = 15.0
HOSTS_CACHE_TTL_SEC = 25.0

_CACHE_LOCK = threading.Lock()
_CACHE_DATA: dict[str, Any] = {}
_CACHE_TS = 0.0

_OPS_CACHE_LOCK = threading.Lock()
_OPS_CACHE_DATA: dict[str, Any] = {}
_OPS_CACHE_TS = 0.0

_HOSTS_CACHE_LOCK = threading.Lock()
_HOSTS_CACHE_DATA: list[dict[str, Any]] = []
_HOSTS_CACHE_TS = 0.0

_INSECURE_SSL = ssl.create_default_context()
_INSECURE_SSL.check_hostname = False
_INSECURE_SSL.verify_mode = ssl.CERT_NONE

ALLOWED_GRR_FLOWS: frozenset[str] = frozenset(
    {
        "ListProcesses",
        "Netstat",
        "Interrogate",
        "CollectDistroInfo",
        "CollectHardwareInfo",
        "CollectInstalledSoftware",
        "ListRunningServices",
        "ListNamedPipesFlow",
    }
)
_GRR_CLIENT_ID_RE = re.compile(r"^C\.[0-9a-fA-F]{16}$")
_GRR_FLOW_ID_RE = re.compile(r"^[0-9a-fA-F]{8,32}$")

MITRE_TACTIC_ORDER: list[str] = [
    "Initial Access",
    "Execution",
    "Persistence",
    "Privilege Escalation",
    "Defense Evasion",
    "Credential Access",
    "Discovery",
    "Lateral Movement",
    "Collection",
    "Command and Control",
    "Exfiltration",
    "Impact",
]

RANGE_VMS: list[dict[str, str]] = [
    {
        "name": "win-dc01",
        "ip": "10.66.66.10",
        "os": "Windows Server",
        "role": "AD Domain Controller (corp.soc.lab)",
        "protocol": "RDP",
        "guac_url": "https://range.frenzel.lol/guacamole/#/client/MQBjAHBvc3RncmVzcWw",
    },
    {
        "name": "win-ws01",
        "ip": "10.66.66.11",
        "os": "Windows 11 / Server",
        "role": "Domain Workstation",
        "protocol": "RDP",
        "guac_url": "https://range.frenzel.lol/guacamole/#/client/MgBjAHBvc3RncmVzcWw",
    },
    {
        "name": "lin-srv01",
        "ip": "10.66.66.12",
        "os": "Ubuntu 24.04",
        "role": "Linux eBPF / App Target",
        "protocol": "SSH",
        "guac_url": "https://range.frenzel.lol/guacamole/#/client/MwBjAHBvc3RncmVzcWw",
    },
    {
        "name": "purple-01",
        "ip": "10.66.66.50",
        "os": "Ubuntu 24.04",
        "role": "Purple-Team / Adversary Box",
        "protocol": "SSH",
        "guac_url": "https://range.frenzel.lol/guacamole/#/client/NABjAHBvc3RncmVzcWw",
    },
]


def _load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    if ENV_PATH.exists():
        for raw in ENV_PATH.read_text(encoding="utf-8").splitlines():
            line = raw.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            k, v = line.split("=", 1)
            env[k.strip()] = v.strip().strip('"').strip("'")
    return env


def _strip_grr_xssi(body: str) -> dict[str, Any]:
    raw = body.lstrip()
    if raw.startswith(")]}'"):
        raw = raw.split("\n", 1)[1] if "\n" in raw else ""
    if not raw.strip():
        return {}
    try:
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else {"data": parsed}
    except (ValueError, TypeError):
        return {}


def _us_to_iso(raw_us: Any) -> str:
    try:
        val = int(raw_us)
        if val <= 0:
            return ""
        return datetime.fromtimestamp(val / 1_000_000.0, tz=UTC).isoformat()
    except (ValueError, TypeError, OSError):
        return ""


def _http_get(
    url: str,
    *,
    timeout: float = 3.0,
    basic_auth: tuple[str, str] | None = None,
    headers: dict[str, str] | None = None,
    insecure: bool = False,
    max_bytes: int = 524288,
) -> tuple[int, str]:
    req = urllib.request.Request(url, method="GET")
    if basic_auth:
        tok = base64.b64encode(f"{basic_auth[0]}:{basic_auth[1]}".encode()).decode()
        req.add_header("Authorization", f"Basic {tok}")
    if headers:
        for k, v in headers.items():
            req.add_header(k, v)
    ctx = _INSECURE_SSL if insecure else None
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            return resp.status, resp.read(max_bytes).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(65536).decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, ""


def _http_post_json(
    url: str,
    payload: dict[str, Any],
    *,
    timeout: float = 4.0,
    headers: dict[str, str] | None = None,
    max_bytes: int = 524288,
) -> tuple[int, str]:
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers=hdrs,
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.status, resp.read(max_bytes).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(65536).decode("utf-8", errors="replace")
    except (urllib.error.URLError, TimeoutError, OSError):
        return 0, ""


def _elastic_headers(env: dict[str, str]) -> dict[str, str]:
    api_key = env.get("ELASTIC_API_KEY", "")
    if not api_key:
        return {}
    return {"Authorization": f"ApiKey {api_key}", "kbn-xsrf": "true"}


def _check_elastic(env: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {"ok": False, "alerts_count": 0, "rules_count": 0, "ecs_docs": 0}
    headers = _elastic_headers(env)
    if not headers:
        return out

    code, body = _http_get("http://192.168.178.130:9200/_cluster/health", headers=headers)
    if code == 200 and ('"green"' in body or '"yellow"' in body):
        out["ok"] = True

    c_alerts, b_alerts = _http_get("http://192.168.178.130:9200/.alerts-security.alerts-default/_count", headers=headers)
    if c_alerts == 200:
        try:
            out["alerts_count"] = int(json.loads(b_alerts).get("count", 0))
        except (ValueError, TypeError):
            out["alerts_count"] = 0

    c_docs, b_docs = _http_get("http://192.168.178.130:9200/logs-*/_count", headers=headers)
    if c_docs == 200:
        try:
            out["ecs_docs"] = int(json.loads(b_docs).get("count", 0))
        except (ValueError, TypeError):
            out["ecs_docs"] = 0

    c_rules, b_rules = _http_get("http://127.0.0.1:5601/api/detection_engine/rules/_find?per_page=1", headers=headers)
    if c_rules == 200:
        try:
            out["rules_count"] = int(json.loads(b_rules).get("total", 0))
        except (ValueError, TypeError):
            out["rules_count"] = 0
    return out


def _check_nocobase(env: dict[str, str] | None = None) -> dict[str, Any]:
    if _WB_DB is not None:
        counts = _WB_DB.get_workbench_counts()
        if counts.get("ok"):
            return counts
    return {"ok": False, "cases_count": 0, "alerts_count": 0, "runs_count": 0}


def _check_keep(base_url: str | None = None, api_key: str | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "firing_count": 0,
        "total_count": 0,
        "url": KEEP_PUBLIC_URL,
    }
    base = (base_url or KEEP_BASE_URL).rstrip("/")
    key = (api_key or KEEP_API_KEY).strip() or "keep-noauth"
    code, body = _http_get(
        f"{base}/alerts",
        timeout=2.5,
        headers={"X-API-KEY": key},
    )
    if code == 200:
        try:
            data = json.loads(body)
            alerts = data if isinstance(data, list) else (data.get("alerts") if isinstance(data, dict) else None)
            if isinstance(alerts, list):
                out["ok"] = True
                out["total_count"] = len(alerts)
                out["firing_count"] = sum(
                    1 for a in alerts if isinstance(a, dict) and str(a.get("status", "")).lower() == "firing"
                )
                return out
        except (ValueError, TypeError, AttributeError):
            pass

    hc, _ = _http_get(f"{base}/healthcheck", timeout=2.5)
    if hc == 200:
        out["ok"] = True
    return out


def _check_iris(env: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {"ok": False, "cases_count": 0, "alerts_count": 0}
    base = env.get("IRIS_URL", "http://127.0.0.1:8468").rstrip("/")
    insecure = base.startswith("https://")
    api_key = env.get("IRIS_API_KEY", "").strip()
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else None

    authenticated = False
    code, body = _http_get(f"{base}/api/versions", timeout=2.5, headers=headers, insecure=insecure)
    if code == 200:
        try:
            data = json.loads(body)
            if isinstance(data, dict) and (data.get("status") == "success" or "data" in data):
                out["ok"] = True
                authenticated = bool(api_key)
        except (ValueError, TypeError):
            if "iris" in body.lower() or "csrf_token" in body.lower():
                out["ok"] = True

    if not out["ok"]:
        lc, lbody = _http_get(f"{base}/login", timeout=2.5, insecure=insecure)
        if lc in (200, 302) and (
            lc == 302 or "iris" in lbody.lower() or "csrf_token" in lbody.lower() or "login" in lbody.lower()
        ):
            out["ok"] = True

    if authenticated and headers:
        cc, cbody = _http_get(f"{base}/manage/cases/list", timeout=2.5, headers=headers, insecure=insecure)
        if cc == 200:
            try:
                cdata = json.loads(cbody).get("data")
                if isinstance(cdata, list):
                    out["cases_count"] = sum(
                        1
                        for c in cdata
                        if isinstance(c, dict)
                        and not c.get("close_date")
                        and str(c.get("state_name") or "").lower() != "closed"
                    )
                elif isinstance(cdata, dict):
                    cases_list = cdata.get("cases") or cdata.get("data") or []
                    if isinstance(cases_list, list):
                        out["cases_count"] = sum(
                            1
                            for c in cases_list
                            if isinstance(c, dict)
                            and not c.get("close_date")
                            and str(c.get("state_name") or "").lower() != "closed"
                        )
            except (ValueError, TypeError, AttributeError):
                pass

        ac, abody = _http_get(f"{base}/alerts/filter?per_page=1", timeout=2.5, headers=headers, insecure=insecure)
        if ac == 200:
            try:
                adata = json.loads(abody).get("data")
                if isinstance(adata, dict):
                    if adata.get("total") is not None:
                        out["alerts_count"] = int(adata["total"])
                    elif isinstance(adata.get("alerts"), list):
                        out["alerts_count"] = len(adata["alerts"])
                elif isinstance(adata, list):
                    out["alerts_count"] = len(adata)
            except (ValueError, TypeError, AttributeError):
                pass

    return out


def _extract_iris_csrf(html: str) -> str:
    m = re.search(
        r'<input[^>]*\bname=["\']csrf_token["\'][^>]*\bvalue=["\']([^"\']+)["\']',
        html,
        re.IGNORECASE,
    )
    if m:
        return m.group(1)
    m = re.search(
        r'<input[^>]*\bvalue=["\']([^"\']+)["\'][^>]*\bname=["\']csrf_token["\']',
        html,
        re.IGNORECASE,
    )
    return m.group(1) if m else ""


def _normalize_secure_cookie(raw_cookie: str) -> str:
    parts = [p.strip() for p in raw_cookie.split(";") if p.strip()]
    if not parts:
        return ""
    name_val = parts[0]
    attrs: list[str] = []
    has_httponly = False
    for attr in parts[1:]:
        k = attr.split("=", 1)[0].strip().lower()
        if k in ("path", "domain", "secure", "samesite"):
            continue
        if k == "httponly":
            has_httponly = True
            continue
        attrs.append(attr)
    if has_httponly:
        attrs.append("HttpOnly")
    attrs.extend(["Path=/", "Secure", "SameSite=Lax"])
    return "; ".join([name_val, *attrs])


def _check_n8n(env: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {"ok": False, "active_workflows": 0, "total_workflows": 0}
    code, body = _http_get("http://127.0.0.1:5678/healthz", timeout=2.5)
    if code != 200 or '"ok"' not in body:
        return out
    out["ok"] = True
    api_key = env.get("N8N_API_KEY", "")
    if api_key:
        req = urllib.request.Request(
            "http://127.0.0.1:5678/api/v1/workflows?limit=50",
            headers={"X-N8N-API-KEY": api_key},
            method="GET",
        )
        try:
            with urllib.request.urlopen(req, timeout=2.5) as resp:
                wfs = json.loads(resp.read().decode("utf-8")).get("data", [])
                out["total_workflows"] = len(wfs)
                out["active_workflows"] = sum(1 for w in wfs if w.get("active"))
        except (urllib.error.URLError, TimeoutError, OSError, ValueError, TypeError):
            pass
    return out


def _check_grr() -> dict[str, Any]:
    out: dict[str, Any] = {
        "ok": False,
        "clients_count": 0,
        "online_count": 0,
        "engine": "grr",
        "ui_url": f"{GRR_PUBLIC_URL}/",
    }
    code, body = _http_get(f"{GRR_BASE_URL}/api/v2/clients?query=.", timeout=2.5)
    if code == 200:
        out["ok"] = True
        items = _strip_grr_xssi(body).get("items") or []
        now_us = int(time.time() * 1_000_000)
        out["clients_count"] = len(items)
        out["online_count"] = sum(
            1 for item in items if int(item.get("lastSeenAt") or 0) and (now_us - int(item.get("lastSeenAt") or 0)) < 600_000_000
        )
        return out
    code_root, _ = _http_get(f"{GRR_BASE_URL}/", timeout=2.5)
    out["ok"] = code_root in (200, 302, 307, 401)
    return out


def _check_code() -> dict[str, Any]:
    code, body = _http_get("http://100.81.76.81:8451/healthz", timeout=2.5)
    if code == 200:
        try:
            data = json.loads(body)
            st = str(data.get("status") or "ok")
            return {"ok": st in ("alive", "expired", "ok"), "status": "active" if st == "alive" else "online"}
        except (ValueError, TypeError):
            return {"ok": True, "status": "online"}
    code_root, _ = _http_get("http://100.81.76.81:8451/", timeout=2.5)
    ok = code_root in (200, 302, 307, 401)
    return {"ok": ok, "status": "online" if ok else "offline"}


def _check_guacamole() -> dict[str, Any]:
    code, _ = _http_get("http://192.168.178.130:8085/guacamole/", timeout=2.5)
    return {"ok": code == 200}


def _check_beszel() -> dict[str, Any]:
    code, _ = _http_get("http://127.0.0.1:8090/api/health", timeout=2.0)
    return {"ok": code == 200}


def _check_chat() -> dict[str, Any]:
    code, _ = _http_get("http://127.0.0.1:8450/health", timeout=2.0)
    return {"ok": code == 200}


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> Any:
        return None


class _VectrHTTPSConnection(http.client.HTTPSConnection):
    def connect(self) -> None:
        sock = socket.create_connection(("127.0.0.1", 8462), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname="vectr.frenzel.lol")


class _VectrHTTPSHandler(urllib.request.HTTPSHandler):
    def https_open(self, req: urllib.request.Request) -> http.client.HTTPResponse:
        return self.do_open(_VectrHTTPSConnection, req, context=self._context)


def _check_arkime() -> dict[str, Any]:
    code, _ = _http_get(
        "http://192.168.178.130:8005/",
        timeout=2.5,
        headers={"Remote-User": "philipp"},
    )
    viewer_ok = code in (200, 302)
    capture_ok = False
    try:
        proc = subprocess.run(
            [
                "ssh",
                "-o",
                "BatchMode=yes",
                "-o",
                "ConnectTimeout=2",
                "root@192.168.178.130",
                "systemctl is-active arkimecapture.service",
            ],
            capture_output=True,
            text=True,
            timeout=3.5,
            check=False,
        )
        capture_ok = proc.returncode == 0 and proc.stdout.strip() == "active"
    except (subprocess.SubprocessError, OSError):
        capture_ok = False
    return {"ok": viewer_ok and capture_ok, "viewer_ok": viewer_ok, "capture_ok": capture_ok}


def _check_opencti() -> dict[str, Any]:
    code, _ = _http_get("http://127.0.0.1:8463/", timeout=2.5)
    return {"ok": code == 200}


def _check_bloodhound() -> dict[str, Any]:
    code, _ = _http_get("http://127.0.0.1:8460/ui/", timeout=2.5)
    return {"ok": code == 200}


def _check_caldera() -> dict[str, Any]:
    code, _ = _http_get("http://127.0.0.1:8461/", timeout=2.5)
    return {"ok": code in (200, 302)}


def _check_cape() -> dict[str, Any]:
    code, _ = _http_get("http://192.168.178.130:8000/", timeout=2.5)
    return {"ok": code in (200, 302)}


def _check_colab_train() -> dict[str, Any]:
    out: dict[str, Any] = {"ok": False, "active_jobs": 0, "queued_jobs": 0, "active_hardware": []}
    code, _ = _http_get("http://127.0.0.1:8467/healthz", timeout=2.0)
    if code != 200:
        return out
    out["ok"] = True
    try:
        tok = COLAB_TRAIN_TOKEN_PATH.read_text(encoding="utf-8").strip() if COLAB_TRAIN_TOKEN_PATH.is_file() else ""
        if tok:
            jc, jb = _http_get("http://127.0.0.1:8467/api/jobs?limit=10", timeout=2.0, headers={"X-Ctrain-Token": tok})
            if jc == 200:
                jobs = json.loads(jb).get("jobs") or []
                active = [j for j in jobs if j.get("status") in ("ready", "running", "provisioning", "syncing", "installing")]
                queued = [j for j in jobs if j.get("status") == "queued"]
                out["active_jobs"] = len(active)
                out["queued_jobs"] = len(queued)
                out["active_hardware"] = [str(j.get("hardware") or "") for j in active if j.get("hardware")]
    except (OSError, ValueError, TypeError):
        pass
    return out


def _check_vectr() -> dict[str, Any]:
    try:
        conn = _VectrHTTPSConnection("vectr.frenzel.lol", 8462, timeout=2.5, context=_INSECURE_SSL)
        conn.request("GET", "/", headers={"Host": "vectr.frenzel.lol"})
        resp = conn.getresponse()
        resp.read(256)
        code = resp.status
        conn.close()
        return {"ok": code in (200, 302, 303)}
    except (OSError, http.client.HTTPException):
        return {"ok": False}


def _systemd_active(unit: str) -> bool:
    try:
        p = subprocess.run(
            ["systemctl", "is-active", unit],
            capture_output=True,
            text=True,
            timeout=2,
            check=False,
        )
        return p.stdout.strip() == "active"
    except (subprocess.SubprocessError, OSError):
        return False


def _fetch_ingestion_ops(env: dict[str, str]) -> dict[str, Any]:
    """Collect per-host Elastic (24h) vs ClickHouse OCSF ingestion parity and pipeline daemon states."""
    es_by_host: dict[str, int] = {}
    headers = _elastic_headers(env)
    if headers:
        code, body = _http_post_json(
            "http://192.168.178.130:9200/logs-*/_search",
            {
                "size": 0,
                "query": {"range": {"@timestamp": {"gte": "now-24h"}}},
                "aggs": {"by_host": {"terms": {"field": "host.name", "size": 15}}},
            },
            headers=headers,
            timeout=3.5,
        )
        if code == 200:
            try:
                for b in json.loads(body).get("aggregations", {}).get("by_host", {}).get("buckets", []):
                    es_by_host[str(b.get("key", ""))] = int(b.get("doc_count", 0))
            except ValueError:
                pass

    ch_by_host: dict[str, dict[str, Any]] = {}
    ch_pw = env.get("CLICKHOUSE_READER_PASSWORD", "")
    q = urllib.parse.quote(
        "SELECT host_name, count() AS rows, toString(max(time_dt)) AS latest "
        "FROM soc.ocsf_events GROUP BY host_name FORMAT JSON"
    )
    cc, cb = _http_get(
        f"http://192.168.178.130:8123/?query={q}",
        timeout=3.5,
        basic_auth=("soc_reader", ch_pw) if ch_pw else None,
    )
    if cc == 200:
        try:
            for r in json.loads(cb).get("data") or []:
                h = str(r.get("host_name") or "")
                if h:
                    ch_by_host[h] = {"rows": int(r.get("rows", 0)), "latest": str(r.get("latest") or "")}
        except ValueError:
            pass

    tracked_hosts = ["win-dc01", "win-ws01", "lin-srv01", "br-soc-range", "daybreak"]
    host_rows = []
    for h in tracked_hosts:
        es_24h = es_by_host.get(h, 0)
        ch_info = ch_by_host.get(h, {"rows": 0, "latest": ""})
        synced = ch_info["rows"] > 0 and (es_24h > 0 or h == "daybreak")
        host_rows.append(
            {
                "host": h,
                "elastic_24h": es_24h,
                "clickhouse_rows": ch_info["rows"],
                "clickhouse_latest": ch_info["latest"],
                "status": "synced" if synced else ("elastic_only" if es_24h > 0 else "idle"),
            }
        )

    tetragon_ok = False
    tq = urllib.parse.quote("SELECT count() AS c FROM soc.ocsf_events WHERE event_code = 'tetragon' FORMAT JSON")
    tc, tb = _http_get(
        f"http://192.168.178.130:8123/?query={tq}",
        timeout=2.5,
        basic_auth=("soc_reader", ch_pw) if ch_pw else None,
    )
    if tc == 200:
        try:
            tetragon_ok = int((json.loads(tb).get("data") or [{}])[0].get("c", 0)) > 0
        except (ValueError, IndexError, TypeError):
            tetragon_ok = False

    pipelines = [
        {"name": "Elastic -> ClickHouse OCSF Bridge", "unit": "elastic-to-ocsf.service", "ok": _systemd_active("elastic-to-ocsf.service")},
        {"name": "Elastic -> n8n SOAR Forwarder", "unit": "elastic-to-n8n.service", "ok": _systemd_active("elastic-to-n8n.service")},
        {"name": "OCSF Detector Bus", "unit": "soc-detector-bus.service", "ok": _systemd_active("soc-detector-bus.service")},
        {"name": "Cilium Tetragon eBPF (lin-srv01)", "unit": "tetragon.service", "ok": tetragon_ok},
        {"name": "20 TiB Drive Mount", "unit": "rclone-gdrive-soc.service", "ok": _systemd_active("rclone-gdrive-soc.service")},
    ]
    return {"hosts": host_rows, "pipelines": pipelines}


def _check_detector_bus() -> dict[str, Any]:
    code, body = _http_get("http://127.0.0.1:8905/healthz", timeout=2.5)
    if code == 200:
        try:
            data = json.loads(body)
            return {
                "ok": data.get("status") == "ok",
                "registered_plugins": data.get("registered_plugins", []),
                "recent_verdicts": int(data.get("recent_verdicts", 0)),
            }
        except (ValueError, TypeError):
            return {"ok": False, "registered_plugins": [], "recent_verdicts": 0}
    return {"ok": False, "registered_plugins": [], "recent_verdicts": 0}


def _check_clickhouse(env: dict[str, str]) -> dict[str, Any]:
    pw = env.get("CLICKHOUSE_READER_PASSWORD", "")
    query = urllib.parse.quote(
        "SELECT (SELECT count() FROM soc.ocsf_events) AS ev, "
        "(SELECT count() FROM soc.detector_verdicts) AS verd FORMAT JSON"
    )
    code, body = _http_get(
        f"http://192.168.178.130:8123/?query={query}",
        timeout=3.0,
        basic_auth=("soc_reader", pw) if pw else None,
    )
    if code == 200:
        try:
            row = json.loads(body)["data"][0]
            return {
                "ok": True,
                "ocsf_events": int(row["ev"]),
                "detector_verdicts": int(row["verd"]),
            }
        except (ValueError, KeyError, IndexError, TypeError):
            return {"ok": False, "ocsf_events": 0, "detector_verdicts": 0}
    return {"ok": False, "ocsf_events": 0, "detector_verdicts": 0}


def _check_gdrive() -> dict[str, Any]:
    p = Path("/srv/gdrive")
    try:
        if p.exists() and os.path.ismount(str(p)):
            st = os.statvfs(str(p))
            total_tb = round((st.f_blocks * st.f_frsize) / (1024**4), 2)
            free_tb = round((st.f_bavail * st.f_frsize) / (1024**4), 2)
            used_tb = round(max(0.0, total_tb - free_tb), 2)
            return {"ok": True, "total_tb": total_tb, "free_tb": free_tb, "used_tb": used_tb}
    except OSError:
        return {"ok": False, "total_tb": 0.0, "free_tb": 0.0, "used_tb": 0.0}
    return {"ok": False, "total_tb": 0.0, "free_tb": 0.0, "used_tb": 0.0}


def _check_range_eclipse() -> dict[str, Any]:
    vm_states: dict[str, str] = {}
    mode = "unknown"
    try:
        cmd = (
            "virsh list --all | awk 'NR>2 && NF>=3 {name=$2; $1=$2=\"\"; gsub(/^ +/, \"\", $0); print \"VM=\"name\":\"$0}'; "
            "nft list table inet soc_range 2>/dev/null | grep -q 'oifname \"eno1\" accept' && echo 'MODE=nat' || echo 'MODE=airgap'"
        )
        proc = subprocess.run(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=3", "root@192.168.178.130", cmd],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if proc.returncode == 0:
            for ln in proc.stdout.splitlines():
                if ln.startswith("VM=") and ":" in ln:
                    name, st = ln[3:].split(":", 1)
                    vm_states[name.strip()] = st.strip()
                elif ln.startswith("MODE="):
                    mode = ln.split("=", 1)[1].strip()
    except (subprocess.SubprocessError, OSError):
        mode = "unknown"

    vms = []
    for vm in RANGE_VMS:
        entry = dict(vm)
        entry["state"] = vm_states.get(vm["name"], "unknown")
        vms.append(entry)
    running = sum(1 for v in vms if v["state"] == "running")
    return {"mode": mode, "running": running, "total": len(vms), "vms": vms}


# ---------------------------------------------------------------------------
# Rich SOC Operations Telemetry Collectors (/api/ops)
# ---------------------------------------------------------------------------


def _extract_alert_mitre(src: dict[str, Any]) -> tuple[list[str], list[str]]:
    tactics: list[str] = []
    techniques: list[str] = []
    threats = (
        src.get("kibana.alert.rule.threat")
        or (src.get("kibana") or {}).get("alert", {}).get("rule", {}).get("threat")
        or []
    )
    if not isinstance(threats, list):
        return tactics, techniques
    for item in threats:
        if not isinstance(item, dict):
            continue
        tac = item.get("tactic") or {}
        if isinstance(tac, dict) and tac.get("name"):
            t = str(tac["name"])
            if t not in tactics:
                tactics.append(t)
        for tech in item.get("technique") or []:
            if isinstance(tech, dict) and tech.get("id"):
                tid = str(tech["id"])
                if tid not in techniques:
                    techniques.append(tid)
    return tactics, techniques


def _fetch_elastic_alerts_ops(env: dict[str, str]) -> dict[str, Any]:
    out: dict[str, Any] = {
        "total": 0,
        "by_severity": {"critical": 0, "high": 0, "medium": 0, "low": 0},
        "by_rule": [],
        "hourly_24h": [],
        "recent": [],
    }
    headers = _elastic_headers(env)
    if not headers:
        return out

    query = {
        "size": 25,
        "sort": [{"@timestamp": {"order": "desc"}}],
        "_source": [
            "@timestamp",
            "host.name",
            "message",
            "source.ip",
            "destination.ip",
            "destination.port",
            "kibana.alert.rule.name",
            "kibana.alert.severity",
            "kibana.alert.risk_score",
            "kibana.alert.workflow_status",
            "kibana.alert.url",
            "kibana.alert.rule.threat",
            "file.path",
            "suricata.eve.alert.signature",
        ],
        "aggs": {
            "by_severity": {"terms": {"field": "kibana.alert.severity", "size": 10}},
            "by_rule": {"terms": {"field": "kibana.alert.rule.name", "size": 10}},
            "last_24h": {
                "filter": {"range": {"@timestamp": {"gte": "now-24h"}}},
                "aggs": {
                    "hourly": {
                        "date_histogram": {
                            "field": "@timestamp",
                            "fixed_interval": "1h",
                            "min_doc_count": 0,
                            "extended_bounds": {"min": "now-23h/h", "max": "now/h"},
                        }
                    }
                },
            },
        },
    }
    code, body = _http_post_json(
        "http://192.168.178.130:9200/.alerts-security.alerts-default/_search",
        query,
        headers=headers,
        timeout=4.0,
    )
    if code != 200:
        return out
    try:
        data = json.loads(body)
    except ValueError:
        return out

    hits_obj = data.get("hits") or {}
    total_val = hits_obj.get("total", 0)
    out["total"] = int(total_val.get("value", 0)) if isinstance(total_val, dict) else int(total_val or 0)

    aggs = data.get("aggregations") or {}
    for b in (aggs.get("by_severity") or {}).get("buckets") or []:
        k = str(b.get("key", "")).lower()
        if k in out["by_severity"]:
            out["by_severity"][k] = int(b.get("doc_count", 0))

    out["by_rule"] = [
        {"rule": str(b.get("key", "")), "count": int(b.get("doc_count", 0))}
        for b in (aggs.get("by_rule") or {}).get("buckets") or []
    ]

    hourly_buckets = ((aggs.get("last_24h") or {}).get("hourly") or {}).get("buckets") or []
    out["hourly_24h"] = [
        {"ts": str(b.get("key_as_string", "")), "count": int(b.get("doc_count", 0))}
        for b in hourly_buckets
    ]

    recent = []
    for h in hits_obj.get("hits") or []:
        src = h.get("_source") or {}
        doc_id = str(h.get("_id", ""))
        idx = str(h.get("_index", ".internal.alerts-security.alerts-default-000001"))
        ka = (src.get("kibana") or {}).get("alert") or {}
        rule_name = str(
            src.get("kibana.alert.rule.name")
            or (ka.get("rule") or {}).get("name")
            or "Elastic Security Alert"
        )
        sev = str(src.get("kibana.alert.severity") or ka.get("severity") or "medium").lower()
        risk = int(src.get("kibana.alert.risk_score") or ka.get("risk_score") or 50)
        wf_status = str(src.get("kibana.alert.workflow_status") or ka.get("workflow_status") or "open")
        host_name = str((src.get("host") or {}).get("name") or "unknown")
        tactics, techniques = _extract_alert_mitre(src)
        kibana_url = str(
            src.get("kibana.alert.url")
            or ka.get("url")
            or (
                "https://elastic.frenzel.lol/app/security/alerts"
                f"?flyout=(preview:!(),right:(id:document-details-right,params:(id:'{doc_id}',indexName:{idx},scopeId:alerts-page)))"
            )
        )
        msg = str(
            (src.get("suricata") or {}).get("eve", {}).get("alert", {}).get("signature")
            or (src.get("file") or {}).get("path")
            or src.get("message")
            or ""
        )[:220]
        recent.append(
            {
                "id": doc_id,
                "timestamp": str(src.get("@timestamp") or ""),
                "rule_name": rule_name,
                "severity": sev,
                "risk_score": risk,
                "host_name": host_name,
                "workflow_status": wf_status,
                "mitre_techniques": techniques,
                "mitre_tactics": tactics,
                "message": msg,
                "kibana_url": kibana_url,
            }
        )
    out["recent"] = recent
    return out


def build_mitre_coverage(
    kibana_rules: list[dict[str, Any]],
    verified_techniques: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Build MITRE ATT&CK tactic/technique coverage matrix enriched with PurpleForge BAS validation."""
    verified_map = verified_techniques or {}
    tactic_map: dict[str, dict[str, dict[str, Any]]] = {t: {} for t in MITRE_TACTIC_ORDER}
    unmapped_rules: list[str] = []

    def _lookup_validation(tid: str) -> dict[str, Any] | None:
        if tid in verified_map:
            return verified_map[tid]
        # Match parent technique (e.g. T1021 matches T1021.006 if sub-technique verified)
        prefix = f"{tid}."
        matches = [v for k, v in verified_map.items() if k.startswith(prefix)]
        if not matches:
            return None
        for pref_status in ("detected", "detected_full", "detected_network_only", "telemetry_only", "missed"):
            hit = next((m for m in matches if m.get("status") == pref_status), None)
            if hit:
                return hit
        return matches[0]

    for rule in kibana_rules:
        rname = str(rule.get("name") or rule.get("rule_id") or "unnamed")
        sev = str(rule.get("severity") or "medium").lower()
        threats = rule.get("threat") or []
        matched_any = False
        if isinstance(threats, list):
            for th in threats:
                if not isinstance(th, dict):
                    continue
                tac_name = str((th.get("tactic") or {}).get("name") or "").strip()
                if not tac_name:
                    continue
                bucket = tactic_map.setdefault(tac_name, {})
                techs = th.get("technique") or []
                if not techs:
                    tid = f"{tac_name[:3].upper()}-GEN"
                    entry = bucket.setdefault(tid, {"id": tid, "name": tac_name, "rules": [], "max_severity": sev})
                    if rname not in entry["rules"]:
                        entry["rules"].append(rname)
                    matched_any = True
                for tech in techs:
                    if not isinstance(tech, dict) or not tech.get("id"):
                        continue
                    tid = str(tech["id"])
                    tname = str(tech.get("name") or tid)
                    entry = bucket.setdefault(tid, {"id": tid, "name": tname, "rules": [], "max_severity": sev})
                    if rname not in entry["rules"]:
                        entry["rules"].append(rname)
                    matched_any = True
                    for sub in tech.get("subtechnique") or []:
                        if isinstance(sub, dict) and sub.get("id"):
                            sid = str(sub["id"])
                            sname = str(sub.get("name") or sid)
                            sentry = bucket.setdefault(sid, {"id": sid, "name": sname, "rules": [], "max_severity": sev})
                            if rname not in sentry["rules"]:
                                sentry["rules"].append(rname)
        if not matched_any:
            unmapped_rules.append(rname)

    columns = []
    total_techniques: set[str] = set()
    verified_count = 0
    for tac in MITRE_TACTIC_ORDER:
        tech_list = sorted(tactic_map.get(tac, {}).values(), key=lambda x: (-len(x["rules"]), x["id"]))
        rendered_techs = []
        for t in tech_list:
            total_techniques.add(t["id"])
            val = _lookup_validation(t["id"])
            v_status = "untested"
            v_mttd = None
            v_tested = ""
            if val:
                raw_st = str(val.get("status") or "")
                if raw_st in ("detected", "detected_full"):
                    v_status = "verified"
                    verified_count += 1
                elif raw_st == "detected_network_only":
                    v_status = "network_only"
                elif raw_st == "telemetry_only":
                    v_status = "telemetry_only"
                elif raw_st == "missed":
                    v_status = "missed"
                v_mttd = val.get("mttd_sec")
                v_tested = str(val.get("last_tested") or "")
            rendered_techs.append(
                {
                    "id": t["id"],
                    "name": t["name"],
                    "rules_count": len(t["rules"]),
                    "rules": t["rules"],
                    "max_severity": t["max_severity"],
                    "validation_status": v_status,
                    "last_mttd_sec": v_mttd,
                    "last_tested": v_tested,
                }
            )
        columns.append({"tactic": tac, "techniques": rendered_techs})

    sigma_files = sorted(p.name for p in SIGMA_DIR.glob("*.yml")) if SIGMA_DIR.is_dir() else []
    return {
        "enabled_rules_count": len(kibana_rules),
        "covered_techniques_count": len(total_techniques),
        "verified_techniques_count": verified_count,
        "covered_tactics_count": sum(1 for c in columns if c["techniques"]),
        "sigma_rules_count": len(sigma_files),
        "unmapped_rules_count": len(unmapped_rules),
        "tactics": columns,
    }


def _load_purple_runs_from_clickhouse(limit: int = 12) -> list[dict[str, Any]]:
    env = _load_env()
    pw = env.get("CLICKHOUSE_WRITER_PASSWORD") or os.environ.get("CLICKHOUSE_WRITER_PASSWORD", "")
    if not pw:
        return []
    auth = base64.b64encode(f"soc_writer:{pw}".encode()).decode("ascii")
    sql = f"SELECT summary_json FROM soc.purple_runs ORDER BY recorded_dt DESC LIMIT {int(limit)} FORMAT TSVRaw"
    req = urllib.request.Request(
        "http://192.168.178.130:8123/",
        data=sql.encode("utf-8"),
        headers={"Authorization": f"Basic {auth}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=3.0) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
    except (urllib.error.URLError, TimeoutError, OSError):
        return []
    out: list[dict[str, Any]] = []
    for ln in raw.splitlines():
        ln = ln.strip()
        if not ln:
            continue
        try:
            out.append(json.loads(ln))
        except ValueError:
            continue
    return out


def _fetch_purple_ops() -> dict[str, Any]:
    runs: list[dict[str, Any]] = _load_purple_runs_from_clickhouse(limit=12)
    seen_ids = {str(r.get("run_id") or "") for r in runs}
    try:
        if PURPLE_RUNS_JSONL.exists():
            lines = [ln.strip() for ln in PURPLE_RUNS_JSONL.read_text(encoding="utf-8").splitlines() if ln.strip()]
            for ln in reversed(lines[-12:]):
                try:
                    item = json.loads(ln)
                    rid = str(item.get("run_id") or "")
                    if rid and rid not in seen_ids:
                        runs.append(item)
                        seen_ids.add(rid)
                except ValueError:
                    continue
    except OSError:
        pass
    runs.sort(key=lambda r: str(r.get("started_at") or ""), reverse=True)
    runs = runs[:12]

    verified_techniques: dict[str, dict[str, Any]] = {}
    for r in reversed(runs):
        for s in r.get("steps") or []:
            tid = str(s.get("technique_id") or "").upper()
            if not tid:
                continue
            mttd = s.get("siem_mttd_sec")
            if mttd is None:
                mttd = s.get("bus_mttd_sec")
            if mttd is None:
                mttd = s.get("telemetry_mttd_sec")
            verified_techniques[tid] = {
                "status": s.get("status"),
                "mttd_sec": mttd,
                "last_tested": s.get("finished_at") or r.get("finished_at") or "",
                "matched_rules": s.get("matched_rules") or [],
                "target_host": s.get("target_host") or "",
            }

    with _PURPLE_RUN_LOCK:
        active = dict(_PURPLE_ACTIVE)

    return {
        "active": active,
        "latest_run": runs[0] if runs else None,
        "recent_runs": runs[:8],
        "verified_techniques": verified_techniques,
        "campaigns": list(ALLOWED_PURPLE_CAMPAIGNS.values()),
    }


def start_purple_campaign_async(campaign_id: str) -> tuple[int, dict[str, Any]]:
    cid = campaign_id.strip()
    if cid not in ALLOWED_PURPLE_CAMPAIGNS:
        return 400, {
            "ok": False,
            "error": f"Unknown campaign_id {cid!r}",
            "allowed_campaigns": sorted(ALLOWED_PURPLE_CAMPAIGNS),
        }

    with _PURPLE_RUN_LOCK:
        if _PURPLE_ACTIVE.get("running"):
            return 409, {
                "ok": False,
                "error": f"Campaign {_PURPLE_ACTIVE.get('campaign_id')} is already running",
                "active": dict(_PURPLE_ACTIVE),
            }
        _PURPLE_ACTIVE.update(
            {
                "running": True,
                "campaign_id": cid,
                "started_at": datetime.now(UTC).isoformat(),
                "last_error": "",
            }
        )

    def _worker() -> None:
        err_msg = ""
        try:
            proc = subprocess.run(
                [PURPLE_BIN, "run", "--campaign", cid],
                capture_output=True,
                text=True,
                timeout=420,
                check=False,
            )
            if proc.returncode != 0:
                err_msg = (proc.stderr or proc.stdout or "soc-purple failed").strip()[:300]
        except (subprocess.SubprocessError, OSError) as exc:
            err_msg = str(exc)
        finally:
            with _PURPLE_RUN_LOCK:
                _PURPLE_ACTIVE["running"] = False
                _PURPLE_ACTIVE["last_error"] = err_msg
            invalidate_caches()

    threading.Thread(target=_worker, daemon=True).start()
    invalidate_caches()
    return 202, {"ok": True, "status": "running", "campaign_id": cid}


def _fetch_mitre_ops(
    env: dict[str, str],
    verified_techniques: dict[str, dict[str, Any]] | None = None,
) -> dict[str, Any]:
    headers = _elastic_headers(env)
    if not headers:
        return build_mitre_coverage([], verified_techniques=verified_techniques)
    code, body = _http_get(
        "http://127.0.0.1:5601/api/detection_engine/rules/_find?per_page=100&filter=alert.attributes.enabled:true",
        headers=headers,
        timeout=4.0,
        max_bytes=1048576,
    )
    if code != 200:
        return build_mitre_coverage([], verified_techniques=verified_techniques)
    try:
        rules = json.loads(body).get("data") or []
    except ValueError:
        rules = []
    return build_mitre_coverage(rules, verified_techniques=verified_techniques)


def _fetch_fleet_agents(env: dict[str, str]) -> dict[str, dict[str, Any]]:
    headers = _elastic_headers(env)
    if not headers:
        return {}
    code, body = _http_get("http://127.0.0.1:5601/api/fleet/agents?perPage=30", headers=headers, timeout=3.5)
    if code != 200:
        return {}
    out: dict[str, dict[str, Any]] = {}
    try:
        for item in json.loads(body).get("items") or []:
            meta = item.get("local_metadata") or {}
            host = str((meta.get("host") or {}).get("hostname") or "").lower()
            short = host.split(".")[0] if host else ""
            if short:
                out[short] = {
                    "status": str(item.get("status") or "unknown"),
                    "os": str((meta.get("os") or {}).get("name") or ""),
                    "last_checkin": str(item.get("last_checkin") or ""),
                    "agent_id": str(item.get("id") or ""),
                }
    except ValueError:
        pass
    return out


def _fetch_grr_clients_and_flows() -> dict[str, dict[str, Any]]:
    code, body = _http_get(f"{GRR_BASE_URL}/api/v2/clients?query=.", timeout=3.5)
    if code != 200:
        return {}
    items = _strip_grr_xssi(body).get("items") or []
    now_us = int(time.time() * 1_000_000)
    by_short: dict[str, dict[str, Any]] = {}

    def _fetch_flows(cid: str) -> list[dict[str, Any]]:
        fc, fb = _http_get(f"{GRR_BASE_URL}/api/v2/clients/{cid}/flows?count=5", timeout=2.5)
        if fc != 200:
            return []
        flows = []
        for f in _strip_grr_xssi(fb).get("items") or []:
            fid = str(f.get("flowId") or "")
            flows.append(
                {
                    "flow_id": fid,
                    "name": str(f.get("name") or ""),
                    "state": str(f.get("state") or "UNKNOWN"),
                    "started_at": _us_to_iso(f.get("startedAt")),
                    "last_active_at": _us_to_iso(f.get("lastActiveAt")),
                    "ui_url": f"{GRR_PUBLIC_URL}/v2/clients/{cid}/flows/{fid}",
                }
            )
        return flows

    with ThreadPoolExecutor(max_workers=4) as pool:
        flow_futures = {str(c.get("clientId") or ""): pool.submit(_fetch_flows, str(c.get("clientId") or "")) for c in items if c.get("clientId")}
        for item in items:
            cid = str(item.get("clientId") or "")
            os_info = item.get("osInfo") or {}
            fqdn = str(os_info.get("fqdn") or os_info.get("node") or "")
            short = fqdn.lower().split(".")[0] if fqdn else cid.lower()
            last_seen_us = int(item.get("lastSeenAt") or 0)
            online = (now_us - last_seen_us) < 600_000_000 if last_seen_us else False
            by_short[short] = {
                "client_id": cid,
                "fqdn": fqdn,
                "system": str(os_info.get("system") or ""),
                "release": str(os_info.get("release") or ""),
                "last_seen": _us_to_iso(last_seen_us),
                "online": online,
                "ui_url": f"{GRR_PUBLIC_URL}/v2/clients/{cid}",
                "recent_flows": flow_futures[cid].result() if cid in flow_futures else [],
            }
    return by_short


def _parse_host_probe_output(name: str, ip: str, output: str) -> dict[str, Any]:
    metrics: dict[str, Any] = {
        "name": name,
        "ip": ip,
        "ok": False,
        "uptime": "offline",
        "load_1m": 0.0,
        "cpu_cores": 1,
        "mem_used_gb": 0.0,
        "mem_total_gb": 0.0,
        "mem_pct": 0.0,
        "disk_used_gb": 0.0,
        "disk_total_gb": 0.0,
        "disk_pct": 0.0,
        "containers_running": 0,
        "containers_total": 0,
    }
    kv: dict[str, str] = {}
    for ln in output.splitlines():
        if "=" in ln:
            k, v = ln.split("=", 1)
            kv[k.strip()] = v.strip()
    if "LOAD" not in kv:
        return metrics
    metrics["ok"] = True
    metrics["uptime"] = kv.get("UPTIME", "up")
    try:
        metrics["load_1m"] = round(float(kv.get("LOAD", "0").split()[0]), 2)
    except (ValueError, IndexError):
        pass
    try:
        metrics["cpu_cores"] = max(1, int(kv.get("CORES", "1")))
    except ValueError:
        pass
    try:
        m_tot, m_used = [float(x) for x in kv.get("MEM", "0 0").split()[:2]]
        metrics["mem_total_gb"] = round(m_tot / 1024.0, 1)
        metrics["mem_used_gb"] = round(m_used / 1024.0, 1)
        metrics["mem_pct"] = round((m_used / m_tot) * 100.0, 1) if m_tot > 0 else 0.0
    except (ValueError, IndexError):
        pass
    try:
        d_tot, d_used, d_pct = kv.get("DISK", "0 0 0%").split()[:3]
        metrics["disk_total_gb"] = round(float(d_tot) / 1024.0, 1)
        metrics["disk_used_gb"] = round(float(d_used) / 1024.0, 1)
        metrics["disk_pct"] = float(d_pct.rstrip("%"))
    except (ValueError, IndexError):
        pass
    try:
        c_run, c_tot = [int(x) for x in kv.get("DOCKER", "0 0").split()[:2]]
        metrics["containers_running"] = c_run
        metrics["containers_total"] = c_tot
    except (ValueError, IndexError):
        pass
    return metrics


_HOST_PROBE_SH = (
    "echo LOAD=$(cut -d' ' -f1 /proc/loadavg); "
    "echo CORES=$(nproc); "
    "echo UPTIME=$(uptime -p | sed 's/^up //'); "
    "echo MEM=$(free -m | awk '/^Mem:/{print $2, $3}'); "
    "echo DISK=$(df -BM / | awk 'NR==2{gsub(/M/,\"\",$2); gsub(/M/,\"\",$3); print $2, $3, $5}'); "
    "echo DOCKER=$(docker ps -q 2>/dev/null | wc -l) $(docker ps -aq 2>/dev/null | wc -l)"
)


def _probe_single_host(name: str, ip: str, ssh_target: str | None) -> dict[str, Any]:
    cmd = ["bash", "-c", _HOST_PROBE_SH] if ssh_target is None else [
        "ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=3", ssh_target, _HOST_PROBE_SH
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=5, check=False)
        if proc.returncode == 0:
            return _parse_host_probe_output(name, ip, proc.stdout)
    except (subprocess.SubprocessError, OSError):
        pass
    return _parse_host_probe_output(name, ip, "")


def _collect_hosts_telemetry() -> list[dict[str, Any]]:
    global _HOSTS_CACHE_DATA, _HOSTS_CACHE_TS
    now = time.monotonic()
    with _HOSTS_CACHE_LOCK:
        if _HOSTS_CACHE_DATA and (now - _HOSTS_CACHE_TS) < HOSTS_CACHE_TTL_SEC:
            return _HOSTS_CACHE_DATA
    targets = [
        ("daybreak", "100.81.76.81", None),
        ("eclipse", "192.168.178.130", "root@192.168.178.130"),
        ("jumphost-vps", "31.70.110.25", "jumphost-vps"),
    ]
    with ThreadPoolExecutor(max_workers=3) as pool:
        futs = [pool.submit(_probe_single_host, n, ip, ssh) for n, ip, ssh in targets]
        res = [f.result() for f in futs]
    with _HOSTS_CACHE_LOCK:
        _HOSTS_CACHE_DATA = res
        _HOSTS_CACHE_TS = time.monotonic()
    return res


def _fetch_recent_verdicts() -> list[dict[str, Any]]:
    code, body = _http_get("http://127.0.0.1:8905/v1/verdicts?limit=12", timeout=2.5)
    if code != 200:
        return []
    try:
        return list(json.loads(body).get("verdicts") or [])
    except ValueError:
        return []


def _fetch_yara_status() -> dict[str, Any]:
    out: dict[str, Any] = {
        "active_state": "unknown",
        "last_run": "",
        "hits_count": None,
        "yara_rules": None,
        "feodo_ips": None,
        "urlhaus_domains": None,
    }
    try:
        p = subprocess.run(
            [
                "systemctl",
                "show",
                "soc-daily-yara-hunt.service",
                "--property=ActiveState,ExecMainExitTimestamp",
                "--no-pager",
            ],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        for ln in p.stdout.splitlines():
            if ln.startswith("ActiveState="):
                out["active_state"] = ln.split("=", 1)[1].strip()
            elif ln.startswith("ExecMainExitTimestamp="):
                out["last_run"] = ln.split("=", 1)[1].strip()
    except (subprocess.SubprocessError, OSError):
        pass

    try:
        j = subprocess.run(
            ["journalctl", "-u", "soc-daily-yara-hunt.service", "-n", "25", "--no-pager", "-o", "cat"],
            capture_output=True,
            text=True,
            timeout=3,
            check=False,
        )
        for ln in reversed(j.stdout.splitlines()):
            ln = ln.strip()
            if ln.startswith("{") and '"yara_rules"' in ln:
                summary = json.loads(ln)
                out["hits_count"] = summary.get("hits_count")
                out["yara_rules"] = summary.get("yara_rules")
                out["feodo_ips"] = summary.get("feodo_ips")
                out["urlhaus_domains"] = summary.get("urlhaus_domains")
                break
    except (subprocess.SubprocessError, OSError, ValueError):
        pass
    return out


def _collect_ops() -> dict[str, Any]:
    env = _load_env()
    purple = _fetch_purple_ops()
    with ThreadPoolExecutor(max_workers=9) as pool:
        f_alerts = pool.submit(_fetch_elastic_alerts_ops, env)
        f_mitre = pool.submit(_fetch_mitre_ops, env, purple.get("verified_techniques"))
        f_fleet = pool.submit(_fetch_fleet_agents, env)
        f_grr = pool.submit(_fetch_grr_clients_and_flows)
        f_range = pool.submit(_check_range_eclipse)
        f_hosts = pool.submit(_collect_hosts_telemetry)
        f_verdicts = pool.submit(_fetch_recent_verdicts)
        f_yara = pool.submit(_fetch_yara_status)
        f_ingest = pool.submit(_fetch_ingestion_ops, env)

        fleet_map = f_fleet.result()
        grr_map = f_grr.result()
        range_info = f_range.result()

        endpoints = []
        for vm in range_info.get("vms") or []:
            short = vm["name"].lower()
            endpoints.append(
                {
                    **vm,
                    "fleet": fleet_map.get(short) or {"status": "not_enrolled", "os": "", "last_checkin": ""},
                    "grr": grr_map.get(short),
                }
            )

        return {
            "timestamp": datetime.now(UTC).isoformat(),
            "alerts": f_alerts.result(),
            "mitre": f_mitre.result(),
            "purple": purple,
            "ingestion": f_ingest.result(),
            "endpoints": endpoints,
            "range_mode": range_info.get("mode", "unknown"),
            "hosts": f_hosts.result(),
            "verdicts": f_verdicts.result(),
            "yara": f_yara.result(),
            "allowed_grr_flows": sorted(ALLOWED_GRR_FLOWS),
        }


def get_cached_ops(*, force: bool = False) -> dict[str, Any]:
    global _OPS_CACHE_DATA, _OPS_CACHE_TS
    now = time.monotonic()
    if not force:
        with _OPS_CACHE_LOCK:
            if _OPS_CACHE_DATA and (now - _OPS_CACHE_TS) < OPS_CACHE_TTL_SEC:
                return _OPS_CACHE_DATA
    fresh = _collect_ops()
    with _OPS_CACHE_LOCK:
        _OPS_CACHE_DATA = fresh
        _OPS_CACHE_TS = time.monotonic()
    return fresh


def invalidate_caches() -> None:
    global _CACHE_TS, _OPS_CACHE_TS
    with _CACHE_LOCK:
        _CACHE_TS = 0.0
    with _OPS_CACHE_LOCK:
        _OPS_CACHE_TS = 0.0


# ---------------------------------------------------------------------------
# GRR Rapid Response Interactive Triage Helpers
# ---------------------------------------------------------------------------


def start_grr_triage_flow(client_id: str, flow_name: str) -> tuple[int, dict[str, Any]]:
    cid = client_id.strip()
    fname = flow_name.strip()
    if not _GRR_CLIENT_ID_RE.match(cid):
        return 400, {"ok": False, "error": f"Invalid GRR client_id: {cid!r}"}
    if fname not in ALLOWED_GRR_FLOWS:
        return 403, {
            "ok": False,
            "error": f"Flow {fname!r} is not in the read-only DFIR allowlist",
            "allowed_flows": sorted(ALLOWED_GRR_FLOWS),
        }

    jar = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))
    try:
        with opener.open(f"{GRR_BASE_URL}/api/v2/clients?query=.", timeout=5.0) as resp:
            resp.read(4096)
        csrf = next((c.value for c in jar if c.name == "csrftoken"), "")
        req = urllib.request.Request(
            f"{GRR_BASE_URL}/api/v2/clients/{cid}/flows",
            data=json.dumps({"flow": {"name": fname}}).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-CSRFToken": csrf},
            method="POST",
        )
        with opener.open(req, timeout=8.0) as resp:
            flow = _strip_grr_xssi(resp.read(262144).decode("utf-8", errors="replace"))
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 502, {"ok": False, "error": f"GRR API request failed: {exc}"}

    fid = str(flow.get("flowId") or "")
    invalidate_caches()
    return 200, {
        "ok": bool(fid),
        "client_id": cid,
        "flow_id": fid,
        "flow_name": str(flow.get("name") or fname),
        "state": str(flow.get("state") or "RUNNING"),
        "started_at": _us_to_iso(flow.get("startedAt")),
        "ui_url": f"{GRR_PUBLIC_URL}/v2/clients/{cid}/flows/{fid}",
    }


def fetch_grr_flow_results(client_id: str, flow_id: str, count: int = 40) -> tuple[int, dict[str, Any]]:
    cid = client_id.strip()
    fid = flow_id.strip()
    if not _GRR_CLIENT_ID_RE.match(cid) or not _GRR_FLOW_ID_RE.match(fid):
        return 400, {"ok": False, "error": "Invalid GRR client_id or flow_id"}
    capped = min(max(count, 1), 100)
    mc, mb = _http_get(f"{GRR_BASE_URL}/api/v2/clients/{cid}/flows/{fid}", timeout=4.0)
    if mc != 200:
        return 502, {"ok": False, "error": f"GRR flow lookup failed (HTTP {mc})"}
    meta = _strip_grr_xssi(mb)

    rc, rb = _http_get(
        f"{GRR_BASE_URL}/api/v2/clients/{cid}/flows/{fid}/results?count={capped}",
        timeout=5.0,
        max_bytes=1048576,
    )
    res_data = _strip_grr_xssi(rb) if rc == 200 else {}
    raw_items = res_data.get("items") or []

    rows: list[dict[str, Any]] = []
    for entry in raw_items:
        payload = entry.get("payload") if isinstance(entry, dict) else entry
        if not isinstance(payload, dict):
            rows.append({"summary": str(payload)})
            continue
        ptype = str(payload.get("@type") or "")
        if ptype.endswith(".Process"):
            cmdline = payload.get("cmdline") or []
            rows.append(
                {
                    "kind": "process",
                    "pid": payload.get("pid"),
                    "ppid": payload.get("ppid"),
                    "name": payload.get("name"),
                    "user": payload.get("username"),
                    "cmdline": " ".join(str(x) for x in cmdline)[:180] if isinstance(cmdline, list) else str(cmdline)[:180],
                    "exe": str(payload.get("exe") or ""),
                }
            )
        elif ptype.endswith(".NetworkConnection"):
            la = payload.get("localAddress") or {}
            ra = payload.get("remoteAddress") or {}
            rows.append(
                {
                    "kind": "connection",
                    "pid": payload.get("pid"),
                    "process": payload.get("processName") or "",
                    "state": payload.get("state") or "",
                    "local": f"{la.get('ip', '')}:{la.get('port', '')}" if la else "",
                    "remote": f"{ra.get('ip', '')}:{ra.get('port', '')}" if ra else "",
                }
            )
        else:
            compact = {k: v for k, v in payload.items() if k != "@type"}
            rows.append({"kind": ptype.rsplit(".", 1)[-1] or "record", "data": compact})

    return 200, {
        "ok": True,
        "client_id": cid,
        "flow_id": fid,
        "flow_name": str(meta.get("name") or ""),
        "state": str(meta.get("state") or "UNKNOWN"),
        "started_at": _us_to_iso(meta.get("startedAt")),
        "last_active_at": _us_to_iso(meta.get("lastActiveAt")),
        "total_count": int(res_data.get("totalCount") or len(rows)),
        "returned": len(rows),
        "results": rows,
        "ui_url": f"{GRR_PUBLIC_URL}/v2/clients/{cid}/flows/{fid}",
    }


def _collect_status() -> dict[str, Any]:
    env = _load_env()
    with ThreadPoolExecutor(max_workers=21) as pool:
        f_elastic = pool.submit(_check_elastic, env)
        f_keep = pool.submit(_check_keep)
        f_iris = pool.submit(_check_iris, env)
        f_ncb = pool.submit(_check_nocobase, env)
        f_n8n = pool.submit(_check_n8n, env)
        f_grr = pool.submit(_check_grr)
        f_code = pool.submit(_check_code)
        f_guac = pool.submit(_check_guacamole)
        f_beszel = pool.submit(_check_beszel)
        f_chat = pool.submit(_check_chat)
        f_bus = pool.submit(_check_detector_bus)
        f_ch = pool.submit(_check_clickhouse, env)
        f_gd = pool.submit(_check_gdrive)
        f_range = pool.submit(_check_range_eclipse)
        f_arkime = pool.submit(_check_arkime)
        f_opencti = pool.submit(_check_opencti)
        f_bh = pool.submit(_check_bloodhound)
        f_caldera = pool.submit(_check_caldera)
        f_cape = pool.submit(_check_cape)
        f_vectr = pool.submit(_check_vectr)
        f_colab = pool.submit(_check_colab_train)

        grr_res = f_grr.result()
        return {
            "timestamp": datetime.now(UTC).isoformat(),
            "services": {
                "elastic": f_elastic.result(),
                "keep": f_keep.result(),
                "iris": f_iris.result(),
                "nocobase": f_ncb.result(),
                "n8n": f_n8n.result(),
                "grr": grr_res,
                "code": f_code.result(),
                "guacamole": f_guac.result(),
                "beszel": f_beszel.result(),
                "chat": f_chat.result(),
                "detector_bus": f_bus.result(),
                "clickhouse": f_ch.result(),
                "gdrive": f_gd.result(),
                "arkime": f_arkime.result(),
                "opencti": f_opencti.result(),
                "bloodhound": f_bh.result(),
                "caldera": f_caldera.result(),
                "cape": f_cape.result(),
                "vectr": f_vectr.result(),
                "colab_train": f_colab.result(),
            },
            "range": f_range.result(),
        }


def get_cached_status(*, force: bool = False) -> dict[str, Any]:
    global _CACHE_DATA, _CACHE_TS
    now = time.monotonic()
    if not force:
        with _CACHE_LOCK:
            if _CACHE_DATA and (now - _CACHE_TS) < CACHE_TTL_SEC:
                return _CACHE_DATA
    fresh = _collect_status()
    with _CACHE_LOCK:
        _CACHE_DATA = fresh
        _CACHE_TS = time.monotonic()
    return fresh


_WORKBENCH_CACHE_LOCK = threading.Lock()
_WORKBENCH_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
WORKBENCH_CACHE_TTL_SEC = 5.0


def _wb_query(path: str) -> dict[str, Any]:
    """Query the local Postgres workbench collections directly without dead HTTP calls."""
    if _WB_DB is None:
        return {}
    clean = path.lstrip("/")
    resource, _, query_str = clean.partition("?")
    if ":" not in resource:
        return {}
    collection, action = resource.split(":", 1)
    query = urllib.parse.parse_qs(query_str, keep_blank_values=False)
    try:
        status, payload = _WB_DB.handle_nocobase_compat(
            method="GET",
            collection=collection,
            action=action,
            query=query,
            body=None,
        )
        return payload if status == 200 and isinstance(payload, dict) else {}
    except (OSError, RuntimeError, ValueError, TypeError, KeyError):
        return {}


def _n8n_get(n8n_key: str, path: str, timeout: float = 4.0) -> dict[str, Any]:
    if not n8n_key:
        return {}
    req = urllib.request.Request(
        f"http://127.0.0.1:5678/api/v1/{path.lstrip('/')}",
        headers={"X-N8N-API-KEY": n8n_key},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, TimeoutError, ValueError, OSError):
        return {}


def _fetch_workbench_live() -> dict[str, Any]:
    env = _load_env()
    n8n_key = env.get("N8N_API_KEY", "")

    with ThreadPoolExecutor(max_workers=10) as pool:
        f_ops = pool.submit(get_cached_ops, force=False)
        f_cases = pool.submit(_wb_query, "soc_cases:list?pageSize=200&sort[]=-id")
        f_alerts = pool.submit(_wb_query, "soc_alerts:list?pageSize=200&sort[]=-id")
        f_obs = pool.submit(_wb_query, "soc_observables:list?pageSize=120&sort[]=-id")
        f_actions = pool.submit(_wb_query, "soc_response_actions:list?pageSize=100&sort[]=-id")
        f_runs = pool.submit(_wb_query, "soc_automation_runs:list?pageSize=100&sort[]=-id")
        f_drills = pool.submit(_wb_query, "soc_drilldown_searches:list?pageSize=30")
        f_wfs = pool.submit(_n8n_get, n8n_key, "workflows?limit=50")
        f_execs = pool.submit(_n8n_get, n8n_key, "executions?status=running&limit=20")

        ops = f_ops.result()
        cases_resp = f_cases.result()
        alerts_resp = f_alerts.result()
        obs_resp = f_obs.result()
        actions_resp = f_actions.result()
        runs_resp = f_runs.result()
        drills_resp = f_drills.result()
        wfs_resp = f_wfs.result()
        execs_resp = f_execs.result()

    cases_rows = cases_resp.get("data") or []
    cases_total = int((cases_resp.get("meta") or {}).get("count", len(cases_rows)))
    open_cases = [c for c in cases_rows if c.get("status") != "closed"]
    escalated_cases = [c for c in open_cases if c.get("escalated")]
    triaged_cases = [c for c in cases_rows if c.get("ai_verdict") and c.get("ai_verdict") != "pending"]
    cases_by_status = {"new": 0, "triage": 0, "investigating": 0, "containment": 0, "closed": 0}
    cases_by_verdict: dict[str, int] = {}
    conf_vals: list[int] = []
    for c in cases_rows:
        st = str(c.get("status") or "new").lower()
        cases_by_status[st] = cases_by_status.get(st, 0) + 1
        vd = str(c.get("ai_verdict") or "pending").lower()
        cases_by_verdict[vd] = cases_by_verdict.get(vd, 0) + 1
        if c.get("ai_confidence"):
            try:
                conf_vals.append(int(c["ai_confidence"]))
            except (TypeError, ValueError):
                pass
    avg_conf = round(sum(conf_vals) / len(conf_vals)) if conf_vals else 0

    active_mitre: set[str] = set()
    for c in open_cases:
        for t in str(c.get("mitre_techniques") or "").split(","):
            t = t.strip().upper()
            if t:
                active_mitre.add(t)

    alerts_rows = alerts_resp.get("data") or []
    alerts_total = int((alerts_resp.get("meta") or {}).get("count", len(alerts_rows)))
    by_sev: dict[str, int] = {}
    by_src: dict[str, int] = {}
    by_host: dict[str, int] = {}
    rule_counts: dict[str, int] = {}
    open_alerts = 0
    recent_high_alerts: list[dict[str, Any]] = []
    for a in alerts_rows:
        sv = str(a.get("severity") or "medium").lower()
        by_sev[sv] = by_sev.get(sv, 0) + 1
        sr = str(a.get("source") or "elastic_security").lower()
        by_src[sr] = by_src.get(sr, 0) + 1
        hn = str(a.get("host_name") or "unknown").strip()
        if hn:
            by_host[hn] = by_host.get(hn, 0) + 1
        rn = str(a.get("rule_name") or a.get("title") or "Unknown Rule").strip()
        if rn:
            rule_counts[rn] = rule_counts.get(rn, 0) + 1
        ast = str(a.get("status") or "").lower()
        if ast in ("open", "escalated"):
            open_alerts += 1
            if len(recent_high_alerts) < 12:
                recent_high_alerts.append(
                    {
                        "id": a.get("id"),
                        "alert_uuid": a.get("alert_uuid"),
                        "severity": sv,
                        "status": ast,
                        "source": sr,
                        "rule_name": rn,
                        "host_name": hn,
                        "risk_score": a.get("risk_score"),
                        "kibana_url": a.get("kibana_url"),
                        "detected_at": a.get("detected_at"),
                    }
                )
        for t in str(a.get("mitre_techniques") or "").split(","):
            t = t.strip().upper()
            if t and ast in ("open", "escalated"):
                active_mitre.add(t)

    obs_rows = obs_resp.get("data") or []
    obs_total = int((obs_resp.get("meta") or {}).get("count", len(obs_rows)))
    obs_by_verdict: dict[str, int] = {}
    obs_by_type: dict[str, int] = {}
    for o in obs_rows:
        ov = str(o.get("verdict") or "unknown").lower()
        obs_by_verdict[ov] = obs_by_verdict.get(ov, 0) + 1
        ot = str(o.get("ioc_type") or "other").lower()
        obs_by_type[ot] = obs_by_type.get(ot, 0) + 1

    actions_rows = actions_resp.get("data") or []
    actions_total = int((actions_resp.get("meta") or {}).get("count", len(actions_rows)))
    pending_approvals = [a for a in actions_rows if a.get("status") == "pending_approval"]
    actions_by_status: dict[str, int] = {}
    for act in actions_rows:
        st = str(act.get("status") or "completed").lower()
        actions_by_status[st] = actions_by_status.get(st, 0) + 1

    runs_rows = runs_resp.get("data") or []
    runs_total = int((runs_resp.get("meta") or {}).get("count", len(runs_rows)))
    run_stats: dict[str, dict[str, Any]] = {}
    run_by_status = {"success": 0, "running": 0, "error": 0}
    for r in runs_rows:
        wf_name = str(r.get("workflow_name") or "Unknown")
        prefix = wf_name.split(" ", 1)[0]
        st = str(r.get("status") or "success").lower()
        run_by_status[st] = run_by_status.get(st, 0) + 1
        entry = run_stats.setdefault(prefix, {"count": 0, "success": 0, "error": 0, "durations": [], "last_summary": "", "last_status": st})
        entry["count"] += 1
        if st == "success":
            entry["success"] += 1
        elif st == "error":
            entry["error"] += 1
        if r.get("duration_ms"):
            try:
                entry["durations"].append(int(r["duration_ms"]))
            except (TypeError, ValueError):
                pass
        if not entry["last_summary"] and r.get("summary"):
            entry["last_summary"] = str(r["summary"])[:120]
    for entry in run_stats.values():
        durs = entry.pop("durations", [])
        entry["avg_ms"] = round(sum(durs) / len(durs)) if durs else 0

    wfs = [
        {"id": w.get("id"), "name": w.get("name"), "active": bool(w.get("active"))}
        for w in sorted((wfs_resp.get("data") or []), key=lambda x: str(x.get("name") or ""))
    ]
    running_execs = execs_resp.get("data") or []

    endpoints = ops.get("endpoints") or []
    grr_online = sum(1 for ep in endpoints if isinstance(ep.get("grr"), dict) and ep["grr"].get("online"))
    grr_hosts = [str(ep.get("name") or "") for ep in endpoints if ep.get("name")]

    yara_info = ops.get("yara") or {}
    return {
        "timestamp": datetime.now(UTC).isoformat(),
        "cases": {
            "total": cases_total,
            "open": len(open_cases),
            "escalated": len(escalated_cases),
            "triaged": len(triaged_cases),
            "avg_confidence": avg_conf,
            "by_status": cases_by_status,
            "by_verdict": cases_by_verdict,
            "recent": [
                {
                    "id": c.get("id"),
                    "case_key": c.get("case_key"),
                    "title": c.get("title"),
                    "status": c.get("status"),
                    "priority": c.get("priority"),
                    "escalated": bool(c.get("escalated")),
                    "ai_verdict": c.get("ai_verdict"),
                    "ai_confidence": c.get("ai_confidence"),
                    "host_name": c.get("host_name"),
                    "alert_count": c.get("alert_count"),
                }
                for c in open_cases[:8]
            ],
        },
        "alerts": {
            "total": alerts_total,
            "open": open_alerts,
            "by_severity": by_sev,
            "by_source": by_src,
            "by_host": sorted(by_host.items(), key=lambda kv: (-kv[1], kv[0]))[:8],
            "top_rules": sorted(rule_counts.items(), key=lambda kv: (-kv[1], kv[0]))[:8],
            "recent_high": recent_high_alerts,
        },
        "observables": {
            "total": obs_total,
            "by_verdict": obs_by_verdict,
            "by_type": obs_by_type,
            "recent": [
                {
                    "id": o.get("id"),
                    "ioc_type": o.get("ioc_type"),
                    "value": o.get("value"),
                    "verdict": o.get("verdict"),
                    "source_feed": o.get("source_feed"),
                    "host_name": o.get("host_name"),
                    "enrichment_summary": o.get("enrichment_summary"),
                    "kibana_drilldown_url": o.get("kibana_drilldown_url"),
                }
                for o in obs_rows[:12]
            ],
        },
        "pending_approvals": pending_approvals[:20],
        "response_actions_total": actions_total,
        "response_actions_by_status": actions_by_status,
        "recent_actions": actions_rows[:10],
        "recent_runs": runs_rows[:18],
        "drilldowns": drills_resp.get("data") or [],
        "n8n": {
            "active_count": sum(1 for w in wfs if w["active"]),
            "total_count": len(wfs),
            "running_count": len(running_execs),
            "total_runs": runs_total,
            "run_by_status": run_by_status,
            "run_stats": run_stats,
            "workflows": wfs,
        },
        "grr": {
            "online": grr_online,
            "total": len(endpoints) or 4,
            "hosts": grr_hosts,
        },
        "endpoints": endpoints,
        "mitre": ops.get("mitre") or {},
        "active_mitre_techniques": sorted(active_mitre),
        "range_mode": ops.get("range_mode") or "nat",
        "yara_rules": yara_info.get("yara_rules") or 5088,
    }


def get_cached_workbench_live(*, force: bool = False) -> dict[str, Any]:
    now = time.monotonic()
    with _WORKBENCH_CACHE_LOCK:
        if not force and _WORKBENCH_CACHE["data"] is not None and (now - _WORKBENCH_CACHE["ts"]) < WORKBENCH_CACHE_TTL_SEC:
            return _WORKBENCH_CACHE["data"]
    data = _fetch_workbench_live()
    with _WORKBENCH_CACHE_LOCK:
        _WORKBENCH_CACHE["ts"] = time.monotonic()
        _WORKBENCH_CACHE["data"] = data
    return data


def simulate_t1_alert(scenario: str) -> tuple[int, dict[str, Any]]:
    """Inject a realistic Purple-Team simulation alert into n8n Workflow 01."""
    ts = int(time.time())
    scen = (scenario or "kerberoast").strip().lower()
    catalog: dict[str, dict[str, Any]] = {
        "kerberoast": {
            "alert_id": f"sim-kerb-{ts}",
            "severity": "high",
            "host_name": "win-dc01.corp.soc.lab",
            "rule_name": "Suspicious Encoded PowerShell Kerberoasting Attempt",
            "summary": "[SIM] Encoded PowerShell Kerberoasting Burst on win-dc01",
            "description": "Simulated Purple-Team detection: Encoded PowerShell requesting RC4 TGS tickets (Event 4769) against corp.soc.lab AD DC win-dc01.",
            "risk_score": 82,
            "mitre_tactics": ["Credential Access", "Execution"],
            "mitre_techniques": ["T1558.003", "T1059.001"],
            "raw_alert": {"source": {"ip": "10.66.66.50"}, "destination": {"ip": "10.66.66.10"}, "event": {"module": "endpoint"}},
        },
        "lsass_c2": {
            "alert_id": f"sim-lsass-c2-{ts}",
            "severity": "critical",
            "host_name": "win-ws01",
            "rule_name": "LSASS Memory Credential Access & External C2 Callback",
            "summary": "Critical LSASS Memory Dump and Outbound C2 Beacon on win-ws01",
            "description": "High-confidence lsass.exe memory read followed by repeated HTTPS beaconing from win-ws01 (10.66.66.11) to external IP 185.220.101.1:443. Active lateral movement risk to win-dc01.",
            "risk_score": 98,
            "mitre_tactics": ["Credential Access", "Command and Control"],
            "mitre_techniques": ["T1003.001", "T1071.001"],
            "raw_alert": {"source": {"ip": "10.66.66.11"}, "destination": {"ip": "185.220.101.1"}, "event": {"module": "endpoint"}},
        },
        "ssh_brute": {
            "alert_id": f"sim-ssh-sudo-{ts}",
            "severity": "high",
            "host_name": "lin-srv01",
            "rule_name": "SSH Brute Force Followed by Root Sudo Escalation",
            "summary": "SSH Brute Force & Anomalous Sudo Shell on lin-srv01",
            "description": "42 failed SSH password attempts from 10.66.66.50 followed by an accepted root session and sudo /bin/bash execution on lin-srv01.",
            "risk_score": 85,
            "mitre_tactics": ["Credential Access", "Privilege Escalation"],
            "mitre_techniques": ["T1110.001", "T1548.003"],
            "raw_alert": {"source": {"ip": "10.66.66.50"}, "destination": {"ip": "10.66.66.12"}, "event": {"module": "system"}},
        },
        "benign_noise": {
            "alert_id": f"sim-benign-{ts}",
            "severity": "high",
            "host_name": "win-dc01",
            "rule_name": "[BENIGN] Routine Domain Machine Account Ticket Renewal",
            "summary": "[BENIGN] Routine WIN-DC01$ Machine Account Kerberos Renewal",
            "description": "[BENIGN] Scheduled routine machine-account service ticket renewal from ::1 on win-dc01 with zero suspicious processes or external connections.",
            "risk_score": 70,
            "mitre_tactics": ["Credential Access"],
            "mitre_techniques": ["T1558"],
            "raw_alert": {"source": {"ip": "127.0.0.1"}, "destination": {"ip": "10.66.66.10"}, "event": {"module": "windows"}},
        },
    }
    payload = catalog.get(scen, catalog["kerberoast"])
    req = urllib.request.Request(
        "http://127.0.0.1:5678/webhook/soc-elastic-alert",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15.0) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        with _WORKBENCH_CACHE_LOCK:
            _WORKBENCH_CACHE["ts"] = 0.0
        with _OPS_DESK_LOCK:
            _OPS_DESK_CACHE["ts"] = 0.0
        return 200, data
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return 502, {"ok": False, "error": f"Failed to trigger n8n intake webhook: {exc}"}


def lookup_ioc_live(term: str) -> tuple[int, dict[str, Any]]:
    """Query self-hosted OpenCTI GraphQL + ThreatFox + NVD + DuckDuckGo in parallel."""
    q = (term or "").strip()
    if not q:
        return 400, {"ok": False, "error": "Query term is required"}
    env = _load_env()
    opencti_token = env.get("OPENCTI_ADMIN_TOKEN") or env.get("SOC_OPENCTI_TOKEN", "")
    out: dict[str, Any] = {"ok": True, "query": q, "opencti": {}, "threatfox": {}, "nvd": {}, "web": {}}

    def _q_opencti() -> dict[str, Any]:
        if not opencti_token:
            return {"note": "OpenCTI token not configured"}
        req = urllib.request.Request(
            "http://100.81.76.81:8463/graphql",
            data=json.dumps(
                {
                    "query": """query($search: String) {
                      stixCyberObservables(search: $search, first: 6) {
                        edges { node { entity_type observable_value x_opencti_score x_opencti_description } }
                      }
                      indicators(search: $search, first: 6) {
                        edges { node { name pattern x_opencti_score valid_from } }
                      }
                      attackPatterns(search: $search, first: 4) {
                        edges { node { name x_mitre_id description } }
                      }
                    }""",
                    "variables": {"search": q},
                }
            ).encode("utf-8"),
            headers={"Authorization": f"Bearer {opencti_token}", "Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=7.0) as resp:
                d = (json.loads(resp.read().decode("utf-8")) or {}).get("data") or {}
            return {
                "observables": [e["node"] for e in (d.get("stixCyberObservables") or {}).get("edges") or []],
                "indicators": [e["node"] for e in (d.get("indicators") or {}).get("edges") or []],
                "attack_patterns": [
                    {"id": e["node"].get("x_mitre_id"), "name": e["node"].get("name"), "desc": str(e["node"].get("description") or "")[:200]}
                    for e in (d.get("attackPatterns") or {}).get("edges") or []
                ],
            }
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            return {"error": str(exc)}

    def _q_threatfox() -> dict[str, Any]:
        if not (re.match(r"^(?:\d{1,3}\.){3}\d{1,3}$", q) or re.match(r"^[a-fA-F0-9]{32,64}$", q) or re.match(r"^[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$", q)):
            return {"skipped": True}
        req = urllib.request.Request(
            "https://threatfox-api.abuse.ch/api/v1/",
            data=json.dumps({"query": "search_ioc", "search_term": q}).encode("utf-8"),
            headers={"Content-Type": "application/json", "User-Agent": "HomelabSOC/1.0"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=6.0) as resp:
                d = json.loads(resp.read().decode("utf-8"))
            hits = d.get("data") if isinstance(d.get("data"), list) else []
            return {"status": d.get("query_status"), "hits": hits[:4]}
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            return {"note": str(exc)}

    def _q_nvd() -> dict[str, Any]:
        m = re.search(r"CVE-\d{4}-\d{4,7}", q, re.IGNORECASE)
        if not m:
            return {"skipped": True}
        cve_id = m.group(0).upper()
        try:
            with urllib.request.urlopen(f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}", timeout=6.0) as resp:
                d = json.loads(resp.read().decode("utf-8"))
            vulns = d.get("vulnerabilities") or []
            if not vulns:
                return {"id": cve_id, "found": False}
            cve = vulns[0].get("cve") or {}
            desc = next((x.get("value", "") for x in (cve.get("descriptions") or []) if x.get("lang") == "en"), "")
            return {"id": cve.get("id"), "published": cve.get("published"), "description": desc[:450]}
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            return {"note": str(exc)}

    def _q_web() -> dict[str, Any]:
        try:
            url = f"https://api.duckduckgo.com/?q={urllib.parse.quote(q)}&format=json&no_html=1&skip_disambig=1"
            with urllib.request.urlopen(url, timeout=5.0) as resp:
                d = json.loads(resp.read().decode("utf-8"))
            return {
                "heading": d.get("Heading") or "",
                "abstract": str(d.get("AbstractText") or "")[:400],
                "url": d.get("AbstractURL") or "",
            }
        except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
            return {"note": str(exc)}

    with ThreadPoolExecutor(max_workers=4) as pool:
        f_octi = pool.submit(_q_opencti)
        f_tf = pool.submit(_q_threatfox)
        f_nvd = pool.submit(_q_nvd)
        f_web = pool.submit(_q_web)
        out["opencti"] = f_octi.result()
        out["threatfox"] = f_tf.result()
        out["nvd"] = f_nvd.result()
        out["web"] = f_web.result()
    return 200, out


_OPS_DESK_LOCK = threading.Lock()
_OPS_DESK_CACHE: dict[str, Any] = {"ts": 0.0, "data": None}
OPS_DESK_TTL_SEC = 2.5


def _parse_iso_age_sec(ts_str: str | None) -> int:
    if not ts_str:
        return 0
    try:
        dt = datetime.fromisoformat(str(ts_str))
        return max(0, int((datetime.now(UTC) - dt).total_seconds()))
    except ValueError:
        return 0


def _fetch_ops_desk() -> dict[str, Any]:
    env = _load_env()
    n8n_key = env.get("N8N_API_KEY", "")

    with ThreadPoolExecutor(max_workers=6) as pool:
        f_ops = pool.submit(get_cached_ops, force=False)
        f_cases = pool.submit(_wb_query, "soc_cases:list?pageSize=120&sort[]=-id")
        f_actions = pool.submit(_wb_query, "soc_response_actions:list?pageSize=80&sort[]=-id")
        f_runs = pool.submit(_wb_query, "soc_automation_runs:list?pageSize=120&sort[]=-id")
        f_execs = pool.submit(_n8n_get, n8n_key, "executions?status=running&limit=20")

        ops = f_ops.result()
        cases_rows = (f_cases.result().get("data") or [])
        actions_rows = (f_actions.result().get("data") or [])
        runs_rows = (f_runs.result().get("data") or [])
        running_execs = (f_execs.result().get("data") or [])

    cases_by_id = {c.get("id"): c for c in cases_rows if c.get("id") is not None}

    # Map latest Workflow 07 (T1 AI) run metadata per case_id
    t1_run_by_case: dict[Any, dict[str, Any]] = {}
    t1_working: list[dict[str, Any]] = []
    seen_working_cases: set[Any] = set()
    for r in runs_rows:
        wf = str(r.get("workflow_name") or "")
        if not wf.startswith("07"):
            continue
        cid = r.get("case_id")
        st = str(r.get("status") or "").lower()
        if st == "running":
            age = _parse_iso_age_sec(r.get("started_at") or r.get("createdAt"))
            # Ignore stale orphaned runs older than 10 minutes
            if age < 600:
                c = cases_by_id.get(cid) or {}
                if cid is not None:
                    seen_working_cases.add(cid)
                t1_working.append(
                    {
                        "run_id": r.get("id"),
                        "case_id": cid,
                        "case_key": c.get("case_key") or f"#{cid}",
                        "host_name": c.get("host_name") or "",
                        "title": c.get("title") or r.get("summary") or "Triaging case…",
                        "priority": c.get("priority") or "high",
                        "started_at": r.get("started_at") or r.get("createdAt"),
                        "elapsed_sec": age,
                        "n8n_url": r.get("n8n_url") or "",
                    }
                )
        elif cid is not None and cid not in t1_run_by_case:
            pj = r.get("payload_json") if isinstance(r.get("payload_json"), dict) else {}
            t1_run_by_case[cid] = {
                "duration_ms": r.get("duration_ms") or 0,
                "n8n_url": r.get("n8n_url") or "",
                "tools_used": pj.get("tools_used") or [],
                "t1_summary": pj.get("t1_summary") or "",
                "finished_at": r.get("finished_at") or r.get("updatedAt") or "",
            }

    # Also detect brand-new pending cases waiting for T1 to finish
    for c in cases_rows:
        cid = c.get("id")
        if (
            cid not in seen_working_cases
            and c.get("status") == "new"
            and (not c.get("ai_verdict") or c.get("ai_verdict") == "pending")
            and _parse_iso_age_sec(c.get("opened_at") or c.get("createdAt")) < 300
        ):
            t1_working.append(
                {
                    "run_id": None,
                    "case_id": cid,
                    "case_key": c.get("case_key") or f"#{cid}",
                    "host_name": c.get("host_name") or "",
                    "title": c.get("title") or "",
                    "priority": c.get("priority") or "high",
                    "started_at": c.get("opened_at") or c.get("createdAt"),
                    "elapsed_sec": _parse_iso_age_sec(c.get("opened_at") or c.get("createdAt")),
                    "n8n_url": "",
                }
            )

    def _serialize_case(c: dict[str, Any]) -> dict[str, Any]:
        cid = c.get("id")
        rm = t1_run_by_case.get(cid) or {}
        t1_sum = rm.get("t1_summary") or c.get("escalation_reason") or c.get("summary") or ""
        return {
            "id": cid,
            "case_key": c.get("case_key") or f"SOC-{cid}",
            "title": c.get("title") or "",
            "host_name": c.get("host_name") or "",
            "grr_client_id": c.get("grr_client_id") or "",
            "priority": str(c.get("priority") or "medium").lower(),
            "status": str(c.get("status") or "new").lower(),
            "alert_count": int(c.get("alert_count") or 1),
            "escalated": bool(c.get("escalated")),
            "ai_verdict": str(c.get("ai_verdict") or "pending").lower(),
            "ai_confidence": int(c.get("ai_confidence") or 0),
            "t1_summary": str(t1_sum).strip(),
            "ai_triage_notes": str(c.get("ai_triage_notes") or ""),
            "remediation": str(c.get("remediation") or ""),
            "mitre_techniques": str(c.get("mitre_techniques") or ""),
            "kibana_url": str(c.get("kibana_url") or ""),
            "ai_last_triaged_at": c.get("ai_last_triaged_at") or c.get("updatedAt") or "",
            "duration_ms": int(rm.get("duration_ms") or 0),
            "n8n_url": rm.get("n8n_url") or "",
            "tools_used": rm.get("tools_used") or [],
        }

    t1_review: list[dict[str, Any]] = []
    t1_done: list[dict[str, Any]] = []
    t2_pending_cases: list[dict[str, Any]] = []

    prio_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    for c in cases_rows:
        item = _serialize_case(c)
        if item["escalated"] and item["status"] != "closed":
            t2_pending_cases.append(item)
        if item["ai_verdict"] == "needs_investigation" and not item["escalated"] and item["status"] != "closed":
            t1_review.append(item)
        if item["ai_verdict"] != "pending":
            t1_done.append(item)

    t2_pending_cases.sort(key=lambda x: (-prio_rank.get(x["priority"], 0), -(x["id"] or 0)))

    t2_approvals: list[dict[str, Any]] = []
    t2_activity: list[dict[str, Any]] = []
    for a in actions_rows:
        cid = a.get("case_id")
        c = cases_by_id.get(cid) or {}
        entry = {
            "id": a.get("id"),
            "case_id": cid,
            "case_key": c.get("case_key") or (f"#{cid}" if cid else ""),
            "action_type": a.get("action_type") or "",
            "tier": a.get("tier") or "",
            "status": str(a.get("status") or "").lower(),
            "target_host": a.get("target_host") or c.get("host_name") or "",
            "requested_by": a.get("requested_by") or "",
            "approved_by": a.get("approved_by") or "",
            "result_summary": a.get("result_summary") or "",
            "grr_flow_url": a.get("grr_flow_url") or "",
            "executed_at": a.get("executed_at") or a.get("updatedAt") or a.get("createdAt") or "",
        }
        if entry["status"] == "pending_approval":
            t2_approvals.append(entry)
        else:
            t2_activity.append(entry)

    endpoints = ops.get("endpoints") or []
    grr_online = sum(1 for ep in endpoints if isinstance(ep.get("grr"), dict) and ep["grr"].get("online"))
    auto_closed_cnt = sum(1 for x in t1_done if x["status"] == "closed" and x["ai_verdict"] in ("benign_test", "false_positive"))

    return {
        "timestamp": datetime.now(UTC).isoformat(),
        "stats": {
            "t1_working": len(t1_working),
            "t1_done": len(t1_done),
            "t1_auto_closed": auto_closed_cnt,
            "t2_pending": len(t2_pending_cases),
            "t2_approvals": len(t2_approvals),
            "t2_running": sum(1 for a in t2_activity if a["status"] == "running"),
            "grr_online": grr_online,
            "grr_total": len(endpoints) or 4,
            "range_mode": ops.get("range_mode") or "nat",
            "n8n_running": len(running_execs),
        },
        "t1_working": t1_working,
        "t1_review": t1_review[:10],
        "t1_done": t1_done[:20],
        "t2_approvals": t2_approvals[:10],
        "t2_pending_cases": t2_pending_cases[:15],
        "t2_activity": t2_activity[:18],
    }


def get_cached_ops_desk(*, force: bool = False) -> dict[str, Any]:
    now = time.monotonic()
    with _OPS_DESK_LOCK:
        if not force and _OPS_DESK_CACHE["data"] is not None and (now - _OPS_DESK_CACHE["ts"]) < OPS_DESK_TTL_SEC:
            return _OPS_DESK_CACHE["data"]
    data = _fetch_ops_desk()
    with _OPS_DESK_LOCK:
        _OPS_DESK_CACHE["ts"] = time.monotonic()
        _OPS_DESK_CACHE["data"] = data
    return data


def proxy_n8n_webhook(webhook_path: str, body: dict[str, Any], timeout: float = 35.0) -> tuple[int, dict[str, Any]]:
    req = urllib.request.Request(
        f"http://127.0.0.1:5678/webhook/{webhook_path.lstrip('/')}",
        data=json.dumps(body).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8")
            data = json.loads(raw) if raw else {"ok": True}
        with _WORKBENCH_CACHE_LOCK:
            _WORKBENCH_CACHE["ts"] = 0.0
        with _OPS_DESK_LOCK:
            _OPS_DESK_CACHE["ts"] = 0.0
        return 200, data if isinstance(data, dict) else {"ok": True, "data": data}
    except (urllib.error.URLError, TimeoutError, ValueError, OSError) as exc:
        return 502, {"ok": False, "error": str(exc)}


class PortalHandler(BaseHTTPRequestHandler):
    def _send_html(self, status: int, html_text: str) -> None:
        payload = html_text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _send_json(self, status: int, body: dict[str, Any], *, extra_cookies: list[str] | None = None) -> None:
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        if extra_cookies:
            for c in extra_cookies:
                self.send_header("Set-Cookie", c)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        try:
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _read_json_body(self, max_bytes: int = 32768) -> dict[str, Any] | None:
        try:
            length = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            return None
        if length <= 0 or length > max_bytes:
            return {}
        raw = self.rfile.read(length)
        try:
            parsed = json.loads(raw.decode("utf-8"))
            return parsed if isinstance(parsed, dict) else None
        except (ValueError, UnicodeDecodeError):
            return None

    def _is_authelia_philipp(self) -> bool:
        return (self.headers.get("Remote-User") or "").strip().lower() == "philipp"

    def _is_internal_or_api_key(self) -> bool:
        if self._is_authelia_philipp():
            return True
        client_ip = (self.client_address[0] if self.client_address else "")
        env = _load_env()
        auth_hdr = (self.headers.get("Authorization") or "").strip()
        expected_key = env.get("NOCOBASE_API_KEY", "")
        if expected_key and auth_hdr == f"Bearer {expected_key}":
            return True
        return client_ip in ("127.0.0.1", "::1") or client_ip.startswith("172.26.")

    def _try_nocobase_compat(self, method: str) -> bool:
        """Handle NocoBase-compatible `/api/<collection>:<action>` routes via direct PostgreSQL."""
        path = self.path.split("?", 1)[0]
        if _WB_DB is None or not path.startswith("/api/soc_") or ":" not in path:
            return False
        rest = path[len("/api/"):]
        collection, action = rest.split(":", 1)
        if collection not in _WB_DB.ALLOWED_COLLECTIONS:
            return False
        if not self._is_internal_or_api_key():
            self._send_json(403, {"errors": [{"message": "Unauthorized"}]})
            return True
        qs = urllib.parse.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
        body = self._read_json_body(max_bytes=524288) if method in ("POST", "PUT", "PATCH") else None
        status, res = _WB_DB.handle_nocobase_compat(
            method=method,
            collection=collection,
            action=action,
            query=qs,
            body=body,
        )
        if method in ("POST", "PUT", "PATCH", "DELETE") and status < 400:
            invalidate_caches()
        self._send_json(status, res)
        return True

    def do_PUT(self) -> None:
        if self._try_nocobase_compat("PUT"):
            return
        self.send_response(404)
        self.end_headers()

    def do_PATCH(self) -> None:
        if self._try_nocobase_compat("PATCH"):
            return
        self.send_response(404)
        self.end_headers()

    def do_DELETE(self) -> None:
        if self._try_nocobase_compat("DELETE"):
            return
        self.send_response(404)
        self.end_headers()

    def do_GET(self) -> None:
        if self._try_nocobase_compat("GET"):
            return
        path = self.path.split("?", 1)[0]
        qs = urllib.parse.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
        force = (qs.get("force") or [""])[0] == "1"

        if path == "/api/wb/desk":
            if _WB_DB is None:
                self._send_json(503, {"ok": False, "error": "workbench_db unavailable"})
                return
            self._send_json(200, _WB_DB.get_workbench_desk_data())
            return

        if path in ("/api/status", "/healthz"):
            self._send_json(200, get_cached_status(force=force))
            return

        if path == "/api/ops":
            self._send_json(200, get_cached_ops(force=force))
            return

        if path == "/api/soc-workbench/live":
            self._send_json(200, get_cached_workbench_live(force=force))
            return

        if path == "/api/soc-workbench/ops-desk":
            self._send_json(200, get_cached_ops_desk(force=force))
            return

        if path == "/soc-widgets/ops-desk":
            self._send_html(200, render_ops_desk_html())
            return

        if path == "/soc-widgets/pipeline":
            self._send_html(200, render_pipeline_widget_html())
            return

        if path == "/soc-widgets/radar":
            self._send_html(200, render_radar_widget_html())
            return

        if path == "/soc-widgets/cases":
            self._send_html(200, render_cases_widget_html())
            return

        if path == "/soc-widgets/alerts":
            self._send_html(200, render_alerts_widget_html())
            return

        if path == "/soc-widgets/iocs":
            self._send_html(200, render_iocs_widget_html())
            return

        if path == "/soc-widgets/playbooks":
            self._send_html(200, render_playbooks_widget_html())
            return

        if path == "/api/purple/status":
            self._send_json(200, _fetch_purple_ops())
            return

        if path == "/api/grr/flow-results":
            cid = (qs.get("client_id") or [""])[0]
            fid = (qs.get("flow_id") or [""])[0]
            try:
                cnt = int((qs.get("count") or ["40"])[0])
            except ValueError:
                cnt = 40
            status, payload = fetch_grr_flow_results(cid, fid, count=cnt)
            self._send_json(status, payload)
            return

        if path == "/api/sso/nocobase":
            if not self._is_authelia_philipp():
                self.send_response(403)
                self.end_headers()
                return
            env = _load_env()
            email = env.get("NOCOBASE_ROOT_EMAIL", "")
            pw = env.get("NOCOBASE_ROOT_PASSWORD", "")
            raw_rd = (qs.get("redirect") or ["/"])[0]
            target = (
                raw_rd
                if (
                    raw_rd.startswith("/")
                    and not raw_rd.startswith("//")
                    and not raw_rd.startswith("/signin")
                    and not raw_rd.startswith("/sso")
                )
                else "/"
            )
            req = urllib.request.Request(
                "http://100.81.76.81:8448/api/auth:signIn",
                data=json.dumps({"account": email, "password": pw}).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "X-Authenticator": "basic",
                    "Origin": "https://ncb.frenzel.lol",
                    "Host": "ncb.frenzel.lol",
                },
                method="POST",
            )
            token = ""
            cookies: list[str] = []
            try:
                with urllib.request.urlopen(req, timeout=8.0) as resp:
                    cookies = resp.headers.get_all("Set-Cookie") or []
                    body_json = json.loads(resp.read().decode("utf-8"))
                    token = str((body_json.get("data") or {}).get("token") or "")
            except (urllib.error.URLError, TimeoutError, OSError, ValueError):
                token = ""
                cookies = []

            if not token:
                self.send_response(302)
                self.send_header("Location", "/signin?local=1")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return

            html = (
                "<!doctype html><html><head><meta charset='utf-8'><title>Signing into NocoBase…</title></head>"
                "<body style='background:#070d19;color:#94a3b8;font-family:system-ui;display:grid;place-items:center;height:100vh;margin:0'>"
                "Signing into NocoBase SOC Workbench via Authelia SSO…"
                "<script>"
                f"localStorage.setItem('NOCOBASE_TOKEN',{json.dumps(token)});"
                "localStorage.setItem('NOCOBASE_AUTH','basic');"
                "localStorage.setItem('NOCOBASE_ROLE','root');"
                f"location.replace({json.dumps(target)});"
                "</script></body></html>"
            ).encode()
            self.send_response(200)
            for cookie in cookies:
                self.send_header("Set-Cookie", cookie)
            self.send_header("Set-Cookie", "ncb_sso_v2=1; Path=/; Max-Age=86400; SameSite=Lax; Secure")
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            try:
                self.wfile.write(html)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return

        if path == "/api/sso/n8n":
            if not self._is_authelia_philipp():
                self.send_response(403)
                self.end_headers()
                return
            raw_rd = (qs.get("redirect") or ["/"])[0]
            target = (
                raw_rd
                if (
                    raw_rd.startswith("/")
                    and not raw_rd.startswith("//")
                    and not raw_rd.startswith("/signin")
                    and not raw_rd.startswith("/sso")
                )
                else "/"
            )
            html = (
                "<!doctype html><html><head><meta charset='utf-8'><title>Signing into n8n…</title></head>"
                "<body style='background:#070d19;color:#94a3b8;font-family:system-ui;display:grid;place-items:center;height:100vh;margin:0'>"
                "Signing into n8n SOAR via Authelia SSO…"
                "<script>"
                "(async()=>{"
                "let bid=localStorage.getItem('n8n-browserId');"
                "if(!bid){bid=(crypto.randomUUID?crypto.randomUUID():String(Date.now())+'-'+Math.random().toString(16).slice(2));localStorage.setItem('n8n-browserId',bid);}"
                "const r=await fetch('/sso/exchange',{method:'POST',credentials:'include',headers:{'browser-id':bid}});"
                f"location.replace(r.ok?{json.dumps(target)}:'/signin?local=1');"
                "})().catch(()=>location.replace('/signin?local=1'));"
                "</script></body></html>"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            try:
                self.wfile.write(html)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return

        if path == "/api/sso/opencti":
            if not self._is_authelia_philipp():
                self.send_response(403)
                self.end_headers()
                return
            env = _load_env()
            email = env.get("OPENCTI_ADMIN_EMAIL", "")
            pw = env.get("OPENCTI_ADMIN_PASSWORD", "")
            raw_rd = (qs.get("redirect") or ["/"])[0]
            target = (
                raw_rd
                if (raw_rd.startswith("/") and not raw_rd.startswith("//") and not raw_rd.startswith("/sso"))
                else "/"
            )
            gql = json.dumps(
                {
                    "query": "mutation($input: UserLoginInput!) { token(input: $input) }",
                    "variables": {"input": {"email": email, "password": pw}},
                }
            ).encode("utf-8")
            req = urllib.request.Request(
                "http://127.0.0.1:8463/graphql",
                data=gql,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            cookies: list[str] = []
            try:
                with urllib.request.urlopen(req, timeout=8.0) as resp:
                    cookies = resp.headers.get_all("Set-Cookie") or []
            except (urllib.error.URLError, TimeoutError, OSError):
                cookies = []
            self.send_response(302)
            for cookie in cookies:
                self.send_header("Set-Cookie", cookie)
            self.send_header("Location", target if cookies else "/?local=1")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return

        if path == "/api/sso/bloodhound":
            if not self._is_authelia_philipp():
                self.send_response(403)
                self.end_headers()
                return
            env = _load_env()
            email = env.get("BH_ADMIN_EMAIL", "")
            pw = env.get("BH_ADMIN_PASSWORD", "")
            raw_rd = (qs.get("redirect") or ["/ui/explore"])[0]
            target = (
                raw_rd
                if (
                    raw_rd.startswith("/")
                    and not raw_rd.startswith("//")
                    and not raw_rd.startswith("/ui/login")
                    and not raw_rd.startswith("/sso")
                )
                else "/ui/explore"
            )
            req = urllib.request.Request(
                "http://127.0.0.1:8460/api/v2/login",
                data=json.dumps({"login_method": "secret", "username": email, "secret": pw}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            token = ""
            try:
                with urllib.request.urlopen(req, timeout=8.0) as resp:
                    body_json = json.loads(resp.read().decode("utf-8"))
                    token = str((body_json.get("data") or {}).get("session_token") or "")
            except (urllib.error.URLError, TimeoutError, OSError, ValueError):
                token = ""

            if not token:
                self.send_response(302)
                self.send_header("Location", "/ui/login?local=1")
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                return

            persisted = json.dumps({"auth": {"sessionToken": token}})
            html = (
                "<!doctype html><html><head><meta charset='utf-8'><title>Signing into BloodHound CE…</title></head>"
                "<body style='background:#070d19;color:#94a3b8;font-family:system-ui;display:grid;place-items:center;height:100vh;margin:0'>"
                "Signing into BloodHound CE via Authelia SSO…"
                "<script>"
                f"localStorage.setItem('persistedState',{json.dumps(persisted)});"
                f"location.replace({json.dumps(target)});"
                "</script></body></html>"
            ).encode()
            self.send_response(200)
            self.send_header("Set-Cookie", "bh_sso_v1=1; Path=/; Max-Age=28800; SameSite=Lax")
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            try:
                self.wfile.write(html)
            except (BrokenPipeError, ConnectionResetError):
                pass
            return

        if path == "/api/sso/caldera":
            if not self._is_authelia_philipp():
                self.send_response(403)
                self.end_headers()
                return
            env = _load_env()
            user = env.get("CALDERA_RED_USER", "red")
            pw = env.get("CALDERA_RED_PASSWORD", "admin")
            raw_rd = (qs.get("redirect") or [""])[0].strip()
            target = (
                raw_rd
                if (
                    raw_rd.startswith("/")
                    and not raw_rd.startswith("//")
                    and not raw_rd.startswith("/\\")
                    and "\r" not in raw_rd
                    and "\n" not in raw_rd
                    and not raw_rd.startswith("/login")
                    and not raw_rd.startswith("/sso")
                )
                else "/"
            )
            opener = urllib.request.build_opener(_NoRedirectHandler())
            req = urllib.request.Request(
                "http://127.0.0.1:8461/enter",
                data=urllib.parse.urlencode({"username": user, "password": pw}).encode("utf-8"),
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                method="POST",
            )
            cookies: list[str] = []
            try:
                with opener.open(req, timeout=8.0) as resp:
                    cookies = resp.headers.get_all("Set-Cookie") or []
            except urllib.error.HTTPError as exc:
                cookies = exc.headers.get_all("Set-Cookie") or []
            except (urllib.error.URLError, TimeoutError, OSError):
                cookies = []

            self.send_response(302)
            for cookie in cookies:
                self.send_header("Set-Cookie", cookie)
            self.send_header("Location", target if cookies else "/login?local=1")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return

        if path == "/api/sso/vectr":
            if not self._is_authelia_philipp():
                self.send_response(403)
                self.end_headers()
                return
            env = _load_env()
            user = env.get("VECTR_ADMIN_USER", "admin")
            pw = env.get("VECTR_ADMIN_PASSWORD", "")
            raw_rd = (qs.get("redirect") or ["/sra-purpletools-webui/app/"])[0]
            target = (
                raw_rd
                if (
                    raw_rd.startswith("/")
                    and not raw_rd.startswith("//")
                    and not raw_rd.startswith("/auth/")
                    and not raw_rd.startswith("/sso")
                )
                else "/sra-purpletools-webui/app/"
            )
            cj = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(
                _VectrHTTPSHandler(context=_INSECURE_SSL),
                urllib.request.HTTPCookieProcessor(cj),
            )
            auth_ok = False
            try:
                login_html = opener.open("https://vectr.frenzel.lol:8462/auth/login", timeout=8.0).read().decode("utf-8", errors="replace")
                m_act = re.search(r'action="([^"]+)"', login_html)
                m_csrf = re.search(r'name="_csrf"\s+value="([^"]+)"', login_html)
                if m_act and m_csrf:
                    post_req = urllib.request.Request(
                        m_act.group(1),
                        data=urllib.parse.urlencode(
                            {"_csrf": m_csrf.group(1), "username": user, "password": pw}
                        ).encode("utf-8"),
                        headers={"Content-Type": "application/x-www-form-urlencoded"},
                        method="POST",
                    )
                    with opener.open(post_req, timeout=8.0) as resp:
                        resp.read(1024)
                    auth_ok = any(c.name == "vectr_jwt" for c in cj)
            except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException):
                auth_ok = False

            self.send_response(302)
            if auth_ok:
                for c in cj:
                    cookie_val = f"{c.name}={c.value}; Path={c.path or '/'}; SameSite=Lax"
                    if c.name == "JSESSIONID":
                        cookie_val += "; HttpOnly"
                    self.send_header("Set-Cookie", cookie_val)
                self.send_header("Set-Cookie", "vectr_sso_v1=1; Path=/; Max-Age=28800; SameSite=Lax")
                self.send_header("Location", target)
            else:
                self.send_header("Location", "/auth/login?local=1")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return

        if path == "/api/sso/iris":
            if not self._is_authelia_philipp():
                self.send_response(403)
                self.end_headers()
                return
            env = _load_env()
            iris_base = env.get("IRIS_URL", "http://127.0.0.1:8468").rstrip("/")
            user = env.get("IRIS_ADMIN_USER", "administrator")
            pw = env.get("IRIS_ADMIN_PASSWORD", "")
            raw_rd = (qs.get("redirect") or [""])[0].strip()
            target = (
                raw_rd
                if (
                    raw_rd.startswith("/")
                    and not raw_rd.startswith("//")
                    and not raw_rd.startswith("/\\")
                    and "\r" not in raw_rd
                    and "\n" not in raw_rd
                    and not raw_rd.startswith("/login")
                    and not raw_rd.startswith("/sso")
                )
                else "/"
            )
            cj = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(
                urllib.request.HTTPSHandler(context=_INSECURE_SSL),
                urllib.request.HTTPCookieProcessor(cj),
                _NoRedirectHandler(),
            )
            post_cookies: list[str] = []
            auth_ok = False
            try:
                login_url = f"{iris_base}/login"
                with opener.open(login_url, timeout=8.0) as get_resp:
                    login_html = get_resp.read(262144).decode("utf-8", errors="replace")
                csrf_token = _extract_iris_csrf(login_html)
                if csrf_token and pw:
                    form_data = urllib.parse.urlencode(
                        {"username": user, "password": pw, "csrf_token": csrf_token}
                    ).encode("utf-8")
                    post_req = urllib.request.Request(
                        login_url,
                        data=form_data,
                        headers={
                            "Content-Type": "application/x-www-form-urlencoded",
                            "Referer": login_url,
                        },
                        method="POST",
                    )
                    resp_status = 0
                    resp_location = ""
                    try:
                        with opener.open(post_req, timeout=8.0) as post_resp:
                            resp_status = post_resp.status
                            resp_location = post_resp.headers.get("Location") or ""
                            post_cookies = post_resp.headers.get_all("Set-Cookie") or []
                            post_resp.read(1024)
                    except urllib.error.HTTPError as exc:
                        resp_status = exc.code
                        resp_location = exc.headers.get("Location") or ""
                        post_cookies = exc.headers.get_all("Set-Cookie") or []
                    redirect_path = urllib.parse.urlparse(resp_location).path if resp_location else ""
                    if (
                        resp_status in (301, 302, 303)
                        and not redirect_path.rstrip("/").endswith("/login")
                        and any(c.lstrip().startswith("session=") for c in post_cookies)
                    ):
                        auth_ok = True
            except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException):
                auth_ok = False
                post_cookies = []

            self.send_response(302)
            if auth_ok:
                for raw_c in post_cookies:
                    norm = _normalize_secure_cookie(raw_c)
                    if norm:
                        self.send_header("Set-Cookie", norm)
                self.send_header("Set-Cookie", "iris_sso_v1=1; Path=/; Max-Age=28800; SameSite=Lax; Secure")
                self.send_header("Location", target)
            else:
                self.send_header("Location", "/login?local=1")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            return

        self.send_response(404)
        self.end_headers()

    def do_POST(self) -> None:
        if self._try_nocobase_compat("POST"):
            return
        path = self.path.split("?", 1)[0]

        if path == "/api/dac/deploys":
            if not self._is_internal_or_api_key():
                self._send_json(403, {"ok": False, "error": "Unauthorized"})
                return
            body = self._read_json_body(max_bytes=262144) or {}
            rec = _WB_DB.record_dac_deploy(body) if _WB_DB else {}
            invalidate_caches()
            self._send_json(200, {"ok": True, "deploy": rec})
            return

        if path == "/api/wb/alerts/update":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO required"})
                return
            body = self._read_json_body() or {}
            aid = body.get("id")
            if not aid or _WB_DB is None:
                self._send_json(400, {"ok": False, "error": "Missing alert id"})
                return
            patch = {k: v for k, v in body.items() if k in ("status", "ai_verdict", "severity", "case_id")}
            st, res = _WB_DB.handle_nocobase_compat(
                method="POST", collection="soc_alerts", action="update",
                query={"filterByTk": [str(aid)]}, body=patch,
            )
            if body.get("sync_elastic") and st == 200:
                alert_row = res.get("data") or {}
                proxy_n8n_webhook("soc-elastic-ack", {
                    "alert_id": aid,
                    "elastic_alert_id": alert_row.get("alert_uuid") or "",
                    "status": patch.get("status") or "acknowledged",
                }, timeout=12.0)
            invalidate_caches()
            self._send_json(st, {"ok": st == 200, "alert": res.get("data")})
            return

        if path == "/api/wb/cases/create":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO required"})
                return
            body = self._read_json_body() or {}
            if _WB_DB is None:
                self._send_json(503, {"ok": False, "error": "DB unavailable"})
                return
            now_iso = datetime.now(UTC).isoformat()
            payload = {
                "case_key": body.get("case_key") or f"SOC-{int(time.time()) % 100000}",
                "title": body.get("title") or "Untitled Investigation",
                "priority": body.get("priority") or "high",
                "status": body.get("status") or "in_progress",
                "owner": body.get("owner") or "Philipp",
                "host_name": body.get("host_name") or "",
                "summary": body.get("summary") or "",
                "mitre_techniques": body.get("mitre_techniques") or "",
                "opened_at": now_iso,
            }
            st, res = _WB_DB.handle_nocobase_compat(
                method="POST", collection="soc_cases", action="create", query={}, body=payload,
            )
            if st == 200 and body.get("alert_id") and isinstance(res.get("data"), dict):
                _WB_DB.handle_nocobase_compat(
                    method="POST", collection="soc_alerts", action="update",
                    query={"filterByTk": [str(body["alert_id"])]},
                    body={"case_id": res["data"].get("id"), "status": "investigating"},
                )
            invalidate_caches()
            self._send_json(st, {"ok": st == 200, "case": res.get("data")})
            return

        if path == "/api/wb/cases/update":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO required"})
                return
            body = self._read_json_body() or {}
            cid = body.get("id")
            if not cid or _WB_DB is None:
                self._send_json(400, {"ok": False, "error": "Missing case id"})
                return
            patch = {k: v for k, v in body.items() if k in ("status", "priority", "owner", "summary", "remediation")}
            if patch.get("status") == "closed":
                patch["closed_at"] = datetime.now(UTC).isoformat()
            st, res = _WB_DB.handle_nocobase_compat(
                method="POST", collection="soc_cases", action="update",
                query={"filterByTk": [str(cid)]}, body=patch,
            )
            invalidate_caches()
            self._send_json(st, {"ok": st == 200, "case": res.get("data")})
            return

        if path == "/api/wb/cases/note":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO required"})
                return
            body = self._read_json_body() or {}
            if not body.get("case_id") or not body.get("body") or _WB_DB is None:
                self._send_json(400, {"ok": False, "error": "case_id and body required"})
                return
            st, res = _WB_DB.handle_nocobase_compat(
                method="POST", collection="soc_case_notes", action="create", query={},
                body={
                    "case_id": int(body["case_id"]),
                    "author": "Philipp",
                    "note_type": body.get("note_type") or "analyst",
                    "body": str(body["body"]),
                    "noted_at": datetime.now(UTC).isoformat(),
                },
            )
            invalidate_caches()
            self._send_json(st, {"ok": st == 200, "note": res.get("data")})
            return

        if path == "/api/wb/ai/triage":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO required"})
                return
            body = self._read_json_body() or {}
            st, res = proxy_n8n_webhook("soc-ai-triage", body, timeout=60.0)
            if _WB_DB is not None:
                _WB_DB.log_ai_job("t1-triage", json.dumps(body)[:1000], json.dumps(res)[:4000], "completed" if st == 200 else "error")
            invalidate_caches()
            self._send_json(st, res)
            return

        if path == "/api/wb/ai/chat":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO required"})
                return
            body = self._read_json_body() or {}
            prompt = str(body.get("prompt") or "").strip()
            if not prompt:
                self._send_json(400, {"ok": False, "error": "prompt required"})
                return
            env = _load_env()
            or_key = env.get("OPENROUTER_API_KEY") or os.environ.get("OPENROUTER_API_KEY", "")
            desk = _WB_DB.get_workbench_desk_data() if _WB_DB else {}
            ops = get_cached_ops()
            ctx = {
                "open_cases": [
                    {"id": c.get("id"), "title": c.get("title"), "status": c.get("status"), "host": c.get("host_name"), "verdict": c.get("ai_verdict")}
                    for c in (desk.get("cases") or [])[:8]
                ],
                "recent_alerts": [
                    {"id": a.get("id"), "title": a.get("title"), "sev": a.get("severity"), "host": a.get("host_name"), "status": a.get("status"), "ai_verdict": a.get("ai_verdict")}
                    for a in (desk.get("alerts") or [])[:15]
                ],
                "t1_stats": desk.get("t1_stats"),
                "mitre_summary": {k: v for k, v in (ops.get("mitre") or {}).items() if k != "tactics"},
                "latest_purple_run": (ops.get("purple") or {}).get("latest_run"),
                "sigma_rules_count": len(desk.get("sigma_rules") or []),
            }
            if not or_key:
                reply = f"OpenRouter API key not found in /srv/soc/.env. Live context snapshot: {json.dumps(ctx, indent=2)[:1500]}"
                if _WB_DB:
                    _WB_DB.log_ai_job("soc-analyst", prompt, reply, "error")
                self._send_json(200, {"ok": True, "reply": reply})
                return
            req_payload = {
                "model": "deepseek/deepseek-chat-v3-0324",
                "messages": [
                    {
                        "role": "system",
                        "content": (
                            "You are Philipp's Tier-2 Homelab SOC Analyst & Purple-Team Coach. "
                            "Answer concisely and technically using the live SOC context below (Elastic, ClickHouse OCSF, GRR, PurpleForge, Sigma DaC). "
                            "Include concrete KQL, ClickHouse SQL, or Sigma hints when useful.\n"
                            f"LIVE_SOC_CONTEXT={json.dumps(ctx)}"
                        ),
                    },
                    {"role": "user", "content": prompt},
                ],
                "max_tokens": 900,
                "temperature": 0.2,
            }
            try:
                req = urllib.request.Request(
                    "https://openrouter.ai/api/v1/chat/completions",
                    data=json.dumps(req_payload).encode("utf-8"),
                    headers={"Authorization": f"Bearer {or_key}", "Content-Type": "application/json"},
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=35.0) as resp:
                    rj = json.loads(resp.read().decode("utf-8"))
                    reply = rj["choices"][0]["message"]["content"]
                if _WB_DB:
                    _WB_DB.log_ai_job("soc-analyst", prompt, reply, "completed")
                self._send_json(200, {"ok": True, "reply": reply})
            except (urllib.error.URLError, TimeoutError, OSError, ValueError, KeyError, IndexError, TypeError) as exc:
                self._send_json(502, {"ok": False, "error": str(exc)[:300]})
            return

        if path == "/api/wb/purple/drill/start":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO required"})
                return
            if _WB_DB is None:
                self._send_json(503, {"ok": False, "error": "DB unavailable"})
                return
            import random
            import uuid as _uuid
            body = self._read_json_body() or {}
            diff = str(body.get("difficulty") or "L1").upper()
            pools = {
                "L1": [
                    ("AD Discovery & ESC8 Recon", ["ad_ldap_recon", "adcs_web_probe"]),
                    ("WinRM Lateral Probe & Linux Exfil", ["winrm_lateral_probe", "linux_secret_exfil_canary"]),
                ],
                "L2": [
                    ("Kerberoast & Lateral Pivoting", ["kerberos_tgs_probe", "winrm_lateral_probe", "smb_admin_share_probe"]),
                    ("Linux Compromise & Persistence", ["linux_secret_exfil_canary", "linux_cron_persistence_canary"]),
                ],
                "L3": [
                    ("Multi-Stage Hybrid AD + Linux Intrusion", ["ad_ldap_recon", "kerberos_tgs_probe", "smb_admin_share_probe", "linux_secret_exfil_canary"]),
                ],
            }
            title, steps = random.choice(pools.get(diff, pools["L1"]))
            drill_id = f"drill-{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{_uuid.uuid4().hex[:5]}"
            rec = _WB_DB.create_blind_drill(
                drill_id, diff, f"Blind Drill ({diff})",
                {"hidden_title": title, "step_ids": steps, "started_at": datetime.now(UTC).isoformat()},
            )

            def _run_drill() -> None:
                subprocess.run(
                    [PURPLE_BIN, "run", "--steps", ",".join(steps)],
                    capture_output=True, text=True, timeout=420, check=False,
                )
                invalidate_caches()

            threading.Thread(target=_run_drill, daemon=True).start()
            invalidate_caches()
            self._send_json(202, {
                "ok": True,
                "drill_id": drill_id,
                "difficulty": diff,
                "status": "active",
                "message": "Blind scenario launched on the range! Hunt in Alerts, Kibana, Arkime PCAP & GRR, then click Reveal & Grade.",
                "drill": {"drill_id": rec.get("drill_id"), "difficulty": diff, "status": "active", "started_at": rec.get("started_at")},
            })
            return

        if path == "/api/wb/purple/drill/reveal":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO required"})
                return
            if _WB_DB is None:
                self._send_json(503, {"ok": False, "error": "DB unavailable"})
                return
            body = self._read_json_body() or {}
            drill_id = str(body.get("drill_id") or "").strip()
            analyst_notes = str(body.get("analyst_notes") or "").strip()
            drill = _WB_DB.get_blind_drill(drill_id)
            if not drill:
                self._send_json(404, {"ok": False, "error": "Drill not found"})
                return
            scen = drill.get("scenario_json") or {}
            purple_ops = _fetch_purple_ops()
            latest = purple_ops.get("latest_run") or {}
            grade = {
                "hidden_title": scen.get("hidden_title", ""),
                "ground_truth_steps": scen.get("step_ids", []),
                "latest_run_id": latest.get("run_id", ""),
                "soc_score_pct": latest.get("overall_score_pct", 0),
                "detected_count": latest.get("detected_count", 0),
                "total_steps": latest.get("total_steps", len(scen.get("step_ids", []))),
                "steps_detail": latest.get("steps", []),
            }
            updated = _WB_DB.reveal_blind_drill(drill_id, analyst_notes, grade)
            invalidate_caches()
            self._send_json(200, {"ok": True, "drill": updated})
            return

        if path == "/api/actions/range-reset":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO required"})
                return
            body = self._read_json_body() or {}
            snap = str(body.get("snapshot") or "ad-lab-baseline").strip()
            if snap not in ("ad-lab-baseline", "telemetry-v2-baseline", "edr-baseline", "pth-baseline", "clean-baseline"):
                self._send_json(400, {"ok": False, "error": f"Unsupported snapshot {snap!r}"})
                return
            proc = subprocess.run(
                [RANGECTL_BIN, "--host", "eclipse", "reset", "--snapshot", snap],
                capture_output=True, text=True, timeout=60, check=False,
            )
            invalidate_caches()
            self._send_json(200 if proc.returncode == 0 else 500, {
                "ok": proc.returncode == 0, "snapshot": snap,
                "output": (proc.stdout + "\n" + proc.stderr).strip()[:600],
            })
            return

        if path == "/api/actions/grr-triage":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO authentication required"})
                return
            body = self._read_json_body()
            if body is None:
                self._send_json(400, {"ok": False, "error": "Invalid JSON body"})
                return
            status, res = start_grr_triage_flow(
                str(body.get("client_id") or ""),
                str(body.get("flow_name") or "ListProcesses"),
            )
            self._send_json(status, res)
            return

        if path == "/api/actions/range-mode":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO authentication required"})
                return
            body = self._read_json_body()
            if body is None:
                self._send_json(400, {"ok": False, "error": "Invalid JSON body"})
                return
            mode = str(body.get("mode") or "").strip().lower()
            if mode not in ("nat", "airgap"):
                self._send_json(400, {"ok": False, "error": "mode must be 'nat' or 'airgap'"})
                return
            try:
                proc = subprocess.run(
                    [RANGECTL_BIN, "--host", "eclipse", "net", mode],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                invalidate_caches()
                if proc.returncode != 0:
                    self._send_json(500, {"ok": False, "mode": mode, "error": proc.stderr.strip() or "rangectl failed"})
                    return
                self._send_json(200, {"ok": True, "mode": mode, "detail": proc.stdout.strip()})
            except (subprocess.SubprocessError, OSError) as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})
            return

        if path == "/api/actions/yara-hunt":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO authentication required"})
                return
            try:
                proc = subprocess.run(
                    ["systemctl", "start", "--no-block", "soc-daily-yara-hunt.service"],
                    capture_output=True,
                    text=True,
                    timeout=5,
                    check=False,
                )
                invalidate_caches()
                if proc.returncode != 0:
                    self._send_json(500, {"ok": False, "error": proc.stderr.strip() or "systemctl start failed"})
                    return
                self._send_json(200, {"ok": True, "status": "triggered", "unit": "soc-daily-yara-hunt.service"})
            except (subprocess.SubprocessError, OSError) as exc:
                self._send_json(500, {"ok": False, "error": str(exc)})
            return

        if path == "/api/actions/purple-run":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO authentication required"})
                return
            body = self._read_json_body()
            if body is None:
                self._send_json(400, {"ok": False, "error": "Invalid JSON body"})
                return
            status, res = start_purple_campaign_async(str(body.get("campaign_id") or "quick_smoke"))
            self._send_json(status, res)
            return

        if path == "/api/actions/simulate-t1-alert":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO authentication required"})
                return
            body = self._read_json_body()
            if body is None:
                self._send_json(400, {"ok": False, "error": "Invalid JSON body"})
                return
            status, res = simulate_t1_alert(str(body.get("scenario") or "kerberoast"))
            self._send_json(status, res)
            return

        if path == "/api/actions/ioc-lookup":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO authentication required"})
                return
            body = self._read_json_body()
            if body is None:
                self._send_json(400, {"ok": False, "error": "Invalid JSON body"})
                return
            status, res = lookup_ioc_live(str(body.get("query") or ""))
            self._send_json(status, res)
            return

        if path == "/api/actions/drilldown-run":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO authentication required"})
                return
            body = self._read_json_body()
            if body is None:
                self._send_json(400, {"ok": False, "error": "Invalid JSON body"})
                return
            status, res = proxy_n8n_webhook("soc-drilldown", body, timeout=25.0)
            self._send_json(status, res)
            return

        if path == "/api/actions/adaptive-proxy":
            if not self._is_authelia_philipp():
                self._send_json(403, {"ok": False, "error": "Authelia SSO authentication required"})
                return
            body = self._read_json_body()
            if body is None:
                self._send_json(400, {"ok": False, "error": "Invalid JSON body"})
                return
            body.setdefault("requested_by", "Philipp")
            status, res = proxy_n8n_webhook("soc-adaptive-response", body, timeout=90.0)
            self._send_json(status, res)
            return

        if path == "/api/sso/n8n-exchange":
            if not self._is_authelia_philipp():
                self.send_response(403)
                self.end_headers()
                return
            browser_id = (self.headers.get("browser-id") or "").strip()
            if not browser_id:
                self.send_response(400)
                self.end_headers()
                return
            env = _load_env()
            req = urllib.request.Request(
                "http://127.0.0.1:5678/rest/login",
                data=json.dumps(
                    {
                        "emailOrLdapLoginId": env.get("N8N_OWNER_EMAIL", ""),
                        "password": env.get("N8N_OWNER_PASSWORD", ""),
                    }
                ).encode("utf-8"),
                headers={"Content-Type": "application/json", "browser-id": browser_id},
                method="POST",
            )
            cookies: list[str] = []
            try:
                with urllib.request.urlopen(req, timeout=8.0) as resp:
                    cookies = resp.headers.get_all("Set-Cookie") or []
            except (urllib.error.URLError, TimeoutError, OSError):
                cookies = []
            if not cookies:
                self.send_response(502)
                self.end_headers()
                return
            self._send_json(200, {"ok": True}, extra_cookies=cookies)
            return

        self.send_response(404)
        self.end_headers()

    def log_message(self, format: str, *args: Any) -> None:
        return


def main() -> None:
    bind_host = os.environ.get("SOC_PORTAL_BIND", "0.0.0.0")
    server = ThreadingHTTPServer((bind_host, 8449), PortalHandler)
    print(f"soc-portal-api listening on http://{bind_host}:8449", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()

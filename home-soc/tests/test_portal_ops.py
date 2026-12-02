"""Unit tests for the upgraded SOC Command Center API and YARA hunt hygiene filter."""

from __future__ import annotations

import importlib.util
import json
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / rel_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_yara_path_exclusion_filters_pytest_and_purple_corpus_but_keeps_real_threats():
    yara_mod = _load_module("daily_ioc_yara_hunt", "rules/yara/daily_ioc_yara_hunt.py")

    assert yara_mod._is_excluded_yara_path(
        "daybreak", "/tmp/pytest-of-root/pytest-6/test_deploy/manifest.json"
    )
    assert yara_mod._is_excluded_yara_path(
        "purple-01", "/opt/atomic-red-team/atomics/T1134.001/bin/BadPotato.exe"
    )
    assert yara_mod._is_excluded_yara_path(
        "purple-01", "/opt/purple-lab/reports/PURPLE_TEAM_LAB_GUIDE.md"
    )
    assert not yara_mod._is_excluded_yara_path("daybreak", "/tmp/dropper.sh")
    assert not yara_mod._is_excluded_yara_path("lin-srv01", "/tmp/evil_payload.elf")
    assert not yara_mod._is_excluded_yara_path("purple-01", "/tmp/staged_implant.bin")


def test_portal_mitre_matrix_and_host_probe_parsing():
    portal = _load_module("portal_api_test", "portal/portal_api.py")

    mitre = portal.build_mitre_coverage(
        [
            {
                "name": "[SOC-DaC] Kerberoasting",
                "severity": "high",
                "threat": [
                    {
                        "tactic": {"name": "Credential Access"},
                        "technique": [{"id": "T1558.003", "name": "Kerberoasting"}],
                    }
                ],
            },
            {
                "name": "[SOC-DaC] DCSync",
                "severity": "critical",
                "threat": [
                    {
                        "tactic": {"name": "Credential Access"},
                        "technique": [{"id": "T1003.006", "name": "DCSync"}],
                    }
                ],
            },
        ]
    )
    assert mitre["enabled_rules_count"] == 2
    assert mitre["covered_techniques_count"] == 2
    assert mitre["covered_tactics_count"] == 1
    cred_col = next(c for c in mitre["tactics"] if c["tactic"] == "Credential Access")
    assert {t["id"] for t in cred_col["techniques"]} == {"T1558.003", "T1003.006"}

    host_sample = (
        "LOAD=1.25\n"
        "CORES=8\n"
        "UPTIME=5 days, 1 hour\n"
        "MEM=32000 8000\n"
        "DISK=100000 76000 76%\n"
        "DOCKER=22 23\n"
    )
    parsed = portal._parse_host_probe_output("daybreak", "100.81.76.81", host_sample)
    assert parsed["ok"] is True
    assert parsed["load_1m"] == 1.25
    assert parsed["cpu_cores"] == 8
    assert parsed["mem_pct"] == 25.0
    assert parsed["disk_pct"] == 76.0
    assert parsed["containers_running"] == 22


def test_portal_grr_validation_and_authelia_action_gating():
    portal = _load_module("portal_api_gate", "portal/portal_api.py")

    status, err = portal.start_grr_triage_flow("bad-id", "ListProcesses")
    assert status == 400
    assert err["ok"] is False

    status, err = portal.start_grr_triage_flow("C.29aba9a023557f25", "ExecutePythonHack")
    assert status == 403
    assert err["ok"] is False

    status, err = portal.fetch_grr_flow_results("bad", "1234")
    assert status == 400

    # Spin up an ephemeral PortalHandler to verify fail-closed 403 without Remote-User: philipp
    srv = ThreadingHTTPServer(("127.0.0.1", 0), portal.PortalHandler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        for endpoint in (
            "/api/actions/grr-triage",
            "/api/actions/range-mode",
            "/api/actions/yara-hunt",
            "/api/actions/purple-run",
        ):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}{endpoint}",
                data=b"{}",
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                urllib.request.urlopen(req, timeout=3)
                raise AssertionError(f"Expected HTTP 403 for unauthenticated {endpoint}")
            except urllib.error.HTTPError as exc:
                assert exc.code == 403
    finally:
        srv.shutdown()
        srv.server_close()


def test_iris_health_check_and_sso_exchange(monkeypatch):
    portal = _load_module("portal_api_iris", "portal/portal_api.py")

    # 1. Gracefully offline when IRIS is unreachable
    offline = portal._check_iris({"IRIS_URL": "http://127.0.0.1:1"})
    assert offline == {"ok": False, "cases_count": 0, "alerts_count": 0}

    # 2. Spin up a mock DFIR-IRIS server (REST API + Flask-WTF /login form)
    state: dict[str, object] = {"last_auth": "", "last_post": {}}

    class MockIrisHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            auth = self.headers.get("Authorization", "")
            if path == "/api/versions":
                state["last_auth"] = auth
                if auth == "Bearer iris-secret-key":
                    body = json.dumps({"status": "success", "data": {"iris_current": "2.4.18"}}).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_response(401)
                    self.end_headers()
                return
            if path == "/manage/cases/list":
                assert auth == "Bearer iris-secret-key"
                body = json.dumps(
                    {
                        "status": "success",
                        "data": [
                            {"case_id": 1, "case_name": "Kerberoast", "close_date": None, "state_name": "Open"},
                            {"case_id": 2, "case_name": "Closed Drill", "close_date": "2026-12-01", "state_name": "Closed"},
                            {"case_id": 3, "case_name": "ESC8 Alert", "close_date": None, "state_name": "In Progress"},
                        ],
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/alerts/filter":
                assert auth == "Bearer iris-secret-key"
                body = json.dumps({"status": "success", "data": {"total": 14, "alerts": [{"alert_id": 1}]}}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/login":
                html = (
                    b'<html><form method="post">'
                    b'<input id="csrf_token" name="csrf_token" type="hidden" value="csrf-tok-123">'
                    b"</form></html>"
                )
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.send_header("Set-Cookie", "session=prelogin-sess; HttpOnly; Path=/")
                self.end_headers()
                self.wfile.write(html)
                return
            self.send_response(404)
            self.end_headers()

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length).decode("utf-8")
            form = {k: v[0] for k, v in urllib.parse.parse_qs(raw).items()}
            state["last_post"] = {"form": form, "cookie": self.headers.get("Cookie", "")}
            if (
                self.path == "/login"
                and form.get("username") == "administrator"
                and form.get("password") == "iris-pass-99"
                and form.get("csrf_token") == "csrf-tok-123"
                and "session=prelogin-sess" in self.headers.get("Cookie", "")
            ):
                self.send_response(302)
                self.send_header("Location", "/")
                self.send_header("Set-Cookie", "session=auth-sess-xyz; HttpOnly; Path=/")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()

        def log_message(self, format: str, *args) -> None:
            return

    iris_srv = ThreadingHTTPServer(("127.0.0.1", 0), MockIrisHandler)
    iris_port = iris_srv.server_address[1]
    iris_url = f"http://127.0.0.1:{iris_port}"
    threading.Thread(target=iris_srv.serve_forever, daemon=True).start()

    portal_srv = ThreadingHTTPServer(("127.0.0.1", 0), portal.PortalHandler)
    portal_port = portal_srv.server_address[1]
    threading.Thread(target=portal_srv.serve_forever, daemon=True).start()

    try:
        # Authenticated REST probe
        res = portal._check_iris({"IRIS_URL": iris_url, "IRIS_API_KEY": "iris-secret-key"})
        assert res == {"ok": True, "cases_count": 2, "alerts_count": 14}
        assert state["last_auth"] == "Bearer iris-secret-key"

        # Unauthenticated /login reachability fallback
        res_no_key = portal._check_iris({"IRIS_URL": iris_url})
        assert res_no_key == {"ok": True, "cases_count": 0, "alerts_count": 0}

        # /api/sso/iris fail-closed without Remote-User: philipp
        opener = urllib.request.build_opener(portal._NoRedirectHandler())
        try:
            opener.open(f"http://127.0.0.1:{portal_port}/api/sso/iris", timeout=3)
            raise AssertionError("Expected HTTP 403 for unauthenticated /api/sso/iris")
        except urllib.error.HTTPError as exc:
            assert exc.code == 403

        # /api/sso/iris happy path with Authelia header
        monkeypatch.setattr(
            portal,
            "_load_env",
            lambda: {
                "IRIS_URL": iris_url,
                "IRIS_ADMIN_USER": "administrator",
                "IRIS_ADMIN_PASSWORD": "iris-pass-99",
            },
        )
        req = urllib.request.Request(
            f"http://127.0.0.1:{portal_port}/api/sso/iris?redirect=/alerts",
            headers={"Remote-User": "philipp"},
        )
        try:
            opener.open(req, timeout=4)
            raise AssertionError("Expected 302 redirect from /api/sso/iris")
        except urllib.error.HTTPError as exc:
            assert exc.code == 302
            assert exc.headers.get("Location") == "/alerts"
            cookies = exc.headers.get_all("Set-Cookie") or []
            assert any(
                "session=auth-sess-xyz" in c and "Path=/" in c and "Secure" in c for c in cookies
            )
            assert any(c.startswith("iris_sso_v1=1;") and "Path=/" in c and "Secure" in c for c in cookies)

        # Open redirect protection falls back to /
        bad_req = urllib.request.Request(
            f"http://127.0.0.1:{portal_port}/api/sso/iris?redirect=//evil.example/steal",
            headers={"Remote-User": "philipp"},
        )
        try:
            opener.open(bad_req, timeout=4)
            raise AssertionError("Expected 302 redirect from /api/sso/iris")
        except urllib.error.HTTPError as exc:
            assert exc.code == 302
            assert exc.headers.get("Location") == "/"
    finally:
        portal_srv.shutdown()
        portal_srv.server_close()
        iris_srv.shutdown()
        iris_srv.server_close()


def test_mitre_matrix_distinguishes_verified_and_network_only():
    portal = _load_module("portal_api_mitre_status", "portal/portal_api.py")
    mitre = portal.build_mitre_coverage(
        [
            {
                "name": "[SOC-DaC] Kerberoasting",
                "severity": "high",
                "threat": [
                    {
                        "tactic": {"name": "Credential Access"},
                        "technique": [{"id": "T1558.003", "name": "Kerberoasting"}],
                    }
                ],
            },
            {
                "name": "[SOC-DaC] WinRM Lateral",
                "severity": "medium",
                "threat": [
                    {
                        "tactic": {"name": "Lateral Movement"},
                        "technique": [{"id": "T1021.006", "name": "Windows Remote Management"}],
                    }
                ],
            },
        ],
        verified_techniques={
            "T1558.003": {"status": "detected_full", "mttd_sec": 3.2},
            "T1021.006": {"status": "detected_network_only", "mttd_sec": 4.5},
        },
    )
    assert mitre["verified_techniques_count"] == 1
    by_tid = {
        tc["id"]: tc["validation_status"]
        for col in mitre["tactics"]
        for tc in col["techniques"]
    }
    assert by_tid["T1558.003"] == "verified"
    assert by_tid["T1021.006"] == "network_only"


def test_keep_health_check_and_alert_counts():
    portal = _load_module("portal_api_keep", "portal/portal_api.py")

    # 1. Gracefully offline when Keep is unreachable
    offline = portal._check_keep(base_url="http://127.0.0.1:1")
    assert offline == {
        "ok": False,
        "firing_count": 0,
        "total_count": 0,
        "url": "https://keep.frenzel.lol/alerts/feed",
    }

    # 2. Live /alerts count with X-API-KEY header & /healthcheck fallback
    state: dict[str, object] = {"last_key": "", "fail_alerts": False}

    class MockKeepHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            path = self.path.split("?", 1)[0]
            if path == "/alerts":
                state["last_key"] = self.headers.get("X-API-KEY", "")
                if state["fail_alerts"]:
                    self.send_response(500)
                    self.end_headers()
                    return
                body = json.dumps(
                    [
                        {"id": "1", "name": "Kerberoasting", "status": "firing"},
                        {"id": "2", "name": "AD CS ESC8", "status": "FIRING"},
                        {"id": "3", "name": "Resolved Drill", "status": "resolved"},
                    ]
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            if path == "/healthcheck":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"{}")
                return
            self.send_response(404)
            self.end_headers()

        def log_message(self, format: str, *args) -> None:
            return

    srv = ThreadingHTTPServer(("127.0.0.1", 0), MockKeepHandler)
    port = srv.server_address[1]
    keep_url = f"http://127.0.0.1:{port}"
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        res = portal._check_keep(base_url=keep_url)
        assert res == {
            "ok": True,
            "firing_count": 2,
            "total_count": 3,
            "url": "https://keep.frenzel.lol/alerts/feed",
        }
        assert state["last_key"] == "keep-noauth"

        # Fallback to /healthcheck when /alerts fails
        state["fail_alerts"] = True
        fallback = portal._check_keep(base_url=keep_url)
        assert fallback == {
            "ok": True,
            "firing_count": 0,
            "total_count": 0,
            "url": "https://keep.frenzel.lol/alerts/feed",
        }
    finally:
        srv.shutdown()
        srv.server_close()

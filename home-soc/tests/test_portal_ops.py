"""Unit tests for the upgraded SOC Command Center API and YARA hunt hygiene filter."""

from __future__ import annotations

import importlib.util
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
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

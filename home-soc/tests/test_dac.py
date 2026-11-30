"""TDD tests for Detection-as-Code (`dac`): Sigma validation, Elastic EQL, ClickHouse SQL, Wazuh XML & Kibana deployment."""

from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SIGMA_DIR = REPO_ROOT / "rules" / "sigma"
FIXTURES_DIR = REPO_ROOT / "rules" / "fixtures"

SAMPLE_KERBEROAST_SIGMA = """
title: Active Directory Kerberoasting RC4 Ticket Request
id: 9b2f4c10-4111-4a22-9c33-000000000101
status: stable
description: Detects RC4-encrypted Kerberos TGS requests (0x17) for service accounts (EventID 4769).
level: high
tags:
  - attack.credential_access
  - attack.t1558.003
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4769
    TicketEncryptionType: "0x17"
  filter_machine_and_krbtgt:
    ServiceName|endswith: "$"
  filter_krbtgt:
    ServiceName: "krbtgt"
  condition: selection and not filter_machine_and_krbtgt and not filter_krbtgt
"""


def test_parse_and_evaluate_sigma_rule_with_benign_filters():
    from homelab_soc.dac import evaluate_sigma_rule, parse_sigma_yaml

    rule = parse_sigma_yaml(SAMPLE_KERBEROAST_SIGMA)
    assert rule.title == "Active Directory Kerberoasting RC4 Ticket Request"
    assert rule.mitre_ids == ["T1558.003"]

    attack_event = {
        "EventID": 4769,
        "TicketEncryptionType": "0x17",
        "ServiceName": "MSSQLSvc/win-dc01.corp.soc.lab:1433",
        "TargetUserName": "jdoe@CORP.SOC.LAB",
    }
    assert evaluate_sigma_rule(rule, attack_event) is True

    benign_machine = {
        "EventID": 4769,
        "TicketEncryptionType": "0x17",
        "ServiceName": "WIN-WS01$",
    }
    assert evaluate_sigma_rule(rule, benign_machine) is False

    benign_aes = {
        "EventID": 4769,
        "TicketEncryptionType": "0x12",
        "ServiceName": "MSSQLSvc/win-dc01.corp.soc.lab:1433",
    }
    assert evaluate_sigma_rule(rule, benign_aes) is False


def test_compile_sigma_to_elastic_eql_windows_and_linux():
    from homelab_soc.dac import (
        compile_to_elastic_eql_rule,
        compile_to_eql,
        parse_sigma_yaml,
    )

    win_rule = parse_sigma_yaml(SAMPLE_KERBEROAST_SIGMA)
    win_eql = compile_to_eql(win_rule)
    assert 'winlog.channel:"Security"' in win_eql
    assert 'event.code:"4769"' in win_eql
    assert 'winlog.event_data.TicketEncryptionType:"0x17"' in win_eql

    win_payload = compile_to_elastic_eql_rule(win_rule)
    assert win_payload["type"] == "eql"
    assert win_payload["language"] == "eql"
    assert win_payload["rule_id"] == "sigma-9b2f4c10-4111-4a22-9c33-000000000101"
    assert win_payload["enabled"] is True
    assert win_payload["risk_score"] == 73
    assert "SOC-DaC" in win_payload["tags"]
    assert "Sigma" in win_payload["tags"]
    assert any(t.get("tactic", {}).get("id") == "TA0006" for t in win_payload["threat"])

    linux_rule = parse_sigma_yaml(
        (SIGMA_DIR / "04_linux_secret_exfil.yml").read_text(encoding="utf-8"),
        source_filename="04_linux_secret_exfil.yml",
    )
    linux_eql = compile_to_eql(linux_rule)
    assert linux_eql.startswith("process where ")
    assert 'host.os.type:"linux"' in linux_eql
    assert "process.command_line" in linux_eql
    assert "process.parent.executable" in linux_eql
    assert "user.name" in linux_eql


def test_build_dac_bundle_generates_eql_and_manifest(tmp_path: Path):
    from homelab_soc.dac import build_dac_bundle

    manifest = build_dac_bundle(
        sigma_dir=SIGMA_DIR,
        fixtures_dir=FIXTURES_DIR,
        out_dir=tmp_path,
    )
    assert manifest["rule_count"] >= 12
    assert (tmp_path / "manifest.json").exists()
    assert (tmp_path / "clickhouse_hunts.json").exists()
    assert (tmp_path / "soc_dac_rules.xml").exists()
    for entry in manifest["rules"]:
        assert (tmp_path / entry["eql_file"]).exists()


def test_compile_sigma_to_clickhouse_ocsf_sql():
    from homelab_soc.dac import compile_to_clickhouse_sql, parse_sigma_yaml

    rule = parse_sigma_yaml(SAMPLE_KERBEROAST_SIGMA)
    sql = compile_to_clickhouse_sql(rule)

    assert "FROM soc.ocsf_events" in sql
    assert "4769" in sql
    assert "0x17" in sql
    assert "NOT (" in sql


def test_compile_sigma_to_wazuh_xml_bundle():
    from homelab_soc.dac import compile_rules_to_wazuh_xml, parse_sigma_yaml

    rule = parse_sigma_yaml(SAMPLE_KERBEROAST_SIGMA)
    xml_out = compile_rules_to_wazuh_xml([rule], base_rule_id=100100)

    assert '<group name="soc_dac,">' in xml_out
    assert '<rule id="100100" level="12">' in xml_out
    assert "<id>T1558.003</id>" in xml_out
    assert "Active Directory Kerberoasting RC4 Ticket Request" in xml_out


def test_compile_multi_selection_linux_sigma_never_emits_empty_rule():
    from homelab_soc.dac import compile_rules_to_wazuh_xml, parse_sigma_yaml

    linux_rule = parse_sigma_yaml(
        (SIGMA_DIR / "04_linux_secret_exfil.yml").read_text(encoding="utf-8")
    )
    xml_out = compile_rules_to_wazuh_xml([linux_rule], base_rule_id=100103)

    assert '<match type="pcre2">' in xml_out
    assert "id_ed25519" in xml_out
    assert "curl" in xml_out


def test_fixture_suite_catches_false_positive_regression(tmp_path: Path):
    from homelab_soc.dac import FixtureFailureError, run_dac_validation_suite

    sigma_dir = tmp_path / "sigma"
    fix_dir = tmp_path / "fixtures"
    sigma_dir.mkdir()
    fix_dir.mkdir()

    (sigma_dir / "kerberoast.yml").write_text(SAMPLE_KERBEROAST_SIGMA, encoding="utf-8")
    (fix_dir / "kerberoast.json").write_text(
        """{
          "rule_id": "9b2f4c10-4111-4a22-9c33-000000000101",
          "must_match": [{"EventID": 4769, "TicketEncryptionType": "0x17", "ServiceName": "svc_sql"}],
          "must_ignore": [{"EventID": 4769, "TicketEncryptionType": "0x17", "ServiceName": "svc_oops_fp"}]
        }""",
        encoding="utf-8",
    )

    with pytest.raises(FixtureFailureError, match="false positive"):
        run_dac_validation_suite(sigma_dir=sigma_dir, fixtures_dir=fix_dir)


def test_deploy_kibana_idempotent_mocks(tmp_path: Path):
    from homelab_soc.dac import build_dac_bundle
    from homelab_soc.dac_deploy import (
        deploy_eql_rules_to_kibana,
        validate_eql_against_elasticsearch,
    )

    manifest = build_dac_bundle(
        sigma_dir=SIGMA_DIR,
        fixtures_dir=FIXTURES_DIR,
        out_dir=tmp_path,
    )
    first_rule_id = manifest["rules"][0]["kibana_rule_id"]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/_eql/search"):
            return httpx.Response(200, json={"hits": {"events": []}})
        if request.method == "GET" and request.url.path.endswith("/_find"):
            return httpx.Response(
                200,
                json={"data": [{"rule_id": first_rule_id}, {"rule_id": "sigma-stale-deleted-rule"}]},
            )
        if request.method == "GET" and request.url.path.endswith("/rules"):
            if request.url.params.get("rule_id") == first_rule_id:
                return httpx.Response(200, json={"id": "kbn-1", "rule_id": first_rule_id})
            return httpx.Response(404, json={"message": "not found"})
        if request.method in ("POST", "PUT") and request.url.path.endswith("/rules"):
            body = json.loads(request.content.decode("utf-8"))
            return httpx.Response(200, json={"id": f"kbn-{body['rule_id']}", "enabled": True, "type": "eql"})
        if request.method == "DELETE" and request.url.path.endswith("/rules"):
            return httpx.Response(200, json={"deleted": True})
        return httpx.Response(500, text="unexpected")

    mock_client = httpx.Client(transport=httpx.MockTransport(handler))
    es_res = validate_eql_against_elasticsearch(
        build_dir=tmp_path, es_url="http://es", es_user="u", es_password="p", client=mock_client
    )
    assert len(es_res) == manifest["rule_count"]

    kbn_res = deploy_eql_rules_to_kibana(
        build_dir=tmp_path, kibana_url="http://kbn", es_user="u", es_password="p", prune=True, client=mock_client
    )
    assert kbn_res["deployed"][0]["action"] == "updated"
    assert kbn_res["deployed"][1]["action"] == "created"
    assert kbn_res["pruned"] == ["sigma-stale-deleted-rule"]

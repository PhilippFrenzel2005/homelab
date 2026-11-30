"""Unit tests for the Elastic Security ECS -> ClickHouse OCSF v1.3 bridge."""

from __future__ import annotations

from homelab_soc.elastic_to_ocsf import ecs_doc_to_ocsf_row


def test_ecs_windows_security_and_process_normalize_to_ocsf():
    win_sec = {
        "@timestamp": "2026-11-29T21:10:00.123Z",
        "event": {"dataset": "system.security", "category": ["authentication"], "code": "4769"},
        "host": {"name": "win-dc01.corp.soc.lab"},
        "winlog": {"event_data": {"SubjectUserName": "jdoe", "TargetUserName": "svc_sql", "IpAddress": "10.66.66.50"}},
    }
    row = ecs_doc_to_ocsf_row("doc-1", win_sec)
    assert row["event_uid"] == "es-doc-1"
    assert row["class_name"] == "authentication"
    assert row["host_name"] == "win-dc01"
    assert row["event_code"] == "4769"
    assert row["actor_user"] == "jdoe"
    assert row["target_user"] == "svc_sql"
    assert row["src_ip"] == "10.66.66.50"

    lin_proc = {
        "@timestamp": "2026-11-29T21:11:00.456Z",
        "event": {"dataset": "endpoint.events.process", "category": ["process"], "action": "exec"},
        "host": {"name": "lin-srv01"},
        "user": {"name": "socadmin"},
        "process": {
            "entity_id": "p-1",
            "executable": "/usr/bin/curl",
            "command_line": "curl http://10.66.66.50:18080/beacon",
            "parent": {"entity_id": "p-0", "executable": "/bin/bash"},
        },
        "destination": {"ip": "10.66.66.50", "port": 18080},
    }
    prow = ecs_doc_to_ocsf_row("doc-2", lin_proc)
    assert prow["class_name"] == "process_activity"
    assert prow["host_name"] == "lin-srv01"
    assert prow["process_path"] == "/usr/bin/curl"
    assert prow["parent_process_path"] == "/bin/bash"
    assert prow["dst_ip"] == "10.66.66.50"
    assert prow["dst_port"] == 18080

"""Unit tests for the Elastic Security ECS -> ClickHouse OCSF v1.3 bridge."""

from __future__ import annotations

import json
from pathlib import Path

from homelab_soc.elastic_to_ocsf import (
    ecs_doc_to_ocsf_row,
    is_newer_timestamp,
    parse_iso_timestamp,
    run_once,
)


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


def test_timestamp_comparison_handles_variable_fractional_seconds():
    # Regression: raw string comparison evaluates ".2Z" > ".234Z" because 'Z' > '3',
    # trapping the cursor in an infinite replay loop.
    assert is_newer_timestamp("2026-12-01T06:39:11.234Z", "2026-12-01T06:39:11.2Z")
    assert is_newer_timestamp("2026-12-01T06:39:11.201232Z", "2026-12-01T06:39:11.2Z")
    assert is_newer_timestamp("2026-12-01T06:39:11.2021909Z", "2026-12-01T06:39:11.2021901Z")
    assert not is_newer_timestamp("2026-12-01T06:39:11.200Z", "2026-12-01T06:39:11.2Z")
    assert not is_newer_timestamp("2026-12-01T06:39:11.199Z", "2026-12-01T06:39:11.2Z")
    assert parse_iso_timestamp("2026-12-01T07:39:11.25+01:00") == parse_iso_timestamp(
        "2026-12-01T06:39:11.250Z"
    )


def test_run_once_advances_cursor_past_short_fractional_timestamp(tmp_path: Path, monkeypatch):
    cursor_path = tmp_path / "cursor.json"
    cursor_path.write_text(
        json.dumps({"last_ts": "2026-12-01T06:39:11.2Z", "total_ingested": 0}),
        encoding="utf-8",
    )

    batches = [
        [
            {
                "_id": "hit-1",
                "_source": {
                    "@timestamp": "2026-12-01T06:39:11.201232Z",
                    "event": {"dataset": "windows.sysmon_operational", "code": "1"},
                    "host": {"name": "win-ws01"},
                },
            },
            {
                "_id": "hit-2",
                "_source": {
                    "@timestamp": "2026-12-01T06:39:11.234Z",
                    "event": {"dataset": "windows.sysmon_operational", "code": "1"},
                    "host": {"name": "win-dc01"},
                },
            },
        ],
    ]

    seen_since: list[str] = []

    def fake_fetch(_client, *, es_url: str, since_iso: str, batch_size: int = 250):
        seen_since.append(since_iso)
        return batches.pop(0) if batches else []

    class FakeResp:
        def raise_for_status(self) -> None:
            return None

    class FakeClient:
        def __init__(self, *args, **kwargs):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return False

        def post(self, *args, **kwargs):
            return FakeResp()

    monkeypatch.setattr("homelab_soc.elastic_to_ocsf._fetch_batch", fake_fetch)
    monkeypatch.setattr("homelab_soc.elastic_to_ocsf.httpx.Client", FakeClient)

    written = run_once(
        es_url="http://es.local:9200",
        es_headers={},
        ch_url="http://ch.local:8123",
        ch_auth=None,
        bus_url="http://127.0.0.1:8905",
        cursor_path=cursor_path,
        batch_size=250,
        max_batches=5,
    )
    assert written == 2
    assert seen_since == ["2026-12-01T06:39:11.2Z"]
    saved = json.loads(cursor_path.read_text(encoding="utf-8"))
    assert saved["last_ts"] == "2026-12-01T06:39:11.234Z"

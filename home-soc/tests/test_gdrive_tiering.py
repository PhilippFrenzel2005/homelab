from __future__ import annotations

import importlib.util
import json
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_bootstrap_rclone_conf_permissions_and_rfc3339(tmp_path: Path) -> None:
    mod = _load_module("bootstrap_rclone_conf", "infra/gdrive/bootstrap-rclone-conf.py")
    assert (
        mod.normalize_rfc3339("2026-11-18T18:34:49.252626")
        == "2026-11-18T18:34:49.252626Z"
    )
    assert mod.normalize_rfc3339("2026-11-18T18:34:49Z") == "2026-11-18T18:34:49Z"

    fake_oauth = tmp_path / "oauth.json"
    fake_oauth.write_text(
        json.dumps(
            {
                "client_id": "test-client-id",
                "client_secret": "test-client-secret",
                "token": "test-access-token",
                "refresh_token": "test-refresh-token",
                "expiry": "2026-11-18T18:34:49.252626",
            }
        ),
        encoding="utf-8",
    )
    out_conf = tmp_path / "rclone" / "rclone.conf"
    mod.build_rclone_conf(fake_oauth, out_conf, remote_name="gdrive")

    assert (out_conf.stat().st_mode & 0o777) == 0o600
    assert (out_conf.parent.stat().st_mode & 0o777) == 0o700
    text = out_conf.read_text(encoding="utf-8")
    assert "[gdrive]" in text
    assert "scope = drive" in text
    assert '"expiry":"2026-11-18T18:34:49.252626Z"' in text


def test_export_ocsf_env_resolution(tmp_path: Path, monkeypatch) -> None:
    mod = _load_module("export_ocsf_parquet", "infra/gdrive/export_ocsf_parquet.py")
    monkeypatch.delenv("CLICKHOUSE_PASSWORD", raising=False)
    monkeypatch.delenv("CLICKHOUSE_READER_PASSWORD", raising=False)
    env_file = tmp_path / ".env"
    env_file.write_text(
        "CLICKHOUSE_READER_PASSWORD=placeholder_test_val\n", encoding="utf-8"
    )

    url, user, password = mod.resolve_clickhouse_auth(env_file)
    assert url == "http://192.168.178.130:8123/"
    assert user == "soc_reader"
    assert password == "placeholder_test_val"


def test_export_partition_chunks_ocsf_by_hour_with_low_mem_params(
    tmp_path: Path, monkeypatch
) -> None:
    mod = _load_module("export_ocsf_parquet", "infra/gdrive/export_ocsf_parquet.py")
    recorded_calls: list[tuple[str, str, dict[str, str]]] = []

    def fake_hourly(base_url, user, password, table, ts_col, target_date):
        if table == "ocsf_events":
            return {0: 120, 14: 340}
        return {14: 5}

    def fake_to_file(base_url, user, password, sql, out_path: Path, params=None, timeout=300):
        recorded_calls.append((out_path.name, sql, dict(params or {})))
        out_path.write_bytes(b"PAR1testPAR1")
        return 12

    monkeypatch.setattr(mod, "fetch_hourly_counts", fake_hourly)
    monkeypatch.setattr(mod, "ch_query_to_file", fake_to_file)
    monkeypatch.setattr(mod.subprocess, "run", lambda cmd, check=True: None)

    manifest = mod.export_partition(
        target_date="2026-12-01",
        base_url="http://192.168.178.130:8123/",
        user="soc_reader",
        password="secret",
        remote_base="gdrive:ocsf-lake",
        rclone_conf=tmp_path / "rclone.conf",
    )

    assert manifest["tables"]["ocsf_events"]["chunked_by_hour"] is True
    assert manifest["tables"]["ocsf_events"]["rows"] == 460
    assert [f["file"] for f in manifest["tables"]["ocsf_events"]["files"]] == [
        "ocsf_events_h00.parquet",
        "ocsf_events_h14.parquet",
    ]
    assert manifest["tables"]["detector_verdicts"]["chunked_by_hour"] is False
    assert manifest["tables"]["detector_verdicts"]["file"] == "detector_verdicts.parquet"

    for fname, sql, params in recorded_calls:
        assert "ORDER BY" not in sql
        assert "max_threads" not in params
        assert "max_bytes_before_external_sort" not in params
        assert params["output_format_parquet_compression_method"] == "zstd"

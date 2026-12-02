#!/usr/bin/env python3
"""Export ClickHouse OCSF telemetry & detector verdicts into compressed Parquet partitions.

Writes ZSTD-compressed Parquet files (`ocsf_events.parquet`, `detector_verdicts.parquet`)
and a SHA-256 `manifest.json` to `gdrive:homelab-soc/ocsf-lake/YYYY-MM-DD/`, ready for
direct zero-ETL mounting in Google Colab (`/content/drive/MyDrive/homelab-soc/ocsf-lake/`).
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import tempfile
import urllib.parse
import urllib.request
from pathlib import Path

DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

# (table_name, timestamp_column, chunk_by_hour)
TABLES: tuple[tuple[str, str, bool], ...] = (
    ("ocsf_events", "time_dt", True),
    ("detector_verdicts", "created_dt", False),
)

HOURLY_AUTO_THRESHOLD = 100_000

# ClickHouse `soc_reader` runs in `readonly=1` mode, which rejects execution-tuning
# query settings (e.g. `max_threads`, `max_bytes_before_external_sort`) with Code 164.
# Staying under ClickHouse's 1 GiB RAM limit is achieved by exporting hourly chunks
# without a global `ORDER BY` and streaming each Parquet response directly to disk.
PARQUET_CH_PARAMS: dict[str, str] = {
    "output_format_parquet_compression_method": "zstd",
}


def load_env_file(env_path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    if not env_path.is_file():
        return values
    for raw_line in env_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        values[key.strip()] = val.strip().strip("'\"")
    return values


def resolve_clickhouse_auth(env_file: Path) -> tuple[str, str, str]:
    file_vals = load_env_file(env_file)
    url = os.environ.get("CLICKHOUSE_URL") or file_vals.get(
        "CLICKHOUSE_URL", "http://192.168.178.130:8123/"
    )
    user = os.environ.get("CLICKHOUSE_USER") or file_vals.get(
        "CLICKHOUSE_USER", "soc_reader"
    )
    password = (
        os.environ.get("CLICKHOUSE_PASSWORD")
        or os.environ.get("CLICKHOUSE_READER_PASSWORD")
        or file_vals.get("CLICKHOUSE_READER_PASSWORD", "")
    )
    if not password:
        raise RuntimeError(
            f"ClickHouse password not found in environment or {env_file} (CLICKHOUSE_READER_PASSWORD)"
        )
    return url, user, password


def _build_ch_request(
    base_url: str,
    user: str,
    password: str,
    sql: str,
    params: dict[str, str] | None = None,
) -> urllib.request.Request:
    parsed = urllib.parse.urlsplit(base_url)
    query_dict = dict(urllib.parse.parse_qsl(parsed.query))
    if params:
        query_dict.update(params)
    full_url = urllib.parse.urlunsplit(
        (
            parsed.scheme,
            parsed.netloc,
            parsed.path or "/",
            urllib.parse.urlencode(query_dict),
            parsed.fragment,
        )
    )
    req = urllib.request.Request(full_url, data=sql.encode("utf-8"), method="POST")
    token = base64.b64encode(f"{user}:{password}".encode()).decode("ascii")
    req.add_header("Authorization", f"Basic {token}")
    return req


def ch_query_bytes(
    base_url: str,
    user: str,
    password: str,
    sql: str,
    params: dict[str, str] | None = None,
    timeout: int = 120,
) -> bytes:
    req = _build_ch_request(base_url, user, password, sql, params=params)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def ch_query_to_file(
    base_url: str,
    user: str,
    password: str,
    sql: str,
    out_path: Path,
    params: dict[str, str] | None = None,
    timeout: int = 300,
) -> int:
    """Stream ClickHouse HTTP query output directly to disk in 1 MiB chunks."""
    req = _build_ch_request(base_url, user, password, sql, params=params)
    written = 0
    with urllib.request.urlopen(req, timeout=timeout) as resp, out_path.open("wb") as handle:
        while True:
            chunk = resp.read(1024 * 1024)
            if not chunk:
                break
            handle.write(chunk)
            written += len(chunk)
    return written


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def fetch_hourly_counts(
    base_url: str,
    user: str,
    password: str,
    table: str,
    ts_col: str,
    target_date: str,
) -> dict[int, int]:
    sql = (
        f"SELECT toHour({ts_col}) AS hr, count() AS cnt FROM soc.{table} "
        f"WHERE toDate({ts_col}) = toDate({{p_date:String}}) "
        f"GROUP BY hr ORDER BY hr FORMAT TabSeparated"
    )
    raw = ch_query_bytes(
        base_url,
        user,
        password,
        sql,
        params={"param_p_date": target_date},
    ).decode("utf-8")
    counts: dict[int, int] = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        hr_str, cnt_str = line.split("\t", 1)
        cnt = int(cnt_str)
        if cnt > 0:
            counts[int(hr_str)] = cnt
    return counts


def export_partition(
    target_date: str,
    base_url: str,
    user: str,
    password: str,
    remote_base: str,
    rclone_conf: Path,
    drive_root_folder_id: str | None = None,
) -> dict[str, object]:
    if not DATE_RE.match(target_date):
        raise ValueError(f"Invalid YYYY-MM-DD partition date: {target_date!r}")

    partition_remote = f"{remote_base.rstrip('/')}/{target_date}"
    manifest: dict[str, object] = {
        "partition_date": target_date,
        "exported_at_utc": dt.datetime.now(dt.UTC).isoformat(),
        "compression": "zstd",
        "tables": {},
    }
    tables_meta: dict[str, dict[str, object]] = {}

    with tempfile.TemporaryDirectory(prefix=f"ocsf_parquet_{target_date}_") as tmp_dir:
        stage = Path(tmp_dir)
        for table, ts_col, default_chunk_by_hour in TABLES:
            hourly_counts = fetch_hourly_counts(
                base_url, user, password, table, ts_col, target_date
            )
            row_count = sum(hourly_counts.values())
            use_hourly = (
                (default_chunk_by_hour or row_count > HOURLY_AUTO_THRESHOLD)
                and bool(hourly_counts)
            )

            if use_hourly:
                chunk_files: list[dict[str, object]] = []
                total_bytes = 0
                for hour in sorted(hourly_counts):
                    out_file = stage / f"{table}_h{hour:02d}.parquet"
                    export_sql = (
                        f"SELECT * FROM soc.{table} "
                        f"WHERE toDate({ts_col}) = toDate({{p_date:String}}) "
                        f"AND toHour({ts_col}) = {{p_hour:UInt8}} "
                        f"FORMAT Parquet"
                    )
                    params = {
                        **PARQUET_CH_PARAMS,
                        "param_p_date": target_date,
                        "param_p_hour": str(hour),
                    }
                    nbytes = ch_query_to_file(
                        base_url, user, password, export_sql, out_file, params=params
                    )
                    total_bytes += nbytes
                    chunk_files.append(
                        {
                            "hour": hour,
                            "file": out_file.name,
                            "rows": hourly_counts[hour],
                            "bytes": nbytes,
                            "sha256": sha256_file(out_file),
                        }
                    )
                tables_meta[table] = {
                    "chunked_by_hour": True,
                    "files": chunk_files,
                    "rows": row_count,
                    "bytes": total_bytes,
                }
            else:
                out_file = stage / f"{table}.parquet"
                export_sql = (
                    f"SELECT * FROM soc.{table} "
                    f"WHERE toDate({ts_col}) = toDate({{p_date:String}}) "
                    f"FORMAT Parquet"
                )
                params = {
                    **PARQUET_CH_PARAMS,
                    "param_p_date": target_date,
                }
                nbytes = ch_query_to_file(
                    base_url, user, password, export_sql, out_file, params=params
                )
                tables_meta[table] = {
                    "chunked_by_hour": False,
                    "file": out_file.name,
                    "rows": row_count,
                    "bytes": nbytes,
                    "sha256": sha256_file(out_file),
                }

        manifest["tables"] = tables_meta
        manifest_path = stage / "manifest.json"
        manifest_path.write_text(
            json.dumps(manifest, indent=2) + "\n", encoding="utf-8"
        )

        rclone_cmd = [
            "rclone",
            "copy",
            "--config",
            str(rclone_conf),
            "--bind",
            "0.0.0.0",
        ]
        if drive_root_folder_id:
            rclone_cmd.extend(["--drive-root-folder-id", drive_root_folder_id])
        rclone_cmd.extend([str(stage), partition_remote])
        subprocess.run(rclone_cmd, check=True)

    return manifest


def main() -> None:
    default_date = dt.datetime.now(dt.UTC).strftime("%Y-%m-%d")
    parser = argparse.ArgumentParser(
        description="Export ClickHouse OCSF tables to ZSTD Parquet on Google Drive."
    )
    parser.add_argument(
        "--date", default=default_date, help="UTC partition date (YYYY-MM-DD)"
    )
    parser.add_argument(
        "--include-yesterday",
        action="store_true",
        help="Also export yesterday's UTC partition so late-night events are finalized.",
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        default=Path("/srv/soc/.env"),
        help="Path to SOC .env containing CLICKHOUSE_READER_PASSWORD",
    )
    parser.add_argument(
        "--remote-base",
        default="gdrive:ocsf-lake",
        help="Destination rclone remote path for OCSF Parquet partitions",
    )
    parser.add_argument(
        "--drive-root-folder-id",
        default="1rllz31-zxW2Ni68rqIIKa8cwSBxYcOsE",
        help="Google Drive root folder ID for homelab-soc (path-independent)",
    )
    parser.add_argument(
        "--rclone-conf",
        type=Path,
        default=Path("/root/.config/rclone/rclone.conf"),
        help="Path to 0600 rclone configuration file",
    )
    args = parser.parse_args()

    base_url, user, password = resolve_clickhouse_auth(args.env_file)
    dates = [args.date]
    if args.include_yesterday:
        parsed_day = dt.date.fromisoformat(args.date)
        yesterday = (parsed_day - dt.timedelta(days=1)).isoformat()
        dates.insert(0, yesterday)

    for target_date in dates:
        manifest = export_partition(
            target_date=target_date,
            base_url=base_url,
            user=user,
            password=password,
            remote_base=args.remote_base,
            rclone_conf=args.rclone_conf,
            drive_root_folder_id=args.drive_root_folder_id or None,
        )
        print(json.dumps(manifest))


if __name__ == "__main__":
    main()

"""Direct PostgreSQL persistence & NocoBase-compatible CRUD layer for the Unified SOC Command Center.

Eliminates NocoBase runtime dependency while keeping 100% compatibility with existing
`soc_cases`, `soc_alerts`, `soc_observables`, `soc_response_actions`, `soc_case_notes`,
`soc_automation_runs`, and `soc_drilldown_searches` tables in `soc-postgres` (`nocobase` DB),
plus new tables `soc_dac_deploys`, `soc_purple_drills`, and `soc_ai_jobs`.
"""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg
import yaml
from psycopg.rows import dict_row

ALLOWED_COLLECTIONS: frozenset[str] = frozenset(
    {
        "soc_cases",
        "soc_alerts",
        "soc_observables",
        "soc_response_actions",
        "soc_case_notes",
        "soc_automation_runs",
        "soc_drilldown_searches",
        "soc_dac_deploys",
        "soc_purple_drills",
        "soc_ai_jobs",
    }
)

_IDENT_RE = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")
_COLUMNS_CACHE: dict[str, set[str]] = {}
_JSONB_COLS: dict[str, set[str]] = {}
_SCHEMA_READY = False

SOC_DETECTIONS_DIR = Path(os.environ.get("SOC_DETECTIONS_DIR", "/root/soc-detections"))
PURPLE_WRITEUPS_DIR = Path(os.environ.get("PURPLE_WRITEUPS_DIR", "/root/purple-writeups"))


def _pg_dsn() -> str:
    host = os.environ.get("SOC_PG_HOST", "172.26.0.3")
    port = os.environ.get("SOC_PG_PORT", "5432")
    db = os.environ.get("SOC_PG_DB", "nocobase")
    user = os.environ.get("SOC_PG_USER", "socadmin")
    pw = os.environ.get("SOC_PG_PASSWORD", "992c28fa1953a1ee38109f04816136ba8a968a0aeb8922ad")
    return f"host={host} port={port} dbname={db} user={user} password={pw} connect_timeout=4"


def _connect() -> psycopg.Connection[dict[str, Any]]:
    return psycopg.connect(_pg_dsn(), row_factory=dict_row, autocommit=True)


def ensure_workbench_schema() -> None:
    """Create new Command Center tables idempotently without disturbing existing SOC tables."""
    global _SCHEMA_READY
    if _SCHEMA_READY:
        return
    ddl = """
    CREATE TABLE IF NOT EXISTS soc_dac_deploys (
        id BIGSERIAL PRIMARY KEY,
        "createdAt" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        commit_sha VARCHAR(64) DEFAULT '',
        ref VARCHAR(128) DEFAULT 'main',
        actor VARCHAR(128) DEFAULT 'local',
        status VARCHAR(32) DEFAULT 'success',
        deployed_count INT DEFAULT 0,
        pruned_count INT DEFAULT 0,
        rules_json JSONB DEFAULT '[]'::jsonb,
        pruned_json JSONB DEFAULT '[]'::jsonb,
        deployed_at TIMESTAMPTZ DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS soc_purple_drills (
        id BIGSERIAL PRIMARY KEY,
        "createdAt" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        drill_id VARCHAR(64) UNIQUE NOT NULL,
        difficulty VARCHAR(32) DEFAULT 'L1',
        title VARCHAR(255) DEFAULT '',
        status VARCHAR(32) DEFAULT 'active',
        started_at TIMESTAMPTZ DEFAULT NOW(),
        revealed_at TIMESTAMPTZ,
        scenario_json JSONB DEFAULT '{}'::jsonb,
        analyst_notes TEXT DEFAULT '',
        grade_json JSONB DEFAULT '{}'::jsonb
    );
    CREATE TABLE IF NOT EXISTS soc_ai_jobs (
        id BIGSERIAL PRIMARY KEY,
        "createdAt" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        "updatedAt" TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        worker VARCHAR(64) NOT NULL,
        prompt TEXT DEFAULT '',
        status VARCHAR(32) DEFAULT 'completed',
        response TEXT DEFAULT '',
        meta_json JSONB DEFAULT '{}'::jsonb
    );
    """
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(ddl)
    _SCHEMA_READY = True


def _get_table_columns(conn: psycopg.Connection[dict[str, Any]], table: str) -> tuple[set[str], set[str]]:
    if table in _COLUMNS_CACHE:
        return _COLUMNS_CACHE[table], _JSONB_COLS.get(table, set())
    with conn.cursor() as cur:
        cur.execute(
            "SELECT column_name, data_type FROM information_schema.columns "
            "WHERE table_schema = 'public' AND table_name = %s",
            (table,),
        )
        rows = cur.fetchall()
    cols = {r["column_name"] for r in rows}
    jcols = {r["column_name"] for r in rows if r["data_type"] in ("json", "jsonb")}
    _COLUMNS_CACHE[table] = cols
    _JSONB_COLS[table] = jcols
    return cols, jcols


def _serialize_row(row: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in row.items():
        if isinstance(v, datetime):
            out[k] = v.astimezone(UTC).isoformat()
        else:
            out[k] = v
    return out


def _qident(name: str) -> str:
    if not _IDENT_RE.match(name):
        raise ValueError(f"Invalid SQL identifier: {name!r}")
    return f'"{name}"'


def _build_where(filter_obj: Any, valid_cols: set[str], params: list[Any]) -> str:
    """Translate NocoBase JSON filter syntax (`$eq`, `$ne`, `$in`, `$includes`, `$and`, `$or`) to parameterized SQL."""
    if not isinstance(filter_obj, dict) or not filter_obj:
        return ""
    clauses: list[str] = []
    for k, v in filter_obj.items():
        if k == "$and" and isinstance(v, list):
            sub = [_build_where(item, valid_cols, params) for item in v]
            sub = [s for s in sub if s]
            if sub:
                clauses.append("(" + " AND ".join(sub) + ")")
            continue
        if k == "$or" and isinstance(v, list):
            sub = [_build_where(item, valid_cols, params) for item in v]
            sub = [s for s in sub if s]
            if sub:
                clauses.append("(" + " OR ".join(sub) + ")")
            continue
        if k not in valid_cols:
            continue
        col_sql = _qident(k)
        if isinstance(v, dict):
            for op, val in v.items():
                if op == "$eq":
                    if val is None:
                        clauses.append(f"{col_sql} IS NULL")
                    else:
                        clauses.append(f"{col_sql} = %s")
                        params.append(val)
                elif op == "$ne":
                    if val is None:
                        clauses.append(f"{col_sql} IS NOT NULL")
                    else:
                        clauses.append(f"({col_sql} IS NULL OR {col_sql} <> %s)")
                        params.append(val)
                elif op == "$in" and isinstance(val, list):
                    if not val:
                        clauses.append("FALSE")
                    else:
                        clauses.append(f"{col_sql} = ANY(%s)")
                        params.append(val)
                elif op in ("$includes", "$iLike", "$like"):
                    clauses.append(f"CAST({col_sql} AS TEXT) ILIKE %s")
                    params.append(f"%{val}%")
                elif op == "$gt":
                    clauses.append(f"{col_sql} > %s")
                    params.append(val)
                elif op == "$gte":
                    clauses.append(f"{col_sql} >= %s")
                    params.append(val)
                elif op == "$lt":
                    clauses.append(f"{col_sql} < %s")
                    params.append(val)
                elif op == "$lte":
                    clauses.append(f"{col_sql} <= %s")
                    params.append(val)
                elif op == "$null":
                    clauses.append(f"{col_sql} IS NULL" if val else f"{col_sql} IS NOT NULL")
                elif op == "$notNull":
                    clauses.append(f"{col_sql} IS NOT NULL" if val else f"{col_sql} IS NULL")
        elif v is None:
            clauses.append(f"{col_sql} IS NULL")
        else:
            clauses.append(f"{col_sql} = %s")
            params.append(v)
    return " AND ".join(clauses)


def _coerce_val(col: str, val: Any, jsonb_cols: set[str]) -> Any:
    if col in jsonb_cols:
        if val is None:
            return None
        if isinstance(val, str):
            try:
                json.loads(val)
                return val
            except ValueError:
                return json.dumps({"raw": val})
        return json.dumps(val)
    if isinstance(val, (dict, list)):
        return json.dumps(val)
    return val


def handle_nocobase_compat(
    *,
    method: str,
    collection: str,
    action: str,
    query: dict[str, list[str]],
    body: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Drop-in NocoBase REST API shim (`/api/<collection>:<action>`) backed directly by `soc-postgres`."""
    if collection not in ALLOWED_COLLECTIONS:
        return 404, {"errors": [{"message": f"Unknown collection {collection!r}"}]}
    ensure_workbench_schema()

    def _q1(name: str, default: str = "") -> str:
        vals = query.get(name) or []
        return vals[0] if vals else default

    filter_obj: dict[str, Any] = {}
    raw_filter = _q1("filter")
    if raw_filter:
        try:
            parsed = json.loads(raw_filter)
            if isinstance(parsed, dict):
                filter_obj = parsed
        except ValueError:
            pass
    # Also support NocoBase bracket query params like filter[case_key]=SOC-001
    for qk, qv in query.items():
        if qk.startswith("filter[") and qk.endswith("]") and qv:
            inner = qk[7:-1]
            if "][" in inner:
                parts = inner.split("][")
                if len(parts) == 2:
                    filter_obj.setdefault(parts[0], {})[parts[1]] = qv[0]
            else:
                filter_obj[inner] = qv[0]

    tk = _q1("filterByTk")
    if tk and "id" not in filter_obj:
        try:
            filter_obj["id"] = int(tk)
        except ValueError:
            filter_obj["id"] = tk

    with _connect() as conn:
        valid_cols, jsonb_cols = _get_table_columns(conn, collection)
        tbl_sql = _qident(collection)

        if action == "list":
            page = max(1, int(_q1("page", "1") or 1))
            page_size = min(200, max(1, int(_q1("pageSize", "20") or 20)))
            offset = (page - 1) * page_size
            params: list[Any] = []
            where = _build_where(filter_obj, valid_cols, params)
            where_sql = f" WHERE {where}" if where else ""

            order_parts: list[str] = []
            for s in query.get("sort") or query.get("sort[]") or ["-id"]:
                for part in str(s).split(","):
                    part = part.strip()
                    if not part:
                        continue
                    desc = part.startswith("-")
                    col = part[1:] if desc else part
                    if col in valid_cols:
                        order_parts.append(f"{_qident(col)} {'DESC' if desc else 'ASC'}")
            order_sql = " ORDER BY " + ", ".join(order_parts or ['"id" DESC'])

            with conn.cursor() as cur:
                cur.execute(f"SELECT COUNT(*) AS cnt FROM {tbl_sql}{where_sql}", params)
                total = int((cur.fetchone() or {}).get("cnt", 0))
                cur.execute(
                    f"SELECT * FROM {tbl_sql}{where_sql}{order_sql} LIMIT %s OFFSET %s",
                    [*params, page_size, offset],
                )
                rows = [_serialize_row(r) for r in cur.fetchall()]
            return 200, {
                "data": rows,
                "meta": {
                    "count": total,
                    "page": page,
                    "pageSize": page_size,
                    "totalPage": max(1, (total + page_size - 1) // page_size),
                },
            }

        if action == "get":
            params = []
            where = _build_where(filter_obj, valid_cols, params)
            where_sql = f" WHERE {where}" if where else ""
            with conn.cursor() as cur:
                cur.execute(f"SELECT * FROM {tbl_sql}{where_sql} ORDER BY \"id\" DESC LIMIT 1", params)
                row = cur.fetchone()
            return 200, {"data": _serialize_row(row) if row else None}

        if action == "create":
            payload = dict(body or {})
            now_iso = datetime.now(UTC)
            if "createdAt" in valid_cols and "createdAt" not in payload:
                payload["createdAt"] = now_iso
            if "updatedAt" in valid_cols and "updatedAt" not in payload:
                payload["updatedAt"] = now_iso
            cols: list[str] = []
            vals: list[Any] = []
            for k, v in payload.items():
                if k in valid_cols and k != "id":
                    cols.append(_qident(k))
                    vals.append(_coerce_val(k, v, jsonb_cols))
            if not cols:
                return 400, {"errors": [{"message": "No valid columns supplied for create"}]}
            placeholders = ", ".join(["%s"] * len(vals))
            with conn.cursor() as cur:
                cur.execute(
                    f"INSERT INTO {tbl_sql} ({', '.join(cols)}) VALUES ({placeholders}) RETURNING *",
                    vals,
                )
                row = cur.fetchone()
            return 200, {"data": _serialize_row(row) if row else {}}

        if action == "update":
            payload = dict(body or {})
            if "updatedAt" in valid_cols:
                payload["updatedAt"] = datetime.now(UTC)
            sets: list[str] = []
            vals = []
            for k, v in payload.items():
                if k in valid_cols and k not in ("id", "createdAt"):
                    sets.append(f"{_qident(k)} = %s")
                    vals.append(_coerce_val(k, v, jsonb_cols))
            if not sets:
                return 400, {"errors": [{"message": "No valid columns supplied for update"}]}
            where_params: list[Any] = []
            where = _build_where(filter_obj, valid_cols, where_params)
            if not where:
                return 400, {"errors": [{"message": "update requires filterByTk or filter"}]}
            with conn.cursor() as cur:
                cur.execute(
                    f"UPDATE {tbl_sql} SET {', '.join(sets)} WHERE {where} RETURNING *",
                    [*vals, *where_params],
                )
                rows = [_serialize_row(r) for r in cur.fetchall()]
            return 200, {"data": rows[0] if len(rows) == 1 else rows}

        if action == "destroy":
            where_params = []
            where = _build_where(filter_obj, valid_cols, where_params)
            if not where:
                return 400, {"errors": [{"message": "destroy requires filterByTk or filter"}]}
            with conn.cursor() as cur:
                cur.execute(f"DELETE FROM {tbl_sql} WHERE {where}", where_params)
            return 200, {"data": {"deleted": True}}

    return 400, {"errors": [{"message": f"Unsupported action {action!r}"}]}


def get_workbench_counts() -> dict[str, Any]:
    ensure_workbench_schema()
    try:
        with _connect() as conn, conn.cursor() as cur:
            counts: dict[str, int] = {}
            for key, tbl in [
                ("cases_count", "soc_cases"),
                ("alerts_count", "soc_alerts"),
                ("runs_count", "soc_automation_runs"),
                ("approvals_pending", "soc_response_actions"),
                ("dac_deploys_count", "soc_dac_deploys"),
            ]:
                if key == "approvals_pending":
                    cur.execute("SELECT COUNT(*) AS c FROM soc_response_actions WHERE status = 'pending_approval'")
                else:
                    cur.execute(f"SELECT COUNT(*) AS c FROM {tbl}")
                counts[key] = int((cur.fetchone() or {}).get("c", 0))
            return {"ok": True, "backend": "postgres", **counts}
    except Exception as exc:
        return {"ok": False, "backend": "postgres", "error": str(exc)[:200]}


def get_workbench_desk_data() -> dict[str, Any]:
    """Unified payload for Alerts/Cases IR Desk, SOAR Runs, T1 AI Scorecard, Approvals & DaC."""
    ensure_workbench_schema()
    with _connect() as conn, conn.cursor() as cur:
        cur.execute('SELECT * FROM soc_cases ORDER BY "updatedAt" DESC LIMIT 40')
        cases = [_serialize_row(r) for r in cur.fetchall()]

        cur.execute('SELECT * FROM soc_alerts ORDER BY id DESC LIMIT 80')
        alerts = [_serialize_row(r) for r in cur.fetchall()]

        cur.execute('SELECT * FROM soc_automation_runs ORDER BY id DESC LIMIT 60')
        runs = [_serialize_row(r) for r in cur.fetchall()]

        cur.execute('SELECT * FROM soc_response_actions ORDER BY id DESC LIMIT 30')
        approvals = [_serialize_row(r) for r in cur.fetchall()]

        cur.execute('SELECT * FROM soc_case_notes ORDER BY id DESC LIMIT 40')
        notes = [_serialize_row(r) for r in cur.fetchall()]

        cur.execute('SELECT * FROM soc_dac_deploys ORDER BY id DESC LIMIT 20')
        dac_deploys = [_serialize_row(r) for r in cur.fetchall()]

        cur.execute('SELECT * FROM soc_purple_drills ORDER BY id DESC LIMIT 15')
        drills = [_serialize_row(r) for r in cur.fetchall()]

        cur.execute('SELECT * FROM soc_ai_jobs ORDER BY id DESC LIMIT 25')
        ai_jobs = [_serialize_row(r) for r in cur.fetchall()]

        # Compute T1 AI Triage Scorecard directly from Postgres (soc_cases + soc_alerts)
        cur.execute("""
            SELECT
                (SELECT COUNT(*) FROM soc_alerts) AS total,
                (SELECT COUNT(*) FROM soc_alerts WHERE status IN ('escalated', 'investigating')) AS tp_escalated,
                (SELECT COUNT(*) FROM soc_alerts WHERE status IN ('closed', 'false_positive', 'auto_closed')) AS fp_closed,
                (SELECT COUNT(*) FROM soc_alerts WHERE status IN ('new', 'open', 'pending') OR status IS NULL) AS pending,
                COALESCE((SELECT ROUND(AVG(NULLIF(ai_confidence, 0)), 1) FROM soc_cases), 0) AS avg_confidence
        """)
        t1_stats = dict(cur.fetchone() or {})
        for k in list(t1_stats):
            if hasattr(t1_stats[k], "__float__") and not isinstance(t1_stats[k], int):
                t1_stats[k] = float(t1_stats[k])

        cur.execute("""
            SELECT
                COUNT(*) AS total_runs,
                COUNT(*) FILTER (WHERE status = 'success') AS success_runs,
                COUNT(*) FILTER (WHERE status = 'error') AS error_runs,
                COALESCE(ROUND(AVG(NULLIF(duration_ms, 0))), 0) AS avg_duration_ms
            FROM soc_automation_runs
        """)
        soar_stats = dict(cur.fetchone() or {})
        for k in list(soar_stats):
            if hasattr(soar_stats[k], "__float__") and not isinstance(soar_stats[k], int):
                soar_stats[k] = float(soar_stats[k])

    return {
        "cases": cases,
        "alerts": alerts,
        "runs": runs,
        "approvals": approvals,
        "notes": notes,
        "dac_deploys": dac_deploys,
        "drills": drills,
        "ai_jobs": ai_jobs,
        "t1_stats": t1_stats,
        "soar_stats": soar_stats,
        "sigma_rules": list_sigma_catalog(),
        "writeups": list_purple_writeups(),
    }


def list_sigma_catalog() -> list[dict[str, Any]]:
    sigma_dir = SOC_DETECTIONS_DIR / "sigma"
    if not sigma_dir.is_dir():
        sigma_dir = Path("/root/homelab/home-soc/rules/sigma")
    if not sigma_dir.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for p in sorted(sigma_dir.glob("*.yml")):
        try:
            doc = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            tags = [str(t) for t in (doc.get("tags") or [])]
            mitre = [
                t.split(".", 1)[1].upper()
                for t in tags
                if t.lower().startswith("attack.t")
            ]
            ls = doc.get("logsource") or {}
            out.append(
                {
                    "file": p.name,
                    "id": str(doc.get("id") or ""),
                    "kibana_rule_id": f"sigma-{doc.get('id', '')}",
                    "title": str(doc.get("title") or p.stem),
                    "level": str(doc.get("level") or "medium"),
                    "status": str(doc.get("status") or "experimental"),
                    "description": str(doc.get("description") or ""),
                    "logsource": f"{ls.get('product', '?')}/{ls.get('service') or ls.get('category') or '?'}",
                    "mitre": mitre,
                    "github_url": f"https://github.com/PhilippFrenzel2005/soc-detections/blob/main/sigma/{p.name}",
                }
            )
        except Exception:
            continue
    return out


def list_purple_writeups() -> list[dict[str, Any]]:
    ex_dir = PURPLE_WRITEUPS_DIR / "exercises"
    if not ex_dir.is_dir():
        return []
    out: list[dict[str, Any]] = []
    for folder in sorted(ex_dir.iterdir(), reverse=True):
        if not folder.is_dir():
            continue
        manifest_path = folder / "manifest.json"
        writeup_path = folder / "WRITEUP.md"
        meta: dict[str, Any] = {
            "slug": folder.name,
            "title": folder.name.replace("_", " "),
            "date": folder.name[:10],
            "techniques": [],
            "has_writeup": writeup_path.is_file(),
            "github_url": f"https://github.com/PhilippFrenzel2005/purple-writeups/tree/main/exercises/{folder.name}",
        }
        if manifest_path.is_file():
            try:
                m = json.loads(manifest_path.read_text(encoding="utf-8"))
                meta["title"] = m.get("title") or meta["title"]
                meta["date"] = m.get("date") or meta["date"]
                meta["mode"] = m.get("mode") or "guided"
                meta["summary"] = m.get("summary") or ""
                meta["techniques"] = m.get("techniques") or []
            except ValueError:
                pass
        out.append(meta)
    return out[:20]


def record_dac_deploy(payload: dict[str, Any]) -> dict[str, Any]:
    ensure_workbench_schema()
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO soc_dac_deploys (commit_sha, ref, actor, status, deployed_count, pruned_count, rules_json, pruned_json, deployed_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s::jsonb, %s::jsonb, COALESCE(%s::timestamptz, NOW()))
            RETURNING *
            """,
            (
                str(payload.get("commit_sha") or "local")[:64],
                str(payload.get("ref") or "main")[:128],
                str(payload.get("actor") or "local")[:128],
                str(payload.get("status") or "success")[:32],
                int(payload.get("deployed_count") or 0),
                int(payload.get("pruned_count") or 0),
                json.dumps(payload.get("rules") or []),
                json.dumps(payload.get("pruned") or []),
                payload.get("deployed_at"),
            ),
        )
        return _serialize_row(cur.fetchone() or {})


def log_ai_job(worker: str, prompt: str, response: str, status: str = "completed", meta: dict[str, Any] | None = None) -> dict[str, Any]:
    ensure_workbench_schema()
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO soc_ai_jobs (worker, prompt, status, response, meta_json)
            VALUES (%s, %s, %s, %s, %s::jsonb)
            RETURNING *
            """,
            (worker[:64], prompt[:4000], status[:32], response[:16000], json.dumps(meta or {})),
        )
        return _serialize_row(cur.fetchone() or {})


def create_blind_drill(drill_id: str, difficulty: str, title: str, scenario: dict[str, Any]) -> dict[str, Any]:
    ensure_workbench_schema()
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO soc_purple_drills (drill_id, difficulty, title, status, scenario_json)
            VALUES (%s, %s, %s, 'active', %s::jsonb)
            RETURNING *
            """,
            (drill_id, difficulty, title, json.dumps(scenario)),
        )
        return _serialize_row(cur.fetchone() or {})


def reveal_blind_drill(drill_id: str, analyst_notes: str, grade: dict[str, Any]) -> dict[str, Any] | None:
    ensure_workbench_schema()
    with _connect() as conn, conn.cursor() as cur:
        cur.execute(
            """
            UPDATE soc_purple_drills
            SET status = 'revealed', revealed_at = NOW(), "updatedAt" = NOW(),
                analyst_notes = %s, grade_json = %s::jsonb
            WHERE drill_id = %s
            RETURNING *
            """,
            (analyst_notes, json.dumps(grade), drill_id),
        )
        row = cur.fetchone()
        return _serialize_row(row) if row else None


def get_blind_drill(drill_id: str) -> dict[str, Any] | None:
    ensure_workbench_schema()
    with _connect() as conn, conn.cursor() as cur:
        cur.execute("SELECT * FROM soc_purple_drills WHERE drill_id = %s", (drill_id,))
        row = cur.fetchone()
        return _serialize_row(row) if row else None

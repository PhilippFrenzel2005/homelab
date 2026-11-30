"""SQLite + filesystem persistence for ColabTrain jobs, logs, metrics, and artifacts."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

DEFAULT_STATE_DIR = Path(os.environ.get("COLAB_TRAIN_STATE_DIR", "/var/lib/colab-train"))
DEFAULT_GDRIVE_MODELS_DIR = Path(os.environ.get("COLAB_TRAIN_GDRIVE_DIR", "/srv/gdrive/models"))


def utc_now() -> str:
    return datetime.now(UTC).isoformat()


class JobStore:
    """Thread-safe SQLite + JSONL store for training runs."""

    def __init__(self, state_dir: Path = DEFAULT_STATE_DIR) -> None:
        self.state_dir = Path(state_dir)
        self.runs_dir = self.state_dir / "runs"
        self.sessions_dir = self.state_dir / "sessions"
        self.uploads_dir = self.state_dir / "uploads"
        self.db_path = self.state_dir / "jobs.db"
        self._lock = threading.Lock()
        for d in (self.state_dir, self.runs_dir, self.sessions_dir, self.uploads_dir):
            d.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=15.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
        return conn

    def _init_db(self) -> None:
        with self._lock, self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS jobs (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    preset TEXT NOT NULL DEFAULT '',
                    hardware TEXT NOT NULL,
                    high_mem INTEGER NOT NULL DEFAULT 0,
                    auto_stop INTEGER NOT NULL DEFAULT 1,
                    drive_sync INTEGER NOT NULL DEFAULT 1,
                    status TEXT NOT NULL,
                    session_name TEXT NOT NULL,
                    colab_url TEXT NOT NULL DEFAULT '',
                    gpu_detected TEXT NOT NULL DEFAULT '',
                    drive_path TEXT NOT NULL DEFAULT '',
                    exit_code INTEGER,
                    error TEXT NOT NULL DEFAULT '',
                    config_json TEXT NOT NULL,
                    api_key TEXT NOT NULL DEFAULT '',
                    created_at TEXT NOT NULL,
                    started_at TEXT NOT NULL DEFAULT '',
                    finished_at TEXT NOT NULL DEFAULT ''
                )
                """
            )
            # Migrate existing DBs lacking api_key column
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(jobs)").fetchall()}
            if "api_key" not in cols:
                conn.execute("ALTER TABLE jobs ADD COLUMN api_key TEXT NOT NULL DEFAULT ''")
            # Backfill keys for any existing active/ready jobs without one
            missing = conn.execute(
                "SELECT id FROM jobs WHERE (api_key IS NULL OR api_key = '') AND status IN ('queued','provisioning','syncing','installing','running','collecting','ready')"
            ).fetchall()
            for row in missing:
                conn.execute("UPDATE jobs SET api_key = ? WHERE id = ?", (self.new_api_key(), row["id"]))
            conn.commit()

    def new_api_key(self) -> str:
        return f"sk-ctrain-{secrets.token_urlsafe(24)}"

    def new_job_id(self) -> str:
        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
        return f"ct-{stamp}-{uuid.uuid4().hex[:6]}"

    def run_dir(self, job_id: str) -> Path:
        p = self.runs_dir / job_id
        p.mkdir(parents=True, exist_ok=True)
        return p

    def artifacts_dir(self, job_id: str) -> Path:
        p = self.run_dir(job_id) / "artifacts"
        p.mkdir(parents=True, exist_ok=True)
        return p

    def log_path(self, job_id: str) -> Path:
        return self.run_dir(job_id) / "run.log"

    def metrics_path(self, job_id: str) -> Path:
        return self.run_dir(job_id) / "metrics.jsonl"

    def chat_path(self, job_id: str) -> Path:
        return self.run_dir(job_id) / "chat.jsonl"

    def session_config_path(self, job_id: str) -> Path:
        return self.sessions_dir / f"{job_id}.json"

    def create_job(
        self,
        *,
        name: str,
        mode: str,
        hardware: str,
        high_mem: bool,
        auto_stop: bool,
        drive_sync: bool,
        config: dict[str, Any],
        preset: str = "",
        session_name: str = "",
    ) -> dict[str, Any]:
        job_id = self.new_job_id()
        sess = session_name.strip() or f"ct-{job_id[-6:]}"
        api_key = self.new_api_key()
        now = utc_now()
        self.run_dir(job_id)
        self.log_path(job_id).touch(exist_ok=True)
        self.metrics_path(job_id).touch(exist_ok=True)

        with self._lock, self._connect() as conn:
            conn.execute(
                """
                INSERT INTO jobs (
                    id, name, mode, preset, hardware, high_mem, auto_stop, drive_sync,
                    status, session_name, config_json, api_key, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    job_id,
                    name,
                    mode,
                    preset,
                    hardware,
                    1 if high_mem else 0,
                    1 if auto_stop else 0,
                    1 if drive_sync else 0,
                    "queued",
                    sess,
                    json.dumps(config),
                    api_key,
                    now,
                ),
            )
            conn.commit()
        rec = self.get_job(job_id)
        assert rec is not None
        return rec

    def _row_to_dict(self, row: sqlite3.Row) -> dict[str, Any]:
        d = dict(row)
        d["high_mem"] = bool(d["high_mem"])
        d["auto_stop"] = bool(d["auto_stop"])
        d["drive_sync"] = bool(d["drive_sync"])
        try:
            d["config"] = json.loads(d.pop("config_json", "{}"))
        except ValueError:
            d["config"] = {}
        d["latest_metric"] = self.get_latest_metric(d["id"])
        d["artifacts_count"] = len(self.list_artifacts(d["id"]))
        return d

    def update_job(self, job_id: str, **fields: Any) -> dict[str, Any] | None:
        allowed = {
            "status",
            "hardware",
            "name",
            "mode",
            "preset",
            "auto_stop",
            "drive_sync",
            "colab_url",
            "gpu_detected",
            "drive_path",
            "exit_code",
            "error",
            "started_at",
            "finished_at",
            "session_name",
            "config_json",
        }
        updates: dict[str, Any] = {}
        for k, v in fields.items():
            if k == "config" and isinstance(v, dict):
                updates["config_json"] = json.dumps(v)
            elif k in ("auto_stop", "drive_sync"):
                updates[k] = 1 if v else 0
            elif k in allowed:
                updates[k] = v
        if not updates:
            return self.get_job(job_id)
        cols = ", ".join(f"{k} = ?" for k in updates)
        vals = list(updates.values()) + [job_id]
        with self._lock, self._connect() as conn:
            conn.execute(f"UPDATE jobs SET {cols} WHERE id = ?", vals)
            conn.commit()
        return self.get_job(job_id)

    def get_job(self, job_id: str) -> dict[str, Any] | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT * FROM jobs WHERE id = ?", (job_id,)).fetchone()
        return self._row_to_dict(row) if row else None

    def get_job_by_api_key(self, api_key: str) -> dict[str, Any] | None:
        key = (api_key or "").strip()
        if not key:
            return None
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT * FROM jobs WHERE api_key != ''").fetchall()
        for row in rows:
            candidate = str(row["api_key"] or "")
            if candidate and secrets.compare_digest(candidate, key):
                return self._row_to_dict(row)
        return None

    def rotate_api_key(self, job_id: str) -> dict[str, Any] | None:
        new_key = self.new_api_key()
        with self._lock, self._connect() as conn:
            conn.execute("UPDATE jobs SET api_key = ? WHERE id = ?", (new_key, job_id))
            conn.commit()
        return self.get_job(job_id)

    def get_job_status(self, job_id: str) -> str | None:
        with self._lock, self._connect() as conn:
            row = conn.execute("SELECT status FROM jobs WHERE id = ?", (job_id,)).fetchone()
        return str(row["status"]) if row else None

    def get_status_counts(self) -> dict[str, int]:
        with self._lock, self._connect() as conn:
            rows = conn.execute("SELECT status, COUNT(*) AS cnt FROM jobs GROUP BY status").fetchall()
        counts: dict[str, int] = {}
        for r in rows:
            counts[str(r["status"])] = int(r["cnt"])
        return counts

    def list_jobs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock, self._connect() as conn:
            rows = conn.execute(
                "SELECT * FROM jobs ORDER BY created_at DESC LIMIT ?",
                (max(1, min(limit, 200)),),
            ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def append_chat_message(self, job_id: str, role: str, content: str, *, meta: str = "") -> dict[str, Any]:
        cp = self.chat_path(job_id)
        entry: dict[str, Any] = {"ts": utc_now(), "role": role, "content": content}
        if meta:
            entry["meta"] = meta
        with self._lock, cp.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=False) + "\n")
        return entry

    def read_chat(self, job_id: str, limit: int = 200) -> list[dict[str, Any]]:
        cp = self.chat_path(job_id)
        if not cp.exists():
            return []
        lines = [ln for ln in cp.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        out: list[dict[str, Any]] = []
        for ln in lines[-limit:]:
            try:
                obj = json.loads(ln)
                if isinstance(obj, dict) and obj.get("role"):
                    out.append(obj)
            except ValueError:
                continue
        return out

    def clear_chat(self, job_id: str) -> None:
        cp = self.chat_path(job_id)
        with self._lock:
            cp.unlink(missing_ok=True)

    def append_log(self, job_id: str, text: str) -> None:
        if not text:
            return
        lp = self.log_path(job_id)
        if not text.endswith("\n"):
            text += "\n"
        with self._lock, lp.open("a", encoding="utf-8") as fh:
            fh.write(text)

    def read_logs(self, job_id: str, offset: int = 0, max_bytes: int = 262144) -> tuple[str, int]:
        lp = self.log_path(job_id)
        if not lp.exists():
            return "", 0
        size = lp.stat().st_size
        start = min(max(0, offset), size)
        with lp.open("rb") as fh:
            fh.seek(start)
            chunk = fh.read(max_bytes)
        return chunk.decode("utf-8", errors="replace"), start + len(chunk)

    def append_metric(self, job_id: str, sample: dict[str, Any]) -> None:
        mp = self.metrics_path(job_id)
        entry = {"ts": sample.get("ts") or utc_now(), **sample}
        with self._lock, mp.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry) + "\n")

    def read_metrics(self, job_id: str, limit: int = 400) -> list[dict[str, Any]]:
        mp = self.metrics_path(job_id)
        if not mp.exists():
            return []
        lines = [ln for ln in mp.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
        loss_items: list[dict[str, Any]] = []
        gpu_items: list[dict[str, Any]] = []
        other_items: list[dict[str, Any]] = []
        for ln in lines:
            try:
                parsed = json.loads(ln)
                if not isinstance(parsed, dict):
                    continue
            except ValueError:
                continue
            if parsed.get("loss") is not None or parsed.get("eval_loss") is not None:
                loss_items.append(parsed)
            elif parsed.get("gpu_util") is not None:
                gpu_items.append(parsed)
            else:
                other_items.append(parsed)
        combined = loss_items[-limit:] + gpu_items[-limit:] + other_items[-limit:]
        combined.sort(key=lambda x: str(x.get("ts") or ""))
        return combined

    def get_latest_metric(self, job_id: str) -> dict[str, Any] | None:
        """Fast tail-seek read returning the latest loss and GPU telemetry merged."""
        mp = self.metrics_path(job_id)
        if not mp.exists():
            return None
        try:
            size = mp.stat().st_size
            if size == 0:
                return None
            with mp.open("rb") as fh:
                if size > 32768:
                    fh.seek(size - 32768)
                raw = fh.read().decode("utf-8", errors="replace")
            lines = raw.splitlines()
            if size > 32768 and len(lines) > 1:
                lines = lines[1:]
            merged: dict[str, Any] = {}
            for ln in reversed(lines):
                ln = ln.strip()
                if not ln:
                    continue
                try:
                    parsed = json.loads(ln)
                except ValueError:
                    continue
                if not isinstance(parsed, dict):
                    continue
                if "loss" not in merged and parsed.get("loss") is not None:
                    merged["loss"] = parsed["loss"]
                    if parsed.get("step") is not None:
                        merged["step"] = parsed["step"]
                if "gpu_util" not in merged and parsed.get("gpu_util") is not None:
                    for k in ("gpu_util", "vram_used_mb", "vram_total_mb", "gpu_temp_c", "gpu_power_w", "ts"):
                        if k in parsed:
                            merged[k] = parsed[k]
                if "loss" in merged and "gpu_util" in merged:
                    break
            return merged or None
        except OSError:
            return None

    def list_artifacts(self, job_id: str) -> list[dict[str, Any]]:
        adir = self.runs_dir / job_id / "artifacts"
        if not adir.exists():
            return []
        items: list[dict[str, Any]] = []
        for p in sorted(adir.rglob("*")):
            if p.is_file():
                rel = str(p.relative_to(adir))
                st = p.stat()
                items.append(
                    {
                        "path": rel,
                        "name": p.name,
                        "size_bytes": st.st_size,
                        "modified_at": datetime.fromtimestamp(st.st_mtime, tz=UTC).isoformat(),
                    }
                )
        return items

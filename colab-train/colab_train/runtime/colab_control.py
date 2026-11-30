"""Fast in-process Google Colab control-plane client (ADC OAuth token caching + IPv4 /tun/m/ REST)."""

from __future__ import annotations

import json
import os
import threading
import time
import uuid
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import quote

import httpx

from colab_train.runtime.colab_client import HARDWARE_BY_ID, SessionInfo, UsageInfo, normalize_hardware

COLAB_DOMAIN = "https://colab.research.google.com"
TOKEN_URL = "https://oauth2.googleapis.com/token"
XSSI_PREFIX = ")]}'\n"
ADC_DEFAULT_PATH = Path.home() / ".config" / "gcloud" / "application_default_credentials.json"


@dataclass
class LiveAssignment:
    endpoint: str
    accelerator: str = ""
    shape: str = "Standard"
    variant: str = "GPU"
    proxy_url: str = ""
    proxy_token: str = ""
    token_expires_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _strip_xssi(text: str) -> str:
    if text.startswith(XSSI_PREFIX):
        return text[len(XSSI_PREFIX) :]
    return text


def _variant_label(val: Any) -> str:
    if val in (1, "1", "GPU"):
        return "GPU"
    if val in (2, "2", "TPU"):
        return "TPU"
    return "CPU"


def _shape_label(val: Any) -> str:
    if val in (1, "1", "HIGH_RAM", "High-RAM"):
        return "High-RAM"
    return "Standard"


class ColabControlPlane:
    """In-process IPv4 client for Google Colab `/tun/m/` endpoints using cached ADC tokens.

    Eliminates per-poll `colab` subprocess spawns and 360/hr OAuth token exchanges,
    supports direct `/tun/m/unassign/{endpoint}` for any managed or orphan VM, and
    provides live proxy token refreshes for persistent Jupyter WebSocket connections.
    """

    def __init__(self, adc_path: Path | None = None, *, cache_ttl_sec: float = 15.0) -> None:
        env_adc = os.environ.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip()
        self.adc_path = adc_path or (Path(env_adc) if env_adc else ADC_DEFAULT_PATH)
        self.cache_ttl_sec = cache_ttl_sec
        self._tok_lock = threading.Lock()
        self._access_token: str = ""
        self._token_expiry: float = 0.0
        self._quota_project: str = ""

        self._cache_lock = threading.Lock()
        self._cache_ts: float = 0.0
        self._cached_usage: UsageInfo | None = None
        self._cached_assignments: list[LiveAssignment] = []

        # Force IPv4 to avoid *.r.colab.dev / colab.research.google.com IPv6 stalls
        self._http = httpx.Client(
            transport=httpx.HTTPTransport(local_address="0.0.0.0", retries=1),
            timeout=httpx.Timeout(15.0, connect=8.0),
            headers={
                "Accept": "application/json",
                "X-Colab-Client-Agent": "colab-cli",
            },
        )

    def close(self) -> None:
        try:
            self._http.close()
        except Exception:
            pass

    def invalidate_cache(self) -> None:
        with self._cache_lock:
            self._cache_ts = 0.0

    def _get_access_token(self, *, force_refresh: bool = False) -> tuple[str, str]:
        with self._tok_lock:
            now = time.monotonic()
            if not force_refresh and self._access_token and now < self._token_expiry - 300.0:
                return self._access_token, self._quota_project

            if not self.adc_path.exists():
                raise FileNotFoundError(f"ADC credentials file not found: {self.adc_path}")
            raw = json.loads(self.adc_path.read_text(encoding="utf-8"))
            if raw.get("type") != "authorized_user":
                raise RuntimeError(f"Unsupported ADC credential type: {raw.get('type')!r}")

            resp = self._http.post(
                TOKEN_URL,
                data={
                    "client_id": raw["client_id"],
                    "client_secret": raw["client_secret"],
                    "refresh_token": raw["refresh_token"],
                    "grant_type": "refresh_token",
                },
                timeout=12.0,
            )
            if resp.status_code != 200:
                raise RuntimeError(f"OAuth token refresh failed (HTTP {resp.status_code}): {resp.text[:200]}")
            tok_data = resp.json()
            self._access_token = str(tok_data["access_token"])
            expires_in = float(tok_data.get("expires_in") or 3600)
            self._token_expiry = now + expires_in
            self._quota_project = str(raw.get("quota_project_id") or "")
            return self._access_token, self._quota_project

    def _request_json(
        self,
        method: str,
        path: str,
        *,
        extra_headers: dict[str, str] | None = None,
        retry_auth: bool = True,
    ) -> dict[str, Any]:
        token, quota_project = self._get_access_token()
        headers = {"Authorization": f"Bearer {token}"}
        if quota_project:
            headers["x-goog-user-project"] = quota_project
        if extra_headers:
            headers.update(extra_headers)

        url = f"{COLAB_DOMAIN}{path}"
        resp = self._http.request(method, url, params={"authuser": "0"}, headers=headers)
        if resp.status_code == 401 and retry_auth:
            token, quota_project = self._get_access_token(force_refresh=True)
            headers["Authorization"] = f"Bearer {token}"
            resp = self._http.request(method, url, params={"authuser": "0"}, headers=headers)

        if not resp.is_success:
            raise RuntimeError(f"Colab API {method} {path} failed (HTTP {resp.status_code})")
        body = _strip_xssi(resp.text).strip()
        if not body:
            return {}
        return json.loads(body)

    def fetch_usage(self) -> UsageInfo:
        try:
            data = self._request_json("GET", "/tun/m/ccu-info")
            bal = data.get("currentBalance")
            rate = data.get("consumptionRateHourly")
            cnt = data.get("assignmentsCount")
            return UsageInfo(
                balance_cu=float(bal) if bal is not None else None,
                usage_rate_per_hr=float(rate) if rate is not None else None,
                active_assignments=int(cnt) if cnt is not None else 0,
                raw_output=json.dumps(data),
                ok=True,
            )
        except Exception as exc:
            return UsageInfo(ok=False, error=str(exc))

    def fetch_assignments(self) -> list[LiveAssignment]:
        data = self._request_json("GET", "/tun/m/assignments")
        out: list[LiveAssignment] = []
        now_utc = datetime.now(UTC)
        for item in data.get("assignments") or []:
            if not isinstance(item, dict):
                continue
            ep = str(item.get("endpoint") or "").strip()
            if not ep:
                continue
            rpi = item.get("runtimeProxyInfo") or {}
            exp_sec = int(rpi.get("tokenExpiresInSeconds") or 3600)
            exp_iso = (now_utc + timedelta(seconds=exp_sec)).isoformat().replace("+00:00", "Z")
            out.append(
                LiveAssignment(
                    endpoint=ep,
                    accelerator=str(item.get("accelerator") or "CPU"),
                    shape=_shape_label(item.get("machineShape")),
                    variant=_variant_label(item.get("variant")),
                    proxy_url=str(rpi.get("url") or ""),
                    proxy_token=str(rpi.get("token") or ""),
                    token_expires_at=exp_iso,
                )
            )
        return out

    def get_snapshot(self, *, force: bool = False) -> tuple[UsageInfo, list[LiveAssignment]]:
        """Single-flight cached snapshot of CU usage + live assignments (stale-while-error)."""
        with self._cache_lock:
            now = time.monotonic()
            if not force and self._cached_usage is not None and (now - self._cache_ts) < self.cache_ttl_sec:
                return self._cached_usage, list(self._cached_assignments)

            with ThreadPoolExecutor(max_workers=2) as pool:
                f_usage = pool.submit(self.fetch_usage)
                f_assign = pool.submit(self._safe_fetch_assignments)
                usage = f_usage.result()
                assign_ok, assignments = f_assign.result()

            if usage.ok:
                self._cached_usage = usage
            elif self._cached_usage is None:
                self._cached_usage = usage

            if assign_ok:
                self._cached_assignments = assignments

            self._cache_ts = time.monotonic()
            return self._cached_usage, list(self._cached_assignments)

    def _safe_fetch_assignments(self) -> tuple[bool, list[LiveAssignment]]:
        try:
            return True, self.fetch_assignments()
        except Exception:
            return False, []

    def refresh_endpoint_proxy(self, endpoint: str) -> LiveAssignment | None:
        """Fetch a fresh proxy token & URL for an existing Colab endpoint."""
        assignments = self.fetch_assignments()
        for a in assignments:
            if a.endpoint == endpoint:
                return a
        return None

    def unassign_endpoint(self, endpoint: str) -> tuple[bool, str]:
        """Directly terminate & unassign a Colab runtime by endpoint ID via /tun/m/unassign/."""
        ep = endpoint.strip()
        if not ep:
            return False, "Endpoint is empty"
        try:
            get_data = self._request_json("GET", f"/tun/m/unassign/{ep}")
            xsrf = str(get_data.get("token") or "")
            if not xsrf:
                return False, f"No unassign token returned for {ep}"
            self._request_json(
                "POST",
                f"/tun/m/unassign/{ep}",
                extra_headers={"X-Goog-Colab-Token": xsrf},
            )
            self.invalidate_cache()
            return True, f"Unassigned {ep}"
        except Exception as exc:
            return False, str(exc)

    def _auth_headers(self, *, force_refresh: bool = False, extra: dict[str, str] | None = None) -> dict[str, str]:
        token, quota_project = self._get_access_token(force_refresh=force_refresh)
        headers = {"Authorization": f"Bearer {token}"}
        if quota_project:
            headers["x-goog-user-project"] = quota_project
        if extra:
            headers.update(extra)
        return headers

    @staticmethod
    def _make_nbh() -> str:
        u = str(uuid.uuid4()).replace("-", "_")
        return u + "." * (44 - len(u))

    @staticmethod
    def _parse_live_assignment(item: dict[str, Any]) -> LiveAssignment:
        now_utc = datetime.now(UTC)
        rpi = item.get("runtimeProxyInfo") or {}
        exp_sec = int(rpi.get("tokenExpiresInSeconds") or 3600)
        exp_iso = (now_utc + timedelta(seconds=exp_sec)).isoformat().replace("+00:00", "Z")
        return LiveAssignment(
            endpoint=str(item.get("endpoint") or "").strip(),
            accelerator=str(item.get("accelerator") or "NONE"),
            shape=_shape_label(item.get("machineShape")),
            variant=_variant_label(item.get("variant")),
            proxy_url=str(rpi.get("url") or ""),
            proxy_token=str(rpi.get("token") or ""),
            token_expires_at=exp_iso,
        )

    @staticmethod
    def colab_web_url(endpoint: str) -> str:
        ep = endpoint.strip()
        if not ep:
            return ""
        dbu = quote(f"/tun/m/{ep}", safe="")
        return f"https://colab.research.google.com/notebooks/empty.ipynb?dbu={dbu}#datalabBackendUrl=https://colab.research.google.com/tun/m/{ep}"

    @staticmethod
    def write_session_config(cfg_path: Path, session_name: str, assignment: LiveAssignment) -> None:
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        shape_name = "HIGH_RAM" if assignment.shape == "High-RAM" else "STANDARD"
        payload = {
            session_name: {
                "name": session_name,
                "token": assignment.proxy_token,
                "url": assignment.proxy_url,
                "endpoint": assignment.endpoint,
                "token_expires_at": assignment.token_expires_at,
                "variant": assignment.variant,
                "accelerator": assignment.accelerator,
                "machine_shape": shape_name,
            }
        }
        tmp = cfg_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2), encoding="utf-8")
        os.replace(tmp, cfg_path)

    def assign_runtime(
        self,
        session_name: str,
        hardware: str = "A100",
        *,
        high_mem: bool = False,
        cfg_path: Path | None = None,
        fallback_hardware: list[str] | None = None,
        retries_per_hw: int = 3,
        retry_backoff_sec: float = 3.0,
        queue_until_ready: bool = False,
        max_wait_sec: float = 7200.0,
        queue_poll_sec: float = 15.0,
        stop_event: threading.Event | None = None,
        on_line: Callable[[str], None] | None = None,
    ) -> LiveAssignment:
        """Provision a Colab VM in-process over IPv4 with fast retries, orphan recovery, optional GPU fallback, and persistent queuing."""
        primary = normalize_hardware(hardware)
        candidates: list[str] = [primary]
        for fb in fallback_hardware or []:
            try:
                norm_fb = normalize_hardware(fb)
            except ValueError:
                continue
            if norm_fb not in candidates:
                candidates.append(norm_fb)

        def _emit(msg: str) -> None:
            if on_line:
                on_line(msg)

        def _check_stopped() -> None:
            if stop_event is not None and stop_event.is_set():
                raise RuntimeError("Stopped by user")

        def _sleep_cancellable(sec: float) -> None:
            if sec <= 0:
                return
            if stop_event is not None:
                if stop_event.wait(timeout=sec):
                    raise RuntimeError("Stopped by user")
            else:
                time.sleep(sec)

        # Snapshot pre-existing assignments so we can rescue a VM that finishes allocating just after a 30s 503
        try:
            known_endpoints = {a.endpoint for a in self.fetch_assignments()}
        except Exception:
            known_endpoints = set()

        url = f"{COLAB_DOMAIN}/tun/m/assign"
        started_mono = time.monotonic()
        round_num = 0
        rejected_hw: set[str] = set()

        while True:
            round_num += 1
            active_candidates = [hw for hw in candidates if hw not in rejected_hw]
            if not active_candidates:
                raise RuntimeError(f"All requested hardware targets were rejected: {', '.join(candidates)}")

            if queue_until_ready:
                elapsed_s = int(time.monotonic() - started_mono)
                if round_num > 1:
                    mins, secs = divmod(elapsed_s, 60)
                    _emit(f"Queue round #{round_num} ({mins:02d}:{secs:02d} elapsed) — probing {', '.join(active_candidates)}...")

            errors: list[str] = []
            max_attempts = 1 if queue_until_ready else max(1, int(retries_per_hw))

            for hw_idx, hw in enumerate(active_candidates):
                _check_stopped()
                meta = HARDWARE_BY_ID[hw]
                kind = meta["kind"]
                use_hm = bool(high_mem and meta.get("high_mem_ok"))
                if hw_idx > 0 and not queue_until_ready:
                    _emit(f"Trying fallback hardware {hw}...")

                base_params: dict[str, str] = {"authuser": "0"}
                if kind == "gpu":
                    base_params["variant"] = "GPU"
                    base_params["accelerator"] = hw
                elif kind == "tpu":
                    base_params["variant"] = "TPU"
                    base_params["accelerator"] = hw
                if use_hm:
                    base_params["shape"] = "hm"

                last_hw_err = ""

                for attempt in range(1, max_attempts + 1):
                    _check_stopped()
                    params = {**base_params, "nbh": self._make_nbh()}
                    headers = self._auth_headers()

                    # Step 1: GET /tun/m/assign for XSRF token
                    r_get = self._http.get(url, params=params, headers=headers, timeout=25.0)
                    if r_get.status_code == 401:
                        headers = self._auth_headers(force_refresh=True)
                        r_get = self._http.get(url, params=params, headers=headers, timeout=25.0)

                    if r_get.status_code == 400:
                        last_hw_err = f"Colab rejected {hw} (HTTP 400)"
                        rejected_hw.add(hw)
                        _emit(last_hw_err)
                        break
                    if not r_get.is_success:
                        last_hw_err = f"Colab assign pre-flight for {hw} returned HTTP {r_get.status_code}"
                        _emit(f"{last_hw_err} (attempt {attempt}/{max_attempts})")
                        if attempt < max_attempts:
                            _sleep_cancellable(retry_backoff_sec * attempt)
                        continue

                    get_body = json.loads(_strip_xssi(r_get.text).strip() or "{}")
                    if get_body.get("endpoint") and get_body.get("runtimeProxyInfo"):
                        assigned = self._parse_live_assignment(get_body)
                        if cfg_path is not None:
                            self.write_session_config(cfg_path, session_name, assigned)
                        self.invalidate_cache()
                        return assigned

                    xsrf = str(get_body.get("token") or "")
                    if not xsrf:
                        last_hw_err = f"Colab did not return an assignment token for {hw}"
                        _emit(last_hw_err)
                        break

                    # Step 2: POST /tun/m/assign
                    post_headers = {**headers, "X-Goog-Colab-Token": xsrf}
                    try:
                        r_post = self._http.post(url, params=params, headers=post_headers, timeout=75.0)
                    except httpx.TimeoutException:
                        last_hw_err = f"Colab {hw} allocation timed out"
                        _emit(last_hw_err)
                        r_post = None

                    if r_post is not None and r_post.is_success:
                        post_body = json.loads(_strip_xssi(r_post.text).strip() or "{}")
                        assigned = self._parse_live_assignment(post_body)
                        if not assigned.endpoint:
                            last_hw_err = f"Colab {hw} returned empty assignment"
                            _emit(last_hw_err)
                            continue
                        if cfg_path is not None:
                            self.write_session_config(cfg_path, session_name, assigned)
                        self.invalidate_cache()
                        _emit(f"Session READY ({assigned.accelerator}, endpoint={assigned.endpoint}).")
                        return assigned

                    status = r_post.status_code if r_post is not None else 504
                    if status == 412:
                        raise RuntimeError(f"Colab refused {hw} allocation (HTTP 412: too many active sessions or quota limit)")
                    if status == 400:
                        last_hw_err = f"Colab rejected {hw} (HTTP 400: unsupported or unentitled hardware)"
                        rejected_hw.add(hw)
                        _emit(last_hw_err)
                        break

                    # Check if Colab actually finished allocating right after GFE's 30s 503 cutoff
                    if status in (502, 503, 504):
                        try:
                            live_now = self.fetch_assignments()
                            expected_acc = "NONE" if kind == "cpu" else hw
                            for cand in live_now:
                                if cand.endpoint not in known_endpoints and cand.accelerator.upper() == expected_acc.upper():
                                    if cfg_path is not None:
                                        self.write_session_config(cfg_path, session_name, cand)
                                    self.invalidate_cache()
                                    _emit(f"Recovered {cand.accelerator} runtime after HTTP {status} (endpoint={cand.endpoint}).")
                                    return cand
                        except Exception:
                            pass

                        last_hw_err = f"Colab {hw} unavailable (HTTP {status})"
                        if attempt < max_attempts:
                            delay = min(10.0, retry_backoff_sec * attempt)
                            _emit(f"{last_hw_err} — retrying {hw} ({attempt}/{max_attempts}) in {delay:.0f}s...")
                            _sleep_cancellable(delay)
                        else:
                            _emit(f"{last_hw_err}" + ("" if queue_until_ready else f" after {max_attempts} attempts."))
                        continue

                    last_hw_err = f"Colab {hw} allocation failed (HTTP {status})"
                    _emit(last_hw_err)
                    break

                if last_hw_err:
                    errors.append(last_hw_err)

            if not queue_until_ready:
                summary = "; ".join(errors) if errors else f"Colab {primary} allocation failed"
                raise RuntimeError(summary)

            elapsed_total = time.monotonic() - started_mono
            if max_wait_sec > 0 and elapsed_total >= max_wait_sec:
                raise RuntimeError(f"GPU queue timed out after {int(elapsed_total)}s ({'; '.join(errors)})")

            _emit(f"No GPU free yet — waiting {queue_poll_sec:.0f}s before round #{round_num + 1}...")
            _sleep_cancellable(queue_poll_sec)


def enrich_sessions_with_jobs(
    assignments: list[LiveAssignment],
    sessions_dir: Path,
    jobs: list[dict[str, Any]],
) -> list[SessionInfo]:
    """Cross-reference live Colab assignments against isolated per-job session configs."""
    by_endpoint: dict[str, dict[str, Any]] = {}
    job_by_id = {j["id"]: j for j in jobs}

    if sessions_dir.exists():
        for cfg_file in sessions_dir.glob("*.json"):
            job_id = cfg_file.stem
            try:
                raw = json.loads(cfg_file.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(raw, dict):
                continue
            for sess_name, info in raw.items():
                if not isinstance(info, dict):
                    continue
                ep = str(info.get("endpoint") or "").strip()
                if ep:
                    by_endpoint[ep] = {
                        "job_id": job_id,
                        "session_name": str(info.get("name") or sess_name),
                        "job": job_by_id.get(job_id),
                    }

    out: list[SessionInfo] = []
    for a in assignments:
        match = by_endpoint.get(a.endpoint)
        if match:
            j = match.get("job") or {}
            hw = str(j.get("gpu_detected") or a.accelerator or a.variant)
            st = str(j.get("status") or "active")
            out.append(
                SessionInfo(
                    name=match["session_name"],
                    endpoint=a.endpoint,
                    hardware=hw,
                    shape=a.shape,
                    variant=a.variant,
                    state=st,
                    orphan=False,
                    job_id=match["job_id"],
                    raw_line=f"[{match['session_name']}] {a.endpoint} | Hardware: {hw} | Shape: {a.shape}",
                )
            )
        else:
            out.append(
                SessionInfo(
                    name=a.endpoint,
                    endpoint=a.endpoint,
                    hardware=a.accelerator or a.variant,
                    shape=a.shape,
                    variant=a.variant,
                    state="active",
                    orphan=True,
                    job_id="",
                    raw_line=f"[?] {a.endpoint} | Hardware: {a.accelerator} | Shape: {a.shape}",
                )
            )
    return out

"""Fast in-process Google Colab control-plane client (ADC OAuth token caching + IPv4 /tun/m/ REST)."""

from __future__ import annotations

import json
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx

from colab_train.runtime.colab_client import SessionInfo, UsageInfo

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

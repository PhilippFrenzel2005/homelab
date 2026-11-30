"""Unit tests for in-process ColabControlPlane provisioning (503 retry, orphan recovery, GPU fallback, stop cancel)."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any

import httpx
import pytest

from colab_train.runtime.colab_control import XSSI_PREFIX, ColabControlPlane


def _xssi(obj: Any) -> str:
    return XSSI_PREFIX + json.dumps(obj)


def _make_control(handler: Any, tmp_path: Path) -> ColabControlPlane:
    adc = tmp_path / "adc.json"
    adc.write_text(
        json.dumps(
            {
                "type": "authorized_user",
                "client_id": "cid",
                "client_secret": "csec",
                "refresh_token": "rtok",
                "quota_project_id": "qproj",
            }
        ),
        encoding="utf-8",
    )
    cp = ColabControlPlane(adc_path=adc)
    cp._http = httpx.Client(transport=httpx.MockTransport(handler))
    cp._access_token = "fake-tok"
    cp._token_expiry = 1e18
    return cp


def test_assign_runtime_503_fallback_and_session_config(tmp_path: Path) -> None:
    seen_assigns: list[tuple[str, str | None, str | None]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/tun/m/assignments":
            return httpx.Response(200, text=_xssi({"assignments": []}))
        if req.url.path == "/tun/m/assign":
            acc = req.url.params.get("accelerator")
            shape = req.url.params.get("shape")
            seen_assigns.append((req.method, acc, shape))
            if req.method == "GET":
                return httpx.Response(200, text=_xssi({"acc": (acc or "").lower(), "nbh": req.url.params["nbh"], "token": "xsrf-1", "variant": "GPU"}))
            if acc == "G4":
                return httpx.Response(503, text="<html>503 Service Unavailable</html>")
            return httpx.Response(
                200,
                text=_xssi(
                    {
                        "endpoint": "gpu-a100-s-test123",
                        "accelerator": "A100",
                        "variant": 1,
                        "machineShape": 1,
                        "runtimeProxyInfo": {"url": "https://proxy.example", "token": "ptok-1", "tokenExpiresInSeconds": 3600},
                    }
                ),
            )
        return httpx.Response(404)

    cp = _make_control(handler, tmp_path)
    cfg = tmp_path / "sess.json"
    logs: list[str] = []
    assigned = cp.assign_runtime(
        "ai-qwen",
        "G4",
        high_mem=True,  # Must be ignored for G4 (single-shape) but honored for A100
        cfg_path=cfg,
        fallback_hardware=["A100"],
        retries_per_hw=2,
        retry_backoff_sec=0.0,
        on_line=logs.append,
    )

    assert assigned.endpoint == "gpu-a100-s-test123"
    assert assigned.accelerator == "A100"
    # G4 must NOT send shape=hm; A100 SHOULD send shape=hm
    g4_shapes = {s for m, a, s in seen_assigns if a == "G4"}
    a100_shapes = {s for m, a, s in seen_assigns if a == "A100"}
    assert g4_shapes == {None}
    assert a100_shapes == {"hm"}

    stored = json.loads(cfg.read_text(encoding="utf-8"))
    assert stored["ai-qwen"]["endpoint"] == "gpu-a100-s-test123"
    assert stored["ai-qwen"]["token"] == "ptok-1"
    assert any("Trying fallback hardware A100" in ln for ln in logs)


def test_assign_runtime_recovers_orphan_after_503(tmp_path: Path) -> None:
    assign_calls = {"assignments": 0}

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/tun/m/assignments":
            assign_calls["assignments"] += 1
            if assign_calls["assignments"] == 1:
                return httpx.Response(200, text=_xssi({"assignments": []}))
            # After POST 503, the newly allocated G4 runtime shows up in /assignments
            return httpx.Response(
                200,
                text=_xssi(
                    {
                        "assignments": [
                            {
                                "endpoint": "gpu-g4-s-late999",
                                "accelerator": "G4",
                                "variant": 1,
                                "machineShape": 0,
                                "runtimeProxyInfo": {"url": "https://g4.example", "token": "gtok", "tokenExpiresInSeconds": 3600},
                            }
                        ]
                    }
                ),
            )
        if req.url.path == "/tun/m/assign":
            if req.method == "GET":
                return httpx.Response(200, text=_xssi({"token": "xsrf-g4"}))
            return httpx.Response(503, text="503 Service Unavailable")
        return httpx.Response(404)

    cp = _make_control(handler, tmp_path)
    cfg = tmp_path / "sess.json"
    assigned = cp.assign_runtime("ai-g4", "G4", cfg_path=cfg, retries_per_hw=2, retry_backoff_sec=0.0)
    assert assigned.endpoint == "gpu-g4-s-late999"
    assert json.loads(cfg.read_text())["ai-g4"]["endpoint"] == "gpu-g4-s-late999"


def test_assign_runtime_412_and_stop_event(tmp_path: Path) -> None:
    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/tun/m/assignments":
            return httpx.Response(200, text=_xssi({"assignments": []}))
        if req.url.path == "/tun/m/assign":
            if req.method == "GET":
                return httpx.Response(200, text=_xssi({"token": "xsrf-1"}))
            return httpx.Response(412, text="Precondition Failed")
        return httpx.Response(404)

    cp = _make_control(handler, tmp_path)
    with pytest.raises(RuntimeError, match="HTTP 412"):
        cp.assign_runtime("ai-x", "A100", retries_per_hw=2, retry_backoff_sec=0.0)

    ev = threading.Event()
    ev.set()
    with pytest.raises(RuntimeError, match="Stopped by user"):
        cp.assign_runtime("ai-x", "A100", stop_event=ev)


def test_resolve_hf_token_precedence(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from colab_train.models.model_hub import resolve_hf_token

    tf = tmp_path / "hf_token"
    tf.write_text("hf_from_file\n", encoding="utf-8")
    monkeypatch.delenv("HF_TOKEN", raising=False)
    monkeypatch.delenv("HUGGING_FACE_HUB_TOKEN", raising=False)

    assert resolve_hf_token("", token_path=tf) == "hf_from_file"
    monkeypatch.setenv("HF_TOKEN", "hf_from_env")
    assert resolve_hf_token("", token_path=tf) == "hf_from_env"
    assert resolve_hf_token("hf_explicit", token_path=tf) == "hf_explicit"


def test_assign_runtime_persistent_gpu_queue_multi_round(tmp_path: Path) -> None:
    posts: list[str | None] = []

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/tun/m/assignments":
            return httpx.Response(200, text=_xssi({"assignments": []}))
        if req.url.path == "/tun/m/assign":
            acc = req.url.params.get("accelerator")
            if req.method == "GET":
                return httpx.Response(200, text=_xssi({"token": "xsrf-q"}))
            posts.append(acc)
            # Round 1: G4=503, A100=503; Round 2: G4=200!
            if len(posts) <= 2:
                return httpx.Response(503, text="503 Service Unavailable")
            return httpx.Response(
                200,
                text=_xssi(
                    {
                        "endpoint": "gpu-g4-s-round2",
                        "accelerator": "G4",
                        "variant": 1,
                        "machineShape": 0,
                        "runtimeProxyInfo": {"url": "https://g4.example", "token": "gtok2", "tokenExpiresInSeconds": 3600},
                    }
                ),
            )
        return httpx.Response(404)

    cp = _make_control(handler, tmp_path)
    cfg = tmp_path / "q.json"
    logs: list[str] = []
    assigned = cp.assign_runtime(
        "gpu-q1",
        "G4",
        cfg_path=cfg,
        fallback_hardware=["A100"],
        queue_until_ready=True,
        queue_poll_sec=0.0,
        max_wait_sec=30.0,
        on_line=logs.append,
    )
    assert assigned.endpoint == "gpu-g4-s-round2"
    assert posts == ["G4", "A100", "G4"]
    assert any("Queue round #2" in ln for ln in logs)

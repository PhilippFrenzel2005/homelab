"""Unit tests for ColabClient hardware mapping, usage/session parsing, and isolated configs."""

from __future__ import annotations

from pathlib import Path

import pytest

from colab_train.runtime.colab_client import (
    HARDWARE_CATALOG,
    build_new_session_args,
    normalize_hardware,
    parse_sessions_output,
    parse_usage_output,
)


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("a100", "A100"),
        ("H100", "H100"),
        ("l4", "L4"),
        ("t4", "T4"),
        ("g4", "G4"),
        ("v6e1", "V6E1"),
        ("tpu_v6e1", "V6E1"),
        ("v5e-1", "V5E1"),
        ("cpu", "CPU"),
    ],
)
def test_normalize_hardware_supports_all_colab_targets(raw: str, expected: str) -> None:
    assert normalize_hardware(raw) == expected


def test_normalize_hardware_rejects_invalid() -> None:
    with pytest.raises(ValueError, match="Unsupported hardware"):
        normalize_hardware("RTX4090")


def test_build_new_session_args_gpu_tpu_cpu_and_high_mem(tmp_path: Path) -> None:
    cfg = tmp_path / "sess.json"

    a100 = build_new_session_args("run1", "A100", high_mem=True, config_path=cfg)
    assert a100 == ["--auth=adc", "--config", str(cfg), "new", "-s", "run1", "--gpu", "A100", "--high-mem"]

    l4 = build_new_session_args("run2", "L4", high_mem=True, config_path=cfg)
    assert "--high-mem" not in l4
    assert l4[-2:] == ["--gpu", "L4"]

    tpu = build_new_session_args("run3", "V6E1", high_mem=False, config_path=cfg)
    assert "--tpu" in tpu and "V6E1" in tpu

    cpu = build_new_session_args("run4", "CPU", high_mem=True)
    assert "--gpu" not in cpu and "--tpu" not in cpu and "--high-mem" in cpu

    assert len(HARDWARE_CATALOG) == 8


def test_parse_usage_output_real_format() -> None:
    raw = "Current balance: 812.02 compute units\nUsage rate: 1.96/hr\nActive assignments: 1\n"
    info = parse_usage_output(raw, "", 0)
    assert info.ok is True
    assert info.balance_cu == pytest.approx(812.02)
    assert info.usage_rate_per_hr == pytest.approx(1.96)
    assert info.active_assignments == 1


def test_parse_sessions_output_handles_empty_and_active() -> None:
    assert parse_sessions_output("[colab] No active sessions found on server.\n") == []
    real_cli = (
        "[?] gpu-l4-s-ass1a0-3be65leqapwkd | Hardware: L4 | Shape: Standard | Variant: GPU\n"
        "[train-a100] gpu-a100-s-xyz999 | Hardware: A100 | Shape: High-RAM | Variant: GPU | Status: IDLE\n"
    )
    parsed_real = parse_sessions_output(real_cli)
    assert len(parsed_real) == 2
    assert parsed_real[0].name == "gpu-l4-s-ass1a0-3be65leqapwkd"
    assert parsed_real[0].endpoint == "gpu-l4-s-ass1a0-3be65leqapwkd"
    assert parsed_real[0].hardware == "L4"
    assert parsed_real[0].shape == "Standard"
    assert parsed_real[0].variant == "GPU"
    assert parsed_real[0].state == "active"
    assert parsed_real[0].orphan is True

    assert parsed_real[1].name == "train-a100"
    assert parsed_real[1].endpoint == "gpu-a100-s-xyz999"
    assert parsed_real[1].hardware == "A100"
    assert parsed_real[1].shape == "High-RAM"
    assert parsed_real[1].state == "IDLE"
    assert parsed_real[1].orphan is False

    # Legacy table fallback
    sample = (
        "Session        Hardware        Status\n"
        "----------------------------------------\n"
        "roomtrace-s1   NVIDIA A100     IDLE\n"
    )
    parsed = parse_sessions_output(sample)
    assert len(parsed) == 1
    assert parsed[0].name == "roomtrace-s1"
    assert parsed[0].orphan is False


def test_run_cmd_watchdog_timeout_and_plain_error(tmp_path: Path) -> None:
    import sys

    from colab_train.runtime.colab_client import ColabClient

    # Create a dummy executable that ignores args and sleeps or exits non-zero
    sleeper = tmp_path / "fake_colab_sleep.py"
    sleeper.write_text("#!/usr/bin/env python3\nimport time; time.sleep(10)\n", encoding="utf-8")
    sleeper.chmod(0o755)

    c_sleep = ColabClient(colab_bin=str(sleeper))
    with pytest.raises(RuntimeError, match=r"^colab new timed out after 1s$"):
        c_sleep.run_cmd(["new"], timeout=1, on_line=lambda _ln: None)

    failer = tmp_path / "fake_colab_fail.py"
    failer.write_text(
        f"#!{sys.executable}\nimport sys\nprint('ERROR: 503 Service Unavailable', file=sys.stderr)\nsys.exit(1)\n",
        encoding="utf-8",
    )
    failer.chmod(0o755)
    c_fail = ColabClient(colab_bin=str(failer))
    with pytest.raises(RuntimeError, match=r"^colab new failed \(rc=1\): ERROR: 503 Service Unavailable$"):
        c_fail.run_cmd(["new"], check=True, on_line=lambda _ln: None)


def test_run_cmd_input_text_buffered_and_streaming(tmp_path: Path) -> None:
    import sys

    from colab_train.runtime.colab_client import ColabClient

    echoer = tmp_path / "fake_colab_echo.py"
    echoer.write_text(f"#!{sys.executable}\nimport sys\nprint('GOT:' + sys.stdin.read().strip())\n", encoding="utf-8")
    echoer.chmod(0o755)

    client = ColabClient(colab_bin=str(echoer))
    # Buffered mode (on_line=None) with input_text — regression test for closed stdin communicate() bug
    res_buf = client.run_cmd(["exec", "-s", "x"], input_text="print(42)\n", check=True)
    assert "GOT:print(42)" in res_buf.stdout

    # Streaming mode (on_line=cb) with input_text
    seen: list[str] = []
    res_str = client.run_cmd(["exec", "-s", "x"], input_text="print(99)\n", check=True, on_line=seen.append)
    assert "GOT:print(99)" in res_str.stdout
    assert any("GOT:print(99)" in ln for ln in seen)


def test_debug_log_filter_strips_html_and_adc_noise() -> None:
    from colab_train.runtime.colab_client import _extract_error_summary, _should_emit_debug_line

    assert not _should_emit_debug_line("  <title>Error 503 (Service Unavailable)!!1</title>")
    assert not _should_emit_debug_line("2026-11-30 - colab_cli.auth - WARNING - Failed to obtain valid ADC credentials.")
    assert not _should_emit_debug_line("2026-11-30 - colab_cli.auth - WARNING - Trying to refresh ADC credentials")
    assert not _should_emit_debug_line("2026-11-30 - urllib3.connectionpool - DEBUG - POST /tun/m/assign 503 1459")
    assert _should_emit_debug_line("[colab] Creating session 'ai-qwen3.5-4b'...")
    assert _should_emit_debug_line("2026-11-30 - colab_cli.client - WARNING - Assignment request failed; retrying in 5s")
    assert _should_emit_debug_line("2026-11-30 - colab_cli.client - DEBUG - Response: 503 Service Unavailable")

    noisy = (
        "colab_cli.auth - WARNING - Failed to obtain valid ADC credentials.\n"
        "Response: 503 Service Unavailable\n"
        "  <title>Error 503 (Service Unavailable)!!1</title>\n"
    )
    assert _extract_error_summary(noisy) == "Response: 503 Service Unavailable"

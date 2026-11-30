"""Unit tests for PurpleForge BAS catalog, multi-layer scorer, runner & contracts."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest


def test_purple_catalog_all_specs_are_non_destructive_and_resolvable():
    from homelab_soc.purple_catalog import (
        PURPLE_CAMPAIGNS,
        PURPLE_TECHNIQUES,
        resolve_campaign_steps,
    )

    assert len(PURPLE_TECHNIQUES) >= 7
    for spec in PURPLE_TECHNIQUES.values():
        assert spec.non_destructive is True
        assert spec.technique_id.startswith("T")

    for cid in PURPLE_CAMPAIGNS:
        rcid, _, steps = resolve_campaign_steps(campaign_id=cid)
        assert rcid == cid
        assert len(steps) >= 2

    with pytest.raises(ValueError, match="Unknown PurpleForge campaign"):
        resolve_campaign_steps(campaign_id="rm_rf_everything")

    with pytest.raises(ValueError, match="Unknown or non-allowlisted"):
        resolve_campaign_steps(step_ids=["arbitrary_shell"])


def test_purple_scorer_classifies_detected_telemetry_only_and_missed():
    from homelab_soc.purple_contracts import PurpleCampaignRun, PurpleStepResult
    from homelab_soc.purple_scorer import score_step_layers

    t0 = datetime(2026, 11, 29, 20, 0, 0, tzinfo=UTC)
    t_hit = (t0 + timedelta(seconds=6.5)).isoformat()

    r_det = PurpleStepResult(
        run_id="pf-test",
        step_id="adcs_web_probe",
        technique_id="T1649",
        tactic="Credential Access",
        name="AD CS Probe",
        target_host="win-dc01",
    )
    score_step_layers(
        result=r_det,
        telemetry_hits=3,
        suricata_hits=1,
        bus_hits=0,
        siem_hits=1,
        t0=t0,
        telemetry_ts=t_hit,
        siem_ts=t_hit,
        matched_rules=["[SOC-DaC] AD CS Web Enrollment"],
        kibana_url="https://elastic.frenzel.lol/app/security/alerts",
    )
    assert r_det.status == "detected"
    assert r_det.siem_mttd_sec == 6.5

    r_tel = PurpleStepResult(
        run_id="pf-test",
        step_id="ad_ldap_recon",
        technique_id="T1087.002",
        tactic="Discovery",
        name="LDAP Recon",
        target_host="win-dc01",
    )
    score_step_layers(
        result=r_tel,
        telemetry_hits=2,
        suricata_hits=0,
        bus_hits=0,
        siem_hits=0,
        t0=t0,
        telemetry_ts=t_hit,
    )
    assert r_tel.status == "telemetry_only"

    r_miss = PurpleStepResult(
        run_id="pf-test",
        step_id="smb_admin_share_probe",
        technique_id="T1021.002",
        tactic="Lateral Movement",
        name="SMB Probe",
        target_host="win-ws01",
    )
    score_step_layers(
        result=r_miss,
        telemetry_hits=0,
        suricata_hits=0,
        bus_hits=0,
        siem_hits=0,
        t0=t0,
    )
    assert r_miss.status == "missed"

    run = PurpleCampaignRun(
        run_id="pf-test",
        campaign_id="quick_smoke",
        campaign_name="Test",
        steps=[r_det, r_tel, r_miss],
    )
    run.recompute_metrics()
    assert run.detected_count == 1
    assert run.telemetry_only_count == 1
    assert run.missed_count == 1
    assert run.overall_score_pct == 50.0
    assert run.median_mttd_sec == 6.5


def test_purple_runner_dry_run_executes_cleanly_without_ssh(tmp_path: Path):
    from homelab_soc.purple_runner import run_purple_campaign

    run = run_purple_campaign(
        campaign_id="quick_smoke",
        triggered_by="pytest",
        dry_run=True,
        runs_jsonl=tmp_path / "runs.jsonl",
        lock_path=tmp_path / "purple.lock",
        gdrive_dir=tmp_path / "gdrive",
    )
    assert run.status == "completed"
    assert run.total_steps == 4
    assert all(s.status == "telemetry_only" for s in run.steps)
    assert not (tmp_path / "runs.jsonl").exists()

"""Pydantic v2 contracts for PurpleForge Autonomous BAS & Detection Validation."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

StepStatus = Literal[
    "pending",
    "running",
    "detected",
    "detected_full",
    "detected_network_only",
    "telemetry_only",
    "missed",
    "error",
]
CampaignStatus = Literal["queued", "running", "completed", "failed"]
ExecutorKind = Literal["purple_ssh", "lin_ssh", "local_canary"]


class PurpleTechniqueSpec(BaseModel):
    """Declarative, allowlisted, non-destructive Purple-Team validation step."""

    step_id: str = Field(min_length=1)
    technique_id: str = Field(pattern=r"^T\d{4}(?:\.\d{3})?$")
    tactic: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str
    target_host: str
    executor: ExecutorKind
    command: str
    cleanup_command: str = ""
    expected_rule_substrings: list[str] = Field(default_factory=list)
    expected_suricata_sids: list[int] = Field(default_factory=list)
    expected_telemetry_terms: list[str] = Field(default_factory=list)
    expected_bus_mitre: list[str] = Field(default_factory=list)
    grr_auto_triage_host: str | None = None
    timeout_sec: int = Field(default=35, ge=5, le=180)
    verify_window_sec: int = Field(default=45, ge=5, le=180)
    non_destructive: bool = True
    safety_note: str = "Read-only probe or ephemeral /tmp canary with guaranteed cleanup."
    why_it_works: str = ""
    expected_artifacts: list[str] = Field(default_factory=list)
    detection_hint: str = ""
    evasion_note: str = ""


class PurpleCampaignSpec(BaseModel):
    """Named collection of safe Purple-Team techniques."""

    campaign_id: str
    name: str
    description: str
    step_ids: list[str]


class PurpleStepResult(BaseModel):
    """Empirical validation outcome & MTTD telemetry for one MITRE technique."""

    run_id: str
    step_id: str
    technique_id: str
    tactic: str
    name: str
    target_host: str
    status: StepStatus = "pending"
    started_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    finished_at: str = ""
    probe_exit_code: int | None = None
    probe_stdout_snippet: str = ""
    telemetry_hits: int = 0
    suricata_hits: int = 0
    bus_verdict_hits: int = 0
    siem_alert_hits: int = 0
    telemetry_mttd_sec: float | None = None
    bus_mttd_sec: float | None = None
    siem_mttd_sec: float | None = None
    matched_rules: list[str] = Field(default_factory=list)
    kibana_alert_url: str = ""
    arkime_pcap_url: str = ""
    t1_ai_verdict: str = "none"
    why_it_works: str = ""
    detection_hint: str = ""
    grr_flow_id: str = ""
    grr_ui_url: str = ""
    error_detail: str = ""


class PurpleCampaignRun(BaseModel):
    """Full PurpleForge BAS campaign execution record & scorecard."""

    run_id: str
    campaign_id: str
    campaign_name: str
    triggered_by: str = "cli"
    status: CampaignStatus = "queued"
    started_at: str = Field(default_factory=lambda: datetime.now(UTC).isoformat())
    finished_at: str = ""
    total_steps: int = 0
    detected_count: int = 0
    telemetry_only_count: int = 0
    missed_count: int = 0
    error_count: int = 0
    overall_score_pct: float = 0.0
    median_mttd_sec: float | None = None
    steps: list[PurpleStepResult] = Field(default_factory=list)
    report_path: str = ""

    def recompute_metrics(self) -> None:
        self.total_steps = len(self.steps)
        full_det = sum(1 for s in self.steps if s.status in ("detected", "detected_full"))
        net_only = sum(1 for s in self.steps if s.status == "detected_network_only")
        self.detected_count = full_det + net_only
        self.telemetry_only_count = sum(1 for s in self.steps if s.status == "telemetry_only")
        self.missed_count = sum(1 for s in self.steps if s.status == "missed")
        self.error_count = sum(1 for s in self.steps if s.status == "error")
        if self.total_steps > 0:
            # Full SIEM/EDR detection = 1.0, network-only = 0.75, telemetry-only = 0.5
            pts = full_det + 0.75 * net_only + 0.5 * self.telemetry_only_count
            self.overall_score_pct = round((pts / self.total_steps) * 100.0, 1)
        else:
            self.overall_score_pct = 0.0

        mttds: list[float] = []
        for s in self.steps:
            candidates = [
                v for v in (s.siem_mttd_sec, s.bus_mttd_sec, s.telemetry_mttd_sec) if v is not None
            ]
            if candidates:
                mttds.append(min(candidates))
        if mttds:
            mttds.sort()
            mid = len(mttds) // 2
            self.median_mttd_sec = round(
                mttds[mid] if len(mttds) % 2 == 1 else (mttds[mid - 1] + mttds[mid]) / 2.0, 2
            )
        else:
            self.median_mttd_sec = None

    def to_summary_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

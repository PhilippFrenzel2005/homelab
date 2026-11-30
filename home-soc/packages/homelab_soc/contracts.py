"""Standard OCSF v1.3 Event, 4-Lane Provenance Window, Detector Verdict & Lockfile Contracts."""

from __future__ import annotations

import hashlib
import time
import tomllib
import uuid
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field

SeverityLevel = Literal["informational", "low", "medium", "high", "critical"]


class OCSFEvent(BaseModel):
    """Normalized OCSF v1.3 telemetry event emitted by Vector from Wazuh/Sysmon/Tetragon/Suricata."""

    event_uid: str = Field(default_factory=lambda: f"ev_{uuid.uuid4().hex[:12]}")
    time_epoch: float = Field(default_factory=time.time)
    class_name: str = "process_activity"
    event_code: int | str | None = None
    host_name: str
    actor_user: str = "unknown"
    target_user: str | None = None
    process_uid: str | None = None
    parent_process_uid: str | None = None
    process_path: str | None = None
    parent_process_path: str | None = None
    cmd_line: str | None = None
    file_path: str | None = None
    src_ip: str | None = None
    dst_ip: str | None = None
    dst_port: int | None = None
    raw_metadata: dict[str, Any] = Field(default_factory=dict)


class OCSFWindow(BaseModel):
    """Four-lane Jev-compatible OCSF provenance window passed to pluggable detectors."""

    window_id: str = Field(default_factory=lambda: f"win_{uuid.uuid4().hex[:12]}")
    host_name: str
    trigger_event: OCSFEvent
    host_intent_profile: str
    sensitive_pchunks: list[str] = Field(default_factory=list, max_length=32)
    untrusted_uchunks: list[str] = Field(default_factory=list, max_length=32)
    candidate_args: list[str] = Field(default_factory=list, max_length=16)
    lineage_chain: list[str] = Field(default_factory=list)


class SpanAttribution(BaseModel):
    """Bipartite source-to-sink attribution (matches DiodeModelBundle PointerHead semantics)."""

    source_lane: Literal["sensitive_pchunk", "untrusted_uchunk"]
    source_index: int
    source_span: str
    sink_arg_index: int
    sink_arg_span: str
    confidence: float = Field(ge=0.0, le=1.0)


class DetectorVerdict(BaseModel):
    """Standardized verdict returned by any Build-By-Me detector or Tier-0 provenance gate."""

    verdict_id: str = Field(default_factory=lambda: f"vrd_{uuid.uuid4().hex[:12]}")
    created_epoch: float = Field(default_factory=time.time)
    window_id: str
    host_name: str
    detector_id: str
    model_version: str
    severity: SeverityLevel
    scores: dict[str, float]
    attributions: list[SpanAttribution] = Field(default_factory=list)
    mitre_ids: list[str] = Field(default_factory=list)
    summary: str


class DetectorLockEntry(BaseModel):
    id: str
    enabled: bool = True
    endpoint: str
    repo: str = ""
    bundle_file: str | None = None
    sha256: str | None = None
    timeout_ms: int = 1000


def verify_detector_lockfile(lock_path: Path) -> list[DetectorLockEntry]:
    """Parse `detectors.lock.toml` and fail closed if any local bundle SHA-256 mismatches."""
    raw = tomllib.loads(lock_path.read_text(encoding="utf-8"))
    entries = [DetectorLockEntry.model_validate(item) for item in raw.get("detectors", [])]
    for entry in entries:
        if entry.enabled and entry.bundle_file and entry.sha256:
            bpath = Path(entry.bundle_file)
            if not bpath.is_file():
                raise ValueError(f"Detector {entry.id} bundle file missing: {bpath}")
            digest = hashlib.sha256(bpath.read_bytes()).hexdigest()
            if digest.lower() != entry.sha256.lower():
                raise ValueError(
                    f"SHA-256 mismatch for detector {entry.id}: expected {entry.sha256}, got {digest}"
                )
    return entries

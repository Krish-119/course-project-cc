"""W5 Continuous Generalized Detection: BARO-style Change-Point + Robust MAD + Healthy Demand Control
+ Platform Outage Separation + Native Kubernetes Recovery Observation (A6-NAT-001..003).
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

import numpy as np


@dataclass(frozen=True)
class ChangePointResult:
    detected: bool
    onset_index: int | None
    onset_utc: datetime | None
    shift_z: float
    baseline_median: float
    post_median: float


def detect_change_point_baro(
    series: list[float],
    timestamps: list[datetime],
    *,
    min_baseline_points: int = 4,
    z_threshold: float = 3.0,
    sigma_floor: float = 1e-3,
) -> ChangePointResult:
    """BARO-inspired bidirectional split-median & MAD shift change-point detector."""
    if len(series) < min_baseline_points + 2 or len(series) != len(timestamps):
        return ChangePointResult(False, None, None, 0.0, 0.0, 0.0)

    arr = np.asarray(series, dtype=float)
    best_z = 0.0
    best_idx = None
    best_pre = 0.0
    best_post = 0.0

    for split in range(min_baseline_points, len(arr) - 1):
        pre = arr[:split]
        post = arr[split:]
        med_pre = float(np.median(pre))
        mad_pre = float(np.median(np.abs(pre - med_pre)))
        scale = max(1.4826 * mad_pre, sigma_floor, 0.05 * abs(med_pre))
        med_post = float(np.median(post))
        z = abs(med_post - med_pre) / scale
        if z > best_z:
            best_z = z
            best_idx = split
            best_pre = med_pre
            best_post = med_post

    detected = best_idx is not None and best_z >= z_threshold
    return ChangePointResult(
        detected=detected,
        onset_index=best_idx if detected else None,
        onset_utc=timestamps[best_idx] if detected and best_idx is not None else None,
        shift_z=round(float(best_z), 4),
        baseline_median=round(best_pre, 4),
        post_median=round(best_post, 4),
    )


@dataclass(frozen=True)
class ContinuousDetectionDecision:
    decision: Literal[
        "HEALTHY",
        "HEALTHY_LOAD_CONTROL",
        "WATCH",
        "OPEN_INCIDENT",
        "DEDUP_EXISTING",
        "MONITORING_DEGRADED",
    ]
    incident_required: bool
    incident_type: Literal["APPLICATION", "MONITORING_DEGRADED"] | None
    catalogue_hint: str | None
    reason: str


def evaluate_generalized_sli_window(
    *,
    sli_degraded: bool,
    consecutive_breach_windows: int,
    offered_rps: float,
    baseline_rps: float,
    cpu_util: float,
    saturation_headroom: float,
    telemetry_available: bool,
    active_incident_open: bool,
    min_breach_windows: int = 2,
) -> ContinuousDetectionDecision:
    """Enforce BR-007 healthy demand separation (TRF-01), platform outage separation (OBS-01),
    and duplicate-window suppression without operator seeding (W5).
    """
    if not telemetry_available:
        return ContinuousDetectionDecision(
            decision="MONITORING_DEGRADED",
            incident_required=not active_incident_open,
            incident_type="MONITORING_DEGRADED",
            catalogue_hint="OBS-01",
            reason="Mandatory telemetry source unavailable; surface MONITORING_DEGRADED distinctly from app fault",
        )

    # TRF-01 negative control: High RPS / High CPU with HEALTHY SLI is NOT an incident!
    if not sli_degraded:
        if offered_rps >= 1.5 * max(baseline_rps, 1.0) or cpu_util >= 0.70:
            return ContinuousDetectionDecision(
                decision="HEALTHY_LOAD_CONTROL",
                incident_required=False,
                incident_type=None,
                catalogue_hint="TRF-01",
                reason="High workload demand/CPU with healthy SLI and remaining headroom -> TRF-01 non-incident",
            )
        return ContinuousDetectionDecision(
            decision="HEALTHY",
            incident_required=False,
            incident_type=None,
            catalogue_hint=None,
            reason="SLI within target",
        )

    if consecutive_breach_windows < min_breach_windows:
        return ContinuousDetectionDecision(
            decision="WATCH",
            incident_required=False,
            incident_type=None,
            catalogue_hint=None,
            reason=f"Single breach window ({consecutive_breach_windows}/{min_breach_windows}); waiting confirmation",
        )

    if active_incident_open:
        return ContinuousDetectionDecision(
            decision="DEDUP_EXISTING",
            incident_required=False,
            incident_type="APPLICATION",
            catalogue_hint=None,
            reason="Breach falls inside active episode; increment breach_count instead of duplicate incident",
        )

    hint = "TRF-02" if (offered_rps > 1.5 * max(baseline_rps, 1.0) and saturation_headroom <= 0.1) else None
    return ContinuousDetectionDecision(
        decision="OPEN_INCIDENT",
        incident_required=True,
        incident_type="APPLICATION",
        catalogue_hint=hint,
        reason="Sustained SLI degradation across >=2 consecutive windows triggers incident automatically",
    )


def classify_native_k8s_event(event: dict[str, Any]) -> dict[str, Any] | None:
    """Observe A6-NAT-001..003 native controller actions without ever attributing credit to AIOps."""
    reason = str(event.get("reason", ""))
    kind = str(event.get("involved_kind", ""))
    if reason in ("Killing", "BackOff", "Pulled", "Created", "Started", "SuccessfulCreate") and kind in ("Pod", "ReplicaSet"):
        return {
            "registry_id": "A6-NAT-001",
            "event_reason": reason,
            "target_uid": event.get("target_uid"),
            "attributed_to_aiops": False,
            "attribution_label": "NATIVE_RECOVERY",
        }
    if reason in ("NodeNotReady", "TaintManagerEviction", "Scheduled") and event.get("node_changed"):
        return {
            "registry_id": "A6-NAT-002",
            "event_reason": reason,
            "target_uid": event.get("target_uid"),
            "new_node": event.get("node_name"),
            "multi_node": bool(event.get("multi_node", False)),
            "attributed_to_aiops": False,
            "attribution_label": "NATIVE_RECOVERY",
        }
    if reason == "SuccessfulRescale" and kind == "HorizontalPodAutoscaler":
        return {
            "registry_id": "A6-NAT-003",
            "event_reason": reason,
            "target_uid": event.get("target_uid"),
            "new_replicas": event.get("new_replicas"),
            "attributed_to_aiops": False,
            "attribution_label": "NATIVE_RECOVERY",
        }
    return None

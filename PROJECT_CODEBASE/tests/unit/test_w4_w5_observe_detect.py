"""W4 & W5 Unit + Contract Tests:
- Per-pod & per-node UID discovery, replica coverage loss despite Service health (FND-02)
- Cutoff, clock-skew, stale tagging, OBS-03 conflict preservation, EvidenceSnapshotV2
- BARO change-point detection, TRF-01 healthy high load non-incident control, OBS-01 monitoring degradation,
  duplicate-window dedup, and A6-NAT-001..003 native attribution separation.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from context.generalized_observer import (
    NodeInventoryRecord,
    PodInventoryRecord,
    build_evidence_snapshot_v2,
    reconcile_pod_discovery,
)
from worker.detection.generalized_detector import (
    classify_native_k8s_event,
    detect_change_point_baro,
    evaluate_generalized_sli_window,
)


@pytest.mark.req("W4, FND-02, OBS-03")
def test_w4_pod_discovery_replicas_and_evidence_snapshot_v2() -> None:
    nodes = [NodeInventoryRecord(node_name="node-a", kubernetes_uid="node-uid-1", ready=True)]
    pods = [
        PodInventoryRecord("pod-uid-1", "res-abc", "app-workload", "reservation-service", "rs-1", "node-a", True, scrape_covered=True),
        PodInventoryRecord("pod-uid-2", "res-def", "app-workload", "reservation-service", "rs-1", "node-a", True, replaced_pod_uid="pod-uid-0", scrape_covered=False),
    ]
    disc = reconcile_pod_discovery(pods, nodes)
    assert disc["pod_count"] == 2
    assert disc["distinct_pod_uids"] == ["pod-uid-1", "pod-uid-2"]
    # FND-02: Missing scrape coverage on 1 replica MUST surface PARTIAL even while sibling pod passes
    assert disc["scrape_coverage_status"] == "PARTIAL"
    assert disc["uncovered_pod_uids"] == ["pod-uid-2"]
    assert disc["replacements"] == [{"old_pod_uid": "pod-uid-0", "new_pod_uid": "pod-uid-2", "workload": "reservation-service"}]

    cutoff = datetime.now(timezone.utc)
    snap = build_evidence_snapshot_v2(
        snapshot_id="snap-w4",
        incident_id="inc-w4",
        application_id="seat-reservation",
        cluster_id="cls-local-01",
        window_start_utc=cutoff - timedelta(minutes=5),
        window_end_utc=cutoff,
        analysis_cutoff_utc=cutoff,
        source_health={"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "UNAVAILABLE", "kubernetes_state": "AVAILABLE"},
        raw_items=[
            # Two valid sources reporting divergent latency for same entity -> OBS-03 conflict
            {
                "entity_uid": "pod-uid-1",
                "source": "prometheus",
                "signal_type": "metric",
                "measure": "p95_ms",
                "value": 950.0,
                "event_time_utc": cutoff - timedelta(seconds=10),
                "observed_time_utc": cutoff - timedelta(seconds=8),
                "ingested_time_utc": cutoff - timedelta(seconds=7),
            },
            {
                "entity_uid": "pod-uid-1",
                "source": "tempo",
                "signal_type": "trace",
                "measure": "p95_ms",
                "value": 45.0,
                "event_time_utc": cutoff - timedelta(seconds=10),
                "observed_time_utc": cutoff - timedelta(seconds=8),
                "ingested_time_utc": cutoff - timedelta(seconds=7),
            },
            # Stale item (>60s old) -> tagged STALE rather than fresh
            {
                "entity_uid": "pod-uid-2",
                "source": "prometheus",
                "signal_type": "metric",
                "measure": "cpu_util",
                "value": 0.99,
                "event_time_utc": cutoff - timedelta(seconds=120),
                "observed_time_utc": cutoff - timedelta(seconds=120),
                "ingested_time_utc": cutoff - timedelta(seconds=118),
            },
            # Future observation -> MUST be excluded by cutoff
            {
                "entity_uid": "pod-uid-1",
                "source": "prometheus",
                "signal_type": "metric",
                "measure": "p95_ms",
                "value": 5.0,
                "event_time_utc": cutoff + timedelta(seconds=15),
                "observed_time_utc": cutoff + timedelta(seconds=15),
                "ingested_time_utc": cutoff + timedelta(seconds=15),
            },
        ],
    )
    assert len(snap.evidence_items) == 3  # future excluded
    assert any(it.availability == "STALE" for it in snap.evidence_items)
    assert len(snap.evidence_conflicts) == 1
    assert "OBS-03" in snap.evidence_conflicts[0].explanation
    assert snap.source_health["traces"] == "UNAVAILABLE"


@pytest.mark.req("W5, TRF-01, OBS-01, BR-007, A6-NAT-001")
def test_w5_change_point_healthy_control_and_native_attribution() -> None:
    t0 = datetime.now(timezone.utc) - timedelta(minutes=5)
    ts = [t0 + timedelta(seconds=15 * i) for i in range(10)]
    vals = [20.0, 22.0, 19.5, 21.0, 20.5, 420.0, 445.0, 460.0, 450.0, 455.0]
    cp = detect_change_point_baro(vals, ts)
    assert cp.detected is True
    assert cp.onset_index == 5

    # TRF-01 healthy high CPU / high load with healthy SLI MUST NOT open incident
    ctrl = evaluate_generalized_sli_window(
        sli_degraded=False,
        consecutive_breach_windows=0,
        offered_rps=45.0,
        baseline_rps=10.0,
        cpu_util=0.85,
        saturation_headroom=0.25,
        telemetry_available=True,
        active_incident_open=False,
    )
    assert ctrl.decision == "HEALTHY_LOAD_CONTROL"
    assert ctrl.incident_required is False
    assert ctrl.catalogue_hint == "TRF-01"

    # OBS-01 missing telemetry -> MONITORING_DEGRADED, never false workload incident
    obs_out = evaluate_generalized_sli_window(
        sli_degraded=False,
        consecutive_breach_windows=0,
        offered_rps=10.0,
        baseline_rps=10.0,
        cpu_util=0.2,
        saturation_headroom=0.8,
        telemetry_available=False,
        active_incident_open=False,
    )
    assert obs_out.decision == "MONITORING_DEGRADED"
    assert obs_out.incident_type == "MONITORING_DEGRADED"

    # Duplicate window deduplication
    dup = evaluate_generalized_sli_window(
        sli_degraded=True,
        consecutive_breach_windows=3,
        offered_rps=10.0,
        baseline_rps=10.0,
        cpu_util=0.9,
        saturation_headroom=0.05,
        telemetry_available=True,
        active_incident_open=True,
    )
    assert dup.decision == "DEDUP_EXISTING"
    assert dup.incident_required is False

    # Native HPA event never credited to AIOps
    nat = classify_native_k8s_event({
        "reason": "SuccessfulRescale",
        "involved_kind": "HorizontalPodAutoscaler",
        "target_uid": "hpa-1",
        "new_replicas": 3,
    })
    assert nat is not None and nat["registry_id"] == "A6-NAT-003" and nat["attributed_to_aiops"] is False

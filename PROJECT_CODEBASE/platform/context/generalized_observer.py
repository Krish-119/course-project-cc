"""W4 Generalized Observation Engine: Pod/Node UID Discovery, Typed Topology,
Clock-Skew & Cutoff-Safe EvidenceSnapshotV2, Conflict Preservation, and Blackbox Probes.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Literal

from shared.contracts_v2 import (
    AvailabilityState,
    EvidenceConflictV2,
    EvidenceItemV2,
    EvidenceSnapshotV2,
)
from shared.models import sha256_hex

EdgeRelationType = Literal[
    "CALLER_CALLEE",
    "RUNS_ON",
    "CONTROLLED_BY",
    "EXTERNAL_DEPENDENCY",
    "ROUTES_TO",
]


@dataclass(frozen=True)
class PodInventoryRecord:
    pod_uid: str
    pod_name: str
    namespace: str
    workload_name: str
    controller_uid: str | None
    node_name: str | None
    ready: bool
    restart_count: int = 0
    termination_reason: str | None = None
    replaced_pod_uid: str | None = None
    scrape_covered: bool = True


@dataclass(frozen=True)
class NodeInventoryRecord:
    node_name: str
    kubernetes_uid: str
    ready: bool
    memory_pressure: bool = False
    disk_pressure: bool = False
    pid_pressure: bool = False
    unschedulable: bool = False


@dataclass(frozen=True)
class TypedTopologyEdge:
    source_uid: str
    target_uid: str
    relation_type: EdgeRelationType
    provenance: str
    observation_start_utc: datetime
    observation_end_utc: datetime
    sample_count: int = 0
    error_count: int = 0
    uncertainty: float = 0.0  # 0.0 = directly observed, >0 = inferred/partial


def reconcile_pod_discovery(
    pods: list[PodInventoryRecord],
    nodes: list[NodeInventoryRecord],
) -> dict[str, Any]:
    """Verify FND-02 per-pod UID identity, replacement tracking, and per-pod coverage gaps."""
    pods_by_uid = {p.pod_uid: p for p in pods}
    nodes_by_name = {n.node_name: n for n in nodes}

    uncovered_pods = [p.pod_uid for p in pods if not p.scrape_covered]
    replacements = [
        {"old_pod_uid": p.replaced_pod_uid, "new_pod_uid": p.pod_uid, "workload": p.workload_name}
        for p in pods
        if p.replaced_pod_uid
    ]
    edges: list[TypedTopologyEdge] = []
    now_ref = datetime.now().astimezone()
    for p in pods:
        if p.controller_uid:
            edges.append(
                TypedTopologyEdge(
                    source_uid=p.controller_uid,
                    target_uid=p.pod_uid,
                    relation_type="CONTROLLED_BY",
                    provenance="kubernetes_api",
                    observation_start_utc=now_ref,
                    observation_end_utc=now_ref,
                    sample_count=1,
                )
            )
        if p.node_name and p.node_name in nodes_by_name:
            edges.append(
                TypedTopologyEdge(
                    source_uid=p.pod_uid,
                    target_uid=nodes_by_name[p.node_name].kubernetes_uid,
                    relation_type="RUNS_ON",
                    provenance="kubernetes_api",
                    observation_start_utc=now_ref,
                    observation_end_utc=now_ref,
                    sample_count=1,
                )
            )

    coverage_status: AvailabilityState = "AVAILABLE"
    if not pods:
        coverage_status = "UNAVAILABLE"
    elif uncovered_pods:
        coverage_status = "PARTIAL"

    return {
        "pod_count": len(pods_by_uid),
        "distinct_pod_uids": sorted(pods_by_uid.keys()),
        "uncovered_pod_uids": uncovered_pods,
        "replacements": replacements,
        "placement_edges": edges,
        "scrape_coverage_status": coverage_status,
    }


def build_evidence_snapshot_v2(
    *,
    snapshot_id: str,
    incident_id: str,
    application_id: str,
    cluster_id: str,
    window_start_utc: datetime,
    window_end_utc: datetime,
    analysis_cutoff_utc: datetime,
    raw_items: list[dict[str, Any]],
    source_health: dict[str, AvailabilityState],
    freshness_budget_ms: float = 60_000.0,
    max_clock_skew_ms: int = 5_000,
) -> EvidenceSnapshotV2:
    """Assemble cutoff-safe, clock-skew-checked, conflict-preserving EvidenceSnapshotV2."""
    eff_end = min(window_end_utc, analysis_cutoff_utc)
    normalized_items: list[EvidenceItemV2] = []
    observed_skews: list[int] = [0]
    rejected_future = 0
    rejected_out_of_window = 0

    for idx, item in enumerate(raw_items):
        ev_time: datetime = item["event_time_utc"]
        obs_time: datetime = item.get("observed_time_utc", ev_time)
        ing_time: datetime = item.get("ingested_time_utc", obs_time)

        # Anti-future cutoff invariant across ALL 3 clocks (event, observed, ingested)
        if ev_time > analysis_cutoff_utc or obs_time > analysis_cutoff_utc or ing_time > analysis_cutoff_utc:
            rejected_future += 1
            continue

        # Window-bound invariant: reject events/observations preceding the analysis window
        if ev_time < window_start_utc or obs_time < window_start_utc:
            rejected_out_of_window += 1
            continue

        skew_ms = int(max(0.0, (ev_time - ing_time).total_seconds() * 1000.0))
        observed_skews.append(skew_ms)
        lag_ms = max(
            0.0,
            (analysis_cutoff_utc - obs_time).total_seconds() * 1000.0,
            (analysis_cutoff_utc - ev_time).total_seconds() * 1000.0,
        )

        avail: AvailabilityState = item.get("availability", "AVAILABLE")
        if avail == "AVAILABLE" and (lag_ms > freshness_budget_ms or skew_ms > max_clock_skew_ms):
            avail = "STALE"

        normalized_items.append(
            EvidenceItemV2(
                evidence_id=str(item.get("evidence_id") or f"ev_{idx}_{sha256_hex(item)[:8]}"),
                entity_uid=str(item["entity_uid"]),
                source=str(item["source"]),
                signal_type=item["signal_type"],
                measure=str(item["measure"]),
                unit=str(item.get("unit", "")),
                value=item.get("value"),
                event_time_utc=ev_time,
                observed_time_utc=obs_time,
                ingested_time_utc=ing_time,
                availability=avail,
                freshness_lag_ms=round(lag_ms, 2),
                payload_sha256=sha256_hex(
                    {
                        "entity_uid": item["entity_uid"],
                        "source": item["source"],
                        "measure": item["measure"],
                        "value": item.get("value"),
                        "event_time_utc": ev_time.isoformat(),
                    }
                ),
                redacted=bool(item.get("redacted", True)),
            )
        )

    # Preserve contradictory signals explicitly instead of averaging (OBS-03)
    conflicts: list[EvidenceConflictV2] = []
    by_entity_measure: dict[tuple[str, str], list[EvidenceItemV2]] = {}
    for it in normalized_items:
        if it.availability in ("AVAILABLE", "PARTIAL") and isinstance(it.value, (int, float)):
            by_entity_measure.setdefault((it.entity_uid, it.measure), []).append(it)

    for (ent, meas), group in by_entity_measure.items():
        if len(group) >= 2:
            vals = [float(g.value) for g in group if g.value is not None]
            lo, hi = min(vals), max(vals)
            if hi > 0 and (hi - lo) / max(abs(hi), 1e-6) >= 0.50:
                conflicts.append(
                    EvidenceConflictV2(
                        conflict_id=f"conf_{sha256_hex([g.evidence_id for g in group])[:10]}",
                        evidence_ids=[g.evidence_id for g in group],
                        explanation=(
                            f"OBS-03 conflict on {ent}/{meas}: valid sources report "
                            f"divergent values min={lo:.4g} vs max={hi:.4g}"
                        ),
                    )
                )

    computed_skew = max(observed_skews)
    manifest_payload = {
        "snapshot_id": snapshot_id,
        "incident_id": incident_id,
        "analysis_cutoff_utc": analysis_cutoff_utc.isoformat(),
        "items": [i.payload_sha256 for i in normalized_items],
        "source_health": source_health,
        "rejected_future": rejected_future,
    }
    replay_cls = (
        "EVIDENCE_REPLAYABLE"
        if normalized_items or any(v in ("AVAILABLE", "PARTIAL") for v in source_health.values())
        else "REFERENCE_ONLY"
    )
    return EvidenceSnapshotV2(
        snapshot_id=snapshot_id,
        incident_id=incident_id,
        application_id=application_id,
        cluster_id=cluster_id,
        analysis_cutoff_utc=analysis_cutoff_utc,
        window_start_utc=window_start_utc,
        window_end_utc=eff_end,
        clock_skew_ms=computed_skew,
        replay_class=replay_cls,
        manifest_sha256=sha256_hex(manifest_payload),
        source_health=source_health,
        evidence_items=normalized_items,
        evidence_conflicts=conflicts,
    )

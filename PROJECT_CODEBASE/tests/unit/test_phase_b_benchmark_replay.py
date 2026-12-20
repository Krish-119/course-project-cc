"""Focused negative regression tests for scripts/validation/run_phase_b_benchmark.py (P1 offline replay)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from types import SimpleNamespace

import numpy as np
import pytest

from experiments.datasets.generalized_episodes import CLS_IDX, FEAT_IDX
from ranking.generalized_engine import GENERALIZED_FEATURES_V2
from scripts.validation import run_phase_b_benchmark as bench
from shared.contracts_v2 import EvidenceItemV2, EvidenceSnapshotV2
from shared.models import sha256_hex


def _write_json(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def _make_snapshot(
    *,
    cutoff: str,
    window_start: str,
    source_health: dict[str, str],
    items: list[EvidenceItemV2] | None = None,
) -> EvidenceSnapshotV2:
    return EvidenceSnapshotV2(
        snapshot_id="snap-test-001",
        incident_id="inc-test-001",
        application_id="phase-b-dual-workload",
        cluster_id="cls-local-01",
        analysis_cutoff_utc=datetime.fromisoformat(cutoff.replace("Z", "+00:00")),
        window_start_utc=datetime.fromisoformat(window_start.replace("Z", "+00:00")),
        window_end_utc=datetime.fromisoformat(cutoff.replace("Z", "+00:00")),
        manifest_sha256="a" * 64,
        source_health=source_health,
        evidence_items=items or [],
    )


def test_cli_replay_does_not_invent_dns_direct_ip_or_sli_flags(tmp_path: Path) -> None:
    _write_json(
        tmp_path / "prometheus.json",
        {
            "availability": "AVAILABLE",
            "series": {
                "order_dns_errors": [
                    {
                        "service": "order-processor",
                        "points": [["2026-12-16T15:00:00Z", 2.0]],
                    }
                ]
            },
        },
    )
    _write_json(tmp_path / "loki.json", {"availability": "AVAILABLE", "summaries_by_service": {}})
    _write_json(tmp_path / "tempo.json", {"availability": "AVAILABLE", "edges": []})

    sigs, edges = bench._extract_signals_from_cli_run(tmp_path)
    assert edges == []
    assert sigs["order-processor"]["dns_lookup_error"] == 1.0
    assert "dns_direct_ip_ok" not in sigs["order-processor"]
    assert "sli_degraded" not in sigs["order-processor"]


def test_cli_replay_does_not_default_missing_sli_to_zero(tmp_path: Path) -> None:
    _write_json(
        tmp_path / "prometheus.json",
        {
            "availability": "AVAILABLE",
            "series": {
                "cpu_util": [{"service": "reservation-service", "points": [["2026-12-16T15:00:00Z", 0.35]]}],
                "pool_size_configured": [{"service": "availability-service", "points": [["2026-12-16T15:00:00Z", 15.0]]}],
            },
        },
    )
    _write_json(
        tmp_path / "loki.json",
        {
            "availability": "AVAILABLE",
            "summaries_by_service": {
                "order-processor": {"level_counts": {"ERROR": 4}},
            },
        },
    )
    _write_json(tmp_path / "tempo.json", {"availability": "AVAILABLE", "edges": []})

    sigs, _ = bench._extract_signals_from_cli_run(tmp_path)
    assert "sli_degraded" not in sigs["reservation-service"]
    assert "sli_degraded" not in sigs["order-processor"]
    assert "availability-service" not in sigs


def test_cli_replay_enforces_frozen_cutoff_against_future_points(tmp_path: Path) -> None:
    snap = _make_snapshot(
        cutoff="2026-12-16T15:00:00Z",
        window_start="2026-12-16T14:58:00Z",
        source_health={"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
    )
    (tmp_path / "evidence_snapshot_v2.json").write_text(snap.model_dump_json(indent=2), encoding="utf-8")
    _write_json(
        tmp_path / "prometheus.json",
        {
            "availability": "AVAILABLE",
            "series": {
                "order_p95_ms": [
                    {
                        "service": "order-processor",
                        "points": [
                            ["2026-12-16T14:59:30Z", 50.0],
                            ["2026-12-16T15:00:30Z", 900.0],  # future past cutoff
                        ],
                    }
                ],
                "order_dns_errors": [
                    {
                        "service": "order-processor",
                        "points": [["2026-12-16T15:00:15Z", 3.0]],  # future past cutoff
                    }
                ],
            },
        },
    )
    _write_json(
        tmp_path / "loki.json",
        {
            "availability": "AVAILABLE",
            "latest_log_utc": "2026-12-16T15:00:10Z",
            "summaries_by_service": {
                "order-processor": {
                    "level_counts": {"ERROR": 2},
                    "dedup_groups": [
                        {"first_ts_utc": "2026-12-16T15:00:10Z", "raw_count": 2},
                    ],
                }
            },
        },
    )
    _write_json(
        tmp_path / "tempo.json",
        {
            "availability": "AVAILABLE",
            "latest_span_utc": "2026-12-16T15:00:10Z",
            "edges": [{"caller": "booking-gateway", "callee": "availability-service"}],
        },
    )

    sigs, edges, cutoff, health = bench._extract_cli_run_replay(tmp_path)
    assert cutoff == datetime(2026, 12, 16, 15, 0, 0, tzinfo=timezone.utc)
    assert health["metrics"] == "AVAILABLE"
    assert sigs["order-processor"]["sli_degraded"] == 0.0
    assert "dns_lookup_error" not in sigs["order-processor"]
    assert "server_exception_count" not in sigs["order-processor"]
    assert edges == []


def test_cli_replay_blocks_stale_and_unavailable_sources_and_items(tmp_path: Path) -> None:
    # Case A: traces STALE -> edges must be dropped; stale p95_ms item in snapshot must be dropped
    stale_item = EvidenceItemV2(
        evidence_id="ev_stale_p95",
        entity_uid="booking-gateway",
        source="prometheus",
        signal_type="metric",
        measure="p95_ms",
        unit="ms",
        value=3400.0,
        event_time_utc=datetime(2026, 12, 16, 14, 58, 30, tzinfo=timezone.utc),
        observed_time_utc=datetime(2026, 12, 16, 14, 58, 30, tzinfo=timezone.utc),
        ingested_time_utc=datetime(2026, 12, 16, 14, 58, 30, tzinfo=timezone.utc),
        availability="STALE",
        freshness_lag_ms=90000.0,
        payload_sha256=sha256_hex({"p95": 3400.0}),
    )
    snap = _make_snapshot(
        cutoff="2026-12-16T15:00:00Z",
        window_start="2026-12-16T14:58:00Z",
        source_health={"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "STALE"},
        items=[stale_item],
    )
    (tmp_path / "evidence_snapshot_v2.json").write_text(snap.model_dump_json(indent=2), encoding="utf-8")
    _write_json(
        tmp_path / "prometheus.json",
        {
            "availability": "AVAILABLE",
            "series": {
                "p95_ms": [{"service": "booking-gateway", "points": [["2026-12-16T14:58:30Z", 3400.0]]}],
            },
        },
    )
    _write_json(tmp_path / "loki.json", {"availability": "AVAILABLE", "summaries_by_service": {}})
    _write_json(
        tmp_path / "tempo.json",
        {"availability": "STALE", "edges": [{"caller": "booking-gateway", "callee": "availability-service"}]},
    )

    sigs, edges, _, health = bench._extract_cli_run_replay(tmp_path)
    assert health["traces"] == "STALE"
    assert edges == []
    assert "booking-gateway" not in sigs

    # Case B: both metrics and traces UNAVAILABLE -> mandatory telemetry unavailable -> no log-only causal signals
    snap_unavail = _make_snapshot(
        cutoff="2026-12-16T15:00:00Z",
        window_start="2026-12-16T14:58:00Z",
        source_health={"metrics": "UNAVAILABLE", "logs": "AVAILABLE", "traces": "UNAVAILABLE"},
    )
    (tmp_path / "evidence_snapshot_v2.json").write_text(snap_unavail.model_dump_json(indent=2), encoding="utf-8")
    _write_json(
        tmp_path / "loki.json",
        {"availability": "AVAILABLE", "summaries_by_service": {"order-processor": {"level_counts": {"ERROR": 12}}}},
    )
    sigs_b, edges_b, _, health_b = bench._extract_cli_run_replay(tmp_path)
    assert health_b["metrics"] == "UNAVAILABLE"
    assert health_b["traces"] == "UNAVAILABLE"
    assert sigs_b == {}
    assert edges_b == []


def test_median_mad_baro_aligns_score_and_timed_detector_on_healthy_high_cpu() -> None:
    row = np.zeros(len(GENERALIZED_FEATURES_V2), dtype=np.float32)
    row[FEAT_IDX["cpu_util"]] = 0.73
    row[FEAT_IDX["cpu_headroom"]] = 0.27
    row[FEAT_IDX["demand_ratio"]] = 1.25
    row[FEAT_IDX["sli_degraded"]] = 0.0

    pred_cls, pred_bin = bench._predict_median_mad_sample(row)
    assert pred_cls == CLS_IDX["TRF-01"]
    assert pred_bin == 0

    row_fault = row.copy()
    row_fault[FEAT_IDX["sli_degraded"]] = 1.0
    fault_cls, fault_bin = bench._predict_median_mad_sample(row_fault)
    assert fault_cls == CLS_IDX["RES-01"]
    assert fault_bin == 1


def test_shadow_parity_catches_score_abstention_evidence_drift_and_coverage_truthful() -> None:
    def _diag(abstained: bool, score: float, eids: list[str]) -> SimpleNamespace:
        return SimpleNamespace(
            abstained=abstained,
            abstention_reason=None,
            status="ABSTAINED" if abstained else "COMPLETED",
            hypotheses=[
                SimpleNamespace(
                    entity_id="order-processor",
                    catalogue_id="TRF-03",
                    submechanism="consumer capacity",
                    rank=1,
                    ranking_score=score,
                    calibrated_probability=None,
                    support_state="SUPPORTED",
                    supporting_evidence_ids=eids,
                    counter_evidence_ids=[],
                    missing_evidence=[],
                    conflict_ids=[],
                )
            ],
        )

    base = _diag(False, 0.91, ["ev_1"])
    bench._assert_shadow_parity(base, _diag(False, 0.91, ["ev_1"]))

    with pytest.raises(AssertionError):
        bench._assert_shadow_parity(base, _diag(False, 0.75, ["ev_1"]))
    with pytest.raises(AssertionError):
        bench._assert_shadow_parity(base, _diag(True, 0.91, ["ev_1"]))
    with pytest.raises(AssertionError):
        bench._assert_shadow_parity(base, _diag(False, 0.91, ["ev_2"]))

    cov = bench._build_comparator_coverage(
        {
            "L2LogisticRegression_Primary": {},
            "HistGradientBoosting_Shadow": {},
            "TemporalCNN1D_Comparator": {},
            "IsolationForest_HealthyFit": {},
            "MedianMAD_BARO": {},
        }
    )
    assert cov["WorstSymptomBaseline"]["evaluated"] is False
    assert cov["WorstSymptomBaseline"]["status"] == "NOT_EVALUATED_IN_THIS_RUNNER"
    assert cov["IsolationForest_HealthyFit"]["catalogue_mechanisms_covered"] == 0
    assert cov["MedianMAD_BARO"]["catalogue_mechanisms_covered"] == 3

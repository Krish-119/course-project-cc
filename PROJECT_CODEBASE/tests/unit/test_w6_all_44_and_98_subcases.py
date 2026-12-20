from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from ranking.generalized_engine import (
    GENERALIZED_FEATURES_V2,
    SUBCASE_RULES,
    diagnose_generalized_incident,
    extract_generalized_feature_vector,
)

REPO_ROOT = Path(__file__).resolve().parents[2]
SUBCASES_CSV = REPO_ROOT / "reports" / "final_engineering_package" / "05_FAILURE_SUBCASES.csv"
CATALOGUE_JSON = REPO_ROOT / "contracts" / "registries" / "failure_catalogue_v2.json"


def test_w6_feature_schema_completeness_and_leakage_free() -> None:
    rule_keys = {k for r in SUBCASE_RULES for k in (*r.pos_all, *r.neg_any)}
    extra_guard_keys = {"missing_downstream_telemetry"}
    missing = (rule_keys | extra_guard_keys) - set(GENERALIZED_FEATURES_V2)
    assert not missing, f"Rule signal keys missing from GENERALIZED_FEATURES_V2: {sorted(missing)}"

    forbidden_substrings = ("fault_label", "scenario_id", "service_name", "future_", "cleanup_")
    for key in GENERALIZED_FEATURES_V2:
        assert not any(tok in key for tok in forbidden_substrings), f"Leakage key detected: {key}"

    vec = extract_generalized_feature_vector({"cpu_util": 0.9, "sli_degraded": True})
    assert vec.shape == (len(GENERALIZED_FEATURES_V2),)
    assert float(vec[GENERALIZED_FEATURES_V2.index("sli_degraded")]) == 1.0


def test_w6_all_44_catalogue_entries_and_98_subcases_covered() -> None:
    catalogue = json.loads(CATALOGUE_JSON.read_text(encoding="utf-8"))
    entries = catalogue["entries"] if isinstance(catalogue, dict) and "entries" in catalogue else catalogue
    parent_ids = {row["catalogue_id"] for row in entries}
    assert len(parent_ids) == 44

    rule_parents = {r.parent_id for r in SUBCASE_RULES}
    assert parent_ids <= rule_parents, f"Missing catalogue parents: {sorted(parent_ids - rule_parents)}"

    with SUBCASES_CSV.open("r", encoding="utf-8-sig", newline="") as handle:
        csv_rows = list(csv.DictReader(handle))
    assert len(csv_rows) == 98

    rule_case_ids = {r.case_id for r in SUBCASE_RULES}
    csv_case_ids = {row["case_id"] for row in csv_rows}
    assert csv_case_ids <= rule_case_ids, f"Missing subcase rules: {sorted(csv_case_ids - rule_case_ids)}"


def test_w6_positive_and_negative_discriminators_for_every_rule() -> None:
    for rule in SUBCASE_RULES:
        pos_signals = {k: 1.0 for k in rule.pos_all}
        if rule.parent_id == "TRF-01":
            # TRF-01 is specifically a healthy-demand negative control
            assert rule.neg_any == ("sli_degraded",)
            diag_healthy = diagnose_generalized_incident(
                incident_id=f"inc-pos-{rule.case_id}",
                signals_by_entity={"svc-a": pos_signals},
            )
            assert diag_healthy.abstained is True  # Not flagged as a failure incident
            trf01 = [h for h in diag_healthy.hypotheses if h.catalogue_id == "TRF-01"]
            assert trf01 and trf01[0].support_state == "SUPPORTED"
            continue

        diag = diagnose_generalized_incident(
            incident_id=f"inc-pos-{rule.case_id}",
            signals_by_entity={"svc-a": pos_signals},
        )
        matched = [h for h in diag.hypotheses if h.catalogue_id == rule.parent_id and h.submechanism == rule.submechanism]
        assert matched, f"{rule.case_id} did not emit hypothesis for positive signals {rule.pos_all}: {diag.hypotheses}"
        if rule.parent_id == "UNK-01":
            assert diag.abstained is True
            assert diag.hypotheses[0].catalogue_id == "UNK-01"
        else:
            assert matched[0].support_state == "SUPPORTED", f"{rule.case_id} not SUPPORTED: {matched[0]}"

        # Verify every negative discriminator suppresses/contradicts this submechanism
        for neg_key in rule.neg_any:
            contradicted_signals = {**pos_signals, neg_key: 1.0}
            diag_neg = diagnose_generalized_incident(
                incident_id=f"inc-neg-{rule.case_id}-{neg_key}",
                signals_by_entity={"svc-a": contradicted_signals},
            )
            bad = [
                h
                for h in diag_neg.hypotheses
                if h.catalogue_id == rule.parent_id
                and h.submechanism == rule.submechanism
                and h.support_state == "SUPPORTED"
            ]
            assert not bad, f"{rule.case_id} remained SUPPORTED despite negative discriminator {neg_key}: {bad}"


def test_w6_lookalike_pairs_propagation_con_01_and_replay_determinism() -> None:
    # 1. RES-01 CPU saturation vs RES-02 CPU throttling
    d_sat = diagnose_generalized_incident(
        incident_id="inc-res01",
        signals_by_entity={"svc-api": {"cpu_util": 0.97, "sli_degraded": 1.0}},
    )
    assert d_sat.abstained is False
    assert d_sat.hypotheses[0].catalogue_id == "RES-01"

    d_thr = diagnose_generalized_incident(
        incident_id="inc-res02",
        signals_by_entity={"svc-api": {"cpu_throttled_ratio": 0.85, "cpu_headroom": 0.6, "sli_degraded": 1.0}},
    )
    assert d_thr.abstained is False
    assert d_thr.hypotheses[0].catalogue_id == "RES-02"

    # 2. DB-01 App pool exhaustion vs DB-02 lock contention with topology propagation dampening
    d_prop = diagnose_generalized_incident(
        incident_id="inc-prop",
        signals_by_entity={
            "reservation-service": {"child_wait_ratio": 0.9, "sli_degraded": 1.0},
            "app-postgres": {"db_lock_waiters": 12.0, "sli_degraded": 1.0},
        },
        dependency_edges=[("reservation-service", "app-postgres")],
    )
    assert d_prop.abstained is False
    assert d_prop.hypotheses[0].entity_id == "app-postgres"
    assert d_prop.hypotheses[0].catalogue_id == "DB-02"
    assert d_prop.hypotheses[0].submechanism == "lock contention"

    # 3. Missing downstream origin telemetry forces abstention (UNK-01)
    d_missing = diagnose_generalized_incident(
        incident_id="inc-missing-origin",
        signals_by_entity={"gateway": {"child_wait_ratio": 0.88, "missing_downstream_telemetry": 1.0, "sli_degraded": 1.0}},
    )
    assert d_missing.abstained is True
    assert d_missing.hypotheses[0].catalogue_id == "UNK-01"

    # 4. Disconnected concurrent faults emit CON-01 preserving both origins
    d_con = diagnose_generalized_incident(
        incident_id="inc-con",
        signals_by_entity={
            "svc-a": {"oom_kill_count": 1.0, "memory_limit_ratio": 1.0},
            "svc-b": {"dns_lookup_error": 1.0, "dns_direct_ip_ok": 1.0},
        },
        dependency_edges=[],
    )
    assert d_con.abstained is False
    assert d_con.hypotheses[0].catalogue_id == "CON-01"
    entities = {h.entity_id for h in d_con.hypotheses if h.catalogue_id != "CON-01"}
    assert {"svc-a", "svc-b"} <= entities

    # 5. Replay determinism (fixed cutoff & frozen EvidenceSnapshotV2)
    from datetime import datetime, timedelta, timezone
    from context.generalized_observer import build_evidence_snapshot_v2

    fixed_cutoff = datetime(2026, 12, 13, 18, 0, 0, tzinfo=timezone.utc)
    snap = build_evidence_snapshot_v2(
        snapshot_id="snap-replay-1",
        incident_id="inc-replay",
        application_id="seat-reservation",
        cluster_id="cls-local-01",
        window_start_utc=fixed_cutoff - timedelta(minutes=5),
        window_end_utc=fixed_cutoff,
        analysis_cutoff_utc=fixed_cutoff,
        source_health={"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE", "kubernetes_state": "AVAILABLE"},
        raw_items=[
            {
                "entity_uid": "app-postgres",
                "source": "prometheus",
                "signal_type": "metric",
                "measure": "db_lock_waiters",
                "value": 5.0,
                "event_time_utc": fixed_cutoff - timedelta(seconds=10),
                "observed_time_utc": fixed_cutoff - timedelta(seconds=9),
                "ingested_time_utc": fixed_cutoff - timedelta(seconds=8),
            }
        ],
    )
    replay_1 = diagnose_generalized_incident(incident_id="inc-replay", snapshot=snap).model_dump(mode="json")
    replay_2 = diagnose_generalized_incident(incident_id="inc-replay", snapshot=snap).model_dump(mode="json")
    assert replay_1 == replay_2
    assert replay_1["hypotheses"][0]["catalogue_id"] == "DB-02"


def test_observational_measures_do_not_trigger_unk01_while_novel_signals_abstain() -> None:
    """Raw observational telemetry on siblings must not cause UNK-01 or APP-02 tie abstention during DB-01."""
    d_db01 = diagnose_generalized_incident(
        incident_id="inc-db01-obs",
        signals_by_entity={
            "booking-gateway": {
                "rps": 6.0,
                "p95_ms": 1800.0,
                "observed_trace_count": 5.0,
                "server_exception_count": 3.0,
                "sli_degraded": 1.0,
            },
            "availability-service": {
                "rps": 4.0,
                "p95_ms": 22.0,
                "observed_trace_count": 5.0,
                "sli_degraded": 0.0,
            },
            "reservation-service": {
                "rps": 4.0,
                "p95_ms": 2100.0,
                "pool_sat": 1.0,
                "pool_acq_s": 1.4,
                "pool_acquire_wait_z": 4.5,
                "db_conn_headroom_ratio": 0.94,
                "server_exception_count": 4.0,
                "sli_degraded": 1.0,
            },
        },
        dependency_edges=[
            ("booking-gateway", "availability-service"),
            ("booking-gateway", "reservation-service"),
        ],
    )
    assert d_db01.abstained is False
    assert d_db01.hypotheses[0].entity_id == "reservation-service"
    assert d_db01.hypotheses[0].catalogue_id == "DB-01"

    d_novel = diagnose_generalized_incident(
        incident_id="inc-novel-signal",
        signals_by_entity={
            "booking-gateway": {"mystery_unknown_metric": 1.0, "sli_degraded": 1.0},
        },
    )
    assert d_novel.abstained is True
    assert d_novel.hypotheses[0].catalogue_id == "UNK-01"

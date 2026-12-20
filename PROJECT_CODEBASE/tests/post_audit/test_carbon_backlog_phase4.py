"""Regression and independent verification tests for Carbon backlog Phase 4 (ML-01..ML-05)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import json
from pathlib import Path
import shutil
import sys

import numpy as np
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PLATFORM_DIR = REPO_ROOT / "platform"
CARBON_DIR = REPO_ROOT / "tests" / "carbon_deep_review"
for p in (str(REPO_ROOT), str(PLATFORM_DIR), str(CARBON_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from context.generalized_observer import build_evidence_snapshot_v2
from experiments.datasets.generalized_episodes import TARGET_CLASSES, build_grouped_cohort
from ranking.generalized_engine import diagnose_generalized_incident, extract_generalized_feature_vector
from ranking.generalized_ml import load_generalized_artifact
from worker.main import IntelligenceWorker

ARTIFACT_DIR = PLATFORM_DIR / "ranking" / "artifacts" / "generalized_v2"
RESULTS_JSON = REPO_ROOT / "experiments" / "results" / "w7_benchmark_results.json"


@pytest.mark.req("ML-01, BR-005, OBS-03")
def test_ml01_three_clock_cutoff_stale_gate_and_order_independent_conflicts() -> None:
    t = datetime(2026, 12, 14, tzinfo=timezone.utc)
    worker = IntelligenceWorker(generalized_artifact_dir=ARTIFACT_DIR)

    # 1. future_ingest rejected when ingested_time_utc > analysis_cutoff_utc even if event_time_utc == t
    snap_ing = build_evidence_snapshot_v2(
        snapshot_id="s-ing",
        incident_id="i-ing",
        application_id="app",
        cluster_id="c",
        window_start_utc=t - timedelta(seconds=30),
        window_end_utc=t,
        analysis_cutoff_utc=t,
        source_health={"metrics": "AVAILABLE"},
        raw_items=[
            {
                "entity_uid": "archive",
                "source": "prom",
                "evidence_id": "ev-future-ing",
                "signal_type": "metric",
                "measure": "inode_exhausted",
                "value": 1,
                "event_time_utc": t - timedelta(seconds=5),
                "observed_time_utc": t - timedelta(seconds=5),
                "ingested_time_utc": t + timedelta(seconds=10),
            }
        ],
    )
    assert snap_ing.evidence_items == []
    d_ing = worker.diagnose_generalized(incident_id="i-ing", snapshot=snap_ing)
    assert d_ing.abstained is True and d_ing.hypotheses[0].catalogue_id == "UNK-01"

    # 2. before_window rejected when event_time_utc < window_start_utc
    snap_before = build_evidence_snapshot_v2(
        snapshot_id="s-bef",
        incident_id="i-bef",
        application_id="app",
        cluster_id="c",
        window_start_utc=t - timedelta(seconds=30),
        window_end_utc=t,
        analysis_cutoff_utc=t,
        source_health={"metrics": "AVAILABLE"},
        raw_items=[
            {
                "entity_uid": "archive",
                "source": "prom",
                "evidence_id": "ev-before",
                "signal_type": "metric",
                "measure": "inode_exhausted",
                "value": 1,
                "event_time_utc": t - timedelta(seconds=45),
                "observed_time_utc": t - timedelta(seconds=45),
                "ingested_time_utc": t - timedelta(seconds=40),
            }
        ],
    )
    assert snap_before.evidence_items == []
    d_bef = worker.diagnose_generalized(incident_id="i-bef", snapshot=snap_before)
    assert d_bef.abstained is True and d_bef.hypotheses[0].catalogue_id == "UNK-01"

    # 3. STALE items inside window are marked STALE and skipped during diagnosis
    snap_stale = build_evidence_snapshot_v2(
        snapshot_id="s-stale",
        incident_id="i-stale",
        application_id="app",
        cluster_id="c",
        window_start_utc=t - timedelta(seconds=300),
        window_end_utc=t,
        analysis_cutoff_utc=t,
        source_health={"metrics": "AVAILABLE"},
        raw_items=[
            {
                "entity_uid": "archive",
                "source": "prom",
                "evidence_id": "ev-stale",
                "signal_type": "metric",
                "measure": "inode_exhausted",
                "value": 1,
                "event_time_utc": t - timedelta(seconds=120),
                "observed_time_utc": t - timedelta(seconds=120),
                "ingested_time_utc": t - timedelta(seconds=118),
            }
        ],
    )
    assert [it.availability for it in snap_stale.evidence_items] == ["STALE"]
    d_stale = worker.diagnose_generalized(incident_id="i-stale", snapshot=snap_stale)
    assert d_stale.abstained is True and d_stale.hypotheses[0].catalogue_id == "UNK-01"

    # 4. Contradictory observations are order-independent (conflict_a == conflict_b, no last-write-wins)
    def _run_conflict(order: list[int]):
        snap_c = build_evidence_snapshot_v2(
            snapshot_id="s-conf",
            incident_id="i-conf",
            application_id="app",
            cluster_id="c",
            window_start_utc=t - timedelta(seconds=30),
            window_end_utc=t,
            analysis_cutoff_utc=t,
            source_health={"metrics": "AVAILABLE"},
            raw_items=[
                {
                    "entity_uid": "archive",
                    "source": f"source-{v}",
                    "evidence_id": f"ev-{v}",
                    "signal_type": "metric",
                    "measure": "inode_exhausted",
                    "value": v,
                    "event_time_utc": t,
                    "observed_time_utc": t,
                    "ingested_time_utc": t,
                }
                for v in order
            ],
        )
        diag = worker.diagnose_generalized(incident_id="i-conf", snapshot=snap_c)
        return len(snap_c.evidence_conflicts), diag.status, diag.hypotheses[0].catalogue_id

    res_a = _run_conflict([0, 1])
    res_b = _run_conflict([1, 0])
    assert res_a == res_b == (1, "ABSTAINED", "UNK-01")


@pytest.mark.req("ML-02, FR-012")
def test_ml02_no_trf01_in_causal_ranking_and_resolvable_evidence_ids() -> None:
    from ml_cohort import cohort

    data = list(cohort())
    digest = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    assert digest == "9fe947a83b47f9fdd363848f826017bc83c24ee96a674c2ec4ffa42b8ed06739"

    worker = IntelligenceWorker(generalized_artifact_dir=ARTIFACT_DIR)
    for idx, (_case, signals, truth) in enumerate(data):
        if len(truth) == 1 and "unknown" not in truth.values():
            diag = worker.diagnose_generalized(incident_id=f"c-{idx}", signals_by_entity=signals)
            if not diag.abstained:
                assert all(h.catalogue_id != "TRF-01" for h in diag.hypotheses), diag.hypotheses
                assert all("ml_multimodal_vector" not in h.supporting_evidence_ids for h in diag.hypotheses)

    # Snapshot-backed ML inference resolves supporting_evidence_ids directly to snapshot.evidence_items
    t = datetime(2026, 12, 14, tzinfo=timezone.utc)
    snap = build_evidence_snapshot_v2(
        snapshot_id="s-ev-link",
        incident_id="i-ev-link",
        application_id="app",
        cluster_id="c",
        window_start_utc=t - timedelta(seconds=30),
        window_end_utc=t,
        analysis_cutoff_utc=t,
        source_health={"metrics": "AVAILABLE"},
        raw_items=[
            {
                "entity_uid": "svc-x",
                "source": "prom",
                "evidence_id": "ev-real-101",
                "signal_type": "metric",
                "measure": "sli_degraded",
                "value": 1.0,
                "event_time_utc": t - timedelta(seconds=2),
                "observed_time_utc": t - timedelta(seconds=2),
                "ingested_time_utc": t - timedelta(seconds=1),
            },
            {
                "entity_uid": "svc-x",
                "source": "prom",
                "evidence_id": "ev-real-102",
                "signal_type": "metric",
                "measure": "db_lock_waiters",
                "value": 6.0,
                "event_time_utc": t - timedelta(seconds=2),
                "observed_time_utc": t - timedelta(seconds=2),
                "ingested_time_utc": t - timedelta(seconds=1),
            },
        ],
    )
    valid_eids = {it.evidence_id for it in snap.evidence_items}
    d = worker.diagnose_generalized(incident_id="i-ev-link", snapshot=snap)
    assert not d.abstained
    assert d.hypotheses[0].supporting_evidence_ids
    assert set(d.hypotheses[0].supporting_evidence_ids) <= valid_eids


@pytest.mark.req("ML-03, ML-04, ML-05, SR-08")
def test_ml03_ml04_ml05_no_sli_shortcut_disjoint_calibration_and_manifest_rejection(tmp_path: Path) -> None:
    splits = build_grouped_cohort(seed=42)
    sli_idx = list(splits["train"].X_tab[0] * 0 + 1)  # verify shape
    assert len(sli_idx) == len(extract_generalized_feature_vector({}))
    from ranking.generalized_engine import GENERALIZED_FEATURES_V2

    idx_sli = GENERALIZED_FEATURES_V2.index("sli_degraded")
    for name, s in splits.items():
        agree = float(np.mean((s.X_tab[:, idx_sli] > 0.5) == (s.y_cls != 0)))
        assert agree < 0.96, f"{name} still has near-1-bit sli_degraded shortcut ({agree})"

    # ML-04: benchmark results confirm val_cal_fit & val_cal_select partition without blind_test peeking
    rep = json.loads(RESULTS_JSON.read_text(encoding="utf-8"))
    val_sel = rep["calibration_val_select"]
    assert val_sel["val_cal_fit_episodes"] >= 40
    assert val_sel["val_cal_select_episodes"] >= 40
    assert val_sel["val_cal_fit_episodes"] + val_sel["val_cal_select_episodes"] == rep["dataset"]["splits_episodes"]["val_calibration"]

    # ML-05: reversing manifest classes, primary_name mismatch, or temporal_cnn tamper MUST raise ValueError
    copy_dir = tmp_path / "manifest_bad"
    shutil.copytree(ARTIFACT_DIR, copy_dir)
    meta = json.loads((copy_dir / "metadata.json").read_text(encoding="utf-8"))
    meta_cls = dict(meta)
    meta_cls["classes"] = list(reversed(meta["classes"]))
    (copy_dir / "metadata.json").write_text(json.dumps(meta_cls), encoding="utf-8")
    with pytest.raises(ValueError, match="classes"):
        load_generalized_artifact(copy_dir)

    meta_prim = dict(meta)
    meta_prim["primary_name"] = "InvalidModelName"
    (copy_dir / "metadata.json").write_text(json.dumps(meta_prim), encoding="utf-8")
    with pytest.raises(ValueError, match="primary_name"):
        load_generalized_artifact(copy_dir)

    (copy_dir / "metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    with (copy_dir / "temporal_cnn.pt").open("ab") as handle:
        handle.write(b"\x00")
    with pytest.raises(ValueError, match="temporal_cnn"):
        load_generalized_artifact(copy_dir)

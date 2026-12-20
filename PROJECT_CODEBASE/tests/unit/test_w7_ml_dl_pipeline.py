from __future__ import annotations

import json
import shutil
from pathlib import Path

import numpy as np
import pytest
import torch

from ranking.generalized_engine import GENERALIZED_FEATURES_V2, extract_generalized_feature_vector
from ranking.generalized_ml import TemporalCNN1D, compute_ece_brier, load_generalized_artifact
from worker.main import IntelligenceWorker

REPO_ROOT = Path(__file__).resolve().parents[2]
ARTIFACT_DIR = REPO_ROOT / "platform" / "ranking" / "artifacts" / "generalized_v2"
BENCHMARK_JSON = REPO_ROOT / "experiments" / "results" / "w7_benchmark_results.json"


@pytest.mark.req("W7, FR-19, SR-08")
def test_w7_artifact_exists_verified_and_tamper_rejected(tmp_path: Path) -> None:
    assert (ARTIFACT_DIR / "model.joblib").exists()
    assert (ARTIFACT_DIR / "metadata.json").exists()
    assert (ARTIFACT_DIR / "temporal_cnn.pt").exists()
    assert (ARTIFACT_DIR / "MODEL_CARD.md").exists()
    assert BENCHMARK_JSON.exists()

    results = json.loads(BENCHMARK_JSON.read_text(encoding="utf-8"))
    assert results["dataset"]["shortcut_audit"]["passed"] is True
    assert results["dataset"]["shortcut_audit"]["shortcut_accuracy"] <= 0.50
    assert results["dataset"]["external_rcaeval_status"] == "RCAEVAL_OFFLINE_NOT_PRESENT"

    # Trained ML & DL models strictly outperform simple baselines on identical blind split
    worst_f1 = results["models_blind_test"]["WorstSymptomBaseline"]["macro_f1"]
    lr_f1 = results["models_blind_test"]["L2LogisticRegression"]["macro_f1"]
    gbdt_f1 = results["models_blind_test"]["HistGradientBoosting"]["macro_f1"]
    cnn_f1 = results["models_blind_test"]["TemporalCNN1D"]["macro_f1"]
    assert lr_f1 > worst_f1 + 0.30
    assert gbdt_f1 > worst_f1 + 0.30
    assert cnn_f1 > worst_f1 + 0.30

    # Multimodal beats metrics-only ablation
    assert results["multimodal_ablation_blind_test"]["gbdt_full_multimodal"]["macro_f1"] > (
        results["multimodal_ablation_blind_test"]["gbdt_metrics_only"]["macro_f1"] + 0.20
    )

    # Verify TemporalCNN1D weights load cleanly
    state = torch.load(ARTIFACT_DIR / "temporal_cnn.pt", map_location="cpu", weights_only=True)
    cnn = TemporalCNN1D(in_channels=len(GENERALIZED_FEATURES_V2), num_classes=len(json.loads((ARTIFACT_DIR / "metadata.json").read_text())["classes"]))
    cnn.load_state_dict(state)

    # Verify SHA-256 tamper rejection (SEC-03)
    tampered_dir = tmp_path / "tampered_artifact"
    shutil.copytree(ARTIFACT_DIR, tampered_dir)
    meta = json.loads((tampered_dir / "metadata.json").read_text(encoding="utf-8"))
    meta["model_sha256"] = "0" * 64
    (tampered_dir / "metadata.json").write_text(json.dumps(meta), encoding="utf-8")
    with pytest.raises(ValueError, match="SEC-03 artifact integrity mismatch"):
        load_generalized_artifact(tampered_dir)


@pytest.mark.req("W7, AC-16")
def test_w7_worker_serving_parity_and_honest_calibration() -> None:
    bundle = load_generalized_artifact(ARTIFACT_DIR)
    worker = IntelligenceWorker(generalized_artifact_dir=ARTIFACT_DIR)
    assert worker.generalized_model is not None

    signals = {
        "svc-a": {
            "pool_acquire_wait_z": 1.8,
            "db_conn_headroom_ratio": 0.65,
            "child_wait_ratio": 0.55,
            "sli_degraded": 1.0,
        }
    }
    vec = extract_generalized_feature_vector(signals["svc-a"])
    offline_pred = bundle.predict_origin_top(vec)
    diag = worker.diagnose_generalized(incident_id="inc-w7-parity", signals_by_entity=signals)

    assert diag.abstained is False
    assert diag.capability_level == "L3"
    assert diag.model_version_id == bundle.version_id
    worker_ml = diag.provenance["ml_entity_scores"]["svc-a"]
    for cls_name, off_score in offline_pred["class_scores"].items():
        assert abs(off_score - worker_ml["class_scores"][cls_name]) < 1e-4

    # Calibration metric helper sanity check
    ece, brier = compute_ece_brier(np.array([0.9, 0.1]), np.array([1, 0]))
    assert 0.0 <= ece <= 0.15
    assert 0.0 <= brier <= 0.05

    # Missing telemetry / abstention still wins even with ML loaded
    diag_missing = worker.diagnose_generalized(
        incident_id="inc-w7-abstain",
        signals_by_entity={"svc-a": {"child_wait_ratio": 0.9, "missing_downstream_telemetry": 1.0, "sli_degraded": 1.0}},
    )
    assert diag_missing.abstained is True
    assert diag_missing.hypotheses[0].catalogue_id == "UNK-01"

from __future__ import annotations

import copy
import json
import zipfile
from pathlib import Path

import numpy as np
import pytest

from ranking.generalized_engine import (
    GENERALIZED_FEATURES_V2,
    diagnose_generalized_incident,
    extract_generalized_feature_vector,
)
from ranking.generalized_ml import load_generalized_artifact
from scripts.validation.import_offline_training_archive import _is_safe_member_path, import_archive
from worker.detection.generalized_detector import evaluate_generalized_sli_window
from worker.main import IntelligenceWorker

REPO_ROOT = Path(__file__).resolve().parents[2]
ARTIFACT_DIR = REPO_ROOT / "platform" / "ranking" / "artifacts" / "generalized_v2"
IMPORT_DIR = REPO_ROOT / "artifacts" / "external_imports" / "aiops_offline_training_results_v1"


def test_external_archive_manifest_quarantined_and_zip_slip_rejected(tmp_path: Path) -> None:
    manifest_path = IMPORT_DIR / "IMPORT_MANIFEST.json"
    assessment_path = IMPORT_DIR / "QUARANTINE_ASSESSMENT.md"
    assert manifest_path.exists()
    assert assessment_path.exists()

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["source_zip_sha256"] == "6eb5583ef2e608cca20b025db09e4c3b4b3d1c90852fb30d398375f1a7153262"
    assert manifest["member_count"] == 32
    compat = manifest["compatibility_and_security"]
    assert compat["untrusted_pickle_deserialization_blocked"] is True
    assert compat["verdict"] == "QUARANTINED_INCOMPATIBLE_AND_UNTRUSTED"
    assert compat["archive_detection_feature_count"] == 40
    assert compat["platform_generalized_v2_feature_count"] == len(GENERALIZED_FEATURES_V2)

    # Path traversal guards reject zip-slip and absolute/drive paths
    assert _is_safe_member_path("../evil.py") is False
    assert _is_safe_member_path("/etc/passwd") is False
    assert _is_safe_member_path("C:\\evil.joblib") is False
    assert _is_safe_member_path("sub/ok.json") is True

    bad_zip = tmp_path / "bad.zip"
    with zipfile.ZipFile(bad_zip, "w") as zf:
        zf.writestr("../escape.txt", "boom")
    with pytest.raises(ValueError, match="Unsafe zip member path"):
        import_archive(bad_zip, tmp_path / "out")


def test_hgb_shadow_preserves_lr_if_mad_decisions_and_supports_off_switch(monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = load_generalized_artifact(ARTIFACT_DIR)
    assert bundle.primary_name == "L2LogisticRegression"

    signals = {
        "reservation-service": {
            "sli_degraded": 1.0,
            "pool_acquire_wait_z": 2.4,
            "db_conn_headroom_ratio": 0.85,
            "child_wait_ratio": 0.65,
            "cpu_util": 0.42,
        },
        "order-processor": {
            "sli_degraded": 0.0,
            "demand_ratio": 1.6,
            "cpu_headroom": 0.6,
        },
    }

    worker_on = IntelligenceWorker(generalized_artifact_dir=ARTIFACT_DIR, hgb_shadow_enabled=True)
    worker_off = IntelligenceWorker(generalized_artifact_dir=ARTIFACT_DIR, hgb_shadow_enabled=False)

    diag_on = worker_on.diagnose_generalized(incident_id="inc-shadow-on", signals_by_entity=signals)
    diag_off = worker_off.diagnose_generalized(incident_id="inc-shadow-off", signals_by_entity=signals)

    # Primary decisions, hypotheses, model_version_id, LR and IsoForest scores are 100% preserved
    assert diag_on.model_version_id == diag_off.model_version_id == bundle.version_id
    assert diag_on.abstained == diag_off.abstained is False
    assert diag_on.status == diag_off.status == "COMPLETED"
    assert [(h.entity_id, h.catalogue_id, h.submechanism, h.ranking_score) for h in diag_on.hypotheses] == [
        (h.entity_id, h.catalogue_id, h.submechanism, h.ranking_score) for h in diag_off.hypotheses
    ]
    for ent in signals:
        on_ml = diag_on.provenance["ml_entity_scores"][ent]
        off_ml = diag_off.provenance["ml_entity_scores"][ent]
        assert on_ml["predicted_class"] == off_ml["predicted_class"]
        assert on_ml["ranking_score"] == off_ml["ranking_score"]
        assert on_ml["isolation_forest_anomaly"] == off_ml["isolation_forest_anomaly"]
        assert on_ml["class_scores"] == off_ml["class_scores"]

    shadow_on = diag_on.provenance["shadow_candidates"]["hist_gradient_boosting"]
    assert shadow_on["enabled"] is True
    assert shadow_on["status"] == "AVAILABLE"
    assert shadow_on["entities_scored"] == 2
    assert 0.0 <= shadow_on["max_latency_ms"] < 2500.0
    assert shadow_on["per_entity"]["reservation-service"]["preprocessing"] == "unscaled_raw_with_native_nan"

    # Second (warm) call verifies steady-state CPU latency without loky cold-init
    diag_warm = worker_on.diagnose_generalized(incident_id="inc-shadow-warm", signals_by_entity=signals)
    shadow_warm = diag_warm.provenance["shadow_candidates"]["hist_gradient_boosting"]
    assert 0.0 <= shadow_warm["max_latency_ms"] < 500.0

    shadow_off = diag_off.provenance["shadow_candidates"]["hist_gradient_boosting"]
    assert shadow_off["enabled"] is False
    assert shadow_off["status"] == "DISABLED"

    # Env var rollback switch works identically without code changes
    monkeypatch.setenv("AIOPS_HGB_SHADOW_ENABLED", "false")
    worker_env_off = IntelligenceWorker(generalized_artifact_dir=ARTIFACT_DIR)
    diag_env_off = worker_env_off.diagnose_generalized(incident_id="inc-env-off", signals_by_entity=signals)
    assert diag_env_off.provenance["shadow_candidates"]["hist_gradient_boosting"]["status"] == "DISABLED"

    # Median/MAD / SLI healthy demand control remains unchanged
    mad_dec = evaluate_generalized_sli_window(
        sli_degraded=False,
        consecutive_breach_windows=0,
        offered_rps=32.0,
        baseline_rps=20.0,
        cpu_util=0.75,
        saturation_headroom=0.25,
        telemetry_available=True,
        active_incident_open=False,
    )
    assert mad_dec.decision == "HEALTHY_LOAD_CONTROL"
    assert mad_dec.catalogue_hint == "TRF-01"


def test_hgb_shadow_missingness_compatibility_and_failure_isolation() -> None:
    bundle = load_generalized_artifact(ARTIFACT_DIR)

    # 1. Missingness: NaN and +/-inf preserved as NaN for HGB while LR/IsoForest remain finite and safe
    partial_signals = {"sli_degraded": 1.0, "dns_lookup_error": 1.0}
    vec_with_nan = extract_generalized_feature_vector(partial_signals, preserve_missing_as_nan=True)
    vec_with_nan[1] = float("inf")
    out = bundle.predict_origin_top(vec_with_nan, hgb_shadow_enabled=True)
    assert np.isfinite(out["ranking_score"])
    assert np.isfinite(out["isolation_forest_anomaly"])
    shadow = out["shadow_gbdt"]
    assert shadow["status"] == "AVAILABLE"
    assert shadow["missing_feature_count"] == len(GENERALIZED_FEATURES_V2) - 2
    assert 0.0 <= shadow["ranking_score"] <= 1.0

    # 2. Compatibility quarantine: mismatched feature order/schema quarantines shadow without affecting primary
    bad_schema_bundle = copy.copy(bundle)
    bad_schema_bundle.feature_names = tuple(reversed(bundle.feature_names))
    out_q = bad_schema_bundle.predict_origin_top(
        extract_generalized_feature_vector(partial_signals),
        hgb_shadow_enabled=True,
    )
    assert out_q["predicted_class"] == bundle.predict_origin_top(extract_generalized_feature_vector(partial_signals), hgb_shadow_enabled=False)["predicted_class"]
    assert out_q["shadow_gbdt"]["status"] == "QUARANTINED"
    assert out_q["shadow_gbdt"]["reason"] == "feature_schema_order_mismatch"

    # 3. Failure isolation: broken estimator exception never breaks diagnosis
    class _BrokenHGB:
        n_features_in_ = len(GENERALIZED_FEATURES_V2)
        classes_ = np.arange(len(bundle.classes))

        def predict_proba(self, x: np.ndarray) -> np.ndarray:
            raise RuntimeError("simulated hgb runtime failure")

    broken_bundle = copy.copy(bundle)
    broken_bundle.gbdt = _BrokenHGB()  # type: ignore[assignment]
    db_signals = {
        "svc-a": {
            "sli_degraded": 1.0,
            "pool_acquire_wait_z": 2.4,
            "db_conn_headroom_ratio": 0.85,
            "child_wait_ratio": 0.65,
        }
    }
    diag_baseline = diagnose_generalized_incident(
        incident_id="inc-hgb-baseline",
        signals_by_entity=db_signals,
        ml_bundle=bundle,
        hgb_shadow_enabled=False,
    )
    diag_isolated = diagnose_generalized_incident(
        incident_id="inc-hgb-fail",
        signals_by_entity=db_signals,
        ml_bundle=broken_bundle,
        hgb_shadow_enabled=True,
    )
    assert diag_isolated.abstained is False
    assert diag_isolated.hypotheses[0].catalogue_id == diag_baseline.hypotheses[0].catalogue_id == "DB-01"
    assert diag_isolated.hypotheses[0].ranking_score == diag_baseline.hypotheses[0].ranking_score
    assert diag_isolated.provenance["shadow_candidates"]["hist_gradient_boosting"]["status"] == "FAILED_ISOLATED"
    assert "RuntimeError" in diag_isolated.provenance["shadow_candidates"]["hist_gradient_boosting"]["per_entity"]["svc-a"]["error"]

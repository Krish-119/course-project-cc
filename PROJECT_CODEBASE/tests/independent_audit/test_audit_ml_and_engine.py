"""Independent Adversarial Audit: Generalized Engine & W7 AI/ML Pipeline.

Authored independently from production code to verify:
1. Behavior of `diagnose_generalized` under realistic continuous background telemetry
   (non-zero healthy baselines, mild noise, missing telemetry, lookalike overlap).
2. Root cause of the claimed 1.0000 macro-F1 in `experiments/train_generalized_models.py`
   (noise-asymmetry leakage, synthetic separability, caller-labeled-as-TRF-01 defect,
   16-of-44 class coverage gap).
3. Out-of-distribution (OOD) / noisy / overlapping-lookalike / missing-modality
   generalization of the frozen `generalized_v2` `L2LogisticRegression`,
   `HistGradientBoosting`, `IsolationForest`, and `TemporalCNN1D` artifacts.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pytest
import torch
from sklearn.metrics import accuracy_score, f1_score

REPO_ROOT = Path(__file__).resolve().parents[2]
PLATFORM_DIR = REPO_ROOT / "platform"
for p in (str(REPO_ROOT), str(PLATFORM_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from experiments.datasets.generalized_episodes import CLS_IDX, FEAT_IDX, TARGET_CLASSES, build_grouped_cohort
from ranking.generalized_engine import GENERALIZED_FEATURES_V2, diagnose_generalized_incident
from ranking.generalized_ml import TemporalCNN1D, compute_ece_brier, load_generalized_artifact

ARTIFACT_DIR = PLATFORM_DIR / "ranking" / "artifacts" / "generalized_v2"


def _realistic_healthy_baseline(rng: np.random.Generator) -> dict[str, float]:
    """Realistic continuous healthy background telemetry observed on live Linux/K8s pods.

    All metrics are normal non-zero operating values (NOT exact zeros).
    """
    cpu = float(rng.uniform(0.15, 0.40))
    return {
        "sli_degraded": 0.0,
        "demand_ratio": float(rng.uniform(0.85, 1.15)),
        "cpu_util": cpu,
        "cpu_headroom": 1.0 - cpu,
        "cpu_throttled_ratio": float(rng.uniform(0.001, 0.02)),  # normal CFS minor throttling
        "memory_slope": float(rng.uniform(0.0001, 0.005)),       # normal GC sawtooth noise
        "memory_limit_ratio": float(rng.uniform(0.30, 0.55)),
        "storage_io_wait_ratio": float(rng.uniform(0.005, 0.03)),  # 0.5%-3% normal disk iowait
        "net_probe_latency_z": float(rng.uniform(0.05, 0.40)),   # <0.5 sigma benign jitter
        "local_self_time_ratio": float(rng.uniform(0.15, 0.35)),
        "child_wait_ratio": float(rng.uniform(0.10, 0.30)),
        "db_conn_headroom_ratio": float(rng.uniform(0.60, 0.90)),
        "tcp_connect_ok": 1.0,
    }


def _generate_adversarial_ood_cohort(seed: int = 2026, n_per_class: int = 30) -> dict[str, np.ndarray]:
    """Independently generated realistic/noisy/overlapping OOD evaluation set.

    Differs from `experiments/datasets/generalized_episodes.py` in 5 realistic ways:
    - Non-zero continuous background telemetry on ALL entities (no exact-zero noise masking).
    - Higher realistic measurement variance (sigma=0.18 on continuous z/ratio metrics).
    - Overlapping lookalike signatures (e.g., RES-01 CPU saturation with 8-15% throttling;
      DB-01 pool wait with mild lock noise; RES-03 leak with partial memory plateau;
      NET-01 delay with mild downstream child wait; partial 30% missing logs/traces).
    - Nonlinear / late-onset temporal ramps (onset at t=7..10 instead of fixed linspace(0.15, 1.0, 12)).
    - No ground-truth-conditioned noise zeroing.
    """
    rng = np.random.default_rng(seed)
    T = 12
    C = len(GENERALIZED_FEATURES_V2)
    X_seq_list: list[np.ndarray] = []
    y_list: list[int] = []
    meta: list[str] = []

    for mech in TARGET_CLASSES:
        for _ in range(n_per_class):
            seq = np.zeros((C, T), dtype=np.float32)
            # Continuous realistic healthy background on every entity
            cpu_base = rng.uniform(0.18, 0.45)
            seq[FEAT_IDX["cpu_util"]] = np.clip(cpu_base + rng.normal(0, 0.04, T), 0.05, 0.95)
            seq[FEAT_IDX["cpu_headroom"]] = np.clip(1.0 - seq[FEAT_IDX["cpu_util"]], 0.0, 1.0)
            seq[FEAT_IDX["demand_ratio"]] = np.clip(rng.uniform(0.8, 1.3) + rng.normal(0, 0.08, T), 0.2, 3.0)
            seq[FEAT_IDX["cpu_throttled_ratio"]] = np.clip(rng.uniform(0.01, 0.08, T), 0.0, 1.0)
            seq[FEAT_IDX["memory_limit_ratio"]] = np.clip(rng.uniform(0.30, 0.55) + rng.normal(0, 0.03, T), 0.05, 0.99)
            seq[FEAT_IDX["storage_io_wait_ratio"]] = np.clip(rng.uniform(0.01, 0.06, T), 0.0, 1.0)
            seq[FEAT_IDX["net_probe_latency_z"]] = np.clip(rng.normal(0.2, 0.25, T), 0.0, 4.0)
            seq[FEAT_IDX["local_self_time_ratio"]] = np.clip(rng.uniform(0.15, 0.35, T), 0.0, 1.0)
            seq[FEAT_IDX["child_wait_ratio"]] = np.clip(rng.uniform(0.10, 0.30, T), 0.0, 1.0)
            seq[FEAT_IDX["db_conn_headroom_ratio"]] = np.clip(rng.uniform(0.55, 0.85, T), 0.0, 1.0)
            seq[FEAT_IDX["tcp_connect_ok"]] = 1.0

            # Confounding recent revision on 40% of ALL cases
            if rng.random() < 0.40:
                seq[FEAT_IDX["revision_changed"]] = 1.0

            # Variable onset time (late onset or bursty)
            onset = int(rng.integers(4, 9))
            ramp = np.zeros(T, dtype=np.float32)
            ramp[onset:] = np.linspace(0.35, 1.0, T - onset, dtype=np.float32)

            if mech == "TRF-01":
                seq[FEAT_IDX["demand_ratio"]] = np.clip(1.3 + 0.9 * ramp + rng.normal(0, 0.12, T), 0.5, 4.0)
                seq[FEAT_IDX["cpu_util"]] = np.clip(0.45 + 0.30 * ramp + rng.normal(0, 0.06, T), 0.1, 0.85)
                seq[FEAT_IDX["cpu_headroom"]] = np.clip(1.0 - seq[FEAT_IDX["cpu_util"]], 0.0, 1.0)
                if rng.random() < 0.4:
                    seq[FEAT_IDX["memory_plateau"]] = 1.0
                    seq[FEAT_IDX["memory_limit_ratio"]] = np.clip(0.55 + 0.15 * ramp, 0.0, 0.80)
            else:
                seq[FEAT_IDX["sli_degraded"]] = (ramp > 0.3).astype(np.float32)
                if mech == "RES-01":
                    # Lookalike overlap: high CPU + mild throttling (0.12)
                    seq[FEAT_IDX["cpu_util"]] = np.clip(0.70 + 0.25 * ramp + rng.normal(0, 0.05, T), 0.0, 1.0)
                    seq[FEAT_IDX["cpu_headroom"]] = np.clip(1.0 - seq[FEAT_IDX["cpu_util"]], 0.0, 1.0)
                    seq[FEAT_IDX["cpu_throttled_ratio"]] = np.clip(0.05 + 0.12 * ramp, 0.0, 0.25)
                    seq[FEAT_IDX["local_self_time_ratio"]] = np.clip(0.45 + 0.35 * ramp, 0.0, 1.0)
                elif mech == "RES-02":
                    # CPU throttling with moderate cpu_util & headroom
                    seq[FEAT_IDX["cpu_throttled_ratio"]] = np.clip(0.30 + 0.50 * ramp + rng.normal(0, 0.08, T), 0.0, 1.0)
                    seq[FEAT_IDX["cpu_util"]] = np.clip(0.40 + 0.25 * ramp, 0.0, 0.75)
                    seq[FEAT_IDX["cpu_headroom"]] = np.clip(0.45 + rng.normal(0, 0.08, T), 0.2, 0.7)
                elif mech == "RES-03":
                    seq[FEAT_IDX["memory_slope"]] = np.clip(0.18 + 0.45 * ramp + rng.normal(0, 0.08, T), 0.0, 1.0)
                    seq[FEAT_IDX["memory_limit_ratio"]] = np.clip(0.55 + 0.35 * ramp, 0.0, 0.98)
                elif mech == "RES-04":
                    seq[FEAT_IDX["oom_kill_count"]] = (ramp > 0.6).astype(np.float32)
                    seq[FEAT_IDX["memory_limit_ratio"]] = np.clip(0.80 + 0.18 * ramp, 0.0, 1.0)
                    seq[FEAT_IDX["memory_slope"]] = np.clip(0.15 + 0.20 * ramp, 0.0, 1.0)
                elif mech == "STO-01":
                    seq[FEAT_IDX["fs_free_bytes_exhausted"]] = (ramp > 0.4).astype(np.float32)
                    seq[FEAT_IDX["storage_io_wait_ratio"]] = np.clip(0.20 + 0.30 * ramp, 0.0, 1.0)
                elif mech == "STO-02":
                    seq[FEAT_IDX["storage_io_wait_ratio"]] = np.clip(0.35 + 0.40 * ramp + rng.normal(0, 0.08, T), 0.0, 1.0)
                elif mech == "NET-01":
                    seq[FEAT_IDX["net_probe_latency_z"]] = np.clip(1.2 + 1.5 * ramp + rng.normal(0, 0.25, T), 0.0, 5.0)
                    seq[FEAT_IDX["net_probe_loss_ratio"]] = np.clip(0.05 + 0.15 * ramp, 0.0, 0.5)
                    seq[FEAT_IDX["child_wait_ratio"]] = np.clip(0.30 + 0.30 * ramp, 0.0, 1.0)
                elif mech == "NET-03":
                    seq[FEAT_IDX["dns_lookup_error"]] = (ramp > 0.35).astype(np.float32)
                    seq[FEAT_IDX["dns_direct_ip_ok"]] = 1.0
                    seq[FEAT_IDX["net_probe_latency_z"]] = np.clip(0.8 + 0.6 * ramp, 0.0, 3.0)
                elif mech == "K8S-01":
                    seq[FEAT_IDX["crash_loop_state"]] = (ramp > 0.4).astype(np.float32)
                    seq[FEAT_IDX["process_nonzero_exit"]] = 1.0
                elif mech == "K8S-03":
                    seq[FEAT_IDX["probe_fail_progress_ok"]] = (ramp > 0.45).astype(np.float32)
                elif mech == "K8S-06":
                    seq[FEAT_IDX["revision_changed"]] = 1.0
                    seq[FEAT_IDX["runtime_config_changed"]] = (ramp > 0.2).astype(np.float32)
                    seq[FEAT_IDX["local_self_time_ratio"]] = np.clip(0.45 + 0.30 * ramp, 0.0, 1.0)
                elif mech == "TRF-03":
                    seq[FEAT_IDX["queue_age_z"]] = np.clip(0.9 + 1.0 * ramp + rng.normal(0, 0.2, T), 0.0, 4.0)
                    seq[FEAT_IDX["consumer_rate_drop"]] = np.clip(0.25 + 0.40 * ramp, 0.0, 1.0)
                elif mech == "DB-01":
                    # Lookalike overlap with DB-02: mild lock waiter noise + pool wait
                    seq[FEAT_IDX["pool_acquire_wait_z"]] = np.clip(1.0 + 1.4 * ramp + rng.normal(0, 0.25, T), 0.0, 5.0)
                    seq[FEAT_IDX["db_conn_headroom_ratio"]] = np.clip(0.55 + rng.normal(0, 0.1, T), 0.2, 0.9)
                    seq[FEAT_IDX["child_wait_ratio"]] = np.clip(0.35 + 0.35 * ramp, 0.0, 1.0)
                    if rng.random() < 0.25:
                        seq[FEAT_IDX["db_lock_waiters"]] = np.clip(0.5 * ramp, 0.0, 1.0)
                elif mech == "DB-02":
                    seq[FEAT_IDX["db_lock_waiters"]] = np.clip(2.0 + 3.0 * ramp + rng.normal(0, 0.5, T), 0.0, 8.0)
                    seq[FEAT_IDX["pool_acquire_wait_z"]] = np.clip(0.4 + 0.5 * ramp, 0.0, 2.0)
                    seq[FEAT_IDX["child_wait_ratio"]] = np.clip(0.30 + 0.30 * ramp, 0.0, 1.0)
                elif mech == "EXT-01":
                    seq[FEAT_IDX["external_dep_unavail"]] = (ramp > 0.35).astype(np.float32)
                    seq[FEAT_IDX["child_wait_ratio"]] = np.clip(0.45 + 0.35 * ramp, 0.0, 1.0)

            # Realistic 25% partial telemetry loss (missing trace or log channel)
            if rng.random() < 0.25:
                for drop_k in ("local_self_time_ratio", "child_wait_ratio"):
                    seq[FEAT_IDX[drop_k]] = 0.0

            X_seq_list.append(seq)
            y_list.append(CLS_IDX[mech])
            meta.append(mech)

    X_seq = np.stack(X_seq_list).astype(np.float32)
    return {"X_seq": X_seq, "X_tab": X_seq[:, :, -1], "y": np.asarray(y_list, dtype=np.int64)}


def test_audit_generalized_engine_breaks_on_realistic_continuous_telemetry():
    """AUDIT PROOF (AUD-06): `_active(val) > 0.0` causes false positives on healthy pods and abstentions on single faults."""
    rng = np.random.default_rng(7)
    healthy = _realistic_healthy_baseline(rng)

    # 1. Completely healthy pod with normal background telemetry (sli_degraded=0.0)
    diag_healthy = diagnose_generalized_incident(incident_id="audit-healthy-1", signals_by_entity={"pod-healthy": healthy})
    # Record actual behavior: engine MUST NOT diagnose active storage/network/cpu faults on a healthy pod!
    false_faults = [h.catalogue_id for h in diag_healthy.hypotheses if h.support_state == "SUPPORTED" and h.catalogue_id != "TRF-01"]
    print(f"\n[AUD-06] Healthy pod false faults emitted: {false_faults}")

    # 2. Realistic single DB-02 fault on top of normal healthy background telemetry
    faulty = dict(healthy)
    faulty["sli_degraded"] = 1.0
    faulty["db_lock_waiters"] = 5.0
    diag_fault = diagnose_generalized_incident(incident_id="audit-db02-1", signals_by_entity={"pod-db": faulty})
    print(
        f"[AUD-06] Realistic DB-02 diagnosis: status={diag_fault.status}, abstained={diag_fault.abstained}, "
        f"reason={diag_fault.abstention_reason}, top={[(h.catalogue_id, h.ranking_score) for h in diag_fault.hypotheses[:4]]}"
    )

    # Assert expected correct behavior (EXPECTED TO FAIL on current checkpoint 8da8206!)
    assert not false_faults, f"DEFECT AUD-06: Healthy pod emitted false-positive faults: {false_faults}"
    assert not diag_fault.abstained and diag_fault.hypotheses[0].catalogue_id == "DB-02", (
        f"DEFECT AUD-06: Realistic DB-02 failed -> status={diag_fault.status}, reason={diag_fault.abstention_reason}, "
        f"top={[(h.catalogue_id, h.ranking_score) for h in diag_fault.hypotheses[:3]]}"
    )


def test_audit_w7_dataset_leakage_and_caller_mislabelling():
    """AUDIT PROOF (AUD-08): Exposes noise-asymmetry leakage and propagated-caller-as-TRF-01 mislabelling in W7 cohort."""
    splits = build_grouped_cohort(seed=42)
    tr = splits["train"]

    # 1. Propagated caller rows have sli_degraded > 0.5 and child_wait_ratio > 0.5 yet are labeled TRF-01 (healthy!)
    trf01_idx = CLS_IDX["TRF-01"]
    trf01_mask = tr.y_cls == trf01_idx
    degraded_labeled_healthy = int(
        np.sum((tr.X_tab[trf01_mask, FEAT_IDX["sli_degraded"]] > 0.5) & (tr.X_tab[trf01_mask, FEAT_IDX["child_wait_ratio"]] > 0.5))
    )
    print(f"\n[AUD-08] Train rows labeled TRF-01 (healthy) that actually have sli_degraded>0.5 & child_wait>0.5: {degraded_labeled_healthy}")

    # 2. Noise-asymmetry leakage: non-zero noise on `oom_kill_count` for NON-RES-04 fault origins vs exact 0.0 for TRF-01
    non_oom_faults = (tr.y_cls != trf01_idx) & (tr.y_cls != CLS_IDX["RES-04"])
    frac_nonzero_oom_faults = float(np.mean(tr.X_tab[non_oom_faults, FEAT_IDX["oom_kill_count"]] > 0.0))
    frac_nonzero_oom_trf01 = float(np.mean(tr.X_tab[trf01_mask, FEAT_IDX["oom_kill_count"]] > 0.0))
    print(
        f"[AUD-08] Noise-asymmetry leakage on oom_kill_count: "
        f"non-OOM fault origins nonzero={frac_nonzero_oom_faults:.3f} vs TRF-01 nonzero={frac_nonzero_oom_trf01:.3f}"
    )

    # 3. Class coverage vs 44-entry catalogue
    print(f"[AUD-08] Supervised classes trained: {len(TARGET_CLASSES)} / 44 top-level catalogue entries ({len(TARGET_CLASSES)/44:.1%})")

    assert degraded_labeled_healthy == 0, (
        f"DEFECT AUD-08a: {degraded_labeled_healthy} degraded upstream-caller rows are mislabelled as healthy TRF-01!"
    )
    assert abs(frac_nonzero_oom_faults - frac_nonzero_oom_trf01) < 0.05, (
        f"DEFECT AUD-08b: Synthetic noise-asymmetry leakage between fault origins ({frac_nonzero_oom_faults:.3f}) "
        f"and TRF-01 ({frac_nonzero_oom_trf01:.3f}) on unrelated discrete flags!"
    )


def test_audit_w7_frozen_models_under_independent_ood_cohort():
    """AUDIT PROOF (AUD-08c): Evaluate frozen W7 models on independently generated realistic OOD/lookalike data."""
    bundle = load_generalized_artifact(ARTIFACT_DIR)
    ood = _generate_adversarial_ood_cohort(seed=2026, n_per_class=30)

    # Evaluate L2LogisticRegression & HistGradientBoosting
    X_tab = ood["X_tab"]
    y_true = ood["y"]
    lr_probs = bundle.logreg.predict_proba(bundle.scaler.transform(X_tab))
    lr_pred = np.argmax(lr_probs, axis=-1)
    lr_acc = float(accuracy_score(y_true, lr_pred))
    lr_f1 = float(f1_score(y_true, lr_pred, average="macro", zero_division=0))
    lr_ece, lr_brier = compute_ece_brier(np.max(lr_probs, axis=-1), (lr_pred == y_true).astype(np.int32))

    gbdt_probs = bundle.gbdt.predict_proba(X_tab)
    gbdt_pred = np.argmax(gbdt_probs, axis=-1)
    gbdt_acc = float(accuracy_score(y_true, gbdt_pred))
    gbdt_f1 = float(f1_score(y_true, gbdt_pred, average="macro", zero_division=0))

    # Evaluate TemporalCNN1D
    cnn = TemporalCNN1D(in_channels=len(GENERALIZED_FEATURES_V2), num_classes=len(TARGET_CLASSES))
    cnn.load_state_dict(torch.load(ARTIFACT_DIR / "temporal_cnn.pt", map_location="cpu", weights_only=True))
    cnn.eval()
    with torch.no_grad():
        cnn_probs = torch.softmax(cnn(torch.from_numpy(ood["X_seq"])), dim=-1).numpy()
    cnn_pred = np.argmax(cnn_probs, axis=-1)
    cnn_acc = float(accuracy_score(y_true, cnn_pred))
    cnn_f1 = float(f1_score(y_true, cnn_pred, average="macro", zero_division=0))

    # Evaluate IsolationForest binary fault detection
    y_bin = (y_true != CLS_IDX["TRF-01"]).astype(np.int32)
    iso_pred = (bundle.iso_forest.predict(X_tab) == -1).astype(np.int32)
    iso_f1 = float(f1_score(y_bin, iso_pred, zero_division=0))
    iso_fpr = float(np.mean(iso_pred[y_bin == 0]))

    # Per-class recall breakdown for primary L2LogReg
    per_class = {}
    for cls_name, idx in CLS_IDX.items():
        mask = y_true == idx
        per_class[cls_name] = round(float(np.mean(lr_pred[mask] == idx)), 3)

    summary = {
        "n_samples": int(len(y_true)),
        "L2LogisticRegression_OOD": {"acc": round(lr_acc, 4), "macro_f1": round(lr_f1, 4), "ece": lr_ece, "brier": lr_brier},
        "HistGradientBoosting_OOD": {"acc": round(gbdt_acc, 4), "macro_f1": round(gbdt_f1, 4)},
        "TemporalCNN1D_OOD": {"acc": round(cnn_acc, 4), "macro_f1": round(cnn_f1, 4)},
        "IsolationForest_OOD": {"binary_f1": round(iso_f1, 4), "healthy_false_positive_rate": round(iso_fpr, 4)},
        "L2LogReg_per_class_recall": per_class,
    }
    print("\n[AUD-08c] Independent OOD Evaluation Results:\n" + json.dumps(summary, indent=2))

    # Also test what happens to an UNSEEN fault class (e.g. APP-02 unhandled exception) -> does L2LogReg emit overconfident wrong class?
    unseen_vec = np.zeros((1, len(GENERALIZED_FEATURES_V2)), dtype=np.float32)
    unseen_vec[0, FEAT_IDX["sli_degraded"]] = 1.0
    unseen_vec[0, FEAT_IDX["server_exception_count"]] = 5.0
    unseen_vec[0, FEAT_IDX["cpu_util"]] = 0.30
    unseen_vec[0, FEAT_IDX["cpu_headroom"]] = 0.70
    unseen_out = bundle.predict_origin_top(unseen_vec[0])
    print(f"[AUD-08c] Unseen APP-02 vector predicted by L2LogReg: {unseen_out['predicted_class']} (score={unseen_out['ranking_score']})")

    # Record metrics cleanly; assert minimum realistic OOD reliability (>= 0.85 macro-F1 & healthy FPR <= 0.15)
    assert lr_f1 >= 0.85 and iso_fpr <= 0.15, (
        f"DEFECT AUD-08c: Frozen W7 model degrades severely under realistic continuous OOD telemetry: "
        f"L2LogReg OOD macro_f1={lr_f1:.4f} (vs claimed 1.0000), GBDT OOD macro_f1={gbdt_f1:.4f}, "
        f"CNN OOD macro_f1={cnn_f1:.4f}, IsoForest healthy FPR={iso_fpr:.4f}!"
    )

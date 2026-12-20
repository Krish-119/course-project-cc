"""Phase A & Phase B Reproducible ML Evaluation, Episode-Disjoint Benchmark & Visualization Runner.

Evaluates WITHOUT retraining or promoting shadow candidates:
1. Feature schema (97-d GENERALIZED_FEATURES_V2), preprocessing parity, and SHA-256 provenance.
2. Held-out episode-disjoint evaluation on fresh SIMULATED_BENCHMARK_COHORT_V2 episodes (seed=73109)
   AND multi-service OOD evaluation (seed=90421) across:
   - Median/MAD_BARO baseline (binary SLI window via evaluate_generalized_sli_window + coarse 3-class heuristic)
   - IsolationForest (healthy-fit binary anomaly detector only)
   - L2LogisticRegression (authoritative primary 16-class ranker)
   - HistGradientBoostingClassifier (shadow 16-class candidate; never alters primary output)
   - TemporalCNN1D (offline 16-class PyTorch comparator)
   (Note: WorstSymptomBaseline is evaluated in experiments/train_generalized_models.py, not in this runner.)
3. Offline replay of saved Phase B telemetry bundles in tmp/course-data/ enforcing frozen cutoff and source health.
4. Computes Precision, Recall, F1, FPR, FNR, Top-1 RCA, Top-3 RCA, MRR, p50/p95 latency, RSS memory,
   and 16x16 confusion matrices + PNG charts under reports/final_deliverables/charts/.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import math
import os
from pathlib import Path
import sys
import time
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import psutil
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
import torch

ROOT = Path(__file__).resolve().parents[2]
PLATFORM_DIR = ROOT / "platform"
for p in (str(ROOT), str(PLATFORM_DIR), str(ROOT / "tests" / "independent_audit")):
    if p not in sys.path:
        sys.path.insert(0, p)

from experiments.datasets.generalized_episodes import CLS_IDX, FEAT_IDX, TARGET_CLASSES, build_grouped_cohort  # noqa: E402
from experiments.datasets.rcaeval_compatible import evaluate_compatible_rcaeval_native  # noqa: E402
from ranking.generalized_engine import GENERALIZED_FEATURES_V2, diagnose_generalized_incident, extract_generalized_feature_vector  # noqa: E402
from ranking.generalized_ml import TemporalCNN1D, compute_ece_brier, compute_file_sha256, load_generalized_artifact  # noqa: E402
from shared.contracts_v2 import EvidenceSnapshotV2  # noqa: E402
from worker.detection.generalized_detector import evaluate_generalized_sli_window  # noqa: E402
from worker.main import IntelligenceWorker  # noqa: E402

ARTIFACT_DIR = PLATFORM_DIR / "ranking" / "artifacts" / "generalized_v2"
DATA_DIR = ROOT / "tmp" / "course-data"
OUT_DIR = ROOT / "reports" / "final_deliverables"
CHARTS_DIR = OUT_DIR / "charts"


def _top_k_and_mrr(probs: np.ndarray, y_true: np.ndarray) -> dict[str, float]:
    n = len(y_true)
    order = np.argsort(-probs, axis=1)
    top1 = 0
    top3 = 0
    rr_sum = 0.0
    for i in range(n):
        row = order[i]
        tgt = int(y_true[i])
        pos = int(np.where(row == tgt)[0][0]) + 1
        if pos == 1:
            top1 += 1
        if pos <= 3:
            top3 += 1
        rr_sum += 1.0 / pos
    return {
        "top1_accuracy": round(top1 / max(1, n), 4),
        "top3_accuracy": round(top3 / max(1, n), 4),
        "mrr": round(rr_sum / max(1, n), 4),
    }


def _binary_metrics(y_true_fault: np.ndarray, y_pred_fault: np.ndarray) -> dict[str, float]:
    tp = int(np.sum((y_true_fault == 1) & (y_pred_fault == 1)))
    fp = int(np.sum((y_true_fault == 0) & (y_pred_fault == 1)))
    fn = int(np.sum((y_true_fault == 1) & (y_pred_fault == 0)))
    tn = int(np.sum((y_true_fault == 0) & (y_pred_fault == 0)))
    fpr = fp / max(1, fp + tn)
    fnr = fn / max(1, fn + tp)
    return {
        "precision": round(float(precision_score(y_true_fault, y_pred_fault, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true_fault, y_pred_fault, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true_fault, y_pred_fault, zero_division=0)), 4),
        "fpr": round(float(fpr), 4),
        "fnr": round(float(fnr), 4),
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
    }


def _benchmark_per_sample_latency(fn) -> tuple[float, float]:
    # Warm up once then measure 100 single-sample calls for p50/p95
    fn(0)
    times = []
    for idx in range(100):
        t0 = time.perf_counter()
        fn(idx)
        times.append((time.perf_counter() - t0) * 1000.0)
    return round(float(np.percentile(times, 50)), 4), round(float(np.percentile(times, 95)), 4)


_BLOCKED_HEALTH_STATES = frozenset({"UNAVAILABLE", "UNSUPPORTED", "STALE"})
_HEALTH_PRIORITY = ("UNAVAILABLE", "UNSUPPORTED", "STALE", "PARTIAL", "AVAILABLE")


def _parse_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _worst_health(*states: Any) -> str:
    present = {str(s).upper() for s in states if isinstance(s, str) and s.strip()}
    for state in _HEALTH_PRIORITY:
        if state in present:
            return state
    return "AVAILABLE"


def _extract_cli_run_replay(
    run_dir: Path,
) -> tuple[dict[str, dict[str, float]], list[tuple[str, str]], datetime | None, dict[str, str]]:
    prom = json.loads((run_dir / "prometheus.json").read_text(encoding="utf-8")) if (run_dir / "prometheus.json").is_file() else {}
    loki = json.loads((run_dir / "loki.json").read_text(encoding="utf-8")) if (run_dir / "loki.json").is_file() else {}
    tempo = json.loads((run_dir / "tempo.json").read_text(encoding="utf-8")) if (run_dir / "tempo.json").is_file() else {}

    snapshot: EvidenceSnapshotV2 | None = None
    snap_path = run_dir / "evidence_snapshot_v2.json"
    if snap_path.is_file():
        snapshot = EvidenceSnapshotV2.model_validate_json(snap_path.read_text(encoding="utf-8"))
    manifest = json.loads((run_dir / "manifest.json").read_text(encoding="utf-8")) if (run_dir / "manifest.json").is_file() else {}

    time_win = manifest.get("time_window") or {}
    cutoff = snapshot.analysis_cutoff_utc.astimezone(timezone.utc) if snapshot is not None else _parse_utc(time_win.get("analysis_cutoff_utc"))
    window_start = snapshot.window_start_utc.astimezone(timezone.utc) if snapshot is not None else _parse_utc(time_win.get("window_start_utc"))
    raw_budget = time_win.get("freshness_budget_ms")
    freshness_budget_ms = float(raw_budget) if isinstance(raw_budget, (int, float)) and not isinstance(raw_budget, bool) else None

    snap_health = snapshot.source_health if snapshot is not None else {}
    man_health = manifest.get("source_health") or {}
    source_health = {
        "metrics": _worst_health(snap_health.get("metrics"), man_health.get("metrics"), prom.get("availability")),
        "logs": _worst_health(snap_health.get("logs"), man_health.get("logs"), loki.get("availability")),
        "traces": _worst_health(snap_health.get("traces"), man_health.get("traces"), tempo.get("availability")),
    }
    if "kubernetes_state" in snap_health or "kubernetes_state" in man_health:
        source_health["kubernetes_state"] = _worst_health(snap_health.get("kubernetes_state"), man_health.get("kubernetes_state"))

    if source_health["metrics"] in _BLOCKED_HEALTH_STATES and source_health["traces"] in _BLOCKED_HEALTH_STATES:
        return {}, [], cutoff, source_health

    snapshot_measure_status: dict[tuple[str, str], bool] = {}
    if snapshot is not None:
        for item in snapshot.evidence_items:
            key = (item.entity_uid, item.measure)
            in_cutoff = (
                cutoff is None
                or (
                    item.event_time_utc.astimezone(timezone.utc) <= cutoff
                    and item.observed_time_utc.astimezone(timezone.utc) <= cutoff
                    and item.ingested_time_utc.astimezone(timezone.utc) <= cutoff
                )
            )
            in_window = (
                window_start is None
                or (
                    item.event_time_utc.astimezone(timezone.utc) >= window_start
                    and item.observed_time_utc.astimezone(timezone.utc) >= window_start
                )
            )
            usable = item.availability in ("AVAILABLE", "PARTIAL") and in_cutoff and in_window
            snapshot_measure_status[key] = snapshot_measure_status.get(key, False) or usable

    by_svc: dict[str, dict[str, float]] = {}
    pool_out: dict[str, float] = {}
    pool_cap: dict[str, float] = {}
    sli_observed: set[str] = set()

    def latest_val(entry: dict[str, Any]) -> float | None:
        best_ts: datetime | None = None
        best_val: float | None = None
        for pt in entry.get("points") or []:
            if not isinstance(pt, (list, tuple)) or len(pt) != 2:
                continue
            ts_raw, v = pt
            if v is None or isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(float(v)):
                continue
            if cutoff is not None:
                ts = _parse_utc(ts_raw)
                if ts is None or ts > cutoff:
                    continue
                if window_start is not None and ts < window_start:
                    continue
                if freshness_budget_ms is not None and (cutoff - ts).total_seconds() * 1000.0 > freshness_budget_ms:
                    continue
                if best_ts is None or ts >= best_ts:
                    best_ts = ts
                    best_val = float(v)
            else:
                best_val = float(v)
        return best_val

    if source_health["metrics"] not in _BLOCKED_HEALTH_STATES:
        for metric_name, entries in (prom.get("series") or {}).items():
            if not isinstance(entries, list):
                continue
            for entry in entries:
                svc = str(entry.get("service") or entry.get("labels", {}).get("service") or "")
                if not svc or svc == "app-workload":
                    continue
                if (svc, metric_name) in snapshot_measure_status and not snapshot_measure_status[(svc, metric_name)]:
                    continue
                val = latest_val(entry)
                if val is None:
                    continue
                if metric_name == "cpu_util":
                    s = by_svc.setdefault(svc, {})
                    s["cpu_util"] = val
                    s["cpu_headroom"] = max(0.0, 1.0 - val)
                elif metric_name in ("rps", "order_rps"):
                    s = by_svc.setdefault(svc, {})
                    s["demand_ratio"] = round(max(val, 0.1) / 10.0, 3)
                elif metric_name in ("err_rate", "order_err_rate"):
                    sli_observed.add(svc)
                    s = by_svc.setdefault(svc, {})
                    if val >= 0.05:
                        s["sli_degraded"] = 1.0
                elif metric_name in ("p95_ms", "order_p95_ms"):
                    sli_observed.add(svc)
                    s = by_svc.setdefault(svc, {})
                    if val >= 500.0:
                        s["sli_degraded"] = 1.0
                elif metric_name == "order_consumer_paused" and val >= 1.0:
                    sli_observed.add(svc)
                    s = by_svc.setdefault(svc, {})
                    s["consumer_rate_drop"] = 1.0
                    s["sli_degraded"] = 1.0
                elif metric_name == "order_queue_depth" and val >= 5.0:
                    sli_observed.add(svc)
                    s = by_svc.setdefault(svc, {})
                    s["queue_age_z"] = max(s.get("queue_age_z", 0.0), 1.5)
                    s["sli_degraded"] = 1.0
                elif metric_name == "order_queue_oldest_age_s" and val >= 5.0:
                    s = by_svc.setdefault(svc, {})
                    s["queue_age_z"] = max(s.get("queue_age_z", 0.0), min(5.0, val / 3.0))
                elif metric_name == "order_dns_errors" and val >= 1.0:
                    s = by_svc.setdefault(svc, {})
                    s["dns_lookup_error"] = 1.0
                elif metric_name == "order_dns_direct_ip_probe_ok":
                    s = by_svc.setdefault(svc, {})
                    s["dns_direct_ip_ok"] = float(val)
                elif metric_name == "pool_checked_out":
                    pool_out[svc] = val
                elif metric_name == "pool_size_configured" and val > 0:
                    pool_cap[svc] = val
                elif metric_name == "pool_acquire_p95_ms" and val >= 250.0:
                    sli_observed.add(svc)
                    s = by_svc.setdefault(svc, {})
                    s["pool_acquire_wait_z"] = round((val / 1000.0 - 0.01) / 0.05, 3)
                    s["sli_degraded"] = 1.0

    for svc, out_val in pool_out.items():
        if svc in pool_cap and pool_cap[svc] > 0:
            by_svc.setdefault(svc, {})["pool_saturation_ratio"] = round(out_val / pool_cap[svc], 4)

    app_db_path = run_dir / "app_db.json"
    if app_db_path.is_file() and source_health.get("app_db") not in _BLOCKED_HEALTH_STATES:
        app_db_obj = json.loads(app_db_path.read_text(encoding="utf-8"))
        if str(app_db_obj.get("availability") or "") not in _BLOCKED_HEALTH_STATES and "headroom_ratio" in app_db_obj:
            by_svc.setdefault("app-postgres", {})["db_conn_headroom_ratio"] = float(app_db_obj["headroom_ratio"])
            if float(app_db_obj.get("lock_waiting_count") or 0.0) > 0:
                by_svc.setdefault("app-postgres", {})["db_lock_waiters"] = float(app_db_obj["lock_waiting_count"])

    for svc in sli_observed:
        by_svc.setdefault(svc, {}).setdefault("sli_degraded", 0.0)

    if source_health["logs"] not in _BLOCKED_HEALTH_STATES:
        latest_log_ts = _parse_utc(loki.get("latest_log_utc"))
        for svc, summary in (loki.get("summaries_by_service") or {}).items():
            errs = int((summary or {}).get("level_counts", {}).get("ERROR", 0) or 0)
            if errs <= 0:
                continue
            if cutoff is not None:
                groups = (summary or {}).get("dedup_groups")
                if isinstance(groups, list) and groups:
                    in_window_groups = []
                    all_have_ts = True
                    for grp in groups:
                        gts = _parse_utc((grp or {}).get("first_ts_utc"))
                        if gts is None:
                            all_have_ts = False
                            continue
                        if gts <= cutoff and (window_start is None or gts >= window_start):
                            in_window_groups.append(grp)
                    if all_have_ts:
                        if not in_window_groups:
                            errs = 0
                        elif len(in_window_groups) < len(groups):
                            errs = min(errs, sum(max(1, int((g or {}).get("raw_count", 1) or 1)) for g in in_window_groups))
                elif latest_log_ts is not None and (latest_log_ts > cutoff or (window_start is not None and latest_log_ts < window_start)):
                    errs = 0
            if errs > 0:
                by_svc.setdefault(svc, {})["server_exception_count"] = float(errs)

    edges: list[tuple[str, str]] = []
    if source_health["traces"] not in _BLOCKED_HEALTH_STATES:
        latest_span_ts = _parse_utc(tempo.get("latest_span_utc"))
        span_in_cutoff = (
            cutoff is None
            or latest_span_ts is None
            or (latest_span_ts <= cutoff and (window_start is None or latest_span_ts >= window_start))
        )
        if span_in_cutoff:
            for e in tempo.get("edges") or []:
                src = e.get("src") or e.get("source") or e.get("caller")
                dst = e.get("dst") or e.get("target") or e.get("callee")
                if src and dst:
                    edges.append((str(src), str(dst)))

    return by_svc, edges, cutoff, source_health


def _extract_signals_from_cli_run(run_dir: Path) -> tuple[dict[str, dict[str, float]], list[tuple[str, str]]]:
    by_svc, edges, _, _ = _extract_cli_run_replay(run_dir)
    return by_svc, edges


def _predict_median_mad_sample(row: np.ndarray) -> tuple[int, int]:
    """Single shared BARO/SLI-window baseline path used for both scoring and latency timing."""
    sli_raw = float(row[FEAT_IDX["sli_degraded"]])
    demand_raw = float(row[FEAT_IDX["demand_ratio"]])
    cpu_raw = float(row[FEAT_IDX["cpu_util"]])
    headroom_raw = float(row[FEAT_IDX["cpu_headroom"]])
    child_wait_raw = float(row[FEAT_IDX["child_wait_ratio"]])
    missing_col_raw = float(row[FEAT_IDX["telemetry_missing_collector"]])

    sli_degraded = bool(math.isfinite(sli_raw) and sli_raw > 0.5)
    demand_ratio = demand_raw if math.isfinite(demand_raw) else 0.0
    cpu_util = cpu_raw if math.isfinite(cpu_raw) else 0.0
    cpu_headroom = headroom_raw if math.isfinite(headroom_raw) else max(0.0, 1.0 - cpu_util)
    child_wait = child_wait_raw if math.isfinite(child_wait_raw) else 0.0
    telemetry_available = not (math.isfinite(missing_col_raw) and missing_col_raw > 0.5)

    decision = evaluate_generalized_sli_window(
        sli_degraded=sli_degraded,
        consecutive_breach_windows=2 if sli_degraded else 0,
        offered_rps=20.0 * max(0.0, demand_ratio),
        baseline_rps=20.0,
        cpu_util=cpu_util,
        saturation_headroom=cpu_headroom,
        telemetry_available=telemetry_available,
        active_incident_open=False,
    )
    if not decision.incident_required:
        return CLS_IDX["TRF-01"], 0
    if decision.catalogue_hint in CLS_IDX:
        return CLS_IDX[decision.catalogue_hint], 1
    if child_wait > 0.5:
        return CLS_IDX["EXT-01"], 1
    return CLS_IDX["RES-01"], 1


def _assert_shadow_parity(d_on: Any, d_off: Any) -> None:
    """Assert shadow-on and shadow-off produce identical primary decisions, scores, abstention, and evidence."""
    assert d_on.abstained == d_off.abstained, f"Shadow altered abstention: {d_on.abstained} vs {d_off.abstained}"
    assert d_on.abstention_reason == d_off.abstention_reason, (
        f"Shadow altered abstention_reason: {d_on.abstention_reason} vs {d_off.abstention_reason}"
    )
    assert d_on.status == d_off.status, f"Shadow altered status: {d_on.status} vs {d_off.status}"
    sig_on = [
        (
            h.entity_id,
            h.catalogue_id,
            h.submechanism,
            h.rank,
            h.ranking_score,
            h.calibrated_probability,
            h.support_state,
            tuple(h.supporting_evidence_ids),
            tuple(h.counter_evidence_ids),
            tuple(h.missing_evidence),
            tuple(h.conflict_ids),
        )
        for h in d_on.hypotheses
    ]
    sig_off = [
        (
            h.entity_id,
            h.catalogue_id,
            h.submechanism,
            h.rank,
            h.ranking_score,
            h.calibrated_probability,
            h.support_state,
            tuple(h.supporting_evidence_ids),
            tuple(h.counter_evidence_ids),
            tuple(h.missing_evidence),
            tuple(h.conflict_ids),
        )
        for h in d_off.hypotheses
    ]
    assert sig_on == sig_off, "Shadow altered primary hypotheses"


def _build_comparator_coverage(models_eval: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        "L2LogisticRegression_Primary": {
            "evaluated": "L2LogisticRegression_Primary" in models_eval,
            "task_scope": "16-class TARGET_CLASSES mechanism ranking + binary fault detection",
            "catalogue_mechanisms_covered": len(TARGET_CLASSES),
            "catalogue_mechanisms_total": 44,
        },
        "HistGradientBoosting_Shadow": {
            "evaluated": "HistGradientBoosting_Shadow" in models_eval,
            "task_scope": "16-class TARGET_CLASSES shadow comparison + binary fault detection (never alters primary)",
            "catalogue_mechanisms_covered": len(TARGET_CLASSES),
            "catalogue_mechanisms_total": 44,
        },
        "TemporalCNN1D_Comparator": {
            "evaluated": "TemporalCNN1D_Comparator" in models_eval,
            "task_scope": "Offline 16-class TARGET_CLASSES PyTorch comparator + binary fault detection",
            "catalogue_mechanisms_covered": len(TARGET_CLASSES),
            "catalogue_mechanisms_total": 44,
        },
        "IsolationForest_HealthyFit": {
            "evaluated": "IsolationForest_HealthyFit" in models_eval,
            "task_scope": "Binary anomaly detection only (no 16-class mechanism ranking or top-k/MRR)",
            "catalogue_mechanisms_covered": 0,
            "catalogue_mechanisms_total": 44,
        },
        "MedianMAD_BARO": {
            "evaluated": "MedianMAD_BARO" in models_eval,
            "task_scope": "Binary SLI-window detection via evaluate_generalized_sli_window + coarse 3-class heuristic (TRF-01/EXT-01/RES-01 only)",
            "catalogue_mechanisms_covered": 3,
            "catalogue_mechanisms_total": 44,
        },
        "WorstSymptomBaseline": (
            {
                "evaluated": True,
                "task_scope": "Binary SLI-window fault detection mapping any SLI degradation to RES-01 (no mechanism ranking)",
                "catalogue_mechanisms_covered": 2,
                "catalogue_mechanisms_total": 44,
            }
            if "WorstSymptomBaseline" in models_eval
            else {
                "evaluated": False,
                "status": "NOT_EVALUATED_IN_THIS_RUNNER",
                "note": "Evaluated in experiments/train_generalized_models.py; omitted in caller payload.",
            }
        ),
    }


def _plot_confusion(cm: np.ndarray, title: str, path: Path) -> None:
    fig, ax = plt.subplots(figsize=(9, 7.5))
    im = ax.imshow(cm, cmap="Blues", aspect="auto")
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    ax.set_xticks(range(len(TARGET_CLASSES)))
    ax.set_yticks(range(len(TARGET_CLASSES)))
    ax.set_xticklabels(TARGET_CLASSES, rotation=45, ha="right", fontsize=8)
    ax.set_yticklabels(TARGET_CLASSES, fontsize=8)
    ax.set_xlabel("Predicted Mechanism")
    ax.set_ylabel("True Mechanism")
    ax.set_title(title)
    thresh = cm.max() / 2.0 if cm.size else 0.0
    for i in range(cm.shape[0]):
        for j in range(cm.shape[1]):
            if cm[i, j] > 0:
                ax.text(j, i, str(cm[i, j]), ha="center", va="center", color="white" if cm[i, j] > thresh else "black", fontsize=7)
    fig.tight_layout()
    fig.savefig(path, dpi=150)
    plt.close(fig)


def main() -> int:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    CHARTS_DIR.mkdir(parents=True, exist_ok=True)

    bundle = load_generalized_artifact(ARTIFACT_DIR)
    meta = json.loads((ARTIFACT_DIR / "metadata.json").read_text(encoding="utf-8"))
    model_sha = compute_file_sha256(ARTIFACT_DIR / "model.joblib")
    cnn_sha = compute_file_sha256(ARTIFACT_DIR / "temporal_cnn.pt")
    worker_on = IntelligenceWorker(generalized_artifact_dir=ARTIFACT_DIR, hgb_shadow_enabled=True)
    worker_off = IntelligenceWorker(generalized_artifact_dir=ARTIFACT_DIR, hgb_shadow_enabled=False)

    # 1. Verify schema/preprocessing consistency
    assert tuple(bundle.feature_names) == GENERALIZED_FEATURES_V2
    assert len(GENERALIZED_FEATURES_V2) == 97
    assert model_sha == meta["model_sha256"]
    sample_sig = {"sli_degraded": 1.0, "pool_acquire_wait_z": 4.2, "db_conn_headroom_ratio": 0.9}
    vec = extract_generalized_feature_vector(sample_sig)
    assert vec.shape == (97,) and abs(float(vec[FEAT_IDX["pool_acquire_wait_z"]]) - 4.2) < 1e-5
    shadow_sample = bundle.predict_shadow_gbdt(vec, enabled=True)
    assert shadow_sample["status"] == "AVAILABLE"
    assert shadow_sample["preprocessing"] == "unscaled_raw_with_native_nan"

    # 2. Fresh untouched held-out episode-disjoint benchmark (seed=73109)
    cohort_splits = build_grouped_cohort(seed=73109, episodes_per_split=(64, 48, 96))
    blind = cohort_splits["blind_test"]
    assert not (set(cohort_splits["train"].episode_ids) & set(blind.episode_ids))
    assert not (set(cohort_splits["val_calibration"].episode_ids) & set(blind.episode_ids))

    x_tab = blind.X_tab
    x_seq = blind.X_seq
    y_cls = blind.y_cls
    y_bin_fault = (y_cls != CLS_IDX["TRF-01"]).astype(np.int32)
    class_counts = {TARGET_CLASSES[i]: int(np.sum(y_cls == i)) for i in range(len(TARGET_CLASSES))}

    rss_before_mb = round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 2)

    # Models
    models_eval: dict[str, Any] = {}

    # A) L2 Logistic Regression (authoritative primary)
    x_scaled = bundle.scaler.transform(x_tab)
    lr_probs = bundle.logreg.predict_proba(x_scaled)
    lr_pred = np.argmax(lr_probs, axis=-1)
    lr_p50, lr_p95 = _benchmark_per_sample_latency(lambda i: bundle.logreg.predict_proba(bundle.scaler.transform(x_tab[i % len(x_tab) : (i % len(x_tab)) + 1])))
    lr_ece, lr_brier = compute_ece_brier(np.max(lr_probs, axis=-1), (lr_pred == y_cls).astype(np.int32))
    models_eval["L2LogisticRegression_Primary"] = {
        "role": "PRIMARY_AUTHORITATIVE",
        "evaluated_scope": "16_class_target_classes_and_binary_fault",
        "macro_f1": round(float(f1_score(y_cls, lr_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_cls, lr_pred, average="weighted", zero_division=0)), 4),
        **_top_k_and_mrr(lr_probs, y_cls),
        "binary_fault": _binary_metrics(y_bin_fault, (lr_pred != CLS_IDX["TRF-01"]).astype(np.int32)),
        "ece": lr_ece,
        "brier": lr_brier,
        "latency_p50_ms": lr_p50,
        "latency_p95_ms": lr_p95,
    }
    lr_cm = confusion_matrix(y_cls, lr_pred, labels=list(range(len(TARGET_CLASSES))))

    # B) HistGradientBoosting (shadow candidate only; unscaled raw + native NaN)
    x_hgb = np.where(np.isinf(x_tab), np.nan, x_tab)
    gb_probs = bundle.gbdt.predict_proba(x_hgb)
    gb_pred = np.argmax(gb_probs, axis=-1)
    gb_p50, gb_p95 = _benchmark_per_sample_latency(lambda i: bundle.predict_shadow_gbdt(x_tab[i % len(x_tab)], enabled=True))
    gb_ece, gb_brier = compute_ece_brier(np.max(gb_probs, axis=-1), (gb_pred == y_cls).astype(np.int32))
    models_eval["HistGradientBoosting_Shadow"] = {
        "role": "PRIMARY_SHADOW_CANDIDATE",
        "evaluated_scope": "16_class_target_classes_and_binary_fault",
        "macro_f1": round(float(f1_score(y_cls, gb_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_cls, gb_pred, average="weighted", zero_division=0)), 4),
        **_top_k_and_mrr(gb_probs, y_cls),
        "binary_fault": _binary_metrics(y_bin_fault, (gb_pred != CLS_IDX["TRF-01"]).astype(np.int32)),
        "ece": gb_ece,
        "brier": gb_brier,
        "latency_p50_ms": gb_p50,
        "latency_p95_ms": gb_p95,
    }
    gb_cm = confusion_matrix(y_cls, gb_pred, labels=list(range(len(TARGET_CLASSES))))

    # C) TemporalCNN1D (offline comparator)
    cnn = TemporalCNN1D(in_channels=len(GENERALIZED_FEATURES_V2), num_classes=len(TARGET_CLASSES))
    cnn.load_state_dict(torch.load(ARTIFACT_DIR / "temporal_cnn.pt", map_location="cpu", weights_only=True))
    cnn.eval()
    with torch.no_grad():
        cnn_probs = torch.softmax(cnn(torch.from_numpy(x_seq)), dim=-1).numpy()
    cnn_pred = np.argmax(cnn_probs, axis=-1)
    def _cnn_one(i: int) -> None:
        with torch.no_grad():
            cnn(torch.from_numpy(x_seq[i % len(x_seq) : (i % len(x_seq)) + 1]))
    cnn_p50, cnn_p95 = _benchmark_per_sample_latency(_cnn_one)
    models_eval["TemporalCNN1D_Comparator"] = {
        "role": "OFFLINE_DL_COMPARATOR",
        "evaluated_scope": "16_class_target_classes_and_binary_fault",
        "macro_f1": round(float(f1_score(y_cls, cnn_pred, average="macro", zero_division=0)), 4),
        "weighted_f1": round(float(f1_score(y_cls, cnn_pred, average="weighted", zero_division=0)), 4),
        **_top_k_and_mrr(cnn_probs, y_cls),
        "binary_fault": _binary_metrics(y_bin_fault, (cnn_pred != CLS_IDX["TRF-01"]).astype(np.int32)),
        "latency_p50_ms": cnn_p50,
        "latency_p95_ms": cnn_p95,
    }

    # D) IsolationForest (healthy-fit anomaly detector)
    iso_raw = bundle.iso_forest.predict(x_tab)
    iso_pred = (iso_raw == -1).astype(np.int32)
    iso_p50, iso_p95 = _benchmark_per_sample_latency(lambda i: bundle.iso_forest.predict(x_tab[i % len(x_tab) : (i % len(x_tab)) + 1]))
    models_eval["IsolationForest_HealthyFit"] = {
        "role": "BINARY_ANOMALY_DETECTOR",
        "evaluated_scope": "binary_anomaly_only",
        "binary_fault": _binary_metrics(y_bin_fault, iso_pred),
        "latency_p50_ms": iso_p50,
        "latency_p95_ms": iso_p95,
    }

    # E) Median/MAD_BARO heuristic detector & coarse classifier baseline (aligned scored + timed path)
    mad_pairs = [_predict_median_mad_sample(x_tab[i]) for i in range(len(x_tab))]
    mad_pred = np.array([p[0] for p in mad_pairs], dtype=y_cls.dtype)
    mad_bin = np.array([p[1] for p in mad_pairs], dtype=np.int32)
    mad_p50, mad_p95 = _benchmark_per_sample_latency(lambda i: _predict_median_mad_sample(x_tab[i % len(x_tab)]))
    models_eval["MedianMAD_BARO"] = {
        "role": "SLI_ANOMALY_AND_COARSE_BASELINE",
        "evaluated_scope": "binary_sli_window_and_coarse_3class_heuristic_only",
        "macro_f1": round(float(f1_score(y_cls, mad_pred, average="macro", zero_division=0)), 4),
        "top1_accuracy": round(float(np.mean(mad_pred == y_cls)), 4),
        "binary_fault": _binary_metrics(y_bin_fault, mad_bin),
        "latency_p50_ms": mad_p50,
        "latency_p95_ms": mad_p95,
    }

    # F2) WorstSymptomBaseline (maps SLI breach -> RES-01 else TRF-01)
    worst_pred = np.where(x_tab[:, FEAT_IDX["sli_degraded"]] > 0.5, CLS_IDX["RES-01"], CLS_IDX["TRF-01"])
    worst_bin = (x_tab[:, FEAT_IDX["sli_degraded"]] > 0.5).astype(np.int32)
    worst_p50, worst_p95 = _benchmark_per_sample_latency(
        lambda i: CLS_IDX["RES-01"] if x_tab[i % len(x_tab), FEAT_IDX["sli_degraded"]] > 0.5 else CLS_IDX["TRF-01"]
    )
    models_eval["WorstSymptomBaseline"] = {
        "role": "NAIVE_WORST_SYMPTOM_BASELINE",
        "evaluated_scope": "binary_sli_and_2class_fallback",
        "macro_f1": round(float(f1_score(y_cls, worst_pred, average="macro", zero_division=0)), 4),
        "top1_accuracy": round(float(np.mean(worst_pred == y_cls)), 4),
        "binary_fault": _binary_metrics(y_bin_fault, worst_bin),
        "latency_p50_ms": worst_p50,
        "latency_p95_ms": worst_p95,
    }

    rcaeval_native = evaluate_compatible_rcaeval_native()

    # F) Full worker.diagnose_generalized end-to-end latency (LR primary + HGB shadow on multi-entity cohort seed=90421)
    from experiments.evaluate_task3_comprehensive import _eval_fresh_blind_worker_cohort  # type: ignore

    fresh_90421 = _eval_fresh_blind_worker_cohort(worker_on, seed=90421)
    worker_rss_mb = round(psutil.Process(os.getpid()).memory_info().rss / (1024 * 1024), 2)

    # 3. Evaluate live collected dual-workload Phase B runs (strictly blinded features)
    labels_by_run: dict[str, dict[str, Any]] = {}
    labels_file = DATA_DIR / "labels" / "episodes_labels_v1.jsonl"
    if labels_file.exists():
        for ln in labels_file.read_text(encoding="utf-8").splitlines():
            if ln.strip():
                rec = json.loads(ln)
                labels_by_run[rec["run_id"]] = rec
    splits_meta = json.loads((DATA_DIR / "labels" / "splits_v1.json").read_text(encoding="utf-8")) if (DATA_DIR / "labels" / "splits_v1.json").exists() else {}

    live_runs_eval = []
    for run_dir in sorted((DATA_DIR / "telemetry" / "runs").glob("*")):
        if not (run_dir / "manifest.json").is_file():
            continue
        rid = run_dir.name
        lbl = labels_by_run.get(rid, {})
        gid = lbl.get("group_id", rid)
        split_name = splits_meta.get("group_to_split", {}).get(gid, "unassigned")
        sigs, edges, run_cutoff, run_source_health = _extract_cli_run_replay(run_dir)
        d_on = worker_on.diagnose_generalized(
            incident_id=f"bench-{rid}",
            signals_by_entity=sigs,
            dependency_edges=edges,
            analysis_cutoff_utc=run_cutoff,
        )
        d_off = worker_off.diagnose_generalized(
            incident_id=f"bench-off-{rid}",
            signals_by_entity=sigs,
            dependency_edges=edges,
            analysis_cutoff_utc=run_cutoff,
        )
        _assert_shadow_parity(d_on, d_off)
        top_h = d_on.hypotheses[0] if d_on.hypotheses else None
        hgb_shadow = (d_on.provenance.get("shadow_candidates") or {}).get("hist_gradient_boosting", {})
        live_runs_eval.append({
            "run_id": rid,
            "group_id": gid,
            "split": split_name,
            "scenario_category": lbl.get("scenario_category"),
            "expected_faults": lbl.get("fault_labels"),
            "expected_targets": lbl.get("target_components"),
            "analysis_cutoff_utc": run_cutoff.isoformat() if run_cutoff else None,
            "source_health": run_source_health,
            "predicted_abstained": d_on.abstained,
            "predicted_mechanism": top_h.catalogue_id if top_h else None,
            "predicted_entity": top_h.entity_id if top_h else None,
            "ranking_score": top_h.ranking_score if top_h else None,
            "shadow_off_parity_verified": True,
            "hgb_shadow_max_latency_ms": hgb_shadow.get("max_latency_ms"),
            "hgb_shadow_top": {k: v.get("predicted_class") for k, v in (hgb_shadow.get("per_entity") or {}).items()},
        })

    # 4. Generate Charts
    _plot_confusion(lr_cm, "L2LogisticRegression (Primary) - 96 Episode Held-Out Blind Test", CHARTS_DIR / "logreg_confusion_matrix.png")
    _plot_confusion(gb_cm, "HistGradientBoosting (Shadow) - 96 Episode Held-Out Blind Test", CHARTS_DIR / "hgb_shadow_confusion_matrix.png")

    # Bar chart: model comparison
    names = ["MedianMAD_BARO", "L2LogisticRegression_Primary", "HistGradientBoosting_Shadow", "TemporalCNN1D_Comparator"]
    short = ["Median/MAD", "L2LogReg\n(Primary)", "HistGBDT\n(Shadow)", "TemporalCNN\n(Offline)"]
    f1_vals = [models_eval[n]["macro_f1"] for n in names]
    top1_vals = [models_eval[n]["top1_accuracy"] for n in names]
    det_f1_vals = [models_eval[n]["binary_fault"]["f1"] for n in names]
    x = np.arange(len(short))
    w = 0.25
    fig, ax = plt.subplots(figsize=(9, 5))
    ax.bar(x - w, f1_vals, w, label="Macro F1 (16-class)")
    ax.bar(x, top1_vals, w, label="Top-1 RCA Accuracy")
    ax.bar(x + w, det_f1_vals, w, label="Binary Fault F1")
    ax.set_ylim(0, 1.12)
    ax.set_xticks(x)
    ax.set_xticklabels(short)
    ax.set_ylabel("Score")
    ax.set_title("Held-Out Episode-Disjoint Model Comparison (seed=73109, 384 candidates)")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(CHARTS_DIR / "model_comparison_bar.png", dpi=150)
    plt.close(fig)

    # Latency p50/p95 chart
    lat_names = ["MedianMAD_BARO", "L2LogisticRegression_Primary", "HistGradientBoosting_Shadow", "IsolationForest_HealthyFit", "TemporalCNN1D_Comparator"]
    lat_short = ["Median/MAD", "L2LogReg", "HistGBDT", "IsoForest", "TemporalCNN"]
    p50s = [models_eval[n]["latency_p50_ms"] for n in lat_names]
    p95s = [models_eval[n]["latency_p95_ms"] for n in lat_names]
    fig, ax = plt.subplots(figsize=(9, 4.8))
    xl = np.arange(len(lat_short))
    ax.bar(xl - 0.18, p50s, 0.35, label="p50 Latency (ms)")
    ax.bar(xl + 0.18, p95s, 0.35, label="p95 Latency (ms)")
    ax.set_xticks(xl)
    ax.set_xticklabels(lat_short)
    ax.set_ylabel("Single-Candidate Inference Latency (ms)")
    ax.set_title("Per-Candidate Inference Latency (Warm CPU, ms)")
    ax.legend()
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    fig.savefig(CHARTS_DIR / "latency_p50_p95.png", dpi=150)
    plt.close(fig)

    lr_m = models_eval["L2LogisticRegression_Primary"]
    gb_m = models_eval["HistGradientBoosting_Shadow"]
    out_report = {
        "artifact_provenance": {
            "version_id": bundle.version_id,
            "primary_name": bundle.primary_name,
            "n_features": len(GENERALIZED_FEATURES_V2),
            "model_joblib_sha256": model_sha,
            "temporal_cnn_sha256": cnn_sha,
        },
        "held_out_episode_benchmark_seed73109": {
            "episodes_per_split": {"train": 64, "val_calibration": 48, "blind_test": 96},
            "blind_samples": len(y_cls),
            "class_distribution": class_counts,
            "models": models_eval,
            "comparator_coverage": _build_comparator_coverage(models_eval),
            "logreg_confusion_matrix": lr_cm.tolist(),
            "hgb_confusion_matrix": gb_cm.tolist(),
        },
        "multi_service_worker_ood_seed90421": fresh_90421,
        "external_rcaeval_native_28d": rcaeval_native,
        "live_collected_phase_b_runs": live_runs_eval,
        "process_rss_mb": {"before_torch_load": rss_before_mb, "after_all_models": worker_rss_mb},
        "recommendation": (
            f"Retain L2LogisticRegression as the authoritative primary decision ranker "
            f"(macro_f1={lr_m['macro_f1']:.4f} vs HistGradientBoosting shadow macro_f1={gb_m['macro_f1']:.4f} on "
            f"synthetic seed=73109, p50/p95={lr_m['latency_p50_ms']:.4f}/{lr_m['latency_p95_ms']:.4f} ms vs "
            f"{gb_m['latency_p50_ms']:.4f}/{gb_m['latency_p95_ms']:.4f} ms) and keep "
            "HistGradientBoosting in PRIMARY_SHADOW_CANDIDATE mode until a larger multi-fault live KIND cohort justifies promotion."
        ),
        "limitations": [
            "Seed 73109 is a fresh realization of the same synthetic cohort generator used for seed=42 training (disjoint within seed=73109; higher support for TRF-01 ~75% vs individual fault mechanisms ~6 rows each).",
            "Comparator coverage differs by baseline: LR, HGB shadow, and TemporalCNN cover 16 TARGET_CLASSES (of 44 catalogue entries); IsolationForest covers binary anomaly detection only; MedianMAD_BARO covers binary SLI-window detection plus a coarse 3-class heuristic; WorstSymptomBaseline is omitted in this runner.",
            "Saved Phase B KIND bundles cover dual-app baselines, TRF-01 surge, TRF-03 queue pause, DB-01 pool saturation (train), NET-03 DNS fault (val), and UNK-01 missing telemetry (remaining catalogue entries rely on rule coverage).",
            "Offline CLI-collected bundles omit AppDbWaitsAdapter metrics and direct-IP DNS probes, causing offline CLI DB-01 inference to abstain and saved NET-03 (zero DNS counter increase) to surface symptom-level APP-02.",
        ],
    }
    (OUT_DIR / "phase_b_ml_benchmark.json").write_text(json.dumps(out_report, indent=2), encoding="utf-8")
    print(json.dumps({"status": "OK", "models": models_eval, "live_runs": len(live_runs_eval), "charts_dir": str(CHARTS_DIR)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

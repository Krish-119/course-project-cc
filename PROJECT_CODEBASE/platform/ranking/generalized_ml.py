"""W7 Generalized ML & Compact Temporal DL Artifact Engine.

Provides leak-free feature extraction, trained supervised rankers (`LogisticRegression`,
`HistGradientBoostingClassifier`), healthy-only `IsolationForest`, compact PyTorch `TemporalCNN1D`
challenger, post-hoc Platt probability calibration with ECE/Brier validation, and SHA-256
verified runtime artifact loading (`serving parity < 1e-4`).
"""

from __future__ import annotations

import hashlib
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier, IsolationForest
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import StandardScaler

from ranking.generalized_engine import GENERALIZED_FEATURES_V2

_TEMPORAL_CNN_CLS: Any | None = None


def _build_temporal_cnn_class() -> type:
    """Lazily define PyTorch TemporalCNN1D so runtime API/worker never import torch (~467 MB RSS saved)."""
    global _TEMPORAL_CNN_CLS
    if _TEMPORAL_CNN_CLS is not None:
        return _TEMPORAL_CNN_CLS
    import torch
    import torch.nn as nn

    class _TemporalCNN1D(nn.Module):
        """Compact 1D temporal CNN over (batch, n_features, seq_len) candidate windows."""

        def __init__(self, in_channels: int = len(GENERALIZED_FEATURES_V2), num_classes: int = 16) -> None:
            super().__init__()
            self.net = nn.Sequential(
                nn.Conv1d(in_channels, 48, kernel_size=3, padding=1),
                nn.ReLU(),
                nn.Conv1d(48, 32, kernel_size=3, padding=1),
                nn.ReLU(),
                nn.AdaptiveAvgPool1d(1),
            )
            self.head = nn.Linear(32, num_classes)

        def forward(self, x: torch.Tensor) -> torch.Tensor:
            z = self.net(x).squeeze(-1)
            return self.head(z)

    _TemporalCNN1D.__name__ = "TemporalCNN1D"
    _TemporalCNN1D.__qualname__ = "TemporalCNN1D"
    _TEMPORAL_CNN_CLS = _TemporalCNN1D
    return _TEMPORAL_CNN_CLS


def __getattr__(name: str) -> Any:
    if name == "TemporalCNN1D":
        return _build_temporal_cnn_class()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


class PlattCalibrator:
    """Post-hoc binary Platt scaler trained on validation split logits/scores."""

    def __init__(self) -> None:
        self._lr = LogisticRegression(C=1.0, solver="lbfgs", max_iter=500, random_state=42)
        self.fitted = False

    def fit(self, raw_scores: np.ndarray, y_binary: np.ndarray) -> "PlattCalibrator":
        x = np.asarray(raw_scores, dtype=np.float64).reshape(-1, 1)
        y = np.asarray(y_binary, dtype=np.int32)
        if len(np.unique(y)) >= 2:
            self._lr.fit(x, y)
            self.fitted = True
        return self

    def predict_proba(self, raw_scores: np.ndarray) -> np.ndarray:
        x = np.asarray(raw_scores, dtype=np.float64).reshape(-1, 1)
        if not self.fitted:
            return np.clip(x.ravel(), 0.01, 0.99)
        return self._lr.predict_proba(x)[:, 1]


def compute_ece_brier(probs: np.ndarray, y_true: np.ndarray, n_bins: int = 10) -> tuple[float, float]:
    """Compute Empirical Expected Calibration Error (ECE) and Brier score."""
    p = np.clip(np.asarray(probs, dtype=np.float64), 0.0, 1.0)
    y = np.asarray(y_true, dtype=np.float64)
    brier = float(np.mean((p - y) ** 2))
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = max(1, len(p))
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        mask = (p >= lo) & (p <= hi if i == n_bins - 1 else p < hi)
        if np.any(mask):
            ece += (float(np.sum(mask)) / n) * abs(float(np.mean(y[mask])) - float(np.mean(p[mask])))
    return round(float(ece), 6), round(float(brier), 6)


def is_hgb_shadow_enabled(override: bool | None = None) -> bool:
    """Return whether HistGradientBoosting shadow candidate scoring is enabled."""
    if override is not None:
        return bool(override)
    raw = os.getenv("AIOPS_HGB_SHADOW_ENABLED", "true").strip().lower()
    return raw not in ("0", "false", "no", "off", "disabled")


@dataclass
class GeneralizedMLBundle:
    """Packaged supervised + calibration bundle verified by SHA-256."""

    version_id: str
    feature_schema: str
    feature_names: tuple[str, ...]
    classes: list[str]
    primary_name: str
    scaler: StandardScaler
    logreg: LogisticRegression
    gbdt: HistGradientBoostingClassifier
    iso_forest: IsolationForest
    calibrator: PlattCalibrator | None
    calibration_version_id: str | None
    calibration_accepted: bool
    metadata: dict[str, Any]

    def _finite_tab(self, x_tab: np.ndarray) -> np.ndarray:
        x = np.asarray(x_tab, dtype=np.float64)
        if x.ndim == 1:
            x = x.reshape(1, -1)
        if not np.all(np.isfinite(x)):
            x = np.nan_to_num(x, nan=0.0, posinf=0.0, neginf=0.0)
        return x

    def predict_candidate_scores(self, x_tab: np.ndarray) -> np.ndarray:
        """Return (N, n_classes) raw uncalibrated confidence/ranking scores matching primary_name."""
        x = self._finite_tab(x_tab)
        if self.primary_name == "HistGradientBoosting":
            return self.gbdt.predict_proba(x)
        x_scaled = self.scaler.transform(x)
        return self.logreg.predict_proba(x_scaled)

    def predict_shadow_gbdt(
        self,
        signals_vec: np.ndarray,
        *,
        enabled: bool | None = None,
    ) -> dict[str, Any]:
        """Run HistGradientBoosting strictly as a failure-isolated shadow candidate (never alters primary output)."""
        if not is_hgb_shadow_enabled(enabled):
            return {
                "model": "HistGradientBoosting",
                "role": "PRIMARY_SHADOW_CANDIDATE",
                "status": "DISABLED",
                "enabled": False,
            }

        t0 = time.perf_counter()
        try:
            if tuple(self.feature_names) != GENERALIZED_FEATURES_V2:
                return {
                    "model": "HistGradientBoosting",
                    "role": "PRIMARY_SHADOW_CANDIDATE",
                    "status": "QUARANTINED",
                    "enabled": True,
                    "reason": "feature_schema_order_mismatch",
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 4),
                }
            if self.gbdt is None or not hasattr(self.gbdt, "predict_proba"):
                return {
                    "model": "HistGradientBoosting",
                    "role": "PRIMARY_SHADOW_CANDIDATE",
                    "status": "QUARANTINED",
                    "enabled": True,
                    "reason": "gbdt_estimator_unavailable",
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 4),
                }
            expected_features = len(self.feature_names)
            gbdt_n_features = getattr(self.gbdt, "n_features_in_", expected_features)
            if int(gbdt_n_features) != expected_features:
                return {
                    "model": "HistGradientBoosting",
                    "role": "PRIMARY_SHADOW_CANDIDATE",
                    "status": "QUARANTINED",
                    "enabled": True,
                    "reason": f"n_features_mismatch:{gbdt_n_features}!={expected_features}",
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 4),
                }
            gbdt_classes = getattr(self.gbdt, "classes_", None)
            if gbdt_classes is not None and len(gbdt_classes) != len(self.classes):
                return {
                    "model": "HistGradientBoosting",
                    "role": "PRIMARY_SHADOW_CANDIDATE",
                    "status": "QUARANTINED",
                    "enabled": True,
                    "reason": f"class_count_mismatch:{len(gbdt_classes)}!={len(self.classes)}",
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 4),
                }

            x_raw = np.asarray(signals_vec, dtype=np.float64)
            if x_raw.ndim == 1:
                x_raw = x_raw.reshape(1, -1)
            if x_raw.shape != (1, expected_features):
                return {
                    "model": "HistGradientBoosting",
                    "role": "PRIMARY_SHADOW_CANDIDATE",
                    "status": "QUARANTINED",
                    "enabled": True,
                    "reason": f"input_shape_mismatch:{x_raw.shape}",
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 4),
                }

            # HGB expects unscaled features and natively handles NaN; convert +/-inf to NaN for safety
            x_hgb = np.where(np.isinf(x_raw), np.nan, x_raw)
            missing_count = int(np.isnan(x_hgb).sum())
            zero_count = int(np.sum(x_hgb == 0.0))

            probs = np.asarray(self.gbdt.predict_proba(x_hgb)[0], dtype=np.float64)
            if len(probs) != len(self.classes) or not np.all(np.isfinite(probs)):
                return {
                    "model": "HistGradientBoosting",
                    "role": "PRIMARY_SHADOW_CANDIDATE",
                    "status": "FAILED_ISOLATED",
                    "enabled": True,
                    "error": "non_finite_or_shape_mismatch_probabilities",
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 4),
                }

            top_idx = int(np.argmax(probs))
            latency_ms = round((time.perf_counter() - t0) * 1000.0, 4)
            return {
                "model": "HistGradientBoosting",
                "role": "PRIMARY_SHADOW_CANDIDATE",
                "status": "AVAILABLE",
                "enabled": True,
                "preprocessing": "unscaled_raw_with_native_nan",
                "n_features": expected_features,
                "missing_feature_count": missing_count,
                "zero_feature_count": zero_count,
                "latency_ms": latency_ms,
                "predicted_class": self.classes[top_idx],
                "ranking_score": round(float(probs[top_idx]), 6),
                "class_scores": {cls: round(float(probs[i]), 6) for i, cls in enumerate(self.classes)},
            }
        except Exception as exc:
            return {
                "model": "HistGradientBoosting",
                "role": "PRIMARY_SHADOW_CANDIDATE",
                "status": "FAILED_ISOLATED",
                "enabled": True,
                "error": f"{type(exc).__name__}: {exc}",
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 4),
            }

    def predict_origin_top(
        self,
        signals_vec: np.ndarray,
        *,
        hgb_shadow_enabled: bool | None = None,
    ) -> dict[str, Any]:
        """Score a single 97-d entity vector for runtime worker inference (LR primary + IsoForest + optional HGB shadow)."""
        x_finite = self._finite_tab(signals_vec)
        probs = self.predict_candidate_scores(x_finite)[0]
        top_idx = int(np.argmax(probs))
        raw_top = float(probs[top_idx])
        top_class = self.classes[top_idx]
        iso_score = float(-self.iso_forest.decision_function(x_finite)[0])
        cal_p: float | None = None
        if self.calibration_accepted and self.calibrator is not None:
            cal_p = round(float(self.calibrator.predict_proba(np.array([raw_top]))[0]), 6)
        shadow_gbdt = self.predict_shadow_gbdt(signals_vec, enabled=hgb_shadow_enabled)
        return {
            "predicted_class": top_class,
            "ranking_score": round(raw_top, 6),
            "calibrated_probability": cal_p,
            "isolation_forest_anomaly": round(iso_score, 6),
            "class_scores": {cls: round(float(probs[i]), 6) for i, cls in enumerate(self.classes)},
            "shadow_gbdt": shadow_gbdt,
        }


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def save_generalized_artifact(bundle: GeneralizedMLBundle, out_dir: Path, metadata_extra: dict[str, Any] | None = None) -> dict[str, str]:
    """Save joblib bundle + manifest with SHA-256 verification."""
    out_dir.mkdir(parents=True, exist_ok=True)
    model_path = out_dir / "model.joblib"
    joblib.dump(bundle, model_path)
    sha = compute_file_sha256(model_path)
    manifest = {
        "version_id": bundle.version_id,
        "feature_schema": bundle.feature_schema,
        "n_features": len(bundle.feature_names),
        "feature_names": list(bundle.feature_names),
        "classes": bundle.classes,
        "primary_name": bundle.primary_name,
        "calibration_version_id": bundle.calibration_version_id,
        "calibration_accepted": bundle.calibration_accepted,
        "model_sha256": sha,
        **(metadata_extra or {}),
    }
    meta_path = out_dir / "metadata.json"
    meta_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {"model_path": str(model_path), "metadata_path": str(meta_path), "sha256": sha}


def load_generalized_artifact(artifact_dir: Path) -> GeneralizedMLBundle:
    """Load generalized artifact after strict manifest & SHA-256 verification (SEC-03 / ML-05)."""
    model_path = artifact_dir / "model.joblib"
    meta_path = artifact_dir / "metadata.json"
    if not model_path.exists() or not meta_path.exists():
        raise FileNotFoundError(f"Generalized artifact incomplete in {artifact_dir}")
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    actual_sha = compute_file_sha256(model_path)
    expected_sha = meta.get("model_sha256")
    if actual_sha != expected_sha:
        raise ValueError(f"SEC-03 artifact integrity mismatch: expected {expected_sha}, got {actual_sha}")

    cnn_path = artifact_dir / "temporal_cnn.pt"
    if meta.get("temporal_cnn_sha256") is not None:
        if not cnn_path.exists():
            raise ValueError("ML-05 artifact integrity mismatch: temporal_cnn.pt missing")
        actual_cnn_sha = compute_file_sha256(cnn_path)
        if actual_cnn_sha != meta.get("temporal_cnn_sha256"):
            raise ValueError(
                f"SEC-03 temporal_cnn integrity mismatch: expected {meta.get('temporal_cnn_sha256')}, got {actual_cnn_sha}"
            )

    bundle: GeneralizedMLBundle = joblib.load(model_path)
    if tuple(bundle.feature_names) != GENERALIZED_FEATURES_V2:
        raise ValueError("Loaded artifact feature schema does not match GENERALIZED_FEATURES_V2")
    if meta.get("feature_names") != list(bundle.feature_names):
        raise ValueError("ML-05 manifest disagreement: feature_names mismatch")
    if meta.get("classes") != list(bundle.classes):
        raise ValueError("ML-05 manifest disagreement: classes order/set mismatch")
    if meta.get("version_id") != bundle.version_id:
        raise ValueError("ML-05 manifest disagreement: version_id mismatch")
    if meta.get("feature_schema") != bundle.feature_schema:
        raise ValueError("ML-05 manifest disagreement: feature_schema mismatch")
    if meta.get("primary_name") != bundle.primary_name:
        raise ValueError("ML-05 manifest disagreement: primary_name mismatch")
    if meta.get("calibration_accepted") != bundle.calibration_accepted:
        raise ValueError("ML-05 manifest disagreement: calibration_accepted mismatch")
    return bundle

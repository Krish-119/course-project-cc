"""CPU Isolation Forest detector (8-d healthy windows) + MAD head-to-head comparator (docs/05)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from .mad import DETECTOR_FEATURES, RobustMADDetector, SLIWindow


class IsolationForestDetector:
    """Unsupervised CPU IsolationForest trained strictly on healthy 8-d windows."""

    def __init__(
        self,
        n_estimators: int = 100,
        contamination: float = 0.02,
        random_state: int = 42,
    ) -> None:
        self.n_estimators = n_estimators
        self.contamination = contamination
        self.random_state = random_state
        self.scaler = StandardScaler()
        self.model = IsolationForest(
            n_estimators=n_estimators,
            max_samples="auto",
            contamination=contamination,
            random_state=random_state,
            n_jobs=1,
        )
        self.is_fitted: bool = False
        self.healthy_raw_low: float = -0.25
        self.healthy_raw_high: float = 0.25
        self.train_window_count: int = 0

    @staticmethod
    def vectorize(metrics: dict[str, float]) -> np.ndarray:
        return np.array([float(metrics.get(f, 0.0)) for f in DETECTOR_FEATURES], dtype=np.float64)

    def fit(self, healthy_windows: list[dict[str, float]]) -> "IsolationForestDetector":
        if len(healthy_windows) < 10:
            raise ValueError("IsolationForestDetector requires at least 10 healthy windows to fit")
        X = np.vstack([self.vectorize(w) for w in healthy_windows])
        X_scaled = self.scaler.fit_transform(X)
        self.model.fit(X_scaled)
        raw_scores = self.model.decision_function(X_scaled)
        # In sklearn IsolationForest, decision_function == 0.0 is the exact contamination boundary
        # (predict(x) == -1 iff decision_function(x) < 0.0).
        self.healthy_raw_low = 0.0
        self.healthy_raw_high = float(max(np.median(raw_scores), 0.05))
        self.train_window_count = len(healthy_windows)
        self.is_fitted = True
        return self

    def score(self, metrics: dict[str, float]) -> float:
        """Return clipped anomaly score in [0.0, 1.0] (0.65 aligns with sklearn decision boundary raw=0.0)."""
        if not self.is_fitted:
            raise RuntimeError("IsolationForestDetector must be fit before scoring")
        x = self.vectorize(metrics).reshape(1, -1)
        x_scaled = self.scaler.transform(x)
        raw = float(self.model.decision_function(x_scaled)[0])
        span = max(self.healthy_raw_high, 0.05)
        if raw >= 0.0:
            # Map [healthy_raw_high -> 0.0, 0.0 -> 0.65]
            normalized = 0.65 * (self.healthy_raw_high - raw) / span
        else:
            # Map [0.0 -> 0.65, -span -> 1.0]
            normalized = 0.65 + 0.35 * (-raw / span)
        return round(float(np.clip(normalized, 0.0, 1.0)), 4)

    def save(self, artifact_path: str | Path) -> dict[str, Any]:
        """Save joblib artifact + SHA-256 manifest."""
        path = Path(artifact_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest = {
            "algorithm": "IsolationForest",
            "features": list(DETECTOR_FEATURES),
            "n_estimators": self.n_estimators,
            "contamination": self.contamination,
            "random_state": self.random_state,
            "train_window_count": self.train_window_count,
            "artifact_path": str(path),
            "artifact_sha256": sha,
        }
        manifest_path = path.with_suffix(".manifest.json")
        manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        return manifest

    @classmethod
    def load(cls, artifact_path: str | Path, expected_sha256: str | None = None) -> "IsolationForestDetector":
        path = Path(artifact_path)
        if expected_sha256 is not None:
            actual = hashlib.sha256(path.read_bytes()).hexdigest()
            if actual != expected_sha256:
                raise ValueError(f"SHA-256 mismatch for {path}: expected {expected_sha256}, got {actual}")
        obj = joblib.load(path)
        if not isinstance(obj, cls):
            raise TypeError(f"Expected {cls.__name__}, loaded {type(obj).__name__}")
        return obj


def _binary_metrics(y_true: list[bool], y_pred: list[bool]) -> dict[str, float | int]:
    tp = sum(1 for yt, yp in zip(y_true, y_pred) if yt and yp)
    fp = sum(1 for yt, yp in zip(y_true, y_pred) if (not yt) and yp)
    tn = sum(1 for yt, yp in zip(y_true, y_pred) if (not yt) and (not yp))
    fn = sum(1 for yt, yp in zip(y_true, y_pred) if yt and (not yp))
    prec = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
    }


def compare_mad_vs_isolation_forest(
    labeled_windows: list[tuple[SLIWindow, bool]],
    mad_detector: RobustMADDetector,
    if_detector: IsolationForestDetector,
    mad_threshold: float = 3.5,
    if_threshold: float = 0.65,
) -> dict[str, Any]:
    """Evaluate Robust MAD and Isolation Forest side-by-side on identical labeled windows."""
    y_true = [bool(label) for _, label in labeled_windows]
    mad_preds: list[bool] = []
    if_preds: list[bool] = []
    for win, _ in labeled_windows:
        mad_z, _ = mad_detector.score_window(win)
        if_s = if_detector.score(win.metrics)
        mad_preds.append(mad_z >= mad_threshold)
        if_preds.append(if_s >= if_threshold)
    return {
        "n_windows": len(labeled_windows),
        "mad": _binary_metrics(y_true, mad_preds),
        "isolation_forest": _binary_metrics(y_true, if_preds),
    }

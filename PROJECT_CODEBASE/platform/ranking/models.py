"""Learned mechanism rankers: L2 Logistic Regression (primary) & HistGBDT (ablation comparator)."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.model_selection import GroupKFold
from sklearn.preprocessing import StandardScaler

from .schema import ACTIONABLE_MECHANISMS, FEATURE_NAMES_V1


@dataclass(frozen=True)
class TrainingPairRow:
    """Single leak-free `(component, mechanism)` training example scoped to one incident episode."""

    episode_id: str
    mechanism_id: str
    features_18d: np.ndarray
    is_positive: int  # 1 if true originating (component, mechanism), else 0


class MechanismLogisticModel:
    """
    Primary learned ranker: per-mechanism L2-regularized LogisticRegression
    (`class_weight='balanced'`, grouped CV over C in {0.01, 0.1, 0.5, 1.0, 5.0}).
    Produces exact linear feature attributions `w_i * x_i` and <1ms CPU inference.
    """

    algorithm: str = "L2LogisticRegression"

    def __init__(self, version_id: str = "logreg_v1_untrained") -> None:
        self.version_id = version_id
        self.feature_schema = "feature_schema_v1"
        self.models: dict[str, LogisticRegression] = {}
        self.scalers: dict[str, StandardScaler] = {}
        self.best_c_by_mech: dict[str, float] = {}
        self.val_metrics: dict[str, Any] = {}
        self.hyperparams: dict[str, Any] = {}

    def fit(
        self,
        rows: list[TrainingPairRow],
        c_grid: tuple[float, ...] = (0.01, 0.1, 0.5, 1.0, 5.0),
        n_splits: int = 4,
    ) -> "MechanismLogisticModel":
        """Train per-mechanism L2 logistic models with strict episode-level GroupKFold CV."""
        if not rows:
            raise ValueError("Cannot train MechanismLogisticModel on empty dataset")

        by_mech: dict[str, list[TrainingPairRow]] = {m: [] for m in ACTIONABLE_MECHANISMS}
        for r in rows:
            if r.mechanism_id in by_mech:
                by_mech[r.mechanism_id].append(r)

        cv_summary: dict[str, Any] = {}
        for mech, mrows in by_mech.items():
            if not mrows:
                continue
            X = np.vstack([r.features_18d for r in mrows]).astype(np.float64)
            y = np.asarray([int(r.is_positive) for r in mrows], dtype=np.int32)
            groups = np.asarray([r.episode_id for r in mrows])
            if len(np.unique(y)) < 2:
                continue

            unique_groups = np.unique(groups)
            effective_splits = min(n_splits, len(unique_groups))
            best_c = c_grid[0]
            best_score = -1.0

            if effective_splits >= 2:
                gkf = GroupKFold(n_splits=effective_splits)
                for c_val in c_grid:
                    fold_scores: list[float] = []
                    for tr_idx, va_idx in gkf.split(X, y, groups):
                        if len(np.unique(y[tr_idx])) < 2 or len(np.unique(y[va_idx])) < 2:
                            continue
                        scaler = StandardScaler()
                        X_tr = scaler.fit_transform(X[tr_idx])
                        X_va = scaler.transform(X[va_idx])
                        clf = LogisticRegression(
                            C=c_val,
                            solver="lbfgs",
                            class_weight="balanced",
                            max_iter=500,
                            random_state=42,
                        )
                        clf.fit(X_tr, y[tr_idx])
                        preds = clf.predict(X_va)
                        tp = int(np.sum((y[va_idx] == 1) & (preds == 1)))
                        fp = int(np.sum((y[va_idx] == 0) & (preds == 1)))
                        fn = int(np.sum((y[va_idx] == 1) & (preds == 0)))
                        f1 = (2 * tp / (2 * tp + fp + fn)) if (2 * tp + fp + fn) > 0 else 0.0
                        fold_scores.append(f1)
                    mean_f1 = float(np.mean(fold_scores)) if fold_scores else 0.0
                    if mean_f1 > best_score:
                        best_score = mean_f1
                        best_c = c_val
            else:
                best_c = 1.0
                best_score = 0.0

            final_scaler = StandardScaler()
            X_scaled = final_scaler.fit_transform(X)
            final_clf = LogisticRegression(
                C=best_c,
                solver="lbfgs",
                class_weight="balanced",
                max_iter=500,
                random_state=42,
            )
            final_clf.fit(X_scaled, y)
            self.scalers[mech] = final_scaler
            self.models[mech] = final_clf
            self.best_c_by_mech[mech] = best_c
            cv_summary[mech] = {
                "best_C": best_c,
                "group_cv_f1": round(best_score, 4),
                "n_rows": len(mrows),
                "n_positives": int(np.sum(y == 1)),
                "n_episodes": int(len(unique_groups)),
            }

        self.hyperparams = {"c_grid": list(c_grid), "best_c_by_mech": self.best_c_by_mech, "class_weight": "balanced"}
        self.val_metrics = {"per_mechanism_group_cv": cv_summary}
        return self

    def decision_function(self, mechanism_id: str, vec_18d: np.ndarray) -> float:
        clf = self.models.get(mechanism_id)
        scaler = self.scalers.get(mechanism_id)
        if clf is None or scaler is None:
            return -5.0
        x_s = scaler.transform(vec_18d.reshape(1, -1))
        return float(clf.decision_function(x_s)[0])

    def linear_contributions(self, mechanism_id: str, vec_18d: np.ndarray) -> dict[str, float]:
        clf = self.models.get(mechanism_id)
        scaler = self.scalers.get(mechanism_id)
        if clf is None or scaler is None:
            return {}
        x_s = scaler.transform(vec_18d.reshape(1, -1))[0]
        weights = clf.coef_[0]
        contribs = {
            name: round(float(weights[i] * x_s[i]), 4)
            for i, name in enumerate(FEATURE_NAMES_V1)
            if abs(float(weights[i] * x_s[i])) > 1e-4
        }
        return dict(sorted(contribs.items(), key=lambda kv: abs(kv[1]), reverse=True))

    def save(self, artifact_path: str | Path) -> dict[str, Any]:
        """Save joblib artifact + SHA-256 manifest."""
        path = Path(artifact_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        self.version_id = f"logreg_v1_sha256_{sha[:8]}"
        joblib.dump(self, path)
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest = {
            "model_version_id": self.version_id,
            "algorithm": self.algorithm,
            "feature_schema": self.feature_schema,
            "artifact_uri": str(path),
            "artifact_sha256": sha,
            "hyperparams_json": self.hyperparams,
            "val_metrics_json": self.val_metrics,
        }
        path.with_suffix(".manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        return manifest


class MechanismHistGBDTModel:
    """Nonlinear ablation comparator: HistGradientBoostingClassifier (docs/05 §5.1)."""

    algorithm: str = "HistGradientBoostingClassifier"

    def __init__(self, version_id: str = "histgbdt_v1_untrained") -> None:
        self.version_id = version_id
        self.feature_schema = "feature_schema_v1"
        self.models: dict[str, HistGradientBoostingClassifier] = {}
        self.val_metrics: dict[str, Any] = {}
        self.hyperparams: dict[str, Any] = {
            "max_depth": 3,
            "max_iter": 80,
            "learning_rate": 0.08,
            "min_samples_leaf": 4,
            "random_state": 42,
        }

    def fit(self, rows: list[TrainingPairRow]) -> "MechanismHistGBDTModel":
        if not rows:
            raise ValueError("Cannot train MechanismHistGBDTModel on empty dataset")
        by_mech: dict[str, list[TrainingPairRow]] = {m: [] for m in ACTIONABLE_MECHANISMS}
        for r in rows:
            if r.mechanism_id in by_mech:
                by_mech[r.mechanism_id].append(r)

        summary: dict[str, Any] = {}
        for mech, mrows in by_mech.items():
            if not mrows:
                continue
            X = np.vstack([r.features_18d for r in mrows]).astype(np.float64)
            y = np.asarray([int(r.is_positive) for r in mrows], dtype=np.int32)
            if len(np.unique(y)) < 2:
                continue
            clf = HistGradientBoostingClassifier(
                max_depth=3,
                max_iter=80,
                learning_rate=0.08,
                min_samples_leaf=min(4, max(1, len(mrows) // 4)),
                random_state=42,
            )
            clf.fit(X, y)
            self.models[mech] = clf
            summary[mech] = {"n_rows": len(mrows), "n_positives": int(np.sum(y == 1))}
        self.val_metrics = {"train_summary": summary}
        return self

    def decision_function(self, mechanism_id: str, vec_18d: np.ndarray) -> float:
        clf = self.models.get(mechanism_id)
        if clf is None:
            return -5.0
        return float(clf.decision_function(vec_18d.reshape(1, -1))[0])

    def linear_contributions(self, mechanism_id: str, vec_18d: np.ndarray) -> dict[str, float]:
        # HistGBDT is nonlinear; report top non-zero feature magnitudes transparently
        return {
            name: round(float(vec_18d[i]), 4)
            for i, name in enumerate(FEATURE_NAMES_V1)
            if abs(float(vec_18d[i])) > 1e-4
        }

    def save(self, artifact_path: str | Path) -> dict[str, Any]:
        path = Path(artifact_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        joblib.dump(self, path)
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        self.version_id = f"histgbdt_v1_sha256_{sha[:8]}"
        joblib.dump(self, path)
        sha = hashlib.sha256(path.read_bytes()).hexdigest()
        manifest = {
            "model_version_id": self.version_id,
            "algorithm": self.algorithm,
            "feature_schema": self.feature_schema,
            "artifact_uri": str(path),
            "artifact_sha256": sha,
            "hyperparams_json": self.hyperparams,
            "val_metrics_json": self.val_metrics,
        }
        path.with_suffix(".manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
        return manifest


def load_model_artifact(artifact_path: str | Path, expected_sha256: str | None = None) -> Any:
    """Load a joblib mechanism ranker with optional SHA-256 verification."""
    path = Path(artifact_path)
    if expected_sha256 is not None:
        actual = hashlib.sha256(path.read_bytes()).hexdigest()
        if actual != expected_sha256:
            raise ValueError(f"Model artifact SHA-256 mismatch for {path}")
    return joblib.load(path)

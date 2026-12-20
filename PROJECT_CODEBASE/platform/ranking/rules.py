"""Deterministic Expert Rule Table baseline & shadow fallback (docs/05 §5.1–5.2)."""

from __future__ import annotations

import numpy as np

from .schema import FEATURE_NAMES_V1, M1, M2, M3, M4

# Hand-audited transparent mechanism weights over the exact 18 leak-free features.
# Zero service names, zero release IDs, zero scenario labels.
_EXPERT_WEIGHTS: dict[str, tuple[float, dict[str, float]]] = {
    M1: (
        -2.4,
        {
            "z_pool_acquire_p95": 0.35,
            "pool_vs_sql_ratio": 2.40,
            "pool_saturation_ratio": 1.60,
            "db_conn_headroom_ratio": 0.90,
            "z_log_pool_timeout_rate": 0.28,
            "z_local_error_rate": 0.12,
            "if_multivariate_score": 0.45,
            "db_lock_waiters_norm": -3.20,
            "z_sql_exec_p95": -0.25,
            "child_wait_ratio": -1.00,
            "mechanism_contradiction_penalty": -2.50,
        },
    ),
    M2: (
        -2.6,
        {
            "z_local_self_time_p95": 0.32,
            "z_local_error_rate": 0.22,
            "z_log_handler_err_rate": 0.30,
            "recent_release_flag": 0.40,  # Low standalone weight so C3 decoys do NOT win!
            "release_x_local_anom": 0.65,
            "if_multivariate_score": 0.45,
            "child_wait_ratio": -2.40,
            "z_pool_acquire_p95": -0.15,
            "db_lock_waiters_norm": -1.50,
            "mechanism_contradiction_penalty": -2.40,
        },
    ),
    M3: (
        -2.5,
        {
            "z_local_self_time_p95": 0.36,
            "if_multivariate_score": 1.60,
            "z_log_handler_err_rate": 0.16,
            "recent_release_flag": -1.60,
            "release_x_local_anom": -0.40,
            "z_pool_acquire_p95": -0.25,
            "pool_saturation_ratio": -1.20,
            "child_wait_ratio": -2.20,
            "db_lock_waiters_norm": -2.00,
            "mechanism_contradiction_penalty": -2.20,
        },
    ),
    M4: (
        -2.3,
        {
            "db_lock_waiters_norm": 3.40,
            "z_sql_exec_p95": 0.36,
            "z_log_lock_timeout_rate": 0.30,
            "if_multivariate_score": 0.40,
            "pool_vs_sql_ratio": -1.80,
            "z_pool_acquire_p95": -0.15,
            "mechanism_contradiction_penalty": -2.40,
        },
    ),
}


class ExpertRuleRanker:
    """Deterministic non-ML baseline & shadow fallback ranker (zero training required)."""

    version_id: str = "expert_rules_v1"
    algorithm: str = "DeterministicExpertRules"

    def __init__(self) -> None:
        self._weight_vectors: dict[str, np.ndarray] = {}
        self._biases: dict[str, float] = {}
        for mech, (bias, wmap) in _EXPERT_WEIGHTS.items():
            vec = np.array([wmap.get(name, 0.0) for name in FEATURE_NAMES_V1], dtype=np.float64)
            self._weight_vectors[mech] = vec
            self._biases[mech] = bias

    def decision_function(self, mechanism_id: str, vec_18d: np.ndarray) -> float:
        w = self._weight_vectors.get(mechanism_id)
        if w is None:
            return -5.0
        return float(np.dot(w, vec_18d) + self._biases[mechanism_id])

    def linear_contributions(self, mechanism_id: str, vec_18d: np.ndarray) -> dict[str, float]:
        w = self._weight_vectors.get(mechanism_id)
        if w is None:
            return {}
        contribs = {
            name: round(float(w[i] * vec_18d[i]), 4)
            for i, name in enumerate(FEATURE_NAMES_V1)
            if abs(float(w[i] * vec_18d[i])) > 1e-4
        }
        return dict(sorted(contribs.items(), key=lambda kv: abs(kv[1]), reverse=True))

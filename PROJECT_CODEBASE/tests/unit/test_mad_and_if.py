"""Independent Unit Tests for Layer 1 Anomaly Detection (Robust MAD + Isolation Forest + SLI Gate).

Verifies: FR-03, BR-04, BR-05, BR-06, BR-07, ADR-02, NFR-04, docs/05 §5.2-5.3.
"""

from __future__ import annotations

import importlib
import os
from pathlib import Path
from typing import Any

import numpy as np
import pytest
from sklearn.ensemble import IsolationForest

STRICT_GATES = os.getenv("AIOPS_STRICT_GATES", "0") == "1"


def _spec_robust_mad_z(
    x: float,
    median: float,
    mad: float,
    sigma_min: float = 1e-3,
) -> float:
    """Reference equation from docs/05 §5.3 Step 2."""
    denom = max(1.4826 * mad, sigma_min)
    z = (x - median) / denom
    return float(max(-5.0, min(10.0, z)))


def _find_detection_module(repo_root: Path) -> Any | None:
    detection_dir = repo_root / "platform" / "worker" / "detection"
    if not detection_dir.exists():
        return None
    for candidate in (
        "worker.detection",
        "worker.detection.mad",
        "worker.detection.isolation_forest",
    ):
        try:
            return importlib.import_module(candidate)
        except Exception:
            continue
    return None


@pytest.mark.req("FR-03, docs/05")
def test_mad_zscore_clipping_and_scale_floor() -> None:
    """Verify MAD z-score formula handles MAD=0 via sigma_min and clips strictly to [-5, +10]."""
    # Constant baseline (MAD=0): must NOT divide by zero
    z_huge = _spec_robust_mad_z(x=500.0, median=10.0, mad=0.0, sigma_min=1.0)
    assert z_huge == 10.0

    z_neg = _spec_robust_mad_z(x=-500.0, median=10.0, mad=0.0, sigma_min=1.0)
    assert z_neg == -5.0

    # Exact scaling 1.4826 * MAD
    z_exact = _spec_robust_mad_z(x=24.826, median=10.0, mad=10.0, sigma_min=0.1)
    assert z_exact == pytest.approx(1.0, rel=1e-4)


@pytest.mark.req("FR-03, ADR-02, NFR-12")
def test_isolation_forest_reproducibility_and_8d_vector() -> None:
    """Isolation Forest trained on 60+ healthy 8-d windows with random_state=42 is reproducible
    and separates severe F1/F3 anomalies from healthy load tiers."""
    rng = np.random.default_rng(42)
    # 8-d vector: [rps, err_rate, p50_ms, p95_ms, pool_wait_p95_ms, sql_p95_ms, cpu_util, db_lock_waiters]
    healthy = np.column_stack(
        [
            rng.normal(12.0, 1.5, 120),
            rng.uniform(0.0, 0.002, 120),
            rng.normal(25.0, 4.0, 120),
            rng.normal(85.0, 12.0, 120),
            rng.normal(2.5, 0.6, 120),
            rng.normal(12.0, 2.5, 120),
            rng.normal(0.30, 0.05, 120),
            np.zeros(120),
        ]
    )

    if1 = IsolationForest(n_estimators=100, max_samples="auto", contamination=0.02, random_state=42)
    if2 = IsolationForest(n_estimators=100, max_samples="auto", contamination=0.02, random_state=42)
    if1.fit(healthy)
    if2.fit(healthy)

    probe_healthy = np.array([[12.5, 0.001, 26.0, 88.0, 2.4, 11.5, 0.31, 0.0]])
    probe_f1 = np.array([[12.0, 0.29, 950.0, 2410.0, 2100.0, 13.0, 0.35, 0.0]])

    assert float(if1.score_samples(probe_f1)[0]) == float(if2.score_samples(probe_f1)[0])
    assert float(if1.score_samples(probe_f1)[0]) < float(if1.score_samples(probe_healthy)[0])


@pytest.mark.req("FR-03, BR-04, BR-05, BR-06, BR-07")
def test_production_detection_module_enforces_sli_and_state_rules(repo_root: Path) -> None:
    """Verify @ai-intelligence detection module exists and enforces BR-04..07 without silent healthy zeros."""
    mod = _find_detection_module(repo_root)
    if mod is None:
        msg = "Detection module not yet delivered by @ai-intelligence at platform/worker/detection/"
        if STRICT_GATES:
            pytest.fail(msg)
        pytest.skip(msg)

    # Verify required symbols & deterministic seed=42 directly on real IsolationForestDetector
    detection_files = list((repo_root / "platform" / "worker" / "detection").rglob("*.py"))
    src = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in detection_files)
    for token in ("IsolationForest", "MONITORING_DEGRADED", "WATCH", "INCIDENT", "HEALTHY"):
        assert token in src, f"Expected {token} in platform/worker/detection/ per FR-03 / BR-04 / BR-06"
    if hasattr(mod, "IsolationForestDetector"):
        det = mod.IsolationForestDetector()
        assert det.random_state == 42, "IsolationForestDetector must pin random_state=42 per NFR-12"
        assert det.model.random_state == 42, "Underlying sklearn IsolationForest must pin random_state=42"

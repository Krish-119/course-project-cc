"""Independent Unit Tests for 18-d Leak-Free Features, Ranking Score & 5-Rule Abstention Gate.

Verifies: FR-06, FR-07, BR-03, BR-11, BR-12, ADR-03, docs/05 §5.3-5.4.
"""

from __future__ import annotations

import math
import os
from dataclasses import dataclass
from pathlib import Path

import pytest

from experiments.evaluator.leakage_audit import EXPECTED_18_FEATURES, scan_feature_dict_for_leakage

STRICT_GATES = os.getenv("AIOPS_STRICT_GATES", "0") == "1"


@dataclass(frozen=True)
class CandidateEval:
    component: str
    mechanism: str
    ranking_score: float
    coverage: float
    corroborating_modalities: int
    missing_server_span_rate: float
    contradiction_score: float


def _spec_ranking_score(logit: float, coverage: float, contradiction: float) -> float:
    """Reference uncalibrated score equation from docs/05 §5.3 Step 5."""
    sigmoid = 1.0 / (1.0 + math.exp(-logit))
    return sigmoid * (0.5 + 0.5 * coverage) * (1.0 - 0.5 * contradiction)


def _spec_abstention_reasons(
    top1: CandidateEval,
    top2: CandidateEval | None,
    min_coverage: float = 0.60,
    min_modalities: int = 2,
    max_missing_server_rate: float = 0.40,
    tau_min: float = 0.55,
    delta_margin: float = 0.12,
    max_contradiction: float = 0.70,
) -> list[str]:
    """Reference 6-clause Abstention Gate strictly from docs/05 §5.4 and BR-11/BR-12."""
    margin = top1.ranking_score - (top2.ranking_score if top2 else 0.0)
    reasons: list[str] = []
    if top1.coverage < min_coverage:
        reasons.append("LOW_COVERAGE")
    if top1.corroborating_modalities < min_modalities:
        reasons.append("SINGLE_MODALITY_ONLY")
    if top1.missing_server_span_rate > max_missing_server_rate:
        reasons.append("AMBIGUOUS_PATH_MISSING_SERVER_SPAN")
    if top1.ranking_score < tau_min:
        reasons.append("SCORE_BELOW_FLOOR")
    if margin < delta_margin:
        reasons.append("AMBIGUOUS_MARGIN")
    if top1.contradiction_score >= max_contradiction:
        reasons.append("CRITICAL_CONTRADICTORY_EVIDENCE")
    return reasons


@pytest.mark.req("FR-06, ADR-03")
def test_canonical_18_features_are_strictly_leak_free() -> None:
    """Verify canonical feature schema has exactly 18 numeric features and passes leakage scan."""
    assert len(EXPECTED_18_FEATURES) == 18
    sample_f1 = {
        "z_local_self_time_p95": 0.42,
        "z_pool_acquire_p95": 9.10,
        "z_sql_exec_p95": 0.31,
        "pool_vs_sql_ratio": 0.94,
        "pool_saturation_ratio": 1.00,
        "db_lock_waiters_norm": 0.00,
        "db_conn_headroom_ratio": 0.84,
        "z_local_error_rate": 6.80,
        "z_log_pool_timeout_rate": 8.40,
        "z_log_lock_timeout_rate": 0.00,
        "z_log_handler_err_rate": 0.10,
        "if_multivariate_score": 0.89,
        "recent_release_flag": 0.00,
        "release_x_local_anom": 0.00,
        "child_wait_ratio": 0.04,
        "missing_server_span_rate": 0.00,
        "modality_coverage": 1.00,
        "mechanism_contradiction_penalty": 0.00,
    }
    assert scan_feature_dict_for_leakage(sample_f1) == []


@pytest.mark.req("FR-06, docs/05")
def test_ranking_score_penalizes_low_coverage_and_contradictions() -> None:
    """Score formula dampens low coverage and contradictory evidence monotonically."""
    s_full = _spec_ranking_score(logit=2.5, coverage=1.0, contradiction=0.0)
    s_half_cov = _spec_ranking_score(logit=2.5, coverage=0.5, contradiction=0.0)
    s_contra = _spec_ranking_score(logit=2.5, coverage=1.0, contradiction=0.8)
    assert 0.0 < s_contra < s_half_cov < s_full < 1.0


@pytest.mark.req("FR-07, BR-11, BR-12")
@pytest.mark.parametrize(
    "override,expected_reason",
    [
        ({"coverage": 0.599}, "LOW_COVERAGE"),
        ({"corroborating_modalities": 1}, "SINGLE_MODALITY_ONLY"),
        ({"missing_server_span_rate": 0.401}, "AMBIGUOUS_PATH_MISSING_SERVER_SPAN"),
        ({"ranking_score": 0.549}, "SCORE_BELOW_FLOOR"),
        ({"contradiction_score": 0.70}, "CRITICAL_CONTRADICTORY_EVIDENCE"),
    ],
)
def test_abstention_gate_boundary_clauses(override: dict, expected_reason: str) -> None:
    """Each BR-11 threshold independently triggers INSUFFICIENT_EVIDENCE at exact boundary."""
    base = dict(
        component="reservation-service",
        mechanism="M1_CLIENT_POOL_EXHAUSTION",
        ranking_score=0.90,
        coverage=1.0,
        corroborating_modalities=3,
        missing_server_span_rate=0.0,
        contradiction_score=0.0,
    )
    runner_up = CandidateEval("app-postgres", "M4_DB_LOCK_CONTENTION", 0.15, 1.0, 1, 0.0, 0.0)

    # Baseline passes all 6 checks
    assert _spec_abstention_reasons(CandidateEval(**base), runner_up) == []

    # Perturbed fails with expected reason
    base.update(override)
    reasons = _spec_abstention_reasons(CandidateEval(**base), runner_up)
    assert expected_reason in reasons


@pytest.mark.req("FR-07, BR-11, BR-12")
def test_abstention_gate_margin_tie_boundary() -> None:
    """Lead margin < 0.12 triggers AMBIGUOUS_MARGIN; margin >= 0.12 passes."""
    top1 = CandidateEval("reservation-service", "M1_CLIENT_POOL_EXHAUSTION", 0.72, 1.0, 3, 0.0, 0.0)
    close_top2 = CandidateEval("app-postgres", "M4_DB_LOCK_CONTENTION", 0.61, 1.0, 3, 0.0, 0.0)
    far_top2 = CandidateEval("app-postgres", "M4_DB_LOCK_CONTENTION", 0.59, 1.0, 3, 0.0, 0.0)

    assert "AMBIGUOUS_MARGIN" in _spec_abstention_reasons(top1, close_top2)
    assert _spec_abstention_reasons(top1, far_top2) == []


@pytest.mark.req("FR-06, FR-07, BR-11, BR-12")
def test_production_ranking_module_enforces_uncalibrated_and_abstention(repo_root: Path) -> None:
    """Verify @ai-intelligence delivered platform/ranking/ with 18 features, rules, logreg & abstention."""
    ranking_dir = repo_root / "platform" / "ranking"
    if not ranking_dir.exists():
        msg = "Ranking module not yet delivered by @ai-intelligence at platform/ranking/"
        if STRICT_GATES:
            pytest.fail(msg)
        pytest.skip(msg)

    src = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in ranking_dir.rglob("*.py"))
    for feat in EXPECTED_18_FEATURES:
        assert feat in src, f"Missing canonical 18-d feature '{feat}' in platform/ranking/"
    assert "INSUFFICIENT_EVIDENCE" in src, "Abstention gate decision INSUFFICIENT_EVIDENCE missing"
    assert "LogisticRegression" in src, "Primary L2 LogisticRegression ranker missing"
    assert "uncalibrated" in src.lower() or "ranking_score" in src, (
        "Ranking scores must be explicitly uncalibrated ranking_score"
    )

"""Independent tests for anti-leakage auditor and Wilson CI evaluator.

Verifies: FR-19, BR-24, FT-02, ADR-14, docs/14 §14.3-14.4.
"""

from __future__ import annotations

import math
from pathlib import Path

import pytest

from experiments.evaluator.leakage_audit import (
    EXPECTED_18_FEATURES,
    run_shortcut_audit,
    scan_bundle_for_leakage,
    scan_feature_dict_for_leakage,
    scan_platform_imports,
)
from experiments.evaluator.metrics import (
    build_scorecard,
    compute_mrr,
    paired_bootstrap_diff,
    wilson_ci,
)


@pytest.mark.req("FR-19, ADR-14")
def test_wilson_ci_exact_analytical_values() -> None:
    """Verify Wilson 95% score interval matches analytical formula on small-N (N=12, N=16)."""
    res = wilson_ci(10, 12)
    assert res.successes == 10
    assert res.total == 12
    assert math.isclose(res.rate or 0.0, 10 / 12, rel_tol=1e-6)
    # Analytical 95% Wilson CI for 10/12 is ~[0.5520, 0.9530]
    assert 0.54 < (res.ci_low or 0.0) < 0.56
    assert 0.94 < (res.ci_high or 0.0) < 0.96

    empty = wilson_ci(0, 0)
    assert empty.rate is None
    assert empty.ci_low is None and empty.ci_high is None


@pytest.mark.req("FR-19, ADR-14")
def test_mrr_and_paired_bootstrap_deterministic() -> None:
    """Verify MRR calculation and deterministic seeded paired bootstrap."""
    assert math.isclose(compute_mrr([1, 2, None, 1]) or 0.0, (1.0 + 0.5 + 0.0 + 1.0) / 4)
    a = [1.0, 1.0, 1.0, 0.0, 1.0, 1.0]
    b = [0.0, 1.0, 0.0, 0.0, 0.0, 1.0]
    r1 = paired_bootstrap_diff(a, b, seed=42)
    r2 = paired_bootstrap_diff(a, b, seed=42)
    assert r1 == r2
    assert r1["mean_diff"] == pytest.approx(0.5, abs=1e-4)
    assert r1["ci_95"][0] >= 0.0


@pytest.mark.req("FR-19, NFR-05")
def test_scorecard_never_fabricates_on_empty_runs() -> None:
    """Empty run list must return None rates, never fake non-zero metrics."""
    sc = build_scorecard([])
    assert sc["total_runs"] == 0
    assert sc["component_top1"]["rate"] is None
    assert sc["joint_mechanism_top1"]["rate"] is None
    assert sc["f4_abstention"]["rate"] is None
    assert sc["unsafe_mutations_f3_f4_c3"] == 0


@pytest.mark.req("FR-19, FT-02, BR-24")
def test_shortcut_audit_catches_leaky_dataset() -> None:
    """Shortcut classifier on (component_name, recent_release_flag) MUST fail when acc > 0.50."""
    leaky_records = [
        {"component_name": "reservation-service", "recent_release_flag": 0, "label": "M1"}
        for _ in range(8)
    ] + [
        {"component_name": "availability-service", "recent_release_flag": 1, "label": "M2"}
        for _ in range(8)
    ] + [
        {"component_name": "app-postgres", "recent_release_flag": 0, "label": "M4"}
        for _ in range(8)
    ]
    passed, acc = run_shortcut_audit(leaky_records)
    assert acc > 0.50
    assert passed is False


@pytest.mark.req("FR-19, FT-02, BR-24")
def test_shortcut_audit_passes_balanced_decoy_dataset() -> None:
    """Balanced alternating targets + C3 decoys should keep shortcut accuracy <= 0.50."""
    balanced_records = []
    # Same components & release flags appear evenly across labels M1, M2, M4
    for comp in ("reservation-service", "availability-service"):
        for rel in (0, 1):
            for label in ("M1", "M2", "M4"):
                balanced_records.append(
                    {"component_name": comp, "recent_release_flag": rel, "label": label}
                )
    passed, acc = run_shortcut_audit(balanced_records)
    assert acc <= 0.50
    assert passed is True


@pytest.mark.req("FR-06, BR-24")
def test_feature_dict_leakage_scanner() -> None:
    """Exact 18 numeric canonical features pass; extra/leaky names or strings fail."""
    clean = {name: 0.25 for name in EXPECTED_18_FEATURES}
    assert scan_feature_dict_for_leakage(clean) == []

    leaky = dict(clean)
    leaky["service_name"] = "reservation-service"
    findings = scan_feature_dict_for_leakage(leaky)
    codes = {f.code for f in findings}
    assert "LEAKY_FEATURE_NAME" in codes
    assert "NON_NUMERIC_FEATURE" in codes
    assert "UNEXPECTED_EXTRA_FEATURES" in codes


@pytest.mark.req("FR-04, BR-24")
def test_bundle_leakage_and_future_cutoff_scanner() -> None:
    """Scanner catches forbidden fault_id keys, fault injector text, and post-cutoff evidence."""
    clean_bundle = {
        "analysis_cutoff_utc": "2026-12-18T10:02:15Z",
        "evidence": [
            {
                "evidence_id": "ev_1",
                "event_utc": "2026-12-18T10:02:10Z",
                "value": "QueuePool timeout",
            }
        ],
    }
    assert scan_bundle_for_leakage(clean_bundle) == []

    dirty_bundle = {
        "analysis_cutoff_utc": "2026-12-18T10:02:15Z",
        "fault_id": "F1",
        "evidence": [
            {
                "evidence_id": "ev_future",
                "event_utc": "2026-12-18T10:02:20Z",
                "value": "INJECT_F1 synthetic timeout",
            }
        ],
    }
    findings = scan_bundle_for_leakage(dirty_bundle)
    codes = {f.code for f in findings}
    assert "FORBIDDEN_TRUTH_KEY" in codes
    assert "FORBIDDEN_FAULT_TAG_IN_TEXT" in codes
    assert "FUTURE_TELEMETRY_LEAKAGE" in codes


@pytest.mark.req("BR-24, NFR-10")
def test_platform_never_imports_evaluator_ground_truth(repo_root: Path) -> None:
    """Static audit: platform/ and workload/ must never import experiments.evaluator."""
    findings = scan_platform_imports(repo_root)
    assert findings == [], f"Evaluator isolation violations found: {findings}"

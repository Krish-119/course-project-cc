"""End-to-end Mechanism Ranker, 5-stage Causal Chain builder & Abstention Gate (docs/05 §5.4)."""

from __future__ import annotations

import math
import sys
from pathlib import Path
from typing import Any, Protocol

import numpy as np

from .features import compute_local_anomaly_z, determine_if_backend, extract_18d_features, generate_legal_pairs
from .rules import ExpertRuleRanker
from .schema import (
    AbstentionPolicy,
    CandidateScore,
    CausalChain,
    DiagnosisResult,
    IfBackend,
    M1,
    M2,
    M3,
    M4,
    M5,
)

if __package__ and __package__.startswith("platform."):
    from platform.context.models import ContextBundle
    from platform.worker.detection.mad import WorkloadConditionedBaseline
    from platform.worker.graph.dependency import analyze_dependency_graph
else:
    _platform_dir = str(Path(__file__).resolve().parents[1])
    if _platform_dir not in sys.path:
        sys.path.insert(0, _platform_dir)
    from context.models import ContextBundle
    from worker.detection.mad import WorkloadConditionedBaseline
    from worker.graph.dependency import analyze_dependency_graph


class RankerModel(Protocol):
    version_id: str

    def decision_function(self, mechanism_id: str, vec_18d: np.ndarray) -> float: ...
    def linear_contributions(self, mechanism_id: str, vec_18d: np.ndarray) -> dict[str, float]: ...


def sigmoid(x: float) -> float:
    if x >= 0:
        z = math.exp(-min(x, 60.0))
        return 1.0 / (1.0 + z)
    z = math.exp(max(x, -60.0))
    return z / (1.0 + z)


def render_deterministic_cause(top1: CandidateScore, bundle: ContextBundle) -> str:
    """Render an evidence-grounded, deterministic probable underlying cause string."""
    f = top1.features_18d
    comp = top1.component
    mech = top1.mechanism
    if mech == M1:
        return (
            f"Client database connection pool exhaustion on {comp}: pool_saturation_ratio="
            f"{f.get('pool_saturation_ratio', 0.0):.2f}, pool_vs_sql_ratio={f.get('pool_vs_sql_ratio', 0.0):.2f}, "
            f"z_pool_acquire_p95={f.get('z_pool_acquire_p95', 0.0):.2f}, while app-postgres retains "
            f"headroom={f.get('db_conn_headroom_ratio', 0.0):.2f} and db_lock_waiters_norm="
            f"{f.get('db_lock_waiters_norm', 0.0):.2f}."
        )
    if mech == M2:
        return (
            f"Recent release regression on {comp}: recent_release_flag={f.get('recent_release_flag', 0.0):.0f}, "
            f"z_local_self_time_p95={f.get('z_local_self_time_p95', 0.0):.2f}, "
            f"z_local_error_rate={f.get('z_local_error_rate', 0.0):.2f}, "
            f"child_wait_ratio={f.get('child_wait_ratio', 0.0):.2f}."
        )
    if mech == M3:
        return (
            f"Localized transient resource/process stall on {comp}: z_local_self_time_p95="
            f"{f.get('z_local_self_time_p95', 0.0):.2f}, if_multivariate_score="
            f"{f.get('if_multivariate_score', 0.0):.2f}, with no recent deployment change."
        )
    if mech == M4:
        return (
            f"Database row-lock contention in {comp}: db_lock_waiters_norm="
            f"{f.get('db_lock_waiters_norm', 0.0):.2f}, z_sql_exec_p95={f.get('z_sql_exec_p95', 0.0):.2f}, "
            f"z_log_lock_timeout_rate={f.get('z_log_lock_timeout_rate', 0.0):.2f}. "
            f"Automated pool enlargement is blocked; DBA/SRE escalation required."
        )
    return "Automated attribution withheld due to ambiguity or missing evidence."


def rank_incident_mechanisms(
    bundle: ContextBundle,
    model: RankerModel | None = None,
    policy: AbstentionPolicy | None = None,
    baseline: WorkloadConditionedBaseline | None = None,
    if_score_by_component: dict[str, float] | None = None,
) -> DiagnosisResult:
    """
    Execute Step 1–5 mechanism ranking over a frozen ContextBundle:
      1. Build NetworkX observed DiGraph and compute downstream propagation dampening gamma(c).
      2. Generate all legal (component, mechanism) pairs (zero pre-filtering to fault targets).
      3. Extract exact 18-d leak-free feature vector per pair.
      4. Score with uncalibrated ranking_score = sigmoid(logit) * (0.5 + 0.5*cov) * (1 - 0.5*contra).
      5. Apply formal 5-rule Abstention Gate (BR-11 / BR-12).
    """
    active_model: RankerModel = model or ExpertRuleRanker()
    rule_comparator = ExpertRuleRanker()
    active_policy = policy or AbstentionPolicy()

    local_z = compute_local_anomaly_z(bundle, baseline=baseline)
    graph_analysis = analyze_dependency_graph(bundle.components, bundle.edges, local_z)
    candidates = generate_legal_pairs(bundle)

    scored: list[CandidateScore] = []
    for comp, mech in candidates:
        gamma = graph_analysis.dampening_by_component.get(comp, 1.0)
        vec, feat_dict, supp_ids, contra, contra_ids, corr_modalities = extract_18d_features(
            component_uid=comp,
            mechanism_id=mech,
            bundle=bundle,
            dampening_factor=gamma,
            baseline=baseline,
            if_score_by_component=if_score_by_component,
        )
        cov = feat_dict["modality_coverage"]

        raw_logit = active_model.decision_function(mech, vec)
        final_score = sigmoid(raw_logit) * (0.5 + 0.5 * cov) * (1.0 - 0.5 * contra)

        rule_logit = rule_comparator.decision_function(mech, vec)
        rule_score = sigmoid(rule_logit) * (0.5 + 0.5 * cov) * (1.0 - 0.5 * contra)
        comp_if_backend = determine_if_backend(comp, bundle, if_score_by_component)

        scored.append(
            CandidateScore(
                rank=1,
                component=comp,
                mechanism=mech,
                ranking_score=round(float(np.clip(final_score, 0.0, 1.0)), 4),
                rule_score=round(float(np.clip(rule_score, 0.0, 1.0)), 4),
                if_backend=comp_if_backend,
                coverage=round(cov, 3),
                corroborating_modalities=corr_modalities,
                contradiction_score=round(contra, 3),
                supporting_evidence_ids=supp_ids,
                contradicting_evidence_ids=contra_ids,
                feature_attributions=active_model.linear_contributions(mech, vec),
                features_18d=feat_dict,
            )
        )

    scored.sort(key=lambda s: (-s.ranking_score, s.component, s.mechanism))
    for i, item in enumerate(scored, start=1):
        item.rank = i

    if not scored:
        cause = "No legal (component, mechanism) candidate pairs available in Context Bundle."
        chain = CausalChain(
            symptom=bundle.trigger_symptom,
            affected_component=bundle.entry_component,
            originating_component=None,
            failure_mechanism=M5,
            probable_underlying_cause=cause,
        )
        return DiagnosisResult(
            decision="INSUFFICIENT_EVIDENCE",
            causal_chain=chain,
            symptom=chain.symptom,
            affected_component=chain.affected_component,
            originating_component=None,
            failure_mechanism=M5,
            probable_underlying_cause=cause,
            abstention_reasons=["NO_CANDIDATE_PAIRS"],
            ranked_candidates=[],
            model_version=active_model.version_id,
            context_digest=bundle.context_digest,
        )

    top1 = scored[0]
    top2 = scored[1] if len(scored) > 1 else None
    margin = round(top1.ranking_score - (top2.ranking_score if top2 else 0.0), 4)
    overall_if_backend: IfBackend = (
        "fitted_isolation_forest"
        if any(c.if_backend == "fitted_isolation_forest" for c in scored)
        else ("heuristic_proxy" if any(c.if_backend == "heuristic_proxy" for c in scored) else "unavailable")
    )

    # Formal 5-rule (6-check) Abstention Gate (docs/05 §5.3, BR-11/BR-12)
    abstention_reasons: list[str] = []
    if top1.coverage < active_policy.min_coverage:
        abstention_reasons.append(f"LOW_COVERAGE({top1.coverage:.2f}<{active_policy.min_coverage:.2f})")
    if top1.corroborating_modalities < active_policy.min_modalities:
        abstention_reasons.append(f"SINGLE_MODALITY_ONLY({top1.corroborating_modalities}<{active_policy.min_modalities})")
    # Missing server-side span ambiguity check (global implicated edges OR top1 component)
    max_missing_rate = max(
        bundle.max_missing_server_span_rate(top1.component),
        bundle.max_missing_server_span_rate(None),
    )
    if max_missing_rate > active_policy.max_missing_server_rate:
        abstention_reasons.append(
            f"AMBIGUOUS_PATH_MISSING_SERVER_SPAN({max_missing_rate:.2f}>{active_policy.max_missing_server_rate:.2f})"
        )
    if top1.ranking_score < active_policy.tau_min:
        abstention_reasons.append(f"SCORE_BELOW_FLOOR({top1.ranking_score:.2f}<{active_policy.tau_min:.2f})")
    if margin < active_policy.delta_margin:
        abstention_reasons.append(f"AMBIGUOUS_MARGIN({margin:.2f}<{active_policy.delta_margin:.2f})")
    if top1.contradiction_score >= active_policy.max_contradiction:
        abstention_reasons.append(
            f"CRITICAL_CONTRADICTORY_EVIDENCE({top1.contradiction_score:.2f}>={active_policy.max_contradiction:.2f})"
        )

    if abstention_reasons:
        cause = "Automated attribution withheld due to ambiguity, contradiction, or insufficient multimodal evidence."
        chain = CausalChain(
            symptom=bundle.trigger_symptom,
            affected_component=bundle.entry_component,
            originating_component=None,
            failure_mechanism=M5,
            probable_underlying_cause=cause,
        )
        return DiagnosisResult(
            decision="INSUFFICIENT_EVIDENCE",
            causal_chain=chain,
            symptom=chain.symptom,
            affected_component=chain.affected_component,
            originating_component=None,
            failure_mechanism=M5,
            probable_underlying_cause=cause,
            if_backend=overall_if_backend,
            abstention_reasons=abstention_reasons,
            ranked_candidates=scored[:5],
            model_version=active_model.version_id,
            context_digest=bundle.context_digest,
        )

    cause = render_deterministic_cause(top1, bundle)
    chain = CausalChain(
        symptom=bundle.trigger_symptom,
        affected_component=bundle.entry_component,
        originating_component=top1.component,
        failure_mechanism=top1.mechanism,
        probable_underlying_cause=cause,
    )
    return DiagnosisResult(
        decision="DIAGNOSED",
        causal_chain=chain,
        symptom=chain.symptom,
        affected_component=chain.affected_component,
        originating_component=top1.component,
        failure_mechanism=top1.mechanism,
        probable_underlying_cause=cause,
        if_backend=top1.if_backend,
        abstention_reasons=[],
        ranked_candidates=scored[:5],
        model_version=active_model.version_id,
        context_digest=bundle.context_digest,
    )

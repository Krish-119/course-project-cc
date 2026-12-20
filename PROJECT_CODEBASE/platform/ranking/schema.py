"""Ranking schemas, 18-d feature contract, and Abstention Policy (docs/05, BR-11/BR-12)."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field

FEATURE_NAMES_V1: tuple[str, ...] = (
    "z_local_self_time_p95",           # f01
    "z_pool_acquire_p95",              # f02
    "z_sql_exec_p95",                  # f03
    "pool_vs_sql_ratio",               # f04
    "pool_saturation_ratio",           # f05
    "db_lock_waiters_norm",            # f06
    "db_conn_headroom_ratio",          # f07
    "z_local_error_rate",              # f08
    "z_log_pool_timeout_rate",         # f09
    "z_log_lock_timeout_rate",         # f10
    "z_log_handler_err_rate",          # f11
    "if_multivariate_score",           # f12
    "recent_release_flag",             # f13
    "release_x_local_anom",            # f14
    "child_wait_ratio",                # f15
    "missing_server_span_rate",        # f16
    "modality_coverage",               # f17
    "mechanism_contradiction_penalty", # f18
)

assert len(FEATURE_NAMES_V1) == 18

M1 = "M1_CLIENT_POOL_EXHAUSTION"
M2 = "M2_RELEASE_REGRESSION"
M3 = "M3_TRANSIENT_RESOURCE_STALL"
M4 = "M4_DB_LOCK_CONTENTION"
M5 = "M5_AMBIGUOUS_DEPENDENCY_PATH"

ACTIONABLE_MECHANISMS: tuple[str, ...] = (M1, M2, M3, M4)
MECHANISM_IDS: tuple[str, ...] = (M1, M2, M3, M4, M5)


class AbstentionPolicy(BaseModel):
    """Formal 5-rule (6-check) Abstention Gate thresholds (docs/05 §5.3, BR-11/BR-12)."""

    min_coverage: float = 0.60
    min_modalities: int = 2
    max_missing_server_rate: float = 0.40
    tau_min: float = 0.55
    delta_margin: float = 0.12
    max_contradiction: float = 0.70


IfBackend = Literal["fitted_isolation_forest", "heuristic_proxy", "unavailable"]


class CandidateScore(BaseModel):
    rank: int = 1
    component: str
    mechanism: str
    ranking_score: float = Field(ge=0.0, le=1.0)
    rule_score: float | None = Field(default=None, ge=0.0, le=1.0)
    score_semantics: Literal["uncalibrated_ranking_score"] = "uncalibrated_ranking_score"
    if_backend: IfBackend = "unavailable"
    coverage: float = Field(ge=0.0, le=1.0)
    corroborating_modalities: int = Field(ge=0)
    contradiction_score: float = Field(ge=0.0, le=1.0)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    contradicting_evidence_ids: list[str] = Field(default_factory=list)
    feature_attributions: dict[str, float] = Field(default_factory=dict)
    features_18d: dict[str, float] = Field(default_factory=dict)


class CausalChain(BaseModel):
    """Strict 5-stage causal chain (docs/05 §5.3)."""

    symptom: str
    affected_component: str
    originating_component: str | None = None
    failure_mechanism: str
    probable_underlying_cause: str


class DiagnosisResult(BaseModel):
    decision: Literal["DIAGNOSED", "INSUFFICIENT_EVIDENCE"]
    causal_chain: CausalChain
    symptom: str
    affected_component: str
    originating_component: str | None = None
    failure_mechanism: str
    probable_underlying_cause: str
    score_semantics: Literal["uncalibrated_ranking_score"] = "uncalibrated_ranking_score"
    if_backend: IfBackend = "unavailable"
    abstention_reasons: list[str] = Field(default_factory=list)
    ranked_candidates: list[CandidateScore] = Field(default_factory=list)
    model_version: str
    context_digest: str

    def to_contract_dict(
        self,
        *,
        analysis_id: str,
        incident_id: str,
        analysis_cutoff_utc: str,
        coverage_summary: dict[str, str],
        job_id: str | None = None,
        duration_ms: int = 0,
        contradictions: list[dict] | None = None,
        agent_investigation: dict | None = None,
        created_at_utc: str | None = None,
    ) -> dict:
        """Emit exact DiagnosisV1 dict matching `contracts/schemas/diagnosis_v1.schema.json`."""
        payload = {
            "schema_version": "1.0",
            "analysis_id": analysis_id,
            "incident_id": incident_id,
            "job_id": job_id,
            "decision": self.decision,
            "causal_chain": self.causal_chain.model_dump(mode="json"),
            "model_version_id": self.model_version,
            "if_backend": self.if_backend,
            "context_digest": self.context_digest,
            "analysis_cutoff_utc": analysis_cutoff_utc,
            "duration_ms": duration_ms,
            "abstention_reasons": list(self.abstention_reasons),
            "coverage_summary": coverage_summary,
            "contradictions": contradictions or [],
            "ranked_candidates": [
                {
                    "rank_pos": c.rank,
                    "component_uid": c.component,
                    "mechanism_id": c.mechanism,
                    "ranking_score": c.ranking_score,
                    "score_semantics": c.score_semantics,
                    "if_backend": c.if_backend,
                    "rule_score": c.rule_score,
                    "coverage": c.coverage,
                    "corroborating_modalities": c.corroborating_modalities,
                    "contradiction_score": c.contradiction_score,
                    "feature_attributions": c.feature_attributions,
                    "supporting_evidence_ids": c.supporting_evidence_ids,
                    "contradicting_evidence_ids": c.contradicting_evidence_ids,
                }
                for c in self.ranked_candidates
            ],
            "agent_investigation": agent_investigation,
        }
        if created_at_utc:
            payload["created_at_utc"] = created_at_utc
        return payload

"""Versioned Pydantic v2 contracts matching contracts/schemas/*.schema.json."""

from __future__ import annotations

from datetime import datetime
import hashlib
import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


def canonical_json_bytes(payload: Any) -> bytes:
    """RFC-8785-style deterministic JSON serialization for hashing and HMAC."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def sha256_hex(payload: Any) -> str:
    raw = payload if isinstance(payload, (bytes, bytearray)) else canonical_json_bytes(payload)
    return hashlib.sha256(raw).hexdigest()


def compute_context_digest(bundle_dict: dict[str, Any]) -> str:
    filtered = {k: v for k, v in bundle_dict.items() if k != "context_digest"}
    return f"sha256:{sha256_hex(filtered)}"


def compute_action_digest(
    *,
    incident_id: str,
    analysis_id: str,
    action_type: str,
    target_namespace: str,
    target_workload: str,
    expected_k8s_uid: str,
    expected_resource_version: str,
    proposed_change_json: dict[str, Any],
) -> str:
    return sha256_hex(
        {
            "incident_id": str(incident_id),
            "analysis_id": str(analysis_id),
            "action_type": action_type,
            "target_namespace": target_namespace,
            "target_workload": target_workload,
            "expected_k8s_uid": expected_k8s_uid,
            "expected_resource_version": expected_resource_version,
            "proposed_change_json": proposed_change_json,
        }
    )


# --- Standard Error Envelope ---


class ErrorDetail(BaseModel):
    code: str
    message: str
    request_id: str
    retryable: bool = False


class ErrorResponse(BaseModel):
    error: ErrorDetail


# --- ContextBundleV1 ---


class WorkloadContextModel(BaseModel):
    offered_rps: float = Field(ge=0)
    load_tier: Literal["low", "med", "high", "out_of_distribution"]
    replicas_by_service: dict[str, int]
    recent_hpa_events: list[dict[str, Any]] = Field(default_factory=list)


class ComponentMetadataModel(BaseModel):
    component_uid: str
    component_type: Literal["service", "database"]
    image_digest: str | None = None
    pool_profile_id: str | None = None
    revision_age_seconds: int | None = None
    pod_restarts_window: int = 0


class DependencyEdgeModel(BaseModel):
    caller: str
    callee: str
    sample_count: int
    error_count: int
    mean_wait_ratio: float
    missing_server_span_rate: float


class EvidenceItemModel(BaseModel):
    evidence_id: str
    group_id: str
    modality: Literal["metric", "log", "trace", "k8s_event", "db_stat"]
    component_uid: str
    measure: str
    unit: str
    value: float | int | str | None = None
    event_utc: datetime
    first_seen_utc: datetime
    source_ref: str
    trace_id: str | None = None


class CoverageItemModel(BaseModel):
    component_uid: str
    modality: Literal["metric", "log", "trace", "db_stat"]
    expected_samples: int
    received_samples: int
    lag_ms: float | None = None
    status: Literal["AVAILABLE", "PARTIAL", "UNAVAILABLE", "STALE"]


class ContradictionModel(BaseModel):
    code: str
    description: str
    supporting_ids: list[str]
    contradicting_ids: list[str]


class ContextBundleV1(BaseModel):
    model_config = ConfigDict(extra="allow")

    schema_version: Literal["1.0"] = "1.0"
    incident_id: str
    app_id: str
    operation: str
    event_onset_estimate_utc: datetime | None = None
    window_start_utc: datetime
    window_end_utc: datetime
    analysis_cutoff_utc: datetime
    observed_at_utc: datetime
    clock_skew_ms: float = 0.0
    trigger_symptom: str
    workload_context: WorkloadContextModel
    baseline_ref: str
    components: list[ComponentMetadataModel]
    edges: list[DependencyEdgeModel]
    evidence: list[EvidenceItemModel]
    coverage: list[CoverageItemModel]
    contradictions: list[ContradictionModel]
    query_failures: list[dict[str, Any]]
    context_digest: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")


# --- DiagnosisV1 ---

MechanismId = Literal[
    "M1_CLIENT_POOL_EXHAUSTION",
    "M2_RELEASE_REGRESSION",
    "M3_TRANSIENT_RESOURCE_STALL",
    "M4_DB_LOCK_CONTENTION",
    "M5_AMBIGUOUS_DEPENDENCY_PATH",
]


class CausalChainModel(BaseModel):
    symptom: str
    affected_component: str
    originating_component: str | None = None
    failure_mechanism: MechanismId
    probable_underlying_cause: str


class CandidateRankingModel(BaseModel):
    rank_pos: int = Field(ge=1)
    component_uid: str
    mechanism_id: str
    ranking_score: float = Field(ge=0.0, le=1.0)
    score_semantics: Literal["uncalibrated_ranking_score"] = "uncalibrated_ranking_score"
    rule_score: float | None = Field(default=None, ge=0.0, le=1.0)
    coverage: float = Field(ge=0.0, le=1.0)
    corroborating_modalities: int = Field(ge=0)
    contradiction_score: float = Field(ge=0.0, le=1.0)
    feature_attributions: dict[str, Any] = Field(default_factory=dict)
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    contradicting_evidence_ids: list[str] = Field(default_factory=list)


class AgentInvestigationModel(BaseModel):
    agent_status: Literal["COMPLETED", "UNAVAILABLE_FALLBACK", "TIMEOUT_FALLBACK", "DISABLED"]
    model_name: str | None = None
    hypotheses_json: list[dict[str, Any]] = Field(default_factory=list)
    citations_valid: bool = False
    cited_chunk_ids: list[str] = Field(default_factory=list)
    operator_summary: str | None = None
    tool_calls_used: int = Field(default=0, ge=0)
    elapsed_ms: int = Field(default=0, ge=0)


class DiagnosisV1(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    analysis_id: str
    incident_id: str
    job_id: str | None = None
    decision: Literal["DIAGNOSED", "INSUFFICIENT_EVIDENCE"]
    causal_chain: CausalChainModel
    model_version_id: str
    ranker_backend: Literal["deterministic_expert_rules", "trained_artifact"] | None = None
    if_backend: Literal["fitted_isolation_forest", "heuristic_proxy", "unavailable"] | None = None
    embedding_backend: str | None = None
    context_digest: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    analysis_cutoff_utc: datetime
    duration_ms: int = Field(default=0, ge=0)
    abstention_reasons: list[str] = Field(default_factory=list)
    coverage_summary: dict[str, str]
    contradictions: list[dict[str, Any]] = Field(default_factory=list)
    ranked_candidates: list[CandidateRankingModel]
    evidence_items: list[dict[str, Any]] = Field(default_factory=list)
    agent_investigation: AgentInvestigationModel | None = None
    created_at_utc: datetime | None = None


# --- ActionProposalV1 ---

ActionType = Literal[
    "RESTORE_POOL_PROFILE",
    "ROLLBACK_IMAGE_DIGEST",
    "CONTROLLED_ROLLING_RESTART",
    "COMPENSATING_REVERT",
    "ESCALATE",
]

ActionState = Literal[
    "PROPOSED_AWAITING_APPROVAL",
    "AUTHORIZED",
    "CLAIMED",
    "SUBMITTED",
    "OBSERVED",
    "VERIFIED_RECOVERY",
    "MITIGATED_TRANSIENT",
    "FAILED",
    "REJECTED_BY_POLICY",
    "SUPERSEDED",
    "VERIFICATION_INCONCLUSIVE",
]


class ActionProposalV1(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    action_id: str
    incident_id: str
    analysis_id: str
    policy_id: str
    idempotency_key: str = Field(min_length=1, max_length=128)
    action_type: ActionType
    target_namespace: str = Field(min_length=1, max_length=64)
    target_workload: str = Field(min_length=1, max_length=64)
    expected_k8s_uid: str = Field(min_length=1, max_length=64)
    expected_resource_version: str = Field(min_length=1, max_length=64)
    pre_image_json: dict[str, Any]
    proposed_change_json: dict[str, Any]
    pool_budget_json: dict[str, Any] | None = None
    action_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    state: ActionState
    approved_by: str | None = None
    approved_at_utc: datetime | None = None
    k8s_receipt_json: dict[str, Any] | None = None
    expires_at_utc: datetime
    created_at_utc: datetime | None = None
    updated_at_utc: datetime | None = None


# --- VerificationReceiptV1 ---

VerificationVerdict = Literal[
    "VERIFIED_RECOVERY",
    "MITIGATED_TRANSIENT",
    "FAILED",
    "INCONCLUSIVE",
]


class VerificationReceiptV1(BaseModel):
    schema_version: Literal["1.0"] = "1.0"
    receipt_id: str = Field(min_length=1, max_length=64)
    action_id: str
    expected_resource_version: str | None = Field(default=None, max_length=64)
    expected_k8s_uid: str | None = Field(default=None, max_length=64)
    action_digest: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    verdict: VerificationVerdict
    windows_passed: int = Field(ge=0)
    probe_attempts: int = Field(ge=0)
    probe_successes: int = Field(ge=0)
    probe_p95_ms: float = Field(ge=0)
    duplicate_seats: int = Field(ge=0)
    mechanism_cleared: bool
    guard_metrics_json: dict[str, Any]
    verified_at_utc: datetime

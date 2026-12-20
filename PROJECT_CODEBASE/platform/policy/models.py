"""Typed Pydantic v2 models for the Remediation Policy Engine."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field


class PolicyMode(str, Enum):
    OBSERVE_ONLY = "OBSERVE_ONLY"
    RECOMMEND = "RECOMMEND"
    HUMAN_APPROVAL = "HUMAN_APPROVAL"
    AUTO_POLICY = "AUTO_POLICY"


class MechanismId(str, Enum):
    M1_CLIENT_POOL_EXHAUSTION = "M1_CLIENT_POOL_EXHAUSTION"
    M2_RELEASE_REGRESSION = "M2_RELEASE_REGRESSION"
    M3_TRANSIENT_RESOURCE_STALL = "M3_TRANSIENT_RESOURCE_STALL"
    M4_DB_LOCK_CONTENTION = "M4_DB_LOCK_CONTENTION"
    M5_AMBIGUOUS_DEPENDENCY_PATH = "M5_AMBIGUOUS_DEPENDENCY_PATH"


class ActionType(str, Enum):
    RESTORE_POOL_PROFILE = "RESTORE_POOL_PROFILE"
    ROLLBACK_IMAGE_DIGEST = "ROLLBACK_IMAGE_DIGEST"
    CONTROLLED_ROLLING_RESTART = "CONTROLLED_ROLLING_RESTART"
    COMPENSATING_REVERT = "COMPENSATING_REVERT"
    ESCALATE = "ESCALATE"


class ActionState(str, Enum):
    PROPOSED_AWAITING_APPROVAL = "PROPOSED_AWAITING_APPROVAL"
    AUTHORIZED = "AUTHORIZED"
    CLAIMED = "CLAIMED"
    SUBMITTED = "SUBMITTED"
    OBSERVED = "OBSERVED"
    VERIFIED_RECOVERY = "VERIFIED_RECOVERY"
    MITIGATED_TRANSIENT = "MITIGATED_TRANSIENT"
    FAILED = "FAILED"
    REJECTED_BY_POLICY = "REJECTED_BY_POLICY"
    SUPERSEDED = "SUPERSEDED"
    VERIFICATION_INCONCLUSIVE = "VERIFICATION_INCONCLUSIVE"


class PoolClientBudget(BaseModel):
    """Per-service PostgreSQL connection demand parameters (docs/13 §13.2)."""

    model_config = ConfigDict(extra="forbid")

    service_name: str = Field(min_length=1, max_length=64)
    max_replicas: int
    max_surge: int = 1
    terminating_pods: int = 1
    workers: int = 1
    pool_size: int
    max_overflow: int


class PoolBudgetEvaluation(BaseModel):
    """Auditable Pool Connection Budget evaluation stored in pool_budget_json."""

    model_config = ConfigDict(extra="forbid")

    passed: bool
    pg_max_connections: int
    headroom_factor: float = 0.85
    max_allowed_connections: float
    c_demand: int
    monitoring_reserve: int
    ops_reserve: int
    headroom_connections: float
    headroom_ratio: float
    per_client_demand: dict[str, int]
    client_inputs: list[dict[str, Any]]
    rejection_reason: str | None = None

    def to_pool_budget_json(self) -> dict[str, Any]:
        return self.model_dump(mode="json")


class PoolProfileSpec(BaseModel):
    """Approved target pool profile from ops_db.pool_profiles."""

    model_config = ConfigDict(extra="forbid")

    profile_id: str
    configmap_name: str
    pool_size: int
    max_overflow: int
    pool_timeout_s: float
    is_approved: bool


class KnownGoodRevision(BaseModel):
    """Verified rollback candidate from ops_db.service_revisions."""

    model_config = ConfigDict(extra="forbid")

    image_digest: str
    schema_compat: str
    is_known_good: bool = True
    verified_at_utc: datetime | None = None


class PolicyRecord(BaseModel):
    """Active remediation policy row from ops_db.remediation_policies."""

    model_config = ConfigDict(extra="forbid")

    policy_id: str
    app_id: str
    version: int = 1
    mode: PolicyMode
    allowed_targets: list[str]
    allowed_actions: list[str]
    max_actions_per_incident: int = 1
    cooldown_seconds: int = 600
    expires_at_utc: datetime
    is_active: bool = True


class TargetState(BaseModel):
    """Live workload state required for optimistic concurrency & preconditions."""

    model_config = ConfigDict(extra="forbid")

    namespace: str = "app-workload"
    workload_name: str
    k8s_uid: str | None = None
    resource_version: str | None = None
    current_image_digest: str = ""
    current_schema_compat: str = "v1"
    current_pool_profile: str | None = None
    current_configmap_name: str | None = None
    has_active_rollout: bool = False
    replicas_desired: int = 1
    replicas_ready: int = 1
    has_active_action: bool = False
    seconds_since_last_restart: int | None = None
    previously_failed_digests: list[str] = Field(default_factory=list)


class DiagnosisInput(BaseModel):
    """Immutable diagnosis output from intelligence-worker."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    analysis_id: str
    decision: str  # DIAGNOSED | INSUFFICIENT_EVIDENCE
    component_uid: str | None = None
    failure_mechanism: MechanismId
    pg_blocked_sessions: int | None = None
    existing_actions_for_incident: int = 0
    incident_reopen_count: int = 0
    incident_status: str = "INVESTIGATING"
    abstention_reasons: list[str] = Field(default_factory=list)


class ActionProposal(BaseModel):
    """Typed remediation action proposal aligned with ops_db.remediation_actions."""

    model_config = ConfigDict(extra="forbid")

    incident_id: str
    analysis_id: str
    policy_id: str
    idempotency_key: str
    action_type: ActionType
    classification: str
    target_namespace: str
    target_workload: str
    expected_k8s_uid: str
    expected_resource_version: str
    pre_image_json: dict[str, Any]
    proposed_change_json: dict[str, Any]
    pool_budget_json: dict[str, Any] | None = None
    action_digest: str
    state: ActionState
    auto_eligible: bool
    requires_human_approval: bool
    k8s_write_permitted: bool
    expires_at_utc: datetime


class PolicyEvaluationResult(BaseModel):
    """Complete deterministic policy evaluation outcome."""

    model_config = ConfigDict(extra="forbid")

    outcome: str  # AUTHORIZED | AWAITING_APPROVAL | RECOMMENDED | OBSERVE_ONLY | ESCALATE | ABSTAIN | REJECTED
    effective_mode: PolicyMode
    policy_expired: bool = False
    automation_paused: bool = False
    proposal: ActionProposal | None = None
    pool_budget: PoolBudgetEvaluation | None = None
    reasons: list[str] = Field(default_factory=list)
    k8s_write_permitted: bool = False

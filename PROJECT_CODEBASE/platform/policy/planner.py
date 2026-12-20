"""Deterministic Remediation Policy Planner (BR-13..BR-18, BR-20, docs/13 §13.1)."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timedelta, timezone
from typing import Any, Sequence

from .models import (
    ActionProposal,
    ActionState,
    ActionType,
    DiagnosisInput,
    KnownGoodRevision,
    MechanismId,
    PolicyEvaluationResult,
    PolicyMode,
    PolicyRecord,
    PoolBudgetEvaluation,
    PoolClientBudget,
    PoolProfileSpec,
    TargetState,
)
from .pool_budget import evaluate_pool_budget

ALLOWED_WORKLOAD_NAMESPACE = "app-workload"
HARD_ALLOWLISTED_WORKLOADS = frozenset({"reservation-service", "availability-service"})
TRUSTED_IMAGE_PREFIXES = ("localhost:5000/aiops/", "aiops-local/")
PROPOSAL_TTL_MINUTES = 15
M3_RESTART_COOLDOWN_SECONDS = 900


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def is_trusted_image(image_ref: str) -> bool:
    return any(image_ref.startswith(prefix) for prefix in TRUSTED_IMAGE_PREFIXES)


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
    """Compute canonical SHA-256 hex digest matching shared.models.compute_action_digest."""
    payload = {
        "incident_id": str(incident_id),
        "analysis_id": str(analysis_id),
        "action_type": action_type,
        "target_namespace": target_namespace,
        "target_workload": target_workload,
        "expected_k8s_uid": expected_k8s_uid,
        "expected_resource_version": expected_resource_version,
        "proposed_change_json": proposed_change_json,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _finalize_proposal_state(
    *,
    effective_mode: PolicyMode,
    auto_eligible: bool,
    automation_paused: bool,
    policy_expired: bool,
) -> tuple[str, ActionState, bool, list[str]]:
    """Determine outcome, initial action state, write permission, and reasons."""
    reasons: list[str] = []
    if policy_expired:
        reasons.append("POLICY_EXPIRED_DOWNGRADED_TO_RECOMMEND")
    if automation_paused:
        reasons.append("AUTOMATION_PAUSED")

    if effective_mode == PolicyMode.OBSERVE_ONLY:
        return "OBSERVE_ONLY", ActionState.REJECTED_BY_POLICY, False, reasons + ["MODE_OBSERVE_ONLY"]

    if effective_mode == PolicyMode.RECOMMEND:
        return "RECOMMENDED", ActionState.REJECTED_BY_POLICY, False, reasons + ["MODE_RECOMMEND_NO_WRITE"]

    if automation_paused:
        return "REJECTED", ActionState.REJECTED_BY_POLICY, False, reasons

    if effective_mode == PolicyMode.HUMAN_APPROVAL or not auto_eligible:
        if effective_mode == PolicyMode.AUTO_POLICY and not auto_eligible:
            reasons.append("HUMAN_APPROVAL_MANDATORY_FOR_ACTION")
        return "AWAITING_APPROVAL", ActionState.PROPOSED_AWAITING_APPROVAL, False, reasons

    # AUTO_POLICY + auto_eligible + unexpired + kill switch off
    return "AUTHORIZED", ActionState.AUTHORIZED, True, reasons


def evaluate_remediation(
    *,
    diagnosis: DiagnosisInput,
    policy: PolicyRecord,
    target: TargetState | None = None,
    automation_paused: bool = False,
    now_utc: datetime | None = None,
    approved_pool_profile: PoolProfileSpec | None = None,
    pg_max_connections: int | None = None,
    pool_clients: Sequence[PoolClientBudget] = (),
    monitoring_reserve: int = 5,
    ops_reserve: int = 5,
    unknown_external_connections: int = 0,
    has_unknown_clients: bool = False,
    known_good_revision: KnownGoodRevision | None = None,
) -> PolicyEvaluationResult:
    """Deterministically map a diagnosis to a typed ActionProposal or safe abstention/escalation."""
    now = _ensure_utc(now_utc or datetime.now(timezone.utc))
    policy_expiry = _ensure_utc(policy.expires_at_utc)
    policy_expired = now >= policy_expiry

    # BR-17: Expired AUTO_POLICY downgrades automatically to RECOMMEND.
    effective_mode = (
        PolicyMode.RECOMMEND
        if (policy.mode == PolicyMode.AUTO_POLICY and policy_expired)
        else policy.mode
    )

    # BR-11 / BR-12: Abstention / M5 => zero actions, zero writes.
    if (
        diagnosis.decision != "DIAGNOSED"
        or diagnosis.failure_mechanism == MechanismId.M5_AMBIGUOUS_DEPENDENCY_PATH
    ):
        reasons = list(diagnosis.abstention_reasons) or ["INSUFFICIENT_EVIDENCE_NO_ACTION"]
        return PolicyEvaluationResult(
            outcome="ABSTAIN",
            effective_mode=effective_mode,
            policy_expired=policy_expired,
            automation_paused=automation_paused,
            reasons=reasons,
            k8s_write_permitted=False,
        )

    # M4: DB Lock Contention => ESCALATE, hard-blocks pool enlargement, 0 K8s writes.
    if diagnosis.failure_mechanism == MechanismId.M4_DB_LOCK_CONTENTION:
        escalate_target = target.workload_name if target else (diagnosis.component_uid or "app-postgres")
        escalate_ns = target.namespace if target else ALLOWED_WORKLOAD_NAMESPACE
        escalate_uid = (
            target.k8s_uid.strip()
            if (target and target.k8s_uid and target.k8s_uid.strip())
            else "db-readonly"
        )
        escalate_rv = (
            target.resource_version.strip()
            if (target and target.resource_version and target.resource_version.strip())
            else "0"
        )
        proposed_change = {
            "escalation_action": "ESCALATE_DB_CONTENTION",
            "pg_blocked_sessions": diagnosis.pg_blocked_sessions,
            "pool_enlargement_blocked": True,
        }
        digest = compute_action_digest(
            incident_id=diagnosis.incident_id,
            analysis_id=diagnosis.analysis_id,
            action_type=ActionType.ESCALATE.value,
            target_namespace=escalate_ns,
            target_workload=escalate_target,
            expected_k8s_uid=escalate_uid,
            expected_resource_version=escalate_rv,
            proposed_change_json=proposed_change,
        )
        proposal = ActionProposal(
            incident_id=diagnosis.incident_id,
            analysis_id=diagnosis.analysis_id,
            policy_id=policy.policy_id,
            idempotency_key=f"act:{diagnosis.incident_id}:{diagnosis.analysis_id}:ESCALATE",
            action_type=ActionType.ESCALATE,
            classification="ESCALATION_NO_MUTATION",
            target_namespace=escalate_ns,
            target_workload=escalate_target,
            expected_k8s_uid=escalate_uid,
            expected_resource_version=escalate_rv,
            pre_image_json={},
            proposed_change_json=proposed_change,
            pool_budget_json=None,
            action_digest=digest,
            state=ActionState.REJECTED_BY_POLICY,
            auto_eligible=False,
            requires_human_approval=False,
            k8s_write_permitted=False,
            expires_at_utc=now + timedelta(minutes=PROPOSAL_TTL_MINUTES),
        )
        return PolicyEvaluationResult(
            outcome="ESCALATE",
            effective_mode=effective_mode,
            policy_expired=policy_expired,
            automation_paused=automation_paused,
            proposal=proposal,
            reasons=["M4_DB_LOCK_CONTENTION_HARD_BLOCKS_MUTATION"],
            k8s_write_permitted=False,
        )

    # BR-16: Max 1 corrective action per incident.
    if diagnosis.existing_actions_for_incident >= policy.max_actions_per_incident:
        return PolicyEvaluationResult(
            outcome="REJECTED",
            effective_mode=effective_mode,
            policy_expired=policy_expired,
            automation_paused=automation_paused,
            reasons=["MAX_ACTIONS_PER_INCIDENT_EXCEEDED"],
            k8s_write_permitted=False,
        )

    # BR-20: Reopened incidents freeze further automation to prevent flapping.
    if diagnosis.incident_reopen_count > 0 or diagnosis.incident_status == "REOPENED":
        return PolicyEvaluationResult(
            outcome="ESCALATE",
            effective_mode=effective_mode,
            policy_expired=policy_expired,
            automation_paused=automation_paused,
            reasons=["REOPENED_INCIDENT_AUTOMATION_FROZEN"],
            k8s_write_permitted=False,
        )

    if not policy.is_active:
        return PolicyEvaluationResult(
            outcome="REJECTED",
            effective_mode=effective_mode,
            policy_expired=policy_expired,
            automation_paused=automation_paused,
            reasons=["POLICY_INACTIVE"],
            k8s_write_permitted=False,
        )

    # A07: Fail closed when target state or real cluster UID / resourceVersion is missing.
    if target is None:
        return PolicyEvaluationResult(
            outcome="ESCALATE",
            effective_mode=effective_mode,
            policy_expired=policy_expired,
            automation_paused=automation_paused,
            reasons=["MISSING_TARGET_CLUSTER_METADATA"],
            k8s_write_permitted=False,
        )

    # BR-13 (1): Target namespace & allowlist checks.
    if (
        target.namespace != ALLOWED_WORKLOAD_NAMESPACE
        or target.workload_name not in HARD_ALLOWLISTED_WORKLOADS
        or target.workload_name not in policy.allowed_targets
    ):
        return PolicyEvaluationResult(
            outcome="ESCALATE",
            effective_mode=effective_mode,
            policy_expired=policy_expired,
            automation_paused=automation_paused,
            reasons=["TARGET_NOT_ALLOWLISTED"],
            k8s_write_permitted=False,
        )

    target_uid = (target.k8s_uid or "").strip()
    target_rv = (target.resource_version or "").strip()
    if not target_uid or not target_rv or target_uid.startswith("local-uid-"):
        return PolicyEvaluationResult(
            outcome="ESCALATE",
            effective_mode=effective_mode,
            policy_expired=policy_expired,
            automation_paused=automation_paused,
            reasons=["MISSING_TARGET_CLUSTER_METADATA"],
            k8s_write_permitted=False,
        )

    # BR-16: At most 1 in-flight action per target workload.
    if target.has_active_action:
        return PolicyEvaluationResult(
            outcome="REJECTED",
            effective_mode=effective_mode,
            policy_expired=policy_expired,
            automation_paused=automation_paused,
            reasons=["ACTIVE_ACTION_IN_FLIGHT_FOR_TARGET"],
            k8s_write_permitted=False,
        )

    # BR-13 (4): No active deployment rollout.
    if target.has_active_rollout:
        return PolicyEvaluationResult(
            outcome="ESCALATE",
            effective_mode=effective_mode,
            policy_expired=policy_expired,
            automation_paused=automation_paused,
            reasons=["ACTIVE_ROLLOUT_IN_PROGRESS"],
            k8s_write_permitted=False,
        )

    pool_budget: PoolBudgetEvaluation | None = None
    action_type: ActionType
    classification: str
    auto_eligible: bool
    pre_image_json: dict[str, Any]
    proposed_change_json: dict[str, Any]

    if diagnosis.failure_mechanism == MechanismId.M1_CLIENT_POOL_EXHAUSTION:
        action_type = ActionType.RESTORE_POOL_PROFILE
        classification = "PERMANENT_CONFIG_REMEDIATION"
        if action_type.value not in policy.allowed_actions:
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                reasons=["ACTION_NOT_IN_POLICY_ALLOWLIST"],
                k8s_write_permitted=False,
            )
        # A08 / BR-13 (3): Fail closed on unknown DB lock waiters or active lock contention.
        if diagnosis.pg_blocked_sessions is None or diagnosis.pg_blocked_sessions < 0:
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                reasons=["UNKNOWN_DB_WAITERS"],
                k8s_write_permitted=False,
            )
        if diagnosis.pg_blocked_sessions > 0:
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                reasons=["ACTIVE_DB_LOCK_WAITERS", "PG_BLOCKED_SESSIONS_NONZERO"],
                k8s_write_permitted=False,
            )
        if approved_pool_profile is None or not approved_pool_profile.is_approved:
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                reasons=["NO_APPROVED_POOL_PROFILE"],
                k8s_write_permitted=False,
            )
        if target.current_pool_profile == approved_pool_profile.profile_id:
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                reasons=["POOL_PROFILE_ALREADY_ACTIVE"],
                k8s_write_permitted=False,
            )
        # BR-13 (5): Deterministic Pool Connection Budget Equation.
        if pg_max_connections is None:
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                reasons=["PG_MAX_CONNECTIONS_UNAVAILABLE"],
                k8s_write_permitted=False,
            )
        pool_budget = evaluate_pool_budget(
            pg_max_connections=pg_max_connections,
            clients=pool_clients,
            monitoring_reserve=monitoring_reserve,
            ops_reserve=ops_reserve,
            unknown_external_connections=unknown_external_connections,
            has_unknown_clients=has_unknown_clients,
        )
        if not pool_budget.passed:
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                pool_budget=pool_budget,
                reasons=[pool_budget.rejection_reason or "POOL_BUDGET_EXCEEDED"],
                k8s_write_permitted=False,
            )
        auto_eligible = True
        pre_image_json = {
            "pool_profile_id": target.current_pool_profile,
            "pool_profile_configmap": target.current_configmap_name,
            "resource_version": target_rv,
            "k8s_uid": target_uid,
        }
        proposed_change_json = {
            "pool_profile_id": approved_pool_profile.profile_id,
            "pool_profile_configmap": approved_pool_profile.configmap_name,
            "pool_size": approved_pool_profile.pool_size,
            "max_overflow": approved_pool_profile.max_overflow,
            "pool_timeout_s": approved_pool_profile.pool_timeout_s,
        }

    elif diagnosis.failure_mechanism == MechanismId.M2_RELEASE_REGRESSION:
        action_type = ActionType.ROLLBACK_IMAGE_DIGEST
        classification = "PERMANENT_MITIGATION_REQUIRES_DEV_FIX"
        if action_type.value not in policy.allowed_actions:
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                reasons=["ACTION_NOT_IN_POLICY_ALLOWLIST"],
                k8s_write_permitted=False,
            )
        if known_good_revision is None or not known_good_revision.is_known_good:
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                reasons=["NO_KNOWN_GOOD_REVISION"],
                k8s_write_permitted=False,
            )
        if known_good_revision.schema_compat != target.current_schema_compat:
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                reasons=["SCHEMA_COMPAT_MISMATCH"],
                k8s_write_permitted=False,
            )
        if not is_trusted_image(known_good_revision.image_digest):
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                reasons=["UNTRUSTED_IMAGE_REGISTRY"],
                k8s_write_permitted=False,
            )
        if known_good_revision.image_digest == target.current_image_digest:
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                reasons=["TARGET_ALREADY_ON_KNOWN_GOOD_DIGEST"],
                k8s_write_permitted=False,
            )
        # Never cycle back to a previously failed digest.
        if known_good_revision.image_digest in target.previously_failed_digests:
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                reasons=["ROLLBACK_CYCLE_BLOCKED"],
                k8s_write_permitted=False,
            )
        auto_eligible = True
        pre_image_json = {
            "image_digest": target.current_image_digest,
            "schema_compat": target.current_schema_compat,
            "resource_version": target_rv,
            "k8s_uid": target_uid,
        }
        proposed_change_json = {
            "image_digest": known_good_revision.image_digest,
            "schema_compat": known_good_revision.schema_compat,
        }

    elif diagnosis.failure_mechanism == MechanismId.M3_TRANSIENT_RESOURCE_STALL:
        action_type = ActionType.CONTROLLED_ROLLING_RESTART
        classification = "MITIGATED_TEMPORARY_DEV_FIX_NEEDED"
        if action_type.value not in policy.allowed_actions:
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                reasons=["ACTION_NOT_IN_POLICY_ALLOWLIST"],
                k8s_write_permitted=False,
            )
        if (
            target.seconds_since_last_restart is not None
            and target.seconds_since_last_restart < M3_RESTART_COOLDOWN_SECONDS
        ):
            return PolicyEvaluationResult(
                outcome="ESCALATE",
                effective_mode=effective_mode,
                policy_expired=policy_expired,
                automation_paused=automation_paused,
                reasons=["M3_RESTART_COOLDOWN_ACTIVE"],
                k8s_write_permitted=False,
            )
        # BR-14 & BR-15: M3 rolling restart is NEVER auto-executed in v1.
        auto_eligible = False
        restart_at = now.isoformat().replace("+00:00", "Z")
        pre_image_json = {
            "restart_annotation": None,
            "resource_version": target_rv,
            "k8s_uid": target_uid,
        }
        proposed_change_json = {
            "restart_at": restart_at,
            "temporary_mitigation": True,
        }

    else:
        return PolicyEvaluationResult(
            outcome="ABSTAIN",
            effective_mode=effective_mode,
            policy_expired=policy_expired,
            automation_paused=automation_paused,
            reasons=["UNSUPPORTED_MECHANISM"],
            k8s_write_permitted=False,
        )

    outcome, state, k8s_write_permitted, reasons = _finalize_proposal_state(
        effective_mode=effective_mode,
        auto_eligible=auto_eligible,
        automation_paused=automation_paused,
        policy_expired=policy_expired,
    )

    digest = compute_action_digest(
        incident_id=diagnosis.incident_id,
        analysis_id=diagnosis.analysis_id,
        action_type=action_type.value,
        target_namespace=target.namespace,
        target_workload=target.workload_name,
        expected_k8s_uid=target_uid,
        expected_resource_version=target_rv,
        proposed_change_json=proposed_change_json,
    )

    proposal = ActionProposal(
        incident_id=diagnosis.incident_id,
        analysis_id=diagnosis.analysis_id,
        policy_id=policy.policy_id,
        idempotency_key=f"act:{diagnosis.incident_id}:{diagnosis.analysis_id}:{action_type.value}",
        action_type=action_type,
        classification=classification,
        target_namespace=target.namespace,
        target_workload=target.workload_name,
        expected_k8s_uid=target_uid,
        expected_resource_version=target_rv,
        pre_image_json=pre_image_json,
        proposed_change_json=proposed_change_json,
        pool_budget_json=pool_budget.to_pool_budget_json() if pool_budget else None,
        action_digest=digest,
        state=state,
        auto_eligible=auto_eligible,
        requires_human_approval=(not auto_eligible) or (effective_mode == PolicyMode.HUMAN_APPROVAL),
        k8s_write_permitted=k8s_write_permitted,
        expires_at_utc=now + timedelta(minutes=PROPOSAL_TTL_MINUTES),
    )

    return PolicyEvaluationResult(
        outcome=outcome,
        effective_mode=effective_mode,
        policy_expired=policy_expired,
        automation_paused=automation_paused,
        proposal=proposal,
        pool_budget=pool_budget,
        reasons=reasons,
        k8s_write_permitted=k8s_write_permitted,
    )

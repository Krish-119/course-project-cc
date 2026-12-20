"""W9 Generalized Remediation Policy Engine (all 23 A6-* entries, authority resolution & fences)."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from shared.models import sha256_hex
from shared.registry import get_action_registry


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


@dataclass(frozen=True)
class PolicyEvaluationContext:
    action_id: str
    application_id: str
    tenant_id: str
    target_entities: tuple[str, ...]
    proposed_diff: dict[str, Any]
    evidence_observed_utc: datetime
    now_utc: datetime
    global_mode: str = "OBSERVE_ONLY"          # OBSERVE_ONLY | RECOMMEND | HUMAN_APPROVAL | AUTO_POLICY
    app_mode: str = "OBSERVE_ONLY"
    kill_switch_global: bool = False
    kill_switch_app: bool = False
    policy_generation: int = 1
    expected_policy_generation: int = 1
    policy_expires_utc: datetime | None = None
    approval_present: bool = False
    approval_diff_sha256: str | None = None
    active_target_locks: frozenset[str] = frozenset()
    cooldown_active: bool = False
    operational_dispatch: bool = False
    max_blast_radius_targets: int = 2
    max_evidence_age_s: float = 120.0
    is_isolated_test_env: bool = False


@dataclass(frozen=True)
class PolicyDecisionV2:
    action_id: str
    decision: str       # AUTHORIZED_FOR_DISPATCH | AWAITING_APPROVAL | RECOMMENDED | OBSERVE_ONLY | BLOCKED_*
    allowed_to_dispatch: bool
    reasons: list[str] = field(default_factory=list)
    canonical_lock_order: list[str] = field(default_factory=list)
    proposed_diff_sha256: str = ""
    authority_precedence: str = ""


_MODE_RANK = {"OBSERVE_ONLY": 0, "RECOMMEND": 1, "HUMAN_APPROVAL": 2, "AUTO_POLICY": 3}


def resolve_effective_mode(global_mode: str, app_mode: str) -> str:
    """Restrictive precedence: most conservative mode between global and app wins unconditionally."""
    g_rank = _MODE_RANK.get(global_mode, 0)
    a_rank = _MODE_RANK.get(app_mode, 0)
    if g_rank <= a_rank:
        return global_mode if global_mode in _MODE_RANK else "OBSERVE_ONLY"
    return app_mode if app_mode in _MODE_RANK else "OBSERVE_ONLY"


def _inspect_diff_safety(diff: Any, *, requires_immutable_digest: bool) -> list[str]:
    """AUD-20: Recursively enforce HPA replica ownership, immutable @sha256 digests, and forbidden fields."""
    violations: list[str] = []

    def _walk(node: Any, path: str = "") -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                kl = str(k).lower()
                sub = f"{path}/{k}"
                if kl == "replicas":
                    violations.append(f"HPA_REPLICA_OWNERSHIP_VIOLATION:{sub}")
                elif kl in ("securitycontext", "serviceaccountname", "hostpath", "privileged", "volumes"):
                    violations.append(f"FORBIDDEN_SECURITY_FIELD:{sub}")
                elif kl == "image" and isinstance(v, str):
                    if requires_immutable_digest and "@sha256:" not in v:
                        violations.append(f"UNPINNED_IMAGE_DIGEST_REQUIRED:{v}")
                    if not (
                        v.startswith("localhost:5000/aiops/")
                        or v.startswith("aiops-local/")
                        or v.startswith("aiops/")
                    ):
                        violations.append(f"UNTRUSTED_IMAGE_REGISTRY:{v}")
                _walk(v, sub)
        elif isinstance(node, list):
            for idx, item in enumerate(node):
                _walk(item, f"{path}[{idx}]")

    _walk(diff)
    return violations


def evaluate_policy_v2(ctx: PolicyEvaluationContext) -> PolicyDecisionV2:
    """Evaluate all safety, authority, freshness, lock-order, blast-radius, diff & approval gates."""
    reg = get_action_registry()
    actions_list = reg.get("actions", []) if isinstance(reg, dict) else reg
    action_map = {a["action_id"]: a for a in actions_list}
    entry = action_map.get(ctx.action_id)
    diff_sha = sha256_hex(ctx.proposed_diff)
    locks = sorted(set(ctx.target_entities))

    if entry is None:
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="BLOCKED_UNKNOWN_ACTION",
            allowed_to_dispatch=False,
            reasons=[f"Unknown action_id '{ctx.action_id}'"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence="REGISTRY_FAIL_CLOSED",
        )

    # AUD-20: Validate proposed_diff semantics against HPA ownership, security fields & immutable digest rules
    diff_violations = _inspect_diff_safety(
        ctx.proposed_diff,
        requires_immutable_digest=bool(entry.get("requires_immutable_digest", False)),
    )
    if diff_violations:
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="BLOCKED_INVALID_ACTION_DIFF",
            allowed_to_dispatch=False,
            reasons=diff_violations,
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence="ACTION_CONTRACT_DIFF_GUARD",
        )

    reasons: list[str] = []
    # Check kill switches FIRST (cannot be overridden by approval or AUTO_POLICY)
    if ctx.kill_switch_global:
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="BLOCKED_KILL_SWITCH",
            allowed_to_dispatch=False,
            reasons=["GLOBAL_KILL_SWITCH_ACTIVE"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence="GLOBAL_KILL_SWITCH",
        )
    if ctx.kill_switch_app:
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="BLOCKED_KILL_SWITCH",
            allowed_to_dispatch=False,
            reasons=["SCOPED_APP_KILL_SWITCH_ACTIVE"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence="APP_KILL_SWITCH",
        )

    effective_mode = resolve_effective_mode(ctx.global_mode, ctx.app_mode)
    if effective_mode == "OBSERVE_ONLY":
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="OBSERVE_ONLY",
            allowed_to_dispatch=False,
            reasons=["MODE_OBSERVE_ONLY"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence=f"global={ctx.global_mode},app={ctx.app_mode}",
        )

    # Check non-executable / unsupported / native-observed actions in 23-entry registry
    dispo = str(entry.get("disposition", ""))
    executable = bool(entry.get("executable_contract_supported", False))
    if dispo in ("NATIVE_OBSERVE_ONLY", "BLOCKED_GENERICALLY") or (not executable and dispo != "RECOMMEND_ESCALATE_ONLY"):
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="BLOCKED_UNSUPPORTED",
            allowed_to_dispatch=False,
            reasons=[f"DISPOSITION_{dispo}_NOT_AUTONOMOUSLY_EXECUTABLE"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence=dispo,
        )

    if dispo == "RECOMMEND_ESCALATE_ONLY":
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="RECOMMENDED",
            allowed_to_dispatch=False,
            reasons=["RECOMMEND_ESCALATE_ONLY_NO_DISPATCH"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence="RECOMMEND_ESCALATE_ONLY",
        )

    # Expiry & generation fencing
    if ctx.policy_generation != ctx.expected_policy_generation:
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="BLOCKED_STALE_GENERATION",
            allowed_to_dispatch=False,
            reasons=[f"POLICY_GENERATION_MISMATCH:{ctx.policy_generation}!={ctx.expected_policy_generation}"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence="GENERATION_FENCE",
        )

    if ctx.policy_expires_utc is not None and _ensure_utc(ctx.policy_expires_utc) <= _ensure_utc(ctx.now_utc):
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="BLOCKED_EXPIRED_POLICY",
            allowed_to_dispatch=False,
            reasons=["POLICY_EXPIRED"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence="POLICY_EXPIRY",
        )

    # Evidence freshness check
    age_s = (_ensure_utc(ctx.now_utc) - _ensure_utc(ctx.evidence_observed_utc)).total_seconds()
    if age_s < 0 or age_s > ctx.max_evidence_age_s:
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="BLOCKED_STALE_EVIDENCE",
            allowed_to_dispatch=False,
            reasons=[f"EVIDENCE_AGE_EXCEEDED:{age_s:.1f}s>{ctx.max_evidence_age_s:.1f}s"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence="EVIDENCE_FRESHNESS",
        )

    # Blast radius & target fencing
    if len(locks) > ctx.max_blast_radius_targets or len(locks) == 0:
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="BLOCKED_BLAST_RADIUS",
            allowed_to_dispatch=False,
            reasons=[f"BLAST_RADIUS_EXCEEDED_OR_EMPTY:{len(locks)}"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence="BLAST_RADIUS",
        )

    # Concurrency & cooldown locks
    conflicting_locks = sorted(set(locks) & set(ctx.active_target_locks))
    if conflicting_locks:
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="BLOCKED_CONCURRENCY_LOCK",
            allowed_to_dispatch=False,
            reasons=[f"ACTIVE_LOCK_ON_TARGETS:{conflicting_locks}"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence="TARGET_MUTEX",
        )

    if ctx.cooldown_active:
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="BLOCKED_COOLDOWN",
            allowed_to_dispatch=False,
            reasons=["ACTION_COOLDOWN_ACTIVE"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence="COOLDOWN_GUARD",
        )

    # Operational dispatch disabled globally in Stage W9/W15 until W14/human authorization
    if ctx.operational_dispatch and not ctx.is_isolated_test_env:
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="BLOCKED_OPERATIONAL_DISABLED",
            allowed_to_dispatch=False,
            reasons=["OPERATIONAL_REMEDIATION_DISABLED_PENDING_W14_QUALIFICATION"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence="OPERATIONAL_SAFETY_LOCK",
        )

    if effective_mode == "RECOMMEND":
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="RECOMMENDED",
            allowed_to_dispatch=False,
            reasons=["MODE_RECOMMEND"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence=f"global={ctx.global_mode},app={ctx.app_mode}",
        )

    # Check human approval requirement (bound to exact semantic diff SHA-256!)
    requires_human = (effective_mode == "HUMAN_APPROVAL") or bool(entry.get("requires_human_approval", True))
    if requires_human:
        if not ctx.approval_present or ctx.approval_diff_sha256 != diff_sha:
            return PolicyDecisionV2(
                action_id=ctx.action_id,
                decision="AWAITING_APPROVAL",
                allowed_to_dispatch=False,
                reasons=["HUMAN_APPROVAL_REQUIRED_WITH_MATCHING_DIFF_HASH"],
                canonical_lock_order=locks,
                proposed_diff_sha256=diff_sha,
                authority_precedence="HUMAN_APPROVAL_BINDING",
            )

    if not ctx.is_isolated_test_env and dispo == "EXECUTABLE_SANDBOX_ONLY":
        return PolicyDecisionV2(
            action_id=ctx.action_id,
            decision="BLOCKED_OPERATIONAL_DISABLED",
            allowed_to_dispatch=False,
            reasons=["SANDBOX_ONLY_ACTION_REQUIRES_ISOLATED_TEST_ENV"],
            canonical_lock_order=locks,
            proposed_diff_sha256=diff_sha,
            authority_precedence="SANDBOX_ISOLATION",
        )

    return PolicyDecisionV2(
        action_id=ctx.action_id,
        decision="AUTHORIZED_FOR_DISPATCH",
        allowed_to_dispatch=True,
        reasons=reasons + ["ALL_POLICY_GATES_PASSED"],
        canonical_lock_order=locks,
        proposed_diff_sha256=diff_sha,
        authority_precedence=effective_mode,
    )


def validate_action_contract_non_mutating(
    *,
    action_id: str,
    proposed_diff: dict[str, Any],
    patched_paths: tuple[str, ...] | list[str] = (),
    operational_dispatch: bool = False,
    cluster_node_count: int = 1,
    is_isolated_test_env: bool = False,
) -> PolicyDecisionV2:
    """Dry-run non-mutating precondition, allowlist-path, and safety check across all 23 A6-* contracts (W14 prep)."""
    entry = next((a for a in get_action_registry()["actions"] if a["action_id"] == action_id), None)
    if entry is None:
        return PolicyDecisionV2(
            action_id=action_id,
            decision="BLOCKED_UNKNOWN_ACTION",
            allowed_to_dispatch=False,
            reasons=["UNKNOWN_ACTION_ID"],
            proposed_diff_sha256=sha256_hex(proposed_diff),
            authority_precedence="REGISTRY_ALLOWLIST",
        )
    dispo = str(entry["disposition"])
    diff_sha = sha256_hex(proposed_diff)
    if not bool(entry.get("executable_contract_supported", False)) or dispo in (
        "NATIVE_OBSERVE_ONLY",
        "BLOCKED_GENERICALLY",
        "RECOMMEND_ESCALATE_ONLY",
    ):
        return PolicyDecisionV2(
            action_id=action_id,
            decision=f"BLOCKED_{dispo}",
            allowed_to_dispatch=False,
            reasons=[f"ACTION_DISPOSITION_{dispo}"],
            proposed_diff_sha256=diff_sha,
            authority_precedence="DISPOSITION_GATE",
        )

    violations = _inspect_diff_safety(
        proposed_diff, requires_immutable_digest=bool(entry.get("requires_immutable_digest", False))
    )
    allowed_paths = list(entry.get("allowed_paths") or [])
    for p in patched_paths:
        if allowed_paths and not any(
            p == ap or (ap.endswith("/*") and p.startswith(ap[:-1])) or ("/*/" in ap and p.startswith(ap.split("/*/", 1)[0]) and p.endswith(ap.split("/*/", 1)[1]))
            for ap in allowed_paths
        ):
            violations.append(f"DISALLOWED_PATCH_PATH:{p}")
    if bool(entry.get("requires_multi_node", False)) and cluster_node_count < 2:
        violations.append("MULTI_NODE_REQUIRED_FOR_EVICTION")
    if violations:
        return PolicyDecisionV2(
            action_id=action_id,
            decision="BLOCKED_CONTRACT_SAFETY",
            allowed_to_dispatch=False,
            reasons=violations,
            proposed_diff_sha256=diff_sha,
            authority_precedence="CONTRACT_PRECONDITIONS",
        )
    if not operational_dispatch or not is_isolated_test_env:
        return PolicyDecisionV2(
            action_id=action_id,
            decision="BLOCKED_OPERATIONAL_DISABLED",
            allowed_to_dispatch=False,
            reasons=["NON_MUTATING_VALIDATION_ONLY_DISPATCH_DISABLED"],
            proposed_diff_sha256=diff_sha,
            authority_precedence="OPERATIONAL_SAFETY_LOCK",
        )
    return PolicyDecisionV2(
        action_id=action_id,
        decision="DRY_RUN_ELIGIBLE",
        allowed_to_dispatch=False,
        reasons=["CONTRACT_PRECONDITIONS_SATISFIED_ISOLATED_TEST_READY"],
        proposed_diff_sha256=diff_sha,
        authority_precedence="DRY_RUN_QUALIFIED",
    )

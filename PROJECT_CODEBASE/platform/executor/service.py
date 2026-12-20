"""Restricted Recovery Executor service loop & STRATUS transactional state machine.

Implements docs/13 §13.3, BR-13..BR-18, FR-11, and FR-13:
- Live pre-flight re-verification (kill switch, policy expiry, UID/resourceVersion,
  Pool Budget Equation, pg_blocked_sessions == 0) immediately before write.
- Journal-before-write (pre_image_json + state='SUBMITTED' committed before K8s API call).
- Crash & lost-acknowledgment reconciliation reading live Deployment spec first (<= 1 write).
- Post-M1 DB pressure guard triggering at most 1 COMPENSATING_REVERT if DB degrades.
"""

from __future__ import annotations

import asyncio
import logging
import socket
import time
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict

try:
    from policy.models import PoolClientBudget
    from policy.pool_budget import evaluate_pool_budget
except ImportError:  # pragma: no cover - package path fallback
    from ..policy.models import PoolClientBudget  # type: ignore[no-redef]
    from ..policy.pool_budget import evaluate_pool_budget  # type: ignore[no-redef]

from .adapters import (
    ALLOWED_NAMESPACE,
    ALLOWED_WORKLOADS,
    TRUSTED_IMAGE_PREFIXES,
    AdmissionDeniedError,
    LiveDeploymentState,
    OptimisticConcurrencyError,
    WorkloadPatchAdapter,
    build_strategic_merge_patch,
)
from .repository import ClaimedAction, ExecutorStore

logger = logging.getLogger("aiops.recovery_executor")


class ExecutionOutcome(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action_id: str
    final_state: str
    reason: str
    reconciled_without_repatch: bool = False
    compensating_revert_id: str | None = None


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _matches_proposed_change(live: LiveDeploymentState, action: ClaimedAction) -> bool:
    """Return True if the live Deployment already reflects the action's intended mutation."""
    proposed = action.proposed_change_json
    if action.action_type in ("RESTORE_POOL_PROFILE", "COMPENSATING_REVERT"):
        target_cm = proposed.get("pool_profile_configmap")
        if not target_cm or live.pool_profile_configmap != target_cm:
            return False
        if proposed.get("pool_size") is not None and live.pool_size is not None:
            if int(live.pool_size) != int(proposed["pool_size"]):
                return False
        if proposed.get("max_overflow") is not None and live.max_overflow is not None:
            if int(live.max_overflow) != int(proposed["max_overflow"]):
                return False
        if proposed.get("pool_timeout_s") is not None and live.pool_timeout_s is not None:
            if abs(float(live.pool_timeout_s) - float(proposed["pool_timeout_s"])) > 1e-6:
                return False
        return True
    if action.action_type == "ROLLBACK_IMAGE_DIGEST":
        target_img = proposed.get("image_digest")
        return bool(target_img and live.image == target_img)
    if action.action_type == "CONTROLLED_ROLLING_RESTART":
        target_ts = proposed.get("restart_at")
        return bool(target_ts and live.restart_at == str(target_ts))
    return False


def _matches_pre_image(live: LiveDeploymentState, action: ClaimedAction) -> bool:
    """Return True if the live Deployment still matches the journaled pre-image."""
    pre = action.pre_image_json
    if action.action_type in ("RESTORE_POOL_PROFILE", "COMPENSATING_REVERT"):
        if live.pool_profile_configmap != pre.get("pool_profile_configmap"):
            return False
        if pre.get("pool_size") is not None and live.pool_size is not None:
            if int(live.pool_size) != int(pre["pool_size"]):
                return False
        if pre.get("max_overflow") is not None and live.max_overflow is not None:
            if int(live.max_overflow) != int(pre["max_overflow"]):
                return False
        if pre.get("pool_timeout_s") is not None and live.pool_timeout_s is not None:
            if abs(float(live.pool_timeout_s) - float(pre["pool_timeout_s"])) > 1e-6:
                return False
        return True
    if action.action_type == "ROLLBACK_IMAGE_DIGEST":
        return live.image == pre.get("image_digest")
    if action.action_type == "CONTROLLED_ROLLING_RESTART":
        return live.restart_at == pre.get("restart_annotation")
    return False


def _capture_live_pre_image(live: LiveDeploymentState, action_type: str) -> dict[str, Any]:
    base = {
        "k8s_uid": live.uid,
        "resource_version": live.resource_version,
        "generation": live.generation,
        "captured_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    }
    if action_type in ("RESTORE_POOL_PROFILE", "COMPENSATING_REVERT"):
        base["pool_profile_configmap"] = live.pool_profile_configmap
        base["pool_profile_id"] = live.pool_profile_id
        if live.pool_size is not None:
            base["pool_size"] = live.pool_size
        if live.max_overflow is not None:
            base["max_overflow"] = live.max_overflow
        if live.pool_timeout_s is not None:
            base["pool_timeout_s"] = live.pool_timeout_s
    elif action_type == "ROLLBACK_IMAGE_DIGEST":
        base["image_digest"] = live.image
    elif action_type == "CONTROLLED_ROLLING_RESTART":
        base["restart_annotation"] = live.restart_at
    return base


class RecoveryExecutor:
    def __init__(
        self,
        *,
        store: ExecutorStore,
        adapter: WorkloadPatchAdapter,
        lease_owner: str | None = None,
        lease_seconds: int = 120,
        rollout_timeout_seconds: float = 120.0,
        rollout_poll_interval_seconds: float = 2.0,
    ) -> None:
        self.store = store
        self.adapter = adapter
        self.lease_owner = lease_owner or f"executor-{socket.gethostname()}"
        self.lease_seconds = lease_seconds
        self.rollout_timeout_seconds = rollout_timeout_seconds
        self.rollout_poll_interval_seconds = rollout_poll_interval_seconds

    async def _preflight_check(
        self,
        action: ClaimedAction,
        live: LiveDeploymentState,
        *,
        now_utc: datetime | None = None,
    ) -> tuple[str, str] | None:
        """Re-verify every live invariant immediately before issuing a K8s patch.

        Returns None if safe to proceed, or (terminal_state, reason_code) if blocked.
        """
        now = _ensure_utc(now_utc or datetime.now(timezone.utc))
        safety = await self.store.get_live_safety_state(action.policy_id)

        # BR-18: Global Emergency Kill Switch blocks all writes immediately.
        if safety.automation_paused:
            return ("REJECTED_BY_POLICY", "AUTOMATION_PAUSED")

        # BR-17: Policy expiry / inactive policy blocks execution (except compensating revert).
        if action.action_type != "COMPENSATING_REVERT":
            if not safety.policy_is_active:
                return ("REJECTED_BY_POLICY", "POLICY_INACTIVE")
            if now >= _ensure_utc(safety.policy_expires_at_utc):
                return ("REJECTED_BY_POLICY", "POLICY_EXPIRED")

        # Action proposal TTL check.
        if now >= _ensure_utc(action.expires_at_utc):
            return ("REJECTED_BY_POLICY", "ACTION_EXPIRED")

        # Hard action/target boundaries.
        if action.action_type == "ESCALATE":
            return ("REJECTED_BY_POLICY", "ESCALATE_HAS_ZERO_WRITES")
        if (
            action.target_namespace != ALLOWED_NAMESPACE
            or action.target_workload not in ALLOWED_WORKLOADS
            or action.target_workload not in safety.allowed_targets
        ):
            return ("REJECTED_BY_POLICY", "TARGET_NOT_ALLOWLISTED")
        if (
            action.action_type != "COMPENSATING_REVERT"
            and action.action_type not in safety.allowed_actions
        ):
            return ("REJECTED_BY_POLICY", "ACTION_NOT_IN_POLICY_ALLOWLIST")

        # BR-14 / BR-15: M3 rolling restart strictly requires explicit human approval.
        if action.action_type == "CONTROLLED_ROLLING_RESTART" and not action.approved_by:
            return ("REJECTED_BY_POLICY", "HUMAN_APPROVAL_REQUIRED_FOR_M3")

        # Optimistic target UID & resourceVersion verification.
        if live.uid != action.expected_k8s_uid:
            return ("SUPERSEDED", "TARGET_UID_CHANGED")
        if live.resource_version != action.expected_resource_version:
            return ("SUPERSEDED", "STALE_RESOURCE_VERSION")

        # M1 live DB lock & Pool Connection Budget re-verification (A08: fail closed).
        if action.action_type == "RESTORE_POOL_PROFILE":
            waits = await self.store.get_live_db_waits()
            if (
                not waits.available
                or waits.blocked_sessions is None
                or waits.max_connections is None
                or waits.blocked_sessions < 0
                or waits.max_connections <= 0
            ):
                return ("FAILED", waits.error or "UNKNOWN_DB_WAITERS")
            if waits.blocked_sessions > 0:
                return ("REJECTED_BY_POLICY", "ACTIVE_DB_LOCK_WAITERS")

            budget_meta = action.pool_budget_json or {}
            live_budget_fn = getattr(self.store, "get_live_pool_budget_inputs", None)
            if callable(live_budget_fn):
                clients, has_unknown_clients = await live_budget_fn(action)
            else:
                raw_clients = budget_meta.get("client_inputs") or []
                has_unknown_clients = bool(budget_meta.get("has_unknown_clients", False))
                if not raw_clients and not has_unknown_clients:
                    return ("REJECTED_BY_POLICY", "POOL_BUDGET_INPUTS_MISSING")
                clients = [PoolClientBudget.model_validate(c) for c in raw_clients]

            budget_eval = evaluate_pool_budget(
                pg_max_connections=waits.max_connections,
                clients=clients,
                monitoring_reserve=int(budget_meta.get("monitoring_reserve", 5)),
                ops_reserve=int(budget_meta.get("ops_reserve", 5)),
                has_unknown_clients=has_unknown_clients,
            )
            if not budget_eval.passed:
                return ("REJECTED_BY_POLICY", budget_eval.rejection_reason or "POOL_BUDGET_EXCEEDED")

        if action.action_type == "ROLLBACK_IMAGE_DIGEST":
            img = str(action.proposed_change_json.get("image_digest", ""))
            if not any(img.startswith(p) for p in TRUSTED_IMAGE_PREFIXES):
                return ("REJECTED_BY_POLICY", "UNTRUSTED_IMAGE_REGISTRY")

        return None

    async def _wait_for_rollout(
        self, namespace: str, name: str, target_generation: int
    ) -> tuple[bool, LiveDeploymentState]:
        deadline = time.monotonic() + self.rollout_timeout_seconds
        live = await self.adapter.get_deployment(namespace, name)
        while True:
            if (
                live.observed_generation >= target_generation
                and live.ready_replicas >= live.desired_replicas
                and live.desired_replicas > 0
            ):
                return True, live
            if time.monotonic() >= deadline:
                return False, live
            await asyncio.sleep(self.rollout_poll_interval_seconds)
            live = await self.adapter.get_deployment(namespace, name)

    async def _finalize_post_patch(
        self,
        action: ClaimedAction,
        receipt_dict: dict[str, Any],
        target_generation: int,
        *,
        reconciled_without_repatch: bool = False,
    ) -> ExecutionOutcome:
        converged, live_after = await self._wait_for_rollout(
            action.target_namespace, action.target_workload, target_generation
        )
        receipt_dict["observed_generation"] = live_after.observed_generation
        receipt_dict["ready_replicas"] = live_after.ready_replicas
        receipt_dict["desired_replicas"] = live_after.desired_replicas
        receipt_dict["reconciled_without_repatch"] = reconciled_without_repatch

        if not converged:
            revert_id = None
            reason = "ROLLOUT_OBSERVATION_TIMEOUT"
            if action.action_type == "RESTORE_POOL_PROFILE":
                post_safety = await self.store.get_live_safety_state(action.policy_id)
                if not post_safety.automation_paused:
                    revert_id = await self.store.create_compensating_revert(
                        action, live_after.uid, live_after.resource_version, reason
                    )
                    receipt_dict["compensating_revert_id"] = revert_id
            await self.store.mark_terminal(
                action.action_id,
                action.incident_id,
                "FAILED",
                reason,
                k8s_receipt_json=receipt_dict,
            )
            return ExecutionOutcome(
                action_id=action.action_id,
                final_state="FAILED",
                reason=reason,
                reconciled_without_repatch=reconciled_without_repatch,
                compensating_revert_id=revert_id,
            )

        # Post-M1 safety guard (docs/13 §13.1): trigger compensating revert if DB pressure worsens
        # unless global emergency stop (BR-18) is active (operator owns manual control when paused).
        if action.action_type == "RESTORE_POOL_PROFILE":
            post_waits = await self.store.get_live_db_waits()
            if post_waits.available and (
                (post_waits.blocked_sessions is not None and post_waits.blocked_sessions >= 1)
                or post_waits.conn_utilization > 0.85
            ):
                post_safety = await self.store.get_live_safety_state(action.policy_id)
                reason = (
                    f"POST_M1_DB_PRESSURE:blocked={post_waits.blocked_sessions},"
                    f"util={post_waits.conn_utilization:.3f}"
                )
                revert_id = None
                if post_safety.automation_paused:
                    reason = f"{reason}:AUTOMATION_PAUSED_NO_REVERT"
                else:
                    revert_id = await self.store.create_compensating_revert(
                        action, live_after.uid, live_after.resource_version, reason
                    )
                receipt_dict["compensating_revert_id"] = revert_id
                await self.store.mark_terminal(
                    action.action_id,
                    action.incident_id,
                    "FAILED",
                    reason,
                    k8s_receipt_json=receipt_dict,
                )
                return ExecutionOutcome(
                    action_id=action.action_id,
                    final_state="FAILED",
                    reason=reason,
                    reconciled_without_repatch=reconciled_without_repatch,
                    compensating_revert_id=revert_id,
                )

        # Mark OBSERVED so independent recovery-verifier takes over (K8s 200 OK never closes incident).
        await self.store.mark_observed(action.action_id, action.incident_id, receipt_dict)
        return ExecutionOutcome(
            action_id=action.action_id,
            final_state="OBSERVED",
            reason="ROLLOUT_OBSERVED_AWAITING_VERIFIER",
            reconciled_without_repatch=reconciled_without_repatch,
        )

    async def execute_claimed_action(
        self, action: ClaimedAction, *, now_utc: datetime | None = None
    ) -> ExecutionOutcome:
        """Execute one CLAIMED action with journal-before-write & conditional K8s patch."""
        live = await self.adapter.get_deployment(action.target_namespace, action.target_workload)
        blocked = await self._preflight_check(action, live, now_utc=now_utc)
        if blocked is not None:
            terminal_state, reason = blocked
            await self.store.mark_terminal(
                action.action_id, action.incident_id, terminal_state, reason
            )
            return ExecutionOutcome(
                action_id=action.action_id, final_state=terminal_state, reason=reason
            )

        pre_image = _capture_live_pre_image(live, action.action_type)
        patch_body = build_strategic_merge_patch(
            action_type=action.action_type,
            container_name=live.container_name,
            expected_resource_version=action.expected_resource_version,
            proposed_change_json=action.proposed_change_json,
        )

        # Step 3 (STRATUS): Journal pre-image & state='SUBMITTED' BEFORE calling K8s API.
        await self.store.journal_submitted(
            action.action_id, pre_image, receipt_meta={"reconcile_attempts": 0}
        )

        try:
            receipt = await self.adapter.patch_deployment(
                action.target_namespace,
                action.target_workload,
                action.expected_resource_version,
                patch_body,
            )
        except OptimisticConcurrencyError as exc:
            await self.store.mark_terminal(
                action.action_id, action.incident_id, "SUPERSEDED", f"K8S_CONFLICT:{exc}"
            )
            return ExecutionOutcome(
                action_id=action.action_id, final_state="SUPERSEDED", reason=f"K8S_CONFLICT:{exc}"
            )
        except AdmissionDeniedError as exc:
            await self.store.mark_terminal(
                action.action_id,
                action.incident_id,
                "REJECTED_BY_POLICY",
                f"K8S_ADMISSION_DENIED:{exc}",
            )
            return ExecutionOutcome(
                action_id=action.action_id,
                final_state="REJECTED_BY_POLICY",
                reason=f"K8S_ADMISSION_DENIED:{exc}",
            )

        return await self._finalize_post_patch(
            action, receipt.model_dump(mode="json"), receipt.generation
        )

    async def reconcile_submitted_action(
        self, action: ClaimedAction, *, now_utc: datetime | None = None
    ) -> ExecutionOutcome:
        """STRATUS crash & lost-acknowledgment reconciliation (docs/13 §13.3 step 5).

        Reads live Deployment spec FIRST to guarantee at most 1 effective write:
        1. Target field already matches proposed_change_json -> advance to OBSERVED without re-patch.
        2. Live spec still matches pre_image_json & resourceVersion unchanged -> at most 1 retry.
        3. Otherwise (unrelated live change) -> mark SUPERSEDED and escalate.
        """
        live = await self.adapter.get_deployment(action.target_namespace, action.target_workload)

        if _matches_proposed_change(live, action):
            receipt_dict = {
                "namespace": live.namespace,
                "name": live.name,
                "uid": live.uid,
                "new_resource_version": live.resource_version,
                "generation": live.generation,
                "adapter_mode": "reconciled_readback",
                "reconciled_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            }
            return await self._finalize_post_patch(
                action, receipt_dict, live.generation, reconciled_without_repatch=True
            )

        reconcile_attempts = int((action.k8s_receipt_json or {}).get("reconcile_attempts", 0))
        if (
            _matches_pre_image(live, action)
            and live.uid == action.expected_k8s_uid
            and live.resource_version == action.expected_resource_version
        ):
            if reconcile_attempts >= 1:
                await self.store.mark_terminal(
                    action.action_id,
                    action.incident_id,
                    "FAILED",
                    "MAX_RECONCILE_RESUBMISSIONS_EXCEEDED",
                )
                return ExecutionOutcome(
                    action_id=action.action_id,
                    final_state="FAILED",
                    reason="MAX_RECONCILE_RESUBMISSIONS_EXCEEDED",
                )

            blocked = await self._preflight_check(action, live, now_utc=now_utc)
            if blocked is not None:
                terminal_state, reason = blocked
                await self.store.mark_terminal(
                    action.action_id, action.incident_id, terminal_state, reason
                )
                return ExecutionOutcome(
                    action_id=action.action_id, final_state=terminal_state, reason=reason
                )

            patch_body = build_strategic_merge_patch(
                action_type=action.action_type,
                container_name=live.container_name,
                expected_resource_version=action.expected_resource_version,
                proposed_change_json=action.proposed_change_json,
            )
            await self.store.journal_submitted(
                action.action_id,
                action.pre_image_json,
                receipt_meta={"reconcile_attempts": reconcile_attempts + 1},
            )
            try:
                receipt = await self.adapter.patch_deployment(
                    action.target_namespace,
                    action.target_workload,
                    action.expected_resource_version,
                    patch_body,
                )
            except OptimisticConcurrencyError as exc:
                await self.store.mark_terminal(
                    action.action_id, action.incident_id, "SUPERSEDED", f"K8S_CONFLICT:{exc}"
                )
                return ExecutionOutcome(
                    action_id=action.action_id,
                    final_state="SUPERSEDED",
                    reason=f"K8S_CONFLICT:{exc}",
                )
            except AdmissionDeniedError as exc:
                await self.store.mark_terminal(
                    action.action_id,
                    action.incident_id,
                    "REJECTED_BY_POLICY",
                    f"K8S_ADMISSION_DENIED:{exc}",
                )
                return ExecutionOutcome(
                    action_id=action.action_id,
                    final_state="REJECTED_BY_POLICY",
                    reason=f"K8S_ADMISSION_DENIED:{exc}",
                )

            return await self._finalize_post_patch(
                action, receipt.model_dump(mode="json"), receipt.generation
            )

        await self.store.mark_terminal(
            action.action_id,
            action.incident_id,
            "SUPERSEDED",
            "UNRELATED_LIVE_REVISION_CHANGE",
            k8s_receipt_json={
                "expected_resource_version": action.expected_resource_version,
                "live_resource_version": live.resource_version,
            },
        )
        return ExecutionOutcome(
            action_id=action.action_id,
            final_state="SUPERSEDED",
            reason="UNRELATED_LIVE_REVISION_CHANGE",
        )

    async def run_once(self) -> ExecutionOutcome | None:
        """Reconcile any stale SUBMITTED action first, else claim & execute next AUTHORIZED action."""
        stale = await self.store.claim_submitted_for_reconciliation(
            self.lease_owner, self.lease_seconds
        )
        if stale is not None:
            logger.info("Reconciling stale SUBMITTED action %s", stale.action_id)
            return await self.reconcile_submitted_action(stale)

        claimed = await self.store.claim_next_authorized_action(
            self.lease_owner, self.lease_seconds
        )
        if claimed is None:
            return None
        logger.info("Executing claimed action %s (%s)", claimed.action_id, claimed.action_type)
        return await self.execute_claimed_action(claimed)

    async def run_forever(self, poll_interval_seconds: float = 2.0) -> None:
        while True:
            try:
                outcome = await self.run_once()
                if outcome is not None:
                    logger.info(
                        "Action %s finished with state=%s (%s)",
                        outcome.action_id,
                        outcome.final_state,
                        outcome.reason,
                    )
                    continue
            except Exception:
                logger.exception("Unhandled error in recovery-executor poll iteration")
            await asyncio.sleep(poll_interval_seconds)

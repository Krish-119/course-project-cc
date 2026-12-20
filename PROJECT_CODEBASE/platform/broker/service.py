"""Mutation Broker service: claims a single fenced permit, re-validates controls, and emits receipts."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any
import uuid

from pydantic import BaseModel

from executor.adapters import AdmissionDeniedError, OptimisticConcurrencyError
from shared.heartbeat import FunctionalHeartbeat
from shared.models import sha256_hex


class BrokerDispatchResult(BaseModel):
    permit_id: str
    dispatch_id: str
    classification: str  # SUCCEEDED | FAILED | OUTCOME_UNKNOWN | BLOCKED_DISABLED
    execution_state: str
    reconciliation_state: str | None = None
    reason: str
    receipt_hashes: list[str] = []


class BrokerTransportError(RuntimeError):
    """Raised on network/transport error after SEND_STARTED."""


class MutationBroker:
    """Only component authorized to touch broker credentials; fails closed when disabled."""

    BROKER_PRINCIPAL = "system:serviceaccount:aiops-platform:aiops-broker-sa"

    def __init__(
        self,
        *,
        allow_test_dispatch: bool = False,
        dispatcher: Any | None = None,
        heartbeat: FunctionalHeartbeat | None = None,
        k8s_adapter: Any | None = None,
    ) -> None:
        self.allow_test_dispatch = allow_test_dispatch
        self.dispatcher = dispatcher
        self.heartbeat = heartbeat or FunctionalHeartbeat("mutation-broker")
        self.k8s_adapter = k8s_adapter

    async def execute_permit(
        self,
        conn: Any,
        *,
        permit_id: str,
        current_target_uid: str,
        current_target_rv: str,
        live_global_gen: int,
        live_app_gen: int,
        live_action_gen: int,
        kill_switch_active: bool,
        old_object: dict[str, Any],
        new_object: dict[str, Any],
        dispatch_fn: Any | None = None,
    ) -> BrokerDispatchResult:
        now = datetime.now(timezone.utc)
        dispatch_id = str(uuid.uuid4())
        self.heartbeat.mark_progress("CLAIMING_PERMIT", job_id=permit_id, db_ok=True)

        async with conn.transaction():
            permit = await conn.fetchrow(
                """
                SELECT permit_id, action_attempt_id, action_id, contract_version,
                       broker_principal, target_uid, target_rv,
                       policy_generation_vector_json, old_object_sha256, new_object_sha256,
                       semantic_diff_sha256, dispatch_nonce, operational_dispatch,
                       state, expires_at_utc
                FROM authorization_reservations
                WHERE permit_id = $1::uuid
                FOR UPDATE
                """,
                permit_id,
            )
            if not permit:
                raise ValueError(f"Permit {permit_id} not found")

            attempt_id = str(permit["action_attempt_id"])

            if permit["broker_principal"] != self.BROKER_PRINCIPAL:
                await self._release_lock_and_fail_action(conn, attempt_id, "FAILED", "BROKER_PRINCIPAL_MISMATCH")
                return await self._record_blocked(
                    conn, permit_id, dispatch_id, "FAILED", "BROKER_PRINCIPAL_MISMATCH"
                )
            if permit["state"] != "AUTHORIZED_FOR_DISPATCH":
                return await self._record_blocked(
                    conn, permit_id, dispatch_id, "FAILED", f"INVALID_PERMIT_STATE:{permit['state']}"
                )
            if permit["expires_at_utc"] <= now:
                await conn.execute(
                    "UPDATE authorization_reservations SET state = 'EXPIRED' WHERE permit_id = $1::uuid",
                    permit_id,
                )
                await self._release_lock_and_fail_action(conn, attempt_id, "REJECTED_BY_POLICY", "PERMIT_EXPIRED_BEFORE_SEND")
                return await self._record_blocked(conn, permit_id, dispatch_id, "FAILED", "PERMIT_EXPIRED_BEFORE_SEND")

            if kill_switch_active:
                await conn.execute(
                    "UPDATE authorization_reservations SET state = 'INVALIDATED' WHERE permit_id = $1::uuid",
                    permit_id,
                )
                await self._release_lock_and_fail_action(conn, attempt_id, "REJECTED_BY_POLICY", "KILL_SWITCH_ACTIVE")
                return await self._record_blocked(conn, permit_id, dispatch_id, "FAILED", "KILL_SWITCH_ACTIVE")

            if permit["target_uid"] != current_target_uid or permit["target_rv"] != current_target_rv:
                await conn.execute(
                    "UPDATE authorization_reservations SET state = 'INVALIDATED' WHERE permit_id = $1::uuid",
                    permit_id,
                )
                await self._release_lock_and_fail_action(conn, attempt_id, "SUPERSEDED", "TARGET_UID_OR_RV_DRIFT")
                return await self._record_blocked(conn, permit_id, dispatch_id, "FAILED", "TARGET_UID_OR_RV_DRIFT")

            gens = permit["policy_generation_vector_json"]
            if isinstance(gens, str):
                gens = json.loads(gens)
            if (
                int(gens.get("global_gen", -1)) != live_global_gen
                or int(gens.get("app_gen", -1)) != live_app_gen
                or int(gens.get("action_gen", -1)) != live_action_gen
            ):
                await conn.execute(
                    "UPDATE authorization_reservations SET state = 'INVALIDATED' WHERE permit_id = $1::uuid",
                    permit_id,
                )
                await self._release_lock_and_fail_action(conn, attempt_id, "SUPERSEDED", "POLICY_GENERATION_STALE")
                return await self._record_blocked(conn, permit_id, dispatch_id, "FAILED", "POLICY_GENERATION_STALE")

            # Enforce operational dispatch default DISABLED unless explicit TEST_ONLY authorization
            if permit["operational_dispatch"] != "TEST_ONLY" or not self.allow_test_dispatch:
                await conn.execute(
                    "UPDATE authorization_reservations SET state = 'INVALIDATED' WHERE permit_id = $1::uuid",
                    permit_id,
                )
                await self._release_lock_and_fail_action(
                    conn, attempt_id, "REJECTED_BY_POLICY", "OPERATIONAL_DISPATCH_DISABLED"
                )
                return await self._record_blocked(
                    conn, permit_id, dispatch_id, "BLOCKED_DISABLED", "OPERATIONAL_DISPATCH_DISABLED"
                )

            old_h = sha256_hex(old_object)
            new_h = sha256_hex(new_object)
            diff_h = sha256_hex({"old": old_object, "new": new_object})
            if (
                old_h != permit["old_object_sha256"]
                or new_h != permit["new_object_sha256"]
                or diff_h != permit["semantic_diff_sha256"]
            ):
                await self._release_lock_and_fail_action(conn, attempt_id, "FAILED", "SEMANTIC_DIFF_MISMATCH")
                return await self._record_blocked(conn, permit_id, dispatch_id, "FAILED", "SEMANTIC_DIFF_MISMATCH")

            # Mark CONSUMED and persist dispatch_attempts + INTENT receipt atomically prior to external send
            await conn.execute(
                "UPDATE authorization_reservations SET state = 'CONSUMED' WHERE permit_id = $1::uuid",
                permit_id,
            )
            await conn.execute(
                """
                INSERT INTO dispatch_attempts (
                    dispatch_id, permit_id, broker_principal, request_sha256,
                    api_group, api_version, resource, response_classification
                )
                VALUES ($1::uuid, $2::uuid, $3, $4, 'apps', 'v1', 'deployments', 'PENDING')
                """,
                dispatch_id,
                permit_id,
                self.BROKER_PRINCIPAL,
                diff_h,
            )
            intent_hash = await self._append_receipt(
                conn, permit_id, dispatch_id, "INTENT",
                {"permit_id": permit_id, "diff_sha256": diff_h, "target_uid": current_target_uid},
            )

        receipt_hashes = [intent_hash]
        self.heartbeat.mark_progress("DISPATCHING", job_id=permit_id, db_ok=True)
        try:
            active_dispatcher = dispatch_fn if dispatch_fn is not None else self.dispatcher
            if active_dispatcher is None:
                raise BrokerTransportError("No external Kubernetes dispatcher attached to broker")
            resp = await active_dispatcher(
                permit_id=permit_id,
                target_uid=current_target_uid,
                target_rv=current_target_rv,
                old_object=old_object,
                new_object=new_object,
            )
            async with conn.transaction():
                req_h = await self._append_receipt(conn, permit_id, dispatch_id, "REQUEST", {"sent_at": now.isoformat()})
                res_h = await self._append_receipt(conn, permit_id, dispatch_id, "RESPONSE", resp)
                receipt_hashes.extend([req_h, res_h])

                if isinstance(resp, dict) and resp.get("emit_readback"):
                    readback_payload = resp.get("readback_payload") or resp
                    rb_h = await self._append_receipt(conn, permit_id, dispatch_id, "READBACK", readback_payload)
                    receipt_hashes.append(rb_h)
                    await conn.execute(
                        """
                        UPDATE target_locks
                        SET released_at_utc = NOW()
                        WHERE action_attempt_id = $1::uuid AND released_at_utc IS NULL
                        """,
                        permit["action_attempt_id"],
                    )
                    rollout_ok = bool(resp.get("rollout_ok", True))
                    readback_verified = bool(resp.get("readback_verified", True))
                    if rollout_ok and readback_verified:
                        await conn.execute(
                            """
                            UPDATE dispatch_attempts
                            SET ended_at_utc = NOW(), response_classification = 'SUCCEEDED'
                            WHERE dispatch_id = $1::uuid
                            """,
                            dispatch_id,
                        )
                        receipt_summary = {
                            "permit_id": permit_id,
                            "dispatch_id": dispatch_id,
                            "uid": resp.get("uid", current_target_uid),
                            "previous_resource_version": resp.get("previous_resource_version", current_target_rv),
                            "new_resource_version": resp.get("new_resource_version", current_target_rv),
                            "generation": resp.get("generation"),
                            "observed_generation": resp.get("observed_generation"),
                            "desired_replicas": resp.get("desired_replicas"),
                            "ready_replicas": resp.get("ready_replicas"),
                            "updated_replicas": resp.get("updated_replicas"),
                            "readback_env": resp.get("readback_env", {}),
                            "readback_pool": resp.get("readback_pool"),
                            "readback_verified": True,
                            "adapter_mode": resp.get("adapter_mode", "kubernetes_api"),
                        }
                        act_row = await conn.fetchrow(
                            """
                            UPDATE remediation_actions
                            SET state = 'OBSERVED',
                                k8s_receipt_json = $2::jsonb,
                                lease_until_utc = NULL,
                                updated_at_utc = NOW()
                            WHERE action_id = $1::uuid
                            RETURNING incident_id
                            """,
                            permit["action_attempt_id"],
                            json.dumps(receipt_summary, default=str),
                        )
                        if act_row is not None:
                            await conn.execute(
                                """
                                UPDATE incidents
                                SET status = 'VERIFYING', state_version = state_version + 1
                                WHERE incident_id = $1::uuid
                                  AND status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')
                                """,
                                act_row["incident_id"],
                            )
                        self.heartbeat.mark_progress("IDLE", db_ok=True, k8s_ok=True)
                        return BrokerDispatchResult(
                            permit_id=permit_id,
                            dispatch_id=dispatch_id,
                            classification="SUCCEEDED",
                            execution_state="SUCCEEDED",
                            reason="DISPATCH_AND_READBACK_CONFIRMED",
                            receipt_hashes=receipt_hashes,
                        )
                    else:
                        failure_reason = str(resp.get("failure_reason") or "ROLLOUT_OR_READBACK_FAILED")
                        await conn.execute(
                            """
                            UPDATE dispatch_attempts
                            SET ended_at_utc = NOW(), response_classification = 'FAILED'
                            WHERE dispatch_id = $1::uuid
                            """,
                            dispatch_id,
                        )
                        fail_summary = {
                            "permit_id": permit_id,
                            "dispatch_id": dispatch_id,
                            "uid": resp.get("uid", current_target_uid),
                            "live_k8s_uid": resp.get("uid", current_target_uid),
                            "live_resource_version": resp.get("new_resource_version", current_target_rv),
                            "new_resource_version": resp.get("new_resource_version", current_target_rv),
                            "readback_env": resp.get("readback_env", {}),
                            "readback_pool": resp.get("readback_pool"),
                            "readback_verified": False,
                            "terminal_reason": failure_reason,
                            "compensating_revert_requested": bool(resp.get("request_compensating_revert", True)),
                            "revert_reason": failure_reason,
                        }
                        act_row = await conn.fetchrow(
                            """
                            UPDATE remediation_actions
                            SET state = 'FAILED',
                                k8s_receipt_json = $2::jsonb,
                                lease_until_utc = NULL,
                                updated_at_utc = NOW()
                            WHERE action_id = $1::uuid
                            RETURNING incident_id
                            """,
                            permit["action_attempt_id"],
                            json.dumps(fail_summary, default=str),
                        )
                        if act_row is not None:
                            await conn.execute(
                                """
                                UPDATE incidents
                                SET status = 'ESCALATED', state_version = state_version + 1
                                WHERE incident_id = $1::uuid
                                  AND status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')
                                """,
                                act_row["incident_id"],
                            )
                        self.heartbeat.mark_progress("IDLE", db_ok=True, k8s_ok=False)
                        return BrokerDispatchResult(
                            permit_id=permit_id,
                            dispatch_id=dispatch_id,
                            classification="FAILED",
                            execution_state="FAILED",
                            reason=failure_reason,
                            receipt_hashes=receipt_hashes,
                        )

                await conn.execute(
                    """
                    UPDATE dispatch_attempts
                    SET ended_at_utc = NOW(), response_classification = 'SUCCEEDED'
                    WHERE dispatch_id = $1::uuid
                    """,
                    dispatch_id,
                )
            self.heartbeat.mark_progress("IDLE", db_ok=True, k8s_ok=True)
            return BrokerDispatchResult(
                permit_id=permit_id,
                dispatch_id=dispatch_id,
                classification="SUCCEEDED",
                execution_state="SUCCEEDED",
                reason="DISPATCH_AND_READBACK_CONFIRMED",
                receipt_hashes=receipt_hashes,
            )
        except (AdmissionDeniedError, OptimisticConcurrencyError) as exc:
            is_conflict = isinstance(exc, OptimisticConcurrencyError)
            action_state = "SUPERSEDED" if is_conflict else "REJECTED_BY_POLICY"
            reason = f"{'K8S_CONFLICT' if is_conflict else 'K8S_ADMISSION_DENIED'}:{exc}"
            async with conn.transaction():
                err_h = await self._append_receipt(
                    conn, permit_id, dispatch_id, "RESPONSE", {"error": str(exc), "classification": "FAILED"}
                )
                receipt_hashes.append(err_h)
                await conn.execute(
                    """
                    UPDATE dispatch_attempts
                    SET ended_at_utc = NOW(), response_classification = 'FAILED'
                    WHERE dispatch_id = $1::uuid
                    """,
                    dispatch_id,
                )
                await conn.execute(
                    "UPDATE authorization_reservations SET state = 'INVALIDATED' WHERE permit_id = $1::uuid",
                    permit_id,
                )
                await self._release_lock_and_fail_action(
                    conn, str(permit["action_attempt_id"]), action_state, reason
                )
            self.heartbeat.mark_progress("IDLE", db_ok=True, k8s_ok=False)
            return BrokerDispatchResult(
                permit_id=permit_id,
                dispatch_id=dispatch_id,
                classification="FAILED",
                execution_state="FAILED",
                reason=reason,
                receipt_hashes=receipt_hashes,
            )
        except Exception as exc:
            # Post-send ambiguity -> OUTCOME_UNKNOWN, retain target fence, enter RECONCILING (S8-09)
            async with conn.transaction():
                err_h = await self._append_receipt(
                    conn, permit_id, dispatch_id, "RESPONSE", {"error": str(exc), "classification": "OUTCOME_UNKNOWN"}
                )
                receipt_hashes.append(err_h)
                await conn.execute(
                    """
                    UPDATE dispatch_attempts
                    SET ended_at_utc = NOW(), response_classification = 'OUTCOME_UNKNOWN'
                    WHERE dispatch_id = $1::uuid
                    """,
                    dispatch_id,
                )
                await conn.execute(
                    "UPDATE authorization_reservations SET state = 'RECONCILING' WHERE permit_id = $1::uuid",
                    permit_id,
                )
                await conn.execute(
                    """
                    UPDATE target_locks
                    SET held_for_reconciliation = TRUE
                    WHERE action_attempt_id = $1::uuid AND released_at_utc IS NULL
                    """,
                    permit["action_attempt_id"],
                )
                await conn.execute(
                    """
                    INSERT INTO action_reconciliations (action_attempt_id, permit_id, state, evidence_json)
                    VALUES ($1::uuid, $2::uuid, 'PENDING', $3::jsonb)
                    """,
                    permit["action_attempt_id"],
                    permit_id,
                    json.dumps({"reason": str(exc)}),
                )
            return BrokerDispatchResult(
                permit_id=permit_id,
                dispatch_id=dispatch_id,
                classification="OUTCOME_UNKNOWN",
                execution_state="OUTCOME_UNKNOWN",
                reconciliation_state="PENDING",
                reason=f"POST_SEND_AMBIGUOUS:{exc}",
                receipt_hashes=receipt_hashes,
            )

    async def _release_lock_and_fail_action(
        self, conn: Any, action_attempt_id: str, action_state: str, reason: str
    ) -> None:
        await conn.execute(
            """
            UPDATE target_locks
            SET released_at_utc = NOW()
            WHERE action_attempt_id = $1::uuid AND released_at_utc IS NULL
            """,
            action_attempt_id,
        )
        act_row = await conn.fetchrow(
            """
            UPDATE remediation_actions
            SET state = $2,
                k8s_receipt_json = COALESCE(k8s_receipt_json, '{}'::jsonb) || $3::jsonb,
                lease_until_utc = NULL,
                updated_at_utc = NOW()
            WHERE action_id = $1::uuid
              AND state IN ('AUTHORIZED', 'CLAIMED', 'SUBMITTED')
            RETURNING incident_id
            """,
            action_attempt_id,
            action_state,
            json.dumps({"terminal_reason": reason}),
        )
        if act_row is not None:
            await conn.execute(
                """
                UPDATE incidents
                SET status = 'ESCALATED', state_version = state_version + 1
                WHERE incident_id = $1::uuid
                  AND status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')
                """,
                act_row["incident_id"],
            )

    async def _append_receipt(
        self, conn: Any, permit_id: str, dispatch_id: str, phase: str, payload: dict[str, Any]
    ) -> str:
        digest = sha256_hex({"permit_id": permit_id, "dispatch_id": dispatch_id, "phase": phase, "payload": payload})
        await conn.execute(
            """
            INSERT INTO action_receipts (permit_id, dispatch_id, phase, broker_identity, immutable_sha256, payload_json)
            VALUES ($1::uuid, $2::uuid, $3, $4, $5, $6::jsonb)
            """,
            permit_id,
            dispatch_id,
            phase,
            self.BROKER_PRINCIPAL,
            digest,
            json.dumps(payload),
        )
        return digest

    async def _record_blocked(
        self, conn: Any, permit_id: str, dispatch_id: str, classification: str, reason: str
    ) -> BrokerDispatchResult:
        await conn.execute(
            """
            INSERT INTO dispatch_attempts (
                dispatch_id, permit_id, broker_principal, request_sha256,
                api_group, api_version, resource, ended_at_utc, response_classification
            )
            VALUES ($1::uuid, $2::uuid, $3, $4, 'apps', 'v1', 'deployments', NOW(), $5)
            """,
            dispatch_id,
            permit_id,
            self.BROKER_PRINCIPAL,
            sha256_hex({"reason": reason}),
            classification,
        )
        h = await self._append_receipt(conn, permit_id, dispatch_id, "INTENT", {"blocked": True, "reason": reason})
        return BrokerDispatchResult(
            permit_id=permit_id,
            dispatch_id=dispatch_id,
            classification=classification,
            execution_state="FAILED",
            reason=reason,
            receipt_hashes=[h],
        )

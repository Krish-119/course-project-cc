"""PostgreSQL ops_db & read-only app_db persistence layer for recovery-executor."""

from __future__ import annotations

import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Protocol

import asyncpg
from pydantic import BaseModel, ConfigDict, Field

try:
    from policy.models import PoolClientBudget
    from policy.planner import compute_action_digest
except ImportError:  # pragma: no cover - package path fallback
    from ..policy.models import PoolClientBudget  # type: ignore[no-redef]
    from ..policy.planner import compute_action_digest  # type: ignore[no-redef]

KNOWN_APP_DB_CLIENTS = frozenset({"reservation-service", "availability-service"})


class ClaimedAction(BaseModel):
    model_config = ConfigDict(extra="allow")

    action_id: str
    incident_id: str
    analysis_id: str
    policy_id: str
    idempotency_key: str
    action_type: str
    target_namespace: str
    target_workload: str
    expected_k8s_uid: str
    expected_resource_version: str
    pre_image_json: dict[str, Any] = Field(default_factory=dict)
    proposed_change_json: dict[str, Any] = Field(default_factory=dict)
    pool_budget_json: dict[str, Any] | None = None
    action_digest: str
    state: str
    approved_by: str | None = None
    approved_at_utc: datetime | None = None
    lease_owner: str | None = None
    lease_until_utc: datetime | None = None
    k8s_receipt_json: dict[str, Any] | None = None
    expires_at_utc: datetime


class LiveSafetyState(BaseModel):
    model_config = ConfigDict(extra="forbid")

    automation_paused: bool
    policy_mode: str
    policy_is_active: bool
    policy_expires_at_utc: datetime
    allowed_targets: list[str]
    allowed_actions: list[str]


class LiveDbWaits(BaseModel):
    model_config = ConfigDict(extra="forbid")

    available: bool = True
    max_connections: int | None = 100
    active_connections: int = 0
    busy_connections: int = 0
    blocked_sessions: int | None = 0
    error: str | None = None

    @property
    def conn_utilization(self) -> float:
        if self.max_connections is None or self.max_connections <= 0:
            return 1.0
        return self.busy_connections / self.max_connections


class ExecutorStore(Protocol):
    async def claim_next_authorized_action(
        self, lease_owner: str, lease_seconds: int = 120
    ) -> ClaimedAction | None: ...

    async def claim_submitted_for_reconciliation(
        self, lease_owner: str, lease_seconds: int = 120
    ) -> ClaimedAction | None: ...

    async def get_live_safety_state(self, policy_id: str) -> LiveSafetyState: ...

    async def get_live_db_waits(self) -> LiveDbWaits: ...

    async def get_live_pool_budget_inputs(
        self, action: ClaimedAction
    ) -> tuple[list[PoolClientBudget], bool]: ...

    async def journal_submitted(
        self, action_id: str, pre_image_json: dict[str, Any], receipt_meta: dict[str, Any] | None = None
    ) -> None: ...

    async def mark_observed(
        self, action_id: str, incident_id: str, k8s_receipt_json: dict[str, Any]
    ) -> None: ...

    async def mark_terminal(
        self,
        action_id: str,
        incident_id: str,
        state: str,
        reason: str,
        k8s_receipt_json: dict[str, Any] | None = None,
        escalate_incident: bool = True,
    ) -> None: ...

    async def create_compensating_revert(
        self,
        parent_action: ClaimedAction,
        live_k8s_uid: str,
        live_resource_version: str,
        reason: str,
    ) -> str | None: ...


def _decode_json(val: Any) -> Any:
    if isinstance(val, str):
        return json.loads(val)
    return val


def _row_to_claimed_action(row: asyncpg.Record) -> ClaimedAction:
    return ClaimedAction(
        action_id=str(row["action_id"]),
        incident_id=str(row["incident_id"]),
        analysis_id=str(row["analysis_id"]),
        policy_id=str(row["policy_id"]),
        idempotency_key=row["idempotency_key"],
        action_type=row["action_type"],
        target_namespace=row["target_namespace"],
        target_workload=row["target_workload"],
        expected_k8s_uid=row["expected_k8s_uid"],
        expected_resource_version=row["expected_resource_version"],
        pre_image_json=_decode_json(row["pre_image_json"]) or {},
        proposed_change_json=_decode_json(row["proposed_change_json"]) or {},
        pool_budget_json=_decode_json(row["pool_budget_json"]),
        action_digest=row["action_digest"],
        state=row["state"],
        approved_by=str(row["approved_by"]) if row["approved_by"] else None,
        approved_at_utc=row["approved_at_utc"],
        lease_owner=row["lease_owner"],
        lease_until_utc=row["lease_until_utc"],
        k8s_receipt_json=_decode_json(row["k8s_receipt_json"]),
        expires_at_utc=row["expires_at_utc"],
    )


class AsyncpgExecutorStore:
    """PostgreSQL implementation using FOR UPDATE SKIP LOCKED (no Kafka/Redis)."""

    def __init__(
        self,
        ops_pool: asyncpg.Pool,
        app_ro_pool: asyncpg.Pool | None = None,
        *,
        actor_id: str = "recovery-executor",
    ) -> None:
        self.ops_pool = ops_pool
        self.app_ro_pool = app_ro_pool
        self.actor_id = actor_id

    async def _append_audit(
        self,
        conn: asyncpg.Connection,
        *,
        action: str,
        target_type: str,
        target_id: str,
        outcome: str,
        metadata: dict[str, Any],
    ) -> None:
        await conn.execute(
            """
            INSERT INTO audit_events
                (actor_id, actor_role, action, target_type, target_id, outcome, request_id, metadata_json)
            VALUES ($1, 'EXECUTOR_SERVICE', $2, $3, $4, $5, $6, $7::jsonb)
            """,
            self.actor_id,
            action,
            target_type,
            target_id,
            outcome,
            f"exec-{uuid.uuid4().hex[:12]}",
            json.dumps(metadata, default=str),
        )

    async def claim_next_authorized_action(
        self, lease_owner: str, lease_seconds: int = 120
    ) -> ClaimedAction | None:
        async with self.ops_pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    """
                    WITH next_action AS (
                        SELECT action_id
                        FROM remediation_actions
                        WHERE (state = 'AUTHORIZED')
                           OR (state = 'CLAIMED' AND lease_until_utc < NOW())
                        ORDER BY created_at_utc ASC
                        FOR UPDATE SKIP LOCKED
                        LIMIT 1
                    )
                    UPDATE remediation_actions a
                    SET state = 'CLAIMED',
                        lease_owner = $1,
                        lease_until_utc = NOW() + make_interval(secs => $2),
                        updated_at_utc = NOW()
                    FROM next_action
                    WHERE a.action_id = next_action.action_id
                    RETURNING a.*
                    """,
                    lease_owner,
                    float(lease_seconds),
                )
                return _row_to_claimed_action(row) if row else None

    async def claim_submitted_for_reconciliation(
        self, lease_owner: str, lease_seconds: int = 120
    ) -> ClaimedAction | None:
        async with self.ops_pool.acquire() as conn:
            async with conn.transaction():
                row = await conn.fetchrow(
                    """
                    WITH stale_submitted AS (
                        SELECT action_id
                        FROM remediation_actions
                        WHERE state = 'SUBMITTED'
                          AND (lease_until_utc IS NULL OR lease_until_utc < NOW())
                        ORDER BY updated_at_utc ASC
                        FOR UPDATE SKIP LOCKED
                        LIMIT 1
                    )
                    UPDATE remediation_actions a
                    SET lease_owner = $1,
                        lease_until_utc = NOW() + make_interval(secs => $2),
                        updated_at_utc = NOW()
                    FROM stale_submitted
                    WHERE a.action_id = stale_submitted.action_id
                    RETURNING a.*
                    """,
                    lease_owner,
                    float(lease_seconds),
                )
                return _row_to_claimed_action(row) if row else None

    async def get_live_safety_state(self, policy_id: str) -> LiveSafetyState:
        async with self.ops_pool.acquire() as conn:
            ctrl = await conn.fetchrow(
                "SELECT automation_paused FROM system_controls WHERE control_key = 'global'"
            )
            pol = await conn.fetchrow(
                """
                SELECT mode, is_active, expires_at_utc, allowed_targets, allowed_actions
                FROM remediation_policies
                WHERE policy_id = $1::uuid
                """,
                policy_id,
            )
            if pol is None:
                raise RuntimeError(f"Policy not found: {policy_id}")
            return LiveSafetyState(
                automation_paused=bool(ctrl["automation_paused"]) if ctrl else True,
                policy_mode=pol["mode"],
                policy_is_active=bool(pol["is_active"]),
                policy_expires_at_utc=pol["expires_at_utc"],
                allowed_targets=list(pol["allowed_targets"] or []),
                allowed_actions=list(pol["allowed_actions"] or []),
            )

    async def get_live_db_waits(self) -> LiveDbWaits:
        if self.app_ro_pool is None:
            return LiveDbWaits(
                available=False,
                max_connections=None,
                blocked_sessions=None,
                error="APP_DB_RO_NOT_CONFIGURED",
            )
        try:
            async with self.app_ro_pool.acquire() as conn:
                row = await conn.fetchrow(
                    """
                    SELECT max_connections, active_connections, busy_connections, blocked_sessions
                    FROM vw_db_waits
                    """
                )
                if (
                    row is None
                    or row["max_connections"] is None
                    or row["blocked_sessions"] is None
                ):
                    return LiveDbWaits(
                        available=False,
                        max_connections=None,
                        blocked_sessions=None,
                        error="VW_DB_WAITS_EMPTY_OR_NULL",
                    )
                return LiveDbWaits(
                    available=True,
                    max_connections=int(row["max_connections"]),
                    active_connections=int(row["active_connections"] or 0),
                    busy_connections=int(row["busy_connections"] or 0),
                    blocked_sessions=int(row["blocked_sessions"]),
                )
        except Exception as exc:  # pragma: no cover - live DB error path
            return LiveDbWaits(
                available=False,
                max_connections=None,
                blocked_sessions=None,
                error=f"DB_WAITS_QUERY_ERROR:{type(exc).__name__}",
            )

    async def get_live_pool_budget_inputs(
        self, action: ClaimedAction
    ) -> tuple[list[PoolClientBudget], bool]:
        """A08: Enumerate ALL active DB-client services in ops_db with peak HPA + surge demand.

        Fails closed (has_unknown_clients=True) if any DB-client service lacks an approved pool profile.
        """
        async with self.ops_pool.acquire() as conn:
            app_id = await conn.fetchval(
                "SELECT app_id FROM remediation_policies WHERE policy_id = $1::uuid",
                action.policy_id,
            )
            if not app_id:
                return ([], True)

            svc_rows = await conn.fetch(
                """
                SELECT * FROM services
                WHERE app_id = $1 AND component_type = 'service'
                ORDER BY logical_name ASC
                """,
                app_id,
            )
            prof_rows = await conn.fetch(
                """
                SELECT pp.*
                FROM pool_profiles pp
                JOIN services s ON s.service_id = pp.service_id
                WHERE s.app_id = $1
                ORDER BY pp.is_approved DESC, pp.created_at_utc DESC
                """,
                app_id,
            )
            sql_edge_rows = await conn.fetch(
                """
                SELECT DISTINCT source_service
                FROM topology_edges
                WHERE app_id = $1 AND relation_type = 'SQL'
                """,
                app_id,
            )

        profiles_by_service: dict[Any, list[dict[str, Any]]] = {}
        for pr in prof_rows:
            profiles_by_service.setdefault(pr["service_id"], []).append(dict(pr))
        sql_sources = {str(r["source_service"]) for r in sql_edge_rows}

        clients: list[PoolClientBudget] = []
        has_unknown_clients = False
        seen_target = False

        for row in svc_rows:
            s_dict = dict(row)
            svc_name = str(s_dict.get("logical_name") or s_dict.get("service_name") or "")
            svc_id = s_dict["service_id"]
            uses_db_col = s_dict.get("uses_app_db")
            is_db_client = bool(
                (uses_db_col is True)
                or (uses_db_col is None and svc_name in KNOWN_APP_DB_CLIENTS)
                or (svc_name in KNOWN_APP_DB_CLIENTS and uses_db_col is not False)
                or (svc_name == action.target_workload)
                or (svc_id in profiles_by_service)
                or bool(s_dict.get("current_pool_profile"))
                or (svc_name in sql_sources)
            )
            if not is_db_client:
                continue

            desired = max(1, int(s_dict.get("replicas_desired") or 1))
            hpa_raw = s_dict.get("hpa_max_replicas")
            hpa_max = int(hpa_raw) if hpa_raw is not None else desired
            peak_max_replicas = max(desired, hpa_max)
            surge_raw = s_dict.get("max_surge")
            max_surge = int(surge_raw) if surge_raw is not None else 1

            approved_profiles = [
                p for p in profiles_by_service.get(svc_id, []) if bool(p.get("is_approved"))
            ]
            if not approved_profiles:
                has_unknown_clients = True
                continue

            if svc_name == action.target_workload:
                seen_target = True
                prop_pid = action.proposed_change_json.get("pool_profile_id")
                prop_cm = action.proposed_change_json.get("pool_profile_configmap")
                matched = [
                    p
                    for p in approved_profiles
                    if (prop_pid and p["profile_id"] == prop_pid)
                    or (prop_cm and p["configmap_name"] == prop_cm)
                ]
                if (prop_pid or prop_cm) and not matched:
                    has_unknown_clients = True
                    continue
                chosen = matched[0] if matched else approved_profiles[0]
                raw_ps = action.proposed_change_json.get("pool_size")
                raw_mo = action.proposed_change_json.get("max_overflow")
                pool_size = (
                    int(raw_ps)
                    if raw_ps is not None
                    else int(chosen["pool_size"])
                )
                max_overflow = (
                    int(raw_mo)
                    if raw_mo is not None
                    else int(chosen["max_overflow"])
                )
            else:
                cur_pid = s_dict.get("current_pool_profile")
                cur_match = [p for p in approved_profiles if cur_pid and p["profile_id"] == cur_pid]
                chosen = (
                    cur_match[0]
                    if cur_match
                    else max(
                        approved_profiles,
                        key=lambda p: int(p["pool_size"]) + int(p["max_overflow"]),
                    )
                )
                pool_size = int(chosen["pool_size"])
                max_overflow = int(chosen["max_overflow"])

            clients.append(
                PoolClientBudget(
                    service_name=svc_name,
                    max_replicas=peak_max_replicas,
                    max_surge=max_surge,
                    terminating_pods=1,
                    workers=1,
                    pool_size=pool_size,
                    max_overflow=max_overflow,
                )
            )

        if not clients or not seen_target:
            has_unknown_clients = True
        return (clients, has_unknown_clients)

    async def journal_submitted(
        self,
        action_id: str,
        pre_image_json: dict[str, Any],
        receipt_meta: dict[str, Any] | None = None,
    ) -> None:
        async with self.ops_pool.acquire() as conn:
            async with conn.transaction():
                await conn.execute(
                    """
                    UPDATE remediation_actions
                    SET state = 'SUBMITTED',
                        pre_image_json = $2::jsonb,
                        k8s_receipt_json = COALESCE($3::jsonb, k8s_receipt_json),
                        updated_at_utc = NOW()
                    WHERE action_id = $1::uuid
                    """,
                    action_id,
                    json.dumps(pre_image_json, default=str),
                    json.dumps(receipt_meta, default=str) if receipt_meta is not None else None,
                )
                await self._append_audit(
                    conn,
                    action="ACTION_JOURNALED_SUBMITTED",
                    target_type="remediation_action",
                    target_id=action_id,
                    outcome="SUCCESS",
                    metadata={"pre_image_json": pre_image_json, "receipt_meta": receipt_meta or {}},
                )

    async def mark_observed(
        self, action_id: str, incident_id: str, k8s_receipt_json: dict[str, Any]
    ) -> None:
        async with self.ops_pool.acquire() as conn:
            async with conn.transaction():
                await conn.execute(
                    """
                    UPDATE remediation_actions
                    SET state = 'OBSERVED',
                        k8s_receipt_json = $2::jsonb,
                        lease_until_utc = NULL,
                        updated_at_utc = NOW()
                    WHERE action_id = $1::uuid
                    """,
                    action_id,
                    json.dumps(k8s_receipt_json, default=str),
                )
                await conn.execute(
                    """
                    UPDATE incidents
                    SET status = 'VERIFYING', state_version = state_version + 1
                    WHERE incident_id = $1::uuid
                      AND status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')
                    """,
                    incident_id,
                )
                await self._append_audit(
                    conn,
                    action="ACTION_OBSERVED",
                    target_type="remediation_action",
                    target_id=action_id,
                    outcome="SUCCESS",
                    metadata={"incident_id": incident_id, "k8s_receipt": k8s_receipt_json},
                )

    async def mark_terminal(
        self,
        action_id: str,
        incident_id: str,
        state: str,
        reason: str,
        k8s_receipt_json: dict[str, Any] | None = None,
        escalate_incident: bool = True,
    ) -> None:
        payload = dict(k8s_receipt_json or {})
        payload["terminal_reason"] = reason
        async with self.ops_pool.acquire() as conn:
            async with conn.transaction():
                await conn.execute(
                    """
                    UPDATE remediation_actions
                    SET state = $2,
                        k8s_receipt_json = $3::jsonb,
                        lease_until_utc = NULL,
                        updated_at_utc = NOW()
                    WHERE action_id = $1::uuid
                    """,
                    action_id,
                    state,
                    json.dumps(payload, default=str),
                )
                if escalate_incident:
                    await conn.execute(
                        """
                        UPDATE incidents
                        SET status = 'ESCALATED', state_version = state_version + 1
                        WHERE incident_id = $1::uuid
                          AND status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')
                        """,
                        incident_id,
                    )
                audit_outcome = "DENIED" if state == "REJECTED_BY_POLICY" else "FAILED"
                await self._append_audit(
                    conn,
                    action=f"ACTION_{state}",
                    target_type="remediation_action",
                    target_id=action_id,
                    outcome=audit_outcome,
                    metadata={"incident_id": incident_id, "reason": reason, "receipt": payload},
                )

    async def create_compensating_revert(
        self,
        parent_action: ClaimedAction,
        live_k8s_uid: str,
        live_resource_version: str,
        reason: str,
    ) -> str | None:
        """Create at most 1 linked COMPENSATING_REVERT action if rollout/verification/DB pressure fails."""
        revert_key = f"revert:{parent_action.action_id}"
        pre = parent_action.pre_image_json or {}
        prop = parent_action.proposed_change_json or {}
        proposed_revert: dict[str, Any] = {
            "pool_profile_id": pre.get("pool_profile_id"),
            "pool_profile_configmap": (
                pre.get("pool_profile_configmap")
                or prop.get("k8s_configmap_name")
                or "reservation-pool-config"
            ),
            "target_workload": parent_action.target_workload,
            "parent_action_id": parent_action.action_id,
            "revert_reason": reason,
        }
        if pre.get("pool_size") is not None:
            proposed_revert["pool_size"] = int(pre["pool_size"])
        if pre.get("max_overflow") is not None:
            proposed_revert["max_overflow"] = int(pre["max_overflow"])
        if pre.get("pool_timeout_s") is not None:
            proposed_revert["pool_timeout_s"] = float(pre["pool_timeout_s"])

        digest = compute_action_digest(
            incident_id=parent_action.incident_id,
            analysis_id=parent_action.analysis_id,
            action_type="COMPENSATING_REVERT",
            target_namespace=parent_action.target_namespace,
            target_workload=parent_action.target_workload,
            expected_k8s_uid=live_k8s_uid,
            expected_resource_version=live_resource_version,
            proposed_change_json=proposed_revert,
        )
        # BR-17 / ARCHITECTURE_CORRECTIONS: 5-minute action TTL on compensating revert; blocked under BR-18 pause.
        expires_at = datetime.now(timezone.utc) + timedelta(minutes=5)
        async with self.ops_pool.acquire() as conn:
            async with conn.transaction():
                paused = await conn.fetchval(
                    "SELECT automation_paused FROM system_controls WHERE control_key = 'global'"
                )
                if paused is None or bool(paused):
                    return None
                existing = await conn.fetchval(
                    """
                    SELECT action_id FROM remediation_actions
                    WHERE incident_id = $1::uuid AND action_type = 'COMPENSATING_REVERT'
                    LIMIT 1
                    """,
                    parent_action.incident_id,
                )
                if existing is not None:
                    return None
                # uq_active_action_per_target allows 1 in-flight action/target, so the parent must leave
                # the active set in the SAME transaction that inserts the revert.
                await conn.execute(
                    """
                    UPDATE remediation_actions
                    SET state = 'FAILED', lease_until_utc = NULL, updated_at_utc = NOW()
                    WHERE action_id = $1::uuid
                    """,
                    parent_action.action_id,
                )
                new_id = await conn.fetchval(
                    """
                    INSERT INTO remediation_actions (
                        incident_id, analysis_id, policy_id, idempotency_key,
                        action_type, target_namespace, target_workload,
                        expected_k8s_uid, expected_resource_version,
                        pre_image_json, proposed_change_json, pool_budget_json,
                        action_digest, state, expires_at_utc
                    )
                    VALUES (
                        $1::uuid, $2::uuid, $3::uuid, $4,
                        'COMPENSATING_REVERT', $5, $6,
                        $7, $8,
                        $9::jsonb, $10::jsonb, NULL,
                        $11, 'AUTHORIZED', $12
                    )
                    ON CONFLICT (idempotency_key) DO NOTHING
                    RETURNING action_id
                    """,
                    parent_action.incident_id,
                    parent_action.analysis_id,
                    parent_action.policy_id,
                    revert_key,
                    parent_action.target_namespace,
                    parent_action.target_workload,
                    live_k8s_uid,
                    live_resource_version,
                    json.dumps(parent_action.proposed_change_json, default=str),
                    json.dumps(proposed_revert, default=str),
                    digest,
                    expires_at,
                )
                if new_id:
                    await self._append_audit(
                        conn,
                        action="COMPENSATING_REVERT_CREATED",
                        target_type="remediation_action",
                        target_id=str(new_id),
                        outcome="SUCCESS",
                        metadata={"parent_action_id": parent_action.action_id, "reason": reason},
                    )
                return str(new_id) if new_id else None

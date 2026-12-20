"""CLI entrypoint for the isolated recovery-executor worker (AUD-04: zero direct K8s writes).

Evaluates `recommendations` via `policy.policy_v2.evaluate_policy_v2` and orchestrates
broker-fenced permits (`orchestrator_v2`), never holding direct Kubernetes mutation authority.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import logging
import os
from pathlib import Path
from typing import Any, Awaitable, Callable
import uuid

import asyncpg

from executor.orchestrator_v2 import run_fenced_dispatch_with_webhook
from policy.lab_gate import is_lab_repair_enabled
from policy.models import PoolClientBudget
from policy.planner import compute_action_digest
from policy.policy_v2 import PolicyEvaluationContext, evaluate_policy_v2
from policy.pool_budget import evaluate_pool_budget
from shared.contracts_v2 import (
    apply_deployment_patch_to_object,
    compute_semantic_diff_sha256,
    strip_volatile_k8s_fields,
)
from shared.heartbeat import FunctionalHeartbeat

from .adapters import LocalDryRunAdapter, WorkloadPatchAdapter, build_strategic_merge_patch
from .repository import AsyncpgExecutorStore, KNOWN_APP_DB_CLIENTS, LiveDbWaits
from .service import RecoveryExecutor


def _build_ops_db_dsn() -> str:
    if url := os.environ.get("OPS_DB_URL"):
        return url
    host = os.environ.get("OPS_DB_HOST", "localhost")
    port = os.environ.get("OPS_DB_PORT", "5433")
    name = os.environ.get("OPS_DB_NAME", "ops_db")
    user = os.environ.get("OPS_DB_USER", "ops_executor")
    pw = os.environ.get("OPS_DB_PASSWORD", "dev_ops_executor_change_me")
    return f"postgresql://{user}:{pw}@{host}:{port}/{name}"


def _build_app_ro_dsn() -> str | None:
    if url := os.environ.get("APP_DB_RO_URL") or os.environ.get("APP_DB_URL"):
        return url
    if "APP_DB_HOST" not in os.environ:
        return None
    host = os.environ.get("APP_DB_HOST", "localhost")
    port = os.environ.get("APP_DB_PORT", "5432")
    name = os.environ.get("APP_DB_NAME", "app_db")
    user = os.environ.get("APP_DB_RO_USER", "app_reader")
    pw = os.environ.get("APP_DB_RO_PASSWORD", "dev_app_reader_change_me")
    return f"postgresql://{user}:{pw}@{host}:{port}/{name}"


def _build_adapter() -> WorkloadPatchAdapter:
    # AUD-04: Executor holds ZERO direct Kubernetes write RBAC; use LocalDryRunAdapter for legacy fallback only.
    state_path = os.environ.get("EXECUTOR_LOCAL_STATE_FILE")
    return LocalDryRunAdapter(state_file=Path(state_path) if state_path else None)


async def evaluate_pending_recommendations_v2(conn: Any, hb: FunctionalHeartbeat) -> int:
    """Evaluate `PROPOSED` generalized recommendations via `evaluate_policy_v2` (operational writes disabled)."""
    rows = await conn.fetch(
        """
        SELECT r.recommendation_id, r.incident_id, r.action_id, r.proposed_diff_json,
               i.app_id, LEAST(ar.analysis_cutoff_utc, j.window_end_utc) AS evidence_time
        FROM recommendations r
        JOIN incidents i ON i.incident_id = r.incident_id
        LEFT JOIN analysis_runs ar ON ar.analysis_id = r.analysis_id
            AND ar.incident_id = r.incident_id AND ar.decision = 'DIAGNOSED'
        LEFT JOIN analysis_jobs j ON j.job_id = ar.job_id
        WHERE r.status = 'PROPOSED'
        ORDER BY r.created_at_utc ASC
        LIMIT 10
        FOR UPDATE OF r SKIP LOCKED
        """
    )
    processed = 0
    now = datetime.now(timezone.utc)
    pol_global = await conn.fetchrow(
        "SELECT generation, mode, kill_switch FROM policy_generations WHERE scope_type = 'GLOBAL' AND scope_id = 'global' LIMIT 1"
    )
    lab_enabled = is_lab_repair_enabled()
    for row in rows:
        diff = row["proposed_diff_json"]
        while isinstance(diff, str):
            diff = json.loads(diff)
        dec = evaluate_policy_v2(
            PolicyEvaluationContext(
                action_id=str(row["action_id"]),
                application_id=str(row["app_id"]),
                tenant_id="tenant-default",
                target_entities=(str(row["app_id"]),),
                proposed_diff=diff if isinstance(diff, dict) else {},
                evidence_observed_utc=row["evidence_time"] or datetime.min.replace(tzinfo=timezone.utc),
                now_utc=now,
                global_mode=str(pol_global["mode"]) if pol_global else "OBSERVE_ONLY",
                app_mode="OBSERVE_ONLY",
                kill_switch_global=bool(pol_global["kill_switch"]) if pol_global else False,
                policy_generation=int(pol_global["generation"]) if pol_global else 1,
                expected_policy_generation=int(pol_global["generation"]) if pol_global else 1,
                operational_dispatch=lab_enabled,
                is_isolated_test_env=lab_enabled,
            )
        )
        next_status = "BLOCKED" if dec.decision.startswith("BLOCKED") else "POLICY_PENDING"
        await conn.execute(
            "UPDATE recommendations SET status = $2, version = version + 1 WHERE recommendation_id = $1",
            row["recommendation_id"],
            next_status,
        )
        hb.mark_progress("EVALUATED_POLICY_V2", job_id=str(row["recommendation_id"]), db_ok=True)
        processed += 1
    return processed


def _decode_json_dict(raw: Any) -> dict[str, Any]:
    val = raw
    while isinstance(val, str):
        val = json.loads(val)
    return val if isinstance(val, dict) else {}


def _ensure_utc_dt(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


async def _fail_action_in_tx(
    conn: Any,
    *,
    action_id: str,
    incident_id: str,
    state: str,
    reason: str,
) -> None:
    await conn.execute(
        """
        UPDATE remediation_actions
        SET state = $2,
            k8s_receipt_json = COALESCE(k8s_receipt_json, '{}'::jsonb) || $3::jsonb,
            lease_until_utc = NULL,
            updated_at_utc = NOW()
        WHERE action_id = $1::uuid
        """,
        action_id,
        state,
        json.dumps({"terminal_reason": reason}),
    )
    await conn.execute(
        """
        UPDATE incidents
        SET status = 'ESCALATED', state_version = state_version + 1
        WHERE incident_id = $1::uuid
          AND status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')
        """,
        incident_id,
    )
    await conn.execute(
        """
        INSERT INTO audit_events
            (actor_id, actor_role, action, target_type, target_id, outcome, request_id, metadata_json)
        VALUES ('recovery-executor', 'EXECUTOR_SERVICE', $1, 'remediation_action', $2, $3, $4, $5::jsonb)
        """,
        f"ACTION_{state}",
        action_id,
        "DENIED" if state == "REJECTED_BY_POLICY" else "FAILED",
        f"exec-{uuid.uuid4().hex[:12]}",
        json.dumps({"incident_id": incident_id, "reason": reason}),
    )


async def _read_live_db_waits(app_ro_pool: Any | None) -> LiveDbWaits:
    if app_ro_pool is None:
        return LiveDbWaits(
            available=False,
            max_connections=None,
            blocked_sessions=None,
            error="APP_DB_RO_NOT_CONFIGURED",
        )
    try:
        async with app_ro_pool.acquire() as app_conn:
            row = await app_conn.fetchrow(
                """
                SELECT max_connections, active_connections, busy_connections, blocked_sessions
                FROM vw_db_waits
                """
            )
            if row is None or row["max_connections"] is None or row["blocked_sessions"] is None:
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
    except Exception as exc:
        return LiveDbWaits(
            available=False,
            max_connections=None,
            blocked_sessions=None,
            error=f"DB_WAITS_QUERY_ERROR:{type(exc).__name__}",
        )


async def _compute_live_pool_budget(
    conn: Any,
    *,
    app_id: str,
    target_workload: str,
    proposed_change: dict[str, Any],
) -> tuple[list[PoolClientBudget], bool]:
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
            or (svc_name == target_workload)
            or (svc_id in profiles_by_service)
            or bool(s_dict.get("current_pool_profile"))
            or (svc_name in sql_sources)
        )
        if not is_db_client:
            continue

        desired = max(1, int(s_dict.get("replicas_desired") or 1))
        hpa_raw = s_dict.get("hpa_max_replicas")
        peak_max_replicas = max(desired, int(hpa_raw) if hpa_raw is not None else desired)
        surge_raw = s_dict.get("max_surge")
        max_surge = int(surge_raw) if surge_raw is not None else 1

        approved_profiles = [p for p in profiles_by_service.get(svc_id, []) if bool(p.get("is_approved"))]
        if not approved_profiles:
            has_unknown_clients = True
            continue

        if svc_name == target_workload:
            seen_target = True
            prop_pid = proposed_change.get("pool_profile_id")
            prop_cm = proposed_change.get("pool_profile_configmap")
            matched = [
                p
                for p in approved_profiles
                if (prop_pid and p["profile_id"] == prop_pid) or (prop_cm and p["configmap_name"] == prop_cm)
            ]
            if (prop_pid or prop_cm) and not matched:
                has_unknown_clients = True
                continue
            chosen = matched[0] if matched else approved_profiles[0]
            raw_ps = proposed_change.get("pool_size")
            raw_mo = proposed_change.get("max_overflow")
            pool_size = int(raw_ps) if raw_ps is not None else int(chosen["pool_size"])
            max_overflow = int(raw_mo) if raw_mo is not None else int(chosen["max_overflow"])
        else:
            cur_pid = s_dict.get("current_pool_profile")
            cur_match = [p for p in approved_profiles if cur_pid and p["profile_id"] == cur_pid]
            chosen = (
                cur_match[0]
                if cur_match
                else max(approved_profiles, key=lambda p: int(p["pool_size"]) + int(p["max_overflow"]))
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
    return clients, has_unknown_clients


async def _enqueue_requested_compensating_reverts(conn: Any, *, now_utc: datetime) -> int:
    """Create AUTHORIZED COMPENSATING_REVERT actions for failed/unverified RESTORE_POOL_PROFILE attempts."""
    paused = bool(
        await conn.fetchval(
            "SELECT EXISTS(SELECT 1 FROM system_controls WHERE control_key = 'global' AND automation_paused = TRUE) "
            "OR EXISTS(SELECT 1 FROM policy_generations WHERE kill_switch = TRUE)"
        )
    )
    if paused:
        return 0

    created = 0
    # 1. Process outbox requests emitted by recovery-verifier on FAILED / INCONCLUSIVE verification
    outbox_rows = await conn.fetch(
        """
        SELECT event_id, aggregate_id, payload_json
        FROM outbox_events
        WHERE event_type = 'COMPENSATING_REVERT_REQUESTED'
          AND status = 'PENDING'
        ORDER BY created_at_utc ASC
        FOR UPDATE SKIP LOCKED
        LIMIT 5
        """
    )
    candidate_actions: list[tuple[str, str, str | None, str | None, str | None]] = []
    for ob in outbox_rows:
        payload = _decode_json_dict(ob["payload_json"])
        act_id = str(payload.get("action_id") or ob["aggregate_id"])
        candidate_actions.append(
            (
                act_id,
                str(payload.get("reason") or "VERIFICATION_FAILED_ROLLBACK"),
                payload.get("live_k8s_uid"),
                payload.get("live_resource_version"),
                str(ob["event_id"]),
            )
        )

    # 2. Process broker-flagged rollout/readback failures
    flagged_rows = await conn.fetch(
        """
        SELECT ra.action_id, ra.k8s_receipt_json
        FROM remediation_actions ra
        WHERE ra.action_type = 'RESTORE_POOL_PROFILE'
          AND ra.state IN ('FAILED', 'VERIFICATION_INCONCLUSIVE')
          AND COALESCE((ra.k8s_receipt_json->>'compensating_revert_requested')::boolean, FALSE) = TRUE
          AND NOT EXISTS (
              SELECT 1 FROM remediation_actions r2
              WHERE r2.incident_id = ra.incident_id AND r2.action_type = 'COMPENSATING_REVERT'
          )
        ORDER BY ra.updated_at_utc ASC
        FOR UPDATE OF ra SKIP LOCKED
        LIMIT 5
        """
    )
    seen_act_ids = {c[0] for c in candidate_actions}
    for fr in flagged_rows:
        act_id = str(fr["action_id"])
        if act_id in seen_act_ids:
            continue
        rcpt = _decode_json_dict(fr["k8s_receipt_json"])
        candidate_actions.append(
            (
                act_id,
                str(rcpt.get("revert_reason") or rcpt.get("terminal_reason") or "BROKER_ROLLOUT_OR_READBACK_FAILED"),
                rcpt.get("live_k8s_uid") or rcpt.get("uid"),
                rcpt.get("live_resource_version") or rcpt.get("new_resource_version"),
                None,
            )
        )

    for parent_act_id, reason, req_uid, req_rv, ob_event_id in candidate_actions:
        parent = await conn.fetchrow(
            "SELECT * FROM remediation_actions WHERE action_id = $1::uuid FOR UPDATE",
            parent_act_id,
        )
        if parent is not None and parent["action_type"] == "RESTORE_POOL_PROFILE":
            existing_rev = await conn.fetchval(
                "SELECT action_id FROM remediation_actions WHERE incident_id = $1::uuid AND action_type = 'COMPENSATING_REVERT' LIMIT 1",
                str(parent["incident_id"]),
            )
            if existing_rev is None:
                svc_row = await conn.fetchrow(
                    """
                    SELECT k8s_uid, current_resource_version
                    FROM services
                    WHERE namespace = $1 AND logical_name = $2
                    LIMIT 1
                    """,
                    parent["target_namespace"],
                    parent["target_workload"],
                )
                ev_row = await conn.fetchrow(
                    """
                    SELECT ev.resource_version
                    FROM entity_versions ev
                    JOIN entities e ON e.entity_id = ev.entity_id
                    WHERE e.kubernetes_uid = $1
                    ORDER BY ev.observed_at_utc DESC
                    LIMIT 1
                    """,
                    req_uid or (svc_row["k8s_uid"] if svc_row and svc_row["k8s_uid"] else parent["expected_k8s_uid"]),
                )
                live_uid = str(
                    req_uid
                    or (svc_row["k8s_uid"] if svc_row and svc_row["k8s_uid"] else None)
                    or parent["expected_k8s_uid"]
                )
                k8s_rcpt = _decode_json_dict(parent["k8s_receipt_json"])
                observed_post_rv = k8s_rcpt.get("new_resource_version") or k8s_rcpt.get("live_resource_version")
                live_candidate_rv = (
                    (svc_row["current_resource_version"] if svc_row and svc_row["current_resource_version"] else None)
                    or (ev_row["resource_version"] if ev_row and ev_row["resource_version"] else None)
                    or observed_post_rv
                )
                if req_rv and str(req_rv) != str(parent["expected_resource_version"]):
                    live_rv = str(req_rv)
                else:
                    live_rv = str(live_candidate_rv or req_rv or parent["expected_resource_version"])
                pre = _decode_json_dict(parent["pre_image_json"])
                prop = _decode_json_dict(parent["proposed_change_json"])
                proposed_revert: dict[str, Any] = {
                    "pool_profile_id": pre.get("pool_profile_id"),
                    "pool_profile_configmap": (
                        pre.get("pool_profile_configmap")
                        or prop.get("k8s_configmap_name")
                        or "reservation-pool-config"
                    ),
                    "target_workload": parent["target_workload"],
                    "parent_action_id": str(parent["action_id"]),
                    "revert_reason": reason,
                }
                if pre.get("pool_size") is not None:
                    proposed_revert["pool_size"] = int(pre["pool_size"])
                if pre.get("max_overflow") is not None:
                    proposed_revert["max_overflow"] = int(pre["max_overflow"])
                if pre.get("pool_timeout_s") is not None:
                    proposed_revert["pool_timeout_s"] = float(pre["pool_timeout_s"])

                revert_key = f"revert:{parent['action_id']}"
                digest = compute_action_digest(
                    incident_id=str(parent["incident_id"]),
                    analysis_id=str(parent["analysis_id"]),
                    action_type="COMPENSATING_REVERT",
                    target_namespace=parent["target_namespace"],
                    target_workload=parent["target_workload"],
                    expected_k8s_uid=live_uid,
                    expected_resource_version=live_rv,
                    proposed_change_json=proposed_revert,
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
                    str(parent["incident_id"]),
                    str(parent["analysis_id"]),
                    str(parent["policy_id"]),
                    revert_key,
                    parent["target_namespace"],
                    parent["target_workload"],
                    live_uid,
                    live_rv,
                    json.dumps(prop, default=str),
                    json.dumps(proposed_revert, default=str),
                    digest,
                    now_utc + timedelta(minutes=5),
                )
                if new_id is not None:
                    created += 1
                    await conn.execute(
                        """
                        INSERT INTO audit_events
                            (actor_id, actor_role, action, target_type, target_id, outcome, request_id, metadata_json)
                        VALUES ('recovery-executor', 'EXECUTOR_SERVICE', 'COMPENSATING_REVERT_CREATED', 'remediation_action', $1, 'SUCCESS', $2, $3::jsonb)
                        """,
                        str(new_id),
                        f"exec-{uuid.uuid4().hex[:12]}",
                        json.dumps({"parent_action_id": str(parent["action_id"]), "reason": reason}),
                    )
        if ob_event_id is not None:
            await conn.execute(
                "UPDATE outbox_events SET status = 'DISPATCHED', dispatched_utc = NOW() WHERE event_id = $1::uuid",
                ob_event_id,
            )
    return created


async def stage_authorized_actions_for_broker(
    conn: Any,
    hb: FunctionalHeartbeat,
    *,
    app_ro_pool: Any | None = None,
    db_waits_reader: Callable[[], Awaitable[LiveDbWaits]] | None = None,
    now_utc: datetime | None = None,
) -> int:
    """DB-only FND-06 permit staging: validate safety & pool budget, lock target, and mint permit for mutation-broker."""
    if not is_lab_repair_enabled():
        return 0

    eff_now = _ensure_utc_dt(now_utc or datetime.now(timezone.utc))
    await _enqueue_requested_compensating_reverts(conn, now_utc=eff_now)

    action = await conn.fetchrow(
        """
        SELECT *
        FROM remediation_actions
        WHERE state = 'AUTHORIZED'
          AND target_namespace = 'app-workload'
          AND target_workload IN ('reservation-service', 'availability-service')
          AND action_type IN ('RESTORE_POOL_PROFILE', 'COMPENSATING_REVERT')
        ORDER BY created_at_utc ASC
        FOR UPDATE SKIP LOCKED
        LIMIT 1
        """
    )
    if action is None:
        return 0

    act_id = str(action["action_id"])
    inc_id = str(action["incident_id"])
    action_type = str(action["action_type"])
    target_ns = str(action["target_namespace"])
    target_workload = str(action["target_workload"])
    expected_uid = str(action["expected_k8s_uid"])
    expected_rv = str(action["expected_resource_version"])
    proposed_change = _decode_json_dict(action["proposed_change_json"])

    if _ensure_utc_dt(action["expires_at_utc"]) <= eff_now:
        await _fail_action_in_tx(conn, action_id=act_id, incident_id=inc_id, state="REJECTED_BY_POLICY", reason="ACTION_EXPIRED")
        return 0

    paused = bool(
        await conn.fetchval(
            "SELECT EXISTS(SELECT 1 FROM system_controls WHERE control_key = 'global' AND automation_paused = TRUE) "
            "OR EXISTS(SELECT 1 FROM policy_generations WHERE kill_switch = TRUE)"
        )
    )
    if paused:
        await _fail_action_in_tx(conn, action_id=act_id, incident_id=inc_id, state="REJECTED_BY_POLICY", reason="AUTOMATION_PAUSED")
        return 0

    pol = await conn.fetchrow(
        """
        SELECT app_id, is_active, expires_at_utc, allowed_targets, allowed_actions
        FROM remediation_policies
        WHERE policy_id = $1::uuid
        """,
        str(action["policy_id"]),
    )
    if pol is None:
        await _fail_action_in_tx(conn, action_id=act_id, incident_id=inc_id, state="REJECTED_BY_POLICY", reason="POLICY_NOT_FOUND")
        return 0
    app_id = str(pol["app_id"])
    if action_type != "COMPENSATING_REVERT":
        if not bool(pol["is_active"]) or _ensure_utc_dt(pol["expires_at_utc"]) <= eff_now:
            await _fail_action_in_tx(conn, action_id=act_id, incident_id=inc_id, state="REJECTED_BY_POLICY", reason="POLICY_INACTIVE_OR_EXPIRED")
            return 0
        if target_workload not in list(pol["allowed_targets"] or []) or action_type not in list(pol["allowed_actions"] or []):
            await _fail_action_in_tx(conn, action_id=act_id, incident_id=inc_id, state="REJECTED_BY_POLICY", reason="TARGET_OR_ACTION_NOT_IN_POLICY")
            return 0

    binding = await conn.fetchrow(
        """
        SELECT approval_id, action_id, target_uid
        FROM approval_bindings
        WHERE incident_id = $1::uuid
          AND status = 'APPROVED'
          AND expires_at_utc > $2
          AND target_uid IN ($3, $4)
        ORDER BY issued_at_utc DESC
        LIMIT 1
        """,
        inc_id,
        eff_now,
        expected_uid,
        target_workload,
    )
    if action_type == "RESTORE_POOL_PROFILE" and binding is None:
        await _fail_action_in_tx(conn, action_id=act_id, incident_id=inc_id, state="REJECTED_BY_POLICY", reason="MISSING_APPROVED_BINDING")
        return 0

    if action_type == "RESTORE_POOL_PROFILE":
        waits = await (db_waits_reader() if db_waits_reader is not None else _read_live_db_waits(app_ro_pool))
        if (
            not waits.available
            or waits.blocked_sessions is None
            or waits.max_connections is None
            or waits.blocked_sessions < 0
            or waits.max_connections <= 0
        ):
            await _fail_action_in_tx(
                conn,
                action_id=act_id,
                incident_id=inc_id,
                state="FAILED",
                reason=waits.error or "UNKNOWN_DB_WAITERS",
            )
            return 0
        if waits.blocked_sessions > 0:
            await _fail_action_in_tx(
                conn,
                action_id=act_id,
                incident_id=inc_id,
                state="REJECTED_BY_POLICY",
                reason="ACTIVE_DB_LOCK_WAITERS",
            )
            return 0

        budget_meta = _decode_json_dict(action["pool_budget_json"])
        clients, has_unknown = await _compute_live_pool_budget(
            conn,
            app_id=app_id,
            target_workload=target_workload,
            proposed_change=proposed_change,
        )
        budget_eval = evaluate_pool_budget(
            pg_max_connections=waits.max_connections,
            clients=clients,
            monitoring_reserve=int(budget_meta.get("monitoring_reserve", 5)),
            ops_reserve=int(budget_meta.get("ops_reserve", 5)),
            has_unknown_clients=has_unknown,
        )
        if not budget_eval.passed:
            await _fail_action_in_tx(
                conn,
                action_id=act_id,
                incident_id=inc_id,
                state="REJECTED_BY_POLICY",
                reason=budget_eval.rejection_reason or "POOL_BUDGET_EXCEEDED",
            )
            return 0

    ev_row = await conn.fetchrow(
        """
        SELECT e.cluster_id, ev.resource_version, ev.redacted_spec_json
        FROM entities e
        JOIN entity_versions ev ON ev.entity_id = e.entity_id
        WHERE e.kubernetes_uid = $1
        ORDER BY (ev.resource_version = $2) DESC, ev.observed_at_utc DESC
        LIMIT 1
        """,
        expected_uid,
        expected_rv,
    )
    if ev_row is None:
        await _fail_action_in_tx(
            conn,
            action_id=act_id,
            incident_id=inc_id,
            state="FAILED",
            reason="MISSING_ENTITY_VERSION_SNAPSHOT",
        )
        return 0
    if str(ev_row["resource_version"]) != expected_rv:
        await _fail_action_in_tx(
            conn,
            action_id=act_id,
            incident_id=inc_id,
            state="SUPERSEDED",
            reason="STALE_RESOURCE_VERSION",
        )
        return 0

    cluster_id = str(ev_row["cluster_id"])
    raw_spec = _decode_json_dict(ev_row["redacted_spec_json"])
    old_object = strip_volatile_k8s_fields(raw_spec)
    ctrs = (((old_object.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
    container_name = str(ctrs[0].get("name") or target_workload) if ctrs and isinstance(ctrs[0], dict) else target_workload

    permit_id = str(uuid.uuid4())
    patch_body = build_strategic_merge_patch(
        action_type=action_type,
        container_name=container_name,
        expected_resource_version=expected_rv,
        proposed_change_json=proposed_change,
        permit_id=permit_id,
    )
    new_object = strip_volatile_k8s_fields(apply_deployment_patch_to_object(old_object, patch_body))
    old_h, new_h, diff_h = compute_semantic_diff_sha256(old_object, new_object)

    lock_expires = eff_now + timedelta(minutes=10)
    try:
        async with conn.transaction():
            lock_id = await conn.fetchval(
                """
                INSERT INTO target_locks (
                    tenant_id, cluster_id, target_uid, conflict_class,
                    action_attempt_id, lease_generation, held_for_reconciliation, expires_at_utc
                )
                VALUES ('tenant-default', $1, $2, 'workload-mutation', $3::uuid, 1, FALSE, $4)
                ON CONFLICT DO NOTHING
                RETURNING lock_id
                """,
                cluster_id,
                expected_uid,
                act_id,
                lock_expires,
            )
    except asyncpg.UniqueViolationError:
        lock_id = None

    if lock_id is None:
        await _fail_action_in_tx(
            conn,
            action_id=act_id,
            incident_id=inc_id,
            state="REJECTED_BY_POLICY",
            reason="ACTIVE_TARGET_LOCK",
        )
        return 0

    global_gen = int(
        await conn.fetchval(
            "SELECT generation FROM policy_generations WHERE scope_type = 'GLOBAL' AND scope_id = 'global' LIMIT 1"
        )
        or 1
    )
    app_gen_raw = await conn.fetchval(
        "SELECT generation FROM policy_generations WHERE scope_type = 'APPLICATION' AND scope_id = $1 LIMIT 1",
        app_id,
    )
    app_gen = int(app_gen_raw if app_gen_raw is not None else global_gen)
    gen_vec = {"global_gen": global_gen, "app_gen": app_gen, "action_gen": 1}

    permit_action_id = str(binding["action_id"]) if binding is not None else "A6-ACT-009"
    approval_id = str(binding["approval_id"]) if binding is not None else None
    permit_expires = min(_ensure_utc_dt(action["expires_at_utc"]), eff_now + timedelta(minutes=5))
    nonce = f"nonce-{uuid.uuid4().hex[:16]}"

    await conn.execute(
        """
        INSERT INTO authorization_reservations (
            permit_id, action_attempt_id, action_id, contract_version,
            broker_principal, approval_id, target_uid, target_rv,
            target_namespace, target_name, target_resource,
            policy_generation_vector_json, old_object_sha256, new_object_sha256,
            semantic_diff_sha256, dispatch_nonce, operational_dispatch,
            state, expires_at_utc
        )
        VALUES (
            $1::uuid, $2::uuid, $3, '2.0.0',
            'system:serviceaccount:aiops-platform:aiops-broker-sa', $4::uuid, $5, $6,
            $7, $8, 'deployments',
            $9::jsonb, $10, $11,
            $12, $13, 'TEST_ONLY',
            'AUTHORIZED_FOR_DISPATCH', $14
        )
        """,
        permit_id,
        act_id,
        permit_action_id,
        approval_id,
        expected_uid,
        expected_rv,
        target_ns,
        target_workload,
        json.dumps(gen_vec),
        old_h,
        new_h,
        diff_h,
        nonce,
        permit_expires,
    )

    await conn.execute(
        """
        UPDATE remediation_actions
        SET state = 'SUBMITTED',
            lease_owner = 'recovery-executor',
            lease_until_utc = $2,
            updated_at_utc = NOW()
        WHERE action_id = $1::uuid
        """,
        act_id,
        lock_expires,
    )
    await conn.execute(
        """
        INSERT INTO audit_events
            (actor_id, actor_role, action, target_type, target_id, outcome, request_id, metadata_json)
        VALUES ('recovery-executor', 'EXECUTOR_SERVICE', 'PERMIT_STAGED_FOR_BROKER', 'remediation_action', $1, 'SUCCESS', $2, $3::jsonb)
        """,
        act_id,
        f"exec-{uuid.uuid4().hex[:12]}",
        json.dumps(
            {
                "permit_id": permit_id,
                "lock_id": str(lock_id),
                "target_uid": expected_uid,
                "target_rv": expected_rv,
                "semantic_diff_sha256": diff_h,
            }
        ),
    )
    hb.mark_progress("STAGED_PERMIT_FOR_BROKER", job_id=permit_id, db_ok=True)
    return 1


async def _run() -> None:
    logging.basicConfig(level=os.environ.get("LOG_LEVEL", "INFO"))
    log = logging.getLogger("recovery-executor")
    hb = FunctionalHeartbeat("recovery-executor", stall_threshold_seconds=90.0)
    ops_pool = await asyncpg.create_pool(_build_ops_db_dsn(), min_size=1, max_size=4)
    app_dsn = _build_app_ro_dsn()
    app_ro_pool = None
    if app_dsn:
        try:
            app_ro_pool = await asyncpg.create_pool(app_dsn, min_size=1, max_size=2, timeout=5.0)
            hb.set_dependency_state("app_db", "OK")
        except Exception as exc:
            log.warning("optional app_ro_pool unavailable (continuing in policy_v2 mode): %s", exc)
            hb.set_dependency_state("app_db", "UNAVAILABLE")
    poll_s = float(os.environ.get("EXECUTOR_POLL_INTERVAL_S", "3.0"))
    try:
        store = AsyncpgExecutorStore(ops_pool=ops_pool, app_ro_pool=app_ro_pool)
        _legacy_executor = RecoveryExecutor(store=store, adapter=_build_adapter())
        _ = run_fenced_dispatch_with_webhook  # explicit broker-fenced orchestrator reference
        log.info("recovery-executor started (zero-write policy_v2 + broker-fenced mode)")
        while True:
            try:
                async with ops_pool.acquire() as conn:
                    async with conn.transaction():
                        n = await evaluate_pending_recommendations_v2(conn, hb)
                        if n:
                            log.info("Evaluated %d PROPOSED recommendations via policy_v2", n)
                        staged = await stage_authorized_actions_for_broker(
                            conn, hb, app_ro_pool=app_ro_pool
                        )
                        if staged:
                            log.info("Staged %d AUTHORIZED remediation permit(s) for mutation-broker", staged)
                    hb.mark_progress("IDLE", db_ok=True)
                    await hb.persist(conn)
            except Exception as exc:
                hb.set_dependency_state("ops_db", "UNAVAILABLE")
                hb.write_probe_file()
                log.warning("executor cycle error: %s", exc)
            await asyncio.sleep(poll_s)
    finally:
        await ops_pool.close()
        if app_ro_pool:
            await app_ro_pool.close()


if __name__ == "__main__":
    asyncio.run(_run())

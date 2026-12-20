"""CLI entrypoint for the isolated mutation-broker deployable (default dispatch DISABLED).

AUD-04: Wires the real `MutationBroker` (`broker.service`) to `authorization_reservations`
and persists `FunctionalHeartbeat` progress for Kubernetes FND-03 probes while keeping
operational dispatch strictly DISABLED unless explicitly authorized for TEST_ONLY.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import time
from typing import Any, Awaitable, Callable

from broker.service import MutationBroker
from executor.adapters import KubernetesApiAdapter, build_strategic_merge_patch
from shared.config import get_settings
from shared.contracts_v2 import apply_deployment_patch_to_object, strip_volatile_k8s_fields
from shared.db import DatabasePool
from shared.heartbeat import FunctionalHeartbeat


def _decode_json_dict(raw: Any) -> dict[str, Any]:
    val = raw
    while isinstance(val, str):
        val = json.loads(val)
    return val if isinstance(val, dict) else {}


def _extract_container_env(raw_dep: dict[str, Any]) -> dict[str, str]:
    ctrs = (((raw_dep.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
    if not ctrs or not isinstance(ctrs[0], dict):
        return {}
    return {
        str(item["name"]): str(item.get("value"))
        for item in (ctrs[0].get("env") or [])
        if isinstance(item, dict) and item.get("name") and item.get("value") is not None
    }


def _verify_readback_matches(
    *,
    action_type: str,
    proposed_change: dict[str, Any],
    readback_env: dict[str, str],
    readback_pool: dict[str, Any] | None,
) -> tuple[bool, str | None]:
    if action_type not in ("RESTORE_POOL_PROFILE", "COMPENSATING_REVERT"):
        return True, None
    exp_cm = proposed_change.get("pool_profile_configmap")
    if exp_cm and readback_env.get("POOL_PROFILE_CONFIGMAP") != str(exp_cm):
        return False, f"READBACK_ENV_MISMATCH:POOL_PROFILE_CONFIGMAP={readback_env.get('POOL_PROFILE_CONFIGMAP')}!={exp_cm}"
    exp_pid = proposed_change.get("pool_profile_id")
    if exp_pid and readback_env.get("POOL_PROFILE_ID") != str(exp_pid):
        return False, f"READBACK_ENV_MISMATCH:POOL_PROFILE_ID={readback_env.get('POOL_PROFILE_ID')}!={exp_pid}"
    if proposed_change.get("pool_size") is not None:
        try:
            got_ps = int(readback_env.get("DB_POOL_SIZE", ""))
        except ValueError:
            return False, "READBACK_ENV_MISSING:DB_POOL_SIZE"
        if got_ps != int(proposed_change["pool_size"]):
            return False, f"READBACK_NUMERIC_MISMATCH:DB_POOL_SIZE={got_ps}!={proposed_change['pool_size']}"
    if proposed_change.get("max_overflow") is not None:
        try:
            got_mo = int(readback_env.get("DB_MAX_OVERFLOW", ""))
        except ValueError:
            return False, "READBACK_ENV_MISSING:DB_MAX_OVERFLOW"
        if got_mo != int(proposed_change["max_overflow"]):
            return False, f"READBACK_NUMERIC_MISMATCH:DB_MAX_OVERFLOW={got_mo}!={proposed_change['max_overflow']}"
    if proposed_change.get("pool_timeout_s") is not None:
        try:
            got_to = float(readback_env.get("DB_POOL_TIMEOUT_S", ""))
        except ValueError:
            return False, "READBACK_ENV_MISSING:DB_POOL_TIMEOUT_S"
        if abs(got_to - float(proposed_change["pool_timeout_s"])) > 1e-6:
            return False, f"READBACK_NUMERIC_MISMATCH:DB_POOL_TIMEOUT_S={got_to}!={proposed_change['pool_timeout_s']}"

    if isinstance(readback_pool, dict):
        if proposed_change.get("pool_size") is not None and readback_pool.get("pool_size") is not None:
            if int(readback_pool["pool_size"]) != int(proposed_change["pool_size"]):
                return False, f"READBACK_HTTP_MISMATCH:pool_size={readback_pool['pool_size']}"
        if proposed_change.get("max_overflow") is not None and readback_pool.get("max_overflow") is not None:
            if int(readback_pool["max_overflow"]) != int(proposed_change["max_overflow"]):
                return False, f"READBACK_HTTP_MISMATCH:max_overflow={readback_pool['max_overflow']}"
        if proposed_change.get("pool_timeout_s") is not None and readback_pool.get("pool_timeout_s") is not None:
            if abs(float(readback_pool["pool_timeout_s"]) - float(proposed_change["pool_timeout_s"])) > 1e-6:
                return False, f"READBACK_HTTP_MISMATCH:pool_timeout_s={readback_pool['pool_timeout_s']}"
    return True, None


async def process_one_broker_permit(
    conn: Any,
    broker: MutationBroker,
    *,
    adapter: Any | None = None,
    rollout_timeout_s: float = 90.0,
    rollout_poll_s: float = 1.0,
    readback_pool_fn: Callable[[dict[str, Any]], Awaitable[dict[str, Any] | None]] | None = None,
) -> dict[str, Any] | None:
    """Claim and evaluate one pending `authorization_reservations` row via `MutationBroker`."""
    row = await conn.fetchrow(
        """
        SELECT az.permit_id, az.action_attempt_id, az.target_uid, az.target_rv,
               az.target_namespace, az.target_name,
               ra.action_type, ra.target_namespace AS ra_ns, ra.target_workload AS ra_workload,
               ra.proposed_change_json, inc.app_id
        FROM authorization_reservations az
        LEFT JOIN remediation_actions ra ON ra.action_id = az.action_attempt_id
        LEFT JOIN incidents inc ON inc.incident_id = ra.incident_id
        WHERE az.state = 'AUTHORIZED_FOR_DISPATCH'
        ORDER BY az.created_at_utc ASC
        LIMIT 1
        """
    )
    if not row:
        return None
    row_dict = dict(row)
    permit_id = str(row_dict["permit_id"])
    live_global = await conn.fetchval(
        "SELECT generation FROM policy_generations WHERE scope_type = 'GLOBAL' AND scope_id = 'global' LIMIT 1"
    ) or 1
    app_id = row_dict.get("app_id")
    live_app_raw = (
        await conn.fetchval(
            "SELECT generation FROM policy_generations WHERE scope_type = 'APPLICATION' AND scope_id = $1 LIMIT 1",
            str(app_id),
        )
        if app_id
        else None
    )
    live_app = int(live_app_raw if live_app_raw is not None else live_global)
    ks_active = bool(
        await conn.fetchval(
            "SELECT EXISTS(SELECT 1 FROM policy_generations WHERE kill_switch = TRUE) "
            "OR EXISTS(SELECT 1 FROM system_controls WHERE control_key = 'global' AND automation_paused = TRUE)"
        )
    )

    eff_adapter = adapter if adapter is not None else getattr(broker, "k8s_adapter", None)
    current_target_uid = str(row_dict["target_uid"])
    current_target_rv = str(row_dict["target_rv"])
    old_object: dict[str, Any] = {}
    new_object: dict[str, Any] = {}
    dispatch_fn: Any | None = None

    if eff_adapter is not None:
        target_ns = str(row_dict.get("target_namespace") or row_dict.get("ra_ns") or "app-workload")
        target_name = str(row_dict.get("target_name") or row_dict.get("ra_workload") or "reservation-service")
        action_type = str(row_dict.get("action_type") or "RESTORE_POOL_PROFILE")
        proposed_change = _decode_json_dict(row_dict.get("proposed_change_json"))

        raw_old = await eff_adapter.get_raw_deployment(target_ns, target_name)
        meta = raw_old.get("metadata") or {}
        current_target_uid = str(meta.get("uid") or "")
        current_target_rv = str(meta.get("resourceVersion") or "")
        old_object = strip_volatile_k8s_fields(raw_old)
        ctrs = (((old_object.get("spec") or {}).get("template") or {}).get("spec") or {}).get("containers") or []
        container_name = str(ctrs[0].get("name") or target_name) if ctrs and isinstance(ctrs[0], dict) else target_name

        patch_body = build_strategic_merge_patch(
            action_type=action_type,
            container_name=container_name,
            expected_resource_version=current_target_rv,
            proposed_change_json=proposed_change,
            permit_id=permit_id,
        )
        new_object = strip_volatile_k8s_fields(apply_deployment_patch_to_object(old_object, patch_body))

        if broker.dispatcher is None:
            async def _dispatch_via_adapter(**_kwargs: Any) -> dict[str, Any]:
                patched_raw = await eff_adapter.patch_deployment_raw(
                    target_ns, target_name, current_target_rv, patch_body
                )
                p_meta = patched_raw.get("metadata") or {}
                target_gen = int(p_meta.get("generation") or 1)
                deadline = time.monotonic() + rollout_timeout_s
                live_raw = patched_raw
                rollout_ok = False
                while True:
                    live_meta = live_raw.get("metadata") or {}
                    live_spec = live_raw.get("spec") or {}
                    live_status = live_raw.get("status") or {}
                    desired_rep = int(live_spec.get("replicas", 1))
                    ready_rep = int(live_status.get("readyReplicas", 0))
                    updated_rep = int(live_status.get("updatedReplicas", ready_rep))
                    obs_gen = int(live_status.get("observedGeneration", 0))
                    if (
                        obs_gen >= target_gen
                        and desired_rep > 0
                        and ready_rep >= desired_rep
                        and updated_rep >= desired_rep
                    ):
                        rollout_ok = True
                        break
                    if time.monotonic() >= deadline:
                        break
                    await asyncio.sleep(rollout_poll_s)
                    live_raw = await eff_adapter.get_raw_deployment(target_ns, target_name)

                live_meta = live_raw.get("metadata") or {}
                live_spec = live_raw.get("spec") or {}
                live_status = live_raw.get("status") or {}
                readback_env = _extract_container_env(live_raw)
                readback_pool = await readback_pool_fn(live_raw) if readback_pool_fn is not None else None
                readback_ok, mismatch_reason = _verify_readback_matches(
                    action_type=action_type,
                    proposed_change=proposed_change,
                    readback_env=readback_env,
                    readback_pool=readback_pool,
                )
                failure_reason: str | None = None
                if not rollout_ok:
                    failure_reason = "ROLLOUT_READINESS_TIMEOUT"
                elif not readback_ok:
                    failure_reason = mismatch_reason or "READBACK_VALUE_MISMATCH"

                readback_payload = {
                    "namespace": target_ns,
                    "name": target_name,
                    "uid": str(live_meta.get("uid") or current_target_uid),
                    "previous_resource_version": current_target_rv,
                    "new_resource_version": str(live_meta.get("resourceVersion") or p_meta.get("resourceVersion") or current_target_rv),
                    "generation": int(live_meta.get("generation") or target_gen),
                    "observed_generation": int(live_status.get("observedGeneration", 0)),
                    "desired_replicas": int(live_spec.get("replicas", 1)),
                    "ready_replicas": int(live_status.get("readyReplicas", 0)),
                    "updated_replicas": int(live_status.get("updatedReplicas", live_status.get("readyReplicas", 0))),
                    "readback_env": readback_env,
                    "readback_pool": readback_pool,
                    "rollout_ok": rollout_ok,
                    "readback_verified": bool(rollout_ok and readback_ok),
                    "failure_reason": failure_reason,
                }
                return {
                    **readback_payload,
                    "emit_readback": True,
                    "request_compensating_revert": action_type == "RESTORE_POOL_PROFILE",
                    "adapter_mode": "kubernetes_api" if isinstance(eff_adapter, KubernetesApiAdapter) else "local_dry_run",
                    "readback_payload": readback_payload,
                }

            dispatch_fn = _dispatch_via_adapter

    res = await broker.execute_permit(
        conn,
        permit_id=permit_id,
        current_target_uid=current_target_uid,
        current_target_rv=current_target_rv,
        live_global_gen=int(live_global),
        live_app_gen=live_app,
        live_action_gen=1,
        kill_switch_active=ks_active,
        old_object=old_object,
        new_object=new_object,
        dispatch_fn=dispatch_fn,
    )
    return res.model_dump(mode="json")


async def _run() -> None:
    logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
    settings = get_settings()
    dsn = os.getenv("OPS_DB_URL") or settings.ops_db_url
    pool = DatabasePool(dsn, min_size=1, max_size=3)
    hb = FunctionalHeartbeat("mutation-broker", stall_threshold_seconds=90.0)
    dispatch_mode = os.getenv("AIOPS_BROKER_DISPATCH_MODE", "DISABLED").upper()
    k8s_adapter = None
    if dispatch_mode == "TEST_ONLY" and KubernetesApiAdapter.SA_TOKEN_PATH.exists():
        k8s_adapter = KubernetesApiAdapter()
    broker = MutationBroker(
        allow_test_dispatch=(dispatch_mode == "TEST_ONLY"),
        heartbeat=hb,
        k8s_adapter=k8s_adapter,
    )
    if dispatch_mode == "DISABLED":
        hb.set_not_ready("DISPATCH_DISABLED_OBSERVE_ONLY")
    log = logging.getLogger("mutation-broker")
    log.info("mutation-broker started (dispatch_mode=%s)", dispatch_mode)
    poll_s = float(os.getenv("BROKER_POLL_INTERVAL_S", "5.0"))
    try:
        while True:
            try:
                async with pool.connection() as conn:
                    res = await process_one_broker_permit(conn, broker)
                    if res:
                        log.info("broker processed permit: %s", json.dumps(res))
                    hb.mark_progress("IDLE", db_ok=True)
                    await hb.persist(conn)
            except Exception as exc:
                hb.set_dependency_state("ops_db", "UNAVAILABLE")
                hb.write_probe_file()
                log.warning("broker loop error: %s", exc)
            await asyncio.sleep(poll_s)
    finally:
        await pool.close()


def main() -> None:
    asyncio.run(_run())


if __name__ == "__main__":
    main()

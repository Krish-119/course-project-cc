"""Isolated-lab generalized remediation planner hook (R4, BR-13..BR-18).

Called by `platform/worker/main.py` after generalized diagnosis persistence.
Outside the authorized Seat Reservation isolated lab (`LAB_REPAIR_ENABLED=true` and
`IS_ISOLATED_TEST_ENV=true`), or for non-allowlisted apps/mechanisms (such as
`order-processor` `NET-03`), this hook performs ZERO writes to `remediation_actions`.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from typing import Any
import uuid

if __package__ and __package__.startswith("platform."):
    from platform.policy.lab_gate import is_lab_repair_target_allowed
    from platform.policy.models import PoolClientBudget
    from platform.policy.planner import PROPOSAL_TTL_MINUTES, compute_action_digest
    from platform.policy.pool_budget import evaluate_pool_budget
else:
    from policy.lab_gate import is_lab_repair_target_allowed
    from policy.models import PoolClientBudget
    from policy.planner import PROPOSAL_TTL_MINUTES, compute_action_digest
    from policy.pool_budget import evaluate_pool_budget


def _ensure_utc(dt: datetime) -> datetime:
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _extract_diag_fields(
    diag: Any,
    failure_mechanism: str | None,
    originating_component: str | None,
) -> tuple[bool, str | None, str | None]:
    if isinstance(diag, dict):
        decision = diag.get("decision")
        abstained = bool(diag.get("abstained", decision == "INSUFFICIENT_EVIDENCE" if decision else False))
        mech = failure_mechanism or diag.get("failure_mechanism")
        comp = originating_component or diag.get("originating_component") or diag.get("affected_component")
        return abstained, (str(mech) if mech else None), (str(comp) if comp else None)
    if diag is not None:
        abstained = bool(getattr(diag, "abstained", False))
        hyps = getattr(diag, "hypotheses", None) or []
        primary = next((h for h in hyps if getattr(h, "catalogue_id", None) != "CON-01"), hyps[0] if hyps else None)
        mech = failure_mechanism or (getattr(primary, "catalogue_id", None) if primary else None)
        comp = originating_component or (getattr(primary, "entity_id", None) if primary else None)
        return abstained, (str(mech) if mech else None), (str(comp) if comp else None)
    return False, failure_mechanism, originating_component


def _extract_db_signals(signals: dict[str, Any] | None, snap: Any) -> tuple[int, int]:
    blocked = 0
    pg_max = 100
    if isinstance(signals, dict):
        for vals in signals.values():
            if not isinstance(vals, dict):
                continue
            for key in ("db_lock_waiters", "pg_blocked_sessions", "lock_wait_count"):
                v = vals.get(key)
                if isinstance(v, (int, float)) and v > 0:
                    blocked = max(blocked, int(v))
            m = vals.get("pg_max_connections")
            if isinstance(m, (int, float)) and m > 0:
                pg_max = int(m)
    items = getattr(snap, "evidence_items", None) if snap is not None else None
    if items:
        for it in items:
            measure = getattr(it, "measure", None)
            val = getattr(it, "value", None)
            if measure in ("db_lock_waiters", "pg_blocked_sessions") and isinstance(val, (int, float)) and val > 0:
                blocked = max(blocked, int(val))
            elif measure == "pg_max_connections" and isinstance(val, (int, float)) and val > 0:
                pg_max = int(val)
    return blocked, pg_max


async def maybe_plan_generalized_remediation(
    *,
    conn: Any,
    incident_id: Any,
    app_id: str,
    analysis_id: Any,
    recommendation_id: Any = None,
    job_id: Any = None,
    diag: Any = None,
    diagnosis: Any = None,
    signals: dict[str, Any] | None = None,
    snap: Any = None,
    now: datetime | None = None,
    now_utc: datetime | None = None,
    failure_mechanism: str | None = None,
    originating_component: str | None = None,
) -> dict[str, Any] | None:
    """Propose a bounded `RESTORE_POOL_PROFILE` action ONLY in the authorized Seat Reservation lab."""
    eff_now = _ensure_utc(now or now_utc or datetime.now(timezone.utc))
    d_obj = diag if diag is not None else diagnosis
    abstained, mech, target_comp = _extract_diag_fields(d_obj, failure_mechanism, originating_component)
    if abstained or not mech or not target_comp:
        return None

    if mech not in ("DB-01", "M1_CLIENT_POOL_EXHAUSTION"):
        return {"disposition": "MANUAL_ESCALATE_ONLY", "action_created": False, "reason": "MECHANISM_NOT_AUTO_PLANNABLE"}

    if not is_lab_repair_target_allowed(
        app_id=app_id,
        action_type="RESTORE_POOL_PROFILE",
        target_namespace="app-workload",
        target_workload=target_comp,
    ):
        return {"disposition": "MANUAL_ESCALATE_ONLY", "action_created": False, "reason": "LAB_REPAIR_GATE_CLOSED"}

    paused = await conn.fetchval("SELECT automation_paused FROM system_controls WHERE control_key = 'global'")
    if paused:
        return {"disposition": "BLOCKED", "action_created": False, "reason": "AUTOMATION_PAUSED"}

    pol_row = await conn.fetchrow(
        """
        SELECT policy_id, app_id, version, mode, allowed_targets, allowed_actions,
               max_actions_per_incident, cooldown_seconds, expires_at_utc, is_active
        FROM remediation_policies
        WHERE app_id = $1 AND is_active = TRUE
        LIMIT 1
        """,
        app_id,
    )
    if not pol_row or not bool(pol_row["is_active"]):
        return None
    if _ensure_utc(pol_row["expires_at_utc"]) <= eff_now:
        return None
    if str(pol_row["mode"]) not in ("HUMAN_APPROVAL", "AUTO_POLICY"):
        return None
    allowed_targets = list(pol_row["allowed_targets"] or [])
    allowed_actions = list(pol_row["allowed_actions"] or [])
    if target_comp not in allowed_targets or "RESTORE_POOL_PROFILE" not in allowed_actions:
        return None

    existing_act = await conn.fetchrow(
        """
        SELECT action_id FROM remediation_actions
        WHERE incident_id = $1::uuid
          AND (
              state IN ('AUTHORIZED', 'CLAIMED', 'SUBMITTED', 'OBSERVED', 'VERIFIED_RECOVERY')
              OR (state = 'PROPOSED_AWAITING_APPROVAL' AND expires_at_utc > $2)
          )
        LIMIT 1
        """,
        str(incident_id),
        eff_now,
    )
    if existing_act is not None:
        return None

    blocked_sessions, pg_max_connections = _extract_db_signals(signals, snap)
    if blocked_sessions > 0:
        return {"disposition": "ESCALATE", "action_created": False, "reason": "ACTIVE_DB_LOCK_WAITERS"}

    svc_row = await conn.fetchrow(
        """
        SELECT service_id, logical_name, namespace, k8s_uid, current_resource_version,
               current_pool_profile, hpa_max_replicas, max_surge, replicas_desired
        FROM services
        WHERE app_id = $1 AND logical_name = $2
        LIMIT 1
        """,
        app_id,
        target_comp,
    )
    if not svc_row:
        return None
    svc = dict(svc_row)
    k8s_uid = str(svc.get("k8s_uid") or "").strip()
    rv = str(svc.get("current_resource_version") or "").strip()
    if not k8s_uid or not rv or k8s_uid.startswith("local-uid-"):
        return None

    prof_row = await conn.fetchrow(
        """
        SELECT profile_id, configmap_name, pool_size, max_overflow, pool_timeout_s, is_approved
        FROM pool_profiles
        WHERE service_id = $1 AND is_approved = TRUE
        ORDER BY (profile_id = 'reservation-pool-good-v1') DESC, created_at_utc DESC
        LIMIT 1
        """,
        svc["service_id"],
    )
    if not prof_row or not bool(prof_row["is_approved"]):
        return None
    prof = dict(prof_row)

    # Evaluate Pool Connection Budget across all DB-client services of seat-reservation
    all_svcs = await conn.fetch(
        """
        SELECT service_id, logical_name, component_type, replicas_desired,
               hpa_max_replicas, max_surge, current_pool_profile, uses_app_db
        FROM services
        WHERE app_id = $1 AND component_type = 'service'
        ORDER BY logical_name ASC
        """,
        app_id,
    )
    all_profs = await conn.fetch(
        """
        SELECT pp.service_id, pp.profile_id, pp.pool_size, pp.max_overflow, pp.is_approved
        FROM pool_profiles pp
        JOIN services s ON s.service_id = pp.service_id
        WHERE s.app_id = $1 AND pp.is_approved = TRUE
        ORDER BY pp.created_at_utc DESC
        """,
        app_id,
    )
    profs_by_sid: dict[Any, list[dict[str, Any]]] = {}
    for pr in all_profs:
        profs_by_sid.setdefault(pr["service_id"], []).append(dict(pr))

    clients: list[PoolClientBudget] = []
    has_unknown_clients = False
    if all_svcs:
        for s_item in all_svcs:
            sd = dict(s_item)
            lname = str(sd.get("logical_name") or "")
            sid = sd.get("service_id")
            uses_db = bool(sd.get("uses_app_db")) or lname in ("reservation-service", "availability-service")
            if not uses_db:
                continue
            desired = max(1, int(sd.get("replicas_desired") or 1))
            hpa_raw = sd.get("hpa_max_replicas")
            peak = max(desired, int(hpa_raw) if hpa_raw is not None else desired)
            surge = max(0, int(sd.get("max_surge") if sd.get("max_surge") is not None else 1))
            if lname == target_comp:
                p_size = int(prof["pool_size"])
                m_over = int(prof["max_overflow"])
            else:
                cand_profs = profs_by_sid.get(sid) or []
                if not cand_profs:
                    has_unknown_clients = True
                    continue
                chosen = cand_profs[0]
                p_size = int(chosen["pool_size"])
                m_over = int(chosen["max_overflow"])
            clients.append(
                PoolClientBudget(
                    service_name=lname,
                    max_replicas=peak,
                    max_surge=surge,
                    terminating_pods=1,
                    workers=1,
                    pool_size=p_size,
                    max_overflow=m_over,
                )
            )
    else:
        desired = max(1, int(svc.get("replicas_desired") or 1))
        hpa_raw = svc.get("hpa_max_replicas")
        peak = max(desired, int(hpa_raw) if hpa_raw is not None else desired)
        surge = max(0, int(svc.get("max_surge") if svc.get("max_surge") is not None else 1))
        clients.append(
            PoolClientBudget(
                service_name=target_comp,
                max_replicas=peak,
                max_surge=surge,
                terminating_pods=1,
                workers=1,
                pool_size=int(prof["pool_size"]),
                max_overflow=int(prof["max_overflow"]),
            )
        )

    budget = evaluate_pool_budget(
        pg_max_connections=pg_max_connections,
        clients=clients,
        monitoring_reserve=5,
        ops_reserve=5,
        has_unknown_clients=has_unknown_clients,
    )
    if not budget.passed:
        return {"disposition": "ESCALATE", "action_created": False, "reason": budget.rejection_reason}

    target_ns = str(svc.get("namespace") or "app-workload")

    # Read latest Deployment env snapshot from entity_versions (populated by observer_loop) for complete numeric pre_image_json.
    ev_row = await conn.fetchrow(
        """
        SELECT ev.redacted_spec_json
        FROM entity_versions ev
        JOIN entities e ON e.entity_id = ev.entity_id
        WHERE e.kubernetes_uid = $1
        ORDER BY ev.observed_at_utc DESC
        LIMIT 1
        """,
        k8s_uid,
    )
    env_map: dict[str, str] = {}
    env_from_cm: str | None = None
    if ev_row and ev_row.get("redacted_spec_json"):
        spec_doc = ev_row["redacted_spec_json"]
        if isinstance(spec_doc, str):
            spec_doc = json.loads(spec_doc)
        if isinstance(spec_doc, dict):
            pod_spec = ((spec_doc.get("spec") or {}).get("template") or {}).get("spec") or {}
            ctrs = pod_spec.get("containers") or []
            if ctrs and isinstance(ctrs[0], dict):
                for item in ctrs[0].get("env") or []:
                    if isinstance(item, dict) and item.get("name") and item.get("value") is not None:
                        env_map[str(item["name"])] = str(item["value"])
                for ef in ctrs[0].get("envFrom") or []:
                    if isinstance(ef, dict) and isinstance(ef.get("configMapRef"), dict):
                        cm_name = ef["configMapRef"].get("name")
                        if cm_name:
                            env_from_cm = str(cm_name)
                            break

    def _to_int(v: Any) -> int | None:
        if v is None or v == "":
            return None
        try:
            return int(v)
        except (TypeError, ValueError):
            return None

    def _to_float(v: Any) -> float | None:
        if v is None or v == "":
            return None
        try:
            return float(v)
        except (TypeError, ValueError):
            return None

    pre_pool_size = _to_int(env_map.get("DB_POOL_SIZE"))
    if pre_pool_size is None:
        pre_pool_size = _to_int(svc.get("pool_size"))
    pre_max_overflow = _to_int(env_map.get("DB_MAX_OVERFLOW"))
    if pre_max_overflow is None:
        pre_max_overflow = _to_int(svc.get("max_overflow"))
    pre_pool_timeout_s = _to_float(env_map.get("DB_POOL_TIMEOUT_S"))
    if pre_pool_timeout_s is None:
        pre_pool_timeout_s = _to_float(svc.get("pool_timeout_s"))

    pre_profile_id = env_map.get("POOL_PROFILE_ID") or svc.get("current_pool_profile")
    pre_configmap = (
        env_map.get("POOL_PROFILE_CONFIGMAP")
        or svc.get("pool_profile_configmap")
        or env_from_cm
        or ("reservation-pool-config" if target_comp == "reservation-service" else None)
    )

    proposed_change = {
        "pool_profile_id": str(prof["profile_id"]),
        "pool_profile_configmap": str(prof["configmap_name"]),
        "k8s_configmap_name": "reservation-pool-config",
        "pool_size": int(prof["pool_size"]),
        "max_overflow": int(prof["max_overflow"]),
        "pool_timeout_s": float(prof["pool_timeout_s"]),
        "target_workload": target_comp,
    }
    pre_image = {
        "pool_size": pre_pool_size,
        "max_overflow": pre_max_overflow,
        "pool_timeout_s": pre_pool_timeout_s,
        "pool_profile_id": pre_profile_id,
        "pool_profile_configmap": pre_configmap,
        "k8s_uid": k8s_uid,
        "resource_version": rv,
    }
    action_digest = compute_action_digest(
        incident_id=str(incident_id),
        analysis_id=str(analysis_id),
        action_type="RESTORE_POOL_PROFILE",
        target_namespace=target_ns,
        target_workload=target_comp,
        expected_k8s_uid=k8s_uid,
        expected_resource_version=rv,
        proposed_change_json=proposed_change,
    )
    idempotency_key = f"act:{incident_id}:{analysis_id}:RESTORE_POOL_PROFILE"
    expires_at = eff_now + timedelta(minutes=PROPOSAL_TTL_MINUTES)

    await conn.execute(
        """
        INSERT INTO remediation_actions (
            incident_id, analysis_id, policy_id, idempotency_key, action_type,
            target_namespace, target_workload, expected_k8s_uid, expected_resource_version,
            pre_image_json, proposed_change_json, pool_budget_json, action_digest,
            state, expires_at_utc
        )
        VALUES (
            $1::uuid, $2::uuid, $3::uuid, $4, 'RESTORE_POOL_PROFILE',
            $5, $6, $7, $8,
            $9::jsonb, $10::jsonb, $11::jsonb, $12,
            'PROPOSED_AWAITING_APPROVAL', $13
        )
        ON CONFLICT (idempotency_key) DO NOTHING
        """,
        str(incident_id),
        str(analysis_id),
        str(pol_row["policy_id"]),
        idempotency_key,
        target_ns,
        target_comp,
        k8s_uid,
        rv,
        json.dumps(pre_image, default=str),
        json.dumps(proposed_change, default=str),
        json.dumps(budget.to_pool_budget_json(), default=str),
        action_digest,
        expires_at,
    )
    return {
        "action_type": "RESTORE_POOL_PROFILE",
        "state": "PROPOSED_AWAITING_APPROVAL",
        "target_namespace": target_ns,
        "target_workload": target_comp,
        "action_digest": action_digest,
        "pool_budget_ok": True,
        "policy_version": int(pol_row["version"]),
        "recommendation_id": str(recommendation_id) if recommendation_id else None,
        "job_id": str(job_id) if job_id else None,
    }

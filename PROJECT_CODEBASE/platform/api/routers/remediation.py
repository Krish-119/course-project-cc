"""Remediation actions, human approval, policy management, emergency kill switch, and HMAC verifier receipts."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import secrets
from typing import Any, Literal
import uuid

import asyncpg
from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from shared.config import get_settings
from policy.policy_v2 import PolicyEvaluationContext
from shared.db import DatabasePool
from shared.models import VerificationReceiptV1, sha256_hex
from shared.security import sign_hmac_sha256, verify_hmac_sha256

from ..auth import Actor, require_role
from ..deps import (
    approval_evidence_time,
    APIError,
    check_idempotency,
    decode_cursor,
    encode_cursor,
    get_db,
    get_request_id,
    parse_uuid,
    save_idempotency,
    serialize_record,
    write_audit_event,
)

router = APIRouter(prefix="/api/v1", tags=["remediation-and-governance"])


class ActionApprovalRequest(BaseModel):
    decision: Literal["APPROVE", "REJECT"]
    action_digest: str = Field(pattern=r"^[a-f0-9]{64}$")
    expected_resource_version: str = Field(min_length=1, max_length=64)
    reason: str = Field(min_length=3, max_length=500)
    expected_analysis_id: str | None = None
    expected_updated_at_utc: str | None = None


_ACTION_TYPE_TO_A6_ID: dict[str, str] = {
    "RESTORE_POOL_PROFILE": "A6-ACT-009",
    "ROLLBACK_IMAGE_DIGEST": "A6-ACT-001",
    "CONTROLLED_ROLLING_RESTART": "A6-ACT-002",
    "COMPENSATING_REVERT": "A6-ACT-009",
    "ESCALATE": "A6-ACT-019",
}


def _parse_utc_ts(val: Any) -> datetime | None:
    if isinstance(val, datetime):
        return val.replace(tzinfo=timezone.utc) if val.tzinfo is None else val.astimezone(timezone.utc)
    if isinstance(val, str) and val.strip():
        try:
            dt = datetime.fromisoformat(val.strip().replace("Z", "+00:00"))
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        except ValueError:
            return None
    return None


class PolicyUpdateRequest(BaseModel):
    mode: Literal["OBSERVE_ONLY", "RECOMMEND", "HUMAN_APPROVAL", "AUTO_POLICY"]
    allowed_targets: list[str]
    allowed_actions: list[str]
    cooldown_seconds: int = Field(default=600, ge=60, le=86400)
    expires_at_utc: datetime


class PauseAutomationRequest(BaseModel):
    reason: str = Field(default="Operator emergency stop invoked", min_length=3, max_length=500)


class ResumeAutomationRequest(BaseModel):
    reason: str = Field(default="Admin resumed automation", min_length=3, max_length=500)


@router.get("/incidents/{incident_id}/actions")
async def list_incident_actions(
    incident_id: str,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    inc_uuid = parse_uuid(incident_id, "incident_id")
    exists = await db.fetchval("SELECT 1 FROM incidents WHERE incident_id = $1", inc_uuid)
    if not exists:
        raise APIError(404, "INCIDENT_NOT_FOUND", f"Incident '{incident_id}' not found.")

    actions = await db.fetch(
        """
        SELECT * FROM remediation_actions
        WHERE incident_id = $1
        ORDER BY created_at_utc DESC
        """,
        inc_uuid,
    )
    items = []
    for a in actions:
        verifs = await db.fetch(
            """
            SELECT * FROM action_verifications
            WHERE action_id = $1
            ORDER BY verified_at_utc DESC
            """,
            a["action_id"],
        )
        rec = serialize_record(a)
        rec["verifications"] = [serialize_record(v) for v in verifs]
        items.append(rec)
    return {"items": items}


@router.get("/actions")
async def list_all_actions(
    state: str | None = Query(default=None),
    cursor: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Cursor-paginated remediation & recovery history across all incidents."""
    clauses: list[str] = []
    params: list[object] = []
    if state:
        params.append(state)
        clauses.append(f"ra.state = ${len(params)}")
    decoded = decode_cursor(cursor)
    if decoded:
        c_ts, c_id = decoded
        c_uuid = parse_uuid(c_id, "cursor")
        params.append(c_ts)
        p_ts = len(params)
        params.append(c_uuid)
        p_id = len(params)
        clauses.append(f"(ra.created_at_utc, ra.action_id) < (${p_ts}, ${p_id}::uuid)")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit + 1)
    rows = await db.fetch(
        f"""
        SELECT ra.*, av.verdict AS latest_verdict, av.verified_at_utc AS latest_verified_at_utc,
               av.windows_passed, av.probe_attempts, av.probe_successes, av.duplicate_seats
        FROM remediation_actions ra
        LEFT JOIN LATERAL (
            SELECT verdict, verified_at_utc, windows_passed, probe_attempts, probe_successes, duplicate_seats
            FROM action_verifications
            WHERE action_id = ra.action_id
            ORDER BY verified_at_utc DESC
            LIMIT 1
        ) av ON TRUE
        {where_sql}
        ORDER BY ra.created_at_utc DESC, ra.action_id DESC
        LIMIT ${len(params)}
        """,
        *params,
    )
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = (
        encode_cursor(page[-1]["created_at_utc"], page[-1]["action_id"])
        if has_more and page
        else None
    )
    return {"items": [serialize_record(r) for r in page], "next_cursor": next_cursor}


@router.post("/actions/{action_id}/approval", status_code=202)
async def approve_or_reject_action(
    action_id: str,
    body: ActionApprovalRequest,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: Actor = Depends(require_role("OPERATOR")),
    db: DatabasePool = Depends(get_db),
) -> JSONResponse:
    """BR-14 / BR-16 / BR-18 / BR-22: Approve or reject a proposed remediation action."""
    if body.decision == "APPROVE" and actor.role != "ADMIN":
        raise APIError(403, "ADMIN_REQUIRED", "Only an administrator can approve a change.")
    act_uuid = parse_uuid(action_id, "action_id")
    req_id = get_request_id(request)
    scope = f"action_approval:{act_uuid}"

    async with db.connection() as conn:
        async with conn.transaction():
            req_hash, cached_body, cached_status = await check_idempotency(
                conn,
                scope=scope,
                idempotency_key=idempotency_key,
                payload=body.model_dump(mode="json"),
            )
            if cached_body is not None and cached_status is not None:
                return JSONResponse(status_code=cached_status, content=cached_body)

            action = await conn.fetchrow(
                "SELECT * FROM remediation_actions WHERE action_id = $1 FOR UPDATE",
                act_uuid,
            )
            if not action:
                raise APIError(404, "ACTION_NOT_FOUND", f"Action '{action_id}' not found.")

            if action["state"] != "PROPOSED_AWAITING_APPROVAL":
                raise APIError(
                    409,
                    "INVALID_ACTION_STATE",
                    f"Action is in state '{action['state']}', not 'PROPOSED_AWAITING_APPROVAL'.",
                )

            now = datetime.now(timezone.utc)
            if action["expires_at_utc"] <= now:
                raise APIError(409, "ACTION_PROPOSAL_EXPIRED", "Action proposal has expired.")

            if action["action_digest"].strip() != body.action_digest:
                raise APIError(409, "ACTION_DIGEST_MISMATCH", "This proposal changed. Review the new version.")

            if action["expected_resource_version"] != body.expected_resource_version:
                raise APIError(
                    409,
                    "STALE_RESOURCE_VERSION",
                    "This proposal changed. Review the new version.",
                )

            if body.expected_analysis_id is not None and body.expected_analysis_id.strip() != str(action["analysis_id"]):
                raise APIError(
                    409,
                    "PROPOSAL_CHANGED",
                    "This proposal changed. Review the new version.",
                )

            if body.expected_updated_at_utc is not None:
                exp_ts = _parse_utc_ts(body.expected_updated_at_utc)
                act_ts = _parse_utc_ts(dict(action).get("updated_at_utc"))
                if exp_ts is None or act_ts is None or exp_ts != act_ts:
                    raise APIError(
                        409,
                        "PROPOSAL_CHANGED",
                        "This proposal changed. Review the new version.",
                    )

            if body.decision == "APPROVE":
                observed = await approval_evidence_time(conn, action["incident_id"], action["analysis_id"])
                if not observed or not 0 <= (now - observed).total_seconds() <= PolicyEvaluationContext.max_evidence_age_s:
                    raise APIError(409, "STALE_EVIDENCE", "Escalate and refresh the incident evidence before approval.")
                paused = await conn.fetchval(
                    "SELECT automation_paused FROM system_controls WHERE control_key = 'global'"
                )
                if not paused:
                    paused = bool(
                        await conn.fetchval(
                            """
                            SELECT EXISTS(
                                SELECT 1 FROM policy_generations pg
                                JOIN incidents i ON i.incident_id = $1
                                WHERE pg.kill_switch = TRUE
                                  AND ((pg.scope_type = 'GLOBAL' AND pg.scope_id = 'global')
                                    OR (pg.scope_type = 'APPLICATION' AND pg.scope_id = i.app_id))
                            )
                            """,
                            action["incident_id"],
                        )
                    )
                if paused:
                    raise APIError(
                        409,
                        "AUTOMATION_PAUSED",
                        "Global or scoped emergency kill switch is active; action approval blocked.",
                    )
                policy = await conn.fetchrow(
                    "SELECT is_active, expires_at_utc, allowed_targets, allowed_actions FROM remediation_policies WHERE policy_id = $1",
                    action["policy_id"],
                )
                if not policy or not policy["is_active"] or policy["expires_at_utc"] <= now:
                    raise APIError(409, "POLICY_EXPIRED", "Governing remediation policy is inactive or expired.")
                pol_dict = dict(policy)
                allowed_targets = pol_dict.get("allowed_targets")
                allowed_actions = pol_dict.get("allowed_actions")
                if (
                    action["target_namespace"] != "app-workload"
                    or action["target_workload"] not in ("reservation-service", "availability-service")
                    or (allowed_targets is not None and action["target_workload"] not in allowed_targets)
                    or (allowed_actions is not None and action["action_type"] not in allowed_actions)
                ):
                    raise APIError(
                        422,
                        "TARGET_NOT_ALLOWED_BY_POLICY",
                        f"Target '{action['target_namespace']}/{action['target_workload']}' or action '{action['action_type']}' is not allowlisted by policy.",
                    )
                prop: dict[str, Any] = {}
                if "proposed_change_json" in dict(action):
                    prop_raw = dict(action)["proposed_change_json"]
                    prop = json.loads(prop_raw) if isinstance(prop_raw, str) else (prop_raw or {})
                if action["action_type"] == "RESTORE_POOL_PROFILE":
                    prof_id = prop.get("pool_profile_id")
                    if prof_id:
                        prof_row = await conn.fetchrow(
                            "SELECT is_approved FROM pool_profiles WHERE profile_id = $1",
                            str(prof_id),
                        )
                        if prof_row is not None and not bool(prof_row["is_approved"]):
                            raise APIError(
                                422,
                                "UNAPPROVED_POOL_PROFILE",
                                f"Pool profile '{prof_id}' is not approved.",
                            )

                try:
                    updated = await conn.fetchrow(
                        """
                        UPDATE remediation_actions
                        SET state = 'AUTHORIZED',
                            approved_by = $1::uuid,
                            approved_at_utc = NOW(),
                            updated_at_utc = NOW()
                        WHERE action_id = $2
                        RETURNING *
                        """,
                        actor.user_id,
                        act_uuid,
                    )
                except asyncpg.UniqueViolationError as exc:
                    raise APIError(
                        409,
                        "ACTIVE_TARGET_LOCK",
                        "Another active remediation action is already in flight for this target workload (BR-16).",
                    ) from exc

                a6_action_id = _ACTION_TYPE_TO_A6_ID.get(str(action["action_type"]), "A6-ACT-009")
                rec_row = await conn.fetchrow(
                    """
                    SELECT recommendation_id, action_id, status
                    FROM recommendations
                    WHERE incident_id = $1
                    ORDER BY created_at_utc DESC
                    LIMIT 1
                    """,
                    action["incident_id"],
                )
                if rec_row is None:
                    rec_id = uuid.uuid4()
                    await conn.execute(
                        """
                        INSERT INTO recommendations (
                            recommendation_id, incident_id, analysis_id, action_id,
                            contract_version, proposed_diff_json, risks, status
                        )
                        VALUES ($1, $2, $3, $4, 'v2.0', $5::jsonb, $6, 'ELIGIBLE')
                        ON CONFLICT DO NOTHING
                        """,
                        rec_id,
                        action["incident_id"],
                        action["analysis_id"],
                        a6_action_id,
                        json.dumps(prop, default=str),
                        f"Human-approved {action['action_type']} on {action['target_workload']}",
                    )
                else:
                    rec_id = rec_row["recommendation_id"]
                    if dict(rec_row).get("status") in ("PROPOSED", "POLICY_PENDING"):
                        await conn.execute(
                            "UPDATE recommendations SET status = 'ELIGIBLE', version = version + 1 WHERE recommendation_id = $1",
                            rec_id,
                        )

                contract_hash = await conn.fetchval(
                    "SELECT schema_hash FROM action_contract_versions WHERE contract_id = $1 AND version = 'v2.0' LIMIT 1",
                    a6_action_id,
                )
                if not contract_hash:
                    contract_hash = sha256_hex({"action_id": a6_action_id})
                normalized_param_hash = sha256_hex(
                    [a6_action_id, action["target_namespace"], action["target_workload"], prop]
                )
                policy_generation = await conn.fetchval(
                    """
                    SELECT COALESCE(MAX(pg.generation), 1)
                    FROM policy_generations pg
                    LEFT JOIN incidents i ON i.incident_id = $1
                    WHERE (pg.scope_type = 'GLOBAL' AND pg.scope_id = 'global')
                       OR (pg.scope_type = 'APPLICATION' AND pg.scope_id = i.app_id)
                    """,
                    action["incident_id"],
                )
                approval_id = uuid.uuid4()
                await conn.execute(
                    """
                    INSERT INTO approval_bindings (
                        approval_id, incident_id, recommendation_id, action_id,
                        contract_hash, normalized_param_hash, target_uid,
                        policy_generation, actor, status, expires_at_utc
                    )
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, 'APPROVED', $10)
                    """,
                    approval_id,
                    action["incident_id"],
                    rec_id,
                    a6_action_id,
                    str(contract_hash).strip()[:64],
                    normalized_param_hash,
                    str(action["expected_k8s_uid"])[:64],
                    int(policy_generation or 1),
                    actor.username,
                    action["expires_at_utc"],
                )

                await conn.execute(
                    "UPDATE incidents SET status = 'ACTION_PENDING', state_version = state_version + 1 WHERE incident_id = $1",
                    action["incident_id"],
                )
            else:
                approval_id = None
                await conn.execute(
                    """
                    UPDATE approval_bindings
                    SET status = 'REJECTED',
                        actor = $2,
                        version = version + 1
                    WHERE incident_id = $1
                      AND status = 'PENDING'
                    """,
                    action["incident_id"],
                    actor.username,
                )
                updated = await conn.fetchrow(
                    """
                    UPDATE remediation_actions
                    SET state = 'REJECTED_BY_POLICY',
                        approved_by = $1::uuid,
                        approved_at_utc = NOW(),
                        updated_at_utc = NOW()
                    WHERE action_id = $2
                    RETURNING *
                    """,
                    actor.user_id,
                    act_uuid,
                )
                await conn.execute(
                    "UPDATE incidents SET status = 'ESCALATED', state_version = state_version + 1 WHERE incident_id = $1",
                    action["incident_id"],
                )

            resp_body: dict[str, Any] = {
                "action_id": str(updated["action_id"]),
                "state": updated["state"],
                "approved_by": str(updated["approved_by"]),
                "approved_at_utc": updated["approved_at_utc"].isoformat(),
            }
            if approval_id is not None:
                resp_body["approval_id"] = str(approval_id)
            await save_idempotency(
                conn,
                scope=scope,
                idempotency_key=idempotency_key or "",
                request_hash=req_hash,
                status_code=202,
                response_body=resp_body,
            )
            await write_audit_event(
                conn,
                actor_id=actor.user_id,
                actor_role=actor.role,
                action=f"ACTION_{body.decision}",
                target_type="remediation_action",
                target_id=str(act_uuid),
                outcome="SUCCESS",
                request_id=req_id,
                metadata={"reason": body.reason, "new_state": updated["state"]},
            )
    return JSONResponse(status_code=202, content=resp_body)


@router.get("/policies/{app_id}")
async def get_policy(
    app_id: str,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    app_exists = await db.fetchval("SELECT 1 FROM monitored_apps WHERE app_id = $1", app_id)
    if not app_exists:
        raise APIError(404, "APP_NOT_FOUND", f"Application '{app_id}' not found.")

    active = await db.fetchrow(
        "SELECT * FROM remediation_policies WHERE app_id = $1 AND is_active = TRUE",
        app_id,
    )
    history = await db.fetch(
        "SELECT * FROM remediation_policies WHERE app_id = $1 ORDER BY version DESC LIMIT 10",
        app_id,
    )
    now = datetime.now(timezone.utc)
    active_dict = serialize_record(active) if active else None
    if active_dict and active is not None:
        is_expired = active["expires_at_utc"] <= now
        active_dict["is_expired"] = is_expired
        # BR-17: Expired AUTO_POLICY effectively downgrades to RECOMMEND
        active_dict["effective_mode"] = (
            "RECOMMEND" if (active["mode"] == "AUTO_POLICY" and is_expired) else active["mode"]
        )
    return {
        "app_id": app_id,
        "active_policy": active_dict,
        "history": [serialize_record(h) for h in history],
    }


@router.put("/policies/{app_id}")
async def update_policy(
    app_id: str,
    body: PolicyUpdateRequest,
    request: Request,
    actor: Actor = Depends(require_role("ADMIN")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """BR-15 / BR-17 / BR-22: Versioned remediation policy update (ADMIN only)."""
    req_id = get_request_id(request)
    async with db.connection() as conn:
        async with conn.transaction():
            exists = await conn.fetchval("SELECT 1 FROM monitored_apps WHERE app_id = $1", app_id)
            if not exists:
                raise APIError(404, "APP_NOT_FOUND", f"Application '{app_id}' not found.")

            current_max = await conn.fetchval(
                "SELECT COALESCE(MAX(version), 0) FROM remediation_policies WHERE app_id = $1",
                app_id,
            )
            next_version = int(current_max) + 1

            await conn.execute(
                "UPDATE remediation_policies SET is_active = FALSE WHERE app_id = $1 AND is_active = TRUE",
                app_id,
            )
            p_digest = sha256_hex(
                {
                    "app_id": app_id,
                    "version": next_version,
                    "mode": body.mode,
                    "allowed_targets": body.allowed_targets,
                    "allowed_actions": body.allowed_actions,
                    "cooldown_seconds": body.cooldown_seconds,
                    "expires_at_utc": body.expires_at_utc.isoformat(),
                }
            )
            created = await conn.fetchrow(
                """
                INSERT INTO remediation_policies (
                    app_id, version, mode, allowed_targets, allowed_actions,
                    max_actions_per_incident, cooldown_seconds, expires_at_utc,
                    policy_digest, updated_by, is_active
                )
                VALUES ($1, $2, $3, $4, $5, 1, $6, $7, $8, $9::uuid, TRUE)
                RETURNING *
                """,
                app_id,
                next_version,
                body.mode,
                body.allowed_targets,
                body.allowed_actions,
                body.cooldown_seconds,
                body.expires_at_utc,
                p_digest,
                actor.user_id,
            )
            await write_audit_event(
                conn,
                actor_id=actor.user_id,
                actor_role=actor.role,
                action="POLICY_UPDATE",
                target_type="remediation_policy",
                target_id=f"{app_id}:v{next_version}",
                outcome="SUCCESS",
                request_id=req_id,
                metadata={
                    "mode": body.mode,
                    "allowed_targets": body.allowed_targets,
                    "expires_at_utc": body.expires_at_utc.isoformat(),
                },
            )
    return serialize_record(created)


@router.get("/automation/status")
async def automation_status(
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    row = await db.fetchrow("SELECT * FROM system_controls WHERE control_key = 'global'")
    return serialize_record(row) if row else {"control_key": "global", "automation_paused": False}


@router.post("/automation/pause")
async def pause_automation(
    request: Request,
    body: PauseAutomationRequest | None = None,
    actor: Actor = Depends(require_role("OPERATOR")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """BR-18: Immediate global emergency kill switch (OPERATOR or ADMIN)."""
    reason = body.reason if body else "Operator emergency stop invoked"
    async with db.connection() as conn:
        async with conn.transaction():
            row = await conn.fetchrow(
                """
                UPDATE system_controls
                SET automation_paused = TRUE,
                    paused_by = $1::uuid,
                    pause_reason = $2,
                    updated_at_utc = NOW()
                WHERE control_key = 'global'
                RETURNING *
                """,
                actor.user_id,
                reason,
            )
            await write_audit_event(
                conn,
                actor_id=actor.user_id,
                actor_role=actor.role,
                action="AUTOMATION_PAUSE",
                target_type="system_controls",
                target_id="global",
                outcome="SUCCESS",
                request_id=get_request_id(request),
                metadata={"reason": reason},
            )
    return serialize_record(row)


@router.post("/automation/resume")
async def resume_automation(
    request: Request,
    body: ResumeAutomationRequest | None = None,
    actor: Actor = Depends(require_role("ADMIN")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """BR-18: Re-enable global automation (ADMIN ONLY)."""
    reason = body.reason if body else "Admin resumed automation"
    async with db.connection() as conn:
        async with conn.transaction():
            row = await conn.fetchrow(
                """
                UPDATE system_controls
                SET automation_paused = FALSE,
                    paused_by = NULL,
                    pause_reason = NULL,
                    updated_at_utc = NOW()
                WHERE control_key = 'global'
                RETURNING *
                """
            )
            await write_audit_event(
                conn,
                actor_id=actor.user_id,
                actor_role=actor.role,
                action="AUTOMATION_RESUME",
                target_type="system_controls",
                target_id="global",
                outcome="SUCCESS",
                request_id=get_request_id(request),
                metadata={"reason": reason},
            )
    return serialize_record(row)


@router.post("/internal/verifications", status_code=201)
async def submit_verification_receipt(
    request: Request,
    authorization: str | None = Header(default=None, alias="Authorization"),
    x_aiops_signature: str | None = Header(default=None, alias="X-AIOps-Signature"),
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    db: DatabasePool = Depends(get_db),
) -> JSONResponse:
    """BR-19 / BR-21 / BR-22: Accept HMAC-SHA256 signed receipt from recovery-verifier."""
    settings = get_settings()
    req_id = get_request_id(request)

    # 1. Authenticate VERIFIER_SERVICE bearer token
    provided_token = ""
    if authorization and authorization.lower().startswith("bearer "):
        provided_token = authorization[7:].strip()
    if not provided_token or not secrets.compare_digest(provided_token, settings.verifier_service_token):
        await write_audit_event(
            db,
            actor_id="verifier_unknown",
            actor_role="VERIFIER_SERVICE",
            action="VERIFICATION_SUBMIT",
            target_type="action_verification",
            target_id="unauthorized",
            outcome="DENIED",
            request_id=req_id,
            metadata={"reason": "invalid_service_token"},
        )
        raise APIError(401, "INVALID_VERIFIER_TOKEN", "Invalid verifier service token.")

    raw_body = await request.body()
    try:
        parsed_dict = json.loads(raw_body.decode("utf-8"))
        receipt = VerificationReceiptV1.model_validate(parsed_dict)
    except Exception as exc:
        raise APIError(422, "INVALID_VERIFICATION_PAYLOAD", f"Invalid verification receipt: {exc}") from exc

    # 2. Verify HMAC-SHA256 signature over exact raw body (or canonical JSON of parsed body)
    sig_valid = verify_hmac_sha256(raw_body, x_aiops_signature or "", settings.verifier_hmac_secret) or verify_hmac_sha256(
        parsed_dict, x_aiops_signature or "", settings.verifier_hmac_secret
    )
    if not sig_valid:
        await write_audit_event(
            db,
            actor_id="recovery-verifier",
            actor_role="VERIFIER_SERVICE",
            action="VERIFICATION_SUBMIT",
            target_type="remediation_action",
            target_id=receipt.action_id,
            outcome="DENIED",
            request_id=req_id,
            metadata={"receipt_id": receipt.receipt_id, "reason": "invalid_hmac_signature"},
        )
        raise APIError(401, "INVALID_HMAC_SIGNATURE", "HMAC-SHA256 signature verification failed.")

    # 3. Enforce BR-19 / BR-21 strict recovery invariants server-side
    if receipt.verdict == "VERIFIED_RECOVERY":
        success_rate = (
            receipt.probe_successes / receipt.probe_attempts if receipt.probe_attempts > 0 else 0.0
        )
        windows_detail = receipt.guard_metrics_json.get("windows")
        per_window_ok = True
        if isinstance(windows_detail, list):
            if len(windows_detail) < 3:
                per_window_ok = False
            else:
                for w in windows_detail:
                    if isinstance(w, dict):
                        w_att = int(w.get("attempts", 0))
                        w_suc = int(w.get("successes", 0))
                        w_passed = w.get("passed", True)
                        if not w_passed or w_att < 10 or (w_suc / max(w_att, 1)) < 0.99:
                            per_window_ok = False
                            break
        if (
            receipt.windows_passed < 3
            or receipt.probe_attempts < 30
            or success_rate < 0.99
            or not per_window_ok
            or receipt.probe_p95_ms > 500.0
            or receipt.duplicate_seats != 0
            or not receipt.mechanism_cleared
        ):
            raise APIError(
                422,
                "VERIFICATION_CRITERIA_UNMET",
                "VERIFIED_RECOVERY requires >=3 disjoint passing windows (>=10 probes/window, >=30 total), >=99% success, p95 <=500ms, 0 duplicate seats, and mechanism_cleared=true (BR-19/BR-21).",
            )

    act_uuid = parse_uuid(receipt.action_id, "action_id")
    eff_idem_key = (idempotency_key or receipt.receipt_id).strip()
    scope = "internal_verifications"
    sig_hex = sign_hmac_sha256(raw_body, settings.verifier_hmac_secret)
    receipt_payload_json = receipt.model_dump(mode="json")

    async with db.connection() as conn:
        async with conn.transaction():
            # A09: Lock target action row FOR UPDATE first inside the transaction
            action = await conn.fetchrow(
                "SELECT * FROM remediation_actions WHERE action_id = $1 FOR UPDATE",
                act_uuid,
            )

            # A09: Check idempotent replay first (by receipt_id, identical action+digest, or Idempotency-Key)
            existing_verif = await conn.fetchrow(
                """
                SELECT * FROM action_verifications
                WHERE receipt_id = $1 OR (action_id = $2 AND hmac_signature = $3)
                LIMIT 1
                """,
                receipt.receipt_id,
                act_uuid,
                sig_hex,
            )
            if existing_verif is not None:
                same_payload = (
                    str(existing_verif["action_id"]) == str(act_uuid)
                    and existing_verif["verdict"] == receipt.verdict
                    and int(existing_verif["windows_passed"]) == receipt.windows_passed
                    and int(existing_verif["probe_attempts"]) == receipt.probe_attempts
                    and int(existing_verif["probe_successes"]) == receipt.probe_successes
                    and int(existing_verif["duplicate_seats"]) == receipt.duplicate_seats
                    and bool(existing_verif["mechanism_cleared"]) == receipt.mechanism_cleared
                )
                if not same_payload:
                    raise APIError(
                        409,
                        "IDEMPOTENCY_KEY_CONFLICT",
                        f"Verification receipt '{receipt.receipt_id}' was already recorded with a different payload.",
                    )
                inc_id = action["incident_id"] if action else None
                inc_status = (
                    await conn.fetchval("SELECT status FROM incidents WHERE incident_id = $1", inc_id)
                    if inc_id
                    else None
                )
                attr_row = (
                    await conn.fetchrow(
                        """
                        SELECT attribution_id, attribution_class, supporting_records_json
                        FROM recovery_attributions
                        WHERE incident_id = $1
                        ORDER BY created_at_utc DESC
                        LIMIT 1
                        """,
                        inc_id,
                    )
                    if inc_id
                    else None
                )
                attr_dict = dict(attr_row) if attr_row else {}
                attr_meta = {
                    "attribution_id": str(attr_dict["attribution_id"]) if attr_dict.get("attribution_id") else None,
                    "attribution_class": (
                        str(attr_dict["attribution_class"])
                        if attr_dict.get("attribution_class")
                        else (
                            "AIOPS_ACTION_ASSOCIATED_RECOVERY"
                            if existing_verif["verdict"] == "VERIFIED_RECOVERY"
                            else "UNKNOWN_ATTRIBUTION"
                        )
                    ),
                    "verdict": existing_verif["verdict"],
                    "safe_to_close": existing_verif["verdict"] == "VERIFIED_RECOVERY",
                }
                replay_body = {
                    "verification_id": str(existing_verif["verification_id"]),
                    "receipt_id": existing_verif["receipt_id"],
                    "action_id": str(existing_verif["action_id"]),
                    "action_state": action["state"] if action else existing_verif["verdict"],
                    "incident_id": str(inc_id) if inc_id else None,
                    "incident_status": inc_status,
                    "verdict": existing_verif["verdict"],
                    "recovery_attribution": attr_meta,
                    "replayed": True,
                }
                return JSONResponse(status_code=200, content=replay_body)

            req_hash, cached_body, _cached_status = await check_idempotency(
                conn,
                scope=scope,
                idempotency_key=eff_idem_key,
                payload=receipt_payload_json,
            )
            if cached_body is not None:
                return JSONResponse(status_code=200, content={**cached_body, "replayed": True})

            if not action:
                raise APIError(404, "ACTION_NOT_FOUND", f"Action '{receipt.action_id}' not found.")

            # A09: Enforce strict action state == OBSERVED, freshness >= updated_at_utc, and attempt binding
            if action["state"] != "OBSERVED":
                raise APIError(
                    409,
                    "STALE_OR_INVALID_ACTION_STATE",
                    f"Cannot apply verification receipt to action in state '{action['state']}' (expected 'OBSERVED').",
                )

            verified_utc = (
                receipt.verified_at_utc.replace(tzinfo=timezone.utc)
                if receipt.verified_at_utc.tzinfo is None
                else receipt.verified_at_utc.astimezone(timezone.utc)
            )
            action_updated_utc = (
                action["updated_at_utc"].replace(tzinfo=timezone.utc)
                if action["updated_at_utc"].tzinfo is None
                else action["updated_at_utc"].astimezone(timezone.utc)
            )
            if verified_utc < action_updated_utc:
                raise APIError(
                    409,
                    "STALE_OR_INVALID_ACTION_STATE",
                    "Verification receipt verified_at_utc predates current action observation timestamp.",
                )

            supplied_rv = receipt.expected_resource_version or receipt.guard_metrics_json.get(
                "expected_resource_version"
            )
            if supplied_rv is not None:
                k8s_rcpt = action["k8s_receipt_json"] or {}
                if isinstance(k8s_rcpt, str):
                    k8s_rcpt = json.loads(k8s_rcpt)
                valid_rvs = {str(action["expected_resource_version"])}
                if isinstance(k8s_rcpt, dict):
                    for rv_key in ("new_resource_version", "resource_version", "observed_resource_version"):
                        if k8s_rcpt.get(rv_key):
                            valid_rvs.add(str(k8s_rcpt[rv_key]))
                if str(supplied_rv) not in valid_rvs:
                    raise APIError(
                        409,
                        "STALE_OR_INVALID_ACTION_STATE",
                        "Verification receipt expected_resource_version does not match observed action attempt.",
                    )

            supplied_uid = receipt.expected_k8s_uid or receipt.guard_metrics_json.get("expected_k8s_uid")
            if supplied_uid is not None and str(supplied_uid) != str(action["expected_k8s_uid"]):
                raise APIError(
                    409,
                    "STALE_OR_INVALID_ACTION_STATE",
                    "Verification receipt expected_k8s_uid does not match observed action target.",
                )

            supplied_digest = receipt.action_digest or receipt.guard_metrics_json.get("action_digest")
            if supplied_digest is not None and str(supplied_digest) != str(action["action_digest"]).strip():
                raise APIError(
                    409,
                    "STALE_OR_INVALID_ACTION_STATE",
                    "Verification receipt action_digest does not match observed action.",
                )

            verif_row = await conn.fetchrow(
                """
                INSERT INTO action_verifications (
                    action_id, receipt_id, verdict, windows_passed,
                    probe_attempts, probe_successes, probe_p95_ms,
                    duplicate_seats, mechanism_cleared, guard_metrics_json,
                    hmac_signature, verified_at_utc
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12)
                RETURNING *
                """,
                act_uuid,
                receipt.receipt_id,
                receipt.verdict,
                receipt.windows_passed,
                receipt.probe_attempts,
                receipt.probe_successes,
                receipt.probe_p95_ms,
                receipt.duplicate_seats,
                receipt.mechanism_cleared,
                json.dumps(receipt.guard_metrics_json),
                sig_hex,
                receipt.verified_at_utc,
            )

            action_state_map = {
                "VERIFIED_RECOVERY": "VERIFIED_RECOVERY",
                "MITIGATED_TRANSIENT": "MITIGATED_TRANSIENT",
                "FAILED": "FAILED",
                "INCONCLUSIVE": "VERIFICATION_INCONCLUSIVE",
            }
            new_action_state = action_state_map[receipt.verdict]
            await conn.execute(
                """
                UPDATE remediation_actions
                SET state = $1, updated_at_utc = NOW()
                WHERE action_id = $2
                """,
                new_action_state,
                act_uuid,
            )

            # BR-21: ONLY VERIFIED_RECOVERY sets RESOLVED_VERIFIED; all others escalate!
            if receipt.verdict == "VERIFIED_RECOVERY":
                new_incident_status = "RESOLVED_VERIFIED"
                await conn.execute(
                    """
                    UPDATE incidents
                    SET status = 'RESOLVED_VERIFIED',
                        resolved_at_utc = NOW(),
                        state_version = state_version + 1
                    WHERE incident_id = $1
                    """,
                    action["incident_id"],
                )
            else:
                new_incident_status = "ESCALATED"
                await conn.execute(
                    """
                    UPDATE incidents
                    SET status = 'ESCALATED',
                        state_version = state_version + 1
                    WHERE incident_id = $1
                    """,
                    action["incident_id"],
                )

            attr_row = await conn.fetchrow(
                """
                SELECT attribution_id, attribution_class, supporting_records_json
                FROM recovery_attributions
                WHERE incident_id = $1
                ORDER BY created_at_utc DESC
                LIMIT 1
                """,
                action["incident_id"],
            )
            attr_dict = dict(attr_row) if attr_row else {}
            recovery_attribution = {
                "attribution_id": str(attr_dict["attribution_id"]) if attr_dict.get("attribution_id") else None,
                "attribution_class": (
                    str(attr_dict["attribution_class"])
                    if attr_dict.get("attribution_class")
                    else (
                        "AIOPS_ACTION_ASSOCIATED_RECOVERY"
                        if receipt.verdict == "VERIFIED_RECOVERY"
                        else "UNKNOWN_ATTRIBUTION"
                    )
                ),
                "verdict": receipt.verdict,
                "safe_to_close": receipt.verdict == "VERIFIED_RECOVERY",
            }
            resp_body = {
                "verification_id": str(verif_row["verification_id"]),
                "receipt_id": receipt.receipt_id,
                "action_id": str(act_uuid),
                "action_state": new_action_state,
                "incident_id": str(action["incident_id"]),
                "incident_status": new_incident_status,
                "verdict": receipt.verdict,
                "recovery_attribution": recovery_attribution,
            }
            await save_idempotency(
                conn,
                scope=scope,
                idempotency_key=eff_idem_key,
                request_hash=req_hash,
                status_code=201,
                response_body=resp_body,
            )
            await write_audit_event(
                conn,
                actor_id="recovery-verifier",
                actor_role="VERIFIER_SERVICE",
                action="VERIFICATION_SUBMIT",
                target_type="remediation_action",
                target_id=str(act_uuid),
                outcome="SUCCESS",
                request_id=req_id,
                metadata={
                    "receipt_id": receipt.receipt_id,
                    "verdict": receipt.verdict,
                    "incident_status": new_incident_status,
                },
            )
    return JSONResponse(status_code=201, content=resp_body)

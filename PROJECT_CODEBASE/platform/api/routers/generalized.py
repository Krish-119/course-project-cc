"""Generalized W4-W13 API endpoints supporting all 17 operator console surfaces,
notification outbox webhook dispatch, W7 evaluation metadata, and W9-W11 safety/recovery controls.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any, Literal
import uuid

from fastapi import APIRouter, Depends, Header, Query, Request
from pydantic import BaseModel, Field

from policy.policy_v2 import PolicyEvaluationContext, evaluate_policy_v2
from ranking.generalized_engine import diagnose_generalized_incident
from ranking.generalized_ml import is_hgb_shadow_enabled, load_generalized_artifact
from shared.config import get_settings
from shared.db import DatabasePool
from shared.models import sha256_hex
from shared.notifications import (
    dispatch_pending_deliveries,
    enqueue_incident_notification,
    validate_webhook_target_url,
)
from shared.outbox import enqueue_durable_job
from shared.registry import get_action_registry, get_failure_catalogue, get_state_machines
from shared.state_machines import validate_transition
from verifier.verifier_v2 import RecoveryCheckInputs, verify_generalized_recovery

from ..auth import Actor, require_role
from ..deps import (
    approval_evidence_time,
    APIError,
    check_idempotency,
    get_db,
    get_request_id,
    parse_uuid,
    save_idempotency,
    serialize_record,
    write_audit_event,
)

router = APIRouter(prefix="/api/v1", tags=["generalized-platform"])

_REPO_ROOT = Path(__file__).resolve().parents[3]
_ARTIFACT_DIR = _REPO_ROOT / "platform" / "ranking" / "artifacts" / "generalized_v2"
_BENCHMARK_JSON = _REPO_ROOT / "experiments" / "results" / "w7_benchmark_results.json"
_PHASE_B_JSON = _REPO_ROOT / "reports" / "final_deliverables" / "phase_b_ml_benchmark.json"


def _load_w7_bundle_safe() -> Any | None:
    try:
        if (_ARTIFACT_DIR / "model.joblib").exists() and (_ARTIFACT_DIR / "metadata.json").exists():
            return load_generalized_artifact(_ARTIFACT_DIR)
    except Exception:
        return None
    return None


class CreateApplicationRequest(BaseModel):
    application_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9-]+$")
    display_name: str = Field(min_length=2, max_length=128)
    owner: str = Field(min_length=2, max_length=64)
    cluster_id: str = Field(default="cls-local-01", min_length=2, max_length=64)
    namespace: str = Field(min_length=1, max_length=64)
    adapter_type: str = Field(default="kubernetes-http", min_length=2, max_length=64)
    criticality: Literal["LOW", "MEDIUM", "HIGH", "CRITICAL"] = "HIGH"
    services: list[dict[str, str]] = Field(default_factory=list)


class CreateIncidentRequest(BaseModel):
    app_id: str = Field(min_length=2, max_length=64)
    operation: str = Field(min_length=2, max_length=128)
    trigger_symptom: str = Field(min_length=3, max_length=500)
    severity: Literal["INFO", "MEDIUM", "HIGH", "CRITICAL"] = "HIGH"
    incident_type: Literal["APPLICATION", "MONITORING_DEGRADED"] = "APPLICATION"
    signals_by_entity: dict[str, dict[str, float]] = Field(default_factory=dict)
    dependency_edges: list[list[str]] = Field(default_factory=list)


class TransitionIncidentRequest(BaseModel):
    event: str = Field(min_length=2, max_length=64)
    expected_state_version: int = Field(ge=1)
    closure_reason: str | None = Field(default=None, max_length=500)


class CreateRecommendationRequest(BaseModel):
    incident_id: str
    action_id: str = Field(min_length=3, max_length=24)
    target_entity_name: str = Field(min_length=2, max_length=128)
    target_namespace: str | None = Field(default=None, min_length=1, max_length=64)
    proposed_diff: dict[str, Any]
    risks: str = Field(default="Bounded mitigation proposal; operational dispatch disabled unless TEST_ONLY", max_length=500)


class RecommendationDecisionRequest(BaseModel):
    decision: Literal["APPROVE", "REJECT", "REVOKE"]
    expected_version: int = Field(ge=1)
    proposed_diff_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    reason: str = Field(min_length=3, max_length=500)


class CreateNotificationChannelRequest(BaseModel):
    channel_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9-]+$")
    tenant_id: str = Field(default="tenant-default", min_length=2, max_length=64)
    channel_type: Literal["WEBHOOK", "EMAIL_LOCAL", "SLACK_WEBHOOK"] = "WEBHOOK"
    target_ref: str = Field(min_length=4, max_length=500)
    enabled: bool = True


class KillSwitchRequest(BaseModel):
    scope_type: Literal["GLOBAL", "APPLICATION"] = "GLOBAL"
    scope_id: str = Field(default="global", min_length=1, max_length=128)
    kill_switch: bool
    reason: str = Field(min_length=3, max_length=500)


class VerifyRecoveryRequest(BaseModel):
    incident_id: str
    action_id: str | None = None


class RecordInterventionRequest(BaseModel):
    intervention_type: Literal["MANUAL_INTERVENTION", "OPERATOR_RESTORE", "NATIVE_K8S_SCALING", "FAULT_EXPIRED_CLEANUP"] = "MANUAL_INTERVENTION"
    summary: str = Field(min_length=3, max_length=500)
    action_id: str | None = None
    recommendation_id: str | None = None
    queue_verification: bool = True


class PreviewRecoveryRequest(BaseModel):
    incident_id: str
    action_id: str | None = None
    action_dispatched_by_aiops: bool = False
    native_recovery_event: bool = False
    manual_intervention: bool = False
    fault_injector_expired_or_cleaned: bool = False
    controlled_experiment_no_cleanup: bool = False
    sli_windows_success_rates: list[float] = Field(min_length=1)
    sli_windows_p95_ms: list[float] = Field(min_length=1)
    desired_state_converged: bool = True
    original_mechanism_cleared: bool = True
    business_integrity_ok: bool = True
    baseline_demand_rps: float = 20.0
    verification_demand_rps: float = 20.0
    relapse_detected: bool = False

    model_config = {"extra": "ignore"}


class _LegacyVerifyCompatRequest(BaseModel):
    incident_id: str
    action_id: str | None = None
    model_config = {"extra": "ignore"}


@router.get("/platform/overview")
async def get_platform_overview(
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Real database-backed fleet & platform summary for Surface 1 (Overview)."""
    apps = await db.fetchval("SELECT COUNT(*) FROM applications") or 0
    open_incs = await db.fetchval(
        "SELECT COUNT(*) FROM incidents WHERE status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')"
    ) or 0
    pending_recs = await db.fetchval("SELECT COUNT(*) FROM recommendations WHERE status IN ('PROPOSED', 'POLICY_PENDING', 'ELIGIBLE')") or 0
    sources = await db.fetch("SELECT source_id, source_type, availability, freshness_lag_ms, last_checked_utc FROM telemetry_sources ORDER BY source_id")
    heartbeats = await db.fetch("SELECT service_name, status, readiness_state, current_phase, oldest_queue_age_s, last_heartbeat_utc FROM service_heartbeats ORDER BY service_name")
    controls = await db.fetch("SELECT scope_type, scope_id, mode, kill_switch, generation FROM policy_generations ORDER BY scope_type, scope_id")
    outbox_pending = await db.fetchval("SELECT COUNT(*) FROM outbox_events WHERE status IN ('PENDING', 'FAILED')") or 0
    return {
        "applications_count": int(apps),
        "open_incidents_count": int(open_incs),
        "pending_recommendations_count": int(pending_recs),
        "outbox_pending_count": int(outbox_pending),
        "operational_remediation_default": "DISABLED",
        "telemetry_sources": [serialize_record(r) for r in sources],
        "platform_components": [serialize_record(r) for r in heartbeats],
        "policy_controls": [serialize_record(r) for r in controls],
    }


@router.get("/platform/components")
async def list_platform_components(
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Platform 7-deployable health & queue backlog visibility (PLT-01)."""
    heartbeats = await db.fetch("SELECT * FROM service_heartbeats ORDER BY service_name")
    queues = await db.fetch("SELECT state, COUNT(*) AS cnt FROM durable_jobs GROUP BY state ORDER BY state")
    legacy_q = await db.fetch("SELECT state, COUNT(*) AS cnt FROM analysis_jobs GROUP BY state ORDER BY state")
    return {
        "components": [serialize_record(r) for r in heartbeats],
        "durable_jobs": [serialize_record(r) for r in queues],
        "analysis_jobs": [serialize_record(r) for r in legacy_q],
    }


@router.get("/clusters")
async def list_clusters(
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    rows = await db.fetch("SELECT * FROM clusters ORDER BY cluster_id")
    ns_rows = await db.fetch("SELECT * FROM cluster_namespaces ORDER BY cluster_id, namespace")
    return {"clusters": [serialize_record(r) for r in rows], "namespaces": [serialize_record(r) for r in ns_rows]}


@router.get("/applications")
async def list_applications(
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    rows = await db.fetch(
        """
        SELECT a.*, m.display_name, m.namespace, m.cluster_name, m.sli_config_json
        FROM applications a
        LEFT JOIN monitored_apps m ON m.app_id = a.application_id
        ORDER BY a.application_id
        """
    )
    return {"applications": [serialize_record(r) for r in rows]}


@router.post("/applications", status_code=201)
async def create_application(
    body: CreateApplicationRequest,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: Actor = Depends(require_role("OPERATOR")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Onboard an additional distributed workload dynamically across apps, scopes & services."""
    payload = body.model_dump(mode="json")
    req_hash = sha256_hex(payload)

    async with db.transaction() as conn:
        if idempotency_key:
            req_hash, cached_body, _cached_status = await check_idempotency(
                conn, scope="POST /api/v1/applications", idempotency_key=idempotency_key, payload=payload
            )
            if cached_body is not None:
                return cached_body
        exists = await conn.fetchval("SELECT 1 FROM applications WHERE application_id = $1", body.application_id)
        if exists:
            raise APIError(409, "APPLICATION_EXISTS", f"Application '{body.application_id}' already registered.")

        await conn.execute(
            """
            INSERT INTO monitored_apps (app_id, display_name, cluster_name, namespace, adapter_version, sli_config_json)
            VALUES ($1, $2, $3, $4, 'v2.0', '{}'::jsonb)
            ON CONFLICT (app_id) DO NOTHING
            """,
            body.application_id,
            body.display_name,
            body.cluster_id,
            body.namespace,
        )
        await conn.execute(
            """
            INSERT INTO applications (application_id, tenant_id, owner, criticality, onboarding_state, capability_level, capability_status, adapter_type)
            VALUES ($1, 'tenant-default', $2, $3, 'OBSERVABLE', 'L2', 'PARTIAL', $4)
            """,
            body.application_id,
            body.owner,
            body.criticality,
            body.adapter_type,
        )
        await conn.execute(
            """
            INSERT INTO application_scopes (application_id, cluster_id, namespace, status)
            VALUES ($1, $2, $3, 'ACTIVE')
            ON CONFLICT DO NOTHING
            """,
            body.application_id,
            body.cluster_id,
            body.namespace,
        )
        for svc in body.services:
            lname = svc.get("logical_name")
            ctype = svc.get("component_type", "service")
            if lname:
                await conn.execute(
                    """
                    INSERT INTO services (
                        app_id, namespace, logical_name, component_type,
                        replicas_desired, replicas_ready, last_seen_utc, observation_state
                    )
                    VALUES ($1, $2, $3, $4, 0, 0, NULL, 'UNOBSERVED')
                    ON CONFLICT (app_id, namespace, logical_name) DO NOTHING
                    """,
                    body.application_id,
                    body.namespace,
                    lname,
                    ctype if ctype in ("service", "database") else "service",
                )
                await conn.execute(
                    """
                    INSERT INTO entities (tenant_id, cluster_id, namespace, kind, kubernetes_uid, name)
                    VALUES ('tenant-default', $1, $2, $3, $4, $5)
                    ON CONFLICT (cluster_id, kubernetes_uid) DO NOTHING
                    """,
                    body.cluster_id,
                    body.namespace,
                    "StatefulSet" if ctype == "database" else "Deployment",
                    f"uid-{body.application_id}-{lname}",
                    lname,
                )
        await write_audit_event(
            conn,
            actor_id=actor.user_id,
            actor_role=actor.role,
            action="APPLICATION_ONBOARDED",
            target_type="application",
            target_id=body.application_id,
            outcome="SUCCESS",
            request_id=get_request_id(request),
            metadata={"namespace": body.namespace, "adapter_type": body.adapter_type},
        )
        resp = {"application_id": body.application_id, "onboarding_state": "OBSERVABLE", "adapter_type": body.adapter_type}
        if idempotency_key:
            await save_idempotency(
                conn,
                scope="POST /api/v1/applications",
                idempotency_key=idempotency_key,
                request_hash=req_hash,
                status_code=201,
                response_body=resp,
            )
        return resp


@router.get("/applications/{application_id}")
async def get_application_detail(
    application_id: str,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    app_row = await db.fetchrow(
        """
        SELECT a.*, m.display_name, m.namespace, m.cluster_name
        FROM applications a
        LEFT JOIN monitored_apps m ON m.app_id = a.application_id
        WHERE a.application_id = $1
        """,
        application_id,
    )
    if not app_row:
        raise APIError(404, "APPLICATION_NOT_FOUND", f"Application '{application_id}' not found.")
    services = await db.fetch("SELECT * FROM services WHERE app_id = $1 ORDER BY logical_name", application_id)
    slis = await db.fetch("SELECT * FROM sli_definitions WHERE application_id = $1 ORDER BY operation_name", application_id)
    incs = await db.fetch("SELECT * FROM incidents WHERE app_id = $1 ORDER BY created_at_utc DESC LIMIT 20", application_id)
    edges = await db.fetch("SELECT * FROM topology_edges WHERE app_id = $1 ORDER BY source_service, target_service", application_id)
    return {
        "application": serialize_record(app_row),
        "services": [serialize_record(s) for s in services],
        "sli_definitions": [serialize_record(s) for s in slis],
        "recent_incidents": [serialize_record(i) for i in incs],
        "topology_edges": [serialize_record(e) for e in edges],
    }


@router.get("/infrastructure/entities")
async def list_infrastructure_entities(
    cluster_id: str | None = Query(default=None),
    kind: str | None = Query(default=None),
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    clauses: list[str] = []
    params: list[object] = []
    if cluster_id:
        params.append(cluster_id)
        clauses.append(f"cluster_id = ${len(params)}")
    if kind:
        params.append(kind)
        clauses.append(f"kind = ${len(params)}")
    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    rows = await db.fetch(f"SELECT * FROM entities {where_sql} ORDER BY kind, name LIMIT 200", *params)
    return {"entities": [serialize_record(r) for r in rows]}


@router.post("/incidents", status_code=201)
async def create_and_diagnose_incident(
    body: CreateIncidentRequest,
    request: Request,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: Actor = Depends(require_role("OPERATOR")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Create a persistent incident episode, run generalized W6/W7 diagnosis, and emit outbox notification event."""
    payload = body.model_dump(mode="json")
    req_hash = sha256_hex(payload)

    now = datetime.now(timezone.utc)
    fp = f"{body.app_id}:{body.operation}:{sha256_hex({'s': body.trigger_symptom})[:12]}"
    ml_bundle = _load_w7_bundle_safe()
    edges = [(e[0], e[1]) for e in body.dependency_edges if len(e) == 2]

    async with db.transaction() as conn:
        if idempotency_key:
            req_hash, cached_body, _cached_status = await check_idempotency(
                conn, scope="POST /api/v1/incidents", idempotency_key=idempotency_key, payload=payload
            )
            if cached_body is not None:
                return cached_body
        app_exists = await conn.fetchval("SELECT 1 FROM monitored_apps WHERE app_id = $1", body.app_id)
        if not app_exists:
            raise APIError(404, "APPLICATION_NOT_FOUND", f"Application '{body.app_id}' is not registered.")

        inc_id = uuid.uuid4()
        diag = diagnose_generalized_incident(
            incident_id=str(inc_id),
            signals_by_entity=body.signals_by_entity or None,
            dependency_edges=edges or None,
            ml_bundle=ml_bundle,
            analysis_cutoff_utc=now,
        )
        v2_state = "CAUSE_UNKNOWN" if diag.abstained else "CAUSE_PROBABLE"
        status = "INVESTIGATING" if diag.abstained else "OPEN"

        inc_id = await conn.fetchval(
            """
            INSERT INTO incidents (
                incident_id, app_id, fingerprint, incident_type, operation,
                trigger_symptom, severity, status, v2_state, first_impact_utc, last_impact_utc
            )
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $10)
            ON CONFLICT (app_id, fingerprint)
            WHERE status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')
            DO UPDATE SET breach_count = incidents.breach_count + 1, last_impact_utc = EXCLUDED.last_impact_utc
            RETURNING incident_id
            """,
            inc_id,
            body.app_id,
            fp,
            body.incident_type,
            body.operation,
            body.trigger_symptom,
            body.severity,
            status,
            v2_state,
            now,
        )

        # Ensure snapshot exists with HONEST telemetry source health (AUD-13: never fabricate AVAILABLE when signals empty/offline)
        snap_id = diag.snapshot_id
        has_signals = bool(body.signals_by_entity)
        honest_health = {
            "metrics": "PARTIAL" if has_signals else "UNAVAILABLE",
            "logs": "UNAVAILABLE",
            "traces": "UNAVAILABLE",
            "ingestion_mode": "CLIENT_SUPPLIED_SIGNALS" if has_signals else "NO_TELEMETRY_SIGNALS",
        }
        mat_status = "DEGRADED_LOCAL_ONLY" if has_signals else "PENDING"
        replay_cls = "INFERENCE_REPLAYABLE" if has_signals else "REFERENCE_ONLY"
        await conn.execute(
            """
            INSERT INTO evidence_snapshots (
                snapshot_id, incident_id, analysis_cutoff_utc, window_start_utc, window_end_utc,
                manifest_sha256, replay_class, materialization_status, source_health_json
            )
            VALUES ($1, $2, $3, $4, $3, $5, $6, $7, $8::jsonb)
            ON CONFLICT (snapshot_id) DO NOTHING
            """,
            snap_id,
            inc_id,
            now,
            now - timedelta(minutes=2),
            sha256_hex(diag.model_dump(mode="json")),
            replay_cls,
            mat_status,
            json.dumps(honest_health),
        )

        # Record tenant-scoped outbox event + notification deliveries (deduped)
        await enqueue_incident_notification(
            conn,
            incident_id=inc_id,
            app_id=body.app_id,
            event_type="INCIDENT_DIAGNOSED",
            payload={
                "incident_id": str(inc_id),
                "app_id": body.app_id,
                "abstained": diag.abstained,
                "top_hypothesis": diag.hypotheses[0].model_dump(mode="json") if diag.hypotheses else None,
            },
            dedupe_key=f"inc-diag:{inc_id}:{snap_id}",
        )

        await conn.execute(
            """
            INSERT INTO incident_timeline (incident_id, event_type, actor_identity, payload_json)
            VALUES ($1, 'INCIDENT_DIAGNOSED_V2', $2, $3::jsonb)
            """,
            inc_id,
            actor.username,
            json.dumps(diag.model_dump(mode="json"), default=str),
        )

        await write_audit_event(
            conn,
            actor_id=actor.user_id,
            actor_role=actor.role,
            action="INCIDENT_CREATED_V2",
            target_type="incident",
            target_id=str(inc_id),
            outcome="SUCCESS",
            request_id=get_request_id(request),
            metadata={"app_id": body.app_id, "v2_state": v2_state},
        )
        resp = {
            "incident_id": str(inc_id),
            "app_id": body.app_id,
            "v2_state": v2_state,
            "diagnosis": diag.model_dump(mode="json"),
        }
        if idempotency_key:
            await save_idempotency(
                conn,
                scope="POST /api/v1/incidents",
                idempotency_key=idempotency_key,
                request_hash=req_hash,
                status_code=201,
                response_body=resp,
            )
        return resp


@router.get("/incidents/{incident_id}/timeline")
async def get_incident_timeline(
    incident_id: str,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    inc_uuid = parse_uuid(incident_id, "incident_id")
    inc = await db.fetchrow("SELECT * FROM incidents WHERE incident_id = $1", inc_uuid)
    if not inc:
        raise APIError(404, "INCIDENT_NOT_FOUND", f"Incident '{incident_id}' not found.")
    timeline = await db.fetch("SELECT * FROM incident_timeline WHERE incident_id = $1 ORDER BY occurred_at_utc ASC", inc_uuid)
    snapshots = await db.fetch("SELECT * FROM evidence_snapshots WHERE incident_id = $1 ORDER BY created_at_utc DESC", inc_uuid)
    transitions = await db.fetch("SELECT * FROM state_transitions WHERE aggregate = 'Incident' AND aggregate_id = $1 ORDER BY occurred_at_utc ASC", str(inc_uuid))
    recs = await db.fetch("SELECT * FROM recommendations WHERE incident_id = $1 ORDER BY created_at_utc DESC", inc_uuid)
    attrs = await db.fetch("SELECT * FROM recovery_attributions WHERE incident_id = $1 ORDER BY created_at_utc DESC", inc_uuid)
    return {
        "incident": serialize_record(inc),
        "timeline": [serialize_record(t) for t in timeline],
        "snapshots": [serialize_record(s) for s in snapshots],
        "state_transitions": [serialize_record(s) for s in transitions],
        "recommendations": [serialize_record(r) for r in recs],
        "recovery_attributions": [serialize_record(a) for a in attrs],
    }


@router.post("/incidents/{incident_id}/transition")
async def transition_incident_v2(
    incident_id: str,
    body: TransitionIncidentRequest,
    request: Request,
    actor: Actor = Depends(require_role("OPERATOR")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    inc_uuid = parse_uuid(incident_id, "incident_id")
    async with db.transaction() as conn:
        inc = await conn.fetchrow("SELECT * FROM incidents WHERE incident_id = $1 FOR UPDATE", inc_uuid)
        if not inc:
            raise APIError(404, "INCIDENT_NOT_FOUND", f"Incident '{incident_id}' not found.")
        if int(inc["state_version"]) != body.expected_state_version:
            raise APIError(409, "VERSION_CONFLICT", f"Expected version {body.expected_state_version}, actual {inc['state_version']}.")

        cur_state = inc["v2_state"]
        try:
            # AUD-15: Use keyword-only validate_transition with explicit operations-api actor boundary
            record = validate_transition(
                aggregate="Incident",
                aggregate_id=str(inc_uuid),
                current_state=cur_state,
                event=body.event,
                actor="operations-api",
                guards_satisfied=True,
            )
        except ValueError as exc:
            raise APIError(409, "INVALID_STATE_TRANSITION", str(exc)) from exc

        next_state = record.next_state
        if next_state == "CLOSED" and not body.closure_reason:
            raise APIError(422, "CLOSURE_REASON_REQUIRED", "closure_reason is mandatory when closing an incident.")

        new_status = "CLOSED" if next_state == "CLOSED" else ("RESOLVED_VERIFIED" if next_state == "RECOVERED" else ("REOPENED" if next_state == "REOPENED" else inc["status"]))
        await conn.execute(
            """
            UPDATE incidents
            SET v2_state = $2::varchar,
                status = $3::varchar,
                closure_reason = COALESCE($4, closure_reason),
                state_version = state_version + 1,
                resolved_at_utc = CASE WHEN $2::text IN ('RECOVERED', 'CLOSED') THEN NOW() ELSE resolved_at_utc END
            WHERE incident_id = $1
            """,
            inc_uuid,
            next_state,
            new_status,
            body.closure_reason,
        )
        await conn.execute(
            """
            INSERT INTO state_transitions (aggregate, aggregate_id, previous_state, next_state, event, actor_identity, guard_name, guard_decision, transaction_owner)
            VALUES ('Incident', $1, $2, $3, $4, $5, $6, TRUE, 'ops_api')
            """,
            str(inc_uuid),
            cur_state,
            next_state,
            body.event,
            actor.username,
            record.guard_name,
        )
        return {"incident_id": str(inc_uuid), "previous_state": cur_state, "v2_state": next_state, "state_version": int(inc["state_version"]) + 1}


@router.get("/recommendations")
async def list_recommendations(
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    recs = await db.fetch("SELECT * FROM recommendations ORDER BY created_at_utc DESC LIMIT 100")
    approvals = await db.fetch("SELECT * FROM approval_bindings ORDER BY issued_at_utc DESC LIMIT 100")
    return {"recommendations": [serialize_record(r) for r in recs], "approvals": [serialize_record(a) for a in approvals]}


async def _resolve_and_validate_recommendation_target(
    conn: Any,
    *,
    app_id: str,
    body: CreateRecommendationRequest,
) -> tuple[str, str]:
    """Verify target belongs to incident's application (service name, namespace & active policy)."""
    raw_target = body.target_entity_name.strip()
    ns_from_name: str | None = None
    target_name = raw_target
    if "/" in raw_target:
        parts = raw_target.split("/", 1)
        if not parts[0] or not parts[1] or "/" in parts[1]:
            raise APIError(422, "INVALID_TARGET_ENTITY", "Invalid target_entity_name format.")
        ns_from_name, target_name = parts[0].strip(), parts[1].strip()

    ns_hints: list[str] = []
    if body.target_namespace and body.target_namespace.strip():
        ns_hints.append(body.target_namespace.strip())
    if ns_from_name:
        ns_hints.append(ns_from_name)
    for key in ("target_namespace", "namespace"):
        val = body.proposed_diff.get(key)
        if val is not None:
            if not isinstance(val, str) or not val.strip():
                raise APIError(422, "INVALID_TARGET_NAMESPACE", f"proposed_diff.{key} must be a non-empty string.")
            ns_hints.append(val.strip())
    if len(set(ns_hints)) > 1:
        raise APIError(422, "TARGET_NAMESPACE_MISMATCH", "Conflicting target namespace values supplied.")
    req_namespace = ns_hints[0] if ns_hints else None

    for key in ("target_entity", "target_workload", "workload_name"):
        diff_target = body.proposed_diff.get(key)
        if diff_target is not None:
            if not isinstance(diff_target, str) or not diff_target.strip():
                raise APIError(422, "TARGET_ENTITY_MISMATCH", f"proposed_diff.{key} must be a non-empty string.")
            dt = diff_target.strip()
            if dt != target_name and (req_namespace is None or dt != f"{req_namespace}/{target_name}"):
                raise APIError(
                    422,
                    "TARGET_ENTITY_MISMATCH",
                    f"proposed_diff.{key} '{dt}' does not match target '{target_name}'.",
                )

    app_ns = await conn.fetchval("SELECT namespace FROM monitored_apps WHERE app_id = $1", app_id)
    scope_rows = await conn.fetch(
        "SELECT namespace FROM application_scopes WHERE application_id = $1 AND status = 'ACTIVE'",
        app_id,
    )
    allowed_namespaces = {str(r["namespace"]) for r in scope_rows if r.get("namespace")}
    if app_ns:
        allowed_namespaces.add(str(app_ns))

    svc_rows = await conn.fetch(
        """
        SELECT service_id, namespace, logical_name, component_type
        FROM services
        WHERE app_id = $1 AND logical_name = $2
        ORDER BY namespace ASC
        """,
        app_id,
        target_name,
    )
    if not svc_rows:
        raise APIError(
            422,
            "TARGET_NOT_OWNED_BY_APPLICATION",
            f"Target '{target_name}' is not an owned service of application '{app_id}'.",
        )

    matched_svc = None
    for row in svc_rows:
        svc_ns = str(row["namespace"])
        if req_namespace is not None and svc_ns != req_namespace:
            continue
        if allowed_namespaces and svc_ns not in allowed_namespaces:
            continue
        matched_svc = row
        break

    if matched_svc is None:
        raise APIError(
            422,
            "TARGET_NAMESPACE_MISMATCH",
            f"Target '{target_name}' does not match authoritative namespace scope for application '{app_id}'.",
        )

    pol_row = await conn.fetchrow(
        "SELECT allowed_targets FROM remediation_policies WHERE app_id = $1 AND is_active = TRUE LIMIT 1",
        app_id,
    )
    if pol_row is not None:
        allowed_targets = [str(t) for t in (pol_row["allowed_targets"] or [])]
        if target_name not in allowed_targets:
            raise APIError(
                422,
                "TARGET_NOT_ALLOWED_BY_POLICY",
                f"Target '{target_name}' is not in active remediation policy allowed_targets for '{app_id}'.",
            )

    return str(matched_svc["logical_name"]), str(matched_svc["namespace"])


@router.post("/recommendations", status_code=201)
async def create_recommendation(
    body: CreateRecommendationRequest,
    request: Request,
    actor: Actor = Depends(require_role("OPERATOR")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Create a typed recommendation against an incident and evaluate W9 PolicyV2."""
    inc_uuid = parse_uuid(body.incident_id, "incident_id")
    now = datetime.now(timezone.utc)

    async with db.transaction() as conn:
        inc = await conn.fetchrow("SELECT * FROM incidents WHERE incident_id = $1", inc_uuid)
        if not inc:
            raise APIError(404, "INCIDENT_NOT_FOUND", f"Incident '{body.incident_id}' not found.")

        target_name, target_ns = await _resolve_and_validate_recommendation_target(
            conn,
            app_id=str(inc["app_id"]),
            body=body,
        )
        diff_sha = sha256_hex([body.action_id, target_ns, target_name, body.proposed_diff])

        # AUD-14: Link to real analysis_runs if present; NEVER fabricate fake analysis_jobs / A6_POLICY_TARGET rows
        analysis_id = await conn.fetchval("SELECT analysis_id FROM analysis_runs WHERE incident_id = $1 ORDER BY created_at_utc DESC LIMIT 1", inc_uuid)
        observed = await approval_evidence_time(conn, inc_uuid, analysis_id)

        pol_global = await conn.fetchrow("SELECT generation, mode, kill_switch FROM policy_generations WHERE scope_type = 'GLOBAL' AND scope_id = 'global' LIMIT 1")
        pol_app = await conn.fetchrow("SELECT generation, mode, kill_switch FROM policy_generations WHERE scope_type = 'APPLICATION' AND scope_id = $1 LIMIT 1", inc["app_id"])
        g_mode = (pol_global["mode"] if pol_global else "OBSERVE_ONLY")
        a_mode = (pol_app["mode"] if pol_app else g_mode)
        pol_decision = evaluate_policy_v2(
            PolicyEvaluationContext(
                action_id=body.action_id,
                application_id=inc["app_id"],
                tenant_id="tenant-default",
                target_entities=(target_name,),
                proposed_diff=body.proposed_diff,
                evidence_observed_utc=observed if observed and observed <= now else datetime.min.replace(tzinfo=timezone.utc),
                now_utc=now,
                global_mode="HUMAN_APPROVAL" if g_mode == "APPROVAL" else g_mode,
                app_mode="HUMAN_APPROVAL" if a_mode == "APPROVAL" else a_mode,
                kill_switch_global=bool(pol_global["kill_switch"]) if pol_global else False,
                kill_switch_app=bool(pol_app["kill_switch"]) if pol_app else False,
                policy_generation=int(pol_global["generation"]) if pol_global else 1,
                expected_policy_generation=int(pol_global["generation"]) if pol_global else 1,
            )
        )

        # AUD-11: Distinguish non-executable BLOCKED actions from executable proposals awaiting policy/approval
        action_entries = {a["action_id"]: a for a in get_action_registry().get("actions", [])}
        act_entry = action_entries.get(body.action_id)
        is_non_executable = (
            act_entry is None
            or str(act_entry.get("disposition", "")) in ("NATIVE_OBSERVE_ONLY", "BLOCKED_GENERICALLY", "RECOMMEND_ESCALATE_ONLY")
            or not bool(act_entry.get("executable_contract_supported", False))
        )
        rec_id = uuid.uuid4()
        rec_status = "BLOCKED" if (is_non_executable or pol_decision.decision.startswith("BLOCKED")) else "POLICY_PENDING"
        await conn.execute(
            """
            INSERT INTO recommendations (recommendation_id, incident_id, analysis_id, action_id, contract_version, proposed_diff_json, risks, status)
            VALUES ($1, $2, $3, $4, 'v2.0', $5::jsonb, $6, $7)
            """,
            rec_id,
            inc_uuid,
            analysis_id,
            body.action_id,
            json.dumps(body.proposed_diff),
            body.risks,
            rec_status,
        )
        await conn.execute(
            """
            INSERT INTO approval_bindings (incident_id, recommendation_id, action_id, contract_hash, normalized_param_hash, target_uid, policy_generation, actor, status, expires_at_utc)
            VALUES ($1, $2, $3, $4, $4, $5, $6, $7, 'PENDING', $8)
            """,
            inc_uuid,
            rec_id,
            body.action_id,
            diff_sha,
            target_name,
            int(pol_global["generation"]) if pol_global else 1,
            actor.username,
            now + timedelta(minutes=15),
        )
        return {
            "recommendation_id": str(rec_id),
            "action_id": body.action_id,
            "target_entity_name": target_name,
            "target_namespace": target_ns,
            "status": rec_status,
            "proposed_diff_sha256": diff_sha,
            "policy_decision": pol_decision.__dict__,
        }


@router.post("/recommendations/{rec_id}/decide")
async def decide_recommendation(
    rec_id: str,
    body: RecommendationDecisionRequest,
    request: Request,
    actor: Actor = Depends(require_role("OPERATOR")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Approve, deny, or revoke a pending recommendation binding without enabling live execution writes."""
    if body.decision == "APPROVE" and actor.role != "ADMIN":
        raise APIError(403, "ADMIN_REQUIRED", "Only an administrator can approve a change.")
    rec_uuid = parse_uuid(rec_id, "recommendation_id")
    async with db.transaction() as conn:
        rec = await conn.fetchrow("SELECT * FROM recommendations WHERE recommendation_id = $1 FOR UPDATE", rec_uuid)
        if not rec:
            raise APIError(404, "RECOMMENDATION_NOT_FOUND", f"Recommendation '{rec_id}' not found.")
        if int(rec["version"]) != body.expected_version:
            raise APIError(
                409,
                "VERSION_CONFLICT",
                f"This proposal changed. Review the new version. (Expected version {body.expected_version}, got {rec['version']}.)",
            )

        binding = await conn.fetchrow("SELECT * FROM approval_bindings WHERE recommendation_id = $1 ORDER BY issued_at_utc DESC LIMIT 1 FOR UPDATE", rec_uuid)
        if not binding:
            raise APIError(404, "APPROVAL_BINDING_NOT_FOUND", "Approval binding missing.")
        if binding["normalized_param_hash"] != body.proposed_diff_sha256:
            raise APIError(409, "DIFF_HASH_MISMATCH", "This proposal changed. Review the new version.")

        # AUD-11: Enforce non-executable guard, expiry, and policy generation freshness on APPROVE
        if body.decision == "APPROVE":
            if binding["status"] != "PENDING" or rec["status"] != "POLICY_PENDING":
                raise APIError(409, "ACTION_NOT_APPROVABLE", "This proposal is no longer pending.")
            observed = await approval_evidence_time(conn, rec["incident_id"], rec["analysis_id"])
            if not observed or not 0 <= (datetime.now(timezone.utc) - observed).total_seconds() <= PolicyEvaluationContext.max_evidence_age_s:
                raise APIError(409, "STALE_EVIDENCE", "Escalate and refresh the incident evidence before approval.")
            diff = rec["proposed_diff_json"]
            target = binding["target_uid"]
            if target not in {"reservation-service", "availability-service"}:
                raise APIError(409, "TARGET_NOT_ALLOWED", "Escalate this target for manual review.")
            proposed = json.loads(diff) if isinstance(diff, str) else diff
            digest = sha256_hex([rec["action_id"], "app-workload", target, proposed])
            if binding["action_id"] != rec["action_id"] or digest != body.proposed_diff_sha256:
                raise APIError(409, "DIFF_HASH_MISMATCH", "Refresh the proposal and review the exact target and change.")
            if await conn.fetchval("SELECT automation_paused FROM system_controls WHERE control_key = 'global'") is not False:
                raise APIError(409, "AUTOMATION_PAUSED", "Approval requires an active safety control.")
            action_entries = {a["action_id"]: a for a in get_action_registry().get("actions", [])}
            act_entry = action_entries.get(rec["action_id"])
            if (
                rec["status"] in ("BLOCKED", "SUPERSEDED", "EXPIRED")
                or act_entry is None
                or str(act_entry.get("disposition", "")) in ("NATIVE_OBSERVE_ONLY", "BLOCKED_GENERICALLY", "RECOMMEND_ESCALATE_ONLY")
                or not bool(act_entry.get("executable_contract_supported", False))
            ):
                raise APIError(
                    409,
                    "ACTION_NOT_APPROVABLE",
                    f"Action '{rec['action_id']}' is non-executable or BLOCKED and cannot be approved to ELIGIBLE.",
                )
            if binding["expires_at_utc"] <= datetime.now(timezone.utc):
                raise APIError(409, "APPROVAL_BINDING_EXPIRED", "Approval binding has expired.")
            live_gen = await conn.fetchval(
                "SELECT generation FROM policy_generations WHERE scope_type = 'GLOBAL' AND scope_id = 'global' LIMIT 1"
            )
            if live_gen is not None and int(binding["policy_generation"]) != int(live_gen):
                raise APIError(
                    409,
                    "POLICY_GENERATION_STALE",
                    f"Approval binding policy_generation={binding['policy_generation']} != live generation={live_gen}.",
                )

        next_appr_status = "APPROVED" if body.decision == "APPROVE" else ("REJECTED" if body.decision == "REJECT" else "REVOKED")
        next_rec_status = "ELIGIBLE" if body.decision == "APPROVE" else "BLOCKED"
        await conn.execute(
            """
            UPDATE approval_bindings
            SET status = $2::varchar, actor = $3, version = version + 1,
                revoked_at_utc = CASE WHEN $2::text = 'REVOKED' THEN NOW() ELSE revoked_at_utc END
            WHERE approval_id = $1
            """,
            binding["approval_id"],
            next_appr_status,
            actor.username,
        )
        await conn.execute(
            "UPDATE recommendations SET status = $2, version = version + 1 WHERE recommendation_id = $1",
            rec_uuid,
            next_rec_status,
        )
        await write_audit_event(
            conn,
            actor_id=actor.user_id,
            actor_role=actor.role,
            action=f"RECOMMENDATION_{body.decision}",
            target_type="recommendation",
            target_id=str(rec_uuid),
            outcome="SUCCESS",
            request_id=get_request_id(request),
            metadata={"reason": body.reason, "approval_status": next_appr_status, "operational_dispatch": "DISABLED"},
        )
        return {
            "recommendation_id": str(rec_uuid),
            "approval_status": next_appr_status,
            "recommendation_status": next_rec_status,
            "operational_dispatch": "DISABLED",
            "version": int(rec["version"]) + 1,
        }


@router.post("/verifications/preview-v2")
async def preview_recovery_v2(
    body: PreviewRecoveryRequest,
    actor: Actor = Depends(require_role("VIEWER")),
) -> dict:
    """Read-only hypothetical recovery evaluator (C01: zero DB writes, non-authoritative)."""
    res = verify_generalized_recovery(RecoveryCheckInputs(**body.model_dump()))
    return {
        "mode": "HYPOTHETICAL_PREVIEW_NON_AUTHORITATIVE",
        "authoritative": False,
        "incident_id": res.incident_id,
        "verdict": res.verdict,
        "attribution": res.attribution,
        "safe_to_close_incident": False,
        "checks": res.checks,
        "reasons": res.reasons,
    }


@router.post("/verifications/evaluate-v2")
async def evaluate_recovery_v2(
    body: _LegacyVerifyCompatRequest,
    request: Request,
    actor: Actor = Depends(require_role("OPERATOR")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Enqueue independent recovery-verifier job using identifiers ONLY (C01, UI-02, AUD-05).

    Client-supplied recovery booleans/windows are strictly ignored and never queued
    or persisted. Authoritative verification runs asynchronously in recovery-verifier.
    """
    inc_uuid = parse_uuid(body.incident_id, "incident_id")
    now_iso = datetime.now(timezone.utc).isoformat()
    async with db.transaction() as conn:
        exists = await conn.fetchval("SELECT 1 FROM incidents WHERE incident_id = $1", inc_uuid)
        if not exists:
            raise APIError(404, "INCIDENT_NOT_FOUND", f"Incident '{body.incident_id}' not found.")
        rec_row = await conn.fetchrow(
            """
            SELECT recommendation_id, analysis_id
            FROM recommendations
            WHERE incident_id = $1 AND status NOT IN ('SUPERSEDED', 'EXPIRED')
            ORDER BY created_at_utc DESC
            LIMIT 1
            """,
            inc_uuid,
        )
        job_id, _ = await enqueue_durable_job(
            conn,
            dedupe_key=f"verify-v2:{inc_uuid}:{body.action_id or 'none'}:{sha256_hex({'ts': now_iso})[:12]}",
            job_type="VERIFY_RECOVERY_V2",
            aggregate_type="Incident",
            aggregate_id=str(inc_uuid),
            payload={
                "incident_id": str(inc_uuid),
                "action_id": body.action_id,
                **({"recommendation_id": str(rec_row["recommendation_id"]), "analysis_id": str(rec_row["analysis_id"])} if rec_row else {}),
                "requested_by": actor.username,
                "requested_at_utc": now_iso,
            },
            priority=80,
            max_attempts=3,
        )
        await write_audit_event(
            conn,
            actor_id=actor.user_id,
            actor_role=actor.role,
            action="RECOVERY_VERIFICATION_QUEUED",
            target_type="incident",
            target_id=str(inc_uuid),
            outcome="SUCCESS",
            request_id=get_request_id(request),
            metadata={"verification_job_id": job_id, "action_id": body.action_id},
        )
    return {
        "incident_id": str(inc_uuid),
        "action_id": body.action_id,
        "verdict": "PENDING",
        "attribution": "PENDING",
        "safe_to_close_incident": False,
        "checks": {},
        "reasons": ["AWAITING_INDEPENDENT_VERIFIER_PROBES"],
        "verification_job_id": job_id,
        "persistence": "QUEUED_FOR_INDEPENDENT_VERIFIER",
    }


@router.get("/notifications/channels")
async def list_notification_channels(
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    ch = await db.fetch("SELECT * FROM notification_channels ORDER BY channel_id")
    dels = await db.fetch("SELECT * FROM notification_deliveries ORDER BY created_at_utc DESC LIMIT 50")
    return {"channels": [serialize_record(r) for r in ch], "deliveries": [serialize_record(d) for d in dels]}


def _validate_webhook_target_url(target_ref: str) -> None:
    """AUD-10: Reject non-HTTP(S) schemes and cloud metadata / link-local SSRF targets."""
    try:
        validate_webhook_target_url(target_ref)
    except ValueError as exc:
        msg = str(exc)
        code = "FORBIDDEN_NOTIFICATION_TARGET" if "SSRF" in msg else "INVALID_NOTIFICATION_TARGET"
        raise APIError(422, code, msg) from exc


@router.post("/notifications/channels", status_code=201)
async def create_notification_channel(
    body: CreateNotificationChannelRequest,
    request: Request,
    actor: Actor = Depends(require_role("ADMIN")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    if body.channel_type in ("WEBHOOK", "SLACK_WEBHOOK"):
        _validate_webhook_target_url(body.target_ref)
    await db.execute(
        """
        INSERT INTO notification_channels (channel_id, tenant_id, channel_type, target_ref, enabled)
        VALUES ($1, $2, $3, $4, $5)
        ON CONFLICT (channel_id) DO UPDATE SET tenant_id = EXCLUDED.tenant_id, channel_type = EXCLUDED.channel_type, target_ref = EXCLUDED.target_ref, enabled = EXCLUDED.enabled
        """,
        body.channel_id,
        body.tenant_id,
        body.channel_type,
        body.target_ref,
        body.enabled,
    )
    return {"channel_id": body.channel_id, "tenant_id": body.tenant_id, "enabled": body.enabled}


@router.post("/notifications/dispatch-pending")
async def dispatch_pending_notifications(
    actor: Actor = Depends(require_role("OPERATOR")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Atomic notification outbox dispatcher using claim-before-I/O & stable delivery keys (C04 / AUD-10)."""
    results = await dispatch_pending_deliveries(db)
    return {"dispatched": len(results), "results": results}


@router.get("/registries/capabilities")
async def get_registries_and_capabilities(
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Expose real Failure Catalogue (44), Action Registry (23), State Machines, and W7 ML Benchmark Results."""
    cat = get_failure_catalogue()
    acts = get_action_registry()
    sm = get_state_machines()
    bench = json.loads(_BENCHMARK_JSON.read_text(encoding="utf-8")) if _BENCHMARK_JSON.exists() else {"status": "NOT_RUN"}
    phase_b_bench = json.loads(_PHASE_B_JSON.read_text(encoding="utf-8")) if _PHASE_B_JSON.exists() else {"status": "NOT_RUN"}
    eval_runs = await db.fetch("SELECT * FROM evaluation_runs ORDER BY created_at_utc DESC LIMIT 20")
    ext_manifest_path = _REPO_ROOT / "artifacts" / "external_imports" / "aiops_offline_training_results_v1" / "IMPORT_MANIFEST.json"
    ext_quarantine = None
    if ext_manifest_path.exists():
        try:
            ext_m = json.loads(ext_manifest_path.read_text(encoding="utf-8"))
            ext_quarantine = {
                "import_version": ext_m.get("import_version"),
                "source_zip_sha256": ext_m.get("source_zip_sha256"),
                "verdict": (ext_m.get("compatibility_and_security") or {}).get("verdict"),
                "reasons": (ext_m.get("compatibility_and_security") or {}).get("reasons", []),
            }
        except Exception:
            ext_quarantine = {"status": "UNREADABLE_MANIFEST"}
    return {
        "failure_catalogue": cat,
        "action_registry": acts,
        "recovery_attributions": sm.get("recovery_attributions", []),
        "w7_ml_benchmark": bench,
        "phase_b_ml_benchmark": phase_b_bench,
        "shadow_candidates": {
            "hist_gradient_boosting": {
                "role": "PRIMARY_SHADOW_CANDIDATE",
                "enabled": is_hgb_shadow_enabled(),
                "feature_schema": "generalized_v2",
                "primary_model_preserved": "L2LogisticRegression",
                "off_switch_env": "AIOPS_HGB_SHADOW_ENABLED",
            },
            "external_archive_quarantine": ext_quarantine,
        },
        "evaluation_runs": [serialize_record(e) for e in eval_runs],
    }


@router.get("/recovery-attributions")
async def list_recovery_attributions(
    limit: int = Query(default=50, ge=1, le=200),
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """List independent recovery verification attributions (including spontaneous/native recoveries under disabled dispatch)."""
    rows = await db.fetch(
        """
        SELECT ra.attribution_id, ra.incident_id, ra.verification_id, ra.attribution_class,
               ra.supporting_records_json, ra.created_at_utc,
               i.app_id, i.operation, i.status AS incident_status, i.v2_state
        FROM recovery_attributions ra
        JOIN incidents i ON i.incident_id = ra.incident_id
        ORDER BY ra.created_at_utc DESC
        LIMIT $1
        """,
        limit,
    )
    return {"attributions": [serialize_record(r) for r in rows]}


@router.get("/safety/status")
async def get_safety_status(
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    gens = await db.fetch("SELECT * FROM policy_generations ORDER BY scope_type, scope_id")
    locks = await db.fetch("SELECT * FROM target_locks WHERE released_at_utc IS NULL ORDER BY expires_at_utc ASC")
    return {
        "operational_dispatch": "DISABLED",
        "policy_generations": [serialize_record(g) for g in gens],
        "active_target_locks": [serialize_record(l) for l in locks],
    }


@router.post("/safety/kill-switch")
async def set_safety_kill_switch(
    body: KillSwitchRequest,
    request: Request,
    actor: Actor = Depends(require_role("ADMIN")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Toggle global or scoped kill switch and atomically increment policy_generation fence."""
    async with db.transaction() as conn:
        row = await conn.fetchrow(
            """
            INSERT INTO policy_generations (scope_type, scope_id, action_type, generation, mode, kill_switch, updated_by)
            VALUES ($1, $2, NULL, 1, 'OBSERVE_ONLY', $3, $4)
            ON CONFLICT (scope_type, scope_id, action_type) DO UPDATE
            SET kill_switch = EXCLUDED.kill_switch,
                generation = policy_generations.generation + 1,
                updated_by = EXCLUDED.updated_by,
                updated_at_utc = NOW()
            RETURNING scope_type, scope_id, generation, kill_switch
            """,
            body.scope_type,
            body.scope_id,
            body.kill_switch,
            actor.username,
        )
        # AUD-09: Only GLOBAL kill-switch toggles update global system_controls (scoped APPLICATION toggles never touch global!)
        if body.scope_type == "GLOBAL":
            await conn.execute(
                "UPDATE system_controls SET automation_paused = $1, paused_by = $2::uuid, pause_reason = $3, updated_at_utc = NOW() WHERE control_key = 'global'",
                body.kill_switch,
                actor.user_id,
                body.reason,
            )
        await write_audit_event(
            conn,
            actor_id=actor.user_id,
            actor_role=actor.role,
            action="KILL_SWITCH_TOGGLED",
            target_type=body.scope_type,
            target_id=body.scope_id,
            outcome="SUCCESS",
            request_id=get_request_id(request),
            metadata={"kill_switch": body.kill_switch, "reason": body.reason, "generation": row["generation"]},
        )
        return dict(row)


class GovernanceUserUpdateRequest(BaseModel):
    role: Literal["VIEWER", "OPERATOR", "ADMIN"] | None = None
    is_active: bool | None = None


@router.get("/governance/users")
async def list_users_admin(
    actor: Actor = Depends(require_role("ADMIN")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    rows = await db.fetch("SELECT user_id, username, role, is_active, created_at_utc FROM users ORDER BY username")
    return {"users": [serialize_record(r) for r in rows]}


@router.patch("/governance/users/{user_id}")
async def update_user_admin(
    user_id: str,
    body: GovernanceUserUpdateRequest,
    request: Request,
    actor: Actor = Depends(require_role("ADMIN")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Update user role/active status with last-active-admin protection and session invalidation (UI-04)."""
    uid = parse_uuid(user_id, "user_id")
    if body.role is None and body.is_active is None:
        raise APIError(422, "EMPTY_UPDATE", "Provide at least role or is_active.")

    async with db.transaction() as conn:
        target = await conn.fetchrow(
            "SELECT user_id, username, role, is_active FROM users WHERE user_id = $1 FOR UPDATE",
            uid,
        )
        if not target:
            raise APIError(404, "USER_NOT_FOUND", f"User '{user_id}' not found.")

        next_role = body.role if body.role is not None else str(target["role"])
        next_active = body.is_active if body.is_active is not None else bool(target["is_active"])

        # Protect the last active ADMIN account from demotion or deactivation
        if str(target["role"]) == "ADMIN" and bool(target["is_active"]) and (next_role != "ADMIN" or not next_active):
            other_admins = int(
                await conn.fetchval(
                    "SELECT COUNT(*) FROM users WHERE role = 'ADMIN' AND is_active = TRUE AND user_id <> $1",
                    uid,
                )
                or 0
            )
            if other_admins < 1:
                raise APIError(
                    409,
                    "LAST_ADMIN_PROTECTED",
                    "Cannot demote or deactivate the last active ADMIN account.",
                )

        changed = (next_role != str(target["role"])) or (next_active != bool(target["is_active"]))
        updated = await conn.fetchrow(
            """
            UPDATE users
            SET role = $2,
                is_active = $3,
                tokens_valid_after_utc = CASE WHEN $4 THEN NOW() ELSE tokens_valid_after_utc END
            WHERE user_id = $1
            RETURNING user_id, username, role, is_active, created_at_utc, tokens_valid_after_utc
            """,
            uid,
            next_role,
            next_active,
            changed,
        )
        await write_audit_event(
            conn,
            actor_id=actor.user_id,
            actor_role=actor.role,
            action="USER_GOVERNANCE_UPDATED",
            target_type="user",
            target_id=str(uid),
            outcome="SUCCESS",
            request_id=get_request_id(request),
            metadata={"username": target["username"], "role": next_role, "is_active": next_active, "tokens_invalidated": changed},
        )
        return {"user": serialize_record(updated)}


@router.get("/governance/release-manifest")
async def get_release_manifest(
    actor: Actor = Depends(require_role("VIEWER")),
) -> dict:
    p = _REPO_ROOT / "release_manifest.json"
    if not p.exists():
        raise APIError(404, "MANIFEST_NOT_FOUND", "release_manifest.json missing.")
    return json.loads(p.read_text(encoding="utf-8"))


@router.post("/incidents/{incident_id}/interventions", status_code=201)
async def record_incident_intervention(
    incident_id: str,
    body: RecordInterventionRequest,
    request: Request,
    actor: Actor = Depends(require_role("OPERATOR")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Record operator manual/native intervention provenance & optionally queue independent verification (Task 4)."""
    inc_uuid = parse_uuid(incident_id, "incident_id")
    async with db.transaction() as conn:
        inc = await conn.fetchrow("SELECT incident_id, app_id, status FROM incidents WHERE incident_id = $1", inc_uuid)
        if not inc:
            raise APIError(404, "INCIDENT_NOT_FOUND", f"Incident '{incident_id}' not found.")
        rec_row = None
        if body.recommendation_id:
            rec_row = await conn.fetchrow(
                "SELECT recommendation_id, analysis_id, action_id FROM recommendations WHERE recommendation_id = $1 AND incident_id = $2",
                parse_uuid(body.recommendation_id, "recommendation_id"),
                inc_uuid,
            )
        else:
            rec_row = await conn.fetchrow(
                "SELECT recommendation_id, analysis_id, action_id FROM recommendations WHERE incident_id = $1 AND status NOT IN ('SUPERSEDED', 'EXPIRED') ORDER BY created_at_utc DESC LIMIT 1",
                inc_uuid,
            )

        tl_payload = {
            "intervention_type": body.intervention_type,
            "summary": body.summary,
            "action_id": body.action_id or (rec_row["action_id"] if rec_row else None),
            "recommendation_id": str(rec_row["recommendation_id"]) if rec_row else None,
            "recorded_by": actor.username,
        }
        await conn.execute(
            "INSERT INTO incident_timeline (incident_id, event_type, actor_identity, payload_json) VALUES ($1, $2, $3, $4::jsonb)",
            inc_uuid,
            body.intervention_type,
            actor.username,
            json.dumps(tl_payload),
        )
        ver_job_id = None
        if body.queue_verification:
            dk = f"verify-manual:{inc_uuid}:{sha256_hex(tl_payload)[:12]}"
            ver_job_id, _ = await enqueue_durable_job(
                conn,
                dedupe_key=dk,
                job_type="VERIFY_RECOVERY_V2",
                aggregate_type="Incident",
                aggregate_id=str(inc_uuid),
                payload={
                    "incident_id": str(inc_uuid),
                    "app_id": str(inc["app_id"]),
                    "recommendation_id": str(rec_row["recommendation_id"]) if rec_row else None,
                    "analysis_id": str(rec_row["analysis_id"]) if rec_row else None,
                    "action_id": body.action_id or (str(rec_row["action_id"]) if rec_row else None),
                    "requested_by": actor.username,
                    "source": "operator_intervention",
                },
                priority=85,
                max_attempts=3,
            )
        await write_audit_event(
            conn,
            actor_id=actor.user_id,
            actor_role=actor.role,
            action="INCIDENT_INTERVENTION_RECORDED",
            target_type="incident",
            target_id=str(inc_uuid),
            outcome="SUCCESS",
            request_id=get_request_id(request),
            metadata={"intervention_type": body.intervention_type, "verification_job_id": ver_job_id},
        )
    return {
        "incident_id": str(inc_uuid),
        "intervention_type": body.intervention_type,
        "verification_job_id": ver_job_id,
        "operational_dispatch": "DISABLED",
    }

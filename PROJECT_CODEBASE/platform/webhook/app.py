"""Independent Remediation Admission Webhook: validates canonical old->new diff & live permit."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import sys
from typing import Any, Callable

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

_PLATFORM_DIR = str(Path(__file__).resolve().parents[1])
if _PLATFORM_DIR not in sys.path:
    sys.path.insert(0, _PLATFORM_DIR)

from shared.contracts_v2 import strip_volatile_k8s_fields
from shared.models import sha256_hex

BROKER_SA = "system:serviceaccount:aiops-platform:aiops-broker-sa"

_strip_volatile_k8s_fields = strip_volatile_k8s_fields


def evaluate_admission_review(
    review: dict[str, Any],
    *,
    permit_lookup: Callable[[str, str], dict[str, Any] | None] | None = None,
    known_unhandled_fields: set[str] = frozenset(),
) -> dict[str, Any]:
    """Fail-closed Kubernetes AdmissionReview evaluator (FND-01, S8-03, S8-05, S8-16)."""
    req = review.get("request") or {}
    uid = str(req.get("uid", ""))
    user_info = req.get("userInfo") or {}
    principal = str(user_info.get("username", ""))
    operation = str(req.get("operation", ""))
    res = req.get("resource") or {}
    subresource = req.get("subresource")
    namespace = req.get("namespace")
    name = req.get("name")
    old_obj = req.get("oldObject")
    new_obj = req.get("object")

    def _deny(code: int, reason: str, message: str) -> dict[str, Any]:
        return {
            "apiVersion": review.get("apiVersion", "admission.k8s.io/v1"),
            "kind": "AdmissionReview",
            "response": {
                "uid": uid,
                "allowed": False,
                "status": {"code": code, "reason": reason, "message": message},
            },
        }

    # Fail closed if non-broker principal tries matched AIOps write path or broker missing permit lookup
    if principal != BROKER_SA:
        return _deny(403, "UnauthorizedPrincipal", f"Principal '{principal}' is not {BROKER_SA}")

    if operation not in ("UPDATE", "PATCH"):
        return _deny(403, "DisallowedOperation", f"Operation '{operation}' prohibited by remediation webhook")

    if not isinstance(old_obj, dict) or not isinstance(new_obj, dict):
        return _deny(400, "MissingObjects", "Both oldObject and object are required for canonical diff validation")

    res_name = str(res.get("resource") or "")
    is_configmap = res_name == "configmaps" and new_obj.get("kind") == "ConfigMap"

    # Reject unknown defaulting or unmodeled top-level fields (S8-16 / FND-01)
    allowed_top_keys = (
        {"apiVersion", "kind", "metadata", "data", "binaryData", "immutable"}
        if is_configmap
        else {"apiVersion", "kind", "metadata", "spec", "status"}
    )
    for k in new_obj.keys():
        if k not in allowed_top_keys or k in known_unhandled_fields:
            return _deny(403, "UnhandledObjectField", f"Unhandled or defaulted field '{k}' rejected fail-closed")

    if not is_configmap:
        # Immutable HPA ownership & securityContext guards (independent of CEL ordering!)
        old_spec = old_obj.get("spec") or {}
        new_spec = new_obj.get("spec") or {}
        if old_spec.get("replicas") != new_spec.get("replicas"):
            return _deny(403, "ReplicaOwnershipViolation", "HPA owns replica counts; webhook forbids replica changes")

        old_pod = (old_spec.get("template") or {}).get("spec") or {}
        new_pod = (new_spec.get("template") or {}).get("spec") or {}
        if old_pod.get("securityContext") != new_pod.get("securityContext"):
            return _deny(403, "SecurityContextViolation", "Pod securityContext cannot be mutated")
        if old_pod.get("serviceAccountName") != new_pod.get("serviceAccountName"):
            return _deny(403, "ServiceAccountEscalation", "serviceAccountName cannot be mutated")
        if old_pod.get("volumes") != new_pod.get("volumes"):
            return _deny(403, "VolumeMutationForbidden", "Pod volumes cannot be added or modified")

        # Require digest pinning when container image changes (FND-07)
        old_ctrs = old_pod.get("containers") or []
        new_ctrs = new_pod.get("containers") or []
        if len(old_ctrs) != len(new_ctrs):
            return _deny(403, "ContainerCountChanged", "Containers cannot be added or removed")
        for oc, nc in zip(old_ctrs, new_ctrs):
            if oc.get("securityContext") != nc.get("securityContext"):
                return _deny(403, "ContainerSecurityContextViolation", "Container securityContext cannot be mutated")
            if oc.get("image") != nc.get("image"):
                img = str(nc.get("image", ""))
                if "@sha256:" not in img:
                    return _deny(403, "UnpinnedImageRejected", f"FND-07 requires immutable @sha256 digest, got '{img}'")

    # Lookup live permit when webhook fails closed if DB/store is unreachable
    if permit_lookup is None:
        return _deny(503, "PermitLookupUnavailable", "Fail-closed: live permit lookup unavailable")

    anns = ((new_obj.get("metadata") or {}).get("annotations") or {})
    permit_id = anns.get("aiops.platform/permit-id")
    if not permit_id:
        return _deny(403, "MissingPermitAnnotation", "Missing aiops.platform/permit-id binding")

    try:
        permit = permit_lookup(str(permit_id), str((old_obj.get("metadata") or {}).get("uid", "")))
    except Exception as exc:
        return _deny(503, "PermitStoreError", f"Fail-closed: permit verification failed ({exc})")

    if not permit:
        return _deny(403, "PermitNotFound", f"No active permit found for permit_id={permit_id}")

    permit_state = permit.get("state")
    state_allowed = (permit_state == "AUTHORIZED_FOR_DISPATCH") or (
        permit_state == "CONSUMED" and bool(permit.get("has_pending_dispatch"))
    )
    if not state_allowed or permit.get("operational_dispatch") != "TEST_ONLY":
        return _deny(403, "PermitNotAuthorized", f"Permit state={permit_state} dispatch={permit.get('operational_dispatch')}")

    if permit.get("kill_switch_active"):
        return _deny(403, "KillSwitchActive", "Global or scoped kill switch is active")

    exp = permit.get("expires_at_utc")
    if isinstance(exp, datetime) and exp <= datetime.now(timezone.utc):
        return _deny(403, "PermitExpired", "Authorization reservation has expired")

    if permit.get("expected_generation_vector") != permit.get("live_generation_vector"):
        return _deny(403, "PolicyGenerationMismatch", "Live policy generation changed after permit issuance")

    canon_old = _strip_volatile_k8s_fields(old_obj)
    canon_new = _strip_volatile_k8s_fields(new_obj)
    diff_hash = sha256_hex({"old": canon_old, "new": canon_new})

    if is_configmap:
        linked = permit.get("linked_action") or {}
        proposed = linked.get("proposed_change_json") or {}
        if isinstance(proposed, str):
            proposed = json.loads(proposed)
        if (
            namespace != "app-workload"
            or name != "reservation-pool-config"
            or subresource is not None
            or linked.get("action_type") != "RESTORE_POOL_PROFILE"
            or linked.get("target_namespace") != namespace
            or linked.get("target_workload") not in ("reservation-service", "availability-service")
        ):
            return _deny(403, "TargetIdentityMismatch", "ConfigMap mutation not bound to an authorized RESTORE_POOL_PROFILE permit")
        if old_obj.get("immutable") != new_obj.get("immutable") or old_obj.get("binaryData") != new_obj.get("binaryData"):
            return _deny(403, "ConfigMapFieldMutationForbidden", "ConfigMap immutable/binaryData fields cannot be altered")
        old_meta = canon_old.get("metadata") or {}
        new_meta = canon_new.get("metadata") or {}
        if (
            old_meta.get("name") != new_meta.get("name")
            or old_meta.get("namespace") != new_meta.get("namespace")
            or old_meta.get("uid") != new_meta.get("uid")
            or old_meta.get("labels") != new_meta.get("labels")
        ):
            return _deny(403, "TargetIdentityMismatch", "ConfigMap metadata identity altered")
        old_anns = dict(old_meta.get("annotations") or {})
        new_anns = dict(new_meta.get("annotations") or {})
        allowed_cm_anns = {"aiops.platform/permit-id", "aiops.platform/pool-profile-id"}
        for ak in set(old_anns.keys()) | set(new_anns.keys()):
            if ak not in allowed_cm_anns and old_anns.get(ak) != new_anns.get(ak):
                return _deny(403, "SemanticDiffMismatch", f"Unexpected ConfigMap annotation mutation on '{ak}'")
        old_data = dict(old_obj.get("data") or {})
        new_data = dict(new_obj.get("data") or {})
        allowed_pool_keys = {"POOL_PROFILE_ID", "DB_POOL_SIZE", "DB_MAX_OVERFLOW", "DB_POOL_TIMEOUT_S"}
        if set(new_data.keys()) - allowed_pool_keys != set(old_data.keys()) - allowed_pool_keys:
            return _deny(403, "SemanticDiffMismatch", "ConfigMap keys outside pool profile allowlist cannot be added or removed")
        for dk in set(old_data.keys()) - allowed_pool_keys:
            if old_data.get(dk) != new_data.get(dk):
                return _deny(403, "SemanticDiffMismatch", f"Non-pool ConfigMap key '{dk}' cannot be mutated")
        expected_profile_id = str(proposed.get("pool_profile_id") or "")
        expected_pool_size = str(proposed.get("pool_size") or "")
        expected_max_overflow = str(proposed.get("max_overflow") or "")
        raw_timeout = proposed.get("pool_timeout_s")
        expected_timeouts = {str(raw_timeout)} if raw_timeout is not None else set()
        if isinstance(raw_timeout, (int, float)):
            expected_timeouts.add(f"{float(raw_timeout):.2f}")
            expected_timeouts.add(f"{float(raw_timeout):.1f}")
        if (
            not expected_profile_id
            or new_data.get("POOL_PROFILE_ID") != expected_profile_id
            or new_data.get("DB_POOL_SIZE") != expected_pool_size
            or new_data.get("DB_MAX_OVERFLOW") != expected_max_overflow
            or new_data.get("DB_POOL_TIMEOUT_S") not in expected_timeouts
        ):
            return _deny(403, "SemanticDiffMismatch", "ConfigMap pool values do not match approved RESTORE_POOL_PROFILE parameters")
    else:
        target = permit.get("target") or {}
        if (
            target.get("namespace") != namespace
            or target.get("name") != name
            or target.get("resource") != res.get("resource")
            or target.get("subresource") != subresource
            or target.get("kubernetes_uid") != (old_obj.get("metadata") or {}).get("uid")
            or target.get("resource_version") != (old_obj.get("metadata") or {}).get("resourceVersion")
        ):
            return _deny(403, "TargetIdentityMismatch", "Matched request target identity or resourceVersion differs from permit")

        if diff_hash != permit.get("semantic_diff_sha256"):
            return _deny(403, "SemanticDiffMismatch", "Effective canonical old->new object diff does not match approved permit")

        linked = permit.get("linked_action") or {}
        if linked.get("action_type") in ("RESTORE_POOL_PROFILE", "COMPENSATING_REVERT"):
            proposed = linked.get("proposed_change_json") or {}
            if isinstance(proposed, str):
                proposed = json.loads(proposed)
            new_ctrs_env = {
                str(e.get("name")): str(e.get("value"))
                for c in (canon_new.get("spec", {}).get("template", {}).get("spec", {}).get("containers") or [])[:1]
                for e in (c.get("env") or [])
                if isinstance(e, dict) and e.get("name") and e.get("value") is not None
            }
            if "DB_POOL_SIZE" in new_ctrs_env:
                try:
                    ps = int(new_ctrs_env["DB_POOL_SIZE"])
                except ValueError:
                    return _deny(403, "PoolBoundsViolation", "DB_POOL_SIZE must be an integer")
                if not (1 <= ps <= 100):
                    return _deny(403, "PoolBoundsViolation", f"DB_POOL_SIZE={ps} outside [1, 100]")
                if proposed.get("pool_size") is not None and ps != int(proposed["pool_size"]):
                    return _deny(403, "SemanticDiffMismatch", "DB_POOL_SIZE does not match approved action")
            if "DB_MAX_OVERFLOW" in new_ctrs_env:
                try:
                    mo = int(new_ctrs_env["DB_MAX_OVERFLOW"])
                except ValueError:
                    return _deny(403, "PoolBoundsViolation", "DB_MAX_OVERFLOW must be an integer")
                if not (0 <= mo <= 50):
                    return _deny(403, "PoolBoundsViolation", f"DB_MAX_OVERFLOW={mo} outside [0, 50]")
                if proposed.get("max_overflow") is not None and mo != int(proposed["max_overflow"]):
                    return _deny(403, "SemanticDiffMismatch", "DB_MAX_OVERFLOW does not match approved action")
            if "DB_POOL_TIMEOUT_S" in new_ctrs_env:
                try:
                    to = float(new_ctrs_env["DB_POOL_TIMEOUT_S"])
                except ValueError:
                    return _deny(403, "PoolBoundsViolation", "DB_POOL_TIMEOUT_S must be numeric")
                if not (0.0 < to <= 120.0):
                    return _deny(403, "PoolBoundsViolation", f"DB_POOL_TIMEOUT_S={to} outside (0, 120]")
                if proposed.get("pool_timeout_s") is not None and abs(to - float(proposed["pool_timeout_s"])) > 1e-6:
                    return _deny(403, "SemanticDiffMismatch", "DB_POOL_TIMEOUT_S does not match approved action")
            if proposed.get("pool_profile_configmap") and "POOL_PROFILE_CONFIGMAP" in new_ctrs_env:
                if new_ctrs_env["POOL_PROFILE_CONFIGMAP"] != str(proposed["pool_profile_configmap"]):
                    return _deny(403, "SemanticDiffMismatch", "POOL_PROFILE_CONFIGMAP does not match approved action")
            if proposed.get("pool_profile_id") and "POOL_PROFILE_ID" in new_ctrs_env:
                if new_ctrs_env["POOL_PROFILE_ID"] != str(proposed["pool_profile_id"]):
                    return _deny(403, "SemanticDiffMismatch", "POOL_PROFILE_ID does not match approved action")

    return {
        "apiVersion": review.get("apiVersion", "admission.k8s.io/v1"),
        "kind": "AdmissionReview",
        "response": {
            "uid": uid,
            "allowed": True,
            "auditAnnotations": {
                "aiops.platform/permit-id": str(permit_id),
                "aiops.platform/admission-uid": uid,
                "aiops.platform/semantic-diff-sha256": diff_hash,
            },
        },
    }


async def _db_permit_lookup(
    pool: Any,
    permit_id: str,
    kubernetes_uid: str,
    *,
    resource: str | None = None,
) -> dict[str, Any] | None:
    """Query live read-only ops_db (ops_readonly) for fenced permit & kill-switch state (AUD-03)."""
    async with pool.acquire() as conn:
        row = await conn.fetchrow(
            """
            SELECT az.permit_id, az.action_id, az.state, az.operational_dispatch, az.broker_principal,
                   az.target_uid, az.target_rv, az.policy_generation_vector_json, az.semantic_diff_sha256,
                   az.expires_at_utc,
                   COALESCE(az.target_namespace, ra.target_namespace, e.namespace) AS target_namespace,
                   COALESCE(az.target_name, ra.target_workload, e.name) AS target_name,
                   COALESCE(
                       az.target_resource,
                       CASE
                           WHEN ra.action_id IS NOT NULL THEN 'deployments'
                           WHEN e.kind = 'Deployment' THEN 'deployments'
                           WHEN e.kind = 'ConfigMap' THEN 'configmaps'
                           ELSE NULL
                       END
                   ) AS target_resource,
                   az.target_subresource,
                   ra.action_type AS linked_action_type,
                   ra.target_namespace AS linked_target_namespace,
                   ra.target_workload AS linked_target_workload,
                   ra.proposed_change_json AS linked_proposed_change_json,
                   EXISTS(
                       SELECT 1 FROM dispatch_attempts da
                       WHERE da.permit_id = az.permit_id
                         AND da.response_classification = 'PENDING'
                   ) AS has_pending_dispatch
            FROM authorization_reservations az
            LEFT JOIN remediation_actions ra ON ra.action_id = az.action_attempt_id
            LEFT JOIN entities e ON e.kubernetes_uid = az.target_uid
            WHERE az.permit_id = $1::uuid
            LIMIT 1
            """,
            permit_id,
        )
        if not row:
            return None
        row_dict = dict(row)
        if resource != "configmaps" and row_dict.get("target_uid") != kubernetes_uid:
            return None
        ks = await conn.fetchval(
            "SELECT EXISTS(SELECT 1 FROM policy_generations WHERE kill_switch = TRUE) OR EXISTS(SELECT 1 FROM system_controls WHERE control_key = 'global' AND automation_paused = TRUE)"
        )
        gens = row_dict["policy_generation_vector_json"]
        if isinstance(gens, str):
            gens = json.loads(gens)
        live_global = await conn.fetchval("SELECT generation FROM policy_generations WHERE scope_type = 'GLOBAL' AND scope_id = 'global' LIMIT 1") or 1
        target_name = row_dict.get("target_name") or row_dict.get("target_workload") or (gens or {}).get("target_name")
        target_ns = row_dict.get("target_namespace") or (gens or {}).get("target_namespace")
        target_res = row_dict.get("target_resource") or (gens or {}).get("target_resource")
        target_subres = row_dict.get("target_subresource") if "target_subresource" in row_dict else (gens or {}).get("target_subresource")
        linked_proposed = row_dict.get("linked_proposed_change_json")
        if isinstance(linked_proposed, str):
            linked_proposed = json.loads(linked_proposed)
        out: dict[str, Any] = {
            "permit_id": str(row_dict["permit_id"]),
            "action_id": row_dict["action_id"],
            "state": row_dict["state"],
            "has_pending_dispatch": bool(row_dict.get("has_pending_dispatch", False)),
            "operational_dispatch": row_dict["operational_dispatch"],
            "broker_principal": row_dict["broker_principal"],
            "kill_switch_active": bool(ks),
            "expires_at_utc": row_dict["expires_at_utc"],
            "expected_generation_vector": [int((gens or {}).get("global_gen", 1))],
            "live_generation_vector": [int(live_global)],
            "target": {
                "namespace": target_ns,
                "name": target_name,
                "resource": target_res,
                "subresource": target_subres,
                "kubernetes_uid": row_dict["target_uid"],
                "resource_version": row_dict["target_rv"],
            },
            "semantic_diff_sha256": row_dict["semantic_diff_sha256"],
        }
        if row_dict.get("linked_action_type"):
            out["linked_action"] = {
                "action_type": row_dict.get("linked_action_type"),
                "target_namespace": row_dict.get("linked_target_namespace"),
                "target_workload": row_dict.get("linked_target_workload"),
                "proposed_change_json": linked_proposed or {},
            }
        return out


_UNSET = object()


def create_webhook_app(
    permit_lookup: Any = _UNSET,
    db_dsn: str | None = None,
) -> FastAPI:
    from contextlib import asynccontextmanager

    state: dict[str, Any] = {"pool": None}
    explicit_no_store = permit_lookup is None and db_dsn is None
    effective_lookup = None if permit_lookup is _UNSET else permit_lookup
    resolved_dsn = None if explicit_no_store else (db_dsn if db_dsn is not None else os.getenv("OPS_DB_URL"))

    async def _ensure_pool():
        if effective_lookup is not None or state["pool"] is not None or not resolved_dsn:
            return state["pool"]
        try:
            import asyncpg
            from shared.db import normalize_asyncpg_dsn

            state["pool"] = await asyncpg.create_pool(dsn=normalize_asyncpg_dsn(resolved_dsn), min_size=1, max_size=4)
        except Exception:
            state["pool"] = None
        return state["pool"]

    @asynccontextmanager
    async def _lifespan(_app: FastAPI):
        await _ensure_pool()
        try:
            yield
        finally:
            if state["pool"] is not None:
                await state["pool"].close()
                state["pool"] = None

    app = FastAPI(title="AIOps Remediation Admission Webhook", version="2.0.0", lifespan=_lifespan)

    @app.get("/health/live")
    async def health_live() -> dict[str, str]:
        return {"status": "alive", "service": "remediation-admission-webhook"}

    @app.get("/health/ready")
    async def health_ready():
        # AUD-03: Return HTTP 503 fail-closed when no live permit store is attached!
        await _ensure_pool()
        if effective_lookup is None and state["pool"] is None:
            return JSONResponse(status_code=503, content={"status": "fail_closed_no_store"})
        return {"status": "ready"}

    @app.post("/validate")
    async def validate(request: Request) -> dict[str, Any]:
        body = await request.json()
        if effective_lookup is not None:
            return evaluate_admission_review(body, permit_lookup=effective_lookup)
        await _ensure_pool()
        if state["pool"] is None:
            return evaluate_admission_review(body, permit_lookup=None)
        req = body.get("request") or {}
        anns = ((req.get("object") or {}).get("metadata") or {}).get("annotations") or {}
        pid = anns.get("aiops.platform/permit-id")
        uid = str(((req.get("oldObject") or {}).get("metadata") or {}).get("uid", ""))
        res_name = str(((req.get("resource") or {}).get("resource") or "")) or None
        fetched: dict[str, Any] | None = None
        if pid:
            try:
                fetched = await _db_permit_lookup(state["pool"], str(pid), uid, resource=res_name)
            except Exception as exc:
                return evaluate_admission_review(body, permit_lookup=lambda _p, _u: (_ for _ in ()).throw(exc))
        return evaluate_admission_review(body, permit_lookup=lambda _p, _u: fetched)

    return app


app = create_webhook_app()

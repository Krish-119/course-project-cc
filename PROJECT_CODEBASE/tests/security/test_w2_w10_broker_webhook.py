"""W2 & W10 Developer Verification: Functional Heartbeat (FND-04), Bundle Durability,
and Independent Admission Webhook + Broker Security Boundary Tests (FND-01, FND-07, S8-03..S8-16).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest

from context.canonical import compute_context_digest
from context.models import ComponentSnapshot, ContextBundle, WorkloadContext, utc_iso
from context.store import BundleStore
from shared.contracts_v2 import compute_semantic_diff_sha256
from shared.heartbeat import FunctionalHeartbeat
from webhook.app import BROKER_SA, _strip_volatile_k8s_fields, create_webhook_app, evaluate_admission_review


def _base_k8s_obj(image: str = "aiops/reservation-service@sha256:" + "a" * 64, replicas: int = 1) -> dict[str, Any]:
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "reservation-service",
            "namespace": "app-workload",
            "uid": "uid-res-0001",
            "resourceVersion": "42",
            "annotations": {"aiops.platform/permit-id": "perm-123"},
        },
        "spec": {
            "replicas": replicas,
            "template": {
                "spec": {
                    "serviceAccountName": "default",
                    "securityContext": {"runAsNonRoot": True, "runAsUser": 10001},
                    "containers": [
                        {
                            "name": "reservation-service",
                            "image": image,
                            "securityContext": {"allowPrivilegeEscalation": False},
                        }
                    ],
                }
            },
        },
    }


def _valid_review(old_obj: dict[str, Any], new_obj: dict[str, Any], user: str = BROKER_SA) -> dict[str, Any]:
    return {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "adm-req-001",
            "operation": "UPDATE",
            "namespace": "app-workload",
            "name": "reservation-service",
            "resource": {"group": "apps", "version": "v1", "resource": "deployments"},
            "subresource": None,
            "userInfo": {"username": user},
            "oldObject": old_obj,
            "object": new_obj,
        },
    }


def _permit_for(old_obj: dict[str, Any], new_obj: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    _, _, diff_h = compute_semantic_diff_sha256(
        _strip_volatile_k8s_fields(old_obj),
        _strip_volatile_k8s_fields(new_obj),
    )
    base = {
        "permit_id": "perm-123",
        "state": "AUTHORIZED_FOR_DISPATCH",
        "operational_dispatch": "TEST_ONLY",
        "kill_switch_active": False,
        "expires_at_utc": datetime.now(timezone.utc) + timedelta(minutes=5),
        "target": {
            "namespace": "app-workload",
            "name": "reservation-service",
            "resource": "deployments",
            "subresource": None,
            "kubernetes_uid": "uid-res-0001",
            "resource_version": "42",
        },
        "expected_generation_vector": {"global_gen": 1, "app_gen": 2, "action_gen": 1},
        "live_generation_vector": {"global_gen": 1, "app_gen": 2, "action_gen": 1},
        "semantic_diff_sha256": diff_h,
    }
    base.update(overrides)
    return base


@pytest.mark.req("FND-04, W2")
def test_functional_heartbeat_detects_stalled_worker_while_alive() -> None:
    hb = FunctionalHeartbeat("intelligence-worker", stall_threshold_seconds=30.0)
    t0 = hb.last_progress_at_utc
    assert hb.readiness_state(t0 + timedelta(seconds=5)) == "READY"
    # Process alive, no progress past stall threshold -> STALLED_DEGRADED
    assert hb.readiness_state(t0 + timedelta(seconds=45)) == "STALLED_DEGRADED"
    hb.mark_progress("ANALYZING", job_id="job-1", db_ok=True)
    assert hb.readiness_state(hb.last_progress_at_utc + timedelta(seconds=1)) == "READY"
    # Dependency unavailable degrades readiness
    hb.set_dependency_state("tempo", "UNAVAILABLE")
    assert hb.readiness_state(hb.last_progress_at_utc + timedelta(seconds=1)) == "DEGRADED"


@pytest.mark.req("W3, 01_PLAN")
def test_bundle_store_exposes_degraded_local_only_when_minio_unavailable(tmp_path: Path) -> None:
    now = datetime.now(timezone.utc)
    payload = {
        "schema_version": "1.0",
        "incident_id": "inc-durability",
        "app_id": "seat-reservation",
        "operation": "POST /reservations",
        "window_start_utc": utc_iso(now - timedelta(minutes=2)),
        "window_end_utc": utc_iso(now),
        "analysis_cutoff_utc": utc_iso(now),
        "observed_at_utc": utc_iso(now),
        "trigger_symptom": "high_latency",
        "workload_context": WorkloadContext(
            offered_rps=10.0,
            load_tier="low",
            replicas_by_service={"reservation-service": 1},
            recent_hpa_events=[],
        ).model_dump(mode="json"),
        "baseline_ref": "healthy-low-v1",
        "components": [ComponentSnapshot(component_uid="reservation-service", component_type="service").model_dump(mode="json")],
    }
    payload["context_digest"] = "sha256:" + ("0" * 64)
    temp_bundle = ContextBundle.model_validate(payload)
    full_dict = temp_bundle.to_dict()
    full_dict["context_digest"] = compute_context_digest(full_dict)
    bundle = ContextBundle.model_validate(full_dict)
    store = BundleStore(
        local_dir=tmp_path,
        s3_endpoint="http://127.0.0.1:59999",
        s3_access_key="minioadmin",
        s3_secret_key="minioadmin",
    )
    uri, state, durability = store.save_with_durability(bundle)
    assert state == "EXPORTED"
    assert durability == "DEGRADED_LOCAL_ONLY"
    assert Path(uri).exists()


@pytest.mark.req("FND-01, FND-07, S8-03, S8-05, S8-16, W10")
def test_admission_webhook_enforces_exact_diff_digest_principal_and_fail_closed() -> None:
    old_obj = _base_k8s_obj(image="aiops/reservation-service@sha256:" + "a" * 64)
    new_obj = _base_k8s_obj(image="aiops/reservation-service@sha256:" + "b" * 64)
    permit = _permit_for(old_obj, new_obj)

    # 1. Exact broker, exact UID/RV, pinned @sha256 digest, matching diff hash -> ALLOWED
    res_ok = evaluate_admission_review(_valid_review(old_obj, new_obj), permit_lookup=lambda pid, uid: permit)
    assert res_ok["response"]["allowed"] is True

    # 2. Same approved change + extra unhandled top-level field -> DENIED (FND-01 / S8-16)
    dirty_new = _base_k8s_obj(image="aiops/reservation-service@sha256:" + "b" * 64)
    dirty_new["unexpectedDefaultedSection"] = {"foo": "bar"}
    res_dirty = evaluate_admission_review(_valid_review(old_obj, dirty_new), permit_lookup=lambda pid, uid: permit)
    assert res_dirty["response"]["allowed"] is False

    # 3. Recovery Executor principal directly attempting K8s write -> DENIED (S8-02)
    res_exec = evaluate_admission_review(
        _valid_review(old_obj, new_obj, user="system:serviceaccount:aiops-platform:aiops-executor-sa"),
        permit_lookup=lambda pid, uid: permit,
    )
    assert res_exec["response"]["allowed"] is False

    # 4. Mutable tag image without immutable @sha256 digest -> DENIED (FND-07)
    tag_new = _base_k8s_obj(image="aiops/reservation-service:0.1.0")
    res_tag = evaluate_admission_review(
        _valid_review(old_obj, tag_new),
        permit_lookup=lambda pid, uid: _permit_for(old_obj, tag_new),
    )
    assert res_tag["response"]["allowed"] is False

    # 5. Stale resourceVersion / kill switch / generation mismatch / operational disabled -> DENIED
    for bad_override in (
        {"operational_dispatch": "DISABLED"},
        {"kill_switch_active": True},
        {"live_generation_vector": {"global_gen": 2, "app_gen": 2, "action_gen": 1}},
        {"expires_at_utc": datetime.now(timezone.utc) - timedelta(seconds=1)},
        {"target": {**permit["target"], "resource_version": "999"}},
    ):
        bad_perm = _permit_for(old_obj, new_obj, **bad_override)
        r = evaluate_admission_review(_valid_review(old_obj, new_obj), permit_lookup=lambda pid, uid, bp=bad_perm: bp)
        assert r["response"]["allowed"] is False

    # 6. Webhook HTTP endpoint fails closed (allowed=False) when permit store unavailable (S8-05)
    client = TestClient(create_webhook_app(permit_lookup=None))
    assert client.get("/health/live").status_code == 200
    assert client.get("/health/ready").json()["status"] == "fail_closed_no_store"
    http_resp = client.post("/validate", json=_valid_review(old_obj, new_obj)).json()
    assert http_resp["response"]["allowed"] is False

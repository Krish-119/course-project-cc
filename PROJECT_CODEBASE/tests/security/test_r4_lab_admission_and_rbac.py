"""Security & policy-boundary black-box tests for R4 CEL Admission, Webhook Target Lookup, FND-06, and Lab-Only Dispatch.

Cites: R4, FND-01, FND-06, FND-07, S8-02, S8-03, S8-05, S8-16, FR-12, BR-15, BR-18.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
import uuid

import pytest
import yaml

from policy.policy_v2 import PolicyEvaluationContext, evaluate_policy_v2
from shared.contracts_v2 import compute_semantic_diff_sha256
from shared.models import sha256_hex
from webhook.app import BROKER_SA, _db_permit_lookup, _strip_volatile_k8s_fields, evaluate_admission_review
from worker.investigation.agent import ALLOWED_TOOL_NAMES, BoundedInvestigationAgent

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_yaml_docs(path: Path) -> list[dict[str, Any]]:
    return [doc for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")) if isinstance(doc, dict)]


def _k8s_deployment(image: str, *, permit_id: str = "perm-r4", pool_profile: str = "prof-fault-1-0") -> dict[str, Any]:
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": {
            "name": "reservation-service",
            "namespace": "app-workload",
            "uid": "uid-res-0001",
            "resourceVersion": "42",
            "annotations": {
                "aiops.platform/permit-id": permit_id,
                "aiops.platform/pool-profile-id": pool_profile,
            },
        },
        "spec": {
            "replicas": 1,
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


def _admission_review(old_obj: dict[str, Any], new_obj: dict[str, Any], *, user: str = BROKER_SA) -> dict[str, Any]:
    return {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": "adm-r4-001",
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


@pytest.mark.req("R4, FND-07, FR-12")
def test_r4_cel_validating_admission_policy_allows_unchanged_image_and_requires_sha256_on_change() -> None:
    """CEL policy must permit unchanged images during pool-profile rollouts while requiring @sha256: on image changes."""
    cel_path = REPO_ROOT / "deploy" / "k8s" / "base" / "policies" / "executor-validating-admission-policy.yaml"
    docs = _load_yaml_docs(cel_path)
    vap = next(d for d in docs if d.get("kind") == "ValidatingAdmissionPolicy")
    spec = vap["spec"]
    assert spec["failurePolicy"] == "Fail"
    rules = spec["matchConstraints"]["resourceRules"]
    assert any("deployments" in r["resources"] and "UPDATE" in r["operations"] for r in rules)

    cond_expr = " ".join(c["expression"] for c in spec["matchConditions"])
    assert "aiops-broker-sa" in cond_expr
    assert "aiops-executor-sa" in cond_expr

    validations = [v["expression"] for v in spec["validations"]]
    image_expr = next(expr for expr in validations if "@sha256:" in expr)
    # Must explicitly allow unchanged image relative to oldObject while requiring trusted prefix + @sha256: on changes
    assert "oldObject.spec.template.spec.containers" in image_expr
    assert "c.image ==" in image_expr or "oc.image == c.image" in image_expr
    assert "@sha256:" in image_expr


@pytest.mark.req("R4, FND-01, FND-07, S8-03")
def test_r4_webhook_allows_unchanged_tag_image_and_denies_changed_unpinned_tag() -> None:
    """Webhook allows unchanged container image on ConfigMap/rollout update, but denies changed image without @sha256:."""
    old_obj = _k8s_deployment("aiops/reservation-service:course-46abd06f0934b1ac", pool_profile="prof-fault-1-0")
    same_img_new = _k8s_deployment("aiops/reservation-service:course-46abd06f0934b1ac", pool_profile="reservation-pool-good-v1")
    _, _, diff_same = compute_semantic_diff_sha256(
        _strip_volatile_k8s_fields(old_obj),
        _strip_volatile_k8s_fields(same_img_new),
    )
    permit_same = {
        "permit_id": "perm-r4",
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
        "expected_generation_vector": [1],
        "live_generation_vector": [1],
        "semantic_diff_sha256": diff_same,
    }
    res_same = evaluate_admission_review(_admission_review(old_obj, same_img_new), permit_lookup=lambda _p, _u: permit_same)
    assert res_same["response"]["allowed"] is True

    # Changed image without @sha256: must be denied even with valid permit
    changed_tag_new = _k8s_deployment("aiops/reservation-service:latest", pool_profile="reservation-pool-good-v1")
    res_tag = evaluate_admission_review(_admission_review(old_obj, changed_tag_new), permit_lookup=lambda _p, _u: permit_same)
    assert res_tag["response"]["allowed"] is False
    assert res_tag["response"]["status"]["reason"] == "UnpinnedImageRejected"

    # Changed image WITH @sha256: and matching canonical diff hash is allowed
    pinned_new = _k8s_deployment("aiops/reservation-service@sha256:" + ("b" * 64), pool_profile="reservation-pool-good-v1")
    _, _, diff_pinned = compute_semantic_diff_sha256(
        _strip_volatile_k8s_fields(old_obj),
        _strip_volatile_k8s_fields(pinned_new),
    )
    permit_pinned = {**permit_same, "semantic_diff_sha256": diff_pinned}
    res_pinned = evaluate_admission_review(_admission_review(old_obj, pinned_new), permit_lookup=lambda _p, _u: permit_pinned)
    assert res_pinned["response"]["allowed"] is True


@pytest.mark.req("R4, FND-01, S8-03")
@pytest.mark.asyncio
async def test_r4_webhook_db_permit_lookup_populates_full_target_identity_and_denies_mismatch() -> None:
    """_db_permit_lookup must populate namespace, name, resource, subresource, kubernetes_uid, resource_version."""
    old_obj = _k8s_deployment("aiops/reservation-service:course-46abd06f0934b1ac", pool_profile="prof-fault-1-0")
    new_obj = _k8s_deployment("aiops/reservation-service:course-46abd06f0934b1ac", pool_profile="reservation-pool-good-v1")
    diff_hash = sha256_hex({"old": _strip_volatile_k8s_fields(old_obj), "new": _strip_volatile_k8s_fields(new_obj)})
    permit_uuid = str(uuid.uuid4())
    new_obj["metadata"]["annotations"]["aiops.platform/permit-id"] = permit_uuid

    # Recompute with updated permit-id annotation inside new_obj
    diff_hash = sha256_hex({"old": _strip_volatile_k8s_fields(old_obj), "new": _strip_volatile_k8s_fields(new_obj)})

    class _FakePoolConn:
        async def fetchrow(self, query: str, *args: Any) -> dict[str, Any]:
            return {
                "permit_id": permit_uuid,
                "action_id": str(uuid.uuid4()),
                "state": "AUTHORIZED_FOR_DISPATCH",
                "operational_dispatch": "TEST_ONLY",
                "broker_principal": BROKER_SA,
                "target_namespace": "app-workload",
                "target_name": "reservation-service",
                "target_workload": "reservation-service",
                "target_resource": "deployments",
                "target_subresource": None,
                "target_uid": "uid-res-0001",
                "target_rv": "42",
                "policy_generation_vector_json": {"global_gen": 1},
                "semantic_diff_sha256": diff_hash,
                "expires_at_utc": datetime.now(timezone.utc) + timedelta(minutes=10),
            }

        async def fetchval(self, query: str, *args: Any) -> Any:
            if "kill_switch" in query or "automation_paused" in query:
                return False
            return 1

    class _AcquireCtx:
        async def __aenter__(self) -> _FakePoolConn:
            return _FakePoolConn()

        async def __aexit__(self, *args: Any) -> bool:
            return False

    class _FakePool:
        def acquire(self) -> _AcquireCtx:
            return _AcquireCtx()

    permit = await _db_permit_lookup(_FakePool(), permit_uuid, "uid-res-0001")
    assert permit is not None
    target = permit["target"]
    assert target["namespace"] == "app-workload"
    assert target["name"] == "reservation-service"
    assert target["resource"] == "deployments"
    assert target["subresource"] is None
    assert target["kubernetes_uid"] == "uid-res-0001"
    assert target["resource_version"] == "42"

    # Matching request passes evaluate_admission_review
    ok_res = evaluate_admission_review(_admission_review(old_obj, new_obj), permit_lookup=lambda _p, _u: permit)
    assert ok_res["response"]["allowed"] is True

    # Mismatched namespace / name / resource / subresource is denied with TargetIdentityMismatch
    bad_review = _admission_review(old_obj, new_obj)
    bad_review["request"]["name"] = "order-processor"
    bad_res = evaluate_admission_review(bad_review, permit_lookup=lambda _p, _u: permit)
    assert bad_res["response"]["allowed"] is False
    assert bad_res["response"]["status"]["reason"] == "TargetIdentityMismatch"


@pytest.mark.req("R4, FND-06, S8-02, BR-15, BR-18")
def test_r4_fnd06_zero_write_llm_and_executor_boundaries_and_lab_dispatch_off_by_default() -> None:
    """FND-06: Executor & LLM hold zero K8s write RBAC/tools; broker RBAC is strictly scoped; lab dispatch defaults to DISABLED."""
    sa_docs = _load_yaml_docs(REPO_ROOT / "deploy" / "k8s" / "base" / "policies" / "serviceaccount.yaml")
    by_name = {d["metadata"]["name"]: d for d in sa_docs if d.get("kind") == "ServiceAccount"}
    assert by_name["aiops-executor-sa"].get("automountServiceAccountToken") is False
    assert by_name["aiops-webhook-sa"].get("automountServiceAccountToken") is False
    assert by_name["aiops-broker-sa"].get("automountServiceAccountToken") is True

    rbac_docs = _load_yaml_docs(REPO_ROOT / "deploy" / "k8s" / "base" / "policies" / "executor-rbac.yaml")
    broker_role = next(d for d in rbac_docs if d.get("kind") == "Role" and d["metadata"]["name"] == "aiops-broker-role")
    assert broker_role["metadata"]["namespace"] == "app-workload"
    for rule in broker_role["rules"]:
        assert set(rule["verbs"]) <= {"get", "patch"}
        if "deployments" in rule["resources"]:
            assert set(rule["resourceNames"]) <= {"reservation-service", "availability-service"}
        elif "configmaps" in rule["resources"]:
            assert set(rule["resourceNames"]) <= {"reservation-pool-config"}
        else:
            pytest.fail(f"Unexpected resource granted to aiops-broker-role: {rule}")

    # Confirm aiops-executor-sa and aiops-worker-sa hold zero write RBAC across all k8s manifests
    for yaml_path in (REPO_ROOT / "deploy" / "k8s").rglob("*.yaml"):
        for doc in _load_yaml_docs(yaml_path):
            kind = doc.get("kind")
            if kind in ("RoleBinding", "ClusterRoleBinding"):
                subjects = [s.get("name") for s in (doc.get("subjects") or [])]
                assert "aiops-executor-sa" not in subjects, f"Executor SA must not have binding in {yaml_path}"
            if kind == "Role" and doc["metadata"]["name"] == "aiops-worker-discovery-role":
                for rule in doc["rules"]:
                    assert set(rule["verbs"]) <= {"get", "list", "watch"}

    # Base platform-services defaults keep dispatch DISABLED & OBSERVE_ONLY
    platform_docs = _load_yaml_docs(REPO_ROOT / "deploy" / "k8s" / "base" / "platform" / "platform-services.yaml")
    env_by_deploy: dict[str, dict[str, str]] = {}
    for doc in platform_docs:
        if doc.get("kind") == "Deployment":
            c = doc["spec"]["template"]["spec"]["containers"][0]
            env_by_deploy[doc["metadata"]["name"]] = {
                e["name"]: str(e.get("value", "")) for e in (c.get("env") or []) if "value" in e
            }
    assert env_by_deploy["intelligence-worker"]["AUTOMATION_MODE"] == "OBSERVE_ONLY"
    assert env_by_deploy["recovery-executor"]["AIOPS_EXECUTION_MODE"] == "OBSERVE_ONLY"
    assert env_by_deploy["mutation-broker"]["AIOPS_BROKER_DISPATCH_MODE"] == "DISABLED"

    # LLM agent has zero write/shell/K8s tools
    agent = BoundedInvestigationAgent(allow_tools=False, max_steps=1, max_tool_calls=0)
    assert agent.allow_tools is False
    assert agent.max_tool_calls == 0
    for forbidden in ("kubectl", "exec", "shell", "patch_deployment", "write_db"):
        assert forbidden not in ALLOWED_TOOL_NAMES

    # Policy v2 blocks operational dispatch outside isolated test env
    now = datetime(2026, 12, 20, 5, 30, tzinfo=timezone.utc)
    diff = {"pool_profile_configmap": "reservation-pool-good"}
    res = evaluate_policy_v2(
        PolicyEvaluationContext(
            action_id="A6-ACT-001",
            application_id="seat-reservation",
            tenant_id="default",
            target_entities=("reservation-service",),
            proposed_diff=diff,
            evidence_observed_utc=now - timedelta(seconds=10),
            now_utc=now,
            global_mode="HUMAN_APPROVAL",
            app_mode="HUMAN_APPROVAL",
            approval_present=True,
            approval_diff_sha256=sha256_hex(diff),
            operational_dispatch=True,
            is_isolated_test_env=False,
        )
    )
    assert res.allowed_to_dispatch is False
    assert res.decision == "BLOCKED_OPERATIONAL_DISABLED"


@pytest.mark.req("R4, FND-01, FND-06, S8-03, BR-18")
def test_r4_negative_admission_controls_and_pool_bounds() -> None:
    """Negative admission checks: missing permit, wrong SA principal, CEL violations, drifted RV, expired permit, kill switch, and pool bounds."""
    from executor.adapters import build_strategic_merge_patch
    from shared.contracts_v2 import apply_deployment_patch_to_object

    old_obj = _k8s_deployment("aiops/reservation-service:course-46abd06f0934b1ac", pool_profile="prof-default-15-5")
    old_obj["spec"]["template"]["spec"]["containers"][0]["env"] = [
        {"name": "POOL_PROFILE_CONFIGMAP", "value": "reservation-pool-config"},
        {"name": "POOL_PROFILE_ID", "value": "prof-default-15-5"},
        {"name": "DB_POOL_SIZE", "value": "15"},
        {"name": "DB_MAX_OVERFLOW", "value": "5"},
        {"name": "DB_POOL_TIMEOUT_S", "value": "2.0"},
    ]
    proposed = {
        "pool_profile_configmap": "reservation-pool-good",
        "pool_profile_id": "reservation-pool-good-v1",
        "pool_size": 10,
        "max_overflow": 5,
        "pool_timeout_s": 5.0,
    }
    patch_body = build_strategic_merge_patch(
        action_type="RESTORE_POOL_PROFILE",
        container_name="reservation-service",
        expected_resource_version="42",
        proposed_change_json=proposed,
        permit_id="perm-r4-neg",
    )
    new_obj = apply_deployment_patch_to_object(old_obj, patch_body)
    _, _, diff_hash = compute_semantic_diff_sha256(
        _strip_volatile_k8s_fields(old_obj),
        _strip_volatile_k8s_fields(new_obj),
    )
    valid_permit = {
        "permit_id": "perm-r4-neg",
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
        "expected_generation_vector": [1],
        "live_generation_vector": [1],
        "semantic_diff_sha256": diff_hash,
        "linked_action": {
            "action_type": "RESTORE_POOL_PROFILE",
            "target_namespace": "app-workload",
            "target_workload": "reservation-service",
            "proposed_change_json": proposed,
        },
    }

    # Baseline valid request passes
    ok_res = evaluate_admission_review(_admission_review(old_obj, new_obj), permit_lookup=lambda _p, _u: valid_permit)
    assert ok_res["response"]["allowed"] is True

    # 1. Missing aiops.platform/permit-id annotation -> denied
    no_perm_new = _strip_volatile_k8s_fields(new_obj)
    no_perm_new["metadata"]["annotations"].pop("aiops.platform/permit-id", None)
    r_missing = evaluate_admission_review(_admission_review(old_obj, no_perm_new), permit_lookup=lambda _p, _u: valid_permit)
    assert r_missing["response"]["allowed"] is False
    assert r_missing["response"]["status"]["reason"] == "MissingPermitAnnotation"

    # 2. Wrong principal (aiops-executor-sa) -> denied
    r_exec = evaluate_admission_review(
        _admission_review(old_obj, new_obj, user="system:serviceaccount:aiops-platform:aiops-executor-sa"),
        permit_lookup=lambda _p, _u: valid_permit,
    )
    assert r_exec["response"]["allowed"] is False
    assert r_exec["response"]["status"]["reason"] == "UnauthorizedPrincipal"

    # 3. CEL/webhook replica & securityContext violations -> denied
    rep_new = _strip_volatile_k8s_fields(new_obj)
    rep_new["spec"]["replicas"] = 3
    r_rep = evaluate_admission_review(_admission_review(old_obj, rep_new), permit_lookup=lambda _p, _u: valid_permit)
    assert r_rep["response"]["allowed"] is False
    assert r_rep["response"]["status"]["reason"] == "ReplicaOwnershipViolation"

    # 4. Drifted resourceVersion -> denied
    drifted_old = _strip_volatile_k8s_fields(old_obj)
    drifted_old["metadata"]["resourceVersion"] = "99"
    r_rv = evaluate_admission_review(_admission_review(drifted_old, new_obj), permit_lookup=lambda _p, _u: valid_permit)
    assert r_rv["response"]["allowed"] is False
    assert r_rv["response"]["status"]["reason"] == "TargetIdentityMismatch"

    # 5. Expired permit -> denied
    exp_permit = {**valid_permit, "expires_at_utc": datetime.now(timezone.utc) - timedelta(seconds=1)}
    r_exp = evaluate_admission_review(_admission_review(old_obj, new_obj), permit_lookup=lambda _p, _u: exp_permit)
    assert r_exp["response"]["allowed"] is False
    assert r_exp["response"]["status"]["reason"] == "PermitExpired"

    # 6. Active kill switch -> denied
    ks_permit = {**valid_permit, "kill_switch_active": True}
    r_ks = evaluate_admission_review(_admission_review(old_obj, new_obj), permit_lookup=lambda _p, _u: ks_permit)
    assert r_ks["response"]["allowed"] is False
    assert r_ks["response"]["status"]["reason"] == "KillSwitchActive"

    # 7. Out-of-bounds DB_POOL_SIZE even if diff hash matches -> denied
    oob_patch = build_strategic_merge_patch(
        action_type="RESTORE_POOL_PROFILE",
        container_name="reservation-service",
        expected_resource_version="42",
        proposed_change_json={**proposed, "pool_size": 999},
        permit_id="perm-r4-neg",
    )
    oob_new = apply_deployment_patch_to_object(old_obj, oob_patch)
    _, _, oob_diff = compute_semantic_diff_sha256(_strip_volatile_k8s_fields(old_obj), _strip_volatile_k8s_fields(oob_new))
    oob_permit = {**valid_permit, "semantic_diff_sha256": oob_diff}
    r_oob = evaluate_admission_review(_admission_review(old_obj, oob_new), permit_lookup=lambda _p, _u: oob_permit)
    assert r_oob["response"]["allowed"] is False
    assert r_oob["response"]["status"]["reason"] == "PoolBoundsViolation"

    # 8. Replay of CONSUMED permit without an active PENDING dispatch -> denied
    consumed_permit = {**valid_permit, "state": "CONSUMED", "has_pending_dispatch": False}
    r_replay = evaluate_admission_review(_admission_review(old_obj, new_obj), permit_lookup=lambda _p, _u: consumed_permit)
    assert r_replay["response"]["allowed"] is False
    assert r_replay["response"]["status"]["reason"] == "PermitNotAuthorized"

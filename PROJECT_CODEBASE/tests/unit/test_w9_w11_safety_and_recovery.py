from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from executor.orchestrator_v2 import run_fenced_dispatch_with_webhook
from policy.policy_v2 import PolicyEvaluationContext, evaluate_policy_v2
from shared.models import sha256_hex
from shared.registry import get_action_registry
from verifier.verifier_v2 import RecoveryCheckInputs, verify_generalized_recovery
from webhook.app import BROKER_SA, _strip_volatile_k8s_fields


@pytest.mark.req("W9, BR-13, BR-15, BR-16, SR-02")
def test_w9_23_actions_precedence_fences_and_approval_not_sufficient() -> None:
    now = datetime(2026, 12, 13, 18, 0, 0, tzinfo=timezone.utc)
    diff = {"pool_profile": "high-concurrency-v2"}
    diff_sha = sha256_hex(diff)

    actions = get_action_registry()["actions"]
    assert len(actions) == 23

    # Non-executable / unsupported / native / escalate-only actions MUST fail closed even in AUTO_POLICY with approval
    for entry in actions:
        aid = entry["action_id"]
        dispo = entry["disposition"]
        if dispo in ("NATIVE_OBSERVE_ONLY", "BLOCKED_GENERICALLY", "RECOMMEND_ESCALATE_ONLY"):
            res = evaluate_policy_v2(
                PolicyEvaluationContext(
                    action_id=aid,
                    application_id="seat-reservation",
                    tenant_id="default",
                    target_entities=("reservation-service",),
                    proposed_diff=diff,
                    evidence_observed_utc=now - timedelta(seconds=10),
                    now_utc=now,
                    global_mode="AUTO_POLICY",
                    app_mode="AUTO_POLICY",
                    approval_present=True,
                    approval_diff_sha256=diff_sha,
                    is_isolated_test_env=True,
                )
            )
            assert res.allowed_to_dispatch is False
            expected = "RECOMMENDED" if dispo == "RECOMMEND_ESCALATE_ONLY" else "BLOCKED_UNSUPPORTED"
            assert res.decision == expected

    base_kwargs = dict(
        action_id="A6-ACT-001",
        application_id="seat-reservation",
        tenant_id="default",
        target_entities=("svc-b", "svc-a"),
        proposed_diff=diff,
        evidence_observed_utc=now - timedelta(seconds=15),
        now_utc=now,
        global_mode="HUMAN_APPROVAL",
        app_mode="AUTO_POLICY",
        policy_generation=2,
        expected_policy_generation=2,
        policy_expires_utc=now + timedelta(minutes=10),
        approval_present=True,
        approval_diff_sha256=diff_sha,
        is_isolated_test_env=True,
    )

    # Canonical lock ordering & authorized isolated dispatch
    ok = evaluate_policy_v2(PolicyEvaluationContext(**base_kwargs))
    assert ok.allowed_to_dispatch is True
    assert ok.decision == "AUTHORIZED_FOR_DISPATCH"
    assert ok.canonical_lock_order == ["svc-a", "svc-b"]

    # Operational dispatch disabled by default outside isolated test env
    op_blocked = evaluate_policy_v2(PolicyEvaluationContext(**{**base_kwargs, "operational_dispatch": True, "is_isolated_test_env": False}))
    assert op_blocked.allowed_to_dispatch is False
    assert op_blocked.decision == "BLOCKED_OPERATIONAL_DISABLED"

    # Approval NEVER bypasses kill switches, global OBSERVE_ONLY, stale generation, expiry, stale evidence, or locks
    for overrides, expected_dec in (
        ({"kill_switch_global": True}, "BLOCKED_KILL_SWITCH"),
        ({"kill_switch_app": True}, "BLOCKED_KILL_SWITCH"),
        ({"global_mode": "OBSERVE_ONLY"}, "OBSERVE_ONLY"),
        ({"expected_policy_generation": 99}, "BLOCKED_STALE_GENERATION"),
        ({"policy_expires_utc": now - timedelta(seconds=1)}, "BLOCKED_EXPIRED_POLICY"),
        ({"evidence_observed_utc": now - timedelta(seconds=300)}, "BLOCKED_STALE_EVIDENCE"),
        ({"active_target_locks": frozenset({"svc-a"})}, "BLOCKED_CONCURRENCY_LOCK"),
        ({"cooldown_active": True}, "BLOCKED_COOLDOWN"),
        ({"approval_diff_sha256": "tampered" + diff_sha[8:]}, "AWAITING_APPROVAL"),
    ):
        denied = evaluate_policy_v2(PolicyEvaluationContext(**{**base_kwargs, **overrides}))
        assert denied.allowed_to_dispatch is False, f"Gate {overrides} failed to block!"
        assert denied.decision == expected_dec


def _sample_deployment_obj(image: str, replicas: int = 2, permit_id: str | None = None) -> dict:
    meta: dict = {"name": "reservation-service", "namespace": "app-workload", "uid": "dep-uid-1", "resourceVersion": "42"}
    if permit_id:
        meta["annotations"] = {"aiops.platform/permit-id": permit_id}
    return {
        "apiVersion": "apps/v1",
        "kind": "Deployment",
        "metadata": meta,
        "spec": {
            "replicas": replicas,
            "template": {
                "spec": {
                    "serviceAccountName": "reservation-sa",
                    "securityContext": {"runAsNonRoot": True},
                    "volumes": [],
                    "containers": [{"name": "app", "image": image}],
                }
            },
        },
    }


@pytest.mark.req("W10, FND-01, SR-03")
def test_w10_broker_webhook_isolation_and_ambiguous_timeout_reconciliation() -> None:
    old_obj = _sample_deployment_obj("localhost:5000/aiops/reservation@sha256:" + "a" * 64)
    new_obj = _sample_deployment_obj("localhost:5000/aiops/reservation@sha256:" + "b" * 64, permit_id="perm-1")
    canon_diff_sha = sha256_hex({"old": _strip_volatile_k8s_fields(old_obj), "new": _strip_volatile_k8s_fields(new_obj)})
    permit = {
        "permit_id": "perm-1",
        "action_id": "A6-APP-001",
        "state": "AUTHORIZED_FOR_DISPATCH",
        "operational_dispatch": "TEST_ONLY",
        "kill_switch_active": False,
        "expires_at_utc": datetime.now(timezone.utc) + timedelta(minutes=10),
        "broker_principal": BROKER_SA,
        "expected_generation_vector": [1, 1, 1],
        "live_generation_vector": [1, 1, 1],
        "target": {
            "namespace": "app-workload",
            "name": "reservation-service",
            "resource": "deployments",
            "subresource": None,
            "kubernetes_uid": "dep-uid-1",
            "resource_version": "42",
        },
        "semantic_diff_sha256": canon_diff_sha,
    }

    # Executor / non-broker SA denied fail-closed by AdmissionWebhook even with valid permit
    denied_exec = run_fenced_dispatch_with_webhook(
        permit_id="perm-1",
        principal="system:serviceaccount:aiops-platform:aiops-executor-sa",
        namespace="app-workload",
        target_name="reservation-service",
        old_object=old_obj,
        new_object=new_obj,
        permit_record=permit,
        transport_fn=lambda _o: {},
    )
    assert denied_exec.webhook_allowed is False
    assert denied_exec.classification == "DENIED_BY_WEBHOOK"
    assert denied_exec.dispatch_count == 0

    # HPA replica override denied by Webhook even from Broker
    bad_replicas = _sample_deployment_obj("localhost:5000/aiops/reservation@sha256:" + "b" * 64, replicas=5)
    denied_hpa = run_fenced_dispatch_with_webhook(
        permit_id="perm-1",
        principal=BROKER_SA,
        namespace="app-workload",
        target_name="reservation-service",
        old_object=old_obj,
        new_object=bad_replicas,
        permit_record=permit,
        transport_fn=lambda _o: {},
    )
    assert denied_hpa.webhook_allowed is False
    assert denied_hpa.webhook_reason == "ReplicaOwnershipViolation"

    # Ambiguous transport timeout reconciles against live Deployment WITHOUT re-patching (dispatch_count == 1)
    def _timeout_transport(_obj: dict) -> dict:
        raise TimeoutError("apiserver ack lost")

    rec_ok = run_fenced_dispatch_with_webhook(
        permit_id="perm-1",
        principal=BROKER_SA,
        namespace="app-workload",
        target_name="reservation-service",
        old_object=old_obj,
        new_object=new_obj,
        permit_record=permit,
        transport_fn=_timeout_transport,
        live_read_fn=lambda: new_obj,
    )
    assert rec_ok.classification == "RECONCILED_CONFIRMED"
    assert rec_ok.reconciled_without_repatch is True
    assert rec_ok.dispatch_count == 1

    rec_none = run_fenced_dispatch_with_webhook(
        permit_id="perm-1",
        principal=BROKER_SA,
        namespace="app-workload",
        target_name="reservation-service",
        old_object=old_obj,
        new_object=new_obj,
        permit_record=permit,
        transport_fn=_timeout_transport,
        live_read_fn=lambda: old_obj,
    )
    assert rec_none.classification == "RECONCILED_NO_EFFECT"
    assert rec_none.dispatch_count == 1


@pytest.mark.req("W11, BR-19, BR-21, FR-14")
def test_w11_independent_recovery_verifier_and_all_7_attributions() -> None:
    base = dict(
        incident_id="inc-w11",
        action_id="A6-DB-001",
        action_dispatched_by_aiops=True,
        sli_windows_success_rates=[0.995, 1.0, 0.998],
        sli_windows_p95_ms=[120.0, 110.0, 115.0],
        desired_state_converged=True,
        original_mechanism_cleared=True,
        business_integrity_ok=True,
        baseline_demand_rps=30.0,
        verification_demand_rps=28.0,
    )

    # 1. Causal in controlled experiment
    v_causal = verify_generalized_recovery(RecoveryCheckInputs(**{**base, "controlled_experiment_no_cleanup": True}))
    assert v_causal.verdict == "VERIFIED_RECOVERY"
    assert v_causal.attribution == "AIOPS_ACTION_CAUSALLY_SUPPORTED_IN_EXPERIMENT"
    assert v_causal.safe_to_close_incident is True

    # 2. Associated in observational mode
    v_assoc = verify_generalized_recovery(RecoveryCheckInputs(**base))
    assert v_assoc.verdict == "VERIFIED_RECOVERY"
    assert v_assoc.attribution == "AIOPS_ACTION_ASSOCIATED_RECOVERY"

    # 3. Native K8s recovery or fault cleanup MUST NOT be attributed to AIOps
    v_nat = verify_generalized_recovery(RecoveryCheckInputs(**{**base, "native_recovery_event": True}))
    assert v_nat.attribution == "NATIVE_RECOVERY"
    v_clean = verify_generalized_recovery(RecoveryCheckInputs(**{**base, "fault_injector_expired_or_cleaned": True}))
    assert v_clean.attribution == "FAULT_EXPIRED_OR_TEST_CLEANUP"

    # 4. Workload drop masks failure
    v_drop = verify_generalized_recovery(RecoveryCheckInputs(**{**base, "verification_demand_rps": 5.0}))
    assert v_drop.verdict == "INCONCLUSIVE"
    assert v_drop.attribution == "UNKNOWN_ATTRIBUTION"
    assert any("WORKLOAD_DROP_MASKED_FAILURE" in r for r in v_drop.reasons)
    assert v_drop.safe_to_close_incident is False

    # 5. Missing telemetry -> INCONCLUSIVE
    v_miss = verify_generalized_recovery(RecoveryCheckInputs(**{**base, "missing_required_signals": True}))
    assert v_miss.verdict == "INCONCLUSIVE"
    assert v_miss.attribution == "UNKNOWN_ATTRIBUTION"
    assert v_miss.safe_to_close_incident is False

    # 6. HTTP SLIs 200 OK while original mechanism un-cleared -> PARTIAL_RECOVERY (blocks closure)
    v_part = verify_generalized_recovery(RecoveryCheckInputs(**{**base, "original_mechanism_cleared": False}))
    assert v_part.verdict == "PARTIAL_RECOVERY"
    assert v_part.attribution == "UNKNOWN_ATTRIBUTION"
    assert v_part.safe_to_close_incident is False

    # 7. Relapse detected -> MITIGATED_TRANSIENT / UNKNOWN_ATTRIBUTION
    v_rel = verify_generalized_recovery(RecoveryCheckInputs(**{**base, "relapse_detected": True}))
    assert v_rel.verdict == "MITIGATED_TRANSIENT"
    assert v_rel.attribution == "UNKNOWN_ATTRIBUTION"
    assert v_rel.safe_to_close_incident is False

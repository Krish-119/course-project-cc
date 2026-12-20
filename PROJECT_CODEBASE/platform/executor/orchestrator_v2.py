"""W10 Executor -> MutationBroker -> AdmissionWebhook Orchestrator & Reconciliation.

Enforces clean separation of privilege:
- `recovery-executor` (aiops-executor-sa): holds ZERO K8s write RBAC; evaluates PolicyV2 &
  stages canonical old->new permit for Broker.
- `mutation-broker` (aiops-broker-sa): sole ordinary writer; validates live gates & submits
  to K8s API (gated by `remediation-admission-webhook` fail-closed review).
- Reconciles `OUTCOME_UNKNOWN` transport failures against live object state rather than
  blindly re-mutating.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from shared.models import sha256_hex
from webhook.app import BROKER_SA, _strip_volatile_k8s_fields, evaluate_admission_review


@dataclass(frozen=True)
class OrchestratedExecutionV2:
    permit_id: str
    classification: str  # SUCCEEDED | DENIED_BY_WEBHOOK | OUTCOME_UNKNOWN | RECONCILED_CONFIRMED | RECONCILED_NO_EFFECT | RECONCILED_STILL_UNKNOWN | BLOCKED_POLICY
    reconciled_without_repatch: bool
    webhook_allowed: bool | None
    webhook_reason: str | None
    old_object_sha256: str
    new_object_sha256: str
    dispatch_count: int


def run_fenced_dispatch_with_webhook(
    *,
    permit_id: str,
    principal: str,
    namespace: str,
    target_name: str,
    old_object: dict[str, Any],
    new_object: dict[str, Any],
    permit_record: dict[str, Any],
    transport_fn: Callable[[dict[str, Any]], dict[str, Any]],
    live_read_fn: Callable[[], dict[str, Any] | None] | None = None,
) -> OrchestratedExecutionV2:
    """
    Execute a single fenced Broker dispatch protected by independent AdmissionWebhook,
    with deterministic live-object reconciliation on ambiguous transport failure.
    """
    old_sha = sha256_hex(_strip_volatile_k8s_fields(old_object))
    new_sha = sha256_hex(_strip_volatile_k8s_fields(new_object))

    # Build real Kubernetes AdmissionReview payload validated by independent Webhook
    review_req = {
        "apiVersion": "admission.k8s.io/v1",
        "kind": "AdmissionReview",
        "request": {
            "uid": f"rev-{permit_id}",
            "userInfo": {"username": principal},
            "operation": "UPDATE",
            "namespace": namespace,
            "name": target_name,
            "resource": {"group": "apps", "version": "v1", "resource": "deployments"},
            "oldObject": old_object,
            "object": new_object,
        },
    }

    def _lookup(_ns: str, _name: str) -> dict[str, Any] | None:
        return permit_record

    review_resp = evaluate_admission_review(review_req, permit_lookup=_lookup)
    resp = review_resp["response"]
    if not resp["allowed"]:
        return OrchestratedExecutionV2(
            permit_id=permit_id,
            classification="DENIED_BY_WEBHOOK",
            reconciled_without_repatch=False,
            webhook_allowed=False,
            webhook_reason=str(resp.get("status", {}).get("reason")),
            old_object_sha256=old_sha,
            new_object_sha256=new_sha,
            dispatch_count=0,
        )

    if principal != BROKER_SA:
        return OrchestratedExecutionV2(
            permit_id=permit_id,
            classification="BLOCKED_POLICY",
            reconciled_without_repatch=False,
            webhook_allowed=False,
            webhook_reason="NON_BROKER_PRINCIPAL",
            old_object_sha256=old_sha,
            new_object_sha256=new_sha,
            dispatch_count=0,
        )

    try:
        transport_fn(new_object)
        return OrchestratedExecutionV2(
            permit_id=permit_id,
            classification="SUCCEEDED",
            reconciled_without_repatch=False,
            webhook_allowed=True,
            webhook_reason="ALLOWED",
            old_object_sha256=old_sha,
            new_object_sha256=new_sha,
            dispatch_count=1,
        )
    except (TimeoutError, ConnectionError, OSError):
        # Ambiguous external outcome: reconcile live cluster state WITHOUT blind re-dispatch!
        if live_read_fn is not None:
            live_obj = live_read_fn()
            if live_obj is not None:
                live_sha = sha256_hex(_strip_volatile_k8s_fields(live_obj))
                if live_sha == new_sha:
                    return OrchestratedExecutionV2(
                        permit_id=permit_id,
                        classification="RECONCILED_CONFIRMED",
                        reconciled_without_repatch=True,
                        webhook_allowed=True,
                        webhook_reason="LIVE_STATE_MATCHES_NEW_OBJECT",
                        old_object_sha256=old_sha,
                        new_object_sha256=new_sha,
                        dispatch_count=1,
                    )
                if live_sha == old_sha:
                    return OrchestratedExecutionV2(
                        permit_id=permit_id,
                        classification="RECONCILED_NO_EFFECT",
                        reconciled_without_repatch=True,
                        webhook_allowed=True,
                        webhook_reason="LIVE_STATE_UNCHANGED",
                        old_object_sha256=old_sha,
                        new_object_sha256=new_sha,
                        dispatch_count=1,
                    )
        return OrchestratedExecutionV2(
            permit_id=permit_id,
            classification="OUTCOME_UNKNOWN",
            reconciled_without_repatch=False,
            webhook_allowed=True,
            webhook_reason="AMBIGUOUS_TRANSPORT_TIMEOUT",
            old_object_sha256=old_sha,
            new_object_sha256=new_sha,
            dispatch_count=1,
        )

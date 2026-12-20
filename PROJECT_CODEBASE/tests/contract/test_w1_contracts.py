"""Independent W1 contract, registry count, schema, and Stage 9 state-machine verification."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import jsonschema
import pytest
from referencing import Registry, Resource

from shared.contracts_v2 import (
    DiagnosisV2,
    EvidenceSnapshotV2,
    PermitAndWebhookV2,
    PolicyGenerationVector,
    TargetIdentityV2,
    VerificationReceiptV2,
    compute_semantic_diff_sha256,
)
from shared.models import sha256_hex
from shared.registry import (
    get_action_contract,
    get_action_registry,
    get_catalogue_entry,
    get_failure_catalogue,
    get_service_identities,
    get_state_machines,
    get_traceability_matrix,
)
from shared.state_machines import InvalidTransitionError, validate_transition

ROOT = Path(__file__).resolve().parents[2]
SCHEMAS_DIR = ROOT / "contracts" / "schemas"


def _schema_registry() -> Registry:
    resources = {}
    for p in SCHEMAS_DIR.glob("*_v2.schema.json"):
        doc = json.loads(p.read_text(encoding="utf-8"))
        resources[doc["$id"]] = Resource.from_contents(doc)
        resources[p.name] = Resource.from_contents(doc)
    return Registry().with_resources(resources.items())


def _validate_v2_schema(filename: str, instance: dict) -> None:
    schema = json.loads((SCHEMAS_DIR / filename).read_text(encoding="utf-8"))
    jsonschema.validate(instance=instance, schema=schema, registry=_schema_registry())


@pytest.mark.req("W1, S8-15, S8-19")
def test_w1_normative_registry_exact_counts_and_identities() -> None:
    services = get_service_identities()
    assert services["deployable_count"] == 7
    assert len(services["deployables"]) == 7
    assert {d["service_id"] for d in services["deployables"]} == {
        "operations-api",
        "intelligence-worker",
        "recovery-executor",
        "mutation-broker",
        "remediation-admission-webhook",
        "recovery-verifier",
        "operations-console",
    }
    assert services["database_role_count"] == 10
    assert len(services["database_roles"]) == 10

    cat = get_failure_catalogue()
    assert cat["entry_count"] == 44
    assert len(cat["entries"]) == 44
    assert cat["subcase_count"] == 98
    assert sum(len(e["subcases"]) for e in cat["entries"]) == 98
    assert get_catalogue_entry("DB-01")["legacy_aliases"] == ["M1_CLIENT_POOL_EXHAUSTION"]
    assert get_catalogue_entry("UNK-01")["taxonomy"] == "epistemic_state"
    assert get_catalogue_entry("TRF-01")["taxonomy"] == "scenario"

    actions = get_action_registry()
    assert actions["action_count"] == 23
    assert len(actions["actions"]) == 23
    assert actions["fnd_gate_count"] == 8
    assert actions["operational_dispatch_default"] == "DISABLED"
    assert get_action_contract("A6-ACT-003")["disposition"] == "BLOCKED_GENERICALLY"
    assert get_action_contract("A6-NAT-003")["executable_contract_supported"] is False

    trace = get_traceability_matrix()
    assert trace["row_count"] == 216
    assert len(trace["rows"]) == 216

    machines = get_state_machines()
    assert len(machines["aggregates"]) == 10
    assert len(machines["recovery_attributions"]) == 7


@pytest.mark.req("W1, FND-01, S8-10, BR-004, BR-013")
def test_w1_v2_json_schemas_validate_positive_and_reject_invalid() -> None:
    now = datetime.now(timezone.utc)
    target = TargetIdentityV2(
        tenant_id="tenant-default",
        cluster_id="cls-local-01",
        namespace="app-workload",
        api_group="apps",
        api_version="v1",
        kind="Deployment",
        resource="deployments",
        name="reservation-service",
        kubernetes_uid="e45ef8ce-f1b4-4563-a018-cee240b83afe",
        resource_version="2045",
        conflict_class="workload-template",
    )
    _validate_v2_schema("target_identity_v2.schema.json", target.model_dump(mode="json"))

    snap = EvidenceSnapshotV2(
        snapshot_id="snap-001",
        incident_id="inc-001",
        application_id="seat-reservation",
        cluster_id="cls-local-01",
        analysis_cutoff_utc=now,
        window_start_utc=now - timedelta(minutes=5),
        window_end_utc=now,
        source_health={"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "PARTIAL", "kubernetes_state": "AVAILABLE"},
        manifest_sha256="a" * 64,
        evidence_items=[],
        evidence_conflicts=[],
    )
    _validate_v2_schema("evidence_snapshot_v2.schema.json", snap.model_dump(mode="json"))

    diag = DiagnosisV2(
        diagnosis_attempt_id="diag-001",
        incident_id="inc-001",
        snapshot_id="snap-001",
        status="COMPLETED",
        analysis_cutoff_utc=now,
        model_version_id="expert_rules_v1",
        abstained=False,
        hypotheses=[],
        provenance={
            "feature_schema": "generalized_v2",
            "ranker_backend": "logistic_v2",
            "embedding_backend": "bge-small-en-v1.5",
            "context_digest": "a" * 64,
        },
    )
    _validate_v2_schema("diagnosis_v2.schema.json", diag.model_dump(mode="json"))

    old_h, new_h, diff_h = compute_semantic_diff_sha256({"image": "aiops/res@sha256:1"}, {"image": "aiops/res@sha256:2"})
    permit = PermitAndWebhookV2(
        permit_id="perm-001",
        action_attempt_id="att-001",
        action_id="A6-ACT-001",
        contract_version="v2.0",
        target_identity=target,
        policy_generation_vector=PolicyGenerationVector(global_gen=1, app_gen=1, action_gen=1),
        old_object_sha256=old_h,
        new_object_sha256=new_h,
        semantic_diff_sha256=diff_h,
        dispatch_nonce="nonce-1234567890ab",
        expires_at_utc=now + timedelta(minutes=5),
        state="RESERVED",
        operational_dispatch="DISABLED",
    )
    _validate_v2_schema("permit_and_webhook_v2.schema.json", permit.model_dump(mode="json"))

    receipt = VerificationReceiptV2(
        verification_id="ver-001",
        incident_id="inc-001",
        action_attempt_id="att-001",
        verifier_identity="system:serviceaccount:aiops-platform:aiops-verifier-sa",
        verification_status="VERIFIED_RECOVERED",
        recovery_attribution="AIOPS_ACTION_ASSOCIATED_RECOVERY",
        fresh_sli_passed=True,
        mechanism_clearance_passed=True,
        desired_state_converged=True,
        business_integrity_passed=True,
        relapse_window_clean=True,
        observation_window_start_utc=now,
        observation_window_end_utc=now + timedelta(seconds=90),
        evidence_snapshot_id="snap-002",
        hmac_sha256=f"hmac-sha256={sha256_hex({'verification_id': 'ver-001'})}",
    )
    _validate_v2_schema("verification_receipt_v2.schema.json", receipt.model_dump(mode="json"))

    # Negative check: forged non-broker principal must fail permit schema
    bad_permit = permit.model_dump(mode="json")
    bad_permit["broker_principal"] = "system:serviceaccount:aiops-platform:aiops-executor-sa"
    with pytest.raises(jsonschema.ValidationError):
        _validate_v2_schema("permit_and_webhook_v2.schema.json", bad_permit)


@pytest.mark.req("W1, S8-09, S8-10, BR-004, BR-013")
def test_w1_state_machine_guards_and_actor_boundaries() -> None:
    rec = validate_transition(
        aggregate="Execution",
        aggregate_id="att-001",
        current_state="SEND_STARTED",
        event="POST_SEND_AMBIGUOUS",
        actor="mutation-broker",
        guards_satisfied=True,
    )
    assert rec.next_state == "OUTCOME_UNKNOWN"
    assert rec.transaction_owner == "ops_broker"

    # Execution actor (broker) cannot close or mark verification as recovered
    with pytest.raises(InvalidTransitionError):
        validate_transition(
            aggregate="Verification",
            aggregate_id="ver-001",
            current_state="RUNNING",
            event="PASS_ALL_GATES",
            actor="mutation-broker",
            guards_satisfied=True,
        )

    # No blind retry from STILL_UNKNOWN in Reconciliation
    with pytest.raises(InvalidTransitionError):
        validate_transition(
            aggregate="Reconciliation",
            aggregate_id="rec-001",
            current_state="STILL_UNKNOWN",
            event="START_RECONCILE",
            actor="recovery-executor",
            guards_satisfied=True,
        )

    # Guard failure blocks transition cleanly
    with pytest.raises(InvalidTransitionError):
        validate_transition(
            aggregate="Incident",
            aggregate_id="inc-001",
            current_state="RECOVERED",
            event="CLOSE_VERIFIED",
            actor="operations-api",
            guards_satisfied=False,
        )

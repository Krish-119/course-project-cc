"""Versioned v2 Pydantic models for generalized Kubernetes-first AIOps contracts (W1)."""

from __future__ import annotations

from datetime import datetime
import json
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from .models import sha256_hex

AvailabilityState = Literal["AVAILABLE", "PARTIAL", "STALE", "UNAVAILABLE", "UNSUPPORTED"]
CapabilityLevel = Literal["L0", "L1", "L2", "L3", "L4", "L5"]
CapabilityStatus = Literal["UNTESTED", "PARTIAL", "VERIFIED-IN-TEST", "VERIFIED-PORTABLE"]
AuthorityClass = Literal["NATIVE", "OBSERVE", "BOUNDED", "APPROVAL", "ESCALATE"]
ReplayClass = Literal[
    "REFERENCE_ONLY",
    "EVIDENCE_REPLAYABLE",
    "FEATURE_REPLAYABLE",
    "INFERENCE_REPLAYABLE",
    "BIT_IDENTICAL_NOT_GUARANTEED",
]
RecoveryAttribution = Literal[
    "NATIVE_RECOVERY",
    "SPONTANEOUS_RECOVERY",
    "FAULT_EXPIRED_OR_TEST_CLEANUP",
    "AIOPS_ACTION_ASSOCIATED_RECOVERY",
    "AIOPS_ACTION_CAUSALLY_SUPPORTED_IN_EXPERIMENT",
    "MANUAL_RECOVERY",
    "UNKNOWN_ATTRIBUTION",
]
ErrorClass = Literal[
    "TRANSIENT",
    "DEPENDENCY_UNAVAILABLE",
    "RATE_LIMITED",
    "PERMANENT",
    "AMBIGUOUS_EXTERNAL_OUTCOME",
]


class TargetIdentityV2(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["target_identity_v2"] = "target_identity_v2"
    tenant_id: str = Field(min_length=1)
    cluster_id: str = Field(min_length=1)
    namespace: str | None = None
    api_group: str = ""
    api_version: str = "v1"
    kind: str = Field(min_length=1)
    resource: str = ""
    subresource: str | None = None
    name: str = Field(min_length=1)
    kubernetes_uid: str = Field(min_length=8)
    resource_version: str = Field(min_length=1)
    controller_uid: str | None = None
    node_name: str | None = None
    conflict_class: str = Field(min_length=1)

    def physical_fence_key(self) -> str:
        """Canonical cluster+UID+conflict lock key across multiple logical registrations (S8-07)."""
        return f"{self.tenant_id}:{self.cluster_id}:{self.kubernetes_uid}:{self.conflict_class}"


class EvidenceItemV2(BaseModel):
    evidence_id: str = Field(min_length=1)
    entity_uid: str = Field(min_length=1)
    source: str = Field(min_length=1)
    signal_type: Literal["metric", "log", "trace", "k8s_event", "k8s_change", "probe", "db_stat"]
    measure: str = Field(min_length=1)
    unit: str = ""
    value: float | int | str | bool | None = None
    event_time_utc: datetime
    observed_time_utc: datetime
    ingested_time_utc: datetime
    availability: AvailabilityState = "AVAILABLE"
    freshness_lag_ms: float | None = Field(default=None, ge=0)
    payload_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    redacted: bool = True


class EvidenceConflictV2(BaseModel):
    conflict_id: str = Field(min_length=1)
    evidence_ids: list[str] = Field(min_length=2)
    explanation: str = Field(min_length=1)


class EvidenceSnapshotV2(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["evidence_snapshot_v2"] = "evidence_snapshot_v2"
    snapshot_id: str = Field(min_length=1)
    incident_id: str = Field(min_length=1)
    application_id: str = Field(min_length=1)
    cluster_id: str = Field(min_length=1)
    analysis_cutoff_utc: datetime
    window_start_utc: datetime
    window_end_utc: datetime
    clock_skew_ms: int = Field(default=0, ge=0)
    replay_class: ReplayClass = "EVIDENCE_REPLAYABLE"
    redaction_policy_version: str = Field(default="redaction-v2", min_length=1)
    manifest_sha256: str = Field(pattern=r"^(sha256:)?[a-f0-9]{64}$")
    artifact_uri: str | None = None
    source_health: dict[str, AvailabilityState]
    evidence_items: list[EvidenceItemV2] = Field(default_factory=list)
    evidence_conflicts: list[EvidenceConflictV2] = Field(default_factory=list)


class HypothesisV2(BaseModel):
    entity_id: str = Field(min_length=1)
    catalogue_id: str = Field(min_length=1)
    submechanism: str = Field(min_length=1)
    rank: int = Field(ge=1)
    ranking_score: float = Field(ge=0.0, le=1.0)
    calibrated_probability: float | None = Field(default=None, ge=0.0, le=1.0)
    support_state: Literal["SUPPORTED", "WEAK", "UNSUPPORTED", "CONTRADICTED"]
    unsupported_reason: str | None = None
    supporting_evidence_ids: list[str] = Field(default_factory=list)
    counter_evidence_ids: list[str] = Field(default_factory=list)
    missing_evidence: list[str] = Field(default_factory=list)
    conflict_ids: list[str] = Field(default_factory=list)


class DiagnosisV2(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["diagnosis_v2"] = "diagnosis_v2"
    diagnosis_attempt_id: str = Field(min_length=1)
    incident_id: str = Field(min_length=1)
    snapshot_id: str = Field(min_length=1)
    status: Literal["PENDING", "RUNNING", "COMPLETED", "ABSTAINED", "FAILED", "SUPERSEDED"]
    capability_level: CapabilityLevel = "L2"
    analysis_cutoff_utc: datetime
    model_version_id: str = Field(min_length=1)
    calibration_version_id: str | None = None
    abstained: bool
    abstention_reason: str | None = None
    hypotheses: list[HypothesisV2] = Field(default_factory=list)
    provenance: dict[str, Any]


class PolicyGenerationVector(BaseModel):
    global_gen: int = Field(ge=1)
    app_gen: int = Field(ge=1)
    action_gen: int = Field(ge=1)


class PermitAndWebhookV2(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["permit_and_webhook_v2"] = "permit_and_webhook_v2"
    permit_id: str = Field(min_length=1)
    action_attempt_id: str = Field(min_length=1)
    action_id: str = Field(pattern=r"^A6-(NAT|ACT)-[0-9]{3}$")
    contract_version: str = Field(min_length=1)
    broker_principal: Literal["system:serviceaccount:aiops-platform:aiops-broker-sa"] = (
        "system:serviceaccount:aiops-platform:aiops-broker-sa"
    )
    approval_id: str | None = None
    target_identity: TargetIdentityV2
    policy_generation_vector: PolicyGenerationVector
    old_object_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    new_object_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    semantic_diff_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    admission_request_uid: str | None = None
    dispatch_nonce: str = Field(min_length=12)
    expires_at_utc: datetime
    state: Literal[
        "RESERVED",
        "AUTHORIZED_FOR_DISPATCH",
        "CONSUMED",
        "EXPIRED",
        "CANCELED",
        "INVALIDATED",
        "RECONCILING",
    ]
    operational_dispatch: Literal["DISABLED", "TEST_ONLY"] = "DISABLED"


class VerificationReceiptV2(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal["verification_receipt_v2"] = "verification_receipt_v2"
    verification_id: str = Field(min_length=1)
    incident_id: str = Field(min_length=1)
    action_attempt_id: str | None = None
    experiment_run_id: str | None = None
    verifier_identity: str = Field(min_length=1)
    verification_status: Literal[
        "PENDING", "RUNNING", "VERIFIED_RECOVERED", "NOT_RECOVERED", "INCONCLUSIVE", "STALE_EVIDENCE"
    ]
    recovery_attribution: RecoveryAttribution
    fresh_sli_passed: bool
    mechanism_clearance_passed: bool
    desired_state_converged: bool
    business_integrity_passed: bool
    relapse_window_clean: bool
    comparable_load_verified: bool = True
    observation_window_start_utc: datetime
    observation_window_end_utc: datetime
    evidence_snapshot_id: str = Field(min_length=1)
    reason: str = ""
    hmac_sha256: str = Field(pattern=r"^(hmac-sha256=)?[a-f0-9]{64}$")


def compute_semantic_diff_sha256(old_obj: dict[str, Any], new_obj: dict[str, Any]) -> tuple[str, str, str]:
    """Return canonical (old_sha256, new_sha256, diff_sha256) for admission verification (FND-01)."""
    old_hash = sha256_hex(old_obj)
    new_hash = sha256_hex(new_obj)
    diff_hash = sha256_hex({"old": old_obj, "new": new_obj})
    return old_hash, new_hash, diff_hash


def strip_volatile_k8s_fields(obj: dict[str, Any]) -> dict[str, Any]:
    """Normalize Kubernetes object metadata fields that Kubernetes mutates during admission."""
    clone = json.loads(json.dumps(obj))
    meta = clone.get("metadata")
    if isinstance(meta, dict):
        for k in ("managedFields", "generation", "resourceVersion"):
            meta.pop(k, None)
        anns = meta.get("annotations")
        if isinstance(anns, dict):
            anns.pop("deployment.kubernetes.io/revision", None)
            if not anns:
                meta.pop("annotations", None)
    clone.pop("status", None)
    return clone


def apply_deployment_patch_to_object(
    old_obj: dict[str, Any], patch_body: dict[str, Any]
) -> dict[str, Any]:
    """Deterministically mirror Kubernetes Strategic Merge Patch on a Deployment object."""
    new_obj: dict[str, Any] = json.loads(json.dumps(old_obj))

    patch_meta = patch_body.get("metadata")
    if isinstance(patch_meta, dict):
        new_meta = new_obj.setdefault("metadata", {})
        if "resourceVersion" in patch_meta:
            new_meta["resourceVersion"] = patch_meta["resourceVersion"]
        patch_anns = patch_meta.get("annotations")
        if isinstance(patch_anns, dict):
            new_anns = new_meta.setdefault("annotations", {})
            for ak, av in patch_anns.items():
                if av is None:
                    new_anns.pop(ak, None)
                else:
                    new_anns[ak] = av

    patch_tpl = (patch_body.get("spec") or {}).get("template")
    if isinstance(patch_tpl, dict):
        new_tpl = new_obj.setdefault("spec", {}).setdefault("template", {})
        patch_tpl_meta = patch_tpl.get("metadata")
        if isinstance(patch_tpl_meta, dict):
            patch_tpl_anns = patch_tpl_meta.get("annotations")
            if isinstance(patch_tpl_anns, dict):
                new_tpl_anns = new_tpl.setdefault("metadata", {}).setdefault("annotations", {})
                for ak, av in patch_tpl_anns.items():
                    if av is None:
                        new_tpl_anns.pop(ak, None)
                    else:
                        new_tpl_anns[ak] = av

        patch_ctrs = (patch_tpl.get("spec") or {}).get("containers")
        if isinstance(patch_ctrs, list):
            new_pod_spec = new_tpl.setdefault("spec", {})
            new_ctrs = new_pod_spec.setdefault("containers", [])
            for pc in patch_ctrs:
                if not isinstance(pc, dict):
                    continue
                pname = pc.get("name")
                target_c = next(
                    (c for c in new_ctrs if isinstance(c, dict) and c.get("name") == pname),
                    None,
                )
                if target_c is None and len(new_ctrs) == 1 and isinstance(new_ctrs[0], dict):
                    target_c = new_ctrs[0]
                if target_c is None:
                    new_ctrs.append(json.loads(json.dumps(pc)))
                    continue
                if "image" in pc:
                    target_c["image"] = pc["image"]
                if "env" in pc and isinstance(pc["env"], list):
                    existing_env = target_c.setdefault("env", [])
                    idx_by_name = {
                        e.get("name"): idx
                        for idx, e in enumerate(existing_env)
                        if isinstance(e, dict) and e.get("name") is not None
                    }
                    for pe in pc["env"]:
                        if not isinstance(pe, dict) or "name" not in pe:
                            continue
                        ename = pe["name"]
                        if ename in idx_by_name:
                            cur_entry = existing_env[idx_by_name[ename]]
                            cur_entry.clear()
                            cur_entry.update(json.loads(json.dumps(pe)))
                        else:
                            idx_by_name[ename] = len(existing_env)
                            existing_env.append(json.loads(json.dumps(pe)))

    return new_obj

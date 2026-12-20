"""Independent Security Tests for Kubernetes RBAC & CEL ValidatingAdmissionPolicy.

Verifies: FR-12, NFR-10, ADR-08, docs/13 §13.4 & §13.6.
"""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import pytest
import yaml

STRICT_GATES = os.getenv("AIOPS_STRICT_GATES", "0") == "1"


def _load_policy_docs(repo_root: Path) -> list[dict[str, Any]]:
    policies_dir = repo_root / "deploy" / "k8s" / "base" / "policies"
    if not policies_dir.exists():
        msg = f"K8s policy manifests not yet delivered by @remediation-sec at {policies_dir}"
        if STRICT_GATES:
            pytest.fail(msg)
        pytest.skip(msg)

    docs: list[dict[str, Any]] = []
    for path in sorted(list(policies_dir.glob("*.yaml")) + list(policies_dir.glob("*.yml"))):
        for doc in yaml.safe_load_all(path.read_text(encoding="utf-8")):
            if isinstance(doc, dict) and doc.get("kind"):
                doc["_source_file"] = path.name
                docs.append(doc)
    assert docs, f"No Kubernetes YAML documents found in {policies_dir}"
    return docs


@pytest.mark.req("FR-12, ADR-08, NFR-10, S8-02")
def test_executor_rbac_strictly_scoped_to_allowlisted_deployments(repo_root: Path) -> None:
    """Stage 9 S8-02: recovery-executor holds ZERO K8s write RBAC; ONLY aiops-broker-sa holds scoped write Role."""
    docs = _load_policy_docs(repo_root)
    roles = [d for d in docs if d.get("kind") == "Role"]
    role_bindings = [d for d in docs if d.get("kind") == "RoleBinding"]
    assert roles, "Expected least-privilege Role for aiops-broker-sa"

    # recovery-executor MUST NOT hold any write RoleBinding
    for rb in role_bindings:
        for subj in rb.get("subjects", []):
            assert subj.get("name") != "aiops-executor-sa", (
                f"S8-02 violation: aiops-executor-sa must not hold K8s write RoleBinding ({rb['metadata']['name']})"
            )

    broker_roles = [
        r for r in roles if "broker" in str(r.get("metadata", {}).get("name", "")).lower()
    ]
    assert broker_roles, "Missing aiops-broker Role in deploy/k8s/base/policies/"

    role = broker_roles[0]
    assert role["metadata"].get("namespace") == "app-workload", (
        "Broker Role MUST be namespaced strictly to app-workload"
    )
    rules = role.get("rules", [])
    assert rules, "Broker Role must define explicit rules"

    for rule in rules:
        verbs = set(rule.get("verbs", []))
        assert "*" not in verbs, "Wildcard verbs are strictly forbidden on executor Role"
        assert not (verbs & {"delete", "create", "deletecollection", "impersonate"}), (
            f"Forbidden destructive/escalation verbs on executor Role: {verbs}"
        )
        assert verbs <= {"get", "patch", "list", "watch"}, f"Unexpected verbs: {verbs}"

        resources = set(rule.get("resources", []))
        assert "*" not in resources, "Wildcard resources forbidden on executor Role"
        if "deployments" in resources:
            res_names = set(rule.get("resourceNames", []))
            assert res_names == {"reservation-service", "availability-service"}, (
                f"Executor Deployment resourceNames must be strictly allowlisted, got {res_names}"
            )

    # Ensure no ClusterRole grants write privileges to executor
    cluster_roles = [d for d in docs if d.get("kind") == "ClusterRole"]
    for cr in cluster_roles:
        if "executor" in str(cr.get("metadata", {}).get("name", "")).lower():
            for rule in cr.get("rules", []):
                verbs = set(rule.get("verbs", []))
                assert not (verbs & {"patch", "update", "create", "delete", "*"}), (
                    f"Executor MUST NOT have cluster-wide write ClusterRole: {cr['metadata']['name']}"
                )


@pytest.mark.req("FR-12, ADR-08, NFR-10")
def test_cel_validating_admission_policy_enforces_all_5_guards(repo_root: Path) -> None:
    """ValidatingAdmissionPolicy (CEL) must have failurePolicy=Fail and block replicas,
    securityContext, container count, untrusted images, serviceAccountName, and cross-namespace writes."""
    docs = _load_policy_docs(repo_root)
    vaps = [d for d in docs if d.get("kind") == "ValidatingAdmissionPolicy"]
    bindings = [d for d in docs if d.get("kind") == "ValidatingAdmissionPolicyBinding"]

    assert vaps, "Missing Kubernetes 1.30+ ValidatingAdmissionPolicy in deploy/k8s/base/policies/"
    assert bindings, "Missing ValidatingAdmissionPolicyBinding in deploy/k8s/base/policies/"

    vap = vaps[0]
    assert vap.get("apiVersion") == "admissionregistration.k8s.io/v1"
    spec = vap.get("spec", {})
    assert spec.get("failurePolicy") == "Fail", "failurePolicy MUST be 'Fail' (fail-closed)"

    # Verify matchConditions targets both aiops-broker-sa and aiops-executor-sa (defense-in-depth)
    match_exprs = " ".join(mc.get("expression", "") for mc in spec.get("matchConditions", []))
    assert "system:serviceaccount:aiops-platform:aiops-broker-sa" in match_exprs, (
        "ValidatingAdmissionPolicy must match aiops-broker-sa"
    )
    assert "system:serviceaccount:aiops-platform:aiops-executor-sa" in match_exprs, (
        "ValidatingAdmissionPolicy must match aiops-executor-sa"
    )

    # Verify independent ValidatingWebhookConfiguration fails closed with Exact matching (S8-05)
    vwcs = [d for d in docs if d.get("kind") == "ValidatingWebhookConfiguration"]
    assert vwcs, "Missing ValidatingWebhookConfiguration in deploy/k8s/base/policies/"
    wh = vwcs[0]["webhooks"][0]
    assert wh.get("failurePolicy") == "Fail"
    assert wh.get("matchPolicy") == "Exact"
    assert "objectSelector" not in wh, "Webhook must not depend on mutable object labels"

    # Collect all CEL validation expressions
    validations = spec.get("validations", [])
    assert len(validations) >= 5, f"Expected >=5 CEL validations, found {len(validations)}"
    all_cel = "\n".join(str(v.get("expression", "")) for v in validations)

    # 1. Namespace + Deployment name allowlist
    assert "app-workload" in all_cel and "reservation-service" in all_cel and "availability-service" in all_cel, (
        "CEL must restrict namespace to app-workload and allowlisted deployment names"
    )
    # 2. Replicas immutable
    assert "object.spec.replicas == oldObject.spec.replicas" in all_cel, (
        "CEL must block replica modifications (HPA owns scaling)"
    )
    # 3. securityContext & container count immutable
    assert "securityContext" in all_cel and "containers.size()" in all_cel, (
        "CEL must block container count and securityContext changes"
    )
    # 4. Trusted registry image prefix
    assert "image.startsWith(" in all_cel or "image.matches(" in all_cel, (
        "CEL must restrict container images to trusted local/pinned registry prefixes"
    )
    # 5. serviceAccountName immutable
    assert "serviceAccountName" in all_cel, (
        "CEL must block pod serviceAccountName escalation"
    )

    # Verify binding enforces Deny action
    binding = bindings[0]
    assert "Deny" in binding.get("spec", {}).get("validationActions", []), (
        "ValidatingAdmissionPolicyBinding must include 'Deny' in validationActions"
    )
    assert binding.get("spec", {}).get("policyName") == vap["metadata"]["name"], (
        "ValidatingAdmissionPolicyBinding.spec.policyName must match ValidatingAdmissionPolicy name"
    )

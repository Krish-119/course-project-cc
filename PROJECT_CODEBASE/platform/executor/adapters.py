"""Kubernetes Strategic Merge Patch adapter + safe local dry-run/Compose adapter.

Strictly typed Deployment patches only; zero shell execution, zero raw YAML acceptance.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Protocol

import httpx
from pydantic import BaseModel, ConfigDict, Field

try:
    from shared.contracts_v2 import apply_deployment_patch_to_object
except ImportError:  # pragma: no cover - package path fallback
    from ..shared.contracts_v2 import apply_deployment_patch_to_object  # type: ignore[no-redef]

ALLOWED_NAMESPACE = "app-workload"
ALLOWED_WORKLOADS = frozenset({"reservation-service", "availability-service"})
TRUSTED_IMAGE_PREFIXES = ("localhost:5000/aiops/", "aiops-local/")


class OptimisticConcurrencyError(RuntimeError):
    """Raised when K8s rejects a patch due to a stale metadata.resourceVersion (HTTP 409)."""


class AdmissionDeniedError(RuntimeError):
    """Raised when K8s RBAC or CEL ValidatingAdmissionPolicy denies a write (HTTP 403)."""


class LiveDeploymentState(BaseModel):
    model_config = ConfigDict(extra="allow")

    namespace: str
    name: str
    uid: str
    resource_version: str
    generation: int = 1
    observed_generation: int = 1
    desired_replicas: int = 1
    ready_replicas: int = 1
    updated_replicas: int = 1
    container_name: str
    image: str
    pool_profile_configmap: str | None = None
    pool_profile_id: str | None = None
    pool_size: int | None = None
    max_overflow: int | None = None
    pool_timeout_s: float | None = None
    restart_at: str | None = None
    annotations: dict[str, str] = Field(default_factory=dict)
    raw_spec: dict[str, Any] = Field(default_factory=dict)


class PatchReceipt(BaseModel):
    model_config = ConfigDict(extra="forbid")

    namespace: str
    name: str
    uid: str
    previous_resource_version: str
    new_resource_version: str
    generation: int
    patched_fields: dict[str, Any]
    applied_at_utc: datetime
    adapter_mode: str


class WorkloadPatchAdapter(Protocol):
    async def get_deployment(self, namespace: str, name: str) -> LiveDeploymentState: ...

    async def patch_deployment(
        self,
        namespace: str,
        name: str,
        expected_resource_version: str,
        patch_body: dict[str, Any],
    ) -> PatchReceipt: ...


def build_strategic_merge_patch(
    *,
    action_type: str,
    container_name: str,
    expected_resource_version: str,
    proposed_change_json: dict[str, Any],
    permit_id: str | None = None,
) -> dict[str, Any]:
    """Construct a minimal, strictly typed Strategic Merge Patch with optimistic resourceVersion."""
    meta: dict[str, Any] = {"resourceVersion": expected_resource_version}
    if permit_id:
        meta["annotations"] = {"aiops.platform/permit-id": str(permit_id)}

    if action_type in ("RESTORE_POOL_PROFILE", "COMPENSATING_REVERT"):
        configmap = proposed_change_json.get("pool_profile_configmap")
        profile_id = proposed_change_json.get("pool_profile_id")
        if not configmap or not isinstance(configmap, str):
            raise ValueError("INVALID_POOL_PROFILE_CONFIGMAP")
        env_updates: list[dict[str, str]] = [
            {"name": "POOL_PROFILE_CONFIGMAP", "value": configmap},
        ]
        if profile_id and isinstance(profile_id, str):
            env_updates.append({"name": "POOL_PROFILE_ID", "value": profile_id})
        if proposed_change_json.get("pool_size") is not None:
            env_updates.append({"name": "DB_POOL_SIZE", "value": str(int(proposed_change_json["pool_size"]))})
        if proposed_change_json.get("max_overflow") is not None:
            env_updates.append({"name": "DB_MAX_OVERFLOW", "value": str(int(proposed_change_json["max_overflow"]))})
        if proposed_change_json.get("pool_timeout_s") is not None:
            env_updates.append({"name": "DB_POOL_TIMEOUT_S", "value": str(float(proposed_change_json["pool_timeout_s"]))})
        return {
            "metadata": meta,
            "spec": {
                "template": {
                    "spec": {
                        "containers": [
                            {
                                "name": container_name,
                                "env": env_updates,
                            }
                        ]
                    }
                }
            },
        }

    if action_type == "ROLLBACK_IMAGE_DIGEST":
        image_digest = proposed_change_json.get("image_digest")
        if not image_digest or not isinstance(image_digest, str):
            raise ValueError("INVALID_IMAGE_DIGEST")
        if not any(image_digest.startswith(p) for p in TRUSTED_IMAGE_PREFIXES):
            raise ValueError("UNTRUSTED_IMAGE_REGISTRY")
        return {
            "metadata": meta,
            "spec": {
                "template": {
                    "spec": {
                        "containers": [
                            {
                                "name": container_name,
                                "image": image_digest,
                            }
                        ]
                    }
                }
            },
        }

    if action_type == "CONTROLLED_ROLLING_RESTART":
        restart_at = proposed_change_json.get("restart_at") or datetime.now(
            timezone.utc
        ).isoformat().replace("+00:00", "Z")
        return {
            "metadata": meta,
            "spec": {
                "template": {
                    "metadata": {
                        "annotations": {
                            "aiops.restart-at": str(restart_at),
                        }
                    }
                }
            },
        }

    raise ValueError(f"UNSUPPORTED_MUTATION_ACTION:{action_type}")


def _parse_int_or_none(raw: Any) -> int | None:
    if raw is None or raw == "":
        return None
    try:
        return int(raw)
    except (TypeError, ValueError):
        return None


def _parse_float_or_none(raw: Any) -> float | None:
    if raw is None or raw == "":
        return None
    try:
        return float(raw)
    except (TypeError, ValueError):
        return None


def _parse_k8s_deployment(doc: dict[str, Any]) -> LiveDeploymentState:
    meta = doc.get("metadata", {})
    spec = doc.get("spec", {})
    status = doc.get("status", {})
    template = spec.get("template", {})
    pod_meta = template.get("metadata", {})
    containers = template.get("spec", {}).get("containers", [])
    c0 = containers[0] if containers else {}
    env_map = {
        e.get("name"): e.get("value")
        for e in (c0.get("env") or [])
        if isinstance(e, dict) and "name" in e
    }
    annotations = pod_meta.get("annotations") or {}
    meta_anns = {str(k): str(v) for k, v in (meta.get("annotations") or {}).items()}
    return LiveDeploymentState(
        namespace=meta.get("namespace", ALLOWED_NAMESPACE),
        name=meta.get("name", ""),
        uid=str(meta.get("uid", "")),
        resource_version=str(meta.get("resourceVersion", "")),
        generation=int(meta.get("generation", 1)),
        observed_generation=int(status.get("observedGeneration", 0)),
        desired_replicas=int(spec.get("replicas", 1)),
        ready_replicas=int(status.get("readyReplicas", 0)),
        updated_replicas=int(status.get("updatedReplicas", status.get("readyReplicas", 0))),
        container_name=str(c0.get("name") or meta.get("name", "")),
        image=str(c0.get("image", "")),
        pool_profile_configmap=env_map.get("POOL_PROFILE_CONFIGMAP"),
        pool_profile_id=env_map.get("POOL_PROFILE_ID"),
        pool_size=_parse_int_or_none(env_map.get("DB_POOL_SIZE")),
        max_overflow=_parse_int_or_none(env_map.get("DB_MAX_OVERFLOW")),
        pool_timeout_s=_parse_float_or_none(env_map.get("DB_POOL_TIMEOUT_S")),
        restart_at=annotations.get("aiops.restart-at"),
        annotations=meta_anns,
        raw_spec=spec,
    )


class KubernetesApiAdapter:
    """In-cluster or explicit-endpoint Kubernetes REST API adapter using httpx (zero shell)."""

    SA_TOKEN_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/token")
    SA_CA_PATH = Path("/var/run/secrets/kubernetes.io/serviceaccount/ca.crt")

    def __init__(
        self,
        *,
        api_server: str | None = None,
        bearer_token: str | None = None,
        verify: str | bool | None = None,
        timeout_seconds: float = 15.0,
    ) -> None:
        if api_server is None:
            host = os.environ.get("KUBERNETES_SERVICE_HOST", "kubernetes.default.svc")
            port = os.environ.get("KUBERNETES_SERVICE_PORT", "443")
            api_server = f"https://{host}:{port}"
        self.api_server = api_server.rstrip("/")

        if bearer_token is None and self.SA_TOKEN_PATH.exists():
            bearer_token = self.SA_TOKEN_PATH.read_text(encoding="utf-8").strip()
        self.bearer_token = bearer_token or ""

        if verify is None:
            verify = str(self.SA_CA_PATH) if self.SA_CA_PATH.exists() else True
        self.verify = verify
        self.timeout_seconds = timeout_seconds

    def _headers(self, content_type: str = "application/json") -> dict[str, str]:
        headers = {"Accept": "application/json", "Content-Type": content_type}
        if self.bearer_token:
            headers["Authorization"] = f"Bearer {self.bearer_token}"
        return headers

    def _deployment_url(self, namespace: str, name: str) -> str:
        return f"{self.api_server}/apis/apps/v1/namespaces/{namespace}/deployments/{name}"

    async def get_raw_deployment(self, namespace: str, name: str) -> dict[str, Any]:
        async with httpx.AsyncClient(verify=self.verify, timeout=self.timeout_seconds) as client:
            resp = await client.get(self._deployment_url(namespace, name), headers=self._headers())
            if resp.status_code == 403:
                raise AdmissionDeniedError(f"K8s GET denied for {namespace}/{name}")
            resp.raise_for_status()
            return resp.json()

    async def get_deployment(self, namespace: str, name: str) -> LiveDeploymentState:
        return _parse_k8s_deployment(await self.get_raw_deployment(namespace, name))

    async def patch_deployment_raw(
        self,
        namespace: str,
        name: str,
        expected_resource_version: str,
        patch_body: dict[str, Any],
    ) -> dict[str, Any]:
        if namespace != ALLOWED_NAMESPACE or name not in ALLOWED_WORKLOADS:
            raise AdmissionDeniedError(
                f"Executor adapter refused non-allowlisted target {namespace}/{name}"
            )
        if patch_body.get("metadata", {}).get("resourceVersion") != expected_resource_version:
            raise OptimisticConcurrencyError("Patch missing matching metadata.resourceVersion")

        async with httpx.AsyncClient(verify=self.verify, timeout=self.timeout_seconds) as client:
            resp = await client.patch(
                self._deployment_url(namespace, name),
                headers=self._headers("application/strategic-merge-patch+json"),
                json=patch_body,
            )
            if resp.status_code == 409:
                raise OptimisticConcurrencyError(
                    f"Stale resourceVersion {expected_resource_version} for {namespace}/{name}"
                )
            if resp.status_code == 403:
                raise AdmissionDeniedError(f"K8s admission/RBAC denied patch: {resp.text[:240]}")
            resp.raise_for_status()
            return resp.json()

    async def patch_deployment(
        self,
        namespace: str,
        name: str,
        expected_resource_version: str,
        patch_body: dict[str, Any],
    ) -> PatchReceipt:
        raw_updated = await self.patch_deployment_raw(
            namespace, name, expected_resource_version, patch_body
        )
        updated = _parse_k8s_deployment(raw_updated)
        return PatchReceipt(
            namespace=updated.namespace,
            name=updated.name,
            uid=updated.uid,
            previous_resource_version=expected_resource_version,
            new_resource_version=updated.resource_version,
            generation=updated.generation,
            patched_fields=patch_body,
            applied_at_utc=datetime.now(timezone.utc),
            adapter_mode="kubernetes_api",
        )


class LocalDryRunAdapter:
    """Safe in-memory / JSON-file Deployment adapter for Compose-only testing & crash drills.

    Enforces identical namespace/workload allowlist, optimistic resourceVersion concurrency,
    trusted image prefixes, and optional lost-acknowledgment fault injection (zero shell calls).
    """

    def __init__(
        self,
        deployments: dict[tuple[str, str], LiveDeploymentState] | None = None,
        *,
        state_file: Path | None = None,
        simulate_lost_ack: bool = False,
        simulate_rollout_failure: bool = False,
    ) -> None:
        self._deployments: dict[tuple[str, str], LiveDeploymentState] = dict(deployments or {})
        self._state_file = state_file
        self.simulate_lost_ack = simulate_lost_ack
        self.simulate_rollout_failure = simulate_rollout_failure
        self.patch_call_count = 0
        if self._state_file and self._state_file.exists():
            self._load_state_file()

    def _to_raw_deployment(self, dep: LiveDeploymentState) -> dict[str, Any]:
        spec = json.loads(json.dumps(dep.raw_spec)) if dep.raw_spec else {}
        if "replicas" not in spec:
            spec["replicas"] = dep.desired_replicas
        tpl = spec.setdefault("template", {})
        if dep.restart_at:
            tpl.setdefault("metadata", {}).setdefault("annotations", {})["aiops.restart-at"] = dep.restart_at
        pod_spec = tpl.setdefault("spec", {})
        pod_spec.setdefault("serviceAccountName", "default")
        pod_spec.setdefault("securityContext", {"runAsNonRoot": True, "runAsUser": 10001})
        ctrs = pod_spec.setdefault("containers", [])
        if not ctrs:
            env_list: list[dict[str, str]] = []
            if dep.pool_profile_configmap is not None:
                env_list.append({"name": "POOL_PROFILE_CONFIGMAP", "value": dep.pool_profile_configmap})
            if dep.pool_profile_id is not None:
                env_list.append({"name": "POOL_PROFILE_ID", "value": dep.pool_profile_id})
            if dep.pool_size is not None:
                env_list.append({"name": "DB_POOL_SIZE", "value": str(dep.pool_size)})
            if dep.max_overflow is not None:
                env_list.append({"name": "DB_MAX_OVERFLOW", "value": str(dep.max_overflow)})
            if dep.pool_timeout_s is not None:
                env_list.append({"name": "DB_POOL_TIMEOUT_S", "value": str(float(dep.pool_timeout_s))})
            ctrs.append(
                {
                    "name": dep.container_name,
                    "image": dep.image,
                    "securityContext": {"allowPrivilegeEscalation": False},
                    "env": env_list,
                }
            )
        meta: dict[str, Any] = {
            "name": dep.name,
            "namespace": dep.namespace,
            "uid": dep.uid,
            "resourceVersion": dep.resource_version,
            "generation": dep.generation,
        }
        if dep.annotations:
            meta["annotations"] = dict(dep.annotations)
        return {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": meta,
            "spec": spec,
            "status": {
                "observedGeneration": dep.observed_generation,
                "replicas": dep.desired_replicas,
                "readyReplicas": dep.ready_replicas,
                "updatedReplicas": dep.updated_replicas,
            },
        }

    async def get_raw_deployment(self, namespace: str, name: str) -> dict[str, Any]:
        dep = await self.get_deployment(namespace, name)
        return self._to_raw_deployment(dep)

    async def patch_deployment_raw(
        self,
        namespace: str,
        name: str,
        expected_resource_version: str,
        patch_body: dict[str, Any],
    ) -> dict[str, Any]:
        await self.patch_deployment(namespace, name, expected_resource_version, patch_body)
        return await self.get_raw_deployment(namespace, name)

    def _load_state_file(self) -> None:
        assert self._state_file is not None
        raw = json.loads(self._state_file.read_text(encoding="utf-8"))
        for item in raw.get("deployments", []):
            dep = LiveDeploymentState.model_validate(item)
            self._deployments[(dep.namespace, dep.name)] = dep

    def _persist_state_file(self) -> None:
        if not self._state_file:
            return
        self._state_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {"deployments": [d.model_dump(mode="json") for d in self._deployments.values()]}
        self._state_file.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    async def get_deployment(self, namespace: str, name: str) -> LiveDeploymentState:
        key = (namespace, name)
        if key not in self._deployments:
            raise KeyError(f"Deployment not found: {namespace}/{name}")
        return self._deployments[key].model_copy(deep=True)

    async def patch_deployment(
        self,
        namespace: str,
        name: str,
        expected_resource_version: str,
        patch_body: dict[str, Any],
    ) -> PatchReceipt:
        if namespace != ALLOWED_NAMESPACE or name not in ALLOWED_WORKLOADS:
            raise AdmissionDeniedError(f"Target {namespace}/{name} is not allowlisted")

        key = (namespace, name)
        if key not in self._deployments:
            raise KeyError(f"Deployment not found: {namespace}/{name}")

        dep = self._deployments[key]
        if dep.resource_version != expected_resource_version:
            raise OptimisticConcurrencyError(
                f"Expected resourceVersion={expected_resource_version}, live={dep.resource_version}"
            )
        if patch_body.get("metadata", {}).get("resourceVersion") != expected_resource_version:
            raise OptimisticConcurrencyError("Patch body missing expected resourceVersion")

        # Mirror CEL guardrails locally as defense-in-depth.
        spec_patch = patch_body.get("spec", {})
        if "replicas" in spec_patch:
            raise AdmissionDeniedError("CEL guard: replica changes are forbidden")
        tpl_spec = spec_patch.get("template", {}).get("spec", {})
        if "serviceAccountName" in tpl_spec or "securityContext" in tpl_spec or "volumes" in tpl_spec:
            raise AdmissionDeniedError("CEL guard: pod security/SA/volume edits are forbidden")

        containers = tpl_spec.get("containers", [])
        for c in containers:
            if "securityContext" in c:
                raise AdmissionDeniedError("CEL guard: container securityContext edits are forbidden")
            if "image" in c:
                img = str(c["image"])
                if not any(img.startswith(p) for p in TRUSTED_IMAGE_PREFIXES):
                    raise AdmissionDeniedError("CEL guard: untrusted container image registry")
                dep.image = img
            for env_item in c.get("env", []):
                ename = env_item.get("name")
                eval_ = env_item.get("value")
                if ename == "POOL_PROFILE_CONFIGMAP":
                    dep.pool_profile_configmap = eval_
                elif ename == "POOL_PROFILE_ID":
                    dep.pool_profile_id = eval_
                elif ename == "DB_POOL_SIZE":
                    dep.pool_size = _parse_int_or_none(eval_)
                elif ename == "DB_MAX_OVERFLOW":
                    dep.max_overflow = _parse_int_or_none(eval_)
                elif ename == "DB_POOL_TIMEOUT_S":
                    dep.pool_timeout_s = _parse_float_or_none(eval_)

        meta_anns = (patch_body.get("metadata") or {}).get("annotations") or {}
        if isinstance(meta_anns, dict) and meta_anns:
            dep.annotations = {**dep.annotations, **{str(k): str(v) for k, v in meta_anns.items() if v is not None}}

        if dep.raw_spec:
            patched_doc = apply_deployment_patch_to_object(self._to_raw_deployment(dep), patch_body)
            dep.raw_spec = patched_doc.get("spec", dep.raw_spec)

        annotations = (
            spec_patch.get("template", {}).get("metadata", {}).get("annotations", {})
        )
        if "aiops.restart-at" in annotations:
            dep.restart_at = str(annotations["aiops.restart-at"])

        prev_rv = dep.resource_version
        next_rv = str(int(prev_rv) + 1) if prev_rv.isdigit() else f"{prev_rv}-1"
        dep.resource_version = next_rv
        dep.generation += 1
        dep.observed_generation = dep.generation
        if self.simulate_rollout_failure:
            dep.ready_replicas = 0
            dep.updated_replicas = 0
        else:
            dep.ready_replicas = dep.desired_replicas
            dep.updated_replicas = dep.desired_replicas
        self.patch_call_count += 1
        self._persist_state_file()

        if self.simulate_lost_ack:
            # Patch succeeded on server, but network dropped or executor crashed before ack.
            self.simulate_lost_ack = False
            raise TimeoutError("Simulated lost acknowledgment after K8s patch commit")

        return PatchReceipt(
            namespace=dep.namespace,
            name=dep.name,
            uid=dep.uid,
            previous_resource_version=prev_rv,
            new_resource_version=next_rv,
            generation=dep.generation,
            patched_fields=patch_body,
            applied_at_utc=datetime.now(timezone.utc),
            adapter_mode="local_dry_run",
        )

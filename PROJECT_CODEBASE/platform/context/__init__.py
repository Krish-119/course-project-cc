"""Deterministic Context Builder package (docs/06_CONTEXT_BUILDER.md)."""

from .canonical import canonical_json_bytes, compute_context_digest, verify_context_digest
from .models import (
    ComponentSnapshot,
    ContextBundle,
    Contradiction,
    EvidenceItem,
    ModalityCoverage,
    ObservedEdge,
    QueryFailure,
    WorkloadContext,
)

__all__ = [
    "ComponentSnapshot",
    "ContextBundle",
    "Contradiction",
    "EvidenceItem",
    "ModalityCoverage",
    "ObservedEdge",
    "QueryFailure",
    "WorkloadContext",
    "canonical_json_bytes",
    "compute_context_digest",
    "verify_context_digest",
]

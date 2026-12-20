"""Pydantic v2 models matching ContextBundleV1 JSON Schema (docs/06 §6.4)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator


def utc_iso(dt: datetime) -> str:
    """Format a datetime as UTC ISO-8601 with millisecond precision and Z suffix."""
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    else:
        dt = dt.astimezone(timezone.utc)
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_utc(value: str | datetime) -> datetime:
    """Parse an ISO-8601 UTC timestamp string or normalize a datetime to UTC."""
    if isinstance(value, datetime):
        return value.astimezone(timezone.utc) if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


class WorkloadContext(BaseModel):
    model_config = ConfigDict(extra="allow")

    offered_rps: float = Field(ge=0.0)
    load_tier: Literal["low", "med", "high", "out_of_distribution"]
    replicas_by_service: dict[str, int] = Field(default_factory=dict)
    recent_hpa_events: list[dict[str, Any]] = Field(default_factory=list)


class ComponentSnapshot(BaseModel):
    model_config = ConfigDict(extra="allow")

    component_uid: str
    component_type: Literal["service", "database"]
    k8s_uid: str | None = None
    resource_version: str | None = None
    image_digest: str | None = None
    pool_profile_id: str | None = None
    revision_age_seconds: int | None = None
    pod_restarts_window: int = 0
    replicas_desired: int | None = None
    replicas_ready: int | None = None
    hpa_max_replicas: int | None = None
    max_surge: int | None = None
    rollout_in_progress: bool = False


class ObservedEdge(BaseModel):
    model_config = ConfigDict(extra="allow")

    caller: str
    callee: str
    sample_count: int = Field(ge=0)
    error_count: int = Field(ge=0)
    mean_wait_ratio: float = Field(ge=0.0, le=1.0)
    missing_server_span_rate: float = Field(ge=0.0, le=1.0)
    relation_type: Literal["HTTP", "SQL"] = "HTTP"
    server_state: Literal["OBSERVED", "UNKNOWN_SERVER_STATE"] = "OBSERVED"


class EvidenceItem(BaseModel):
    model_config = ConfigDict(extra="allow")

    evidence_id: str
    group_id: str
    modality: Literal["metric", "log", "trace", "k8s_event", "db_stat"]
    component_uid: str
    measure: str
    unit: str
    value: float | int | str | None = None
    event_utc: str
    first_seen_utc: str
    source_ref: str
    trace_id: str | None = None


class ModalityCoverage(BaseModel):
    model_config = ConfigDict(extra="allow")

    component_uid: str
    modality: Literal["metric", "log", "trace", "db_stat"]
    expected_samples: int = Field(ge=0)
    received_samples: int = Field(ge=0)
    lag_ms: float | None = None
    status: Literal["AVAILABLE", "PARTIAL", "UNAVAILABLE", "STALE"]


class Contradiction(BaseModel):
    model_config = ConfigDict(extra="allow")

    code: str
    description: str
    supporting_ids: list[str] = Field(default_factory=list)
    contradicting_ids: list[str] = Field(default_factory=list)
    target_component: str | None = None
    target_mechanism: str | None = None
    severity: float = Field(default=1.0, ge=0.0, le=1.0)


class QueryFailure(BaseModel):
    model_config = ConfigDict(extra="allow")

    source: str
    modality: str
    error_code: str
    message: str
    occurred_at_utc: str


class ContextBundle(BaseModel):
    """Immutable, SHA-256 content-addressed multimodal Context Bundle (v1.0)."""

    model_config = ConfigDict(extra="allow")

    schema_version: Literal["1.0"] = "1.0"
    incident_id: str
    app_id: str
    operation: str
    event_onset_estimate_utc: str | None = None
    window_start_utc: str
    window_end_utc: str
    analysis_cutoff_utc: str
    observed_at_utc: str
    clock_skew_ms: float = 0.0
    trigger_symptom: str
    entry_component: str = "booking-gateway"
    workload_context: WorkloadContext
    baseline_ref: str
    components: list[ComponentSnapshot] = Field(default_factory=list)
    edges: list[ObservedEdge] = Field(default_factory=list)
    evidence: list[EvidenceItem] = Field(default_factory=list)
    coverage: list[ModalityCoverage] = Field(default_factory=list)
    contradictions: list[Contradiction] = Field(default_factory=list)
    query_failures: list[QueryFailure] = Field(default_factory=list)
    context_digest: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")

    @field_validator("schema_version")
    @classmethod
    def _validate_version(cls, value: str) -> str:
        if value != "1.0":
            raise ValueError("ContextBundle schema_version must be '1.0'")
        return value

    def max_missing_server_span_rate(self, component_uid: str | None = None) -> float:
        """Max missing_server_span_rate on edges involving component (or any edge if None)."""
        rates = [
            e.missing_server_span_rate
            for e in self.edges
            if component_uid is None or e.caller == component_uid or e.callee == component_uid
        ]
        return max(rates, default=0.0)

    def available_modality_count(self) -> int:
        """Count distinct modalities that have at least one AVAILABLE or PARTIAL status."""
        active = {c.modality for c in self.coverage if c.status in ("AVAILABLE", "PARTIAL")}
        return len(active)

    def evidence_by_id(self) -> dict[str, EvidenceItem]:
        return {item.evidence_id: item for item in self.evidence}

    def to_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="json")

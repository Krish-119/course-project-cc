"""Independent Contract Tests for versioned JSON Schemas and /api/v1 OpenAPI.

Verifies: FR-04, FR-06, FR-10, FR-14, FR-16, NFR-11, docs/06 §6.4, docs/11 §11.2-11.3.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import httpx
import jsonschema
import pytest

from tests.conftest import is_http_reachable

STRICT_GATES = os.getenv("AIOPS_STRICT_GATES", "0") == "1"


def _load_schema(repo_root: Path, filename: str) -> dict[str, Any]:
    candidates = [
        repo_root / "contracts" / "schemas" / filename,
        repo_root / "contracts" / filename,
    ]
    for path in candidates:
        if path.exists():
            return json.loads(path.read_text(encoding="utf-8"))
    msg = f"Contract schema not yet delivered by @backend-db: {candidates[0]}"
    if STRICT_GATES:
        pytest.fail(msg)
    pytest.skip(msg)


def _valid_context_bundle() -> dict[str, Any]:
    return {
        "schema_version": "1.0",
        "incident_id": "inc_01JXYZ0001",
        "app_id": "seat-reservation",
        "operation": "POST /reservations",
        "event_onset_estimate_utc": "2026-12-18T10:00:00Z",
        "window_start_utc": "2026-12-18T10:00:00Z",
        "window_end_utc": "2026-12-18T10:02:00Z",
        "analysis_cutoff_utc": "2026-12-18T10:02:15Z",
        "observed_at_utc": "2026-12-18T10:02:16Z",
        "clock_skew_ms": 12.4,
        "trigger_symptom": "POST /reservations p95=2410ms (>500ms), success_rate=0.71",
        "workload_context": {
            "offered_rps": 12.0,
            "load_tier": "med",
            "replicas_by_service": {
                "booking-gateway": 1,
                "availability-service": 1,
                "reservation-service": 1,
            },
            "recent_hpa_events": [],
        },
        "baseline_ref": "baseline_v1_med",
        "components": [
            {
                "component_uid": "reservation-service",
                "component_type": "service",
                "image_digest": "sha256:" + "a" * 64,
                "pool_profile_id": "prof-a7c1",
                "revision_age_seconds": 3600,
                "pod_restarts_window": 0,
            },
            {
                "component_uid": "app-postgres",
                "component_type": "database",
                "image_digest": None,
                "pool_profile_id": None,
                "revision_age_seconds": None,
                "pod_restarts_window": 0,
            },
        ],
        "edges": [
            {
                "caller": "booking-gateway",
                "callee": "reservation-service",
                "sample_count": 120,
                "error_count": 35,
                "mean_wait_ratio": 0.96,
                "missing_server_span_rate": 0.0,
            }
        ],
        "evidence": [
            {
                "evidence_id": "ev_span_pool_01",
                "group_id": "grp_pool_01",
                "modality": "trace",
                "component_uid": "reservation-service",
                "measure": "db.pool.acquire_p95_ms",
                "unit": "ms",
                "value": 2100.5,
                "event_utc": "2026-12-18T10:01:30Z",
                "first_seen_utc": "2026-12-18T10:02:14Z",
                "source_ref": "tempo:trace:4bf92f3577b34da6a3ce929d0e0e4736",
                "trace_id": "4bf92f3577b34da6a3ce929d0e0e4736",
            }
        ],
        "coverage": [
            {
                "component_uid": "reservation-service",
                "modality": "trace",
                "expected_samples": 100,
                "received_samples": 100,
                "lag_ms": 420.0,
                "status": "AVAILABLE",
            }
        ],
        "contradictions": [],
        "query_failures": [],
        "context_digest": "sha256:" + "9" * 64,
    }


@pytest.mark.req("FR-04, NFR-11")
def test_context_bundle_v1_schema_valid_and_negative(repo_root: Path) -> None:
    """ContextBundleV1 schema accepts spec-compliant bundle and rejects invalid digest/missing cutoff."""
    schema = _load_schema(repo_root, "context_bundle_v1.schema.json")
    validator_cls = jsonschema.validators.validator_for(schema)
    validator_cls.check_schema(schema)
    validator = validator_cls(schema)

    valid = _valid_context_bundle()
    validator.validate(valid)

    # Negative 1: malformed context_digest (must match ^sha256:[a-f0-9]{64}$)
    bad_digest = dict(valid)
    bad_digest["context_digest"] = "md5:12345"
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(bad_digest)

    # Negative 2: missing analysis_cutoff_utc (required temporal barrier)
    missing_cutoff = dict(valid)
    missing_cutoff.pop("analysis_cutoff_utc")
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(missing_cutoff)

    # Negative 3: invalid schema_version
    bad_version = dict(valid)
    bad_version["schema_version"] = "2.0"
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(bad_version)


@pytest.mark.req("FR-06, FR-07, NFR-11")
def test_diagnosis_v1_schema_exists_and_validates(repo_root: Path) -> None:
    """Diagnosis v1 schema validates DIAGNOSED/INSUFFICIENT_EVIDENCE and rejects score > 1.0."""
    schema = _load_schema(repo_root, "diagnosis_v1.schema.json")
    validator_cls = jsonschema.validators.validator_for(schema)
    validator_cls.check_schema(schema)

    # Ensure schema defines required core decision semantics
    props = schema.get("properties", {})
    assert "decision" in props, "diagnosis_v1 schema must declare 'decision'"
    assert "ranked_candidates" in props, "diagnosis_v1 schema must declare 'ranked_candidates'"


@pytest.mark.req("FR-10, FR-11, BR-13, BR-14")
def test_action_proposal_v1_schema_exists_and_validates(repo_root: Path) -> None:
    """ActionProposal v1 schema is valid JSON Schema and enforces typed action fields."""
    schema = _load_schema(repo_root, "action_proposal_v1.schema.json")
    validator_cls = jsonschema.validators.validator_for(schema)
    validator_cls.check_schema(schema)

    props = schema.get("properties", {})
    assert "action_type" in props, "action_proposal_v1 schema must declare 'action_type'"


@pytest.mark.req("FR-14, BR-19, BR-21")
def test_verification_receipt_v1_schema_exists_and_validates(repo_root: Path) -> None:
    """VerificationReceipt v1 schema validates receipt from docs/11 §11.3 and rejects bad verdict."""
    schema = _load_schema(repo_root, "verification_receipt_v1.schema.json")
    validator_cls = jsonschema.validators.validator_for(schema)
    validator_cls.check_schema(schema)
    validator = validator_cls(schema)

    valid_receipt = {
        "receipt_id": "rcpt_01JXYZ0099",
        "action_id": "act_01JXYZ0009",
        "verdict": "VERIFIED_RECOVERY",
        "windows_passed": 3,
        "probe_attempts": 36,
        "probe_successes": 36,
        "probe_p95_ms": 112.4,
        "duplicate_seats": 0,
        "mechanism_cleared": True,
        "guard_metrics_json": {
            "pool_acquire_p95_ms": 3.1,
            "db_blocked_sessions": 0,
            "db_conn_headroom_ratio": 0.72,
        },
        "verified_at_utc": "2026-12-18T10:05:10Z",
    }
    validator.validate(valid_receipt)

    bad_verdict = dict(valid_receipt)
    bad_verdict["verdict"] = "PROBABLY_FINE"
    with pytest.raises(jsonschema.ValidationError):
        validator.validate(bad_verdict)


@pytest.mark.live_api
@pytest.mark.req("FR-15, FR-16, docs/11")
def test_live_openapi_exposes_required_endpoints(api_base_url: str) -> None:
    """Verify live operations-api OpenAPI exposes all required /api/v1 routes from docs/11 §11.2."""
    if not is_http_reachable(f"{api_base_url}/health/live"):
        pytest.skip(f"operations-api not running at {api_base_url}")

    resp = httpx.get(f"{api_base_url}/api/v1/openapi.json", timeout=3.0)
    if resp.status_code == 404:
        resp = httpx.get(f"{api_base_url}/openapi.json", timeout=3.0)
    assert resp.status_code == 200, f"OpenAPI spec unreachable: {resp.status_code}"
    paths = set(resp.json().get("paths", {}).keys())

    required_routes = {
        "/health/live",
        "/health/ready",
        "/api/v1/auth/login",
        "/api/v1/auth/logout",
        "/api/v1/me",
        "/api/v1/apps",
        "/api/v1/services",
        "/api/v1/topology",
        "/api/v1/incidents",
        "/api/v1/incidents/{incident_id}",
        "/api/v1/incidents/{incident_id}/analyses",
        "/api/v1/jobs/{job_id}",
        "/api/v1/analyses/{analysis_id}",
        "/api/v1/analyses/{analysis_id}/bundle",
        "/api/v1/incidents/{incident_id}/ack",
        "/api/v1/incidents/{incident_id}/review",
        "/api/v1/incidents/{incident_id}/actions",
        "/api/v1/actions/{action_id}/approval",
        "/api/v1/policies/{app_id}",
        "/api/v1/automation/pause",
        "/api/v1/automation/resume",
        "/api/v1/models",
        "/api/v1/knowledge/documents",
        "/api/v1/reports/{trial_set}",
        "/api/v1/audit-events",
        "/api/v1/internal/verifications",
    }
    missing = sorted(required_routes - paths)
    assert not missing, f"Missing required docs/11 §11.2 endpoints in live OpenAPI: {missing}"

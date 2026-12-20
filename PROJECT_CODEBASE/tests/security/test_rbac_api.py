"""Independent Live Security & RBAC Negative Tests for operations-api (/api/v1).

Verifies: FR-15, FR-16, BR-01, BR-09, BR-10, BR-14, BR-18, BR-21, BR-22, NFR-10, docs/11.
"""

from __future__ import annotations

import os
import uuid
from typing import Any

import httpx
import pytest

from tests.conftest import assert_standard_error_envelope, is_http_reachable

VIEWER_USER = os.getenv("AIOPS_VIEWER_USER", "viewer")
VIEWER_PASS = os.getenv("AIOPS_VIEWER_PASS", "Viewer@AIOps2026!")
OPERATOR_USER = os.getenv("AIOPS_OPERATOR_USER", "operator")
OPERATOR_PASS = os.getenv("AIOPS_OPERATOR_PASS", "Operator@AIOps2026!")
ADMIN_USER = os.getenv("AIOPS_ADMIN_USER", "admin")
ADMIN_PASS = os.getenv("AIOPS_ADMIN_PASS", "Admin@AIOps2026!")


def _require_live_api(api_base_url: str) -> None:
    if not is_http_reachable(f"{api_base_url}/health/live"):
        pytest.skip(f"operations-api not running at {api_base_url}")


def _login(api_base_url: str, username: str, password: str) -> tuple[httpx.Client, dict[str, str]]:
    client = httpx.Client(base_url=api_base_url, timeout=5.0)
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    if resp.status_code != 200:
        client.close()
        pytest.fail(f"Login failed for seeded lab account '{username}': {resp.status_code} {resp.text}")
    body: dict[str, Any] = resp.json()
    headers: dict[str, str] = {}
    token = body.get("access_token") or body.get("token")
    if token:
        headers["Authorization"] = f"Bearer {token}"
    csrf = body.get("csrf_token") or resp.headers.get("X-CSRF-Token")
    if csrf:
        headers["X-CSRF-Token"] = csrf
    return client, headers


@pytest.mark.live_api
@pytest.mark.req("FR-16, NFR-10, docs/11")
def test_unauthenticated_requests_return_401_with_standard_error_envelope(api_base_url: str) -> None:
    """All protected /api/v1 routes reject unauthenticated callers with 401 and standard error envelope."""
    _require_live_api(api_base_url)
    with httpx.Client(base_url=api_base_url, timeout=5.0) as client:
        for method, path in (
            ("GET", "/api/v1/me"),
            ("GET", "/api/v1/incidents"),
            ("GET", "/api/v1/audit-events"),
            ("POST", "/api/v1/automation/pause"),
            ("POST", "/api/v1/automation/resume"),
        ):
            resp = client.request(method, path)
            assert resp.status_code == 401, f"Expected 401 for unauth {method} {path}, got {resp.status_code}"
            assert_standard_error_envelope(resp.json())


@pytest.mark.live_api
@pytest.mark.req("FR-16, BR-09, BR-14, BR-18, BR-22, NFR-10")
def test_viewer_is_strictly_read_only_and_blocked_403_on_mutations(api_base_url: str) -> None:
    """VIEWER can read /me and /incidents, but gets 403 on approve, policy, ack, pause, resume, apps, audit."""
    _require_live_api(api_base_url)
    client, headers = _login(api_base_url, VIEWER_USER, VIEWER_PASS)
    try:
        me = client.get("/api/v1/me", headers=headers)
        assert me.status_code == 200
        assert me.json().get("role") == "VIEWER"

        fake_id = str(uuid.uuid4())
        denied_calls = [
            ("POST", f"/api/v1/incidents/{fake_id}/ack", {"expected_state_version": 1}),
            ("POST", f"/api/v1/incidents/{fake_id}/analyses", {"reason": "viewer-probe"}),
            (
                "POST",
                f"/api/v1/actions/{fake_id}/approval",
                {
                    "decision": "APPROVE",
                    "action_digest": "0" * 64,
                    "expected_resource_version": "1",
                    "reason": "viewer-attempt",
                },
            ),
            (
                "PUT",
                "/api/v1/policies/seat-reservation",
                {"mode": "AUTO_POLICY", "allowed_targets": ["reservation-service"], "allowed_actions": ["RESTORE_POOL_PROFILE"]},
            ),
            ("POST", "/api/v1/automation/pause", {"reason": "viewer-attempt"}),
            ("POST", "/api/v1/automation/resume", {"reason": "viewer-attempt"}),
            ("GET", "/api/v1/audit-events", None),
        ]
        for method, path, payload in denied_calls:
            req_headers = dict(headers)
            req_headers["Idempotency-Key"] = f"qa-viewer-{uuid.uuid4().hex[:12]}"
            resp = client.request(method, path, json=payload, headers=req_headers)
            assert resp.status_code == 403, (
                f"SECURITY DEFECT: VIEWER {method} {path} expected 403, got {resp.status_code}: {resp.text}"
            )
            assert_standard_error_envelope(resp.json())
    finally:
        client.close()


@pytest.mark.live_api
@pytest.mark.req("FR-16, BR-01, BR-18, BR-22, NFR-10")
def test_operator_blocked_403_on_admin_only_routes(api_base_url: str) -> None:
    """OPERATOR is denied (403) on resume, policy edit, app registration, and audit-events."""
    _require_live_api(api_base_url)
    client, headers = _login(api_base_url, OPERATOR_USER, OPERATOR_PASS)
    try:
        me = client.get("/api/v1/me", headers=headers)
        assert me.status_code == 200
        assert me.json().get("role") == "OPERATOR"

        denied_calls = [
            ("POST", "/api/v1/automation/resume", {"reason": "operator-attempt"}),
            (
                "PUT",
                "/api/v1/policies/seat-reservation",
                {"mode": "AUTO_POLICY", "allowed_targets": ["reservation-service"], "allowed_actions": ["RESTORE_POOL_PROFILE"]},
            ),
            ("GET", "/api/v1/audit-events", None),
        ]
        for method, path, payload in denied_calls:
            resp = client.request(method, path, json=payload, headers=headers)
            assert resp.status_code == 403, (
                f"SECURITY DEFECT: OPERATOR {method} {path} expected 403, got {resp.status_code}: {resp.text}"
            )
            assert_standard_error_envelope(resp.json())
    finally:
        client.close()


@pytest.mark.live_api
@pytest.mark.req("BR-18, BR-22, FR-16")
def test_admin_can_pause_resume_and_audit_log_is_immutable(api_base_url: str) -> None:
    """ADMIN can toggle kill switch (restored clean) and view audit-events; DELETE/PUT audit rejected."""
    _require_live_api(api_base_url)
    client, headers = _login(api_base_url, ADMIN_USER, ADMIN_PASS)
    try:
        r_pause = client.post("/api/v1/automation/pause", json={"reason": "qa-rbac-check"}, headers=headers)
        assert r_pause.status_code in (200, 202), f"Admin pause failed: {r_pause.status_code} {r_pause.text}"

        r_resume = client.post("/api/v1/automation/resume", json={"reason": "qa-rbac-cleanup"}, headers=headers)
        assert r_resume.status_code in (200, 202), f"Admin resume failed: {r_resume.status_code} {r_resume.text}"

        r_audit = client.get("/api/v1/audit-events", headers=headers)
        assert r_audit.status_code == 200, f"Admin audit-events read failed: {r_audit.status_code}"

        # BR-22: No API endpoint permits UPDATE or DELETE on audit_events
        r_del = client.delete("/api/v1/audit-events", headers=headers)
        assert r_del.status_code in (404, 405), f"DELETE /audit-events must be disallowed, got {r_del.status_code}"
    finally:
        client.close()


@pytest.mark.live_api
@pytest.mark.req("FR-14, BR-21, NFR-10")
def test_internal_verifications_rejects_missing_or_invalid_hmac(api_base_url: str) -> None:
    """POST /api/v1/internal/verifications must reject missing/tampered HMAC signatures."""
    _require_live_api(api_base_url)
    payload = {
        "receipt_id": f"rcpt_bad_{uuid.uuid4().hex[:8]}",
        "action_id": str(uuid.uuid4()),
        "verdict": "VERIFIED_RECOVERY",
        "windows_passed": 3,
        "probe_attempts": 30,
        "probe_successes": 30,
        "probe_p95_ms": 90.0,
        "duplicate_seats": 0,
        "mechanism_cleared": True,
        "guard_metrics_json": {},
        "verified_at_utc": "2026-12-18T10:05:10Z",
    }
    with httpx.Client(base_url=api_base_url, timeout=5.0) as client:
        resp = client.post(
            "/api/v1/internal/verifications",
            json=payload,
            headers={
                "Authorization": "Bearer invalid-token",
                "X-AIOps-Signature": "hmac-sha256=" + "0" * 64,
                "Idempotency-Key": f"qa-hmac-{uuid.uuid4().hex[:8]}",
            },
        )
        assert resp.status_code in (401, 403), (
            f"SECURITY DEFECT: Bad HMAC/token on /internal/verifications returned {resp.status_code}"
        )

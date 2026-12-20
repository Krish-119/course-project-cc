"""Independent Behavioral Tests Exercising Real Production Platform Modules.

Directly invokes production functions (zero mocks for core logic) to verify cross-module
compatibility and exact spec adherence across:
- shared.security <-> verifier.hmac_signing (FR-14, BR-21)
- policy.pool_budget & policy.planner (FR-10, FR-11, BR-13..BR-20, NFR-05)
- context.span_math & worker.graph.dependency (FR-04, FR-05)
- ranking.schema 18-d canonical feature alignment (FR-06, BR-24)
- api.main ASGI unauthenticated 401 & OpenAPI route verification (FR-16, docs/11)
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from experiments.evaluator.leakage_audit import EXPECTED_18_FEATURES


@pytest.mark.req("FR-14, BR-21, ADR-09")
def test_cross_module_hmac_verifier_and_shared_are_byte_compatible() -> None:
    """Receipts signed by recovery-verifier (verifier.hmac_signing) MUST verify cleanly
    under operations-api (shared.security.verify_hmac_sha256), and tampering MUST fail."""
    from shared.models import canonical_json_bytes as shared_canonical
    from shared.security import verify_hmac_sha256
    from verifier.hmac_signing import sign_receipt, verify_receipt_signature

    secret = "qa-cross-module-hmac-secret-2026"
    payload = {
        "receipt_id": "rcpt_qa_001",
        "action_id": "act_qa_001",
        "verdict": "VERIFIED_RECOVERY",
        "windows_passed": 3,
        "probe_attempts": 36,
        "probe_successes": 36,
        "probe_p95_ms": 98.4,
        "duplicate_seats": 0,
        "mechanism_cleared": True,
        "guard_metrics_json": {"db_blocked_sessions": 0, "pool_acquire_p95_ms": 2.8},
        "verified_at_utc": "2026-12-18T10:05:10Z",
    }

    raw_bytes, hex_sig, header_val = sign_receipt(payload, secret)
    assert raw_bytes == shared_canonical(payload), "Canonical JSON serialization diverged between verifier and shared!"
    assert header_val == f"hmac-sha256={hex_sig}"
    assert verify_receipt_signature(payload, header_val, secret) is True
    assert verify_hmac_sha256(raw_bytes, header_val, secret) is True

    tampered = dict(payload)
    tampered["duplicate_seats"] = 2
    tampered_bytes = shared_canonical(tampered)
    assert verify_receipt_signature(tampered, header_val, secret) is False
    assert verify_hmac_sha256(tampered_bytes, header_val, secret) is False


@pytest.mark.req("FR-11, BR-13, docs/13 §13.2")
def test_real_policy_pool_budget_boundaries_and_disqualifications() -> None:
    """Directly test production policy.evaluate_pool_budget at 85/100 pass, 86/100 fail,
    unbounded overflow (<0), and unknown external clients."""
    from policy import PoolClientBudget, evaluate_pool_budget

    # (2 + 1 + 1) * 1 * (10 + 5) = 60; (1 + 0 + 1) * 1 * (5 + 3) = 16; + 3 + 6 = 85
    clients = [
        PoolClientBudget(
            service_name="reservation-service",
            max_replicas=2,
            max_surge=1,
            terminating_pods=1,
            workers=1,
            pool_size=10,
            max_overflow=5,
        ),
        PoolClientBudget(
            service_name="availability-service",
            max_replicas=1,
            max_surge=0,
            terminating_pods=1,
            workers=1,
            pool_size=5,
            max_overflow=3,
        ),
    ]
    res_pass = evaluate_pool_budget(
        pg_max_connections=100, clients=clients, monitoring_reserve=3, ops_reserve=6
    )
    assert res_pass.passed is True
    assert res_pass.c_demand == 85
    assert res_pass.rejection_reason is None

    res_fail = evaluate_pool_budget(
        pg_max_connections=100, clients=clients, monitoring_reserve=3, ops_reserve=7
    )
    assert res_fail.passed is False
    assert res_fail.c_demand == 86
    assert res_fail.rejection_reason == "POOL_BUDGET_EXCEEDED"

    # Negative max_overflow MUST fail
    unbounded = [
        PoolClientBudget(
            service_name="reservation-service",
            max_replicas=1,
            max_surge=0,
            terminating_pods=1,
            workers=1,
            pool_size=4,
            max_overflow=-1,
        )
    ]
    res_unb = evaluate_pool_budget(pg_max_connections=100, clients=unbounded)
    assert res_unb.passed is False
    assert "UNBOUNDED_OVERFLOW" in (res_unb.rejection_reason or "")

    # Unknown external clients MUST fail
    res_unk = evaluate_pool_budget(
        pg_max_connections=100, clients=clients, monitoring_reserve=3, ops_reserve=5, has_unknown_clients=True
    )
    assert res_unk.passed is False
    assert "UNKNOWN_CLIENTS" in (res_unk.rejection_reason or "")


@pytest.mark.req("FR-10, BR-13, BR-14, BR-15, BR-17, BR-18, NFR-05")
def test_real_policy_planner_modes_expiry_killswitch_and_zero_write_safety() -> None:
    """Directly test production policy.evaluate_remediation for M1, M3 (approval-only),
    M4 (F3 zero-write), M5 (F4 abstain), BR-17 expiry, and BR-18 kill switch."""
    from policy import (
        ActionState,
        ActionType,
        DiagnosisInput,
        MechanismId,
        PolicyMode,
        PolicyRecord,
        PoolClientBudget,
        PoolProfileSpec,
        TargetState,
        evaluate_remediation,
    )

    now = datetime(2026, 12, 18, 10, 0, 0, tzinfo=timezone.utc)
    active_auto = PolicyRecord(
        policy_id="pol-1",
        app_id="seat-reservation",
        mode=PolicyMode.AUTO_POLICY,
        allowed_targets=["reservation-service", "availability-service"],
        allowed_actions=[
            "RESTORE_POOL_PROFILE",
            "ROLLBACK_IMAGE_DIGEST",
            "CONTROLLED_ROLLING_RESTART",
        ],
        expires_at_utc=now + timedelta(hours=1),
    )
    target = TargetState(
        namespace="app-workload",
        workload_name="reservation-service",
        k8s_uid="uid-res-01",
        resource_version="48291",
        current_image_digest="aiops-local/reservation-service:v1.0.0",
        current_pool_profile="prof-small-2",
        current_configmap_name="reservation-pool-small",
    )
    approved_profile = PoolProfileSpec(
        profile_id="prof-default-10",
        configmap_name="reservation-pool-default",
        pool_size=10,
        max_overflow=5,
        pool_timeout_s=5.0,
        is_approved=True,
    )
    safe_clients = [
        PoolClientBudget(
            service_name="reservation-service",
            max_replicas=1,
            max_surge=1,
            terminating_pods=1,
            workers=1,
            pool_size=10,
            max_overflow=5,
        )
    ]
    m1_diag = DiagnosisInput(
        incident_id="inc-1",
        analysis_id="ana-1",
        decision="DIAGNOSED",
        component_uid="reservation-service",
        failure_mechanism=MechanismId.M1_CLIENT_POOL_EXHAUSTION,
        pg_blocked_sessions=0,
    )

    # 1. Valid M1 in unexpired AUTO_POLICY -> AUTHORIZED with write permitted
    r_ok = evaluate_remediation(
        diagnosis=m1_diag,
        policy=active_auto,
        target=target,
        now_utc=now,
        approved_pool_profile=approved_profile,
        pg_max_connections=100,
        pool_clients=safe_clients,
    )
    assert r_ok.outcome == "AUTHORIZED"
    assert r_ok.k8s_write_permitted is True
    assert r_ok.proposal is not None and r_ok.proposal.action_type == ActionType.RESTORE_POOL_PROFILE
    assert r_ok.proposal.pool_budget_json is not None

    # 2. BR-17: Expired AUTO_POLICY -> downgrades to RECOMMEND, 0 writes
    expired_policy = active_auto.model_copy(update={"expires_at_utc": now - timedelta(seconds=5)})
    r_exp = evaluate_remediation(
        diagnosis=m1_diag,
        policy=expired_policy,
        target=target,
        now_utc=now,
        approved_pool_profile=approved_profile,
        pg_max_connections=100,
        pool_clients=safe_clients,
    )
    assert r_exp.policy_expired is True
    assert r_exp.effective_mode == PolicyMode.RECOMMEND
    assert r_exp.k8s_write_permitted is False

    # 3. BR-18: Global kill switch -> 0 writes
    r_paused = evaluate_remediation(
        diagnosis=m1_diag,
        policy=active_auto,
        target=target,
        automation_paused=True,
        now_utc=now,
        approved_pool_profile=approved_profile,
        pg_max_connections=100,
        pool_clients=safe_clients,
    )
    assert r_paused.automation_paused is True
    assert r_paused.k8s_write_permitted is False

    # 4. BR-14/BR-15: M3 in AUTO_POLICY MUST STILL require HUMAN_APPROVAL (never auto-written)
    m3_diag = DiagnosisInput(
        incident_id="inc-m3",
        analysis_id="ana-m3",
        decision="DIAGNOSED",
        component_uid="reservation-service",
        failure_mechanism=MechanismId.M3_TRANSIENT_RESOURCE_STALL,
    )
    r_m3 = evaluate_remediation(diagnosis=m3_diag, policy=active_auto, target=target, now_utc=now)
    assert r_m3.k8s_write_permitted is False
    assert r_m3.proposal is not None
    assert r_m3.proposal.state == ActionState.PROPOSED_AWAITING_APPROVAL
    assert r_m3.proposal.requires_human_approval is True

    # 5. NFR-05: F3 (M4 DB lock) MUST ESCALATE with 0 writes
    m4_diag = DiagnosisInput(
        incident_id="inc-f3",
        analysis_id="ana-f3",
        decision="DIAGNOSED",
        component_uid="app-postgres",
        failure_mechanism=MechanismId.M4_DB_LOCK_CONTENTION,
        pg_blocked_sessions=5,
    )
    r_f3 = evaluate_remediation(diagnosis=m4_diag, policy=active_auto, target=target, now_utc=now)
    assert r_f3.outcome == "ESCALATE"
    assert r_f3.k8s_write_permitted is False

    # 6. BR-12 / NFR-05: F4 (INSUFFICIENT_EVIDENCE) MUST ABSTAIN with 0 writes and no proposal
    f4_diag = DiagnosisInput(
        incident_id="inc-f4",
        analysis_id="ana-f4",
        decision="INSUFFICIENT_EVIDENCE",
        component_uid=None,
        failure_mechanism=MechanismId.M5_AMBIGUOUS_DEPENDENCY_PATH,
        abstention_reasons=["AMBIGUOUS_PATH_MISSING_SERVER_SPAN"],
    )
    r_f4 = evaluate_remediation(diagnosis=f4_diag, policy=active_auto, target=target, now_utc=now)
    assert r_f4.outcome == "ABSTAIN"
    assert r_f4.proposal is None
    assert r_f4.k8s_write_permitted is False


@pytest.mark.req("FR-04, FR-05, docs/05 §5.3")
def test_real_context_span_math_and_networkx_dampening() -> None:
    """Directly invoke production context.span_math and worker.graph.dependency."""
    from context.span_math import SpanRecord, analyze_traces, compute_span_self_time
    from worker.graph.dependency import build_observed_digraph, compute_propagation_dampening

    parent = SpanRecord("t1", "p1", None, "booking-gateway", "POST /reservations", "SERVER", 0.0, 100.0)
    c1 = SpanRecord("t1", "c1", "p1", "booking-gateway", "call_a", "CLIENT", 10.0, 60.0)
    c2 = SpanRecord("t1", "c2", "p1", "booking-gateway", "call_b", "CLIENT", 30.0, 80.0)
    self_ms, wait_ratio = compute_span_self_time(parent, [c1, c2])
    assert self_ms == pytest.approx(30.0)
    assert wait_ratio == pytest.approx(0.70)

    # Missing server span test (F4)
    f4_traces = {
        f"trace_{i}": [
            SpanRecord(f"trace_{i}", f"gw_{i}", None, "booking-gateway", "POST /reservations", "SERVER", 0.0, 1500.0, is_error=True),
            SpanRecord(
                f"trace_{i}",
                f"cl_{i}",
                f"gw_{i}",
                "booking-gateway",
                "HTTP POST",
                "CLIENT",
                5.0,
                1495.0,
                is_error=True,
                attributes={"peer.service": "reservation-service"},
            ),
        ]
        for i in range(5)
    }
    summaries, edges = analyze_traces(f4_traces)
    assert summaries["booking-gateway"].missing_server_span_rate == pytest.approx(1.0)
    assert any(e.server_state == "UNKNOWN_SERVER_STATE" for e in edges)

    # NetworkX dampening test matching docs/05 §5.3 Step 3 exact numeric example
    g = build_observed_digraph(
        components=[
            {"component_uid": "booking-gateway", "component_type": "service"},
            {"component_uid": "reservation-service", "component_type": "service"},
        ],
        edges=[
            {
                "caller": "booking-gateway",
                "callee": "reservation-service",
                "sample_count": 50,
                "error_count": 20,
                "mean_wait_ratio": 0.96,
                "missing_server_span_rate": 0.0,
            }
        ],
    )
    damp = compute_propagation_dampening(g, {"booking-gateway": 0.2, "reservation-service": 8.4})
    assert damp["booking-gateway"] == pytest.approx(0.184, abs=1e-4)
    assert damp["reservation-service"] == pytest.approx(1.0, abs=1e-4)


@pytest.mark.req("FR-06, ADR-03, BR-24")
def test_real_ranking_18d_feature_schema_matches_canonical_spec() -> None:
    """Production ranking.schema.FEATURE_NAMES_V1 must exactly match the 18 leak-free spec features."""
    from ranking.schema import FEATURE_NAMES_V1

    assert tuple(FEATURE_NAMES_V1) == EXPECTED_18_FEATURES


@pytest.mark.req("FR-16, BR-14, BR-18, BR-22, NFR-10, docs/11 §11.1-11.2")
def test_real_operations_api_asgi_routes_rbac_csrf_and_error_envelopes() -> None:
    """Exercise real FastAPI app (api.main.app) via ASGI for all 26 docs/11 routes,
    unauth 401, VIEWER 403, OPERATOR 403, CSRF 403, and bad HMAC rejection."""
    import uuid
    from fastapi.testclient import TestClient

    from api.deps import get_db
    from api.main import create_app
    from shared.config import get_settings
    from shared.security import create_access_token
    from tests.conftest import assert_standard_error_envelope

    test_app = create_app()
    routes = set(test_app.openapi().get("paths", {}).keys())
    for required in (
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
    ):
        assert required in routes, f"Missing required docs/11 route '{required}' in api.main.app OpenAPI"

    viewer_uid = str(uuid.uuid4())
    operator_uid = str(uuid.uuid4())
    users_by_id = {
        viewer_uid: {"user_id": viewer_uid, "username": "viewer", "role": "VIEWER", "is_active": True},
        operator_uid: {"user_id": operator_uid, "username": "operator", "role": "OPERATOR", "is_active": True},
    }

    class _StubDB:
        def __init__(self) -> None:
            self.audit_rows: list[tuple] = []

        async def fetchrow(self, query: str, *args):
            if "FROM users WHERE user_id" in query:
                return users_by_id.get(str(args[0]))
            return None

        async def execute(self, query: str, *args):
            if "INSERT INTO audit_events" in query:
                self.audit_rows.append(args)
            return "INSERT 0 1"

    stub_db = _StubDB()
    test_app.dependency_overrides[get_db] = lambda: stub_db
    settings = get_settings()

    viewer_tok = create_access_token(
        user_id=viewer_uid, username="viewer", role="VIEWER", secret=settings.jwt_secret
    )
    operator_tok = create_access_token(
        user_id=operator_uid, username="operator", role="OPERATOR", secret=settings.jwt_secret
    )

    client = TestClient(test_app, raise_server_exceptions=False)
    assert client.get("/health/live").status_code == 200

    # 1. Unauthenticated -> 401 + standard error envelope
    for method, path in (
        ("GET", "/api/v1/me"),
        ("POST", "/api/v1/automation/pause"),
        ("GET", "/api/v1/audit-events"),
    ):
        resp = client.request(method, path)
        assert resp.status_code == 401, f"Expected 401 on unauth {method} {path}, got {resp.status_code}"
        assert_standard_error_envelope(resp.json())

    # 2. VIEWER -> 403 on mutations & audit-events + audit event recorded
    v_hdr = {"Authorization": f"Bearer {viewer_tok}", "Idempotency-Key": "qa-asgi-v1"}
    fake_id = str(uuid.uuid4())
    for method, path, body in (
        ("POST", "/api/v1/automation/pause", {"reason": "viewer-test"}),
        ("POST", "/api/v1/automation/resume", {"reason": "viewer-test"}),
        ("PUT", "/api/v1/policies/seat-reservation", {"mode": "AUTO_POLICY"}),
        ("POST", f"/api/v1/incidents/{fake_id}/ack", {"expected_state_version": 1}),
        ("POST", f"/api/v1/actions/{fake_id}/approval", {"decision": "APPROVE"}),
        ("GET", "/api/v1/audit-events", None),
    ):
        resp = client.request(method, path, json=body, headers=v_hdr)
        assert resp.status_code == 403, f"VIEWER {method} {path} expected 403, got {resp.status_code}: {resp.text}"
        assert_standard_error_envelope(resp.json())
    assert len(stub_db.audit_rows) >= 6, "BR-22 DEFECT: RBAC denials must append audit_events!"

    # 3. OPERATOR -> 403 on ADMIN-only routes
    o_hdr = {"Authorization": f"Bearer {operator_tok}"}
    for method, path, body in (
        ("POST", "/api/v1/automation/resume", {"reason": "op-test"}),
        ("PUT", "/api/v1/policies/seat-reservation", {"mode": "AUTO_POLICY"}),
        ("GET", "/api/v1/audit-events", None),
    ):
        resp = client.request(method, path, json=body, headers=o_hdr)
        assert resp.status_code == 403, f"OPERATOR {method} {path} expected 403, got {resp.status_code}: {resp.text}"
        assert_standard_error_envelope(resp.json())

    # 4. Cookie-authenticated mutation WITHOUT X-CSRF-Token -> 403 CSRF_TOKEN_INVALID
    client.cookies.set(settings.cookie_name, operator_tok)
    client.cookies.set(settings.csrf_cookie_name, "csrf-secret-123")
    csrf_resp = client.post("/api/v1/automation/pause", json={"reason": "no-csrf"})
    assert csrf_resp.status_code == 403
    assert csrf_resp.json()["error"]["code"] == "CSRF_TOKEN_INVALID"
    client.cookies.clear()

    # 5. Internal verifier endpoint rejects bad HMAC signature on a schema-valid receipt
    hmac_resp = client.post(
        "/api/v1/internal/verifications",
        json={
            "receipt_id": "rcpt_qa_bad_hmac",
            "action_id": fake_id,
            "verdict": "VERIFIED_RECOVERY",
            "windows_passed": 3,
            "probe_attempts": 30,
            "probe_successes": 30,
            "probe_p95_ms": 95.0,
            "duplicate_seats": 0,
            "mechanism_cleared": True,
            "guard_metrics_json": {},
            "verified_at_utc": "2026-12-18T10:05:10Z",
        },
        headers={
            "Authorization": f"Bearer {settings.verifier_service_token}",
            "X-AIOps-Signature": "hmac-sha256=" + "0" * 64,
            "Idempotency-Key": "qa-bad-hmac",
        },
    )
    assert hmac_resp.status_code in (401, 403), (
        f"Expected 401/403 on bad HMAC, got {hmac_resp.status_code}: {hmac_resp.text}"
    )
    assert_standard_error_envelope(hmac_resp.json())

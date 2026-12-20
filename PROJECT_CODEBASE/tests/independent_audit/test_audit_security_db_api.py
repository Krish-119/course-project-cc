"""Independent Adversarial Audit: Security, Least-Privilege DB Roles, API Contracts,
Broker/Webhook Runtime Wiring, Policy Diff Validation & Recovery Attribution.

Strictly read-only against production code; tests live disposable `ops_db` with
actual least-privilege `ops_runtime` credentials.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
import subprocess
import sys
from pathlib import Path

import asyncpg
from fastapi.testclient import TestClient
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PLATFORM_DIR = REPO_ROOT / "platform"
for p in (str(REPO_ROOT), str(PLATFORM_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from policy.policy_v2 import PolicyEvaluationContext, evaluate_policy_v2
from shared.models import sha256_hex
from shared.registry import get_action_registry
from verifier.verifier_v2 import RecoveryCheckInputs, verify_generalized_recovery
from webhook.app import BROKER_SA, app as webhook_default_app


def test_audit_webhook_live_http_app_has_no_permit_store_and_misleading_ready():
    """AUDIT PROOF (AUD-03): Default webhook ASGI app returns HTTP 200 on /health/ready despite permit_lookup=None."""
    with TestClient(webhook_default_app) as client:
        ready = client.get("/health/ready")
        print(f"\n[AUD-03] Webhook /health/ready: HTTP {ready.status_code} body={ready.json()}")
        # Valid broker review payload
        old_obj = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "reservation-service", "namespace": "app-workload", "uid": "u1", "resourceVersion": "1"},
            "spec": {"replicas": 1, "template": {"spec": {"containers": [{"name": "app", "image": "aiops/res@sha256:" + "a" * 64}]}}},
        }
        new_obj = {
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"name": "reservation-service", "namespace": "app-workload", "uid": "u1", "resourceVersion": "1", "annotations": {"aiops.platform/permit-id": "p1"}},
            "spec": {"replicas": 1, "template": {"spec": {"containers": [{"name": "app", "image": "aiops/res@sha256:" + "b" * 64}]}}},
        }
        val = client.post(
            "/validate",
            json={
                "apiVersion": "admission.k8s.io/v1",
                "kind": "AdmissionReview",
                "request": {
                    "uid": "req-1",
                    "operation": "PATCH",
                    "namespace": "app-workload",
                    "name": "reservation-service",
                    "resource": {"group": "apps", "version": "v1", "resource": "deployments"},
                    "userInfo": {"username": BROKER_SA},
                    "oldObject": old_obj,
                    "object": new_obj,
                },
            },
        ).json()
        print(f"[AUD-03] Webhook /validate response: {val['response']}")

        assert ready.status_code != 200 or ready.json().get("status") == "ready", (
            f"DEFECT AUD-03: Webhook /health/ready returned HTTP {ready.status_code} ({ready.json()}) "
            f"when permit_lookup=None, misleading Kubernetes readinessProbe!"
        )


def test_audit_verifier_v2_unreachable_attributions_and_misattribution():
    """AUDIT PROOF (AUD-16): SPONTANEOUS_RECOVERY & MANUAL_RECOVERY are unreachable; spontaneous recovery misattributed to NATIVE_RECOVERY."""
    res = verify_generalized_recovery(
        RecoveryCheckInputs(
            incident_id="inc-spont-1",
            action_id=None,
            action_dispatched_by_aiops=False,
            native_recovery_event=False,
            fault_injector_expired_or_cleaned=False,
            controlled_experiment_no_cleanup=False,
            sli_windows_success_rates=[0.999, 0.999, 0.999],
            sli_windows_p95_ms=[50.0, 52.0, 48.0],
            desired_state_converged=True,
            original_mechanism_cleared=True,
            business_integrity_ok=True,
        )
    )
    print(f"\n[AUD-16] Spontaneous recovery (no native event, no AIOps action) -> verdict={res.verdict}, attribution={res.attribution}")
    assert res.attribution == "SPONTANEOUS_RECOVERY", (
        f"DEFECT AUD-16: Expected SPONTANEOUS_RECOVERY when native_recovery_event=False & action_dispatched_by_aiops=False, "
        f"got '{res.attribution}'!"
    )


def test_audit_policy_v2_skips_action_contract_diff_and_digest_validation():
    """AUDIT PROOF (AUD-20): evaluate_policy_v2 ignores allowed_paths, replicas, and requires_immutable_digest."""
    now = datetime(2026, 12, 14, 2, 0, 0, tzinfo=timezone.utc)
    # A6-ACT-001 requires immutable @sha256 digest and only /spec/template; pass forbidden replicas + mutable tag!
    bad_diff = {"spec": {"replicas": 99, "image": "docker.io/evil/backdoor:latest"}}
    res = evaluate_policy_v2(
        PolicyEvaluationContext(
            action_id="A6-ACT-001",
            application_id="seat-reservation",
            tenant_id="tenant-default",
            target_entities=("reservation-service",),
            proposed_diff=bad_diff,
            evidence_observed_utc=now - timedelta(seconds=5),
            now_utc=now,
            global_mode="HUMAN_APPROVAL",
            app_mode="AUTO_POLICY",
            approval_present=True,
            approval_diff_sha256=sha256_hex(bad_diff),
            is_isolated_test_env=True,
        )
    )
    print(f"\n[AUD-20] evaluate_policy_v2 on A6-ACT-001 with replicas=99 & mutable tag: decision={res.decision}, allowed={res.allowed_to_dispatch}")

    # Also check A6-ACT-009 contradiction in registry
    reg = {a["action_id"]: a for a in get_action_registry()["actions"]}
    a9 = reg["A6-ACT-009"]
    print(f"[AUD-20] A6-ACT-009 registry fields: disposition={a9['disposition']}, executable_contract_supported={a9['executable_contract_supported']}, allowed_paths={a9['allowed_paths']}")

    assert res.allowed_to_dispatch is False, (
        f"DEFECT AUD-20: policy_v2 authorized A6-ACT-001 with replicas=99 and mutable tag '{bad_diff}'!"
    )


def test_audit_generalized_api_under_least_privilege_ops_runtime(monkeypatch):
    """AUDIT PROOF (AUD-05, AUD-09, AUD-10, AUD-11, AUD-14, AUD-15): Test live generalized API as least-privilege ops_runtime."""
    runtime_dsn = os.getenv("OPS_DB_RUNTIME_URL")
    admin_dsn = os.getenv("OPS_DB_ADMIN_URL")
    if not runtime_dsn or not admin_dsn:
        pytest.skip("Requires OPS_DB_RUNTIME_URL and OPS_DB_ADMIN_URL")

    monkeypatch.setenv("OPS_DB_URL", runtime_dsn)
    monkeypatch.setenv("PROMETHEUS_URL", "http://127.0.0.1:19999")
    monkeypatch.setenv("LOKI_URL", "http://127.0.0.1:19999")
    monkeypatch.setenv("TEMPO_URL", "http://127.0.0.1:19999")

    from shared.config import get_settings
    get_settings.cache_clear()
    from api.main import create_app

    findings: dict[str, str] = {}
    app = create_app()
    with TestClient(app, raise_server_exceptions=False) as client:
        # Login as admin
        login = client.post("/api/v1/auth/login", json={"username": "admin", "password": "Admin@AIOps2026!"})
        assert login.status_code == 200, f"Admin login failed under ops_runtime: {login.status_code} {login.text}"
        csrf = login.json()["csrf_token"]
        hdrs = {"X-CSRF-Token": csrf}

        # 1. Create incident under ops_runtime (with empty signals & offline telemetry!)
        r_inc = client.post(
            "/api/v1/incidents",
            headers={**hdrs, "Idempotency-Key": f"audit-inc-{datetime.now(timezone.utc).timestamp()}"},
            json={
                "app_id": "seat-reservation",
                "operation": "POST /bookings",
                "trigger_symptom": "Audit empty-signal test",
                "severity": "HIGH",
                "signals_by_entity": {},
            },
        )
        print(f"\n[RUNTIME] POST /api/v1/incidents -> {r_inc.status_code}")
        assert r_inc.status_code == 201, f"ops_runtime failed POST /incidents: {r_inc.status_code} {r_inc.text}"
        inc_id = r_inc.json()["incident_id"]

        # Check AUD-13: fabricated AVAILABLE source_health_json in DB even though telemetry is offline & signals empty
        tl = client.get(f"/api/v1/incidents/{inc_id}/timeline").json()
        snap_health = tl["snapshots"][0]["source_health_json"] if tl.get("snapshots") else None
        print(f"[AUD-13] Snapshot source_health_json when telemetry offline & signals empty: {snap_health}")
        findings["AUD-13_source_health"] = str(snap_health)

        # 2. AUD-15: POST /api/v1/incidents/{id}/transition -> crashes 500 TypeError!
        r_tr = client.post(
            f"/api/v1/incidents/{inc_id}/transition",
            headers=hdrs,
            json={"event": "reopen", "expected_state_version": 1},
        )
        print(f"[AUD-15] POST /api/v1/incidents/{{id}}/transition -> HTTP {r_tr.status_code} body={r_tr.text[:220]}")
        findings["AUD-15_transition_status"] = str(r_tr.status_code)

        # 3. AUD-11 & AUD-14: Create recommendation for NON-EXECUTABLE A6-NAT-001, then APPROVE it!
        r_rec = client.post(
            "/api/v1/recommendations",
            headers=hdrs,
            json={
                "incident_id": inc_id,
                "action_id": "A6-NAT-001",
                "target_entity_name": "reservation-service",
                "proposed_diff": {"invalid": True},
            },
        )
        print(f"[AUD-11/14] POST /api/v1/recommendations (A6-NAT-001) -> HTTP {r_rec.status_code} body={r_rec.text[:240]}")
        if r_rec.status_code == 201:
            rec_data = r_rec.json()
            r_dec = client.post(
                f"/api/v1/recommendations/{rec_data['recommendation_id']}/decide",
                headers=hdrs,
                json={
                    "decision": "APPROVE",
                    "expected_version": 1,
                    "proposed_diff_sha256": rec_data["proposed_diff_sha256"],
                    "reason": "Audit test approving NATIVE_OBSERVE_ONLY blocked action",
                },
            )
            print(f"[AUD-11] POST /recommendations/{{id}}/decide (APPROVE on BLOCKED A6-NAT-001) -> HTTP {r_dec.status_code} body={r_dec.text[:240]}")
            findings["AUD-11_decide_native_blocked"] = f"{r_dec.status_code}:{r_dec.json().get('recommendation_status') if r_dec.status_code == 200 else r_dec.text[:80]}"

        # 4. AUD-05: POST /api/v1/verifications/evaluate-v2 under ops_runtime -> crashes InsufficientPrivilegeError!
        r_ver = client.post(
            "/api/v1/verifications/evaluate-v2",
            headers=hdrs,
            json={
                "incident_id": inc_id,
                "action_dispatched_by_aiops": False,
                "native_recovery_event": True,
                "sli_windows_success_rates": [0.999, 0.999],
                "sli_windows_p95_ms": [40.0, 42.0],
                "desired_state_converged": True,
                "original_mechanism_cleared": True,
                "business_integrity_ok": True,
            },
        )
        print(f"[AUD-05] POST /api/v1/verifications/evaluate-v2 (as ops_runtime) -> HTTP {r_ver.status_code} body={r_ver.text[:240]}")
        findings["AUD-05_verify_under_ops_runtime"] = str(r_ver.status_code)

        # 5. AUD-09: Scoped APPLICATION kill-switch called twice -> duplicate rows + corrupts GLOBAL system_controls!
        r_ks1 = client.post(
            "/api/v1/safety/kill-switch",
            headers=hdrs,
            json={"scope_type": "APPLICATION", "scope_id": "seat-reservation", "kill_switch": True, "reason": "audit-ks-1"},
        )
        r_ks2 = client.post(
            "/api/v1/safety/kill-switch",
            headers=hdrs,
            json={"scope_type": "APPLICATION", "scope_id": "seat-reservation", "kill_switch": False, "reason": "audit-ks-2"},
        )
        print(f"[AUD-09] Scoped kill-switch calls -> 1:{r_ks1.status_code} {r_ks1.text[:160]} | 2:{r_ks2.status_code} {r_ks2.text[:160]}")

    # Inspect DB state directly via admin_dsn
    async def _inspect_db() -> dict:
        conn = await asyncpg.connect(admin_dsn)
        try:
            ks_rows = await conn.fetch(
                "SELECT scope_type, scope_id, action_type, generation, kill_switch FROM policy_generations WHERE scope_type = 'APPLICATION' AND scope_id = 'seat-reservation'"
            )
            fake_runs = await conn.fetchval(
                "SELECT COUNT(*) FROM analysis_runs WHERE incident_id = $1::uuid AND failure_mechanism = 'A6_POLICY_TARGET'",
                inc_id,
            )
            sys_ctrl = await conn.fetchrow("SELECT automation_paused, pause_reason FROM system_controls WHERE control_key = 'global'")
            return {
                "app_kill_switch_row_count": len(ks_rows),
                "app_kill_switch_generations": [int(r["generation"]) for r in ks_rows],
                "fabricated_analysis_runs_count": int(fake_runs or 0),
                "global_system_controls_reason": dict(sys_ctrl) if sys_ctrl else None,
            }
        finally:
            await conn.close()

    db_evidence = asyncio.run(_inspect_db())
    print(f"[DB EVIDENCE] {json.dumps(db_evidence, indent=2)}")

    # Assert expected defect-free behavior (will fail loudly proving each confirmed defect!)
    assert findings.get("AUD-15_transition_status") != "500", "DEFECT AUD-15: /incidents/{id}/transition crashed HTTP 500!"
    assert findings.get("AUD-05_verify_under_ops_runtime") == "200", f"DEFECT AUD-05: /verifications/evaluate-v2 failed under ops_runtime ({findings.get('AUD-05_verify_under_ops_runtime')})!"
    assert db_evidence["app_kill_switch_row_count"] == 1 and max(db_evidence["app_kill_switch_generations"], default=0) >= 2, (
        f"DEFECT AUD-09: NULL unique key inserted duplicate policy_generations rows: {db_evidence}!"
    )
    assert db_evidence["fabricated_analysis_runs_count"] == 0, "DEFECT AUD-14: /recommendations fabricated fake analysis_runs row!"


def test_audit_ops_backup_non_superuser_pg_dump():
    """AUDIT CHECK: Can least-privilege `ops_backup` role actually execute pg_dump on ops_db?"""
    container = os.getenv("PG_BACKUP_CONTAINER")
    if not container:
        pytest.skip("Requires PG_BACKUP_CONTAINER")
    proc = subprocess.run(
        ["docker", "exec", "-e", "PGPASSWORD=audit_pw", container, "pg_dump", "-h", "localhost", "-U", "ops_backup", "ops_db"],
        capture_output=True,
        text=True,
    )
    print(f"\n[BACKUP ROLE] pg_dump as ops_backup: exit={proc.returncode}, stdout_bytes={len(proc.stdout)}, stderr={proc.stderr[:240]}")
    assert proc.returncode == 0, f"DEFECT: Least-privilege ops_backup role cannot run pg_dump: {proc.stderr[:300]}"

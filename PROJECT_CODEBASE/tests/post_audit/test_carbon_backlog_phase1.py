"""Independent regression tests for Carbon Deep Review Phase 1 (C01, UI-02, C02, C03, C04)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import os
from unittest.mock import patch
import uuid

import asyncpg
import httpx
import pytest

from api.main import create_app
from shared.outbox import claim_next_durable_job, enqueue_durable_job, finish_durable_job_in_tx
from verifier import main as verifier
from verifier.verifier_v2 import RecoveryCheckInputs


@pytest.mark.asyncio
@pytest.mark.req("C01, UI-02, C02, C03, C04, BR-013, BR-014, W3, W11")
async def test_phase1_c01_c02_c03_c04_against_real_postgres(monkeypatch) -> None:
    admin_dsn = os.getenv("OPS_DB_ADMIN_URL")
    runtime_dsn = os.getenv("OPS_DB_RUNTIME_URL")
    verifier_dsn = os.getenv("OPS_DB_VERIFIER_URL")
    if not admin_dsn or not runtime_dsn or not verifier_dsn:
        pytest.skip("Requires OPS_DB_ADMIN_URL, OPS_DB_RUNTIME_URL, OPS_DB_VERIFIER_URL")

    monkeypatch.setenv("OPS_DB_URL", runtime_dsn)
    monkeypatch.setenv("BOOKING_GATEWAY_URL", "")
    monkeypatch.setenv("ORDER_PROCESSOR_URL", "")
    monkeypatch.setenv("WORKLOAD_PROBE_URL", "")
    monkeypatch.setenv("PROMETHEUS_URL", "http://127.0.0.1:19999")
    from shared.config import get_settings
    get_settings.cache_clear()

    admin = await asyncpg.connect(admin_dsn)
    ver_conn = await asyncpg.connect(verifier_dsn)
    ver_conn2 = await asyncpg.connect(verifier_dsn)
    try:
        # Isolate durable queue from prior tests on shared ops_db
        await admin.execute(
            """
            UPDATE durable_jobs
            SET state = 'DEAD_LETTER', error_class = 'PERMANENT'
            WHERE job_type = 'VERIFY_RECOVERY_V2'
              AND state IN ('QUEUED', 'RUNNING', 'RETRY_PENDING')
            """
        )
        app = create_app(db_dsn=runtime_dsn)
        transport = httpx.ASGITransport(app=app)
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
                login = await ac.post("/api/v1/auth/login", json={"username": "operator", "password": os.getenv("AIOPS_SEED_OPERATOR_PASS", "Operator@AIOps2026!")})
                assert login.status_code == 200
                hdr = {"Authorization": f"Bearer {login.json()['access_token']}"}

                # Create open incident with no telemetry
                inc_resp = await ac.post(
                    "/api/v1/incidents",
                    headers={**hdr, "Idempotency-Key": f"c01-{uuid.uuid4().hex[:8]}"},
                    json={
                        "app_id": "seat-reservation",
                        "operation": "POST /reservations",
                        "trigger_symptom": "C01 absent telemetry probe",
                        "severity": "HIGH",
                        "signals_by_entity": {},
                    },
                )
                assert inc_resp.status_code == 201
                inc_id = inc_resp.json()["incident_id"]

                # C01 / UI-02: Even if client posts forged favorable booleans, API queues identifiers-only and returns PENDING
                ver_resp = await ac.post(
                    "/api/v1/verifications/evaluate-v2",
                    headers=hdr,
                    json={
                        "incident_id": inc_id,
                        "action_id": "A6-ACT-001",
                        "sli_windows_success_rates": [1.0, 1.0, 1.0],
                        "desired_state_converged": True,
                        "original_mechanism_cleared": True,
                        "business_integrity_ok": True,
                    },
                )
                assert ver_resp.status_code == 200
                assert ver_resp.json()["verdict"] == "PENDING"
                assert ver_resp.json()["safe_to_close_incident"] is False

        # C01: Independent verifier runs with NO live workload -> must NEVER produce VERIFIED_RECOVERY
        out_inc = await verifier.process_one_verification_job_v2(ver_conn, worker_id="ver-c01")
        assert out_inc is not None
        assert out_inc["verdict"] == "INCONCLUSIVE"
        assert out_inc["safe_to_close_incident"] is False

        # C03: Exhausted max_attempts=1 expired RUNNING job MUST move to DEAD_LETTER and NOT be claimed a 2nd time
        j_c03, _ = await enqueue_durable_job(
            ver_conn,
            dedupe_key=f"c03-{uuid.uuid4().hex[:8]}",
            job_type="VERIFY_RECOVERY_V2",
            aggregate_type="Incident",
            aggregate_id=inc_id,
            payload={"incident_id": inc_id},
            max_attempts=1,
        )
        c1 = await claim_next_durable_job(ver_conn, worker_id="w-orig", job_type="VERIFY_RECOVERY_V2")
        assert c1 is not None and str(c1["job_id"]) == j_c03
        await admin.execute("UPDATE durable_jobs SET lease_until_utc = NOW() - INTERVAL '5 seconds' WHERE job_id = $1::uuid", j_c03)
        c2 = await claim_next_durable_job(ver_conn2, worker_id="w-rep", job_type="VERIFY_RECOVERY_V2")
        assert c2 is None
        j_state = await admin.fetchval("SELECT state FROM durable_jobs WHERE job_id = $1::uuid", j_c03)
        assert j_state == "DEAD_LETTER"

        # C02: Stale worker whose lease was stolen by replacement BEFORE commit MUST write ZERO rows!
        async def fake_ok_probes(_conn, *, inc_id, action_id, job_id):
            return (
                RecoveryCheckInputs(
                    incident_id=inc_id,
                    action_id=action_id,
                    action_dispatched_by_aiops=False,
                    native_recovery_event=True,
                    sli_windows_success_rates=[1.0, 1.0, 1.0],
                    sli_windows_p95_ms=[50.0, 52.0, 49.0],
                    desired_state_converged=True,
                    original_mechanism_cleared=True,
                    business_integrity_ok=True,
                ),
                {"observed_at_utc": datetime.now(timezone.utc).isoformat(), "observed_windows": [{"w": 1}, {"w": 2}, {"w": 3}]},
            )

        j_c02, _ = await enqueue_durable_job(
            ver_conn,
            dedupe_key=f"c02-{uuid.uuid4().hex[:8]}",
            job_type="VERIFY_RECOVERY_V2",
            aggregate_type="Incident",
            aggregate_id=inc_id,
            payload={"incident_id": inc_id},
            max_attempts=2,
        )
        # Clear any pre-existing recovery attributions count for this incident
        before_cnt = await admin.fetchval("SELECT COUNT(*) FROM recovery_attributions WHERE incident_id = $1::uuid", inc_id)

        triggered = False

        async def hijack_during_probes(_conn, *, inc_id, action_id, job_id):
            nonlocal triggered
            if not triggered:
                triggered = True
                await admin.execute("UPDATE durable_jobs SET lease_until_utc = NOW() - INTERVAL '5 seconds' WHERE job_id = $1::uuid", j_c02)
                rep_res = await verifier.process_one_verification_job_v2(ver_conn2, worker_id="w-replacement", probe_collector=fake_ok_probes)
                assert rep_res is not None and rep_res["verdict"] == "VERIFIED_RECOVERY"
            return await fake_ok_probes(_conn, inc_id=inc_id, action_id=action_id, job_id=job_id)

        stale_res = await verifier.process_one_verification_job_v2(ver_conn, worker_id="w-stale", probe_collector=hijack_during_probes)
        assert stale_res is not None
        assert stale_res["verdict"] == "LEASE_LOST"
        assert stale_res.get("fenced_out") is True
        after_cnt = await admin.fetchval("SELECT COUNT(*) FROM recovery_attributions WHERE incident_id = $1::uuid", inc_id)
        assert after_cnt == before_cnt + 1  # ONLY replacement persisted! Stale worker wrote ZERO!
    finally:
        await ver_conn.close()
        await ver_conn2.close()
        await admin.close()

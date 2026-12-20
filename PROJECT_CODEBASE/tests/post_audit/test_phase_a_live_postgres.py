"""Live PostgreSQL Phase A Integration Test (executes when OPS_DB_ADMIN_URL/WORKER_URL/VERIFIER_URL are configured)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
import uuid

import asyncpg
import pytest

from api.migrations.migrate import apply_migrations, seed_initial_data
from verifier import main as verifier
from verifier.verifier_v2 import RecoveryCheckInputs
from worker.main import IntelligenceWorker
from worker.observer_loop import _CONSECUTIVE_BREACHES, observe_registered_applications_once


@pytest.mark.asyncio
@pytest.mark.req("Phase-A, C01, C05, FND-06, W5, W9, W11")
async def test_phase_a_end_to_end_live_postgres_both_apps() -> None:
    admin_dsn = os.getenv("OPS_DB_ADMIN_URL")
    worker_dsn = os.getenv("OPS_DB_WORKER_URL")
    verifier_dsn = os.getenv("OPS_DB_VERIFIER_URL")
    if not admin_dsn or not worker_dsn or not verifier_dsn:
        pytest.skip("Requires OPS_DB_ADMIN_URL, OPS_DB_WORKER_URL, and OPS_DB_VERIFIER_URL")

    if os.getenv("AIOPS_DISPOSABLE_PHASE_A") != "yes":
        pytest.skip("Requires the isolated scripts/validation/phase_a_db.py fixture")
    admin = await asyncpg.connect(admin_dsn)
    try:
        await apply_migrations(admin)
        await seed_initial_data(admin)

        # Register secondary application (order-processor) idempotently alongside seat-reservation
        await admin.execute(
            """
            INSERT INTO monitored_apps (app_id, display_name, cluster_name, namespace, adapter_version, sli_config_json)
            VALUES ('order-processor', 'Order Processor', 'cls-local-01', 'app-workload', 'v2.0', '{}'::jsonb)
            ON CONFLICT (app_id) DO NOTHING
            """
        )
        await admin.execute(
            """
            INSERT INTO applications (application_id, tenant_id, owner, criticality, onboarding_state, capability_level, capability_status, adapter_type)
            VALUES ('order-processor', 'tenant-default', 'team-orders', 'HIGH', 'OBSERVABLE', 'L2', 'PARTIAL', 'kubernetes-queue-consumer')
            ON CONFLICT (application_id) DO NOTHING
            """
        )
        await admin.execute(
            """
            INSERT INTO services (app_id, namespace, logical_name, component_type, replicas_desired, replicas_ready, last_seen_utc, observation_state)
            VALUES ('order-processor', 'app-workload', 'order-processor', 'service', 1, 1, NULL, 'UNOBSERVED')
            ON CONFLICT (app_id, namespace, logical_name) DO NOTHING
            """
        )
        await admin.execute(
            """
            UPDATE incidents SET status = 'CLOSED', v2_state = 'CLOSED'
            WHERE app_id IN ('seat-reservation', 'order-processor')
              AND status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')
            """
        )
        await admin.execute(
            """
            UPDATE durable_jobs SET state = 'DEAD_LETTER', error_class = 'PERMANENT'
            WHERE job_type IN ('DIAGNOSE_GENERALIZED_V2', 'VERIFY_RECOVERY_V2')
              AND state IN ('QUEUED', 'RUNNING', 'RETRY_PENDING')
            """
        )
    finally:
        await admin.close()

    worker_conn = await asyncpg.connect(worker_dsn)
    ver_conn = await asyncpg.connect(verifier_dsn)
    admin_check = await asyncpg.connect(admin_dsn)
    try:
        _CONSECUTIVE_BREACHES.clear()
        fault_ts = datetime(2026, 12, 16, 14, 0, 0, tzinfo=timezone.utc)
        ov = {
            "seat-reservation": {
                "signals_by_entity": {
                    "reservation-service": {"sli_degraded": 1.0, "pool_acquire_wait_z": 3.4, "db_conn_headroom_ratio": 0.72}
                },
                "raw_items": [
                    {"entity_uid": "reservation-service", "source": "prometheus", "signal_type": "metric", "measure": "sli_degraded", "unit": "flag", "value": 1.0, "event_time_utc": fault_ts, "observed_time_utc": fault_ts, "ingested_time_utc": fault_ts},
                    {"entity_uid": "reservation-service", "source": "prometheus", "signal_type": "metric", "measure": "pool_acquire_wait_z", "unit": "zscore", "value": 3.4, "event_time_utc": fault_ts, "observed_time_utc": fault_ts, "ingested_time_utc": fault_ts},
                    {"entity_uid": "reservation-service", "source": "app_db", "signal_type": "db_stat", "measure": "db_conn_headroom_ratio", "unit": "ratio", "value": 0.72, "event_time_utc": fault_ts, "observed_time_utc": fault_ts, "ingested_time_utc": fault_ts},
                ],
                "source_health": {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
                "offered_rps": 20.0,
                "baseline_rps": 20.0,
            },
            "order-processor": {
                "signals_by_entity": {
                    "order-processor": {"sli_degraded": 1.0, "queue_age_z": 4.2, "consumer_rate_drop": 1.0}
                },
                "raw_items": [
                    {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "sli_degraded", "unit": "flag", "value": 1.0, "event_time_utc": fault_ts, "observed_time_utc": fault_ts, "ingested_time_utc": fault_ts},
                    {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "queue_age_z", "unit": "zscore", "value": 4.2, "event_time_utc": fault_ts, "observed_time_utc": fault_ts, "ingested_time_utc": fault_ts},
                    {"entity_uid": "order-processor", "source": "prometheus", "signal_type": "metric", "measure": "consumer_rate_drop", "unit": "flag", "value": 1.0, "event_time_utc": fault_ts, "observed_time_utc": fault_ts, "ingested_time_utc": fault_ts},
                ],
                "source_health": {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
                "offered_rps": 20.0,
                "baseline_rps": 20.0,
            },
        }
        await observe_registered_applications_once(worker_conn, now_utc=fault_ts, telemetry_override=ov)
        w2 = await observe_registered_applications_once(worker_conn, now_utc=fault_ts + timedelta(seconds=60), telemetry_override=ov)
        assert w2["incidents_opened"] == 2

        # BR-013 / W3: a sustained breach counts once per window, even with repeated polling.
        for _ in range(2):
            repeated = await observe_registered_applications_once(
                worker_conn, now_utc=fault_ts + timedelta(seconds=120), telemetry_override=ov
            )
            assert repeated["jobs_enqueued"] == repeated["incidents_opened"] == 0
        counts = await admin_check.fetch(
            "SELECT breach_count, last_impact_utc FROM incidents WHERE operation='continuous-observer' AND status='INVESTIGATING'"
        )
        assert len(counts) == 2
        assert all(r["breach_count"] == 2 and r["last_impact_utc"] == fault_ts + timedelta(seconds=120) for r in counts)

        worker = IntelligenceWorker(ops_db_dsn=worker_dsn)
        r1 = await worker.process_one_generalized_job(worker_conn)
        r2 = await worker.process_one_generalized_job(worker_conn)
        assert r1 is not None and r2 is not None
        for r in (r1, r2):
            assert r["policy_decision"] == "OBSERVE_ONLY"
            assert r["operational_dispatch"] == "DISABLED"
            rec = await admin_check.fetchrow("SELECT * FROM recommendations WHERE recommendation_id = $1::uuid", r["recommendation_id"])
            assert rec is not None and rec["evidence_snapshot_id"] is not None
            assert len(rec["supporting_evidence_ids"]) >= 1
            pd = await admin_check.fetchrow("SELECT * FROM policy_decisions WHERE decision_id = $1::uuid", r["policy_decision_id"])
            assert pd is not None and pd["decision"] == "OBSERVE_ONLY"

        # Independent verifier consumes scheduled VERIFY_RECOVERY_V2 jobs under ops_verifier
        async def _fake_probe(_conn, *, inc_id: str, action_id: str | None, job_id: str):
            return (
                RecoveryCheckInputs(
                    incident_id=inc_id,
                    action_id=action_id,
                    action_dispatched_by_aiops=False,
                    missing_required_signals=True,
                ),
                {"reason": "NO_LIVE_WORKLOAD_IN_TEST", "observed_windows": []},
            )

        v1 = await verifier.process_one_verification_job_v2(ver_conn, worker_id="ver-phase-a", probe_collector=_fake_probe)
        v2 = await verifier.process_one_verification_job_v2(ver_conn, worker_id="ver-phase-a", probe_collector=_fake_probe)
        assert v1 is not None and v2 is not None
        assert v1["attribution"] == "UNKNOWN_ATTRIBUTION"
        assert v2["attribution"] == "UNKNOWN_ATTRIBUTION"
    finally:
        await worker_conn.close()
        await ver_conn.close()
        await admin_check.close()

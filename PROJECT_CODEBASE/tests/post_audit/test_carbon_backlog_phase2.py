"""Independent regression tests for Carbon Deep Review Phase 2 (C05 continuous observer & C06 readiness)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import subprocess
import sys

import asyncpg
import pytest

from shared.heartbeat import FunctionalHeartbeat, check_probe_file
from worker.main import IntelligenceWorker
from worker.observer_loop import _CONSECUTIVE_BREACHES, observe_registered_applications_once


@pytest.mark.asyncio
@pytest.mark.req("C05, FR-008, W4, W5, W6")
async def test_c05_continuous_observer_creates_unseeded_incident_and_suppresses_healthy_and_replay() -> None:
    admin_dsn = os.getenv("OPS_DB_ADMIN_URL")
    worker_dsn = os.getenv("OPS_DB_WORKER_URL")
    if not admin_dsn or not worker_dsn:
        pytest.skip("Requires OPS_DB_ADMIN_URL and OPS_DB_WORKER_URL")

    worker_conn = await asyncpg.connect(worker_dsn)
    admin_conn = await asyncpg.connect(admin_dsn)
    try:
        # Ensure prior tests on shared ops_db do not suppress C05 continuous incident opening
        await admin_conn.execute(
            """
            UPDATE incidents
            SET status = 'CLOSED', v2_state = 'CLOSED'
            WHERE app_id = 'seat-reservation'
              AND status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')
            """
        )
        _CONSECUTIVE_BREACHES.clear()
        t0 = datetime(2026, 12, 14, 7, 30, 0, tzinfo=timezone.utc)

        # 1. Healthy high traffic control (TRF-01) across 2 windows MUST open ZERO incidents!
        for step in range(2):
            healthy_ov = {
                "seat-reservation": {
                    "signals_by_entity": {
                        "booking-gateway": {
                            "cpu_util": 0.72,
                            "cpu_headroom": 0.28,
                            "demand_ratio": 2.4,
                            "sli_degraded": 0.0,
                        }
                    },
                    "raw_items": [],
                    "source_health": {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
                    "offered_rps": 48.0,
                    "baseline_rps": 20.0,
                }
            }
            res_h = await observe_registered_applications_once(
                worker_conn,
                window_seconds=60,
                now_utc=t0 + timedelta(seconds=60 * step),
                telemetry_override=healthy_ov,
            )
            assert res_h["incidents_opened"] == 0
            assert res_h["jobs_enqueued"] == 0

        # 2. Sustained 2-window anomaly -> auto-creates incident + EvidenceSnapshotV2 + DIAGNOSE_GENERALIZED_V2 job
        fault_time = t0 + timedelta(minutes=5)
        raw_ev = [
            {
                "entity_uid": "reservation-service",
                "source": "prometheus",
                "signal_type": "metric",
                "measure": "sli_degraded",
                "unit": "flag",
                "value": 1.0,
                "event_time_utc": fault_time,
                "observed_time_utc": fault_time,
                "ingested_time_utc": fault_time,
            },
            {
                "entity_uid": "reservation-service",
                "source": "prometheus",
                "signal_type": "metric",
                "measure": "pool_acquire_wait_z",
                "unit": "zscore",
                "value": 3.4,
                "event_time_utc": fault_time,
                "observed_time_utc": fault_time,
                "ingested_time_utc": fault_time,
            },
            {
                "entity_uid": "reservation-service",
                "source": "prometheus",
                "signal_type": "metric",
                "measure": "db_conn_headroom_ratio",
                "unit": "ratio",
                "value": 0.70,
                "event_time_utc": fault_time,
                "observed_time_utc": fault_time,
                "ingested_time_utc": fault_time,
            },
        ]
        fault_ov = {
            "seat-reservation": {
                "signals_by_entity": {
                    "reservation-service": {
                        "sli_degraded": 1.0,
                        "pool_acquire_wait_z": 3.4,
                        "db_conn_headroom_ratio": 0.70,
                        "child_wait_ratio": 0.55,
                    }
                },
                "raw_items": raw_ev,
                "source_health": {"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
                "offered_rps": 22.0,
                "baseline_rps": 20.0,
            }
        }
        # Window 1 -> WATCH (0 incidents), Window 2 -> OPEN_INCIDENT + DIAGNOSE_GENERALIZED_V2
        w1 = await observe_registered_applications_once(
            worker_conn,
            window_seconds=60,
            now_utc=fault_time,
            telemetry_override=fault_ov,
        )
        assert w1["incidents_opened"] == 0
        w2 = await observe_registered_applications_once(
            worker_conn,
            window_seconds=60,
            now_utc=fault_time + timedelta(seconds=60),
            telemetry_override=fault_ov,
        )
        assert w2["incidents_opened"] == 1
        assert w2["jobs_enqueued"] == 1

        # Replay of the SAME window bucket produces ZERO duplicate jobs
        w2_replay = await observe_registered_applications_once(
            worker_conn,
            window_seconds=60,
            now_utc=fault_time + timedelta(seconds=60),
            telemetry_override=fault_ov,
        )
        assert w2_replay["jobs_enqueued"] == 0

        # Consume the enqueued DIAGNOSE_GENERALIZED_V2 job via IntelligenceWorker
        worker = IntelligenceWorker(ops_db_dsn=worker_dsn)
        diag_res = await worker.process_one_generalized_job(worker_conn)
        assert diag_res is not None
        assert diag_res["status"] == "COMPLETED"
        assert diag_res["abstained"] is False

        snap_count = await admin_conn.fetchval(
            "SELECT COUNT(*) FROM evidence_snapshots WHERE incident_id = $1::uuid AND jsonb_array_length(evidence_items_json) >= 1",
            diag_res["incident_id"],
        )
        assert snap_count >= 1
    finally:
        await worker_conn.close()
        await admin_conn.close()


@pytest.mark.req("C06, FND-04")
def test_c06_functional_liveness_vs_readiness_dependency_outage_and_recovery(tmp_path: Path, monkeypatch) -> None:
    probe_file = tmp_path / "hb.json"
    monkeypatch.setenv("AIOPS_HEARTBEAT_FILE", str(probe_file))
    hb = FunctionalHeartbeat("mutation-broker", stall_threshold_seconds=90.0)
    hb.set_not_ready("DISPATCH_DISABLED_OBSERVE_ONLY")
    hb.mark_progress("IDLE", db_ok=True)

    # Disabled dispatch still keeps observation ready when ops_db is AVAILABLE
    assert check_probe_file(str(probe_file), 90.0, mode="liveness") == 0
    assert check_probe_file(str(probe_file), 90.0, mode="readiness") == 0

    # Lose ops_db while process keeps ticking: liveness stays 0, readiness MUST fail 1!
    hb.set_dependency_state("ops_db", "UNAVAILABLE")
    hb.write_probe_file()
    assert check_probe_file(str(probe_file), 90.0, mode="liveness") == 0
    assert check_probe_file(str(probe_file), 90.0, mode="readiness") == 1

    # Restore ops_db + new progress: both probes recover to 0
    hb.mark_progress("IDLE", db_ok=True)
    assert check_probe_file(str(probe_file), 90.0, mode="readiness") == 0

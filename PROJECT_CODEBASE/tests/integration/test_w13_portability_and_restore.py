from __future__ import annotations

import os
from pathlib import Path
import sys
import time

from fastapi.testclient import TestClient
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))
if str(REPO_ROOT / "scripts") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "scripts"))

from backup_restore_verify import run_backup_restore_drill
from ranking.generalized_engine import diagnose_generalized_incident
from workload_secondary.order_processor.main import app as order_app


@pytest.mark.req("W13, FR-01, AC-40")
def test_w13_second_workload_portability_across_distinct_architectures(monkeypatch) -> None:
    """Exercise secondary queue-consumer app and diagnose BOTH apps using the SAME core engine."""
    monkeypatch.setenv("AIOPS_SECONDARY_TEST_MODE", "true")
    with TestClient(order_app) as client:
        assert client.get("/health/live").status_code == 200
        # 1. Healthy queue demand drains promptly
        client.post("/_test/fault-mode", json={"consumer_paused": False, "dns_fault": False, "cpu_burn_ms": 0})
        for i in range(4):
            r = client.post("/orders", json={"sku": f"ITEM-{i}", "quantity": 1})
            assert r.status_code == 202
        time.sleep(0.75)
        st = client.get("/orders/stats").json()
        assert st["queue_depth"] == 0

        # 2. Inject consumer capacity stall (TRF-03.01) & observe backlog + /metrics scrape
        client.post("/_test/fault-mode", json={"consumer_paused": True, "dns_fault": False, "cpu_burn_ms": 0})
        for i in range(5):
            client.post("/orders", json={"sku": f"BACKLOG-{i}", "quantity": 2})
        st_bad = client.get("/orders/stats").json()
        assert st_bad["queue_depth"] >= 5
        metrics_text = client.get("/metrics").text
        assert "order_queue_depth" in metrics_text

        # Diagnose App 1 (seat-reservation SQL pool exhaustion DB-01) AND App 2 (order-processor queue stall TRF-03) via SAME engine
        diag_app1 = diagnose_generalized_incident(
            incident_id="inc-port-app1",
            signals_by_entity={"reservation-service": {"pool_acquire_wait_z": 3.5, "db_conn_headroom_ratio": 0.7, "sli_degraded": 1.0}},
        )
        diag_app2 = diagnose_generalized_incident(
            incident_id="inc-port-app2",
            signals_by_entity={"order-processor": {"queue_age_z": float(st_bad["queue_depth"]), "consumer_rate_drop": 1.0, "sli_degraded": 1.0}},
        )
        assert diag_app1.hypotheses[0].catalogue_id == "DB-01"
        assert diag_app2.hypotheses[0].catalogue_id == "TRF-03"
        assert diag_app2.hypotheses[0].submechanism == "consumer capacity"

        # 3. Inject DNS fault on App 2 -> HTTP 503 matching 5xx metrics + NET-03 separation
        client.post("/_test/fault-mode", json={"consumer_paused": False, "dns_fault": True, "cpu_burn_ms": 0})
        dns_res = client.post("/orders", json={"sku": "DNS-TEST", "quantity": 1})
        assert dns_res.status_code == 503
        err_resp = dns_res.json()
        assert err_resp["reason"] == "DNS_LOOKUP_FAILED_UPSTREAM_INVENTORY"
        client.post("/_test/fault-mode", json={"consumer_paused": False, "dns_fault": False, "cpu_burn_ms": 0})


@pytest.mark.req("W13, AC-38")
def test_w13_live_postgres_and_artifact_backup_restore_drill(tmp_path: Path) -> None:
    dsn = os.getenv("OPS_DB_DSN") or os.getenv("OPS_DB_URL")
    container = os.getenv("PG_BACKUP_CONTAINER")
    if not dsn or not container:
        pytest.skip("Requires live OPS_DB_DSN and PG_BACKUP_CONTAINER")

    import asyncio
    from datetime import datetime, timezone
    import json as _json
    import asyncpg
    from shared.models import sha256_hex

    async def _seed_replayable_incident() -> None:
        conn = await asyncpg.connect(dsn)
        try:
            cnt = int(await conn.fetchval("SELECT COUNT(*) FROM evidence_snapshots WHERE replay_class = 'EVIDENCE_REPLAYABLE'") or 0)
            if cnt == 0:
                now = datetime(2026, 12, 13, 18, 0, 0, tzinfo=timezone.utc)
                inc_id = await conn.fetchval(
                    """
                    INSERT INTO incidents (
                        app_id, fingerprint, incident_type, operation,
                        trigger_symptom, severity, status, v2_state, first_impact_utc, last_impact_utc
                    )
                    VALUES ('seat-reservation', 'fp-restore-w13', 'APPLICATION', 'reserve',
                            'Seeded restore replay DB-02', 'HIGH', 'INVESTIGATING', 'INVESTIGATING', $1, $1)
                    RETURNING incident_id
                    """,
                    now,
                )
                item_payload = {
                    "entity_uid": "app-postgres",
                    "source": "prometheus",
                    "measure": "db_lock_waiters",
                    "value": 6.0,
                    "event_time_utc": now.isoformat(),
                }
                ev_item = {
                    "evidence_id": "ev-restore-001",
                    "entity_uid": "app-postgres",
                    "source": "prometheus",
                    "signal_type": "metric",
                    "measure": "db_lock_waiters",
                    "unit": "count",
                    "value": 6.0,
                    "event_time_utc": now.isoformat(),
                    "observed_time_utc": now.isoformat(),
                    "ingested_time_utc": now.isoformat(),
                    "availability": "AVAILABLE",
                    "freshness_lag_ms": 0.0,
                    "payload_sha256": sha256_hex(item_payload),
                    "redacted": True,
                }
                await conn.execute(
                    """
                    INSERT INTO evidence_snapshots (
                        snapshot_id, incident_id, analysis_cutoff_utc, window_start_utc, window_end_utc,
                        manifest_sha256, replay_class, materialization_status, source_health_json, evidence_items_json
                    )
                    VALUES ('snap-restore-w13', $1, $2, $3, $2, $4, 'EVIDENCE_REPLAYABLE', 'DEGRADED_LOCAL_ONLY', $5::jsonb, $6::jsonb)
                    """,
                    inc_id,
                    now,
                    now,
                    sha256_hex({"snapshot_id": "snap-restore-w13", "item": ev_item["payload_sha256"]}),
                    _json.dumps({"metrics": "AVAILABLE"}),
                    _json.dumps([ev_item]),
                )
        finally:
            await conn.close()

    asyncio.run(_seed_replayable_incident())

    restored_dsn = dsn.rsplit("/", 1)[0] + "/ops_db_restore_verify"
    result = run_backup_restore_drill(
        container_name=container,
        source_dsn=dsn,
        restore_db_name="ops_db_restore_verify",
        restore_dsn=restored_dsn,
        source_artifacts_dir=REPO_ROOT / "platform" / "ranking" / "artifacts" / "generalized_v2",
        backup_work_dir=tmp_path / "backup_drill",
    )
    assert result["status"] == "VERIFIED"
    assert result["replay_verified"] is True
    assert result["replayed_incident_id"] and result["replayed_incident_id"] != "inc-restore-replay"
    assert result["verified_artifacts"] >= 3
    assert result["source_stats"]["_public_tables_count"] == 66
    assert result["restored_stats"] == result["source_stats"]
    assert result["replay_deterministic"] is True

"""Independent verification tests for Carbon backlog Phase 5 (C07, UI-01, UI-04, PERF-01)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess as sp
import sys
import time
import uuid

import asyncpg
import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
PLATFORM_DIR = REPO_ROOT / "platform"
for p in (str(REPO_ROOT), str(PLATFORM_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from api.main import create_app
from scripts.backup_restore_verify import run_backup_restore_drill
from shared.config import get_settings
from shared.models import sha256_hex


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="module")
def disposable_pg():
    if not shutil.which("docker"):
        pytest.skip("Docker CLI unavailable")
    port = _free_port()
    pw = secrets.token_hex(16)
    env = dict(
        os.environ,
        PYTHONPATH=str(PLATFORM_DIR),
        POSTGRES_PASSWORD=pw,
        JWT_SECRET=secrets.token_hex(32),
        AIOPS_SEED_ADMIN_PASS="Admin@AIOps2026!",
        AIOPS_SEED_OPERATOR_PASS="Operator@AIOps2026!",
        AIOPS_SEED_VIEWER_PASS="Viewer@AIOps2026!",
    )
    cid = sp.check_output(
        [
            "docker", "run", "--pull", "never", "--rm", "-d",
            "-p", f"127.0.0.1:{port}:5432",
            "-e", f"POSTGRES_PASSWORD={pw}",
            "-e", "POSTGRES_DB=ops_db",
            "pgvector/pgvector:pg16",
        ],
        text=True,
    ).strip()
    try:
        for _ in range(60):
            if sp.call(["docker", "exec", cid, "pg_isready", "-h", "127.0.0.1"], stdout=sp.DEVNULL, stderr=sp.DEVNULL) == 0:
                break
            time.sleep(0.5)
        base = f"postgresql://postgres:{pw}@127.0.0.1:{port}/"
        admin_dsn = base + "ops_db"
        runtime_dsn = f"postgresql://ops_runtime:{pw}@127.0.0.1:{port}/ops_db"
        env["OPS_DB_ADMIN_URL"] = admin_dsn
        env["OPS_DB_URL"] = runtime_dsn
        sp.run([sys.executable, "-m", "api.migrations.migrate"], env=env, check=True, stdout=sp.DEVNULL)

        async def _set_passwords() -> None:
            conn = await asyncpg.connect(admin_dsn)
            try:
                await conn.execute(f"ALTER ROLE ops_runtime WITH PASSWORD '{pw}'")
                await conn.execute(f"ALTER ROLE ops_backup WITH PASSWORD '{pw}'")
            finally:
                await conn.close()

        asyncio.run(_set_passwords())
        yield {"cid": cid, "env": env, "base": base, "pw": pw, "admin_dsn": admin_dsn, "runtime_dsn": runtime_dsn}
    finally:
        sp.run(["docker", "stop", "-t", "2", cid], check=False, stdout=sp.DEVNULL, stderr=sp.DEVNULL)


@pytest.mark.req("C07, AC-38")
def test_phase5_c07_restore_replay_empty_populated_and_tamper(disposable_pg, tmp_path: Path) -> None:
    cid = disposable_pg["cid"]
    admin_dsn = disposable_pg["admin_dsn"]
    base_url = disposable_pg["base"]
    pw = disposable_pg["pw"]
    art_dir = PLATFORM_DIR / "ranking" / "artifacts" / "generalized_v2"

    # 1. Empty-history negative control -> UNAVAILABLE_EMPTY_HISTORY
    empty_res = run_backup_restore_drill(
        container_name=cid,
        source_dsn=admin_dsn,
        restore_db_name="ops_db_empty_chk",
        restore_dsn=base_url + "ops_db_empty_chk",
        source_artifacts_dir=art_dir,
        backup_work_dir=tmp_path / "empty_drill",
        backup_password=pw,
    )
    assert empty_res["status"] == "UNAVAILABLE_EMPTY_HISTORY"
    assert empty_res["replay_deterministic"] is False
    assert empty_res["replay_verified"] is False
    assert empty_res["replayed_incident_id"] is None

    # 2. Populated real incident + EvidenceSnapshotV2 restore replay -> VERIFIED
    now = datetime(2026, 12, 13, 18, 0, 0, tzinfo=timezone.utc)

    async def _seed_real() -> str:
        conn = await asyncpg.connect(admin_dsn)
        try:
            inc_id = await conn.fetchval(
                """
                INSERT INTO incidents (
                    app_id, fingerprint, incident_type, operation,
                    trigger_symptom, severity, status, v2_state, first_impact_utc, last_impact_utc
                )
                VALUES ('seat-reservation', 'fp-c07-real', 'APPLICATION', 'reserve',
                        'Real DB lock contention DB-02', 'HIGH', 'INVESTIGATING', 'INVESTIGATING', $1, $1)
                RETURNING incident_id
                """,
                now,
            )
            ev_payload = {
                "entity_uid": "app-postgres",
                "source": "prometheus",
                "measure": "db_lock_waiters",
                "value": 8.0,
                "event_time_utc": now.isoformat(),
            }
            ev_item = {
                "evidence_id": "ev-c07-real-1",
                "entity_uid": "app-postgres",
                "source": "prometheus",
                "signal_type": "metric",
                "measure": "db_lock_waiters",
                "unit": "count",
                "value": 8.0,
                "event_time_utc": now.isoformat(),
                "observed_time_utc": now.isoformat(),
                "ingested_time_utc": now.isoformat(),
                "availability": "AVAILABLE",
                "freshness_lag_ms": 0.0,
                "payload_sha256": sha256_hex(ev_payload),
                "redacted": True,
            }
            await conn.execute(
                """
                INSERT INTO evidence_snapshots (
                    snapshot_id, incident_id, analysis_cutoff_utc, window_start_utc, window_end_utc,
                    manifest_sha256, replay_class, materialization_status, source_health_json, evidence_items_json
                )
                VALUES ('snap-c07-real', $1, $2, $2, $2, $3, 'EVIDENCE_REPLAYABLE', 'DEGRADED_LOCAL_ONLY', $4::jsonb, $5::jsonb)
                """,
                inc_id,
                now,
                sha256_hex({"snapshot_id": "snap-c07-real", "item": ev_item["payload_sha256"]}),
                json.dumps({"metrics": "AVAILABLE"}),
                json.dumps([ev_item]),
            )
            return str(inc_id)
        finally:
            await conn.close()

    seeded_inc_id = asyncio.run(_seed_real())
    pop_res = run_backup_restore_drill(
        container_name=cid,
        source_dsn=admin_dsn,
        restore_db_name="ops_db_pop_chk",
        restore_dsn=base_url + "ops_db_pop_chk",
        source_artifacts_dir=art_dir,
        backup_work_dir=tmp_path / "pop_drill",
        backup_password=pw,
    )
    assert pop_res["status"] == "VERIFIED"
    assert pop_res["replay_deterministic"] is True
    assert pop_res["replay_verified"] is True
    assert pop_res["replayed_incident_id"] == seeded_inc_id

    # 3. Tamper detection: corrupt restored payload_sha256 -> MUST raise ValueError
    async def _corrupt() -> None:
        conn = await asyncpg.connect(admin_dsn)
        try:
            await conn.execute(
                """
                UPDATE evidence_snapshots
                SET evidence_items_json = jsonb_set(evidence_items_json, '{0,payload_sha256}', '"0000000000000000000000000000000000000000000000000000000000000000"')
                WHERE snapshot_id = 'snap-c07-real'
                """
            )
        finally:
            await conn.close()

    asyncio.run(_corrupt())
    with pytest.raises(ValueError, match="tamper detected"):
        run_backup_restore_drill(
            container_name=cid,
            source_dsn=admin_dsn,
            restore_db_name="ops_db_tamper_chk",
            restore_dsn=base_url + "ops_db_tamper_chk",
            source_artifacts_dir=art_dir,
            backup_work_dir=tmp_path / "tamper_drill",
            backup_password=pw,
        )


@pytest.mark.asyncio
@pytest.mark.req("UI-01, UI-04, PERF-01, FR-016, NFR-004")
async def test_phase5_ui01_ui04_perf01(disposable_pg, monkeypatch) -> None:
    runtime_dsn = disposable_pg["runtime_dsn"]
    monkeypatch.setenv("OPS_DB_URL", runtime_dsn)
    monkeypatch.setenv("JWT_SECRET", disposable_pg["env"]["JWT_SECRET"])
    monkeypatch.setenv("BOOKING_GATEWAY_URL", "http://127.0.0.1:28991")
    monkeypatch.setenv("AVAILABILITY_SERVICE_URL", "http://127.0.0.1:28992")
    monkeypatch.setenv("RESERVATION_SERVICE_URL", "http://127.0.0.1:28993")
    monkeypatch.setenv("APP_DB_URL", "postgresql://127.0.0.1:28994/disabled")
    get_settings.cache_clear()

    try:
        app = create_app(db_dsn=runtime_dsn)
        async with app.router.lifespan_context(app):
            async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://test") as ac:
                op_tok = (await ac.post("/api/v1/auth/login", json={"username": "operator", "password": "Operator@AIOps2026!"})).json()["access_token"]
                adm_tok = (await ac.post("/api/v1/auth/login", json={"username": "admin", "password": "Admin@AIOps2026!"})).json()["access_token"]
                op_hdr = {"Authorization": f"Bearer {op_tok}"}
                adm_hdr = {"Authorization": f"Bearer {adm_tok}"}

                # UI-01: Register new app -> service must be desired=0, ready=0, UNOBSERVED, health_status=UNKNOWN
                app_res = await ac.post(
                    "/api/v1/applications",
                    headers={**op_hdr, "Idempotency-Key": f"ui01-{uuid.uuid4().hex[:8]}"},
                    json={
                        "application_id": "payments-api",
                        "display_name": "Payments API",
                        "owner": "payments-team",
                        "namespace": "app-payments",
                        "adapter_type": "kubernetes-http",
                        "services": [{"logical_name": "payments-worker", "component_type": "service"}],
                    },
                )
                assert app_res.status_code == 201, app_res.text

                # PERF-01: GET /api/v1/services returns immediately despite unreachable upstream ports
                t0 = time.perf_counter()
                svc_res = await ac.get("/api/v1/services?app_id=payments-api", headers=op_hdr)
                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                assert svc_res.status_code == 200
                assert elapsed_ms < 500.0, f"GET /api/v1/services blocked for {elapsed_ms:.1f}ms"
                svc = svc_res.json()["items"][0]
                assert svc["replicas_desired"] == 0
                assert svc["replicas_ready"] == 0
                assert svc["observation_state"] == "UNOBSERVED"
                assert svc["health_status"] == "UNKNOWN"

                # UI-04: Last-active-admin guard (409) & immediate JWT invalidation on role change
                users_list = (await ac.get("/api/v1/governance/users", headers=adm_hdr)).json()["users"]
                admin_uid = next(u["user_id"] for u in users_list if u["username"] == "admin")
                op_uid = next(u["user_id"] for u in users_list if u["username"] == "operator")

                r_last_adm = await ac.patch(f"/api/v1/governance/users/{admin_uid}", headers=adm_hdr, json={"role": "OPERATOR"})
                assert r_last_adm.status_code == 409
                assert r_last_adm.json()["error"]["code"] == "LAST_ADMIN_PROTECTED"

                r_demote = await ac.patch(f"/api/v1/governance/users/{op_uid}", headers=adm_hdr, json={"role": "VIEWER"})
                assert r_demote.status_code == 200
                assert r_demote.json()["user"]["role"] == "VIEWER"

                # Pre-existing operator JWT must now be rejected with 401 TOKEN_REVOKED
                r_old_tok = await ac.get("/api/v1/me", headers=op_hdr)
                assert r_old_tok.status_code == 401
                assert r_old_tok.json()["error"]["code"] == "TOKEN_REVOKED"
    finally:
        get_settings.cache_clear()

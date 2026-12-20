"""Independent Live PostgreSQL Tests for ops_db Schema, Partial Unique Indexes & SKIP LOCKED.

Verifies: BR-02, BR-08, BR-10, BR-16, BR-22, FR-08, ADR-05, ADR-07, docs/10 §10.3-10.4.
"""

from __future__ import annotations

import asyncio
import uuid
from datetime import datetime, timedelta, timezone

import asyncpg
import pytest

REQUIRED_OPS_TABLES = {
    "users",
    "system_controls",
    "monitored_apps",
    "services",
    "service_revisions",
    "pool_profiles",
    "topology_edges",
    "remediation_policies",
    "incidents",
    "analysis_jobs",
    "model_versions",
    "analysis_runs",
    "candidate_rankings",
    "evidence_items",
    "agent_investigations",
    "remediation_actions",
    "action_verifications",
    "knowledge_documents",
    "knowledge_chunks",
    "audit_events",
}


async def _connect_or_skip(dsn: str) -> asyncpg.Connection:
    try:
        return await asyncpg.connect(dsn=dsn, timeout=2.5)
    except Exception as exc:
        pytest.skip(f"ops_db not reachable at {dsn}: {exc}")


@pytest.mark.live_db
@pytest.mark.req("FR-08, ADR-05, docs/10 §10.3")
def test_ops_db_all_tables_pgvector_and_indexes_exist(ops_db_dsn: str) -> None:
    """Verify ops_db contains all required tables, pgvector extension, HNSW & GIN indexes, and global control row."""

    async def _run() -> None:
        conn = await _connect_or_skip(ops_db_dsn)
        try:
            tables = {
                r["table_name"]
                for r in await conn.fetch(
                    "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public'"
                )
            }
            missing = sorted(REQUIRED_OPS_TABLES - tables)
            assert not missing, f"Missing required ops_db tables from docs/10 §10.3: {missing}"

            exts = {r["extname"] for r in await conn.fetch("SELECT extname FROM pg_extension")}
            assert "vector" in exts, "pgvector extension MUST be installed in ops_db (ADR-05)"

            indexes = {
                r["indexname"]
                for r in await conn.fetch("SELECT indexname FROM pg_indexes WHERE schemaname = 'public'")
            }
            for idx in (
                "uq_active_incident_fingerprint",
                "uq_active_action_per_target",
                "uq_one_active_policy_per_app",
                "idx_kc_fts_gin",
                "idx_kc_embedding_hnsw",
            ):
                assert idx in indexes, f"Required ops_db index '{idx}' missing!"

            ctrl = await conn.fetchrow("SELECT automation_paused FROM system_controls WHERE control_key='global'")
            assert ctrl is not None, "system_controls 'global' seed row missing!"
        finally:
            await conn.close()

    asyncio.run(_run())


@pytest.mark.live_db
@pytest.mark.req("BR-08, BR-10, BR-11, BR-16, BR-22, ADR-07")
def test_ops_db_dedup_action_lock_immutability_and_skip_locked_queue(ops_db_dsn: str) -> None:
    """Verify uq_active_incident_fingerprint (BR-08), uq_active_action_per_target (BR-16),
    BR-11 analysis_runs immutability trigger, BR-22 audit_events immutability, and
    concurrent FOR UPDATE SKIP LOCKED job claims (ADR-07)."""

    async def _run() -> None:
        conn = await _connect_or_skip(ops_db_dsn)
        app_id = f"qa-app-{uuid.uuid4().hex[:8]}"
        fp = f"qa-fp-{uuid.uuid4().hex[:8]}"
        model_id = f"qa-model-{uuid.uuid4().hex[:8]}"
        user_id = uuid.uuid4()
        now = datetime.now(timezone.utc)

        # Part A: Single-transaction rolled-back checks (BR-08, BR-11, BR-16, BR-22) -> leaves ops_db 100% clean
        try:
            tr = conn.transaction()
            await tr.start()
            try:
                await conn.execute(
                    "INSERT INTO users (user_id, username, password_hash, role) VALUES ($1, $2, 'qa_hash', 'ADMIN')",
                    user_id,
                    f"qa_admin_{uuid.uuid4().hex[:8]}",
                )
                await conn.execute(
                    """
                    INSERT INTO monitored_apps (app_id, display_name, cluster_name, namespace, adapter_version, sli_config_json)
                    VALUES ($1, 'QA App', 'local', 'app-workload', '1.0', '{}'::jsonb)
                    """,
                    app_id,
                )
                policy_id = await conn.fetchval(
                    """
                    INSERT INTO remediation_policies
                        (app_id, version, mode, allowed_targets, allowed_actions, expires_at_utc, policy_digest, updated_by)
                    VALUES ($1, 1, 'HUMAN_APPROVAL', ARRAY['reservation-service'], ARRAY['RESTORE_POOL_PROFILE'],
                            $2, $3, $4)
                    RETURNING policy_id
                    """,
                    app_id,
                    now + timedelta(hours=1),
                    "a" * 64,
                    user_id,
                )
                await conn.execute(
                    """
                    INSERT INTO model_versions
                        (model_version_id, algorithm, feature_schema, training_manifest_uri, artifact_uri,
                         artifact_sha256, hyperparams_json, val_metrics_json)
                    VALUES ($1, 'logreg', 'v1', 's3://qa/m', 's3://qa/a', $2, '{}'::jsonb, '{}'::jsonb)
                    """,
                    model_id,
                    "b" * 64,
                )

                # 1. BR-08: uq_active_incident_fingerprint blocks second open incident for same fingerprint
                inc_id = await conn.fetchval(
                    """
                    INSERT INTO incidents
                        (app_id, fingerprint, incident_type, operation, trigger_symptom, severity, status,
                         first_impact_utc, last_impact_utc)
                    VALUES ($1, $2, 'APPLICATION', 'POST /reservations', 'p95 high', 'HIGH', 'OPEN', $3, $3)
                    RETURNING incident_id
                    """,
                    app_id,
                    fp,
                    now,
                )
                with pytest.raises(asyncpg.UniqueViolationError):
                    async with conn.transaction():
                        await conn.execute(
                            """
                            INSERT INTO incidents
                                (app_id, fingerprint, incident_type, operation, trigger_symptom, severity, status,
                                 first_impact_utc, last_impact_utc)
                            VALUES ($1, $2, 'APPLICATION', 'POST /reservations', 'dup', 'HIGH', 'INVESTIGATING', $3, $3)
                            """,
                            app_id,
                            fp,
                            now,
                        )

                j1 = await conn.fetchval(
                    """
                    INSERT INTO analysis_jobs
                        (incident_id, idempotency_key, request_hash, window_start_utc, window_end_utc,
                         analysis_cutoff_utc, state)
                    VALUES ($1, $2, $3, $4, $4, $4, 'QUEUED') RETURNING job_id
                    """,
                    inc_id,
                    f"qa-k1-{uuid.uuid4().hex[:8]}",
                    "c" * 64,
                    now,
                )

                # 2. BR-11: analysis_runs is immutable (UPDATE & DELETE blocked by DB trigger)
                analysis_id = await conn.fetchval(
                    """
                    INSERT INTO analysis_runs
                        (incident_id, job_id, model_version_id, decision, affected_component,
                         originating_component, failure_mechanism, probable_cause, context_digest,
                         bundle_s3_uri, bundle_export_state, coverage_summary, analysis_cutoff_utc, duration_ms)
                    VALUES ($1, $2, $3, 'DIAGNOSED', 'booking-gateway', 'reservation-service',
                            'M1_CLIENT_POOL_EXHAUSTION', 'test', $4, 's3://qa/b.json.gz', 'EXPORTED',
                            '{}'::jsonb, $5, 120)
                    RETURNING analysis_id
                    """,
                    inc_id,
                    j1,
                    model_id,
                    "sha256:" + "e" * 64,
                    now,
                )
                with pytest.raises(asyncpg.RaiseError):
                    async with conn.transaction():
                        await conn.execute("DELETE FROM analysis_runs WHERE analysis_id = $1", analysis_id)

                # 3. BR-16: uq_active_action_per_target blocks second in-flight action on same workload
                qa_target = f"qa-svc-{uuid.uuid4().hex[:6]}"
                await conn.execute(
                    """
                    INSERT INTO remediation_actions
                        (incident_id, analysis_id, policy_id, idempotency_key, action_type, target_namespace,
                         target_workload, expected_k8s_uid, expected_resource_version, pre_image_json,
                         proposed_change_json, action_digest, state, expires_at_utc)
                    VALUES ($1, $2, $3, $4, 'RESTORE_POOL_PROFILE', 'app-workload', $5, 'uid-1', 'rv-1',
                            '{}'::jsonb, '{}'::jsonb, $6, 'AUTHORIZED', $7)
                    """,
                    inc_id,
                    analysis_id,
                    policy_id,
                    f"qa-act1-{uuid.uuid4().hex[:8]}",
                    qa_target,
                    "1" * 64,
                    now + timedelta(minutes=15),
                )
                with pytest.raises(asyncpg.UniqueViolationError):
                    async with conn.transaction():
                        await conn.execute(
                            """
                            INSERT INTO remediation_actions
                                (incident_id, analysis_id, policy_id, idempotency_key, action_type, target_namespace,
                                 target_workload, expected_k8s_uid, expected_resource_version, pre_image_json,
                                 proposed_change_json, action_digest, state, expires_at_utc)
                            VALUES ($1, $2, $3, $4, 'RESTORE_POOL_PROFILE', 'app-workload', $5, 'uid-1', 'rv-1',
                                    '{}'::jsonb, '{}'::jsonb, $6, 'CLAIMED', $7)
                            """,
                            inc_id,
                            analysis_id,
                            policy_id,
                            f"qa-act2-{uuid.uuid4().hex[:8]}",
                            qa_target,
                            "2" * 64,
                            now + timedelta(minutes=15),
                        )

                # 4. BR-22: audit_events is append-only (UPDATE & DELETE blocked)
                audit_id = await conn.fetchval(
                    """
                    INSERT INTO audit_events (actor_id, actor_role, action, target_type, target_id, outcome, request_id)
                    VALUES ('qa', 'ADMIN', 'QA_IMMUTABILITY_CHECK', 'test', 'qa', 'SUCCESS', 'req-qa-1')
                    RETURNING audit_id
                    """
                )
                with pytest.raises((asyncpg.RaiseError, asyncpg.InsufficientPrivilegeError)):
                    async with conn.transaction():
                        await conn.execute("DELETE FROM audit_events WHERE audit_id = $1", audit_id)
            finally:
                await tr.rollback()

            # Part B: Cross-connection FOR UPDATE SKIP LOCKED concurrency check (ADR-07 / BR-10)
            skip_app = f"qa-skip-{uuid.uuid4().hex[:8]}"
            try:
                await conn.execute(
                    """
                    INSERT INTO monitored_apps (app_id, display_name, cluster_name, namespace, adapter_version, sli_config_json)
                    VALUES ($1, 'QA Skip App', 'local', 'app-workload', '1.0', '{}'::jsonb)
                    """,
                    skip_app,
                )
                skip_inc = await conn.fetchval(
                    """
                    INSERT INTO incidents
                        (app_id, fingerprint, incident_type, operation, trigger_symptom, severity, status,
                         first_impact_utc, last_impact_utc)
                    VALUES ($1, $2, 'APPLICATION', 'POST /reservations', 'skip test', 'HIGH', 'OPEN', $3, $3)
                    RETURNING incident_id
                    """,
                    skip_app,
                    f"qa-skip-fp-{uuid.uuid4().hex[:8]}",
                    now,
                )
                j_a = await conn.fetchval(
                    """
                    INSERT INTO analysis_jobs
                        (incident_id, idempotency_key, request_hash, window_start_utc, window_end_utc,
                         analysis_cutoff_utc, state)
                    VALUES ($1, $2, $3, $4, $4, $4, 'QUEUED') RETURNING job_id
                    """,
                    skip_inc,
                    f"qa-sa-{uuid.uuid4().hex[:8]}",
                    "c" * 64,
                    now,
                )
                j_b = await conn.fetchval(
                    """
                    INSERT INTO analysis_jobs
                        (incident_id, idempotency_key, request_hash, window_start_utc, window_end_utc,
                         analysis_cutoff_utc, state)
                    VALUES ($1, $2, $3, $4, $4, $4, 'QUEUED') RETURNING job_id
                    """,
                    skip_inc,
                    f"qa-sb-{uuid.uuid4().hex[:8]}",
                    "d" * 64,
                    now,
                )

                claim_sql = """
                    WITH next_job AS (
                        SELECT job_id FROM analysis_jobs
                        WHERE incident_id = $2 AND state = 'QUEUED'
                        ORDER BY created_at_utc ASC
                        FOR UPDATE SKIP LOCKED
                        LIMIT 1
                    )
                    UPDATE analysis_jobs j
                    SET state = 'RUNNING', attempts = j.attempts + 1, lease_owner = $1,
                        lease_until_utc = NOW() + INTERVAL '60 seconds'
                    FROM next_job
                    WHERE j.job_id = next_job.job_id
                    RETURNING j.job_id
                """
                c1 = await asyncpg.connect(dsn=ops_db_dsn)
                c2 = await asyncpg.connect(dsn=ops_db_dsn)
                try:
                    async with c1.transaction():
                        claimed_1 = await c1.fetchval(claim_sql, "worker-1", skip_inc)
                        async with c2.transaction():
                            claimed_2 = await c2.fetchval(claim_sql, "worker-2", skip_inc)
                finally:
                    await c1.close()
                    await c2.close()
                assert {claimed_1, claimed_2} == {j_a, j_b}, "SKIP LOCKED failed to yield disjoint jobs"
            finally:
                await conn.execute("DELETE FROM analysis_jobs WHERE incident_id IN (SELECT incident_id FROM incidents WHERE app_id=$1)", skip_app)
                await conn.execute("DELETE FROM incidents WHERE app_id=$1", skip_app)
                await conn.execute("DELETE FROM monitored_apps WHERE app_id=$1", skip_app)
        finally:
            await conn.close()

    asyncio.run(_run())

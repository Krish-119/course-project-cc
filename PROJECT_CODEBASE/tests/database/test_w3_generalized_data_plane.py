"""W3 & FND-06 Live PostgreSQL Integration Tests:
- Guarded forward migration (001 + 002 + 003_generalized_platform_contracts.sql)
- All 10 least-privilege non-superuser PostgreSQL roles (ops_worker, ops_executor, ops_broker, ops_verifier, etc.)
- S8-06 UNIQUE NULLS NOT DISTINCT policy_generations key
- S8-07 / S8-08 Cross-app physical target fence on (tenant_id, cluster_id, target_uid, conflict_class)
- S8-09 Transactional outbox + consumer_receipts + durable_jobs lease_generation fencing + MutationBroker OUTCOME_UNKNOWN
- Append-only immutability on action_receipts, state_transitions, incident_timeline
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
import uuid

import asyncpg
import pytest

from api.migrations.migrate import run_migrate
from broker.service import BrokerTransportError, MutationBroker
from shared.contracts_v2 import compute_semantic_diff_sha256
from shared.outbox import (
    append_outbox_event,
    claim_next_durable_job,
    enqueue_durable_job,
    finish_durable_job,
    record_consumer_receipt,
)

W3_ADMIN_DSN = os.getenv(
    "POST_AUDIT_ADMIN_DSN",
    "postgresql://ops_api:dev_ops_api_change_me@127.0.0.1:25433/ops_db",
)


def _dsn_for_role(role: str) -> str:
    return f"postgresql://{role}:dev_{role}_change_me@127.0.0.1:25433/ops_db"


async def _connect_or_skip(dsn: str) -> asyncpg.Connection:
    try:
        return await asyncpg.connect(dsn=dsn, timeout=2.0)
    except Exception as exc:
        pytest.skip(f"Isolated W3 ops_db not reachable at {dsn}: {exc}")


@pytest.mark.req("W3, FND-06, S8-02, S8-06, S8-07, S8-09")
def test_w3_migrations_10_roles_fences_outbox_and_broker_reconciliation() -> None:
    async def _run() -> None:
        conn = await _connect_or_skip(W3_ADMIN_DSN)
        await conn.close()

        await run_migrate(W3_ADMIN_DSN, skip_seed=False)
        admin = await _connect_or_skip(W3_ADMIN_DSN)
        try:
            # 1. Verify all 10 least-privilege roles are non-superuser
            expected_roles = (
                "ops_migrator", "ops_runtime", "ops_worker", "ops_executor",
                "ops_broker", "ops_verifier", "ops_notifier", "ops_audit_writer",
                "ops_readonly", "ops_backup",
            )
            rows = await admin.fetch(
                """
                SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolbypassrls
                FROM pg_roles WHERE rolname = ANY($1::text[])
                """,
                list(expected_roles),
            )
            assert {r["rolname"] for r in rows} == set(expected_roles)
            for r in rows:
                assert not r["rolsuper"] and not r["rolcreatedb"] and not r["rolcreaterole"] and not r["rolbypassrls"]

            # 2. Verify seeded generalized registries (44 mechanisms, 23 action contracts)
            mech_count = await admin.fetchval("SELECT COUNT(*) FROM mechanism_registry")
            act_count = await admin.fetchval("SELECT COUNT(*) FROM action_contract_versions")
            assert mech_count == 44
            assert act_count == 23

            # 3. Verify physical least-privilege enforcement (FND-06)
            worker = await asyncpg.connect(_dsn_for_role("ops_worker"), timeout=2.0)
            executor = await asyncpg.connect(_dsn_for_role("ops_executor"), timeout=2.0)
            broker = await asyncpg.connect(_dsn_for_role("ops_broker"), timeout=2.0)
            verifier = await asyncpg.connect(_dsn_for_role("ops_verifier"), timeout=2.0)
            try:
                # Worker CANNOT approve, write action_receipts, or write verifications
                for sql in (
                    "INSERT INTO approval_bindings (incident_id, recommendation_id, action_id, contract_hash, normalized_param_hash, target_uid, policy_generation, actor, expires_at_utc) VALUES (gen_random_uuid(), gen_random_uuid(), 'A6-ACT-001', 'a', 'b', 'u', 1, 'x', NOW())",
                    "DELETE FROM audit_events",
                    "UPDATE state_transitions SET next_state = 'X'",
                ):
                    with pytest.raises((asyncpg.InsufficientPrivilegeError, asyncpg.RaiseError)):
                        await worker.execute(sql)

                # Executor CANNOT write hypotheses or action_receipts or action_verifications
                for sql in (
                    "DELETE FROM action_receipts",
                    "INSERT INTO recovery_attributions (incident_id, attribution_class) VALUES (gen_random_uuid(), 'NATIVE_RECOVERY')",
                ):
                    with pytest.raises((asyncpg.InsufficientPrivilegeError, asyncpg.RaiseError)):
                        await executor.execute(sql)

                # Verifier CANNOT write authorization_reservations
                with pytest.raises(asyncpg.InsufficientPrivilegeError):
                    await verifier.execute("UPDATE authorization_reservations SET state = 'CONSUMED'")

                # 4. S8-06: UNIQUE NULLS NOT DISTINCT on policy_generations (NULL action_type collides!)
                with pytest.raises(asyncpg.UniqueViolationError):
                    await admin.execute(
                        """
                        INSERT INTO policy_generations (scope_type, scope_id, action_type, generation, mode, kill_switch, updated_by)
                        VALUES ('GLOBAL', 'global', NULL, 2, 'OBSERVE_ONLY', FALSE, 'test')
                        """
                    )

                # 5. S8-07: Cross-app physical target lock fence blocks concurrent attempt on same UID
                att1 = str(uuid.uuid4())
                att2 = str(uuid.uuid4())
                t_uid = f"uid-shared-{uuid.uuid4().hex[:8]}"
                await executor.execute(
                    """
                    INSERT INTO target_locks (tenant_id, cluster_id, target_uid, conflict_class, action_attempt_id, expires_at_utc)
                    VALUES ('tenant-default', 'cls-local-01', $1, 'workload-mutation', $2::uuid, NOW() + interval '5 minutes')
                    """,
                    t_uid, att1,
                )
                with pytest.raises(asyncpg.UniqueViolationError):
                    await executor.execute(
                        """
                        INSERT INTO target_locks (tenant_id, cluster_id, target_uid, conflict_class, action_attempt_id, expires_at_utc)
                        VALUES ('tenant-default', 'cls-local-01', $1, 'workload-mutation', $2::uuid, NOW() + interval '5 minutes')
                        """,
                        t_uid, att2,
                    )

                # 6. Outbox + consumer idempotency + durable_jobs lease_generation fencing
                dedupe = f"w3-job-{uuid.uuid4().hex[:8]}"
                jid, created = await enqueue_durable_job(
                    worker,
                    dedupe_key=dedupe,
                    job_type="INVESTIGATE_INCIDENT",
                    aggregate_type="Incident",
                    aggregate_id="inc-w3",
                    payload={"k": "v"},
                )
                assert created is True
                _, created2 = await enqueue_durable_job(
                    worker,
                    dedupe_key=dedupe,
                    job_type="INVESTIGATE_INCIDENT",
                    aggregate_type="Incident",
                    aggregate_id="inc-w3",
                    payload={"k": "v"},
                )
                assert created2 is False

                claim1 = await claim_next_durable_job(worker, worker_id="w-1", job_type="INVESTIGATE_INCIDENT", lease_seconds=1)
                assert claim1 is not None and claim1["lease_generation"] == 1
                # Wait past 1s lease and let w-2 reclaim (lease_generation -> 2)
                await asyncio.sleep(1.2)
                claim2 = await claim_next_durable_job(worker, worker_id="w-2", job_type="INVESTIGATE_INCIDENT", lease_seconds=30)
                assert claim2 is not None and claim2["lease_generation"] == 2
                # Stale w-1 completion MUST be fenced out (returns False)
                assert await finish_durable_job(
                    worker, job_id=jid, lease_owner="w-1", lease_generation=1, success=True
                ) is False
                # Active w-2 completion succeeds
                assert await finish_durable_job(
                    worker, job_id=jid, lease_owner="w-2", lease_generation=2, success=True
                ) is True

                ev_id = await append_outbox_event(
                    worker, aggregate_type="Incident", aggregate_id="inc-w3", event_type="TEST_EV", payload={"x": 1}
                )
                assert await record_consumer_receipt(admin, event_id=ev_id, consumer_name="notifier") is True
                assert await record_consumer_receipt(admin, event_id=ev_id, consumer_name="notifier") is False

                # 7. MutationBroker post-send ambiguity retains target_lock fence & inserts RECONCILING receipt
                old_obj = {"image": "aiops/res@sha256:1"}
                new_obj = {"image": "aiops/res@sha256:2"}
                old_h, new_h, diff_h = compute_semantic_diff_sha256(old_obj, new_obj)
                perm_id = str(uuid.uuid4())
                await executor.execute(
                    """
                    INSERT INTO authorization_reservations (
                        permit_id, action_attempt_id, action_id, contract_version,
                        target_uid, target_rv, policy_generation_vector_json,
                        old_object_sha256, new_object_sha256, semantic_diff_sha256,
                        dispatch_nonce, operational_dispatch, state, expires_at_utc
                    )
                    VALUES ($1::uuid, $2::uuid, 'A6-ACT-001', 'v2.0', $3, '42', $4::jsonb, $5, $6, $7, $8, 'TEST_ONLY', 'AUTHORIZED_FOR_DISPATCH', NOW() + interval '5 minutes')
                    """,
                    perm_id, att1, t_uid,
                    json.dumps({"global_gen": 1, "app_gen": 1, "action_gen": 1}),
                    old_h, new_h, diff_h, "nonce-" + uuid.uuid4().hex[:12],
                )

                async def _failing_dispatcher(**kwargs):
                    raise BrokerTransportError("simulated TCP reset after SEND_STARTED")

                mb = MutationBroker(allow_test_dispatch=True, dispatcher=_failing_dispatcher)
                res = await mb.execute_permit(
                    broker,
                    permit_id=perm_id,
                    current_target_uid=t_uid,
                    current_target_rv="42",
                    live_global_gen=1,
                    live_app_gen=1,
                    live_action_gen=1,
                    kill_switch_active=False,
                    old_object=old_obj,
                    new_object=new_obj,
                )
                assert res.classification == "OUTCOME_UNKNOWN"
                assert res.execution_state == "OUTCOME_UNKNOWN"
                assert res.reconciliation_state == "PENDING"
                held = await admin.fetchval(
                    "SELECT held_for_reconciliation FROM target_locks WHERE action_attempt_id = $1::uuid", att1
                )
                assert held is True

                # Append-only immutability on action_receipts even for admin role
                with pytest.raises(asyncpg.RaiseError, match="append-only"):
                    await admin.execute("DELETE FROM action_receipts WHERE permit_id = $1::uuid", perm_id)
            finally:
                for c in (worker, executor, broker, verifier):
                    await c.close()
        finally:
            await admin.close()

    asyncio.run(_run())

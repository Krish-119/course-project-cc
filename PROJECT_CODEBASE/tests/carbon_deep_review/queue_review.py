"""BR-013/014, SR-008, W3/W11. Isolated PostgreSQL test. Run with python from repo root."""
import asyncio
import json
from pathlib import Path
import sys
import uuid
from unittest.mock import patch

import asyncpg

sys.path.insert(0, str(Path("platform").resolve()))
from shared.outbox import claim_next_durable_job, enqueue_durable_job, finish_durable_job
from verifier import main as verifier

async def run():
    conn = await asyncpg.connect(host="127.0.0.1", port=56783, user="postgres",
                                 password="disposable_carbon_local", database="postgres")
    ddl = Path("platform/api/migrations/003_generalized_platform_contracts.sql").read_text(encoding="utf8")
    table = ddl.split("CREATE TABLE IF NOT EXISTS durable_jobs (")[1].split(");")[0]
    await conn.execute("CREATE TEMP TABLE durable_jobs (" + table + ");")
    await conn.execute("""
        CREATE TEMP TABLE incident_timeline(incident_id uuid,event_type text,actor_identity text,payload_json jsonb);
        CREATE TEMP TABLE recovery_attributions(incident_id uuid, attribution_class text,supporting_records_json jsonb);
    """)
    incident = str(uuid.uuid4())
    request = dict(incident_id=incident,action_id=None,action_dispatched_by_aiops=False,
                   sli_windows_success_rates=[1.0]*3,sli_windows_p95_ms=[100]*3,
                   desired_state_converged=True, original_mechanism_cleared=True,business_integrity_ok=True)
    async def enqueue(key):
        return await enqueue_durable_job(conn,dedupe_key=key,job_type="VERIFY_RECOVERY_V2",
            aggregate_type="Incident",aggregate_id=incident,payload={"request":request},max_attempts=1)
    await enqueue("first")
    print("duplicate created", (await enqueue("first"))[1])
    result = await verifier.process_one_verification_job_v2(conn,worker_id="isolated")
    print("no connected workload",result["verdict"],await conn.fetchval("SELECT payload_json FROM incident_timeline"))
    await enqueue("second")
    async def interrupt_after_claim(*args, **kwargs):
        job = await claim_next_durable_job(*args, **kwargs)
        await conn.execute("UPDATE durable_jobs SET lease_until_utc=now()-interval '1 second' WHERE state='RUNNING'")
        other = await claim_next_durable_job(conn,worker_id="replacement")
        print("replacement attempts/max",other["attempts"],other["max_attempts"])
        return job
    with patch.object(verifier,"claim_next_durable_job",interrupt_after_claim):
        stale = await verifier.process_one_verification_job_v2(conn,worker_id="original")
    count = await conn.fetchval("SELECT count(*) FROM recovery_attributions")
    print("stale job returned",stale["verdict"],"total attribution rows",count,
          "owner",await conn.fetchval("SELECT lease_owner FROM durable_jobs WHERE state='RUNNING'"))
    await conn.close()
    assert (result["verdict"] != "VERIFIED_RECOVERY" and count <= 1), "BR-013/W3 independent evidence and fencing"
asyncio.run(run())

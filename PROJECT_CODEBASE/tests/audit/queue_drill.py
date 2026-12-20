"""BR-08, BR-10, ADR-07. Private real PostgreSQL, concurrent creators and a retryable failure."""
import asyncio
import os
import uuid
from unittest.mock import AsyncMock
import asyncpg
from worker.main import IntelligenceWorker


async def run():
    dsn = os.environ["OPS_DB_URL"]
    if "@127.0.0.1:25433/ops_db" not in dsn:
        raise ValueError("Use the isolated audit database")
    key = str(uuid.uuid4())
    async def create():
        conn = await asyncpg.connect(dsn)
        try:
            return await conn.fetchval("""INSERT INTO incidents
                (app_id,fingerprint,incident_type,operation,trigger_symptom,severity,status,first_impact_utc,last_impact_utc)
                VALUES ('seat-reservation',$1,'APPLICATION','audit','fixture','HIGH','OPEN',now(),now())
                RETURNING incident_id""", key)
        except asyncpg.UniqueViolationError:
            return None
        finally:
            await conn.close()
    ids = [x for x in await asyncio.gather(create(),create()) if x]
    assert len(ids) == 1
    print("concurrent distinct active incident rows =",len(ids))
    conn = await asyncpg.connect(dsn)
    try:
        job = await conn.fetchval("""INSERT INTO analysis_jobs
            (incident_id,idempotency_key,request_hash,window_start_utc,window_end_utc,analysis_cutoff_utc,state)
            VALUES ($1,$2,repeat('0',64),now()-interval '60 seconds',now(),now(),'QUEUED')
            RETURNING job_id""",ids[0],key)
        worker = IntelligenceWorker(ops_db_dsn=dsn)
        worker.context_builder.build = AsyncMock(side_effect=TimeoutError("temporary source failure"))
        try:
            await worker.process_one_job(conn)
        except TimeoutError:
            pass
        second = await worker.process_one_job(conn)
        row = await conn.fetchrow("SELECT state,attempts,max_attempts FROM analysis_jobs WHERE job_id=$1",job)
        print("after retry:",dict(row),"worker result:",second)
        assert row["attempts"] >= 2 or row["state"] == "QUEUED", "retryable job stranded"
    finally:
        await conn.close()


if __name__ == "__main__":
    asyncio.run(run())

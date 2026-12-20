"""FR-08 / FR-09 / BR-10. Run only on the private audit database."""
import asyncio
import json
import os
from pathlib import Path
import asyncpg
from context.store import BundleStore
from worker.main import IntelligenceWorker
from worker.investigation.agent import BoundedInvestigationAgent


async def run():
    dsn = os.environ["OPS_DB_URL"]
    if "@127.0.0.1:25433/ops_db" not in dsn:
        raise ValueError("This script requires the isolated audit database")
    conn = await asyncpg.connect(dsn)
    try:
        worker = IntelligenceWorker(ops_db_dsn=dsn)
        counts = await worker.retriever.ingest_directory_to_db(conn)
        worker.agent = BoundedInvestigationAgent(enabled=True, ollama_url="http://127.0.0.1:1")
        snapshot = next(Path("reports/bundles").rglob("sha256_d9a04a*.gz"))
        bundle = BundleStore().load(str(snapshot))
        rank, agent, chunks = await worker.execute_pipeline(bundle=bundle, db_conn=conn, is_blind_eval=True)
        print(json.dumps(dict(ingested=counts, ranking=rank.ranked_candidates[0].ranking_score,
              model=rank.model_version, agent=agent.agent_status, backend=worker.retriever.embedder.backend,
              citations=[c["chunk_id"] for c in chunks])))
        assert chunks
        ids = [c["chunk_id"] for c in chunks]
        assert len(ids) == await conn.fetchval("SELECT count(*) FROM knowledge_chunks WHERE chunk_id=ANY($1::text[])", ids)
        assert agent.agent_status == "UNAVAILABLE_FALLBACK"
    finally:
        await conn.close()


if __name__ == "__main__":
    asyncio.run(run())

"""Idempotent Hybrid RAG knowledge re-index helper for ops_db (R2)."""

from __future__ import annotations

import argparse
import asyncio
import json
import os
from pathlib import Path
from typing import Any

from .retriever import HybridRetriever


async def reindex_knowledge_to_db(
    *,
    dsn: str | None = None,
    knowledge_dir: str | Path = "knowledge",
) -> dict[str, Any]:
    target_dsn = dsn or os.getenv("OPS_DB_ADMIN_URL") or os.getenv("OPS_DB_DSN") or os.getenv("OPS_DB_URL")
    if not target_dsn:
        raise RuntimeError("Missing OPS_DB_ADMIN_URL / OPS_DB_DSN / OPS_DB_URL for knowledge re-index")
    import asyncpg

    retriever = HybridRetriever(knowledge_dir=knowledge_dir)
    conn = await asyncpg.connect(target_dsn)
    try:
        return await retriever.ingest_directory_to_db(conn, knowledge_dir=knowledge_dir)
    finally:
        await conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Idempotently re-index knowledge/ Markdown docs into ops_db.")
    parser.add_argument("--knowledge-dir", default="knowledge", help="Path to knowledge directory.")
    parser.add_argument("--dsn", default=None, help="PostgreSQL DSN (defaults to OPS_DB_ADMIN_URL/OPS_DB_DSN).")
    args = parser.parse_args(argv)
    summary = asyncio.run(reindex_knowledge_to_db(dsn=args.dsn, knowledge_dir=args.knowledge_dir))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

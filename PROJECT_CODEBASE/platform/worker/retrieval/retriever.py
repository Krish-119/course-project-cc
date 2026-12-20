"""Hybrid RAG Retriever: PostgreSQL 16 FTS + pgvector HNSW RRF (k=60) + local offline fallback (docs/07 §7.3, BR-23)."""

from __future__ import annotations

import json
import math
import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import numpy as np

from .chunker import KnowledgeChunk, KnowledgeDocument, chunk_markdown_document, load_knowledge_directory, parse_markdown_document
from .embedder import TextEmbedder

RRF_K = 60
RRF_MIN_SCORE = 0.015

# Deterministic conflict precedence (docs/07 §7.3)
DOC_TYPE_PRECEDENCE: dict[str, int] = {
    "INFRA_POLICY_DOC": 4,
    "APPROVED_RUNBOOK": 3,
    "MECHANISM_CATALOGUE": 2,
    "VERIFIED_INCIDENT_SUMMARY": 1,
}

_WORD_RE = re.compile(r"[a-z0-9_]+")
_CONFLICT_PROHIBITED_TERMS = ("pg_terminate_backend", "enlarge pool during lock", "bypass approval")


@dataclass(frozen=True)
class RetrievedChunk:
    chunk_id: str
    doc_id: str
    doc_type: str
    version: str
    trust_level: str
    heading: str
    content: str
    rrf_score: float
    fts_rank: int | None = None
    vec_rank: int | None = None
    embedding_backend: str = "deterministic_hash_384"

    def to_dict(self) -> dict[str, Any]:
        return {
            "chunk_id": self.chunk_id,
            "doc_id": self.doc_id,
            "doc_type": self.doc_type,
            "version": self.version,
            "trust_level": self.trust_level,
            "heading": self.heading,
            "excerpt": self.content[:600],
            "rrf_score": round(self.rrf_score, 5),
            "embedding_backend": self.embedding_backend,
        }


@dataclass
class RetrievalResult:
    chunks: list[RetrievedChunk] = field(default_factory=list)
    rag_conflicts: list[dict[str, Any]] = field(default_factory=list)
    embedding_backend: str = "deterministic_hash_384"


def fuse_rrf(
    fts_ids: list[str],
    vec_ids: list[str],
    chunk_lookup: dict[str, dict[str, Any]],
    *,
    top_k: int = 5,
    k: int = RRF_K,
    min_score: float = RRF_MIN_SCORE,
    component_filter: list[str] | None = None,
    mechanism_filter: list[str] | None = None,
) -> RetrievalResult:
    """Fuse Top-K FTS and Top-K vector candidates via RRF(d) = 1/(k+r_fts) + 1/(k+r_vec) + metadata boost."""
    fts_rank_map = {cid: idx for idx, cid in enumerate(fts_ids, start=1)}
    vec_rank_map = {cid: idx for idx, cid in enumerate(vec_ids, start=1)}
    all_ids = sorted(set(fts_rank_map.keys()) | set(vec_rank_map.keys()))
    comp_set = {c for c in (component_filter or []) if c}
    mech_set = {m for m in (mechanism_filter or []) if m}

    scored: list[RetrievedChunk] = []
    for cid in all_ids:
        rf = fts_rank_map.get(cid)
        rv = vec_rank_map.get(cid)
        meta = chunk_lookup[cid]
        base_rrf = (1.0 / (k + rf) if rf is not None else 0.0) + (1.0 / (k + rv) if rv is not None else 0.0)
        boost = 0.0
        doc_comps = set(meta.get("applicable_components") or [])
        doc_mechs = set(meta.get("applicable_mechanisms") or [])
        if comp_set and (doc_comps & comp_set):
            boost += 0.012
        if mech_set and (doc_mechs & mech_set):
            boost += 0.008
        rrf = base_rrf + boost
        if rrf < min_score:
            continue
        scored.append(
            RetrievedChunk(
                chunk_id=cid,
                doc_id=str(meta["doc_id"]),
                doc_type=str(meta["doc_type"]),
                version=str(meta["version"]),
                trust_level=str(meta["trust_level"]),
                heading=str(meta["heading"]),
                content=str(meta["content"]),
                rrf_score=round(rrf, 6),
                fts_rank=rf,
                vec_rank=rv,
                embedding_backend=str(meta.get("embedding_backend") or "deterministic_hash_384"),
            )
        )

    # Sort by rrf_score DESC, then deterministic precedence DESC, then chunk_id ASC
    scored.sort(
        key=lambda c: (-c.rrf_score, -DOC_TYPE_PRECEDENCE.get(c.doc_type, 0), c.chunk_id)
    )
    top_chunks = scored[:top_k]

    # Conflict surfacing between VERIFIED_INCIDENT_SUMMARY and higher-precedence docs
    conflicts: list[dict[str, Any]] = []
    auth_chunks = [c for c in top_chunks if DOC_TYPE_PRECEDENCE.get(c.doc_type, 0) >= 3]
    mem_chunks = [c for c in top_chunks if c.doc_type == "VERIFIED_INCIDENT_SUMMARY"]
    if auth_chunks and mem_chunks:
        for mem in mem_chunks:
            lower = mem.content.lower()
            for term in _CONFLICT_PROHIBITED_TERMS:
                if term in lower:
                    conflicts.append(
                        {
                            "winner_chunk_id": auth_chunks[0].chunk_id,
                            "winner_doc_type": auth_chunks[0].doc_type,
                            "overridden_chunk_id": mem.chunk_id,
                            "reason": f"Operational memory conflicted with authoritative policy/runbook ({term})",
                        }
                    )
    return RetrievalResult(chunks=top_chunks, rag_conflicts=conflicts)


class LocalHybridRetriever:
    """In-memory Hybrid FTS + Cosine RRF retriever over `knowledge/` (offline/unit-test ready)."""

    def __init__(self, knowledge_dir: str | Path = "knowledge", embedder: TextEmbedder | None = None) -> None:
        self.knowledge_dir = Path(knowledge_dir)
        self.embedder = embedder or TextEmbedder()
        self.docs, self.chunks = load_knowledge_directory(self.knowledge_dir)
        self._embeddings: dict[str, np.ndarray] = {}
        self._chunk_tokens: dict[str, Counter[str]] = {}
        self._idf: dict[str, float] = {}
        self._index_chunks(self.chunks)

    def _index_chunks(self, chunks: list[KnowledgeChunk]) -> None:
        if not chunks:
            return
        texts = [f"{c.heading}\n{c.content}" for c in chunks]
        vecs = self.embedder.embed_texts(texts)
        df: Counter[str] = Counter()
        for c, v in zip(chunks, vecs):
            self._embeddings[c.chunk_id] = np.asarray(v, dtype=np.float32)
            toks = Counter(_WORD_RE.findall(f"{c.title} {c.heading} {c.content}".lower()))
            self._chunk_tokens[c.chunk_id] = toks
            for t in toks:
                df[t] += 1
        n_docs = max(len(chunks), 1)
        self._idf = {t: math.log(1.0 + (n_docs + 1.0) / (cnt + 1.0)) for t, cnt in df.items()}

    def add_document(self, doc: KnowledgeDocument) -> list[KnowledgeChunk]:
        new_chunks = chunk_markdown_document(doc)
        self.docs.append(doc)
        self.chunks.extend(new_chunks)
        self._index_chunks(self.chunks)
        return new_chunks

    def retrieve(
        self,
        query_text: str,
        *,
        doc_types: list[str] | None = None,
        mechanism_filter: list[str] | None = None,
        component_filter: list[str] | None = None,
        top_k: int = 5,
        is_blind_eval: bool = False,
        tenant_id: str | None = None,
    ) -> RetrievalResult:
        """Apply hard metadata filters (including BR-23 blind eval guard & tenant scope), then FTS + Cosine RRF."""
        eligible: list[KnowledgeChunk] = []
        allowed_scopes = {"global"} | ({tenant_id} if tenant_id else set())
        for c in self.chunks:
            if c.status != "approved":
                continue
            if getattr(c, "tenant_scope", "global") not in allowed_scopes:
                continue
            if is_blind_eval and c.doc_type == "VERIFIED_INCIDENT_SUMMARY":
                continue  # BR-23: zero cross-run leakage in blind evaluations
            if doc_types and c.doc_type not in doc_types:
                continue
            if mechanism_filter and not (set(c.applicable_mechanisms) & set(mechanism_filter)):
                continue
            eligible.append(c)

        if not eligible:
            return RetrievalResult(chunks=[], rag_conflicts=[], embedding_backend=self.embedder.backend)

        if component_filter:
            comp_matches = [c for c in eligible if set(c.applicable_components) & set(component_filter)]
            if comp_matches:
                eligible = comp_matches

        q_tokens = _WORD_RE.findall(query_text.lower())
        q_vec = np.asarray(self.embedder.embed_query(query_text), dtype=np.float32)

        fts_scored: list[tuple[float, str]] = []
        vec_scored: list[tuple[float, str]] = []
        lookup: dict[str, dict[str, Any]] = {}
        for c in eligible:
            lookup[c.chunk_id] = {
                "doc_id": c.doc_id,
                "doc_type": c.doc_type,
                "version": c.version,
                "trust_level": c.trust_level,
                "heading": c.heading,
                "content": c.content,
                "applicable_components": list(c.applicable_components),
                "applicable_mechanisms": list(c.applicable_mechanisms),
                "embedding_backend": self.embedder.backend,
            }
            toks = self._chunk_tokens.get(c.chunk_id, Counter())
            fts_val = sum(toks.get(t, 0) * self._idf.get(t, 1.0) for t in q_tokens)
            if fts_val > 0.0:
                fts_scored.append((fts_val, c.chunk_id))
            c_vec = self._embeddings[c.chunk_id]
            cos = float(np.dot(q_vec, c_vec))
            vec_scored.append((cos, c.chunk_id))

        fts_scored.sort(key=lambda x: (-x[0], x[1]))
        vec_scored.sort(key=lambda x: (-x[0], x[1]))
        res = fuse_rrf(
            [cid for _, cid in fts_scored[:15]],
            [cid for _, cid in vec_scored[:15]],
            lookup,
            top_k=min(top_k, 5),
            component_filter=component_filter,
            mechanism_filter=mechanism_filter,
        )
        res.embedding_backend = self.embedder.backend
        return res


class HybridRetriever:
    """PostgreSQL 16 FTS (`tsvector`) + `pgvector` HNSW cosine RRF retriever with local fallback."""

    def __init__(
        self,
        knowledge_dir: str | Path = "knowledge",
        embedder: TextEmbedder | None = None,
    ) -> None:
        self.embedder = embedder or TextEmbedder()
        self.knowledge_dir = Path(knowledge_dir)
        self.local_fallback = LocalHybridRetriever(self.knowledge_dir, embedder=self.embedder)

    @staticmethod
    def _pgvector_literal(vec: list[float]) -> str:
        return "[" + ",".join(f"{x:.6f}" for x in vec) + "]"

    @staticmethod
    async def _has_embedding_backend_column(conn: Any) -> bool:
        exists = await conn.fetchval(
            """
            SELECT EXISTS (
                SELECT 1 FROM information_schema.columns
                WHERE table_schema = 'public'
                  AND table_name = 'knowledge_chunks'
                  AND column_name = 'embedding_backend'
            )
            """
        )
        return bool(exists)

    @staticmethod
    async def _has_chunk_delete_privilege(conn: Any) -> bool:
        try:
            exists = await conn.fetchval(
                "SELECT has_table_privilege(current_user, 'knowledge_chunks', 'DELETE')"
            )
            return bool(exists)
        except Exception:
            return False

    async def ingest_directory_to_db(self, conn: Any, knowledge_dir: str | Path | None = None) -> dict[str, Any]:
        """Atomically upsert curated Markdown+YAML documents & 384-d chunks with embedding_backend provenance."""
        target_dir = Path(knowledge_dir) if knowledge_dir is not None else self.knowledge_dir
        docs, chunks = load_knowledge_directory(target_dir)
        texts = [f"{c.heading}\n{c.content}" for c in chunks]
        embeddings = self.embedder.embed_texts(texts)
        has_backend_col = await self._has_embedding_backend_column(conn)
        has_delete = await self._has_chunk_delete_privilege(conn)
        chunk_ids_by_doc: dict[str, list[str]] = {}
        for c in chunks:
            chunk_ids_by_doc.setdefault(c.doc_id, []).append(c.chunk_id)
        stale_deleted = 0

        async with conn.transaction():
            for doc in docs:
                eff_str = doc.effective_utc.strip()
                eff_dt = datetime.fromisoformat(eff_str[:-1] + "+00:00" if eff_str.endswith("Z") else eff_str)
                if eff_dt.tzinfo is None:
                    eff_dt = eff_dt.replace(tzinfo=timezone.utc)
                await conn.execute(
                    """
                    INSERT INTO knowledge_documents
                        (doc_id, doc_type, title, version, status, trust_level,
                         applicable_mechanisms, applicable_components, content_sha256, is_active, effective_utc)
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE, $10)
                    ON CONFLICT (doc_id) DO UPDATE SET
                        doc_type = EXCLUDED.doc_type,
                        title = EXCLUDED.title,
                        version = EXCLUDED.version,
                        status = EXCLUDED.status,
                        trust_level = EXCLUDED.trust_level,
                        applicable_mechanisms = EXCLUDED.applicable_mechanisms,
                        applicable_components = EXCLUDED.applicable_components,
                        content_sha256 = EXCLUDED.content_sha256,
                        is_active = TRUE,
                        effective_utc = EXCLUDED.effective_utc
                    """,
                    doc.doc_id,
                    doc.doc_type,
                    doc.title,
                    doc.version,
                    doc.status,
                    doc.trust_level,
                    doc.applicable_mechanisms,
                    doc.applicable_components,
                    doc.content_sha256,
                    eff_dt,
                )
            for chunk, vec in zip(chunks, embeddings):
                if has_backend_col:
                    await conn.execute(
                        """
                        INSERT INTO knowledge_chunks
                            (chunk_id, doc_id, chunk_index, heading, content, embedding, embedding_backend)
                        VALUES ($1, $2, $3, $4, $5, $6::vector, $7)
                        ON CONFLICT (chunk_id) DO UPDATE SET
                            chunk_index = EXCLUDED.chunk_index,
                            heading = EXCLUDED.heading,
                            content = EXCLUDED.content,
                            embedding = EXCLUDED.embedding,
                            embedding_backend = EXCLUDED.embedding_backend
                        """,
                        chunk.chunk_id,
                        chunk.doc_id,
                        chunk.chunk_index,
                        chunk.heading,
                        chunk.content,
                        self._pgvector_literal(vec),
                        self.embedder.backend,
                    )
                else:
                    await conn.execute(
                        """
                        INSERT INTO knowledge_chunks
                            (chunk_id, doc_id, chunk_index, heading, content, embedding)
                        VALUES ($1, $2, $3, $4, $5, $6::vector)
                        ON CONFLICT (chunk_id) DO UPDATE SET
                            chunk_index = EXCLUDED.chunk_index,
                            heading = EXCLUDED.heading,
                            content = EXCLUDED.content,
                            embedding = EXCLUDED.embedding
                        """,
                        chunk.chunk_id,
                        chunk.doc_id,
                        chunk.chunk_index,
                        chunk.heading,
                        chunk.content,
                        self._pgvector_literal(vec),
                    )
            if has_delete:
                for doc in docs:
                    keep_ids = chunk_ids_by_doc.get(doc.doc_id, [])
                    res = await conn.execute(
                        "DELETE FROM knowledge_chunks WHERE doc_id = $1 AND NOT (chunk_id = ANY($2::text[]))",
                        doc.doc_id,
                        keep_ids,
                    )
                    if isinstance(res, str) and res.startswith("DELETE "):
                        try:
                            stale_deleted += int(res.split()[-1])
                        except ValueError:
                            pass
        if target_dir == self.knowledge_dir:
            self.local_fallback = LocalHybridRetriever(self.knowledge_dir, embedder=self.embedder)
        return {
            "documents_ingested": len(docs),
            "chunks_ingested": len(chunks),
            "stale_chunks_deleted": stale_deleted,
            "embedding_backend": self.embedder.backend,
        }

    async def retrieve_from_db(
        self,
        conn: Any | None,
        query_text: str,
        *,
        doc_types: list[str] | None = None,
        mechanism_filter: list[str] | None = None,
        component_filter: list[str] | None = None,
        top_k: int = 5,
        is_blind_eval: bool = False,
    ) -> RetrievalResult:
        """Query PostgreSQL 16 FTS + pgvector cosine with hard filters, component/mechanism boost, and RRF (k=60)."""
        if conn is None:
            return self.local_fallback.retrieve(
                query_text,
                doc_types=doc_types,
                mechanism_filter=mechanism_filter,
                component_filter=component_filter,
                top_k=top_k,
                is_blind_eval=is_blind_eval,
            )

        has_backend_col = await self._has_embedding_backend_column(conn)
        q_vec = self._pgvector_literal(self.embedder.embed_query(query_text))
        where_clauses = [
            "d.status = 'approved'",
            "d.is_active = TRUE",
            "(c.chunk_id LIKE d.doc_id || ':v' || d.version || ':%' OR c.chunk_id NOT LIKE d.doc_id || ':v%:%')",
        ]
        params: list[Any] = []

        if is_blind_eval:
            where_clauses.append("d.doc_type <> 'VERIFIED_INCIDENT_SUMMARY'")
        if doc_types:
            params.append(doc_types)
            where_clauses.append(f"d.doc_type = ANY(${len(params)}::text[])")
        if mechanism_filter:
            params.append(mechanism_filter)
            where_clauses.append(f"d.applicable_mechanisms && ${len(params)}::text[]")

        where_sql = " AND ".join(where_clauses)
        backend_col_select = "c.embedding_backend," if has_backend_col else f"'{self.embedder.backend}'::text AS embedding_backend,"

        # 1. Top-15 FTS candidates
        fts_params = list(params) + [query_text]
        q_idx = len(fts_params)
        fts_rows = await conn.fetch(
            f"""
            SELECT c.chunk_id, c.doc_id, d.doc_type, d.version, d.trust_level, c.heading, c.content,
                   d.applicable_mechanisms, d.applicable_components,
                   {backend_col_select}
                   ts_rank_cd(c.fts_tsv, plainto_tsquery('english', ${q_idx})) AS fts_score
            FROM knowledge_chunks c
            JOIN knowledge_documents d ON d.doc_id = c.doc_id
            WHERE {where_sql}
              AND c.fts_tsv @@ plainto_tsquery('english', ${q_idx})
            ORDER BY fts_score DESC, c.chunk_id ASC
            LIMIT 15
            """,
            *fts_params,
        )

        # 2. Top-15 pgvector cosine candidates (strictly filtered to matching embedding_backend: BR-23)
        vec_params = list(params) + [q_vec]
        v_idx = len(vec_params)
        vec_where = where_sql
        if has_backend_col:
            vec_params.append(self.embedder.backend)
            b_idx = len(vec_params)
            vec_where = f"{where_sql} AND c.embedding_backend = ${b_idx}"

        vec_order_prefix = ""
        if component_filter:
            vec_params.append(component_filter)
            c_idx = len(vec_params)
            vec_order_prefix = f"(d.applicable_components && ${c_idx}::text[]) DESC, "

        vec_rows = await conn.fetch(
            f"""
            SELECT c.chunk_id, c.doc_id, d.doc_type, d.version, d.trust_level, c.heading, c.content,
                   d.applicable_mechanisms, d.applicable_components,
                   {backend_col_select}
                   1.0 - (c.embedding <=> ${v_idx}::vector) AS cos_sim
            FROM knowledge_chunks c
            JOIN knowledge_documents d ON d.doc_id = c.doc_id
            WHERE {vec_where}
            ORDER BY {vec_order_prefix}c.embedding <=> ${v_idx}::vector ASC, c.chunk_id ASC
            LIMIT 15
            """,
            *vec_params,
        )

        lookup: dict[str, dict[str, Any]] = {}
        for r in list(fts_rows) + list(vec_rows):
            lookup[r["chunk_id"]] = dict(r)

        if not lookup:
            return self.local_fallback.retrieve(
                query_text,
                doc_types=doc_types,
                mechanism_filter=mechanism_filter,
                component_filter=component_filter,
                top_k=top_k,
                is_blind_eval=is_blind_eval,
            )

        res = fuse_rrf(
            [r["chunk_id"] for r in fts_rows],
            [r["chunk_id"] for r in vec_rows],
            lookup,
            top_k=min(top_k, 5),
            component_filter=component_filter,
            mechanism_filter=mechanism_filter,
        )
        res.embedding_backend = self.embedder.backend
        return res


async def index_verified_incident_summary(
    *,
    conn: Any | None,
    incident_id: str,
    incident_status: str,
    is_blind_eval: bool,
    originating_component: str,
    failure_mechanism: str,
    probable_cause: str,
    resolution_summary: str,
    retriever: HybridRetriever,
    human_approved_postmortem: bool = False,
) -> dict[str, Any]:
    """
    Enforce BR-23: Auto-index a redacted `VERIFIED_INCIDENT_SUMMARY` ONLY after an incident
    reaches `RESOLVED_VERIFIED` (or `ESCALATED_REVIEWED` with explicit human postmortem approval)
    AND `is_blind_eval == FALSE`.
    """
    if is_blind_eval:
        return {"indexed": False, "reason": "SKIPPED_BLIND_EVAL_BR23"}
    if incident_status == "RESOLVED_VERIFIED":
        pass
    elif incident_status == "ESCALATED_REVIEWED" and human_approved_postmortem:
        pass
    else:
        return {"indexed": False, "reason": f"SKIPPED_UNVERIFIED_STATUS_{incident_status}"}

    doc_id = f"inc-summary-{incident_id[:16]}"
    md = (
        f"---\n"
        f"doc_id: {doc_id}\n"
        f"doc_type: VERIFIED_INCIDENT_SUMMARY\n"
        f'title: "Verified Incident Summary {incident_id[:12]}"\n'
        f'version: "1.0.0"\n'
        f"status: approved\n"
        f'applicable_mechanisms: ["{failure_mechanism}"]\n'
        f'applicable_components: ["{originating_component}"]\n'
        f"trust_level: operational_memory\n"
        f'effective_utc: "2026-12-10T00:00:00Z"\n'
        f"---\n\n"
        f"## Verified Diagnosis\n"
        f"Originating component `{originating_component}` experienced `{failure_mechanism}`.\n"
        f"{probable_cause}\n\n"
        f"## Verified Resolution\n"
        f"{resolution_summary}\n"
    )
    doc = parse_markdown_document(md)
    chunks = chunk_markdown_document(doc)
    embeddings = retriever.embedder.embed_texts([f"{c.heading}\n{c.content}" for c in chunks])

    if conn is not None:
        has_backend_col = await retriever._has_embedding_backend_column(conn)
        async with conn.transaction():
            await conn.execute(
                """
                INSERT INTO knowledge_documents
                    (doc_id, doc_type, title, version, status, trust_level,
                     applicable_mechanisms, applicable_components, content_sha256, is_active)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE)
                ON CONFLICT (doc_id) DO NOTHING
                """,
                doc.doc_id,
                doc.doc_type,
                doc.title,
                doc.version,
                doc.status,
                doc.trust_level,
                doc.applicable_mechanisms,
                doc.applicable_components,
                doc.content_sha256,
            )
            for chunk, vec in zip(chunks, embeddings):
                if has_backend_col:
                    await conn.execute(
                        """
                        INSERT INTO knowledge_chunks
                            (chunk_id, doc_id, chunk_index, heading, content, embedding, embedding_backend)
                        VALUES ($1, $2, $3, $4, $5, $6::vector, $7)
                        ON CONFLICT (chunk_id) DO NOTHING
                        """,
                        chunk.chunk_id,
                        chunk.doc_id,
                        chunk.chunk_index,
                        chunk.heading,
                        chunk.content,
                        HybridRetriever._pgvector_literal(vec),
                        retriever.embedder.backend,
                    )
                else:
                    await conn.execute(
                        """
                        INSERT INTO knowledge_chunks (chunk_id, doc_id, chunk_index, heading, content, embedding)
                        VALUES ($1, $2, $3, $4, $5, $6::vector)
                        ON CONFLICT (chunk_id) DO NOTHING
                        """,
                        chunk.chunk_id,
                        chunk.doc_id,
                        chunk.chunk_index,
                        chunk.heading,
                        chunk.content,
                        HybridRetriever._pgvector_literal(vec),
                    )
    else:
        retriever.local_fallback.add_document(doc)

    return {
        "indexed": True,
        "doc_id": doc.doc_id,
        "chunks_added": len(chunks),
        "embedding_backend": retriever.embedder.backend,
    }

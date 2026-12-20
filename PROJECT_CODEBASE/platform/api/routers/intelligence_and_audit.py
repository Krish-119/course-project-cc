"""Model registry, Hybrid RAG knowledge document ingestion, evaluation reports, and audit log endpoints."""

from __future__ import annotations

import hashlib
import math
from pathlib import Path
import re
from typing import Any, Literal

from fastapi import APIRouter, Depends, Query, Request
from pydantic import BaseModel, Field

from shared.db import DatabasePool
from shared.models import sha256_hex

from ..auth import Actor, require_role
from ..deps import (
    APIError,
    decode_cursor,
    encode_cursor,
    get_db,
    get_request_id,
    serialize_record,
    write_audit_event,
)

router = APIRouter(prefix="/api/v1", tags=["intelligence-and-audit"])

_EMBED_DIM = 384
_HEADING_SPLIT_RE = re.compile(r"(?m)^(#{1,3}\s+.+)$")


def _chunk_markdown(title: str, markdown_text: str) -> list[tuple[str, str]]:
    """Heading-aware Markdown chunker preserving section titles."""
    parts = _HEADING_SPLIT_RE.split(markdown_text.strip())
    chunks: list[tuple[str, str]] = []
    current_heading = title
    buffer: list[str] = []

    for part in parts:
        stripped = part.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            if buffer:
                chunks.append((current_heading[:200], "\n\n".join(buffer).strip()))
                buffer = []
            current_heading = stripped.lstrip("#").strip() or title
        else:
            buffer.append(stripped)

    if buffer:
        chunks.append((current_heading[:200], "\n\n".join(buffer).strip()))

    if not chunks:
        chunks.append((title[:200], markdown_text.strip()))
    return chunks


def _compute_embedding_384(text: str) -> tuple[list[float], str]:
    """Compute a 384-d unit vector and return (vector, honest_embedding_backend)."""
    try:
        from fastembed import TextEmbedding  # type: ignore[import-not-found]

        embedder = TextEmbedding(model_name="BAAI/bge-small-en-v1.5")
        vec_arr = next(iter(embedder.embed([text])))
        return [round(float(x), 6) for x in vec_arr], "bge-small-en-v1.5"
    except Exception:
        pass

    # shortcut: offline deterministic trigram projection fallback when fastembed weights aren't cached locally.
    vec = [0.0] * _EMBED_DIM
    tokens = re.findall(r"[a-z0-9_]+", text.lower())
    if not tokens:
        vec[0] = 1.0
        return vec, "deterministic_hash_384"
    for tok in tokens:
        digest = hashlib.sha256(tok.encode("utf-8")).digest()
        idx = int.from_bytes(digest[:2], "big") % _EMBED_DIM
        sign = 1.0 if (digest[2] & 1) == 0 else -1.0
        vec[idx] += sign
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [round(v / norm, 6) for v in vec], "deterministic_hash_384"


def _vec_to_pgvector_literal(vec: list[float]) -> str:
    return "[" + ",".join(f"{v:.6f}" for v in vec) + "]"


class KnowledgeDocIngestRequest(BaseModel):
    doc_id: str = Field(min_length=2, max_length=64, pattern=r"^[a-zA-Z0-9._:-]{2,64}$")
    doc_type: Literal[
        "MECHANISM_CATALOGUE",
        "APPROVED_RUNBOOK",
        "INFRA_POLICY_DOC",
        "VERIFIED_INCIDENT_SUMMARY",
    ]
    title: str = Field(min_length=2, max_length=200)
    version: str = Field(default="1.0.0", max_length=32)
    status: Literal["draft", "approved", "deprecated"] = "approved"
    trust_level: Literal["authoritative", "operational_memory"] = "authoritative"
    applicable_mechanisms: list[str] = Field(default_factory=list)
    applicable_components: list[str] = Field(default_factory=list)
    content_markdown: str = Field(min_length=10, max_length=100000)


@router.get("/models")
async def list_models(
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """A13: Active & archived model manifests with honest ranker, IF, and embedding backend provenance."""
    rows = await db.fetch(
        "SELECT * FROM model_versions ORDER BY is_active DESC, created_at_utc DESC"
    )
    items = []
    active_ranker_id: str | None = None
    active_ranker_backend = "deterministic_expert_rules"
    has_fitted_if = False

    for r in rows:
        item = serialize_record(r)
        algo = str(item.get("algorithm") or "")
        art_uri = str(item.get("artifact_uri") or "")
        is_rule = (
            item["model_version_id"] == "expert_rules_v1"
            or algo in ("deterministic_expert_rules", "ExpertRuleRanker")
            or art_uri.startswith("builtin://")
            or art_uri.startswith("local://models/expert_rules")
        )
        item["ranker_backend"] = "deterministic_expert_rules" if is_rule else "trained_artifact"
        item["is_trained_artifact"] = not is_rule
        if "isolation_forest" in algo.lower() and not is_rule and item.get("is_active"):
            has_fitted_if = True
        elif item.get("is_active") and active_ranker_id is None:
            active_ranker_id = item["model_version_id"]
            active_ranker_backend = item["ranker_backend"]
        items.append(item)

    emb_backend: str | None = None
    try:
        emb_rows = await db.fetch(
            "SELECT DISTINCT embedding_backend FROM knowledge_chunks WHERE embedding_backend IS NOT NULL"
        )
        backends = sorted({str(er["embedding_backend"]) for er in emb_rows if er["embedding_backend"]})
        if len(backends) == 1:
            emb_backend = backends[0]
        elif len(backends) > 1:
            emb_backend = ",".join(backends)
    except Exception:
        emb_backend = None

    if emb_backend is None:
        _, emb_backend = _compute_embedding_384("probe")

    return {
        "items": items,
        "active_ranker_id": active_ranker_id,
        "active_ranker_backend": active_ranker_backend,
        "if_backend": "fitted_isolation_forest" if has_fitted_if else "heuristic_proxy",
        "embedding_backend": emb_backend,
    }


@router.get("/knowledge/documents")
async def list_knowledge_documents(
    doc_type: str | None = Query(default=None),
    status: str | None = Query(default=None),
    cursor: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    clauses: list[str] = []
    params: list[object] = []
    if doc_type:
        params.append(doc_type)
        clauses.append(f"d.doc_type = ${len(params)}")
    if status:
        params.append(status)
        clauses.append(f"d.status = ${len(params)}")
    decoded = decode_cursor(cursor)
    if decoded:
        c_ts, c_id = decoded
        params.append(c_ts)
        p_ts = len(params)
        params.append(c_id)
        p_id = len(params)
        clauses.append(f"(d.effective_utc, d.doc_id) < (${p_ts}, ${p_id})")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit + 1)
    rows = await db.fetch(
        f"""
        SELECT d.*, COUNT(c.chunk_id)::INT AS chunk_count
        FROM knowledge_documents d
        LEFT JOIN knowledge_chunks c ON c.doc_id = d.doc_id
        {where_sql}
        GROUP BY d.doc_id
        ORDER BY d.effective_utc DESC, d.doc_id DESC
        LIMIT ${len(params)}
        """,
        *params,
    )
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = (
        encode_cursor(page[-1]["effective_utc"], page[-1]["doc_id"])
        if has_more and page
        else None
    )
    return {"items": [serialize_record(r) for r in page], "next_cursor": next_cursor}


_KNOWLEDGE_DIR = Path(__file__).resolve().parents[3] / "knowledge"


def _resolve_knowledge_source_path(doc_id: str) -> str | None:
    if not _KNOWLEDGE_DIR.is_dir():
        return None
    for sub in ("runbooks", "policies", "catalogues", "incidents", ""):
        base = _KNOWLEDGE_DIR / sub if sub else _KNOWLEDGE_DIR
        cand = base / f"{doc_id}.md"
        if cand.is_file():
            try:
                return str(cand.relative_to(_KNOWLEDGE_DIR.parent)).replace("\\", "/")
            except ValueError:
                return str(cand)
    return None


@router.get("/knowledge/documents/{doc_id}")
async def get_knowledge_document(
    doc_id: str,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """R3: Return curated knowledge document metadata and ordered chunks for runbook inspection."""
    _ = actor
    clean_id = doc_id.strip()
    if not clean_id or len(clean_id) > 160:
        raise APIError(422, "INVALID_DOC_ID", "Invalid knowledge document identifier.")

    doc_row = await db.fetchrow(
        "SELECT * FROM knowledge_documents WHERE doc_id = $1 LIMIT 1",
        clean_id,
    )
    if doc_row is None:
        base_id = clean_id.split(":", 1)[0].strip()
        if base_id:
            doc_row = await db.fetchrow(
                """
                SELECT * FROM knowledge_documents
                WHERE doc_id = $1 OR doc_id LIKE $2
                ORDER BY is_active DESC, effective_utc DESC
                LIMIT 1
                """,
                base_id,
                f"{base_id}:%",
            )
    if doc_row is None:
        raise APIError(404, "DOCUMENT_NOT_FOUND", f"Knowledge document '{doc_id}' not found.")

    doc_dict = serialize_record(doc_row)
    resolved_doc_id = str(doc_dict["doc_id"])
    chunk_rows = await db.fetch(
        """
        SELECT chunk_id, doc_id, chunk_index, heading, content, created_at_utc
        FROM knowledge_chunks
        WHERE doc_id = $1
        ORDER BY chunk_index ASC
        """,
        resolved_doc_id,
    )
    mech_tags = list(doc_dict.get("applicable_mechanisms") or [])
    chunks_out: list[dict[str, Any]] = []
    for cr in chunk_rows:
        cd = serialize_record(cr)
        cd["mechanism_tags"] = list(cd.get("mechanism_tags") or mech_tags)
        chunks_out.append(cd)

    doc_dict["scope_app_id"] = doc_dict.get("scope_app_id")
    doc_dict["source_path"] = doc_dict.get("source_path") or _resolve_knowledge_source_path(resolved_doc_id)
    doc_dict["updated_at_utc"] = doc_dict.get("updated_at_utc") or doc_dict.get("effective_utc")
    doc_dict["chunk_count"] = len(chunks_out)
    doc_dict["chunks"] = chunks_out
    if not doc_dict.get("content") and chunks_out:
        doc_dict["content"] = "\n\n".join(
            f"## {c['heading']}\n\n{c['content']}" for c in chunks_out
        )
    return doc_dict


@router.post("/knowledge/documents", status_code=201)
async def ingest_knowledge_document(
    body: KnowledgeDocIngestRequest,
    request: Request,
    actor: Actor = Depends(require_role("ADMIN")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """BR-23 / BR-22: Ingest or update curated Markdown document & index pgvector + FTS chunks."""
    content_hash = sha256_hex(body.content_markdown)
    chunks = _chunk_markdown(body.title, body.content_markdown)

    async with db.connection() as conn:
        async with conn.transaction():
            doc_row = await conn.fetchrow(
                """
                INSERT INTO knowledge_documents (
                    doc_id, doc_type, title, version, status, trust_level,
                    applicable_mechanisms, applicable_components, content_sha256,
                    is_active, effective_utc
                )
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, TRUE, NOW())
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
                    effective_utc = NOW()
                RETURNING *
                """,
                body.doc_id,
                body.doc_type,
                body.title,
                body.version,
                body.status,
                body.trust_level,
                body.applicable_mechanisms,
                body.applicable_components,
                content_hash,
            )
            chunk_ids: list[str] = []
            used_backend = "deterministic_hash_384"
            for idx, (heading, chunk_text) in enumerate(chunks):
                chunk_id = f"{body.doc_id}:v{body.version}:c{idx}"
                vec, used_backend = _compute_embedding_384(f"{heading}\n{chunk_text}")
                emb_literal = _vec_to_pgvector_literal(vec)
                await conn.execute(
                    """
                    INSERT INTO knowledge_chunks (
                        chunk_id, doc_id, chunk_index, heading, content, embedding, embedding_backend
                    )
                    VALUES ($1, $2, $3, $4, $5, $6::vector, $7)
                    ON CONFLICT (chunk_id) DO UPDATE SET
                        heading = EXCLUDED.heading,
                        content = EXCLUDED.content,
                        embedding = EXCLUDED.embedding,
                        embedding_backend = EXCLUDED.embedding_backend
                    """,
                    chunk_id,
                    body.doc_id,
                    idx,
                    heading,
                    chunk_text,
                    emb_literal,
                    used_backend,
                )
                chunk_ids.append(chunk_id)

            await write_audit_event(
                conn,
                actor_id=actor.user_id,
                actor_role=actor.role,
                action="KNOWLEDGE_INGEST",
                target_type="knowledge_document",
                target_id=body.doc_id,
                outcome="SUCCESS",
                request_id=get_request_id(request),
                metadata={
                    "version": body.version,
                    "chunks_indexed": len(chunk_ids),
                    "embedding_backend": used_backend,
                },
            )

    result = serialize_record(doc_row)
    result["chunk_ids"] = chunk_ids
    result["chunk_count"] = len(chunk_ids)
    result["embedding_backend"] = used_backend
    return result


@router.get("/reports/{trial_set}")
async def get_evaluation_report(
    trial_set: str,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """BR-24: Sanitized evaluation scorecard from real DB rows only (never fabricates metrics)."""
    if trial_set not in ("dev", "validation", "heldout", "all"):
        raise APIError(
            422,
            "INVALID_TRIAL_SET",
            "trial_set must be one of: dev, validation, heldout, all.",
        )

    is_blind_filter = None
    if trial_set == "heldout":
        is_blind_filter = True
    elif trial_set in ("dev", "validation"):
        is_blind_filter = False

    if is_blind_filter is None:
        inc_stats = await db.fetchrow(
            """
            SELECT
                COUNT(*)::INT AS total_incidents,
                COUNT(*) FILTER (WHERE status = 'RESOLVED_VERIFIED')::INT AS resolved_verified,
                COUNT(*) FILTER (WHERE status = 'RESOLVED_MANUAL')::INT AS resolved_manual,
                COUNT(*) FILTER (WHERE status = 'ESCALATED')::INT AS escalated,
                COUNT(*) FILTER (WHERE status IN ('OPEN', 'INVESTIGATING', 'ACTION_PENDING', 'VERIFYING', 'REOPENED'))::INT AS active_incidents
            FROM incidents
            """
        )
        ana_stats = await db.fetchrow(
            """
            SELECT
                COUNT(*)::INT AS total_analyses,
                COUNT(*) FILTER (WHERE decision = 'DIAGNOSED')::INT AS diagnosed_count,
                COUNT(*) FILTER (WHERE decision = 'INSUFFICIENT_EVIDENCE')::INT AS abstained_count,
                AVG(duration_ms)::FLOAT AS avg_duration_ms
            FROM analysis_runs
            """
        )
        ver_stats = await db.fetchrow(
            """
            SELECT
                COUNT(*)::INT AS total_verifications,
                COUNT(*) FILTER (WHERE verdict = 'VERIFIED_RECOVERY')::INT AS verified_recoveries,
                COUNT(*) FILTER (WHERE verdict = 'MITIGATED_TRANSIENT')::INT AS mitigated_transient,
                COUNT(*) FILTER (WHERE verdict = 'FAILED')::INT AS failed_verifications,
                COALESCE(SUM(duplicate_seats), 0)::INT AS total_duplicate_seats
            FROM action_verifications
            """
        )
    else:
        inc_stats = await db.fetchrow(
            """
            SELECT
                COUNT(*)::INT AS total_incidents,
                COUNT(*) FILTER (WHERE status = 'RESOLVED_VERIFIED')::INT AS resolved_verified,
                COUNT(*) FILTER (WHERE status = 'RESOLVED_MANUAL')::INT AS resolved_manual,
                COUNT(*) FILTER (WHERE status = 'ESCALATED')::INT AS escalated,
                COUNT(*) FILTER (WHERE status IN ('OPEN', 'INVESTIGATING', 'ACTION_PENDING', 'VERIFYING', 'REOPENED'))::INT AS active_incidents
            FROM incidents
            WHERE is_blind_eval = $1
            """,
            is_blind_filter,
        )
        ana_stats = await db.fetchrow(
            """
            SELECT
                COUNT(*)::INT AS total_analyses,
                COUNT(*) FILTER (WHERE ar.decision = 'DIAGNOSED')::INT AS diagnosed_count,
                COUNT(*) FILTER (WHERE ar.decision = 'INSUFFICIENT_EVIDENCE')::INT AS abstained_count,
                AVG(ar.duration_ms)::FLOAT AS avg_duration_ms
            FROM analysis_runs ar
            JOIN incidents i ON i.incident_id = ar.incident_id
            WHERE i.is_blind_eval = $1
            """,
            is_blind_filter,
        )
        ver_stats = await db.fetchrow(
            """
            SELECT
                COUNT(*)::INT AS total_verifications,
                COUNT(*) FILTER (WHERE av.verdict = 'VERIFIED_RECOVERY')::INT AS verified_recoveries,
                COUNT(*) FILTER (WHERE av.verdict = 'MITIGATED_TRANSIENT')::INT AS mitigated_transient,
                COUNT(*) FILTER (WHERE av.verdict = 'FAILED')::INT AS failed_verifications,
                COALESCE(SUM(av.duplicate_seats), 0)::INT AS total_duplicate_seats
            FROM action_verifications av
            JOIN remediation_actions ra ON ra.action_id = av.action_id
            JOIN incidents i ON i.incident_id = ra.incident_id
            WHERE i.is_blind_eval = $1
            """,
            is_blind_filter,
        )

    total_inc = inc_stats["total_incidents"] if inc_stats else 0
    return {
        "trial_set": trial_set,
        "ground_truth_redacted": trial_set == "heldout",
        "data_status": "MEASURED" if total_inc > 0 else "NOT_MEASURED",
        "incidents": dict(inc_stats) if inc_stats else {},
        "analyses": {
            **(dict(ana_stats) if ana_stats else {}),
            "avg_duration_ms": (
                round(float(ana_stats["avg_duration_ms"]), 2)
                if ana_stats and ana_stats["avg_duration_ms"] is not None
                else None
            ),
        },
        "verifications": dict(ver_stats) if ver_stats else {},
    }


@router.get("/audit-events")
async def list_audit_events(
    target_id: str | None = Query(default=None),
    action: str | None = Query(default=None),
    outcome: str | None = Query(default=None),
    cursor: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    actor: Actor = Depends(require_role("ADMIN")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """BR-22: Cursor-paginated immutable audit log (ADMIN only)."""
    clauses: list[str] = []
    params: list[object] = []
    if target_id:
        params.append(target_id)
        clauses.append(f"target_id = ${len(params)}")
    if action:
        params.append(action)
        clauses.append(f"action = ${len(params)}")
    if outcome:
        params.append(outcome)
        clauses.append(f"outcome = ${len(params)}")

    decoded = decode_cursor(cursor)
    if decoded:
        c_ts, c_id = decoded
        try:
            c_bigint = int(c_id)
        except ValueError as exc:
            raise APIError(422, "INVALID_CURSOR", "Malformed audit pagination cursor.") from exc
        params.append(c_ts)
        p_ts = len(params)
        params.append(c_bigint)
        p_id = len(params)
        clauses.append(f"(created_at_utc, audit_id) < (${p_ts}, ${p_id})")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit + 1)
    rows = await db.fetch(
        f"""
        SELECT * FROM audit_events
        {where_sql}
        ORDER BY created_at_utc DESC, audit_id DESC
        LIMIT ${len(params)}
        """,
        *params,
    )
    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = (
        encode_cursor(page[-1]["created_at_utc"], page[-1]["audit_id"])
        if has_more and page
        else None
    )
    return {"items": [serialize_record(r) for r in page], "next_cursor": next_cursor}


"""Incidents, durable analysis job dispatch, DiagnosisV1 reads, Context Bundle downloads, ack & review."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import gzip
import json
import os
from pathlib import Path
import re
import time
from typing import Any, Literal
import uuid

from fastapi import APIRouter, Depends, Header, Query, Request
import httpx
from pydantic import BaseModel, Field

from shared.config import get_settings
from shared.db import DatabasePool
from shared.models import sha256_hex
from shared.security import redact_dict

from ..auth import Actor, require_role
from ..deps import (
    APIError,
    decode_cursor,
    encode_cursor,
    get_db,
    get_request_id,
    parse_uuid,
    serialize_record,
    write_audit_event,
)

router = APIRouter(prefix="/api/v1", tags=["incidents-and-analyses"])


class TriggerAnalysisRequest(BaseModel):
    window_seconds: int = Field(default=120, ge=30, le=300)
    window_end_utc: datetime | None = None
    refresh_proposal: bool = False


class AckIncidentRequest(BaseModel):
    expected_state_version: int = Field(ge=1)
    note: str | None = Field(default=None, max_length=500)


class ReviewIncidentRequest(BaseModel):
    expected_state_version: int = Field(ge=1)
    disposition: Literal["RESOLVED_MANUAL", "ESCALATED_REVIEWED", "CLOSED"]
    notes: str = Field(min_length=3, max_length=1000)


class AskIncidentRequest(BaseModel):
    question: str = Field(default="", max_length=500)
    quick_action: Literal["what_failed", "how_do_you_know", "what_next", "can_system_fix"] | None = None
    conversation_history: list[dict[str, str]] | None = None


class AskCitationItem(BaseModel):
    doc_id: str
    section: str
    chunk_id: str
    snippet: str


class AskEvidenceRefItem(BaseModel):
    evidence_id: str
    modality: str
    label: str
    timestamp_utc: str
    target_anchor: str


class AskManualHandoff(BaseModel):
    required: bool
    target: str
    reason: str
    safe_steps: list[str]
    verification_steps: list[str]


class AskIncidentResponse(BaseModel):
    incident_id: str
    service_name: str
    question: str
    answer: str
    repairability_status: Literal["Ready to repair", "Manual action needed", "Insufficient evidence"]
    runtime_state: Literal["COMPLETED", "DISABLED", "UNAVAILABLE_FALLBACK", "TIMEOUT_FALLBACK", "NO_MATCHING_RUNBOOK"]
    model_name: str | None = None
    latency_ms: int
    citations: list[AskCitationItem]
    evidence_refs: list[AskEvidenceRefItem]
    manual_handoff: AskManualHandoff


_ASK_QUICK_QUESTIONS: dict[str, str] = {
    "what_failed": "What failed?",
    "how_do_you_know": "How do you know?",
    "what_next": "What should I try next?",
    "can_system_fix": "Can the system fix this?",
}
_ASK_QUESTION_TO_ACTION: dict[str, str] = {v.lower(): k for k, v in _ASK_QUICK_QUESTIONS.items()}
_API_KNOWLEDGE_DIR = Path(__file__).resolve().parents[3] / "knowledge"
_API_RETRIEVER: Any = None


def _get_api_retriever() -> Any:
    global _API_RETRIEVER
    if _API_RETRIEVER is None:
        try:
            from worker.retrieval.retriever import HybridRetriever
        except ImportError:
            from platform.worker.retrieval.retriever import HybridRetriever
        _API_RETRIEVER = HybridRetriever(knowledge_dir=_API_KNOWLEDGE_DIR)
    return _API_RETRIEVER


_SYMPTOM_SVC_RE = re.compile(r"\[([a-z0-9][a-z0-9-]{1,62}):[a-z0-9_-]+\]")


def _derive_affected_service(row: dict[str, Any]) -> str:
    for key in ("originating_component", "affected_service", "entity_name"):
        val = row.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    symptom = str(row.get("trigger_symptom") or "")
    m = _SYMPTOM_SVC_RE.search(symptom)
    if m:
        return m.group(1)
    return str(row.get("app_id") or "unknown")


@router.get("/notifications/inbox")
async def get_notifications_inbox(
    limit: int = Query(default=50, ge=1, le=200),
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """R2: Live open-incident inbox for global toast & bell notifications."""
    _ = actor
    rows = await db.fetch(
        """
        SELECT i.incident_id, i.app_id, i.severity, i.trigger_symptom, i.status,
               i.v2_state, i.breach_count, i.first_impact_utc, i.last_impact_utc,
               i.created_at_utc,
               ar.affected_component AS affected_service,
               ar.originating_component,
               ar.failure_mechanism,
               ar.created_at_utc AS analysis_completed_at_utc,
               ie_ent.entity_name
        FROM incidents i
        LEFT JOIN LATERAL (
            SELECT affected_component, originating_component, failure_mechanism, created_at_utc
            FROM analysis_runs
            WHERE incident_id = i.incident_id
            ORDER BY
              CASE WHEN durable_job_id IS NOT NULL OR model_version_id LIKE 'generalized%' THEN 0 ELSE 1 END ASC,
              CASE WHEN decision = 'DIAGNOSED' THEN 0 ELSE 1 END ASC,
              created_at_utc DESC
            LIMIT 1
        ) ar ON TRUE
        LEFT JOIN LATERAL (
            SELECT e.name AS entity_name
            FROM incident_entities ie
            JOIN entities e ON e.entity_id = ie.entity_id
            WHERE ie.incident_id = i.incident_id
            ORDER BY CASE ie.role WHEN 'ORIGIN' THEN 0 WHEN 'AFFECTED' THEN 1 ELSE 2 END
            LIMIT 1
        ) ie_ent ON TRUE
        WHERE i.status NOT IN ('CLOSED', 'RESOLVED_MANUAL', 'RESOLVED_VERIFIED')
        ORDER BY i.created_at_utc DESC, i.incident_id DESC
        LIMIT $1
        """,
        limit,
    )
    items: list[dict[str, Any]] = []
    for r in rows:
        d = dict(r)
        created_dt = _as_utc(d.get("created_at_utc")) if isinstance(d.get("created_at_utc"), datetime) else None
        first_dt = _as_utc(d.get("first_impact_utc")) if isinstance(d.get("first_impact_utc"), datetime) else None
        if created_dt is None and isinstance(d.get("created_at_utc"), str):
            try:
                created_dt = _as_utc(datetime.fromisoformat(d["created_at_utc"].replace("Z", "+00:00")))
            except ValueError:
                created_dt = None
        if first_dt is None and isinstance(d.get("first_impact_utc"), str):
            try:
                first_dt = _as_utc(datetime.fromisoformat(d["first_impact_utc"].replace("Z", "+00:00")))
            except ValueError:
                first_dt = None
        det_ms: int | None = None
        if created_dt is not None and first_dt is not None:
            det_ms = max(0, int((created_dt - first_dt).total_seconds() * 1000))
        items.append(
            {
                "incident_id": str(d["incident_id"]),
                "app_id": str(d["app_id"]),
                "affected_service": _derive_affected_service(d),
                "severity": str(d["severity"]),
                "trigger_symptom": str(d["trigger_symptom"]),
                "status": str(d["status"]),
                "v2_state": d.get("v2_state"),
                "breach_count": int(d.get("breach_count") or 1),
                "first_impact_utc": _iso_ts(d.get("first_impact_utc")),
                "last_impact_utc": _iso_ts(d.get("last_impact_utc")),
                "created_at_utc": _iso_ts(d.get("created_at_utc")),
                "detection_to_record_ms": det_ms,
                "analysis_completed_at_utc": _iso_ts(d.get("analysis_completed_at_utc")),
                "failure_mechanism": d.get("failure_mechanism"),
            }
        )
    return {
        "items": items,
        "observed_at_utc": datetime.now(timezone.utc).isoformat(),
    }


@router.get("/incidents")
async def list_incidents(
    status: str | None = Query(default=None),
    filter: str | None = Query(default=None),
    severity: str | None = Query(default=None),
    incident_type: str | None = Query(default=None),
    app_id: str | None = Query(default=None),
    cursor: str | None = Query(default=None),
    limit: int = Query(default=25, ge=1, le=100),
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """Cursor-paginated incident inbox (BR-06..BR-08)."""
    clauses: list[str] = []
    params: list[object] = []

    raw_status = (status or filter or "").strip()
    if raw_status:
        norm_status = raw_status.lower()
        if norm_status in ("open", "active"):
            clauses.append("i.status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')")
        elif norm_status == "newly_detected":
            clauses.append("i.created_at_utc >= NOW() - INTERVAL '15 minutes'")
        elif norm_status in ("investigating", "under_investigation"):
            clauses.append("i.status = 'INVESTIGATING'")
        elif norm_status in ("awaiting_approval", "awaiting_action"):
            clauses.append("i.status IN ('ACTION_PENDING', 'ESCALATED')")
        elif norm_status in ("verifying", "verifying_recovery"):
            clauses.append("i.status = 'VERIFYING'")
        elif norm_status == "resolved":
            clauses.append("i.status IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED')")
        else:
            params.append(raw_status.upper())
            clauses.append(f"i.status = ${len(params)}")
    if severity:
        params.append(severity.strip().upper())
        clauses.append(f"i.severity = ${len(params)}")
    if incident_type:
        params.append(incident_type)
        clauses.append(f"i.incident_type = ${len(params)}")
    if app_id:
        params.append(app_id)
        clauses.append(f"i.app_id = ${len(params)}")

    decoded = decode_cursor(cursor)
    summary_clauses = list(clauses)
    summary_params = list(params)
    summary_where_sql = f"WHERE {' AND '.join(summary_clauses)}" if summary_clauses else ""

    if decoded:
        c_ts, c_id = decoded
        c_uuid = parse_uuid(c_id, "cursor")
        params.append(c_ts)
        p_ts = len(params)
        params.append(c_uuid)
        p_id = len(params)
        clauses.append(f"(i.created_at_utc, i.incident_id) < (${p_ts}, ${p_id}::uuid)")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.append(limit + 1)
    rows = await db.fetch(
        f"""
        SELECT i.*,
               ar.analysis_id AS latest_analysis_id,
               ar.decision AS latest_decision,
               ar.failure_mechanism,
               ar.affected_component AS affected_service,
               ar.originating_component,
               ar.probable_cause,
               ar.created_at_utc AS latest_analysis_at_utc,
               rec.action_id AS latest_action_id,
               rec.status AS latest_recommendation_status,
               ra.supporting_records_json->>'verdict' AS latest_verification_verdict,
               ra.attribution_class AS latest_verification_attribution,
               CASE
                 WHEN ra.supporting_records_json ? 'safe_to_close'
                 THEN (ra.supporting_records_json->>'safe_to_close')::boolean
                 ELSE NULL
               END AS latest_verification_safe_to_close,
               ra.created_at_utc AS latest_verification_at_utc,
               EXISTS(
                 SELECT 1 FROM durable_jobs dj
                 WHERE dj.aggregate_id = i.incident_id::text
                   AND dj.job_type = 'VERIFY_RECOVERY_V2'
                   AND (
                     dj.state = 'RUNNING'
                     OR (dj.state IN ('PENDING', 'QUEUED') AND dj.scheduled_at_utc <= NOW() + INTERVAL '15 seconds')
                   )
               ) AS verification_in_progress
        FROM incidents i
        LEFT JOIN LATERAL (
            SELECT analysis_id, decision, failure_mechanism, affected_component,
                   originating_component, probable_cause, created_at_utc
            FROM analysis_runs
            WHERE incident_id = i.incident_id
            ORDER BY
              CASE WHEN durable_job_id IS NOT NULL OR model_version_id LIKE 'generalized%' THEN 0 ELSE 1 END ASC,
              CASE WHEN decision = 'DIAGNOSED' THEN 0 ELSE 1 END ASC,
              created_at_utc DESC
            LIMIT 1
        ) ar ON TRUE
        LEFT JOIN LATERAL (
            SELECT action_id, status
            FROM recommendations
            WHERE incident_id = i.incident_id
              AND status NOT IN ('SUPERSEDED', 'EXPIRED')
            ORDER BY created_at_utc DESC
            LIMIT 1
        ) rec ON TRUE
        LEFT JOIN LATERAL (
            SELECT attribution_class, supporting_records_json, created_at_utc
            FROM recovery_attributions
            WHERE incident_id = i.incident_id
            ORDER BY created_at_utc DESC
            LIMIT 1
        ) ra ON TRUE
        {where_sql}
        ORDER BY i.created_at_utc DESC, i.incident_id DESC
        LIMIT ${len(params)}
        """,
        *params,
    )

    summary_row = await db.fetchrow(
        f"""
        SELECT
            COUNT(*)::INT AS total,
            COUNT(*) FILTER (WHERE status NOT IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED'))::INT AS active,
            COUNT(*) FILTER (WHERE created_at_utc >= NOW() - INTERVAL '15 minutes')::INT AS newly_detected,
            COUNT(*) FILTER (WHERE status = 'INVESTIGATING')::INT AS under_investigation,
            COUNT(*) FILTER (WHERE status IN ('ACTION_PENDING', 'ESCALATED'))::INT AS awaiting_action,
            COUNT(*) FILTER (WHERE status = 'VERIFYING')::INT AS verifying_recovery,
            COUNT(*) FILTER (WHERE status IN ('RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED'))::INT AS resolved,
            COALESCE(SUM(breach_count), 0)::INT AS total_breaches
        FROM incidents i
        {summary_where_sql}
        """,
        *summary_params,
    )

    has_more = len(rows) > limit
    page = rows[:limit]
    next_cursor = (
        encode_cursor(page[-1]["created_at_utc"], page[-1]["incident_id"])
        if has_more and page
        else None
    )
    return {
        "items": [serialize_record(r) for r in page],
        "next_cursor": next_cursor,
        "summary": serialize_record(summary_row) if summary_row else None,
    }


_VERIFICATION_IN_PROGRESS_SQL = """
SELECT EXISTS(
  SELECT 1 FROM durable_jobs dj
  WHERE dj.aggregate_id = $1
    AND dj.job_type = 'VERIFY_RECOVERY_V2'
    AND (
      dj.state = 'RUNNING'
      OR (dj.state IN ('PENDING', 'QUEUED') AND dj.scheduled_at_utc <= NOW() + INTERVAL '15 seconds')
    )
)
"""


def _map_durable_job_state(state: str) -> str:
    s = str(state or "").upper()
    if s in ("PENDING", "QUEUED"):
        return "QUEUED"
    if s == "RUNNING":
        return "RUNNING"
    if s in ("SUCCEEDED", "DONE", "COMPLETED"):
        return "SUCCEEDED"
    return "FAILED"


async def _load_scoped_agent_investigation(
    db: DatabasePool,
    *,
    analysis_id: Any,
    incident_id: Any,
    is_blind_eval: bool = False,
) -> tuple[dict[str, Any] | None, list[str]]:
    """Load stored agent investigation scoped to (analysis_id, incident_id) with verified RAG citations only."""
    try:
        ana_uuid = uuid.UUID(str(analysis_id))
        inc_uuid = uuid.UUID(str(incident_id))
    except (ValueError, TypeError):
        return None, []

    agent_row = await db.fetchrow(
        """
        SELECT ai.*
        FROM agent_investigations ai
        JOIN analysis_runs ar ON ar.analysis_id = ai.analysis_id
        WHERE ai.analysis_id = $1 AND ar.incident_id = $2
        LIMIT 1
        """,
        ana_uuid,
        inc_uuid,
    )
    if not agent_row:
        return None, []

    raw_cited = [str(cid) for cid in (agent_row["cited_chunk_ids"] or []) if cid]
    verified_ids: list[str] = []
    if raw_cited:
        chunk_rows = await db.fetch(
            """
            SELECT c.chunk_id
            FROM knowledge_chunks c
            JOIN knowledge_documents d ON d.doc_id = c.doc_id
            WHERE c.chunk_id = ANY($1::text[])
              AND d.status = 'approved'
              AND d.is_active = TRUE
              AND ($2::boolean = FALSE OR d.doc_type <> 'VERIFIED_INCIDENT_SUMMARY')
            """,
            raw_cited,
            bool(is_blind_eval),
        )
        valid_set = {str(r["chunk_id"]) for r in chunk_rows if r.get("chunk_id")}
        for cid in raw_cited:
            if cid in valid_set and cid not in verified_ids:
                verified_ids.append(cid)

    raw_hyps = agent_row["hypotheses_json"]
    if isinstance(raw_hyps, str):
        try:
            raw_hyps = json.loads(raw_hyps)
        except json.JSONDecodeError:
            raw_hyps = []
    hyps = raw_hyps if isinstance(raw_hyps, list) else []

    citations_valid = bool(agent_row["citations_valid"]) and (len(verified_ids) == len(raw_cited))
    return (
        {
            "agent_status": agent_row["agent_status"],
            "model_name": agent_row["model_name"],
            "hypotheses_json": hyps,
            "citations_valid": citations_valid,
            "cited_chunk_ids": verified_ids,
            "operator_summary": agent_row["operator_summary"],
            "tool_calls_used": int(agent_row["tool_calls_used"]),
            "elapsed_ms": int(agent_row["elapsed_ms"]),
        },
        verified_ids,
    )


@router.get("/incidents/{incident_id}")
async def get_incident(
    incident_id: str,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    inc_uuid = parse_uuid(incident_id, "incident_id")
    inc = await db.fetchrow("SELECT * FROM incidents WHERE incident_id = $1", inc_uuid)
    if not inc:
        raise APIError(404, "INCIDENT_NOT_FOUND", f"Incident '{incident_id}' not found.")

    latest_analysis = await db.fetchrow(
        """
        SELECT * FROM analysis_runs
        WHERE incident_id = $1
        ORDER BY
          CASE
            WHEN durable_job_id IS NOT NULL OR model_version_id LIKE 'generalized%' THEN 0
            ELSE 1
          END ASC,
          CASE WHEN decision = 'DIAGNOSED' THEN 0 ELSE 1 END ASC,
          created_at_utc DESC
        LIMIT 1
        """,
        inc_uuid,
    )
    latest_action = await db.fetchrow(
        """
        SELECT * FROM remediation_actions
        WHERE incident_id = $1
        ORDER BY created_at_utc DESC
        LIMIT 1
        """,
        inc_uuid,
    )
    recs = await db.fetch(
        """
        SELECT * FROM recommendations
        WHERE incident_id = $1
        ORDER BY created_at_utc DESC
        LIMIT 20
        """,
        inc_uuid,
    )
    active_policy = await db.fetchrow(
        """
        SELECT * FROM remediation_policies
        WHERE app_id = $1 AND is_active = TRUE
        """,
        inc["app_id"],
    )

    result = serialize_record(inc)
    result["verification_in_progress"] = bool(
        await db.fetchval(_VERIFICATION_IN_PROGRESS_SQL, str(inc_uuid))
    )
    latest_analysis_dict = serialize_record(latest_analysis) if latest_analysis else None
    if latest_analysis_dict is None:
        tl_row = await db.fetchrow(
            """
            SELECT event_id, payload_json, occurred_at_utc
            FROM incident_timeline
            WHERE incident_id = $1 AND event_type IN ('WORKER_DIAGNOSED_V2', 'INCIDENT_DIAGNOSED_V2')
            ORDER BY occurred_at_utc DESC
            LIMIT 1
            """,
            inc_uuid,
        )
        if tl_row is not None:
            raw_payload = tl_row["payload_json"]
            if isinstance(raw_payload, str):
                raw_payload = json.loads(raw_payload)
            diag = raw_payload.get("diagnosis") if isinstance(raw_payload, dict) and "diagnosis" in raw_payload else raw_payload
            if isinstance(diag, dict):
                snap_row = await db.fetchrow(
                    """
                    SELECT snapshot_id, manifest_sha256, source_health_json, evidence_items_json, analysis_cutoff_utc
                    FROM evidence_snapshots
                    WHERE incident_id = $1
                    ORDER BY created_at_utc DESC
                    LIMIT 1
                    """,
                    inc_uuid,
                )
                snap_health = snap_row["source_health_json"] if snap_row else {}
                if isinstance(snap_health, str):
                    snap_health = json.loads(snap_health)
                snap_items = snap_row["evidence_items_json"] if snap_row else []
                if isinstance(snap_items, str):
                    snap_items = json.loads(snap_items)
                hyps = diag.get("hypotheses") or []
                top_h = hyps[0] if hyps else {}
                digest = str(snap_row["manifest_sha256"]) if snap_row and snap_row["manifest_sha256"] else sha256_hex({"incident_id": str(inc_uuid)})
                if len(digest) == 64:
                    digest = f"sha256:{digest}"
                abstained = bool(diag.get("abstained"))
                latest_analysis_dict = {
                    "analysis_id": str(tl_row["event_id"]),
                    "incident_id": str(inc_uuid),
                    "model_version_id": str(diag.get("model_version") or "generalized_v2"),
                    "decision": "INSUFFICIENT_EVIDENCE" if abstained else "DIAGNOSED",
                    "affected_component": str(top_h.get("entity_uid") or inc["app_id"]),
                    "originating_component": None if abstained else str(top_h.get("entity_uid") or inc["app_id"]),
                    "failure_mechanism": str(top_h.get("mechanism_code") or "UNK-01"),
                    "probable_cause": str(top_h.get("summary") or top_h.get("rationale") or (", ".join(diag.get("abstention_reasons") or []) or "Generalized multimodal diagnosis")),
                    "abstention_reasons": list(diag.get("abstention_reasons") or []),
                    "context_digest": digest,
                    "coverage_summary": snap_health if isinstance(snap_health, dict) else {},
                    "analysis_cutoff_utc": (
                        snap_row["analysis_cutoff_utc"].isoformat()
                        if snap_row and snap_row["analysis_cutoff_utc"]
                        else tl_row["occurred_at_utc"].isoformat()
                    ),
                    "ranked_candidates": [
                        {
                            "rank_pos": idx + 1,
                            "component_uid": str(h.get("entity_uid") or inc["app_id"]),
                            "mechanism_id": str(h.get("mechanism_code") or "UNK-01"),
                            "ranking_score": float(h.get("ranking_score") or 0.0),
                            "score_semantics": "UNCALIBRATED_RANKING_SCORE",
                            "rule_score": h.get("rule_score"),
                            "coverage": float(h.get("coverage") or 1.0),
                            "corroborating_modalities": int(h.get("corroborating_modalities") or 1),
                            "contradiction_score": float(h.get("contradiction_score") or 0.0),
                            "supporting_evidence_ids": list(h.get("supporting_evidence_ids") or []),
                            "contradicting_evidence_ids": list(h.get("contradicting_evidence_ids") or []),
                            "missing_evidence": list(h.get("missing_evidence") or []),
                            "rationale": str(h.get("summary") or h.get("rationale") or ""),
                        }
                        for idx, h in enumerate(hyps)
                    ],
                    "evidence_items": [
                        {
                            "evidence_id": str(it.get("evidence_id") or f"ev-{i}"),
                            "modality": str(it.get("signal_type") or "metric"),
                            "component_uid": str(it.get("entity_uid") or inc["app_id"]),
                            "measure": str(it.get("measure") or "unknown"),
                            "unit": str(it.get("unit") or "ratio"),
                            "value_text": str(it.get("value") if it.get("value") is not None else it.get("summary") or ""),
                            "event_utc": str(it.get("event_time_utc") or tl_row["occurred_at_utc"].isoformat()),
                            "source_ref": str(it.get("source") or "prometheus"),
                        }
                        for i, it in enumerate(snap_items[:100])
                        if isinstance(it, dict)
                    ],
                }
    result["latest_analysis"] = latest_analysis_dict
    if isinstance(latest_analysis_dict, dict):
        scoped_ana_id = latest_analysis_dict.get("analysis_id")
        agent_inv, _ = await _load_scoped_agent_investigation(
            db,
            analysis_id=scoped_ana_id,
            incident_id=inc_uuid,
            is_blind_eval=bool(dict(inc).get("is_blind_eval")),
        )
        latest_analysis_dict["agent_investigation"] = agent_inv
        tl_shadow = await db.fetchrow(
            """
            SELECT payload_json
            FROM incident_timeline
            WHERE incident_id = $1 AND event_type IN ('WORKER_DIAGNOSED_V2', 'INCIDENT_DIAGNOSED_V2')
            ORDER BY occurred_at_utc DESC
            LIMIT 1
            """,
            inc_uuid,
        )
        if tl_shadow is not None:
            raw_p = tl_shadow["payload_json"]
            if isinstance(raw_p, str):
                raw_p = json.loads(raw_p)
            diag_p = raw_p.get("diagnosis") if isinstance(raw_p, dict) and "diagnosis" in raw_p else raw_p
            if isinstance(diag_p, dict):
                prov = diag_p.get("provenance") or {}
                if isinstance(prov, dict) and prov.get("shadow_candidates"):
                    latest_analysis_dict["shadow_candidates"] = prov["shadow_candidates"]
    result["latest_action"] = serialize_record(latest_action) if latest_action else None
    result["recommendations"] = [serialize_record(r) for r in recs]
    result["active_policy"] = serialize_record(active_policy) if active_policy else None
    return result


@router.post("/incidents/{incident_id}/analyses", status_code=202)
async def enqueue_analysis(
    incident_id: str,
    request: Request,
    body: TriggerAnalysisRequest | None = None,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
    actor: Actor = Depends(require_role("OPERATOR")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """BR-10: Enqueue bounded re-analysis job with strict Idempotency-Key semantics."""
    if not idempotency_key or not idempotency_key.strip():
        raise APIError(422, "MISSING_IDEMPOTENCY_KEY", "Idempotency-Key header is required.")
    key = idempotency_key.strip()
    inc_uuid = parse_uuid(incident_id, "incident_id")
    payload_obj = body or TriggerAnalysisRequest()
    req_hash = sha256_hex(
        {
            "incident_id": str(inc_uuid),
            "window_seconds": payload_obj.window_seconds,
            "window_end_utc": payload_obj.window_end_utc.isoformat() if payload_obj.window_end_utc else None,
            "refresh_proposal": bool(payload_obj.refresh_proposal),
        }
    )

    async with db.connection() as conn:
        async with conn.transaction():
            inc = await conn.fetchrow("SELECT incident_id, app_id, status FROM incidents WHERE incident_id = $1", inc_uuid)
            if not inc:
                raise APIError(404, "INCIDENT_NOT_FOUND", f"Incident '{incident_id}' not found.")

            is_generalized = bool(
                await conn.fetchval(
                    """
                    SELECT EXISTS(SELECT 1 FROM applications WHERE application_id = $1)
                        OR EXISTS(SELECT 1 FROM evidence_snapshots WHERE incident_id = $2)
                        OR EXISTS(SELECT 1 FROM analysis_runs WHERE incident_id = $2 AND durable_job_id IS NOT NULL)
                    """,
                    inc["app_id"],
                    inc_uuid,
                )
            )
            if is_generalized:
                dedupe_key = f"api-reanalyze:{inc_uuid}:{key}"
                existing_dj = await conn.fetchrow(
                    "SELECT job_id, state, payload_json FROM durable_jobs WHERE dedupe_key = $1",
                    dedupe_key,
                )
                if existing_dj:
                    dj_payload = existing_dj["payload_json"]
                    if isinstance(dj_payload, str):
                        dj_payload = json.loads(dj_payload)
                    if isinstance(dj_payload, dict) and dj_payload.get("request_hash") != req_hash:
                        raise APIError(
                            409,
                            "IDEMPOTENCY_KEY_CONFLICT",
                            "Idempotency-Key already used with a different request payload.",
                        )
                    return {
                        "job_id": str(existing_dj["job_id"]),
                        "incident_id": str(inc_uuid),
                        "state": _map_durable_job_state(existing_dj["state"]),
                        "analysis_cutoff_utc": str(
                            (dj_payload or {}).get("analysis_cutoff_utc") or datetime.now(timezone.utc).isoformat()
                        ),
                        "replayed": True,
                    }

                now = datetime.now(timezone.utc)
                window_end = payload_obj.window_end_utc or now
                window_start = window_end - timedelta(seconds=payload_obj.window_seconds)
                cutoff = window_end

                app_meta = await conn.fetchrow(
                    """
                    SELECT COALESCE(m.namespace, sc.namespace, 'app-workload') AS namespace,
                           COALESCE(m.cluster_name, sc.cluster_id, 'cls-local-01') AS cluster_id
                    FROM applications a
                    LEFT JOIN monitored_apps m ON m.app_id = a.application_id
                    LEFT JOIN application_scopes sc ON sc.application_id = a.application_id AND sc.status = 'ACTIVE'
                    WHERE a.application_id = $1
                    LIMIT 1
                    """,
                    inc["app_id"],
                )
                namespace = str(app_meta["namespace"]) if app_meta else "app-workload"
                cluster_id = str(app_meta["cluster_id"]) if app_meta else "cls-local-01"
                edges_rows = await conn.fetch(
                    "SELECT source_service, target_service FROM topology_edges WHERE app_id = $1 ORDER BY source_service, target_service",
                    inc["app_id"],
                )
                dependency_edges = [[str(r["source_service"]), str(r["target_service"])] for r in edges_rows]
                last_snap = await conn.fetchrow(
                    "SELECT snapshot_id, source_health_json FROM evidence_snapshots WHERE incident_id = $1 ORDER BY created_at_utc DESC LIMIT 1",
                    inc_uuid,
                )
                last_diag_job = await conn.fetchrow(
                    """
                    SELECT payload_json FROM durable_jobs
                    WHERE aggregate_id = $1 AND job_type = 'DIAGNOSE_GENERALIZED_V2'
                    ORDER BY created_at_utc DESC LIMIT 1
                    """,
                    str(inc_uuid),
                )
                fallback_signals: dict[str, Any] = {}
                if last_diag_job and last_diag_job["payload_json"]:
                    prev_p = last_diag_job["payload_json"]
                    if isinstance(prev_p, str):
                        prev_p = json.loads(prev_p)
                    if isinstance(prev_p, dict) and isinstance(prev_p.get("signals_by_entity"), dict):
                        fallback_signals = prev_p["signals_by_entity"]
                fallback_sh = (last_snap["source_health_json"] if last_snap else None) or {}
                if isinstance(fallback_sh, str):
                    fallback_sh = json.loads(fallback_sh)
                dj_row = await conn.fetchrow(
                    """
                    INSERT INTO durable_jobs (
                        dedupe_key, job_type, aggregate_type, aggregate_id,
                        payload_json, priority, max_attempts
                    )
                    VALUES ($1, 'DIAGNOSE_GENERALIZED_V2', 'Incident', $2, $3::text::jsonb, 10, 3)
                    RETURNING job_id, state
                    """,
                    dedupe_key,
                    str(inc_uuid),
                    json.dumps(
                        {
                            "incident_id": str(inc_uuid),
                            "app_id": str(inc["app_id"]),
                            "cluster_id": cluster_id,
                            "namespace": namespace,
                            "window_seconds": payload_obj.window_seconds,
                            "window_start_utc": window_start.isoformat(),
                            "window_end_utc": window_end.isoformat(),
                            "analysis_cutoff_utc": cutoff.isoformat(),
                            "refresh_live_telemetry": True,
                            "reanalyze": True,
                            "request_hash": req_hash,
                            "dependency_edges": dependency_edges,
                            "fallback_snapshot_id": str(last_snap["snapshot_id"]) if last_snap else None,
                            "fallback_source_health": fallback_sh if isinstance(fallback_sh, dict) else {},
                            "fallback_signals_by_entity": fallback_signals,
                        }
                    ),
                )
                if inc["status"] == "OPEN":
                    await conn.execute(
                        "UPDATE incidents SET status = 'INVESTIGATING', state_version = state_version + 1 WHERE incident_id = $1",
                        inc_uuid,
                    )
                await conn.execute(
                    """
                    UPDATE remediation_actions
                    SET state = 'SUPERSEDED',
                        updated_at_utc = NOW()
                    WHERE incident_id = $1
                      AND state = 'PROPOSED_AWAITING_APPROVAL'
                      AND (
                        expires_at_utc <= NOW()
                        OR created_at_utc <= NOW() - INTERVAL '120 seconds'
                        OR $2::boolean = TRUE
                      )
                    """,
                    inc_uuid,
                    bool(payload_obj.refresh_proposal),
                )
                await conn.execute(
                    """
                    UPDATE recommendations
                    SET status = 'SUPERSEDED',
                        version = version + 1
                    WHERE incident_id = $1
                      AND status IN ('PROPOSED', 'POLICY_PENDING', 'ELIGIBLE')
                      AND (
                        created_at_utc <= NOW() - INTERVAL '120 seconds'
                        OR $2::boolean = TRUE
                      )
                    """,
                    inc_uuid,
                    bool(payload_obj.refresh_proposal),
                )
                await write_audit_event(
                    conn,
                    actor_id=actor.user_id,
                    actor_role=actor.role,
                    action="ANALYSIS_ENQUEUE",
                    target_type="incident",
                    target_id=str(inc_uuid),
                    outcome="SUCCESS",
                    request_id=get_request_id(request),
                    metadata={
                        "job_id": str(dj_row["job_id"]),
                        "job_type": "DIAGNOSE_GENERALIZED_V2",
                        "window_seconds": payload_obj.window_seconds,
                    },
                )
                return {
                    "job_id": str(dj_row["job_id"]),
                    "incident_id": str(inc_uuid),
                    "state": _map_durable_job_state(dj_row["state"]),
                    "analysis_cutoff_utc": cutoff.isoformat(),
                    "replayed": False,
                }

            existing = await conn.fetchrow(
                "SELECT * FROM analysis_jobs WHERE idempotency_key = $1",
                key,
            )
            if existing:
                if existing["request_hash"] != req_hash:
                    raise APIError(
                        409,
                        "IDEMPOTENCY_KEY_CONFLICT",
                        "Idempotency-Key already used with a different request payload.",
                    )
                return {
                    "job_id": str(existing["job_id"]),
                    "incident_id": str(existing["incident_id"]),
                    "state": existing["state"],
                    "analysis_cutoff_utc": existing["analysis_cutoff_utc"].isoformat(),
                    "replayed": True,
                }

            now = datetime.now(timezone.utc)
            window_end = payload_obj.window_end_utc or now
            window_start = window_end - timedelta(seconds=payload_obj.window_seconds)
            cutoff = window_end

            job = await conn.fetchrow(
                """
                INSERT INTO analysis_jobs (
                    incident_id, idempotency_key, request_hash,
                    window_start_utc, window_end_utc, analysis_cutoff_utc, state
                )
                VALUES ($1, $2, $3, $4, $5, $6, 'QUEUED')
                RETURNING *
                """,
                inc_uuid,
                key,
                req_hash,
                window_start,
                window_end,
                cutoff,
            )
            if inc["status"] == "OPEN":
                await conn.execute(
                    "UPDATE incidents SET status = 'INVESTIGATING', state_version = state_version + 1 WHERE incident_id = $1",
                    inc_uuid,
                )
            await write_audit_event(
                conn,
                actor_id=actor.user_id,
                actor_role=actor.role,
                action="ANALYSIS_ENQUEUE",
                target_type="incident",
                target_id=str(inc_uuid),
                outcome="SUCCESS",
                request_id=get_request_id(request),
                metadata={"job_id": str(job["job_id"]), "window_seconds": payload_obj.window_seconds},
            )
    return {
        "job_id": str(job["job_id"]),
        "incident_id": str(job["incident_id"]),
        "state": job["state"],
        "analysis_cutoff_utc": job["analysis_cutoff_utc"].isoformat(),
        "replayed": False,
    }


@router.get("/jobs/{job_id}")
async def get_job(
    job_id: str,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    job_uuid = parse_uuid(job_id, "job_id")
    row = await db.fetchrow("SELECT * FROM analysis_jobs WHERE job_id = $1", job_uuid)
    if row:
        analysis_id = await db.fetchval(
            "SELECT analysis_id FROM analysis_runs WHERE job_id = $1", job_uuid
        )
        out = serialize_record(row)
        out["analysis_id"] = str(analysis_id) if analysis_id else None
        return out

    dj = await db.fetchrow("SELECT * FROM durable_jobs WHERE job_id = $1", job_uuid)
    if not dj:
        raise APIError(404, "JOB_NOT_FOUND", f"Job '{job_id}' not found.")
    analysis_id = await db.fetchval(
        "SELECT analysis_id FROM analysis_runs WHERE durable_job_id = $1 ORDER BY created_at_utc DESC LIMIT 1",
        job_uuid,
    )
    dj_payload = dj["payload_json"]
    if isinstance(dj_payload, str):
        dj_payload = json.loads(dj_payload)
    out = serialize_record(dj)
    out["incident_id"] = str((dj_payload or {}).get("incident_id") or dj["aggregate_id"])
    out["state"] = _map_durable_job_state(dj["state"])
    out["analysis_cutoff_utc"] = (dj_payload or {}).get("analysis_cutoff_utc")
    out["analysis_id"] = str(analysis_id) if analysis_id else None
    return out


@router.get("/analyses/{analysis_id}")
async def get_analysis(
    analysis_id: str,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """BR-11 / BR-12: Full DiagnosisV1 response with uncalibrated ranking_score semantics."""
    ana_uuid = parse_uuid(analysis_id, "analysis_id")
    run = await db.fetchrow(
        """
        SELECT ar.*, i.trigger_symptom, i.is_blind_eval, mv.algorithm AS model_algorithm, mv.artifact_uri AS model_artifact_uri
        FROM analysis_runs ar
        JOIN incidents i ON i.incident_id = ar.incident_id
        LEFT JOIN model_versions mv ON mv.model_version_id = ar.model_version_id
        WHERE ar.analysis_id = $1
        """,
        ana_uuid,
    )
    if not run:
        raise APIError(404, "ANALYSIS_NOT_FOUND", f"Analysis '{analysis_id}' not found.")

    cand_rows = await db.fetch(
        """
        SELECT * FROM candidate_rankings
        WHERE analysis_id = $1
        ORDER BY rank_pos ASC
        """,
        ana_uuid,
    )
    hyp_rows = await db.fetch(
        """
        SELECT entity_name, catalogue_id, missing_evidence
        FROM hypotheses
        WHERE analysis_id = $1
        """,
        ana_uuid,
    )
    missing_by_cand: dict[tuple[str, str], list[str]] = {}
    for hr in hyp_rows:
        hr_d = dict(hr)
        h_key = (str(hr_d.get("entity_name") or "")[:64], str(hr_d.get("catalogue_id") or "")[:64])
        missing_by_cand[h_key] = [str(m) for m in (hr_d.get("missing_evidence") or []) if m]
    ev_rows = await db.fetch(
        """
        SELECT * FROM evidence_items
        WHERE analysis_id = $1
        ORDER BY event_utc ASC, evidence_id ASC
        """,
        ana_uuid,
    )
    agent_inv, cited_ids = await _load_scoped_agent_investigation(
        db,
        analysis_id=ana_uuid,
        incident_id=run["incident_id"],
        is_blind_eval=bool(dict(run).get("is_blind_eval")),
    )

    ranked_candidates = []
    for c in cand_rows:
        c_d = dict(c)
        cand_key = (str(c["component_uid"]), str(c["mechanism_id"]))
        cand_missing = c_d.get("missing_evidence")
        if cand_missing is None:
            cand_missing = missing_by_cand.get(cand_key, [])
        ranked_candidates.append(
            {
                "rank_pos": int(c["rank_pos"]),
                "component_uid": c["component_uid"],
                "mechanism_id": c["mechanism_id"],
                "ranking_score": float(c["ranking_score"]),
                "score_semantics": "uncalibrated_ranking_score",
                "rule_score": float(c["rule_score"]) if c["rule_score"] is not None else None,
                "coverage": float(c["coverage"]),
                "corroborating_modalities": int(c["corroborating_modalities"]),
                "contradiction_score": float(c["contradiction_score"]),
                "feature_attributions": c["feature_attributions"] or {},
                "supporting_evidence_ids": list(c["supporting_evidence_ids"] or []),
                "contradicting_evidence_ids": list(c["contradicting_evidence_ids"] or []),
                "missing_evidence": list(cand_missing or []),
            }
        )

    # A13: Honest ranker, Isolation Forest, and embedding provenance (never claim trained models when absent)
    run_dict = dict(run)
    cov_summary = dict(run_dict.get("coverage_summary") or {})
    algo = str(run_dict.get("model_algorithm") or "")
    art_uri = str(run_dict.get("model_artifact_uri") or "")
    is_rule_ranker = (
        run_dict["model_version_id"] == "expert_rules_v1"
        or algo in ("deterministic_expert_rules", "ExpertRuleRanker")
        or art_uri.startswith("builtin://")
        or art_uri.startswith("local://models/expert_rules")
    )
    ranker_backend = "deterministic_expert_rules" if is_rule_ranker else "trained_artifact"

    if_backend = run_dict.get("if_backend") or cov_summary.get("if_backend")
    if if_backend not in ("fitted_isolation_forest", "heuristic_proxy", "unavailable"):
        if_backend = (
            "heuristic_proxy"
            if cov_summary.get("metric") in ("AVAILABLE", "PARTIAL")
            else "unavailable"
        )

    embedding_backend = run_dict.get("embedding_backend") or cov_summary.get("embedding_backend")
    if not embedding_backend and cited_ids:
        try:
            embedding_backend = await db.fetchval(
                "SELECT embedding_backend FROM knowledge_chunks WHERE chunk_id = ANY($1::text[]) LIMIT 1",
                cited_ids,
            )
        except Exception:
            embedding_backend = None

    shadow_candidates = None
    tl_shadow = await db.fetchrow(
        """
        SELECT payload_json
        FROM incident_timeline
        WHERE incident_id = $1
          AND event_type IN ('WORKER_DIAGNOSED_V2', 'INCIDENT_DIAGNOSED_V2')
        ORDER BY
          CASE WHEN payload_json->>'analysis_id' = $2 THEN 0 ELSE 1 END,
          occurred_at_utc DESC
        LIMIT 1
        """,
        run["incident_id"],
        str(run["analysis_id"]),
    )
    if tl_shadow is not None:
        raw_p = tl_shadow["payload_json"]
        if isinstance(raw_p, str):
            raw_p = json.loads(raw_p)
        diag_p = raw_p.get("diagnosis") if isinstance(raw_p, dict) and "diagnosis" in raw_p else raw_p
        if isinstance(diag_p, dict):
            prov = diag_p.get("provenance") or {}
            if isinstance(prov, dict) and prov.get("shadow_candidates"):
                shadow_candidates = prov["shadow_candidates"]

    return {
        "schema_version": "1.0",
        "analysis_id": str(run["analysis_id"]),
        "incident_id": str(run["incident_id"]),
        "job_id": str(run["job_id"] or run.get("durable_job_id")) if (run.get("job_id") or run.get("durable_job_id")) else None,
        "decision": run["decision"],
        "causal_chain": {
            "symptom": run["trigger_symptom"],
            "affected_component": run["affected_component"],
            "originating_component": run["originating_component"],
            "failure_mechanism": run["failure_mechanism"],
            "probable_underlying_cause": run["probable_cause"],
        },
        "model_version_id": run["model_version_id"],
        "ranker_backend": ranker_backend,
        "if_backend": if_backend,
        "embedding_backend": embedding_backend,
        "context_digest": run["context_digest"].strip(),
        "analysis_cutoff_utc": run["analysis_cutoff_utc"].isoformat(),
        "duration_ms": int(run["duration_ms"]),
        "abstention_reasons": list(run["abstention_reasons"] or []),
        "coverage_summary": run["coverage_summary"] or {},
        "contradictions": run["contradictions_json"] or [],
        "ranked_candidates": ranked_candidates,
        "evidence_items": [serialize_record(e) for e in ev_rows],
        "agent_investigation": agent_inv,
        "shadow_candidates": shadow_candidates,
        "created_at_utc": run["created_at_utc"].isoformat(),
    }


def _normalize_sha256_digest(raw: str | None) -> str | None:
    if not isinstance(raw, str):
        return None
    val = raw.strip().lower()
    hex_part = val[7:] if val.startswith("sha256:") else val
    if len(hex_part) != 64 or any(c not in "0123456789abcdef" for c in hex_part):
        return None
    return f"sha256:{hex_part}"


def _parse_json_field(value: Any, *, field_name: str, expected_type: type) -> Any:
    cur = value
    while isinstance(cur, str):
        try:
            cur = json.loads(cur)
        except json.JSONDecodeError as exc:
            raise APIError(
                409,
                "BUNDLE_INTEGRITY_MISMATCH",
                f"Context bundle stored field '{field_name}' is invalid JSON.",
            ) from exc
    if not isinstance(cur, expected_type):
        raise APIError(
            409,
            "BUNDLE_INTEGRITY_MISMATCH",
            f"Context bundle stored field '{field_name}' has invalid type.",
        )
    return cur


def _iso_ts(val: Any) -> str | None:
    if val is None:
        return None
    return val.isoformat() if isinstance(val, datetime) else str(val)


@router.get("/analyses/{analysis_id}/bundle")
async def get_analysis_bundle(
    analysis_id: str,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """BR-11: Download redacted immutable Context Bundle JSON from PG snapshot store, local disk, or MinIO."""
    ana_uuid = parse_uuid(analysis_id, "analysis_id")
    row = await db.fetchrow(
        """
        SELECT analysis_id, incident_id, context_digest, bundle_s3_uri,
               bundle_export_state, contradictions_json
        FROM analysis_runs
        WHERE analysis_id = $1
        """,
        ana_uuid,
    )
    if not row:
        raise APIError(404, "ANALYSIS_NOT_FOUND", f"Analysis '{analysis_id}' not found.")

    uri: str = row["bundle_s3_uri"]
    if uri.startswith("pg://"):
        if row["bundle_export_state"] != "EXPORTED":
            raise APIError(
                404,
                "BUNDLE_NOT_FOUND",
                f"Context bundle not found at '{uri}' (export_state={row['bundle_export_state']}).",
            )
        parts = uri[5:].split("/", 1)
        if len(parts) != 2 or parts[0] != "evidence_snapshots" or not parts[1] or parts[1] == "none" or "/" in parts[1]:
            raise APIError(
                404,
                "BUNDLE_NOT_FOUND",
                f"Context bundle not found at '{uri}' (export_state={row['bundle_export_state']}).",
            )
        snapshot_id = parts[1]
        snap_row = await db.fetchrow(
            """
            SELECT snapshot_id, incident_id, analysis_cutoff_utc, window_start_utc, window_end_utc,
                   manifest_uri, manifest_sha256, replay_class, materialization_status,
                   source_health_json, redaction_version, clock_skew_ms, evidence_items_json
            FROM evidence_snapshots
            WHERE snapshot_id = $1
            """,
            snapshot_id,
        )
        if not snap_row:
            raise APIError(
                404,
                "BUNDLE_NOT_FOUND",
                f"Context bundle snapshot '{snapshot_id}' not found (export_state={row['bundle_export_state']}).",
            )
        if str(snap_row["incident_id"]) != str(row["incident_id"]):
            raise APIError(
                409,
                "BUNDLE_INCIDENT_MISMATCH",
                f"Context bundle snapshot '{snapshot_id}' is bound to a different incident than analysis '{analysis_id}'.",
            )
        run_digest = _normalize_sha256_digest(row["context_digest"])
        snap_digest = _normalize_sha256_digest(snap_row["manifest_sha256"])
        if not run_digest or not snap_digest or run_digest != snap_digest:
            raise APIError(
                409,
                "BUNDLE_DIGEST_MISMATCH",
                f"Context bundle snapshot '{snapshot_id}' digest does not match analysis '{analysis_id}'.",
            )
        if snap_row["materialization_status"] not in ("COMPLETE", "DEGRADED_LOCAL_ONLY"):
            raise APIError(
                409,
                "BUNDLE_NOT_MATERIALIZED",
                f"Context bundle snapshot '{snapshot_id}' is not materialized (status={snap_row['materialization_status']}).",
            )
        source_health = _parse_json_field(
            snap_row["source_health_json"], field_name="source_health_json", expected_type=dict
        )
        evidence_items = _parse_json_field(
            snap_row["evidence_items_json"], field_name="evidence_items_json", expected_type=list
        )
        raw_contradictions = dict(row).get("contradictions_json")
        contradictions = (
            _parse_json_field(raw_contradictions, field_name="contradictions_json", expected_type=list)
            if raw_contradictions is not None
            else []
        )
        return {
            "schema_version": "evidence_snapshot_v2",
            "analysis_id": str(dict(row).get("analysis_id") or ana_uuid),
            "incident_id": str(snap_row["incident_id"]),
            "snapshot_id": str(snap_row["snapshot_id"]),
            "context_digest": run_digest,
            "manifest_sha256": snap_digest[7:],
            "bundle_uri": uri,
            "bundle_export_state": str(row["bundle_export_state"]),
            "analysis_cutoff_utc": _iso_ts(snap_row["analysis_cutoff_utc"]),
            "window_start_utc": _iso_ts(snap_row["window_start_utc"]),
            "window_end_utc": _iso_ts(snap_row["window_end_utc"]),
            "clock_skew_ms": snap_row["clock_skew_ms"],
            "replay_class": snap_row["replay_class"],
            "materialization_status": snap_row["materialization_status"],
            "redaction_policy_version": snap_row["redaction_version"],
            "manifest_uri": snap_row["manifest_uri"],
            "source_health": redact_dict(source_health),
            "evidence_items": redact_dict(evidence_items),
            "evidence_conflicts": redact_dict(contradictions),
        }

    settings = get_settings()

    # Check local filesystem path first (supports local://, file://, or mirrored bundle_local_dir)
    candidates: list[Path] = []
    if uri.startswith("file://"):
        candidates.append(Path(uri[7:]))
    elif uri.startswith("local://"):
        candidates.append(Path(settings.bundle_local_dir) / uri[8:].lstrip("/"))
    elif uri.startswith("s3://"):
        # s3://<bucket>/<key> -> also check local mirror under bundle_local_dir/<key>
        parts = uri[5:].split("/", 1)
        if len(parts) == 2:
            candidates.append(Path(settings.bundle_local_dir) / parts[1])
    else:
        candidates.append(Path(uri))

    for path in candidates:
        if path.is_file():
            raw = path.read_bytes()
            if path.suffix == ".gz" or raw[:2] == b"\x1f\x8b":
                raw = gzip.decompress(raw)
            return json.loads(raw.decode("utf-8"))

    # Try MinIO HTTP GET if s3:// URI is configured
    if uri.startswith("s3://"):
        s3_path = uri[5:]
        http_url = f"{settings.minio_endpoint.rstrip('/')}/{s3_path}"
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.get(http_url)
                if resp.status_code == 200:
                    raw = resp.content
                    if raw[:2] == b"\x1f\x8b":
                        raw = gzip.decompress(raw)
                    return json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise APIError(
                503,
                "BUNDLE_STORE_UNAVAILABLE",
                f"Context bundle store unavailable: {exc}",
                retryable=True,
            ) from exc

    raise APIError(
        404,
        "BUNDLE_NOT_FOUND",
        f"Context bundle not found at '{uri}' (export_state={row['bundle_export_state']}).",
    )


@router.post("/incidents/{incident_id}/ack")
async def ack_incident(
    incident_id: str,
    body: AckIncidentRequest,
    request: Request,
    actor: Actor = Depends(require_role("OPERATOR")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """BR-09: Acknowledge incident orthogonally to technical status with optimistic version check."""
    inc_uuid = parse_uuid(incident_id, "incident_id")
    async with db.connection() as conn:
        async with conn.transaction():
            exists = await conn.fetchrow(
                "SELECT incident_id, state_version FROM incidents WHERE incident_id = $1",
                inc_uuid,
            )
            if not exists:
                raise APIError(404, "INCIDENT_NOT_FOUND", f"Incident '{incident_id}' not found.")

            updated = await conn.fetchrow(
                """
                UPDATE incidents
                SET acknowledged_by = $1::uuid,
                    acknowledged_at_utc = NOW(),
                    state_version = state_version + 1
                WHERE incident_id = $2 AND state_version = $3
                RETURNING *
                """,
                actor.user_id,
                inc_uuid,
                body.expected_state_version,
            )
            if not updated:
                raise APIError(
                    409,
                    "STALE_STATE_VERSION",
                    "Incident was modified concurrently; refresh and retry with current state_version.",
                )

            await write_audit_event(
                conn,
                actor_id=actor.user_id,
                actor_role=actor.role,
                action="INCIDENT_ACK",
                target_type="incident",
                target_id=str(inc_uuid),
                outcome="SUCCESS",
                request_id=get_request_id(request),
                metadata={"note": body.note, "new_state_version": updated["state_version"]},
            )
    return serialize_record(updated)


def _as_utc(dt: datetime | None) -> datetime | None:
    if dt is None:
        return None
    return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)


def _parse_json_obj(raw: Any) -> dict[str, Any]:
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            return {}
    return raw if isinstance(raw, dict) else {}


async def _require_latest_verified_receipt(
    conn: Any,
    inc_uuid: Any,
    *,
    last_impact_utc: datetime | None = None,
) -> None:
    """Enforce BR-21 latest independent VERIFIED_RECOVERY receipt requirement for CLOSED."""
    if bool(await conn.fetchval(_VERIFICATION_IN_PROGRESS_SQL, str(inc_uuid))):
        raise APIError(
            409,
            "VERIFICATION_IN_PROGRESS",
            "Cannot close incident while independent recovery verification is in progress.",
        )

    latest_attr = await conn.fetchrow(
        """
        SELECT supporting_records_json, created_at_utc
        FROM recovery_attributions
        WHERE incident_id = $1
        ORDER BY created_at_utc DESC
        LIMIT 1
        """,
        inc_uuid,
    )
    if latest_attr is None:
        raise APIError(
            409,
            "VERIFIED_RECOVERY_REQUIRED",
            "Closing an incident requires a latest independent VERIFIED_RECOVERY receipt with safe_to_close=true (BR-21).",
        )

    raw_rec = _parse_json_obj(latest_attr["supporting_records_json"])
    receipt_at = _as_utc(latest_attr["created_at_utc"])
    if (
        raw_rec.get("verdict") != "VERIFIED_RECOVERY"
        or raw_rec.get("safe_to_close") is not True
        or receipt_at is None
    ):
        raise APIError(
            409,
            "VERIFIED_RECOVERY_REQUIRED",
            "Closing an incident requires a fresh latest VERIFIED_RECOVERY receipt with safe_to_close=true (BR-21).",
        )

    has_conflicting_attr = bool(
        await conn.fetchval(
            """
            SELECT EXISTS(
                SELECT 1
                FROM recovery_attributions
                WHERE incident_id = $1
                  AND created_at_utc >= $2
                  AND (
                    COALESCE(supporting_records_json->>'verdict', '') <> 'VERIFIED_RECOVERY'
                    OR COALESCE(supporting_records_json->>'safe_to_close', '') <> 'true'
                  )
            )
            """,
            inc_uuid,
            receipt_at,
        )
    )
    if has_conflicting_attr:
        raise APIError(
            409,
            "VERIFIED_RECOVERY_REQUIRED",
            "Closing an incident failed closed due to a conflicting or unqualified verification receipt (BR-21).",
        )

    latest_action_verif = await conn.fetchrow(
        """
        SELECT av.verdict, av.verified_at_utc
        FROM action_verifications av
        JOIN remediation_actions ra ON ra.action_id = av.action_id
        WHERE ra.incident_id = $1
        ORDER BY av.verified_at_utc DESC
        LIMIT 1
        """,
        inc_uuid,
    )
    if latest_action_verif is not None:
        av_at = _as_utc(latest_action_verif["verified_at_utc"])
        if (
            av_at is None
            or av_at > receipt_at
            or (av_at == receipt_at and latest_action_verif["verdict"] != "VERIFIED_RECOVERY")
        ):
            raise APIError(
                409,
                "VERIFIED_RECOVERY_REQUIRED",
                "Closing an incident failed closed: latest verification is an unqualified legacy or non-verified receipt (BR-21).",
            )

    latest_tl_verif = await conn.fetchrow(
        """
        SELECT payload_json, occurred_at_utc
        FROM incident_timeline
        WHERE incident_id = $1 AND event_type = 'RECOVERY_VERIFIED_V2'
        ORDER BY occurred_at_utc DESC
        LIMIT 1
        """,
        inc_uuid,
    )
    if latest_tl_verif is not None:
        tl_at = _as_utc(latest_tl_verif["occurred_at_utc"])
        tl_payload = _parse_json_obj(latest_tl_verif["payload_json"])
        tl_ok = tl_payload.get("verdict") == "VERIFIED_RECOVERY" and tl_payload.get("safe_to_close") is True
        if tl_at is None or (tl_at >= receipt_at and not tl_ok):
            raise APIError(
                409,
                "VERIFIED_RECOVERY_REQUIRED",
                "Closing an incident failed closed due to a newer or conflicting timeline verification event (BR-21).",
            )

    latest_restore_at = _as_utc(
        await conn.fetchval(
            """
            SELECT MAX(occurred_at_utc)
            FROM incident_timeline
            WHERE incident_id = $1
              AND event_type IN ('MANUAL_INTERVENTION', 'OPERATOR_RESTORE', 'NATIVE_K8S_SCALING', 'FAULT_EXPIRED_CLEANUP')
            """,
            inc_uuid,
        )
    )
    if latest_restore_at is not None and receipt_at < latest_restore_at:
        raise APIError(
            409,
            "VERIFIED_RECOVERY_REQUIRED",
            "Closing an incident requires verification completed after the latest restoration event (BR-21).",
        )

    latest_breach_tl_at = _as_utc(
        await conn.fetchval(
            """
            SELECT MAX(occurred_at_utc)
            FROM incident_timeline
            WHERE incident_id = $1
              AND event_type IN ('SLI_BREACH', 'REPEAT_BREACH', 'OBSERVER_EVIDENCE_SHIFT_REANALYSIS')
            """,
            inc_uuid,
        )
    )
    impact_at = _as_utc(last_impact_utc)
    if (impact_at is not None and receipt_at < impact_at) or (
        latest_breach_tl_at is not None and receipt_at < latest_breach_tl_at
    ):
        raise APIError(
            409,
            "VERIFIED_RECOVERY_REQUIRED",
            "Closing an incident requires verification completed after the latest breach event (BR-21).",
        )


@router.post("/incidents/{incident_id}/review")
async def review_incident(
    incident_id: str,
    body: ReviewIncidentRequest,
    request: Request,
    actor: Actor = Depends(require_role("OPERATOR")),
    db: DatabasePool = Depends(get_db),
) -> dict:
    """BR-21: Record manual escalation review, RESOLVED_MANUAL, or verified CLOSED (never RESOLVED_VERIFIED)."""
    inc_uuid = parse_uuid(incident_id, "incident_id")
    async with db.connection() as conn:
        async with conn.transaction():
            inc = await conn.fetchrow(
                "SELECT incident_id, status, state_version, last_impact_utc FROM incidents WHERE incident_id = $1",
                inc_uuid,
            )
            if not inc:
                raise APIError(404, "INCIDENT_NOT_FOUND", f"Incident '{incident_id}' not found.")

            if body.disposition == "CLOSED":
                await _require_latest_verified_receipt(
                    conn,
                    inc_uuid,
                    last_impact_utc=dict(inc).get("last_impact_utc"),
                )

            new_status = inc["status"] if body.disposition == "ESCALATED_REVIEWED" else body.disposition
            set_resolved = new_status in ("RESOLVED_MANUAL", "CLOSED")

            updated = await conn.fetchrow(
                """
                UPDATE incidents
                SET status = $1,
                    resolved_at_utc = CASE WHEN $2 THEN COALESCE(resolved_at_utc, NOW()) ELSE resolved_at_utc END,
                    state_version = state_version + 1
                WHERE incident_id = $3 AND state_version = $4
                RETURNING *
                """,
                new_status,
                set_resolved,
                inc_uuid,
                body.expected_state_version,
            )
            if not updated:
                raise APIError(
                    409,
                    "STALE_STATE_VERSION",
                    "Incident was modified concurrently; refresh and retry with current state_version.",
                )

            await write_audit_event(
                conn,
                actor_id=actor.user_id,
                actor_role=actor.role,
                action="INCIDENT_REVIEW",
                target_type="incident",
                target_id=str(inc_uuid),
                outcome="SUCCESS",
                request_id=get_request_id(request),
                metadata={"disposition": body.disposition, "notes": body.notes},
            )
    return serialize_record(updated)


@router.post("/incidents/{incident_id}/ask", response_model=AskIncidentResponse)
async def ask_incident_assistant(
    incident_id: str,
    body: AskIncidentRequest,
    actor: Actor = Depends(require_role("VIEWER")),
    db: DatabasePool = Depends(get_db),
) -> AskIncidentResponse:
    """R3: Read-only Ask AI endpoint scoped strictly to incident_id with graceful degraded 200 fallback."""
    _ = actor  # Enforces VIEWER+ authentication via require_role("VIEWER")
    inc_uuid = parse_uuid(incident_id, "incident_id")
    question = body.question.strip()
    quick_action = body.quick_action
    if not question and quick_action:
        question = _ASK_QUICK_QUESTIONS[quick_action]
    if not question:
        raise APIError(422, "EMPTY_QUESTION", "Provide a non-empty question or quick_action.")
    if not quick_action:
        quick_action = _ASK_QUESTION_TO_ACTION.get(question.lower())  # type: ignore[assignment]

    async with db.connection() as conn:
        inc_exists = await conn.fetchval("SELECT 1 FROM incidents WHERE incident_id = $1", inc_uuid)
        if not inc_exists:
            raise APIError(404, "INCIDENT_NOT_FOUND", f"Incident '{incident_id}' not found.")

    try:
        from worker.internal_ask import (
            build_degraded_ask_response_from_context,
            gather_incident_ask_context,
            sanitize_conversation_history,
        )
    except ImportError:
        from platform.worker.internal_ask import (
            build_degraded_ask_response_from_context,
            gather_incident_ask_context,
            sanitize_conversation_history,
        )
    safe_history = sanitize_conversation_history(body.conversation_history)

    worker_url = os.getenv(
        "INTELLIGENCE_WORKER_ASK_URL",
        "http://intelligence-worker.aiops-platform.svc.cluster.local:8090/internal/ask",
    ).strip()
    internal_token = os.getenv("AIOPS_INTERNAL_ASK_TOKEN", "").strip()
    timeout_s = max(1.0, min(float(os.getenv("INTELLIGENCE_WORKER_ASK_TIMEOUT_S", "60.0")), 95.0))

    t0 = time.monotonic()
    degraded_state = "UNAVAILABLE_FALLBACK"
    degraded_note = "Ask AI worker unavailable; deterministic grounded fallback"

    if worker_url:
        headers = {"X-Internal-Token": internal_token} if internal_token else {}
        payload: dict[str, Any] = {
            "incident_id": str(inc_uuid),
            "question": question,
            "quick_action": quick_action,
        }
        if safe_history:
            payload["conversation_history"] = safe_history
        try:
            async with httpx.AsyncClient() as client:
                resp = await client.post(worker_url, json=payload, headers=headers, timeout=timeout_s)
            if resp.status_code == 200:
                data = redact_dict(resp.json())
                return AskIncidentResponse.model_validate(data)
            if resp.status_code == 404:
                raise APIError(404, "INCIDENT_NOT_FOUND", f"Incident '{incident_id}' not found.")
            degraded_note = f"Ask AI worker returned HTTP {resp.status_code}; deterministic grounded fallback"
        except APIError:
            raise
        except httpx.TimeoutException:
            degraded_state = "TIMEOUT_FALLBACK"
            degraded_note = "Ask AI worker timed out; deterministic grounded fallback"
        except Exception:
            degraded_state = "UNAVAILABLE_FALLBACK"
            degraded_note = "Ask AI worker unreachable; deterministic grounded fallback"

    async with db.connection() as conn:
        ctx = await gather_incident_ask_context(
            conn,
            incident_id=str(inc_uuid),
            question=question,
            retriever=_get_api_retriever(),
        )
        if ctx is None:
            raise APIError(404, "INCIDENT_NOT_FOUND", f"Incident '{incident_id}' not found.")

    elapsed_ms = int((time.monotonic() - t0) * 1000)
    model_name = os.getenv("OLLAMA_MODEL", "qwen3.5:4b")
    degraded = build_degraded_ask_response_from_context(
        ctx,
        question=question,
        quick_action=quick_action,
        runtime_state=degraded_state,
        model_name=model_name,
        latency_ms=elapsed_ms,
        runtime_note=degraded_note,
        conversation_history=safe_history,
    )
    return AskIncidentResponse.model_validate(degraded)

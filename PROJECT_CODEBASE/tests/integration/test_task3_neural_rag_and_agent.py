"""Task 3 verification: cached ONNX neural embedder, RAG retrieval & Qwen 3.5 4B strict entailment."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
from pathlib import Path

import httpx
import pytest

from context.models import ContextBundle, EvidenceItem, WorkloadContext, utc_iso
from ranking.schema import CandidateScore, CausalChain, DiagnosisResult
from worker.graph.dependency import analyze_dependency_graph
from worker.investigation.agent import BoundedInvestigationAgent
from worker.retrieval.embedder import TextEmbedder
from worker.retrieval.retriever import HybridRetriever


@pytest.mark.req("FR-025, FR-026, BR-23")
def test_task3_local_onnx_neural_embedder_active_and_semantic() -> None:
    emb = TextEmbedder()
    if emb.backend != "onnx-all-MiniLM-L6-v2":
        pytest.skip(f"Local ONNX MiniLM cache not mounted in this environment (backend={emb.backend})")
    vecs = emb.embed_texts([
        "DNS resolution NXDOMAIN upstream failure",
        "CoreDNS hostname lookup error",
        "Database connection pool exhausted waiting for connection",
    ])
    assert len(vecs) == 3 and len(vecs[0]) == 384
    dns_sim = sum(a * b for a, b in zip(vecs[0], vecs[1]))
    cross_sim = sum(a * b for a, b in zip(vecs[0], vecs[2]))
    assert dns_sim > cross_sim


@pytest.mark.asyncio
@pytest.mark.req("FR-025, FR-026, FR-027, FR-028")
@pytest.mark.parametrize("allow_tools", [False, True], ids=["worker", "tools"])
async def test_task3_qwen35_live_investigation_passes_strict_entailment(allow_tools) -> None:
    ollama_url = os.getenv("OLLAMA_URL", "http://127.0.0.1:11434").rstrip("/")
    model = os.getenv("OLLAMA_MODEL", "qwen3.5:4b")
    try:
        async with httpx.AsyncClient(timeout=2.0) as client:
            r = await client.get(f"{ollama_url}/api/tags")
            r.raise_for_status()
            models = [m.get("name", "") for m in r.json().get("models", [])]
            if not any(m.startswith(model) for m in models):
                pytest.skip(f"Ollama model {model} not pulled locally (available={models})")
    except Exception as exc:
        pytest.skip(f"Local Ollama unavailable: {exc}")

    now = datetime.now(timezone.utc)
    now_iso = utc_iso(now)
    digest = "sha256:" + ("0" * 64)
    bundle = ContextBundle(
        incident_id="00000000-0000-4000-8000-000000000011",
        app_id="seat-reservation",
        analysis_cutoff_utc=now_iso,
        window_start_utc=utc_iso(now - timedelta(minutes=2)),
        window_end_utc=now_iso,
        observed_at_utc=now_iso,
        trigger_symptom="5xx spike and pool wait",
        operation="POST /api/reservations",
        workload_context=WorkloadContext(offered_rps=25.0, load_tier="med"),
        baseline_ref="base-v1",
        context_digest=digest,
        evidence=[
            EvidenceItem(
                evidence_id="ev-pool-1",
                group_id="grp1",
                modality="metric",
                component_uid="reservation-service",
                measure="pool_acquire_wait_z",
                unit="zscore",
                value=4.2,
                event_utc=now_iso,
                first_seen_utc=now_iso,
                source_ref="prometheus://metrics",
            ),
            EvidenceItem(
                evidence_id="ev-db-1",
                group_id="grp2",
                modality="db_stat",
                component_uid="app-postgres",
                measure="db_conn_headroom_ratio",
                unit="ratio",
                value=0.65,
                event_utc=now_iso,
                first_seen_utc=now_iso,
                source_ref="app_db://pg_stat_activity",
            ),
        ],
    )
    diag = DiagnosisResult(
        decision="DIAGNOSED",
        causal_chain=CausalChain(
            symptom="5xx spike and pool wait",
            affected_component="reservation-service",
            originating_component="reservation-service",
            failure_mechanism="DB-01",
            probable_underlying_cause="Pool exhaustion on reservation-service",
        ),
        symptom="5xx spike and pool wait",
        affected_component="reservation-service",
        originating_component="reservation-service",
        failure_mechanism="DB-01",
        probable_underlying_cause="Pool exhaustion on reservation-service",
        ranked_candidates=[
            CandidateScore(
                rank=1,
                component="reservation-service",
                mechanism="DB-01",
                ranking_score=0.92,
                coverage=1.0,
                corroborating_modalities=2,
                contradiction_score=0.0,
                supporting_evidence_ids=["ev-pool-1", "ev-db-1"],
                contradicting_evidence_ids=[],
            )
        ],
        context_digest=digest,
        model_version="generalized_ml_v2_20261213",
    )
    graph = analyze_dependency_graph(bundle.components, bundle.edges, {})
    retriever = HybridRetriever(knowledge_dir=Path(__file__).resolve().parents[2] / "knowledge")
    rag_res = retriever.local_fallback.retrieve("pool exhaustion reservation-service DB-01", doc_types=["APPROVED_RUNBOOK"])
    agent = BoundedInvestigationAgent(enabled=True, ollama_url=ollama_url, model_name=model, deadline_s=25.0, allow_tools=allow_tools)
    res = await agent.investigate(
        bundle=bundle,
        diagnosis=diag,
        graph_analysis=graph,
        retriever=retriever,
        rag_result=rag_res,
    )
    assert res.agent_status == "COMPLETED", f"Expected COMPLETED, got {res.agent_status}: {res.citation_audit} / {res.fallback_reason}"
    assert res.citations_valid is True
    assert res.citation_audit == "VALID"
    assert res.hypotheses_json and res.hypotheses_json[0]["mechanism_id"] == "DB-01"
    assert res.cited_chunk_ids
    assert set(res.cited_chunk_ids) <= {c.chunk_id for c in rag_res.chunks if c.doc_type == "APPROVED_RUNBOOK"}

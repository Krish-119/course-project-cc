"""Unit tests for generalized recommendation target validation, scoped agent investigations, and 4B proxy safety."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any
import uuid

from fastapi.testclient import TestClient
import pytest

from api.deps import get_db
from api.main import create_app
from scripts.startup.ollama_local_proxy import validate_and_sanitize_chat_request
from shared.config import get_settings
from shared.security import create_access_token
from worker.investigation.agent import BoundedInvestigationAgent
from worker.main import IntelligenceWorker

REPO_ROOT = Path(__file__).resolve().parents[2]


class _StubTx:
    async def __aenter__(self) -> _StubTx:
        return self

    async def __aexit__(self, *args: Any) -> bool:
        return False


class _StubConn:
    def __init__(self, db: _StubGenAPI) -> None:
        self.db = db

    def transaction(self) -> _StubTx:
        return _StubTx()

    async def fetchrow(self, query: str, *args: Any) -> dict[str, Any] | None:
        return await self.db.fetchrow(query, *args)

    async def fetchval(self, query: str, *args: Any) -> Any:
        return await self.db.fetchval(query, *args)

    async def fetch(self, query: str, *args: Any) -> list[dict[str, Any]]:
        return await self.db.fetch(query, *args)

    async def execute(self, query: str, *args: Any) -> str:
        return await self.db.execute(query, *args)


class _StubPoolCtx:
    def __init__(self, db: _StubGenAPI) -> None:
        self.db = db

    async def __aenter__(self) -> _StubConn:
        return _StubConn(self.db)

    async def __aexit__(self, *args: Any) -> bool:
        return False


class _StubGenAPI:
    def __init__(self, users: dict[str, dict[str, Any]]) -> None:
        self.users = users
        self.inc_seat = uuid.uuid4()
        self.inc_order = uuid.uuid4()
        self.ana_seat = uuid.uuid4()
        self.ana_order = uuid.uuid4()
        self.incidents = {
            str(self.inc_seat): {
                "incident_id": self.inc_seat,
                "app_id": "seat-reservation",
                "status": "ACTION_PENDING",
                "v2_state": "CAUSE_PROBABLE",
                "severity": "HIGH",
                "incident_type": "APPLICATION",
                "operation": "POST /reservations",
                "trigger_symptom": "Pool exhaustion",
                "is_blind_eval": False,
                "state_version": 1,
                "created_at_utc": datetime(2026, 12, 17, 10, 0, tzinfo=timezone.utc),
            },
            str(self.inc_order): {
                "incident_id": self.inc_order,
                "app_id": "order-processor",
                "status": "ACTION_PENDING",
                "v2_state": "CAUSE_PROBABLE",
                "severity": "HIGH",
                "incident_type": "APPLICATION",
                "operation": "consume",
                "trigger_symptom": "DNS failure",
                "is_blind_eval": True,
                "state_version": 1,
                "created_at_utc": datetime(2026, 12, 17, 10, 5, tzinfo=timezone.utc),
            },
        }
        self.monitored_apps = {
            "seat-reservation": "app-workload",
            "order-processor": "app-workload",
        }
        self.scopes = {
            "seat-reservation": ["app-workload"],
            "order-processor": ["app-workload"],
        }
        self.services = {
            "seat-reservation": [
                {"service_id": uuid.uuid4(), "namespace": "app-workload", "logical_name": "reservation-service", "component_type": "service"},
                {"service_id": uuid.uuid4(), "namespace": "app-workload", "logical_name": "booking-gateway", "component_type": "service"},
                {"service_id": uuid.uuid4(), "namespace": "app-workload", "logical_name": "app-postgres", "component_type": "database"},
            ],
            "order-processor": [
                {"service_id": uuid.uuid4(), "namespace": "app-workload", "logical_name": "order-processor", "component_type": "service"},
            ],
        }
        self.policies = {
            "seat-reservation": {"allowed_targets": ["reservation-service", "availability-service"]},
        }
        self.analysis_runs = {
            str(self.ana_seat): {
                "analysis_id": self.ana_seat,
                "incident_id": self.inc_seat,
                "job_id": None,
                "durable_job_id": uuid.uuid4(),
                "model_version_id": "generalized_ml_v2_20261213",
                "decision": "DIAGNOSED",
                "affected_component": "reservation-service",
                "originating_component": "reservation-service",
                "failure_mechanism": "DB-01",
                "probable_cause": "DB-01: application pool exhaustion",
                "abstention_reasons": [],
                "context_digest": "sha256:" + ("a" * 64),
                "coverage_summary": {"metric": "AVAILABLE"},
                "contradictions_json": [],
                "analysis_cutoff_utc": datetime(2026, 12, 17, 10, 1, tzinfo=timezone.utc),
                "duration_ms": 42,
                "created_at_utc": datetime(2026, 12, 17, 10, 1, tzinfo=timezone.utc),
                "trigger_symptom": "Pool exhaustion",
                "is_blind_eval": False,
                "model_algorithm": "hybrid_l2_logreg",
                "model_artifact_uri": "local://model.joblib",
            },
            str(self.ana_order): {
                "analysis_id": self.ana_order,
                "incident_id": self.inc_order,
                "job_id": None,
                "durable_job_id": uuid.uuid4(),
                "model_version_id": "generalized_ml_v2_20261213",
                "decision": "DIAGNOSED",
                "affected_component": "order-processor",
                "originating_component": "order-processor",
                "failure_mechanism": "NET-03",
                "probable_cause": "NET-03: DNS failure",
                "abstention_reasons": [],
                "context_digest": "sha256:" + ("b" * 64),
                "coverage_summary": {"metric": "AVAILABLE"},
                "contradictions_json": [],
                "analysis_cutoff_utc": datetime(2026, 12, 17, 10, 6, tzinfo=timezone.utc),
                "duration_ms": 35,
                "created_at_utc": datetime(2026, 12, 17, 10, 6, tzinfo=timezone.utc),
                "trigger_symptom": "DNS failure",
                "is_blind_eval": True,
                "model_algorithm": "hybrid_l2_logreg",
                "model_artifact_uri": "local://model.joblib",
            },
        }
        self.agent_investigations: dict[str, dict[str, Any]] = {
            str(self.ana_seat): {
                "analysis_id": self.ana_seat,
                "agent_status": "COMPLETED",
                "model_name": "qwen3.5:4b",
                "hypotheses_json": [{"component_uid": "reservation-service", "mechanism_id": "DB-01", "verdict": "SUPPORTED"}],
                "cited_chunk_ids": ["rb-m1-pool-restore:v1.0.0:c0", "invented-fake-chunk:v1:c99"],
                "operator_summary": "Pool wait contention matches DB-01.",
                "citations_valid": True,
                "tool_calls_used": 0,
                "elapsed_ms": 1850,
            }
        }
        self.approved_chunks = {
            "rb-m1-pool-restore:v1.0.0:c0": {"doc_type": "APPROVED_RUNBOOK", "embedding_backend": "onnx-all-MiniLM-L6-v2"},
            "inc-summary-1:v1.0.0:c0": {"doc_type": "VERIFIED_INCIDENT_SUMMARY", "embedding_backend": "onnx-all-MiniLM-L6-v2"},
        }
        self.inserted_recs: list[dict[str, Any]] = []

    def connection(self) -> _StubPoolCtx:
        return _StubPoolCtx(self)

    def transaction(self) -> _StubPoolCtx:
        return _StubPoolCtx(self)

    async def fetchval(self, query: str, *args: Any) -> Any:
        if "SELECT namespace FROM monitored_apps" in query:
            return self.monitored_apps.get(str(args[0]))
        if "SELECT LEAST(ar.analysis_cutoff_utc" in query:
            return datetime.now(timezone.utc)
        if "SELECT analysis_id FROM analysis_runs" in query:
            inc_id = str(args[0])
            for r in self.analysis_runs.values():
                if str(r["incident_id"]) == inc_id:
                    return r["analysis_id"]
            return None
        if "SELECT embedding_backend FROM knowledge_chunks" in query:
            for cid in args[0]:
                if cid in self.approved_chunks:
                    return self.approved_chunks[cid]["embedding_backend"]
            return None
        if "FROM durable_jobs dj" in query:
            return False
        return None

    async def fetchrow(self, query: str, *args: Any) -> dict[str, Any] | None:
        if "FROM users WHERE user_id" in query:
            return self.users.get(str(args[0]))
        if "SELECT * FROM incidents WHERE incident_id = $1" in query:
            return self.incidents.get(str(args[0]))
        if "FROM remediation_policies" in query:
            return self.policies.get(str(args[0]))
        if "FROM policy_generations" in query:
            return {"generation": 1, "mode": "OBSERVE_ONLY", "kill_switch": False}
        if "SELECT * FROM analysis_runs" in query and "WHERE incident_id = $1" in query:
            inc_id = str(args[0])
            for r in self.analysis_runs.values():
                if str(r["incident_id"]) == inc_id:
                    return r
            return None
        if "FROM analysis_runs ar" in query and "WHERE ar.analysis_id = $1" in query:
            return self.analysis_runs.get(str(args[0]))
        if "FROM agent_investigations ai" in query:
            ana_id, inc_id = str(args[0]), str(args[1])
            run = self.analysis_runs.get(ana_id)
            if run and str(run["incident_id"]) == inc_id:
                return self.agent_investigations.get(ana_id)
            return None
        return None

    async def fetch(self, query: str, *args: Any) -> list[dict[str, Any]]:
        if "FROM application_scopes" in query:
            return [{"namespace": ns} for ns in self.scopes.get(str(args[0]), [])]
        if "FROM services" in query and "logical_name = $2" in query:
            app_id, lname = str(args[0]), str(args[1])
            return [s for s in self.services.get(app_id, []) if s["logical_name"] == lname]
        if "FROM knowledge_chunks c" in query:
            raw_ids, is_blind = args[0], bool(args[1])
            out = []
            for cid in raw_ids:
                meta = self.approved_chunks.get(cid)
                if not meta:
                    continue
                if is_blind and meta["doc_type"] == "VERIFIED_INCIDENT_SUMMARY":
                    continue
                out.append({"chunk_id": cid})
            return out
        return []

    async def execute(self, query: str, *args: Any) -> str:
        if "INSERT INTO recommendations" in query:
            self.inserted_recs.append({"rec_id": args[0], "action_id": args[3]})
        return "OK"


def _make_client() -> tuple[TestClient, _StubGenAPI, dict[str, str]]:
    get_settings.cache_clear()
    settings = get_settings()
    op_id = str(uuid.uuid4())
    db = _StubGenAPI(
        {
            op_id: {
                "user_id": op_id,
                "username": "operator-test",
                "role": "OPERATOR",
                "is_active": True,
                "tokens_valid_after_utc": None,
            }
        }
    )
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db
    tok = create_access_token(user_id=op_id, username="operator-test", role="OPERATOR", secret=settings.jwt_secret)
    return TestClient(app, raise_server_exceptions=False), db, {"Authorization": f"Bearer {tok}"}


def test_create_recommendation_validates_ownership_namespace_policy_and_preserves_types() -> None:
    client, db, hdr = _make_client()

    # 1. Foreign service rejected before policy/DB insert
    r_foreign = client.post(
        "/api/v1/recommendations",
        headers=hdr,
        json={
            "incident_id": str(db.inc_seat),
            "action_id": "A6-ACT-001",
            "target_entity_name": "order-processor",
            "proposed_diff": {"cpu_limit": "500m"},
        },
    )
    assert r_foreign.status_code == 422
    assert r_foreign.json()["error"]["code"] == "TARGET_NOT_OWNED_BY_APPLICATION"

    # 2. Wrong namespace rejected
    r_ns = client.post(
        "/api/v1/recommendations",
        headers=hdr,
        json={
            "incident_id": str(db.inc_seat),
            "action_id": "A6-ACT-001",
            "target_entity_name": "reservation-service",
            "target_namespace": "kube-system",
            "proposed_diff": {"cpu_limit": "500m"},
        },
    )
    assert r_ns.status_code == 422
    assert r_ns.json()["error"]["code"] == "TARGET_NAMESPACE_MISMATCH"

    # 3. Owned service outside active remediation policy allowed_targets rejected
    r_pol = client.post(
        "/api/v1/recommendations",
        headers=hdr,
        json={
            "incident_id": str(db.inc_seat),
            "action_id": "A6-ACT-001",
            "target_entity_name": "booking-gateway",
            "proposed_diff": {"cpu_limit": "500m"},
        },
    )
    assert r_pol.status_code == 422
    assert r_pol.json()["error"]["code"] == "TARGET_NOT_ALLOWED_BY_POLICY"
    assert len(db.inserted_recs) == 0

    # 4. Valid owned + policy-allowed target succeeds & preserves A6-ACT-* and A6-NAT-*
    r_ok_act = client.post(
        "/api/v1/recommendations",
        headers=hdr,
        json={
            "incident_id": str(db.inc_seat),
            "action_id": "A6-ACT-001",
            "target_entity_name": "reservation-service",
            "target_namespace": "app-workload",
            "proposed_diff": {"profile": "bounded-safe-v2"},
        },
    )
    assert r_ok_act.status_code == 201
    assert r_ok_act.json()["status"] == "POLICY_PENDING"

    r_ok_nat = client.post(
        "/api/v1/recommendations",
        headers=hdr,
        json={
            "incident_id": str(db.inc_seat),
            "action_id": "A6-NAT-001",
            "target_entity_name": "reservation-service",
            "proposed_diff": {"observe": True},
        },
    )
    assert r_ok_nat.status_code == 201
    assert r_ok_nat.json()["status"] == "BLOCKED"

    # 5. Generalized app without remediation_policies row succeeds via authoritative services ownership
    r_order = client.post(
        "/api/v1/recommendations",
        headers=hdr,
        json={
            "incident_id": str(db.inc_order),
            "action_id": "A6-ACT-001",
            "target_entity_name": "order-processor",
            "proposed_diff": {"profile": "bounded-safe-v2"},
        },
    )
    assert r_order.status_code == 201


def test_incidents_latest_analysis_and_get_analysis_scope_and_true_rag_citations() -> None:
    client, db, hdr = _make_client()

    # Seat-reservation has stored investigation with 1 true chunk + 1 invented chunk -> invented chunk stripped
    r_inc_seat = client.get(f"/api/v1/incidents/{db.inc_seat}", headers=hdr)
    assert r_inc_seat.status_code == 200
    inv_latest = r_inc_seat.json()["latest_analysis"]["agent_investigation"]
    assert inv_latest["agent_status"] == "COMPLETED"
    assert inv_latest["cited_chunk_ids"] == ["rb-m1-pool-restore:v1.0.0:c0"]
    assert inv_latest["citations_valid"] is False

    r_ana_seat = client.get(f"/api/v1/analyses/{db.ana_seat}", headers=hdr)
    assert r_ana_seat.status_code == 200
    assert r_ana_seat.json()["agent_investigation"]["cited_chunk_ids"] == ["rb-m1-pool-restore:v1.0.0:c0"]

    # Order-processor has NO stored agent investigation -> MUST be None (no invented fallback)
    r_inc_order = client.get(f"/api/v1/incidents/{db.inc_order}", headers=hdr)
    assert r_inc_order.status_code == 200
    assert r_inc_order.json()["latest_analysis"]["agent_investigation"] is None

    r_ana_order = client.get(f"/api/v1/analyses/{db.ana_order}", headers=hdr)
    assert r_ana_order.status_code == 200
    assert r_ana_order.json()["agent_investigation"] is None


@pytest.mark.asyncio
async def test_generalized_worker_investigation_no_tools_redacts_secrets_and_falls_back() -> None:
    captured_bodies: list[dict[str, Any]] = []
    worker = IntelligenceWorker(
        knowledge_dir=REPO_ROOT / "knowledge",
        agent=BoundedInvestigationAgent(
            enabled=True,
            ollama_url="http://127.0.0.1:59999",
            model_name="qwen3.5:4b",
            auth_token="secret-proxy-tok",
            deadline_s=1.0,
        ),
    )
    exp_agent = worker._build_no_tools_explanation_agent()
    assert exp_agent.allow_tools is False
    assert exp_agent.max_steps == 1
    assert exp_agent.max_tool_calls == 0

    from context.generalized_observer import build_evidence_snapshot_v2
    from ranking.generalized_engine import diagnose_generalized_incident

    now = datetime.now(timezone.utc)
    sigs = {"reservation-service": {"pool_acquire_wait_z": 4.2, "sli_degraded": 1.0}}
    diag = diagnose_generalized_incident(
        incident_id=str(uuid.uuid4()),
        signals_by_entity=sigs,
        analysis_cutoff_utc=now,
    )
    snap = build_evidence_snapshot_v2(
        snapshot_id="snap-test-1",
        incident_id=diag.incident_id,
        application_id="seat-reservation",
        cluster_id="cls-local-01",
        window_start_utc=now,
        window_end_utc=now,
        analysis_cutoff_utc=now,
        source_health={"metrics": "AVAILABLE"},
        raw_items=[],
    )
    bundle, diag_res, graph = worker._build_generalized_investigation_inputs(
        inc_id=diag.incident_id,
        app_id="seat-reservation",
        inc_dict={"trigger_symptom": "DB pool failed Authorization: Bearer super-secret-jwt", "operation": "POST /reservations"},
        snap=snap,
        diag=diag,
        signals=sigs,
        edges=[("booking-gateway", "reservation-service")],
        win_start=now,
        win_end=now,
        now=now,
        offered_rps=25.0,
    )
    assert "super-secret-jwt" not in bundle.trigger_symptom
    rag = worker.retriever.local_fallback.retrieve("DB-01 pool exhaustion", mechanism_filter=["DB-01"], top_k=3)
    res = await exp_agent.investigate(
        bundle=bundle,
        diagnosis=diag_res,
        graph_analysis=graph,
        retriever=worker.retriever,
        rag_result=rag,
    )
    assert res.agent_status in ("UNAVAILABLE_FALLBACK", "TIMEOUT_FALLBACK")
    assert "secret-proxy-tok" not in (res.fallback_reason or "")
    assert res.tool_calls_used == 0
    assert res.cited_chunk_ids


def test_ollama_local_proxy_request_validation() -> None:
    raw_ok = json.dumps({"model": "qwen3.5:4b", "messages": [{"role": "user", "content": "hi"}], "think": True, "stream": True}).encode()
    cleaned = json.loads(validate_and_sanitize_chat_request(raw_ok).decode())
    assert cleaned["think"] is False
    assert cleaned["stream"] is False
    assert cleaned["options"]["num_ctx"] == 4096

    with pytest.raises(PermissionError, match="MODEL_NOT_ALLOWED"):
        validate_and_sanitize_chat_request(json.dumps({"model": "llama3.1:8b", "messages": []}).encode())

    with pytest.raises(PermissionError, match="TOOLS_FORBIDDEN"):
        validate_and_sanitize_chat_request(json.dumps({"model": "qwen3.5:4b", "messages": [], "tools": [{"name": "sh"}]}).encode())

@pytest.mark.asyncio
@pytest.mark.parametrize("role,status,age,http,code", [
    ("OPERATOR", "PENDING", 1, 403, "ADMIN_REQUIRED"),
    ("ADMIN", "APPROVED", 1, 409, "ACTION_NOT_APPROVABLE"),
    ("ADMIN", "PENDING", 121, 409, "STALE_EVIDENCE"),
    ("ADMIN", "PENDING", -60, 409, "STALE_EVIDENCE"),
    ("ADMIN", "PENDING", None, 409, "STALE_EVIDENCE"),
    ("ADMIN", "PENDING", 1, 409, "DIFF_HASH_MISMATCH"),
    ("ADMIN", "PENDING", 2, 409, "AUTOMATION_PAUSED"),
])
async def test_fr15_fr16_approval_fences(role, status, age, http, code):
    from datetime import timedelta
    from types import SimpleNamespace
    from unittest.mock import MagicMock, AsyncMock
    from api.routers.generalized import decide_recommendation, RecommendationDecisionRequest, APIError
    from shared.models import sha256_hex

    db = MagicMock()
    conn = db.transaction.return_value.__aenter__.return_value
    target = "reservation-service"
    digest = sha256_hex(["A6-ACT-001", "app-workload", target, {"profile": "safe"}])
    conn.fetchrow = AsyncMock(side_effect=[
        dict(version=1, status="POLICY_PENDING", incident_id=uuid.uuid4(), analysis_id=uuid.uuid4(),
             action_id="A6-ACT-001", proposed_diff_json={"profile": "changed" if code == "DIFF_HASH_MISMATCH" else "safe"}),
        dict(normalized_param_hash=digest, status=status, action_id="A6-ACT-001", target_uid=target),
    ])
    conn.fetchval = AsyncMock(side_effect=[None if age is None else datetime.now(timezone.utc)-timedelta(seconds=age), True])
    body = RecommendationDecisionRequest(decision="APPROVE", expected_version=1,
                                         proposed_diff_sha256=digest, reason="Reviewed")
    with pytest.raises(APIError) as exc:
        await decide_recommendation(str(uuid.uuid4()), body, None, SimpleNamespace(role=role), db)
    assert (exc.value.status_code, exc.value.code) == (http, code)
    conn.execute.assert_not_called()

"""Unit tests verifying Priority 2 generalized RCA re-analysis routing & detail prioritization."""

from __future__ import annotations

from datetime import datetime, timezone
import json
from typing import Any
import uuid

from fastapi.testclient import TestClient
import pytest

from api.deps import get_db
from api.main import create_app
from shared.config import get_settings
from shared.security import create_access_token


class _StubTx:
    async def __aenter__(self) -> _StubTx:
        return self

    async def __aexit__(self, *args: Any) -> bool:
        return False


class _StubRoutingConn:
    def __init__(self, db: _StubRoutingDB) -> None:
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
    def __init__(self, db: _StubRoutingDB) -> None:
        self.db = db

    async def __aenter__(self) -> _StubRoutingConn:
        return _StubRoutingConn(self.db)

    async def __aexit__(self, *args: Any) -> bool:
        return False


class _StubRoutingDB:
    def __init__(self, users: dict[str, dict[str, Any]]) -> None:
        self.users = users
        self.incident_id = uuid.uuid4()
        self.incidents: dict[str, dict[str, Any]] = {
            str(self.incident_id): {
                "incident_id": self.incident_id,
                "app_id": "order-processor",
                "status": "ACTION_PENDING",
                "severity": "HIGH",
                "incident_type": "APPLICATION",
                "operation": "continuous-observer",
                "trigger_symptom": "Continuous SLI breach detected on order-processor",
                "created_at_utc": datetime(2026, 12, 17, 5, 0, tzinfo=timezone.utc),
                "state_version": 2,
            }
        }
        self.applications = {"order-processor"}
        self.topology_edges = [{"source_service": "order-processor", "target_service": "order-postgres"}]
        self.durable_jobs: dict[str, dict[str, Any]] = {}
        self.analysis_jobs_inserts = 0
        self.analysis_runs: list[dict[str, Any]] = [
            {
                "analysis_id": uuid.uuid4(),
                "incident_id": self.incident_id,
                "model_version_id": "expert_rules_v1",
                "affected_component": "booking-gateway",
                "failure_mechanism": "M5_AMBIGUOUS_DEPENDENCY_PATH",
                "created_at_utc": datetime(2026, 12, 17, 5, 30, tzinfo=timezone.utc),
                "durable_job_id": None,
                "job_id": uuid.uuid4(),
            },
            {
                "analysis_id": uuid.uuid4(),
                "incident_id": self.incident_id,
                "model_version_id": "generalized_ml_v2_20261213",
                "affected_component": "order-processor",
                "failure_mechanism": "TRF-03",
                "created_at_utc": datetime(2026, 12, 17, 5, 12, tzinfo=timezone.utc),
                "durable_job_id": uuid.uuid4(),
                "job_id": None,
            },
        ]
        self.recommendations = [
            {
                "recommendation_id": uuid.uuid4(),
                "incident_id": self.incident_id,
                "action_id": "A6-ACT-007",
                "status": "BLOCKED",
                "created_at_utc": datetime(2026, 12, 17, 5, 12, tzinfo=timezone.utc),
            }
        ]

    def connection(self) -> _StubPoolCtx:
        return _StubPoolCtx(self)

    async def fetchrow(self, query: str, *args: Any) -> dict[str, Any] | None:
        if "FROM users WHERE user_id" in query:
            return self.users.get(str(args[0]))
        if "AS total," in query and "FROM incidents i" in query:
            return {
                "total": len(self.incidents),
                "active": sum(1 for i in self.incidents.values() if i["status"] not in ("RESOLVED_VERIFIED", "RESOLVED_MANUAL", "CLOSED")),
                "newly_detected": sum(1 for i in self.incidents.values() if i["status"] == "OPEN"),
                "under_investigation": sum(1 for i in self.incidents.values() if i["status"] == "INVESTIGATING"),
                "awaiting_action": sum(1 for i in self.incidents.values() if i["status"] in ("ACTION_PENDING", "ESCALATED")),
                "verifying_recovery": sum(1 for i in self.incidents.values() if i["status"] == "VERIFYING"),
                "resolved": sum(1 for i in self.incidents.values() if i["status"] in ("RESOLVED_VERIFIED", "RESOLVED_MANUAL", "CLOSED")),
                "total_breaches": sum(int(i.get("breach_count", 1)) for i in self.incidents.values()),
            }
        if "SELECT incident_id, app_id, status FROM incidents" in query or "SELECT * FROM incidents" in query:
            return self.incidents.get(str(args[0]))
        if "FROM analysis_runs" in query and "WHERE incident_id = $1" in query:
            runs = [r for r in self.analysis_runs if str(r["incident_id"]) == str(args[0])]
            runs.sort(
                key=lambda r: (
                    0
                    if (r.get("durable_job_id") is not None or str(r.get("model_version_id", "")).startswith("generalized"))
                    else 1,
                    -r["created_at_utc"].timestamp(),
                )
            )
            return runs[0] if runs else None
        if "FROM analysis_jobs WHERE job_id" in query:
            return None
        if "FROM durable_jobs WHERE dedupe_key = $1" in query:
            for row in self.durable_jobs.values():
                if row["dedupe_key"] == str(args[0]):
                    return row
            return None
        if "FROM durable_jobs WHERE job_id = $1" in query:
            return self.durable_jobs.get(str(args[0]))
        if "INSERT INTO durable_jobs" in query:
            jid = uuid.uuid4()
            row = {
                "job_id": jid,
                "dedupe_key": str(args[0]),
                "aggregate_id": str(args[1]),
                "payload_json": json.loads(str(args[2])),
                "state": "PENDING",
                "created_at_utc": datetime(2026, 12, 17, 5, 45, tzinfo=timezone.utc),
            }
            self.durable_jobs[str(jid)] = row
            return row
        if "INSERT INTO analysis_jobs" in query:
            self.analysis_jobs_inserts += 1
        return None

    async def fetchval(self, query: str, *args: Any) -> Any:
        if "FROM applications WHERE application_id" in query:
            return str(args[0]) in self.applications
        if "SELECT analysis_id FROM analysis_runs WHERE durable_job_id" in query:
            for r in self.analysis_runs:
                if str(r.get("durable_job_id")) == str(args[0]):
                    return r["analysis_id"]
        return None

    async def fetch(self, query: str, *args: Any) -> list[dict[str, Any]]:
        if "FROM incidents i" in query and "LEFT JOIN LATERAL" in query:
            inc = self.incidents[str(self.incident_id)]
            return [
                {
                    **inc,
                    "latest_analysis_id": self.analysis_runs[1]["analysis_id"],
                    "latest_decision": "DIAGNOSED",
                    "failure_mechanism": "TRF-03",
                    "affected_service": "order-processor",
                    "originating_component": "order-processor",
                    "probable_cause": "TRF-03: queue backlog",
                    "latest_analysis_at_utc": self.analysis_runs[1]["created_at_utc"],
                    "latest_action_id": "A6-ACT-007",
                    "latest_recommendation_status": "BLOCKED",
                    "latest_verification_verdict": None,
                    "latest_verification_attribution": None,
                    "latest_verification_safe_to_close": None,
                    "latest_verification_at_utc": None,
                    "verification_in_progress": False,
                }
            ]
        if "FROM topology_edges" in query:
            return self.topology_edges
        if "FROM recommendations" in query:
            return self.recommendations
        return []

    async def execute(self, query: str, *args: Any) -> str:
        return "OK"


def _make_client() -> tuple[TestClient, _StubRoutingDB, dict[str, str]]:
    get_settings.cache_clear()
    settings = get_settings()
    op_id = str(uuid.uuid4())
    db = _StubRoutingDB(
        {
            op_id: {
                "user_id": op_id,
                "username": "operator-test",
                "role": "OPERATOR",
                "is_active": True,
                "password_hash": "x",
            }
        }
    )
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db
    token = create_access_token(
        user_id=op_id, username="operator-test", role="OPERATOR", secret=settings.jwt_secret
    )
    return TestClient(app), db, {"Authorization": f"Bearer {token}"}


def test_generalized_reanalyze_routes_to_durable_jobs_and_prioritizes_v2() -> None:
    client, db, headers = _make_client()
    inc_id = str(db.incident_id)

    # 1. Detail must prioritize generalized_ml_v2 over newer legacy expert_rules_v1 and include recommendations
    detail_resp = client.get(f"/api/v1/incidents/{inc_id}", headers=headers)
    assert detail_resp.status_code == 200
    body = detail_resp.json()
    assert body["latest_analysis"]["model_version_id"] == "generalized_ml_v2_20261213"
    assert body["latest_analysis"]["failure_mechanism"] == "TRF-03"
    assert body["latest_analysis"]["affected_component"] == "order-processor"
    assert len(body["recommendations"]) == 1
    assert body["recommendations"][0]["action_id"] == "A6-ACT-007"

    # 2. Re-analyze routes generalized incident to durable_jobs (DIAGNOSE_GENERALIZED_V2), never legacy analysis_jobs
    idem_headers = {**headers, "Idempotency-Key": "reanalyze-v2-key-1"}
    r1 = client.post(f"/api/v1/incidents/{inc_id}/analyses", json={"window_seconds": 120}, headers=idem_headers)
    assert r1.status_code == 202
    j1 = r1.json()
    assert j1["state"] == "QUEUED"
    assert j1["replayed"] is False
    assert db.analysis_jobs_inserts == 0
    assert len(db.durable_jobs) == 1
    stored_payload = db.durable_jobs[j1["job_id"]]["payload_json"]
    assert stored_payload["app_id"] == "order-processor"
    assert stored_payload["dependency_edges"] == [["order-processor", "order-postgres"]]
    assert stored_payload["refresh_live_telemetry"] is True

    # 3. Same Idempotency-Key replays cleanly; different body rejects with 409
    r2 = client.post(f"/api/v1/incidents/{inc_id}/analyses", json={"window_seconds": 120}, headers=idem_headers)
    assert r2.status_code == 202
    assert r2.json()["replayed"] is True
    assert r2.json()["job_id"] == j1["job_id"]

    r_conflict = client.post(f"/api/v1/incidents/{inc_id}/analyses", json={"window_seconds": 180}, headers=idem_headers)
    assert r_conflict.status_code == 409

    # 4. GET /api/v1/jobs/{job_id} resolves durable_jobs cleanly
    job_resp = client.get(f"/api/v1/jobs/{j1['job_id']}", headers=headers)
    assert job_resp.status_code == 200
    assert job_resp.json()["state"] == "QUEUED"
    assert job_resp.json()["incident_id"] == inc_id

    # 5. GET /api/v1/incidents returns single-query lateral enrichment + summary counts
    list_resp = client.get("/api/v1/incidents?limit=25", headers=headers)
    assert list_resp.status_code == 200
    list_body = list_resp.json()
    assert len(list_body["items"]) == 1
    assert list_body["items"][0]["failure_mechanism"] == "TRF-03"
    assert list_body["items"][0]["affected_service"] == "order-processor"
    assert list_body["items"][0]["latest_action_id"] == "A6-ACT-007"
    assert list_body["summary"]["total"] == 1
    assert list_body["summary"]["awaiting_action"] == 1

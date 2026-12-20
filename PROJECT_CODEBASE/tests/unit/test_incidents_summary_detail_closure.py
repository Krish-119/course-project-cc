"""Offline regression tests for incidents summary newly_detected, detail verification_in_progress, and BR-21 CLOSED receipt enforcement."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any
import uuid

from fastapi.testclient import TestClient
import pytest

from api.deps import get_db
from api.main import create_app
from shared.config import get_settings
from shared.security import create_access_token
from tests.conftest import assert_standard_error_envelope


class _StubTx:
    async def __aenter__(self) -> _StubTx:
        return self

    async def __aexit__(self, *args: Any) -> bool:
        return False


class _StubConn:
    def __init__(self, db: _StubIncidentsDB) -> None:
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
    def __init__(self, db: _StubIncidentsDB) -> None:
        self.db = db

    async def __aenter__(self) -> _StubConn:
        return _StubConn(self.db)

    async def __aexit__(self, *args: Any) -> bool:
        return False


class _StubIncidentsDB:
    def __init__(self, users: dict[str, dict[str, Any]]) -> None:
        self.users = users
        self.incidents: dict[str, dict[str, Any]] = {}
        self.durable_jobs: list[dict[str, Any]] = []
        self.recovery_attributions: list[dict[str, Any]] = []
        self.action_verifications: list[dict[str, Any]] = []
        self.timeline: list[dict[str, Any]] = []
        self.audit_events: list[dict[str, Any]] = []
        self.queries: list[str] = []

    def connection(self) -> _StubPoolCtx:
        return _StubPoolCtx(self)

    def _has_active_verification(self, inc_id: str) -> bool:
        cutoff = datetime.now(timezone.utc) + timedelta(seconds=15)
        return any(
            str(j["aggregate_id"]) == str(inc_id)
            and j["job_type"] == "VERIFY_RECOVERY_V2"
            and (
                j["state"] == "RUNNING"
                or (j["state"] in ("PENDING", "QUEUED") and j["scheduled_at_utc"] <= cutoff)
            )
            for j in self.durable_jobs
        )

    async def fetchval(self, query: str, *args: Any) -> Any:
        self.queries.append(query)
        if "FROM durable_jobs dj" in query and "VERIFY_RECOVERY_V2" in query:
            return self._has_active_verification(str(args[0]))
        if "SELECT MAX(occurred_at_utc)" in query and "FROM incident_timeline" in query:
            inc_id = str(args[0])
            if "SLI_BREACH" in query:
                allowed = ("SLI_BREACH", "REPEAT_BREACH", "OBSERVER_EVIDENCE_SHIFT_REANALYSIS")
            else:
                allowed = ("MANUAL_INTERVENTION", "OPERATOR_RESTORE", "NATIVE_K8S_SCALING", "FAULT_EXPIRED_CLEANUP")
            hits = [
                t["occurred_at_utc"]
                for t in self.timeline
                if str(t["incident_id"]) == inc_id and t["event_type"] in allowed
            ]
            return max(hits) if hits else None
        if "SELECT EXISTS(" in query and "FROM recovery_attributions" in query:
            inc_id, receipt_at = str(args[0]), args[1]
            for r in self.recovery_attributions:
                if str(r["incident_id"]) != inc_id or r["created_at_utc"] < receipt_at:
                    continue
                rec = r["supporting_records_json"]
                if isinstance(rec, str):
                    try:
                        rec = json.loads(rec)
                    except json.JSONDecodeError:
                        rec = {}
                if not isinstance(rec, dict) or rec.get("verdict") != "VERIFIED_RECOVERY" or rec.get("safe_to_close") is not True:
                    return True
            return False
        return None

    async def fetchrow(self, query: str, *args: Any) -> dict[str, Any] | None:
        self.queries.append(query)
        if "FROM users WHERE user_id" in query:
            return self.users.get(str(args[0]))
        if "FROM api_idempotency_keys" in query:
            return None
        if "AS total," in query and "FROM incidents i" in query:
            cutoff_15m = datetime.now(timezone.utc) - timedelta(minutes=15)
            rows = list(self.incidents.values())
            return {
                "total": len(rows),
                "active": sum(1 for i in rows if i["status"] not in ("RESOLVED_VERIFIED", "RESOLVED_MANUAL", "CLOSED")),
                "newly_detected": sum(1 for i in rows if i["created_at_utc"] >= cutoff_15m),
                "under_investigation": sum(1 for i in rows if i["status"] == "INVESTIGATING"),
                "awaiting_action": sum(1 for i in rows if i["status"] in ("ACTION_PENDING", "ESCALATED")),
                "verifying_recovery": sum(1 for i in rows if i["status"] == "VERIFYING"),
                "resolved": sum(1 for i in rows if i["status"] in ("RESOLVED_VERIFIED", "RESOLVED_MANUAL", "CLOSED")),
                "total_breaches": sum(int(i.get("breach_count", 1)) for i in rows),
            }
        if "FROM incidents WHERE incident_id = $1" in query:
            return self.incidents.get(str(args[0]))
        if "FROM recovery_attributions" in query and "WHERE incident_id = $1" in query:
            inc_id = str(args[0])
            hits = [r for r in self.recovery_attributions if str(r["incident_id"]) == inc_id]
            hits.sort(key=lambda r: r["created_at_utc"], reverse=True)
            return hits[0] if hits else None
        if "FROM action_verifications av" in query:
            inc_id = str(args[0])
            hits = [v for v in self.action_verifications if str(v["incident_id"]) == inc_id]
            hits.sort(key=lambda v: v["verified_at_utc"], reverse=True)
            return hits[0] if hits else None
        if "FROM incident_timeline" in query and "RECOVERY_VERIFIED_V2" in query:
            inc_id = str(args[0])
            hits = [
                t
                for t in self.timeline
                if str(t["incident_id"]) == inc_id and t["event_type"] == "RECOVERY_VERIFIED_V2"
            ]
            hits.sort(key=lambda t: t["occurred_at_utc"], reverse=True)
            return hits[0] if hits else None
        if "UPDATE incidents" in query and "WHERE incident_id = $3 AND state_version = $4" in query:
            new_status, set_resolved, inc_uuid, expected_ver = args
            inc = self.incidents.get(str(inc_uuid))
            if not inc or int(inc["state_version"]) != int(expected_ver):
                return None
            inc["status"] = new_status
            if set_resolved and inc.get("resolved_at_utc") is None:
                inc["resolved_at_utc"] = datetime.now(timezone.utc)
            inc["state_version"] = int(inc["state_version"]) + 1
            return dict(inc)
        return None

    async def fetch(self, query: str, *args: Any) -> list[dict[str, Any]]:
        self.queries.append(query)
        if "FROM incidents i" in query and "LEFT JOIN LATERAL" in query:
            rows = sorted(
                self.incidents.values(),
                key=lambda r: (r["created_at_utc"], str(r["incident_id"])),
                reverse=True,
            )
            return [
                {
                    **inc,
                    "latest_analysis_id": None,
                    "latest_decision": None,
                    "failure_mechanism": None,
                    "affected_service": None,
                    "originating_component": None,
                    "probable_cause": None,
                    "latest_analysis_at_utc": None,
                    "latest_action_id": None,
                    "latest_recommendation_status": None,
                    "latest_verification_verdict": None,
                    "latest_verification_attribution": None,
                    "latest_verification_safe_to_close": None,
                    "latest_verification_at_utc": None,
                    "verification_in_progress": self._has_active_verification(str(inc["incident_id"])),
                }
                for inc in rows
            ]
        return []

    async def execute(self, query: str, *args: Any) -> str:
        self.queries.append(query)
        if "INSERT INTO audit_events" in query:
            self.audit_events.append({"action": args[2], "target_id": args[4], "metadata_json": args[7]})
        return "OK"


def _make_client() -> tuple[TestClient, _StubIncidentsDB, dict[str, str], dict[str, str]]:
    get_settings.cache_clear()
    settings = get_settings()
    op_id = str(uuid.uuid4())
    vw_id = str(uuid.uuid4())
    db = _StubIncidentsDB(
        {
            op_id: {
                "user_id": op_id,
                "username": "operator-test",
                "role": "OPERATOR",
                "is_active": True,
                "tokens_valid_after_utc": None,
            },
            vw_id: {
                "user_id": vw_id,
                "username": "viewer-test",
                "role": "VIEWER",
                "is_active": True,
                "tokens_valid_after_utc": None,
            },
        }
    )
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db
    op_tok = create_access_token(user_id=op_id, username="operator-test", role="OPERATOR", secret=settings.jwt_secret)
    vw_tok = create_access_token(user_id=vw_id, username="viewer-test", role="VIEWER", secret=settings.jwt_secret)
    return (
        TestClient(app, raise_server_exceptions=False),
        db,
        {"Authorization": f"Bearer {op_tok}"},
        {"Authorization": f"Bearer {vw_tok}"},
    )


def _seed_incident(db: _StubIncidentsDB, *, status: str, created_at: datetime) -> str:
    inc_id = uuid.uuid4()
    db.incidents[str(inc_id)] = {
        "incident_id": inc_id,
        "app_id": "order-processor",
        "fingerprint": f"order-processor:continuous:{inc_id.hex[:12]}",
        "incident_type": "APPLICATION",
        "operation": "continuous-observer",
        "trigger_symptom": "Continuous SLI breach",
        "severity": "HIGH",
        "status": status,
        "v2_state": "CAUSE_PROBABLE",
        "breach_count": 2,
        "state_version": 1,
        "created_at_utc": created_at,
        "first_impact_utc": created_at,
        "last_impact_utc": created_at,
        "resolved_at_utc": None,
    }
    return str(inc_id)


@pytest.mark.req("BR-08, UI-01, docs/11")
def test_incidents_summary_newly_detected_uses_15m_created_at_all_statuses() -> None:
    incidents_src = (Path(__file__).resolve().parents[2] / "platform" / "api" / "routers" / "incidents.py").read_text(
        encoding="utf-8"
    )
    assert "COUNT(*) FILTER (WHERE created_at_utc >= NOW() - INTERVAL '15 minutes')::INT AS newly_detected" in incidents_src
    assert "WHERE status = 'OPEN')::INT AS newly_detected" not in incidents_src

    client, db, op_hdr, _ = _make_client()
    now = datetime.now(timezone.utc)
    _seed_incident(db, status="ACTION_PENDING", created_at=now - timedelta(minutes=4))
    _seed_incident(db, status="CLOSED", created_at=now - timedelta(minutes=10))
    _seed_incident(db, status="OPEN", created_at=now - timedelta(minutes=40))

    resp = client.get("/api/v1/incidents?limit=25", headers=op_hdr)
    assert resp.status_code == 200
    summary = resp.json()["summary"]
    assert summary["total"] == 3
    assert summary["newly_detected"] == 2
    assert any("created_at_utc >= NOW() - INTERVAL '15 minutes'" in q for q in db.queries)


@pytest.mark.req("BR-21, UI-02, docs/11")
def test_incident_detail_shows_actual_verification_in_progress() -> None:
    client, db, op_hdr, _ = _make_client()
    now = datetime.now(timezone.utc)
    inc_id = _seed_incident(db, status="ACTION_PENDING", created_at=now - timedelta(minutes=5))

    # No active job -> False
    r0 = client.get(f"/api/v1/incidents/{inc_id}", headers=op_hdr)
    assert r0.status_code == 200
    assert r0.json()["verification_in_progress"] is False

    # Future delayed relapse job (>15s away) -> False
    db.durable_jobs.append(
        {
            "job_id": uuid.uuid4(),
            "aggregate_id": inc_id,
            "job_type": "VERIFY_RECOVERY_V2",
            "state": "PENDING",
            "scheduled_at_utc": now + timedelta(seconds=180),
        }
    )
    r1 = client.get(f"/api/v1/incidents/{inc_id}", headers=op_hdr)
    assert r1.status_code == 200
    assert r1.json()["verification_in_progress"] is False

    # Active RUNNING verification job -> True
    db.durable_jobs.append(
        {
            "job_id": uuid.uuid4(),
            "aggregate_id": inc_id,
            "job_type": "VERIFY_RECOVERY_V2",
            "state": "RUNNING",
            "scheduled_at_utc": now,
        }
    )
    r2 = client.get(f"/api/v1/incidents/{inc_id}", headers=op_hdr)
    assert r2.status_code == 200
    assert r2.json()["verification_in_progress"] is True


@pytest.mark.req("BR-21, FR-14, FR-16, docs/11")
def test_review_closed_requires_fresh_verified_receipt_without_breaking_other_dispositions() -> None:
    client, db, op_hdr, vw_hdr = _make_client()
    now = datetime.now(timezone.utc)
    inc_id = _seed_incident(db, status="ACTION_PENDING", created_at=now - timedelta(minutes=10))

    # 0. VIEWER remains blocked 403
    r_vw = client.post(
        f"/api/v1/incidents/{inc_id}/review",
        headers=vw_hdr,
        json={"expected_state_version": 1, "disposition": "CLOSED", "notes": "viewer attempt"},
    )
    assert r_vw.status_code == 403
    assert_standard_error_envelope(r_vw.json())

    # 1. No verification receipt -> CLOSED rejected 409
    r_none = client.post(
        f"/api/v1/incidents/{inc_id}/review",
        headers=op_hdr,
        json={"expected_state_version": 1, "disposition": "CLOSED", "notes": "closing without receipt"},
    )
    assert r_none.status_code == 409
    assert r_none.json()["error"]["code"] == "VERIFIED_RECOVERY_REQUIRED"
    assert_standard_error_envelope(r_none.json())

    # 2. Older VERIFIED_RECOVERY superseded by newer INCONCLUSIVE receipt -> rejected 409
    db.recovery_attributions.append(
        {
            "incident_id": inc_id,
            "created_at_utc": now - timedelta(minutes=5),
            "supporting_records_json": json.dumps({"verdict": "VERIFIED_RECOVERY", "safe_to_close": True}),
        }
    )
    db.recovery_attributions.append(
        {
            "incident_id": inc_id,
            "created_at_utc": now - timedelta(minutes=3),
            "supporting_records_json": json.dumps({"verdict": "INCONCLUSIVE", "safe_to_close": False}),
        }
    )
    r_inc = client.post(
        f"/api/v1/incidents/{inc_id}/review",
        headers=op_hdr,
        json={"expected_state_version": 1, "disposition": "CLOSED", "notes": "older verified receipt"},
    )
    assert r_inc.status_code == 409
    assert r_inc.json()["error"]["code"] == "VERIFIED_RECOVERY_REQUIRED"

    # 3. Fresh VERIFIED_RECOVERY but safe_to_close=False -> rejected 409
    db.recovery_attributions.append(
        {
            "incident_id": inc_id,
            "created_at_utc": now - timedelta(minutes=2),
            "supporting_records_json": {"verdict": "VERIFIED_RECOVERY", "safe_to_close": False},
        }
    )
    r_unsafe = client.post(
        f"/api/v1/incidents/{inc_id}/review",
        headers=op_hdr,
        json={"expected_state_version": 1, "disposition": "CLOSED", "notes": "unsafe flag"},
    )
    assert r_unsafe.status_code == 409
    assert r_unsafe.json()["error"]["code"] == "VERIFIED_RECOVERY_REQUIRED"

    # 4. Valid VERIFIED_RECOVERY but newer MANUAL_INTERVENTION recorded after receipt -> rejected 409
    db.recovery_attributions.append(
        {
            "incident_id": inc_id,
            "created_at_utc": now - timedelta(seconds=90),
            "supporting_records_json": {"verdict": "VERIFIED_RECOVERY", "safe_to_close": True},
        }
    )
    db.timeline.append(
        {
            "incident_id": inc_id,
            "event_type": "MANUAL_INTERVENTION",
            "occurred_at_utc": now - timedelta(seconds=30),
        }
    )
    r_stale_receipt = client.post(
        f"/api/v1/incidents/{inc_id}/review",
        headers=op_hdr,
        json={"expected_state_version": 1, "disposition": "CLOSED", "notes": "receipt predates restore"},
    )
    assert r_stale_receipt.status_code == 409
    assert r_stale_receipt.json()["error"]["code"] == "VERIFIED_RECOVERY_REQUIRED"

    # 5. Fresh receipt after restoration, but verification currently running -> rejected 409 VERIFICATION_IN_PROGRESS
    db.recovery_attributions.append(
        {
            "incident_id": inc_id,
            "created_at_utc": now - timedelta(seconds=10),
            "supporting_records_json": {"verdict": "VERIFIED_RECOVERY", "safe_to_close": True},
        }
    )
    running_job = {
        "job_id": uuid.uuid4(),
        "aggregate_id": inc_id,
        "job_type": "VERIFY_RECOVERY_V2",
        "state": "RUNNING",
        "scheduled_at_utc": now,
    }
    db.durable_jobs.append(running_job)
    r_running = client.post(
        f"/api/v1/incidents/{inc_id}/review",
        headers=op_hdr,
        json={"expected_state_version": 1, "disposition": "CLOSED", "notes": "still verifying"},
    )
    assert r_running.status_code == 409
    assert r_running.json()["error"]["code"] == "VERIFICATION_IN_PROGRESS"

    # 6. Verification finished + stale expected_state_version -> 409 STALE_STATE_VERSION
    running_job["state"] = "SUCCEEDED"
    r_stale_ver = client.post(
        f"/api/v1/incidents/{inc_id}/review",
        headers=op_hdr,
        json={"expected_state_version": 99, "disposition": "CLOSED", "notes": "wrong version"},
    )
    assert r_stale_ver.status_code == 409
    assert r_stale_ver.json()["error"]["code"] == "STALE_STATE_VERSION"

    # 7. Valid latest VERIFIED_RECOVERY receipt -> CLOSED succeeds 200
    r_closed = client.post(
        f"/api/v1/incidents/{inc_id}/review",
        headers=op_hdr,
        json={"expected_state_version": 1, "disposition": "CLOSED", "notes": "Verified 3-window recovery"},
    )
    assert r_closed.status_code == 200
    assert r_closed.json()["status"] == "CLOSED"
    assert r_closed.json()["state_version"] == 2
    assert any(a["action"] == "INCIDENT_REVIEW" for a in db.audit_events)

    # 8. Authorized dispositions ESCALATED_REVIEWED and RESOLVED_MANUAL still work without a verified receipt
    inc_manual = _seed_incident(db, status="ESCALATED", created_at=now - timedelta(minutes=2))
    r_esc = client.post(
        f"/api/v1/incidents/{inc_manual}/review",
        headers=op_hdr,
        json={"expected_state_version": 1, "disposition": "ESCALATED_REVIEWED", "notes": "Reviewed escalation"},
    )
    assert r_esc.status_code == 200
    assert r_esc.json()["status"] == "ESCALATED"
    assert r_esc.json()["state_version"] == 2

    r_man = client.post(
        f"/api/v1/incidents/{inc_manual}/review",
        headers=op_hdr,
        json={"expected_state_version": 2, "disposition": "RESOLVED_MANUAL", "notes": "Manual resolution recorded"},
    )
    assert r_man.status_code == 200
    assert r_man.json()["status"] == "RESOLVED_MANUAL"
    assert r_man.json()["state_version"] == 3


@pytest.mark.req("BR-21, FR-14, FR-16, docs/11")
def test_review_closed_fails_closed_on_legacy_breach_and_later_conflicts() -> None:
    client, db, op_hdr, _ = _make_client()
    now = datetime.now(timezone.utc)
    inc_id = _seed_incident(db, status="ACTION_PENDING", created_at=now - timedelta(minutes=15))

    # 1. Unqualified legacy action_verifications receipt alone -> rejected 409
    db.action_verifications.append(
        {
            "incident_id": inc_id,
            "verdict": "VERIFIED_RECOVERY",
            "verified_at_utc": now - timedelta(minutes=8),
        }
    )
    r_legacy = client.post(
        f"/api/v1/incidents/{inc_id}/review",
        headers=op_hdr,
        json={"expected_state_version": 1, "disposition": "CLOSED", "notes": "legacy receipt only"},
    )
    assert r_legacy.status_code == 409
    assert r_legacy.json()["error"]["code"] == "VERIFIED_RECOVERY_REQUIRED"

    # 2. Non-boolean safe_to_close ("true" string) -> rejected 409
    db.recovery_attributions.append(
        {
            "incident_id": inc_id,
            "created_at_utc": now - timedelta(minutes=6),
            "supporting_records_json": {"verdict": "VERIFIED_RECOVERY", "safe_to_close": "true"},
        }
    )
    r_str_bool = client.post(
        f"/api/v1/incidents/{inc_id}/review",
        headers=op_hdr,
        json={"expected_state_version": 1, "disposition": "CLOSED", "notes": "string safe_to_close"},
    )
    assert r_str_bool.status_code == 409
    assert r_str_bool.json()["error"]["code"] == "VERIFIED_RECOVERY_REQUIRED"

    # 3. Valid VERIFIED_RECOVERY superseded by newer action_verifications receipt -> rejected 409
    db.recovery_attributions.append(
        {
            "incident_id": inc_id,
            "created_at_utc": now - timedelta(minutes=5),
            "supporting_records_json": {"verdict": "VERIFIED_RECOVERY", "safe_to_close": True},
        }
    )
    db.action_verifications.append(
        {
            "incident_id": inc_id,
            "verdict": "INCONCLUSIVE",
            "verified_at_utc": now - timedelta(minutes=4),
        }
    )
    r_newer_av = client.post(
        f"/api/v1/incidents/{inc_id}/review",
        headers=op_hdr,
        json={"expected_state_version": 1, "disposition": "CLOSED", "notes": "newer inconclusive action verif"},
    )
    assert r_newer_av.status_code == 409
    assert r_newer_av.json()["error"]["code"] == "VERIFIED_RECOVERY_REQUIRED"

    # 4. Newer valid attribution older than latest breach (last_impact_utc) -> rejected 409
    db.recovery_attributions.append(
        {
            "incident_id": inc_id,
            "created_at_utc": now - timedelta(minutes=3),
            "supporting_records_json": {"verdict": "VERIFIED_RECOVERY", "safe_to_close": True},
        }
    )
    db.incidents[inc_id]["last_impact_utc"] = now - timedelta(minutes=2)
    r_breach = client.post(
        f"/api/v1/incidents/{inc_id}/review",
        headers=op_hdr,
        json={"expected_state_version": 1, "disposition": "CLOSED", "notes": "older than latest breach"},
    )
    assert r_breach.status_code == 409
    assert r_breach.json()["error"]["code"] == "VERIFIED_RECOVERY_REQUIRED"

    # 5. Fresh valid attribution after breach, but conflicting later RECOVERY_VERIFIED_V2 timeline event -> rejected 409
    db.recovery_attributions.append(
        {
            "incident_id": inc_id,
            "created_at_utc": now - timedelta(seconds=60),
            "supporting_records_json": {"verdict": "VERIFIED_RECOVERY", "safe_to_close": True},
        }
    )
    db.timeline.append(
        {
            "incident_id": inc_id,
            "event_type": "RECOVERY_VERIFIED_V2",
            "occurred_at_utc": now - timedelta(seconds=30),
            "payload_json": {"verdict": "FAILED", "safe_to_close": False},
        }
    )
    r_tl_conflict = client.post(
        f"/api/v1/incidents/{inc_id}/review",
        headers=op_hdr,
        json={"expected_state_version": 1, "disposition": "CLOSED", "notes": "conflicting timeline verdict"},
    )
    assert r_tl_conflict.status_code == 409
    assert r_tl_conflict.json()["error"]["code"] == "VERIFIED_RECOVERY_REQUIRED"

    # 6. Fresh VERIFIED_RECOVERY receipt newer than breach, legacy verif, and timeline conflict -> succeeds 200
    db.recovery_attributions.append(
        {
            "incident_id": inc_id,
            "created_at_utc": now - timedelta(seconds=10),
            "supporting_records_json": {"verdict": "VERIFIED_RECOVERY", "safe_to_close": True},
        }
    )
    r_ok = client.post(
        f"/api/v1/incidents/{inc_id}/review",
        headers=op_hdr,
        json={"expected_state_version": 1, "disposition": "CLOSED", "notes": "Fresh verified recovery after breach"},
    )
    assert r_ok.status_code == 200
    assert r_ok.json()["status"] == "CLOSED"
    assert r_ok.json()["state_version"] == 2

"""Requirements-driven black-box tests for R4 Controlled Lab Repair, Approval Gates, Execution Separation, and Independent Verification.

Cites: R4, FR-11, FR-12, FR-13, FR-14, FR-15, FR-16, BR-13, BR-14, BR-15, BR-16, BR-17, BR-18, BR-19, BR-21, BR-22.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import inspect
import json
from typing import Any
import uuid

import asyncpg
from fastapi.testclient import TestClient
import pytest

from api.deps import approval_evidence_time, get_db
from api.main import create_app
from executor.adapters import LiveDeploymentState, PatchReceipt
from executor.repository import ClaimedAction, LiveDbWaits, LiveSafetyState
from executor.service import RecoveryExecutor
from policy.models import PoolClientBudget
from shared.config import get_settings
from shared.models import VerificationReceiptV1, sha256_hex
from shared.security import create_access_token, sign_hmac_sha256
from verifier.probes import (
    MechanismClearanceResult,
    ObservedAction,
    ProbeResult,
    SeatIntegrityResult,
)
from verifier.service import RecoveryVerifier, VerifierConfig


@pytest.mark.req("R4, FR-15, BR-16")
@pytest.mark.asyncio
async def test_r4_approval_evidence_time_supports_durable_jobs_when_job_id_is_null() -> None:
    """approval_evidence_time must LEFT JOIN durable_jobs so generalized worker analyses return a valid timestamp."""
    recorded: dict[str, Any] = {}
    expected_ts = datetime(2026, 12, 20, 5, 25, tzinfo=timezone.utc)

    class _FakeConn:
        async def fetchval(self, query: str, *args: Any) -> Any:
            recorded["query"] = query
            recorded["args"] = args
            return expected_ts

    inc_id = uuid.uuid4()
    ana_id = uuid.uuid4()
    ts = await approval_evidence_time(_FakeConn(), inc_id, ana_id)
    sql_norm = " ".join(recorded["query"].split()).lower()
    assert "left join durable_jobs" in sql_norm
    assert "left join analysis_jobs" in sql_norm
    assert ts == expected_ts


@pytest.mark.req("R4, FR-15, BR-13, BR-14, BR-15")
@pytest.mark.asyncio
async def test_r4_policy_hook_proposes_seat_lab_restore_and_keeps_order_processor_manual_only(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """seat-reservation DB-01 in isolated lab HUMAN_APPROVAL creates PROPOSED_AWAITING_APPROVAL; order-processor NET-03 is manual-only."""
    from worker import policy_hook

    assert hasattr(policy_hook, "maybe_plan_generalized_remediation")
    fn = policy_hook.maybe_plan_generalized_remediation
    sig = inspect.signature(fn)

    class _FakeHookConn:
        def __init__(self, app_id: str, policy_row: dict[str, Any] | None, service_row: dict[str, Any] | None) -> None:
            self.app_id = app_id
            self.policy_row = policy_row
            self.service_row = service_row
            self.actions_inserted: list[dict[str, Any]] = []
            self.recs_inserted: list[dict[str, Any]] = []

        async def fetchval(self, query: str, *args: Any) -> Any:
            q = " ".join(query.lower().split())
            if "from system_controls" in q:
                return False
            if "from policy_generations" in q:
                return 1
            if "select coalesce(max(version)" in q or "select generation" in q:
                return 1
            if "from pool_profiles" in q:
                return None
            return None

        async def fetchrow(self, query: str, *args: Any) -> dict[str, Any] | None:
            q = " ".join(query.lower().split())
            if "from remediation_policies" in q:
                return self.policy_row
            if "from services" in q:
                return self.service_row
            if "from pool_profiles" in q:
                return {
                    "profile_id": "reservation-pool-good-v1",
                    "configmap_name": "reservation-pool-good",
                    "pool_size": 10,
                    "max_overflow": 5,
                    "pool_timeout_s": 5.0,
                    "is_approved": True,
                }
            if "from policy_generations" in q:
                return {"generation": 1, "mode": "APPROVAL", "kill_switch": False}
            if "from remediation_actions" in q:
                return None
            return None

        async def fetch(self, query: str, *args: Any) -> list[dict[str, Any]]:
            return []

        async def execute(self, query: str, *args: Any) -> str:
            q = " ".join(query.lower().split())
            if "insert into remediation_actions" in q:
                self.actions_inserted.append({"query": query, "args": args})
            elif "insert into recommendations" in q:
                self.recs_inserted.append({"query": query, "args": args})
            return "OK"

    now = datetime(2026, 12, 20, 5, 30, tzinfo=timezone.utc)
    policy_id = uuid.uuid4()
    seat_conn = _FakeHookConn(
        "seat-reservation",
        policy_row={
            "policy_id": policy_id,
            "app_id": "seat-reservation",
            "version": 1,
            "mode": "HUMAN_APPROVAL",
            "allowed_targets": ["reservation-service"],
            "allowed_actions": ["RESTORE_POOL_PROFILE"],
            "cooldown_seconds": 60,
            "expires_at_utc": now + timedelta(hours=1),
            "is_active": True,
        },
        service_row={
            "service_id": uuid.uuid4(),
            "logical_name": "reservation-service",
            "namespace": "app-workload",
            "k8s_uid": "uid-res-01",
            "current_resource_version": "101",
            "hpa_max_replicas": 3,
            "max_surge": 1,
        },
    )

    monkeypatch.setenv("LAB_REPAIR_ENABLED", "true")
    monkeypatch.setenv("IS_ISOLATED_TEST_ENV", "true")

    seat_diag = {
        "decision": "DIAGNOSED",
        "failure_mechanism": "DB-01",
        "originating_component": "reservation-service",
        "affected_component": "reservation-service",
    }
    seat_kwargs: dict[str, Any] = {
        "conn": seat_conn,
        "incident_id": uuid.uuid4(),
        "analysis_id": uuid.uuid4(),
        "app_id": "seat-reservation",
        "diagnosis": seat_diag,
        "failure_mechanism": "DB-01",
        "originating_component": "reservation-service",
        "now_utc": now,
    }
    filtered_seat = {k: v for k, v in seat_kwargs.items() if k in sig.parameters}
    res_seat = await fn(**filtered_seat)
    assert seat_conn.actions_inserted, "Expected PROPOSED_AWAITING_APPROVAL remediation_actions row for seat-reservation DB-01"
    if isinstance(res_seat, dict):
        assert res_seat.get("state") in ("PROPOSED_AWAITING_APPROVAL", "PROPOSED", None) or res_seat.get("action_type") == "RESTORE_POOL_PROFILE"

    # order-processor NET-03 MUST NEVER create an executable Kubernetes mutation action
    order_conn = _FakeHookConn("order-processor", policy_row=None, service_row=None)
    order_diag = {
        "decision": "DIAGNOSED",
        "failure_mechanism": "NET-03",
        "originating_component": "order-processor",
        "affected_component": "order-processor",
    }
    order_kwargs: dict[str, Any] = {
        "conn": order_conn,
        "incident_id": uuid.uuid4(),
        "analysis_id": uuid.uuid4(),
        "app_id": "order-processor",
        "diagnosis": order_diag,
        "failure_mechanism": "NET-03",
        "originating_component": "order-processor",
        "now_utc": now,
    }
    filtered_order = {k: v for k, v in order_kwargs.items() if k in sig.parameters}
    await fn(**filtered_order)
    assert len(order_conn.actions_inserted) == 0, "order-processor NET-03 must stay manual-only (0 remediation_actions writes)"

    # Outside isolated lab / LAB_REPAIR_ENABLED=false -> no executable action proposed
    monkeypatch.setenv("LAB_REPAIR_ENABLED", "false")
    nonlab_conn = _FakeHookConn("seat-reservation", policy_row=seat_conn.policy_row, service_row=seat_conn.service_row)
    filtered_nonlab = {k: v for k, v in {**seat_kwargs, "conn": nonlab_conn}.items() if k in sig.parameters}
    await fn(**filtered_nonlab)
    assert len(nonlab_conn.actions_inserted) == 0, "Non-lab mode must not propose executable remediation_actions"


class _StubTx:
    def __init__(self, db: _StubApprovalAndVerifyDB) -> None:
        self.db = db

    async def __aenter__(self) -> _StubTx:
        return self

    async def __aexit__(self, *args: Any) -> bool:
        return False


class _StubConn:
    def __init__(self, db: _StubApprovalAndVerifyDB) -> None:
        self.db = db

    def transaction(self) -> _StubTx:
        return _StubTx(self.db)

    async def fetchrow(self, query: str, *args: Any) -> dict[str, Any] | None:
        return await self.db.fetchrow(query, *args)

    async def fetchval(self, query: str, *args: Any) -> Any:
        return await self.db.fetchval(query, *args)

    async def fetch(self, query: str, *args: Any) -> list[dict[str, Any]]:
        return await self.db.fetch(query, *args)

    async def execute(self, query: str, *args: Any) -> str:
        return await self.db.execute(query, *args)


class _StubPoolCtx:
    def __init__(self, db: _StubApprovalAndVerifyDB) -> None:
        self.db = db

    async def __aenter__(self) -> _StubConn:
        return _StubConn(self.db)

    async def __aexit__(self, *args: Any) -> bool:
        return False


class _StubApprovalAndVerifyDB:
    def __init__(self, users: dict[str, dict[str, Any]]) -> None:
        self.users = users
        self.inc_id = uuid.uuid4()
        self.ana_id = uuid.uuid4()
        self.pol_id = uuid.uuid4()
        self.act_id = uuid.uuid4()
        self.now = datetime.now(timezone.utc)
        self.digest = sha256_hex({"pool_profile_configmap": "reservation-pool-good", "pool_profile_id": "reservation-pool-good-v1"})
        self.action: dict[str, Any] = {
            "action_id": self.act_id,
            "incident_id": self.inc_id,
            "analysis_id": self.ana_id,
            "policy_id": self.pol_id,
            "action_type": "RESTORE_POOL_PROFILE",
            "target_namespace": "app-workload",
            "target_workload": "reservation-service",
            "expected_k8s_uid": "uid-res-0001",
            "expected_resource_version": "42",
            "action_digest": self.digest,
            "state": "PROPOSED_AWAITING_APPROVAL",
            "expires_at_utc": self.now + timedelta(minutes=15),
            "updated_at_utc": self.now - timedelta(minutes=1),
            "k8s_receipt_json": {"new_resource_version": "43"},
            "approved_by": None,
            "approved_at_utc": None,
        }
        self.evidence_age_s: float | None = 10.0
        self.automation_paused: bool = False
        self.policy_active: bool = True
        self.policy_expires_at: datetime = self.now + timedelta(minutes=30)
        self.raise_concurrent_lock: bool = False
        self.incident_status: str = "ACTION_PENDING"
        self.idempotency: dict[tuple[str, str], dict[str, Any]] = {}
        self.verifications: list[dict[str, Any]] = []

    def connection(self) -> _StubPoolCtx:
        return _StubPoolCtx(self)

    def transaction(self) -> _StubPoolCtx:
        return _StubPoolCtx(self)

    async def fetchval(self, query: str, *args: Any) -> Any:
        q = " ".join(query.lower().split())
        if "select least(ar.analysis_cutoff_utc" in q:
            if self.evidence_age_s is None:
                return None
            return datetime.now(timezone.utc) - timedelta(seconds=self.evidence_age_s)
        if "select automation_paused from system_controls" in q:
            return self.automation_paused
        if "select status from incidents" in q:
            return self.incident_status
        return None

    async def fetchrow(self, query: str, *args: Any) -> dict[str, Any] | None:
        q = " ".join(query.lower().split())
        if "from users where user_id" in q:
            return self.users.get(str(args[0]))
        if "auth_revoked_jwt" in q:
            return None
        if "from api_idempotency_keys" in q:
            return self.idempotency.get((str(args[0]), str(args[1])))
        if "from remediation_actions where action_id" in q:
            return self.action if str(args[0]) == str(self.act_id) else None
        if "from remediation_policies where policy_id" in q:
            return {"is_active": self.policy_active, "expires_at_utc": self.policy_expires_at}
        if "update remediation_actions set state = 'authorized'" in q:
            if self.raise_concurrent_lock:
                raise asyncpg.UniqueViolationError("duplicate key value violates unique constraint uq_active_action_per_target")
            self.action["state"] = "AUTHORIZED"
            self.action["approved_by"] = args[0]
            self.action["approved_at_utc"] = datetime.now(timezone.utc)
            return self.action
        if "update remediation_actions set state = 'rejected_by_policy'" in q:
            self.action["state"] = "REJECTED_BY_POLICY"
            self.action["approved_by"] = args[0]
            self.action["approved_at_utc"] = datetime.now(timezone.utc)
            return self.action
        if "from action_verifications" in q:
            rid = str(args[0])
            for v in self.verifications:
                if v["receipt_id"] == rid:
                    return v
            return None
        if "insert into action_verifications" in q:
            verif_row = {
                "verification_id": uuid.uuid4(),
                "action_id": args[0],
                "receipt_id": args[1],
                "verdict": args[2],
                "windows_passed": args[3],
                "probe_attempts": args[4],
                "probe_successes": args[5],
                "probe_p95_ms": args[6],
                "duplicate_seats": args[7],
                "mechanism_cleared": args[8],
                "hmac_signature": args[10],
            }
            self.verifications.append(verif_row)
            return verif_row
        return None

    async def fetch(self, query: str, *args: Any) -> list[dict[str, Any]]:
        return []

    async def execute(self, query: str, *args: Any) -> str:
        q = " ".join(query.lower().split())
        if "insert into api_idempotency_keys" in q:
            self.idempotency[(str(args[0]), str(args[1]))] = {
                "request_hash": args[2],
                "status_code": args[3],
                "response_json": args[4],
            }
        elif "update remediation_actions set state = $1" in q:
            self.action["state"] = args[0]
        elif "update incidents set status = 'resolved_verified'" in q:
            self.incident_status = "RESOLVED_VERIFIED"
        elif "update incidents set status = 'escalated'" in q:
            self.incident_status = "ESCALATED"
        return "OK"


def _make_api_client() -> tuple[TestClient, _StubApprovalAndVerifyDB, dict[str, dict[str, str]]]:
    get_settings.cache_clear()
    settings = get_settings()
    users: dict[str, dict[str, Any]] = {}
    headers: dict[str, dict[str, str]] = {}
    for role in ("VIEWER", "OPERATOR", "ADMIN"):
        uid = str(uuid.uuid4())
        users[uid] = {
            "user_id": uid,
            "username": f"{role.lower()}-r4",
            "role": role,
            "is_active": True,
            "tokens_valid_after_utc": None,
        }
        tok = create_access_token(user_id=uid, username=f"{role.lower()}-r4", role=role, secret=settings.jwt_secret)
        headers[role] = {"Authorization": f"Bearer {tok}"}
    db = _StubApprovalAndVerifyDB(users)
    app = create_app()
    app.dependency_overrides[get_db] = lambda: db
    return TestClient(app, raise_server_exceptions=False), db, headers


@pytest.mark.req("R4, FR-15, FR-16, BR-15, BR-16, BR-17, BR-18, BR-22")
def test_r4_action_approval_negative_guards_and_idempotency() -> None:
    """Enforce 403 non-admin, 409 stale evidence/RV/digest/kill-switch/expired policy/duplicate/lock, and 202 idempotent replay."""
    client, db, hdrs = _make_api_client()
    base_body = {
        "decision": "APPROVE",
        "action_digest": db.digest,
        "expected_resource_version": "42",
        "reason": "Verified pool exhaustion in isolated lab",
    }

    # 1. VIEWER / OPERATOR blocked with 403 on APPROVE
    assert (
        client.post(f"/api/v1/actions/{db.act_id}/approval", headers={**hdrs["VIEWER"], "Idempotency-Key": "k-v"}, json=base_body).status_code
        == 403
    )
    r_op = client.post(
        f"/api/v1/actions/{db.act_id}/approval",
        headers={**hdrs["OPERATOR"], "Idempotency-Key": "k-o"},
        json=base_body,
    )
    assert r_op.status_code == 403
    assert r_op.json()["error"]["code"] == "ADMIN_REQUIRED"

    # 2. Stale evidence (>120s or missing) -> 409 STALE_EVIDENCE
    db.evidence_age_s = 180.0
    r_stale_ev = client.post(
        f"/api/v1/actions/{db.act_id}/approval",
        headers={**hdrs["ADMIN"], "Idempotency-Key": "k-stale-ev"},
        json=base_body,
    )
    assert r_stale_ev.status_code == 409
    assert r_stale_ev.json()["error"]["code"] == "STALE_EVIDENCE"
    db.evidence_age_s = 10.0

    # 3. Stale resourceVersion -> 409 STALE_RESOURCE_VERSION
    r_rv = client.post(
        f"/api/v1/actions/{db.act_id}/approval",
        headers={**hdrs["ADMIN"], "Idempotency-Key": "k-rv"},
        json={**base_body, "expected_resource_version": "41"},
    )
    assert r_rv.status_code == 409
    assert r_rv.json()["error"]["code"] == "STALE_RESOURCE_VERSION"

    # 4. Digest mismatch -> 409 ACTION_DIGEST_MISMATCH
    r_dig = client.post(
        f"/api/v1/actions/{db.act_id}/approval",
        headers={**hdrs["ADMIN"], "Idempotency-Key": "k-dig"},
        json={**base_body, "action_digest": "0" * 64},
    )
    assert r_dig.status_code == 409
    assert r_dig.json()["error"]["code"] == "ACTION_DIGEST_MISMATCH"

    # 5. Global kill switch active -> 409 AUTOMATION_PAUSED
    db.automation_paused = True
    r_ks = client.post(
        f"/api/v1/actions/{db.act_id}/approval",
        headers={**hdrs["ADMIN"], "Idempotency-Key": "k-ks"},
        json=base_body,
    )
    assert r_ks.status_code == 409
    assert r_ks.json()["error"]["code"] == "AUTOMATION_PAUSED"
    db.automation_paused = False

    # 6. Expired policy -> 409 POLICY_EXPIRED
    db.policy_expires_at = datetime.now(timezone.utc) - timedelta(seconds=5)
    r_pol = client.post(
        f"/api/v1/actions/{db.act_id}/approval",
        headers={**hdrs["ADMIN"], "Idempotency-Key": "k-pol"},
        json=base_body,
    )
    assert r_pol.status_code == 409
    assert r_pol.json()["error"]["code"] == "POLICY_EXPIRED"
    db.policy_expires_at = datetime.now(timezone.utc) + timedelta(minutes=30)

    # 7. Concurrent active target lock -> 409 ACTIVE_TARGET_LOCK
    db.raise_concurrent_lock = True
    r_lock = client.post(
        f"/api/v1/actions/{db.act_id}/approval",
        headers={**hdrs["ADMIN"], "Idempotency-Key": "k-lock"},
        json=base_body,
    )
    assert r_lock.status_code == 409
    assert r_lock.json()["error"]["code"] == "ACTIVE_TARGET_LOCK"
    db.raise_concurrent_lock = False

    # 8. Valid ADMIN approval -> 202 AUTHORIZED + idempotent replay + conflict on mutated body
    r_ok = client.post(
        f"/api/v1/actions/{db.act_id}/approval",
        headers={**hdrs["ADMIN"], "Idempotency-Key": "k-approve-1"},
        json=base_body,
    )
    assert r_ok.status_code == 202
    assert r_ok.json()["state"] == "AUTHORIZED"

    r_replay = client.post(
        f"/api/v1/actions/{db.act_id}/approval",
        headers={**hdrs["ADMIN"], "Idempotency-Key": "k-approve-1"},
        json=base_body,
    )
    assert r_replay.status_code == 202
    assert r_replay.json()["state"] == "AUTHORIZED"

    r_conflict = client.post(
        f"/api/v1/actions/{db.act_id}/approval",
        headers={**hdrs["ADMIN"], "Idempotency-Key": "k-approve-1"},
        json={**base_body, "reason": "Different payload"},
    )
    assert r_conflict.status_code == 409
    assert r_conflict.json()["error"]["code"] == "IDEMPOTENCY_KEY_CONFLICT"

    # 9. Duplicate approval with a new Idempotency-Key -> 409 INVALID_ACTION_STATE
    r_dup = client.post(
        f"/api/v1/actions/{db.act_id}/approval",
        headers={**hdrs["ADMIN"], "Idempotency-Key": "k-approve-2"},
        json=base_body,
    )
    assert r_dup.status_code == 409
    assert r_dup.json()["error"]["code"] == "INVALID_ACTION_STATE"


@pytest.mark.req("R4, FR-13, FR-14, BR-19, BR-21")
@pytest.mark.asyncio
async def test_r4_separated_execution_reconciliation_and_independent_verification() -> None:
    """Executor marks OBSERVED (never RESOLVED_VERIFIED), reconciles before repatch, and verifier enforces 3 windows + vw_seat_integrity."""
    now = datetime.now(timezone.utc)

    class _FakeExecutorStore:
        def __init__(self) -> None:
            self.observed: list[dict[str, Any]] = []
            self.terminal: list[tuple[str, str]] = []
            self.journaled: list[dict[str, Any]] = []

        async def claim_next_authorized_action(self, lease_owner: str, lease_seconds: int = 120) -> ClaimedAction | None:
            return None

        async def claim_submitted_for_reconciliation(self, lease_owner: str, lease_seconds: int = 120) -> ClaimedAction | None:
            return None

        async def get_live_safety_state(self, policy_id: str) -> LiveSafetyState:
            return LiveSafetyState(
                automation_paused=False,
                policy_mode="HUMAN_APPROVAL",
                policy_is_active=True,
                policy_expires_at_utc=now + timedelta(minutes=30),
                allowed_targets=["reservation-service"],
                allowed_actions=["RESTORE_POOL_PROFILE"],
            )

        async def get_live_db_waits(self) -> LiveDbWaits:
            return LiveDbWaits(available=True, max_connections=100, active_connections=10, busy_connections=12, blocked_sessions=0)

        async def get_live_pool_budget_inputs(self, action: ClaimedAction) -> tuple[list[PoolClientBudget], bool]:
            return (
                [
                    PoolClientBudget(service_name="reservation-service", max_replicas=1, max_surge=1, pool_size=10, max_overflow=5),
                    PoolClientBudget(service_name="availability-service", max_replicas=1, max_surge=1, pool_size=5, max_overflow=2),
                ],
                False,
            )

        async def journal_submitted(self, action_id: str, pre_image_json: dict[str, Any], receipt_meta: dict[str, Any] | None = None) -> None:
            self.journaled.append(pre_image_json)

        async def mark_observed(self, action_id: str, incident_id: str, k8s_receipt_json: dict[str, Any]) -> None:
            self.observed.append(k8s_receipt_json)

        async def mark_terminal(self, action_id: str, incident_id: str, state: str, reason: str, k8s_receipt_json: dict[str, Any] | None = None, escalate_incident: bool = True) -> None:
            self.terminal.append((state, reason))

        async def create_compensating_revert(self, parent_action: ClaimedAction, live_k8s_uid: str, live_resource_version: str, reason: str) -> str | None:
            return None

    class _FakeAdapter:
        def __init__(self, current_cm: str = "reservation-pool-fault") -> None:
            self.current_cm = current_cm
            self.patch_calls = 0

        async def get_deployment(self, namespace: str, name: str) -> LiveDeploymentState:
            return LiveDeploymentState(
                namespace=namespace,
                name=name,
                uid="uid-res-0001",
                resource_version="42",
                generation=2,
                observed_generation=2,
                desired_replicas=1,
                ready_replicas=1,
                container_name="reservation-service",
                image="aiops/reservation-service:course-46abd06f0934b1ac",
                pool_profile_configmap=self.current_cm,
                pool_profile_id="prof-fault-1-0",
            )

        async def patch_deployment(self, namespace: str, name: str, expected_resource_version: str, patch_body: dict[str, Any]) -> PatchReceipt:
            self.patch_calls += 1
            self.current_cm = "reservation-pool-good"
            return PatchReceipt(
                namespace=namespace,
                name=name,
                uid="uid-res-0001",
                previous_resource_version=expected_resource_version,
                new_resource_version="43",
                generation=2,
                patched_fields=patch_body,
                applied_at_utc=now,
                adapter_mode="kubernetes",
            )

    action = ClaimedAction(
        action_id=str(uuid.uuid4()),
        incident_id=str(uuid.uuid4()),
        analysis_id=str(uuid.uuid4()),
        policy_id=str(uuid.uuid4()),
        idempotency_key="idem-r4-1",
        action_type="RESTORE_POOL_PROFILE",
        target_namespace="app-workload",
        target_workload="reservation-service",
        expected_k8s_uid="uid-res-0001",
        expected_resource_version="42",
        proposed_change_json={"pool_profile_configmap": "reservation-pool-good", "pool_profile_id": "reservation-pool-good-v1"},
        action_digest="a" * 64,
        state="CLAIMED",
        expires_at_utc=now + timedelta(minutes=10),
    )

    store = _FakeExecutorStore()
    adapter = _FakeAdapter()
    executor = RecoveryExecutor(store=store, adapter=adapter, rollout_poll_interval_seconds=0.01)
    outcome = await executor.execute_claimed_action(action, now_utc=now)
    assert outcome.final_state == "OBSERVED"
    assert adapter.patch_calls == 1
    assert len(store.observed) == 1

    # Reconciliation reads live K8s FIRST; if mutation already landed, it advances to OBSERVED without re-patching
    adapter_already = _FakeAdapter(current_cm="reservation-pool-good")
    store_rec = _FakeExecutorStore()
    exec_rec = RecoveryExecutor(store=store_rec, adapter=adapter_already, rollout_poll_interval_seconds=0.01)
    rec_outcome = await exec_rec.reconcile_submitted_action(action, now_utc=now)
    assert rec_outcome.final_state == "OBSERVED"
    assert rec_outcome.reconciled_without_repatch is True
    assert adapter_already.patch_calls == 0

    # Independent Verifier: 3 windows + vw_seat_integrity == 0 + mechanism cleared -> VERIFIED_RECOVERY
    class _OkProbes:
        async def run_probe(self, action_id: str, probe_index: int) -> ProbeResult:
            return ProbeResult(success=True, latency_ms=42.0, status_code=201, readback_ok=True)

    class _SeatIntegrity:
        def __init__(self, dupes: int = 0, orphans: int = 0) -> None:
            self.dupes = dupes
            self.orphans = orphans

        async def check_seat_integrity(self) -> SeatIntegrityResult:
            return SeatIntegrityResult(
                available=True,
                total_reservations=50,
                unique_seats_reserved=50,
                duplicate_seat_count=self.dupes,
                orphan_reserved_seats=self.orphans,
            )

    class _Clearance:
        async def check_clearance(self, action_type: str, target_workload: str) -> MechanismClearanceResult:
            return MechanismClearanceResult(available=True, cleared=True, guard_metrics={"pool_p95_ms": 12.0})

    class _Submitter:
        async def submit_receipt(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any], str]:
            return 201, {"verdict": payload["verdict"]}, ""

    obs_act = ObservedAction(
        action_id=action.action_id,
        incident_id=action.incident_id,
        action_type="RESTORE_POOL_PROFILE",
        target_namespace="app-workload",
        target_workload="reservation-service",
        expected_k8s_uid="uid-res-0001",
        expected_resource_version="42",
        action_digest="a" * 64,
    )
    cfg = VerifierConfig(
        stabilization_seconds=0.0,
        window_count=3,
        window_seconds=0.0,
        min_probes_per_window=10,
        allow_short_window_for_testing=True,
    )
    verifier_ok = RecoveryVerifier(
        probe_runner=_OkProbes(),
        seat_integrity_reader=_SeatIntegrity(dupes=0, orphans=0),
        clearance_reader=_Clearance(),
        receipt_submitter=_Submitter(),
        config=cfg,
    )
    rcpt_ok, _, _ = await verifier_ok.verify_action(obs_act)
    assert rcpt_ok.verdict == "VERIFIED_RECOVERY"
    assert rcpt_ok.windows_passed == 3
    assert rcpt_ok.duplicate_seats == 0

    verifier_dupe = RecoveryVerifier(
        probe_runner=_OkProbes(),
        seat_integrity_reader=_SeatIntegrity(dupes=1, orphans=0),
        clearance_reader=_Clearance(),
        receipt_submitter=_Submitter(),
        config=cfg,
    )
    rcpt_bad, _, _ = await verifier_dupe.verify_action(obs_act)
    assert rcpt_bad.verdict == "FAILED"


@pytest.mark.req("R4, FR-14, BR-19, BR-21")
def test_r4_internal_verifications_requires_observed_and_strict_criteria_for_resolved_verified() -> None:
    """POST /api/v1/internal/verifications enforces OBSERVED state + 3-window criteria before RESOLVED_VERIFIED."""
    client, db, _ = _make_api_client()
    settings = get_settings()

    receipt_bad = VerificationReceiptV1(
        receipt_id="rcpt-bad-1",
        action_id=str(db.act_id),
        verdict="VERIFIED_RECOVERY",
        windows_passed=2,
        probe_attempts=20,
        probe_successes=20,
        probe_p95_ms=50.0,
        duplicate_seats=0,
        mechanism_cleared=True,
        guard_metrics_json={"windows": [{"attempts": 10, "successes": 10, "passed": True}] * 2},
        verified_at_utc=datetime.now(timezone.utc),
    )
    raw_bad = receipt_bad.model_dump_json().encode("utf-8")
    sig_bad = sign_hmac_sha256(raw_bad, settings.verifier_hmac_secret)
    r_unmet = client.post(
        "/api/v1/internal/verifications",
        content=raw_bad,
        headers={
            "Authorization": f"Bearer {settings.verifier_service_token}",
            "X-AIOps-Signature": sig_bad,
            "Content-Type": "application/json",
        },
    )
    assert r_unmet.status_code == 422
    assert r_unmet.json()["error"]["code"] == "VERIFICATION_CRITERIA_UNMET"

    # Cannot verify before action is OBSERVED
    receipt_ok = VerificationReceiptV1(
        receipt_id="rcpt-ok-1",
        action_id=str(db.act_id),
        expected_resource_version="43",
        expected_k8s_uid="uid-res-0001",
        action_digest=db.digest,
        verdict="VERIFIED_RECOVERY",
        windows_passed=3,
        probe_attempts=30,
        probe_successes=30,
        probe_p95_ms=45.0,
        duplicate_seats=0,
        mechanism_cleared=True,
        guard_metrics_json={"windows": [{"attempts": 10, "successes": 10, "passed": True}] * 3},
        verified_at_utc=datetime.now(timezone.utc),
    )
    raw_ok = receipt_ok.model_dump_json().encode("utf-8")
    sig_ok = sign_hmac_sha256(raw_ok, settings.verifier_hmac_secret)
    r_pre_obs = client.post(
        "/api/v1/internal/verifications",
        content=raw_ok,
        headers={
            "Authorization": f"Bearer {settings.verifier_service_token}",
            "X-AIOps-Signature": sig_ok,
            "Content-Type": "application/json",
        },
    )
    assert r_pre_obs.status_code == 409
    assert r_pre_obs.json()["error"]["code"] == "STALE_OR_INVALID_ACTION_STATE"

    # Once OBSERVED, signed 3-window receipt transitions action -> VERIFIED_RECOVERY & incident -> RESOLVED_VERIFIED
    db.action["state"] = "OBSERVED"
    r_verified = client.post(
        "/api/v1/internal/verifications",
        content=raw_ok,
        headers={
            "Authorization": f"Bearer {settings.verifier_service_token}",
            "X-AIOps-Signature": sig_ok,
            "Content-Type": "application/json",
        },
    )
    assert r_verified.status_code == 201
    assert r_verified.json()["action_state"] == "VERIFIED_RECOVERY"
    assert r_verified.json()["incident_status"] == "RESOLVED_VERIFIED"


class _InMemoryLabDB:
    """In-memory relational stub modeling the ops_db tables for Gate B permit-chain qualification."""

    def __init__(self, now: datetime) -> None:
        self.now = now
        self.cluster_id = "cls-local-01"
        self.app_id = "seat-reservation"
        self.service_id = uuid.uuid4()
        self.avail_service_id = uuid.uuid4()
        self.policy_id = uuid.uuid4()
        self.inc_id = uuid.uuid4()
        self.ana_id = uuid.uuid4()
        self.rec_id = uuid.uuid4()
        self.k8s_uid = "uid-res-0001"
        self.rv = "42"
        self.automation_paused = False
        self.global_gen = 1
        self.app_gen = 1
        self.incident_status = "OPEN"

        self.entity_versions: list[dict[str, Any]] = [
            {
                "kubernetes_uid": self.k8s_uid,
                "cluster_id": self.cluster_id,
                "resource_version": self.rv,
                "redacted_spec_json": {
                    "apiVersion": "apps/v1",
                    "kind": "Deployment",
                    "metadata": {"name": "reservation-service", "namespace": "app-workload", "uid": self.k8s_uid},
                    "spec": {
                        "replicas": 1,
                        "template": {
                            "spec": {
                                "serviceAccountName": "default",
                                "securityContext": {"runAsNonRoot": True, "runAsUser": 10001},
                                "containers": [
                                    {
                                        "name": "reservation-service",
                                        "image": "aiops/reservation-service:course-46abd06f0934b1ac",
                                        "securityContext": {"allowPrivilegeEscalation": False},
                                        "env": [
                                            {"name": "POOL_PROFILE_CONFIGMAP", "value": "reservation-pool-config"},
                                            {"name": "POOL_PROFILE_ID", "value": "prof-default-15-5"},
                                            {"name": "DB_POOL_SIZE", "value": "15"},
                                            {"name": "DB_MAX_OVERFLOW", "value": "5"},
                                            {"name": "DB_POOL_TIMEOUT_S", "value": "2.0"},
                                        ],
                                    }
                                ],
                            }
                        },
                    },
                },
            }
        ]
        self.services: list[dict[str, Any]] = [
            {
                "service_id": self.service_id,
                "app_id": self.app_id,
                "logical_name": "reservation-service",
                "namespace": "app-workload",
                "component_type": "service",
                "k8s_uid": self.k8s_uid,
                "current_resource_version": self.rv,
                "current_pool_profile": "prof-default-15-5",
                "replicas_desired": 1,
                "hpa_max_replicas": 1,
                "max_surge": 1,
                "uses_app_db": True,
            },
            {
                "service_id": self.avail_service_id,
                "app_id": self.app_id,
                "logical_name": "availability-service",
                "namespace": "app-workload",
                "component_type": "service",
                "k8s_uid": "uid-avail-0001",
                "current_resource_version": "10",
                "current_pool_profile": "avail-default-v1",
                "replicas_desired": 1,
                "hpa_max_replicas": 1,
                "max_surge": 1,
                "uses_app_db": True,
            },
        ]
        self.pool_profiles: list[dict[str, Any]] = [
            {
                "profile_id": "reservation-pool-good-v1",
                "service_id": self.service_id,
                "configmap_name": "reservation-pool-good",
                "pool_size": 10,
                "max_overflow": 5,
                "pool_timeout_s": 5.0,
                "is_approved": True,
            },
            {
                "profile_id": "avail-default-v1",
                "service_id": self.avail_service_id,
                "configmap_name": "avail-pool-config",
                "pool_size": 5,
                "max_overflow": 2,
                "pool_timeout_s": 2.0,
                "is_approved": True,
            },
        ]
        self.policy = {
            "policy_id": self.policy_id,
            "app_id": self.app_id,
            "version": 1,
            "mode": "HUMAN_APPROVAL",
            "allowed_targets": ["reservation-service"],
            "allowed_actions": ["RESTORE_POOL_PROFILE"],
            "max_actions_per_incident": 1,
            "cooldown_seconds": 60,
            "expires_at_utc": now + timedelta(hours=1),
            "is_active": True,
        }
        self.actions: list[dict[str, Any]] = []
        self.approvals: list[dict[str, Any]] = []
        self.permits: list[dict[str, Any]] = []
        self.target_locks: list[dict[str, Any]] = []
        self.dispatch_attempts: list[dict[str, Any]] = []
        self.receipts: list[dict[str, Any]] = []
        self.audit_events: list[dict[str, Any]] = []
        self.attributions: list[dict[str, Any]] = []
        self.timeline: list[dict[str, Any]] = []
        self.outbox_events: list[dict[str, Any]] = []
        self.verifications: list[dict[str, Any]] = []

    def transaction(self) -> _StubTx:
        return _StubTx(self)  # type: ignore[arg-type]

    def acquire(self) -> _StubPoolCtx:
        return _StubPoolCtx(self)  # type: ignore[arg-type]

    async def fetchval(self, query: str, *args: Any) -> Any:
        q = " ".join(query.lower().split())
        if "to_regclass" in q:
            return "ok"
        if "select automation_paused from system_controls" in q:
            return self.automation_paused
        if "exists(select 1 from system_controls" in q or "exists(select 1 from policy_generations" in q:
            return self.automation_paused
        if "select generation from policy_generations" in q:
            return self.app_gen if "application" in q else self.global_gen
        if "select app_id from remediation_policies" in q:
            return self.app_id
        if "insert into target_locks" in q:
            cluster_id, uid, act_id, exp = args
            for lk in self.target_locks:
                if lk["cluster_id"] == cluster_id and lk["target_uid"] == uid and lk["released_at_utc"] is None:
                    return None
            lid = uuid.uuid4()
            self.target_locks.append(
                {
                    "lock_id": lid,
                    "cluster_id": cluster_id,
                    "target_uid": uid,
                    "action_attempt_id": str(act_id),
                    "held_for_reconciliation": False,
                    "expires_at_utc": exp,
                    "released_at_utc": None,
                }
            )
            return lid
        if "insert into remediation_actions" in q:
            # COMPENSATING_REVERT insert
            inc_id, ana_id, pol_id, ikey, t_ns, t_wl, uid, rv, pre_j, prop_j, dig, exp = args
            for a in self.actions:
                if a["idempotency_key"] == ikey:
                    return None
            aid = uuid.uuid4()
            self.actions.append(
                {
                    "action_id": aid,
                    "incident_id": uuid.UUID(str(inc_id)),
                    "analysis_id": uuid.UUID(str(ana_id)),
                    "policy_id": uuid.UUID(str(pol_id)),
                    "idempotency_key": ikey,
                    "action_type": "COMPENSATING_REVERT",
                    "target_namespace": t_ns,
                    "target_workload": t_wl,
                    "expected_k8s_uid": uid,
                    "expected_resource_version": rv,
                    "pre_image_json": json.loads(pre_j),
                    "proposed_change_json": json.loads(prop_j),
                    "pool_budget_json": None,
                    "action_digest": dig,
                    "state": "AUTHORIZED",
                    "expires_at_utc": exp,
                    "k8s_receipt_json": None,
                    "updated_at_utc": self.now,
                }
            )
            return aid
        if "select action_id from remediation_actions" in q and "compensating_revert" in q:
            inc_id = str(args[0])
            for a in self.actions:
                if str(a["incident_id"]) == inc_id and a["action_type"] == "COMPENSATING_REVERT":
                    return a["action_id"]
            return None
        if "select exists( select 1 from recovery_attributions" in q:
            inc_id, rid = str(args[0]), str(args[1])
            return any(
                str(x["incident_id"]) == inc_id and x["supporting_records_json"].get("receipt_id") == rid
                for x in self.attributions
            )
        if "select exists( select 1 from approval_bindings" in q:
            inc_id = str(args[0])
            return any(str(b["incident_id"]) == inc_id and b["status"] in ("REVOKED", "REJECTED") for b in self.approvals)
        if "select proposed_change_json from remediation_actions" in q:
            aid = str(args[0])
            for a in self.actions:
                if str(a["action_id"]) == aid:
                    return a["proposed_change_json"]
            return None
        return None

    async def fetchrow(self, query: str, *args: Any) -> dict[str, Any] | None:
        q = " ".join(query.lower().split())
        if "from remediation_policies" in q:
            return self.policy
        if "from remediation_actions" in q and "state in ('authorized'" in q:
            inc_id = str(args[0])
            for a in self.actions:
                if str(a["incident_id"]) == inc_id and a["state"] in (
                    "PROPOSED_AWAITING_APPROVAL",
                    "AUTHORIZED",
                    "CLAIMED",
                    "SUBMITTED",
                    "OBSERVED",
                    "VERIFIED_RECOVERY",
                ):
                    return a
            return None
        if "from remediation_actions" in q and "where state = 'authorized'" in q:
            for a in self.actions:
                if a["state"] == "AUTHORIZED" and a["action_type"] in ("RESTORE_POOL_PROFILE", "COMPENSATING_REVERT"):
                    return a
            return None
        if "from remediation_actions" in q and "where action_id = $1::uuid" in q:
            aid = str(args[0])
            return next((a for a in self.actions if str(a["action_id"]) == aid), None)
        if "from services" in q and "where app_id = $1 and logical_name = $2" in q:
            return next((s for s in self.services if s["app_id"] == args[0] and s["logical_name"] == args[1]), None)
        if "from services" in q and "where namespace = $1 and logical_name = $2" in q:
            return next((s for s in self.services if s["namespace"] == args[0] and s["logical_name"] == args[1]), None)
        if "from pool_profiles" in q:
            sid = args[0]
            return next((p for p in self.pool_profiles if p["service_id"] == sid and p["is_approved"]), None)
        if "entity_versions" in q and "entities" in q:
            uid = str(args[0])
            matches = [ev for ev in self.entity_versions if ev["kubernetes_uid"] == uid]
            if not matches:
                return None
            if len(args) > 1:
                rv = str(args[1])
                exact = [ev for ev in matches if ev["resource_version"] == rv]
                if exact:
                    return exact[-1]
            return matches[-1]
        if "from approval_bindings" in q:
            inc_id, eff_now, uid, wl = str(args[0]), args[1], str(args[2]), str(args[3])
            for b in reversed(self.approvals):
                if (
                    str(b["incident_id"]) == inc_id
                    and b["status"] == "APPROVED"
                    and b["expires_at_utc"] > eff_now
                    and b["target_uid"] in (uid, wl)
                ):
                    return b
            return None
        if "from authorization_reservations az" in q and "az.state = 'authorized_for_dispatch'" in q:
            for p in self.permits:
                if p["state"] == "AUTHORIZED_FOR_DISPATCH":
                    act = next((a for a in self.actions if str(a["action_id"]) == str(p["action_attempt_id"])), None)
                    return {
                        **p,
                        "action_type": act["action_type"] if act else "RESTORE_POOL_PROFILE",
                        "ra_ns": act["target_namespace"] if act else "app-workload",
                        "ra_workload": act["target_workload"] if act else "reservation-service",
                        "proposed_change_json": act["proposed_change_json"] if act else {},
                        "app_id": self.app_id,
                    }
            return None
        if "from authorization_reservations" in q and "where permit_id = $1::uuid" in q:
            pid = str(args[0])
            return next((p for p in self.permits if str(p["permit_id"]) == pid), None)
        if "update remediation_actions set state = 'observed'" in q:
            aid, rcpt_j = str(args[0]), json.loads(args[1])
            for a in self.actions:
                if str(a["action_id"]) == aid:
                    a["state"] = "OBSERVED"
                    a["k8s_receipt_json"] = rcpt_j
                    return {"incident_id": a["incident_id"]}
            return None
        if "update remediation_actions set state = 'failed'" in q:
            aid, rcpt_j = str(args[0]), json.loads(args[1])
            for a in self.actions:
                if str(a["action_id"]) == aid:
                    a["state"] = "FAILED"
                    a["k8s_receipt_json"] = rcpt_j
                    return {"incident_id": a["incident_id"]}
            return None
        if "update remediation_actions set state = $2" in q:
            aid, st, rcpt_j = str(args[0]), str(args[1]), json.loads(args[2])
            for a in self.actions:
                if str(a["action_id"]) == aid and a["state"] in ("AUTHORIZED", "CLAIMED", "SUBMITTED"):
                    a["state"] = st
                    a["k8s_receipt_json"] = rcpt_j
                    return {"incident_id": a["incident_id"]}
            return None
        if "from action_receipts ar" in q and "az.action_attempt_id = $1::uuid" in q:
            aid, inc_id = str(args[0]), str(args[1])
            for rc in reversed(self.receipts):
                if rc["phase"] != "READBACK":
                    continue
                p = next((pm for pm in self.permits if str(pm["permit_id"]) == str(rc["permit_id"])), None)
                if not p or str(p["action_attempt_id"]) != aid:
                    continue
                ab = next((b for b in self.approvals if str(b["approval_id"]) == str(p.get("approval_id"))), None)
                if ab and str(ab["incident_id"]) == inc_id and ab["action_id"] == p["action_id"]:
                    return {"receipt_id": rc["receipt_id"], "phase": rc["phase"]}
            return None
        if "from incidents" in q:
            return {"app_id": self.app_id, "state_version": 1, "status": self.incident_status}
        if "from remediation_actions a" in q and "where a.state = 'observed'" in q:
            for a in self.actions:
                if a["state"] == "OBSERVED" and not any(v["action_id"] == str(a["action_id"]) for v in self.verifications):
                    return a
            return None
        return None

    async def fetch(self, query: str, *args: Any) -> list[dict[str, Any]]:
        q = " ".join(query.lower().split())
        if "from services" in q:
            return self.services
        if "from pool_profiles" in q:
            return self.pool_profiles
        if "from topology_edges" in q:
            return [{"source_service": "booking-gateway"}]
        if "from outbox_events" in q and "compensating_revert_requested" in q:
            return [o for o in self.outbox_events if o["event_type"] == "COMPENSATING_REVERT_REQUESTED" and o["status"] == "PENDING"]
        if "from remediation_actions ra" in q and "compensating_revert_requested" in q:
            out = []
            for a in self.actions:
                rcpt = a.get("k8s_receipt_json") or {}
                if (
                    a["action_type"] == "RESTORE_POOL_PROFILE"
                    and a["state"] in ("FAILED", "VERIFICATION_INCONCLUSIVE")
                    and rcpt.get("compensating_revert_requested") is True
                    and not any(r2["incident_id"] == a["incident_id"] and r2["action_type"] == "COMPENSATING_REVERT" for r2 in self.actions)
                ):
                    out.append(a)
            return out
        return []

    async def execute(self, query: str, *args: Any) -> str:
        q = " ".join(query.lower().split())
        if "insert into remediation_actions" in q:
            inc_id, ana_id, pol_id, ikey, t_ns, t_wl, uid, rv, pre_j, prop_j, bud_j, dig, exp = args
            if not any(a["idempotency_key"] == ikey for a in self.actions):
                self.actions.append(
                    {
                        "action_id": uuid.uuid4(),
                        "incident_id": uuid.UUID(str(inc_id)),
                        "analysis_id": uuid.UUID(str(ana_id)),
                        "policy_id": uuid.UUID(str(pol_id)),
                        "idempotency_key": ikey,
                        "action_type": "RESTORE_POOL_PROFILE",
                        "target_namespace": t_ns,
                        "target_workload": t_wl,
                        "expected_k8s_uid": uid,
                        "expected_resource_version": rv,
                        "pre_image_json": json.loads(pre_j),
                        "proposed_change_json": json.loads(prop_j),
                        "pool_budget_json": json.loads(bud_j) if bud_j else None,
                        "action_digest": dig,
                        "state": "PROPOSED_AWAITING_APPROVAL",
                        "expires_at_utc": exp,
                        "k8s_receipt_json": None,
                        "updated_at_utc": self.now,
                    }
                )
        elif "insert into authorization_reservations" in q:
            pid, aid, act_code, appr_id, uid, rv, t_ns, t_name, gens_j, oh, nh, dh, nonce, exp = args
            self.permits.append(
                {
                    "permit_id": uuid.UUID(str(pid)),
                    "action_attempt_id": uuid.UUID(str(aid)),
                    "action_id": act_code,
                    "contract_version": "2.0.0",
                    "broker_principal": "system:serviceaccount:aiops-platform:aiops-broker-sa",
                    "approval_id": uuid.UUID(str(appr_id)) if appr_id else None,
                    "target_uid": uid,
                    "target_rv": rv,
                    "target_namespace": t_ns,
                    "target_name": t_name,
                    "target_resource": "deployments",
                    "target_subresource": None,
                    "policy_generation_vector_json": json.loads(gens_j),
                    "old_object_sha256": oh,
                    "new_object_sha256": nh,
                    "semantic_diff_sha256": dh,
                    "dispatch_nonce": nonce,
                    "operational_dispatch": "TEST_ONLY",
                    "state": "AUTHORIZED_FOR_DISPATCH",
                    "expires_at_utc": exp,
                }
            )
        elif "update remediation_actions set state = 'submitted'" in q:
            aid = str(args[0])
            for a in self.actions:
                if str(a["action_id"]) == aid:
                    a["state"] = "SUBMITTED"
        elif "update remediation_actions set state = $2" in q:
            aid, st, rcpt_j = str(args[0]), str(args[1]), json.loads(args[2])
            for a in self.actions:
                if str(a["action_id"]) == aid:
                    a["state"] = st
                    a["k8s_receipt_json"] = rcpt_j
        elif "update authorization_reservations set state = " in q:
            pid = str(args[0])
            new_st = q.split("set state = '", 1)[1].split("'", 1)[0].upper()
            for p in self.permits:
                if str(p["permit_id"]) == pid:
                    p["state"] = new_st
        elif "insert into dispatch_attempts" in q:
            self.dispatch_attempts.append({"dispatch_id": str(args[0]), "permit_id": str(args[1]), "state": "PENDING"})
        elif "update dispatch_attempts" in q:
            did = str(args[0])
            st = q.split("response_classification = '", 1)[1].split("'", 1)[0].upper()
            for d in self.dispatch_attempts:
                if d["dispatch_id"] == did:
                    d["state"] = st
        elif "insert into action_receipts" in q:
            pid, did, phase, ident, digest, payload_j = args
            self.receipts.append(
                {
                    "receipt_id": uuid.uuid4(),
                    "permit_id": str(pid),
                    "dispatch_id": str(did),
                    "phase": phase,
                    "broker_identity": ident,
                    "immutable_sha256": digest,
                    "payload_json": json.loads(payload_j),
                }
            )
        elif "update target_locks set released_at_utc = now()" in q:
            aid = str(args[0])
            for lk in self.target_locks:
                if lk["action_attempt_id"] == aid and lk["released_at_utc"] is None:
                    lk["released_at_utc"] = self.now
        elif "update incidents set status = 'verifying'" in q:
            self.incident_status = "VERIFYING"
        elif "update incidents set status = 'escalated'" in q:
            self.incident_status = "ESCALATED"
        elif "insert into recovery_attributions" in q:
            inc_id, verif_id, attr_cls, sup_j = args
            self.attributions.append(
                {
                    "incident_id": str(inc_id),
                    "verification_id": str(verif_id) if verif_id else None,
                    "attribution_class": attr_cls,
                    "supporting_records_json": json.loads(sup_j),
                }
            )
        elif "insert into incident_timeline" in q:
            self.timeline.append({"incident_id": str(args[0]), "payload": json.loads(args[1])})
        elif "insert into outbox_events" in q:
            aid, payload_j, dkey = args
            if not any(o["dedupe_key"] == dkey for o in self.outbox_events):
                self.outbox_events.append(
                    {
                        "event_id": uuid.uuid4(),
                        "aggregate_id": aid,
                        "event_type": "COMPENSATING_REVERT_REQUESTED",
                        "payload_json": json.loads(payload_j),
                        "dedupe_key": dkey,
                        "status": "PENDING",
                    }
                )
        elif "update outbox_events set status = 'dispatched'" in q:
            eid = str(args[0])
            for o in self.outbox_events:
                if str(o["event_id"]) == eid:
                    o["status"] = "DISPATCHED"
        elif "insert into audit_events" in q:
            self.audit_events.append({"query": q, "args": args})
        return "OK"


class _WebhookGuardedDryRunAdapter:
    """Wraps LocalDryRunAdapter with real evaluate_admission_review enforcement on every patch."""

    def __init__(self, inner: Any, db: _InMemoryLabDB) -> None:
        self.inner = inner
        self.db = db

    async def get_raw_deployment(self, namespace: str, name: str) -> dict[str, Any]:
        return await self.inner.get_raw_deployment(namespace, name)

    async def patch_deployment_raw(
        self, namespace: str, name: str, expected_resource_version: str, patch_body: dict[str, Any]
    ) -> dict[str, Any]:
        from shared.contracts_v2 import apply_deployment_patch_to_object
        from webhook.app import BROKER_SA, evaluate_admission_review

        old_obj = await self.inner.get_raw_deployment(namespace, name)
        new_obj = apply_deployment_patch_to_object(old_obj, patch_body)
        pid = ((new_obj.get("metadata") or {}).get("annotations") or {}).get("aiops.platform/permit-id")
        permit_row = next((p for p in self.db.permits if str(p["permit_id"]) == str(pid)), None)
        linked_act = (
            next((a for a in self.db.actions if str(a["action_id"]) == str(permit_row["action_attempt_id"])), None)
            if permit_row
            else None
        )
        permit_lookup_obj = None
        if permit_row is not None:
            permit_lookup_obj = {
                "permit_id": str(permit_row["permit_id"]),
                "state": permit_row["state"],
                "has_pending_dispatch": any(
                    d["permit_id"] == str(permit_row["permit_id"]) and d["state"] == "PENDING"
                    for d in self.db.dispatch_attempts
                ),
                "operational_dispatch": permit_row["operational_dispatch"],
                "kill_switch_active": self.db.automation_paused,
                "expires_at_utc": permit_row["expires_at_utc"],
                "expected_generation_vector": [int(permit_row["policy_generation_vector_json"]["global_gen"])],
                "live_generation_vector": [self.db.global_gen],
                "target": {
                    "namespace": permit_row["target_namespace"],
                    "name": permit_row["target_name"],
                    "resource": "deployments",
                    "subresource": None,
                    "kubernetes_uid": permit_row["target_uid"],
                    "resource_version": permit_row["target_rv"],
                },
                "semantic_diff_sha256": permit_row["semantic_diff_sha256"],
                "linked_action": (
                    {
                        "action_type": linked_act["action_type"],
                        "target_namespace": linked_act["target_namespace"],
                        "target_workload": linked_act["target_workload"],
                        "proposed_change_json": linked_act["proposed_change_json"],
                    }
                    if linked_act
                    else {}
                ),
            }
        review = {
            "apiVersion": "admission.k8s.io/v1",
            "kind": "AdmissionReview",
            "request": {
                "uid": f"adm-{uuid.uuid4().hex[:8]}",
                "operation": "PATCH",
                "namespace": namespace,
                "name": name,
                "resource": {"group": "apps", "version": "v1", "resource": "deployments"},
                "subresource": None,
                "userInfo": {"username": BROKER_SA},
                "oldObject": old_obj,
                "object": new_obj,
            },
        }
        adm = evaluate_admission_review(review, permit_lookup=lambda _p, _u: permit_lookup_obj)
        if not adm["response"]["allowed"]:
            from executor.adapters import AdmissionDeniedError

            raise AdmissionDeniedError(adm["response"]["status"]["message"])
        return await self.inner.patch_deployment_raw(namespace, name, expected_resource_version, patch_body)


@pytest.mark.req("R4, FND-06, FR-12, FR-13, FR-14, BR-15, BR-19, BR-21")
@pytest.mark.asyncio
async def test_r4_gate_b_full_permit_chain_broker_webhook_verifier_and_attribution(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Gate B isolated proof: policy_hook -> approval_bindings -> DB-only executor -> broker + webhook -> READBACK -> verifier + attribution."""
    from broker.main import process_one_broker_permit
    from broker.service import MutationBroker
    from executor.adapters import LocalDryRunAdapter
    from executor.main import stage_authorized_actions_for_broker
    from shared.heartbeat import FunctionalHeartbeat
    from verifier.main import collect_independent_recovery_inputs
    from worker.policy_hook import maybe_plan_generalized_remediation

    monkeypatch.setenv("LAB_REPAIR_ENABLED", "true")
    monkeypatch.setenv("IS_ISOLATED_TEST_ENV", "true")

    now = datetime.now(timezone.utc)
    db = _InMemoryLabDB(now)

    # 1. policy_hook proposes RESTORE_POOL_PROFILE with numeric pre_image_json from entity_versions
    hook_res = await maybe_plan_generalized_remediation(
        conn=db,
        incident_id=db.inc_id,
        app_id=db.app_id,
        analysis_id=db.ana_id,
        recommendation_id=db.rec_id,
        diagnosis={"decision": "DIAGNOSED", "failure_mechanism": "DB-01", "originating_component": "reservation-service"},
        now_utc=now,
    )
    assert hook_res is not None and hook_res["state"] == "PROPOSED_AWAITING_APPROVAL"
    assert len(db.actions) == 1
    act = db.actions[0]
    assert act["pre_image_json"]["pool_size"] == 15
    assert act["pre_image_json"]["max_overflow"] == 5
    assert act["pre_image_json"]["pool_timeout_s"] == 2.0
    assert act["pre_image_json"]["pool_profile_configmap"] == "reservation-pool-config"
    assert act["proposed_change_json"]["pool_size"] == 10
    assert act["proposed_change_json"]["max_overflow"] == 5
    assert act["proposed_change_json"]["pool_timeout_s"] == 5.0

    # 2. Simulate ADMIN approval -> AUTHORIZED + approval_bindings
    act["state"] = "AUTHORIZED"
    db.approvals.append(
        {
            "approval_id": uuid.uuid4(),
            "incident_id": db.inc_id,
            "action_id": "A6-ACT-009",
            "target_uid": db.k8s_uid,
            "status": "APPROVED",
            "expires_at_utc": now + timedelta(minutes=15),
        }
    )

    # 3. DB-only executor stages target_locks + authorization_reservations (ZERO K8s API calls)
    async def _ok_waits() -> LiveDbWaits:
        return LiveDbWaits(available=True, max_connections=100, active_connections=10, busy_connections=12, blocked_sessions=0)

    hb_exec = FunctionalHeartbeat("recovery-executor")
    staged = await stage_authorized_actions_for_broker(db, hb_exec, db_waits_reader=_ok_waits, now_utc=now)
    assert staged == 1
    assert act["state"] == "SUBMITTED"
    assert len(db.target_locks) == 1 and db.target_locks[0]["released_at_utc"] is None
    assert len(db.permits) == 1 and db.permits[0]["state"] == "AUTHORIZED_FOR_DISPATCH"

    # 4. mutation-broker dispatches via webhook-guarded LocalDryRunAdapter -> READBACK -> OBSERVED/VERIFYING
    dry_adapter = LocalDryRunAdapter(
        deployments={
            ("app-workload", "reservation-service"): LiveDeploymentState(
                namespace="app-workload",
                name="reservation-service",
                uid=db.k8s_uid,
                resource_version=db.rv,
                generation=1,
                observed_generation=1,
                desired_replicas=1,
                ready_replicas=1,
                updated_replicas=1,
                container_name="reservation-service",
                image="aiops/reservation-service:course-46abd06f0934b1ac",
                pool_profile_configmap="reservation-pool-config",
                pool_profile_id="prof-default-15-5",
                pool_size=15,
                max_overflow=5,
                pool_timeout_s=2.0,
                raw_spec=db.entity_versions[0]["redacted_spec_json"]["spec"],
            )
        }
    )
    guarded_adapter = _WebhookGuardedDryRunAdapter(dry_adapter, db)
    broker = MutationBroker(allow_test_dispatch=True, k8s_adapter=guarded_adapter)

    async def _fake_pool_http(_live_raw: dict[str, Any]) -> dict[str, Any]:
        dep = await dry_adapter.get_deployment("app-workload", "reservation-service")
        return {
            "service": "reservation-service",
            "profile_id": dep.pool_profile_id,
            "profile_configmap": dep.pool_profile_configmap,
            "pool_size": dep.pool_size,
            "max_overflow": dep.max_overflow,
            "pool_timeout_s": dep.pool_timeout_s,
        }

    disp = await process_one_broker_permit(
        db,
        broker,
        rollout_timeout_s=1.0,
        rollout_poll_s=0.01,
        readback_pool_fn=_fake_pool_http,
    )
    assert disp is not None and disp["classification"] == "SUCCEEDED"
    assert [r["phase"] for r in db.receipts] == ["INTENT", "REQUEST", "RESPONSE", "READBACK"]
    assert db.receipts[-1]["payload_json"]["readback_verified"] is True
    assert db.receipts[-1]["payload_json"]["readback_pool"]["pool_size"] == 10
    assert db.target_locks[0]["released_at_utc"] is not None
    assert act["state"] == "OBSERVED"
    assert db.incident_status == "VERIFYING"

    live_dep = await dry_adapter.get_deployment("app-workload", "reservation-service")
    assert live_dep.pool_size == 10 and live_dep.max_overflow == 5 and live_dep.pool_timeout_s == 5.0
    assert live_dep.annotations.get("aiops.platform/permit-id") == str(db.permits[0]["permit_id"])

    # 5. verifier/main.py READBACK lookup matches az.action_attempt_id = $1::uuid
    v_inputs, _ = await collect_independent_recovery_inputs(
        db, inc_id=str(db.inc_id), action_id=str(act["action_id"]), job_id=str(uuid.uuid4())
    )
    assert v_inputs.action_dispatched_by_aiops is True

    # 6. RecoveryVerifier verifies 3 windows + pool readback + records recovery_attributions
    verif_id = str(uuid.uuid4())

    class _OkProbes:
        async def run_probe(self, action_id: str, probe_index: int) -> ProbeResult:
            return ProbeResult(success=True, latency_ms=25.0, status_code=201, readback_ok=True)

    class _OkSeat:
        async def check_seat_integrity(self) -> SeatIntegrityResult:
            return SeatIntegrityResult(available=True, total_reservations=30, unique_seats_reserved=30, duplicate_seat_count=0, orphan_reserved_seats=0)

    class _OkClear:
        async def check_clearance(self, action_type: str, target_workload: str) -> MechanismClearanceResult:
            return MechanismClearanceResult(available=True, cleared=True, guard_metrics={"pool_acquire_p95_ms": 8.0})

    class _OkSubmit:
        async def submit_receipt(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any], str]:
            db.verifications.append({"action_id": payload["action_id"], "verdict": payload["verdict"]})
            return 201, {"verification_id": verif_id, "verdict": payload["verdict"]}, ""

    class _StoreWithPool:
        ops_pool = db

        async def claim_next_observed_action(self, lease_owner: str, lease_seconds: int = 180) -> ObservedAction | None:
            return None

    async def _read_pool_cfg() -> dict[str, Any]:
        return {"pool_size": live_dep.pool_size, "max_overflow": live_dep.max_overflow, "pool_timeout_s": live_dep.pool_timeout_s}

    verifier = RecoveryVerifier(
        store=_StoreWithPool(),
        probe_runner=_OkProbes(),
        seat_integrity_reader=_OkSeat(),
        clearance_reader=_OkClear(),
        receipt_submitter=_OkSubmit(),
        config=VerifierConfig(stabilization_seconds=0.0, window_count=3, window_seconds=0.0, min_probes_per_window=10, allow_short_window_for_testing=True),
        pool_config_reader=_read_pool_cfg,
    )
    obs = ObservedAction(
        action_id=str(act["action_id"]),
        incident_id=str(db.inc_id),
        action_type="RESTORE_POOL_PROFILE",
        target_namespace="app-workload",
        target_workload="reservation-service",
        expected_k8s_uid=db.k8s_uid,
        expected_resource_version=live_dep.resource_version,
        action_digest=act["action_digest"],
        proposed_change_json=act["proposed_change_json"],
    )
    rcpt, status, _ = await verifier.verify_action(obs)
    assert status == 201 and rcpt.verdict == "VERIFIED_RECOVERY"
    assert len(db.attributions) == 1
    assert db.attributions[0]["attribution_class"] == "AIOPS_ACTION_ASSOCIATED_RECOVERY"
    assert db.attributions[0]["supporting_records_json"]["safe_to_close"] is True
    assert db.attributions[0]["supporting_records_json"]["verdict"] == "VERIFIED_RECOVERY"
    assert db.attributions[0]["verification_id"] == verif_id


@pytest.mark.req("R4, FND-06, BR-13, BR-19")
@pytest.mark.asyncio
async def test_r4_gate_b_induced_rollout_and_verification_failure_triggers_compensating_revert(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Induced rollout or verification failure triggers automatic COMPENSATING_REVERT back to exact pre_image_json (15/5/2.0)."""
    from broker.main import process_one_broker_permit
    from broker.service import MutationBroker
    from executor.adapters import LocalDryRunAdapter
    from executor.main import stage_authorized_actions_for_broker
    from shared.heartbeat import FunctionalHeartbeat
    from worker.policy_hook import maybe_plan_generalized_remediation

    monkeypatch.setenv("LAB_REPAIR_ENABLED", "true")
    monkeypatch.setenv("IS_ISOLATED_TEST_ENV", "true")

    now = datetime.now(timezone.utc)
    db = _InMemoryLabDB(now)

    await maybe_plan_generalized_remediation(
        conn=db,
        incident_id=db.inc_id,
        app_id=db.app_id,
        analysis_id=db.ana_id,
        recommendation_id=db.rec_id,
        diagnosis={"decision": "DIAGNOSED", "failure_mechanism": "DB-01", "originating_component": "reservation-service"},
        now_utc=now,
    )
    act = db.actions[0]
    act["state"] = "AUTHORIZED"
    db.approvals.append(
        {
            "approval_id": uuid.uuid4(),
            "incident_id": db.inc_id,
            "action_id": "A6-ACT-009",
            "target_uid": db.k8s_uid,
            "status": "APPROVED",
            "expires_at_utc": now + timedelta(minutes=15),
        }
    )

    async def _ok_waits() -> LiveDbWaits:
        return LiveDbWaits(available=True, max_connections=100, active_connections=10, busy_connections=12, blocked_sessions=0)

    hb = FunctionalHeartbeat("recovery-executor")
    assert await stage_authorized_actions_for_broker(db, hb, db_waits_reader=_ok_waits, now_utc=now) == 1

    # Induced rollout failure on RESTORE_POOL_PROFILE -> FAILED + compensating_revert_requested
    dry_adapter = LocalDryRunAdapter(
        deployments={
            ("app-workload", "reservation-service"): LiveDeploymentState(
                namespace="app-workload",
                name="reservation-service",
                uid=db.k8s_uid,
                resource_version=db.rv,
                generation=1,
                observed_generation=1,
                desired_replicas=1,
                ready_replicas=1,
                updated_replicas=1,
                container_name="reservation-service",
                image="aiops/reservation-service:course-46abd06f0934b1ac",
                pool_profile_configmap="reservation-pool-config",
                pool_profile_id="prof-default-15-5",
                pool_size=15,
                max_overflow=5,
                pool_timeout_s=2.0,
                raw_spec=db.entity_versions[0]["redacted_spec_json"]["spec"],
            )
        },
        simulate_rollout_failure=True,
    )
    guarded = _WebhookGuardedDryRunAdapter(dry_adapter, db)
    broker = MutationBroker(allow_test_dispatch=True, k8s_adapter=guarded)
    fail_disp = await process_one_broker_permit(db, broker, rollout_timeout_s=0.05, rollout_poll_s=0.01)
    assert fail_disp is not None and fail_disp["classification"] == "FAILED"
    assert fail_disp["reason"] == "ROLLOUT_READINESS_TIMEOUT"
    assert act["state"] == "FAILED"
    assert act["k8s_receipt_json"]["compensating_revert_requested"] is True
    assert db.target_locks[0]["released_at_utc"] is not None

    # Update entity_versions snapshot with new RV=43 (as observer_loop does in cluster) and heal rollout flag for revert
    live_after_fail = await dry_adapter.get_raw_deployment("app-workload", "reservation-service")
    db.entity_versions.append(
        {
            "kubernetes_uid": db.k8s_uid,
            "cluster_id": db.cluster_id,
            "resource_version": str(live_after_fail["metadata"]["resourceVersion"]),
            "redacted_spec_json": live_after_fail,
        }
    )
    dry_adapter.simulate_rollout_failure = False

    # Executor creates COMPENSATING_REVERT and stages permit back to 15/5/2.0
    staged_revert = await stage_authorized_actions_for_broker(db, hb, db_waits_reader=_ok_waits, now_utc=now)
    assert staged_revert == 1
    revert_act = next(a for a in db.actions if a["action_type"] == "COMPENSATING_REVERT")
    assert revert_act["proposed_change_json"]["pool_size"] == 15
    assert revert_act["proposed_change_json"]["max_overflow"] == 5
    assert revert_act["proposed_change_json"]["pool_timeout_s"] == 2.0
    assert revert_act["proposed_change_json"]["pool_profile_id"] == "prof-default-15-5"

    # Broker dispatches COMPENSATING_REVERT -> webhook allows -> readback confirms 15/5/2.0 restored
    rev_disp = await process_one_broker_permit(db, broker, rollout_timeout_s=1.0, rollout_poll_s=0.01)
    assert rev_disp is not None and rev_disp["classification"] == "SUCCEEDED"
    restored = await dry_adapter.get_deployment("app-workload", "reservation-service")
    assert restored.pool_size == 15 and restored.max_overflow == 5 and restored.pool_timeout_s == 2.0
    assert restored.pool_profile_id == "prof-default-15-5"

    # Also prove verifier FAILED verdict emits COMPENSATING_REVERT_REQUESTED outbox event cleanly
    db2 = _InMemoryLabDB(now)
    act2_id = uuid.uuid4()
    db2.actions.append(
        {
            "action_id": act2_id,
            "incident_id": db2.inc_id,
            "analysis_id": db2.ana_id,
            "policy_id": db2.policy_id,
            "idempotency_key": "act-verif-fail",
            "action_type": "RESTORE_POOL_PROFILE",
            "target_namespace": "app-workload",
            "target_workload": "reservation-service",
            "expected_k8s_uid": db2.k8s_uid,
            "expected_resource_version": "42",
            "pre_image_json": {"pool_size": 15, "max_overflow": 5, "pool_timeout_s": 2.0, "pool_profile_id": "prof-default-15-5", "pool_profile_configmap": "reservation-pool-config"},
            "proposed_change_json": {"pool_size": 10, "max_overflow": 5, "pool_timeout_s": 5.0, "pool_profile_id": "reservation-pool-good-v1", "pool_profile_configmap": "reservation-pool-good"},
            "action_digest": "b" * 64,
            "state": "FAILED",
            "expires_at_utc": now + timedelta(minutes=10),
            "k8s_receipt_json": {"new_resource_version": "43"},
            "updated_at_utc": now,
        }
    )
    db2.services[0]["current_resource_version"] = "43"
    db2.entity_versions.append(
        {
            "kubernetes_uid": db2.k8s_uid,
            "cluster_id": db2.cluster_id,
            "resource_version": "43",
            "redacted_spec_json": db2.entity_versions[0]["redacted_spec_json"],
        }
    )

    class _FailProbes:
        async def run_probe(self, action_id: str, probe_index: int) -> ProbeResult:
            return ProbeResult(success=False, latency_ms=900.0, status_code=503, readback_ok=False)

    class _SeatOk:
        async def check_seat_integrity(self) -> SeatIntegrityResult:
            return SeatIntegrityResult(available=True, duplicate_seat_count=0, orphan_reserved_seats=0)

    class _ClearOk:
        async def check_clearance(self, action_type: str, target_workload: str) -> MechanismClearanceResult:
            return MechanismClearanceResult(available=True, cleared=False)

    class _SubOk:
        async def submit_receipt(self, payload: dict[str, Any]) -> tuple[int, dict[str, Any], str]:
            return 201, {"verification_id": str(uuid.uuid4())}, ""

    class _Store2:
        ops_pool = db2

    v2 = RecoveryVerifier(
        store=_Store2(),  # type: ignore[arg-type]
        probe_runner=_FailProbes(),
        seat_integrity_reader=_SeatOk(),
        clearance_reader=_ClearOk(),
        receipt_submitter=_SubOk(),
        config=VerifierConfig(stabilization_seconds=0.0, window_count=3, window_seconds=0.0, min_probes_per_window=10, allow_short_window_for_testing=True),
    )
    rcpt2, _, _ = await v2.verify_action(
        ObservedAction(
            action_id=str(act2_id),
            incident_id=str(db2.inc_id),
            action_type="RESTORE_POOL_PROFILE",
            target_namespace="app-workload",
            target_workload="reservation-service",
            expected_k8s_uid=db2.k8s_uid,
            expected_resource_version="42",
            post_patch_resource_version="43",
            action_digest="b" * 64,
        )
    )
    assert rcpt2.verdict == "FAILED"
    assert len(db2.outbox_events) == 1
    assert db2.outbox_events[0]["event_type"] == "COMPENSATING_REVERT_REQUESTED"
    assert db2.outbox_events[0]["payload_json"]["live_resource_version"] == "43"
    assert await stage_authorized_actions_for_broker(db2, hb, db_waits_reader=_ok_waits, now_utc=now) == 1
    revert2 = next(a for a in db2.actions if a["action_type"] == "COMPENSATING_REVERT")
    assert revert2["expected_resource_version"] == "43"

    # Also prove AsyncpgObservedActionStore.claim_next_observed_action extracts post_patch_resource_version
    from verifier.probes import AsyncpgObservedActionStore

    class _FakeClaimConn:
        async def fetchrow(self, query: str, *args: Any) -> dict[str, Any]:
            assert "new_resource_version" in query
            return {
                "action_id": act2_id,
                "incident_id": db2.inc_id,
                "action_type": "RESTORE_POOL_PROFILE",
                "target_namespace": "app-workload",
                "target_workload": "reservation-service",
                "expected_k8s_uid": db2.k8s_uid,
                "expected_resource_version": "42",
                "post_patch_resource_version": "43",
                "action_digest": "b" * 64,
            }

        def transaction(self) -> _StubTx:
            return _StubTx(db2)  # type: ignore[arg-type]

    class _FakeClaimPool:
        def acquire(self) -> Any:
            class _Ctx:
                async def __aenter__(self) -> _FakeClaimConn:
                    return _FakeClaimConn()

                async def __aexit__(self, *args: Any) -> bool:
                    return False

            return _Ctx()

    claimed_obs = await AsyncpgObservedActionStore(_FakeClaimPool()).claim_next_observed_action("ver-test")  # type: ignore[arg-type]
    assert claimed_obs is not None
    assert claimed_obs.expected_resource_version == "42"
    assert claimed_obs.post_patch_resource_version == "43"


@pytest.mark.req("R4, FND-06, BR-15, BR-16")
@pytest.mark.asyncio
async def test_r4_policy_hook_repropose_after_terminal_and_executor_gate_and_verifier_uuid_query(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Allow re-proposal after terminal/superseded action, enforce lab gate & target_locks, and verify az.action_attempt_id UUID query."""
    from executor.main import stage_authorized_actions_for_broker
    from shared.heartbeat import FunctionalHeartbeat
    from verifier.main import collect_independent_recovery_inputs
    from worker.policy_hook import maybe_plan_generalized_remediation

    monkeypatch.setenv("LAB_REPAIR_ENABLED", "true")
    monkeypatch.setenv("IS_ISOLATED_TEST_ENV", "true")

    now = datetime(2026, 12, 20, 6, 30, tzinfo=timezone.utc)
    db = _InMemoryLabDB(now)

    # Prior terminal actions (SUPERSEDED / REJECTED_BY_POLICY / FAILED) must NOT block a fresh proposal
    for prev_state in ("SUPERSEDED", "REJECTED_BY_POLICY", "FAILED"):
        db.actions.clear()
        db.actions.append(
            {
                "action_id": uuid.uuid4(),
                "incident_id": db.inc_id,
                "analysis_id": uuid.uuid4(),
                "policy_id": db.policy_id,
                "idempotency_key": f"old-{prev_state}",
                "action_type": "RESTORE_POOL_PROFILE",
                "target_namespace": "app-workload",
                "target_workload": "reservation-service",
                "expected_k8s_uid": db.k8s_uid,
                "expected_resource_version": db.rv,
                "pre_image_json": {},
                "proposed_change_json": {},
                "action_digest": "c" * 64,
                "state": prev_state,
                "expires_at_utc": now + timedelta(minutes=10),
            }
        )
        res = await maybe_plan_generalized_remediation(
            conn=db,
            incident_id=db.inc_id,
            app_id=db.app_id,
            analysis_id=uuid.uuid4(),
            diagnosis={"decision": "DIAGNOSED", "failure_mechanism": "DB-01", "originating_component": "reservation-service"},
            now_utc=now,
        )
        assert res is not None and res["state"] == "PROPOSED_AWAITING_APPROVAL"
        assert len(db.actions) == 2

    # Lab gate disabled -> executor stages 0 permits
    monkeypatch.setenv("LAB_REPAIR_ENABLED", "false")
    hb = FunctionalHeartbeat("recovery-executor")

    async def _ok_waits() -> LiveDbWaits:
        return LiveDbWaits(available=True, max_connections=100, active_connections=10, busy_connections=10, blocked_sessions=0)

    db.actions[-1]["state"] = "AUTHORIZED"
    assert await stage_authorized_actions_for_broker(db, hb, db_waits_reader=_ok_waits, now_utc=now) == 0

    # Active target lock -> executor fails closed (ACTIVE_TARGET_LOCK)
    monkeypatch.setenv("LAB_REPAIR_ENABLED", "true")
    db.approvals.append(
        {
            "approval_id": uuid.uuid4(),
            "incident_id": db.inc_id,
            "action_id": "A6-ACT-009",
            "target_uid": db.k8s_uid,
            "status": "APPROVED",
            "expires_at_utc": now + timedelta(minutes=15),
        }
    )
    db.target_locks.append(
        {
            "lock_id": uuid.uuid4(),
            "cluster_id": db.cluster_id,
            "target_uid": db.k8s_uid,
            "action_attempt_id": str(uuid.uuid4()),
            "held_for_reconciliation": False,
            "expires_at_utc": now + timedelta(minutes=10),
            "released_at_utc": None,
        }
    )
    assert await stage_authorized_actions_for_broker(db, hb, db_waits_reader=_ok_waits, now_utc=now) == 0
    assert db.actions[-1]["state"] == "REJECTED_BY_POLICY"

    # Verify verifier/main.py READBACK lookup SQL explicitly binds az.action_attempt_id = $1::uuid
    recorded_queries: list[str] = []

    class _QuerySpyConn:
        async def fetchval(self, query: str, *args: Any) -> Any:
            q = " ".join(query.lower().split())
            if "to_regclass" in q:
                return "ok"
            return False

        async def fetchrow(self, query: str, *args: Any) -> dict[str, Any] | None:
            recorded_queries.append(" ".join(query.lower().split()))
            if "from incidents" in recorded_queries[-1]:
                return {"app_id": "seat-reservation", "state_version": 1, "status": "VERIFYING"}
            if "from action_receipts" in recorded_queries[-1]:
                return {"receipt_id": uuid.uuid4(), "phase": "READBACK"}
            return None

        async def fetch(self, query: str, *args: Any) -> list[dict[str, Any]]:
            return []

    inp, _ = await collect_independent_recovery_inputs(
        _QuerySpyConn(), inc_id=str(uuid.uuid4()), action_id=str(uuid.uuid4()), job_id=str(uuid.uuid4())
    )
    assert inp.action_dispatched_by_aiops is True
    assert any("az.action_attempt_id = $1::uuid and ab.incident_id = $2::uuid" in q for q in recorded_queries)


@pytest.mark.req("R4, FND-06, BR-18")
@pytest.mark.asyncio
async def test_r4_broker_disabled_mode_invalidates_permit_and_does_not_spin(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Broker in DISABLED mode drains AUTHORIZED_FOR_DISPATCH permit once (INVALIDATED + lock released) and returns None on call 2."""
    from broker.main import process_one_broker_permit
    from broker.service import MutationBroker
    from executor.main import stage_authorized_actions_for_broker
    from shared.heartbeat import FunctionalHeartbeat
    from worker.policy_hook import maybe_plan_generalized_remediation

    monkeypatch.setenv("LAB_REPAIR_ENABLED", "true")
    monkeypatch.setenv("IS_ISOLATED_TEST_ENV", "true")

    now = datetime.now(timezone.utc)
    db = _InMemoryLabDB(now)

    await maybe_plan_generalized_remediation(
        conn=db,
        incident_id=db.inc_id,
        app_id=db.app_id,
        analysis_id=db.ana_id,
        recommendation_id=db.rec_id,
        diagnosis={"decision": "DIAGNOSED", "failure_mechanism": "DB-01", "originating_component": "reservation-service"},
        now_utc=now,
    )
    act = db.actions[0]
    act["state"] = "AUTHORIZED"
    db.approvals.append(
        {
            "approval_id": uuid.uuid4(),
            "incident_id": db.inc_id,
            "action_id": "A6-ACT-009",
            "target_uid": db.k8s_uid,
            "status": "APPROVED",
            "expires_at_utc": now + timedelta(minutes=15),
        }
    )

    async def _ok_waits() -> LiveDbWaits:
        return LiveDbWaits(available=True, max_connections=100, active_connections=10, busy_connections=10, blocked_sessions=0)

    hb = FunctionalHeartbeat("recovery-executor")
    assert await stage_authorized_actions_for_broker(db, hb, db_waits_reader=_ok_waits, now_utc=now) == 1
    assert db.permits[0]["state"] == "AUTHORIZED_FOR_DISPATCH"
    assert db.target_locks[0]["released_at_utc"] is None

    disabled_broker = MutationBroker(allow_test_dispatch=False)
    queries_seen: list[str] = []
    orig_fetchrow = db.fetchrow

    async def _spy_fetchrow(query: str, *args: Any) -> dict[str, Any] | None:
        queries_seen.append(" ".join(query.lower().split()))
        return await orig_fetchrow(query, *args)

    db.fetchrow = _spy_fetchrow  # type: ignore[method-assign]
    res1 = await process_one_broker_permit(db, disabled_broker)
    assert all("remediation_policies" not in q for q in queries_seen), "ops_broker lacks SELECT on remediation_policies"
    assert any("left join incidents" in q for q in queries_seen)
    assert res1 is not None and res1["classification"] == "BLOCKED_DISABLED"
    assert db.permits[0]["state"] == "INVALIDATED"
    assert db.target_locks[0]["released_at_utc"] is not None
    assert act["state"] == "REJECTED_BY_POLICY"
    assert len(db.dispatch_attempts) == 1
    assert len(db.receipts) == 1

    # Second poll MUST return None (zero duplicate dispatch_attempts / action_receipts spin)
    res2 = await process_one_broker_permit(db, disabled_broker)
    assert res2 is None
    assert len(db.dispatch_attempts) == 1
    assert len(db.receipts) == 1


@pytest.mark.req("R4, FR-14, BR-19")
@pytest.mark.asyncio
async def test_r4_booking_gateway_probe_runner_supports_available_seats_string_list(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """BookingGatewayProbeRunner._pick_available_seat handles available_seats string lists and executes reservation + readback."""
    import httpx
    from verifier.probes import BookingGatewayProbeRunner

    seen_requests: list[tuple[str, str]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        import time as _time

        seen_requests.append((request.method, str(request.url)))
        if request.method == "GET" and request.url.path == "/availability":
            _time.sleep(0.06)
            return httpx.Response(200, json={"event_id": "evt-001", "available_count": 1, "available_seats": ["S-001"]})
        if request.method == "POST" and request.url.path == "/reservations":
            payload = json.loads(request.content.decode("utf-8"))
            assert payload["event_id"] == "evt-001" and payload["seat_id"] == "S-001"
            return httpx.Response(201, json={"reservation_id": "res-001", "event_id": "evt-001", "seat_id": "S-001"})
        if request.method == "GET" and request.url.path == "/reservations/res-001":
            _time.sleep(0.06)
            return httpx.Response(200, json={"reservation_id": "res-001", "event_id": "evt-001", "seat_id": "S-001"})
        return httpx.Response(404)

    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(_handler)
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig_async_client(transport=transport))

    runner = BookingGatewayProbeRunner(gateway_url="http://booking-gateway.local", event_ids=("evt-001",))
    probe = await runner.run_probe(str(uuid.uuid4()), 0)
    assert probe.success is True
    assert probe.readback_ok is True
    assert probe.reservation_id == "res-001"
    assert probe.latency_ms < 50.0
    assert len(seen_requests) == 3


@pytest.mark.req("R4, FR-14, BR-19")
@pytest.mark.asyncio
async def test_r4_prometheus_mechanism_clearance_reader_formats_promql_and_retries_pool_p95(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """PrometheusMechanismClearanceReader formats PromQL templates without ValueError and retries once if pool_p95 is empty."""
    import httpx
    from verifier.probes import PrometheusMechanismClearanceReader

    seen_queries: list[str] = []
    pool_calls = 0

    def _handler(request: httpx.Request) -> httpx.Response:
        nonlocal pool_calls
        q = request.url.params.get("query", "")
        seen_queries.append(q)
        if "db_pool_acquire_duration_seconds_bucket" in q:
            pool_calls += 1
            assert '{service="reservation-service"}[1m]' in q
            if pool_calls == 1:
                return httpx.Response(200, json={"status": "success", "data": {"result": []}})
            return httpx.Response(200, json={"status": "success", "data": {"result": [{"value": [0, "12.5"]}]}})
        if "http_request_duration_seconds_bucket" in q:
            assert '{service="reservation-service"}[1m]' in q
            return httpx.Response(200, json={"status": "success", "data": {"result": [{"value": [0, "45.0"]}]}})
        if "http_requests_total" in q:
            assert '{service="reservation-service",status=~"5.."}[1m]' in q
            return httpx.Response(200, json={"status": "success", "data": {"result": [{"value": [0, "0.001"]}]}})
        return httpx.Response(404)

    orig_async_client = httpx.AsyncClient
    transport = httpx.MockTransport(_handler)
    monkeypatch.setattr(httpx, "AsyncClient", lambda *a, **kw: orig_async_client(transport=transport))

    class _FakeAppConn:
        async def fetchrow(self, query: str, *args: Any) -> dict[str, Any]:
            return {"max_connections": 100, "busy_connections": 12, "blocked_sessions": 0}

    class _FakeAppPool:
        def acquire(self) -> Any:
            class _Ctx:
                async def __aenter__(self) -> _FakeAppConn:
                    return _FakeAppConn()

                async def __aexit__(self, *args: Any) -> bool:
                    return False

            return _Ctx()

    reader = PrometheusMechanismClearanceReader(
        "http://prometheus.test",
        app_ro_pool=_FakeAppPool(),  # type: ignore[arg-type]
        retry_delay_s=0.0,
    )
    m1_res = await reader.check_clearance("RESTORE_POOL_PROFILE", "reservation-service")
    assert m1_res.available is True
    assert m1_res.cleared is True
    assert m1_res.guard_metrics["pool_acquire_p95_ms"] == 12.5
    assert m1_res.guard_metrics["db_blocked_sessions"] == 0
    assert pool_calls == 2

    m2_res = await reader.check_clearance("ROLLBACK_IMAGE_DIGEST", "order-processor")
    assert m2_res.available is True
    assert m2_res.cleared is True
    assert m2_res.guard_metrics["local_handler_p95_ms"] == 45.0
    assert m2_res.guard_metrics["error_5xx_rate"] == 0.001
    assert len(seen_queries) == 4

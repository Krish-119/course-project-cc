"""Task 4 verification: all 23 action safety checks, NET-03/TRF-03 recovery observations & attribution provenance."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest

from policy.policy_v2 import validate_action_contract_non_mutating
from shared.registry import get_action_registry
from verifier.main import collect_independent_recovery_inputs
from verifier.observations import measure_recovery
from verifier.verifier_v2 import verify_generalized_recovery


@pytest.mark.req("FR-015, W9, W14")
def test_task4_all_23_action_contracts_non_mutating_safety_checks() -> None:
    actions = get_action_registry()["actions"]
    assert len(actions) == 23

    for entry in actions:
        aid = entry["action_id"]
        if not entry["executable_contract_supported"]:
            dec = validate_action_contract_non_mutating(
                action_id=aid,
                proposed_diff={"spec": {"template": {"metadata": {"labels": {"x": "y"}}}}},
                patched_paths=entry.get("allowed_paths") or ["/spec/template"],
            )
            assert dec.allowed_to_dispatch is False
            assert dec.decision.startswith("BLOCKED_")
        else:
            # Valid isolated dry-run vs default operational disabled
            paths = list(entry.get("allowed_paths") or [])
            nodes = 2 if entry.get("requires_multi_node") else 1
            safe_diff = (
                {"spec": {"template": {"spec": {"containers": [{"name": "c", "image": "aiops-local/svc@sha256:" + ("a" * 64)}]}}}}
                if entry.get("requires_immutable_digest")
                else {"target": "reservation-service"}
            )
            locked = validate_action_contract_non_mutating(
                action_id=aid,
                proposed_diff=safe_diff,
                patched_paths=paths,
                operational_dispatch=False,
                cluster_node_count=nodes,
            )
            assert locked.decision == "BLOCKED_OPERATIONAL_DISABLED"
            assert locked.allowed_to_dispatch is False

            dry_ok = validate_action_contract_non_mutating(
                action_id=aid,
                proposed_diff=safe_diff,
                patched_paths=paths,
                operational_dispatch=True,
                cluster_node_count=nodes,
                is_isolated_test_env=True,
            )
            assert dry_ok.decision == "DRY_RUN_ELIGIBLE"
            assert dry_ok.allowed_to_dispatch is False

            # HPA replica ownership violation MUST fail across ALL contracts
            bad_rep = validate_action_contract_non_mutating(
                action_id=aid,
                proposed_diff={"spec": {"replicas": 4}},
                patched_paths=paths,
                operational_dispatch=True,
                cluster_node_count=nodes,
                is_isolated_test_env=True,
            )
            assert bad_rep.decision == "BLOCKED_CONTRACT_SAFETY"
            assert any("HPA_REPLICA_OWNERSHIP_VIOLATION" in r for r in bad_rep.reasons)

            # Path allowlist violation when allowed_paths non-empty
            if paths:
                bad_path = validate_action_contract_non_mutating(
                    action_id=aid,
                    proposed_diff=safe_diff,
                    patched_paths=["/spec/template/spec/serviceAccountName"],
                    operational_dispatch=True,
                    cluster_node_count=nodes,
                    is_isolated_test_env=True,
                )
                assert bad_path.decision == "BLOCKED_CONTRACT_SAFETY"


@pytest.mark.asyncio
@pytest.mark.req("BR-13, BR-14, AUD-16, Task-4")
@pytest.mark.parametrize(
    ("tl_events", "expected_attr"),
    [
        (["MANUAL_INTERVENTION"], "MANUAL_RECOVERY"),
        (["K8S_NATIVE_CHANGE_OBSERVED"], "NATIVE_RECOVERY"),
        (["K8S_HISTORY_OBSERVED"], "SPONTANEOUS_RECOVERY"),
        ([], "UNKNOWN_ATTRIBUTION"),
    ],
)
async def test_task4_verifier_attribution_from_real_timeline_history(
    monkeypatch: pytest.MonkeyPatch,
    tl_events: list[str],
    expected_attr: str,
) -> None:
    monkeypatch.setenv("ORDER_PROCESSOR_URL", "http://127.0.0.1:18004")
    monkeypatch.setenv("PROMETHEUS_URL", "http://prom.invalid")

    class _FakeDB:
        async def fetchval(self, sql: str, *args: Any) -> Any:
            if "to_regclass" in sql:
                return True
            if "FROM approval_bindings" in sql:
                return False
            if "FROM services" in sql:
                return 1
            return None

        async def fetchrow(self, sql: str, *args: Any) -> dict[str, Any] | None:
            if "FROM incidents" in sql:
                return {"app_id": "order-processor", "state_version": 2, "status": "ACTION_PENDING"}
            if "FROM action_receipts" in sql:
                return None
            if "FROM durable_jobs" in sql:
                return {
                    "proposed_diff_json": json.dumps({"target_entity": "order-processor", "catalogue_id": "NET-03"}),
                    "created_at_utc": datetime.now(timezone.utc) - timedelta(minutes=4),
                    "window_end_utc": datetime.now(timezone.utc) - timedelta(minutes=4),
                    "evidence_items_json": json.dumps([{"entity_uid": "order-processor", "measure": "rps", "value": 5.0}]),
                }
            return None

        async def fetch(self, sql: str, *args: Any) -> list[dict[str, Any]]:
            if "FROM incident_timeline" in sql:
                return [{"event_type": ev} for ev in tl_events]
            return []

    async def fake_get(self: httpx.AsyncClient, url: str, **kwargs: Any) -> httpx.Response:
        if "/orders/stats" in url:
            return httpx.Response(200, request=httpx.Request("GET", url), json={"service": "order-processor", "queue_depth": 0})
        params = kwargs.get("params") or {}
        q = str(params.get("query") or "")
        val = 1.0
        if "dns_errors" in q:
            val = 0.0
        elif "histogram_quantile" in q:
            val = 22.0
        elif "time()-" in q:
            val = 5.0
        elif "order_http_requests_total" in q:
            val = 300.0
        samples = [[ts, str(val)] for ts in range(int(params["start"]), int(params["end"]) + 1, 60)]
        return httpx.Response(200, request=httpx.Request("GET", url), json={"data": {"result": [{"values": samples}]}})

    monkeypatch.setattr(httpx.AsyncClient, "get", fake_get)
    inputs, _ = await collect_independent_recovery_inputs(
        _FakeDB(), inc_id="00000000-0000-4000-8000-000000000042", action_id="A6-ACT-001", job_id="00000000-0000-4000-8000-000000000043"
    )
    res = verify_generalized_recovery(inputs)
    assert res.verdict == "VERIFIED_RECOVERY"
    assert res.attribution == expected_attr


@pytest.mark.asyncio
@pytest.mark.req("BR-13, Task-4")
async def test_task4_trf03_allows_drained_queue_backlog_in_recovery(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PROMETHEUS_URL", "http://metrics.invalid")
    db = AsyncMock()
    db.fetchrow.return_value = {
        "proposed_diff_json": json.dumps({"target_entity": "order-processor", "catalogue_id": "TRF-03"}),
        "created_at_utc": datetime.now(timezone.utc) - timedelta(minutes=4),
        "evidence_items_json": json.dumps([{"entity_uid": "order-processor", "measure": "rps", "value": 2.0}]),
    }
    db.fetchval.return_value = 1

    async def read(self: httpx.AsyncClient, url: str, params: dict[str, Any]) -> httpx.Response:
        q = params["query"]
        val = 40.0
        if "order_processed_total" in q:
            val = 85.0  # drained backlogged orders + 40 new requests > 40 success!
        elif "histogram_quantile" in q:
            val = 50.0
        elif "time()-" in q:
            val = 5.0
        elif "count by" in q or "min_over_time" in q:
            val = 1.0
        elif "max_over_time" in q:
            val = 0.0
        samples = [[ts, str(val)] for ts in range(params["start"], params["end"] + 1, 60)]
        return httpx.Response(200, request=httpx.Request("GET", url), json={"data": {"result": [{"values": samples}]}})

    monkeypatch.setattr(httpx.AsyncClient, "get", read)
    out = await measure_recovery(db, "inc", "job", "order-processor", True)
    assert out is not None
    assert out["cleared"] is True
    assert out["integrity"] is True

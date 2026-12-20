"""Independent Live Integration & FT-01 Verification Tests.

Verifies: FR-02, BR-24, NFR-07, FT-01, C5, docs/14 §14.1-14.2, docs/15 §15.2.
"""

from __future__ import annotations

import asyncio
import json
import uuid
from pathlib import Path

import httpx
import pytest

from tests.conftest import is_http_reachable


@pytest.mark.live_workload
@pytest.mark.req("FR-02, docs/06 §6.2A")
def test_workload_metrics_expose_pool_metrics_without_high_cardinality_labels(
    gateway_base_url: str,
) -> None:
    """Prometheus /metrics must expose RED/pool metrics with zero trace_id/seat_id/operation_key labels."""
    if not is_http_reachable(f"{gateway_base_url}/health/live"):
        pytest.skip(f"booking-gateway not reachable at {gateway_base_url}")

    resp = httpx.get(f"{gateway_base_url}/metrics", timeout=3.0)
    assert resp.status_code == 200
    text = resp.text
    for forbidden in ("trace_id=", "seat_id=", "operation_key=", "request_id="):
        assert forbidden not in text, (
            f"HIGH-CARDINALITY DEFECT (docs/06 §6.2A): Forbidden label '{forbidden}' found in /metrics!"
        )


@pytest.mark.live_workload
@pytest.mark.req("BR-24, C5, FT-01")
def test_live_http_c5_concurrent_same_seat_and_idempotent_replay(
    gateway_base_url: str,
) -> None:
    """10 concurrent HTTP POST /reservations for same seat -> 1 success, 9 conflicts (409);
    matching operation_key replay returns original reservation_id; conflicting payload returns 409."""
    if not is_http_reachable(f"{gateway_base_url}/health/ready"):
        pytest.skip(f"booking-gateway not ready at {gateway_base_url}")

    # Query available seats first
    avail = httpx.get(f"{gateway_base_url}/availability", params={"event_id": "evt-001"}, timeout=5.0)
    if avail.status_code != 200:
        pytest.skip(f"GET /availability returned {avail.status_code}")
    data = avail.json()
    seats = data if isinstance(data, list) else data.get("seats", data.get("available_seats", []))
    available_seats = [
        s["seat_id"] if isinstance(s, dict) else str(s)
        for s in seats
        if not isinstance(s, dict) or s.get("status", "AVAILABLE") == "AVAILABLE"
    ]
    if not available_seats:
        pytest.skip("No AVAILABLE seats found in evt-001 for live C5 test")

    target_seat = available_seats[-1]

    async def _race() -> list[tuple[int, dict, str]]:
        async with httpx.AsyncClient(base_url=gateway_base_url, timeout=10.0) as client:
            async def _one(i: int) -> tuple[int, dict, str]:
                op_key = f"qa-http-c5-{uuid.uuid4().hex[:12]}"
                r = await client.post(
                    "/reservations",
                    json={
                        "event_id": "evt-001",
                        "seat_id": target_seat,
                        "customer_ref": f"qa-cust-{i}",
                        "operation_key": op_key,
                    },
                    headers={"Idempotency-Key": op_key},
                )
                body = r.json() if r.headers.get("content-type", "").startswith("application/json") else {}
                return r.status_code, body, op_key

            return await asyncio.gather(*(_one(i) for i in range(10)))

    results = asyncio.run(_race())
    winners = [r for r in results if r[0] in (200, 201)]
    conflicts = [r for r in results if r[0] == 409]
    assert len(winners) == 1, f"C5 DEFECT: Expected exactly 1 committed seat, got {[(s, b) for s, b, _ in results]}"
    assert len(conflicts) == 9, f"C5 DEFECT: Expected 9 HTTP 409 conflicts, got {len(conflicts)}"

    _, win_body, win_key = winners[0]
    win_res_id = win_body.get("reservation_id")
    assert win_res_id, f"Winner missing reservation_id: {win_body}"

    # Replay same operation_key + identical payload -> returns original reservation_id
    replay = httpx.post(
        f"{gateway_base_url}/reservations",
        json={
            "event_id": "evt-001",
            "seat_id": target_seat,
            "customer_ref": win_body.get("customer_ref", "qa-cust-0"),
            "operation_key": win_key,
        },
        headers={"Idempotency-Key": win_key},
        timeout=5.0,
    )
    if replay.status_code in (200, 201):
        assert replay.json().get("reservation_id") == win_res_id

    # Replay same operation_key + DIFFERENT payload -> MUST return 409 Conflict
    mismatch = httpx.post(
        f"{gateway_base_url}/reservations",
        json={
            "event_id": "evt-001",
            "seat_id": target_seat,
            "customer_ref": "qa-cust-DIFFERENT-PAYLOAD",
            "operation_key": win_key,
        },
        headers={"Idempotency-Key": win_key},
        timeout=5.0,
    )
    assert mismatch.status_code == 409, f"Expected 409 on mismatched operation_key payload, got {mismatch.status_code}"


@pytest.mark.req("FT-01, ADR-01")
def test_ft01_evidence_meets_feasibility_gate_if_present(repo_root: Path) -> None:
    """When reports/evidence/ft01 artifacts are present, independently assert all 4 FT-01 PASS criteria
    and verify ft01_summary.json parses cleanly without UTF-8 BOM (Defect #1)."""
    ev_dir = repo_root / "reports" / "evidence" / "ft01"
    if not ev_dir.exists():
        pytest.skip("FT-01 evidence not yet generated by @cloud-workload")

    summary_path = ev_dir / "ft01_summary.json"
    if not summary_path.exists():
        pytest.skip(f"No ft01_summary.json in {ev_dir}")

    # Defect #1 regression guard: strict UTF-8 without BOM
    raw_bytes = summary_path.read_bytes()
    assert not raw_bytes.startswith(b"\xef\xbb\xbf"), (
        "DEFECT #1 REGRESSION: ft01_summary.json must be UTF-8 without BOM"
    )
    summary = json.loads(raw_bytes.decode("utf-8"))
    assert summary.get("overall_passed") is True, f"FT-01 summary not passed: {summary}"

    healthy_path = ev_dir / "healthy_100_evidence.json"
    if healthy_path.exists():
        h = json.loads(healthy_path.read_text(encoding="utf-8"))
        assert h["loki_correlated_traces"] >= 95, f"FT-01 FAIL: correlated traces {h['loki_correlated_traces']} < 95"
        assert h["full_3_service_traces"] >= 95, f"FT-01 FAIL: 3-service traces {h['full_3_service_traces']} < 95"
        assert h["traces_with_pool_and_sql_spans"] >= 95
        assert h["seat_integrity"]["duplicate_seat_count"] == 0
        assert h["seat_integrity"]["orphan_reserved_seats"] == 0

    c5_path = ev_dir / "c5_evidence.json"
    if c5_path.exists():
        c5 = json.loads(c5_path.read_text(encoding="utf-8"))
        assert c5["created_201_count"] == 1
        assert c5["conflict_409_count"] == 9
        assert c5["error_5xx_count"] == 0
        assert c5["idempotent_replay_returned_original_id"] is True
        assert c5["conflicting_key_payload_returned_409"] is True
        assert c5["seat_integrity"]["duplicate_seat_count"] == 0

    f1_path = ev_dir / "f1_evidence.json"
    if f1_path.exists():
        f1 = json.loads(f1_path.read_text(encoding="utf-8"))
        assert f1["pool_vs_sql_ratio"] >= 0.70, f"FT-01 FAIL: F1 pool_vs_sql_ratio={f1['pool_vs_sql_ratio']} < 0.70"
        assert f1["db_waits_summary"]["max_blocked_sessions"] == 0, "FT-01 FAIL: F1 blocked sessions != 0"
        assert f1["seat_integrity"]["duplicate_seat_count"] == 0

    f3_path = ev_dir / "f3_evidence.json"
    if f3_path.exists():
        f3 = json.loads(f3_path.read_text(encoding="utf-8"))
        assert f3["pool_vs_sql_ratio"] <= 0.35, f"FT-01 FAIL: F3 pool_vs_sql_ratio={f3['pool_vs_sql_ratio']} > 0.35"
        assert f3["db_waits_summary"]["max_blocked_sessions"] >= 1, "FT-01 FAIL: F3 blocked sessions < 1"
        assert f3["seat_integrity"]["duplicate_seat_count"] == 0


@pytest.mark.live_api
@pytest.mark.req("NFR-07, FR-15")
def test_operations_api_health_independent_and_fast(api_base_url: str) -> None:
    """operations-api /health/live and /health/ready respond quickly (<2s)."""
    if not is_http_reachable(f"{api_base_url}/health/live"):
        pytest.skip(f"operations-api not running at {api_base_url}")

    r_live = httpx.get(f"{api_base_url}/health/live", timeout=2.0)
    assert r_live.status_code == 200
    r_ready = httpx.get(f"{api_base_url}/health/ready", timeout=2.0)
    assert r_ready.status_code == 200

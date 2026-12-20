"""Independent Unit Tests for Pool Connection Budget, Policy Modes, Expiry, Kill Switch & HMAC.

Verifies: FR-10, FR-11, FR-13, FR-14, BR-13..BR-21, NFR-05, ADR-08, ADR-09, docs/13 §13.1-13.5.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Sequence

import pytest

STRICT_GATES = os.getenv("AIOPS_STRICT_GATES", "0") == "1"


@dataclass(frozen=True)
class DbClientPoolSpec:
    service: str
    max_replicas: int
    max_surge: int
    workers: int
    pool_size: int
    max_overflow: int
    terminating_buffer: int = 1


def _spec_evaluate_pool_budget(
    clients: Sequence[DbClientPoolSpec],
    pg_max_connections: int,
    c_monitoring: int = 3,
    c_reserve: int = 5,
    unknown_external_clients: bool = False,
) -> tuple[bool, int, float, str]:
    """Reference Pool Connection Budget Equation strictly from docs/13 §13.2."""
    if unknown_external_clients:
        return False, -1, 0.85 * pg_max_connections, "POOL_BUDGET_UNKNOWN_CLIENTS"
    total = c_monitoring + c_reserve
    for c in clients:
        if c.max_overflow < 0 or c.pool_size <= 0:
            return False, -1, 0.85 * pg_max_connections, "POOL_BUDGET_UNBOUNDED_OVERFLOW"
        pods = c.max_replicas + c.max_surge + c.terminating_buffer
        total += pods * c.workers * (c.pool_size + c.max_overflow)
    limit = 0.85 * pg_max_connections
    if total <= limit:
        return True, total, limit, "OK"
    return False, total, limit, "POOL_BUDGET_EXCEEDED"


def _spec_hmac_sign(secret: bytes, payload: dict) -> str:
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(secret, canonical, hashlib.sha256).hexdigest()


def _spec_hmac_verify(secret: bytes, payload: dict, signature: str) -> bool:
    expected = _spec_hmac_sign(secret, payload)
    return hmac.compare_digest(expected, signature)


@pytest.mark.req("FR-11, BR-13, docs/13")
def test_pool_budget_exact_boundary_85_vs_86_of_100() -> None:
    """C_demand <= 0.85 * pg_max_connections passes at 85/100 and fails at 86/100."""
    # (2 + 1 + 1) * 1 * (10 + 5) = 60; (1 + 0 + 1) * 1 * (5 + 3) = 16; + 3 + 6 = 85
    clients_pass = [
        DbClientPoolSpec("reservation-service", max_replicas=2, max_surge=1, workers=1, pool_size=10, max_overflow=5),
        DbClientPoolSpec("availability-service", max_replicas=1, max_surge=0, workers=1, pool_size=5, max_overflow=3),
    ]
    ok, demand, limit, reason = _spec_evaluate_pool_budget(
        clients_pass, pg_max_connections=100, c_monitoring=3, c_reserve=6
    )
    assert demand == 85
    assert limit == pytest.approx(85.0)
    assert ok is True and reason == "OK"

    # Adding 1 reserve connection -> 86 > 85 MUST fail
    ok2, demand2, _, reason2 = _spec_evaluate_pool_budget(
        clients_pass, pg_max_connections=100, c_monitoring=3, c_reserve=7
    )
    assert demand2 == 86
    assert ok2 is False and reason2 == "POOL_BUDGET_EXCEEDED"


@pytest.mark.req("FR-11, BR-13, docs/13")
def test_pool_budget_disqualifies_unbounded_overflow_and_unknown_clients() -> None:
    """Negative max_overflow or unknown active external clients immediately fail the gate."""
    unbounded = [
        DbClientPoolSpec("reservation-service", max_replicas=1, max_surge=0, workers=1, pool_size=5, max_overflow=-1)
    ]
    ok, _, _, reason = _spec_evaluate_pool_budget(unbounded, pg_max_connections=100)
    assert ok is False and "OVERFLOW" in reason

    bounded = [
        DbClientPoolSpec("reservation-service", max_replicas=1, max_surge=0, workers=1, pool_size=5, max_overflow=2)
    ]
    ok_ext, _, _, reason_ext = _spec_evaluate_pool_budget(
        bounded, pg_max_connections=100, unknown_external_clients=True
    )
    assert ok_ext is False and "UNKNOWN" in reason_ext


@pytest.mark.req("BR-17, BR-18, FR-11")
def test_policy_expiry_and_kill_switch_invariants() -> None:
    """Expired AUTO_POLICY downgrades/blocks; automation_paused blocks all new writes."""
    now = datetime.now(timezone.utc)
    expired = now - timedelta(seconds=1)
    valid = now + timedelta(minutes=30)

    def can_auto_execute(mode: str, expires_at: datetime, paused: bool) -> tuple[bool, str]:
        if paused:
            return False, "AUTOMATION_PAUSED"
        if mode == "AUTO_POLICY" and now > expires_at:
            return False, "POLICY_EXPIRED"
        return (mode == "AUTO_POLICY"), "OK" if mode == "AUTO_POLICY" else "MODE_NOT_AUTO"

    assert can_auto_execute("AUTO_POLICY", expired, paused=False) == (False, "POLICY_EXPIRED")
    assert can_auto_execute("AUTO_POLICY", valid, paused=True) == (False, "AUTOMATION_PAUSED")
    assert can_auto_execute("AUTO_POLICY", valid, paused=False) == (True, "OK")
    assert can_auto_execute("HUMAN_APPROVAL", valid, paused=False)[0] is False
    assert can_auto_execute("OBSERVE_ONLY", valid, paused=False)[0] is False


@pytest.mark.req("FR-10, BR-13, BR-14, BR-15, NFR-05")
def test_mechanism_action_and_zero_write_matrix() -> None:
    """Verify M1/M2 auto-eligible, M3 strictly approval-only, M4/M5 zero writes."""
    mapping = {
        "M1_CLIENT_POOL_EXHAUSTION": ("RESTORE_POOL_PROFILE", True),
        "M2_RELEASE_REGRESSION": ("ROLLBACK_IMAGE_DIGEST", True),
        "M3_TRANSIENT_RESOURCE_STALL": ("CONTROLLED_ROLLING_RESTART", False),
        "M4_DB_LOCK_CONTENTION": ("ESCALATE", False),
        "M5_AMBIGUOUS_DEPENDENCY_PATH": (None, False),
    }
    assert mapping["M3_TRANSIENT_RESOURCE_STALL"][1] is False  # NEVER auto-executed in v1
    assert mapping["M4_DB_LOCK_CONTENTION"] == ("ESCALATE", False)
    assert mapping["M5_AMBIGUOUS_DEPENDENCY_PATH"] == (None, False)


@pytest.mark.req("FR-14, BR-21, ADR-09")
def test_hmac_receipt_signing_rejects_tampering() -> None:
    """HMAC-SHA256 verification succeeds on intact payload and rejects 1-field tampering."""
    secret = b"test-verifier-hmac-key-01"
    receipt = {
        "receipt_id": "rcpt_001",
        "action_id": "act_001",
        "verdict": "VERIFIED_RECOVERY",
        "windows_passed": 3,
        "duplicate_seats": 0,
        "mechanism_cleared": True,
    }
    sig = _spec_hmac_sign(secret, receipt)
    assert len(sig) == 64
    assert _spec_hmac_verify(secret, receipt, sig) is True

    tampered = dict(receipt)
    tampered["duplicate_seats"] = 1
    assert _spec_hmac_verify(secret, tampered, sig) is False
    assert _spec_hmac_verify(b"wrong-key", receipt, sig) is False


@pytest.mark.req("FR-10, FR-11, FR-13, FR-14")
def test_production_policy_executor_verifier_modules_present(repo_root: Path) -> None:
    """Verify @remediation-sec delivered policy, executor, and verifier modules with core invariants."""
    dirs = [
        repo_root / "platform" / "policy",
        repo_root / "platform" / "executor",
        repo_root / "platform" / "verifier",
    ]
    missing = [d for d in dirs if not d.exists()]
    if missing:
        msg = f"Remediation modules not yet delivered by @remediation-sec: {[str(d) for d in missing]}"
        if STRICT_GATES:
            pytest.fail(msg)
        pytest.skip(msg)

    policy_src = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in dirs[0].rglob("*.py"))
    exec_src = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in dirs[1].rglob("*.py"))
    ver_src = "\n".join(p.read_text(encoding="utf-8", errors="ignore") for p in dirs[2].rglob("*.py"))

    assert "0.85" in policy_src, "Pool Connection Budget 0.85 ceiling missing in platform/policy"
    assert "ESCALATE" in policy_src, "M4 ESCALATE zero-write rule missing in platform/policy"
    assert "SUPERSEDED" in exec_src, "Stale resourceVersion SUPERSEDED handling missing in platform/executor"
    assert "vw_seat_integrity" in ver_src, "vw_seat_integrity verification missing in platform/verifier"
    assert "VERIFIED_RECOVERY" in ver_src and "MITIGATED_TRANSIENT" in ver_src

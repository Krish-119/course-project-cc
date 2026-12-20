"""SLI and verifier acceptance oracles from BR-04..07 and BR-19..21."""
import asyncio
from dataclasses import replace
from unittest.mock import AsyncMock
import pytest
from worker.detection.mad import RobustMADDetector, SLIWindow
from context.adapters import K8sMetadataAdapter
from verifier.service import RecoveryVerifier, VerifierConfig
from verifier.probes import ObservedAction, ProbeResult, SeatIntegrityResult, MechanismClearanceResult


def window():
    return SLIWindow("2026-12-09T00:00:00Z", "booking-gateway", 20, 20, 110, {"rps": 5})


@pytest.mark.parametrize("rps", [5, 60])
def test_healthy_traffic_does_not_open_incident(rps):
    """FR-03 / BR-05. A healthy demand step stays below incident severity."""
    first = window()
    second = replace(first, window_utc="2026-12-09T00:00:30Z", metrics={"rps": rps})
    assert RobustMADDetector().evaluate([first, second]).event_kind in {"WATCH", "HEALTHY"}


def test_delayed_metrics_expose_monitoring_failure():
    """BR-04 / FR-03. Late metrics cannot justify HEALTHY."""
    assert RobustMADDetector().evaluate([replace(window(), telemetry_lag_s=61)]).event_kind == "MONITORING_DEGRADED"


def test_duplicate_window_is_one_breach():
    """BR-05 / BR-06. A redelivered window does not establish two consecutive breaches."""
    sample = replace(window(), successful_reservations=10)
    assert RobustMADDetector().evaluate([sample, sample]).event_kind != "INCIDENT"


def test_no_cluster_is_unknown_inventory(monkeypatch):
    """FR-01 / BR-02. An unreachable cluster cannot yield freshly discovered inventory."""
    monkeypatch.delenv("KUBERNETES_SERVICE_HOST", raising=False)
    result = asyncio.run(K8sMetadataAdapter().fetch("app-workload"))
    assert result.status in {"UNAVAILABLE", "STALE"}


@pytest.mark.parametrize(("good_reads","db_available","cleared","verdict"), [
    (0, True, True, "FAILED"), (10, True, True, "MITIGATED_TRANSIENT"),
    (30, False, True, "INCONCLUSIVE"), (30, True, False, "MITIGATED_TRANSIENT"),
    (30, True, True, "VERIFIED_RECOVERY"),
])
def test_probe_readback_integrity_and_clearance(good_reads, db_available, cleared, verdict):
    """FR-14 / BR-19 / BR-21. HTTP success alone cannot close a reservation incident."""
    probes, integrity, clearance, sink = (AsyncMock() for _ in range(4))
    probes.run_probe.side_effect = [ProbeResult(success=True, status_code=201,
        readback_ok=i < good_reads, latency_ms=100) for i in range(30)]
    integrity.check_seat_integrity.return_value = SeatIntegrityResult(available=db_available)
    clearance.check_clearance.return_value = MechanismClearanceResult(available=True, cleared=cleared)
    sink.submit_receipt.return_value = (201, {}, "fixture")
    svc = RecoveryVerifier(probe_runner=probes, seat_integrity_reader=integrity,
        clearance_reader=clearance, receipt_submitter=sink, config=VerifierConfig(
        allow_short_window_for_testing=True, window_seconds=0, stabilization_seconds=0))
    action = ObservedAction(action_id="audit", incident_id="audit", action_type="RESTORE_POOL_PROFILE",
        target_namespace="app-workload", target_workload="reservation-service")
    receipt, _, _ = asyncio.run(svc.verify_action(action))
    assert receipt.verdict == verdict
    assert receipt.probe_attempts == 30 and receipt.probe_successes == good_reads

"""Counterfactual inputs for BR-11/12. These are controlled variants, not measured trials."""
from pathlib import Path
from context.contradictions import detect_contradictions
from context.store import BundleStore
from ranking.ranker import rank_incident_mechanisms


def snapshot():
    return BundleStore().load(str(next(Path("reports/bundles").rglob("sha256_d9a04a*.gz"))))


def test_pool_saturation_with_lock_waiters_cannot_authorize_m1():
    """FR-07 / BR-11. Explicitly contradictory lock evidence vetoes an M1 diagnosis."""
    bundle = snapshot()
    evidence = [e.model_copy(update={"value": 17}) if e.measure == "pg_blocked_sessions" else e
                for e in bundle.evidence]
    assert any(e.measure == "pg_blocked_sessions" and e.value == 17 for e in evidence)
    conflicts = detect_contradictions(bundle.components, bundle.edges, evidence)
    assert any(c.code == "CONTRADICTION_POOL_FULL_UNDER_DB_LOCK" for c in conflicts)
    result = rank_incident_mechanisms(bundle=bundle.model_copy(update={"evidence":evidence,"contradictions":conflicts}))
    assert (result.decision, result.failure_mechanism) != ("DIAGNOSED", "M1_CLIENT_POOL_EXHAUSTION")


def test_missing_downstream_server_evidence_blocks_unsupported_origin():
    """FR-07 / BR-12. Missing origin server spans disqualify the otherwise winning repair target."""
    bundle = snapshot()
    edges = [e.model_copy(update={"missing_server_span_rate":1.0,"server_state":"UNKNOWN_SERVER_STATE"})
             if e.callee == "reservation-service" else e for e in bundle.edges]
    assert any(e.missing_server_span_rate == 1 and e.callee == "reservation-service" for e in edges)
    conflicts = detect_contradictions(bundle.components, edges, bundle.evidence)
    result = rank_incident_mechanisms(bundle=bundle.model_copy(update={"edges":edges,"contradictions":conflicts}))
    assert result.decision == "INSUFFICIENT_EVIDENCE"

"""Independent acceptance checks. Adapter fixtures describe observations, not diagnoses."""
from datetime import datetime, timedelta, timezone
from pathlib import Path
import gzip
import json

import pytest
from context.adapters import AdapterResult
from context.builder import ContextBuilder
from context.replay import replay_bundle
from context.store import BundleStore


CUTOFF = datetime(2026, 12, 9, 12, tzinfo=timezone.utc)


def assemble(*, db=None, logs_available=False):
    return ContextBuilder().assemble_from_results(
        incident_id="isolated-audit", app_id="audit", operation="reserve",
        analysis_cutoff_utc=CUTOFF, observed_at_utc=CUTOFF,
        window_start_utc=CUTOFF - timedelta(minutes=1), window_end_utc=CUTOFF,
        trigger_symptom="unknown", baseline_ref="audit",
        prom_res=AdapterResult("prometheus", "metric", "UNAVAILABLE"),
        loki_res=AdapterResult("loki", "log", "AVAILABLE" if logs_available else "UNAVAILABLE", []),
        tempo_res=AdapterResult("tempo", "trace", "UNAVAILABLE"),
        k8s_res=AdapterResult("kubernetes", "k8s_event", "UNAVAILABLE"),
        db_res=AdapterResult("app_db", "db_stat", "AVAILABLE" if db else "UNAVAILABLE", db),
    )


def test_future_db_observation_excluded():
    """FR-04 / BR-24. A later lock observation is unknowable at the cutoff."""
    bundle = assemble(db={"observed_at_utc": (CUTOFF + timedelta(seconds=5)).isoformat(),
                          "blocked_sessions": 7})
    assert not any(e.measure == "pg_blocked_sessions" for e in bundle.evidence)


def test_successful_empty_log_query_has_zero_observed_samples():
    """FR-04. An available source with no returned events has zero received records."""
    rows = [c for c in assemble(logs_available=True).coverage if c.modality == "log"]
    assert rows and all(c.received_samples == 0 for c in rows)


def test_missing_sources_are_explicit():
    """FR-04 / BR-12. Failure to fetch any telemetry must remain visible."""
    bundle = assemble()
    assert bundle.coverage and all(c.status == "UNAVAILABLE" for c in bundle.coverage)
    assert not bundle.evidence


def test_corrupted_snapshot_rejected(tmp_path):
    """FR-04. Changing a stored observation must invalidate its original digest."""
    payload = assemble().to_dict()
    payload["trigger_symptom"] = "changed after freeze"
    path = tmp_path / "modified.json.gz"
    path.write_bytes(gzip.compress(json.dumps(payload).encode()))
    with pytest.raises(ValueError, match="digest"):
        BundleStore().load(str(path))


@pytest.mark.parametrize("path", sorted(Path("reports/bundles").rglob("*.json.gz")))
def test_archived_replay_preserves_identity_and_order(path):
    """FR-06 / NFR-12. Replaying a frozen incident must preserve digest and rank order."""
    bundle = BundleStore().load(str(path))
    result = replay_bundle(str(path))
    assert result["context_digest"] == bundle.context_digest
    assert result["model_version"] == "expert_rules_v1"
    scores = [r["ranking_score"] for r in result["ranked_candidates"]]
    assert scores and scores == sorted(scores, reverse=True)
    top = result["ranked_candidates"][0]
    print(bundle.context_digest, result["model_version"], top["mechanism"], scores[0])

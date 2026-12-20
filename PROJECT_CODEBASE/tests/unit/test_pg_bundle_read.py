"""Focused unit tests for GET /api/v1/analyses/{analysis_id}/bundle with pg:// frozen evidence references."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import gzip
import json
from pathlib import Path
from typing import Any
import uuid

from fastapi.testclient import TestClient
import pytest

from api.deps import get_db
from api.main import create_app
from context.generalized_observer import build_evidence_snapshot_v2
from shared.config import get_settings
from shared.security import create_access_token
from tests.conftest import assert_standard_error_envelope


class _StubBundleDB:
    def __init__(self, users: dict[str, dict[str, Any]]) -> None:
        self.users = users
        self.analysis_runs: dict[str, dict[str, Any]] = {}
        self.evidence_snapshots: dict[str, dict[str, Any]] = {}

    async def fetchrow(self, query: str, *args: Any) -> dict[str, Any] | None:
        if "FROM users WHERE user_id" in query:
            return self.users.get(str(args[0]))
        if "FROM analysis_runs" in query:
            return self.analysis_runs.get(str(args[0]))
        if "FROM evidence_snapshots" in query:
            return self.evidence_snapshots.get(str(args[0]))
        return None


def _make_client_and_headers(
    monkeypatch: pytest.MonkeyPatch, bundle_dir: Path
) -> tuple[TestClient, _StubBundleDB, dict[str, str]]:
    monkeypatch.setenv("BUNDLE_LOCAL_DIR", str(bundle_dir))
    get_settings.cache_clear()
    settings = get_settings()

    viewer_id = str(uuid.uuid4())
    stub_db = _StubBundleDB(
        {
            viewer_id: {
                "user_id": viewer_id,
                "username": "viewer",
                "role": "VIEWER",
                "is_active": True,
            }
        }
    )
    app = create_app()
    app.dependency_overrides[get_db] = lambda: stub_db
    token = create_access_token(
        user_id=viewer_id,
        username="viewer",
        role="VIEWER",
        secret=settings.jwt_secret,
    )
    return TestClient(app, raise_server_exceptions=False), stub_db, {
        "Authorization": f"Bearer {token}"
    }


def _seed_worker_pg_analysis(
    stub_db: _StubBundleDB,
    *,
    app_id: str,
    entity_uid: str,
    measure: str,
    value: float,
) -> tuple[str, str, str]:
    now = datetime(2026, 12, 16, 11, 0, 0, tzinfo=timezone.utc)
    incident_id = str(uuid.uuid4())
    analysis_id = str(uuid.uuid4())
    snapshot_id = f"snap-obs-{app_id}-{analysis_id[:8]}"
    snap = build_evidence_snapshot_v2(
        snapshot_id=snapshot_id,
        incident_id=incident_id,
        application_id=app_id,
        cluster_id="cls-local-01",
        window_start_utc=now - timedelta(seconds=60),
        window_end_utc=now,
        analysis_cutoff_utc=now,
        source_health={"metrics": "AVAILABLE", "logs": "AVAILABLE", "traces": "AVAILABLE"},
        raw_items=[
            {
                "entity_uid": entity_uid,
                "source": "prometheus",
                "signal_type": "metric",
                "measure": measure,
                "unit": "zscore",
                "value": value,
                "event_time_utc": now,
                "observed_time_utc": now,
                "ingested_time_utc": now,
            }
        ],
    )
    stub_db.evidence_snapshots[snapshot_id] = {
        "snapshot_id": snap.snapshot_id,
        "incident_id": incident_id,
        "analysis_cutoff_utc": snap.analysis_cutoff_utc,
        "window_start_utc": snap.window_start_utc,
        "window_end_utc": snap.window_end_utc,
        "manifest_uri": None,
        "manifest_sha256": snap.manifest_sha256,
        "replay_class": snap.replay_class,
        "materialization_status": "DEGRADED_LOCAL_ONLY",
        "source_health_json": json.dumps(snap.source_health),
        "redaction_version": "redaction-v2",
        "clock_skew_ms": snap.clock_skew_ms,
        "evidence_items_json": json.dumps(
            [it.model_dump(mode="json") for it in snap.evidence_items]
        ),
    }
    stub_db.analysis_runs[analysis_id] = {
        "analysis_id": analysis_id,
        "incident_id": incident_id,
        "context_digest": f"sha256:{snap.manifest_sha256}  ",
        "bundle_s3_uri": f"pg://evidence_snapshots/{snap.snapshot_id}",
        "bundle_export_state": "EXPORTED",
        "contradictions_json": json.dumps(
            [c.model_dump(mode="json") for c in snap.evidence_conflicts]
        ),
    }
    return analysis_id, incident_id, snapshot_id


@pytest.mark.req("BR-11, docs/11")
def test_pg_bundle_read_valid_and_rbac_and_non_pg_preserved(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, stub_db, headers = _make_client_and_headers(monkeypatch, tmp_path)

    ana_seat, inc_seat, snap_seat = _seed_worker_pg_analysis(
        stub_db,
        app_id="seat-reservation",
        entity_uid="reservation-service",
        measure="pool_acquire_wait_z",
        value=3.4,
    )
    ana_order, inc_order, snap_order = _seed_worker_pg_analysis(
        stub_db,
        app_id="order-processor",
        entity_uid="order-processor",
        measure="queue_age_z",
        value=4.5,
    )

    # RBAC: unauthenticated request still returns 401
    unauth = client.get(f"/api/v1/analyses/{ana_seat}/bundle")
    assert unauth.status_code == 401
    assert_standard_error_envelope(unauth.json())

    # Valid reads for both generalized analyses with EXPORTED pg:// URIs
    for ana_id, inc_id, snap_id, expected_measure in (
        (ana_seat, inc_seat, snap_seat, "pool_acquire_wait_z"),
        (ana_order, inc_order, snap_order, "queue_age_z"),
    ):
        resp = client.get(f"/api/v1/analyses/{ana_id}/bundle", headers=headers)
        assert resp.status_code == 200, resp.text
        body = resp.json()
        assert body["schema_version"] == "evidence_snapshot_v2"
        assert body["analysis_id"] == ana_id
        assert body["incident_id"] == inc_id
        assert body["snapshot_id"] == snap_id
        assert body["bundle_uri"] == f"pg://evidence_snapshots/{snap_id}"
        assert body["bundle_export_state"] == "EXPORTED"
        assert body["context_digest"] == f"sha256:{body['manifest_sha256']}"
        assert body["source_health"]["metrics"] == "AVAILABLE"
        assert len(body["evidence_items"]) == 1
        assert body["evidence_items"][0]["measure"] == expected_measure

    # Non-pg local:// gzipped bundle behavior preserved
    local_ana = str(uuid.uuid4())
    local_bundle = {
        "schema_version": "1.0",
        "incident_id": str(uuid.uuid4()),
        "context_digest": "sha256:" + "a" * 64,
        "evidence": [],
    }
    gz_path = tmp_path / "legacy.json.gz"
    gz_path.write_bytes(gzip.compress(json.dumps(local_bundle).encode("utf-8")))
    stub_db.analysis_runs[local_ana] = {
        "analysis_id": local_ana,
        "incident_id": local_bundle["incident_id"],
        "context_digest": local_bundle["context_digest"],
        "bundle_s3_uri": "local://legacy.json.gz",
        "bundle_export_state": "EXPORTED",
        "contradictions_json": "[]",
    }
    local_resp = client.get(f"/api/v1/analyses/{local_ana}/bundle", headers=headers)
    assert local_resp.status_code == 200
    assert local_resp.json() == local_bundle

    # Non-pg missing file still returns 404 BUNDLE_NOT_FOUND
    missing_local_ana = str(uuid.uuid4())
    stub_db.analysis_runs[missing_local_ana] = {
        "analysis_id": missing_local_ana,
        "incident_id": str(uuid.uuid4()),
        "context_digest": "sha256:" + "b" * 64,
        "bundle_s3_uri": "local://missing.json.gz",
        "bundle_export_state": "EXPORTED",
        "contradictions_json": "[]",
    }
    miss_resp = client.get(f"/api/v1/analyses/{missing_local_ana}/bundle", headers=headers)
    assert miss_resp.status_code == 404
    assert miss_resp.json()["error"]["code"] == "BUNDLE_NOT_FOUND"
    assert_standard_error_envelope(miss_resp.json())


@pytest.mark.req("BR-11, docs/11")
def test_pg_bundle_read_rejects_missing_unexported_and_mismatch_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    client, stub_db, headers = _make_client_and_headers(monkeypatch, tmp_path)

    # 1. Non-existent analysis -> 404 ANALYSIS_NOT_FOUND
    r_no_ana = client.get(f"/api/v1/analyses/{uuid.uuid4()}/bundle", headers=headers)
    assert r_no_ana.status_code == 404
    assert r_no_ana.json()["error"]["code"] == "ANALYSIS_NOT_FOUND"

    # 2. PENDING / none pg URI -> 404 BUNDLE_NOT_FOUND
    ana_pending = str(uuid.uuid4())
    stub_db.analysis_runs[ana_pending] = {
        "analysis_id": ana_pending,
        "incident_id": str(uuid.uuid4()),
        "context_digest": "sha256:" + "0" * 64,
        "bundle_s3_uri": "pg://evidence_snapshots/none",
        "bundle_export_state": "PENDING",
        "contradictions_json": "[]",
    }
    r_pending = client.get(f"/api/v1/analyses/{ana_pending}/bundle", headers=headers)
    assert r_pending.status_code == 404
    assert r_pending.json()["error"]["code"] == "BUNDLE_NOT_FOUND"

    # 3. EXPORTED pg URI whose snapshot row is missing -> 404 BUNDLE_NOT_FOUND
    ana_missing_snap = str(uuid.uuid4())
    stub_db.analysis_runs[ana_missing_snap] = {
        "analysis_id": ana_missing_snap,
        "incident_id": str(uuid.uuid4()),
        "context_digest": "sha256:" + "c" * 64,
        "bundle_s3_uri": "pg://evidence_snapshots/snap-does-not-exist",
        "bundle_export_state": "EXPORTED",
        "contradictions_json": "[]",
    }
    r_miss_snap = client.get(f"/api/v1/analyses/{ana_missing_snap}/bundle", headers=headers)
    assert r_miss_snap.status_code == 404
    assert r_miss_snap.json()["error"]["code"] == "BUNDLE_NOT_FOUND"

    # 4. Incident binding mismatch -> 409 BUNDLE_INCIDENT_MISMATCH
    ana_inc_bad, _, snap_inc_bad = _seed_worker_pg_analysis(
        stub_db,
        app_id="seat-reservation",
        entity_uid="reservation-service",
        measure="pool_acquire_wait_z",
        value=3.4,
    )
    stub_db.evidence_snapshots[snap_inc_bad]["incident_id"] = str(uuid.uuid4())
    r_inc_bad = client.get(f"/api/v1/analyses/{ana_inc_bad}/bundle", headers=headers)
    assert r_inc_bad.status_code == 409
    assert r_inc_bad.json()["error"]["code"] == "BUNDLE_INCIDENT_MISMATCH"
    assert_standard_error_envelope(r_inc_bad.json())

    # 5. Digest binding mismatch -> 409 BUNDLE_DIGEST_MISMATCH
    ana_dig_bad, _, snap_dig_bad = _seed_worker_pg_analysis(
        stub_db,
        app_id="order-processor",
        entity_uid="order-processor",
        measure="queue_age_z",
        value=4.5,
    )
    stub_db.evidence_snapshots[snap_dig_bad]["manifest_sha256"] = "f" * 64
    r_dig_bad = client.get(f"/api/v1/analyses/{ana_dig_bad}/bundle", headers=headers)
    assert r_dig_bad.status_code == 409
    assert r_dig_bad.json()["error"]["code"] == "BUNDLE_DIGEST_MISMATCH"
    assert_standard_error_envelope(r_dig_bad.json())

    # 6. Unmaterialized snapshot status -> 409 BUNDLE_NOT_MATERIALIZED
    ana_mat_bad, _, snap_mat_bad = _seed_worker_pg_analysis(
        stub_db,
        app_id="seat-reservation",
        entity_uid="reservation-service",
        measure="pool_acquire_wait_z",
        value=2.1,
    )
    stub_db.evidence_snapshots[snap_mat_bad]["materialization_status"] = "FAILED"
    r_mat_bad = client.get(f"/api/v1/analyses/{ana_mat_bad}/bundle", headers=headers)
    assert r_mat_bad.status_code == 409
    assert r_mat_bad.json()["error"]["code"] == "BUNDLE_NOT_MATERIALIZED"

    # 7. Corrupt stored evidence payload -> 409 BUNDLE_INTEGRITY_MISMATCH
    ana_corrupt, _, snap_corrupt = _seed_worker_pg_analysis(
        stub_db,
        app_id="order-processor",
        entity_uid="order-processor",
        measure="queue_age_z",
        value=5.0,
    )
    stub_db.evidence_snapshots[snap_corrupt]["evidence_items_json"] = "null"
    r_corrupt = client.get(f"/api/v1/analyses/{ana_corrupt}/bundle", headers=headers)
    assert r_corrupt.status_code == 409
    assert r_corrupt.json()["error"]["code"] == "BUNDLE_INTEGRITY_MISMATCH"

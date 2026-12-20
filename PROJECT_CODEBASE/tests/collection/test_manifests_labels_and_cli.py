"""Focused tests for versioned manifests, isolated scenario labels, grouped splits, and CLI negative paths."""

from __future__ import annotations

import base64
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path

import httpx
import pytest

from experiments.collection.cli import build_parser, main, run_collection
from experiments.collection.labels import (
    ExternalEpisodeLabel,
    build_grouped_splits,
    load_isolated_labels,
    record_isolated_label,
)
from experiments.collection.manifest import verify_manifest_digests
from experiments.evaluator.leakage_audit import scan_bundle_for_leakage


def _write_private_kubeconfig(path: Path) -> Path:
    b64 = lambda s: base64.b64encode(s.encode("utf-8")).decode("ascii")
    path.write_text(
        f"""
apiVersion: v1
kind: Config
current-context: kind-local
clusters:
  - name: kind-local
    cluster:
      server: https://127.0.0.1:6443
      insecure-skip-tls-verify: true
contexts:
  - name: kind-local
    context:
      cluster: kind-local
      user: ro
users:
  - name: ro
    user:
      token: unit-test-token
      client-certificate-data: {b64("CERT")}
      client-key-data: {b64("KEY")}
""",
        encoding="utf-8",
    )
    return path


@pytest.mark.req("FR-19, BR-24, docs/14 §14.3")
@pytest.mark.parametrize(
    "category,extra",
    [
        ("baseline", {}),
        ("surge", {}),
        ("representative_degraded", {"fault_labels": ["RES-01"], "target_components": ["reservation-service"]}),
        ("concurrent", {"fault_labels": ["RES-01", "DB-02"], "target_components": ["reservation-service", "app-postgres"]}),
        ("unknown", {"unknown_reason": "missing_server_spans"}),
        ("lookalike", {"fault_labels": ["RES-01"], "target_components": ["reservation-service"], "decoy_components": ["availability-service"], "lookalike_of": "RES-02"}),
    ],
)
def test_external_label_supports_all_six_scenario_categories(category: str, extra: dict[str, object]) -> None:
    now = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    lbl = ExternalEpisodeLabel(
        run_id=f"run-{category}",
        group_id=f"grp-{category}",
        scenario_category=category,  # type: ignore[arg-type]
        manifest_sha256="a" * 64,
        window_start_utc=now - timedelta(minutes=2),
        window_end_utc=now,
        analysis_cutoff_utc=now,
        **extra,
    )
    assert lbl.scenario_category == category


@pytest.mark.req("FR-19, BR-24")
@pytest.mark.parametrize(
    "category,extra",
    [
        ("baseline", {"fault_labels": ["RES-01"]}),
        ("surge", {"fault_labels": ["DB-01"]}),
        ("representative_degraded", {"fault_labels": ["RES-01"], "target_components": []}),
        ("concurrent", {"fault_labels": ["RES-01"], "target_components": ["reservation-service"]}),
        ("unknown", {"unknown_reason": ""}),
        ("lookalike", {"fault_labels": ["RES-01"]}),
    ],
)
def test_external_label_negative_validation(category: str, extra: dict[str, object]) -> None:
    now = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    with pytest.raises(ValueError):
        ExternalEpisodeLabel(
            run_id="bad-run",
            group_id="bad-grp",
            scenario_category=category,  # type: ignore[arg-type]
            manifest_sha256="b" * 64,
            window_start_utc=now - timedelta(minutes=2),
            window_end_utc=now,
            analysis_cutoff_utc=now,
            **extra,
        )


@pytest.mark.req("FR-19, BR-24, docs/14 §14.3")
def test_grouped_splits_keep_same_group_together_and_reject_collisions(tmp_path: Path) -> None:
    now = datetime(2026, 12, 16, 12, 0, 0, tzinfo=timezone.utc)
    labels_dir = tmp_path / "labels"

    for i in range(1, 7):
        # Two windows/runs per group for groups g1..g3, plus singleton groups
        gid = f"g{(i + 1) // 2}"
        lbl = ExternalEpisodeLabel(
            run_id=f"run-{i}",
            group_id=gid,
            scenario_category="baseline",
            manifest_sha256="c" * 64,
            window_start_utc=now - timedelta(minutes=2),
            window_end_utc=now,
            analysis_cutoff_utc=now,
        )
        record_isolated_label(labels_dir, lbl)

    loaded = load_isolated_labels(labels_dir)
    assert len(loaded) == 6

    splits = build_grouped_splits(labels_dir, seed=42)
    assert splits["disjoint_verified"] is True
    for gid in ("g1", "g2", "g3"):
        assigned = [sp for sp, data in splits["splits"].items() if gid in data["groups"]]
        assert len(assigned) == 1

    # Collision on same group_id must raise ValueError
    with pytest.raises(ValueError, match="Group split collision"):
        build_grouped_splits(labels_dir, explicit_splits={"run-1": "train", "run-2": "blind_test"})


@pytest.mark.req("FR-08, FR-19, BR-24, OBS-01")
@pytest.mark.asyncio
async def test_cli_run_collection_writes_blinded_manifests_isolated_labels_and_detects_tampering(tmp_path: Path) -> None:
    kc_path = _write_private_kubeconfig(tmp_path / "private.kubeconfig")
    out_dir = tmp_path / "out"

    parser = build_parser()
    args = parser.parse_args(
        [
            "--run-id", "run-healthy-01",
            "--group-id", "grp-healthy-01",
            "--output-dir", str(out_dir),
            "--gateway-url", "http://127.0.0.1:18001",
            "--order-url", "http://127.0.0.1:8010",
            "--prometheus-url", "http://127.0.0.1:9090",
            "--loki-url", "http://127.0.0.1:3100",
            "--tempo-url", "http://127.0.0.1:3200",
            "--kubeconfig", str(kc_path),
            "--seat-requests", "2",
            "--order-requests", "2",
            "--flush-wait-s", "0.0",
            "--scenario-category", "baseline",
            "--notes", "fixture run",
        ]
    )

    def ok_traffic(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/availability":
            return httpx.Response(200, json={"seats": []})
        if req.url.path == "/reservations":
            return httpx.Response(201, json={"reservation_id": "r1"})
        if req.url.path == "/orders":
            return httpx.Response(202, json={"order_id": "o1"})
        if req.url.path == "/orders/stats":
            return httpx.Response(200, json={"queue_depth": 0})
        return httpx.Response(404)

    # Simulate Prometheus/Loki/Tempo down while K8s responds -> honest UNAVAILABLE reporting
    def down_obs(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(503, text="unavailable")

    def k8s_min(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/pods"):
            return httpx.Response(200, json={"items": [{"metadata": {"name": "gw-1", "uid": "p1"}, "spec": {}, "status": {"containerStatuses": [{"ready": True, "restartCount": 0}]}}]})
        return httpx.Response(200, json={"items": []})

    summary = await run_collection(
        args,
        traffic_transport=httpx.MockTransport(ok_traffic),
        source_transports={
            "prometheus": httpx.MockTransport(down_obs),
            "loki": httpx.MockTransport(down_obs),
            "tempo": httpx.MockTransport(down_obs),
            "kubernetes": httpx.MockTransport(k8s_min),
        },
    )

    assert summary["unavailable_sources"] == ["logs", "metrics", "traces"]
    manifest_path = Path(summary["manifest_path"])
    assert verify_manifest_digests(manifest_path)["valid"] is True

    # Telemetry directory MUST contain zero ground-truth labels
    for json_file in (out_dir / "telemetry").rglob("*.json"):
        data = json.loads(json_file.read_text(encoding="utf-8"))
        assert scan_bundle_for_leakage(data) == []
        assert "scenario_category" not in data
        assert "fault_labels" not in data

    # Labels directory MUST contain the isolated external label & grouped split
    assert Path(summary["labels_path"]).is_file()
    assert Path(summary["splits_path"]).is_file()

    # Tampering an artifact breaks digest verification
    prom_file = manifest_path.parent / "prometheus.json"
    prom_file.write_text('{"tampered": true}', encoding="utf-8")
    tamper_check = verify_manifest_digests(manifest_path)
    assert tamper_check["valid"] is False
    assert any("Digest mismatch" in e for e in tamper_check["errors"])


@pytest.mark.req("FR-08, BR-24")
def test_cli_main_negative_exit_codes(tmp_path: Path) -> None:
    # Missing kubeconfig / non-loopback URL -> exit code 2
    rc_missing = main(
        [
            "--gateway-url", "http://127.0.0.1:18001",
            "--order-url", "http://127.0.0.1:8010",
            "--prometheus-url", "http://127.0.0.1:9090",
            "--loki-url", "http://127.0.0.1:3100",
            "--tempo-url", "http://127.0.0.1:3200",
            "--scenario-category", "baseline",
        ]
    )
    assert rc_missing == 2

    rc_non_loopback = main(
        [
            "--gateway-url", "http://10.0.0.99:18001",
            "--order-url", "http://127.0.0.1:8010",
            "--prometheus-url", "http://127.0.0.1:9090",
            "--loki-url", "http://127.0.0.1:3100",
            "--tempo-url", "http://127.0.0.1:3200",
            "--kubeconfig", str(tmp_path / "missing.kc"),
            "--scenario-category", "baseline",
        ]
    )
    assert rc_non_loopback == 2

    rc_bad_manifest = main(["--verify-manifest", str(tmp_path / "nonexistent.json")])
    assert rc_bad_manifest == 1

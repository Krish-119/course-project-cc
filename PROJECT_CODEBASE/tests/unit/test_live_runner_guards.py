"""Offline unit tests for safety, preservation, and completeness guards in verify_live_package2_3.py."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
from typing import Any

import httpx
import pytest

from scripts.validation import verify_live_package2_3 as runner


def _make_deployment(env_vars: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "spec": {
            "template": {
                "spec": {
                    "containers": [
                        {"name": "order-processor", "env": [dict(v) for v in env_vars]},
                    ]
                }
            }
        }
    }


def _valid_attribution(
    *,
    incident_id: str,
    job_id: str = "job-verify-1",
    attribution_id: str = "attr-fresh-1",
    attribution_class: str = "FAULT_EXPIRED_OR_TEST_CLEANUP",
    verdict: str = "VERIFIED_RECOVERY",
    observed_windows_count: int = 3,
    metrics_windows_count: int = 3,
    observed_at_utc: datetime | None = None,
    created_at_utc: datetime | None = None,
    checks: dict[str, bool] | None = None,
    cleared: bool = True,
    integrity: bool = True,
) -> dict[str, Any]:
    now = datetime.now(timezone.utc) + timedelta(seconds=5)
    obs_ts = (observed_at_utc or now).isoformat()
    crt_ts = (created_at_utc or now).isoformat()
    chk = checks or {name: True for name in runner.REQUIRED_RECOVERY_CHECKS}
    return {
        "attribution_id": attribution_id,
        "incident_id": incident_id,
        "attribution_class": attribution_class,
        "created_at_utc": crt_ts,
        "supporting_records_json": {
            "job_id": job_id,
            "incident_id": incident_id,
            "verdict": verdict,
            "attribution": attribution_class,
            "safe_to_close": verdict == "VERIFIED_RECOVERY",
            "checks": chk,
            "evidence": {
                "observed_at_utc": obs_ts,
                "observed_windows": [{"window": i + 1} for i in range(observed_windows_count)],
                "independent_metrics": {
                    "windows": [{"attempts": 25, "success": 25, "p95": 12.0} for _ in range(metrics_windows_count)],
                    "cleared": cleared,
                    "integrity": integrity,
                },
            },
        },
    }


class _FakeClusterState:
    def __init__(
        self,
        *,
        initial_incidents: list[dict[str, Any]] | None = None,
        initial_env: list[dict[str, Any]] | None = None,
        initial_mode: dict[str, Any] | None = None,
        test_endpoint_enabled: bool = True,
        diagnosis_decision: str = "DIAGNOSED",
        diagnosis_mechanism: str = "TRF-03",
        diagnosis_component: str = "order-processor",
        mutate_env_on_rollback: bool = False,
        fail_rollback_mode: bool = False,
        recovery_attr_override: dict[str, Any] | None = None,
        include_recovery_attr: bool = True,
        timeline_job_id: str = "job-verify-1",
    ) -> None:
        self.incidents: list[dict[str, Any]] = list(initial_incidents or [])
        self.transition_calls: list[str] = []
        self.env_vars: list[dict[str, Any]] = list(
            initial_env
            if initial_env is not None
            else [
                {"name": "ALLOW_FAULT_INJECTION", "value": "true"},
                {"name": "AIOPS_SECONDARY_TEST_MODE", "value": "true"},
            ]
        )
        self.initial_env_snapshot = [dict(x) for x in self.env_vars]
        self.mode: dict[str, Any] = dict(
            initial_mode if initial_mode is not None else {"consumer_paused": False, "dns_fault": False, "cpu_burn_ms": 0}
        )
        self.mode_history: list[dict[str, Any]] = []
        self.test_endpoint_enabled = test_endpoint_enabled
        self.diagnosis_decision = diagnosis_decision
        self.diagnosis_mechanism = diagnosis_mechanism
        self.diagnosis_component = diagnosis_component
        self.mutate_env_on_rollback = mutate_env_on_rollback
        self.fail_rollback_mode = fail_rollback_mode
        self.recovery_attr_override = recovery_attr_override
        self.include_recovery_attr = include_recovery_attr
        self.timeline_job_id = timeline_job_id
        self.trf03_incident_id = "inc-trf03-new"
        self.analysis_id = "ana-trf03-1"
        self.collection_calls = 0

    def build_api_client(self) -> httpx.Client:
        state = self

        def handler(request: httpx.Request) -> httpx.Response:
            path = request.url.path
            if path == "/api/v1/auth/login":
                body = json.loads(request.content.decode())
                user = body["username"]
                return httpx.Response(200, json={"access_token": f"tok-{user}", "csrf_token": f"csrf-{user}"})
            if path == "/api/v1/safety/status":
                return httpx.Response(200, json={"operational_dispatch": "DISABLED"})
            if path == "/api/v1/platform/overview":
                return httpx.Response(
                    200,
                    json={
                        "telemetry_sources": [
                            {"source_id": s, "availability": "AVAILABLE"}
                            for s in ("app-db-ro", "loki-local", "prometheus-local", "tempo-local")
                        ]
                    },
                )
            if path == "/api/v1/registries/capabilities":
                return httpx.Response(200, json={"shadow_candidates": {"hist_gradient_boosting": {"enabled": True}}})
            if path == "/api/v1/recovery-attributions":
                return httpx.Response(200, json={"attributions": [{"attribution_id": "attr-old-1"}]})
            if path == "/api/v1/audit-events":
                tok = request.headers.get("Authorization", "")
                if tok == "Bearer tok-admin":
                    return httpx.Response(200, json={"events": []})
                return httpx.Response(403, json={"error": "FORBIDDEN"})
            if path == "/api/v1/incidents":
                app_id = request.url.params.get("app_id")
                items = [i for i in state.incidents if not app_id or i.get("app_id") == app_id]
                return httpx.Response(200, json={"items": items, "next_cursor": None})
            if path.endswith("/transition"):
                state.transition_calls.append(path)
                return httpx.Response(200, json={"status": "CLOSED"})
            if path == f"/api/v1/incidents/{state.trf03_incident_id}":
                inc = next(i for i in state.incidents if i["incident_id"] == state.trf03_incident_id)
                return httpx.Response(200, json={**inc, "latest_analysis": {"analysis_id": state.analysis_id}})
            if path == f"/api/v1/analyses/{state.analysis_id}":
                return httpx.Response(
                    200,
                    json={
                        "analysis_id": state.analysis_id,
                        "incident_id": state.trf03_incident_id,
                        "decision": state.diagnosis_decision,
                        "duration_ms": 120,
                        "model_version_id": "generalized_ml_v2",
                        "causal_chain": {
                            "failure_mechanism": state.diagnosis_mechanism,
                            "originating_component": state.diagnosis_component,
                        },
                    },
                )
            if path == "/api/v1/recommendations":
                return httpx.Response(
                    200,
                    json={
                        "recommendations": [
                            {
                                "recommendation_id": "rec-1",
                                "incident_id": state.trf03_incident_id,
                                "proposed_diff_json": {"catalogue_id": "TRF-03"},
                            }
                        ]
                    },
                )
            if path == f"/api/v1/incidents/{state.trf03_incident_id}/timeline":
                attrs: list[dict[str, Any]] = []
                events: list[dict[str, Any]] = []
                if state.include_recovery_attr:
                    attr = state.recovery_attr_override or _valid_attribution(
                        incident_id=state.trf03_incident_id,
                        job_id=state.timeline_job_id,
                    )
                    attrs.append(attr)
                    events.append(
                        {
                            "event_type": "RECOVERY_VERIFIED_V2",
                            "payload_json": {
                                "job_id": state.timeline_job_id,
                                "verdict": (attr.get("supporting_records_json") or {}).get("verdict"),
                            },
                        }
                    )
                return httpx.Response(200, json={"timeline": events, "recovery_attributions": attrs})
            raise AssertionError(f"Unexpected API path: {path}")

        return httpx.Client(base_url="http://console.test", transport=httpx.MockTransport(handler))

    def build_traffic_client(self) -> httpx.Client:
        state = self

        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.host == "gw.test" and request.url.path == "/availability":
                return httpx.Response(200, json={"event_id": "evt-001", "available_seats": ["A1"], "available_count": 1})
            if request.url.host == "order.test" and request.url.path == "/orders/stats":
                return httpx.Response(200, json={"service": "order-processor", "mode": dict(state.mode)})
            if request.url.host == "order.test" and request.url.path == "/orders":
                return httpx.Response(202, json={"status": "QUEUED"})
            if request.url.host == "order.test" and request.url.path == "/_test/fault-mode":
                if not state.test_endpoint_enabled:
                    return httpx.Response(403, json={"error": "TEST_MODE_DISABLED"})
                payload = json.loads(request.content.decode())
                state.mode_history.append(dict(payload))
                if payload.get("consumer_paused") is False and state.fail_rollback_mode:
                    # Simulate failed rollback leaving consumer_paused stuck True
                    return httpx.Response(200, json={"simulated": True, "mode": dict(state.mode)})
                state.mode = dict(payload)
                return httpx.Response(200, json={"simulated": True, "mode": dict(state.mode)})
            raise AssertionError(f"Unexpected traffic request: {request.url}")

        return httpx.Client(transport=httpx.MockTransport(handler))

    def get_deployment(self, namespace: str, name: str) -> dict[str, Any]:
        assert namespace == "app-workload" and name == "order-processor"
        if self.mutate_env_on_rollback and len(self.mode_history) >= 3:
            # Simulate stripped env var on second inspection
            return _make_deployment([e for e in self.env_vars if e["name"] != "AIOPS_SECONDARY_TEST_MODE"])
        return _make_deployment(self.env_vars)

    def run_collection(self, args: list[str]) -> dict[str, Any]:
        self.collection_calls += 1
        if "--fault-label" in args and args[args.index("--fault-label") + 1] == "TRF-03":
            self.incidents.append(
                {
                    "incident_id": self.trf03_incident_id,
                    "app_id": "order-processor",
                    "status": "ACTION_PENDING",
                    "created_at_utc": (datetime.now(timezone.utc) + timedelta(seconds=1)).isoformat(),
                }
            )
        return {
            "run_id": f"run-{self.collection_calls}",
            "manifest_sha256": f"sha-{self.collection_calls}",
            "source_health": {"metrics": "AVAILABLE"},
        }


def _run_with_state(
    state: _FakeClusterState,
    tmp_path: Path,
    *,
    cluster_name: str = "aiops-course-local",
    verify_owner_fn: Any = lambda: None,
    ui_report: dict[str, Any] | None = None,
) -> tuple[int, dict[str, Any]]:
    default_ui = {"passed": True, "routes_verified": ["/"], "console_errors": [], "checks": {"operator_logged_in": True}}
    with state.build_api_client() as api_client:
        return runner.run_verification_with_deps(
            cluster_name=cluster_name,
            verify_owner_fn=verify_owner_fn,
            api_client=api_client,
            gw_url="http://gw.test",
            order_url="http://order.test",
            prom_url="http://prom.test",
            loki_url="http://loki.test",
            tempo_url="http://tempo.test",
            traffic_client_factory=state.build_traffic_client,
            get_deployment_fn=state.get_deployment,
            run_collection_fn=state.run_collection,
            run_e2e_fn=lambda **_: ui_report if ui_report is not None else default_ui,
            op_user="operator",
            op_pass="op",
            adm_user="admin",
            adm_pass="adm",
            view_user="viewer",
            view_pass="vw",
            console_url="http://console.test",
            out_dir=tmp_path,
            sleep_fn=lambda _: None,
            diagnosis_timeout_s=2.0,
            recovery_timeout_s=0.2,
        )


def test_preserves_unrelated_open_incidents_and_never_overwrites_historical_evidence(tmp_path: Path) -> None:
    historical = tmp_path / "package2_3_live_evidence.json"
    historical.write_text('{"historical": true}', encoding="utf-8")

    state = _FakeClusterState(
        initial_incidents=[
            {"incident_id": "inc-seat-open", "app_id": "seat-reservation", "status": "ACTION_PENDING"},
            {"incident_id": "inc-order-closed", "app_id": "order-processor", "status": "RESOLVED_VERIFIED"},
        ],
        initial_mode={"consumer_paused": False, "dns_fault": False, "cpu_burn_ms": 25},
    )
    code, ev = _run_with_state(state, tmp_path)

    assert code == 0
    assert ev["complete"] is True
    assert ev["status"] == "COMPLETE"
    assert state.transition_calls == []
    assert ev["guards"]["existing_incidents"]["total_preserved"] == 2
    assert ev["order_processor_trf03"]["rollback_verified"] is True
    assert ev["order_processor_trf03"]["restored_mode"] == {"consumer_paused": False, "dns_fault": False, "cpu_burn_ms": 25}
    assert ev["order_processor_trf03"]["deployment_env_preserved"] is True
    assert state.mode == {"consumer_paused": False, "dns_fault": False, "cpu_burn_ms": 25}
    assert json.loads(historical.read_text(encoding="utf-8")) == {"historical": True}
    written = Path(ev["evidence_path"])
    assert written != historical and written.is_file()


def test_fails_clearly_on_conflicting_open_order_episode_without_closing(tmp_path: Path) -> None:
    state = _FakeClusterState(
        initial_incidents=[{"incident_id": "inc-order-open", "app_id": "order-processor", "status": "ACTION_PENDING"}]
    )
    code, ev = _run_with_state(state, tmp_path)

    assert code == 1
    assert ev["complete"] is False
    assert ev["status"] == "REFUSED"
    assert state.transition_calls == []
    assert state.mode_history == []
    assert "inc-order-open" in ev["errors"][0]
    assert Path(ev["evidence_path"]).is_file()


@pytest.mark.parametrize(
    ("cluster_name", "owner_err"),
    [
        ("other-cluster", None),
        ("aiops-course-local", SystemExit("Cluster identity differs from the project record.")),
    ],
)
def test_refuses_outside_owned_local_profile(tmp_path: Path, cluster_name: str, owner_err: BaseException | None) -> None:
    state = _FakeClusterState()

    def _verify() -> None:
        if owner_err is not None:
            raise owner_err

    code, ev = _run_with_state(state, tmp_path, cluster_name=cluster_name, verify_owner_fn=_verify)

    assert code == 1
    assert ev["status"] == "REFUSED"
    assert state.mode_history == []
    assert Path(ev["evidence_path"]).is_file()


def test_refuses_when_test_endpoint_not_already_enabled_in_env_or_runtime(tmp_path: Path) -> None:
    no_env_state = _FakeClusterState(initial_env=[{"name": "LOG_LEVEL", "value": "INFO"}])
    code1, ev1 = _run_with_state(no_env_state, tmp_path)
    assert code1 == 1 and ev1["status"] == "REFUSED"
    assert no_env_state.mode_history == []

    disabled_rt_state = _FakeClusterState(test_endpoint_enabled=False)
    code2, ev2 = _run_with_state(disabled_rt_state, tmp_path)
    assert code2 == 1 and ev2["status"] == "REFUSED"
    assert disabled_rt_state.mode_history == []


def test_detects_deployment_env_strip_and_fault_mode_rollback_failure(tmp_path: Path) -> None:
    stripped_env_state = _FakeClusterState(mutate_env_on_rollback=True)
    code1, ev1 = _run_with_state(stripped_env_state, tmp_path)
    assert code1 == 1
    assert ev1["order_processor_trf03"]["deployment_env_preserved"] is False
    assert ev1["order_processor_trf03"]["rollback_verified"] is False

    bad_rb_state = _FakeClusterState(fail_rollback_mode=True)
    code2, ev2 = _run_with_state(bad_rb_state, tmp_path)
    assert code2 == 1
    assert ev2["order_processor_trf03"]["rollback_verified"] is False


def test_requires_real_trf03_diagnosis_and_ui_pass(tmp_path: Path) -> None:
    wrong_diag = _FakeClusterState(diagnosis_mechanism="DB-01")
    code1, ev1 = _run_with_state(wrong_diag, tmp_path)
    assert code1 == 1 and ev1["complete"] is False
    # Rollback still executed cleanly even after diagnosis gate failure
    assert wrong_diag.mode == {"consumer_paused": False, "dns_fault": False, "cpu_burn_ms": 0}

    bad_ui = _FakeClusterState()
    code2, ev2 = _run_with_state(bad_ui, tmp_path, ui_report={"passed": False, "console_errors": ["TypeError"]})
    assert code2 == 1 and ev2["complete"] is False


def test_missing_recovery_is_incomplete_nonzero_with_evidence(tmp_path: Path) -> None:
    state = _FakeClusterState(include_recovery_attr=False)
    code, ev = _run_with_state(state, tmp_path)

    assert code == 1
    assert ev["complete"] is False
    assert ev["status"] == "INCOMPLETE"
    assert "independent_recovery" in ev["missing_results"]
    assert ev["order_processor_trf03"]["independent_recovery"] is None
    assert Path(ev["evidence_path"]).is_file()


@pytest.mark.parametrize(
    "bad_attribution",
    [
        "SPONTANEOUS_RECOVERY",
        "AIOPS_ACTION_ASSOCIATED_RECOVERY",
        "AIOPS_ACTION_CAUSALLY_SUPPORTED_IN_EXPERIMENT",
    ],
)
def test_rejects_misattribution_of_test_cleanup_to_spontaneous_or_aiops(
    tmp_path: Path, bad_attribution: str
) -> None:
    attr = _valid_attribution(incident_id="inc-trf03-new", attribution_class=bad_attribution)
    state = _FakeClusterState(recovery_attr_override=attr)
    code, ev = _run_with_state(state, tmp_path)

    assert code == 1
    assert ev["complete"] is False
    assert "misattributed" in ev["errors"][0]


def test_rejects_unbound_stale_or_non_three_window_recovery_attribution(tmp_path: Path) -> None:
    past = datetime.now(timezone.utc) - timedelta(minutes=10)
    cases = [
        _valid_attribution(incident_id="inc-trf03-new", observed_windows_count=2),
        _valid_attribution(incident_id="inc-trf03-new", metrics_windows_count=1),
        _valid_attribution(incident_id="inc-trf03-new", job_id=""),
        _valid_attribution(incident_id="inc-trf03-new", job_id="job-different"),
        _valid_attribution(incident_id="inc-trf03-new", observed_at_utc=past),
    ]
    for bad_attr in cases:
        state = _FakeClusterState(recovery_attr_override=bad_attr)
        code, ev = _run_with_state(state, tmp_path)
        assert code == 1
        assert ev["complete"] is False

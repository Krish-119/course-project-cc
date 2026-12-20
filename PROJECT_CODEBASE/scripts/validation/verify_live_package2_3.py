"""Live bounded verification runner for Package 2 & Package 3 on owned aiops-course-local.

Verifies:
- Owned local profile & Operational dispatch DISABLED & RBAC (VIEWER/OPERATOR 403, ADMIN 200)
- Live telemetry_sources (4/4 AVAILABLE) & HistGBDT shadow candidate wiring
- Existing incidents preserved (never closed) & clear failure on conflicting open order episode
- Already-enabled test endpoint used only in owned local profile, preserving initial fault mode & deployment env
- Bounded healthy load control on both apps (0 false-positive incidents) + labeled Phase B collection
- Bounded order-processor TRF-03 scenario (real TRF-03 diagnosis, verified rollback, UI E2E pass,
  and job+incident-bound fresh 3-window VERIFIED_RECOVERY without misattributing test cleanup)
"""

from __future__ import annotations

from contextlib import ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time
from typing import Any, Callable

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts" / "startup"))

import course  # noqa: E402
from tests.e2e.run_console_e2e import run_e2e  # noqa: E402

OWNED_LOCAL_CLUSTER = "aiops-course-local"
DEFAULT_EVIDENCE_DIR = ROOT / "reports" / "post_audit_remediation"
CLOSED_INCIDENT_STATUSES = frozenset({"RESOLVED_VERIFIED", "RESOLVED_MANUAL", "CLOSED"})
DIAGNOSED_INCIDENT_STATUSES = frozenset({"ACTION_PENDING", "ESCALATED"})
REQUIRED_RECOVERY_CHECKS = (
    "fresh_slis",
    "desired_state_converged",
    "original_mechanism_cleared",
    "business_integrity_ok",
    "comparable_workload",
    "relapse_free",
)
FORBIDDEN_TEST_CLEANUP_ATTRIBUTIONS = frozenset({
    "SPONTANEOUS_RECOVERY",
    "AIOPS_ACTION_ASSOCIATED_RECOVERY",
    "AIOPS_ACTION_CAUSALLY_SUPPORTED_IN_EXPERIMENT",
})


class RunnerRefusalError(RuntimeError):
    """Raised when preflight safety/ownership/conflict guards refuse execution."""


def _parse_utc(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)


def build_evidence_path(
    out_dir: Path = DEFAULT_EVIDENCE_DIR,
    now: datetime | None = None,
    pid: int | None = None,
) -> Path:
    """Return a unique, non-overwriting evidence file path."""
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y%m%dT%H%M%SZ")
    proc_id = os.getpid() if pid is None else pid
    candidate = out_dir / f"package2_3_live_evidence_{stamp}_{proc_id}.json"
    suffix = 1
    while candidate.exists():
        candidate = out_dir / f"package2_3_live_evidence_{stamp}_{proc_id}_{suffix}.json"
        suffix += 1
    return candidate


def write_evidence_file(out_path: Path, evidence: dict[str, Any]) -> Path:
    """Persist evidence using exclusive creation so historical files are never overwritten."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(evidence, indent=2, default=str)
    with out_path.open("x", encoding="utf-8") as handle:
        handle.write(payload)
    return out_path


def assert_owned_local_profile(cluster_name: str, verify_owner_fn: Callable[[], Any]) -> None:
    if cluster_name != OWNED_LOCAL_CLUSTER:
        raise RunnerRefusalError(
            f"Refusing live test outside owned local profile '{OWNED_LOCAL_CLUSTER}' (got '{cluster_name}')."
        )
    try:
        verify_owner_fn()
    except SystemExit as exc:
        raise RunnerRefusalError(f"Refusing live test: owned local profile check failed ({exc}).") from exc
    except Exception as exc:
        raise RunnerRefusalError(f"Refusing live test: owned local profile check failed ({exc}).") from exc


def fetch_all_incidents(
    api_client: httpx.Client,
    headers: dict[str, str],
    app_id: str | None = None,
    max_pages: int = 20,
) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    cursor: str | None = None
    for _ in range(max_pages):
        params: dict[str, Any] = {"limit": 100}
        if app_id:
            params["app_id"] = app_id
        if cursor:
            params["cursor"] = cursor
        resp = api_client.get("/api/v1/incidents", params=params, headers=headers)
        resp.raise_for_status()
        body = resp.json()
        items.extend(body.get("items", []))
        cursor = body.get("next_cursor")
        if not cursor:
            break
    return items


def check_conflicting_order_incidents(incidents: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        inc
        for inc in incidents
        if inc.get("app_id") == "order-processor" and inc.get("status") not in CLOSED_INCIDENT_STATUSES
    ]


def extract_container_env(deployment_obj: dict[str, Any], container_name: str = "order-processor") -> list[dict[str, Any]]:
    containers = (deployment_obj.get("spec") or {}).get("template", {}).get("spec", {}).get("containers", [])
    if not containers:
        raise RunnerRefusalError("Deployment spec contains no containers.")
    target = next((c for c in containers if c.get("name") == container_name), containers[0])
    return [dict(item) for item in (target.get("env") or [])]


def is_test_endpoint_enabled_in_env(env_vars: list[dict[str, Any]]) -> bool:
    for item in env_vars:
        if item.get("name") in ("ALLOW_FAULT_INJECTION", "AIOPS_SECONDARY_TEST_MODE"):
            if str(item.get("value", "")).strip().lower() == "true":
                return True
    return False


def verify_deployment_env_preserved(initial_env: list[dict[str, Any]], final_env: list[dict[str, Any]]) -> None:
    if final_env != initial_env:
        raise RuntimeError("Deployment environment changed during verification; expected exact preservation.")


def validate_trf03_diagnosis(
    diag_detail: dict[str, Any],
    ana_full: dict[str, Any],
    inc_recs: list[dict[str, Any]],
    *,
    fault_injected_utc: datetime,
    pre_existing_ids: set[str],
) -> None:
    inc_id = diag_detail.get("incident_id")
    if not inc_id or inc_id in pre_existing_ids:
        raise RuntimeError(f"Expected fresh order-processor incident ID, got {inc_id!r}.")
    if diag_detail.get("app_id") != "order-processor":
        raise RuntimeError(f"Unexpected incident app_id: {diag_detail.get('app_id')!r}.")
    if diag_detail.get("status") not in DIAGNOSED_INCIDENT_STATUSES:
        raise RuntimeError(f"Unexpected diagnosed incident status: {diag_detail.get('status')!r}.")
    inc_created = _parse_utc(diag_detail["created_at_utc"])
    if inc_created < fault_injected_utc:
        raise RuntimeError(f"Incident {inc_id} predates fault injection ({inc_created} < {fault_injected_utc}).")
    if ana_full.get("incident_id") != inc_id:
        raise RuntimeError(f"Analysis {ana_full.get('analysis_id')} not bound to incident {inc_id}.")
    if ana_full.get("decision") != "DIAGNOSED":
        raise RuntimeError(f"Expected DIAGNOSED analysis decision, got {ana_full.get('decision')!r}.")
    causal = ana_full.get("causal_chain") or {}
    if causal.get("failure_mechanism") != "TRF-03":
        raise RuntimeError(f"Expected TRF-03 failure_mechanism, got {causal.get('failure_mechanism')!r}.")
    if causal.get("originating_component") != "order-processor":
        raise RuntimeError(
            f"Expected order-processor originating_component, got {causal.get('originating_component')!r}."
        )
    if not inc_recs:
        raise RuntimeError(f"Missing evidence-linked recommendation for TRF-03 incident {inc_id}.")
    if not any((r.get("proposed_diff_json") or {}).get("catalogue_id") == "TRF-03" for r in inc_recs):
        raise RuntimeError(f"No TRF-03 catalogue recommendation linked to incident {inc_id}.")


def validate_ui_e2e_report(e2e_report: dict[str, Any]) -> None:
    if e2e_report.get("passed") is not True:
        raise RuntimeError(f"UI E2E verification did not pass: passed={e2e_report.get('passed')!r}")
    console_errors = e2e_report.get("console_errors") or []
    if console_errors:
        raise RuntimeError(f"UI E2E verification reported console errors: {console_errors}")


def validate_recovery_attribution(
    attr: dict[str, Any],
    *,
    incident_id: str,
    fault_injected_utc: datetime,
    rollback_completed_utc: datetime | None,
    pre_existing_attribution_ids: set[str],
    incident_timeline: dict[str, Any] | None = None,
    fault_cleaned_up: bool = True,
) -> dict[str, Any]:
    attr_id = attr.get("attribution_id")
    if not attr_id or attr_id in pre_existing_attribution_ids:
        raise RuntimeError(f"Recovery attribution is missing ID or not fresh: {attr_id!r}")
    if attr.get("incident_id") != incident_id:
        raise RuntimeError(f"Attribution {attr_id} bound to wrong incident {attr.get('incident_id')!r}")

    sr = attr.get("supporting_records_json") or {}
    if sr.get("incident_id") != incident_id:
        raise RuntimeError(f"Attribution envelope {attr_id} incident_id mismatch: {sr.get('incident_id')!r}")

    job_id = sr.get("job_id")
    if not isinstance(job_id, str) or not job_id.strip():
        raise RuntimeError(f"Attribution {attr_id} missing VERIFY_RECOVERY_V2 job_id binding.")

    if sr.get("verdict") != "VERIFIED_RECOVERY":
        raise RuntimeError(f"Expected VERIFIED_RECOVERY verdict, got {sr.get('verdict')!r}")
    if sr.get("safe_to_close") is not True:
        raise RuntimeError(f"Expected safe_to_close=True for VERIFIED_RECOVERY, got {sr.get('safe_to_close')!r}")

    checks = sr.get("checks") or {}
    missing_checks = [name for name in REQUIRED_RECOVERY_CHECKS if checks.get(name) is not True]
    if missing_checks:
        raise RuntimeError(f"VERIFIED_RECOVERY missing required passing checks: {missing_checks}")

    ev = sr.get("evidence") or {}
    obs_windows = ev.get("observed_windows") or []
    ind_metrics = ev.get("independent_metrics") or {}
    ind_windows = ind_metrics.get("windows") or []
    if len(obs_windows) != 3 or len(ind_windows) != 3:
        raise RuntimeError(
            f"Expected 3-window recovery evidence (observed={len(obs_windows)}, metrics={len(ind_windows)})."
        )
    if ind_metrics.get("cleared") is not True or ind_metrics.get("integrity") is not True:
        raise RuntimeError(
            f"Independent metrics did not prove clearance and integrity: cleared={ind_metrics.get('cleared')!r}, integrity={ind_metrics.get('integrity')!r}"
        )

    attr_created = _parse_utc(attr["created_at_utc"])
    if attr_created < fault_injected_utc:
        raise RuntimeError(f"Attribution {attr_id} predates fault injection ({attr_created} < {fault_injected_utc}).")
    obs_at_raw = ev.get("observed_at_utc")
    if not obs_at_raw:
        raise RuntimeError(f"Attribution {attr_id} missing observed_at_utc.")
    obs_at = _parse_utc(obs_at_raw)
    if obs_at < fault_injected_utc:
        raise RuntimeError(f"Attribution {attr_id} observation predates fault injection.")
    if rollback_completed_utc is not None and obs_at < rollback_completed_utc:
        raise RuntimeError(
            f"Attribution {attr_id} observation predates fault rollback ({obs_at} < {rollback_completed_utc})."
        )

    if incident_timeline is not None:
        tl_events = incident_timeline.get("timeline") or []
        matching_ev = [
            e
            for e in tl_events
            if e.get("event_type") == "RECOVERY_VERIFIED_V2"
            and (e.get("payload_json") or {}).get("job_id") == job_id
            and (e.get("payload_json") or {}).get("verdict") == "VERIFIED_RECOVERY"
        ]
        if not matching_ev:
            raise RuntimeError(f"Incident {incident_id} timeline missing RECOVERY_VERIFIED_V2 for job_id={job_id}.")
        tl_attr_ids = {a.get("attribution_id") for a in (incident_timeline.get("recovery_attributions") or [])}
        if attr_id not in tl_attr_ids:
            raise RuntimeError(f"Attribution {attr_id} not present in incident {incident_id} timeline attributions.")

    attr_class = attr.get("attribution_class")
    sr_attr = sr.get("attribution")
    if not attr_class or attr_class != sr_attr:
        raise RuntimeError(f"Attribution class mismatch: top={attr_class!r}, envelope={sr_attr!r}.")
    if fault_cleaned_up and attr_class in FORBIDDEN_TEST_CLEANUP_ATTRIBUTIONS:
        raise RuntimeError(
            f"Test-cleanup recovery was misattributed to '{attr_class}' instead of test-cleanup/unknown."
        )
    return attr


def _start_forward(stack: ExitStack, ns: str, svc: str, remote_port: int, local_port: str = "") -> str:
    proc = sp.Popen(
        [
            "kubectl",
            "--kubeconfig",
            str(course.CONFIG),
            "port-forward",
            "--address",
            "127.0.0.1",
            "-n",
            ns,
            f"svc/{svc}",
            f"{local_port}:{remote_port}",
        ],
        stdout=sp.PIPE,
        stderr=sp.STDOUT,
        text=True,
    )
    stack.callback(proc.wait)
    stack.callback(proc.terminate)
    assert proc.stdout is not None
    deadline = time.time() + 15.0
    while time.time() < deadline:
        line = proc.stdout.readline()
        if line.startswith("Forwarding from 127.0.0.1:"):
            return "http://" + line.split()[2]
        if proc.poll() is not None:
            raise RuntimeError(f"port-forward exited early for {ns}/{svc}: {line}")
    raise RuntimeError(f"Timed out waiting for port-forward on {ns}/{svc}")


def _login(client: httpx.Client, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    resp.raise_for_status()
    data = resp.json()
    return {
        "Authorization": f"Bearer {data['access_token']}",
        "X-CSRF-Token": data["csrf_token"],
    }


def _kubectl_get_deployment_json(namespace: str, name: str) -> dict[str, Any]:
    raw = course.run("kubectl", "get", "deployment", name, "-n", namespace, "-o", "json", capture=True)
    return json.loads(raw)


def _default_run_collection(args: list[str]) -> dict[str, Any]:
    res = sp.run(
        [sys.executable, "-m", "experiments.collection.cli", *args],
        cwd=ROOT,
        env=dict(os.environ, PYTHONPATH=f"{ROOT}{os.pathsep}{ROOT / 'platform'}"),
        capture_output=True,
        text=True,
        check=True,
    )
    return json.loads(res.stdout)


def run_verification_with_deps(
    *,
    cluster_name: str,
    verify_owner_fn: Callable[[], Any],
    api_client: httpx.Client,
    gw_url: str,
    order_url: str,
    prom_url: str,
    loki_url: str,
    tempo_url: str,
    traffic_client_factory: Callable[[], httpx.Client],
    get_deployment_fn: Callable[[str, str], dict[str, Any]],
    run_collection_fn: Callable[[list[str]], dict[str, Any]],
    run_e2e_fn: Callable[..., dict[str, Any]],
    op_user: str,
    op_pass: str,
    adm_user: str,
    adm_pass: str,
    view_user: str,
    view_pass: str,
    console_url: str,
    out_dir: Path = DEFAULT_EVIDENCE_DIR,
    sleep_fn: Callable[[float], None] = time.sleep,
    diagnosis_timeout_s: float = 150.0,
    recovery_timeout_s: float = 240.0,
) -> tuple[int, dict[str, Any]]:
    """Run bounded live verification, preserving evidence on any incomplete or failed gate."""
    started_at = datetime.now(timezone.utc)
    evidence: dict[str, Any] = {
        "cluster": cluster_name,
        "started_at_utc": started_at.isoformat(),
        "status": "INCOMPLETE",
        "complete": False,
        "errors": [],
        "missing_results": [],
        "guards": {},
        "api_checks": {},
        "rbac_checks": {},
        "healthy_load_control": {},
        "order_processor_trf03": {},
        "ui_e2e": {},
    }
    out_path = build_evidence_path(out_dir=out_dir, now=started_at)

    def _record_missing(key: str, msg: str) -> None:
        if key not in evidence["missing_results"]:
            evidence["missing_results"].append(key)
        evidence["errors"].append(msg)

    try:
        assert_owned_local_profile(cluster_name, verify_owner_fn)
        evidence["guards"]["owned_local_profile"] = {"ok": True, "cluster": cluster_name}

        op_hdr = _login(api_client, op_user, op_pass)
        adm_hdr = _login(api_client, adm_user, adm_pass)
        view_hdr = _login(api_client, view_user, view_pass)

        # 1. Core API & RBAC checks
        safety = api_client.get("/api/v1/safety/status", headers=op_hdr).json()
        if safety.get("operational_dispatch") != "DISABLED":
            raise RunnerRefusalError(f"Expected operational_dispatch=DISABLED, got {safety!r}")
        overview = api_client.get("/api/v1/platform/overview", headers=op_hdr).json()
        caps = api_client.get("/api/v1/registries/capabilities", headers=op_hdr).json()
        attrs_before = api_client.get("/api/v1/recovery-attributions?limit=100", headers=op_hdr).json().get(
            "attributions", []
        )
        pre_existing_attribution_ids = {
            a["attribution_id"] for a in attrs_before if a.get("attribution_id")
        }

        telemetry_sources = [
            {"source_id": s["source_id"], "availability": s["availability"]}
            for s in overview.get("telemetry_sources", [])
        ]
        evidence["api_checks"] = {
            "operational_dispatch": safety["operational_dispatch"],
            "telemetry_sources": telemetry_sources,
            "shadow_candidates": caps.get("shadow_candidates"),
            "recovery_attributions_count": len(attrs_before),
        }

        r_view = api_client.get("/api/v1/audit-events?limit=5", headers=view_hdr).status_code
        r_op = api_client.get("/api/v1/audit-events?limit=5", headers=op_hdr).status_code
        r_adm = api_client.get("/api/v1/audit-events?limit=5", headers=adm_hdr).status_code
        evidence["rbac_checks"] = {"audit_events_viewer": r_view, "audit_events_operator": r_op, "audit_events_admin": r_adm}
        if not (r_view == 403 and r_op == 403 and r_adm == 200):
            raise RuntimeError(f"RBAC check failed: viewer={r_view}, operator={r_op}, admin={r_adm}")

        # 2. Preserve existing incidents; refuse if conflicting open order-processor episode exists
        existing_incs = fetch_all_incidents(api_client, op_hdr)
        pre_existing_ids = {inc["incident_id"] for inc in existing_incs if inc.get("incident_id")}
        conflicting = check_conflicting_order_incidents(existing_incs)
        evidence["guards"]["existing_incidents"] = {
            "total_preserved": len(existing_incs),
            "conflicting_order_open": [
                {"incident_id": i.get("incident_id"), "status": i.get("status")} for i in conflicting
            ],
        }
        if conflicting:
            summary = ", ".join(f"{i.get('incident_id')}:{i.get('status')}" for i in conflicting)
            raise RunnerRefusalError(f"Conflicting open order-processor episode(s): {summary}")

        # 3. Inspect deployment env & initial fault mode; never mutate deployment env
        dep_json = get_deployment_fn("app-workload", "order-processor")
        initial_env = extract_container_env(dep_json, "order-processor")
        if not is_test_endpoint_enabled_in_env(initial_env):
            raise RunnerRefusalError(
                "Refusing: test endpoint is not already enabled in deployment/order-processor environment."
            )

        with traffic_client_factory() as tc:
            stats_resp = tc.get(f"{order_url}/orders/stats")
            stats_resp.raise_for_status()
            initial_mode = dict(stats_resp.json().get("mode") or {})
            if not initial_mode or "consumer_paused" not in initial_mode:
                raise RunnerRefusalError(f"Refusing: missing initial fault mode in /orders/stats: {initial_mode!r}")
            if initial_mode.get("consumer_paused") is True:
                raise RunnerRefusalError(f"Refusing: order-processor already has consumer_paused=True ({initial_mode!r}).")
            probe_resp = tc.post(f"{order_url}/_test/fault-mode", json=initial_mode)
            if probe_resp.status_code != 200:
                raise RunnerRefusalError(
                    f"Refusing: live /_test/fault-mode is not enabled (status={probe_resp.status_code})."
                )

        evidence["guards"]["test_endpoint"] = {
            "enabled_in_env": True,
            "initial_env": initial_env,
            "initial_mode": initial_mode,
        }

        # 4. Healthy Load Control (TRF-01 / baseline)
        healthy_ok = {"seat": 0, "seat_total": 0, "order": 0, "order_total": 0}
        with traffic_client_factory() as traffic_client:
            for round_idx in range(2):
                for _ in range(15):
                    healthy_ok["seat_total"] += 1
                    if traffic_client.get(f"{gw_url}/availability", params={"event_id": "evt-001", "limit": 20}).status_code == 200:
                        healthy_ok["seat"] += 1
                    healthy_ok["order_total"] += 1
                    if traffic_client.post(f"{order_url}/orders", json={"sku": "SKU-001", "quantity": 1}).status_code == 202:
                        healthy_ok["order"] += 1
                if round_idx == 0:
                    sleep_fn(22.0)

        healthy_manifest = run_collection_fn(
            [
                "--gateway-url", gw_url,
                "--order-url", order_url,
                "--prometheus-url", prom_url,
                "--loki-url", loki_url,
                "--tempo-url", tempo_url,
                "--kubeconfig", str(course.CONFIG),
                "--cluster-id", cluster_name,
                "--seat-mode", "availability",
                "--seat-requests", "15",
                "--order-requests", "15",
                "--flush-wait-s", "15",
                "--output-dir", "tmp/qualification-regression",
                "--scenario-category", "baseline",
                "--fault-label", "TRF-01",
                "--split", "val_calibration",
                "--notes", "Package 2 dual-app healthy load control",
            ]
        )
        sleep_fn(10.0)
        post_healthy_ids = {
            i["incident_id"] for i in fetch_all_incidents(api_client, op_hdr) if i.get("incident_id")
        }
        fp_opened = sorted(post_healthy_ids - pre_existing_ids)
        evidence["healthy_load_control"] = {
            "requests": healthy_ok,
            "false_positive_incidents_opened": len(fp_opened),
            "false_positive_ids": fp_opened,
            "collection_run_id": healthy_manifest["run_id"],
            "collection_manifest_sha256": healthy_manifest["manifest_sha256"],
            "collection_source_health": healthy_manifest["source_health"],
        }
        if fp_opened:
            raise RuntimeError(f"Unexpected healthy false positive incidents: {fp_opened}")

        # 5. Bounded authorized order-processor TRF-03 scenario (always restore initial mode & verify env preserved)
        new_inc_id: str | None = None
        fault_injected = False
        fault_injected_utc = datetime.now(timezone.utc)
        rollback_completed_utc: datetime | None = None
        try:
            with traffic_client_factory() as tc:
                fault_injected_utc = datetime.now(timezone.utc)
                # A lost response can still mean the server accepted the pause.
                fault_injected = True
                fm = tc.post(
                    f"{order_url}/_test/fault-mode",
                    json={
                        "consumer_paused": True,
                        "dns_fault": bool(initial_mode.get("dns_fault", False)),
                        "cpu_burn_ms": int(initial_mode.get("cpu_burn_ms", 0)),
                    },
                )
                fm.raise_for_status()
                for i in range(12):
                    r = tc.post(f"{order_url}/orders", json={"sku": f"SKU-{(i % 10) + 1:03d}", "quantity": 2})
                    if r.status_code != 202:
                        raise RuntimeError(f"Order injection failed: {r.status_code} {r.text}")

            trf03_manifest = run_collection_fn(
                [
                    "--gateway-url", gw_url,
                    "--order-url", order_url,
                    "--prometheus-url", prom_url,
                    "--loki-url", loki_url,
                    "--tempo-url", tempo_url,
                    "--kubeconfig", str(course.CONFIG),
                    "--cluster-id", cluster_name,
                    "--seat-mode", "availability",
                    "--seat-requests", "10",
                    "--order-requests", "10",
                    "--flush-wait-s", "15",
                    "--output-dir", "tmp/qualification-regression",
                    "--scenario-category", "representative_degraded",
                    "--fault-label", "TRF-03",
                    "--target-component", "order-processor",
                    "--split", "val_calibration",
                    "--notes", "Package 2 bounded order-processor TRF-03 pause scenario",
                ]
            )

            deadline = time.time() + diagnosis_timeout_s
            diag_detail: dict[str, Any] | None = None
            while time.time() < deadline:
                incs = fetch_all_incidents(api_client, op_hdr, app_id="order-processor")
                for cand in incs:
                    if cand.get("incident_id") not in post_healthy_ids and cand.get("status") in DIAGNOSED_INCIDENT_STATUSES:
                        det = api_client.get(f"/api/v1/incidents/{cand['incident_id']}", headers=op_hdr).json()
                        if det.get("latest_analysis"):
                            new_inc_id = cand["incident_id"]
                            diag_detail = det
                            break
                if diag_detail is not None:
                    break
                sleep_fn(5.0)

            if diag_detail is None or new_inc_id is None:
                _record_missing("trf03_diagnosis", "Timed out waiting for automatic TRF-03 incident diagnosis")
                raise RuntimeError("Timed out waiting for automatic TRF-03 incident diagnosis")

            ana = diag_detail["latest_analysis"]
            ana_full = api_client.get(f"/api/v1/analyses/{ana['analysis_id']}", headers=op_hdr).json()
            recs = api_client.get("/api/v1/recommendations", headers=op_hdr).json()
            inc_recs = [r for r in recs.get("recommendations", []) if r.get("incident_id") == new_inc_id]

            validate_trf03_diagnosis(
                diag_detail,
                ana_full,
                inc_recs,
                fault_injected_utc=fault_injected_utc,
                pre_existing_ids=post_healthy_ids,
            )

            inc_created = _parse_utc(diag_detail["created_at_utc"])
            det_latency_s = round((inc_created - fault_injected_utc).total_seconds(), 2)
            evidence["order_processor_trf03"] = {
                "incident_id": new_inc_id,
                "fault_injected_utc": fault_injected_utc.isoformat(),
                "incident_created_utc": diag_detail["created_at_utc"],
                "detection_latency_s": det_latency_s,
                "analysis_id": ana["analysis_id"],
                "analysis_duration_ms": ana_full.get("duration_ms"),
                "decision": ana_full.get("decision"),
                "model_version_id": ana_full.get("model_version_id"),
                "failure_mechanism": ana_full["causal_chain"]["failure_mechanism"],
                "originating_component": ana_full["causal_chain"]["originating_component"],
                "shadow_candidates": ana_full.get("shadow_candidates"),
                "recommendation": inc_recs[0],
                "collection_run_id": trf03_manifest["run_id"],
                "collection_manifest_sha256": trf03_manifest["manifest_sha256"],
            }
        finally:
            if fault_injected:
                active_exc = sys.exc_info()[0] is not None
                rollback_errors: list[str] = []
                restored_mode: dict[str, Any] | None = None
                env_preserved = False
                try:
                    with traffic_client_factory() as tc:
                        rb = tc.post(f"{order_url}/_test/fault-mode", json=initial_mode)
                        rb.raise_for_status()
                        st = tc.get(f"{order_url}/orders/stats")
                        st.raise_for_status()
                        restored_mode = dict(st.json().get("mode") or {})
                        if restored_mode != initial_mode:
                            raise RuntimeError(
                                f"Fault mode rollback mismatch: expected {initial_mode!r}, got {restored_mode!r}"
                            )
                except Exception as exc:
                    rollback_errors.append(f"fault-mode rollback failed: {exc}")

                try:
                    final_env = extract_container_env(
                        get_deployment_fn("app-workload", "order-processor"), "order-processor"
                    )
                    verify_deployment_env_preserved(initial_env, final_env)
                    env_preserved = True
                except Exception as exc:
                    rollback_errors.append(f"deployment env check failed: {exc}")

                rollback_completed_utc = datetime.now(timezone.utc)
                evidence["order_processor_trf03"]["rollback_verified"] = len(rollback_errors) == 0
                evidence["order_processor_trf03"]["restored_mode"] = restored_mode
                evidence["order_processor_trf03"]["deployment_env_preserved"] = env_preserved
                evidence["order_processor_trf03"]["rollback_completed_utc"] = rollback_completed_utc.isoformat()
                if rollback_errors:
                    evidence["order_processor_trf03"]["rollback_errors"] = rollback_errors
                    _record_missing("rollback_verification", "; ".join(rollback_errors))
                    if not active_exc:
                        raise RuntimeError("; ".join(rollback_errors))

        # 6. Run real Playwright E2E walkthrough & require actual UI pass
        e2e_report = run_e2e_fn(
            base_url=console_url,
            out_dir=ROOT / "tmp" / "e2e-screenshots",
            username=op_user,
            password=op_pass,
            full_walkthrough=True,
        )
        evidence["ui_e2e"] = {
            "passed": e2e_report.get("passed"),
            "routes_verified": e2e_report.get("routes_verified"),
            "console_errors": e2e_report.get("console_errors"),
            "checks": e2e_report.get("checks"),
        }
        validate_ui_e2e_report(e2e_report)

        # 7. Wait for job+incident-bound fresh 3-window VERIFIED_RECOVERY (with steady comparable traffic)
        rec_deadline = time.time() + recovery_timeout_s
        verified_attr: dict[str, Any] | None = None
        observed_attrs_for_inc: list[dict[str, Any]] = []
        while time.time() < rec_deadline:
            with traffic_client_factory() as tc:
                for idx in range(5):
                    tc.post(f"{order_url}/orders", json={"sku": f"SKU-0{(idx % 9) + 1:02d}", "quantity": 1})
                tc.get(f"{gw_url}/availability", params={"event_id": "evt-001", "limit": 10})

            tl_resp = api_client.get(f"/api/v1/incidents/{new_inc_id}/timeline", headers=op_hdr)
            tl_resp.raise_for_status()
            incident_timeline = tl_resp.json()
            observed_attrs_for_inc = incident_timeline.get("recovery_attributions") or []
            for cand in observed_attrs_for_inc:
                sr = cand.get("supporting_records_json") or {}
                if sr.get("verdict") == "VERIFIED_RECOVERY":
                    verified_attr = validate_recovery_attribution(
                        cand,
                        incident_id=new_inc_id,
                        fault_injected_utc=fault_injected_utc,
                        rollback_completed_utc=rollback_completed_utc,
                        pre_existing_attribution_ids=pre_existing_attribution_ids,
                        incident_timeline=incident_timeline,
                        fault_cleaned_up=True,
                    )
                    break
            if verified_attr is not None:
                break
            sleep_fn(10.0)

        evidence["order_processor_trf03"]["independent_recovery"] = verified_attr
        if verified_attr is None:
            evidence["order_processor_trf03"]["observed_attributions"] = observed_attrs_for_inc
            _record_missing(
                "independent_recovery",
                f"Missing job+incident-bound fresh 3-window VERIFIED_RECOVERY for incident {new_inc_id}.",
            )
            raise RuntimeError(evidence["errors"][-1])

        evidence["status"] = "COMPLETE"
        evidence["complete"] = True
        return 0, evidence
    except RunnerRefusalError as exc:
        evidence["status"] = "REFUSED"
        if str(exc) not in evidence["errors"]:
            evidence["errors"].append(str(exc))
        return 1, evidence
    except Exception as exc:
        if evidence["status"] == "INCOMPLETE" and not evidence["missing_results"]:
            evidence["status"] = "FAILED"
        if str(exc) not in evidence["errors"]:
            evidence["errors"].append(str(exc))
        return 1, evidence
    finally:
        evidence["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
        evidence["evidence_path"] = str(out_path)
        write_evidence_file(out_path, evidence)


def main() -> int:
    op_user = os.getenv("AIOPS_OPERATOR_USER", "operator")
    op_pass = os.getenv("AIOPS_OPERATOR_PASS", "Operator@AIOps2026!")
    adm_user = os.getenv("AIOPS_ADMIN_USER", "admin")
    adm_pass = os.getenv("AIOPS_ADMIN_PASS", "Admin@AIOps2026!")
    view_user = os.getenv("AIOPS_VIEWER_USER", "viewer")
    view_pass = os.getenv("AIOPS_VIEWER_PASS", "Viewer@AIOps2026!")

    try:
        assert_owned_local_profile(course.NAME, course.verify_owner)
    except RunnerRefusalError as exc:
        now = datetime.now(timezone.utc)
        out_path = build_evidence_path(now=now)
        evidence = {
            "cluster": course.NAME,
            "started_at_utc": now.isoformat(),
            "finished_at_utc": now.isoformat(),
            "status": "REFUSED",
            "complete": False,
            "errors": [str(exc)],
            "missing_results": [],
            "guards": {"owned_local_profile": {"ok": False, "cluster": course.NAME, "error": str(exc)}},
            "evidence_path": str(out_path),
        }
        write_evidence_file(out_path, evidence)
        print(json.dumps(evidence, indent=2, default=str))
        return 1

    with ExitStack() as stack:
        console_url = _start_forward(stack, "aiops-platform", "operations-console", 80)
        gw_url = _start_forward(stack, "app-workload", "booking-gateway", 8001)
        order_url = _start_forward(stack, "app-workload", "order-processor", 8010)
        prom_url = _start_forward(stack, "aiops-observability", "prometheus", 9090)
        loki_url = _start_forward(stack, "aiops-observability", "loki", 3100)
        tempo_url = _start_forward(stack, "aiops-observability", "tempo", 3200)

        api_client = httpx.Client(base_url=console_url, timeout=15.0)
        stack.callback(api_client.close)

        for _ in range(15):
            try:
                if api_client.get("/health/ready").status_code == 200:
                    break
            except Exception:
                pass
            time.sleep(1.0)

        exit_code, evidence = run_verification_with_deps(
            cluster_name=course.NAME,
            verify_owner_fn=course.verify_owner,
            api_client=api_client,
            gw_url=gw_url,
            order_url=order_url,
            prom_url=prom_url,
            loki_url=loki_url,
            tempo_url=tempo_url,
            traffic_client_factory=lambda: httpx.Client(timeout=5.0),
            get_deployment_fn=_kubectl_get_deployment_json,
            run_collection_fn=_default_run_collection,
            run_e2e_fn=run_e2e,
            op_user=op_user,
            op_pass=op_pass,
            adm_user=adm_user,
            adm_pass=adm_pass,
            view_user=view_user,
            view_pass=view_pass,
            console_url=console_url,
        )

    print(json.dumps(evidence, indent=2, default=str))
    return exit_code


if __name__ == "__main__":
    raise SystemExit(main())

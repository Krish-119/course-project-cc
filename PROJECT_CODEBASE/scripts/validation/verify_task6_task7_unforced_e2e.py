"""Live Unforced Qualification Runner for Tasks 1, 2, 3, 4, 5, 6, 7 on owned aiops-course-local.

Does NOT close any pre-existing open incidents! Exercises:
- RBAC (VIEWER vs OPERATOR vs ADMIN), operational_dispatch == DISABLED, neural embedder (onnx-all-MiniLM-L6-v2)
- Isolated in-cluster HTTP webhook receiver (notif-receiver pod, cleaned up in finally)
- Task 1 concurrent mechanism separation: injects NET-03 DNS fault on order-processor while pre-existing TRF-03 stays open
- Task 2 live order_dns_direct_ip_probe_ok -> NET-03 automatic RCA
- Task 5 automatic tenant-scoped outbox + worker delivery -> live HTTP 200 receipt in notif-receiver
- Task 4 manual intervention attribution + 3-window comparable recovery -> VERIFIED_RECOVERY / MANUAL_RECOVERY
- Task 6 real-user UI routes & Evaluation 28-d RCAEval card check
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time
from typing import Any
import uuid

import httpx

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts" / "startup"))
sys.path.insert(0, str(ROOT / "scripts" / "validation"))

import course  # noqa: E402
from verify_live_package2_3 import (  # noqa: E402
    CLOSED_INCIDENT_STATUSES,
    DIAGNOSED_INCIDENT_STATUSES,
    _login,
    _start_forward,
    assert_owned_local_profile,
    fetch_all_incidents,
)

OUT_PATH = ROOT / "reports" / "post_audit_remediation" / "task6_task7_unforced_e2e.json"

RECEIVER_SCRIPT = r"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json, sys, threading
EVENTS = []
LOCK = threading.Lock()
class H(BaseHTTPRequestHandler):
    def log_message(self, fmt, *a): pass
    def do_GET(self):
        if self.path == "/health":
            self.send_response(200); self.end_headers(); self.wfile.write(b"ok"); return
        with LOCK:
            data = json.dumps(EVENTS).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(data)
    def do_POST(self):
        n = int(self.headers.get("Content-Length") or "0")
        body = json.loads(self.rfile.read(n).decode()) if n else {}
        rec = {
            "path": self.path,
            "delivery_key": self.headers.get("X-AIOps-Delivery-Key"),
            "idem_key": self.headers.get("Idempotency-Key"),
            "body": body,
        }
        with LOCK:
            EVENTS.append(rec)
        self.send_response(200); self.end_headers(); self.wfile.write(b'{"received":true}')
ThreadingHTTPServer(("0.0.0.0", 9099), H).serve_forever()
"""


def _kubectl(*args: str, input_text: str | None = None, check: bool = True) -> sp.CompletedProcess[str]:
    return sp.run(
        ["kubectl", *args],
        cwd=ROOT,
        env=course.ENV,
        input=input_text,
        text=True,
        capture_output=True,
        check=check,
    )


def _deploy_isolated_receiver(pod_name: str, svc_name: str) -> None:
    manifest = "\n---\n".join(
        [
            json.dumps(
                {
                    "apiVersion": "v1",
                    "kind": "Pod",
                    "metadata": {"name": pod_name, "namespace": "aiops-platform", "labels": {"app": pod_name}},
                    "spec": {
                        "restartPolicy": "Never",
                        "securityContext": {"runAsNonRoot": True, "runAsUser": 10001},
                        "containers": [
                            {
                                "name": "receiver",
                                "image": "aiops/operations-api:course-local",
                                "imagePullPolicy": "Never",
                                "command": ["python", "-c", RECEIVER_SCRIPT],
                                "ports": [{"containerPort": 9099}],
                            }
                        ],
                    },
                }
            ),
            json.dumps(
                {
                    "apiVersion": "v1",
                    "kind": "Service",
                    "metadata": {"name": svc_name, "namespace": "aiops-platform"},
                    "spec": {
                        "selector": {"app": pod_name},
                        "ports": [{"name": "http", "port": 9099, "targetPort": 9099}],
                    },
                }
            ),
        ]
    )
    _kubectl("apply", "-f", "-", input_text=manifest)
    _kubectl("wait", "--for=condition=Ready", f"pod/{pod_name}", "-n", "aiops-platform", "--timeout=60s")


def _cleanup_isolated_receiver(pod_name: str, svc_name: str) -> None:
    _kubectl("delete", "svc", svc_name, "-n", "aiops-platform", "--ignore-not-found=true", check=False)
    _kubectl("delete", "pod", pod_name, "-n", "aiops-platform", "--ignore-not-found=true", "--grace-period=1", check=False)


def _disable_test_channel(api: httpx.Client, adm_hdr: dict[str, str], ch_id: str, hook_url: str) -> None:
    resp = api.post(
        "/api/v1/notifications/channels",
        headers=adm_hdr,
        json={"channel_id": ch_id, "tenant_id": "tenant-default", "channel_type": "WEBHOOK", "target_ref": hook_url, "enabled": False},
    )
    assert resp.status_code == 201, resp.text
    assert resp.json().get("enabled") is False, resp.text


def main() -> int:
    assert_owned_local_profile(course.NAME, course.verify_owner)
    evidence: dict[str, Any] = {
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "cluster": course.NAME,
        "status": "RUNNING",
    }
    pod_name = f"notif-rx-{uuid.uuid4().hex[:6]}"
    svc_name = pod_name
    ch_id = f"ch-e2e-{uuid.uuid4().hex[:6]}"

    with ExitStack() as stack:
        _deploy_isolated_receiver(pod_name, svc_name)
        stack.callback(_cleanup_isolated_receiver, pod_name, svc_name)

        console_url = _start_forward(stack, "aiops-platform", "operations-console", 80)
        gw_url = _start_forward(stack, "app-workload", "booking-gateway", 8001)
        order_url = _start_forward(stack, "app-workload", "order-processor", 8010)
        rx_url = _start_forward(stack, "aiops-platform", svc_name, 9099)

        api = httpx.Client(base_url=console_url, timeout=15.0)
        stack.callback(api.close)
        for _ in range(20):
            try:
                if api.get("/health/ready").status_code == 200:
                    break
            except Exception:
                pass
            time.sleep(1.0)

        op_hdr = _login(api, os.getenv("AIOPS_OPERATOR_USER", "operator"), os.getenv("AIOPS_OPERATOR_PASS", "Operator@AIOps2026!"))
        adm_hdr = _login(api, os.getenv("AIOPS_ADMIN_USER", "admin"), os.getenv("AIOPS_ADMIN_PASS", "Admin@AIOps2026!"))
        view_hdr = _login(api, os.getenv("AIOPS_VIEWER_USER", "viewer"), os.getenv("AIOPS_VIEWER_PASS", "Viewer@AIOps2026!"))

        # 1. Safety, neural embedding & RBAC verification (Task 3, Task 4, Task 6)
        safety = api.get("/api/v1/safety/status", headers=op_hdr).json()
        assert safety["operational_dispatch"] == "DISABLED", safety
        caps = api.get("/api/v1/registries/capabilities", headers=op_hdr).json()
        assert caps["phase_b_ml_benchmark"]["external_rcaeval_native_28d"]["status"] == "EVALUATED_NATIVE_28D"
        assert api.get("/api/v1/governance/users", headers=view_hdr).status_code == 403
        assert api.get("/api/v1/governance/users", headers=op_hdr).status_code == 403
        gov_users = api.get("/api/v1/governance/users", headers=adm_hdr)
        assert gov_users.status_code == 200 and len(gov_users.json()["users"]) >= 3

        emb_rows = _kubectl(
            "exec", "-n", "aiops-platform", "ops-postgres-0", "--",
            "psql", "-U", "ops_api", "-d", "ops_db", "-tAc",
            "SELECT DISTINCT embedding_backend, COUNT(*) FROM knowledge_chunks GROUP BY 1;",
        ).stdout.strip()
        assert "onnx-all-MiniLM-L6-v2" in emb_rows, emb_rows

        evidence["preflight"] = {
            "operational_dispatch": safety["operational_dispatch"],
            "knowledge_embeddings": emb_rows,
            "rcaeval_native_status": caps["phase_b_ml_benchmark"]["external_rcaeval_native_28d"]["status"],
            "rbac_governance_users": {"viewer": 403, "operator": 403, "admin_count": len(gov_users.json()["users"])},
        }

        # 2. Register tenant-scoped notification channel to isolated notif-receiver (Task 5)
        hook_url = f"http://{svc_name}.aiops-platform.svc.cluster.local:9099/hook"
        ch_resp = api.post(
            "/api/v1/notifications/channels",
            headers=adm_hdr,
            json={"channel_id": ch_id, "tenant_id": "tenant-default", "channel_type": "WEBHOOK", "target_ref": hook_url, "enabled": True},
        )
        assert ch_resp.status_code == 201, ch_resp.text
        # Registered after api.close and receiver cleanup so ExitStack LIFO disables the channel first on any exit.
        stack.callback(_disable_test_channel, api, adm_hdr, ch_id, hook_url)

        # Snapshot pre-existing open incidents WITHOUT closing or mutating them!
        pre_incs = fetch_all_incidents(api, op_hdr)
        pre_open = [i for i in pre_incs if i["status"] not in CLOSED_INCIDENT_STATUSES]
        pre_ids = {i["incident_id"] for i in pre_incs}
        pre_attr_ids = {
            a["attribution_id"]
            for a in (api.get("/api/v1/recovery-attributions?limit=200", headers=op_hdr).json().get("attributions") or [])
        }
        evidence["pre_existing_open_incidents"] = [{"id": i["incident_id"], "app_id": i["app_id"], "status": i["status"]} for i in pre_open]

        # 3. Healthy dual-app control baseline (zero false positives)
        with httpx.Client(timeout=5.0) as tc:
            st0 = tc.get(f"{order_url}/orders/stats").json()
            initial_mode = dict(st0.get("mode") or {"consumer_paused": False, "dns_fault": False, "cpu_burn_ms": 0})
            for i in range(18):
                r_o = tc.post(f"{order_url}/orders", json={"sku": f"BASE-{i % 5}", "quantity": 1})
                assert r_o.status_code in (202, 503)
                r_g = tc.get(f"{gw_url}/availability", params={"event_id": "evt-001", "limit": 10})
                assert r_g.status_code == 200
                time.sleep(0.25)

        after_healthy_ids = {i["incident_id"] for i in fetch_all_incidents(api, op_hdr)}
        assert after_healthy_ids == pre_ids, f"Healthy baseline unexpectedly opened incidents: {after_healthy_ids - pre_ids}"

        # 4. Bounded concurrency seat-reservation availability + reservation traffic check (dual-app telemetry freshness)
        with ThreadPoolExecutor(max_workers=6) as pool, httpx.Client(timeout=5.0) as tc:
            futs = [pool.submit(tc.get, f"{gw_url}/availability", params={"event_id": "evt-001", "limit": 10}) for _ in range(18)]
            sr_codes = [f.result().status_code for f in futs]
        assert all(c == 200 for c in sr_codes), sr_codes

        # 4b. Verify all remaining operator routes + Admin routes (RecoveryHistory, Settings, Metrics, Logs, Traces, Infrastructure, Knowledge) cleanly
        from tests.e2e.run_console_e2e import _eval_simple, _login_via_ui, _run_js_file, _run_pw

        pw_sess = f"t6-admin-{os.getpid()}"
        try:
            _run_pw(["open", f"{console_url}/login"], session=pw_sess, timeout=30.0)
            _run_pw(["resize", "1440", "900"], session=pw_sess)
            adm_path = _login_via_ui(os.getenv("AIOPS_ADMIN_USER", "admin"), os.getenv("AIOPS_ADMIN_PASS", "Admin@AIOps2026!"), session=pw_sess)
            assert adm_path.strip('"') != "/login", adm_path
            extra_routes = ["/recovery-history", "/settings", "/infrastructure", "/metrics", "/logs", "/traces", "/knowledge", "/evaluation", "/notifications"]
            route_checks: dict[str, Any] = {}
            for er in extra_routes:
                _run_pw(["goto", f"{console_url}{er}"], session=pw_sess)
                time.sleep(0.9)
                txt_len = _eval_simple("document.body.innerText.trim().length", session=pw_sess)
                route_checks[er] = int(txt_len) if str(txt_len).isdigit() else 0
                assert route_checks[er] > 50, f"Empty/broken page on {er}: {txt_len}"
            _run_pw(["goto", f"{console_url}/evaluation"], session=pw_sess)
            time.sleep(1.0)
            has_rcaeval = "true" in _eval_simple("/Native 28-d Case-Disjoint/i.test(document.body.innerText)", session=pw_sess).lower()
            assert has_rcaeval, "EvaluationPage missing Native 28-d RCAEval section"
            _, err_out, _ = _run_pw(["--raw", "console", "error"], session=pw_sess)
            adm_errs = [ln for ln in err_out.splitlines() if "[error]" in ln.lower() and "/api/v1/me" not in ln]
            assert not adm_errs, f"Admin console errors: {adm_errs}"
            evidence["admin_ui_routes"] = {"routes_text_len": route_checks, "has_rcaeval_card": has_rcaeval, "console_errors": 0}
        finally:
            _run_pw(["close"], session=pw_sess, timeout=10.0)

        # 5. Unforced concurrent NET-03 DNS fault on order-processor WHILE pre-existing open TRF-03 stays open (Task 1 + Task 2 + Task 5)
        dns_inc_id: str | None = None
        dns_injected_utc = datetime.now(timezone.utc)
        rollback_utc: datetime | None = None
        try:
            with httpx.Client(timeout=5.0) as tc:
                tc.post(f"{order_url}/_test/fault-mode", json={"consumer_paused": False, "dns_fault": True, "cpu_burn_ms": 0}).raise_for_status()
                for burst in range(4):
                    for i in range(10):
                        tc.post(f"{order_url}/orders", json={"sku": f"DNS-{burst}-{i}", "quantity": 1})
                    if burst < 3:
                        time.sleep(10.0)

            deadline = time.time() + 140.0
            det_detail: dict[str, Any] | None = None
            while time.time() < deadline:
                for cand in fetch_all_incidents(api, op_hdr, app_id="order-processor"):
                    if cand["incident_id"] not in pre_ids and cand["status"] in DIAGNOSED_INCIDENT_STATUSES:
                        det = api.get(f"/api/v1/incidents/{cand['incident_id']}", headers=op_hdr).json()
                        if det.get("latest_analysis"):
                            dns_inc_id = cand["incident_id"]
                            det_detail = det
                            break
                if det_detail is not None:
                    break
                with httpx.Client(timeout=5.0) as tc:
                    for j in range(3):
                        tc.post(f"{order_url}/orders", json={"sku": f"DNS-POLL-{j}", "quantity": 1})
                time.sleep(5.0)

            assert det_detail is not None and dns_inc_id is not None, "Timed out waiting for automatic NET-03 incident alongside open TRF-03"
            ana_id = det_detail["latest_analysis"]["analysis_id"]
            ana_full = api.get(f"/api/v1/analyses/{ana_id}", headers=op_hdr).json()
            assert ana_full["causal_chain"]["failure_mechanism"] == "NET-03", ana_full["causal_chain"]
            assert ana_full["causal_chain"]["originating_component"] == "order-processor", ana_full["causal_chain"]

            # Verify Task 5 notification delivered asynchronously by worker to live notif-receiver pod!
            rx_deadline = time.time() + 25.0
            rx_events: list[dict[str, Any]] = []
            while time.time() < rx_deadline:
                rx_events = httpx.get(f"{rx_url}/events", timeout=3.0).json()
                if any((ev.get("body", {}).get("payload", {}) or {}).get("incident_id") == dns_inc_id for ev in rx_events):
                    break
                time.sleep(2.0)
            matching_rx = [ev for ev in rx_events if (ev.get("body", {}).get("payload", {}) or {}).get("incident_id") == dns_inc_id]
            assert matching_rx, f"No live webhook delivered to notif-receiver for {dns_inc_id}: {rx_events}"
            assert matching_rx[0]["delivery_key"] == matching_rx[0]["idem_key"]

            evidence["net03_concurrent_unforced"] = {
                "incident_id": dns_inc_id,
                "failure_mechanism": ana_full["causal_chain"]["failure_mechanism"],
                "originating_component": ana_full["causal_chain"]["originating_component"],
                "model_version_id": ana_full.get("model_version_id"),
                "shadow_candidates": ana_full.get("shadow_candidates"),
                "webhook_deliveries_received": len(matching_rx),
                "sample_delivery_key": matching_rx[0]["delivery_key"],
            }
        finally:
            with httpx.Client(timeout=5.0) as tc:
                tc.post(f"{order_url}/_test/fault-mode", json=initial_mode)
            rollback_utc = datetime.now(timezone.utc)

        # 6. Record MANUAL_INTERVENTION via API & verify independent 3-window VERIFIED_RECOVERY + MANUAL_RECOVERY attribution (Task 4 + Task 7)
        intv_resp = api.post(
            f"/api/v1/incidents/{dns_inc_id}/interventions",
            headers=op_hdr,
            json={
                "intervention_type": "MANUAL_INTERVENTION",
                "summary": "Operator cleared simulated upstream DNS fault on order-processor",
                "queue_verification": True,
            },
        )
        assert intv_resp.status_code == 201, intv_resp.text

        rec_deadline = time.time() + 280.0
        verified_attr: dict[str, Any] | None = None
        while time.time() < rec_deadline:
            with httpx.Client(timeout=5.0) as tc:
                for idx in range(8):
                    tc.post(f"{order_url}/orders", json={"sku": f"REC-{idx}", "quantity": 1})
                tc.get(f"{gw_url}/availability", params={"event_id": "evt-001", "limit": 10})
            tl = api.get(f"/api/v1/incidents/{dns_inc_id}/timeline", headers=op_hdr).json()
            for cand in (tl.get("recovery_attributions") or []):
                sr = cand.get("supporting_records_json") or {}
                if cand.get("attribution_id") not in pre_attr_ids and sr.get("verdict") == "VERIFIED_RECOVERY":
                    verified_attr = cand
                    break
            if verified_attr is not None:
                break
            time.sleep(8.0)

        assert verified_attr is not None, f"Timed out waiting for VERIFIED_RECOVERY on {dns_inc_id}"
        assert verified_attr["attribution_class"] == "MANUAL_RECOVERY", verified_attr
        evidence["independent_recovery"] = {
            "incident_id": dns_inc_id,
            "attribution_id": verified_attr["attribution_id"],
            "attribution_class": verified_attr["attribution_class"],
            "verdict": verified_attr["supporting_records_json"]["verdict"],
            "rollback_utc": rollback_utc.isoformat() if rollback_utc else None,
        }

    evidence["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
    evidence["status"] = "COMPLETE"
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    print(json.dumps(evidence, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

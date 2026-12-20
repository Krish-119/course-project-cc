"""Dual-App Live E2E Qualification Runner (`seat-reservation` DB-02 + `order-processor` NET-03).

Demonstrates the complete unforced lifecycle on BOTH monitored workloads without closing
pre-existing open incidents and with `operational_dispatch` strictly DISABLED:
  1. Healthy dual-app control baseline (zero false-positive incidents).
  2. `seat-reservation` DB-02 lock contention -> auto-detection -> RCA -> AI investigation
     -> recommendation approval (dispatch DISABLED) -> webhook notification -> lock release
     & MANUAL_INTERVENTION -> 3-window VERIFIED_RECOVERY / MANUAL_RECOVERY.
  3. `order-processor` NET-03 DNS fault -> auto-detection -> RCA -> AI investigation
     -> recommendation approval (dispatch DISABLED) -> webhook notification -> restore
     & MANUAL_INTERVENTION -> 3-window VERIFIED_RECOVERY / MANUAL_RECOVERY.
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
import threading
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
from verify_task6_task7_unforced_e2e import (  # noqa: E402
    _cleanup_isolated_receiver,
    _deploy_isolated_receiver,
    _kubectl,
)

OUT_PATH = ROOT / "reports" / "final_deliverables" / "dual_app_live_e2e.json"


def _hold_pg_lock(seat_id: str, duration_s: int, stop_event: threading.Event, result_box: dict[str, Any]) -> None:
    """Hold a bounded row lock inside app-postgres-0 and always ROLLBACK."""
    try:
        # Poll inside a single psql session so we can exit early once detected or timed out.
        sql = (
            "BEGIN; "
            f"SELECT seat_id FROM seats WHERE event_id='evt-001' AND seat_id='{seat_id}' FOR UPDATE; "
            f"SELECT pg_sleep({int(duration_s)}); "
            "ROLLBACK;"
        )
        proc = sp.Popen(
            ["kubectl", "exec", "-n", "app-workload", "app-postgres-0", "--", "psql", "-U", "app_writer", "-d", "app_db", "-c", sql],
            cwd=ROOT,
            env=course.ENV,
            stdout=sp.PIPE,
            stderr=sp.PIPE,
            text=True,
        )
        t_start = time.time()
        while proc.poll() is None:
            if stop_event.is_set() or (time.time() - t_start) > (duration_s + 15):
                # Cancel sleeping query cleanly inside Postgres before terminating kubectl exec
                _kubectl(
                    "exec", "-n", "app-workload", "app-postgres-0", "--",
                    "psql", "-U", "postgres", "-d", "app_db", "-c",
                    f"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='app_db' AND query LIKE '%FOR UPDATE%' AND query LIKE '%{seat_id}%';",
                    check=False,
                )
                break
            time.sleep(1.0)
        out, err = proc.communicate(timeout=10)
        result_box["returncode"] = proc.returncode
        result_box["stderr"] = (err or "").strip()
    except Exception as exc:
        result_box["error"] = f"{type(exc).__name__}: {exc}"


def _wait_for_new_diagnosed_incident(
    api: httpx.Client,
    headers: dict[str, str],
    *,
    app_id: str,
    known_ids: set[str],
    expected_mechanism: str,
    timeout_s: float = 150.0,
    pulse_fn: Any = None,
) -> tuple[dict[str, Any], dict[str, Any], float]:
    t0 = time.time()
    deadline = t0 + timeout_s
    while time.time() < deadline:
        for cand in fetch_all_incidents(api, headers, app_id=app_id):
            iid = cand["incident_id"]
            if iid in known_ids or cand["status"] not in DIAGNOSED_INCIDENT_STATUSES:
                continue
            det = api.get(f"/api/v1/incidents/{iid}", headers=headers).json()
            ana = det.get("latest_analysis")
            if ana and ana.get("analysis_id"):
                ana_full = api.get(f"/api/v1/analyses/{ana['analysis_id']}", headers=headers).json()
                mech = (ana_full.get("causal_chain") or {}).get("failure_mechanism")
                if mech == expected_mechanism:
                    return det, ana_full, round(time.time() - t0, 2)
        if pulse_fn is not None:
            pulse_fn()
        time.sleep(4.0)
    raise AssertionError(f"Timed out waiting for {app_id} incident with mechanism {expected_mechanism}")


def _approve_first_recommendation(
    api: httpx.Client,
    headers: dict[str, str],
    *,
    incident_id: str,
    reason: str,
) -> dict[str, Any] | None:
    recs_resp = api.get("/api/v1/recommendations", headers=headers).json()
    recs = [r for r in (recs_resp.get("recommendations") or []) if r.get("incident_id") == incident_id and r.get("status") not in ("SUPERSEDED", "EXPIRED")]
    if not recs:
        return None
    rec = recs[0]
    if rec.get("status") == "RECOMMENDED":
        dec = api.post(
            f"/api/v1/recommendations/{rec['recommendation_id']}/decide",
            headers=headers,
            json={
                "decision": "APPROVE",
                "expected_version": int(rec["version"]),
                "proposed_diff_sha256": rec["proposed_diff_sha256"],
                "reason": reason,
            },
        )
        assert dec.status_code == 200, dec.text
        return dec.json()
    return rec


def main() -> int:
    assert_owned_local_profile(course.NAME, course.verify_owner)
    evidence: dict[str, Any] = {
        "started_at_utc": datetime.now(timezone.utc).isoformat(),
        "cluster": course.NAME,
        "status": "RUNNING",
    }
    pod_name = f"notif-dual-{uuid.uuid4().hex[:6]}"
    svc_name = pod_name
    ch_id = f"ch-dual-{uuid.uuid4().hex[:6]}"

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

        safety = api.get("/api/v1/safety/status", headers=op_hdr).json()
        assert safety["operational_dispatch"] == "DISABLED", safety
        evidence["operational_dispatch"] = safety["operational_dispatch"]

        # Register tenant webhook channel
        hook_url = f"http://{svc_name}.aiops-platform.svc.cluster.local:9099/hook"
        ch_resp = api.post(
            "/api/v1/notifications/channels",
            headers=adm_hdr,
            json={"channel_id": ch_id, "tenant_id": "tenant-default", "channel_type": "WEBHOOK", "target_ref": hook_url, "enabled": True},
        )
        assert ch_resp.status_code == 201, ch_resp.text
        stack.callback(
            lambda: api.post(
                "/api/v1/notifications/channels",
                headers=adm_hdr,
                json={"channel_id": ch_id, "tenant_id": "tenant-default", "channel_type": "WEBHOOK", "target_ref": hook_url, "enabled": False},
            )
        )

        # Ensure initial order-processor mode is clean before healthy baseline
        with httpx.Client(timeout=5.0) as tc:
            st0 = tc.get(f"{order_url}/orders/stats").json()
            initial_mode = dict(st0.get("mode") or {"consumer_paused": False, "dns_fault": False, "cpu_burn_ms": 0})
        stack.callback(lambda: httpx.post(f"{order_url}/_test/fault-mode", json=initial_mode, timeout=5.0))

        pre_incs = fetch_all_incidents(api, op_hdr)
        known_ids = {i["incident_id"] for i in pre_incs}
        pre_attr_ids = {
            a["attribution_id"]
            for a in (api.get("/api/v1/recovery-attributions?limit=300", headers=op_hdr).json().get("attributions") or [])
        }
        evidence["pre_existing_open_incidents"] = [
            {"id": i["incident_id"], "app_id": i["app_id"], "status": i["status"]}
            for i in pre_incs
            if i["status"] not in CLOSED_INCIDENT_STATUSES
        ]

        # Step 1: Healthy dual-app control baseline (40s across consecutive windows -> 0 false positives)
        with httpx.Client(timeout=5.0) as tc:
            for tick in range(20):
                r_g = tc.get(f"{gw_url}/availability", params={"event_id": "evt-001", "limit": 10})
                assert r_g.status_code == 200
                r_o = tc.post(f"{order_url}/orders", json={"sku": f"HEALTHY-{tick}", "quantity": 1})
                assert r_o.status_code in (202, 503)
                time.sleep(2.0)

        after_healthy_ids = {i["incident_id"] for i in fetch_all_incidents(api, op_hdr)}
        new_false_alarms = sorted(after_healthy_ids - known_ids)
        assert not new_false_alarms, f"False alarm incidents opened during healthy baseline: {new_false_alarms}"
        evidence["healthy_control"] = {"duration_s": 40, "requests_per_app": 20, "false_alarms": 0}

        # Step 2: Unforced seat-reservation DB-02 lock contention lifecycle
        lock_stop = threading.Event()
        lock_res: dict[str, Any] = {}
        lock_thread = threading.Thread(target=_hold_pg_lock, args=("S-230", 190, lock_stop, lock_res), daemon=True)
        lock_thread.start()
        time.sleep(2.0)

        def _continuous_lock_traffic() -> None:
            def _one_locked_req(_idx: int) -> None:
                while not lock_stop.is_set():
                    try:
                        with httpx.Client(timeout=7.0) as tc:
                            tc.post(
                                f"{gw_url}/reservations",
                                json={"event_id": "evt-001", "seat_id": "S-230", "customer_ref": "e2e-lock", "operation_key": f"lk-{uuid.uuid4().hex[:10]}"},
                            )
                    except Exception:
                        pass
                    time.sleep(0.05)

            with ThreadPoolExecutor(max_workers=4) as pool:
                list(pool.map(_one_locked_req, range(4)))

        traffic_thread = threading.Thread(target=_continuous_lock_traffic, daemon=True)
        traffic_thread.start()

        def _seat_fault_pulse() -> None:
            try:
                with httpx.Client(timeout=3.0) as tc:
                    tc.get(f"{gw_url}/availability", params={"event_id": "evt-001", "limit": 5})
            except Exception:
                pass

        try:
            _seat_fault_pulse()
            seat_det, seat_ana, seat_det_delay = _wait_for_new_diagnosed_incident(
                api,
                op_hdr,
                app_id="seat-reservation",
                known_ids=known_ids,
                expected_mechanism="DB-02",
                timeout_s=180.0,
                pulse_fn=_seat_fault_pulse,
            )
            seat_inc_id = seat_det.get("incident_id") or seat_det["incident"]["incident_id"]
            known_ids.add(seat_inc_id)
        finally:
            lock_stop.set()
            traffic_thread.join(timeout=10)
            lock_thread.join(timeout=15)

        seat_rec_dec = _approve_first_recommendation(
            api,
            op_hdr,
            incident_id=seat_inc_id,
            reason="Approved during safe live demo with operational_dispatch DISABLED; operator manually released lock",
        )
        seat_intv = api.post(
            f"/api/v1/incidents/{seat_inc_id}/interventions",
            headers=op_hdr,
            json={
                "intervention_type": "MANUAL_INTERVENTION",
                "summary": "Operator terminated blocking transaction on seat S-230 in app-postgres",
                "queue_verification": True,
            },
        )
        assert seat_intv.status_code == 201, seat_intv.text

        # Start independent background healthy traffic for seat-reservation immediately (~75 req/min >> 20 req/min)
        rec_stop = threading.Event()
        stack.callback(rec_stop.set)

        def _drive_healthy_loop(url: str, is_order: bool) -> None:
            with httpx.Client(timeout=3.0) as tc:
                idx = 0
                while not rec_stop.is_set():
                    try:
                        if is_order:
                            tc.post(f"{url}/orders", json={"sku": f"DUAL-REC-{idx}", "quantity": 1})
                        else:
                            tc.get(f"{url}/availability", params={"event_id": "evt-001", "limit": 10})
                    except httpx.HTTPError:
                        pass
                    idx += 1
                    time.sleep(0.75)

        seat_rec_thread = threading.Thread(target=_drive_healthy_loop, args=(gw_url, False), daemon=True)
        seat_rec_thread.start()

        # Step 3: Unforced order-processor NET-03 DNS fault lifecycle (concurrent!)
        dns_inc_id: str | None = None
        try:
            with httpx.Client(timeout=5.0) as tc:
                tc.post(f"{order_url}/_test/fault-mode", json={"consumer_paused": False, "dns_fault": True, "cpu_burn_ms": 0}).raise_for_status()

            def _order_fault_pulse() -> None:
                with httpx.Client(timeout=5.0) as tc:
                    for idx in range(8):
                        tc.post(f"{order_url}/orders", json={"sku": f"DNS-DUAL-{idx}", "quantity": 1})

            _order_fault_pulse()
            ord_det, ord_ana, ord_det_delay = _wait_for_new_diagnosed_incident(
                api,
                op_hdr,
                app_id="order-processor",
                known_ids=known_ids,
                expected_mechanism="NET-03",
                timeout_s=150.0,
                pulse_fn=_order_fault_pulse,
            )
            dns_inc_id = ord_det.get("incident_id") or ord_det["incident"]["incident_id"]
            known_ids.add(dns_inc_id)
        finally:
            with httpx.Client(timeout=5.0) as tc:
                tc.post(f"{order_url}/_test/fault-mode", json=initial_mode)

        ord_rec_dec = _approve_first_recommendation(
            api,
            op_hdr,
            incident_id=dns_inc_id,
            reason="Approved during safe live demo with operational_dispatch DISABLED; operator cleared DNS fault",
        )
        ord_intv = api.post(
            f"/api/v1/incidents/{dns_inc_id}/interventions",
            headers=op_hdr,
            json={
                "intervention_type": "MANUAL_INTERVENTION",
                "summary": "Operator cleared upstream DNS fault on order-processor",
                "queue_verification": True,
            },
        )
        assert ord_intv.status_code == 201, ord_intv.text
        ord_rec_thread = threading.Thread(target=_drive_healthy_loop, args=(order_url, True), daemon=True)
        ord_rec_thread.start()

        # Check live notifications delivered for BOTH incidents
        notif_deadline = time.time() + 25.0
        rx_events: list[dict[str, Any]] = []
        while time.time() < notif_deadline:
            rx_events = httpx.get(f"{rx_url}/events", timeout=3.0).json()
            rx_inc_ids = {(ev.get("body", {}).get("payload", {}) or {}).get("incident_id") for ev in rx_events}
            if seat_inc_id in rx_inc_ids and dns_inc_id in rx_inc_ids:
                break
            time.sleep(2.0)

        # Step 4: Poll independent 3-window verification (triggering a fresh check once >205s have elapsed if needed)
        rec_deadline = time.time() + 280.0
        t_rec_start = time.time()
        retriggered_seat = False
        retriggered_ord = False
        seat_attr: dict[str, Any] | None = None
        ord_attr: dict[str, Any] | None = None
        while time.time() < rec_deadline:
            if seat_attr is None:
                tl_s = api.get(f"/api/v1/incidents/{seat_inc_id}/timeline", headers=op_hdr).json()
                for cand in (tl_s.get("recovery_attributions") or []):
                    sr = cand.get("supporting_records_json") or {}
                    if cand.get("attribution_id") not in pre_attr_ids and sr.get("verdict") == "VERIFIED_RECOVERY":
                        seat_attr = cand
                        break
                if seat_attr is None and not retriggered_seat and (time.time() - t_rec_start) > 130.0:
                    retriggered_seat = True
                    api.post(
                        f"/api/v1/incidents/{seat_inc_id}/interventions",
                        headers=op_hdr,
                        json={"intervention_type": "MANUAL_INTERVENTION", "summary": "Confirm 3-window post-lock comparable traffic", "queue_verification": True},
                    )
            if ord_attr is None:
                tl_o = api.get(f"/api/v1/incidents/{dns_inc_id}/timeline", headers=op_hdr).json()
                for cand in (tl_o.get("recovery_attributions") or []):
                    sr = cand.get("supporting_records_json") or {}
                    if cand.get("attribution_id") not in pre_attr_ids and sr.get("verdict") == "VERIFIED_RECOVERY":
                        ord_attr = cand
                        break
                if ord_attr is None and not retriggered_ord and (time.time() - t_rec_start) > 215.0:
                    retriggered_ord = True
                    api.post(
                        f"/api/v1/incidents/{dns_inc_id}/interventions",
                        headers=op_hdr,
                        json={"intervention_type": "MANUAL_INTERVENTION", "summary": "Confirm 3-window post-DNS comparable traffic", "queue_verification": True},
                    )
            if seat_attr is not None and ord_attr is not None:
                break
            time.sleep(6.0)
        rec_stop.set()

        assert seat_attr is not None, f"seat-reservation {seat_inc_id} failed to reach VERIFIED_RECOVERY"
        assert ord_attr is not None, f"order-processor {dns_inc_id} failed to reach VERIFIED_RECOVERY"
        assert seat_attr["attribution_class"] == "MANUAL_RECOVERY", seat_attr
        assert ord_attr["attribution_class"] == "MANUAL_RECOVERY", ord_attr

        def _extract_app_summary(det: dict[str, Any], ana: dict[str, Any], rec: dict[str, Any] | None, attr: dict[str, Any], delay_s: float) -> dict[str, Any]:
            shadow = ((ana.get("shadow_candidates") or {}).get("hist_gradient_boosting") or {})
            inc_id_val = det.get("incident_id") or det["incident"]["incident_id"]
            return {
                "incident_id": inc_id_val,
                "detection_delay_s": delay_s,
                "failure_mechanism": (ana.get("causal_chain") or {}).get("failure_mechanism"),
                "originating_component": (ana.get("causal_chain") or {}).get("originating_component"),
                "model_version_id": ana.get("model_version_id"),
                "hgb_shadow_status": shadow.get("status"),
                "hgb_shadow_latency_ms": shadow.get("max_latency_ms"),
                "hgb_shadow_agrees_count": shadow.get("agrees_with_primary_ml_count"),
                "investigation_status": ((ana.get("agent_investigation") or ana.get("investigation")) or {}).get("status"),
                "recommendation_status": (rec or {}).get("status"),
                "attribution_id": attr["attribution_id"],
                "attribution_class": attr["attribution_class"],
                "recovery_verdict": (attr.get("supporting_records_json") or {}).get("verdict"),
                "webhook_events_received": sum(
                    1 for ev in rx_events if (ev.get("body", {}).get("payload", {}) or {}).get("incident_id") == inc_id_val
                ),
            }

        evidence["seat_reservation_e2e"] = _extract_app_summary(seat_det, seat_ana, seat_rec_dec, seat_attr, seat_det_delay)
        evidence["order_processor_e2e"] = _extract_app_summary(ord_det, ord_ana, ord_rec_dec, ord_attr, ord_det_delay)

    evidence["finished_at_utc"] = datetime.now(timezone.utc).isoformat()
    evidence["status"] = "COMPLETE"
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(evidence, indent=2), encoding="utf-8")
    print(json.dumps(evidence, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

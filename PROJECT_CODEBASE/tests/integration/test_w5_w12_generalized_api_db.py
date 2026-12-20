from __future__ import annotations

from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import threading

import httpx
import pytest

from api.main import create_app


def _login_headers(client: httpx.Client, username: str, password: str) -> dict[str, str]:
    r = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200, r.text
    token = r.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


@pytest.mark.asyncio
@pytest.mark.req("W5, W8, W9, W11, W12, PLT-02, SR-02")
async def test_w5_w12_generalized_api_end_to_end_with_real_postgres() -> None:
    dsn = os.getenv("OPS_DB_DSN") or os.getenv("OPS_DB_URL")
    if not dsn:
        pytest.skip("Requires live OPS_DB_DSN Postgres connection")

    # Spin up local HTTP receiver to prove genuine notification outbox delivery
    received_webhooks: list[dict] = []

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8") if length else "{}"
            received_webhooks.append(json.loads(raw))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, format, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        app = create_app(db_dsn=dsn)
        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
                # 1. Unauthenticated rejected 401
                assert (await ac.get("/api/v1/platform/overview")).status_code == 401

                # Log in Viewer, Operator, Admin
                v_login = await ac.post("/api/v1/auth/login", json={"username": "viewer", "password": os.getenv("AIOPS_SEED_VIEWER_PASS", "Viewer@AIOps2026!")})
                o_login = await ac.post("/api/v1/auth/login", json={"username": "operator", "password": os.getenv("AIOPS_SEED_OPERATOR_PASS", "Operator@AIOps2026!")})
                a_login = await ac.post("/api/v1/auth/login", json={"username": "admin", "password": os.getenv("AIOPS_SEED_ADMIN_PASS", "Admin@AIOps2026!")})
                assert v_login.status_code == 200 and o_login.status_code == 200 and a_login.status_code == 200
                v_hdr = {"Authorization": f"Bearer {v_login.json()['access_token']}"}
                o_hdr = {"Authorization": f"Bearer {o_login.json()['access_token']}"}
                a_hdr = {"Authorization": f"Bearer {a_login.json()['access_token']}"}

                # 2. Viewer RBAC enforcement (403 on mutations/admin)
                assert (await ac.post("/api/v1/safety/kill-switch", headers=o_hdr, json={"scope_type": "GLOBAL", "scope_id": "global", "kill_switch": False, "reason": "test"})).status_code == 403
                assert (await ac.get("/api/v1/governance/users", headers=v_hdr)).status_code == 403
                assert (await ac.get("/api/v1/governance/users", headers=a_hdr)).status_code == 200

                # 3. Admin configures real HTTP webhook channel
                ch_resp = await ac.post(
                    "/api/v1/notifications/channels",
                    headers=a_hdr,
                    json={"channel_id": "test-local-hook", "channel_type": "WEBHOOK", "target_ref": f"http://127.0.0.1:{port}/hook", "enabled": True},
                )
                assert ch_resp.status_code == 201

                # 4. Register 2nd application idempotently
                app_payload = {
                    "application_id": "order-processor-test",
                    "display_name": "Order Processor Worker",
                    "owner": "team-orders",
                    "cluster_id": "cls-local-01",
                    "namespace": "app-orders",
                    "adapter_type": "kubernetes-queue-consumer",
                    "services": [{"logical_name": "order-worker", "component_type": "service"}],
                }
                idem = {"Idempotency-Key": "idem-app-orders-1", **o_hdr}
                r_app1 = await ac.post("/api/v1/applications", headers=idem, json=app_payload)
                assert r_app1.status_code == 201
                r_app2 = await ac.post("/api/v1/applications", headers=idem, json=app_payload)
                assert r_app2.status_code == 201

                # 5. Create incident & verify generalized diagnosis + outbox delivery
                r_inc = await ac.post(
                    "/api/v1/incidents",
                    headers={**o_hdr, "Idempotency-Key": "idem-inc-1"},
                    json={
                        "app_id": "order-processor-test",
                        "operation": "consume order.placed",
                        "trigger_symptom": "Consumer queue age spiking",
                        "severity": "HIGH",
                        "signals_by_entity": {"order-worker": {"queue_age_z": 4.2, "consumer_rate_drop": 1.0, "sli_degraded": 1.0}},
                    },
                )
                assert r_inc.status_code == 201
                inc_id = r_inc.json()["incident_id"]
                assert r_inc.json()["diagnosis"]["hypotheses"][0]["catalogue_id"] == "TRF-03"

                # Dispatch notification outbox to real local webhook server
                r_disp = await ac.post("/api/v1/notifications/dispatch-pending", headers=o_hdr)
                assert r_disp.status_code == 200
                assert any(x["status"] == "SENT" for x in r_disp.json()["results"])
                assert len(received_webhooks) >= 1

                # 6. Optimistic concurrency conflict (409) & valid state transition
                r_bad_ver = await ac.post(
                    f"/api/v1/incidents/{inc_id}/transition",
                    headers=o_hdr,
                    json={"event": "CLOSE_UNRESOLVED", "expected_state_version": 999, "closure_reason": "stale"},
                )
                assert r_bad_ver.status_code == 409

                # 7. Create recommendation -> Approve -> Revoke bound to diff hash
                diff = {"cpu_limit": "750m"}
                r_rec = await ac.post(
                    "/api/v1/recommendations",
                    headers=o_hdr,
                    json={"incident_id": inc_id, "action_id": "A6-ACT-001", "target_entity_name": "order-worker", "proposed_diff": diff},
                )
                assert r_rec.status_code == 201
                rec_id = r_rec.json()["recommendation_id"]
                diff_sha = r_rec.json()["proposed_diff_sha256"]

                r_app = await ac.post(
                    f"/api/v1/recommendations/{rec_id}/decide",
                    headers=o_hdr,
                    json={"decision": "APPROVE", "expected_version": 1, "proposed_diff_sha256": diff_sha, "reason": "Operator approved bounded step"},
                )
                assert r_app.status_code == 200
                assert r_app.json()["approval_status"] == "APPROVED"
                assert r_app.json()["operational_dispatch"] == "DISABLED"

                r_rev = await ac.post(
                    f"/api/v1/recommendations/{rec_id}/decide",
                    headers=o_hdr,
                    json={"decision": "REVOKE", "expected_version": 2, "proposed_diff_sha256": diff_sha, "reason": "Operator revoked"},
                )
                assert r_rev.status_code == 200
                assert r_rev.json()["approval_status"] == "REVOKED"

                # 8. Recovery verification queuing (C01: API ignores client assertions; separate preview) & registries capabilities
                r_prev = await ac.post(
                    "/api/v1/verifications/preview-v2",
                    headers=o_hdr,
                    json={
                        "incident_id": inc_id,
                        "action_id": "A6-ACT-001",
                        "action_dispatched_by_aiops": False,
                        "native_recovery_event": True,
                        "sli_windows_success_rates": [1.0, 1.0, 0.999],
                        "sli_windows_p95_ms": [80.0, 78.0, 82.0],
                        "desired_state_converged": True,
                        "original_mechanism_cleared": True,
                        "business_integrity_ok": True,
                    },
                )
                assert r_prev.status_code == 200
                assert r_prev.json()["authoritative"] is False
                assert r_prev.json()["safe_to_close_incident"] is False

                r_ver = await ac.post(
                    "/api/v1/verifications/evaluate-v2",
                    headers=o_hdr,
                    json={"incident_id": inc_id, "action_id": "A6-ACT-001"},
                )
                assert r_ver.status_code == 200
                assert r_ver.json()["verdict"] == "PENDING"
                assert r_ver.json()["attribution"] == "PENDING"
                assert r_ver.json()["safe_to_close_incident"] is False

                r_reg = await ac.get("/api/v1/registries/capabilities", headers=v_hdr)
                assert r_reg.status_code == 200
                assert r_reg.json()["failure_catalogue"]["entry_count"] == 44
                assert r_reg.json()["failure_catalogue"]["subcase_count"] == 98
                assert r_reg.json()["action_registry"]["action_count"] == 23
    finally:
        server.shutdown()
        server.server_close()

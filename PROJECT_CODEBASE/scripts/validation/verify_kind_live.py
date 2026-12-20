"""Live KIND cluster verification script for post-audit remediation."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys

import psutil

CTX = os.environ.get("AIOPS_KUBE_CONTEXT", "kind-aiops-verify-fix")
OUT_PATH = Path("reports/post_audit_remediation/kind_live_verification_evidence.json")


def run(cmd: list[str], timeout: int = 30) -> dict[str, object]:
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    return {
        "rc": p.returncode,
        "out": (p.stdout or "").strip(),
        "err": (p.stderr or "").strip(),
    }


def main() -> int:
    res: dict[str, object] = {"context": CTX}

    # 1. Live Pods across all 3 namespaces
    pods_cmd = run(["kubectl", "--context", CTX, "get", "pods", "-A", "-o", "json"])
    pods_raw = json.loads(str(pods_cmd["out"]))
    ns_pods: dict[str, list[dict[str, object]]] = {}
    for item in pods_raw["items"]:
        ns = item["metadata"]["namespace"]
        if ns not in ("aiops-platform", "aiops-observability", "app-workload"):
            continue
        name = item["metadata"]["name"]
        phase = item["status"].get("phase")
        cs = item["status"].get("containerStatuses") or []
        ready = all(c.get("ready") for c in cs) if cs else False
        restarts = sum(int(c.get("restartCount", 0)) for c in cs)
        ns_pods.setdefault(ns, []).append(
            {"name": name, "phase": phase, "ready": ready, "restarts": restarts}
        )
    res["pods"] = ns_pods

    # 2. Live RBAC matrix
    rbac_checks = {
        "executor_patch_reservation": [
            "kubectl", "--context", CTX, "auth", "can-i", "patch",
            "deployments/reservation-service", "-n", "app-workload",
            "--as=system:serviceaccount:aiops-platform:aiops-executor-sa",
        ],
        "worker_patch_reservation": [
            "kubectl", "--context", CTX, "auth", "can-i", "patch",
            "deployments/reservation-service", "-n", "app-workload",
            "--as=system:serviceaccount:aiops-platform:aiops-worker-sa",
        ],
        "broker_patch_reservation": [
            "kubectl", "--context", CTX, "auth", "can-i", "patch",
            "deployments/reservation-service", "-n", "app-workload",
            "--as=system:serviceaccount:aiops-platform:aiops-broker-sa",
        ],
        "broker_patch_availability": [
            "kubectl", "--context", CTX, "auth", "can-i", "patch",
            "deployments/availability-service", "-n", "app-workload",
            "--as=system:serviceaccount:aiops-platform:aiops-broker-sa",
        ],
        "broker_patch_gateway": [
            "kubectl", "--context", CTX, "auth", "can-i", "patch",
            "deployments/booking-gateway", "-n", "app-workload",
            "--as=system:serviceaccount:aiops-platform:aiops-broker-sa",
        ],
        "broker_patch_platform": [
            "kubectl", "--context", CTX, "auth", "can-i", "patch",
            "deployments", "-n", "aiops-platform",
            "--as=system:serviceaccount:aiops-platform:aiops-broker-sa",
        ],
    }
    res["rbac"] = {k: run(v)["out"] for k, v in rbac_checks.items()}

    # 3. Live CEL + HTTPS Webhook admission enforcement (dry-run=server)
    res["admission"] = {
        "broker_replica_patch_denied": run([
            "kubectl", "--context", CTX,
            "--as=system:serviceaccount:aiops-platform:aiops-broker-sa",
            "patch", "deployment", "reservation-service", "-n", "app-workload",
            "--dry-run=server", "-p", json.dumps({"spec": {"replicas": 5}}),
        ]),
        "broker_unpinned_image_denied": run([
            "kubectl", "--context", CTX,
            "--as=system:serviceaccount:aiops-platform:aiops-broker-sa",
            "patch", "deployment", "reservation-service", "-n", "app-workload",
            "--dry-run=server", "-p",
            json.dumps({
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [
                                {"name": "reservation-service", "image": "aiops/reservation-service:mutable"}
                            ]
                        }
                    }
                }
            }),
        ]),
        "broker_missing_permit_webhook_denied": run([
            "kubectl", "--context", CTX,
            "--as=system:serviceaccount:aiops-platform:aiops-broker-sa",
            "patch", "deployment", "reservation-service", "-n", "app-workload",
            "--dry-run=server", "-p",
            json.dumps({
                "metadata": {"annotations": {"test.audit/probe": "1"}},
                "spec": {
                    "template": {
                        "spec": {
                            "containers": [{
                                "name": "reservation-service",
                                "image": "aiops/reservation-service@sha256:" + ("a" * 64),
                            }]
                        }
                    }
                },
            }),
        ]),
        "admin_platform_deploy_allowed": run([
            "kubectl", "--context", CTX,
            "patch", "deployment", "operations-console", "-n", "aiops-platform",
            "--dry-run=server", "-p",
            json.dumps({"metadata": {"annotations": {"test.audit/scope-ok": "1"}}}),
        ]),
    }

    # 4. Live Operations API + Heartbeats + Observability
    api_probe = """
import json, urllib.error, urllib.request
def get(url, hdrs=None):
    req = urllib.request.Request(url, headers=hdrs or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, r.read().decode("utf-8", "ignore")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "ignore")
def post(url, body, hdrs=None):
    h = {"Content-Type": "application/json"}
    if hdrs:
        h.update(hdrs)
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers=h, method="POST")
    with urllib.request.urlopen(req, timeout=5) as r:
        return r.status, r.read().decode("utf-8", "ignore")
out = {}
out["api_ready"] = get("http://127.0.0.1:8000/health/ready")[0]
_, login_txt = post("http://127.0.0.1:8000/api/v1/auth/login", {"username": "admin", "password": "Admin@AIOps2026!"})
tok = json.loads(login_txt)["access_token"]
hdr = {"Authorization": f"Bearer {tok}"}
st_ov, ov_txt = get("http://127.0.0.1:8000/api/v1/platform/overview", hdr)
ov = json.loads(ov_txt)
out["overview_status"] = st_ov
out["overview_keys"] = sorted(list(ov.keys()))
out["overview_heartbeats"] = ov.get("heartbeats") or ov.get("service_heartbeats") or ov.get("services") or []
st_con, con_txt = get("http://operations-console.aiops-platform.svc.cluster.local:80/")
out["console_http_status"] = st_con
out["console_html_bytes"] = len(con_txt)
st_sf, sf_txt = get("http://127.0.0.1:8000/api/v1/safety/status", hdr)
out["safety_status"] = st_sf
out["safety"] = json.loads(sf_txt)
st_pr, pr_txt = get("http://prometheus.aiops-observability.svc.cluster.local:9090/api/v1/targets")
targets = json.loads(pr_txt)["data"]["activeTargets"] if st_pr == 200 else []
out["prom_status"] = st_pr
out["prom_targets_total"] = len(targets)
out["prom_targets_up"] = sum(1 for t in targets if t.get("health") == "up")
out["prom_jobs"] = sorted({t.get("labels", {}).get("job", "") for t in targets})
st_lk, lk_txt = get("http://loki.aiops-observability.svc.cluster.local:3100/ready")
st_tp, tp_txt = get("http://tempo.aiops-observability.svc.cluster.local:3200/ready")
out["loki_ready"] = {"status": st_lk, "body": lk_txt.strip()[:80]}
out["tempo_ready"] = {"status": st_tp, "body": tp_txt.strip()[:80]}
print(json.dumps(out))
"""
    r_api = run([
        "kubectl", "--context", CTX, "exec", "-n", "aiops-platform",
        "deploy/operations-api", "--", "python", "-c", api_probe,
    ])
    res["live_api_and_obs"] = json.loads(str(r_api["out"])) if r_api["rc"] == 0 else r_api

    # 5. Live webhook HTTPS readiness probe
    wh_probe = (
        "import urllib.request, ssl; "
        "ctx=ssl._create_unverified_context(); "
        "r=urllib.request.urlopen('https://127.0.0.1:8081/health/ready', context=ctx, timeout=5); "
        "print(r.status, r.read().decode())"
    )
    res["live_webhook_https_ready"] = run([
        "kubectl", "--context", CTX, "exec", "-n", "aiops-platform",
        "deploy/remediation-admission-webhook", "--", "python", "-c", wh_probe,
    ])

    # 6. Live workload HTTP traffic + Prometheus metric check
    gw_probe = """
import json, urllib.request
s1 = urllib.request.urlopen("http://127.0.0.1:8001/health/live", timeout=5).status
s2 = urllib.request.urlopen("http://127.0.0.1:8001/health/ready", timeout=5).status
s3 = urllib.request.urlopen("http://127.0.0.1:8001/availability?event_id=evt-1", timeout=5).status
m = urllib.request.urlopen("http://127.0.0.1:8001/metrics", timeout=5).read().decode("utf-8", "ignore")
print(json.dumps({"health_live": s1, "health_ready": s2, "availability": s3, "metrics_bytes": len(m), "has_http_metric": ("http_request" in m or "request_duration" in m)}))
"""
    r_gw = run([
        "kubectl", "--context", CTX, "exec", "-n", "app-workload",
        "deploy/booking-gateway", "--", "python", "-c", gw_probe,
    ])
    res["live_workload_probe"] = json.loads(str(r_gw["out"])) if r_gw["rc"] == 0 else r_gw

    # 7. Host RAM & Docker stats
    vm = psutil.virtual_memory()
    res["host_ram"] = {
        "total_gb": round(vm.total / 1024**3, 2),
        "used_gb": round(vm.used / 1024**3, 2),
        "percent": vm.percent,
    }
    res["docker_stats"] = str(
        run(["docker", "stats", "--no-stream", "--format", "{{.Name}} | {{.MemUsage}} | {{.MemPerc}}"])["out"]
    ).splitlines()

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(json.dumps(res, indent=2), encoding="utf-8")
    print(json.dumps(res, indent=2))

    # FND-05: Fail non-zero if any mandatory check is missing or unhealthy!
    failures: list[str] = []
    for ns_name in ("aiops-platform", "aiops-observability", "app-workload"):
        for pod in ns_pods.get(ns_name, []):
            if pod["phase"] != "Succeeded" and not pod["ready"]:
                failures.append(f"pod_not_ready:{ns_name}/{pod['name']}")
    api_obs = res.get("live_api_and_obs") or {}
    if not isinstance(api_obs, dict) or api_obs.get("api_ready") != 200:
        failures.append("operations_api_not_ready")
    if int(api_obs.get("prom_targets_total", 0)) == 0 or int(api_obs.get("prom_targets_up", 0)) < int(api_obs.get("prom_targets_total", 0)):
        failures.append(f"prometheus_targets_unhealthy:{api_obs.get('prom_targets_up')}/{api_obs.get('prom_targets_total')}")
    if (res.get("live_webhook_https_ready") or {}).get("rc") != 0:
        failures.append("webhook_https_not_ready")
    if failures:
        sys.stderr.write("FND-05 MANDATORY CHECK FAILURES: " + ", ".join(failures) + "\n")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

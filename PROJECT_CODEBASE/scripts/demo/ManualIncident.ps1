param(
    [Parameter(Mandatory)]
    [ValidateSet('Preflight', 'Start', 'Restore')]
    [string]$Action
)

$ErrorActionPreference = 'Stop'
$program = @'
import json
import sys
import time
import urllib.request
from collections import Counter

base = "http://127.0.0.1:8010"
healthy = {"consumer_paused": False, "dns_fault": False, "cpu_burn_ms": 0}
trial = dict(healthy, cpu_burn_ms=500)


def request(path, body=None):
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(base + path, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=3) as response:
        return json.load(response)


def set_mode(mode):
    receipt = request("/_test/fault-mode", mode)
    if receipt.get("mode") != mode or request("/orders/stats")["mode"] != mode:
        raise RuntimeError("Switch readback did not match requested mode")
    print(f"Confirmed mode: {mode}", flush=True)


action = sys.argv[1].lower()
stats = request("/orders/stats")
if action == "restore":
    if stats["mode"] not in (trial, healthy):
        raise RuntimeError("Unexpected test mode. Ask the operator who enabled it to restore it.")
    if stats["mode"] == trial:
        set_mode(healthy)
    else:
        print("Mode already healthy", flush=True)
    sys.exit(0)

if stats["mode"] != healthy or stats["queue_depth"] != 0:
    raise RuntimeError("Requires healthy test mode and an empty queue. Stop other demo traffic.")
print(f"Preflight healthy, queue depth {stats['queue_depth']}", flush=True)
if action == "preflight":
    sys.exit(0)

try:
    set_mode(trial)
    deadline = time.monotonic() + 140
    counts = Counter()
    while time.monotonic() < deadline:
        tick = time.monotonic()
        result = request("/orders", {"sku": "DEMO-ORDER", "quantity": 1})
        status = result.get("status", "")
        counts[status] += 1
        if status != "QUEUED" or result.get("queue_depth", 5) >= 5:
            raise RuntimeError("Trial stopped because queue or order behavior changed")
        time.sleep(max(0, 1 - (time.monotonic() - tick)))
    print(f"Trial order outcomes: {dict(counts)}", flush=True)
finally:
    current = request("/orders/stats")["mode"]
    if current == trial:
        set_mode(healthy)
    elif current != healthy:
        raise RuntimeError("Test mode changed concurrently. Inspect it with the operator.")
'@

$program | docker exec -i aiops-course-local-control-plane kubectl --kubeconfig=/etc/kubernetes/admin.conf -n app-workload exec -i deployment/order-processor -- python - $Action
if ($LASTEXITCODE -ne 0) {
    throw "Demo command failed (exit $LASTEXITCODE). Use -Action Restore if Start was interrupted."
}

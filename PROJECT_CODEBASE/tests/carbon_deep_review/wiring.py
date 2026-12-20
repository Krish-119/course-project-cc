"""FND-04 and FR-008. Check shipped manifests and direct source wiring."""
import ast
from pathlib import Path
import yaml
import json

docs = yaml.safe_load_all(Path("deploy/k8s/base/platform/platform-services.yaml").read_text(encoding="utf8"))
for item in docs:
    if item and item["kind"]=="Deployment":
        for container in item["spec"]["template"]["spec"]["containers"]:
            print(item["metadata"]["name"], "readiness", "readinessProbe" in container, "liveness", "livenessProbe" in container)
for root in ["platform","scripts"]:
    for path in Path(root).rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8-sig"))):
            if isinstance(node,ast.Call) and ast.unparse(node.func).split(".")[-1] in {
                "enqueue_durable_job","claim_next_durable_job","evaluate_generalized_sli_window","reconcile_pod_discovery"}:
                print(path,node.lineno,ast.unparse(node.func),[ast.unparse(k.value) for k in node.keywords if k.arg=="job_type"])

"""FT-04 / FR-16. Only run against the isolated review cluster with its private kubeconfig."""
import base64
import json
import subprocess
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path.cwd()))
from scripts.setup.bootstrap_webhook_tls import generate_webhook_certs

ctx = "kind-carbon-review-1214"


def kube(*args, data=None):
    return subprocess.run(["kubectl", "--context", ctx, *args], input=data,
                          text=True, capture_output=True, check=True).stdout


def deploy():
    assert {x["metadata"]["name"] for x in json.loads(kube("get", "nodes", "-ojson"))["items"]} == {
        "carbon-review-1214-control-plane", "carbon-review-1214-worker"}
    assert "aiops-platform" not in kube("get", "namespaces")
    objects = list(yaml.safe_load_all(kube("kustomize", "deploy/k8s/overlays/local")))
    for obj in objects:
        if obj["kind"] == "Namespace":
            kube("create", "-f", "-", data=json.dumps(obj))
    ca, cert, key = generate_webhook_certs()
    tls = {"apiVersion":"v1","kind":"Secret","metadata":{"name":"webhook-tls","namespace":"aiops-platform"},
           "type":"kubernetes.io/tls","data":{"tls.crt":base64.b64encode(cert).decode(),"tls.key":base64.b64encode(key).decode()}}
    selected = [tls]
    for obj in objects:
        name = obj["metadata"]["name"]
        if obj["kind"] in ("Namespace", "Ingress") or name == "aiops-broker-rolebinding":
            continue
        if obj["kind"] == "ValidatingWebhookConfiguration":
            wh, = obj["webhooks"]
            assert wh["failurePolicy"] == "Fail" and wh["namespaceSelector"]["matchLabels"] == {"kubernetes.io/metadata.name":"app-workload"}
            assert "aiops-broker-sa" in wh["matchConditions"][0]["expression"]
            wh["clientConfig"]["caBundle"] = base64.b64encode(ca).decode()
        if obj["kind"] == "Deployment":
            container = obj["spec"]["template"]["spec"]["containers"][0]
            if name == "mutation-broker":
                assert {"name":"AIOPS_BROKER_DISPATCH_MODE","value":"DISABLED"} in container["env"]
            if name in ("intelligence-worker","recovery-executor"):
                assert any(x.get("value") == "OBSERVE_ONLY" for x in container["env"])
            if name == "booking-gateway":
                obj["spec"]["replicas"] = 2
        selected.append(obj)
    data = json.dumps({"apiVersion":"v1","kind":"List","items":selected})
    for flag in ("--dry-run=server","--dry-run=none"):
        try:
            print(kube("apply",flag,"-f","-",data=data))
        except subprocess.CalledProcessError as e:
            print([line[:140] for line in e.stderr.splitlines() if "Error" in line])
            raise


if __name__ == "__main__" and sys.argv[1:] == ["deploy"]:
    deploy()

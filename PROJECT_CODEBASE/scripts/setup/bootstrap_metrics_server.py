"""Pinned Kubernetes metrics-server v0.7.2 bootstrap for local KIND HPA (K04)."""

from __future__ import annotations

import os
import subprocess
import sys

METRICS_SERVER_URL = "https://github.com/kubernetes-sigs/metrics-server/releases/download/v0.7.2/components.yaml"


def main() -> int:
    ctx = os.environ.get("AIOPS_KUBE_CONTEXT")
    cmd_base = ["kubectl"] + (["--context", ctx] if ctx else [])

    # Check if metrics.k8s.io is already registered
    chk = subprocess.run(cmd_base + ["get", "apiservice", "v1beta1.metrics.k8s.io"], capture_output=True, text=True)
    if chk.returncode != 0:
        import urllib.request

        manifest = urllib.request.urlopen(METRICS_SERVER_URL, timeout=20).read().decode("utf-8")
        # Inject --kubelet-insecure-tls for local KIND self-signed kubelet certificates
        manifest = manifest.replace(
            "- --metric-resolution=15s",
            "- --metric-resolution=15s\n        - --kubelet-insecure-tls",
        )
        proc = subprocess.run(cmd_base + ["apply", "-f", "-"], input=manifest, text=True, capture_output=True)
        if proc.returncode != 0:
            sys.stderr.write(proc.stderr)
            return proc.returncode
    wait = subprocess.run(
        cmd_base + ["rollout", "status", "deployment/metrics-server", "-n", "kube-system", "--timeout=90s"],
        capture_output=True,
        text=True,
    )
    print(wait.stdout.strip() or wait.stderr.strip())
    return wait.returncode


if __name__ == "__main__":
    raise SystemExit(main())

"""Idempotent host/KIND egress helper for local Ollama qwen3.5:4b proxy access (R1).

Ensures:
1. Scoped Calico-overlap SNAT/MASQUERADE rule on aiops-course-local worker node(s)
   for pod egress -> 192.168.65.254:11435.
2. `ollama-local-auth` Secret in `aiops-platform` + loopback proxy `ollama_local_proxy.py` on 127.0.0.1:11435.
3. Optional 1-token CPU pre-warm of `qwen3.5:4b` with `think=false`, `keep_alive="15m"`.

Supports `--disable` for clean reversible teardown and `--dry-run` for offline checks.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
CLUSTER_NAME = "aiops-course-local"
STATE_DIR = ROOT / "tmp" / CLUSTER_NAME
KUBECONFIG_PATH = STATE_DIR / "kubeconfig"
TOKEN_PATH = STATE_DIR / "ollama-proxy-token"
PID_PATH = STATE_DIR / "ollama-proxy.pid"
PROXY_SCRIPT = Path(__file__).resolve().with_name("ollama_local_proxy.py")

PROXY_HOST = "127.0.0.1"
PROXY_PORT = 11435
GATEWAY_IP = "192.168.65.254"
POD_CIDR = "192.168.0.0/16"
ALLOWED_MODEL = "qwen3.5:4b"

IPTABLES_RULE_ARGS = (
    f"-s {POD_CIDR} -d {GATEWAY_IP}/32 -p tcp --dport {PROXY_PORT} -j MASQUERADE"
)


def build_iptables_ensure_cmd() -> str:
    return (
        f"iptables -t nat -C POSTROUTING {IPTABLES_RULE_ARGS} 2>/dev/null "
        f"|| iptables -t nat -I POSTROUTING 1 {IPTABLES_RULE_ARGS}"
    )


def build_iptables_remove_cmd() -> str:
    return (
        f"if iptables -t nat -C POSTROUTING {IPTABLES_RULE_ARGS} 2>/dev/null; then "
        f"iptables -t nat -D POSTROUTING {IPTABLES_RULE_ARGS}; fi"
    )


def ensure_proxy_token(token_path: Path = TOKEN_PATH, *, dry_run: bool = False) -> str:
    env_tok = os.getenv("AIOPS_OLLAMA_PROXY_TOKEN", "").strip()
    if env_tok:
        return env_tok
    if token_path.is_file():
        existing = token_path.read_text(encoding="utf-8").strip()
        if existing:
            return existing
    token = secrets.token_hex(32)
    if not dry_run:
        token_path.parent.mkdir(parents=True, exist_ok=True)
        token_path.write_text(token, encoding="utf-8")
    return token


def discover_worker_nodes(
    cluster_name: str = CLUSTER_NAME,
    *,
    state_dir: Path = STATE_DIR,
) -> list[str]:
    nodes_file = state_dir / "nodes.json"
    if nodes_file.is_file():
        try:
            data = json.loads(nodes_file.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                workers = [str(name) for name in data.keys() if "worker" in str(name)]
                if workers:
                    return sorted(workers)
        except Exception:
            pass
    if shutil.which("docker"):
        try:
            res = subprocess.run(
                ["docker", "ps", "--filter", f"name={cluster_name}-worker", "--format", "{{.Names}}"],
                capture_output=True,
                text=True,
                check=False,
                timeout=10,
            )
            if res.returncode == 0:
                found = [line.strip() for line in res.stdout.splitlines() if line.strip()]
                if found:
                    return sorted(found)
        except Exception:
            pass
    return [f"{cluster_name}-worker"]


def ensure_worker_snat_rules(
    nodes: list[str],
    *,
    remove: bool = False,
    dry_run: bool = False,
) -> dict[str, Any]:
    cmd_str = build_iptables_remove_cmd() if remove else build_iptables_ensure_cmd()
    if dry_run:
        return {"status": "DRY_RUN", "action": "remove" if remove else "ensure", "nodes": nodes, "command": cmd_str}
    if not shutil.which("docker"):
        return {"status": "SKIPPED", "reason": "docker_cli_unavailable", "nodes": nodes}

    results: dict[str, str] = {}
    all_ok = True
    for node in nodes:
        proc = subprocess.run(
            ["docker", "exec", node, "sh", "-c", cmd_str],
            capture_output=True,
            text=True,
            check=False,
            timeout=15,
        )
        if proc.returncode == 0:
            results[node] = "removed" if remove else "ensured"
        else:
            all_ok = False
            results[node] = f"error:{(proc.stderr or proc.stdout).strip()[:200]}"
    return {"status": "OK" if all_ok else "PARTIAL", "nodes": results}


def ensure_k8s_auth_secret(
    token: str,
    *,
    kubeconfig: Path = KUBECONFIG_PATH,
    namespace: str = "aiops-platform",
    secret_name: str = "ollama-local-auth",
    dry_run: bool = False,
) -> dict[str, Any]:
    if dry_run:
        return {"status": "DRY_RUN", "namespace": namespace, "secret": secret_name}
    if not kubeconfig.is_file() or not shutil.which("kubectl"):
        return {"status": "SKIPPED", "reason": "kubeconfig_or_kubectl_missing"}
    env = dict(os.environ, KUBECONFIG=str(kubeconfig))
    manifest = json.dumps(
        {
            "apiVersion": "v1",
            "kind": "Secret",
            "metadata": {"name": secret_name, "namespace": namespace},
            "type": "Opaque",
            "data": {"token": base64.b64encode(token.encode("utf-8")).decode("ascii")},
        }
    )
    proc = subprocess.run(
        ["kubectl", "apply", "-f", "-"],
        input=manifest,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    if proc.returncode == 0:
        return {"status": "OK", "namespace": namespace, "secret": secret_name}
    return {"status": "ERROR", "detail": (proc.stderr or proc.stdout).strip()[:200]}


def _probe_proxy_health(token: str, *, host: str = PROXY_HOST, port: int = PROXY_PORT, timeout_s: float = 2.0) -> bool:
    req = urllib.request.Request(
        f"http://{host}:{port}/health",
        headers={"Authorization": f"Bearer {token}"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            return resp.status == 200
    except Exception:
        return False


def _port_open(host: str = PROXY_HOST, port: int = PROXY_PORT) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.5)
        return sock.connect_ex((host, port)) == 0


def ensure_proxy_running(
    token: str,
    *,
    port: int = PROXY_PORT,
    state_dir: Path = STATE_DIR,
    dry_run: bool = False,
) -> dict[str, Any]:
    if dry_run:
        return {"status": "DRY_RUN", "listen": f"{PROXY_HOST}:{port}", "script": str(PROXY_SCRIPT)}
    if _probe_proxy_health(token, port=port):
        return {"status": "ALREADY_RUNNING", "listen": f"{PROXY_HOST}:{port}"}
    if _port_open(PROXY_HOST, port):
        return {"status": "PORT_CONFLICT", "listen": f"{PROXY_HOST}:{port}"}

    state_dir.mkdir(parents=True, exist_ok=True)
    out_log = (state_dir / "ollama-proxy.out").open("ab")
    err_log = (state_dir / "ollama-proxy.err").open("ab")
    env = dict(
        os.environ,
        AIOPS_OLLAMA_PROXY_TOKEN=token,
        AIOPS_OLLAMA_PROXY_PORT=str(port),
        AIOPS_OLLAMA_PROXY_TIMEOUT_S=os.getenv("AIOPS_OLLAMA_PROXY_TIMEOUT_S", "65"),
    )
    kwargs: dict[str, Any] = {
        "cwd": str(ROOT),
        "env": env,
        "stdout": out_log,
        "stderr": err_log,
        "stdin": subprocess.DEVNULL,
    }
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.DETACHED_PROCESS
    else:
        kwargs["start_new_session"] = True

    proc = subprocess.Popen([sys.executable, str(PROXY_SCRIPT)], **kwargs)
    out_log.close()
    err_log.close()
    (state_dir / "ollama-proxy.pid").write_text(str(proc.pid), encoding="utf-8")

    deadline = time.monotonic() + 8.0
    while time.monotonic() < deadline:
        if _probe_proxy_health(token, port=port):
            return {"status": "STARTED", "pid": proc.pid, "listen": f"{PROXY_HOST}:{port}"}
        time.sleep(0.25)
    return {"status": "ERROR", "reason": "proxy_failed_health_check", "pid": proc.pid}


def stop_owned_proxy(*, state_dir: Path = STATE_DIR, dry_run: bool = False) -> dict[str, Any]:
    pid_file = state_dir / "ollama-proxy.pid"
    if dry_run:
        return {"status": "DRY_RUN", "pid_file": str(pid_file)}
    if not pid_file.is_file():
        return {"status": "NOT_RUNNING"}
    try:
        pid = int(pid_file.read_text(encoding="utf-8").strip())
    except ValueError:
        pid_file.unlink(missing_ok=True)
        return {"status": "INVALID_PID_CLEARED"}
    try:
        import psutil

        if psutil.pid_exists(pid):
            proc = psutil.Process(pid)
            cmdline = " ".join(proc.cmdline())
            if "ollama_local_proxy" in cmdline:
                proc.terminate()
                proc.wait(timeout=5)
                pid_file.unlink(missing_ok=True)
                return {"status": "STOPPED", "pid": pid}
            return {"status": "SKIPPED_UNOWNED", "pid": pid}
    except Exception:
        pass
    pid_file.unlink(missing_ok=True)
    return {"status": "CLEARED_STALE_PID", "pid": pid}


def prewarm_model(
    token: str,
    *,
    port: int = PROXY_PORT,
    model: str = ALLOWED_MODEL,
    timeout_s: float = 65.0,
    dry_run: bool = False,
) -> dict[str, Any]:
    if dry_run:
        return {"status": "DRY_RUN", "model": model, "endpoint": f"http://{PROXY_HOST}:{port}/api/chat"}
    body = json.dumps(
        {
            "model": model,
            "messages": [{"role": "user", "content": "ok"}],
            "stream": False,
            "think": False,
            "keep_alive": "15m",
            "options": {"num_ctx": 1536, "num_predict": 1, "temperature": 0.0},
        }
    ).encode("utf-8")
    req = urllib.request.Request(
        f"http://{PROXY_HOST}:{port}/api/chat",
        data=body,
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {token}",
        },
        method="POST",
    )
    t0 = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            _ = resp.read()
            return {"status": "OK", "model": model, "elapsed_ms": int((time.monotonic() - t0) * 1000)}
    except urllib.error.HTTPError as exc:
        return {"status": "ERROR", "http_status": exc.code, "elapsed_ms": int((time.monotonic() - t0) * 1000)}
    except Exception as exc:
        return {"status": "UNAVAILABLE", "reason": type(exc).__name__, "elapsed_ms": int((time.monotonic() - t0) * 1000)}


def ensure_ollama_egress(
    *,
    disable: bool = False,
    skip_prewarm: bool = False,
    dry_run: bool = False,
    cluster_name: str = CLUSTER_NAME,
    state_dir: Path = STATE_DIR,
) -> dict[str, Any]:
    nodes = discover_worker_nodes(cluster_name=cluster_name, state_dir=state_dir)
    if disable:
        snat = ensure_worker_snat_rules(nodes, remove=True, dry_run=dry_run)
        proxy = stop_owned_proxy(state_dir=state_dir, dry_run=dry_run)
        return {"mode": "disable", "snat": snat, "proxy": proxy}

    token = ensure_proxy_token(state_dir / "ollama-proxy-token", dry_run=dry_run)
    snat = ensure_worker_snat_rules(nodes, remove=False, dry_run=dry_run)
    secret = ensure_k8s_auth_secret(token, kubeconfig=state_dir / "kubeconfig", dry_run=dry_run)
    proxy = ensure_proxy_running(token, state_dir=state_dir, dry_run=dry_run)
    prewarm = (
        {"status": "SKIPPED"}
        if skip_prewarm
        else prewarm_model(token, dry_run=dry_run)
    )
    return {
        "mode": "enable",
        "snat": snat,
        "secret": secret,
        "proxy": proxy,
        "prewarm": prewarm,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ensure local KIND Ollama egress, proxy, auth secret, and prewarm.")
    parser.add_argument("--disable", action="store_true", help="Remove scoped SNAT rule and stop owned proxy.")
    parser.add_argument("--skip-prewarm", action="store_true", help="Skip 1-token qwen3.5:4b warm-up request.")
    parser.add_argument("--dry-run", action="store_true", help="Print planned actions without mutating cluster or host.")
    args = parser.parse_args(argv)

    summary = ensure_ollama_egress(
        disable=args.disable,
        skip_prewarm=args.skip_prewarm,
        dry_run=args.dry_run,
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

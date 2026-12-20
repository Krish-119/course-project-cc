"""Project-owned local KIND profile. Run from the repository root with start, status or stop."""
import argparse
import base64
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

import psutil
import yaml

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.setup.bootstrap_webhook_tls import generate_webhook_certs

NAME = "aiops-course-local"
STATE = ROOT / "tmp" / NAME
CONFIG = STATE / "kubeconfig"
PORT = 18760
ENV = dict(os.environ, KUBECONFIG=str(CONFIG), AIOPS_KUBE_CONTEXT="kind-" + NAME)
CALICO = "https://raw.githubusercontent.com/projectcalico/calico/v3.31.2/manifests/calico.yaml"


def run(*args, data=None, capture=False):
    result = subprocess.run(args, cwd=ROOT, env=ENV, check=True, input=data, text=True,
                            stdout=subprocess.PIPE if capture else None)
    return result.stdout


def verify_owner():
    if not CONFIG.is_file():
        raise SystemExit("Missing private profile configuration. Refusing to adopt an existing cluster.")
    uid = run("kubectl", "get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}", capture=True)
    if uid != (STATE / "uid").read_text():
        raise SystemExit("Cluster identity differs from the project record.")


def build():
    images = []
    versions = {}
    for name, context, dockerfile, args in [
        ("platform-worker", ".", "deploy/docker/Dockerfile.platform", []),
        ("operations-api", ".", "platform/api/Dockerfile", []),
        ("operations-console", "console", "console/Dockerfile", []),
        ("order-processor", ".", "workload_secondary/order_processor/Dockerfile", []),
        *[(name, "workload", "workload/Dockerfile", ["--build-arg", "SERVICE_DIR="+directory,
           "--build-arg", "SERVICE_PORT="+port]) for name, directory, port in [
               ("booking-gateway","gateway","8001"), ("availability-service","availability","8002"),
               ("reservation-service","reservation","8003")]]
    ]:
        tag = "aiops/" + name + ":course-local"
        run("docker","build","-t",tag,"-f",dockerfile,*args,context)
        digest = run("docker","image","inspect","--format","{{.Id}}",tag,capture=True).strip()
        immutable = "aiops/" + name + ":course-" + digest.split(":")[1][:16]
        run("docker","tag",tag,immutable)
        versions["aiops/"+name] = immutable
        images.append(immutable)
    with tempfile.TemporaryDirectory(dir=STATE) as tmp:
        archive = str(Path(tmp) / "project.tar")
        run("docker","save","--platform","linux/amd64","-o",archive,*images)
        run("kind","load","image-archive",archive,"--name",NAME,"--nodes",NAME+"-worker")


    return versions


def deploy(versions):
    docs = list(yaml.safe_load_all(run("kubectl","kustomize","deploy/k8s/overlays/local",capture=True)))
    selected = []
    for obj in docs:
        name = obj["metadata"]["name"]
        if obj["kind"] in ("Ingress","ValidatingWebhookConfiguration") or name=="aiops-broker-rolebinding":
            continue
        if obj["kind"] in ("Deployment","Job"):
            for container in obj["spec"]["template"]["spec"]["containers"]:
                if container["image"].startswith("aiops/"):
                    container["image"] = versions[container["image"].split(":")[0]]
                    container["imagePullPolicy"] = "Never"
                if name=="ops-db-migrate":
                    container["env"].append({"name":"AIOPS_REGISTER_ORDER_PROCESSOR","value":"true"})
                    obj["metadata"]["name"] = "ops-db-migrate-" + container["image"].split("-")[-1]
                if name=="mutation-broker" and {"name":"AIOPS_BROKER_DISPATCH_MODE","value":"DISABLED"} not in container["env"]:
                    raise SystemExit("Unsafe broker profile")
        selected.append(obj)
    run("kubectl","apply","-f","-",data=yaml.safe_dump_all([x for x in selected if x["kind"]=="Namespace"]))
    secrets = json.loads(run("kubectl","get","secrets","-n","aiops-platform","-o","json",capture=True))
    existing = next((s for s in secrets["items"] if s["metadata"]["name"]=="webhook-tls"),None)
    if existing:
        ca = existing["data"]["ca.crt"]
    else:
        root,cert,key = generate_webhook_certs()
        encoded = {k:base64.b64encode(v).decode() for k,v in [("ca.crt",root),("tls.crt",cert),("tls.key",key)]}
        ca = encoded["ca.crt"]
        run("kubectl","create","-f","-",data=json.dumps(dict(apiVersion="v1",kind="Secret",
            metadata=dict(name="webhook-tls",namespace="aiops-platform"),type="kubernetes.io/tls",data=encoded)))
    for obj in docs:
        if obj["kind"]=="ValidatingWebhookConfiguration":
            for hook in obj["webhooks"]:
                if hook["failurePolicy"]!="Fail" or "aiops-broker-sa" not in str(hook.get("matchConditions")):
                    raise SystemExit("Webhook scope refused")
                hook["clientConfig"]["caBundle"]=ca
            selected.append(obj)
    databases = [x for x in selected if x["kind"] not in ("Deployment", "Job", "ValidatingWebhookConfiguration")]
    run("kubectl","apply","-f","-",data=yaml.safe_dump_all(databases))
    for namespace, database in [("aiops-platform","ops-postgres"),("app-workload","app-postgres")]:
        run("kubectl","rollout","status","statefulset/"+database,"-n",namespace,"--timeout=600s")
    for job in (x for x in selected if x["kind"]=="Job"):
        run("kubectl","apply","-f","-",data=yaml.safe_dump(job))
        run("kubectl","wait","--for=condition=Complete","job/"+job["metadata"]["name"],"-n",job["metadata"]["namespace"],"--timeout=180s")
    applications = [x for x in selected if x["kind"] in ("Deployment","ValidatingWebhookConfiguration")]
    run("kubectl","apply","-f","-",data=yaml.safe_dump_all(applications))


def _same_path(a, b):
    return os.path.normcase(os.path.abspath(str(a))) == os.path.normcase(os.path.abspath(str(b)))


def _cmdline_flag_value(cmdline, short_flag, long_flag):
    for idx, arg in enumerate(cmdline):
        if arg in (short_flag, long_flag) and idx + 1 < len(cmdline):
            return cmdline[idx + 1]
        if arg.startswith(long_flag + "="):
            return arg.split("=", 1)[1]
        if short_flag and arg.startswith(short_flag) and len(arg) > len(short_flag):
            return arg[len(short_flag):]
    return None


def _is_course_forward_process(proc):
    try:
        name = os.path.splitext(proc.name().lower())[0]
        cmdline = proc.cmdline()
    except (psutil.Error, OSError):
        return False
    if name != "kubectl" or "port-forward" not in cmdline:
        return False
    if _cmdline_flag_value(cmdline, "-n", "--namespace") != "aiops-platform":
        return False
    if not any(
        arg in ("svc/operations-console", "service/operations-console", "services/operations-console")
        for arg in cmdline
    ):
        return False
    if not any(arg in (f"{PORT}:80", f"127.0.0.1:{PORT}:80") for arg in cmdline):
        return False
    kubeconfig = _cmdline_flag_value(cmdline, None, "--kubeconfig")
    if kubeconfig:
        return _same_path(kubeconfig, CONFIG)
    try:
        env_kubeconfig = proc.environ().get("KUBECONFIG", "")
    except (AttributeError, psutil.Error, OSError):
        return False
    return any(part and _same_path(part, CONFIG) for part in env_kubeconfig.split(os.pathsep))


def _port_listener_pids(port):
    try:
        conns = psutil.net_connections(kind="inet")
    except (AttributeError, psutil.Error, OSError, RuntimeError):
        return None
    pids = set()
    saw_unknown_pid = False
    for conn in conns:
        laddr = getattr(conn, "laddr", None)
        if not laddr or getattr(laddr, "port", None) != port:
            continue
        if getattr(conn, "status", None) != psutil.CONN_LISTEN:
            continue
        ip = getattr(laddr, "ip", "")
        if ip not in ("127.0.0.1", "0.0.0.0", "::1", "::", "::ffff:127.0.0.1", ""):
            continue
        if conn.pid is None:
            saw_unknown_pid = True
        else:
            pids.add(conn.pid)
    if pids:
        return pids
    if saw_unknown_pid:
        return None
    return set()


def _is_conflicting_kubectl(proc):
    try:
        name = os.path.splitext(proc.name().lower())[0]
        cmdline = proc.cmdline()
    except (psutil.Error, OSError):
        return False
    if name != "kubectl" or "port-forward" not in cmdline:
        return False
    return any(str(PORT) in arg for arg in cmdline) and not _is_course_forward_process(proc)


def probe_console_http(timeout=2):
    url = f"http://127.0.0.1:{PORT}/health/ready"
    try:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            if response.status != 200:
                return False, False
            raw = response.read()
    except OSError:
        return False, False
    try:
        payload = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        return True, False
    is_course = (
        isinstance(payload, dict)
        and payload.get("status") == "ready"
        and payload.get("database") == "ops_db"
    )
    return True, is_course


def is_unowned_course_forward(require_http=True):
    pids = _port_listener_pids(PORT)
    if pids:
        for pid in pids:
            try:
                proc = psutil.Process(pid)
            except (psutil.Error, OSError):
                return False
            if not _is_course_forward_process(proc):
                return False
    else:
        matched = False
        for proc in psutil.process_iter():
            if _is_conflicting_kubectl(proc):
                return False
            if _is_course_forward_process(proc):
                matched = True
        if not matched:
            return False
    if not require_http:
        return True
    http_ready, is_course_payload = probe_console_http()
    return http_ready and is_course_payload


def forward():
    marker = STATE / "forward.pid"
    if not marker.is_file():
        return None
    try:
        pid = int(marker.read_text().strip())
    except (ValueError, OSError):
        return None
    if not psutil.pid_exists(pid):
        return None
    try:
        proc = psutil.Process(pid)
    except (psutil.Error, OSError):
        return None
    if _is_course_forward_process(proc):
        return proc
    return None


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("action",choices=["start","stop","status"])
    args=parser.parse_args()
    for command in ["docker","kubectl","kind"]:
        if not shutil.which(command):
            raise SystemExit("Missing "+command)
    if args.action=="start" and subprocess.call(["docker","info"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL):
        run("docker","desktop","start")
    run("docker","info","--format","{{.ServerVersion}}")
    nodes = [NAME+"-control-plane", NAME+"-worker"]
    owned = STATE/"nodes.json"
    current = json.loads("[" + ",".join(run("docker","ps","-a","--filter",
        "label=io.x-k8s.kind.cluster="+NAME,"--format","{{json .}}",capture=True).splitlines()) + "]")
    exists = bool(current)
    if exists:
        ids = {row["Names"]: row["ID"] for row in current}
        if not owned.exists() or ids != json.loads(owned.read_text()):
            raise SystemExit("Refusing to manage nodes outside the recorded profile")
        if any(row["State"] != "running" for row in current):
            if args.action != "start":
                print("Profile stopped or partially stopped")
                return
            run("docker","start",*nodes)
            for _ in range(60):
                if subprocess.call(["kubectl","get","ns","kube-system"],env=ENV,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)==0:
                    break
                time.sleep(2)
    if not exists and args.action!="start":
        print("Project profile absent")
        return
    if exists:
        verify_owner()
    if args.action == "status":
        run("kubectl", "get", "pods", "-A")
        owned = forward()
        http_ready, is_course_payload = probe_console_http()
        same_target = bool(owned) or (
            http_ready and is_course_payload and is_unowned_course_forward(require_http=False)
        )
        print("Console owned process", bool(owned))
        print("Console HTTP ready", http_ready)
        print("Console same target", same_target)
        return
    if args.action == "stop":
        proc = forward()
        if proc:
            proc.terminate()
            (STATE / "forward.pid").unlink(missing_ok=True)
        run("docker", "stop", NAME + "-worker", NAME + "-control-plane")
        return
    reusing_unowned = False
    if not forward():
        try:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", PORT))
        except OSError as exc:
            if exists and is_unowned_course_forward(require_http=True):
                reusing_unowned = True
            else:
                raise SystemExit(
                    f"Port 127.0.0.1:{PORT} is already in use and is not a verified course console forward."
                ) from exc
    if not exists:
        STATE.mkdir(parents=True,exist_ok=True)
        if psutil.virtual_memory().available < 3*2**30 or shutil.disk_usage(ROOT).free < 12*2**30:
            raise SystemExit("Insufficient headroom for a new two-node profile")
        config=yaml.safe_load((ROOT/"deploy/k8s/kind-config.yaml").read_text())
        config["name"]=NAME
        config["nodes"][0].pop("extraPortMappings",None)
        run("kind","create","cluster","--name",NAME,"--kubeconfig",str(CONFIG),"--config","-",data=yaml.safe_dump(config))
        uid=run("kubectl","get","ns","kube-system","-o","jsonpath={.metadata.uid}",capture=True)
        (STATE/"uid").write_text(uid)
        records = run("docker","ps","-a","--filter","label=io.x-k8s.kind.cluster="+NAME,
                      "--format","{{json .}}",capture=True)
        ids = {row["Names"]:row["ID"] for row in map(json.loads,records.splitlines())}
        if set(ids)!=set(nodes):
            raise SystemExit("Unexpected cluster node identities")
        owned.write_text(json.dumps(ids))
    run("kubectl","apply","-f",CALICO)
    run("kubectl","rollout","status","daemonset/calico-node","-n","kube-system","--timeout=600s")
    run("kubectl","wait","nodes","--all","--for=condition=Ready","--timeout=240s")
    run(sys.executable,"scripts/setup/bootstrap_metrics_server.py")
    versions = build()
    deploy(versions)
    for ns in ["app-workload","aiops-platform","aiops-observability"]:
        run("kubectl","wait","deployment","--all","-n",ns,"--for=condition=Available","--timeout=300s")
    if not forward():
        try:
            with socket.socket() as sock:
                sock.bind(("127.0.0.1", PORT))
            port_free = True
        except OSError:
            port_free = False
        if port_free:
            with (STATE / "forward.log").open("w") as log:
                proc = subprocess.Popen(
                    ["kubectl", "--kubeconfig", str(CONFIG), "port-forward", "-n", "aiops-platform",
                     "svc/operations-console", f"{PORT}:80"],
                    env=ENV, stdout=log, stderr=log,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
                )
            (STATE / "forward.pid").write_text(str(proc.pid))
        elif not (reusing_unowned and is_unowned_course_forward(require_http=False)):
            raise SystemExit(
                f"Port 127.0.0.1:{PORT} is already in use and is not a verified course console forward."
            )
    url=f"http://127.0.0.1:{PORT}"
    for _ in range(30):
        try:
            with urllib.request.urlopen(url+"/health/ready",timeout=3) as response:
                if response.status==200:
                    print("Console",url)
                    return
        except OSError:
            time.sleep(1)
    raise SystemExit("Console API readiness failed")


if __name__=="__main__":
    main()

"""FT-01. Run unchanged physical gates against a new, loopback-only Compose project."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import yaml

root = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(root))
source = root / "deploy/compose/docker-compose.yml"
out = root / "reports/codex_audit/evidence"
project = "codex-aiops-physical-1210"
spec = yaml.safe_load(source.read_text())
spec["name"] = project
for name, service in spec["services"].items():
    service["container_name"] = project + "-" + name
    service.pop("build", None)
    service["ports"] = [
        f"127.0.0.1:{int(host)+20000}:{internal}"
        for host, internal in (pair.split(":") for pair in service["ports"])
    ]
    if name in {"ops-postgres", "app-postgres"}:
        service.pop("ports")
    for i, volume in enumerate(service.get("volumes", [])):
        if volume.startswith("."):
            local, mount = volume.split(":", 1)
            service["volumes"][i] = (source.parent / local).resolve().as_posix() + ":" + mount

os.environ.update(GATEWAY_URL="http://127.0.0.1:38001", PROMETHEUS_URL="http://127.0.0.1:29090",
                  LOKI_URL="http://127.0.0.1:23100", TEMPO_URL="http://127.0.0.1:23200",
                  APP_PG_CONTAINER=project + "-app-postgres")
from experiments.scenarios import f1_pool_exhaustion

with tempfile.TemporaryDirectory() as scratch:
    compose = Path(scratch) / "compose.yaml"
    compose.write_text(yaml.safe_dump(spec), encoding="utf-8")
    command = ["docker", "compose", "-f", str(compose)]
    failed_gates = []
    try:
        subprocess.run(command + ["up","--no-build","--pull","never","-d","--wait"], check=True, timeout=150)
        for name, args in [
            ("healthy", ["experiments/driver/load_driver.py","healthy-chain","--count","100"]),
            ("c5", ["experiments/driver/load_driver.py","c5-integrity","--event-id","evt-004","--seat-id","S-001"]),
            ("f1", []),
            ("f3", ["experiments/scenarios/f3_db_lock_contention.py"]),
        ]:
            output_args = ["--output", str(out / (name + ".json"))]
            if name == "f1":
                f1_pool_exhaustion.COMPOSE_FILE = compose
                sys.argv = ["f1"] + output_args
                rc = f1_pool_exhaustion.main()
            else:
                rc = subprocess.run([sys.executable] + args + output_args, cwd=root).returncode
            print(f"FT-01 {name} exit={rc}", flush=True)
            if rc:
                failed_gates.append(name)
    finally:
        subprocess.run(command + ["stop"], check=True)
    if failed_gates:
        raise SystemExit("Unmet FT-01 gates: " + ", ".join(failed_gates))

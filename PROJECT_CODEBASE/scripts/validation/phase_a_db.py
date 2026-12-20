"""Phase A restricted-role regression runner for a fresh disposable PostgreSQL instance."""
from pathlib import Path
import os
import secrets
import subprocess
import sys
import time

env = dict(os.environ, POSTGRES_PASSWORD=secrets.token_hex(16), PYTHONPATH=str(Path("platform").resolve()),
           AIOPS_EMBEDDER_OFFLINE="1", AIOPS_REGISTER_ORDER_PROCESSOR="true", AIOPS_DISPOSABLE_PHASE_A="yes")
cid = subprocess.check_output(["docker","run","--rm","--pull","never","-d","-e","POSTGRES_PASSWORD",
    "-e","POSTGRES_DB=ops_db","-p","127.0.0.1::5432","pgvector/pgvector:pg16"], env=env,text=True).strip()
try:
    port = subprocess.check_output(["docker","port",cid,"5432/tcp"],text=True).strip().split(":")[-1]
    for _ in range(60):
        if subprocess.call(["docker","exec",cid,"pg_isready","-h","127.0.0.1"],stdout=subprocess.DEVNULL)==0:
            break
        time.sleep(.5)
    tail = f"@127.0.0.1:{port}/ops_db"
    env["OPS_DB_ADMIN_URL"]="postgresql://postgres:"+env["POSTGRES_PASSWORD"]+tail
    subprocess.run([sys.executable,"-m","api.migrations.migrate"],env=env,check=True)
    for role in ("worker","verifier"):
        password=secrets.token_hex(16)
        subprocess.run(["docker","exec","-i",cid,"psql","-U","postgres","-d","ops_db","-v","ON_ERROR_STOP=1"],
                       input=f"ALTER ROLE ops_{role} PASSWORD '{password}';",text=True,check=True)
        env[f"OPS_DB_{role.upper()}_URL"]=f"postgresql://ops_{role}:{password}"+tail
    sys.exit(subprocess.call([sys.executable,"-m","pytest","-q","--tb=short","tests/post_audit/test_phase_a_live_postgres.py",
        "tests/unit/test_phase_a_generalized_worker.py","tests/unit/test_observer_source_integrity.py"],env=env))
finally:
    subprocess.run(["docker","stop","-t","2",cid],check=True)

"""W3/FND-06. Rerun the historical eight tests in a new loopback-only fixture."""
import subprocess as sp
import os,sys,time,secrets
from pathlib import Path

env=dict(os.environ,POSTGRES_PASSWORD=secrets.token_hex(16),PYTHONPATH=str(Path('platform').resolve()),JWT_SECRET=secrets.token_hex(32))
env.pop("AIOPS_SEED_ADMIN_PASS",None)
cid=sp.check_output(['docker','run','--pull','never','--rm','-d','-p','127.0.0.1:28784:5432','-e','POSTGRES_PASSWORD','-e','POSTGRES_DB=ops_db','pgvector/pgvector:pg16'],env=env,text=True).strip()
try:
    for _ in range(60):
        if sp.call(['docker','exec',cid,'pg_isready','-h','127.0.0.1'],stdout=sp.DEVNULL)==0:
            break
        time.sleep(.5)
    suffix='@127.0.0.1:28784/ops_db'
    env['OPS_DB_ADMIN_URL']='postgresql://postgres:'+env['POSTGRES_PASSWORD']+suffix
    sp.run([sys.executable,'-m','api.migrations.migrate'],env=env,check=True,stdout=sp.DEVNULL)
    sp.run(['docker','exec',cid,'psql','-U','postgres','-d','ops_db','-c',"ALTER ROLE ops_runtime PASSWORD 'audit_pw'; ALTER ROLE ops_backup PASSWORD 'audit_pw'"],check=True)
    env.update(OPS_DB_RUNTIME_URL='postgresql://ops_runtime:audit_pw'+suffix,PG_BACKUP_CONTAINER=cid)
    sys.exit(sp.call([sys.executable,'-m','pytest','-q','--tb=no','-rs','tests/independent_audit'],env=env))
finally:
    sp.run(['docker','stop','-t','2',cid],check=True,stdout=sp.DEVNULL)

"""FND-08/AC-38. Empty-history negative control using only a newly created disposable container."""
import os,sys,secrets,tempfile,time,subprocess as sp
from pathlib import Path
sys.path.insert(0,str(Path.cwd()))
from scripts.backup_restore_verify import run_backup_restore_drill
env=dict(os.environ,POSTGRES_PASSWORD=secrets.token_hex(16),PYTHONPATH=str(Path('platform').resolve()))
for role in ('ADMIN','OPERATOR','VIEWER'):
    env['AIOPS_SEED_'+role+'_PASS']=secrets.token_hex(16)
cid=sp.check_output(['docker','run','--pull','never','--rm','-d','-p','127.0.0.1:28783:5432','-e','POSTGRES_PASSWORD','-e','POSTGRES_DB=ops_db','pgvector/pgvector:pg16'],env=env,text=True).strip()
try:
    for _ in range(60):
        if sp.call(['docker','exec',cid,'pg_isready','-h','127.0.0.1'],stdout=sp.DEVNULL)==0:
            break
        time.sleep(.5)
    base='postgresql://postgres:'+env['POSTGRES_PASSWORD']+'@127.0.0.1:28783/'
    env['OPS_DB_ADMIN_URL']=base+'ops_db'
    sp.run([sys.executable,'-m','api.migrations.migrate'],env=env,check=True,stdout=sp.DEVNULL)
    with tempfile.TemporaryDirectory() as tmp:
        result=run_backup_restore_drill(container_name=cid,source_dsn=base+'ops_db',
            restore_db_name='empty_history_review',restore_dsn=base+'empty_history_review',
            source_artifacts_dir=Path('platform/ranking/artifacts/generalized_v2'),backup_work_dir=Path(tmp))
        print({k:result[k] for k in ('status','verified_artifacts','replayed_incident_id','replay_deterministic')})
        assert result['replayed_incident_id']!='inc-restore-replay' or not result['replay_deterministic']
finally:
    sp.run(['docker','stop','-t','2',cid],check=True,stdout=sp.DEVNULL)

"""Isolated FR-16, FR-18, BR-18 and NFR-06 probe. Run from repository root."""
import asyncio, collections, json, os, pathlib, secrets, socket, subprocess as sp, sys, time
import asyncpg, httpx, psutil

out = pathlib.Path('reports/carbon_deep_review')
out.mkdir(exist_ok=True, parents=True)
py = sys.executable
env = os.environ.copy()
env.update(PYTHONPATH=str(pathlib.Path('platform').resolve()), POSTGRES_PASSWORD=secrets.token_hex(18),
           JWT_SECRET=secrets.token_hex(32), AIOPS_API_URL='http://127.0.0.1:28641')
env['VITE_PROXY_TARGET'] = env['AIOPS_API_URL']
for name in ['PROMETHEUS','LOKI','TEMPO','BOOKING_GATEWAY','AVAILABILITY_SERVICE','RESERVATION_SERVICE']:
    env[name+'_URL']='http://127.0.0.1:28644'
env['APP_DB_URL']='postgresql://127.0.0.1:28644/disabled'
for role in ['VIEWER','ADMIN','OPERATOR']:
    env[f'AIOPS_{role}_PASS'] = env[f'AIOPS_SEED_{role}_PASS'] = secrets.token_hex(18)
for port in [28641,28642,28643,28644]:
    with socket.socket() as s:
        s.bind(('127.0.0.1', port))
cid = sp.check_output(['docker','run','--pull','never','--rm','-d','-p','127.0.0.1:28643:5432',
                       '-e','POSTGRES_PASSWORD','-e','POSTGRES_DB=ops_db','pgvector/pgvector:pg16'],env=env,text=True).strip()
processes = []
def start(args, cwd=None):
    p = sp.Popen(args,env=env,cwd=cwd,stdout=sp.DEVNULL)
    processes.append(p)
    return p

async def benchmark():
    db = await asyncpg.connect(env['OPS_DB_ADMIN_URL'])
    async with httpx.AsyncClient(base_url=env['AIOPS_API_URL'],trust_env=False,timeout=10) as c:
        auth = await c.post('/api/v1/auth/login',json=dict(username='viewer',password=env['AIOPS_VIEWER_PASS']))
        auth.raise_for_status()
        c.headers['Authorization'] = 'Bearer '+auth.json()['access_token']
        async def measure(path):
            t = time.perf_counter()
            r = await c.get('/api/v1/'+path)
            return r.status_code, round((time.perf_counter()-t)*1000,2)
        async def snapshot():
            return dict(rss_MiB=round(proc.memory_info().rss/2**20,2),cpu_s=sum(proc.cpu_times()[:2]),
                        db_sessions=await db.fetchval("select count(*) from pg_stat_activity where usename='ops_runtime'"))
        data = dict(startup_s=startup,initial=await snapshot(),rounds=[])
        for n in range(3):
            batch = {}
            for path in ['me','incidents','applications','platform/overview','services']:
                rows = []
                for i in range(5):
                    rows.extend(await asyncio.gather(*(measure(path) for j in range(4))))
                times = sorted(x[1] for x in rows)
                batch[path] = dict(status=collections.Counter(x[0] for x in rows),p50_ms=times[9],p95_ms=times[18])
            data['rounds'].append(dict(results=batch,sample=await snapshot()))
        await asyncio.sleep(2)
        data['idle'] = await snapshot()
        if '--decisions' not in sys.argv:
            (out/'08_samples.json').write_text(json.dumps(data,indent=2))
    # FR-18 lifecycle fixture only. No telemetry, evidence, model outputs or receipts.
    env['UI_INCIDENT']=str(await db.fetchval("""
        INSERT INTO incidents(app_id,fingerprint,incident_type,operation,trigger_symptom,
          severity,status,first_impact_utc,last_impact_utc)
        VALUES ('seat-reservation','ui-only','MONITORING_DEGRADED','ui-test',
          'UI fixture without telemetry','INFO','OPEN',now(),now()) RETURNING incident_id"""))
    await db.close()

async def verify():
    # FR-14. Run exactly one non-actuating verifier job from the console.
    from verifier.main import process_one_verification_job_v2
    admin = await asyncpg.connect(env['OPS_DB_ADMIN_URL'])
    pw = secrets.token_hex(18)
    await admin.execute(f"ALTER ROLE ops_verifier PASSWORD '{pw}'")
    worker = await asyncpg.connect('postgresql://ops_verifier:'+pw+tail)
    try:
        outcome = await process_one_verification_job_v2(worker, worker_id='ui-probe')
        state = await admin.fetchrow("""
            SELECT status, (SELECT count(*) FROM recovery_attributions) AS attributions,
            (SELECT count(*) FROM incident_timeline WHERE event_type='RECOVERY_VERIFIED_V2') AS timeline
            FROM incidents WHERE incident_id=$1""",env['UI_INCIDENT'])
        (out/'07_verifier.json').write_text(json.dumps(dict(outcome=outcome,state=dict(state)),indent=2))
    finally:
        await worker.close()
        await admin.close()

try:
    for i in range(40):
        if not sp.call(['docker','exec',cid,'pg_isready','-h','127.0.0.1'],stdout=sp.DEVNULL):
            break
        time.sleep(.5)
    tail='@127.0.0.1:28643/ops_db'
    env['OPS_DB_ADMIN_URL']='postgresql://postgres:'+env['POSTGRES_PASSWORD']+tail
    sp.run([py,'-m','api.migrations.migrate'],env=env,check=True)
    sys.path.insert(0,env['PYTHONPATH'])
    from shared.config import Settings
    env['OPS_DB_URL']=Settings.model_fields['ops_db_url'].default.split('@')[0]+tail
    t=time.perf_counter()
    proc=psutil.Process(start([py,'-m','uvicorn','api.main:app','--host','127.0.0.1','--port','28641','--log-level','error']).pid)
    with httpx.Client(trust_env=False) as client:
        for i in range(100):
            try:
                if client.get(env['AIOPS_API_URL']+'/health/ready').status_code==200:
                    break
            except httpx.ConnectError:
                pass
            time.sleep(.1)
        else:
            raise RuntimeError('API not ready')
    startup=round(time.perf_counter()-t,3)
    start(['node','node_modules/vite/bin/vite.js','--port','28642','--strictPort'],'console')
    tests=sp.run([py,'-m','pytest','-q','-ra','--tb=short','tests/security/test_rbac_api.py','tests/contract/test_schemas.py','-m','live_api'],env=env,capture_output=True,text=True)
    print(tests.stdout[-1400:],tests.stderr[-300:],flush=True)
    asyncio.run(benchmark())
    ui=sp.run(['node','tests/carbon_deep_review/ui.cjs',*sys.argv[1:]],env=env)
    asyncio.run(verify())
    sys.exit(tests.returncode or ui.returncode)
finally:
    for p in processes:
        p.terminate()
        p.wait()
    sp.run(['docker','stop','-t','2',cid],check=True)

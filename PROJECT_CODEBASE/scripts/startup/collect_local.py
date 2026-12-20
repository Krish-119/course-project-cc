from contextlib import ExitStack
import subprocess as sp
import sys,time
from pathlib import Path
from course import CONFIG, NAME, verify_owner
verify_owner()
with ExitStack() as stack:
    args=[]
    for key, service, port in [('gateway','booking-gateway',8001),('order','order-processor',8010),('prometheus','prometheus',9090),('loki','loki',3100),('tempo','tempo',3200)]:
        ns='app-workload' if key in ('gateway','order') else 'aiops-observability'
        proc=sp.Popen(['kubectl','--kubeconfig',str(CONFIG),'port-forward','--address','127.0.0.1','-n',ns,'svc/'+service,':'+str(port)],stdout=sp.PIPE,text=True)
        stack.callback(proc.wait)
        stack.callback(proc.terminate)
        line=proc.stdout.readline()
        if not line.startswith('Forwarding from 127.0.0.1:'):
            sys.exit('Forward failed for '+service)
        args.extend(['--'+key+'-url','http://'+line.split()[2]])
    sp.run([sys.executable,'-m','experiments.collection.cli',*args,'--kubeconfig',str(CONFIG),'--cluster-id',NAME,'--seat-mode','availability','--flush-wait-s','15','--output-dir','tmp/course-data','--scenario-category','baseline','--split','train'],check=True)

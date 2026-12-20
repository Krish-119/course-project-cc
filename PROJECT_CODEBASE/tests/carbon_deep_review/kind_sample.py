"""FT-04 / FR-16. Read-only status and connectivity samples."""
import json
from kind_profile import kube

pods = json.loads(kube("get","pods","-A","-ojson"))["items"]
for pod in pods:
    ns = pod["metadata"]["namespace"]
    if ns in ("app-workload","aiops-platform","aiops-observability") or pod["metadata"]["name"].startswith("calico"):
        print(ns,pod["metadata"]["name"],pod["spec"]["nodeName"],
              [(cs["ready"], cs["restartCount"], cs.get("imageID")) for cs in pod["status"].get("containerStatuses",[])])
print(kube("get","hpa","-A"))
print(kube("get","networkpolicies","-A"))
targets = json.loads(kube("exec","-n","aiops-observability","prometheus-0","--","wget","-qO-",
                          "http://127.0.0.1:9090/api/v1/targets"))["data"]["activeTargets"]
for target in targets:
    print(target["labels"],target["health"],target["lastError"])
print(kube("get","services","-n","app-workload"))
print(kube("exec","-n","app-workload","deploy/booking-gateway","--","python","-c", """
import socket, urllib.request
for host in ['app-postgres.app-workload','ops-postgres.aiops-platform']:
    ip = socket.gethostbyname(host)
    try:
        socket.create_connection((ip,5432),timeout=3).close()
        print(host,ip,'connected')
    except OSError as exc:
        print(host,ip,str(exc))
for path in ['live','ready']:
    print(path, urllib.request.urlopen('http://127.0.0.1:8001/health/'+path, timeout=4).status)
"""))
import subprocess
for service in ("worker","executor","broker"):
    check = subprocess.run(["kubectl","--context","kind-carbon-review-1214","auth","can-i","patch",
                            "deployments/reservation-service","-n","app-workload",
                            "--as=system:serviceaccount:aiops-platform:aiops-"+service+"-sa"],
                           text=True,capture_output=True)
    print(service,"patch reservation",check.stdout.strip(),check.returncode)
ca = kube("get","validatingwebhookconfiguration","aiops-remediation-webhook-guard",
          "-ojsonpath={.webhooks[0].clientConfig.caBundle}")

print(kube("exec","-n","aiops-platform","deploy/remediation-admission-webhook","--","python","-c",f"""
import base64, ssl, socket
ctx = ssl.create_default_context(cadata=base64.b64decode('{ca}').decode())
host = 'remediation-admission-webhook.aiops-platform.svc'
with ctx.wrap_socket(socket.create_connection(('127.0.0.1',8081), timeout=5),server_hostname=host) as client:
    print('verified SAN, expires', client.getpeercert()['notAfter'])
    client.sendall(('GET /health/ready HTTP/1.1\\r\\nHost: '+host+'\\r\\nConnection: close\\r\\n\\r\\n').encode())
    print(client.recv(256).splitlines()[0])
"""))

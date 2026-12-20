"""FR-16 / FT-04 portability review. Run in a fresh isolated Python process."""
import json
import logging
import threading
import time
from urllib.request import urlopen, Request

import uvicorn
from opentelemetry import trace
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor
from opentelemetry.sdk.trace.export.in_memory_span_exporter import InMemorySpanExporter
from workload_secondary.order_processor.main import app

collector = InMemorySpanExporter()
provider = TracerProvider()
provider.add_span_processor(SimpleSpanProcessor(collector))
trace.set_tracer_provider(provider)
logging.basicConfig(level=logging.INFO)
server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=18711))
thread = threading.Thread(target=server.run, daemon=True)
thread.start()
for _ in range(100):
    if server.started:
        break
    time.sleep(.05)
assert server.started


def request(path, body=None):
    req = Request("http://127.0.0.1:18711" + path, data=json.dumps(body).encode() if body else None,
                  headers={"Content-Type": "application/json"})
    with urlopen(req, timeout=3) as response:
        content = response.read().decode()
        return response.status, content if path == "/metrics" else json.loads(content)


try:
    for i in range(3):
        code, order = request("/orders", {"sku": f"review-{i}", "quantity": 1})
        assert code == 202 and order["status"] == "QUEUED"
    time.sleep(1)
    print(request("/orders/stats"))
    print(request("/_test/fault-mode", {"dns_fault": True}))
    print(request("/orders", {"sku":"review-dns", "quantity":1}))
    for line in request("/metrics")[1].splitlines():
        if line.startswith(("order_http_requests_total", "order_processed_total","order_dns_errors_total")):
            print(line)
    spans = collector.get_finished_spans()
    for span in spans:
        print(span.name, format(span.context.trace_id, "032x"), dict(span.attributes))
    assert len(spans) == 3
finally:
    server.should_exit = True
    thread.join(timeout=3)

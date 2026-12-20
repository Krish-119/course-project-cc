# AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces

Greenfield Cloud Computing course project implementing an end-to-end **Observe → Detect → Investigate → Diagnose → Decide → Remediate → Verify** cloud operations platform at **₹0 monetary budget** on local Docker & Kubernetes (KIND v1.31+ / Calico).

## Architecture Overview
- **Product (`platform/`, `console/`):** 5 deployable services (`operations-api`, `intelligence-worker`, `recovery-executor`, `recovery-verifier`, `operations-console`) coordinated via PostgreSQL 16 (`pgvector`) `FOR UPDATE SKIP LOCKED` queues — zero Kafka, RabbitMQ, Redis, or paid cloud APIs.
- **Monitored Test Workload (`workload/`):** Minimal 3-service Seat Reservation app (`booking-gateway` → `availability-service` / `reservation-service` → `app-postgres`) with atomic idempotent reservations and explicit `db.pool.acquire` vs. `db.sql.execute` OpenTelemetry spans.
- **Observability Stack (`deploy/compose/`, `deploy/observability/`):** OpenTelemetry Collector, Prometheus (24h), Grafana Loki (24h OTLP), Grafana Tempo (24h), and `postgres-exporter` (~620 MiB total RAM).

## Quickstart (Local Morning Demo)
```powershell
# 1. Start the 10-container workload + observability + PostgreSQL stack
powershell -ExecutionPolicy Bypass -File scripts\startup\start_local.ps1

# 2. Apply ops_db PostgreSQL 16 + pgvector migrations and start Operations API (:8000)
$env:PYTHONPATH = "platform"
python platform\api\migrations\migrate.py
python -m uvicorn api.main:app --host 0.0.0.0 --port 8000

# 3. Start Operations Console (:5173)
cd console; npm.cmd install; npm.cmd run dev -- --host 127.0.0.1 --port 5173

# 4. Run full health check, FT-01 gate, and independent QA suite
powershell -ExecutionPolicy Bypass -File scripts\validation\health_check.ps1
powershell -ExecutionPolicy Bypass -File scripts\validation\run_ft01.ps1
pytest tests/ -v --tb=short
```

## Key Documents
- Faculty Morning Demo Guide: [`reports/MORNING_DEMO.md`](reports/MORNING_DEMO.md)
- Implementation Status & Test Results: [`reports/IMPLEMENTATION_STATUS.md`](reports/IMPLEMENTATION_STATUS.md), [`reports/TEST_RESULTS.md`](reports/TEST_RESULTS.md)
- Master Specifications: [`AIOps_Greenfield_Final_Engineering_Plan.md`](AIOps_Greenfield_Final_Engineering_Plan.md), [`docs/`](docs/)
- Repository Map & Agent Rules: [`REPOSITORY_MAP.md`](REPOSITORY_MAP.md), [`AGENTS.md`](AGENTS.md)

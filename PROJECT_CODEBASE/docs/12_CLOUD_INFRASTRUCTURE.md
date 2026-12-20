# 12. Cloud Infrastructure & Local Kubernetes Architecture (₹0 Budget)

**Project:** AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces  
**Hard Financial Constraint:** **₹0 strictly.** Zero paid cloud VMs, zero paid managed Kubernetes/databases, zero credit-card overage risk. Every cloud-native concept is demonstrated authentically on **local Kubernetes (KIND v1.31+ or K3s)** with portable IaC overlays, and every cloud service model claim is strictly honest.

---

## 12.1 Honest Cloud Service Model Classification (IaaS / PaaS / SaaS)

We **never** misrepresent self-managed local Kubernetes as managed PaaS or claim hosted cloud spend we did not incur:

| Cloud Concept | What We Actually Run (₹0) | Honest Academic Classification |
|---|---|---|
| **Compute & Orchestration** | Local Docker Engine + **KIND v1.31+** (or K3s on Linux/WSL2) running Kubernetes control-plane & worker nodes | **Self-managed Container Orchestration** (emulates cloud-native K8s API, scheduling, DNS, Ingress, RBAC, admission control, HPA, PVCs). Portable Terraform AWS/VM overlay is provided as IaC code only—not provisioned on paid accounts. |
| **IaaS (Optional Zero-Cost Only)** | *Only* if university OpenStack or verified zero-charge student VM is provided without billing risk | Genuine **IaaS** (VM, virtual network, firewall, block disk) — marked optional/unprovisioned unless institution supplies a ₹0 host. |
| **PaaS** | **NONE claimed in default ₹0 build.** | Self-managed PostgreSQL StatefulSets and local MinIO are **NOT managed PaaS** (RDS/EKS/S3 are explicitly excluded under ₹0 budget). Only **GitHub Actions** (free CI runner tier) represents a genuine hosted managed CI platform. |
| **Object Storage (S3-Compatible)** | Local **MinIO** container (`s3://aiops-evidence`, `s3://aiops-backups`) using standard AWS S3 SDK (`boto3`) with bucket versioning & lifecycle rules | **Self-hosted S3-Compatible Object Storage** (100% API-compatible with AWS S3; switching to hosted S3 requires changing only endpoint URL & credentials). |
| **SaaS-Style Delivery** | Authenticated web **Operations Console** (`operations-console`) served over TLS Ingress with RBAC roles (`VIEWER`, `OPERATOR`, `ADMIN`) | **SaaS-style application delivery model** (single-cluster course console, not commercial multi-tenant SaaS). |

---

## 12.2 Deployment Environments & Cluster Topology

1. **Tier 0 — Local Rapid Development (Docker Compose):** Used during Day 2–3 (Phase 0 vertical slice) to iterate rapidly on the 3 Seat Reservation services, `app-postgres`, and OTel instrumentation before K8s packaging.
2. **Tier 1 — Primary Demo & Evaluation Environment (Local KIND v1.31+ with Calico CNI):**
   - **Why KIND v1.31+?** Runs cleanly on Windows Docker Desktop / WSL2 / Linux, supports **Kubernetes 1.30+ GA `ValidatingAdmissionPolicy` (CEL)** natively, supports multi-worker topology (1 control-plane + 1 or 2 worker nodes) on a single laptop for genuine pod-eviction/scheduling demos, and loads local images directly (`kind load docker-image`) with zero registry fees.
   - **Why Calico CNI (disabling default Kindnet)?** Default `kindnet` does **not** enforce Kubernetes `NetworkPolicy`! Installing Calico (`disableDefaultCNI: true` in `kind-config.yaml`) ensures our default-deny namespace isolation is **genuinely enforced and testable** (`FR-16`).
3. **Tier 2 — Optional Hosted Cloud Overlay (`deploy/terraform/` + `deploy/k8s/overlays/cloud/`):** Maintained as syntax-validated IaC (Terraform VPC/SG/VM + Kustomize cloud overlay) ready for instant deployment if a ₹0 university/free VM is available—never deployed onto paid billing.

### Namespaces, Networking, TLS & Storage

| Namespace | Deployed Workloads | NetworkPolicy Posture | Storage / PVCs |
|---|---|---|---|
| **`app-workload`** | `booking-gateway` (HPA 1..3), `availability-service`, `reservation-service`, `app-postgres` | **Default-Deny Ingress/Egress.** Allows: Ingress → `booking-gateway:8000`; `booking-gateway` → `availability`/`reservation`; `availability`/`reservation` → `app-postgres:5432`; all → `otel-collector:4317/4318`; Prometheus → `/metrics`; `recovery-verifier` → `booking-gateway` & `app-postgres:5432` (RO); `intelligence-worker` → `app-postgres:5432` (RO). **Blocks** any connection to `ops-postgres` or `aiops-platform` APIs. | `app-postgres` PVC (`2 Gi`, `standard` StorageClass). |
| **`aiops-observability`** | `otel-collector`, `prometheus`, `loki`, `tempo`, `minio`, `postgres-exporter`, `kube-state-metrics` | **Default-Deny.** Accepts OTLP from `app-workload`; query access (`9090`/`3100`/`3200`/`9000`) permitted **only** from `aiops-platform` pods. Zero external Ingress exposure! | Prometheus `3 Gi`, Loki `2 Gi`, Tempo `3 Gi`, MinIO `2 Gi` (all 24h raw retention except MinIO 30d). |
| **`aiops-platform`** | `operations-console`, `operations-api`, `intelligence-worker`, `recovery-executor`, `recovery-verifier`, `ops-postgres` (`pgvector`) | **Default-Deny.** Ingress (TLS) → `operations-console` & `operations-api` only; `ops-postgres:5432` accessible only from platform pods; `intelligence-worker` egress allowed to optional host Ollama (`host.docker.internal:11434`). | `ops-postgres` PVC (`3 Gi`, `standard` StorageClass). |

- **Ingress & TLS:** `ingress-nginx` controller terminating TLS (`https://aiops.local` via `mkcert` / self-signed dev certificate stored in K8s `tls` Secret). Raw Prometheus, Loki, Tempo, MinIO, and both PostgreSQL databases are **never exposed via Ingress**.
- **Autoscaling (HPA):** `metrics-server` (with `--kubelet-insecure-tls` for KIND) drives a Kubernetes `HorizontalPodAutoscaler` (`autoscaling/v2`) on `booking-gateway`: `minReplicas: 1`, `maxReplicas: 3`, target CPU utilization `65%` of `150m` request, `stabilizationWindowSeconds: 60` on scaleDown. **PostgreSQL is never scaled via HPA.**
- **Backup & Restore:** `scripts/backup_dbs.ps1` runs `pg_dump -Fc` on `app-postgres` and `ops-postgres`, uploads checksummed archives to MinIO `s3://aiops-backups/`, and `scripts/restore_verify.ps1` restores into a fresh PVC instance to verify RPO = 1 run and RTO ≤15 min.
- **CI/CD (₹0):** GitHub Actions free public/student runner executing `ruff`, `mypy`, `pytest` unit/contract tests, `terraform validate`, `kustomize build` + `kubeconform` schema validation, and Docker image builds on every push.

---

## 12.3 Hardware Configurations & Component-Level Resource Estimates

| Component | CPU Request / Limit | Memory Request / Limit | Disk Cap | Notes |
|---|---|---|---|---|
| `booking-gateway` (1..3 pods) | `100m` / `300m` | `128 Mi` / `256 Mi` | — | HPA target (`65%` of `100m–150m`) |
| `availability-service` (1 pod) | `100m` / `250m` | `128 Mi` / `256 Mi` | — | Read-only DB client |
| `reservation-service` (1 pod) | `100m` / `300m` | `128 Mi` / `256 Mi` | — | Sole DB writer + pool instrumentation |
| `app-postgres` (PG 16) | `200m` / `500m` | `256 Mi` / `512 Mi` | `2 Gi` | `max_connections=100`, isolated PVC |
| `otel-collector` | `100m` / `300m` | `128 Mi` / `256 Mi` | — | `memory_limiter` at `200 MiB` |
| `prometheus` (24h retention) | `150m` / `400m` | `384 Mi` / `768 Mi` | `3 Gi` | 15s scrape, `--storage.tsdb.retention.size=2GB` |
| `loki` (single-binary, 24h) | `100m` / `300m` | `256 Mi` / `512 Mi` | `2 Gi` | Native OTLP log ingestion |
| `tempo` (monolithic, 24h) | `100m` / `300m` | `256 Mi` / `512 Mi` | `3 Gi` | 100% lab trace sampling |
| `minio` (single-node S3) | `50m` / `200m` | `128 Mi` / `256 Mi` | `2 Gi` | Bundles, model artifacts & `pg_dump` |
| `ops-postgres` (PG 16 + `pgvector`) | `200m` / `500m` | `384 Mi` / `768 Mi` | `3 Gi` | `shared_buffers=192MB`, HNSW in RAM |
| `operations-api` | `100m` / `300m` | `192 Mi` / `384 Mi` | — | FastAPI + RBAC |
| `intelligence-worker` | `200m` / `600m` | `384 Mi` / `768 Mi` | — | Includes `bge-small` ONNX (~130 Mi) + sklearn |
| `recovery-executor` | `50m` / `150m` | `96 Mi` / `192 Mi` | — | Minimal K8s client |
| `recovery-verifier` | `50m` / `150m` | `96 Mi` / `192 Mi` | — | Synthetic probe + RO DB view |
| `operations-console` (Nginx) | `25m` / `100m` | `32 Mi` / `64 Mi` | — | Static React build |
| K8s system (`calico`, `coredns`, `ingress`, `metrics-server`, `ksm`) | `300m` / `800m` | `600 Mi` / `1.2 Gi` | — | Cluster plumbing |
| **Core Cluster Total (No LLM)** | **~1.93 vCPU req** | **~3.6 GiB req / ~6.8 GiB peak** | **15 GiB** | **Fits 8 GB RAM laptop cleanly** |
| **Optional Host Ollama (`qwen2.5:3b`)** | Host CPU (4+ threads) | **~3.5–4.0 GiB RAM** | `2.5 GiB` | **Recommended 16 GB RAM laptop** |

### Three Supported Sizing Profiles

| Tier | Machine Spec | What Runs | Expected Experience |
|---|---|---|---|
| **Minimum (8 GB RAM, 4 vCPU)** | Entry student laptop | Full KIND cluster + all 5 platform services + 3 workloads + Prom/Loki/Tempo/MinIO + PG `pgvector` Hybrid RAG (**Ollama disabled** or run on teammate's machine over LAN) | Core ML RCA + RAG + Autonomous Remediation + Verification runs 100%; demonstrates `UNAVAILABLE_FALLBACK`. |
| **Recommended (16 GB RAM, 6–8 vCPU)** | Standard dev laptop | Full KIND cluster + **Host Ollama `qwen2.5:3b-instruct` (`Q4_K_M`)** | Full 8-layer architecture including bounded 4-step LLM investigation agent (~12–22s CPU). |
| **Enhanced (32 GB RAM or 2-Node KIND / Free VM)** | High-spec laptop or 2-worker KIND | Full stack + **2 KIND worker nodes** + optional `qwen2.5:7b-instruct` + optional Grafana | Enables genuine `kubectl drain` / worker-node eviction demonstration alongside full closed loop. |

---

## 12.4 Failure-Domain Honesty: Co-Located Monitoring & Single-Host Limits

1. **Single-Node Orchestration ≠ Node-Level Fault Tolerance:** On a single-node KIND cluster (1 host OS), a host power loss or full host disk takes down both `app-workload` and `aiops-platform`. We **explicitly disclose** this limitation and never claim production HA on one laptop. (Multi-worker KIND nodes on one host demonstrate Kubernetes *pod rescheduling across logical nodes*, not physical hardware redundancy.)
2. **Mitigating Co-Located Blast Radius Within One Host:**
   - **Process & DB Isolation:** `app-postgres` and `ops-postgres` are separate StatefulSets with separate PVCs and memory limits, so F3 DB lock contention or F1 pool saturation in `app-workload` **never** impairs `ops-postgres`, incident viewing, or remediation.
   - **Disk Quota Guards:** 24h retention + `--storage.tsdb.retention.size=2GB` + OTel `memory_limiter` prevent runaway telemetry from filling the host disk.
   - **Externalized Observer & Verification:** The `experiments/runner` (load generator + private ground truth) runs on the host outside Kubernetes, and `recovery-verifier` detects monitoring outages (`MONITORING_DEGRADED` / `VERIFICATION_INCONCLUSIVE`) rather than falsely reporting healthy status if observability dies (learning from the AWS Dec 2021 US-EAST-1 outage).

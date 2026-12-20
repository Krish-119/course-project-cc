# AIOps Course Project — Complete Setup, Run & Live Demo Guide
**Project:** AIOps Root Cause Analysis Using Metrics, Logs and Distributed Traces
**Team:** Arihant (`01FE24BCI092`, Roll `220`) & Krish Janagekar (`01FE24BCI097`, Roll `225`) — Division B, KLE Technological University
**Guide:** Dheeraj Sir

---

## 1. Important Note for Krish (Laptop & Ollama / GPU Setup)
- **Live Presentation Setup:** Tomorrow's live demo to Dheeraj Sir will run from **Arihant's laptop**, which has an **NVIDIA RTX 3050 6GB GPU** (Ollama `qwen3.5:4b` runs in ~2.5–3.9 seconds on GPU).
- **Running on Krish's Laptop (No GPU / CPU-Only):**
  1. Installed dependencies (`node_modules`, Python virtualenvs, Docker images, and model weights) are intentionally **excluded** from this ZIP so you can install them cleanly.
  2. To run **Ask AI** locally on a **CPU-only laptop**:
     - Install Ollama from https://ollama.com/download and pull the single approved model (~3.4 GB):
       ```powershell
       ollama pull qwen3.5:4b
       ```
     - Before starting the cluster/worker on CPU-only hardware, set `OLLAMA_NUM_GPU=0` on `intelligence-worker` (or let `Ask AI` run in **deterministic grounded fallback mode** — even when Ollama is completely off, the entire platform, ML diagnosis, Hybrid RAG runbooks, approval workflow, automated repair, and 3-window verification still work 100%!).
     - Expect ~30–50 seconds per `Ask AI` answer on CPU vs. ~2.5–3.9 seconds on Arihant's RTX 3050 GPU.

---

## 2. Prerequisites (Install Once on a Fresh Windows Laptop)
1. **Python 3.12+** (with `pip`)
2. **Node.js 20+** (with `npm`)
3. **Docker Desktop** (running with WSL2 backend, at least 6–8 GB RAM allocated)
4. **KIND** (`winget install Kubernetes.kind`) and **kubectl** (`winget install Kubernetes.kubectl`)
5. **Ollama** (optional for CPU-only study; required only for live LLM text synthesis): `ollama pull qwen3.5:4b`

---

## 3. Fresh Dependency Installation (Backend + Frontend)
Open PowerShell inside `PROJECT_CODEBASE/`:

### A. Python Backend & Tests
```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r platform\requirements.txt
# Optional for running unit/security tests:
pip install pytest pytest-asyncio httpx
```

### B. React + TypeScript Frontend (`console/`)
```powershell
cd console
npm install
npm run build
cd ..
```

---

## 4. How to Run the Complete Platform (Kubernetes + Backend + Frontend + Ollama)

### Option 1 — Full Local Kubernetes (KIND + Calico + Observability + 7 Platform Services + 2 Apps)
```powershell
# 1. Start or check the two-node KIND cluster and all services:
python scripts\startup\course.py status
# (On a brand-new laptop with no cluster yet, bootstrap with:)
python scripts\startup\course.py up

# 2. Start the authenticated local Ollama proxy (Terminal 1):
python scripts\startup\ollama_local_proxy.py

# 3. Forward the Operations Console (Terminal 2) -> http://127.0.0.1:18760/
kubectl --kubeconfig "tmp\aiops-course-local\kubeconfig" port-forward -n aiops-platform svc/operations-console 18760:80 --address 127.0.0.1

# 4. Forward the Seat Reservation Booking Gateway (Terminal 3) -> http://127.0.0.1:18001/
kubectl --kubeconfig "tmp\aiops-course-local\kubeconfig" port-forward -n app-workload svc/booking-gateway 18001:8001 --address 127.0.0.1
```

### Option 2 — Frontend Dev Server Only (Hot Reload against live 18760 backend)
```powershell
cd console
npm run dev
# Opens Vite dev server proxying /api to http://127.0.0.1:18760
```

### Verify Health
- Open `http://127.0.0.1:18760/health/ready` → expect `{"status":"ready","database":"ops_db"}`.
- Open `http://127.0.0.1:18760/login` and sign in using the local demo accounts (`operator` for daily triage, `admin` for `Review AI fix` approval & audit logs, `viewer` for read-only RBAC check).

---

## 5. How to Show the Live 3-Minute Demo to Dheeraj Sir
See `SUBMISSION_FOR_DHEERAJ_SIR/06_Demo_Verdict_and_PowerShell_Commands.md` for every exact copy-paste PowerShell command (Sections 2A–2D). Short flow:
1. **0:00–0:30 — Overview & Telemetry:** Show `Overview`, `Applications` (`Seat Reservation` + `Order Processor`), live CPU/RAM metrics, and `/intelligence` (`Ollama / AI Host` showing RTX 3050 6GB + `qwen3.5:4b`).
2. **0:30–1:15 — Controlled Fault & Live Popup:** Run Section 2B PowerShell command to inject the isolated `DB-01` pool fault (`2/0/2.0`) under booking traffic → live dashboard toast popup appears (~64s detection, ~1s UI popup) and stays in the unread bell across reload.
3. **1:15–2:00 — Evidence & Ask AI:** Click `Open incident` → show `Suspected` `DB-01`, scoped Logs/Metrics links, click `Ask AI` (`What failed?`, `How do you know?`, `Can the system fix this?`) → show live `qwen3.5:4b` response + clickable `/knowledge` runbook citations. Also open `Order Processor` (`NET-03` DNS) to prove non-database diagnosis + safe manual handoff.
4. **2:00–3:00 — Owner-Approved Autonomous Repair & Independent Recovery:** Sign in as `Admin` → click `Review AI fix` → inspect before/after (`2/0/2.0` → `10/5/5.0`), rollback plan & verification criteria → click `Approve`. Do NOT type any manual repair command! Watch `Applying fix → Verifying → Recovered` (`3/3` booking windows, `30/30` probes, `0` duplicate seats).
5. **After Demo:** Run Section 2D PowerShell command to re-lock all 4 safety gates (`OBSERVE_ONLY`, `DISABLED`, remove temporary `aiops-broker-rolebinding`, restore `15/5/2.0`).

---

## 6. What Is Inside This Package
- `00_START_HERE_SETUP_AND_DEMO_GUIDE.md` & `.docx` — This guide.
- `SUBMISSION_FOR_DHEERAJ_SIR/` — Everything Dheeraj Sir requested:
  - `01_AIOps_Presentation.pptx` (Updated 19-slide KLE Tech PPT)
  - `02_AIOps_Project_Report.docx` (Updated full project report)
  - `03_AIOps_Draft_Research_Paper.docx` (Updated IEEE-style draft research paper)
  - `04_Complete_Project_Explanation.docx` (Updated technical walkthrough)
  - `05_Learning_and_Viva_Study_Guide.md` & `.docx` (Plain-English study & viva guide for Krish)
  - `06_Demo_Verdict_and_PowerShell_Commands.md` & `06_rehearsal_evidence.json`
  - `07_Architecture_Diagrams/` & `08_Live_Verified_Screenshots/`
- `PROJECT_CODEBASE/` — Complete clean source code ready for GitHub push or local run.

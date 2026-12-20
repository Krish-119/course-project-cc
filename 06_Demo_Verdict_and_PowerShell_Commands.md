# R1–R5 Final Qualification Verdict & Live Faculty Demo Guide

**Cluster:** `aiops-course-local` (`kube-system` UID: `bbdea0dc-7894-4055-b73d-d5d9f09da09c`)  
**Official Console URL:** `http://127.0.0.1:18760/`  
**Workload Gateway URL:** `http://127.0.0.1:18001/`  
**Rehearsal Date (UTC):** `2026-12-20`  
**Overall Qualification Verdict:** **PASS** (Gate 1 + Gate 2 Code Review `9e8b3ebe` + Gate 2 Empirical Challenge `79496eb2` PASSED; operational dispatch safely re-locked post-rehearsal)

---

## 1. Launch URL & Startup Instructions

1. **Start the local loopback Ollama proxy (`127.0.0.1:11435` -> host Ollama `127.0.0.1:11434`, `qwen3.5:4b` only):**
   ```powershell
   # Reads bearer token automatically from tmp\aiops-course-local\ollama-proxy-token (never print token)
   python scripts\startup\ollama_local_proxy.py
   ```
2. **Start the Operations Console port-forward (`http://127.0.0.1:18760/`):**
   ```powershell
   kubectl --kubeconfig "tmp\aiops-course-local\kubeconfig" port-forward -n aiops-platform svc/operations-console 18760:80 --address 127.0.0.1
   ```
3. **Start the Seat Reservation Booking Gateway port-forward (`http://127.0.0.1:18001/`):**
   ```powershell
   kubectl --kubeconfig "tmp\aiops-course-local\kubeconfig" port-forward -n app-workload svc/booking-gateway 18001:8001 --address 127.0.0.1
   ```
4. **Open in browser:** `http://127.0.0.1:18760/` (sign in using your demo console operator/admin credentials; never embed passwords or tokens in scripts or docs).

---

## 2. Clean Copy-Paste Windows PowerShell Commands for Live Faculty Demo

### (A) Pre-Demo Health & Safety Check + Reversible Scoped Demo-Lab Unlock

Verify readiness and baseline configuration first:

```powershell
$KCFG = "tmp\aiops-course-local\kubeconfig"

# 1. Verify Console & Booking Gateway readiness
Invoke-RestMethod "http://127.0.0.1:18760/health/ready"
Invoke-RestMethod "http://127.0.0.1:18001/health/ready"

# 2. Verify baseline reservation-service numeric pool config (15 / 5 / 2.0, prof-default-15-5)
kubectl --kubeconfig $KCFG exec -n app-workload deployment/reservation-service -- `
  python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8003/internal/pool-config', timeout=3).read().decode())"

# 3. Confirm safety lock is currently enforced (all must be 'no')
kubectl --kubeconfig $KCFG auth can-i patch deployments.apps -n app-workload --as=system:serviceaccount:aiops-platform:aiops-worker-sa
kubectl --kubeconfig $KCFG auth can-i patch deployments.apps -n app-workload --as=system:serviceaccount:aiops-platform:aiops-executor-sa
kubectl --kubeconfig $KCFG auth can-i patch deployments.apps -n app-workload --as=system:serviceaccount:aiops-platform:aiops-broker-sa
```

**Optional Scoped Demo-Lab Unlock (Reversible — ONLY for the live autonomous repair demonstration, re-lock immediately via Section D):**

```powershell
$KCFG = "tmp\aiops-course-local\kubeconfig"

# 1. Switch seat-reservation policy mode from OBSERVE_ONLY -> HUMAN_APPROVAL
@'
UPDATE remediation_policies
SET mode = 'HUMAN_APPROVAL'
WHERE application_id = 'seat-reservation';
'@ | kubectl --kubeconfig $KCFG exec -i -n aiops-platform ops-postgres-0 -- `
  sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'

# 2. Bind aiops-broker-sa ONLY to least-privilege aiops-broker-role in app-workload
kubectl --kubeconfig $KCFG apply -f deploy\k8s\base\policies\executor-rbac.yaml

# 3. Enable scoped isolated-lab dispatch flags on worker, executor, and broker
kubectl --kubeconfig $KCFG set env deployment/intelligence-worker deployment/recovery-executor -n aiops-platform `
  LAB_REPAIR_ENABLED=true IS_ISOLATED_TEST_ENV=true
kubectl --kubeconfig $KCFG set env deployment/mutation-broker -n aiops-platform `
  AIOPS_BROKER_DISPATCH_MODE=TEST_ONLY

# 4. Wait for rollouts and confirm ONLY aiops-broker-sa can patch target Deployment/ConfigMap
kubectl --kubeconfig $KCFG rollout status deployment/intelligence-worker deployment/recovery-executor deployment/mutation-broker -n aiops-platform --timeout=120s
kubectl --kubeconfig $KCFG auth can-i patch deployments.apps/reservation-service -n app-workload --as=system:serviceaccount:aiops-platform:aiops-broker-sa
```

---

### (B) Trigger F1 Seat Reservation Fault (`prof-fault-2-0`) & Concurrent Booking Traffic

```powershell
$KCFG = "tmp\aiops-course-local\kubeconfig"

# 1. Inject DB-01 connection pool exhaustion profile (2 / 0 / 2.0s + 180ms tx work)
kubectl --kubeconfig $KCFG set env deployment/reservation-service -n app-workload `
  DB_POOL_SIZE=2 DB_MAX_OVERFLOW=0 DB_POOL_TIMEOUT_S=2.0 `
  POOL_PROFILE_CONFIGMAP=reservation-pool-fault POOL_PROFILE_ID=prof-fault-2-0 TX_WORK_MS=180
kubectl --kubeconfig $KCFG rollout status deployment/reservation-service -n app-workload --timeout=120s

# Verify live pod reports 2 / 0 / 2.0
kubectl --kubeconfig $KCFG exec -n app-workload deployment/reservation-service -- `
  python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8003/internal/pool-config', timeout=3).read().decode())"

# 2. Fetch real AVAILABLE seats from GET /availability, then run concurrent POST /reservations traffic (~75s)
$avail = Invoke-RestMethod "http://127.0.0.1:18001/availability?event_id=evt-001&limit=200"
$seats = @($avail.available_seats)
if ($seats.Count -lt 40) {
  $avail2 = Invoke-RestMethod "http://127.0.0.1:18001/availability?event_id=evt-002&limit=200"
  $evt = "evt-002"; $seats = @($avail2.available_seats)
} else {
  $evt = "evt-001"
}

$workers = 8
$perWorker = [Math]::Floor([Math]::Min($seats.Count, 160) / $workers)
$jobs = for ($w = 0; $w -lt $workers; $w++) {
  $slice = $seats[($w * $perWorker)..(($w + 1) * $perWorker - 1)]
  Start-Job -ArgumentList $evt, (,$slice), $w -ScriptBlock {
    param($EventId, $SeatSlice, $WorkerId)
    $ok = 0; $err500 = 0; $other = 0
    for ($round = 0; $round -lt 4; $round++) {
      foreach ($seat in $SeatSlice) {
        $key = "demo-f1-w$WorkerId-r$round-$seat-$([guid]::NewGuid().ToString('N').Substring(0,8))"
        $body = @{ event_id = $EventId; seat_id = $seat; customer_ref = "demo-faculty-f1"; operation_key = $key } | ConvertTo-Json
        try {
          $null = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:18001/reservations" `
            -Headers @{ "Idempotency-Key" = $key } -ContentType "application/json" -Body $body -TimeoutSec 6
          $ok++
        } catch {
          $code = $_.Exception.Response.StatusCode.value__
          if ($code -ge 500) { $err500++ } else { $other++ }
        }
      }
    }
    [pscustomobject]@{ worker = $WorkerId; ok = $ok; err500 = $err500; other = $other }
  }
}
$jobs | Wait-Job | Receive-Job | Format-Table -AutoSize
$jobs | Remove-Job
```

---

### (C) 3-Minute Live Faculty Demo Script

1. **0:00–0:35 · Overview & AI Host Readiness (`/`, `/intelligence`):**
   - Point out **Overview** KPI cards vs **Monitored Applications** (`Seat Reservation` & `Order Processor`) — explicit distinction between open backlog and live workload health.
   - Open **Intelligence -> AI Host / Ollama** to show live **NVIDIA GeForce RTX 3050 6GB Laptop GPU** VRAM telemetry routed securely through `intelligence-worker` (zero `operations-api` egress to the proxy).
2. **0:35–1:05 · Real-Time Fault Detection & Persistent Bell Alerts:**
   - Once the 2-window detector fires (`~60s` after fault traffic), point out the **live toast popup** (`New Incident Detected`).
   - Dismiss the toast -> show `Unread incident alerts (1)` in the top header bell -> reload the page (`F5`) to confirm the bell count persists without re-toasting.
3. **1:05–1:55 · Scoped Incident Workspace & Grounded Multi-Turn Ask AI (`/incidents/{id}`):**
   - Open the new `Seat Reservation` incident (`What happened`, `Why we think so`, `Evidence`, `Confidence & uncertainty`, `Next step`). Note explicit **Suspected** labeling (uncalibrated `ranking_score`, never `% probability`).
   - Click the scoped **Logs** and **Metrics** deep-links to show time-window + service pre-filtering.
   - Ask 2–3 follow-up questions in **Ask AI** (`qwen3.5:4b`) on `Seat Reservation` (cites `rb-m1-pool-restore`) and switch to `Order Processor` (`4a153ab6`, `NET-03` DNS/policy fault, cites `rb-net-dns-and-policy`, `Manual action needed` with zero auto-remediation), clicking a `/knowledge?doc=...&chunk=...` citation to show the approved runbook section.
4. **1:55–3:00 · Governance, Admin Approval & Autonomous Closed-Loop Recovery:**
   - Click **Review AI fix** -> inspect target (`reservation-service`), proposed profile (`10/5/5.0`, `reservation-pool-good-v1`), worst-case pool budget (`79 <= 85`), and rollback specification.
   - Explain negative guards (`VIEWER`/`OPERATOR` receive `403`, drifted `action_digest` returns `409`, duplicate approvals return `409`).
   - Click **Approve** (ADMIN) -> watch autonomous rollout (`MutationBroker` -> CEL webhook -> `reservation-service` updated to `10/5/5.0`) -> independent `recovery-verifier` runs `3 x 30s` synthetic booking & Prometheus checks -> incident transitions to **Recovered (`RESOLVED_VERIFIED`)** with `vw_seat_integrity = 0|0`.

---

### (D) Post-Demo Mandatory Safety Re-Lock & Rollback Commands

Run **immediately after the demo** to restore all 4 safety boundaries and baseline workload state:

```powershell
$KCFG = "tmp\aiops-course-local\kubeconfig"

# 1. Re-lock remediation policy to OBSERVE_ONLY in ops_db
@'
UPDATE remediation_policies
SET mode = 'OBSERVE_ONLY'
WHERE application_id = 'seat-reservation';
'@ | kubectl --kubeconfig $KCFG exec -i -n aiops-platform ops-postgres-0 -- `
  sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB"'

# 2. Remove mutation-broker write RoleBinding in app-workload
kubectl --kubeconfig $KCFG delete rolebinding aiops-broker-rolebinding -n app-workload --ignore-not-found

# 3. Disable broker dispatch & unset lab repair flags on worker/executor
kubectl --kubeconfig $KCFG set env deployment/mutation-broker -n aiops-platform AIOPS_BROKER_DISPATCH_MODE=DISABLED
kubectl --kubeconfig $KCFG set env deployment/intelligence-worker deployment/recovery-executor -n aiops-platform `
  LAB_REPAIR_ENABLED- IS_ISOLATED_TEST_ENV-

# 4. Restore reservation-service baseline numeric pool config (15 / 5 / 2.0, prof-default-15-5)
kubectl --kubeconfig $KCFG set env deployment/reservation-service -n app-workload `
  DB_POOL_SIZE=15 DB_MAX_OVERFLOW=5 DB_POOL_TIMEOUT_S=2.0 `
  POOL_PROFILE_CONFIGMAP=reservation-pool-config POOL_PROFILE_ID=prof-default-15-5 TX_WORK_MS-

kubectl --kubeconfig $KCFG rollout status deployment/mutation-broker deployment/intelligence-worker deployment/recovery-executor -n aiops-platform --timeout=120s
kubectl --kubeconfig $KCFG rollout status deployment/reservation-service -n app-workload --timeout=120s

# 5. Verify can-i patch = no for all 3 service accounts
kubectl --kubeconfig $KCFG auth can-i patch deployments.apps -n app-workload --as=system:serviceaccount:aiops-platform:aiops-worker-sa
kubectl --kubeconfig $KCFG auth can-i patch deployments.apps -n app-workload --as=system:serviceaccount:aiops-platform:aiops-executor-sa
kubectl --kubeconfig $KCFG auth can-i patch deployments.apps -n app-workload --as=system:serviceaccount:aiops-platform:aiops-broker-sa

# 6. Clean up demo reservations safely & verify seat integrity (0|0)
@'
BEGIN;
UPDATE seats s
SET status = 'AVAILABLE', updated_at_utc = NOW()
FROM reservations r
WHERE s.event_id = r.event_id AND s.seat_id = r.seat_id
  AND (r.customer_ref LIKE 'demo-%' OR r.customer_ref LIKE 'rehearsal-%');
DELETE FROM reservations
WHERE customer_ref LIKE 'demo-%' OR customer_ref LIKE 'rehearsal-%';
COMMIT;
SELECT duplicate_seat_count || '|' || orphan_reserved_seats FROM vw_seat_integrity;
'@ | kubectl --kubeconfig $KCFG exec -i -n app-workload app-postgres-0 -- `
  sh -c 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tA'
```

---

## 3. Verified Live Rehearsal Evidence Manifest

| Evidence Item | Recorded Value |
| :--- | :--- |
| **Cluster & Identity** | `aiops-course-local` (`kube-system` UID `bbdea0dc-7894-4055-b73d-d5d9f09da09c`) |
| **Incident ID** | `c84a5fd5-525c-4556-88bc-8513ca45e0ef` (`seat-reservation`, `DB-01`) |
| **Action ID** | `7eb5d89d-3165-4d80-8309-d0bbbef564f2` (`RESTORE_POOL_PROFILE`, `VERIFIED_RECOVERY`) |
| **Permit ID** | `7475fd00-1ebd-4e87-a454-3abe2814c54c` (`mutation-broker`) |
| **Dispatch ID** | `7965e510-f8a6-4885-a192-15576a93705b` |
| **Verification ID** | `5305d9d7-47b6-4e01-9d42-e6cc260c3ef3` (`VERIFIED_RECOVERY\|3\|30\|30\|0`) |
| **Attribution ID** | `9d192d39-d6f2-4e43-87d9-09227657b2ef` (`AIOPS_ACTION_ASSOCIATED_RECOVERY\|true`) |
| **Approval -> Verified Timestamps** | `approved_at_utc = 2026-12-20T16:04:46.509649Z`, `verified_at_utc = 2026-12-20T16:06:27.505332Z` |
| **Detection & Popup Latency** | `detection_to_record_ms = 63807`, `record_to_popup_ms = 1042` |
| **Numeric Pool Read-Backs** | `15/5/2.0` (`prof-default-15-5`) -> `2/0/2.0` (`prof-fault-2-0`) -> `10/5/5.0` (`reservation-pool-good-v1`) -> `15/5/2.0` (post-relock) |
| **Booking Outcomes** | Baseline `26/26` (`p95 = 204.56 ms`) -> Fault `681/684` (`3` 500s, `p95 = 1690.92 ms`) -> Verifier `30/30` (`197–289 ms`) -> Post-recovery `33/33` (`p95 = 203.04 ms`), `vw_seat_integrity = 0\|0` |
| **Negative & Safety Guards** | `VIEWER` approve -> `403`, `OPERATOR` approve -> `403`, drifted `action_digest` -> `409`, duplicate approve -> `409`; live `COMPENSATING_REVERT` observed on earlier inconclusive attempt `d50337fe` rolling back `2/0/2.0`; offline `UNAVAILABLE_FALLBACK` captured in `11_ask_ai_model_unavailable.png` |
| **Post-Rehearsal Safety State** | `remediation_policies.mode = OBSERVE_ONLY`, `AIOPS_BROKER_DISPATCH_MODE = DISABLED`, `can-i patch = no`, 5 pre-existing open incidents (`e0e70c32`, `a5002389`, `4a153ab6`, `5ae41bbe`, `44c85701`) verified untouched (`errors = []`), unrelated containers untouched |
| **Artifact Links** | [`reports/r1-r5-qualification/rehearsal.json`](rehearsal.json) · `reports/r1-r5-qualification/screenshots/` (`15` PNGs) · `reports/r1-r5-qualification/e2e_shots/` (`18` PNGs) · `reports/r1-r5-qualification/flash_qa/` (`4` PNGs) · [`GATE_RESULT.md`](C:\Users\ariha\.gemini\antigravity\brain\785726ad-9a55-4d54-bb88-a91b10ed5fdc\scratch\.agents\teamwork\orchestrator\GATE_RESULT.md) |

---

## 4. Honest One-Page PASS / FAIL / NOT TESTED Verdict Table

| Requirement / Gate | Scope & Verification Basis | Verdict | Notes / Observations |
| :--- | :--- | :--- | :--- |
| **R1 · Grounded Local AI (`qwen3.5:4b`) & Fallback** | Live host RTX 3050 proxy + `test_r1_r2_ollama_rag.py` (`9/9`) + offline UI capture (`11_ask_ai_model_unavailable.png`) | **PASS** | `COMPLETED` responses in `~2.5–7.5s`; `NO_MATCHING_RUNBOOK` (`44 ms`) and `UNAVAILABLE_FALLBACK` verified; zero write/shell tools |
| **R2 · Approved Hybrid RAG & Citations** | Re-indexed `14` docs / `78` chunks; clickable `/knowledge?doc=...&chunk=...` citations on `Seat Reservation` & `Order Processor` | **PASS** | Verified in live rehearsal & `GET /api/v1/knowledge/documents/{doc_id}` |
| **R3 · Multi-Turn Ask AI & UI Workspace** | `test_r3_ask_ai_contract.py` (`14/14`), 4-turn live dialogue, desktop (`1440x900`) & mobile (`390x844`) zero overflow | **PASS WITH OBSERVATION** | `flash` QA noted: RTX 3050 GPU/VRAM renders cleanly under `/intelligence` (`Ollama / AI Host`) rather than `/capacity`; `/capacity` has a minor CPU `%` of limit display discrepancy (`0.002 cores of 0.25 cores limit (94.0%)`) |
| **R4 · Autonomous Closed-Loop Lab Repair & Safety** | Live incident `c84a5fd5` -> `7eb5d89d` `VERIFIED_RECOVERY` (`10/5/5.0`), `30/30` verifier probes, `COMPENSATING_REVERT` on `d50337fe`, `test_r4_lab_repair_and_verifier.py` (`11/11`) | **PASS** | Re-locked to `OBSERVE_ONLY` + `DISABLED` + `can-i patch = no`; 5 pre-existing open incidents untouched |
| **R5 · Backend, Security, Contracts & Full Unit Regression** | Targeted Gate 1 suite (`83 passed, 6 skipped`), full suite (`194 passed, 6 skipped` + 1 transient CPU timing flake), standalone HGB (`3 passed in 22.55s`) | **PASS WITH OBSERVATION** | `test_hgb_shadow_preserves_lr_if_mad_decisions_and_supports_off_switch` had a transient latency overrun (`2680.23ms < 2500.0ms`) under concurrent live KIND load, passing `3/3` standalone (`22.55s`) |
| **Frontend Build, Typecheck & Console Unit Suite** | `tsc --noEmit` (`0`), `vite build` (`0`, `2209 modules`), `console_redesign.test.mjs` (`14/14`) + `18` Playwright E2E screenshots (`qa_01`–`qa_08b`) | **PASS** | `kustomize_exit=0`, `py_compile_exit=0` |
| **Isolated Unit Run Live-DB / `:8000` Hooks** | `test_task1_task5_live_postgres_e2e_grants_dedupe_and_approval_revocation` & 5 live `:8000` tests in `tests/security/test_rbac_api.py` | **NOT TESTED (in offline unit pytest)** | Skipped in isolated pytest when `OPS_DB_*` / `:8000` live server env vars are omitted; live RBAC (`403`/`409`) and DB grants were separately verified against `http://127.0.0.1:18760` and `ops_db` during rehearsal |

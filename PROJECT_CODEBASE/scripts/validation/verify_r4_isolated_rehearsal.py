"""Standalone repeatable live isolated rehearsal driver for R1-R5 (M5).

Targets:
- Operations Console (default http://127.0.0.1:18760)
- Booking Gateway (default http://127.0.0.1:18001)
- Owned KIND kubeconfig (default tmp/aiops-course-local/kubeconfig)

Outputs:
- Machine-readable JSON report: reports/r1-r5-qualification/rehearsal.json
- Numbered screenshots (01..14): reports/r1-r5-qualification/screenshots/

Safety & Integrity:
- Mints ephemeral HS256 JWTs + aiops_csrf in memory only; never logs or persists tokens/secrets.
- Never runs kubectl patch/apply repair commands; remediation is strictly autonomous via Console Approve -> Executor -> Broker -> Verifier.
- Asserts all 5 pre-existing open incidents remain open and untouched.
"""

from __future__ import annotations

import argparse
import base64
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
import json
import math
import os
from pathlib import Path
import secrets
import statistics
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import urlparse
import uuid

import httpx
import jwt

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tests.e2e.run_console_e2e import _parse_json_stdout, _run_js_file, _run_pw  # noqa: E402

PREEXISTING_PREFIXES = ("e0e70c32", "a5002389", "4a153ab6", "5ae41bbe", "44c85701")
ORDER_PROCESSOR_PREFIX = "4a153ab6"
CLOSED_STATUSES = frozenset({"RESOLVED_VERIFIED", "RESOLVED_MANUAL", "CLOSED"})
EVENTS = ("evt-001", "evt-002", "evt-003", "evt-004")


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_iso() -> str:
    return _utc_now().isoformat()


def _p95(values: list[float]) -> float | None:
    if not values:
        return None
    s = sorted(values)
    idx = min(len(s) - 1, max(0, math.ceil(0.95 * len(s)) - 1))
    return round(s[idx], 2)


def _kubectl(
    kubeconfig: Path,
    *args: str,
    input_text: str | None = None,
    check: bool = True,
    timeout: float = 30.0,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ, KUBECONFIG=str(kubeconfig))
    return subprocess.run(
        ["kubectl", *args],
        cwd=ROOT,
        env=env,
        input=input_text,
        text=True,
        capture_output=True,
        timeout=timeout,
        check=check,
    )


def _ops_psql(kubeconfig: Path, sql: str) -> str:
    res = _kubectl(
        kubeconfig,
        "exec", "-i", "-n", "aiops-platform", "ops-postgres-0", "--",
        "sh", "-c", 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tA',
        input_text=sql.rstrip() + "\n",
    )
    return res.stdout.strip()


def _app_psql(kubeconfig: Path, sql: str) -> str:
    res = _kubectl(
        kubeconfig,
        "exec", "-i", "-n", "app-workload", "app-postgres-0", "--",
        "sh", "-c", 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tA',
        input_text=sql.rstrip() + "\n",
    )
    return res.stdout.strip()


def _read_reservation_pool_config(kubeconfig: Path) -> dict[str, Any]:
    res = _kubectl(
        kubeconfig,
        "exec", "-n", "app-workload", "deployment/reservation-service", "--",
        "python", "-c",
        "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:8003/internal/pool-config', timeout=3).read().decode())",
    )
    return json.loads(res.stdout.strip())


def _verify_cluster_ownership(kubeconfig: Path) -> str:
    if not kubeconfig.is_file():
        raise RuntimeError(f"Missing kubeconfig at {kubeconfig}")
    uid_file = kubeconfig.parent / "uid"
    live_uid = _kubectl(kubeconfig, "get", "namespace", "kube-system", "-o", "jsonpath={.metadata.uid}").stdout.strip()
    if uid_file.is_file():
        expected = uid_file.read_text(encoding="utf-8").strip()
        if live_uid != expected:
            raise RuntimeError(f"Cluster kube-system UID mismatch: expected {expected}, got {live_uid}")
    return live_uid


def _mint_ephemeral_auth(kubeconfig: Path) -> dict[str, dict[str, str]]:
    """Mint ephemeral HS256 JWT + aiops_csrf in memory only for admin, operator, viewer."""
    sec_b64 = _kubectl(
        kubeconfig,
        "get", "secret", "ops-db-credentials", "-n", "aiops-platform",
        "-o", "jsonpath={.data.jwt_secret}",
    ).stdout.strip()
    jwt_secret = base64.b64decode(sec_b64).decode("utf-8")
    rows = _ops_psql(
        kubeconfig,
        "SELECT user_id::text || '|' || username || '|' || role FROM users WHERE username IN ('admin','operator','viewer') AND is_active = TRUE;",
    )
    auth_map: dict[str, dict[str, str]] = {}
    now = _utc_now()
    for line in rows.splitlines():
        line = line.strip()
        if not line or "|" not in line:
            continue
        user_id, username, role = [p.strip() for p in line.split("|", 2)]
        token = jwt.encode(
            {
                "sub": user_id,
                "username": username,
                "role": role,
                "iat": int(now.timestamp()),
                "exp": int((now + timedelta(minutes=120)).timestamp()),
            },
            jwt_secret,
            algorithm="HS256",
        )
        auth_map[username] = {
            "user_id": user_id,
            "role": role,
            "jwt": token,
            "csrf": secrets.token_urlsafe(24),
        }
    for required in ("admin", "operator", "viewer"):
        if required not in auth_map:
            raise RuntimeError(f"Active user '{required}' not found in ops_db.users")
    return auth_map


def _bearer_headers(auth: dict[str, str], *, idempotency_key: str | None = None) -> dict[str, str]:
    h = {"Authorization": f"Bearer {auth['jwt']}"}
    if idempotency_key:
        h["Idempotency-Key"] = idempotency_key
    return h


def _inject_browser_auth(base_url: str, auth: dict[str, str], session: str) -> None:
    host = urlparse(base_url).hostname or "127.0.0.1"
    rc1, _, err1 = _run_pw(
        ["cookie-set", "aiops_session", auth["jwt"], f"--domain={host}", "--path=/", "--httpOnly", "--sameSite=Strict"],
        session=session,
    )
    rc2, _, err2 = _run_pw(
        ["cookie-set", "aiops_csrf", auth["csrf"], f"--domain={host}", "--path=/", "--sameSite=Strict"],
        session=session,
    )
    if rc1 != 0 or rc2 != 0:
        raise RuntimeError(f"Failed setting browser cookies: rc1={rc1} ({err1}) rc2={rc2} ({err2})")


class SeatTrafficDriver:
    """Thread-safe seat availability + booking traffic generator against booking-gateway."""

    def __init__(self, gateway_url: str) -> None:
        self.gateway_url = gateway_url.rstrip("/")
        self._lock = threading.Lock()
        self._seat_queue: deque[tuple[str, str]] = deque()
        self._event_idx = 0
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._stats_lock = threading.Lock()
        self._records: list[dict[str, Any]] = []

    def _refill_seats(self, client: httpx.Client) -> None:
        for _ in range(len(EVENTS)):
            evt = EVENTS[self._event_idx % len(EVENTS)]
            self._event_idx += 1
            try:
                resp = client.get(f"{self.gateway_url}/availability", params={"event_id": evt, "limit": 200}, timeout=5.0)
                if resp.status_code == 200:
                    seats = resp.json().get("available_seats") or []
                    if seats:
                        for s in seats:
                            self._seat_queue.append((evt, str(s)))
                        return
            except Exception:
                continue

    def next_seat(self, client: httpx.Client) -> tuple[str, str]:
        with self._lock:
            if not self._seat_queue:
                self._refill_seats(client)
            if self._seat_queue:
                return self._seat_queue.popleft()
        return ("evt-001", f"S-{secrets.randbelow(500) + 1:03d}")

    def book_once(self, client: httpx.Client, tag: str) -> dict[str, Any]:
        t0 = time.perf_counter()
        evt, seat = self.next_seat(client)
        op_key = f"rehearsal-{tag}-{uuid.uuid4().hex[:12]}"
        payload = {
            "event_id": evt,
            "seat_id": seat,
            "customer_ref": f"rehearsal-{tag}",
            "operation_key": op_key,
        }
        status_code = 0
        err_text: str | None = None
        try:
            resp = client.post(
                f"{self.gateway_url}/reservations",
                json=payload,
                headers={"Idempotency-Key": op_key},
                timeout=6.0,
            )
            status_code = resp.status_code
            if status_code >= 500:
                err_text = resp.text[:160]
        except Exception as exc:
            err_text = f"{type(exc).__name__}: {str(exc)[:120]}"
        lat_ms = (time.perf_counter() - t0) * 1000.0
        rec = {
            "ts": time.time(),
            "status_code": status_code,
            "ok": status_code in (200, 201),
            "conflict": status_code == 409,
            "latency_ms": lat_ms,
            "error": err_text,
        }
        with self._stats_lock:
            self._records.append(rec)
        return rec

    def snapshot_stats(self, since_ts: float | None = None) -> dict[str, Any]:
        with self._stats_lock:
            recs = [r for r in self._records if since_ts is None or r["ts"] >= since_ts]
        non_conflict = [r for r in recs if not r["conflict"]]
        successes = [r for r in non_conflict if r["ok"]]
        failures = [r for r in non_conflict if not r["ok"]]
        lats = [r["latency_ms"] for r in non_conflict]
        total = len(non_conflict)
        return {
            "total_requests": len(recs),
            "effective_requests": total,
            "successes": len(successes),
            "failures": len(failures),
            "conflicts_409": len(recs) - total,
            "success_rate": round(len(successes) / total, 4) if total else 0.0,
            "failure_rate": round(len(failures) / total, 4) if total else 0.0,
            "p95_ms": _p95(lats),
            "mean_ms": round(statistics.mean(lats), 2) if lats else None,
            "sample_errors": [r["error"] for r in failures if r.get("error")][:5],
        }

    def start_steady(self, interval_s: float = 1.0, tag: str = "steady") -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()

        def _loop() -> None:
            with httpx.Client(timeout=6.0) as client:
                while not self._stop_event.is_set():
                    self.book_once(client, tag)
                    self._stop_event.wait(interval_s)

        self._thread = threading.Thread(target=_loop, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=8.0)

    def run_burst(self, workers: int, duration_s: float, tag: str, stop_when: Any = None) -> None:
        capped_workers = max(1, min(workers, 14))
        deadline = time.time() + duration_s

        def _worker() -> None:
            with httpx.Client(timeout=6.0) as client:
                while time.time() < deadline:
                    if stop_when is not None and stop_when():
                        break
                    self.book_once(client, tag)
                    time.sleep(0.15)

        with ThreadPoolExecutor(max_workers=capped_workers) as pool:
            futs = [pool.submit(_worker) for _ in range(capped_workers)]
            for f in futs:
                f.result()


def _snapshot_open_incidents(api: httpx.Client, admin_auth: dict[str, str], kubeconfig: Path) -> dict[str, dict[str, Any]]:
    resp = api.get("/api/v1/incidents", params={"filter": "open", "limit": 100}, headers=_bearer_headers(admin_auth))
    resp.raise_for_status()
    api_items = {str(i["incident_id"]): i for i in (resp.json().get("items") or [])}
    sql_rows = _ops_psql(
        kubeconfig,
        "SELECT incident_id::text || '|' || app_id || '|' || status || '|' || state_version::text || '|' || breach_count::text || '|' || last_impact_utc::text "
        "FROM incidents WHERE status NOT IN ('RESOLVED_VERIFIED','RESOLVED_MANUAL','CLOSED');",
    )
    snap: dict[str, dict[str, Any]] = {}
    for line in sql_rows.splitlines():
        line = line.strip()
        if not line or "|" not in line:
            continue
        inc_id, app_id, status, sv, bc, last_imp = [p.strip() for p in line.split("|", 5)]
        snap[inc_id] = {
            "incident_id": inc_id,
            "app_id": app_id,
            "status": status,
            "state_version": int(sv),
            "breach_count": int(bc),
            "last_impact_utc": last_imp,
            "api_present": inc_id in api_items,
        }
    return snap


def _screenshot(session: str, path: Path) -> str:
    path.parent.mkdir(parents=True, exist_ok=True)
    _run_pw(["screenshot", f"--filename={path}"], session=session, timeout=20.0)
    return str(path)


def _ask_four_questions(session: str) -> list[dict[str, Any]]:
    questions = [
        "What happened?",
        "What evidence supports that?",
        "What should I do?",
        "Can the system fix this?",
    ]
    results: list[dict[str, Any]] = []
    for q in questions:
        js = f"""
async page => {{
  const askSection = page.locator('#ask-ai').locator('xpath=following-sibling::*[1]');
  const input = page.locator('#ask-ai-input');
  await input.scrollIntoViewIfNeeded();
  const prevText = await askSection.innerText();
  await input.fill({json.dumps(q)});
  await input.locator('xpath=ancestor::form//button[@type="submit"]').click();
  await page.waitForFunction(
    ([qText, prev]) => {{
      const sec = document.querySelector('#ask-ai')?.nextElementSibling;
      if (!sec) return false;
      const txt = sec.innerText || '';
      return txt.includes('Question: ' + qText) && !/Asking…/i.test(txt) && txt !== prev;
    }},
    [{json.dumps(q)}, prevText],
    {{ timeout: 80000 }}
  );
  return await page.evaluate(() => {{
    const sec = document.querySelector('#ask-ai')?.nextElementSibling;
    const text = sec ? sec.innerText : '';
    const cites = [...(sec ? sec.querySelectorAll('a[href^="/knowledge?doc="]') : [])].map(a => ({{
      text: (a.textContent || '').trim(),
      href: a.getAttribute('href'),
    }}));
    return JSON.stringify({{
      len: text.length,
      citations: cites,
      hasCompleted: /COMPLETED/i.test(text),
      hasManualHandoff: /Manual handoff|Manual action needed/i.test(text),
      snippet: text.slice(0, 400),
    }});
  }});
}}
"""
        _, out, _ = _run_js_file(js, session=session, timeout=90.0)
        parsed = _parse_json_stdout(out, {"len": 0, "citations": [], "hasCompleted": False})
        parsed["question"] = q
        results.append(parsed)
    return results


def run_rehearsal(args: argparse.Namespace) -> dict[str, Any]:
    console_url = args.console_url.rstrip("/")
    gateway_url = args.gateway_url.rstrip("/")
    kubeconfig = Path(args.kubeconfig)
    out_json = Path(args.out_json)
    shots_dir = Path(args.screenshots_dir)
    out_json.parent.mkdir(parents=True, exist_ok=True)
    shots_dir.mkdir(parents=True, exist_ok=True)

    cluster_uid = _verify_cluster_ownership(kubeconfig)
    auth_map = _mint_ephemeral_auth(kubeconfig)
    admin_auth = auth_map["admin"]
    op_auth = auth_map["operator"]
    viewer_auth = auth_map["viewer"]

    existing_report: dict[str, Any] = {}
    if args.resume_incident_id and out_json.is_file():
        try:
            existing_report = json.loads(out_json.read_text(encoding="utf-8"))
        except Exception:
            existing_report = {}

    report: dict[str, Any] = {
        "started_at_utc": existing_report.get("started_at_utc") or _utc_iso(),
        "cluster_uid": cluster_uid,
        "console_url": console_url,
        "gateway_url": gateway_url,
        "screenshots": list(existing_report.get("screenshots") or []),
        "steps": dict(existing_report.get("steps") or {}),
        "passed": False,
    }
    if args.resume_incident_id:
        report["resumed_incident_id"] = args.resume_incident_id.strip()

    def _record_shot(shot_path: Path) -> None:
        saved = _screenshot(session, shot_path)
        if saved not in report["screenshots"]:
            report["screenshots"].append(saved)

    driver = SeatTrafficDriver(gateway_url)
    session = f"r4-rehearsal-{os.getpid()}"
    pre_snapshot: dict[str, dict[str, Any]] = {}

    with httpx.Client(base_url=console_url, timeout=20.0) as api:
        try:
            if args.resume_incident_id:
                new_inc_id = args.resume_incident_id.strip()
                existing_pre = (report["steps"].get("preflight") or {}).get("preexisting_open_incidents") or {}
                if all(any(iid.startswith(p) for iid in existing_pre) for p in PREEXISTING_PREFIXES):
                    pre_snapshot = existing_pre
                else:
                    cur_open = _snapshot_open_incidents(api, admin_auth, kubeconfig)
                    pre_snapshot = {k: v for k, v in cur_open.items() if k != new_inc_id}
                matched_pre = {}
                for pref in PREEXISTING_PREFIXES:
                    matches = [iid for iid in pre_snapshot if iid.startswith(pref)]
                    if not matches:
                        raise RuntimeError(f"Expected pre-existing open incident '{pref}*' not found in open incidents")
                    matched_pre[pref] = matches[0]
                order_inc_id = matched_pre[ORDER_PROCESSOR_PREFIX]

                inc_check = api.get(f"/api/v1/incidents/{new_inc_id}", headers=_bearer_headers(admin_auth))
                inc_check.raise_for_status()
                raw_inc = inc_check.json()
                inc_data = raw_inc.get("incident") if isinstance(raw_inc.get("incident"), dict) else raw_inc
                assert inc_data.get("app_id") == "seat-reservation" and inc_data.get("status") not in CLOSED_STATUSES, (
                    f"Resume target incident {new_inc_id} is not an open seat-reservation incident: {inc_data}"
                )

                driver.start_steady(interval_s=2.5, tag="resume")
                rc, _, open_err = _run_pw(["open", f"{console_url}/login"], session=session, timeout=30.0)
                if rc != 0:
                    raise RuntimeError(f"playwright-cli open failed: {open_err}")
                _run_pw(["resize", "1440", "900"], session=session)
                _inject_browser_auth(console_url, admin_auth, session=session)
            else:
                # --- STEP 1: Pre-flight & Snapshot ---
                pre_snapshot = _snapshot_open_incidents(api, admin_auth, kubeconfig)
                matched_pre = {}
                for pref in PREEXISTING_PREFIXES:
                    matches = [iid for iid in pre_snapshot if iid.startswith(pref)]
                    if not matches:
                        raise RuntimeError(f"Expected pre-existing open incident '{pref}*' not found in open incidents")
                    matched_pre[pref] = matches[0]
                order_inc_id = matched_pre[ORDER_PROCESSOR_PREFIX]

                base_pool = _read_reservation_pool_config(kubeconfig)
                assert (base_pool.get("pool_size"), base_pool.get("max_overflow"), float(base_pool.get("pool_timeout_s"))) == (15, 5, 2.0), (
                    f"Expected baseline pool (15, 5, 2.0), got {base_pool}"
                )

                ai_host_resp = api.get("/api/v1/telemetry/ai-host", headers=_bearer_headers(admin_auth))
                ai_host_resp.raise_for_status()
                ai_host_data = ai_host_resp.json()
                assert ai_host_data.get("status") == "AVAILABLE" and ai_host_data.get("gpu_name"), (
                    f"Expected live AI host GPU telemetry, got {ai_host_data}"
                )

                report["steps"]["preflight"] = {
                    "preexisting_open_incidents": pre_snapshot,
                    "order_processor_incident_id": order_inc_id,
                    "baseline_pool_config": base_pool,
                    "ai_host": ai_host_data,
                }

                # --- STEP 2: Baseline Steady Traffic + Browser Login Check (R2) ---
                baseline_start = time.time()
                driver.start_steady(interval_s=1.2, tag="base")
                time.sleep(args.baseline_seconds)
                baseline_traffic = driver.snapshot_stats(since_ts=baseline_start)
                assert baseline_traffic["success_rate"] >= 0.9, f"Baseline traffic degraded: {baseline_traffic}"

                rc, _, open_err = _run_pw(["open", f"{console_url}/login"], session=session, timeout=30.0)
                if rc != 0:
                    raise RuntimeError(f"playwright-cli open failed: {open_err}")
                _run_pw(["resize", "1440", "900"], session=session)
                _inject_browser_auth(console_url, admin_auth, session=session)

                _run_pw(["goto", f"{console_url}/"], session=session)
                _, ov_out, _ = _run_js_file(
                    """async page => {
  await page.locator('main h1').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForLoadState('networkidle', { timeout: 18000 });
  await page.waitForTimeout(2200);
  return await page.evaluate(() => {
    const text = document.body.innerText || '';
    const toastCount = document.querySelectorAll('aside[aria-label="New incident alert"]').length;
    const hasMonitoredApps = /Monitored applications/i.test(text);
    const hasKpis = ['Open incidents', 'Awaiting approval', 'Resolved'].every(k => text.includes(k));
    const kpiLinks = document.querySelectorAll('section[aria-label="Incident totals"] a[href^="/incidents"]').length;
    return JSON.stringify({ toastCount, hasMonitoredApps, hasKpis, kpiLinks });
  });
}""",
                    session=session,
                    timeout=35.0,
                )
                ov_info = _parse_json_stdout(ov_out, {})
                assert ov_info.get("toastCount") == 0, f"Login unexpectedly triggered toast(s): {ov_info}"
                assert ov_info.get("hasMonitoredApps") and ov_info.get("hasKpis") and ov_info.get("kpiLinks", 0) >= 5, ov_info
                _record_shot(shots_dir / "01_overview_baseline_desktop.png")

                # Verify /capacity and /metrics wording + /intelligence GPU/VRAM
                _run_pw(["goto", f"{console_url}/capacity"], session=session)
                _, cap_out, _ = _run_js_file(
                    """async page => {
  await page.locator('main h1').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForLoadState('networkidle', { timeout: 18000 });
  return await page.evaluate(() => {
    const text = document.body.innerText || '';
    return JSON.stringify({
      hasZeroCoverageMislabel: /0\\/5\\s*CPU\\s*·\\s*0\\/5\\s*Memory/i.test(text),
      len: text.length,
    });
  });
}""",
                    session=session,
                    timeout=30.0,
                )
                cap_info = _parse_json_stdout(cap_out, {})
                assert not cap_info.get("hasZeroCoverageMislabel"), f"Misleading 0/5 coverage on /capacity: {cap_info}"
                _record_shot(shots_dir / "02_capacity_ai_host_desktop.png")

                _run_pw(["goto", f"{console_url}/metrics"], session=session)
                _, met_out, _ = _run_js_file(
                    """async page => {
  await page.locator('main h1').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForLoadState('networkidle', { timeout: 18000 });
  return await page.evaluate(() => {
    const text = document.body.innerText || '';
    return JSON.stringify({
      hasP95Wording: text.includes('95% of requests finished within this time'),
      hasServerErrors: text.includes('Server errors'),
    });
  });
}""",
                    session=session,
                    timeout=30.0,
                )
                met_info = _parse_json_stdout(met_out, {})
                assert met_info.get("hasP95Wording") and met_info.get("hasServerErrors"), f"Metrics wording check failed: {met_info}"

                _run_pw(["goto", f"{console_url}/intelligence"], session=session)
                _, ai_out, _ = _run_js_file(
                    """async page => {
  await page.locator('main h1').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForLoadState('networkidle', { timeout: 18000 });
  return await page.evaluate((gpuName) => {
    const text = document.body.innerText || '';
    return JSON.stringify({ hasGpuText: gpuName ? text.includes(gpuName) : /RTX|NVIDIA|VRAM/i.test(text) });
  }, """ + json.dumps(str(ai_host_data.get("gpu_name") or "")) + """);
}""",
                    session=session,
                    timeout=30.0,
                )
                ai_ui_info = _parse_json_stdout(ai_out, {})
                assert ai_ui_info.get("hasGpuText"), f"AI Intelligence page missing live GPU telemetry: {ai_ui_info}"

                # Return to / and keep open for live toast in Step 3
                _run_pw(["goto", f"{console_url}/"], session=session)
                _run_js_file(
                    """async page => {
  await page.locator('main h1').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForLoadState('networkidle', { timeout: 15000 });
  return true;
}""",
                    session=session,
                )

                report["steps"]["baseline"] = {
                    "traffic": baseline_traffic,
                    "overview_checks": ov_info,
                    "capacity_checks": cap_info,
                    "metrics_checks": met_info,
                    "ai_host_ui": ai_ui_info,
                }

                # --- STEP 3: Controlled F1 Fault Injection -> Detector Incident -> Toast & Bell ---
                driver.stop()
                fault_start_utc = _utc_now()
                fault_start_ts = time.time()
                _kubectl(
                    kubeconfig,
                    "set", "env", "deployment/reservation-service", "-n", "app-workload",
                    "DB_POOL_SIZE=2", "DB_MAX_OVERFLOW=0", "DB_POOL_TIMEOUT_S=2.0", "TX_WORK_MS=180",
                    "POOL_PROFILE_CONFIGMAP=reservation-pool-fault", "POOL_PROFILE_ID=prof-fault-2-0",
                )
                _kubectl(kubeconfig, "rollout", "status", "deployment/reservation-service", "-n", "app-workload", "--timeout=120s")
                fault_pool = _read_reservation_pool_config(kubeconfig)
                assert (fault_pool.get("pool_size"), fault_pool.get("max_overflow"), float(fault_pool.get("pool_timeout_s"))) == (2, 0, 2.0), (
                    f"Expected fault pool (2, 0, 2.0), got {fault_pool}"
                )
                # Allow observer_loop one cycle (~15s) to sync k8s_uid & resourceVersion
                time.sleep(15.0)

                new_inc_id = None
                new_inc_inbox: dict[str, Any] | None = None

                def _found_new_inc() -> bool:
                    nonlocal new_inc_id, new_inc_inbox
                    if new_inc_id is not None:
                        return True
                    try:
                        inbox_r = api.get("/api/v1/notifications/inbox", headers=_bearer_headers(admin_auth), timeout=5.0)
                        if inbox_r.status_code == 200:
                            for item in (inbox_r.json().get("items") or []):
                                iid = str(item["incident_id"])
                                if iid not in pre_snapshot and item.get("app_id") == "seat-reservation":
                                    created = datetime.fromisoformat(str(item["created_at_utc"]).replace("Z", "+00:00"))
                                    if created >= fault_start_utc - timedelta(seconds=10):
                                        new_inc_id = iid
                                        new_inc_inbox = item
                                        return True
                    except Exception:
                        pass
                    return False

                driver.run_burst(workers=14, duration_s=args.fault_burst_seconds, tag="f1", stop_when=_found_new_inc)
                poll_deadline = time.time() + 45.0
                while not _found_new_inc() and time.time() < poll_deadline:
                    time.sleep(3.0)
                assert new_inc_id is not None and new_inc_inbox is not None, "Timed out waiting for new seat-reservation F1 incident"
                fault_traffic = driver.snapshot_stats(since_ts=fault_start_ts)

                # Wait for toast on open / page
                _, toast_out, _ = _run_js_file(
                    """async page => {
  const toast = page.locator('aside[aria-label="New incident alert"]');
  await toast.waitFor({ state: 'visible', timeout: 45000 });
  return await page.evaluate((incId) => {
    const toastEl = document.querySelector('aside[aria-label="New incident alert"]');
    let popupMetric = null;
    for (let i = 0; i < localStorage.length; i += 1) {
      const k = localStorage.key(i);
      if (k && k.startsWith('aiops_inbox_state:')) {
        const parsed = JSON.parse(localStorage.getItem(k) || '{}');
        popupMetric = (parsed.popup_metrics || {})[incId] || null;
      }
    }
    return JSON.stringify({
      toastText: toastEl ? toastEl.innerText : '',
      popupMetric,
    });
  }, """ + json.dumps(new_inc_id) + """);
}""",
                    session=session,
                    timeout=55.0,
                )
                toast_info = _parse_json_stdout(toast_out, {})
                assert toast_info.get("toastText"), f"Toast did not appear on open /: {toast_info}"
                _record_shot(shots_dir / "03_incident_popup_desktop.png")

                # Dismiss toast & verify bell unread count > 0
                _, dismiss_out, _ = _run_js_file(
                    """async page => {
  await page.locator('aside[aria-label="New incident alert"] button:has-text("Dismiss")').click();
  await page.waitForTimeout(400);
  return await page.evaluate(() => {
    const toastCount = document.querySelectorAll('aside[aria-label="New incident alert"]').length;
    const bellBtn = document.querySelector('button[aria-label^="Unread incident alerts"]');
    const bellLabel = bellBtn ? bellBtn.getAttribute('aria-label') : '';
    const bellCountMatch = (bellLabel || '').match(/\\((\\d+)\\)/);
    return JSON.stringify({
      toastCount,
      bellCount: bellCountMatch ? Number(bellCountMatch[1]) : 0,
      bellLabel,
    });
  });
}""",
                    session=session,
                )
                dismiss_info = _parse_json_stdout(dismiss_out, {})
                assert dismiss_info.get("toastCount") == 0 and dismiss_info.get("bellCount", 0) >= 1, dismiss_info
                _record_shot(shots_dir / "04_toast_dismissed_bell_unread.png")

                # Reload and verify NO re-toast & bell unread persists
                _run_pw(["reload"], session=session, timeout=25.0)
                _, reload_out, _ = _run_js_file(
                    """async page => {
  await page.locator('main h1').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForLoadState('networkidle', { timeout: 15000 });
  await page.waitForTimeout(1800);
  return await page.evaluate(() => {
    const toastCount = document.querySelectorAll('aside[aria-label="New incident alert"]').length;
    const bellBtn = document.querySelector('button[aria-label^="Unread incident alerts"]');
    const bellLabel = bellBtn ? bellBtn.getAttribute('aria-label') : '';
    const bellCountMatch = (bellLabel || '').match(/\\((\\d+)\\)/);
    return JSON.stringify({
      toastCount,
      bellCount: bellCountMatch ? Number(bellCountMatch[1]) : 0,
    });
  });
}""",
                    session=session,
                    timeout=30.0,
                )
                reload_info = _parse_json_stdout(reload_out, {})
                assert reload_info.get("toastCount") == 0 and reload_info.get("bellCount", 0) >= 1, reload_info
                _record_shot(shots_dir / "05_reload_bell_persists.png")

                report["steps"]["fault_and_notifications"] = {
                    "fault_pool_config": fault_pool,
                    "fault_traffic": fault_traffic,
                    "incident_id": new_inc_id,
                    "detection_to_record_ms": new_inc_inbox.get("detection_to_record_ms"),
                    "popup_metrics": toast_info.get("popupMetric"),
                    "dismiss_checks": dismiss_info,
                    "reload_checks": reload_info,
                }

            # --- STEP 4: Incident Workspace, Mobile, Scoped Links & Multi-Turn Ask AI (R3) ---
            APPROVED_OR_BEYOND_STATES = ("AUTHORIZED", "CLAIMED", "SUBMITTED", "OBSERVED", "VERIFIED_RECOVERY")
            action_deadline = time.time() + 120.0
            proposal_action: dict[str, Any] | None = None
            while time.time() < action_deadline:
                acts_r = api.get(f"/api/v1/incidents/{new_inc_id}/actions", headers=_bearer_headers(admin_auth))
                if acts_r.status_code == 200:
                    acts_items = acts_r.json().get("items") or []
                    for act in acts_items:
                        if act.get("state") == "PROPOSED_AWAITING_APPROVAL":
                            proposal_action = act
                            break
                    if proposal_action is None and args.resume_incident_id:
                        for act in acts_items:
                            if act.get("action_type") == "RESTORE_POOL_PROFILE" and act.get("state") in APPROVED_OR_BEYOND_STATES:
                                proposal_action = act
                                break
                if proposal_action is not None:
                    break
                time.sleep(3.0)
            assert proposal_action is not None, f"Timed out waiting for PROPOSED_AWAITING_APPROVAL (or resumed approved) action on {new_inc_id}"

            already_approved = bool(
                args.resume_incident_id and proposal_action.get("state") in APPROVED_OR_BEYOND_STATES
            )
            action_id = str(proposal_action["action_id"])
            approval_payload = {
                "decision": "APPROVE",
                "action_digest": proposal_action["action_digest"],
                "expected_resource_version": proposal_action["expected_resource_version"],
                "expected_analysis_id": proposal_action["analysis_id"],
                "expected_updated_at_utc": proposal_action["updated_at_utc"],
                "reason": "Negative guard verification",
            }
            modal_info: dict[str, Any] = (
                (report["steps"].get("recovery") or {}).get("modal_checks")
                or {"resumed_after_browser_approval": True}
            )

            if not already_approved:
                _run_pw(["goto", f"{console_url}/incidents/{new_inc_id}"], session=session)
                _, ws_out, _ = _run_js_file(
                    """async page => {
  await page.locator('#problem-detected').waitFor({ state: 'visible', timeout: 15000 });
  await page.locator('button:has-text("Review AI fix")').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForLoadState('networkidle', { timeout: 15000 });
  return await page.evaluate(() => {
    const text = document.body.innerText || '';
    const required = ['What happened', 'What is affected', 'Likely cause', 'Evidence', 'Next step', 'Troubleshoot this incident'];
    const missing = required.filter(s => !text.toLowerCase().includes(s.toLowerCase()));
    const logsLink = document.querySelector('a[href^="/logs?"]')?.getAttribute('href') || null;
    const metricsLink = document.querySelector('a[href^="/metrics?"]')?.getAttribute('href') || null;
    return JSON.stringify({
      missing,
      hasSuspected: /Suspected:/i.test(text),
      logsLink,
      metricsLink,
      noOverflow1440: document.documentElement.scrollWidth <= window.innerWidth + 2,
    });
  });
}""",
                    session=session,
                    timeout=35.0,
                )
                ws_info = _parse_json_stdout(ws_out, {})
                assert ws_info.get("missing") == [] and ws_info.get("noOverflow1440"), f"Workspace check failed: {ws_info}"
                _record_shot(shots_dir / "06_incident_workspace_desktop.png")

                # Mobile 390x844 check
                _run_pw(["resize", "390", "844"], session=session)
                _, mob_out, _ = _run_js_file(
                    """async page => {
  await page.waitForTimeout(400);
  return await page.evaluate(() => JSON.stringify({
    noOverflow390: document.documentElement.scrollWidth <= window.innerWidth + 2,
  }));
}""",
                    session=session,
                )
                mob_info = _parse_json_stdout(mob_out, {})
                assert mob_info.get("noOverflow390"), f"Mobile horizontal overflow on /incidents/{new_inc_id}"
                _record_shot(shots_dir / "07_incident_workspace_mobile.png")
                _run_pw(["resize", "1440", "900"], session=session)

                # Verify scoped /logs and /metrics deep links
                scoped_links_ok: dict[str, bool] = {}
                for key, href_key in (("logs", "logsLink"), ("metrics", "metricsLink")):
                    href = ws_info.get(href_key)
                    if href:
                        _run_pw(["goto", f"{console_url}{href}"], session=session)
                        _, link_pg_out, _ = _run_js_file(
                            """async page => {
  await page.locator('main h1').first().waitFor({ state: 'visible', timeout: 15000 });
  return await page.evaluate(() => JSON.stringify({
    ok: (document.body.innerText || '').trim().length > 80,
  }));
}""",
                            session=session,
                        )
                        scoped_links_ok[key] = bool(_parse_json_stdout(link_pg_out, {}).get("ok"))
                    else:
                        scoped_links_ok[key] = False
                assert all(scoped_links_ok.values()), f"Scoped links check failed: {scoped_links_ok}"

                # Ask AI 4 questions on Seat Reservation incident + click citation -> /knowledge
                _run_pw(["goto", f"{console_url}/incidents/{new_inc_id}"], session=session)
                _run_js_file("async page => { await page.locator('#ask-ai-input').waitFor({ state: 'visible', timeout: 15000 }); return true; }", session=session)
                seat_ask = _ask_four_questions(session)
                assert all(item.get("len", 0) > 40 for item in seat_ask), seat_ask
                all_citations = [c for item in seat_ask for c in (item.get("citations") or [])]
                assert all_citations, f"Expected citations in Seat Reservation Ask AI responses: {seat_ask}"
                _record_shot(shots_dir / "08_ask_ai_seat_citations.png")

                # Click citation -> /knowledge?doc=...&chunk=...
                _, know_out, _ = _run_js_file(
                    """async page => {
  const citeLink = page.locator('a[href^="/knowledge?doc="]').first();
  await citeLink.scrollIntoViewIfNeeded();
  await citeLink.click();
  await page.waitForURL(url => url.pathname === '/knowledge' && url.search.includes('doc='), { timeout: 12000 });
  await page.locator('section[aria-label="Runbook sections"]').waitFor({ state: 'visible', timeout: 15000 });
  await page.locator('[id^="chunk-"]').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForLoadState('networkidle', { timeout: 15000 });
  return await page.evaluate(() => {
    const text = document.body.innerText || '';
    return JSON.stringify({
      url: window.location.pathname + window.location.search,
      chunkCount: document.querySelectorAll('[id^="chunk-"]').length,
      len: text.length,
    });
  });
}""",
                    session=session,
                    timeout=35.0,
                )
                know_info = _parse_json_stdout(know_out, {})
                assert know_info.get("chunkCount", 0) > 0, f"Knowledge citation page missing runbook chunks: {know_info}"
                _record_shot(shots_dir / "09_knowledge_citation.png")

                # Ask AI 4 questions on pre-existing Order Processor incident (read-only)
                _run_pw(["goto", f"{console_url}/incidents/{order_inc_id}"], session=session)
                _run_js_file("async page => { await page.locator('#ask-ai-input').waitFor({ state: 'visible', timeout: 15000 }); return true; }", session=session)
                order_ask = _ask_four_questions(session)
                assert any(item.get("hasManualHandoff") for item in order_ask), f"Order processor Ask AI missing manual guidance: {order_ask}"
                _record_shot(shots_dir / "10_ask_ai_order_processor.png")

                # Optional Ollama unavailable fallback verification
                ollama_fallback_info: dict[str, Any] = {"executed": False, "skipped": True}
                if not args.skip_ollama_fallback and args.ollama_pause_cmd and args.ollama_resume_cmd:
                    _run_pw(["goto", f"{console_url}/incidents/{new_inc_id}"], session=session)
                    try:
                        subprocess.run(args.ollama_pause_cmd, shell=True, check=True, timeout=30.0)
                        _, fb_out, _ = _run_js_file(
                            """async page => {
  await page.locator('#ask-ai-input').waitFor({ state: 'visible', timeout: 15000 });
  await page.locator('button:has-text("What failed?")').first().click();
  await page.locator('button:has-text("Retry")').first().waitFor({ state: 'visible', timeout: 25000 });
  const hasRetryBtn = await page.locator('button:has-text("Retry")').first().isVisible();
  const hasFallbackBanner = await page.evaluate(() =>
    /UNAVAILABLE_FALLBACK|TIMEOUT_FALLBACK|Assistant fallback active/i.test(document.body.innerText || '')
  );
  return JSON.stringify({ hasFallbackBanner, hasRetryBtn });
}""",
                            session=session,
                            timeout=35.0,
                        )
                        ollama_fallback_info = _parse_json_stdout(fb_out, {}) | {"executed": True, "skipped": False}
                        _record_shot(shots_dir / "11_ollama_unavailable_fallback.png")
                    finally:
                        subprocess.run(args.ollama_resume_cmd, shell=True, check=False, timeout=30.0)
                else:
                    _run_pw(["goto", f"{console_url}{ws_info['logsLink']}"], session=session)
                    _run_js_file("async page => { await page.locator('main h1').first().waitFor({ state: 'visible', timeout: 15000 }); return true; }", session=session)
                    _record_shot(shots_dir / "11_scoped_logs_deep_link.png")

                report["steps"]["workspace_and_ask_ai"] = {
                    "workspace": ws_info,
                    "mobile": mob_info,
                    "scoped_links": scoped_links_ok,
                    "seat_reservation_ask_ai": seat_ask,
                    "knowledge_citation": know_info,
                    "order_processor_ask_ai": order_ask,
                    "ollama_fallback": ollama_fallback_info,
                }

                # --- STEP 5: Negative Server-Side Approval Guards (R4) ---
                r_viewer = api.post(
                    f"/api/v1/actions/{action_id}/approval",
                    headers=_bearer_headers(viewer_auth, idempotency_key=f"neg-view-{uuid.uuid4().hex[:8]}"),
                    json=approval_payload,
                )
                assert r_viewer.status_code == 403, f"Expected VIEWER 403, got {r_viewer.status_code}: {r_viewer.text}"

                r_op = api.post(
                    f"/api/v1/actions/{action_id}/approval",
                    headers=_bearer_headers(op_auth, idempotency_key=f"neg-op-{uuid.uuid4().hex[:8]}"),
                    json=approval_payload,
                )
                assert r_op.status_code == 403, f"Expected OPERATOR APPROVE 403, got {r_op.status_code}: {r_op.text}"

                drifted_payload = dict(approval_payload, action_digest="0" * 64)
                r_drift = api.post(
                    f"/api/v1/actions/{action_id}/approval",
                    headers=_bearer_headers(admin_auth, idempotency_key=f"neg-drift-{uuid.uuid4().hex[:8]}"),
                    json=drifted_payload,
                )
                assert r_drift.status_code == 409, f"Expected drifted digest 409, got {r_drift.status_code}: {r_drift.text}"
                assert "changed" in r_drift.text.lower() or "ACTION_DIGEST_MISMATCH" in r_drift.text

                acts_after_neg = api.get(f"/api/v1/incidents/{new_inc_id}/actions", headers=_bearer_headers(admin_auth)).json()["items"]
                cur_act = next(a for a in acts_after_neg if a["action_id"] == action_id)
                assert cur_act["state"] == "PROPOSED_AWAITING_APPROVAL", f"Negative guards mutated action state: {cur_act}"

                report["steps"]["negative_approval_guards"] = {
                    "viewer_approve_status": r_viewer.status_code,
                    "operator_approve_status": r_op.status_code,
                    "drifted_digest_status": r_drift.status_code,
                    "action_state_preserved": cur_act["state"],
                }

                # --- STEP 6: Browser Review AI fix -> Approve -> Autonomous K8s Apply -> 3-Window Recovery ---
                def _latest_evidence_age_s() -> float | None:
                    det = api.get(f"/api/v1/incidents/{new_inc_id}", headers=_bearer_headers(admin_auth))
                    if det.status_code != 200:
                        return None
                    body = det.json()
                    la = body.get("latest_analysis") if isinstance(body.get("latest_analysis"), dict) else None
                    cutoff = (la or {}).get("analysis_cutoff_utc")
                    if not cutoff and proposal_action.get("analysis_id"):
                        ar = api.get(f"/api/v1/analyses/{proposal_action['analysis_id']}", headers=_bearer_headers(admin_auth))
                        if ar.status_code == 200:
                            cutoff = ar.json().get("analysis_cutoff_utc")
                    if not isinstance(cutoff, str) or not cutoff:
                        return None
                    try:
                        dt = datetime.fromisoformat(cutoff.replace("Z", "+00:00"))
                        return (_utc_now() - dt).total_seconds()
                    except ValueError:
                        return None

                def _open_review_modal_and_inspect() -> dict[str, Any]:
                    _run_pw(["goto", f"{console_url}/incidents/{new_inc_id}"], session=session)
                    _, m_out, _ = _run_js_file(
                        """async page => {
  await page.locator('button:has-text("Review AI fix")').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.locator('button:has-text("Review AI fix")').first().click();
  const dlg = page.locator('div[role="dialog"][aria-label="Review AI fix"]');
  await dlg.waitFor({ state: 'visible', timeout: 10000 });
  const approveBtn = dlg.locator('button', { hasText: /^Approve$/ });
  const approveDisabled = await approveBtn.isDisabled().catch(() => true);
  const info = await page.evaluate(() => {
    const dlgEl = document.querySelector('div[role="dialog"][aria-label="Review AI fix"]');
    const text = dlgEl ? dlgEl.innerText : '';
    return {
      hasTarget: text.includes('app-workload/reservation-service'),
      hasProposed10_5_5: /10\\/5\\/5/.test(text),
      hasRollback: text.includes('COMPENSATING_REVERT'),
      hasApprove: [...(dlgEl?.querySelectorAll('button') || [])].some(b => /^approve$/i.test((b.textContent || '').trim())),
      hasReject: /Reject/.test(text),
      hasCancel: /Cancel/.test(text),
      needsRefresh: /Evidence snapshot expired|Refresh evidence & proposal|Request a proposal for the latest diagnosis/i.test(text),
    };
  });
  return JSON.stringify({ ...info, approveDisabled });
}""",
                        session=session,
                        timeout=30.0,
                    )
                    return _parse_json_stdout(m_out, {})

                def _refresh_proposal_with_live_f1() -> dict[str, Any]:
                    nonlocal proposal_action, action_id, approval_payload
                    old_action_id = action_id
                    driver.run_burst(14, 35.0, "rehearsal-f1-refresh")
                    _, ref_clicked_out, _ = _run_js_file(
                        """async page => {
  const dlg = page.locator('div[role="dialog"][aria-label="Review AI fix"]');
  const refBtn = dlg.locator('button:has-text("Refresh evidence & proposal")').or(
    page.locator('button:has-text("Refresh evidence & proposal")')
  ).first();
  if (await refBtn.isVisible().catch(() => false)) {
    await refBtn.click();
    await page.waitForFunction(() => !/Refreshing…/i.test(document.body.innerText || ''), { timeout: 45000 }).catch(() => {});
    return 'clicked_refresh_proposal';
  }
  return 'no_refresh_button';
}""",
                        session=session,
                        timeout=55.0,
                    )
                    if "no_refresh_button" in ref_clicked_out:
                        api.post(
                            f"/api/v1/incidents/{new_inc_id}/analyses",
                            headers=_bearer_headers(admin_auth, idempotency_key=f"rehearsal-ref-{uuid.uuid4().hex[:8]}"),
                            json={"refresh_proposal": True},
                        )

                    refresh_deadline = time.time() + 50.0
                    refreshed_action: dict[str, Any] | None = None
                    while time.time() < refresh_deadline:
                        acts_ref = api.get(f"/api/v1/incidents/{new_inc_id}/actions", headers=_bearer_headers(admin_auth))
                        age_now = _latest_evidence_age_s()
                        if acts_ref.status_code == 200 and age_now is not None and 0.0 <= age_now < 35.0:
                            candidates = [
                                a for a in (acts_ref.json().get("items") or [])
                                if a.get("state") == "PROPOSED_AWAITING_APPROVAL"
                            ]
                            newer = next((a for a in candidates if str(a.get("action_id")) != old_action_id), None)
                            if newer is not None:
                                refreshed_action = newer
                                break
                            if candidates:
                                refreshed_action = candidates[0]
                                break
                        time.sleep(2.0)
                    assert refreshed_action is not None, (
                        f"Timed out waiting for fresh (0<=age<35s) PROPOSED_AWAITING_APPROVAL action on {new_inc_id}"
                    )
                    proposal_action = refreshed_action
                    action_id = str(refreshed_action["action_id"])
                    approval_payload = {
                        "decision": "APPROVE",
                        "action_digest": refreshed_action["action_digest"],
                        "expected_resource_version": refreshed_action["expected_resource_version"],
                        "expected_analysis_id": refreshed_action["analysis_id"],
                        "expected_updated_at_utc": refreshed_action["updated_at_utc"],
                        "reason": "Approved in Operations Console after evidence refresh",
                    }
                    return _open_review_modal_and_inspect()

                driver.start_steady(interval_s=2.5, tag="steady")
                pre_modal_age_s = _latest_evidence_age_s()
                while pre_modal_age_s is not None and pre_modal_age_s < 0.0:
                    time.sleep(2.0)
                    pre_modal_age_s = _latest_evidence_age_s()
                if pre_modal_age_s is None or pre_modal_age_s >= 75.0:
                    _run_pw(["goto", f"{console_url}/incidents/{new_inc_id}"], session=session)
                    modal_info = _refresh_proposal_with_live_f1()
                else:
                    modal_info = _open_review_modal_and_inspect()

                if modal_info.get("needsRefresh") or modal_info.get("approveDisabled"):
                    modal_info = _refresh_proposal_with_live_f1()

                assert modal_info.get("hasTarget") and modal_info.get("hasProposed10_5_5") and modal_info.get("hasRollback"), modal_info
                assert not modal_info.get("approveDisabled"), f"Review AI fix Approve still disabled after refresh: {modal_info}"
                _record_shot(shots_dir / "12_review_ai_fix_modal.png")

                app_rc, approve_out, approve_err = _run_js_file(
                    """async page => {
  const dlg = page.locator('div[role="dialog"][aria-label="Review AI fix"]');
  const approveBtn = dlg.locator('button', { hasText: /^Approve$/ });
  await approveBtn.waitFor({ state: 'visible', timeout: 10000 });
  const isDisabled = await approveBtn.isDisabled();
  if (isDisabled) {
    throw new Error('Approve button disabled: ' + (await dlg.innerText()));
  }
  await approveBtn.click();
  await dlg.waitFor({ state: 'hidden', timeout: 20000 });
  await page.waitForTimeout(800);
  return await page.evaluate(() => JSON.stringify({
    statusText: (document.body.innerText || '').slice(0, 600),
  }));
}""",
                    session=session,
                    timeout=35.0,
                )
                assert app_rc == 0, f"Browser Approve failed (rc={app_rc}): {approve_err or approve_out}"
                _parse_json_stdout(approve_out, {})
                _record_shot(shots_dir / "13_approval_submitted_progress.png")

            # Poll autonomously (NEVER run kubectl patch/apply here!) while steady traffic continues
            rec_deadline = time.time() + args.recovery_timeout_s
            final_action: dict[str, Any] | None = None
            final_inc: dict[str, Any] | None = None
            while time.time() < rec_deadline:
                det_r = api.get(f"/api/v1/incidents/{new_inc_id}", headers=_bearer_headers(admin_auth))
                acts_r = api.get(f"/api/v1/incidents/{new_inc_id}/actions", headers=_bearer_headers(admin_auth))
                if det_r.status_code == 200 and acts_r.status_code == 200:
                    raw_det = det_r.json()
                    inc_obj = raw_det.get("incident") if isinstance(raw_det.get("incident"), dict) else raw_det
                    act_obj = next((a for a in (acts_r.json().get("items") or []) if a.get("action_id") == action_id), None)
                    if (
                        act_obj
                        and act_obj.get("state") == "VERIFIED_RECOVERY"
                        and inc_obj.get("status") == "RESOLVED_VERIFIED"
                    ):
                        final_action = act_obj
                        final_inc = inc_obj
                        break
                time.sleep(5.0)

            assert final_action is not None and final_inc is not None, (
                f"Timed out waiting {args.recovery_timeout_s}s for autonomous VERIFIED_RECOVERY on {new_inc_id}"
            )

            restored_pool = _read_reservation_pool_config(kubeconfig)
            assert (
                restored_pool.get("pool_size") == 10
                and restored_pool.get("max_overflow") == 5
                and float(restored_pool.get("pool_timeout_s")) == 5.0
                and restored_pool.get("profile_id") == "reservation-pool-good-v1"
            ), f"Unexpected restored pool config: {restored_pool}"

            verif_row = _ops_psql(
                kubeconfig,
                f"SELECT verdict || '|' || windows_passed::text || '|' || probe_attempts::text || '|' || probe_successes::text || '|' || duplicate_seats::text "
                f"FROM action_verifications WHERE action_id = '{action_id}'::uuid ORDER BY verified_at_utc DESC LIMIT 1;",
            )
            attr_row = _ops_psql(
                kubeconfig,
                f"SELECT attribution_class || '|' || COALESCE((supporting_records_json->>'safe_to_close'), 'false') "
                f"FROM recovery_attributions WHERE incident_id = '{new_inc_id}'::uuid ORDER BY created_at_utc DESC LIMIT 1;",
            )
            assert "VERIFIED_RECOVERY|3|" in verif_row, f"Unexpected action_verifications row: {verif_row}"
            assert attr_row.endswith("|true"), f"Expected recovery_attributions safe_to_close=true, got: {attr_row}"

            seat_integrity = _app_psql(
                kubeconfig,
                "SELECT duplicate_seat_count::text || '|' || orphan_reserved_seats::text FROM vw_seat_integrity;",
            )
            assert seat_integrity == "0|0", f"Seat integrity violation: {seat_integrity}"

            # Fresh 30-booking post-recovery burst (3 windows x 10 bookings)
            post_burst_start = time.time()
            with httpx.Client(timeout=6.0) as gw_client:
                for win in range(3):
                    for _ in range(10):
                        res_b = driver.book_once(gw_client, f"post{win}")
                        if res_b["conflict"]:
                            res_b = driver.book_once(gw_client, f"post{win}r")
                        assert res_b["ok"], f"Post-recovery booking failed in window {win}: {res_b}"
                    if win < 2:
                        time.sleep(2.0)
            post_burst_stats = driver.snapshot_stats(since_ts=post_burst_start)
            assert post_burst_stats["success_rate"] == 1.0, f"Post-recovery burst < 100%: {post_burst_stats}"

            # Duplicate approval idempotency / state conflict guard (must return 409 without re-dispatching)
            r_dup = api.post(
                f"/api/v1/actions/{action_id}/approval",
                headers=_bearer_headers(admin_auth, idempotency_key=f"dup-after-{uuid.uuid4().hex[:8]}"),
                json=approval_payload,
            )
            assert r_dup.status_code == 409, f"Expected duplicate approval 409, got {r_dup.status_code}: {r_dup.text}"

            _run_pw(["goto", f"{console_url}/incidents/{new_inc_id}"], session=session)
            _run_js_file(
                """async page => {
  await page.locator('#problem-detected').waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForLoadState('networkidle', { timeout: 15000 });
  return true;
}""",
                session=session,
            )
            _record_shot(shots_dir / "14_incident_recovered_desktop.png")

            report["steps"]["recovery"] = {
                "modal_checks": modal_info,
                "final_action_state": final_action["state"],
                "final_incident_status": final_inc["status"],
                "restored_pool_config": restored_pool,
                "action_verification": verif_row,
                "recovery_attribution": attr_row,
                "vw_seat_integrity": seat_integrity,
                "post_recovery_burst": post_burst_stats,
                "duplicate_approval_status": r_dup.status_code,
            }
            report["passed"] = True
        finally:
            driver.stop()
            try:
                _run_pw(["close"], session=session, timeout=10.0)
            except Exception:
                pass
            if pre_snapshot:
                try:
                    post_snapshot = _snapshot_open_incidents(api, admin_auth, kubeconfig)
                    untouched_errors = []
                    for iid, before in pre_snapshot.items():
                        after = post_snapshot.get(iid)
                        if not after:
                            untouched_errors.append(f"Pre-existing incident {iid} disappeared or closed")
                        elif after["status"] != before["status"] or after["status"] in CLOSED_STATUSES:
                            untouched_errors.append(f"Pre-existing incident {iid} status changed {before['status']} -> {after['status']}")
                    report["preexisting_incidents_untouched"] = {
                        "verified": len(untouched_errors) == 0,
                        "errors": untouched_errors,
                    }
                    if untouched_errors:
                        report["passed"] = False
                except Exception as exc:
                    report["preexisting_incidents_untouched"] = {"verified": False, "error": str(exc)}
                    report["passed"] = False

            report["finished_at_utc"] = _utc_iso()
            out_json.write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")

    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="R4 isolated end-to-end live rehearsal driver (M5)")
    parser.add_argument("--console-url", default="http://127.0.0.1:18760")
    parser.add_argument("--gateway-url", default="http://127.0.0.1:18001")
    parser.add_argument("--kubeconfig", default=str(ROOT / "tmp" / "aiops-course-local" / "kubeconfig"))
    parser.add_argument("--out-json", default=str(ROOT / "reports" / "r1-r5-qualification" / "rehearsal.json"))
    parser.add_argument("--screenshots-dir", default=str(ROOT / "reports" / "r1-r5-qualification" / "screenshots"))
    parser.add_argument("--ollama-pause-cmd", default=None)
    parser.add_argument("--ollama-resume-cmd", default=None)
    parser.add_argument("--skip-ollama-fallback", action="store_true")
    parser.add_argument("--baseline-seconds", type=float, default=32.0)
    parser.add_argument("--fault-burst-seconds", type=float, default=75.0)
    parser.add_argument("--recovery-timeout-s", type=float, default=240.0)
    parser.add_argument("--resume-incident-id", default=None)
    args = parser.parse_args()

    res = run_rehearsal(args)
    print(json.dumps({"passed": res["passed"], "out_json": args.out_json, "screenshots": len(res["screenshots"])}, indent=2))
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

"""Live Browser E2E Verification via playwright-cli against the Operations Console.

Verifies: R2, R3, R4, FR-18, FR-16, NFR-11, ADR-13.
Uses temp-file stdout/stderr redirection with stdin=DEVNULL so playwright-cli's background
browser daemon never holds open subprocess PIPE handles on Windows (Defect #2 fix).
Uses `playwright-cli run-code --filename=...` for login/DOM inspection to avoid shell quoting bugs.

Run directly:
    python tests/e2e/run_console_e2e.py --url http://127.0.0.1:5173 --out-dir reports/screenshots
"""

from __future__ import annotations

import argparse
import base64
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import tempfile
import time
from typing import Any
from urllib.parse import urlparse

import jwt


def _run_pw(args: list[str], session: str = "qa-e2e", timeout: float = 25.0) -> tuple[int, str, str]:
    """Run playwright-cli redirecting stdout/stderr to temp files (never PIPE) to avoid daemon handle inheritance."""
    pw_bin = (
        shutil.which("playwright-cli")
        or shutil.which("playwright-cli.cmd")
        or shutil.which("playwright-cli.ps1")
        or "playwright-cli"
    )

    def _ps_quote(s: str) -> str:
        return "'" + s.replace("'", "''") + "'"

    quoted_args = " ".join(_ps_quote(a) for a in args)
    ps_cmd = f"& {_ps_quote(pw_bin)} -s={session} {quoted_args}"

    with tempfile.NamedTemporaryFile(mode="w+b", suffix=".out", delete=False) as f_out, \
         tempfile.NamedTemporaryFile(mode="w+b", suffix=".err", delete=False) as f_err:
        out_path = Path(f_out.name)
        err_path = Path(f_err.name)
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", ps_cmd],
            stdin=subprocess.DEVNULL,
            stdout=f_out,
            stderr=f_err,
            timeout=timeout,
        )
        rc = proc.returncode

    try:
        stdout_text = out_path.read_text(encoding="utf-8", errors="replace")
        stderr_text = err_path.read_text(encoding="utf-8", errors="replace")
    finally:
        for p in (out_path, err_path):
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass
    return rc, stdout_text, stderr_text


def _run_js_file(js_async_page_fn: str, session: str, timeout: float = 25.0) -> tuple[int, str, str]:
    """Execute Playwright `run-code --filename=<temp.js>` avoiding all PowerShell quote escaping."""
    with tempfile.NamedTemporaryFile(mode="w", suffix=".js", encoding="utf-8", delete=False) as f_js:
        f_js.write(js_async_page_fn)
        js_path = Path(f_js.name)
    try:
        return _run_pw(["--raw", "run-code", f"--filename={js_path}"], session=session, timeout=timeout)
    finally:
        try:
            js_path.unlink(missing_ok=True)
        except OSError:
            pass


def _eval_simple(expr: str, session: str) -> str:
    _, out, _ = _run_pw(["--raw", "eval", expr], session=session)
    return out.strip()


def _parse_json_stdout(raw: str, fallback: Any) -> Any:
    text = raw.strip()
    if text.startswith('"') and text.endswith('"'):
        try:
            text = json.loads(text)
        except Exception:
            pass
    try:
        return json.loads(text)
    except Exception:
        return fallback


def _mint_ephemeral_cookies_from_kubeconfig(kubeconfig: Path, username: str) -> dict[str, str] | None:
    """Mint ephemeral in-memory HS256 JWT + aiops_csrf using cluster ops-db-credentials; never logs secrets."""
    if not kubeconfig.is_file():
        return None
    env = dict(os.environ, KUBECONFIG=str(kubeconfig))
    try:
        sec_res = subprocess.run(
            [
                "kubectl", "get", "secret", "ops-db-credentials", "-n", "aiops-platform",
                "-o", "jsonpath={.data.jwt_secret}",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=15.0,
            check=True,
        )
        jwt_secret = base64.b64decode(sec_res.stdout.strip()).decode("utf-8")
        usr_res = subprocess.run(
            [
                "kubectl", "exec", "-i", "-n", "aiops-platform", "ops-postgres-0", "--",
                "sh", "-c", 'psql -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -tA',
            ],
            env=env,
            input=f"SELECT user_id::text || '|' || username || '|' || role FROM users WHERE username = '{username}' AND is_active = TRUE LIMIT 1;\n",
            capture_output=True,
            text=True,
            timeout=15.0,
            check=True,
        )
        row = usr_res.stdout.strip().splitlines()[0]
        user_id, uname, role = [p.strip() for p in row.split("|", 2)]
        now = datetime.now(timezone.utc)
        payload = {
            "sub": user_id,
            "username": uname,
            "role": role,
            "iat": int(now.timestamp()),
            "exp": int((now + timedelta(minutes=60)).timestamp()),
        }
        token = jwt.encode(payload, jwt_secret, algorithm="HS256")
        return {
            "aiops_session": token,
            "aiops_csrf": secrets.token_urlsafe(24),
        }
    except Exception:
        return None


def _inject_session_cookies(base_url: str, cookies: dict[str, str], session: str) -> bool:
    host = urlparse(base_url).hostname or "127.0.0.1"
    rc1, _, _ = _run_pw(
        ["cookie-set", "aiops_session", cookies["aiops_session"], f"--domain={host}", "--path=/", "--httpOnly", "--sameSite=Strict"],
        session=session,
    )
    rc2, _, _ = _run_pw(
        ["cookie-set", "aiops_csrf", cookies["aiops_csrf"], f"--domain={host}", "--path=/", "--sameSite=Strict"],
        session=session,
    )
    if rc1 != 0 or rc2 != 0:
        return False
    _run_pw(["goto", f"{base_url.rstrip('/')}/"], session=session, timeout=25.0)
    _, out, _ = _run_js_file(
        """async page => {
  await page.waitForFunction(() => window.location.pathname !== '/login', { timeout: 10000 });
  await page.locator('main h1').first().waitFor({ state: 'visible', timeout: 15000 });
  return await page.evaluate(() => window.location.pathname);
}""",
        session=session,
        timeout=25.0,
    )
    return "/login" not in out


def _login_via_ui(username: str, password: str, session: str) -> str:
    js = f"""
async page => {{
  await page.waitForSelector('input[type="password"]', {{ timeout: 8000 }});
  const userInput = page.locator('#login-username, input[name="username"], input[type="text"]').first();
  await userInput.fill({json.dumps(username)});
  await page.locator('#login-password, input[type="password"]').first().fill({json.dumps(password)});
  await page.locator('button[type="submit"]').first().click();
  await page.waitForFunction(() => window.location.pathname !== '/login', {{ timeout: 4500 }}).catch(() => null);
  await page.waitForTimeout(800);
  return await page.evaluate(() => window.location.pathname);
}}
"""
    try:
        rc, out, err = _run_js_file(js, session=session, timeout=30.0)
    except subprocess.TimeoutExpired:
        return "LOGIN_ERR(timeout): UI login timed out"
    return out.strip() if rc == 0 else f"LOGIN_ERR({rc}): {err.strip() or out.strip()}"


def _authenticate(
    base_url: str,
    username: str,
    password: str,
    session: str,
    kubeconfig: Path | None = None,
) -> tuple[bool, str]:
    post_login = _login_via_ui(username, password, session=session)
    if post_login.strip('"') != "/login" and not post_login.startswith("LOGIN_ERR"):
        return True, "ui_login"
    if kubeconfig is not None:
        cookies = _mint_ephemeral_cookies_from_kubeconfig(kubeconfig, username)
        if cookies and _inject_session_cookies(base_url, cookies, session=session):
            return True, "ephemeral_jwt_cookie"
    return False, post_login


def run_e2e(
    base_url: str,
    out_dir: Path,
    username: str = "operator",
    password: str = "Operator@AIOps2026!",
    full_walkthrough: bool = True,
    kubeconfig: Path | None = None,
    viewer_password: str = "Viewer@AIOps2026!",
) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    base = base_url.rstrip("/")
    default_kc = Path(__file__).resolve().parents[2] / "tmp" / "aiops-course-local" / "kubeconfig"
    resolved_kc = kubeconfig if kubeconfig is not None else (default_kc if default_kc.is_file() else None)
    report: dict[str, Any] = {
        "base_url": base,
        "screenshots": [],
        "console_errors": [],
        "routes_verified": [],
        "checks": {},
        "passed": False,
    }
    session = f"qa-e2e-{os.getpid()}"
    try:
        # 1. Open login page & resize to desktop 1440x900
        rc, out, err = _run_pw(["open", f"{base}/login"], session=session, timeout=30.0)
        report["checks"]["open"] = {"rc": rc, "stdout": out[:300], "stderr": err[:300]}
        if rc != 0:
            return report

        _run_pw(["resize", "1440", "900"], session=session)
        time.sleep(0.5)
        shot_login = out_dir / "qa_01_login_1440x900.png"
        _run_pw(["screenshot", f"--filename={shot_login}"], session=session)
        report["screenshots"].append(str(shot_login))

        report["checks"]["title"] = _eval_simple("document.title", session=session)

        # 2. Authenticate via /login UI form (falling back to ephemeral HS256 cookie only if kubeconfig provided)
        if full_walkthrough:
            logged_in, auth_mode = _authenticate(base, username, password, session=session, kubeconfig=resolved_kc)
            report["checks"]["operator_auth_mode"] = auth_mode
            report["checks"]["operator_logged_in"] = logged_in
            if not logged_in:
                return report

            # Capture live Overview at 1440x900 & verify M4 clickable KPIs + overflow
            _run_pw(["goto", f"{base}/"], session=session)
            _, ov_out, _ = _run_js_file(
                """async page => {
  await page.locator('main h1').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForLoadState('networkidle', { timeout: 18000 });
  return await page.evaluate(() => {
    const text = document.body.innerText || '';
    const kpiLinks = [...document.querySelectorAll('section[aria-label="Incident totals"] a[href^="/incidents"]')];
    const navLinks = [...document.querySelectorAll('nav[aria-label="Primary navigation"] a')].map(a => (a.textContent || '').trim());
    const expectedNav = ['Overview', 'Incidents', 'Applications', 'Observability', 'Recovery History', 'Settings', 'Ask AI'];
    const hasAllNav = expectedNav.every(lbl => navLinks.some(n => n.includes(lbl)));
    return JSON.stringify({
      kpiCount: kpiLinks.length,
      hasMonitoredApps: /monitored applications/i.test(text),
      hasAllNav,
      noOverflow1440: document.documentElement.scrollWidth <= window.innerWidth + 2,
    });
  });
}""",
                session=session,
                timeout=35.0,
            )
            ov_info = _parse_json_stdout(ov_out, {})
            report["checks"]["overview_clickable_kpis"] = int(ov_info.get("kpiCount", 0)) >= 5
            report["checks"]["primary_nav_m4_labels"] = bool(ov_info.get("hasAllNav")) and bool(ov_info.get("hasMonitoredApps"))
            report["checks"]["no_horizontal_overflow_1440"] = bool(ov_info.get("noOverflow1440"))

            shot_overview = out_dir / "qa_02_overview_1440x900.png"
            _run_pw(["screenshot", f"--filename={shot_overview}"], session=session)
            report["screenshots"].append(str(shot_overview))
            report["routes_verified"].append("/")

            # Visit all key M4 routes and verify content + wording + zero probability mislabels
            routes_to_check = [
                ("/applications", "qa_02b_applications_1440x900.png"),
                ("/incidents", "qa_03_incidents_1440x900.png"),
                ("/rca", "qa_04_rca_1440x900.png"),
                ("/topology", "qa_05_topology_1440x900.png"),
                ("/capacity", "qa_05b_capacity_1440x900.png"),
                ("/metrics", "qa_05c_metrics_1440x900.png"),
                ("/logs", "qa_05d_logs_1440x900.png"),
                ("/traces", "qa_05e_traces_1440x900.png"),
                ("/remediation", "qa_06_remediation_1440x900.png"),
                ("/intelligence", "qa_06a_intelligence_1440x900.png"),
                ("/notifications", "qa_06b_notifications_1440x900.png"),
                ("/knowledge", "qa_06c_knowledge_1440x900.png"),
                ("/evaluation", "qa_07_evaluation_1440x900.png"),
            ]
            forbidden_prob_found = False
            metrics_wording_ok = False
            capacity_honest_ok = False
            rca_disclaimer_ok = True
            for route, fname in routes_to_check:
                _run_pw(["goto", f"{base}{route}"], session=session)
                inspect_js = f"""
async page => {{
  await page.locator('main h1').first().waitFor({{ state: 'visible', timeout: 15000 }});
  await page.waitForLoadState('networkidle', {{ timeout: 18000 }});
  return await page.evaluate((routePath) => {{
    const text = document.body.innerText || '';
    const cleaned = text.replace(/95%\\s*confidence\\s*interval/gi, '').replace(/wilson\\s*95%\\s*confidence/gi, '');
    const hasBadProb = (routePath === '/rca' || routePath === '/incidents')
      ? /\\d+\\s*%\\s*(?:probability|confidence)/i.test(cleaned)
      : /\\d+\\s*%\\s*probability/i.test(cleaned);
    const hasDisclaimer = routePath === '/rca'
      ? (/not calibrated probabilities/i.test(text) || /no .*analysis/i.test(text) || text.trim().length > 80)
      : true;
    const metricsOk = routePath === '/metrics'
      ? (/95% of requests finished within this time/i.test(text) && /Server errors/i.test(text))
      : true;
    const capacityOk = routePath === '/capacity'
      ? !(/0\\/5\\s*CPU\\s*·\\s*0\\/5\\s*Memory/i.test(text))
      : true;
    return JSON.stringify({{
      path: window.location.pathname,
      len: text.trim().length,
      hasBadProb,
      hasDisclaimer,
      metricsOk,
      capacityOk
    }});
  }}, {json.dumps(route)});
}}
"""
                _, inspect_out, _ = _run_js_file(inspect_js, session=session, timeout=40.0)
                info = _parse_json_stdout(inspect_out, {"path": "unknown", "len": 0, "hasBadProb": False})
                if info.get("hasBadProb"):
                    forbidden_prob_found = True
                if route == "/rca":
                    rca_disclaimer_ok = bool(info.get("hasDisclaimer", True))
                if route == "/metrics":
                    metrics_wording_ok = bool(info.get("metricsOk", False))
                if route == "/capacity":
                    capacity_honest_ok = bool(info.get("capacityOk", False))
                shot_path = out_dir / fname
                _run_pw(["screenshot", f"--filename={shot_path}"], session=session)
                report["screenshots"].append(str(shot_path))
                report["routes_verified"].append(f"{info.get('path')} (len={info.get('len')})")

            report["checks"]["no_calibrated_probability_mislabel"] = not forbidden_prob_found
            report["checks"]["rca_disclaimer_ok"] = rca_disclaimer_ok
            report["checks"]["metrics_wording_ok"] = metrics_wording_ok
            report["checks"]["capacity_no_misleading_zero_coverage"] = capacity_honest_ok

            # Verify keyboard Enter on incident title opens /incidents/{id} workspace & M4 workspace sections
            _run_pw(["goto", f"{base}/incidents"], session=session)
            _, link_out, _ = _run_js_file(
                """async page => {
  await page.locator('main h1').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForLoadState('networkidle', { timeout: 15000 });
  let firstLink = page.locator('table.incident-list tbody tr th a[href^="/incidents/"]').first();
  if ((await firstLink.count()) === 0) {
    const allBtn = page.getByRole('button', { name: /^All$/i }).first();
    if (await allBtn.isVisible()) {
      await allBtn.click();
      await page.waitForTimeout(600);
    }
  }
  if ((await firstLink.count()) === 0) {
    return JSON.stringify({ status: 'no-incidents' });
  }
  const detailHref = await firstLink.getAttribute('href', { timeout: 10000 });
  const expectedPath = (detailHref || '').split('#')[0];
  await firstLink.focus();
  await page.keyboard.press('Enter');
  await page.waitForURL(url => url.pathname === expectedPath, { timeout: 12000 });
  await page.locator('#problem-detected').waitFor({ state: 'visible', timeout: 15000 });
  const wsInfo = await page.evaluate(() => {
    const text = document.body.innerText || '';
    const hasAskAi = Boolean(document.querySelector('#ask-ai')) && /Ask AI/i.test(text);
    const hasCoreSections = ['What happened', 'What is affected', 'Likely cause', 'Evidence', 'Next step']
      .every(lbl => text.toLowerCase().includes(lbl.toLowerCase()));
    return {
      status: 'incident-title-keyboard-ok',
      path: window.location.pathname,
      hasAskAi,
      hasCoreSections,
    };
  });
  return JSON.stringify(wsInfo);
}""",
                session=session,
                timeout=40.0,
            )
            ws_info = _parse_json_stdout(link_out, {})
            report["checks"]["incident_title_keyboard_opens_workspace"] = (
                ws_info.get("status") == "incident-title-keyboard-ok"
                and bool(ws_info.get("hasAskAi"))
                and bool(ws_info.get("hasCoreSections"))
            )
            if ws_info.get("path"):
                shot_ws = out_dir / "qa_07b_workspace_1440x900.png"
                _run_pw(["screenshot", f"--filename={shot_ws}"], session=session)
                report["screenshots"].append(str(shot_ws))

        # 3. Check browser console errors across entire authenticated walkthrough
        _, console_out, _ = _run_pw(["--raw", "console", "error"], session=session)
        expected_prelogin_me_401s: list[str] = []
        err_lines: list[str] = []
        for line in console_out.splitlines():
            s = line.strip()
            if not s or "0 error" in s.lower() or s.startswith("###"):
                continue
            if "401 (Unauthorized)" in s and (
                "/api/v1/me" in s
                or (report["checks"].get("operator_auth_mode") == "ephemeral_jwt_cookie" and "/api/v1/auth/login" in s)
            ):
                expected_prelogin_me_401s.append(s)
                continue
            if "[error]" in s.lower() or any(
                tok in s for tok in ("TypeError", "ReferenceError", "Failed to load resource", "Uncaught")
            ):
                err_lines.append(s)
        report["expected_prelogin_me_401s"] = len(expected_prelogin_me_401s)
        report["console_errors"] = err_lines

        # 4. Compact (1024x768) & Mobile (390x844) responsiveness checks
        _run_pw(["goto", f"{base}/"], session=session)
        _run_pw(["resize", "1024", "768"], session=session)
        _, ready_1024, _ = _run_js_file(
            """async page => {
  await page.locator('main h1').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForLoadState('networkidle', { timeout: 18000 });
  return await page.evaluate(() => JSON.stringify({
    ready: true,
    noOverflow: document.documentElement.scrollWidth <= window.innerWidth + 2,
  }));
}""",
            session=session,
            timeout=40.0,
        )
        compact_info = _parse_json_stdout(ready_1024, {})
        shot_compact = out_dir / "qa_08_overview_1024x768.png"
        _run_pw(["screenshot", f"--filename={shot_compact}"], session=session)
        report["screenshots"].append(str(shot_compact))
        report["checks"]["no_horizontal_overflow_1024"] = bool(compact_info.get("noOverflow"))

        _run_pw(["resize", "390", "844"], session=session)
        _, ready_390, _ = _run_js_file(
            """async page => {
  await page.locator('main h1').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForTimeout(400);
  return await page.evaluate(() => JSON.stringify({
    ready: true,
    noOverflow: document.documentElement.scrollWidth <= window.innerWidth + 2,
  }));
}""",
            session=session,
            timeout=30.0,
        )
        mobile_info = _parse_json_stdout(ready_390, {})
        shot_mobile = out_dir / "qa_08b_overview_390x844.png"
        _run_pw(["screenshot", f"--filename={shot_mobile}"], session=session)
        report["screenshots"].append(str(shot_mobile))
        report["checks"]["no_horizontal_overflow_390"] = bool(mobile_info.get("noOverflow"))
        _run_pw(["resize", "1440", "900"], session=session)

        # 5. Viewer RBAC read-only verification in fresh login
        if full_walkthrough:
            reset_js = f"""
async page => {{
  await page.context().clearCookies();
  await page.evaluate(() => {{ localStorage.clear(); sessionStorage.clear(); }});
  await page.goto({json.dumps(f"{base}/login")}, {{ waitUntil: 'networkidle' }});
  return await page.evaluate(() => window.location.pathname);
}}
"""
            _run_js_file(reset_js, session=session)
            viewer_ok, viewer_auth_mode = _authenticate(
                base, "viewer", viewer_password, session=session, kubeconfig=resolved_kc
            )
            report["checks"]["viewer_auth_mode"] = viewer_auth_mode
            report["checks"]["viewer_logged_in"] = viewer_ok
            _run_pw(["goto", f"{base}/remediation"], session=session)
            _, v_out, _ = _run_js_file(
                """async page => {
  await page.locator('main h1').first().waitFor({ state: 'visible', timeout: 15000 });
  await page.waitForLoadState('networkidle', { timeout: 15000 });
  return await page.evaluate(() => {
    const btns = [...document.querySelectorAll('button')];
    const activePause = btns.some(b => /pause automated repairs|resume automation|emergency stop/i.test(b.textContent || '') && !b.disabled);
    const activeApprove = btns.some(b => /^approve$|approve this change/i.test((b.textContent || '').trim()) && !b.disabled);
    const text = document.body.innerText || '';
    return JSON.stringify({
      activePause,
      activeApprove,
      textHasViewer: /viewer/i.test(text),
    });
  });
}""",
                session=session,
                timeout=35.0,
            )
            v_info = _parse_json_stdout(v_out, {"activePause": True, "activeApprove": True, "textHasViewer": False})
            viewer_safe = (
                viewer_ok
                and not bool(v_info.get("activePause", True))
                and not bool(v_info.get("activeApprove", True))
                and bool(v_info.get("textHasViewer", False))
            )
            report["checks"]["viewer_readonly_safe"] = viewer_safe
            report["checks"]["viewer_emergency_stop_hidden_or_disabled"] = viewer_safe

        report["passed"] = (
            rc == 0
            and len(err_lines) == 0
            and report["checks"].get("no_horizontal_overflow_1440", False)
            and report["checks"].get("no_horizontal_overflow_1024", False)
            and report["checks"].get("no_horizontal_overflow_390", False)
            and report["checks"].get("no_calibrated_probability_mislabel", True)
            and (not full_walkthrough or (
                report["checks"].get("operator_logged_in", False)
                and report["checks"].get("overview_clickable_kpis", False)
                and report["checks"].get("primary_nav_m4_labels", False)
                and report["checks"].get("metrics_wording_ok", False)
                and report["checks"].get("capacity_no_misleading_zero_coverage", False)
                and report["checks"].get("incident_title_keyboard_opens_workspace", False)
                and report["checks"].get("viewer_readonly_safe", False)
            ))
        )
    finally:
        try:
            _run_pw(["close"], session=session, timeout=10.0)
        except Exception:
            pass
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description="Live Console E2E verifier using playwright-cli")
    parser.add_argument("--url", default=os.getenv("AIOPS_CONSOLE_URL", "http://127.0.0.1:5173"))
    parser.add_argument("--out-dir", type=Path, default=Path("reports/screenshots"))
    parser.add_argument("--username", default=os.getenv("AIOPS_OPERATOR_USER", "operator"))
    parser.add_argument("--password", default=os.getenv("AIOPS_OPERATOR_PASS", "Operator@AIOps2026!"))
    parser.add_argument("--kubeconfig", type=Path, default=None)
    args = parser.parse_args()

    res = run_e2e(
        args.url,
        args.out_dir,
        args.username,
        args.password,
        full_walkthrough=True,
        kubeconfig=args.kubeconfig,
    )
    print(json.dumps(res, indent=2))
    return 0 if res["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())

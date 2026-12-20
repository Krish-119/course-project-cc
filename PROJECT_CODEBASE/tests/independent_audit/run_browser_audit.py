"""Independent Adversarial Real-User Browser Audit via playwright-cli across ALL 20 Console Routes.

Drives real headless Chromium against http://127.0.0.1:15173 (proxied to live
operations-api connected as least-privilege `ops_runtime` on ops_db):
- Authenticates via real UI login form as `admin` and `viewer`.
- Audits ALL 19 static routes + live `/incidents/:id` at 1440x900 AND 1024x768.
- Records console errors, uncaught pageerrors, failed HTTP >=400 API responses,
  horizontal overflow, text clipping inside overflow-hidden containers, and
  missing/broken/empty surfaces.
- Exercises real interactive workflows (XSS probe in incident symptom, Settings
  governance/users/audit/kill-switch verification, Viewer RBAC enforcement,
  degraded telemetry banner verification when Prometheus/Loki/Tempo are offline).
- Saves evidence JSON to reports/independent_audit/browser_audit_evidence.json.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

BASE_URL = "http://127.0.0.1:15173"
OUT_DIR = Path(__file__).resolve().parents[2] / "reports" / "independent_audit"
SHOTS_DIR = OUT_DIR / "screenshots"
OUT_DIR.mkdir(parents=True, exist_ok=True)
SHOTS_DIR.mkdir(parents=True, exist_ok=True)


def _run_pw(args: list[str], session: str = "audit-pw", timeout: float = 120.0) -> tuple[int, str, str]:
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
        out_p, err_p = f_out.name, f_err.name
    try:
        with open(out_p, "wb") as fout, open(err_p, "wb") as ferr:
            proc = subprocess.run(
                ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
                stdin=subprocess.DEVNULL,
                stdout=fout,
                stderr=ferr,
                timeout=timeout,
            )
        stdout = Path(out_p).read_text(encoding="utf-8", errors="replace")
        stderr = Path(err_p).read_text(encoding="utf-8", errors="replace")
        return proc.returncode, stdout, stderr
    finally:
        for p in (out_p, err_p):
            try:
                os.unlink(p)
            except OSError:
                pass


JS_AUDIT = r"""
async (page) => {
  const BASE = 'http://127.0.0.1:15173';
  const ALL_ROUTES = [
    '/', '/applications', '/applications/seat-reservation', '/incidents',
    '/rca', '/investigation', '/topology', '/infrastructure', '/capacity',
    '/metrics', '/logs', '/traces', '/remediation', '/history',
    '/notifications', '/intelligence', '/knowledge', '/evaluation', '/settings'
  ];
  const report = {
    base_url: BASE,
    sidebar_links: [],
    routes_1440: {},
    routes_1024: {},
    workflows: {},
    rbac: {},
    api_errors: [],
    console_errors: [],
    page_errors: []
  };
  let curRoute = '/login';
  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      report.console_errors.push({ route: curRoute, text: msg.text() });
    }
  });
  page.on('pageerror', (err) => {
    report.page_errors.push({ route: curRoute, text: String(err) });
  });
  page.on('response', (resp) => {
    if (resp.url().includes('/api/') && resp.status() >= 400) {
      report.api_errors.push({ route: curRoute, url: resp.url(), status: resp.status(), method: resp.request().method() });
    }
  });

  async function inspectDom() {
    return await page.evaluate(() => {
      const docEl = document.documentElement;
      const overflowX = docEl.scrollWidth - docEl.clientWidth;
      const bodyText = (document.body.innerText || '').trim();
      const clipped = [];
      for (const el of document.querySelectorAll('h1,h2,h3,p,span,div,td,th')) {
        if (el.children.length === 0 && el.innerText && el.innerText.trim().length > 4) {
          const cs = getComputedStyle(el);
          if ((cs.overflowX === 'hidden' || cs.overflow === 'hidden') && el.scrollWidth > el.clientWidth + 6) {
            clipped.push({ tag: el.tagName, text: el.innerText.trim().slice(0, 50), sw: el.scrollWidth, cw: el.clientWidth });
          }
        }
      }
      const headings = Array.from(document.querySelectorAll('h1,h2')).map(h => h.innerText.trim()).filter(Boolean).slice(0, 6);
      const degradedMentioned = /unavailable|offline|degraded|error|failed/i.test(bodyText);
      return {
        overflowX,
        bodyTextLen: bodyText.length,
        headings,
        clippedCount: clipped.length,
        clippedSample: clipped.slice(0, 5),
        degradedMentioned
      };
    });
  }

  // 1. Admin login at 1440x900
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.goto(BASE + '/login', { waitUntil: 'networkidle' });
  await page.fill('input[type="text"], input[name="username"], input[placeholder*="user" i]', 'admin');
  await page.fill('input[type="password"]', 'Admin@AIOps2026!');
  await page.click('button[type="submit"]');
  await page.waitForURL((u) => !u.toString().includes('/login'), { timeout: 10000 });
  await page.waitForLoadState('networkidle');
  await page.waitForTimeout(400);

  report.sidebar_links = await page.evaluate(() =>
    Array.from(document.querySelectorAll('aside a, nav a')).map(a => ({ text: a.innerText.trim(), href: a.getAttribute('href') }))
  );

  // Visit ALL 19 static routes at 1440x900
  for (const r of ALL_ROUTES) {
    curRoute = r;
    await page.goto(BASE + r, { waitUntil: 'networkidle' });
    await page.waitForTimeout(400);
    const m = await inspectDom();
    m.final_url = page.url();
    report.routes_1440[r] = m;
  }

  // Inspect Settings surface features
  curRoute = '/settings-check';
  await page.goto(BASE + '/settings', { waitUntil: 'networkidle' });
  await page.waitForTimeout(300);
  const settingsText = await page.innerText('body');
  report.workflows.settings_has_users_table = settingsText.toLowerCase().includes('viewer') && settingsText.toLowerCase().includes('operator');
  report.workflows.settings_has_audit_log = settingsText.toLowerCase().includes('audit');
  report.workflows.settings_has_kill_switch = settingsText.toLowerCase().includes('kill') || settingsText.toLowerCase().includes('pause');

  // Inspect Evaluation KPI card text clipping + live numbers
  curRoute = '/evaluation-check';
  await page.goto(BASE + '/evaluation', { waitUntil: 'networkidle' });
  await page.waitForTimeout(300);
  report.workflows.evaluation_text_sample = (await page.innerText('body')).slice(0, 600);

  // Check Metrics/Logs/Traces honest UNAVAILABLE handling when Prom/Loki/Tempo are offline
  for (const obsRoute of ['/metrics', '/logs', '/traces']) {
    await page.goto(BASE + obsRoute, { waitUntil: 'networkidle' });
    await page.waitForTimeout(300);
    const txt = await page.innerText('body');
    report.workflows['offline_' + obsRoute.slice(1) + '_honest'] = /unavailable|offline|failed|no |0 /i.test(txt);
    report.workflows['offline_' + obsRoute.slice(1) + '_snippet'] = txt.slice(0, 320);
  }

  // XSS test on /incidents
  curRoute = '/incidents-xss';
  await page.goto(BASE + '/incidents', { waitUntil: 'networkidle' });
  const xssRes = await page.evaluate(async () => {
    const csrf = document.cookie.split('; ').find(c => c.startsWith('aiops_csrf='))?.split('=')[1] || '';
    const r = await fetch('/api/v1/incidents', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: JSON.stringify({
        app_id: 'seat-reservation',
        operation: 'GET /xss-audit',
        trigger_symptom: '<img src=x onerror=window.__xss_fired=true>',
        severity: 'MEDIUM',
        signals_by_entity: {}
      })
    });
    return { status: r.status, body: await r.json() };
  });
  await page.reload({ waitUntil: 'networkidle' });
  await page.waitForTimeout(400);
  report.workflows.xss_create_status = xssRes.status;
  report.workflows.xss_executed_in_dom = await page.evaluate(() => Boolean(window.__xss_fired));

  // Visit incident detail page
  if (xssRes.body && xssRes.body.incident_id) {
    const iid = xssRes.body.incident_id;
    curRoute = '/incidents/:id';
    await page.goto(BASE + '/incidents/' + iid, { waitUntil: 'networkidle' });
    await page.waitForTimeout(400);
    report.routes_1440['/incidents/:id'] = await inspectDom();
    const detailTxt = await page.innerText('body');
    report.workflows.incident_detail_has_symptom = detailTxt.includes('xss-audit') || detailTxt.includes('<img');
  }

  // 2. Check ALL 19 routes at 1024x768
  await page.setViewportSize({ width: 1024, height: 768 });
  for (const r of ALL_ROUTES) {
    curRoute = r + '@1024';
    await page.goto(BASE + r, { waitUntil: 'networkidle' });
    await page.waitForTimeout(250);
    report.routes_1024[r] = await inspectDom();
  }

  // 3. Logout and check if Bearer JWT remains valid post-logout (AUD-22), then login as Viewer
  curRoute = '/viewer-rbac';
  await page.setViewportSize({ width: 1440, height: 900 });
  report.rbac.jwt_still_valid_after_logout = await page.evaluate(async () => {
    const csrf = document.cookie.split('; ').find(c => c.startsWith('aiops_csrf='))?.split('=')[1] || '';
    const tok = sessionStorage.getItem('aiops_access_token') || '';
    await fetch('/api/v1/auth/logout', { method: 'POST', credentials: 'include', headers: { 'X-CSRF-Token': csrf } });
    const meAfter = await fetch('/api/v1/me', { headers: tok ? { 'Authorization': 'Bearer ' + tok } : {} });
    sessionStorage.clear();
    localStorage.clear();
    return meAfter.status;
  });
  await page.goto(BASE + '/login', { waitUntil: 'networkidle' });
  await page.fill('input[type="text"], input[name="username"], input[placeholder*="user" i]', 'viewer');
  await page.fill('input[type="password"]', 'Viewer@AIOps2026!');
  await page.click('button[type="submit"]');
  await page.waitForURL((u) => !u.toString().includes('/login'), { timeout: 10000 });
  await page.waitForLoadState('networkidle');

  report.rbac.viewer_kill_switch_post_status = await page.evaluate(async () => {
    const csrf = document.cookie.split('; ').find(c => c.startsWith('aiops_csrf='))?.split('=')[1] || '';
    const r = await fetch('/api/v1/safety/kill-switch', {
      method: 'POST',
      credentials: 'include',
      headers: { 'Content-Type': 'application/json', 'X-CSRF-Token': csrf },
      body: JSON.stringify({ scope_type: 'GLOBAL', scope_id: 'global', kill_switch: true, reason: 'viewer-hack' })
    });
    return r.status;
  });
  report.rbac.viewer_governance_users_status = await page.evaluate(async () =>
    (await fetch('/api/v1/governance/users', { credentials: 'include' })).status
  );
  await page.goto(BASE + '/settings', { waitUntil: 'networkidle' });
  await page.waitForTimeout(300);
  report.rbac.viewer_settings_buttons = await page.evaluate(() =>
    Array.from(document.querySelectorAll('button')).map(b => ({ text: b.innerText.trim(), disabled: b.disabled })).slice(0, 12)
  );

  return 'AUDIT_B64_BEGIN:' + Buffer.from(JSON.stringify(report), 'utf8').toString('base64') + ':AUDIT_B64_END';
}
"""


def main() -> int:
    _run_pw(["open", BASE_URL], session="audit-pw", timeout=40.0)
    with tempfile.NamedTemporaryFile(mode="w", suffix=".js", encoding="utf-8", delete=False) as tf:
        tf.write(JS_AUDIT)
        js_path = tf.name
    try:
        rc, out, err = _run_pw(["run-code", f"--filename={js_path}"], session="audit-pw", timeout=150.0)
        _run_pw(["close"], session="audit-pw", timeout=20.0)
    finally:
        try:
            os.unlink(js_path)
        except OSError:
            pass

    if "AUDIT_B64_BEGIN:" not in out:
        print(f"ERROR rc={rc}\nSTDOUT:\n{out[:2000]}\nSTDERR:\n{err[:2000]}")
        return 1

    import base64
    b64 = out.split("AUDIT_B64_BEGIN:", 1)[1].split(":AUDIT_B64_END", 1)[0].strip()
    report = json.loads(base64.b64decode(b64).decode("utf-8"))

    out_path = OUT_DIR / "browser_audit_evidence.json"
    out_path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    ov_1440 = [r for r, m in report["routes_1440"].items() if m.get("overflowX", 0) > 2]
    ov_1024 = [r for r, m in report["routes_1024"].items() if m.get("overflowX", 0) > 2]
    clip_1440 = {r: m["clippedSample"] for r, m in report["routes_1440"].items() if m.get("clippedCount", 0) > 0}
    clip_1024 = {r: m["clippedSample"] for r, m in report["routes_1024"].items() if m.get("clippedCount", 0) > 0}
    print(f"Routes audited: 1440={len(report['routes_1440'])}, 1024={len(report['routes_1024'])}")
    print(f"Sidebar links ({len(report['sidebar_links'])}): {[x['href'] for x in report['sidebar_links']]}")
    print(f"Console errors: {len(report['console_errors'])} | Page errors: {len(report['page_errors'])} | API >=400 errors: {len(report['api_errors'])}")
    if report["api_errors"]:
        print("API errors:", json.dumps(report["api_errors"][:15], indent=2))
    if report["console_errors"]:
        print("Console errors:", json.dumps(report["console_errors"][:15], indent=2))
    if report["page_errors"]:
        print("Page errors:", json.dumps(report["page_errors"][:10], indent=2))
    print(f"OverflowX @1440: {ov_1440}")
    print(f"OverflowX @1024: {ov_1024}")
    print(f"Clipped @1440 ({len(clip_1440)} routes):", json.dumps(clip_1440, indent=2))
    print(f"Clipped @1024 ({len(clip_1024)} routes):", json.dumps(list(clip_1024.keys())))
    print("Workflows:", json.dumps(report["workflows"], indent=2))
    print("RBAC:", json.dumps(report["rbac"], indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

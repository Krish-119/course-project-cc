import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const consoleRoot = path.resolve(__dirname, '..');
const srcRoot = path.join(consoleRoot, 'src');

function readSrc(relPath) {
  return fs.readFileSync(path.join(srcRoot, relPath), 'utf8');
}

test('simplified 6-item primary navigation and header controls match redesign (FR-18)', () => {
  const appShell = readSrc('components/AppShell.tsx');
  for (const label of ['Overview', 'Incidents', 'Applications', 'Observability', 'Recovery History', 'Settings']) {
    assert.match(appShell, new RegExp(`label:\\s*'${label}'`), `Missing primary nav label ${label}`);
  }
  assert.ok(appShell.includes('Pause automated repairs'), 'Missing Pause automated repairs button');
  assert.ok(appShell.includes('Search apps or incidents'), 'Missing Search apps or incidents trigger');
  assert.ok(appShell.includes('to="/notifications"'), 'Missing Notifications link in header nav');
  assert.ok(appShell.includes('Monitoring stays on'), 'Missing LOCAL LAB monitoring posture note');
  assert.ok(appShell.includes('canOperate ? ('), 'Pause automated repairs must be gated by canOperate');
});

test('all 19 routes remain mounted in App.tsx inside ObservabilityProvider', () => {
  const app = readSrc('App.tsx');
  assert.ok(app.includes('<ObservabilityProvider>'), 'App must wrap routes in ObservabilityProvider');
  for (const routePath of [
    'applications',
    'incidents',
    'rca',
    'investigation',
    'topology',
    'infrastructure',
    'capacity',
    'metrics',
    'logs',
    'traces',
    'remediation',
    'history',
    'notifications',
    'intelligence',
    'knowledge',
    'evaluation',
    'settings',
  ]) {
    assert.ok(app.includes(`path="${routePath}"`), `Missing route ${routePath}`);
  }
});

test('shared UI primitives provide NoteBanner, SectionSubNav, RecoveryWorkflowStrip, and ActionLifecyclePillars', () => {
  const ui = readSrc('components/ui.tsx');
  for (const symbol of ['NoteBanner', 'SectionSubNav', 'RecoveryWorkflowStrip', 'ActionLifecyclePillars']) {
    assert.ok(ui.includes(`export const ${symbol}`), `Missing shared UI component ${symbol}`);
  }
  const pillarsMatch = ui.match(/Approval[\s\S]*Execution[\s\S]*Verification[\s\S]*Notification/);
  assert.ok(pillarsMatch, 'ActionLifecyclePillars must include distinct Approval, Execution, Verification, Notification');
});

test('integrated incident workspace surfaces service, outcome, next action, dated evidence, causes, troubleshooting, AI, and distinct pillars', () => {
  const ws = readSrc('pages/IncidentWorkspacePage.tsx');
  for (const token of [
    'observedSymptomLabel(incident)', 'incident.affected_service', 'Last observed',
    'Review causes and evidence', 'summaryEvidenceEarlier', 'How to confirm the leading cause',
    'Suspected causes', 'cand.supporting_evidence_ids', 'ActionLifecyclePillars',
    'Troubleshoot this incident', 'AI investigation', 'IncidentApprovalReview',
    'not calibrated probabilities',
  ]) {
    assert.ok(ws.includes(token), `IncidentWorkspacePage missing ${token}`);
  }
});

test('FR-18 direct links and investigation before decisions', () => {
  const inbox = readSrc('pages/IncidentsPage.tsx');
  assert.ok(inbox.includes('/incidents/${encodeURIComponent(incident.incident_id)}'));
  const workspace = readSrc('pages/IncidentWorkspacePage.tsx');
  const order = ['problem-detected','root-cause','ai-investigation','troubleshooting','recommended-fixes','recovery'];
  let previous = -1;
  for (const id of order) {
    const index = workspace.indexOf('id="' + id + '"');
    assert.ok(index > previous, id);
    previous = index;
  }
  assert.ok(!workspace.includes('Incident section navigation'));
  const review = readSrc('pages/RemediationPage.tsx');
  assert.match(review, /!canAdmin .*approvalBlocker/);
  assert.ok(review.includes('reviewBlocker(canAdmin'));
  assert.ok(review.includes('!pending || Boolean(blocker)'));
});

test('RCA page preserves uncalibrated ranking score disclaimer and SectionSubNav', () => {
  const rca = readSrc('pages/RcaPage.tsx');
  assert.match(rca, /not calibrated probabilities/i);
  assert.ok(rca.includes('SectionSubNav'), 'RcaPage must render SectionSubNav');
});

test('Observability pages share ObservabilityFilterBar and honest missing-data labels', () => {
  for (const page of ['pages/MetricsPage.tsx', 'pages/CapacityPage.tsx', 'pages/LogsPage.tsx', 'pages/TracesPage.tsx']) {
    const content = readSrc(page);
    assert.ok(content.includes('ObservabilityFilterBar'), `${page} must render ObservabilityFilterBar`);
    assert.ok(content.includes('NoteBanner'), `${page} must render NoteBanner`);
  }
  const cap = readSrc('pages/CapacityPage.tsx');
  assert.ok(cap.includes('Not reported'), 'CapacityPage must explicitly mark unreported CPU/RAM as Not reported');
});

test('production build artifacts exist in dist/', () => {
  const distIndex = path.join(consoleRoot, 'dist', 'index.html');
  assert.ok(fs.existsSync(distIndex), 'dist/index.html must exist after vite build');
});

import { assistantState, reviewBlocker } from '../src/incidentReview.ts';

test('FR-09 distinguish no run, disabled, timeout and invalid citations', () => {
  const result = {agent_status: 'COMPLETED', citations_valid: true, operator_summary: 'Check the dependency'};
  assert.equal(assistantState(result), 'Model ran');
  assert.equal(assistantState({...result, citations_valid:false}), 'No validated explanation');
  assert.equal(assistantState({...result, agent_status:'TIMEOUT_FALLBACK'}), 'Ollama timed out');
  assert.equal(assistantState({...result, agent_status:'DISABLED'}), 'Ollama was disabled');
  assert.equal(assistantState(null), 'No Ollama response recorded');
});

test('FR-16 admin, diagnosis, evidence and approval expiry are independent gates', () => {
  const valid = [true,true,200000,199000,300000,201000];
  assert.equal(reviewBlocker(...valid), null);
  for (const [index, value] of [[0,false],[1,false],[2,1000],[2,202000],[3,200100],[3,NaN],[4,NaN],[4,201000]]) {
    assert.ok(reviewBlocker(...valid.with(index,value)));
  }
});

test('R2 clickable Overview KPIs, URL-filtered Incidents, non-color cues, and global toast/bell', () => {
  const overview = readSrc('pages/OverviewPage.tsx');
  for (const target of ['/incidents?filter=open', '/incidents?filter=awaiting_approval', '/incidents?filter=resolved']) {
    assert.ok(overview.includes(target), `OverviewPage missing clickable KPI route ${target}`);
  }
  assert.ok(overview.includes('SeverityBadge'), 'OverviewPage must use non-color SeverityBadge');

  const incidents = readSrc('pages/IncidentsPage.tsx');
  assert.ok(incidents.includes('useSearchParams'), 'IncidentsPage must sync URL search params');
  assert.ok(incidents.includes('SeverityBadge'), 'IncidentsPage must render non-color SeverityBadge');

  const ui = readSrc('components/ui.tsx');
  assert.ok(ui.includes('export const SeverityBadge'), 'ui.tsx must export SeverityBadge');
  assert.ok(ui.includes('OctagonAlert') && ui.includes('AlertTriangle'), 'SeverityBadge must render non-color icons');

  const vis = readSrc('components/IncidentVisibility.tsx');
  assert.ok(vis.includes('useGlobalIncidentNotifications'), 'Missing global notification watcher');
  assert.ok(vis.includes('LiveIncidentToastHost'), 'Missing LiveIncidentToastHost');
  assert.ok(vis.includes('record_to_popup_ms'), 'Missing record_to_popup_ms metric');

  const shell = readSrc('components/AppShell.tsx');
  assert.ok(shell.includes('LiveIncidentToastHost'), 'AppShell must mount LiveIncidentToastHost');
  assert.ok(shell.includes('Mark all read'), 'AppShell bell popover must include Mark all read');
});

test('R2 consistent Observability, Capacity exporter honesty, and AI Host GPU telemetry', () => {
  const metrics = readSrc('pages/MetricsPage.tsx');
  assert.ok(metrics.includes('95% of requests finished within this time'), 'MetricsPage missing exact p95 wording');
  assert.ok(metrics.includes('Server errors'), 'MetricsPage missing exact Server errors label');

  const cap = readSrc('pages/CapacityPage.tsx');
  assert.ok(!cap.includes('showWindow={false}'), 'CapacityPage must show window selector');
  assert.ok(!cap.includes('showService={false}'), 'CapacityPage must show service selector');
  assert.ok(cap.includes('Not reported by cluster exporter'), 'CapacityPage must show explicit exporter unavailability');
  assert.ok(cap.includes('isDbBackedService'), 'CapacityPage must gate DB diagnostics to DB-backed services');

  const ai = readSrc('pages/AiIntelligencePage.tsx');
  assert.ok(ai.includes('getTelemetryAiHost'), 'AiIntelligencePage must query /telemetry/ai-host');
  assert.ok(ai.includes('GPU telemetry unavailable'), 'AiIntelligencePage must handle unavailable GPU telemetry honestly');
});

test('R3 Workspace clarity, missing_evidence, SafeMarkdown multi-turn Ask AI, and Knowledge chunks', () => {
  const ws = readSrc('pages/IncidentWorkspacePage.tsx');
  for (const label of ['What happened', 'What is affected', 'Likely cause', 'Evidence', 'Next step', 'Missing evidence', 'SafeMarkdown', 'conversation_history']) {
    assert.ok(ws.includes(label), `IncidentWorkspacePage missing ${label}`);
  }
  assert.ok(ws.includes('TIMEOUT_FALLBACK') && ws.includes('Retry'), 'Ask AI must expose Retry on fallback states');
  assert.ok(!ws.includes('dangerouslySetInnerHTML'), 'Must never use dangerouslySetInnerHTML');

  const kb = readSrc('pages/KnowledgeBasePage.tsx');
  assert.ok(kb.includes('getKnowledgeDocument'), 'KnowledgeBasePage must fetch full document chunks when ?doc= is active');
  assert.ok(kb.includes('SafeMarkdown'), 'KnowledgeBasePage must render runbook chunks with SafeMarkdown');
});

test('R4 Review AI fix modal, drift/TTL handling, and 6-stage RecoveryWorkflowStrip', () => {
  const ui = readSrc('components/ui.tsx');
  for (const stage of ['Detected', 'Investigating', 'Awaiting approval', 'Applying fix', 'Verifying', 'Recovered']) {
    assert.ok(ui.includes(`label: '${stage}'`), `RecoveryWorkflowStrip missing stage ${stage}`);
  }

  const rem = readSrc('pages/RemediationPage.tsx');
  assert.ok(rem.includes('Review AI fix'), 'RemediationPage missing Review AI fix button/modal');
  assert.ok(rem.includes('What will not change'), 'Review AI fix modal missing What will not change section');
  assert.ok(rem.includes('This proposal changed. Review the new version.'), 'Missing exact 409 drift message');
  assert.ok(rem.includes('Evidence snapshot expired'), 'Missing stale evidence banner');
  assert.ok(rem.includes('Refresh evidence & proposal'), 'Missing one-click Refresh evidence & proposal button');
  assert.ok(rem.includes('refresh_proposal: true'), 'RemediationPage must send refresh_proposal: true');

  const apiTs = readSrc('services/api.ts');
  assert.ok(apiTs.includes("qs.set('incident_type'"), 'api.ts must send incident_type query param');
  assert.ok(apiTs.includes("qs.set('filter'") && apiTs.includes("qs.set('app_id'"), 'api.ts must send filter and app_id query params');
  assert.ok(apiTs.includes('refresh_proposal: Boolean(options?.refresh_proposal)'), 'triggerAnalysis must forward refresh_proposal');

  const cap = readSrc('pages/CapacityPage.tsx');
  assert.ok(cap.includes('resources?.available !== false'), 'CapacityPage must check resources.available !== false');
  const ov = readSrc('pages/OverviewPage.tsx');
  assert.ok(ov.includes('resources?.available === false'), 'OverviewPage must check resources.available === false');
});

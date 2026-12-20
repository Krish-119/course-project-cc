import { useCallback, useEffect, useRef, useState } from 'react';
import { Link } from 'react-router-dom';
import { RefreshCw } from 'lucide-react';
import {
  Card,
  CardHeader,
  ErrorBanner,
  LoadingSkeleton,
  PageHeader,
  SeverityBadge,
  StatusPill,
  formatIstTime,
  formatMs,
  isTelemetryStale,
  toneForStatus,
} from '../components/ui';
import { DetectionTime } from '../components/IncidentVisibility';
import { useObservabilityFilter, type ObservabilityWindow } from '../context/ObservabilityContext';
import { useApplicationNames } from '../context/useApplicationNames';
import { incidentTitle, applicationLabel, actionLabel } from '../presentation';
import { ACTIVE_INCIDENT_STATUSES, computeIncidentCounts, isVerifyingIncident, latestDetection, loadIncidentInbox, useVisibilityPolling } from '../incidentHelpers';
import { api, type ServiceResourceReading } from '../services/api';
import { serviceObservationStatus } from './pagePresentation';

const priority = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, INFO: 1 };

async function readOverview(windowMin: number, signal: AbortSignal) {
  const [inbox, services, platform, actions, proposals, resources] = await Promise.all([
    loadIncidentInbox({}, signal),
    api.getServices(signal).catch(() => null),
    api.getPlatformOverview(signal).catch(() => null),
    api.getAllActions(100, signal).catch(() => null),
    api.getRecommendations(signal).catch(() => null),
    api.getTelemetryResources(undefined, { window_minutes: windowMin }, signal).catch(() => null),
  ]);
  const open = inbox.items.filter(i => ACTIVE_INCIDENT_STATUSES.has(i.status)).sort((a,b) =>
    Number(isVerifyingIncident(a)) - Number(isVerifyingIncident(b)) ||
    priority[b.severity] - priority[a.severity] ||
    (Date.parse(latestDetection(b) || '') || 0) - (Date.parse(latestDetection(a) || '') || 0));
  const pending = new Set<string>();
  const now = Date.now();
  for (const a of actions ?? []) {
    if (a.state === 'PROPOSED_AWAITING_APPROVAL' && Date.parse(a.expires_at_utc ?? '') > now) pending.add(a.incident_id);
  }
  for (const r of proposals?.recommendations ?? []) {
    const binding = proposals?.approvals.find(b => b.recommendation_id === r.recommendation_id && b.incident_id === r.incident_id);
    if (r.status === 'POLICY_PENDING' && binding?.status === 'PENDING' && Date.parse(String(binding.expires_at_utc)) > now) pending.add(String(r.incident_id));
  }
  const awaiting = actions && actions.length < 100 && proposals && proposals.recommendations.length < 100 && proposals.approvals.length < 100 && !inbox.partial
    ? open.filter(i => pending.has(i.incident_id)).length : null;
  const criticalOpen = open.filter(i => i.severity === 'CRITICAL').length;
  const highOpen = open.filter(i => i.severity === 'HIGH').length;
  const verified = actions?.find(a => a.verification?.verdict === 'VERIFIED_RECOVERY' || a.state === 'VERIFIED_RECOVERY');
  const manual = inbox.items.find(i => i.status === 'RESOLVED_MANUAL');
  return {
    open, pending, awaiting, criticalOpen, highOpen, verified, manual, services, platform, resources,
    now, observedAtUtc: resources?.observed_at_utc ?? new Date(now).toISOString(),
    partial: inbox.partial, totalsAvailable: !inbox.partial || Boolean(inbox.summary),
    counts: computeIncidentCounts(inbox.items, inbox.summary ?? null),
  };
}

export function OverviewPage() {
  const apps = useApplicationNames();
  const { windowMin, setWindowMin } = useObservabilityFilter();
  const [data, setData] = useState<Awaited<ReturnType<typeof readOverview>>>();
  const [error, setError] = useState<unknown>(null);
  const [loading, setLoading] = useState(true);
  const request = useRef<AbortController>();
  const refresh = useCallback(async () => {
    request.current?.abort();
    const controller = new AbortController();
    request.current = controller;
    try {
      const result = await readOverview(windowMin, controller.signal);
      if (!controller.signal.aborted) { setData(result); setError(null); }
    } catch (err) {
      if (!controller.signal.aborted) { setError(err); setData(undefined); }
    } finally {
      if (!controller.signal.aborted) setLoading(false);
    }
  }, [windowMin]);
  useEffect(() => { void refresh(); return () => request.current?.abort(); }, [refresh]);
  useVisibilityPolling(refresh, 10000, !loading);
  const monitored = apps.filter(a => a.is_active);
  const telemetryStale = data?.resources?.observed_at_utc ? isTelemetryStale(data.resources.observed_at_utc, 90) : false;
  return <div className="space-y-5">
    <PageHeader title="Overview" subtitle="Operational health across monitored applications and active incidents" actions={<>
      <label className="flex items-center gap-1.5 text-[12.5px] font-medium text-[#475569]">
        <span>Window</span>
        <select
          aria-label="Overview time window"
          value={windowMin}
          onChange={(e) => setWindowMin(Number(e.target.value) as ObservabilityWindow)}
          className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-[13px] text-slate-900"
        >
          <option value={15}>Last 15 min</option>
          <option value={60}>Last 1 hour</option>
          <option value={360}>Last 6 hours</option>
          <option value={1440}>Last 24 hours</option>
        </select>
      </label>
      {data ? (
        <StatusPill
          tone={data.resources?.status !== 'AVAILABLE' || data.resources?.available === false ? 'warning' : telemetryStale ? 'warning' : 'healthy'}
          label={
            data.resources?.status !== 'AVAILABLE' || data.resources?.available === false
              ? `Exporter unavailable · ${formatIstTime(data.observedAtUtc)}`
              : telemetryStale
                ? `Stale · ${formatIstTime(data.observedAtUtc)}`
                : `Live · ${formatIstTime(data.observedAtUtc)}`
          }
        />
      ) : null}
      <StatusPill tone="neutral" label={data?.platform?.operational_remediation_default === 'DISABLED' ? 'Automatic repairs disabled' : 'Check repair settings'} />
      <button className="inline-flex items-center gap-2 rounded-lg border border-slate-300 bg-white px-4 py-2 text-[13px] font-medium text-slate-700 hover:bg-slate-50" onClick={() => void refresh()}><RefreshCw size={16}/>Refresh</button>
    </>} />
    {loading && <LoadingSkeleton rows={4}/>}
    {error ? <ErrorBanner error={error} onRetry={refresh}/> : null}
    {data && <>
      <section aria-label="Incident totals" className="grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
        {[
          { label: 'Open incidents', to: '/incidents?filter=open', value: data.totalsAvailable ? data.counts.active : null, hint: 'Includes incidents in recovery verification', color: 'text-red-800', badge: null },
          { label: 'Awaiting approval', to: '/incidents?filter=awaiting_approval', value: data.awaiting, hint: 'Open incidents with an unexpired approval request', color: 'text-amber-800', badge: null },
          { label: 'Resolved', to: '/incidents?filter=resolved', value: data.totalsAvailable ? data.counts.resolved : null, hint: 'Closed or manually resolved episodes', color: 'text-emerald-800', badge: null },
          { label: 'Critical open', to: '/incidents?filter=open&severity=CRITICAL', value: data.criticalOpen, hint: 'Immediate operator triage', color: 'text-red-800', badge: 'CRITICAL' },
          { label: 'High severity open', to: '/incidents?filter=open&severity=HIGH', value: data.highOpen, hint: 'High-priority degraded service', color: 'text-amber-800', badge: 'HIGH' },
        ].map(({ label, to, value, hint, color, badge }) => (
          <Link
            key={label}
            to={to}
            className="block rounded-xl border border-slate-200 bg-white px-5 py-4 transition-colors hover:border-[#93C5FD] hover:bg-[#F8FAFC] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
          >
            <div className="flex items-center justify-between gap-2">
              <div className="space-y-1">
                <h2 className="text-[13.5px] font-semibold text-slate-900">{label}</h2>
                {badge ? <SeverityBadge severity={badge} /> : null}
              </div>
              <strong className={`text-3xl tabular-nums ${value ? color : 'text-slate-700'}`}>{value ?? '—'}</strong>
            </div>
            <p className="mt-1.5 text-[12.5px] text-slate-600">{value == null ? 'Count unavailable' : hint}</p>
          </Link>
        ))}
      </section>
      {data.partial && <p>Only the first 500 records are available for prioritization.</p>}
      <div className="grid items-start gap-5 xl:grid-cols-[minmax(0,5fr)_minmax(0,3fr)]">
        <Card>
          <CardHeader title="Incidents to review" subtitle={`Active incident queue · Window: Last ${windowMin} min`} right={<Link className="text-blue-700" to="/incidents">All incidents →</Link>} />
          {!data.open.length && <p className="p-5">No open incidents in these records.</p>}
          {data.open.slice(0,5).map((inc,index) => {
            const status = data.pending.has(inc.incident_id) ? { label: 'Awaiting approval', tone: 'warning' as const }
              : isVerifyingIncident(inc) ? { label: 'Verifying recovery', tone: 'info' as const }
              : inc.status === 'ESCALATED' ? { label: 'Escalated', tone: 'danger' as const }
              : { label: 'Open', tone: 'info' as const };
            return <Link key={inc.incident_id} to={`/incidents/${inc.incident_id}`} className={`block border-t border-slate-200 px-5 py-4 hover:bg-blue-100 ${index === 0 ? 'border-l-4 border-l-blue-700 bg-blue-50' : ''}`}>
              <div className="flex flex-wrap items-center gap-2 text-sm">
                {index === 0 && <strong className="text-blue-900">Review first</strong>}
                <SeverityBadge severity={inc.severity} />
                <StatusPill label={status.label} tone={status.tone} />
              </div>
              <h3 className="my-2 text-base font-semibold text-blue-800">{incidentTitle(inc, apps)} →</h3>
              <div className="flex flex-wrap gap-x-4 text-sm text-slate-600"><span>{inc.affected_service && inc.affected_service !== 'unknown' ? inc.affected_service : 'Service unconfirmed'}</span><span>Last seen <DetectionTime incident={inc} now={data.now}/></span></div>
            </Link>;
          })}
        </Card>
        <div className="space-y-5">
          <Card>
            <CardHeader title="Monitored applications" subtitle="Workload inventory (distinct from incidents)" right={<Link to="/applications" className="text-blue-700">Manage</Link>}/>
            {!monitored.length && <p className="p-5">Application inventory unavailable</p>}
            {monitored.map(app => {
              const services = data.services?.filter(s => s.app_id === app.app_id);
              const count = data.open.filter(i => i.app_id === app.app_id).length;
              const resApp = data.resources?.status === 'AVAILABLE' && data.resources?.available !== false
                ? data.resources.apps.find(a => a.app_id === app.app_id)
                : undefined;
              return <Link key={app.app_id} to={`/incidents?filter=open&app_id=${encodeURIComponent(app.app_id)}`} className="block border-t px-5 py-4 hover:bg-slate-50">
                <div className="flex items-center justify-between gap-2">
                  <h3 className="font-semibold text-blue-800">{app.display_name}</h3>
                  <StatusPill label={`${count} open`} tone={count > 0 ? 'warning' : 'healthy'} />
                </div>
                <p className="mt-1 text-sm text-slate-600">{services ? `${services.length} ${services.length === 1 ? 'service' : 'services'} monitored` : 'Service count unavailable'}
                  {' · '}
                  {data.partial ? 'Open incident count unavailable' : `${count} open ${count === 1 ? 'incident' : 'incidents'}`}</p>
                <p className="mt-1 font-mono text-xs text-slate-600">
                  {resApp && (resApp.cpu_cores !== null || resApp.memory_mib !== null)
                    ? `CPU ${resApp.cpu_cores !== null ? `${resApp.cpu_cores.toFixed(3)} cores` : '—'} · RAM ${resApp.memory_mib !== null ? `${resApp.memory_mib.toFixed(1)} MiB` : '—'} (${resApp.pod_count} ${resApp.pod_count === 1 ? 'pod' : 'pods'})`
                    : 'Not reported by cluster exporter'}
                </p>
              </Link>;
            })}
          </Card>
          <Card>
            <CardHeader title="Recovery records" right={<Link className="text-blue-700" to="/history">History →</Link>}/>
            <div className="space-y-3 px-5 pb-5 text-sm">
              {data.verified && <p><strong>Verified repair</strong><br/>{actionLabel(data.verified.action_type)} · {data.verified.target_workload}</p>}
              {data.manual && <p><strong>Earlier manual resolution</strong><br/>{incidentTitle(data.manual, apps)} · <DetectionTime incident={data.manual} now={data.now}/></p>}
              {!data.manual && !data.verified && <p>No recovery result available in this view.</p>}
            </div>
          </Card>
        </div>
      </div>
      <Card>
        <CardHeader title="Service readiness" right={<Link className="text-blue-700" to="/topology">Service map →</Link>}/>
        {!data.services?.length ? <p className="p-5">No service data</p> : data.services.map(s => {
          const obs = serviceObservationStatus(s);
          const resSvc: ServiceResourceReading | undefined = data.resources?.status === 'AVAILABLE' && data.resources?.available !== false
            ? data.resources.services.find(r => r.app_id === s.app_id && r.logical_name === s.logical_name)
            : undefined;
          return <div key={s.service_id} className="grid gap-2 border-t px-5 py-3 sm:grid-cols-4">
            <div>
              <strong>{s.logical_name}</strong>
              {resSvc && resSvc.pods.length > 0 ? (
                <p className="break-all font-mono text-[11px] text-slate-500">
                  {resSvc.pods.map(p => p.pod).join(', ')}
                </p>
              ) : null}
            </div>
            <span>{applicationLabel(s.app_id,apps)}</span>
            <span><StatusPill label={obs.label} tone={toneForStatus(obs.toneKey)}/></span>
            <div className="text-sm text-slate-700">
              <p>{obs.isStale || obs.isUnobserved || s.replicas_ready == null || s.replicas_desired == null ? 'Pod readiness unavailable' : s.replicas_ready + '/' + s.replicas_desired + ' pods ready'} · slowest 5% response {obs.isStale || s.p95_latency_ms == null ? 'No data' : formatMs(s.p95_latency_ms)}</p>
              <p className="font-mono text-xs text-slate-600">
                {resSvc && (resSvc.cpu_cores !== null || resSvc.memory_mib !== null)
                  ? `CPU ${resSvc.cpu_cores !== null ? `${resSvc.cpu_cores.toFixed(3)} cores` : '—'} · RAM ${resSvc.memory_mib !== null ? `${resSvc.memory_mib.toFixed(1)} MiB` : '—'}`
                  : 'CPU / RAM not reported'}
              </p>
            </div>
          </div>;
        })}
        <div className="flex flex-wrap gap-x-5 border-t px-5 py-3">
          <Link className="text-blue-700" to="/capacity">Resource usage →</Link>
          <Link className="text-blue-700" to="/metrics">Inspect metrics →</Link>
        </div>
      </Card>
    </>}
  </div>;
}

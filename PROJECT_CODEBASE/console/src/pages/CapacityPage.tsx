import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { RefreshCw } from 'lucide-react';
import {
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  KpiCard,
  LoadingSkeleton,
  NoteBanner,
  PageHeader,
  StatusPill,
  TechnicalDetails,
  formatIstTime,
  formatMs,
  formatPct,
  toneForStatus,
} from '../components/ui';
import { ObservabilityFilterBar, useTelemetryScope } from '../components/ObservabilityFilterBar';
import { useApplicationNames } from '../context/useApplicationNames';
import { isDbBackedService } from '../incidentHelpers';
import { applicationLabel, copy, readableIdentifier } from '../presentation';
import { api, type ServiceResourceReading, type TelemetryResourcesResponse } from '../services/api';
import type { ServiceRecord } from '../types/api';
import { formatCountOrMissing, serviceObservationStatus } from './pagePresentation';

function formatCores(val: number | null | undefined): string {
  if (val === null || val === undefined || !Number.isFinite(val)) return '— (Not reported)';
  return `${val.toFixed(3)} cores`;
}

export const CapacityPage: React.FC = () => {
  const registeredApps = useApplicationNames();
  const { appId, queryWindow, resolveService, windowMin } = useTelemetryScope();
  const [apps, setApps] = useState<Array<Record<string, unknown>>>([]);
  const [services, setServices] = useState<ServiceRecord[]>([]);
  const [resources, setResources] = useState<TelemetryResourcesResponse | null>(null);
  const [overview, setOverview] = useState<Record<string, unknown> | null>(null);
  const [loading, setLoading] = useState(true);
  const [refresh, setRefresh] = useState(0);
  const [error, setError] = useState<unknown>(null);

  const loadData = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const [appRes, svcList, ov, resSnap] = await Promise.all([
        api.getApplications(signal),
        api.getServices(signal),
        api.getPlatformOverview(signal),
        api.getTelemetryResources(appId === 'ALL' ? undefined : appId, queryWindow, signal).catch(() => null),
      ]);
      if (signal?.aborted) return;
      setApps(appRes.applications ?? []);
      setServices(svcList);
      setOverview(ov);
      setResources(resSnap);
    } catch (err) {
      if (!signal?.aborted && !(err instanceof DOMException && err.name === 'AbortError')) {
        setError(err);
      }
    } finally {
      if (!signal?.aborted) setLoading(false);
    }
  }, [appId, queryWindow]);

  useEffect(() => {
    const controller = new AbortController();
    void loadData(controller.signal);
    return () => controller.abort();
  }, [loadData, refresh]);

  const selectedServiceName = resolveService(services);
  const selectedServiceObj = services.find((s) => s.logical_name === selectedServiceName) ?? null;
  const visibleServices = appId === 'ALL' ? services : services.filter((s) => s.app_id === appId);
  const liveAvailable = resources?.status === 'AVAILABLE' && resources?.available !== false;
  const svcResourceMap = new Map<string, ServiceResourceReading>();
  if (liveAvailable && resources) {
    for (const r of resources.services) {
      svcResourceMap.set(`${r.app_id}:${r.logical_name}`, r);
    }
  }
  const visibleAppTotals = (liveAvailable && resources ? resources.apps : []).filter(
    (a) => appId === 'ALL' || a.app_id === appId,
  );
  const cpuReported = visibleServices.filter((s) => {
    const r = svcResourceMap.get(`${s.app_id}:${s.logical_name}`);
    return (r?.cpu_cores !== null && r?.cpu_cores !== undefined) || (s.cpu_pct !== null && s.cpu_pct !== undefined);
  });
  const memReported = visibleServices.filter((s) => {
    const r = svcResourceMap.get(`${s.app_id}:${s.logical_name}`);
    return (r?.memory_mib !== null && r?.memory_mib !== undefined) || (s.memory_mib !== null && s.memory_mib !== undefined);
  });
  const exporterMissing = !liveAvailable || (cpuReported.length === 0 && memReported.length === 0);
  const totalCpuCores = visibleAppTotals.reduce((acc, item) => acc + (item.cpu_cores ?? 0), 0);
  const totalMemMib = visibleAppTotals.reduce((acc, item) => acc + (item.memory_mib ?? 0), 0);
  const hasAnyCpuReading = visibleAppTotals.some((a) => a.cpu_cores !== null);
  const hasAnyMemReading = visibleAppTotals.some((a) => a.memory_mib !== null);

  return (
    <div className="space-y-5">
      <ObservabilityFilterBar services={services} observedAtUtc={resources?.observed_at_utc} />
      <PageHeader
        title="Resource usage"
        subtitle={`Per-application CPU and memory totals, service breakdown, and pod readings (Last ${windowMin} min).`}
        actions={
          <button
            type="button"
            disabled={loading}
            onClick={() => setRefresh((value) => value + 1)}
            className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Refresh
          </button>
        }
      />

      {!error && !loading ? <NoteBanner label={liveAvailable && !exporterMissing ? 'Live Prometheus resource snapshot' : 'Cluster resource exporter unavailable'}>
        {exporterMissing
          ? (resources?.unavailable_reason || 'Not reported by cluster exporter. Live CPU and memory readings are unavailable; unreported metrics are never replaced with zeros.')
          : `Live readings through ${formatIstTime(resources?.observed_at_utc)} · CPU reported for ${cpuReported.length} of ${visibleServices.length} services · Memory reported for ${memReported.length} of ${visibleServices.length}.`}
      </NoteBanner> : null}

      {error ? <ErrorBanner error={error} onRetry={() => setRefresh((value) => value + 1)} /> : null}

      <div className="grid gap-4 md:grid-cols-4">
        <KpiCard
          label="Monitored applications"
          value={error ? 'Unknown' : loading ? '—' : String(apps.length)}
          detail="Registered workloads"
        />
        <KpiCard
          label="Tracked services"
          value={error ? 'Unknown' : loading ? '—' : String(visibleServices.length)}
          detail="Kubernetes HPA retains replica authority"
        />
        <KpiCard
          label="Cluster CPU & Memory"
          value={
            error
              ? 'Unavailable'
              : loading
                ? '—'
                : exporterMissing
                  ? 'Unavailable'
                  : `${hasAnyCpuReading ? `${totalCpuCores.toFixed(3)} cores` : 'Not reported'} · ${hasAnyMemReading ? `${totalMemMib.toFixed(1)} MiB` : 'Not reported'}`
          }
          detail={
            exporterMissing
              ? 'Not reported by cluster exporter'
              : `Observed ${formatIstTime(resources?.observed_at_utc)}`
          }
          detailTone={exporterMissing ? 'warning' : 'muted'}
        />
        <KpiCard
          label="Automatic repairs"
          value={overview?.operational_remediation_default === 'DISABLED' ? 'Disabled' : String(overview?.operational_remediation_default ?? 'Unavailable')}
          detail={copy.dispatchDisabled}
          detailTone="warning"
        />
      </div>

      {!loading && !error && selectedServiceObj && isDbBackedService(selectedServiceObj) ? (
        <Card className="px-5 py-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[13px]">
            <div>
              <p className="font-semibold text-[#0F172A]">
                Database pool &amp; session wait diagnostics ({selectedServiceObj.logical_name})
              </p>
              <p className="text-[#475569]">
                Shown only for DB-backed services. Inspect pool checkout latency and blocked PostgreSQL sessions in Performance Metrics.
              </p>
            </div>
            <Link
              to={`/metrics?service=${encodeURIComponent(selectedServiceObj.logical_name)}#pool_acquire_p95`}
              className="font-semibold text-[#1D4ED8] hover:underline"
            >
              Inspect DB pool &amp; waits →
            </Link>
          </div>
        </Card>
      ) : null}

      {!loading && !error && liveAvailable && !exporterMissing && visibleAppTotals.length > 0 ? (
        <Card>
          <CardHeader
            title="CPU and memory totals by application"
            subtitle="Summed directly from named pod series in Prometheus; partial coverage is called out explicitly"
          />
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13px]">
              <thead className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[11px] font-semibold uppercase tracking-[0.04em] text-[#64748B]">
                <tr>
                  <th className="px-4 py-2.5">Application</th>
                  <th className="px-4 py-2.5">Reporting Pods</th>
                  <th className="px-4 py-2.5">Total CPU</th>
                  <th className="px-4 py-2.5">Total Memory (RAM)</th>
                  <th className="px-4 py-2.5">Coverage</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F5F9] tabular-nums">
                {visibleAppTotals.map((a) => (
                  <tr key={a.app_id} className="hover:bg-[#F8FAFC]">
                    <td className="px-4 py-3 font-semibold text-[#0F172A]">
                      {applicationLabel(a.app_id, registeredApps)}
                    </td>
                    <td className="px-4 py-3 font-mono text-[12.5px] text-[#334155]">
                      {a.pod_count}
                    </td>
                    <td className="px-4 py-3 font-mono text-[12.5px] text-[#0F172A]">
                      <div>{formatCores(a.cpu_cores)}</div>
                      {a.cpu_limit_cores !== null ? (
                        <div className="text-[11px] text-[#64748B]">
                          of {a.cpu_limit_cores.toFixed(2)} cores limit{a.cpu_pct !== null ? ` (${formatPct(a.cpu_pct, 1)})` : ''}
                        </div>
                      ) : null}
                    </td>
                    <td className="px-4 py-3 font-mono text-[12.5px] text-[#0F172A]">
                      <div>{formatCountOrMissing(a.memory_mib, ' MiB')}</div>
                      {a.memory_limit_mib !== null ? (
                        <div className="text-[11px] text-[#64748B]">
                          of {a.memory_limit_mib.toFixed(0)} MiB limit{a.memory_pct !== null ? ` (${formatPct(a.memory_pct, 1)})` : ''}
                        </div>
                      ) : null}
                    </td>
                    <td className="px-4 py-3 text-[12px] text-[#475569]">
                      {a.services_cpu_reported}/{a.services_total} CPU · {a.services_memory_reported}/{a.services_total} RAM
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      ) : null}

      <Card>
        <CardHeader
          title="Service and pod resource usage"
          subtitle="Measured CPU, RAM, replica readiness, response time, and named pod breakdowns from Prometheus"
        />
        {loading ? (
          <div className="p-5">
            <LoadingSkeleton rows={4} />
          </div>
        ) : error ? null : visibleServices.length === 0 ? (
          <EmptyState
            title="No service capacity data"
            description="No discovered components match the selected application."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13px]">
              <thead className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[11px] font-semibold uppercase tracking-[0.04em] text-[#64748B]">
                <tr>
                  <th className="px-4 py-2.5">Service &amp; Application</th>
                  <th className="px-4 py-2.5">Replicas (Ready / Desired)</th>
                  <th className="px-4 py-2.5">CPU Usage</th>
                  <th className="px-4 py-2.5">Memory (RAM)</th>
                  <th className="px-4 py-2.5">Response Time &amp; Traffic</th>
                  <th className="px-4 py-2.5">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F5F9] tabular-nums">
                {visibleServices.map((s) => {
                  const obs = serviceObservationStatus(s);
                  const res = svcResourceMap.get(`${s.app_id}:${s.logical_name}`);
                  const desired = s.replicas_desired;
                  const ready = s.replicas_ready;
                  const hasReplicas = desired !== null && desired !== undefined && ready !== null && ready !== undefined;
                  const cpuPct = res?.cpu_pct ?? s.cpu_pct;
                  const memMib = res?.memory_mib ?? s.memory_mib;
                  return (
                    <tr key={s.service_id} className="hover:bg-[#F8FAFC]">
                      <td className="px-4 py-3 align-top">
                        <div className="font-semibold text-[#0F172A]">{s.logical_name}</div>
                        <div className="text-[11.5px] text-[#64748B]">
                          {applicationLabel(s.app_id, registeredApps)} · {readableIdentifier(s.component_type)}
                        </div>
                      </td>
                      <td className="px-4 py-3 align-top">
                        {hasReplicas ? (
                          <div className="min-w-[130px] space-y-1.5">
                            <StatusPill
                              label={`${ready} / ${desired}`}
                              tone={obs.isUnobserved || obs.isStale || desired === 0 ? 'neutral' : ready >= desired ? 'healthy' : 'danger'}
                            />
                            {desired > 0 && !obs.isUnobserved ? (
                              <div role="img" aria-label={`${s.logical_name}: ${ready} ready of ${desired} desired replicas${obs.isStale ? ' (last reported)' : ''}`}
                                className="h-2.5 w-full max-w-36 overflow-hidden rounded-full bg-[#E2E8F0]">
                                <div className={`h-full rounded-full ${obs.isStale ? 'bg-[#64748B]' : ready < desired ? 'bg-[#B45309]' : 'bg-[#15803D]'}`}
                                  style={{ width: `${Math.min(100, Math.max(0, ready / desired * 100))}%` }} />
                              </div>
                            ) : null}
                            {s.hpa_max_replicas ? (
                              <span className="block text-[11px] text-[#64748B]">
                                Scaling range {s.hpa_min_replicas ?? 'unknown'}–{s.hpa_max_replicas}
                              </span>
                            ) : null}
                          </div>
                        ) : (
                          <span className="text-[12px] text-[#64748B]">— (Not reported)</span>
                        )}
                      </td>
                      <td className="px-4 py-3 align-top font-mono text-[12.5px] text-[#0F172A]">
                        <div>
                          {res?.cpu_cores !== null && res?.cpu_cores !== undefined
                            ? formatCores(res.cpu_cores)
                            : cpuPct !== null && cpuPct !== undefined
                              ? formatPct(cpuPct, 1)
                              : '— (Not reported)'}
                        </div>
                        {res?.cpu_limit_cores !== null && res?.cpu_limit_cores !== undefined ? (
                          <div className="text-[11px] text-[#64748B]">
                            of {res.cpu_limit_cores.toFixed(2)} cores{cpuPct !== null && cpuPct !== undefined ? ` (${formatPct(cpuPct, 1)})` : ''}
                          </div>
                        ) : null}
                        {res?.pods && res.pods.length > 0 ? (
                          <ul className="mt-1 space-y-0.5 text-[11px] text-[#475569]">
                            {res.pods.map((p) => (
                              <li key={`${p.pod}:${p.container}`} className="break-all">
                                {p.pod}: {formatCores(p.cpu_cores)}
                              </li>
                            ))}
                          </ul>
                        ) : null}
                        <Link className="mt-1 block font-sans text-blue-800 underline" to={`/metrics?service=${encodeURIComponent(s.logical_name)}#cpu_usage`}>CPU trend</Link>
                      </td>
                      <td className="px-4 py-3 align-top font-mono text-[12.5px] text-[#0F172A]">
                        <div>{formatCountOrMissing(memMib, ' MiB')}</div>
                        {res?.memory_limit_mib !== null && res?.memory_limit_mib !== undefined ? (
                          <div className="text-[11px] text-[#64748B]">
                            of {res.memory_limit_mib.toFixed(0)} MiB{res.memory_pct !== null ? ` (${formatPct(res.memory_pct, 1)})` : ''}
                          </div>
                        ) : null}
                        {res?.pods && res.pods.length > 0 ? (
                          <ul className="mt-1 space-y-0.5 text-[11px] text-[#475569]">
                            {res.pods.map((p) => (
                              <li key={`${p.pod}:${p.container}`} className="break-all">
                                {p.pod}: {formatCountOrMissing(p.memory_mib, ' MiB')}
                              </li>
                            ))}
                          </ul>
                        ) : null}
                        <Link className="mt-1 block font-sans text-blue-800 underline" to={`/metrics?service=${encodeURIComponent(s.logical_name)}#memory_usage`}>Memory trend</Link>
                      </td>
                      <td className="px-4 py-3 align-top font-mono text-[12px] text-[#334155]">
                        <div>Slowest 5% response: {formatMs(s.p95_latency_ms)}</div>
                        <Link className="mt-1 block font-sans text-blue-800 underline" to={`/metrics?service=${encodeURIComponent(s.logical_name)}#error_rate`}>Server error rate</Link>
                        <div className="text-[#64748B]">
                          {s.request_rate_rps !== null && s.request_rate_rps !== undefined
                            ? `${s.request_rate_rps.toFixed(1)} req/s`
                            : 'Traffic: —'}
                        </div>
                      </td>
                      <td className="px-4 py-3 align-top">
                        <StatusPill label={obs.label} tone={toneForStatus(obs.toneKey)} />
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card className="p-5">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[13px] text-[#475569]">
          <p>
            <strong>Reading resource totals:</strong> Application totals sum measured pod CPU and working-set RAM
            series from Prometheus. Missing pods or limits stay marked as not reported instead of zero.
          </p>
          <Link to="/metrics" className="font-semibold text-[#1D4ED8] hover:underline">
            Open performance metrics →
          </Link>
        </div>
        {!error && visibleServices.length > 0 ? (
          <div className="mt-3">
            <TechnicalDetails label="Technical Details (service & pod resource fields)">
              <pre className="overflow-x-auto rounded bg-white p-2.5 font-mono text-[11.5px] text-[#334155]">
                {JSON.stringify(
                  visibleServices.map((s) => {
                    const r = svcResourceMap.get(`${s.app_id}:${s.logical_name}`);
                    return {
                      service_id: s.service_id,
                      app_id: s.app_id,
                      logical_name: s.logical_name,
                      replicas_ready: s.replicas_ready,
                      replicas_desired: s.replicas_desired,
                      hpa_min_replicas: s.hpa_min_replicas ?? null,
                      hpa_max_replicas: s.hpa_max_replicas ?? null,
                      cpu_cores: r?.cpu_cores ?? null,
                      cpu_limit_cores: r?.cpu_limit_cores ?? null,
                      memory_mib: r?.memory_mib ?? s.memory_mib ?? null,
                      memory_limit_mib: r?.memory_limit_mib ?? null,
                      pods: r?.pods ?? [],
                    };
                  }),
                  null,
                  2,
                )}
              </pre>
            </TechnicalDetails>
          </div>
        ) : null}
      </Card>
    </div>
  );
};

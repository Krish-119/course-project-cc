import React, { useCallback, useEffect, useState } from 'react';
import { Link, useLocation } from 'react-router-dom';
import { RefreshCw } from 'lucide-react';
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import {
  Card,
  ErrorBanner,
  LoadingSkeleton,
  NoteBanner,
  PageHeader,
  StatusPill,
  TechnicalDetails,
  formatUtcTime,
  formatIstTime,
} from '../components/ui';
import { ObservabilityFilterBar, useTelemetryScope } from '../components/ObservabilityFilterBar';
import { useApplicationNames } from '../context/useApplicationNames';
import { isDbBackedService } from '../incidentHelpers';
import { applicationLabel } from '../presentation';
import { api } from '../services/api';
import type { ServiceRecord, TelemetryMetricsResponse } from '../types/api';
import { formatMetricNumber } from './pagePresentation';

const METRIC_CHARTS = [
  {
    key: 'latency_p95',
    title: 'Response time (slowest 5% of requests)',
    plainExplanation: '95% of requests finished within this time',
    thresholdLabel: 'Target ≤ 500 ms',
    unit: 'ms',
    color: '#B9382C',
    fill: '#FEE2E2',
    dbOnly: false,
  },
  {
    key: 'request_rate',
    title: 'Request traffic',
    plainExplanation: 'Incoming requests per second handled by this service.',
    thresholdLabel: 'Traffic varies with demand',
    unit: 'req / s',
    color: '#3B6EA5',
    fill: '#DBEAFE',
    dbOnly: false,
  },
  {
    key: 'error_rate',
    title: 'Server errors',
    plainExplanation: 'Share of recorded requests that failed with HTTP 5xx server errors.',
    thresholdLabel: '',
    unit: '%',
    color: '#B45309',
    fill: '#FEF3C7',
    dbOnly: false,
  },
  {
    key: 'cpu_usage',
    title: 'CPU usage',
    plainExplanation: 'Total CPU cores used across this service’s pods.',
    thresholdLabel: '',
    unit: 'cores',
    color: '#6D28D9',
    fill: '#EDE9FE',
    dbOnly: false,
  },
  {
    key: 'memory_usage',
    title: 'Memory usage (RAM)',
    plainExplanation: 'Total working-set RAM used across this service’s pods.',
    thresholdLabel: '',
    unit: 'MiB',
    color: '#0E7490',
    fill: '#CFFAFE',
    dbOnly: false,
  },
  {
    key: 'pool_acquire_p95',
    title: 'Database connection wait (slowest 5%)',
    plainExplanation: 'Time requests wait to borrow a connection from the app database pool before running SQL.',
    thresholdLabel: 'No fixed threshold for this signal',
    unit: 'ms',
    color: '#B4691E',
    fill: '#FEF3C7',
    dbOnly: true,
  },
  {
    key: 'db_blocked_sessions',
    title: 'Blocked database sessions',
    plainExplanation: 'Active PostgreSQL queries waiting on row or table locks held by another transaction.',
    thresholdLabel: 'Healthy baseline = 0 blocked',
    unit: 'count',
    color: '#1F7A4D',
    fill: '#DCFCE7',
    dbOnly: true,
  },
] as const;

interface ChartPoint {
  epochSec: number;
  value: number | null;
}

interface NamedPodReading {
  label: string;
  value: number;
}

function summarizeSeries(res: TelemetryMetricsResponse | undefined, scale: number): {
  points: ChartPoint[];
  pods: NamedPodReading[];
} {
  const series = res?.series ?? [];
  if (!series.length) return { points: [], pods: [] };
  const byEpoch = new Map<number, number>();
  const pods: NamedPodReading[] = [];
  for (const s of series) {
    if (!Array.isArray(s.values)) continue;
    let lastValid: number | null = null;
    for (const [epochSec, valStr] of s.values) {
      if (!Number.isFinite(epochSec)) continue;
      const parsed = Number(valStr);
      if (valStr.trim() !== '' && Number.isFinite(parsed)) {
        const scaled = parsed * scale;
        byEpoch.set(epochSec, (byEpoch.get(epochSec) ?? 0) + scaled);
        lastValid = scaled;
      }
    }
    const label = s.metric?.pod || s.metric?.container || '';
    if (label && lastValid !== null) {
      pods.push({ label, value: lastValid });
    }
  }
  const samples: ChartPoint[] = Array.from(byEpoch.entries())
    .sort((a, b) => a[0] - b[0])
    .map(([epochSec, value]) => ({ epochSec, value }));
  const stepSeconds = res && res.window_minutes > 60 ? 60 : 15;
  const points: ChartPoint[] = [];
  for (const sample of samples) {
    const previous = points[points.length - 1];
    if (previous && sample.epochSec - previous.epochSec > stepSeconds * 1.5) {
      points.push({ epochSec: previous.epochSec + stepSeconds, value: null });
    }
    points.push(sample);
  }
  pods.sort((a, b) => a.label.localeCompare(b.label));
  return { points, pods };
}

function numericDomain(points: ChartPoint[]): [number, number] {
  const values = points.flatMap(({ value }) => value === null ? [] : [value]);
  if (!values.length) return [0, 1];
  const min = Math.min(...values);
  const max = Math.max(...values);
  const padding = (max - min || Math.abs(max) || 1) * 0.1;
  return [min >= 0 ? Math.max(0, min - padding) : min - padding, max + padding];
}

function assessSeriesState(
  res: TelemetryMetricsResponse | undefined,
  points: ChartPoint[],
  endUtc: string | undefined,
  loading: boolean,
  queryError: string | undefined,
): {
  badge: string;
  tone: 'healthy' | 'warning' | 'danger' | 'neutral' | 'info';
  summary: string;
  latestValue: number | null;
  latestTsUtc: string | null;
} {
  if (loading && !res) {
    return { badge: 'Loading', tone: 'neutral', summary: 'Querying Prometheus...', latestValue: null, latestTsUtc: null };
  }
  if (queryError || res?.status === 'UNAVAILABLE') {
    return {
      badge: 'Unavailable',
      tone: 'danger',
      summary: queryError || res?.error || 'Prometheus metrics proxy is unavailable.',
      latestValue: null,
      latestTsUtc: null,
    };
  }
  const valid = points.filter((p): p is ChartPoint & { value: number } => p.value !== null);
  if (valid.length === 0) {
    return {
      badge: 'No data',
      tone: 'warning',
      summary: res ? 'Prometheus returned no numeric samples for this service and time window.' : 'Select an available service and time window.',
      latestValue: null,
      latestTsUtc: null,
    };
  }
  const latest = valid[valid.length - 1];
  const latestTsUtc = new Date(latest.epochSec * 1000).toISOString();
  const reference = endUtc ? Date.parse(endUtc) : Date.now();
  if (reference - latest.epochSec * 1000 > 120_000) {
    return {
      badge: 'Stale data',
      tone: 'warning',
      summary: `The last sample was recorded more than two minutes before ${endUtc ? 'the window ended' : 'now'} (${formatUtcTime(latestTsUtc)}).`,
      latestValue: latest.value,
      latestTsUtc,
    };
  }
  if (valid.every((p) => p.value === 0)) {
    return {
      badge: 'Measured zero (0)',
      tone: 'neutral',
      summary: `All ${valid.length} recorded sample(s) measured exactly 0 (verified signal, not missing data).`,
      latestValue: 0,
      latestTsUtc,
    };
  }
  return {
    badge: 'Available',
    tone: 'info',
    summary: `${valid.length} numeric samples recorded through ${formatUtcTime(latestTsUtc)}.`,
    latestValue: latest.value,
    latestTsUtc,
  };
}

export const MetricsPage: React.FC = () => {
  const apps = useApplicationNames();
  const { hash } = useLocation();
  const { queryWindow, resolveService, pinned, scopeError, windowMin } = useTelemetryScope();
  const [services, setServices] = useState<ServiceRecord[]>([]);
  const service = resolveService(services);
  const [results, setResults] = useState<Record<string, TelemetryMetricsResponse>>({});
  const [queryErrors, setQueryErrors] = useState<Record<string, string>>({});
  const [loading, setLoading] = useState(true);
  const [refresh, setRefresh] = useState(0);
  const [error, setError] = useState<unknown>(null);

  const loadMetrics = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      setResults({});
      setQueryErrors({});
      try {
        const svcList = await api.getServices(signal);
        if (signal?.aborted) return;
        setServices(svcList);
        const activeService = resolveService(svcList);
        if (!activeService || scopeError) return;
        const fetched = await Promise.allSettled(
          METRIC_CHARTS.map((m) => api.getTelemetryMetrics({
            ...queryWindow, service: activeService, metric: m.key,
          }, signal)),
        );
        if (signal?.aborted) return;
        const map: Record<string, TelemetryMetricsResponse> = {};
        const failures: Record<string, string> = {};
        METRIC_CHARTS.forEach((m, i) => {
          const result = fetched[i];
          if (result.status === 'fulfilled') map[m.key] = result.value;
          else failures[m.key] = result.reason instanceof Error ? result.reason.message : 'Metrics request failed.';
        });
        setResults(map);
        setQueryErrors(failures);
      } catch (err) {
        if (!signal?.aborted && !(err instanceof DOMException && err.name === 'AbortError')) {
          setError(err);
        }
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [queryWindow, resolveService, scopeError],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadMetrics(controller.signal);
    return () => controller.abort();
  }, [loadMetrics, refresh]);

  useEffect(() => {
    if (hash) document.getElementById(hash.slice(1))?.scrollIntoView();
  }, [hash]);

  const selectedServiceObj = services.find((s) => s.logical_name === service);
  const serviceUsesDb = isDbBackedService(selectedServiceObj ?? { logical_name: service });
  const isGatewayScope = service === 'booking-gateway';
  const latestObservedAt = Object.values(results)[0]?.observed_at_utc ?? null;
  const chartEntries = METRIC_CHARTS.map((cfg) => {
    const res = results[cfg.key];
    const { points, pods } = summarizeSeries(res, cfg.key === 'error_rate' ? 100 : 1);
    const assessment = assessSeriesState(res, points, queryWindow.end_utc, loading, queryErrors[cfg.key]);
    return { cfg, res, points, pods, assessment };
  });
  const visibleCharts = chartEntries.filter(
    ({ cfg, assessment }) => !cfg.dbOnly || (serviceUsesDb && !loading && assessment.latestValue !== null),
  );
  const hasVisibleDbCharts = visibleCharts.some(({ cfg }) => cfg.dbOnly);

  return (
    <div className="space-y-5">
      <ObservabilityFilterBar services={services} observedAtUtc={latestObservedAt} />
      <PageHeader
        title="Performance"
        subtitle="Track response time, traffic, server errors, CPU, and RAM for the selected service."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {service ? (
              <StatusPill
                label={isGatewayScope ? 'Gateway scope (end-to-end)' : `Service scope (${service})`}
                tone="info"
              />
            ) : null}
            <button
              type="button"
              disabled={loading}
              onClick={() => setRefresh((value) => value + 1)}
              className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              Refresh
            </button>
          </div>
        }
      />

      {!pinned && !scopeError ? <NoteBanner label="Live query">
       {' '}
        <strong>{selectedServiceObj ? `${applicationLabel(selectedServiceObj.app_id, apps)} / ${service}` : service}</strong>{' '}
        · Last {windowMin} minutes · Prometheus
      </NoteBanner> : null}

      {error ? <ErrorBanner error={error} onRetry={() => setRefresh((value) => value + 1)} /> : null}

      {!scopeError && !error && (service || loading) ? <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
        {visibleCharts.map(({ cfg, res, points, pods, assessment }) => {
          const threshold = cfg.key === 'latency_p95' ? 500 : cfg.key === 'db_blocked_sessions' ? 0 : cfg.key === 'error_rate' ? 0 : null;
          const latest = assessment.latestValue;
          const abnormal = threshold !== null && latest !== null &&
            ['Available', 'Measured zero (0)'].includes(assessment.badge) ? latest > threshold : null;
          const badge = abnormal == null ? assessment.badge : cfg.key === 'latency_p95'
            ? abnormal ? 'Slower than 500 ms target' : 'Within 500 ms target'
            : cfg.key === 'error_rate'
              ? abnormal ? 'Server errors detected' : 'No server errors'
              : abnormal ? 'Database sessions blocked' : 'No blocked sessions';
          return (
            <section key={cfg.key} id={cfg.key} className="scroll-mt-5">
            <Card className="flex h-full flex-col">
              <div className="border-b border-[#F1F5F9] px-5 py-3.5">
                <div className="flex flex-wrap items-start justify-between gap-2">
                  <div>
                    <h2 className="text-[14.5px] font-semibold text-[#0F172A]">{cfg.title}</h2>
                    <p className="mt-0.5 text-[12px] text-[#475569]">{cfg.plainExplanation}</p>
                  </div>
                  <StatusPill label={badge} tone={abnormal == null ? assessment.tone : abnormal ? 'danger' : 'healthy'} />
                </div>
                <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-[12px] text-[#64748B]">
                  <span>
                    Latest:{' '}
                    <strong className="text-[17px] text-[#0F172A] tabular-nums">
                      {formatMetricNumber(assessment.latestValue, cfg.unit)}
                    </strong>{' '}
                  </span>
                  {abnormal == null && cfg.thresholdLabel ? <span>{cfg.thresholdLabel}</span> : null}
                  <span>Observed {formatIstTime(assessment.latestTsUtc)}</span>
                </div>
                {pods.length > 0 && (cfg.key === 'cpu_usage' || cfg.key === 'memory_usage') ? (
                  <p className="mt-1.5 break-all font-mono text-[11px] text-[#475569]">
                    {pods.map((p) => `${p.label}: ${formatMetricNumber(p.value, cfg.unit)}`).join(' · ')}
                  </p>
                ) : null}
              </div>

              <div className="h-[210px] p-4">
                {loading ? (
                  <LoadingSkeleton rows={2} heightClass="h-16" />
                ) : assessment.badge === 'Unavailable' || assessment.badge === 'No data' ? (
                  <div className="flex h-full flex-col items-center justify-center rounded-[8px] border border-dashed border-[#E2E8F0] bg-[#F8FAFC] px-4 text-center">
                    <p className="text-[13px] font-medium text-[#475569]">
                      {assessment.badge === 'Unavailable' ? 'Metrics query unavailable' : 'No data for this time range'}
                    </p>
                    <p className="mt-1 max-w-md text-[12px] text-[#64748B]">
                      {assessment.summary}
                    </p>
                  </div>
                ) : (
                  <ResponsiveContainer width="100%" height="100%">
                    <AreaChart data={points} margin={{ top: 8, right: 12, left: 0, bottom: 8 }}>
                      <CartesianGrid strokeDasharray="3 3" stroke="#E2E8F0" vertical={false} />
                      <XAxis dataKey="epochSec" type="number" domain={['dataMin', 'dataMax']}
                        tickFormatter={(stamp) => `${new Date(Number(stamp) * 1000).toISOString().slice(11, 16)} UTC`}
                        tick={{ fontSize: 12, fill: '#64748B' }} tickLine={false} axisLine={false} />
                      <YAxis
                        tick={{ fontSize: 12, fill: '#64748B' }}
                        tickLine={false}
                        axisLine={false}
                        width={84}
                        domain={numericDomain(points)}
                        allowDataOverflow
                        tickFormatter={(value: number) => Number(value.toPrecision(3)).toLocaleString('en-US', { maximumSignificantDigits: 3 })}
                        unit={cfg.unit === 'count' ? undefined : cfg.unit === '%' ? '%' : ` ${cfg.unit.replace('req / s', 'req/s')}`}
                      />
                      <Tooltip
                        formatter={(value: unknown) => [
                          formatMetricNumber(typeof value === 'number' ? value : null, cfg.unit),
                          cfg.title,
                        ]}
                        labelFormatter={(label) => formatUtcTime(new Date(Number(label) * 1000).toISOString())}
                        contentStyle={{
                          backgroundColor: '#FFFFFF',
                          borderColor: '#E2E8F0',
                          borderRadius: '8px',
                          fontSize: '12px',
                        }}
                      />
                      <Area
                        type="monotone"
                        dataKey="value"
                        name={`${cfg.title} (${cfg.unit})`}
                        stroke={cfg.color}
                        strokeWidth={2}
                        fill={cfg.fill}
                        fillOpacity={0.35}
                        isAnimationActive={false}
                        dot={({ cx, cy, index }) => {
                          const isolated = points[index]?.value != null &&
                            points[index - 1]?.value == null && points[index + 1]?.value == null;
                          return isolated && Number.isFinite(cx) && Number.isFinite(cy)
                            ? <circle cx={cx} cy={cy} r={3} fill={cfg.color} />
                            : <g />;
                        }}
                        connectNulls={false}
                      />
                    </AreaChart>
                  </ResponsiveContainer>
                )}
              </div>

              <div className="border-t border-[#F1F5F9] px-5 py-2.5 text-[12px] text-[#64748B]">
                <p>{assessment.summary}</p>
                {res ? (
                  <div className="mt-2">
                    <TechnicalDetails label="Technical Details (Prometheus query metadata)">
                      <div className="space-y-1 font-mono text-[11.5px]">
                        <div>
                          metric: {res.metric} | service: {res.service} | status: {res.status}
                        </div>
                        <div>
                          observed_at_utc: {formatUtcTime(res.observed_at_utc)} | series_count: {res.series?.length ?? 0}
                        </div>
                        {pods.length > 0 ? (
                          <div>pods: {pods.map((p) => p.label).join(', ')}</div>
                        ) : null}
                      </div>
                    </TechnicalDetails>
                  </div>
                ) : null}
              </div>
            </Card>
            </section>
          );
        })}
      </div> : !scopeError && !error ? <p className="text-sm text-slate-600">No services in this application.</p> : null}

      {hasVisibleDbCharts ? (
        <div className="rounded-[10px] border border-[#DBEAFE] bg-[#F0F7FF] px-4 py-3 text-[13px] text-[#1E3A5F]">
          Compare database connection wait time against blocked database sessions: high pool wait with 0 blocked sessions
          points to client pool exhaustion, whereas blocked sessions point to database lock contention.{' '}
          <Link to="/rca" className="font-semibold text-[#1D4ED8] hover:underline">
            Open root cause evidence →
          </Link>
        </div>
      ) : (
        <div className="rounded-[10px] border border-[#DBEAFE] bg-[#F0F7FF] px-4 py-3 text-[13px] text-[#1E3A5F]">
          Database wait and lock charts appear automatically only when the selected service reports them.{' '}
          <Link to="/capacity" className="font-semibold text-[#1D4ED8] hover:underline">
            View per-app &amp; pod resource totals →
          </Link>
        </div>
      )}
    </div>
  );
};

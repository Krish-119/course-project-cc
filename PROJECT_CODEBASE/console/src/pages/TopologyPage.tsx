import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { RefreshCw, ZoomIn, ZoomOut } from 'lucide-react';
import {
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  LoadingSkeleton,
  NoteBanner,
  PageHeader,
  SectionSubNav,
  StaleTelemetryBanner,
  StatusPill,
  TechnicalDetails,
  formatMs,
  formatPct,
  formatUtcTime,
  shortDigest,
  toneForStatus,
} from '../components/ui';
import { APPLICATIONS_SUBNAV } from '../components/ObservabilityFilterBar';
import { useApplicationNames } from '../context/useApplicationNames';
import { applicationLabel, readableIdentifier } from '../presentation';
import { api } from '../services/api';
import type { ServiceRecord, TopologyResponse } from '../types/api';
import { serviceObservationStatus } from './pagePresentation';

const NODE_POSITIONS: Record<string, { x: number; y: number }> = {
  'booking-gateway': { x: 40, y: 120 },
  'availability-service': { x: 270, y: 40 },
  availability: { x: 270, y: 40 },
  'reservation-service': { x: 270, y: 200 },
  reservation: { x: 270, y: 200 },
  'app-postgres': { x: 500, y: 120 },
  postgresql: { x: 500, y: 120 },
};

export const TopologyPage: React.FC = () => {
  const apps = useApplicationNames();
  const [selectedAppId, setSelectedAppId] = useState<string>('seat-reservation');
  const [topology, setTopology] = useState<TopologyResponse | null>(null);
  const [services, setServices] = useState<ServiceRecord[]>([]);
  const [selectedName, setSelectedName] = useState<string>('');
  const [zoom, setZoom] = useState<number>(100);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (apps.length > 0 && !apps.some((a) => a.app_id === selectedAppId)) {
      setSelectedAppId(apps[0].app_id);
    }
  }, [apps, selectedAppId]);

  const loadData = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const [topo, svcList] = await Promise.all([
          api.getTopology(selectedAppId, signal).catch(() => ({ nodes: [], edges: [] })),
          api.getServices(signal),
        ]);
        setTopology(topo);
        const appServices = svcList.filter((s) => s.app_id === selectedAppId);
        const effectiveServices = appServices.length > 0 ? appServices : svcList;
        setServices(effectiveServices);
        const nodes = topo.nodes && topo.nodes.length > 0 ? topo.nodes : effectiveServices;
        setSelectedName((prev) =>
          prev && nodes.some((n) => n.logical_name === prev)
            ? prev
            : nodes.find((n) => n.logical_name.includes('reservation'))?.logical_name ?? nodes[0]?.logical_name ?? '',
        );
      } catch (err) {
        if (!(err instanceof DOMException && err.name === 'AbortError')) {
          setError(err);
        }
      } finally {
        setLoading(false);
      }
    },
    [selectedAppId],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadData(controller.signal);
    return () => controller.abort();
  }, [loadData]);

  const nodes = useMemo(() => {
    if (topology?.nodes && topology.nodes.length > 0) return topology.nodes;
    return services;
  }, [topology, services]);

  const edges = useMemo(() => topology?.edges ?? [], [topology]);

  const positionedNodes = useMemo(() => {
    return nodes.map((n, idx) => {
      const preset = NODE_POSITIONS[n.logical_name];
      const pos = preset ?? { x: 40 + (idx % 3) * 230, y: 40 + Math.floor(idx / 3) * 140 };
      const obs = serviceObservationStatus(n);
      return { ...n, x: pos.x, y: pos.y, obs };
    });
  }, [nodes]);

  const selectedNode = useMemo(
    () => positionedNodes.find((n) => n.logical_name === selectedName) ?? positionedNodes[0] ?? null,
    [positionedNodes, selectedName],
  );

  const nodeMap = useMemo(() => {
    const map = new Map<string, (typeof positionedNodes)[number]>();
    positionedNodes.forEach((n) => map.set(n.logical_name, n));
    return map;
  }, [positionedNodes]);

  const anyStale = positionedNodes.some((n) => n.obs.isStale);

  return (
    <div className="space-y-5">
      <SectionSubNav items={APPLICATIONS_SUBNAV} label="Applications section navigation" />
      <PageHeader
        title="Service map"
        subtitle="Understand which services talk to each other in the selected application and where delays or errors appear."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            {apps.length > 0 ? (
              <select
                aria-label="Select application for topology"
                value={selectedAppId}
                onChange={(e) => setSelectedAppId(e.target.value)}
                className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] text-[#0F172A]"
              >
                {apps.map((a) => (
                  <option key={a.app_id} value={a.app_id}>
                    App: {a.display_name || a.app_id}
                  </option>
                ))}
              </select>
            ) : null}
            <button
              type="button"
              onClick={() => void loadData()}
              className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
            >
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
              Refresh
            </button>
          </div>
        }
      />

      {error ? <ErrorBanner error={error} onRetry={() => void loadData()} /> : null}
      <NoteBanner>
        Shows verified links, connection type, and named endpoints. No observed calls is not proof of no dependencies.
      </NoteBanner>
      {anyStale ? (
        <StaleTelemetryBanner message="One or more components have stale discovery or telemetry timestamps (> 60s)." />
      ) : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="xl:col-span-8">
          <CardHeader
            title={`Communication map · ${applicationLabel(selectedAppId, apps)}`}
            subtitle="Click or press Enter on any component to inspect its health, latency, and dependencies"
            right={
              <span className="text-[12px] text-[#64748B] tabular-nums">
                {positionedNodes.length} component(s) · {edges.length} link(s)
              </span>
            }
          />
          {loading ? (
            <LoadingSkeleton rows={4} />
          ) : error ? (
            <EmptyState
              title="Topology discovery unavailable"
              description="Operations API is unreachable; service dependencies and health edges are unknown."
            />
          ) : positionedNodes.length === 0 ? (
            <EmptyState
              title="No topology nodes discovered"
              description="Services and observed trace links for this application appear once discovery sync completes (BR-02)."
            />
          ) : (
            <div className="space-y-4 p-5">
              <div className="overflow-x-auto rounded-[8px] border border-[#E2E8F0] bg-[#FAFBFD] p-4">
                <svg
                  viewBox="0 0 700 300"
                  className="mx-auto h-[290px] w-full max-w-[700px]"
                  style={{ transform: `scale(${zoom / 100})`, transformOrigin: 'center center' }}
                  role="img"
                  aria-label={`Observed service dependency graph for ${applicationLabel(selectedAppId, apps)}`}
                >
                  <defs>
                    <pattern id="topo-grid" width="24" height="24" patternUnits="userSpaceOnUse">
                      <path d="M 24 0 L 0 0 0 24" fill="none" stroke="#EEF2F6" strokeWidth="1" />
                    </pattern>
                    <marker id="arrow" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                      <path d="M 0 1 L 10 5 L 0 9 z" fill="#64748B" />
                    </marker>
                  </defs>
                  <rect width="700" height="300" fill="url(#topo-grid)" />

                  {edges.map((edge, i) => {
                    const src = nodeMap.get(edge.source_service);
                    const dst = nodeMap.get(edge.target_service);
                    if (!src || !dst) return null;
                    const x1 = src.x + 170;
                    const y1 = src.y + 34;
                    const x2 = dst.x;
                    const y2 = dst.y + 34;
                    const midX = (x1 + x2) / 2;
                    return (
                      <path
                        key={`${edge.source_service}-${edge.target_service}-${i}`}
                        d={`M ${x1} ${y1} L ${midX} ${y1} L ${midX} ${y2} L ${x2} ${y2}`}
                        fill="none"
                        stroke="#94A3B8"
                        strokeWidth="1.75"
                        markerEnd="url(#arrow)"
                      />
                    );
                  })}

                  {positionedNodes.map((node) => {
                    const isSelected = selectedNode?.logical_name === node.logical_name;
                    const code = node.obs.code;
                    const isDegraded = code === 'DEGRADED';
                    const isStale = code === 'STALE_TELEMETRY';
                    const isUnknown = code === 'UNKNOWN';
                    const stroke = isDegraded
                      ? '#DC2626'
                      : isStale
                        ? '#D97706'
                        : isUnknown
                          ? '#64748B'
                          : isSelected
                            ? '#1E3A5F'
                            : '#15803D';
                    const fill = isDegraded ? '#FEF2F2' : isStale ? '#FFFBEB' : isUnknown ? '#F8FAFC' : '#FFFFFF';
                    const dot = isDegraded ? '#DC2626' : isStale ? '#D97706' : isUnknown ? '#64748B' : '#16A34A';

                    return (
                      <g
                        key={node.service_id}
                        transform={`translate(${node.x}, ${node.y})`}
                        onClick={() => setSelectedName(node.logical_name)}
                        className="cursor-pointer"
                        role="button"
                        tabIndex={0}
                        aria-label={`Select component ${node.logical_name}`}
                        onKeyDown={(e) => {
                          if (e.key === 'Enter' || e.key === ' ') {
                            e.preventDefault();
                            setSelectedName(node.logical_name);
                          }
                        }}
                      >
                        <rect
                          width="170"
                          height="68"
                          rx="10"
                          fill={fill}
                          stroke={stroke}
                          strokeWidth={isSelected ? '2.2' : '1.4'}
                        />
                        <circle cx="16" cy="24" r="4" fill={dot} />
                        <text x="27" y="28" fill="#0F172A" fontSize="12.5" fontWeight="600" fontFamily="Inter, sans-serif">
                          {node.logical_name}
                        </text>
                        <text x="16" y="48" fill="#64748B" fontSize="11" fontFamily="JetBrains Mono, monospace">
                          {node.replicas_ready}/{node.replicas_desired} pods · {formatMs(node.p95_latency_ms)}
                        </text>
                      </g>
                    );
                  })}
                </svg>
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-[#64748B]">
                <div className="flex flex-wrap items-center gap-4">
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-[#16A34A]" /> Healthy
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-[#DC2626]" /> Degraded
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-[#D97706]" /> Stale telemetry
                  </span>
                  <span className="inline-flex items-center gap-1.5">
                    <span className="h-2 w-2 rounded-full bg-[#64748B]" /> Not yet observed
                  </span>
                </div>
                <div className="inline-flex items-center gap-1 rounded-[8px] border border-[#E2E8F0] bg-white px-2 py-1">
                  <button
                    type="button"
                    aria-label="Zoom out topology"
                    onClick={() => setZoom((z) => Math.max(70, z - 10))}
                    className="rounded p-0.5 hover:bg-[#F1F5F9]"
                  >
                    <ZoomOut className="h-3.5 w-3.5" />
                  </button>
                  <span className="px-1.5 font-mono text-[11.5px] tabular-nums">{zoom}%</span>
                  <button
                    type="button"
                    aria-label="Zoom in topology"
                    onClick={() => setZoom((z) => Math.min(120, z + 10))}
                    className="rounded p-0.5 hover:bg-[#F1F5F9]"
                  >
                    <ZoomIn className="h-3.5 w-3.5" />
                  </button>
                </div>
              </div>

              {edges.length > 0 ? (
                <div className="rounded-[8px] border border-[#E2E8F0] bg-white p-3.5">
                  <p className="text-[12.5px] font-semibold text-[#0F172A]">Observed communication paths</p>
                  <ul className="mt-2 divide-y divide-[#F1F5F9] text-[12.5px]">
                    {edges.map((edge, idx) => (
                      <li key={`${edge.source_service}-${edge.target_service}-${idx}`} className="flex flex-wrap items-center justify-between gap-2 py-1.5">
                        <span className="text-[#0F172A]">
                          <strong className="font-mono">{edge.source_service}</strong> calls{' '}
                          <strong className="font-mono">{edge.target_service}</strong> ({edge.relation_type})
                        </span>
                        <span className="font-mono text-[11.5px] text-[#64748B] tabular-nums">
                          {edge.p95_ms !== null && edge.p95_ms !== undefined ? `p95 ${formatMs(edge.p95_ms)}` : 'p95 —'}
                          {edge.observed_count !== undefined ? ` · ${edge.observed_count} calls` : ''}
                        </span>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </div>
          )}
        </Card>

        <Card className="xl:col-span-4">
          <CardHeader title="Selected component" subtitle="Metrics, pod readiness, and telemetry explorer links" />
          {!selectedNode ? (
            <EmptyState title="No component selected" description="Click any component in the map to inspect it." />
          ) : (
            <div className="space-y-4 p-5">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <h3 className="text-[18px] font-semibold text-[#0F172A]">{selectedNode.logical_name}</h3>
                  <p className="text-[12.5px] text-[#64748B]">
                    {readableIdentifier(selectedNode.component_type)} · {selectedNode.namespace}
                  </p>
                </div>
                <StatusPill label={selectedNode.obs.label} tone={toneForStatus(selectedNode.obs.toneKey)} />
              </div>

              <dl className="divide-y divide-[#F1F5F9] text-[13px]">
                <div className="flex justify-between py-2.5">
                  <dt className="text-[#64748B]">Ready pods</dt>
                  <dd className="font-mono font-semibold text-[#0F172A] tabular-nums">
                    {selectedNode.replicas_ready} / {selectedNode.replicas_desired}
                  </dd>
                </div>
                <div className="flex justify-between py-2.5">
                  <dt className="text-[#64748B]">p95 latency</dt>
                  <dd className="font-mono font-semibold text-[#0F172A] tabular-nums">
                    {formatMs(selectedNode.p95_latency_ms)}
                  </dd>
                </div>
                <div className="flex justify-between py-2.5">
                  <dt className="text-[#64748B]">Error rate</dt>
                  <dd className="font-mono font-semibold text-[#0F172A] tabular-nums">
                    {formatPct(selectedNode.error_rate)}
                  </dd>
                </div>
                <div className="flex justify-between py-2.5">
                  <dt className="text-[#64748B]">Last observed</dt>
                  <dd className="font-mono text-[11.5px] text-[#475569] tabular-nums">
                    {formatUtcTime(selectedNode.last_seen_utc)}
                  </dd>
                </div>
              </dl>

              <div className="flex flex-wrap gap-2 pt-1">
                <Link
                  to={`/metrics?service=${encodeURIComponent(selectedNode.logical_name)}`}
                  className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[12.5px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
                >
                  Metrics
                </Link>
                <Link
                  to={`/logs?service=${encodeURIComponent(selectedNode.logical_name)}`}
                  className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[12.5px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
                >
                  Logs
                </Link>
                <Link
                  to={`/traces?service=${encodeURIComponent(selectedNode.logical_name)}`}
                  className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[12.5px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
                >
                  Traces
                </Link>
              </div>

              <TechnicalDetails label="Technical Details (deployment identifiers)">
                <div className="space-y-1 font-mono text-[11.5px]">
                  <div>service_id: {selectedNode.service_id}</div>
                  <div>app_id: {selectedNode.app_id}</div>
                  <div>image_digest: {shortDigest(selectedNode.current_image_digest, 24)}</div>
                  <div>pool_profile: {selectedNode.current_pool_profile || '—'}</div>
                </div>
              </TechnicalDetails>
            </div>
          )}
        </Card>
      </div>

      <div className="rounded-[10px] border border-[#DBEAFE] bg-[#F0F7FF] px-4 py-3 text-[12.5px] text-[#1E3A5F]">
        <strong>Dependency vs. root cause:</strong> A dependency edge or slow caller alone is not proof of root cause.
        Root cause analysis dampens downstream waiting to separate where a delay originated from where it propagated
        (FR-05).
      </div>
    </div>
  );
};

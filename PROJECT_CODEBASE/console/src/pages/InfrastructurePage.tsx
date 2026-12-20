import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link } from 'react-router-dom';
import { Info, RefreshCw } from 'lucide-react';
import {
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  KpiCard,
  LoadingSkeleton,
  NoteBanner,
  PageHeader,
  SectionSubNav,
  StatusPill,
  TechnicalDetails,
  formatUtcTime,
  shortDigest,
  toneForStatus,
} from '../components/ui';
import { APPLICATIONS_SUBNAV } from '../components/ObservabilityFilterBar';
import { useApplicationNames } from '../context/useApplicationNames';
import { applicationLabel, incidentTitle } from '../presentation';
import { api } from '../services/api';
import type { IncidentRecord, ServiceRecord } from '../types/api';
import { serviceObservationStatus } from './pagePresentation';

const ACTIVE_SET = new Set(['OPEN', 'INVESTIGATING', 'ACTION_PENDING', 'VERIFYING', 'REOPENED', 'ESCALATED']);

export const InfrastructurePage: React.FC = () => {
  const apps = useApplicationNames();
  const [services, setServices] = useState<ServiceRecord[]>([]);
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [readyStatus, setReadyStatus] = useState<string>('Checking');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const loadData = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const [svcList, health, incRes] = await Promise.all([
        api.getServices(signal),
        api.healthReady(signal).catch(() => ({ status: 'UNAVAILABLE' })),
        api.getIncidents({ limit: 25 }, signal).catch(() => ({ items: [] as IncidentRecord[] })),
      ]);
      setServices(svcList);
      setReadyStatus(health.status ? String(health.status).toUpperCase() : 'OK');
      setIncidents(incRes.items);
    } catch (err) {
      if (!(err instanceof DOMException && err.name === 'AbortError')) {
        setError(err);
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    void loadData(controller.signal);
    return () => controller.abort();
  }, [loadData]);

  const readyPods = services.reduce((acc, s) => acc + (s.replicas_ready ?? 0), 0);
  const desiredPods = services.reduce((acc, s) => acc + (s.replicas_desired ?? 0), 0);
  const hpaServices = useMemo(
    () => services.filter((s) => s.hpa_max_replicas !== null && s.hpa_max_replicas !== undefined),
    [services],
  );
  const primaryHpa = hpaServices[0] ?? services.find((s) => s.logical_name.includes('gateway'));
  const activeIncidents = useMemo(
    () => incidents.filter((i) => ACTIVE_SET.has(i.status)),
    [incidents],
  );

  const podsAllReady = desiredPods > 0 && readyPods >= desiredPods;

  return (
    <div className="space-y-5">
      <SectionSubNav items={APPLICATIONS_SUBNAV} label="Applications section navigation" />
      <PageHeader
        title="Kubernetes health"
        subtitle="Check workload readiness, rollout state, autoscaling envelopes, and persistent storage."
        actions={
          <button
            type="button"
            onClick={() => void loadData()}
            className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Refresh
          </button>
        }
      />

      {error ? <ErrorBanner error={error} onRetry={() => void loadData()} /> : null}
      <NoteBanner>
        Ready pods can still serve failing requests. Inspect deployments, HPA targets, and storage separately from application incidents.
      </NoteBanner>

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          label="Platform API & DB"
          value={error ? 'Unavailable' : readyStatus === 'OK' || readyStatus === 'READY' ? 'Ready' : readyStatus}
          detail="Control-plane ops_db readiness (/health/ready)"
          detailTone={error || readyStatus === 'UNAVAILABLE' ? 'danger' : 'healthy'}
        />
        <KpiCard
          label="Pod readiness"
          value={error ? 'Unknown' : loading ? '—' : desiredPods > 0 ? `${readyPods} / ${desiredPods}` : '—'}
          detail={
            error
              ? 'Operations API unreachable'
              : podsAllReady
                ? 'All desired Kubernetes pods are running'
                : 'Some deployments have unready pods'
          }
          detailTone={error ? 'warning' : podsAllReady ? 'healthy' : 'warning'}
        />
        <KpiCard
          label="Application behavior"
          value={error ? 'Unknown' : loading ? '—' : activeIncidents.length === 0 ? 'No active breaches' : `${activeIncidents.length} active`}
          detail={
            activeIncidents.length > 0
              ? `Pods may be running while ${incidentTitle(activeIncidents[0])} is active`
              : 'Healthy pod readiness plus zero open incidents'
          }
          detailTone={error ? 'warning' : activeIncidents.length > 0 ? 'danger' : 'healthy'}
        />
        <KpiCard
          label="Autoscaling (HPA)"
          value={
            error
              ? 'Unknown'
              : primaryHpa
                ? `${primaryHpa.replicas_ready} / ${primaryHpa.hpa_max_replicas ?? 3}`
                : '—'
          }
          detail={
            error
              ? 'Operations API unreachable'
              : primaryHpa
                ? `${primaryHpa.logical_name} (${primaryHpa.hpa_min_replicas ?? 1}..${primaryHpa.hpa_max_replicas ?? 3} replicas)`
                : 'No HPA-managed service discovered'
          }
          detailTone={error ? 'warning' : 'muted'}
        />
      </div>

      {/* Distinction callout: Running pods vs healthy application */}
      <div className="flex flex-wrap items-start justify-between gap-3 rounded-[10px] border border-[#DBEAFE] bg-[#F0F7FF] px-4 py-3 text-[13px] text-[#1E3A5F]">
        <div className="flex items-start gap-2.5">
          <Info className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <div>
            <strong>Running pods vs. healthy application:</strong> Kubernetes marks a pod <span className="font-mono">Ready</span>{' '}
            when its container process responds to probes, even if database queries are blocked or connection pools are
            saturated. Always verify both pod readiness and active incidents before concluding an application is healthy.
          </div>
        </div>
        {activeIncidents[0] ? (
          <Link to={`/incidents/${activeIncidents[0].incident_id}`} className="shrink-0 font-semibold text-[#1D4ED8] hover:underline">
            Inspect active incident →
          </Link>
        ) : null}
      </div>

      <Card>
        <CardHeader
          title="Deployments & services"
          subtitle="Live Kubernetes workload inventory synced every 30s (BR-02)"
          right={
            <span className="text-[12px] text-[#64748B] tabular-nums">
              {error ? 'Unknown' : `${services.length} workload(s)`}
            </span>
          }
        />
        {loading ? (
          <LoadingSkeleton rows={4} />
        ) : error ? (
          <EmptyState
            title="Workload inventory unavailable"
            description="Operations API is unreachable; Kubernetes deployments and replica counts are unknown."
          />
        ) : services.length === 0 ? (
          <EmptyState
            title="No Kubernetes workloads discovered"
            description="Register an application under Applications and wait for the discovery sync to populate workloads."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13px]">
              <thead>
                <tr className="border-b border-[#E2E8F0] text-[12px] font-medium text-[#64748B]">
                  <th className="px-5 py-2.5">Workload &amp; Application</th>
                  <th className="px-4 py-2.5">Namespace</th>
                  <th className="px-4 py-2.5">Ready / Desired Pods</th>
                  <th className="px-4 py-2.5">Config / Revision</th>
                  <th className="px-4 py-2.5">Last Sync (UTC)</th>
                  <th className="px-5 py-2.5 text-right">Observation Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F5F9]">
                {services.map((svc) => {
                  const obs = serviceObservationStatus(svc);
                  return (
                    <tr key={svc.service_id} className="hover:bg-[#F8FAFC]">
                      <td className="px-5 py-3">
                        <div className="font-semibold text-[#0F172A]">{svc.logical_name}</div>
                        <div className="text-[11.5px] text-[#64748B]">
                          {applicationLabel(svc.app_id, apps)} · {svc.component_type}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[12px] text-[#475569]">{svc.namespace}</td>
                      <td className="px-4 py-3 font-mono text-[12.5px] font-medium text-[#0F172A] tabular-nums">
                        {svc.replicas_ready} / {svc.replicas_desired}
                      </td>
                      <td className="px-4 py-3 text-[12px] text-[#475569]">
                        <div className="font-mono">{shortDigest(svc.current_image_digest, 18)}</div>
                        <div className="font-mono text-[11px] text-[#64748B]">
                          pool: {svc.current_pool_profile || '—'}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11.5px] text-[#64748B] tabular-nums">
                        {formatUtcTime(svc.last_seen_utc)}
                      </td>
                      <td className="px-5 py-3 text-right">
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

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-2">
        <Card>
          <CardHeader
            title="Horizontal Pod Autoscaler (HPA)"
            subtitle="Kubernetes scales gateway replicas automatically under healthy traffic surges (FR-17)"
          />
          <dl className="divide-y divide-[#F1F5F9] px-5 py-2 text-[13px]">
            <div className="flex justify-between py-3">
              <dt className="text-[#64748B]">Autoscaled workload(s)</dt>
              <dd className="font-mono font-medium text-[#0F172A]">
                {hpaServices.length > 0 ? hpaServices.map((s) => s.logical_name).join(', ') : 'None configured'}
              </dd>
            </div>
            <div className="flex justify-between py-3">
              <dt className="text-[#64748B]">Current / max replicas</dt>
              <dd className="font-mono font-semibold text-[#0F172A] tabular-nums">
                {primaryHpa ? `${primaryHpa.replicas_ready} / ${primaryHpa.hpa_max_replicas ?? 3}` : '—'}
              </dd>
            </div>
            <div className="flex justify-between py-3">
              <dt className="text-[#64748B]">Healthy-ramp separation</dt>
              <dd className="text-[#475569]">Traffic growth during HPA scale-out is distinguished from faults</dd>
            </div>
          </dl>
        </Card>

        <Card>
          <CardHeader
            title="Persistent storage isolation"
            subtitle="Application data and AIOps platform data live on separate storage volumes (NFR-07 / NFR-08)"
          />
          <dl className="divide-y divide-[#F1F5F9] px-5 py-2 text-[13px]">
            <div className="flex justify-between gap-2 py-3">
              <dt className="font-mono text-[#0F172A]">app-postgres (app_db)</dt>
              <dd className="text-right text-[#475569]">Workload database PVC · isolated from ops_db</dd>
            </div>
            <div className="flex justify-between gap-2 py-3">
              <dt className="font-mono text-[#0F172A]">ops-postgres (ops_db + pgvector)</dt>
              <dd className="text-right text-[#475569]">30-day incident, vector &amp; audit retention</dd>
            </div>
            <div className="flex justify-between gap-2 py-3">
              <dt className="font-mono text-[#0F172A]">MinIO + Prom/Loki/Tempo</dt>
              <dd className="text-right text-[#475569]">24h raw telemetry · 30d saved evidence bundles</dd>
            </div>
          </dl>
        </Card>
      </div>

      {services.length > 0 ? (
        <Card className="p-5">
          <TechnicalDetails label="Technical Details (Kubernetes UIDs & image digests)">
            <div className="space-y-1 font-mono text-[11.5px]">
              {services.map((svc) => (
                <div key={svc.service_id}>
                  {svc.logical_name}: uid={svc.k8s_uid || '—'} | digest={svc.current_image_digest || '—'}
                </div>
              ))}
            </div>
          </TechnicalDetails>
        </Card>
      ) : null}
    </div>
  );
};

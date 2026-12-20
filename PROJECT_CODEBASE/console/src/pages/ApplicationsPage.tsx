import React, { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, Plus, RefreshCw } from 'lucide-react';
import {
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  KpiCard,
  LoadingSkeleton,
  NoteBanner,
  PageHeader,
  ReadOnlyNotice,
  SectionSubNav,
  StatusPill,
  TechnicalDetails,
  formatUtcTime,
  humanizeStatus,
  severityLabel,
  toneForStatus,
} from '../components/ui';
import { APPLICATIONS_SUBNAV } from '../components/ObservabilityFilterBar';
import { useAuth } from '../context/AuthContext';
import { incidentTitle, readableIdentifier } from '../presentation';
import { api, ApiError } from '../services/api';
import { describeApplicationMetadata } from './pagePresentation';

export const ApplicationsPage: React.FC = () => {
  const { applicationId } = useParams<{ applicationId?: string }>();
  const { canOperate } = useAuth();
  const [apps, setApps] = useState<Array<Record<string, unknown>>>([]);
  const [detail, setDetail] = useState<{
    application: Record<string, unknown>;
    services: Array<Record<string, unknown>>;
    sli_definitions: Array<Record<string, unknown>>;
    recent_incidents: Array<Record<string, unknown>>;
    topology_edges: Array<Record<string, unknown>>;
  } | null>(null);
  const [loading, setLoading] = useState(true);
  const [hasLoadedOnce, setHasLoadedOnce] = useState(false);
  const [error, setError] = useState<unknown>(null);

  // Onboarding form
  const [appId, setAppId] = useState('');
  const [displayName, setDisplayName] = useState('');
  const [owner, setOwner] = useState('platform-team');
  const [namespace, setNamespace] = useState('app-secondary');
  const [adapterType, setAdapterType] = useState('kubernetes-queue-consumer');
  const [serviceName, setServiceName] = useState('order-worker');
  const [feedback, setFeedback] = useState<{ tone: 'healthy' | 'danger'; text: string } | null>(null);
  const [submitting, setSubmitting] = useState(false);

  const loadData = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const listRes = await api.getApplications(signal);
        setApps(listRes.applications ?? []);
        setHasLoadedOnce(true);
        if (applicationId) {
          const d = await api.getApplicationDetail(applicationId, signal);
          setDetail(d);
        } else {
          setDetail(null);
        }
      } catch (err) {
        if (!(err instanceof DOMException && err.name === 'AbortError')) {
          setError(err);
        }
      } finally {
        setLoading(false);
      }
    },
    [applicationId],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadData(controller.signal);
    return () => controller.abort();
  }, [loadData]);

  const appIdValid = appId.length === 0 || /^[a-z0-9-]+$/.test(appId);

  async function handleOnboard(e: React.FormEvent) {
    e.preventDefault();
    if (!/^[a-z0-9-]+$/.test(appId.trim())) {
      setFeedback({
        tone: 'danger',
        text: 'Application ID must use lowercase letters, numbers, and hyphens only (for example: order-processor).',
      });
      return;
    }
    setSubmitting(true);
    setFeedback(null);
    try {
      await api.createApplication({
        application_id: appId.trim(),
        display_name: displayName.trim(),
        owner: owner.trim(),
        namespace: namespace.trim(),
        adapter_type: adapterType.trim(),
        services: serviceName.trim() ? [{ logical_name: serviceName.trim(), component_type: 'service' }] : [],
      });
      setFeedback({
        tone: 'healthy',
        text: `Registered "${displayName.trim()}" (${appId.trim()}) in Observable state with safe Monitor Only policy.`,
      });
      setAppId('');
      setDisplayName('');
      await loadData();
    } catch (err) {
      setFeedback({
        tone: 'danger',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Failed to register application.',
      });
    } finally {
      setSubmitting(false);
    }
  }

  const detailTitle = detail?.application?.display_name
    ? String(detail.application.display_name)
    : applicationId
      ? readableIdentifier(applicationId)
      : 'Monitored applications';

  return (
    <div className="space-y-5">
      <SectionSubNav items={APPLICATIONS_SUBNAV} label="Applications section navigation" />
      <PageHeader
        title={detailTitle}
        subtitle={
          applicationId && detail
            ? describeApplicationMetadata(detail.application, detail.services.length)
            : 'Choose an application to inspect its services and incidents.'
        }
        actions={
          <div className="flex items-center gap-2">
            {applicationId ? (
              <Link
                to="/applications"
                className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
              >
                <ArrowLeft className="h-3.5 w-3.5" aria-hidden="true" />
                All Applications
              </Link>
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
        Ready pods can still serve failing requests. Check latency and errors to assess user impact.
      </NoteBanner>
      {feedback ? (
        <div
          role="status"
          className={`rounded-[8px] border px-4 py-2.5 text-[13px] ${
            feedback.tone === 'healthy'
              ? 'border-[#BBF7D0] bg-[#DCFCE7] text-[#166534]'
              : 'border-[#FECACA] bg-[#FEE2E2] text-[#991B1B]'
          }`}
        >
          {feedback.text}
        </div>
      ) : null}

      {applicationId && detail ? (
        <div className="space-y-4">
          <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <KpiCard
              label="Monitored services"
              value={String(detail.services.length)}
              detail={`Namespace: ${String(detail.application.namespace ?? 'unknown')}`}
            />
            <KpiCard
              label="Recent incidents"
              value={String(detail.recent_incidents.length)}
              detail="Linked health threshold breaches"
              detailTone={detail.recent_incidents.length > 0 ? 'warning' : 'healthy'}
            />
            <KpiCard
              label="SLI definitions"
              value={String(detail.sli_definitions.length)}
              detail="Configured performance thresholds"
            />
            <KpiCard
              label="Observed dependencies"
              value={String(detail.topology_edges.length)}
              detail={`Owner: ${String(detail.application.owner ?? 'unassigned')}`}
            />
          </div>

          <div className="grid gap-4 lg:grid-cols-2">
            <Card>
              <CardHeader
                title="Monitored services & pod health"
                subtitle="Distinguishes ready pods from unobserved or degraded workloads"
                right={
                  <StatusPill
                    label={humanizeStatus(String(detail.application.onboarding_state ?? 'REGISTERED'))}
                    tone={toneForStatus(String(detail.application.onboarding_state ?? ''))}
                  />
                }
              />
              <div className="divide-y divide-[#F1F5F9] px-5 py-2">
                {detail.services.length === 0 ? (
                  <EmptyState
                    title="No services discovered yet"
                    description="Services appear once pods in this namespace are scraped or registered."
                  />
                ) : (
                  detail.services.map((s) => {
                    const hasLastSeen = Boolean(s.last_seen_utc);
                    const desired = s.replicas_desired !== null && s.replicas_desired !== undefined ? Number(s.replicas_desired) : null;
                    const ready = s.replicas_ready !== null && s.replicas_ready !== undefined ? Number(s.replicas_ready) : null;
                    const obsState = String(s.observation_state ?? (hasLastSeen ? 'OBSERVED' : 'UNOBSERVED'));
                    const svcLabel =
                      obsState === 'UNOBSERVED' || !hasLastSeen
                        ? 'Not yet observed'
                        : desired === null || ready === null
                          ? 'Unknown'
                          : ready >= desired && ready > 0
                            ? 'Healthy'
                            : 'Degraded';
                    const svcTone =
                      svcLabel === 'Healthy'
                        ? 'healthy'
                        : svcLabel === 'Degraded'
                          ? 'danger'
                          : 'neutral';
                    return (
                      <div key={String(s.service_id)} className="flex items-center justify-between gap-3 py-3 text-[13px]">
                        <div>
                          <div className="font-semibold text-[#0F172A]">{String(s.logical_name)}</div>
                          <div className="text-[12px] text-[#64748B]">
                            {readableIdentifier(String(s.component_type ?? 'service'))} · pods{' '}
                            {ready !== null && desired !== null ? `${ready} / ${desired}` : '—'} ·{' '}
                            {humanizeStatus(obsState)}
                          </div>
                        </div>
                        <div className="flex items-center gap-2">
                          <Link
                            to={`/metrics?service=${encodeURIComponent(String(s.logical_name))}`}
                            className="text-[12px] font-medium text-[#1D4ED8] hover:underline"
                          >
                            Metrics
                          </Link>
                          <StatusPill label={svcLabel} tone={svcTone} />
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </Card>

            <Card>
              <CardHeader title="Recent problems & evidence links" subtitle="Incidents affecting this application" />
              <div className="divide-y divide-[#F1F5F9] px-5 py-2">
                {detail.recent_incidents.length === 0 ? (
                  <EmptyState
                    title="No recent problems recorded"
                    description="No health threshold breaches have been opened for this application."
                  />
                ) : (
                  detail.recent_incidents.map((inc) => {
                    const sev = severityLabel(String(inc.severity ?? 'INFO'));
                    return (
                      <div key={String(inc.incident_id)} className="flex items-start justify-between gap-3 py-3 text-[13px]">
                        <div className="min-w-0">
                          <Link
                            to={`/incidents/${String(inc.incident_id)}`}
                            className="font-semibold text-[#1E3A5F] hover:underline"
                          >
                            {incidentTitle({
                              incident_id: String(inc.incident_id),
                              app_id: String(inc.app_id ?? applicationId),
                              fingerprint: String(inc.fingerprint ?? ''),
                              incident_type: (inc.incident_type as 'APPLICATION' | 'MONITORING_DEGRADED') ?? 'APPLICATION',
                              operation: String(inc.operation ?? ''),
                              trigger_symptom: String(inc.trigger_symptom ?? ''),
                              severity: (inc.severity as 'INFO' | 'MEDIUM' | 'HIGH' | 'CRITICAL') ?? 'INFO',
                              status: (inc.status as 'OPEN') ?? 'OPEN',
                              breach_count: Number(inc.breach_count ?? 1),
                              first_impact_utc: String(inc.first_impact_utc ?? ''),
                              last_impact_utc: String(inc.last_impact_utc ?? ''),
                              state_version: Number(inc.state_version ?? 1),
                              created_at_utc: String(inc.created_at_utc ?? ''),
                              failure_mechanism: typeof inc.failure_mechanism === 'string' ? inc.failure_mechanism : undefined,
                            }, [{ app_id: applicationId ?? '', display_name: String(detail.application.display_name ?? '') }])}
                          </Link>
                          <div className="mt-0.5 text-[12px] text-[#64748B]">
                            Operation: <span className="font-mono">{String(inc.operation ?? '—')}</span> ·{' '}
                            {formatUtcTime(String(inc.created_at_utc ?? ''))}
                          </div>
                        </div>
                        <div className="flex shrink-0 items-center gap-1.5">
                          <StatusPill label={sev.text} tone={sev.tone} />
                          <StatusPill
                            label={humanizeStatus(String(inc.v2_state ?? inc.status ?? 'UNKNOWN'))}
                            tone={toneForStatus(String(inc.status ?? ''))}
                          />
                        </div>
                      </div>
                    );
                  })
                )}
              </div>
            </Card>
          </div>

          <Card className="p-5">
            <TechnicalDetails label="Technical Details (application metadata, SLIs & topology edges)">
              <div className="grid gap-3 md:grid-cols-2">
                <div>
                  <p className="font-semibold text-[#0F172A]">Application record</p>
                  <pre className="mt-1 overflow-x-auto rounded bg-white p-2.5 font-mono text-[11.5px] text-[#334155]">
                    {JSON.stringify(detail.application, null, 2)}
                  </pre>
                </div>
                <div>
                  <p className="font-semibold text-[#0F172A]">SLI definitions &amp; edges</p>
                  <pre className="mt-1 overflow-x-auto rounded bg-white p-2.5 font-mono text-[11.5px] text-[#334155]">
                    {JSON.stringify(
                      { sli_definitions: detail.sli_definitions, topology_edges: detail.topology_edges },
                      null,
                      2,
                    )}
                  </pre>
                </div>
              </div>
            </TechnicalDetails>
          </Card>
        </div>
      ) : (
        <>
          <Card>
            <CardHeader
              title="Monitored applications"
              subtitle="Click any application name to inspect its services, health checks, and incident history"
              right={error && hasLoadedOnce ? <StatusPill label="STALE" tone="warning" /> : null}
            />
            {loading ? (
              <div className="p-5">
                <LoadingSkeleton rows={4} />
              </div>
            ) : error && !hasLoadedOnce ? (
              <div className="p-5">
                <ErrorBanner error={error} onRetry={() => void loadData()} />
              </div>
            ) : apps.length === 0 ? (
              <EmptyState
                title="No applications registered"
                description="Use the registration form below to onboard a monitored application."
              />
            ) : (
              <div className="divide-y divide-[#F1F5F9]">
                {apps.map((a) => {
                  const id = String(a.application_id);
                  const name = String(a.display_name || readableIdentifier(id));
                  return (
                    <div key={id} className="flex flex-wrap items-start justify-between gap-4 px-5 py-4 hover:bg-[#F8FAFC]">
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <Link to={`/applications/${id}`} className="text-[15px] font-semibold text-[#1E3A5F] hover:underline">
                            {name}
                          </Link>
                          <StatusPill
                            label={humanizeStatus(String(a.onboarding_state ?? 'REGISTERED'))}
                            tone={toneForStatus(String(a.onboarding_state ?? ''))}
                          />
                          {a.capability_level ? (
                            <StatusPill
                              label={`Capability ${String(a.capability_level)} · ${humanizeStatus(String(a.capability_status ?? 'READY'))}`}
                              tone={toneForStatus(String(a.capability_status ?? ''))}
                            />
                          ) : null}
                        </div>
                        <p className="text-[13px] text-[#475569]">{describeApplicationMetadata(a)}</p>
                        <p className="text-[12px] text-[#64748B]">
                          Owner: <span className="font-medium text-[#334155]">{String(a.owner ?? '—')}</span> · ID:{' '}
                          <span className="font-mono">{id}</span> · Namespace:{' '}
                          <span className="font-mono">{String(a.namespace ?? '—')}</span>
                        </p>
                      </div>
                      <Link
                        to={`/applications/${id}`}
                        className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[12.5px] font-medium text-[#334155] hover:bg-[#F1F5F9]"
                      >
                        Inspect details ›
                      </Link>
                    </div>
                  );
                })}
              </div>
            )}
          </Card>

          <Card>
            <CardHeader
              title="Register a new application"
              subtitle="Add a Kubernetes workload for continuous monitoring. Newly registered apps start safely in Monitor Only mode."
            />
            {!canOperate ? (
              <div className="p-5">
                <ReadOnlyNotice requiredRole="OPERATOR" />
              </div>
            ) : (
              <form onSubmit={(e) => void handleOnboard(e)} className="grid gap-4 p-5 md:grid-cols-3">
                <div>
                  <label htmlFor="app-id-input" className="block text-[12.5px] font-medium text-[#334155]">
                    Application ID (unique slug)
                  </label>
                  <input
                    id="app-id-input"
                    required
                    pattern="[a-z0-9-]+"
                    placeholder="e.g. order-processor"
                    value={appId}
                    onChange={(e) => setAppId(e.target.value)}
                    aria-invalid={!appIdValid}
                    className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-1.5 font-mono text-[13px]"
                  />
                  <p className={`mt-1 text-[11.5px] ${appIdValid ? 'text-[#64748B]' : 'text-[#991B1B]'}`}>
                    Lowercase letters, digits, and hyphens only (no spaces).
                  </p>
                </div>

                <div>
                  <label htmlFor="app-display-input" className="block text-[12.5px] font-medium text-[#334155]">
                    Human-readable name
                  </label>
                  <input
                    id="app-display-input"
                    required
                    placeholder="e.g. Order Processing Service"
                    value={displayName}
                    onChange={(e) => setDisplayName(e.target.value)}
                    className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-1.5 text-[13px]"
                  />
                  <p className="mt-1 text-[11.5px] text-[#64748B]">Shown as the primary title across dashboards.</p>
                </div>

                <div>
                  <label htmlFor="app-namespace-input" className="block text-[12.5px] font-medium text-[#334155]">
                    Kubernetes namespace
                  </label>
                  <input
                    id="app-namespace-input"
                    required
                    placeholder="e.g. app-secondary"
                    value={namespace}
                    onChange={(e) => setNamespace(e.target.value)}
                    className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-1.5 font-mono text-[13px]"
                  />
                  <p className="mt-1 text-[11.5px] text-[#64748B]">Namespace where pods and services run.</p>
                </div>

                <div>
                  <label htmlFor="app-adapter-input" className="block text-[12.5px] font-medium text-[#334155]">
                    Workload adapter type
                  </label>
                  <input
                    id="app-adapter-input"
                    required
                    placeholder="e.g. kubernetes-queue-consumer"
                    value={adapterType}
                    onChange={(e) => setAdapterType(e.target.value)}
                    className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-1.5 font-mono text-[13px]"
                  />
                  <p className="mt-1 text-[11.5px] text-[#64748B]">
                    Examples: kubernetes-http-service, kubernetes-queue-consumer.
                  </p>
                </div>

                <div>
                  <label htmlFor="app-service-input" className="block text-[12.5px] font-medium text-[#334155]">
                    Primary service name
                  </label>
                  <input
                    id="app-service-input"
                    placeholder="e.g. order-worker"
                    value={serviceName}
                    onChange={(e) => setServiceName(e.target.value)}
                    className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-1.5 font-mono text-[13px]"
                  />
                  <p className="mt-1 text-[11.5px] text-[#64748B]">Optional initial logical service to track.</p>
                </div>

                <div>
                  <label htmlFor="app-owner-input" className="block text-[12.5px] font-medium text-[#334155]">
                    Owner team
                  </label>
                  <input
                    id="app-owner-input"
                    required
                    placeholder="e.g. platform-team"
                    value={owner}
                    onChange={(e) => setOwner(e.target.value)}
                    className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-1.5 text-[13px]"
                  />
                  <p className="mt-1 text-[11.5px] text-[#64748B]">Responsible student or engineering team.</p>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 pt-1 md:col-span-3">
                  <span className="text-[12px] text-[#64748B]">
                    Registration records an immutable audit event and keeps automatic repairs disabled.
                  </span>
                  <button
                    type="submit"
                    disabled={submitting || !appIdValid}
                    className="inline-flex items-center gap-1.5 rounded-[8px] bg-[#1E3A5F] px-4 py-2 text-[13px] font-semibold text-white hover:bg-[#172E4D] disabled:opacity-50"
                  >
                    <Plus className="h-4 w-4" aria-hidden="true" />
                    {submitting ? 'Registering…' : 'Register Application'}
                  </button>
                </div>
              </form>
            )}
          </Card>
        </>
      )}
    </div>
  );
};

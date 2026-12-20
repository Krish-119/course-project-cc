import React, { useCallback, useEffect, useMemo, useState } from 'react';
import { Link, useNavigate, useParams } from 'react-router-dom';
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
  ReadOnlyNotice,
  RecoveryWorkflowStrip,
  StatusPill,
  TechnicalDetails,
  formatIstTime,
  formatMs,
  formatUtcTime,
  humanizeStatus,
  toneForStatus,
} from '../components/ui';
import { api } from '../services/api';
import { useAuth } from '../context/AuthContext';
import type { AuditEventRecord, IncidentRecord, RecoveryAttributionRecord, RemediationActionRecord } from '../types/api';
import { useApplicationNames } from '../context/useApplicationNames';
import { actionLabel, applicationLabel, incidentTitle, mechanismLabel, observedSymptomLabel, readableIdentifier } from '../presentation';
import { defaultIncidentId, incidentOptionLabel, loadIncidentInbox } from '../incidentHelpers';
import type { MonitoredAppRecord } from '../types/api';

function incidentTitleFor(
  id: string,
  incidents: IncidentRecord[],
  apps: readonly MonitoredAppRecord[],
  operation?: string,
): string {
  const incident = incidents.find((item) => item.incident_id === id);
  return incident ? incidentTitle(incident, apps) : operation || 'Open incident details';
}

function executionSummary(action: RemediationActionRecord): string {
  if (action.action_type === 'ESCALATE' || action.state === 'REJECTED_BY_POLICY' || action.state === 'PROPOSED_AWAITING_APPROVAL') return 'No repair executed';
  if (action.state === 'OBSERVED') return 'Change observed';
  if (action.state === 'SUBMITTED') return 'Change submitted; confirmation pending';
  return 'See action journal for execution state';
}

function recoveryMethod(label: string): string {
  switch (label) {
    case 'MANUAL_RECOVERY': return 'Manual intervention recorded';
    case 'NATIVE_RECOVERY': return 'Kubernetes recovery recorded';
    case 'SPONTANEOUS_RECOVERY': return 'No intervention recorded';
    case 'FAULT_EXPIRED_OR_TEST_CLEANUP': return 'Test fault expired or was cleared';
    case 'AIOPS_ACTION_ASSOCIATED_RECOVERY': return 'Platform action associated with recovery; cause not proven';
    case 'AIOPS_ACTION_CAUSALLY_SUPPORTED_IN_EXPERIMENT': return 'Platform action supported by a controlled experiment';
    default: return 'Recovery method not established';
  }
}

function recordedCause(incident: IncidentRecord): string {
  const mechanism = incident.failure_mechanism?.toUpperCase();
  if (incident.latest_decision === 'INSUFFICIENT_EVIDENCE' || incident.v2_state === 'CAUSE_UNKNOWN'
      || mechanism === 'UNK-01' || mechanism === 'M5_AMBIGUOUS_DEPENDENCY_PATH') {
    return 'Not established: the available evidence was inconclusive.';
  }
  return mechanism ? `Suspected: ${mechanismLabel(mechanism)}. Not independently confirmed here.`
    : 'No cause recorded.';
}

export const RecoveryHistoryPage: React.FC = () => {
  const { incidentId } = useParams<{ incidentId?: string }>();
  const navigate = useNavigate();
  const { canAdmin } = useAuth();
  const apps = useApplicationNames();
  const [incidents, setIncidents] = useState<IncidentRecord[]>([]);
  const [attributionError, setAttributionError] = useState<unknown>(null);
  const [actions, setActions] = useState<RemediationActionRecord[]>([]);
  const [attributions, setAttributions] = useState<RecoveryAttributionRecord[]>([]);
  const [auditEvents, setAuditEvents] = useState<AuditEventRecord[]>([]);
  const [auditError, setAuditError] = useState<unknown>(null);
  const [selectedActionId, setSelectedActionId] = useState<string | null>(null);
  const [outcomeFilter, setOutcomeFilter] = useState('ALL');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const loadHistory = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      setAttributionError(null);
      setAuditError(null);
      try {
        const { items } = await loadIncidentInbox({}, signal);
        if (signal?.aborted) return;
        if (!incidentId) {
          const fallback = defaultIncidentId(items);
          if (fallback) navigate(`/history/${fallback}`, { replace: true });
          return;
        }
        const [actionList, detail, timeline] = await Promise.all([
          api.getIncidentActions(incidentId, signal),
          api.getIncidentDetail(incidentId, signal),
          api.getIncidentTimeline(incidentId, signal).catch((err: unknown) => {
            if (!signal?.aborted) setAttributionError(err);
            return null;
          }),
        ]);
        if (signal?.aborted) return;
        const merged = (actionList.length ? actionList : detail.actions ?? [])
          .filter((action) => action.incident_id === incidentId);
        setIncidents(items.some((item) => item.incident_id === incidentId)
          ? items.map((item) => item.incident_id === incidentId ? { ...item, ...detail.incident } : item)
          : [detail.incident, ...items]);
        setActions(merged);
        setAttributions((timeline?.recovery_attributions ?? []).filter((item) => item.incident_id === incidentId));
        setSelectedActionId((prev) =>
          prev && merged.some((a) => a.action_id === prev) ? prev : merged[0]?.action_id ?? null,
        );
        if (canAdmin) {
          const events = await api.getAuditEvents(25, signal).catch((err: unknown) => {
            if (!signal?.aborted) setAuditError(err);
            return [];
          });
          const recordIds = new Set([incidentId, ...merged.map((action) => action.action_id),
            ...(timeline?.recommendations ?? []).map((item) => String(item.recommendation_id))]);
          if (!signal?.aborted) setAuditEvents(events.filter((event) =>
            recordIds.has(event.target_id) || event.metadata_json?.incident_id === incidentId));
        }
      } catch (err) {
        if (!signal?.aborted && !(err instanceof DOMException && err.name === 'AbortError')) {
          setError(err);
        }
      } finally {
        if (!signal?.aborted) setLoading(false);
      }
    },
    [canAdmin, incidentId, navigate],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadHistory(controller.signal);
    return () => controller.abort();
  }, [loadHistory]);

  const filtered = useMemo(() => {
    if (outcomeFilter === 'ALL') return actions;
    if (outcomeFilter === 'VERIFIED') return actions.filter((a) => a.state === 'VERIFIED_RECOVERY');
    return actions.filter((a) => a.state !== 'VERIFIED_RECOVERY');
  }, [actions, outcomeFilter]);

  const selected = useMemo(
    () => filtered.find((a) => a.action_id === selectedActionId) ?? filtered[0] ?? null,
    [filtered, selectedActionId],
  );

  const incident = incidents.find((item) => item.incident_id === incidentId);
  const verifiedCount = new Set([
    ...actions.filter((a) => a.state === 'VERIFIED_RECOVERY').map((a) => a.incident_id),
    ...attributions.filter((a) => a.supporting_records_json?.verdict === 'VERIFIED_RECOVERY').map((a) => a.incident_id),
  ]).size;
  const escalatedCount = actions.filter((a) => a.action_type === 'ESCALATE' || a.state === 'REJECTED_BY_POLICY').length;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Recovery history"
        subtitle={incident ? incidentTitle(incident, apps) : "Compare each repair attempt with the application checks that followed."}
        actions={
          <>
            {incidents.length ? (
              <select aria-label="Select incident for recovery" value={incidentId}
                onChange={(event) => navigate(`/history/${event.target.value}`)}
                className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px]">
                {incidents.map((item) => <option key={item.incident_id} value={item.incident_id}>{incidentOptionLabel(item, apps)}</option>)}
              </select>
            ) : null}
          <button
            type="button"
            onClick={() => void loadHistory()}
            className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Refresh
          </button>
          </>
        }
      />

      {error ? <ErrorBanner error={error} onRetry={() => void loadHistory()} /> : null}

      <NoteBanner>
        A recovery check covers only the incident occurrence it tested. Later failures need a new check.
      </NoteBanner>

      <RecoveryWorkflowStrip
        activeStage={verifiedCount > 0 ? 'verify' : actions.length > 0 ? 'repair' : 'review'}
        completedStages={verifiedCount > 0 ? ['detect', 'evidence', 'review', 'approval', 'repair', 'verify'] : ['detect', 'evidence']}
        note={incident ? `Incident status: ${humanizeStatus(incident.status)}` : undefined}
      />

      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          label="Actions recorded"
          value={error ? 'Unknown' : loading ? '—' : String(actions.length)}
          detail={error ? 'Operations API unreachable' : 'Live action journal entries'}
          detailTone={error ? 'warning' : 'muted'}
        />
        <KpiCard
          label="Verified recovery recorded"
          value={error || attributionError ? 'Unknown' : loading ? '—' : verifiedCount ? 'Yes' : 'No'}
          detail={error || attributionError ? 'Verification history unavailable' : 'Any recorded receipt for this incident'}
          detailTone={error || attributionError ? 'warning' : 'healthy'}
        />
        <KpiCard
          label="Escalated / blocked"
          value={error ? 'Unknown' : loading ? '—' : String(escalatedCount)}
          detail={error ? 'Operations API unreachable' : 'Escalated or rejected by policy'}
          detailTone={error ? 'warning' : 'muted'}
        />
        <KpiCard label="Current incident status"
          value={error || !incident ? 'Unknown' : incident.verification_in_progress ? 'Verifying recovery' : humanizeStatus(incident.status)}
          detail="See the workspace for latest checks and closure readiness" />
      </div>

      {!loading && !error && incident ? (
        <Card>
          <CardHeader title="Issue" />
          <dl className="grid gap-3 px-5 pb-5 text-[13px] sm:grid-cols-2">
            <div><dt className="font-semibold text-[#0F172A]">What was detected</dt><dd className="mt-1 text-[#475569]">{observedSymptomLabel(incident)}</dd></div>
            <div><dt className="font-semibold text-[#0F172A]">Cause</dt><dd className="mt-1 text-[#475569]">{recordedCause(incident)}</dd></div>
          </dl>
        </Card>
      ) : null}

      <div className="flex items-center gap-2">
        <select
          aria-label="Filter by outcome"
          value={outcomeFilter}
          onChange={(e) => setOutcomeFilter(e.target.value)}
          className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[13px] text-[#334155]"
        >
          <option value="ALL">Result: All</option>
          <option value="VERIFIED">Verified recovery</option>
          <option value="OTHER">Pending / Escalated / Failed</option>
        </select>
      </div>

      <Card>
        <CardHeader
          title="Action taken"
          right={
            <span className="text-[12px] text-[#64748B] tabular-nums">
              {error ? 'Unknown' : `${filtered.length} entries`}
            </span>
          }
        />
        {loading ? (
          <LoadingSkeleton rows={4} />
        ) : error ? (
          <EmptyState
            title="Action history unavailable"
            description="Operations API is unreachable; recovery action history and verification receipts are unknown."
          />
        ) : filtered.length === 0 ? (
          <EmptyState
            title="No remediation actions recorded yet"
            description="Queued, executed, and policy-blocked actions appear here once recorded. Independent checks and manual recoveries appear below."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13.5px]">
              <thead>
                <tr className="border-b border-[#E2E8F0] text-[12px] font-medium text-[#64748B]">
                  <th className="px-5 py-2.5">Incident / application</th>
                  <th className="px-4 py-2.5">Target</th>
                  <th className="px-4 py-2.5">Action type</th>
                  <th className="px-4 py-2.5">Outcome</th>
                  <th className="px-5 py-2.5 text-right">Created</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F5F9]">
                {filtered.map((act) => (
                  <tr
                    key={act.action_id}
                    onClick={() => setSelectedActionId(act.action_id)}
                    className={`cursor-pointer ${
                      selected?.action_id === act.action_id ? 'bg-[#EFF6FF]/70' : 'hover:bg-[#F8FAFC]'
                    }`}
                  >
                    <td className="px-5 py-3 text-[12.5px]">
                      <button type="button" aria-pressed={selected?.action_id === act.action_id} className="text-left font-semibold text-[#1D4ED8] hover:underline">{incidentTitleFor(act.incident_id, incidents, apps)}</button>
                      <div className="text-[#64748B]">{applicationLabel(incidents.find((inc) => inc.incident_id === act.incident_id)?.app_id, apps)}</div>
                    </td>
                    <td className="px-4 py-3 text-[#0F172A]">{act.target_workload}</td>
                    <td className="px-4 py-3 text-[12.5px] text-[#334155]">{actionLabel(act.action_type)}<span className="block text-[#64748B]">{executionSummary(act)}</span></td>
                    <td className="px-4 py-3">
                      <StatusPill label={humanizeStatus(act.state)} tone={toneForStatus(act.state)} />
                    </td>
                    <td className="px-5 py-3 text-right font-mono text-[12px] text-[#64748B] tabular-nums">
                      {formatUtcTime(act.created_at_utc)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <Card>
        <CardHeader
          title="Verification result"
          subtitle="An independent check assesses recovery separately from who or what took action. A past result does not prove the issue is fixed now."
          right={
            <span className="text-[12px] text-[#64748B] tabular-nums">
              {error ? 'Unknown' : `${attributions.length} records`}
            </span>
          }
        />
        {loading ? (
          <LoadingSkeleton rows={3} />
        ) : attributionError ? (
          <ErrorBanner error={attributionError} onRetry={() => void loadHistory()} />
        ) : attributions.length === 0 ? (
          <EmptyState
            title="No independent check result recorded"
            description="A manual fix or a recorded action does not establish recovery on its own."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13px]">
              <thead>
                <tr className="border-b border-[#E2E8F0] text-[12px] font-medium text-[#64748B]">
                  <th className="px-5 py-2.5">Incident</th>
                  <th className="px-4 py-2.5">Application</th>
                  <th className="px-4 py-2.5">Recovery method</th>
                  <th className="px-4 py-2.5">Independent check</th>
                  <th className="px-4 py-2.5">Safe to close at that check?</th>
                  <th className="px-5 py-2.5 text-right">Recorded</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F5F9]">
                {attributions.slice(0, 15).map((attr) => (
                  <tr key={attr.attribution_id} className="hover:bg-[#F8FAFC]">
                    <td className="px-5 py-2.5 font-mono text-[12px]">
                      <Link to={`/incidents/${attr.incident_id}#recovery`} className="font-semibold text-[#1D4ED8] hover:underline">
                        {incidentTitleFor(attr.incident_id, incidents, apps, attr.operation)}
                      </Link>
                    </td>
                    <td className="px-4 py-2.5 text-[#0F172A]">{applicationLabel(incident?.app_id, apps)}</td>
                    <td className="px-4 py-2.5 text-[12px] text-[#334155]">{recoveryMethod(attr.attribution_class)}</td>
                    <td className="px-4 py-2.5">
                      <StatusPill
                        label={attr.supporting_records_json?.verdict ? humanizeStatus(attr.supporting_records_json.verdict) : 'Result not recorded'}
                        tone={toneForStatus(attr.supporting_records_json?.verdict ?? 'UNKNOWN')}
                      />
                      <div className="mt-2 min-w-[12rem] space-y-2">
                        <TechnicalDetails label="Check evidence and record IDs">
                          {attr.supporting_records_json?.reasons?.length
                            ? attr.supporting_records_json.reasons.map((reason) => <p key={reason}>{readableIdentifier(reason)}</p>)
                            : <p>No check explanation recorded.</p>}
                          <p>Incident ID {attr.incident_id} · Verification ID {attr.verification_id ?? 'Unavailable'}</p>
                          <pre className="max-h-48 max-w-[28rem] overflow-auto">{JSON.stringify(attr, null, 2)}</pre>
                        </TechnicalDetails>
                      </div>
                    </td>
                    <td className="px-4 py-2.5 font-mono text-[12px] text-[#0F172A]">
                      {attr.supporting_records_json?.safe_to_close === undefined ? 'Unknown' : attr.supporting_records_json.safe_to_close ? 'Yes' : 'No'}
                    </td>
                    <td className="px-5 py-2.5 text-right font-mono text-[12px] text-[#64748B] tabular-nums">
                      {formatUtcTime(attr.created_at_utc)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="xl:col-span-6">
          <CardHeader title="How we know" />
          {!selected?.verification ? (
            <EmptyState
              title="No independent check attached to this action"
              description="Review the independent checks above or select a different action."
            />
          ) : (
            <dl className="divide-y divide-[#F1F5F9] px-5 py-2 text-[13.5px]">
              <div className="flex justify-between py-3">
                <dt className="text-[#64748B]">Independent application checks</dt>
                <dd className="font-semibold text-[#0F172A] tabular-nums">
                  {selected.verification.probe_successes} / {selected.verification.probe_attempts} successful application checks
                </dd>
              </div>
              <div className="py-3"><TechnicalDetails><pre className="overflow-auto">{JSON.stringify(selected, null, 2)}</pre></TechnicalDetails></div>
              <div className="flex justify-between py-3">
                <dt className="text-[#64748B]">Seat integrity</dt>
                <dd className="font-semibold text-[#166534] tabular-nums">
                  {selected.verification.duplicate_seats} duplicate seats
                </dd>
              </div>
              <div className="flex justify-between py-3">
                <dt className="text-[#64748B]">Response time (95th percentile)</dt>
                <dd className="font-mono font-semibold text-[#0F172A] tabular-nums">
                  {formatMs(selected.verification.probe_p95_ms)}
                </dd>
              </div>
              <div className="flex justify-between py-3">
                <dt className="text-[#64748B]">Original problem cleared</dt>
                <dd className="font-semibold text-[#0F172A]">
                  {selected.verification.mechanism_cleared ? 'Yes' : 'No'}
                </dd>
              </div>
            </dl>
          )}
        </Card>

        <Card className="xl:col-span-6">
          <CardHeader
            title="Current recovery status"
            right={
              selected ? (
                <Link
                  to={`/remediation/${selected.incident_id}`}
                  className="text-[12.5px] font-medium text-[#1D4ED8] hover:underline"
                >
                  Inspect action details ›
                </Link>
              ) : null
            }
          />
          <div className="p-5 text-[13px]">
            {incident?.verification_in_progress || incident?.status === 'VERIFYING'
              ? 'Independent verification in progress' : incident ? humanizeStatus(incident.status) : 'Status unavailable'}
            {incident ? <p className="mt-2"><Link to={`/incidents/${incident.incident_id}#recovery`} className="font-medium text-[#1D4ED8] hover:underline">
              Review latest recovery progress and closure checks
            </Link></p> : null}
          </div>
          <CardHeader title="Incident audit trail" />
          {loading ? <LoadingSkeleton rows={2} /> : !canAdmin ? (
            <div className="p-5"><ReadOnlyNotice requiredRole="ADMIN" /></div>
          ) : auditError ? (
            <ErrorBanner error={auditError} onRetry={() => void loadHistory()} />
          ) : auditEvents.length === 0 ? (
            <EmptyState title="No matching audit events" description="No events for this incident were found among the latest 25 platform audit records." />
          ) : (
            <ul className="divide-y divide-[#F1F5F9] px-5 py-2 text-[13px]">
              {auditEvents.map((event) => <li key={event.audit_id} className="flex items-center justify-between gap-2 py-2">
                <span>{formatIstTime(event.created_at_utc)} · {readableIdentifier(event.action)} · {event.actor_id}</span>
                <StatusPill label={event.outcome} tone={toneForStatus(event.outcome)} />
              </li>)}
            </ul>
          )}
        </Card>
      </div>
    </div>
  );
};

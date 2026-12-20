import React, { useCallback, useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { Bell, RefreshCw, Send } from 'lucide-react';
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
  SeverityBadge,
  StatusPill,
  TechnicalDetails,
  formatIstTime,
  formatUtcTime,
  humanizeStatus,
  toneForStatus,
} from '../components/ui';
import { useGlobalIncidentNotifications } from '../components/IncidentVisibility';
import { useAuth } from '../context/AuthContext';
import { useApplicationNames } from '../context/useApplicationNames';
import { actionLabel, applicationLabel, incidentTitle, readableIdentifier } from '../presentation';
import { api, ApiError } from '../services/api';
import type { IncidentRecord } from '../types/api';

export const NotificationsPage: React.FC = () => {
  const { user, canOperate, canAdmin } = useAuth();
  const apps = useApplicationNames();
  const {
    unreadEntries,
    unreadCount,
    popupMetrics,
    seenBaselineUtc,
    markRead,
    markAllRead,
  } = useGlobalIncidentNotifications(user ? (user.user_id || user.username) : null, false);
  const [channels, setChannels] = useState<Array<Record<string, unknown>>>([]);
  const [deliveries, setDeliveries] = useState<Array<Record<string, unknown>>>([]);
  const [components, setComponents] = useState<Array<Record<string, unknown>>>([]);
  const [pendingRecs, setPendingRecs] = useState<Array<Record<string, unknown>>>([]);
  const [openIncidents, setOpenIncidents] = useState<IncidentRecord[]>([]);
  const [channelId, setChannelId] = useState('ops-webhook');
  const [channelType, setChannelType] = useState<'WEBHOOK' | 'SLACK_WEBHOOK' | 'EMAIL_LOCAL'>('WEBHOOK');
  const [targetRef, setTargetRef] = useState('http://127.0.0.1:9099/hook');
  const [feedback, setFeedback] = useState<{ tone: 'healthy' | 'danger'; text: string } | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  const loadData = useCallback(async (signal?: AbortSignal) => {
    setLoading(true);
    setError(null);
    try {
      const [notifRes, compRes, recRes, incRes] = await Promise.all([
        api.getNotifications(signal),
        api.getPlatformComponents(signal),
        api.getRecommendations(signal).catch(() => ({ recommendations: [] })),
        api.getIncidents({ limit: 15 }, signal).catch(() => ({ items: [] as IncidentRecord[] })),
      ]);
      setChannels(notifRes.channels ?? []);
      setDeliveries(notifRes.deliveries ?? []);
      setComponents(compRes.components ?? []);
      setPendingRecs(
        (recRes.recommendations ?? []).filter((r) =>
          ['PROPOSED', 'PROPOSED_AWAITING_APPROVAL'].includes(String(r.status ?? '').toUpperCase()),
        ),
      );
      setOpenIncidents(
        (incRes.items ?? []).filter((i) => !['RESOLVED_VERIFIED', 'RESOLVED_MANUAL', 'CLOSED'].includes(i.status)),
      );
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

  async function handleAddChannel(e: React.FormEvent) {
    e.preventDefault();
    setFeedback(null);
    try {
      await api.createNotificationChannel({
        channel_id: channelId.trim(),
        channel_type: channelType,
        target_ref: targetRef.trim(),
        enabled: true,
      });
      setFeedback({ tone: 'healthy', text: `Notification channel "${channelId.trim()}" saved.` });
      await loadData();
    } catch (err) {
      setFeedback({
        tone: 'danger',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Failed to save notification channel.',
      });
    }
  }

  async function handleDispatch() {
    setFeedback(null);
    try {
      const res = await api.dispatchPendingNotifications();
      setFeedback({ tone: 'healthy', text: `Outbox processed ${String(res.dispatched ?? 0)} delivery item(s).` });
      await loadData();
    } catch (err) {
      setFeedback({ tone: 'danger', text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Dispatch failed.' });
    }
  }

  const enabledChannels = channels.filter((c) => Boolean(c.enabled)).length;
  const failedDeliveries = deliveries.filter((d) =>
    ['FAILED', 'DEAD_LETTER', 'ERROR'].includes(String(d.status ?? '').toUpperCase()),
  ).length;
  const healthyPlatformComponents = components.filter((c) =>
    ['HEALTHY', 'READY', 'OK'].includes(String(c.status ?? '').toUpperCase()),
  ).length;

  return (
    <div className="space-y-5">
      <PageHeader
        title="Notifications"
        subtitle="Find alerts that need a decision, inspect outbox delivery status, and review platform health."
        actions={
          <div className="flex items-center gap-2">
            {canOperate ? (
              <button
                type="button"
                onClick={() => void handleDispatch()}
                className="inline-flex items-center gap-1.5 rounded-[8px] bg-[#1E3A5F] px-3 py-2 text-[13px] font-semibold text-white hover:bg-[#172E4D]"
              >
                <Send className="h-3.5 w-3.5" aria-hidden="true" />
                Dispatch Outbox
              </button>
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

      <NoteBanner>
        Separate unread alerts from items needing review. Queued, delivered, and failed delivery records are tracked separately; channel administration is also available in Settings.
      </NoteBanner>

      {error ? <ErrorBanner error={error} onRetry={() => void loadData()} /> : null}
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

      {/* Separate Notification Health from Platform Service Health */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
        <KpiCard
          label="Notification channels"
          value={error ? 'Unknown' : loading ? '—' : `${enabledChannels} / ${channels.length}`}
          detail="Enabled outbox alert endpoints"
          detailTone={channels.length === 0 ? 'warning' : 'muted'}
        />
        <KpiCard
          label="Failed deliveries (PLT-02)"
          value={error ? 'Unknown' : loading ? '—' : String(failedDeliveries)}
          detail={
            failedDeliveries > 0
              ? 'Delivery failures are shown below with exact reasons'
              : `${deliveries.length} recorded delivery attempt(s)`
          }
          detailTone={failedDeliveries > 0 ? 'danger' : 'healthy'}
        />
        <KpiCard
          label="Platform services (PLT-01)"
          value={error ? 'Unknown' : loading ? '—' : `${healthyPlatformComponents} / ${components.length}`}
          detail="Independent of external webhook availability"
          detailTone={
            components.length > 0 && healthyPlatformComponents === components.length ? 'healthy' : 'warning'
          }
        />
        <KpiCard
          label="Delivery guarantee"
          value="Atomic outbox"
          detail="Failed webhooks never block incident diagnosis"
        />
      </div>

      {/* Unread Live Incident Alerts (synced with Header Bell) */}
      <Card>
        <CardHeader
          title={`Unread live alerts (${unreadCount})`}
          subtitle={
            seenBaselineUtc
              ? `Synced with header bell · Sign-in baseline ${formatIstTime(seenBaselineUtc)}`
              : 'Synced with header bell'
          }
          right={
            unreadCount > 0 ? (
              <button
                type="button"
                onClick={markAllRead}
                className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[12.5px] font-semibold text-[#1E3A5F] hover:bg-[#F8FAFC]"
              >
                Mark all read
              </button>
            ) : null
          }
        />
        {unreadEntries.length === 0 ? (
          <EmptyState
            title="No unread live alerts"
            description="New detector-created incidents trigger one deduplicated popup and stay in this unread list until marked read."
          />
        ) : (
          <div className="divide-y divide-[#F1F5F9] px-5 py-2 text-[13px]">
            {unreadEntries.map((item) => {
              const metrics = popupMetrics[item.incident_id];
              const detToRec = metrics?.detection_to_record_ms ?? item.detection_to_record_ms;
              const recToPop = metrics?.record_to_popup_ms ?? item.record_to_popup_ms;
              return (
                <div key={item.incident_id} className="flex flex-wrap items-center justify-between gap-3 py-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={item.severity} />
                      <span className="font-semibold text-[#0F172A]">
                        {applicationLabel(item.app_id, apps)} · {item.affected_service || 'Service unconfirmed'}
                      </span>
                    </div>
                    <p className="text-[#334155]">{item.trigger_symptom}</p>
                    <p className="font-mono text-[11.5px] text-[#64748B]">
                      Created {formatIstTime(item.created_at_utc)}
                      {detToRec != null ? ` · detection_to_record_ms=${Math.round(detToRec)}ms` : ''}
                      {recToPop != null ? ` · record_to_popup_ms=${Math.round(recToPop)}ms` : ''}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <Link
                      to={`/incidents/${encodeURIComponent(item.incident_id)}`}
                      className="rounded-[8px] bg-[#1E3A5F] px-3 py-1.5 text-[12.5px] font-semibold text-white hover:bg-[#162C49]"
                    >
                      Open incident
                    </Link>
                    <button
                      type="button"
                      onClick={() => markRead(item.incident_id)}
                      className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[12.5px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
                    >
                      Mark read
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </Card>

      {/* Needs Decision / Review Inbox (16-notifications.png) */}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader
            title="Alerts needing review"
            subtitle="Open incidents and pending action proposals linked to their exact occurrence"
          />
          {loading ? (
            <LoadingSkeleton rows={3} />
          ) : openIncidents.length === 0 && pendingRecs.length === 0 ? (
            <EmptyState
              title="No pending review alerts"
              description="Active incidents and proposals awaiting Admin or Operator review appear here."
            />
          ) : (
            <div className="divide-y divide-[#F1F5F9] px-5 py-2 text-[13px]">
              {pendingRecs.slice(0, 4).map((rec) => (
                <div key={String(rec.recommendation_id)} className="flex flex-wrap items-center justify-between gap-2 py-3">
                  <div>
                    <p className="font-semibold text-[#0F172A]">
                      Approval review · {actionLabel(String(rec.action_id ?? ''))}
                    </p>
                    <p className="text-[12px] text-[#64748B]">
                      Status: {humanizeStatus(String(rec.status ?? 'PROPOSED'))}
                    </p>
                  </div>
                  <Link
                    to={`/remediation/${String(rec.incident_id ?? '')}`}
                    className="rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-1.5 text-[12.5px] font-semibold text-[#1E3A5F] hover:bg-[#F8FAFC]"
                  >
                    Review approval request
                  </Link>
                </div>
              ))}
              {openIncidents.slice(0, 5).map((inc) => (
                <div key={inc.incident_id} className="flex flex-wrap items-center justify-between gap-2 py-3">
                  <div>
                    <p className="font-semibold text-[#0F172A]">{incidentTitle(inc, apps)}</p>
                    <p className="text-[12px] text-[#64748B]">
                      {humanizeStatus(inc.status)} · {formatIstTime(inc.last_impact_utc || inc.created_at_utc)}
                    </p>
                  </div>
                  <Link
                    to={`/incidents/${inc.incident_id}`}
                    className="text-[12.5px] font-semibold text-[#1D4ED8] hover:underline"
                  >
                    Open incident ›
                  </Link>
                </div>
              ))}
            </div>
          )}
        </Card>

        <Card>
          <CardHeader
            title="What happens next"
            subtitle="Clear separation of review, delivery, and channel administration"
          />
          <div className="divide-y divide-[#F1F5F9] px-5 py-2 text-[13px]">
            <div className="py-3">
              <p className="font-semibold text-[#0F172A]">Open incident</p>
              <p className="text-[#475569]">Land on the affected occurrence with dated evidence and next checks.</p>
            </div>
            <div className="py-3">
              <p className="font-semibold text-[#0F172A]">Open approval</p>
              <p className="text-[#475569]">Review the exact scoped action, diff digest, and policy expiry before deciding.</p>
            </div>
            <div className="flex items-center justify-between py-3">
              <div>
                <p className="font-semibold text-[#0F172A]">Notification channels</p>
                <p className="text-[#475569]">Configure webhooks or check global safety controls in Settings.</p>
              </div>
              <Link to="/settings" className="text-[12.5px] font-semibold text-[#1D4ED8] hover:underline">
                Open Settings ›
              </Link>
            </div>
          </div>
        </Card>
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card>
          <CardHeader
            title="Notification channels"
            subtitle="Configured alert destinations (SSRF-validated HTTP/Slack/local targets)"
          />
          {loading ? (
            <div className="p-5">
              <LoadingSkeleton rows={3} />
            </div>
          ) : channels.length === 0 ? (
            <EmptyState
              title="No notification channels configured"
              description="Admins can register an alert destination below. Missing channels do not impair platform monitoring."
            />
          ) : (
            <div className="divide-y divide-[#F1F5F9] px-5 py-2">
              {channels.map((ch) => (
                <div key={String(ch.channel_id)} className="flex flex-wrap items-center justify-between gap-2 py-3 text-[13px]">
                  <div>
                    <div className="font-semibold text-[#0F172A]">
                      {readableIdentifier(String(ch.channel_id))}{' '}
                      <span className="font-mono text-[11.5px] font-normal text-[#64748B]">
                        ({String(ch.channel_type ?? 'WEBHOOK')} · {String(ch.tenant_id ?? 'tenant-default')})
                      </span>
                    </div>
                    <div className="font-mono text-[11.5px] text-[#64748B]">{String(ch.target_ref)}</div>
                  </div>
                  <StatusPill label={ch.enabled ? 'Enabled' : 'Disabled'} tone={ch.enabled ? 'healthy' : 'neutral'} />
                </div>
              ))}
            </div>
          )}

          {canAdmin ? (
            <form onSubmit={(e) => void handleAddChannel(e)} className="grid gap-2.5 border-t border-[#F1F5F9] p-4 sm:grid-cols-4">
              <input
                required
                aria-label="Channel ID"
                placeholder="channel-id"
                value={channelId}
                onChange={(e) => setChannelId(e.target.value)}
                className="rounded-[8px] border border-[#CBD5E1] px-2.5 py-1.5 font-mono text-[12px]"
              />
              <select
                aria-label="Channel type"
                value={channelType}
                onChange={(e) => setChannelType(e.target.value as 'WEBHOOK' | 'SLACK_WEBHOOK' | 'EMAIL_LOCAL')}
                className="rounded-[8px] border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-[12px]"
              >
                <option value="WEBHOOK">WEBHOOK</option>
                <option value="SLACK_WEBHOOK">SLACK_WEBHOOK</option>
                <option value="EMAIL_LOCAL">EMAIL_LOCAL</option>
              </select>
              <input
                required
                aria-label="Target URL or endpoint"
                placeholder="http://127.0.0.1:9099/hook"
                value={targetRef}
                onChange={(e) => setTargetRef(e.target.value)}
                className="rounded-[8px] border border-[#CBD5E1] px-2.5 py-1.5 font-mono text-[12px]"
              />
              <button
                type="submit"
                className="inline-flex items-center justify-center gap-1 rounded-[8px] bg-[#1E3A5F] px-3 py-1.5 text-[12px] font-semibold text-white hover:bg-[#162C49]"
              >
                <Bell className="h-3.5 w-3.5" aria-hidden="true" />
                Save Channel
              </button>
            </form>
          ) : (
            <div className="border-t border-[#F1F5F9] p-4">
              <ReadOnlyNotice requiredRole="ADMIN" />
            </div>
          )}
        </Card>

        <Card>
          <CardHeader
            title="Notification delivery ledger"
            subtitle="Actual delivery status, attempts, and failure reasons (failures are never hidden)"
          />
          {deliveries.length === 0 ? (
            <EmptyState
              title="No deliveries recorded yet"
              description="Incident open and recovery notifications queued in the outbox appear here with exact status."
            />
          ) : (
            <div className="divide-y divide-[#F1F5F9] px-5 py-2">
              {deliveries.map((d) => {
                const statusStr = String(d.status ?? 'PENDING');
                const failureReason = d.last_error || d.error_message || d.last_response;
                const isFailed = ['FAILED', 'DEAD_LETTER', 'ERROR'].includes(statusStr.toUpperCase());
                return (
                  <div key={String(d.delivery_id)} className="space-y-1.5 py-3 text-[13px]">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <span className="font-semibold text-[#0F172A]">
                          {d.event_type ? readableIdentifier(String(d.event_type).toLowerCase()) : 'Incident alert'}
                        </span>{' '}
                        <span className="text-[12px] text-[#64748B]">
                          → channel <span className="font-mono">{String(d.channel_id)}</span> · attempts:{' '}
                          {String(d.attempts ?? 0)}
                        </span>
                      </div>
                      <StatusPill label={humanizeStatus(statusStr)} tone={toneForStatus(statusStr)} />
                    </div>
                    <p className={`text-[12px] ${isFailed ? 'font-medium text-[#991B1B]' : 'text-[#64748B]'}`}>
                      {failureReason ? `Response / reason: ${String(failureReason)}` : 'Queued for delivery'}
                    </p>
                    <TechnicalDetails label="Technical Details (delivery record)">
                      <div className="space-y-0.5 font-mono text-[11px]">
                        <div>delivery_id: {String(d.delivery_id)}</div>
                        <div>created_at: {formatUtcTime(String(d.created_at_utc ?? ''))}</div>
                        {d.incident_id ? <div>incident_id: {String(d.incident_id)}</div> : null}
                      </div>
                    </TechnicalDetails>
                  </div>
                );
              })}
            </div>
          )}
        </Card>
      </div>

      <Card>
        <CardHeader
          title="AIOps platform component health (PLT-01)"
          subtitle="Internal platform services monitored separately from external alert channels"
        />
        {components.length === 0 ? (
          <EmptyState
            title="No active worker heartbeats"
            description="Platform services report live status, readiness, and processing phase here when running."
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13px]">
              <thead className="border-b border-[#E2E8F0] bg-[#F8FAFC] text-[11px] font-semibold uppercase tracking-[0.04em] text-[#64748B]">
                <tr>
                  <th className="px-4 py-2.5">Platform Component</th>
                  <th className="px-4 py-2.5">Health</th>
                  <th className="px-4 py-2.5">Readiness</th>
                  <th className="px-4 py-2.5">Current Phase</th>
                  <th className="px-4 py-2.5 text-right">Last Heartbeat</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#F1F5F9]">
                {components.map((c) => (
                  <tr key={String(c.service_name)} className="hover:bg-[#F8FAFC]">
                    <td className="px-4 py-2.5">
                      <div className="font-semibold text-[#0F172A]">{readableIdentifier(String(c.service_name))}</div>
                      <div className="font-mono text-[11px] text-[#64748B]">{String(c.service_name)}</div>
                    </td>
                    <td className="px-4 py-2.5">
                      <StatusPill label={humanizeStatus(String(c.status))} tone={toneForStatus(String(c.status))} />
                    </td>
                    <td className="px-4 py-2.5 text-[#334155]">{humanizeStatus(String(c.readiness_state ?? 'READY'))}</td>
                    <td className="px-4 py-2.5 text-[#475569]">{readableIdentifier(String(c.current_phase ?? 'IDLE').toLowerCase())}</td>
                    <td className="px-4 py-2.5 text-right font-mono text-[11.5px] text-[#64748B]">
                      {formatUtcTime(c.last_heartbeat_utc ? String(c.last_heartbeat_utc) : null)}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  );
};

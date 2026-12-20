import React, { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import {
  Card,
  CardHeader,
  EmptyState,
  ErrorBanner,
  LoadingSkeleton,
  NoteBanner,
  PageHeader,
  ReadOnlyNotice,
  SectionSubNav,
  StatusPill,
  TechnicalDetails,
  formatUtcTime,
  humanizeStatus,
  toneForStatus,
} from '../components/ui';
import { SETTINGS_SUBNAV } from '../components/ObservabilityFilterBar';
import { useAuth } from '../context/AuthContext';
import { applicationLabel, copy } from '../presentation';
import { api, ApiError } from '../services/api';
import type { AuditEventRecord, MonitoredAppRecord, PolicyDetailResponse, PolicyMode } from '../types/api';
import { auditActionLabel, POLICY_MODE_DETAILS, policyModeLabel, ROLE_DESCRIPTIONS } from './pagePresentation';

type SettingsSection = 'general' | 'policies' | 'users' | 'audit';

export const SettingsPage: React.FC = () => {
  const { user, canOperate, canAdmin, automationPaused, pauseAutomation, resumeAutomation } = useAuth();
  const [section, setSection] = useState<SettingsSection>('general');
  const [apps, setApps] = useState<MonitoredAppRecord[]>([]);
  const [selectedAppId, setSelectedAppId] = useState('seat-reservation');
  const [policyDetail, setPolicyDetail] = useState<PolicyDetailResponse | null>(null);
  const [auditEvents, setAuditEvents] = useState<AuditEventRecord[]>([]);
  const [users, setUsers] = useState<Array<{ user_id: string; username: string; role: string; is_active: boolean; created_at_utc?: string }>>([]);
  const [policyGens, setPolicyGens] = useState<Array<Record<string, unknown>>>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<unknown>(null);

  // Policy edit state
  const [mode, setMode] = useState<PolicyMode>('OBSERVE_ONLY');
  const [allowedTargets, setAllowedTargets] = useState('reservation-service, availability-service');
  const [cooldownSeconds, setCooldownSeconds] = useState(600);
  const [expiryHours, setExpiryHours] = useState(24);
  const [saving, setSaving] = useState(false);
  const [feedback, setFeedback] = useState<{ tone: 'healthy' | 'danger'; text: string } | null>(null);

  const loadSettings = useCallback(
    async (signal?: AbortSignal) => {
      setLoading(true);
      setError(null);
      try {
        const appList = await api.getApps(signal);
        setApps(appList);
        const appId = appList.some((a) => a.app_id === selectedAppId)
          ? selectedAppId
          : appList[0]?.app_id ?? 'seat-reservation';
        setSelectedAppId(appId);

        if (appList.length > 0) {
          const pol = await api.getPolicy(appId, signal).catch(() => null);
          setPolicyDetail(pol);
          if (pol?.active_policy) {
            setMode(pol.active_policy.mode);
            setAllowedTargets(pol.active_policy.allowed_targets.join(', '));
            setCooldownSeconds(pol.active_policy.cooldown_seconds);
          }
        }

        const safety = await api.getSafetyStatus(signal).catch(() => null);
        if (safety?.policy_generations) {
          setPolicyGens(safety.policy_generations);
        }

        if (canAdmin) {
          const [evList, usrRes] = await Promise.all([
            api.getAuditEvents(50, signal).catch(() => []),
            api.getGovernanceUsers(signal).catch(() => ({ users: [] })),
          ]);
          setAuditEvents(evList);
          setUsers(usrRes.users ?? []);
        }
      } catch (err) {
        if (!(err instanceof DOMException && err.name === 'AbortError')) {
          setError(err);
        }
      } finally {
        setLoading(false);
      }
    },
    [selectedAppId, canAdmin],
  );

  useEffect(() => {
    const controller = new AbortController();
    void loadSettings(controller.signal);
    return () => controller.abort();
  }, [loadSettings]);

  async function handleSavePolicy(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setFeedback(null);
    try {
      const expiresAt = new Date(Date.now() + expiryHours * 3600 * 1000).toISOString();
      await api.updatePolicy(selectedAppId, {
        mode,
        allowed_targets: allowedTargets
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean),
        allowed_actions: ['RESTORE_POOL_PROFILE', 'ROLLBACK_IMAGE_DIGEST', 'CONTROLLED_ROLLING_RESTART'],
        cooldown_seconds: cooldownSeconds,
        expires_at_utc: expiresAt,
      });
      setFeedback({
        tone: 'healthy',
        text: `Updated automation policy for ${applicationLabel(selectedAppId, apps)} (${policyModeLabel(mode)}).`,
      });
      await loadSettings();
    } catch (err) {
      setFeedback({
        tone: 'danger',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Failed to update remediation policy.',
      });
    } finally {
      setSaving(false);
    }
  }

  async function handleKillToggle() {
    setFeedback(null);
    try {
      if (automationPaused) {
        await resumeAutomation('Admin resumed automation from Settings');
        setFeedback({ tone: 'healthy', text: 'Global automation resumed (BR-18).' });
      } else {
        await pauseAutomation('Emergency stop activated from Settings');
        setFeedback({ tone: 'healthy', text: 'Global emergency kill switch activated (BR-18).' });
      }
    } catch (err) {
      setFeedback({
        tone: 'danger',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Failed to update emergency stop.',
      });
    }
  }

  async function handleAppKillSwitch(appId: string, nextPaused: boolean) {
    setFeedback(null);
    try {
      await api.setSafetyKillSwitch({
        scope_type: 'APPLICATION',
        scope_id: appId,
        kill_switch: nextPaused,
        reason: `Admin ${nextPaused ? 'enabled' : 'cleared'} scoped kill switch for ${appId}`,
      });
      setFeedback({
        tone: 'healthy',
        text: `Scoped kill switch for ${applicationLabel(appId, apps)} set to ${nextPaused ? 'Paused' : 'Active'}.`,
      });
      await loadSettings();
    } catch (err) {
      setFeedback({
        tone: 'danger',
        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Failed to update scoped kill switch.',
      });
    }
  }

  const currentRoleInfo = ROLE_DESCRIPTIONS.find((r) => r.role === (user?.role ?? 'VIEWER'));

  return (
    <div className="space-y-5">
      <SectionSubNav items={SETTINGS_SUBNAV} label="Settings section navigation" />
      <PageHeader
        title="Settings & access"
        subtitle="Manage roles, safety posture, automation policies, and audit history."
        actions={
          <button
            type="button"
            onClick={() => void loadSettings()}
            className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} aria-hidden="true" />
            Refresh
          </button>
        }
      />

      <NoteBanner>
        Pause automated repairs without stopping monitoring. Review active policy mode, target scope, and consequences before any change.
      </NoteBanner>

      {error ? <ErrorBanner error={error} onRetry={() => void loadSettings()} /> : null}
      {feedback ? (
        <div
          role="status"
          className={`rounded-[10px] border px-4 py-3 text-[13px] ${
            feedback.tone === 'healthy'
              ? 'border-[#BBF7D0] bg-[#F0FDF4] text-[#166534]'
              : 'border-[#FECACA] bg-[#FEF2F2] text-[#991B1B]'
          }`}
        >
          {feedback.text}
        </div>
      ) : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <Card className="h-fit xl:col-span-3">
          <CardHeader title="Administration" />
          <nav className="p-2" aria-label="Settings sections">
            {(
              [
                { id: 'general', label: 'Safety & Emergency Stop' },
                { id: 'policies', label: 'Automation Policies' },
                { id: 'users', label: 'Account Roles & Users' },
                { id: 'audit', label: 'Audit History' },
              ] as const
            ).map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => setSection(item.id)}
                className={`block w-full rounded-[8px] px-3 py-2.5 text-left text-[13.5px] font-medium transition-colors ${
                  section === item.id
                    ? 'bg-[#E0ECFF] text-[#1E3A5F]'
                    : 'text-[#334155] hover:bg-[#F8FAFC] hover:text-[#0F172A]'
                }`}
              >
                {item.label}
              </button>
            ))}
          </nav>
        </Card>

        <div className="xl:col-span-9">
          {section === 'general' ? (
            <Card>
              <CardHeader
                title="Safety posture & emergency controls"
                subtitle="How the platform keeps cluster changes guarded and reversible"
              />
              <div className="divide-y divide-[#F1F5F9] px-5 py-2">
                <div className="flex flex-wrap items-center justify-between gap-4 py-4">
                  <div>
                    <p className="text-[14px] font-semibold text-[#0F172A]">Monitored applications</p>
                    <p className="text-[12.5px] text-[#64748B]">
                      Registered workloads tracked across metrics, logs, and traces.
                    </p>
                  </div>
                  <span className="text-[13px] font-medium text-[#0F172A]">
                    {error
                      ? 'Unknown (API offline)'
                      : apps.length > 0
                        ? apps.map((a) => `${a.display_name || a.app_id}`).join(', ')
                        : 'None registered'}
                  </span>
                </div>

                <div className="flex flex-wrap items-start justify-between gap-4 py-4">
                  <div className="max-w-xl">
                    <p className="text-[14px] font-semibold text-[#0F172A]">Your current account &amp; role</p>
                    <p className="text-[12.5px] text-[#64748B]">
                      {currentRoleInfo?.summary} {currentRoleInfo?.restricted}
                    </p>
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[13px] text-[#334155]">{user?.username}</span>
                    <StatusPill label={user?.role ?? 'VIEWER'} tone="info" />
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-4 py-4">
                  <div>
                    <p className="text-[14px] font-semibold text-[#0F172A]">Telemetry &amp; evidence retention</p>
                    <p className="text-[12.5px] text-[#64748B]">
                      Raw Prometheus, Loki, and Tempo telemetry expires after 24 hours; incident records and saved
                      evidence bundles stay for 30 days.
                    </p>
                  </div>
                  <StatusPill label="24h raw · 30d saved evidence" tone="neutral" />
                </div>

                <div className="flex flex-wrap items-center justify-between gap-4 py-4">
                  <div>
                    <p className="text-[14px] font-semibold text-[#0F172A]">Global emergency stop</p>
                    <p className="text-[12.5px] text-[#64748B]">
                      Operators and Admins can pause automation immediately; only an Admin can resume it (BR-18).
                    </p>
                  </div>
                  {canOperate ? (
                    <button
                      type="button"
                      disabled={automationPaused && !canAdmin}
                      onClick={() => void handleKillToggle()}
                      className={`rounded-[8px] border px-3.5 py-2 text-[13px] font-semibold disabled:opacity-50 ${
                        automationPaused
                          ? 'border-[#BBF7D0] bg-[#DCFCE7] text-[#166534]'
                          : 'border-[#FCA5A5] bg-[#FEF2F2] text-[#991B1B] hover:bg-[#FEE2E2]'
                      }`}
                    >
                      {automationPaused
                        ? canAdmin
                          ? 'Resume automation'
                          : 'Paused (ADMIN required to resume)'
                        : 'Pause automation'}
                    </button>
                  ) : (
                    <ReadOnlyNotice requiredRole="OPERATOR" />
                  )}
                </div>

                <div className="space-y-2 py-4">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <p className="text-[14px] font-semibold text-[#0F172A]">Per-application safety switches</p>
                      <p className="text-[12.5px] text-[#64748B]">
                        Pause or isolate a single application independently (Admin only).
                      </p>
                    </div>
                    <StatusPill label={copy.dispatchDisabled} tone="warning" />
                  </div>
                  <div className="space-y-2 pt-1">
                    {apps.map((a) => {
                      const pg = policyGens.find(
                        (g) => String(g.scope_type) === 'APPLICATION' && String(g.scope_id) === a.app_id,
                      );
                      const isPaused = Boolean(pg?.kill_switch);
                      return (
                        <div
                          key={a.app_id}
                          className="flex flex-wrap items-center justify-between gap-2 rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] px-3.5 py-2.5 text-[13px]"
                        >
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="font-semibold text-[#0F172A]">{applicationLabel(a.app_id, apps)}</span>
                            <span className="font-mono text-[11.5px] text-[#64748B]">({a.app_id})</span>
                            <StatusPill
                              label={isPaused ? 'Application Paused' : 'Monitoring Active'}
                              tone={isPaused ? 'danger' : 'healthy'}
                            />
                            {pg?.generation ? (
                              <span className="font-mono text-[11.5px] text-[#64748B]">
                                policy gen {String(pg.generation)}
                              </span>
                            ) : null}
                          </div>
                          {canAdmin ? (
                            <button
                              type="button"
                              onClick={() => void handleAppKillSwitch(a.app_id, !isPaused)}
                              className="rounded-[6px] border border-[#CBD5E1] bg-white px-2.5 py-1 text-[12px] font-medium text-[#334155] hover:bg-[#F1F5F9]"
                            >
                              {isPaused ? 'Clear scoped pause' : 'Pause application'}
                            </button>
                          ) : (
                            <span className="text-[12px] text-[#64748B]">Admin required</span>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              </div>
            </Card>
          ) : null}

          {section === 'users' ? (
            <div className="space-y-4">
              <Card>
                <CardHeader
                  title="Role permission model"
                  subtitle="Server-enforced RBAC rules governing read access, incident triage, and configuration"
                />
                <div className="grid gap-3 p-5 md:grid-cols-3">
                  {ROLE_DESCRIPTIONS.map((item) => (
                    <div key={item.role} className="rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3.5 text-[12.5px]">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-semibold text-[#0F172A]">{item.title}</span>
                        <StatusPill label={item.role} tone="info" />
                      </div>
                      <p className="mt-2 text-[#334155]">
                        <strong>Allowed:</strong> {item.allowed}
                      </p>
                      <p className="mt-1 text-[#64748B]">
                        <strong>Restricted:</strong> {item.restricted}
                      </p>
                    </div>
                  ))}
                </div>
              </Card>

              <Card>
                <CardHeader
                  title="Registered user accounts"
                  subtitle="Manage active accounts and role assignments (Admin only)"
                />
                {!canAdmin ? (
                  <div className="p-5">
                    <ReadOnlyNotice requiredRole="ADMIN" />
                  </div>
                ) : users.length === 0 ? (
                  <EmptyState title="No users returned" description="Verify operations-api governance endpoint availability." />
                ) : (
                  <div className="overflow-x-auto">
                    <table className="w-full text-left text-[13px]">
                      <thead>
                        <tr className="border-b border-[#E2E8F0] text-[12px] font-medium text-[#64748B]">
                          <th className="px-4 py-2.5">Username</th>
                          <th className="px-3 py-2.5">Role</th>
                          <th className="px-3 py-2.5">Status</th>
                          <th className="px-3 py-2.5">Actions</th>
                          <th className="px-4 py-2.5 text-right">Created</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-[#F1F5F9]">
                        {users.map((u) => (
                          <tr key={u.user_id} className="hover:bg-[#F8FAFC]">
                            <td className="px-4 py-2.5 font-mono font-medium text-[#0F172A]">{u.username}</td>
                            <td className="px-3 py-2.5">
                              <StatusPill label={u.role} tone="info" />
                            </td>
                            <td className="px-3 py-2.5">
                              <StatusPill label={u.is_active ? 'Active' : 'Disabled'} tone={u.is_active ? 'healthy' : 'danger'} />
                            </td>
                            <td className="px-3 py-2.5">
                              <div className="flex items-center gap-2">
                                <select
                                  aria-label={`Role for ${u.username}`}
                                  value={u.role}
                                  onChange={async (e) => {
                                    const nextRole = e.target.value as 'VIEWER' | 'OPERATOR' | 'ADMIN';
                                    setFeedback(null);
                                    try {
                                      await api.updateGovernanceUser(u.user_id, { role: nextRole });
                                      setFeedback({ tone: 'healthy', text: `Updated ${u.username} role to ${nextRole}.` });
                                      await loadSettings();
                                    } catch (err) {
                                      setFeedback({
                                        tone: 'danger',
                                        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'Role update failed.',
                                      });
                                    }
                                  }}
                                  className="rounded-[6px] border border-[#CBD5E1] bg-white px-2 py-1 text-[12px]"
                                >
                                  <option value="VIEWER">VIEWER</option>
                                  <option value="OPERATOR">OPERATOR</option>
                                  <option value="ADMIN">ADMIN</option>
                                </select>
                                <button
                                  type="button"
                                  onClick={async () => {
                                    setFeedback(null);
                                    try {
                                      await api.updateGovernanceUser(u.user_id, { is_active: !u.is_active });
                                      setFeedback({ tone: 'healthy', text: `${u.username} is now ${!u.is_active ? 'Active' : 'Disabled'}.` });
                                      await loadSettings();
                                    } catch (err) {
                                      setFeedback({
                                        tone: 'danger',
                                        text: err instanceof ApiError ? `${err.code}: ${err.message}` : 'User status update failed.',
                                      });
                                    }
                                  }}
                                  className="rounded-[6px] border border-[#CBD5E1] bg-white px-2 py-1 text-[12px] font-medium text-[#334155] hover:bg-[#F1F5F9]"
                                >
                                  {u.is_active ? 'Disable' : 'Enable'}
                                </button>
                              </div>
                            </td>
                            <td className="px-4 py-2.5 text-right font-mono text-[11.5px] text-[#64748B]">
                              {u.created_at_utc ? formatUtcTime(u.created_at_utc) : '—'}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}
              </Card>
            </div>
          ) : null}

          {section === 'policies' ? (
            <Card>
              <CardHeader
                title="Automation policy governance"
                subtitle="Set per-application automation boundaries, allowlisted target workloads, and expiry limits"
                right={
                  policyDetail?.active_policy ? (
                    <StatusPill
                      label={`v${policyDetail.active_policy.version} · ${policyModeLabel(
                        policyDetail.active_policy.effective_mode || policyDetail.active_policy.mode,
                      )}`}
                      tone={policyDetail.active_policy.is_expired ? 'warning' : 'info'}
                    />
                  ) : null
                }
              />
              {loading ? (
                <LoadingSkeleton rows={4} />
              ) : (
                <form onSubmit={(e) => void handleSavePolicy(e)} className="space-y-4 p-5">
                  {!canAdmin ? <ReadOnlyNotice requiredRole="ADMIN" /> : null}

                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <div>
                      <label htmlFor="policy-app-select" className="block text-[13px] font-medium text-[#334155]">
                        Application
                      </label>
                      <select
                        id="policy-app-select"
                        value={selectedAppId}
                        onChange={(e) => setSelectedAppId(e.target.value)}
                        className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13.5px]"
                      >
                        {apps.length > 0 ? (
                          apps.map((a) => (
                            <option key={a.app_id} value={a.app_id}>
                              {applicationLabel(a.app_id, apps)} ({a.namespace})
                            </option>
                          ))
                        ) : (
                          <option value="seat-reservation">Seat Reservation</option>
                        )}
                      </select>
                    </div>

                    <div>
                      <label htmlFor="policy-mode-select" className="block text-[13px] font-medium text-[#334155]">
                        Automation mode
                      </label>
                      <select
                        id="policy-mode-select"
                        disabled={!canAdmin}
                        value={mode}
                        onChange={(e) => setMode(e.target.value as PolicyMode)}
                        className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] bg-white px-3 py-2 text-[13.5px] disabled:bg-[#F8FAFC]"
                      >
                        <option value="OBSERVE_ONLY">Monitor Only (OBSERVE_ONLY · default safe)</option>
                        <option value="RECOMMEND">Recommend Only (RECOMMEND)</option>
                        <option value="HUMAN_APPROVAL">Human Approval Required (HUMAN_APPROVAL)</option>
                        <option value="AUTO_POLICY">Policy-Controlled Automation (AUTO_POLICY)</option>
                      </select>
                      <p className="mt-1 text-[12px] text-[#64748B]">{POLICY_MODE_DETAILS[mode]?.description}</p>
                    </div>
                  </div>

                  <div>
                    <label htmlFor="policy-targets-input" className="block text-[13px] font-medium text-[#334155]">
                      Allowlisted target workloads (comma-separated)
                    </label>
                    <input
                      id="policy-targets-input"
                      disabled={!canAdmin}
                      value={allowedTargets}
                      onChange={(e) => setAllowedTargets(e.target.value)}
                      className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-2 font-mono text-[13px] disabled:bg-[#F8FAFC]"
                    />
                  </div>

                  <div className="grid grid-cols-1 gap-4 sm:grid-cols-2">
                    <div>
                      <label htmlFor="policy-cooldown-input" className="block text-[13px] font-medium text-[#334155]">
                        Cooldown (seconds)
                      </label>
                      <input
                        id="policy-cooldown-input"
                        type="number"
                        min={60}
                        max={86400}
                        disabled={!canAdmin}
                        value={cooldownSeconds}
                        onChange={(e) => setCooldownSeconds(Number(e.target.value))}
                        className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-2 font-mono text-[13px] disabled:bg-[#F8FAFC]"
                      />
                    </div>
                    <div>
                      <label htmlFor="policy-expiry-input" className="block text-[13px] font-medium text-[#334155]">
                        Policy expiry horizon (hours)
                      </label>
                      <input
                        id="policy-expiry-input"
                        type="number"
                        min={1}
                        max={720}
                        disabled={!canAdmin}
                        value={expiryHours}
                        onChange={(e) => setExpiryHours(Number(e.target.value))}
                        className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-2 font-mono text-[13px] disabled:bg-[#F8FAFC]"
                      />
                    </div>
                  </div>

                  {policyDetail?.active_policy?.expires_at_utc ? (
                    <p className="text-[12.5px] text-[#64748B]">
                      Current active policy expires:{' '}
                      <span className="font-mono text-[#0F172A]">
                        {formatUtcTime(policyDetail.active_policy.expires_at_utc)}
                      </span>
                    </p>
                  ) : null}

                  {canAdmin ? (
                    <button
                      type="submit"
                      disabled={saving}
                      className="rounded-[8px] bg-[#1E3A5F] px-4 py-2 text-[13px] font-semibold text-white hover:bg-[#162C49] disabled:opacity-50"
                    >
                      {saving ? 'Saving versioned policy…' : 'Save policy version'}
                    </button>
                  ) : null}
                </form>
              )}
            </Card>
          ) : null}

          {section === 'audit' ? (
            <Card>
              <CardHeader
                title="Immutable audit history"
                subtitle="Readable record of sign-ins, triage actions, and policy changes (Admin only · BR-22)"
              />
              {!canAdmin ? (
                <div className="p-5">
                  <ReadOnlyNotice requiredRole="ADMIN" />
                  <p className="mt-2 text-[13px] text-[#64748B]">
                    Audit log access via GET /api/v1/audit-events requires the ADMIN role.
                  </p>
                </div>
              ) : auditEvents.length === 0 ? (
                <EmptyState title="No audit events found" description="Authentication and operational mutations appear here." />
              ) : (
                <div className="divide-y divide-[#F1F5F9]">
                  {auditEvents.map((ev) => (
                    <div key={ev.audit_id} className="space-y-2 px-5 py-3.5 hover:bg-[#F8FAFC]">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <p className="text-[13.5px] font-semibold text-[#0F172A]">{auditActionLabel(ev.action)}</p>
                          <p className="text-[12px] text-[#64748B]">
                            Actor role: <span className="font-medium text-[#334155]">{ev.actor_role}</span> · Target:{' '}
                            <span className="font-mono">{ev.target_type}:{ev.target_id}</span> ·{' '}
                            {formatUtcTime(ev.created_at_utc)}
                          </p>
                        </div>
                        <StatusPill label={humanizeStatus(ev.outcome)} tone={toneForStatus(ev.outcome)} />
                      </div>
                      <TechnicalDetails label="Technical Details (audit record)">
                        <div className="space-y-1 font-mono text-[11.5px]">
                          <div>audit_id: {String(ev.audit_id)} | action: {ev.action}</div>
                          <div>actor_id: {ev.actor_id} | request_id: {ev.request_id}</div>
                          {ev.metadata_json && Object.keys(ev.metadata_json).length > 0 ? (
                            <pre className="mt-1 overflow-x-auto rounded bg-white p-2 text-[#334155]">
                              {JSON.stringify(ev.metadata_json, null, 2)}
                            </pre>
                          ) : null}
                        </div>
                      </TechnicalDetails>
                    </div>
                  ))}
                </div>
              )}
            </Card>
          ) : null}
        </div>
      </div>
    </div>
  );
};

import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Link, NavLink, Outlet, useLocation, useNavigate } from 'react-router-dom';
import {
  Activity,
  AlertTriangle,
  Bell,
  Boxes,
  ChevronRight,
  History,
  Layers,
  LayoutGrid,
  LogOut,
  Menu,
  OctagonAlert,
  Play,
  Search,
  Settings,
  ShieldAlert,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { useApplicationNames } from '../context/useApplicationNames';
import { applicationLabel, incidentTitle } from '../presentation';
import { api, ApiError } from '../services/api';
import type { IncidentRecord } from '../types/api';
import {
  LiveIncidentToastHost,
  clearInboxSessionState,
  useGlobalIncidentNotifications,
} from './IncidentVisibility';
import { SeverityBadge, formatIstTime } from './ui';

interface PrimaryNavItem {
  label: string;
  to: string;
  icon: React.FC<{ className?: string }>;
  isActivePath: (path: string) => boolean;
}

const PRIMARY_NAV: PrimaryNavItem[] = [
  {
    label: 'Overview',
    to: '/',
    icon: LayoutGrid,
    isActivePath: (p) => p === '/' || p === '/notifications',
  },
  {
    label: 'Incidents',
    to: '/incidents',
    icon: AlertTriangle,
    isActivePath: (p) =>
      p.startsWith('/incidents') || p.startsWith('/rca') || p.startsWith('/investigation') || p.startsWith('/remediation'),
  },
  {
    label: 'Applications',
    to: '/applications',
    icon: Layers,
    isActivePath: (p) => p.startsWith('/applications') || p === '/topology' || p === '/infrastructure',
  },
  {
    label: 'Observability',
    to: '/metrics',
    icon: Activity,
    isActivePath: (p) => p === '/metrics' || p === '/capacity' || p === '/logs' || p === '/traces',
  },
  {
    label: 'Recovery History',
    to: '/history',
    icon: History,
    isActivePath: (p) => p.startsWith('/history'),
  },
  {
    label: 'Settings',
    to: '/settings',
    icon: Settings,
    isActivePath: (p) => p === '/settings' || p === '/intelligence' || p === '/knowledge' || p === '/evaluation',
  },
];

const QUICK_ROUTES: Array<{ label: string; to: string; group: string }> = [
  { label: 'Overview', to: '/', group: 'OVERVIEW' },
  { label: 'Notifications', to: '/notifications', group: 'OVERVIEW' },
  { label: 'Incident Inbox', to: '/incidents', group: 'INCIDENTS' },
  { label: 'Root Cause & Evidence', to: '/rca', group: 'INCIDENTS' },
  { label: 'AI Investigation', to: '/investigation', group: 'INCIDENTS' },
  { label: 'Review Proposed Action', to: '/remediation', group: 'INCIDENTS' },
  { label: 'Applications', to: '/applications', group: 'APPLICATIONS' },
  { label: 'Service Map', to: '/topology', group: 'APPLICATIONS' },
  { label: 'Kubernetes Health', to: '/infrastructure', group: 'APPLICATIONS' },
  { label: 'Performance', to: '/metrics', group: 'OBSERVABILITY' },
  { label: 'Resource Usage', to: '/capacity', group: 'OBSERVABILITY' },
  { label: 'Application Logs', to: '/logs', group: 'OBSERVABILITY' },
  { label: 'Distributed Traces', to: '/traces', group: 'OBSERVABILITY' },
  { label: 'Recovery History', to: '/history', group: 'RECOVERY HISTORY' },
  { label: 'Settings & Access', to: '/settings', group: 'SETTINGS' },
  { label: 'Models & Assistants', to: '/intelligence', group: 'SETTINGS' },
  { label: 'Runbook Library', to: '/knowledge', group: 'SETTINGS' },
  { label: 'Evaluation', to: '/evaluation', group: 'SETTINGS' },
];

const BREADCRUMB_SECTIONS: Array<{ match: (path: string) => boolean; section: string }> = [
  { match: (p) => p === '/' || p === '/notifications', section: 'OVERVIEW' },
  {
    match: (p) =>
      p.startsWith('/incidents') || p.startsWith('/rca') || p.startsWith('/investigation') || p.startsWith('/remediation'),
    section: 'INCIDENTS',
  },
  { match: (p) => p.startsWith('/applications') || p === '/topology' || p === '/infrastructure', section: 'APPLICATIONS' },
  { match: (p) => p === '/metrics' || p === '/capacity' || p === '/logs' || p === '/traces', section: 'OBSERVABILITY' },
  { match: (p) => p.startsWith('/history'), section: 'RECOVERY HISTORY' },
  { match: (p) => p === '/settings' || p === '/intelligence' || p === '/knowledge' || p === '/evaluation', section: 'SETTINGS' },
];

export const AppShell: React.FC = () => {
  const { user, canOperate, canAdmin, automationPaused, pauseAutomation, resumeAutomation, logout, backendReachable } =
    useAuth();
  const apps = useApplicationNames();
  const location = useLocation();
  const navigate = useNavigate();

  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [searchOpen, setSearchOpen] = useState(false);
  const [searchQuery, setSearchQuery] = useState('');
  const [searchIncidents, setSearchIncidents] = useState<IncidentRecord[]>([]);
  const [killModalOpen, setKillModalOpen] = useState(false);
  const [killReason, setKillReason] = useState('');
  const [killError, setKillError] = useState<string | null>(null);
  const [killSubmitting, setKillSubmitting] = useState(false);
  const [bellOpen, setBellOpen] = useState(false);
  const bellRef = useRef<HTMLDivElement | null>(null);

  const userInboxKey = user ? (user.user_id || user.username) : null;
  const {
    unreadEntries,
    unreadCount,
    activeToast,
    dismissToast,
    markRead,
    markAllRead,
  } = useGlobalIncidentNotifications(userInboxKey, Boolean(user));

  const breadcrumbSection = useMemo(() => {
    const found = BREADCRUMB_SECTIONS.find((r) => r.match(location.pathname));
    return found ? found.section : 'OPERATIONS';
  }, [location.pathname]);

  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setSearchOpen((prev) => !prev);
      } else if (e.key === 'Escape') {
        setSearchOpen(false);
        setKillModalOpen(false);
        setBellOpen(false);
      }
    };
    const handleOutsideClick = (e: MouseEvent) => {
      if (bellRef.current && !bellRef.current.contains(e.target as Node)) {
        setBellOpen(false);
      }
    };
    window.addEventListener('keydown', handleKeyDown);
    window.addEventListener('mousedown', handleOutsideClick);
    return () => {
      window.removeEventListener('keydown', handleKeyDown);
      window.removeEventListener('mousedown', handleOutsideClick);
    };
  }, []);

  useEffect(() => {
    if (!searchOpen) return;
    const controller = new AbortController();
    void api
      .getIncidents({ limit: 20 }, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) setSearchIncidents(res.items ?? []);
      })
      .catch(() => {
        if (!controller.signal.aborted) setSearchIncidents([]);
      });
    return () => controller.abort();
  }, [searchOpen]);

  const filteredApps = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return apps.slice(0, 4);
    return apps.filter(
      (a) => a.app_id.toLowerCase().includes(q) || a.display_name.toLowerCase().includes(q) || a.namespace.toLowerCase().includes(q),
    );
  }, [apps, searchQuery]);

  const filteredIncidents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return searchIncidents.slice(0, 5);
    return searchIncidents.filter((inc) =>
      [incidentTitle(inc, apps), inc.incident_id, inc.app_id, inc.trigger_symptom, inc.affected_service]
        .some((v) => v?.toLowerCase().includes(q)),
    );
  }, [apps, searchIncidents, searchQuery]);

  const filteredRoutes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    if (!q) return QUICK_ROUTES;
    return QUICK_ROUTES.filter(
      (r) => r.label.toLowerCase().includes(q) || r.group.toLowerCase().includes(q) || r.to.includes(q),
    );
  }, [searchQuery]);

  const roleLabel = user?.role === 'ADMIN' ? 'Admin view' : user?.role === 'OPERATOR' ? 'Operator view' : 'Viewer view';

  async function handleToggleKillSwitch(e: React.FormEvent) {
    e.preventDefault();
    setKillError(null);
    setKillSubmitting(true);
    try {
      const reason =
        killReason.trim() || (automationPaused ? 'Operator-verified safe resume' : 'Operator paused automated repairs');
      if (automationPaused) {
        await resumeAutomation(reason);
      } else {
        await pauseAutomation(reason);
      }
      setKillModalOpen(false);
      setKillReason('');
    } catch (err) {
      setKillError(err instanceof ApiError ? `${err.code}: ${err.message}` : 'Failed to update automation control.');
    } finally {
      setKillSubmitting(false);
    }
  }

  async function handleLogout() {
    clearInboxSessionState(userInboxKey);
    await logout();
    navigate('/login', { replace: true });
  }

  const sidebarContent = (
    <div className="flex h-full flex-col justify-between bg-[#EFF4FB] border-r border-[#E2E8F0]">
      <nav className="flex-1 overflow-y-auto px-3 py-4" aria-label="Primary navigation">
        <ul className="space-y-1">
          {PRIMARY_NAV.map((item) => {
            const Icon = item.icon;
            const active = item.isActivePath(location.pathname);
            return (
              <li key={item.to}>
                <NavLink
                  to={item.to}
                  end={item.to === '/'}
                  onClick={() => setMobileMenuOpen(false)}
                  className={`group relative flex items-center gap-2.5 rounded-[10px] px-3 py-2.5 text-[14px] transition-colors ${
                    active
                      ? 'bg-[#DBEAFE] font-semibold text-[#1E3A5F]'
                      : 'font-medium text-[#334155] hover:bg-[#E2E8F0]/70 hover:text-[#0F172A]'
                  }`}
                >
                  <Icon
                    className={`h-4 w-4 shrink-0 ${
                      active ? 'text-[#1E3A5F]' : 'text-[#64748B] group-hover:text-[#334155]'
                    }`}
                  />
                  <span className="truncate">{item.label}</span>
                </NavLink>
              </li>
            );
          })}
          <li><NavLink to={/^\/incidents\/[^/]+$/.test(location.pathname) ? location.pathname + '#ask-ai' : '/incidents?ask=1'} onClick={() => setMobileMenuOpen(false)} className="block rounded-lg border border-blue-200 bg-white px-3 py-2.5 text-sm font-semibold text-blue-800 hover:bg-blue-50">Ask AI</NavLink></li>
        </ul>
      </nav>

      {/* Bottom local-lab monitoring posture */}
      <div className="border-t border-[#DBE4F0] px-4 py-3.5">
        <p className="text-[10.5px] font-semibold uppercase tracking-[0.06em] text-[#64748B]">LOCAL LAB</p>
        <div className="mt-1 flex items-center gap-1.5">
          <span
            className={`h-2 w-2 shrink-0 rounded-full ${backendReachable ? 'bg-[#16A34A]' : 'bg-[#DC2626]'}`}
            aria-hidden="true"
          />
          <span className="text-[12.5px] font-semibold text-[#166534]">
            {backendReachable ? 'Monitoring stays on' : 'API disconnected'}
          </span>
        </div>
        <p className="mt-0.5 text-[11.5px] text-[#64748B]">
          {backendReachable ? 'when repairs are paused.' : 'Cluster inventory unknown.'}
        </p>
      </div>
    </div>
  );

  return (
    <div className="flex min-h-screen flex-col bg-[#F8FAFC] text-[#0F172A]">
      {/* Top Navy Header Bar matching 20-screen reference */}
      <header className="sticky top-0 z-30 flex h-[56px] w-full items-center justify-between gap-2 bg-[#0F2744] px-3 text-white shadow-sm lg:px-5">
        <div className="flex min-w-0 items-center gap-2.5">
          <button
            type="button"
            aria-label="Open navigation menu"
            onClick={() => setMobileMenuOpen(true)}
            className="rounded-[8px] border border-white/20 p-1.5 text-white hover:bg-white/10 lg:hidden"
          >
            <Menu className="h-4 w-4" />
          </button>

          <NavLink to="/" className="flex items-center gap-2.5 pr-2">
            <div className="flex h-8 w-8 shrink-0 items-center justify-center rounded-[8px] bg-[#1D4ED8] text-[12px] font-bold tracking-tight text-white">
              AO
            </div>
            <div className="hidden leading-tight sm:block">
              <div className="text-[14.5px] font-bold tracking-[-0.01em] text-white">AIOps</div>
              <div className="text-[9.5px] font-semibold uppercase tracking-[0.08em] text-[#94A3B8]">
                CLOUD OPERATIONS
              </div>
            </div>
          </NavLink>

          <span className="hidden items-center gap-1.5 rounded-[8px] border border-white/15 bg-[#1B3759] px-2.5 py-1 text-[11px] font-semibold uppercase tracking-[0.04em] text-[#E2E8F0] md:inline-flex">
            <span
              className={`h-2 w-2 rounded-full ${backendReachable ? 'bg-[#22C55E]' : 'bg-[#EF4444]'}`}
              aria-hidden="true"
            />
            {backendReachable ? 'TEST ENVIRONMENT' : 'OFFLINE'}
          </span>

          <button
            type="button"
            onClick={() => setSearchOpen(true)}
            aria-label="Search apps or incidents"
            className="hidden items-center justify-between gap-4 rounded-[8px] border border-white/15 bg-[#173252] px-3 py-1.5 text-[12.5px] text-[#CBD5E1] hover:border-white/30 hover:text-white lg:inline-flex lg:w-[240px]"
          >
            <span className="inline-flex items-center gap-2 truncate">
              <Search className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
              <span className="truncate">Search apps or incidents</span>
            </span>
            <kbd className="rounded border border-white/20 bg-[#0F2744] px-1.5 py-0.5 font-mono text-[10px] text-[#94A3B8]">
              Ctrl K
            </kbd>
          </button>
        </div>

        <div className="flex shrink-0 items-center gap-2">
          <div ref={bellRef} className="relative flex items-center gap-1.5">
            <button
              type="button"
              aria-label={`Unread incident alerts (${unreadCount})`}
              aria-expanded={bellOpen}
              onClick={() => setBellOpen((prev) => !prev)}
              className="relative inline-flex items-center gap-1.5 rounded-[8px] border border-white/15 bg-[#1B3759] px-2.5 py-1.5 text-[12px] font-semibold text-[#E2E8F0] hover:bg-[#23456E]"
            >
              <Bell className="h-3.5 w-3.5" aria-hidden="true" />
              {unreadCount > 0 ? (
                <span className="inline-flex min-w-[18px] items-center justify-center rounded-full bg-[#DC2626] px-1.5 py-0.2 text-[10.5px] font-bold text-white tabular-nums">
                  {unreadCount}
                </span>
              ) : (
                <span className="text-[11px] text-[#CBD5E1] tabular-nums">0</span>
              )}
            </button>

            <nav aria-label="Workspace utility navigation" className="flex items-center gap-2">
              <NavLink
                to="/notifications"
                className={({ isActive }) =>
                  `inline-flex items-center gap-1.5 rounded-[8px] border px-2.5 py-1.5 text-[12px] font-semibold transition-colors ${
                    isActive
                      ? 'border-white/40 bg-[#1D4ED8] text-white'
                      : 'border-white/15 bg-[#1B3759] text-[#E2E8F0] hover:bg-[#23456E]'
                  }`
                }
              >
                <span className="hidden sm:inline">Notifications</span>
                <span className="sm:hidden">Inbox</span>
              </NavLink>
            </nav>

            {bellOpen ? (
              <div
                role="dialog"
                aria-label="Unread incident notifications"
                className="absolute right-0 top-11 z-50 w-[min(390px,calc(100vw-1.5rem))] rounded-[12px] border border-[#E2E8F0] bg-white text-[#0F172A] shadow-xl"
              >
                <div className="flex items-center justify-between border-b border-[#E2E8F0] px-4 py-3">
                  <div>
                    <p className="text-[13.5px] font-semibold">Unread alerts ({unreadCount})</p>
                    <p className="text-[11.5px] text-[#64748B]">Dismissed toasts remain here until marked read</p>
                  </div>
                  {unreadCount > 0 ? (
                    <button
                      type="button"
                      onClick={markAllRead}
                      className="rounded-[6px] border border-[#CBD5E1] bg-white px-2.5 py-1 text-[11.5px] font-semibold text-[#1E3A5F] hover:bg-[#F8FAFC]"
                    >
                      Mark all read
                    </button>
                  ) : null}
                </div>
                <div className="max-h-80 divide-y divide-[#F1F5F9] overflow-y-auto">
                  {unreadEntries.length === 0 ? (
                    <p className="px-4 py-6 text-center text-[12.5px] text-[#64748B]">
                      No unread live incident alerts.
                    </p>
                  ) : (
                    unreadEntries.map((item) => (
                      <div key={item.incident_id} className="space-y-1.5 px-4 py-3 text-[12.5px]">
                        <div className="flex items-center justify-between gap-2">
                          <SeverityBadge severity={item.severity} />
                          <span className="text-[11px] text-[#64748B]">{formatIstTime(item.created_at_utc)}</span>
                        </div>
                        <p className="font-semibold text-[#0F172A]">
                          {applicationLabel(item.app_id, apps)} · {item.affected_service || 'Service unconfirmed'}
                        </p>
                        <p className="text-[#475569]">{item.trigger_symptom}</p>
                        <div className="flex items-center justify-between gap-2 pt-1">
                          <Link
                            to={`/incidents/${encodeURIComponent(item.incident_id)}`}
                            onClick={() => setBellOpen(false)}
                            className="font-semibold text-[#1D4ED8] hover:underline"
                          >
                            Open incident
                          </Link>
                          <button
                            type="button"
                            onClick={() => markRead(item.incident_id)}
                            className="text-[11.5px] font-medium text-[#475569] hover:text-[#0F172A] hover:underline"
                          >
                            Mark read
                          </button>
                        </div>
                      </div>
                    ))
                  )}
                </div>
                <div className="border-t border-[#E2E8F0] bg-[#F8FAFC] px-4 py-2.5 text-right">
                  <Link
                    to="/notifications"
                    onClick={() => setBellOpen(false)}
                    className="text-[12.5px] font-semibold text-[#1D4ED8] hover:underline"
                  >
                    Open Notifications page →
                  </Link>
                </div>
              </div>
            ) : null}
          </div>

          {canOperate ? (
            <button
              type="button"
              onClick={() => {
                setKillError(null);
                setKillModalOpen(true);
              }}
              className={`inline-flex items-center gap-1.5 rounded-[8px] border px-2.5 py-1.5 text-[12px] font-semibold transition-colors ${
                automationPaused
                  ? 'border-[#FCA5A5] bg-[#991B1B] text-white hover:bg-[#7F1D1D]'
                  : 'border-white/15 bg-[#1B3759] text-[#E2E8F0] hover:bg-[#23456E]'
              }`}
            >
              {automationPaused ? (
                <>
                  <Play className="h-3.5 w-3.5" aria-hidden="true" />
                  <span className="hidden md:inline">Repairs paused</span>
                </>
              ) : (
                <>
                  <OctagonAlert className="h-3.5 w-3.5" aria-hidden="true" />
                  <span className="hidden md:inline">Pause automated repairs</span>
                </>
              )}
            </button>
          ) : null}

          <div className="flex items-center gap-1.5 rounded-[8px] border border-white/15 bg-[#1B3759] px-2.5 py-1 text-[12px] font-semibold text-white">
            <span className="hidden sm:inline">{roleLabel}</span>
            <span className="sm:hidden">{user?.role ?? 'VIEWER'}</span>
          </div>

          <button
            type="button"
            onClick={() => void handleLogout()}
            aria-label="Sign out"
            title="Sign out"
            className="rounded-[8px] border border-white/15 bg-[#1B3759] p-1.5 text-[#E2E8F0] hover:bg-[#23456E]"
          >
            <LogOut className="h-4 w-4" aria-hidden="true" />
          </button>
        </div>
      </header>

      {/* Global Kill Switch Banner */}
      {automationPaused ? (
        <div
          role="alert"
          className="flex flex-wrap items-center justify-between gap-2 border-b border-[#FCA5A5] bg-[#FEF2F2] px-4 py-2 text-[13px] text-[#991B1B] lg:px-7"
        >
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden="true" />
            <span className="font-semibold">Automated repairs paused (BR-18):</span>
            <span>New automated Kubernetes writes are blocked. Monitoring, diagnosis, and verification remain active.</span>
          </div>
          {canAdmin ? (
            <button
              type="button"
              onClick={() => setKillModalOpen(true)}
              className="rounded-[6px] border border-[#FCA5A5] bg-white px-2.5 py-1 text-[12px] font-semibold text-[#991B1B] hover:bg-[#FEE2E2]"
            >
              Resume automation
            </button>
          ) : (
            <span className="text-[12px] font-medium text-[#7F1D1D]">Admin role required to resume</span>
          )}
        </div>
      ) : null}

      {/* Body shell: Sidebar + Main Canvas */}
      <div className="flex min-w-0 flex-1">
        {/* Desktop persistent sidebar */}
        <aside className="sticky top-[56px] hidden h-[calc(100vh-56px)] w-[228px] shrink-0 lg:block">
          {sidebarContent}
        </aside>

        {/* Mobile slide-over drawer */}
        {mobileMenuOpen ? (
          <div className="fixed inset-0 z-50 flex lg:hidden" role="dialog" aria-modal="true" aria-label="Navigation menu">
            <div className="fixed inset-0 bg-[#0F172A]/40" onClick={() => setMobileMenuOpen(false)} />
            <aside className="relative z-10 h-full w-[248px] bg-[#EFF4FB]">
              <button
                type="button"
                aria-label="Close navigation menu"
                onClick={() => setMobileMenuOpen(false)}
                className="absolute right-3 top-3 rounded-md p-1.5 text-[#475569] hover:bg-[#E2E8F0]"
              >
                <X className="h-4 w-4" />
              </button>
              {sidebarContent}
            </aside>
          </div>
        ) : null}

        {/* Main page canvas */}
        <main className="mx-auto w-full min-w-0 max-w-[1440px] flex-1 px-4 py-5 lg:px-8">
          <nav aria-label="Breadcrumb" className="mb-2 flex items-center gap-1.5 text-[11.5px] font-semibold uppercase tracking-[0.05em] text-[#64748B]">
            <span>WORKSPACE</span>
            <ChevronRight className="h-3 w-3 text-[#94A3B8]" aria-hidden="true" />
            <span className="text-[#1E3A5F]">{breadcrumbSection}</span>
          </nav>
          <Outlet />
        </main>
      </div>

      {/* Search Apps, Incidents, or Pages Modal */}
      {searchOpen ? (
        <div
          className="fixed inset-0 z-50 flex items-start justify-center bg-[#0F172A]/40 px-4 pt-16"
          role="dialog"
          aria-modal="true"
          aria-label="Search apps or incidents"
          onClick={() => setSearchOpen(false)}
        >
          <div
            className="w-full max-w-xl rounded-[12px] border border-[#E2E8F0] bg-white shadow-xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center gap-2 border-b border-[#E2E8F0] px-4 py-3">
              <Search className="h-4 w-4 text-[#64748B]" aria-hidden="true" />
              <input
                type="text"
                autoFocus
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search applications, incidents, or console pages"
                aria-label="Search applications, incidents, or console pages"
                className="w-full bg-transparent text-[14px] text-[#0F172A] placeholder:text-[#94A3B8] focus:outline-none"
              />
              <button
                type="button"
                aria-label="Close search"
                onClick={() => setSearchOpen(false)}
                className="rounded p-1 text-[#64748B] hover:bg-[#F1F5F9]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>
            <div className="max-h-96 space-y-3 overflow-y-auto p-3">
              {filteredApps.length > 0 ? (
                <div>
                  <p className="px-2 pb-1 text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">
                    Monitored applications
                  </p>
                  <ul className="space-y-0.5">
                    {filteredApps.map((app) => (
                      <li key={app.app_id}>
                        <button
                          type="button"
                          onClick={() => {
                            setSearchOpen(false);
                            setSearchQuery('');
                            navigate(`/applications/${app.app_id}`);
                          }}
                          className="flex w-full items-center justify-between rounded-[8px] px-2.5 py-2 text-left text-[13px] hover:bg-[#F1F5F9]"
                        >
                          <span className="font-medium text-[#0F172A]">{app.display_name || applicationLabel(app.app_id, apps)}</span>
                          <span className="font-mono text-[11px] text-[#64748B]">{app.namespace}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}

              {filteredIncidents.length > 0 ? (
                <div>
                  <p className="px-2 pb-1 text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">
                    Recent incidents
                  </p>
                  <ul className="space-y-0.5">
                    {filteredIncidents.map((inc) => (
                      <li key={inc.incident_id}>
                        <button
                          type="button"
                          onClick={() => {
                            setSearchOpen(false);
                            setSearchQuery('');
                            navigate(`/incidents/${inc.incident_id}`);
                          }}
                          className="flex w-full items-center justify-between gap-2 rounded-[8px] px-2.5 py-2 text-left text-[13px] hover:bg-[#F1F5F9]"
                        >
                          <span className="truncate font-medium text-[#1E3A5F]">{incidentTitle(inc, apps)}</span>
                          <span className="shrink-0 font-mono text-[11px] text-[#64748B]">{inc.severity}</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}

              {filteredRoutes.length > 0 ? (
                <div>
                  <p className="px-2 pb-1 text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">
                    Console pages
                  </p>
                  <ul className="space-y-0.5">
                    {filteredRoutes.map((route) => (
                      <li key={route.to}>
                        <button
                          type="button"
                          onClick={() => {
                            setSearchOpen(false);
                            setSearchQuery('');
                            navigate(route.to);
                          }}
                          className="flex w-full items-center justify-between rounded-[8px] px-2.5 py-2 text-left text-[13px] text-[#0F172A] hover:bg-[#F1F5F9]"
                        >
                          <span className="flex items-center gap-2">
                            <Boxes className="h-3.5 w-3.5 text-[#64748B]" aria-hidden="true" />
                            <span className="font-medium">{route.label}</span>
                          </span>
                          <span className="text-[11px] font-semibold uppercase tracking-wide text-[#64748B]">
                            {route.group}
                          </span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}

              {filteredApps.length === 0 && filteredIncidents.length === 0 && filteredRoutes.length === 0 ? (
                <p className="px-3 py-6 text-center text-[13px] text-[#64748B]">No matching apps, incidents, or views.</p>
              ) : null}
            </div>
          </div>
        </div>
      ) : null}

      {/* Pause Automated Repairs Modal */}
      {killModalOpen ? (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-[#0F172A]/40 px-4"
          role="dialog"
          aria-modal="true"
          aria-label="Pause automated repairs"
          onClick={() => setKillModalOpen(false)}
        >
          <div
            className="w-full max-w-md rounded-[12px] border border-[#E2E8F0] bg-white p-6 shadow-xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between">
              <div className="flex items-center gap-2.5">
                <OctagonAlert className="h-5 w-5 text-[#991B1B]" aria-hidden="true" />
                <h2 className="text-[16px] font-semibold text-[#0F172A]">
                  {automationPaused ? 'Resume Automated Repairs' : 'Pause Automated Repairs'}
                </h2>
              </div>
              <button
                type="button"
                aria-label="Close dialog"
                onClick={() => setKillModalOpen(false)}
                className="rounded p-1 text-[#64748B] hover:bg-[#F1F5F9]"
              >
                <X className="h-4 w-4" />
              </button>
            </div>

            <p className="mt-2 text-[13px] text-[#475569]">
              {automationPaused
                ? 'Clears the global emergency pause. Existing policy and safety gates still apply, and Admin authorization is required.'
                : 'Blocks new automated authorizations and Kubernetes mutations (BR-18). Monitoring, diagnosis, and verification stay on; already-dispatched work may continue to completion.'}
            </p>

            {automationPaused && !canAdmin ? (
              <div className="mt-4 rounded-[8px] border border-[#FDE68A] bg-[#FFFBEB] p-3 text-[12.5px] text-[#92400E]">
                Your current role is <strong>{user?.role}</strong>. Resuming automation after an emergency pause requires
                an <strong>ADMIN</strong> account (`POST /api/v1/automation/resume`).
              </div>
            ) : (
              <form onSubmit={(e) => void handleToggleKillSwitch(e)} className="mt-4 space-y-3">
                <div>
                  <label htmlFor="kill-reason" className="block text-[12.5px] font-medium text-[#334155]">
                    Audit reason
                  </label>
                  <input
                    id="kill-reason"
                    type="text"
                    required
                    value={killReason}
                    onChange={(e) => setKillReason(e.target.value)}
                    placeholder={automationPaused ? 'Confirmed cluster healthy' : 'Suspicious DB lock contention'}
                    className="mt-1 w-full rounded-[8px] border border-[#CBD5E1] px-3 py-2 text-[13.5px] text-[#0F172A] focus:border-[#1E3A5F] focus:outline-none"
                  />
                </div>
                {killError ? (
                  <p role="alert" className="rounded-[8px] bg-[#FEF2F2] px-3 py-2 text-[12.5px] text-[#991B1B]">
                    {killError}
                  </p>
                ) : null}
                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setKillModalOpen(false)}
                    className="rounded-[8px] border border-[#CBD5E1] bg-white px-3.5 py-2 text-[13px] font-medium text-[#334155] hover:bg-[#F8FAFC]"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={killSubmitting}
                    className="rounded-[8px] bg-[#991B1B] px-3.5 py-2 text-[13px] font-semibold text-white hover:bg-[#7F1D1D] disabled:opacity-50"
                  >
                    {killSubmitting
                      ? 'Submitting…'
                      : automationPaused
                        ? 'Resume automation'
                        : 'Confirm pause'}
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      ) : null}
      {/* Global Deduplicated Live Incident Toast */}
      <LiveIncidentToastHost toast={activeToast} apps={apps} onDismiss={dismissToast} />
    </div>
  );
};

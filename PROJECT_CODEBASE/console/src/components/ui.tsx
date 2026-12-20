import React from 'react';
import { Link, useLocation } from 'react-router-dom';
import { AlertCircle, AlertTriangle, ArrowRight, Info, Lock, OctagonAlert, RefreshCw } from 'lucide-react';
import { ApiError } from '../services/api';
import { statusLabel } from '../presentation';

export type PillTone = 'healthy' | 'danger' | 'warning' | 'info' | 'neutral';

const PILL_STYLES: Record<PillTone, string> = {
  healthy: 'bg-[#DCFCE7] text-[#166534]',
  danger: 'bg-[#FEE2E2] text-[#991B1B]',
  warning: 'bg-[#FEF3C7] text-[#92400E]',
  info: 'bg-[#DBEAFE] text-[#1E40AF]',
  neutral: 'bg-[#F1F5F9] text-[#475569]',
};

export const StatusPill: React.FC<{
  label: string;
  tone?: PillTone;
  icon?: React.ReactNode;
  className?: string;
}> = ({ label, tone = 'neutral', icon, className = '' }) => (
  <span
    className={`inline-flex items-center gap-1 whitespace-nowrap rounded-[6px] px-2.5 py-0.5 text-[12px] font-medium leading-5 ${PILL_STYLES[tone]} ${className}`}
  >
    {icon}
    {label}
  </span>
);

export const SeverityBadge: React.FC<{
  severity?: string | null;
  className?: string;
}> = ({ severity, className = '' }) => {
  const s = (severity ?? '').toUpperCase();
  const { text, tone } = severityLabel(severity);
  const icon =
    s === 'CRITICAL' ? (
      <OctagonAlert className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
    ) : s === 'HIGH' ? (
      <AlertTriangle className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
    ) : null;
  const borderClass =
    s === 'CRITICAL'
      ? 'border border-[#FCA5A5] font-semibold'
      : s === 'HIGH'
        ? 'border border-[#FCD34D] font-semibold'
        : '';
  return (
    <StatusPill
      label={text}
      tone={tone}
      icon={icon}
      className={`${borderClass} ${className}`.trim()}
    />
  );
};

export function toneForStatus(status?: string | null): PillTone {
  const s = (status ?? '').toUpperCase();
  if (
    ['HEALTHY', 'READY', 'PASSED', 'VERIFIED', 'VERIFIED_RECOVERY', 'RESOLVED_VERIFIED', 'RESOLVED', 'APPROVED', 'BOUND', 'COMPLETED', 'AVAILABLE', 'OK', 'SUCCESS', 'SUPPORTED'].includes(
      s,
    )
  ) {
    return 'healthy';
  }
  if (
    ['DEGRADED', 'CRITICAL', 'P1', 'ERROR', 'FAILED', 'DENIED', 'REJECTED_BY_POLICY', 'DEAD_LETTER', 'UNAVAILABLE', 'DEADLINE_EXCEEDED'].includes(
      s,
    )
  ) {
    return 'danger';
  }
  if (
    ['HIGH', 'P2', 'WATCH', 'STALE', 'STALE_TELEMETRY', 'ACTION_PENDING', 'PROPOSED_AWAITING_APPROVAL', 'ESCALATED', 'REOPENED', 'WARN', 'WARNING', 'MITIGATED_TRANSIENT', 'INSUFFICIENT_EVIDENCE', 'PARTIAL', 'VERIFICATION_INCONCLUSIVE', 'TIMEOUT_FALLBACK'].includes(
      s,
    )
  ) {
    return 'warning';
  }
  if (['INVESTIGATING', 'VERIFYING', 'AUTHORIZED', 'CLAIMED', 'SUBMITTED', 'OBSERVED', 'OPEN', 'INFO', 'RUNNING', 'QUEUED', 'OPTIONAL', 'PROBABLE'].includes(s)) {
    return 'info';
  }
  return 'neutral';
}

export function severityLabel(severity?: string | null): { text: string; tone: PillTone } {
  const s = (severity ?? '').toUpperCase();
  if (s === 'CRITICAL') return { text: 'P1 · Critical', tone: 'danger' };
  if (s === 'HIGH') return { text: 'P2 · High', tone: 'warning' };
  if (s === 'MEDIUM') return { text: 'P3 · Medium', tone: 'neutral' };
  return { text: s || 'Info', tone: 'info' };
}

export function humanizeStatus(status?: string | null): string {
  return statusLabel(status);
}

export function TechnicalDetails({ children, label = 'Technical Details' }: { children: React.ReactNode; label?: string }) {
  return (
    <details className="min-w-0 rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] p-3 text-[12px] text-[#475569]">
      <summary className="cursor-pointer font-semibold text-[#334155]">{label}</summary>
      <div className="mt-2 min-w-0 break-words">{children}</div>
    </details>
  );
}

export const Card: React.FC<{
  children: React.ReactNode;
  className?: string;
}> = ({ children, className = '' }) => (
  <section className={`rounded-[10px] border border-[#E2E8F0] bg-white shadow-card ${className}`}>
    {children}
  </section>
);

export const CardHeader: React.FC<{
  title: string;
  subtitle?: string;
  right?: React.ReactNode;
  className?: string;
}> = ({ title, subtitle, right, className = '' }) => (
  <div className={`flex flex-wrap items-center justify-between gap-2 border-b border-[#F1F5F9] px-5 py-3.5 ${className}`}>
    <div>
      <h2 className="text-[18px] font-semibold tracking-[-0.01em] text-[#0F172A]">{title}</h2>
      {subtitle ? <p className="mt-0.5 text-[12.5px] text-[#64748B]">{subtitle}</p> : null}
    </div>
    {right ? <div className="flex items-center gap-2">{right}</div> : null}
  </div>
);

export const KpiCard: React.FC<{
  label: string;
  value: string;
  detail?: string;
  detailTone?: 'muted' | 'danger' | 'healthy' | 'warning';
  to?: string;
}> = ({ label, value, detail, detailTone = 'muted', to }) => {
  const detailColor =
    detailTone === 'danger'
      ? 'text-[#991B1B]'
      : detailTone === 'healthy'
        ? 'text-[#166534]'
        : detailTone === 'warning'
          ? 'text-[#92400E]'
          : 'text-[#64748B]';
  const body = (
    <>
      <p className="text-[12.5px] font-medium text-[#475569]">{label}</p>
      <p className="mt-1.5 text-[28px] font-bold leading-tight tracking-[-0.02em] text-[#0F172A] tabular-nums">
        {value}
      </p>
      {detail ? <p className={`mt-1.5 text-[12.5px] tabular-nums ${detailColor}`}>{detail}</p> : null}
    </>
  );
  if (to) {
    return (
      <Link
        to={to}
        className="block rounded-[10px] border border-[#E2E8F0] bg-white px-5 py-4 shadow-card transition-colors hover:border-[#93C5FD] hover:bg-[#F8FAFC] focus:outline-none focus:ring-2 focus:ring-[#1D4ED8]"
      >
        {body}
      </Link>
    );
  }
  return <Card className="px-5 py-4">{body}</Card>;
};

export const PageHeader: React.FC<{
  title: string;
  subtitle?: string;
  actions?: React.ReactNode;
}> = ({ title, subtitle, actions }) => (
  <header className="flex flex-wrap items-start justify-between gap-4">
    <div className="min-w-0">
      <h1 className="text-[26px] font-bold leading-tight tracking-[-0.02em] text-[#0F172A]">{title}</h1>
      {subtitle && <p className="mt-1 text-[15px] text-[#475569]">{subtitle}</p>}
    </div>
    {actions ? <div className="flex flex-wrap items-center gap-2.5">{actions}</div> : null}
  </header>
);

export const NoteBanner: React.FC<{
  label?: string;
  tone?: 'warning' | 'info' | 'danger' | 'healthy';
  children: React.ReactNode;
}> = ({ label = 'Note', tone = 'info', children }) => {
  const styles: Record<'warning' | 'info' | 'danger' | 'healthy', string> = {
    warning: 'border-[#FDE68A] bg-[#FFFBEB] text-[#92400E]',
    info: 'border-[#BFDBFE] bg-[#EFF6FF] text-[#1E3A8A]',
    danger: 'border-[#FECACA] bg-[#FEF2F2] text-[#991B1B]',
    healthy: 'border-[#BBF7D0] bg-[#F0FDF4] text-[#166534]',
  };
  const badgeStyles: Record<'warning' | 'info' | 'danger' | 'healthy', string> = {
    warning: 'text-[#92400E]',
    info: 'text-[#1E40AF]',
    danger: 'text-[#991B1B]',
    healthy: 'text-[#166534]',
  };
  return (
    <div role="note" className={`flex flex-wrap items-baseline gap-2.5 rounded-[10px] border px-4 py-3 text-[13.5px] ${styles[tone]}`}>
      <span className={`text-sm font-semibold ${badgeStyles[tone]}`}>
        {label}
      </span>
      <div className="min-w-0 flex-1 leading-relaxed">{children}</div>
    </div>
  );
};

export interface SubNavItem {
  label: string;
  to: string;
  activeMatch?: (pathname: string) => boolean;
}

export const SectionSubNav: React.FC<{
  items: SubNavItem[];
  label?: string;
}> = ({ items, label = 'Section navigation' }) => {
  const { pathname } = useLocation();
  return (
    <nav aria-label={label} className="flex flex-wrap items-center gap-1.5 border-b border-[#E2E8F0] pb-2.5">
      {items.map((item) => {
        const active = item.activeMatch
          ? item.activeMatch(pathname)
          : pathname === item.to || pathname.startsWith(`${item.to}/`);
        return (
          <Link
            key={item.to}
            to={item.to}
            aria-current={active ? 'page' : undefined}
            className={`rounded-[8px] px-3 py-1.5 text-[13px] font-medium transition-colors ${
              active
                ? 'bg-[#E0ECFF] font-semibold text-[#1E3A5F]'
                : 'text-[#475569] hover:bg-[#F1F5F9] hover:text-[#0F172A]'
            }`}
          >
            {item.label}
          </Link>
        );
      })}
    </nav>
  );
};

export type RecoveryWorkflowStageKey =
  | 'detected'
  | 'investigating'
  | 'awaiting_approval'
  | 'applying_fix'
  | 'verifying'
  | 'recovered'
  | 'detect'
  | 'evidence'
  | 'review'
  | 'approval'
  | 'repair'
  | 'verify';

type CanonicalWorkflowStageKey =
  | 'detected'
  | 'investigating'
  | 'awaiting_approval'
  | 'applying_fix'
  | 'verifying'
  | 'recovered';

function normalizeStageKey(key: RecoveryWorkflowStageKey): CanonicalWorkflowStageKey {
  switch (key) {
    case 'detect':
    case 'detected':
      return 'detected';
    case 'evidence':
    case 'investigating':
      return 'investigating';
    case 'review':
    case 'approval':
    case 'awaiting_approval':
      return 'awaiting_approval';
    case 'repair':
    case 'applying_fix':
      return 'applying_fix';
    case 'verify':
    case 'verifying':
      return 'verifying';
    case 'recovered':
      return 'recovered';
  }
}

export const RecoveryWorkflowStrip: React.FC<{
  activeStage: RecoveryWorkflowStageKey;
  completedStages?: RecoveryWorkflowStageKey[];
  terminalOutcome?: 'Needs manual action' | 'Failed' | 'Inconclusive' | null;
  note?: string;
}> = ({ activeStage, completedStages = [], terminalOutcome = null, note }) => {
  const steps: Array<{ key: CanonicalWorkflowStageKey; label: string }> = [
    { key: 'detected', label: 'Detected' },
    { key: 'investigating', label: 'Investigating' },
    { key: 'awaiting_approval', label: 'Awaiting approval' },
    { key: 'applying_fix', label: 'Applying fix' },
    { key: 'verifying', label: 'Verifying' },
    { key: 'recovered', label: 'Recovered' },
  ];
  const canonicalActive = normalizeStageKey(activeStage);
  const completed = new Set(completedStages.map(normalizeStageKey));
  const outcomeTone: PillTone =
    terminalOutcome === 'Failed'
      ? 'danger'
      : terminalOutcome === 'Needs manual action' || terminalOutcome === 'Inconclusive'
        ? 'warning'
        : 'neutral';
  return (
    <Card className="px-5 py-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <p className="text-[13.5px] font-semibold text-[#0F172A]">Recovery workflow</p>
          {terminalOutcome ? <StatusPill label={terminalOutcome} tone={outcomeTone} /> : null}
        </div>
        {note ? <span className="text-[12px] text-[#64748B]">{note}</span> : null}
      </div>
      <ol className="mt-3 flex flex-wrap items-center gap-2" aria-label="Recovery workflow stages">
        {steps.map((step, idx) => {
          const isActive = step.key === canonicalActive && !terminalOutcome;
          const isDone = completed.has(step.key);
          const pillClass = isActive
            ? 'border-[#93C5FD] bg-[#DBEAFE] font-semibold text-[#1E40AF]'
            : isDone
              ? 'border-[#BBF7D0] bg-[#DCFCE7] font-medium text-[#166534]'
              : 'border-[#E2E8F0] bg-[#F8FAFC] text-[#475569]';
          return (
            <React.Fragment key={step.key}>
              <li aria-current={isActive ? 'step' : undefined}>
                <span className={`inline-flex items-center rounded-[8px] border px-3 py-1.5 text-[12.5px] ${pillClass}`}>
                  {step.label}
                </span>
              </li>
              {idx < steps.length - 1 ? (
                <ArrowRight className="h-3.5 w-3.5 shrink-0 text-[#94A3B8]" aria-hidden="true" />
              ) : null}
            </React.Fragment>
          );
        })}
      </ol>
    </Card>
  );
};

function renderInlineMarkdown(text: string): React.ReactNode[] {
  const nodes: React.ReactNode[] = [];
  const tokenRe = /(\*\*[^*]+\*\*|`[^`]+`)/g;
  let lastIndex = 0;
  let match: RegExpExecArray | null;
  let keyIdx = 0;
  while ((match = tokenRe.exec(text)) !== null) {
    if (match.index > lastIndex) {
      nodes.push(text.slice(lastIndex, match.index));
    }
    const token = match[0];
    if (token.startsWith('**') && token.endsWith('**')) {
      nodes.push(
        <strong key={`b-${keyIdx++}`} className="font-semibold text-[#0F172A]">
          {token.slice(2, -2)}
        </strong>,
      );
    } else if (token.startsWith('`') && token.endsWith('`')) {
      nodes.push(
        <code key={`c-${keyIdx++}`} className="rounded bg-[#E2E8F0]/70 px-1 py-0.5 font-mono text-[12px] text-[#0F172A]">
          {token.slice(1, -1)}
        </code>,
      );
    }
    lastIndex = tokenRe.lastIndex;
  }
  if (lastIndex < text.length) {
    nodes.push(text.slice(lastIndex));
  }
  return nodes;
}

export const SafeMarkdown: React.FC<{ content: string; className?: string }> = ({ content, className = '' }) => {
  const lines = content.replace(/\r\n/g, '\n').split('\n');
  const blocks: React.ReactNode[] = [];
  let i = 0;
  let key = 0;

  while (i < lines.length) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed) {
      i += 1;
      continue;
    }

    const headingMatch = /^(#{1,3})\s+(.+)$/.exec(trimmed);
    if (headingMatch) {
      const level = headingMatch[1].length;
      const cls =
        level === 1
          ? 'text-[15px] font-semibold text-[#0F172A]'
          : level === 2
            ? 'text-[14px] font-semibold text-[#0F172A]'
            : 'text-[13.5px] font-semibold text-[#1E3A5F]';
      blocks.push(
        <p key={`h-${key++}`} className={cls}>
          {renderInlineMarkdown(headingMatch[2])}
        </p>,
      );
      i += 1;
      continue;
    }

    if (/^[-*]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*]\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^[-*]\s+/, ''));
        i += 1;
      }
      blocks.push(
        <ul key={`ul-${key++}`} className="list-disc space-y-1 pl-5 text-[13.5px] leading-relaxed text-[#0F172A]">
          {items.map((item, idx) => (
            <li key={idx}>{renderInlineMarkdown(item)}</li>
          ))}
        </ul>,
      );
      continue;
    }

    if (/^\d+\.\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^\d+\.\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^\d+\.\s+/, ''));
        i += 1;
      }
      blocks.push(
        <ol key={`ol-${key++}`} className="list-decimal space-y-1 pl-5 text-[13.5px] leading-relaxed text-[#0F172A]">
          {items.map((item, idx) => (
            <li key={idx}>{renderInlineMarkdown(item)}</li>
          ))}
        </ol>,
      );
      continue;
    }

    const paraLines: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() !== '' &&
      !/^(#{1,3})\s+/.test(lines[i].trim()) &&
      !/^[-*]\s+/.test(lines[i].trim()) &&
      !/^\d+\.\s+/.test(lines[i].trim())
    ) {
      paraLines.push(lines[i].trim());
      i += 1;
    }
    blocks.push(
      <p key={`p-${key++}`} className="text-[13.5px] leading-relaxed text-[#0F172A]">
        {renderInlineMarkdown(paraLines.join(' '))}
      </p>,
    );
  }

  return <div className={`space-y-2 ${className}`.trim()}>{blocks}</div>;
};

export interface PillarState {
  status: string;
  tone?: PillTone;
  detail: string;
}

export const ActionLifecyclePillars: React.FC<{
  approval: PillarState;
  execution: PillarState;
  verification: PillarState;
  notification: PillarState;
}> = ({ approval, execution, verification, notification }) => {
  const pillars = [
    { title: 'Approval', ...approval },
    { title: 'Execution', ...execution },
    { title: 'Verification', ...verification },
    { title: 'Notification', ...notification },
  ];
  return (
    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 xl:grid-cols-4" aria-label="Distinct action, execution, verification, and notification states">
      {pillars.map((p) => (
        <div key={p.title} className="rounded-[10px] border border-[#E2E8F0] bg-[#F8FAFC] p-3.5">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[11.5px] font-semibold uppercase tracking-[0.05em] text-[#64748B]">
              {p.title}
            </span>
            <StatusPill label={p.status} tone={p.tone ?? toneForStatus(p.status)} />
          </div>
          <p className="mt-2 text-[12.5px] leading-snug text-[#334155]">{p.detail}</p>
        </div>
      ))}
    </div>
  );
};

export const LoadingSkeleton: React.FC<{ rows?: number; heightClass?: string }> = ({
  rows = 3,
  heightClass = 'h-12',
}) => (
  <div className="space-y-3 p-5" role="status" aria-label="Loading data">
    {Array.from({ length: rows }).map((_, i) => (
      <div key={i} className={`${heightClass} w-full animate-pulse rounded-[8px] bg-[#F1F5F9]`} />
    ))}
  </div>
);

export const EmptyState: React.FC<{
  title: string;
  description: string;
  action?: React.ReactNode;
}> = ({ title, description, action }) => (
  <div className="flex flex-col items-start justify-center px-6 py-8 text-left">
    <div className="flex items-center gap-2 text-[14px] font-semibold text-[#0F172A]">
      <Info className="h-4 w-4 text-[#64748B]" aria-hidden="true" />
      <span>{title}</span>
    </div>
    <p className="mt-1 max-w-2xl text-[13px] text-[#64748B]">{description}</p>
    {action ? <div className="mt-3">{action}</div> : null}
  </div>
);

export const ErrorBanner: React.FC<{
  error: unknown;
  onRetry?: () => void;
}> = ({ error, onRetry }) => {
  const apiErr = error instanceof ApiError ? error : null;
  const title = apiErr?.code === 'BACKEND_UNREACHABLE' ? 'Backend API unreachable' : apiErr?.code ?? 'Request failed';
  const message =
    apiErr?.message ?? (error instanceof Error ? error.message : 'An unexpected error occurred while loading data.');

  return (
    <div
      role="alert"
      className="flex flex-wrap items-start justify-between gap-3 rounded-[10px] border border-[#FECACA] bg-[#FEF2F2] px-4 py-3.5 text-[#991B1B]"
    >
      <div className="flex items-start gap-2.5">
        <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
        <div>
          <p className="text-[13.5px] font-semibold">{title}</p>
          <p className="mt-0.5 text-[13px] text-[#7F1D1D]">{message}</p>
          {apiErr?.requestId ? (
            <p className="mt-1 font-mono text-[11.5px] text-[#991B1B]/80">request_id: {apiErr.requestId}</p>
          ) : null}
        </div>
      </div>
      {onRetry ? (
        <button
          type="button"
          onClick={onRetry}
          className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#FCA5A5] bg-white px-3 py-1.5 text-[12.5px] font-medium text-[#991B1B] hover:bg-[#FEE2E2]"
        >
          <RefreshCw className="h-3.5 w-3.5" aria-hidden="true" />
          Retry
        </button>
      ) : null}
    </div>
  );
};

export const StaleTelemetryBanner: React.FC<{
  message: string;
}> = ({ message }) => (
  <div
    role="status"
    className="flex items-start gap-2.5 rounded-[10px] border border-[#FDE68A] bg-[#FFFBEB] px-4 py-3 text-[#92400E]"
  >
    <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
    <div className="text-[13px]">
      <span className="font-semibold">STALE_TELEMETRY: </span>
      {message}
    </div>
  </div>
);

export const ReadOnlyNotice: React.FC<{ requiredRole?: 'OPERATOR' | 'ADMIN' }> = ({
  requiredRole = 'OPERATOR',
}) => (
  <div className="inline-flex items-center gap-1.5 rounded-[8px] border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-1.5 text-[12.5px] text-[#475569]">
    <Lock className="h-3.5 w-3.5 text-[#64748B]" aria-hidden="true" />
    <span>Read-only ({requiredRole} role required for mutations)</span>
  </div>
);

export function isTelemetryStale(lastSeenUtc?: string | null, thresholdSeconds = 60): boolean {
  if (!lastSeenUtc) return true;
  const ts = Date.parse(lastSeenUtc);
  if (Number.isNaN(ts)) return true;
  return Date.now() - ts > thresholdSeconds * 1000;
}

export function formatUtcTime(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
}

export function formatShortClock(iso?: string | null): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toISOString().slice(11, 19);
}

const istDateTime = new Intl.DateTimeFormat('en-IN', {
  timeZone: 'Asia/Kolkata',
  day: 'numeric',
  month: 'short',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hourCycle: 'h23',
});

export function formatIstTime(iso?: string | null): string {
  const time = iso ? Date.parse(iso) : NaN;
  return Number.isFinite(time) ? `${istDateTime.format(time)} IST` : 'Not recorded';
}

export function formatMs(val?: number | null): string {
  if (val === null || val === undefined || Number.isNaN(val)) return '—';
  return `${Math.round(val).toLocaleString()} ms`;
}

export function formatPct(ratio?: number | null, digits = 1): string {
  if (ratio === null || ratio === undefined || Number.isNaN(ratio)) return '—';
  const pct = ratio <= 1 ? ratio * 100 : ratio;
  return `${pct.toFixed(digits)}%`;
}

export function shortDigest(val?: string | null, len = 14): string {
  if (!val) return '—';
  return val.length > len ? `${val.slice(0, len)}…` : val;
}

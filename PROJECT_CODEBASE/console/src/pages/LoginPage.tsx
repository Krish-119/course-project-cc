import React, { useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';
import { AlertCircle, ArrowRight, ShieldCheck } from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { ApiError } from '../services/api';
import { ROLE_DESCRIPTIONS } from './pagePresentation';

export const LoginPage: React.FC = () => {
  const { user, login, loading } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const redirectTo = (location.state as { from?: string } | null)?.from || '/';

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<{ code: string; message: string } | null>(null);

  if (!loading && user) {
    return <Navigate to={redirectTo} replace />;
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError(null);
    setSubmitting(true);
    try {
      await login(username.trim(), password);
      navigate(redirectTo, { replace: true });
    } catch (err) {
      if (err instanceof ApiError) {
        setError({ code: err.code, message: err.message });
      } else {
        setError({ code: 'AUTH_ERROR', message: 'Sign-in failed. Please verify credentials and backend availability.' });
      }
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="grid min-h-screen grid-cols-1 lg:grid-cols-2">
      {/* Left editorial deep slate-navy panel (16_login.png) */}
      <section className="flex flex-col justify-between bg-gradient-to-br from-[#1E293B] to-[#243B53] px-8 py-10 text-white lg:px-14 lg:py-12">
        <div className="flex items-baseline gap-2">
          <span className="text-[22px] font-bold tracking-[-0.02em]">AIOps</span>
          <span className="text-[13.5px] text-slate-300">/ Cloud Operations Console</span>
        </div>

        <div className="my-10 max-w-lg space-y-5">
          <p className="text-[11.5px] font-semibold uppercase tracking-[0.14em] text-slate-300">
            Operational Intelligence Platform
          </p>
          <h1 className="text-[36px] font-bold leading-[1.12] tracking-[-0.025em] text-white sm:text-[42px]">
            Find the cause.
            <br />
            Verify the recovery.
          </h1>
          <p className="text-[15px] leading-relaxed text-slate-200/90">
            This platform monitors cloud-native applications using metrics, logs, and distributed traces, detects
            service slowdowns or failures, ranks the most likely root causes, recommends safety-checked fixes, and
            verifies recovery independently.
          </p>
          <p className="font-mono text-[12px] text-slate-300">
            Observe → Detect → Investigate → Diagnose → Remediate → Verify
          </p>

          <div className="rounded-[10px] border border-white/15 bg-white/5 p-4">
            <p className="text-[12px] font-semibold uppercase tracking-[0.06em] text-slate-200">
              Account Roles &amp; Permissions
            </p>
            <ul className="mt-2.5 space-y-2 text-[12.5px] text-slate-200/90">
              {ROLE_DESCRIPTIONS.map((item) => (
                <li key={item.role}>
                  <span className="font-semibold text-white">{item.role}</span>: {item.summary}
                </li>
              ))}
            </ul>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-[12px] text-slate-400">
          <span>Course project · local Kubernetes lab · ₹0 open-source stack</span>
          <span className="inline-flex items-center gap-1.5 text-slate-300">
            <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            Server-enforced RBAC
          </span>
        </div>
      </section>

      {/* Right crisp white Sign-in card */}
      <section className="flex items-center justify-center bg-[#F8FAFC] px-6 py-12">
        <div className="w-full max-w-[420px] rounded-[12px] border border-[#E2E8F0] bg-white p-8 shadow-card">
          <h2 className="text-[22px] font-semibold tracking-[-0.015em] text-[#0F172A]">Sign in</h2>
          <p className="mt-1 text-[13.5px] text-[#64748B]">
            Sign in with your assigned Viewer, Operator, or Admin account to open the operations console.
          </p>

          <form onSubmit={(e) => void handleSubmit(e)} className="mt-6 space-y-4">
            <div>
              <label htmlFor="login-username" className="block text-[13px] font-medium text-[#334155]">
                Username
              </label>
              <input
                id="login-username"
                name="username"
                type="text"
                autoComplete="username"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="operator"
                className="mt-1.5 w-full rounded-[8px] border border-[#CBD5E1] bg-white px-3.5 py-2.5 text-[14px] text-[#0F172A] placeholder:text-[#94A3B8] focus:border-[#1E3A5F] focus:outline-none"
              />
            </div>

            <div>
              <label htmlFor="login-password" className="block text-[13px] font-medium text-[#334155]">
                Password
              </label>
              <input
                id="login-password"
                name="password"
                type="password"
                autoComplete="current-password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="Enter password"
                className="mt-1.5 w-full rounded-[8px] border border-[#CBD5E1] bg-white px-3.5 py-2.5 text-[14px] text-[#0F172A] placeholder:text-[#94A3B8] focus:border-[#1E3A5F] focus:outline-none"
              />
            </div>

            {error ? (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-[8px] border border-[#FECACA] bg-[#FEF2F2] px-3 py-2.5 text-[12.5px] text-[#991B1B]"
              >
                <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
                <div>
                  <span className="font-semibold">{error.code}: </span>
                  {error.message}
                </div>
              </div>
            ) : null}

            <button
              type="submit"
              disabled={submitting}
              className="mt-2 inline-flex w-full items-center justify-center gap-2 rounded-[8px] bg-[#1E3A5F] px-4 py-2.5 text-[14px] font-semibold text-white transition-colors hover:bg-[#162C49] disabled:opacity-60"
            >
              <span>{submitting ? 'Signing in…' : 'Open operations workspace'}</span>
              <ArrowRight className="h-4 w-4" aria-hidden="true" />
            </button>
          </form>

          <p className="mt-5 text-[12px] leading-relaxed text-[#64748B]">
            Sessions use HttpOnly JWT cookies with server-enforced Viewer, Operator, and Admin role checks. Sign-in is
            rate-limited to 10 requests/min per IP (BR-22).
          </p>
        </div>
      </section>
    </div>
  );
};

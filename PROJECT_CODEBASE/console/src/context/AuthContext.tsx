import React, { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import { api, ApiError, clearSessionTokens, onUnauthorized } from '../services/api';
import type { AuthUser, UserRole } from '../types/api';

interface AuthContextValue {
  user: AuthUser | null;
  loading: boolean;
  backendReachable: boolean;
  automationPaused: boolean;
  canOperate: boolean;
  canAdmin: boolean;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  refreshSession: () => Promise<void>;
  pauseAutomation: (reason: string) => Promise<void>;
  resumeAutomation: (reason: string) => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | null>(null);

function normalizeRole(role?: string): UserRole {
  const upper = (role ?? 'VIEWER').toUpperCase();
  if (upper === 'ADMIN' || upper === 'OPERATOR' || upper === 'VIEWER') {
    return upper;
  }
  return 'VIEWER';
}

export const AuthProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState(true);
  const [backendReachable, setBackendReachable] = useState(true);
  const [automationPaused, setAutomationPaused] = useState(false);

  const refreshSession = useCallback(async () => {
    setLoading(true);
    try {
      const me = await api.me();
      setUser({
        user_id: me.user_id,
        username: me.username,
        email: me.email,
        role: normalizeRole(me.role),
        is_active: me.is_active ?? true,
      });
      if (typeof me.automation_paused === 'boolean') {
        setAutomationPaused(me.automation_paused);
        setBackendReachable(true);
      } else {
        try {
          const ctrl = await api.getAutomationStatus();
          setAutomationPaused(Boolean(ctrl.automation_paused));
          setBackendReachable(true);
        } catch {
          setBackendReachable(false);
        }
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 0) {
        setBackendReachable(false);
      } else {
        setBackendReachable(true);
      }
      setUser(null);
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    const onLoginPage = typeof window !== 'undefined' && window.location.pathname === '/login';
    const hasHint =
      typeof window !== 'undefined' &&
      (Boolean(sessionStorage.getItem('aiops_access_token')) ||
        document.cookie.includes('csrf') ||
        document.cookie.includes('aiops'));
    if (onLoginPage && !hasHint) {
      setLoading(false);
    } else {
      void refreshSession();
    }
    return onUnauthorized(() => {
      setUser(null);
    });
  }, [refreshSession]);

  const login = useCallback(async (username: string, password: string) => {
    const res = await api.login(username, password);
    const resolvedUser: AuthUser = res.user
      ? {
          user_id: res.user.user_id,
          username: res.user.username,
          email: res.user.email,
          role: normalizeRole(res.user.role),
          is_active: res.user.is_active ?? true,
        }
      : {
          username: res.username ?? username,
          role: normalizeRole(res.role),
          is_active: true,
        };
    setUser(resolvedUser);
    if (typeof res.automation_paused === 'boolean') {
      setAutomationPaused(res.automation_paused);
    }
    setBackendReachable(true);
  }, []);

  const logout = useCallback(async () => {
    try {
      await api.logout();
    } finally {
      clearSessionTokens();
      setUser(null);
    }
  }, []);

  const pauseAutomation = useCallback(async (reason: string) => {
    const res = await api.pauseAutomation(reason);
    setAutomationPaused(res.automation_paused ?? true);
  }, []);

  const resumeAutomation = useCallback(async (reason: string) => {
    const res = await api.resumeAutomation(reason);
    setAutomationPaused(res.automation_paused ?? false);
  }, []);

  const value = useMemo<AuthContextValue>(() => {
    const role = user?.role;
    return {
      user,
      loading,
      backendReachable,
      automationPaused,
      canOperate: role === 'OPERATOR' || role === 'ADMIN',
      canAdmin: role === 'ADMIN',
      login,
      logout,
      refreshSession,
      pauseAutomation,
      resumeAutomation,
    };
  }, [user, loading, backendReachable, automationPaused, login, logout, refreshSession, pauseAutomation, resumeAutomation]);

  return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
};

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) {
    throw new Error('useAuth must be used inside AuthProvider');
  }
  return ctx;
}

import React, { createContext, useContext, useMemo, useState } from 'react';

export type ObservabilityWindow = 15 | 60 | 360 | 1440;

interface ObservabilityContextValue {
  appId: string;
  setAppId: (appId: string) => void;
  service: string;
  setService: (service: string) => void;
  windowMin: ObservabilityWindow;
  setWindowMin: (w: ObservabilityWindow) => void;
}

const ObservabilityContext = createContext<ObservabilityContextValue | null>(null);

export const ObservabilityProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const [appId, setAppId] = useState<string>('ALL');
  const [service, setService] = useState<string>('');
  const [windowMin, setWindowMin] = useState<ObservabilityWindow>(15);

  const value = useMemo(
    () => ({ appId, setAppId, service, setService, windowMin, setWindowMin }),
    [appId, service, windowMin],
  );

  return <ObservabilityContext.Provider value={value}>{children}</ObservabilityContext.Provider>;
};

export function useObservabilityFilter(): ObservabilityContextValue {
  const ctx = useContext(ObservabilityContext);
  if (!ctx) {
    throw new Error('useObservabilityFilter must be used inside ObservabilityProvider');
  }
  return ctx;
}

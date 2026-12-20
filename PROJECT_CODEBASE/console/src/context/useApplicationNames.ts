import { useEffect, useState } from 'react';
import { api } from '../services/api';
import type { MonitoredAppRecord } from '../types/api';

export function useApplicationNames(): MonitoredAppRecord[] {
  const [apps, setApps] = useState<MonitoredAppRecord[]>([]);
  useEffect(() => {
    const controller = new AbortController();
    void api.getApps(controller.signal).then(setApps).catch(() => {
      // Callers still have the application identifier when registered names are unavailable.
    });
    return () => controller.abort();
  }, []);
  return apps;
}

import { useEffect, useState } from 'react';
import { apiClient } from '../../api';

interface UsageHistory {
  double_counted_before: number | null;
}

let historyRequest: Promise<number | null> | null = null;

const loadDoubleCountedBefore = (): Promise<number | null> => {
  historyRequest ??= apiClient
    .get<UsageHistory>('/telemetry/history')
    .then(({ data }) => {
      const marker = data?.double_counted_before;
      return typeof marker === 'number' && Number.isFinite(marker) ? marker : null;
    })
    .catch(() => {
      historyRequest = null;
      return null;
    });
  return historyRequest;
};

/** The unix second before which usage telemetry may count calls made through an IDE
 * Surface twice and has no per-team member series, from `/telemetry/history`. `null` on
 * a fresh install, until loaded, and on error. Fetched once per page load. */
export function useUsageHistory(): number | null {
  const [doubleCountedBefore, setDoubleCountedBefore] = useState<number | null>(null);

  useEffect(() => {
    let cancelled = false;
    loadDoubleCountedBefore().then(marker => {
      if (!cancelled) setDoubleCountedBefore(marker);
    });
    return () => {
      cancelled = true;
    };
  }, []);

  return doubleCountedBefore;
}

import { useEffect, useState } from 'react';
import { apiClient } from '../../api';

/** The billed cost and tokens a Member or Team budget is enforced on, for its current
 * budget period. */
export interface BudgetUsage {
  cost: number;
  tokens: number;
}

interface BudgetUsageRow {
  total_cost: number;
  total_tokens: number;
}

/** Fetch the enforced budget figures for every Member (`/members/usage`) or Team
 * (`/teams/usage`) the caller can see, keyed by id. Empty until loaded and on error.
 * `idOf` must keep its identity across renders. */
export function useBudgetUsage<T extends BudgetUsageRow>(
  path: '/members/usage' | '/teams/usage',
  idOf: (row: T) => string
): Map<string, BudgetUsage> {
  const [usage, setUsage] = useState<Map<string, BudgetUsage>>(() => new Map());

  useEffect(() => {
    const controller = new AbortController();
    apiClient
      .get<T[]>(path, { signal: controller.signal })
      .then(({ data }) => {
        const rows = Array.isArray(data) ? data : [];
        setUsage(
          new Map(rows.map(row => [idOf(row), { cost: row.total_cost, tokens: row.total_tokens }]))
        );
      })
      .catch(() => {
        /* the bars stay at zero on error */
      });
    return () => controller.abort();
  }, [path, idOf]);

  return usage;
}

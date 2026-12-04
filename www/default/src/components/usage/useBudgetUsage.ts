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

export interface BudgetUsageState {
  /** The figures keyed by id. Empty until loaded and on error. */
  usage: Map<string, BudgetUsage>;
  /** The read failed, so the figures are unknown rather than zero. */
  failed: boolean;
}

/** Fetch the enforced budget figures for every Member (`/members/usage`) or Team
 * (`/teams/usage`) the caller can see, keyed by id. `idOf` must keep its identity
 * across renders. */
export function useBudgetUsage<T extends BudgetUsageRow>(
  path: '/members/usage' | '/teams/usage',
  idOf: (row: T) => string
): BudgetUsageState {
  const [state, setState] = useState<BudgetUsageState>(() => ({
    usage: new Map(),
    failed: false,
  }));

  useEffect(() => {
    const controller = new AbortController();
    apiClient
      .get<T[]>(path, { signal: controller.signal })
      .then(({ data }) => {
        const rows = Array.isArray(data) ? data : [];
        setState({
          usage: new Map(
            rows.map(row => [idOf(row), { cost: row.total_cost, tokens: row.total_tokens }])
          ),
          failed: false,
        });
      })
      .catch(() => {
        if (!controller.signal.aborted) setState({ usage: new Map(), failed: true });
      });
    return () => controller.abort();
  }, [path, idOf]);

  return state;
}

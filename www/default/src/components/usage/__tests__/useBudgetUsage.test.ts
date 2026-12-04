import { act, renderHook, waitFor } from '@testing-library/react';
import { apiClient } from '../../../api';
import { useBudgetUsage } from '../useBudgetUsage';

jest.mock('../../../api', () => ({
  apiClient: { get: jest.fn() },
}));

const mockGet = apiClient.get as jest.Mock;

interface Row {
  team_id: string;
  total_cost: number;
  total_tokens: number;
}

const idOf = (row: Row): string => row.team_id;

describe('useBudgetUsage', () => {
  beforeEach(() => mockGet.mockReset());

  it('has no figures and no failure while the report loads', () => {
    mockGet.mockReturnValue(new Promise(() => {}));
    const { result } = renderHook(() => useBudgetUsage<Row>('/teams/usage', idOf));

    expect(result.current.usage.size).toBe(0);
    expect(result.current.failed).toBe(false);
  });

  it('keys each row by id once loaded', async () => {
    mockGet.mockResolvedValue({
      data: [
        { team_id: 't1', total_cost: 1.5, total_tokens: 300 },
        { team_id: 't2', total_cost: 0, total_tokens: 0 },
      ],
    });
    const { result } = renderHook(() => useBudgetUsage<Row>('/teams/usage', idOf));

    await waitFor(() => expect(result.current.usage.size).toBe(2));
    expect(result.current.usage.get('t1')).toEqual({ cost: 1.5, tokens: 300 });
    expect(result.current.usage.get('t2')).toEqual({ cost: 0, tokens: 0 });
    expect(result.current.failed).toBe(false);
    expect(mockGet).toHaveBeenCalledWith('/teams/usage', expect.anything());
  });

  it('reports a failed read instead of zero figures', async () => {
    mockGet.mockRejectedValue(new Error('Forbidden'));
    const { result } = renderHook(() => useBudgetUsage<Row>('/teams/usage', idOf));

    await waitFor(() => expect(result.current.failed).toBe(true));
    expect(result.current.usage.size).toBe(0);
  });

  it('does not report a failure for a read cancelled on unmount', async () => {
    let reject: (reason: unknown) => void = () => {};
    mockGet.mockReturnValue(new Promise((_, r) => (reject = r)));
    const { result, unmount } = renderHook(() => useBudgetUsage<Row>('/teams/usage', idOf));

    unmount();
    await act(async () => reject(new Error('canceled')));
    expect(result.current.failed).toBe(false);
  });
});

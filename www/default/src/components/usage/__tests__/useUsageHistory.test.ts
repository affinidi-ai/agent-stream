import type * as Rtl from '@testing-library/react';
import type * as UsageHistory from '../useUsageHistory';

jest.mock('../../../api', () => ({
  apiClient: { get: jest.fn() },
}));

interface FreshModules {
  act: typeof Rtl.act;
  renderHook: typeof Rtl.renderHook;
  waitFor: typeof Rtl.waitFor;
  useUsageHistory: typeof UsageHistory.useUsageHistory;
  get: jest.Mock;
}

const freshModules = (): FreshModules => {
  let modules: FreshModules | undefined;
  jest.isolateModules(() => {
    const rtl = require('@testing-library/react');
    modules = {
      act: rtl.act,
      renderHook: rtl.renderHook,
      waitFor: rtl.waitFor,
      useUsageHistory: require('../useUsageHistory').useUsageHistory,
      get: require('../../../api').apiClient.get,
    };
  });
  return modules as FreshModules;
};

const settle = (m: FreshModules) =>
  m.act(() => new Promise<void>(resolve => setTimeout(resolve, 0)));

describe('useUsageHistory on an upgraded appliance', () => {
  const m = freshModules();

  it('reads the marker once per page load', async () => {
    m.get.mockResolvedValue({ data: { double_counted_before: 1_700_000_000 } });

    const { result: first } = m.renderHook(() => m.useUsageHistory());
    await m.waitFor(() => expect(first.current).toBe(1_700_000_000));
    const { result: second } = m.renderHook(() => m.useUsageHistory());
    await m.waitFor(() => expect(second.current).toBe(1_700_000_000));

    expect(m.get).toHaveBeenCalledTimes(1);
    expect(m.get).toHaveBeenCalledWith('/telemetry/history');
  });
});

describe('useUsageHistory on a fresh install', () => {
  const m = freshModules();

  it('returns null without asking again', async () => {
    m.get.mockResolvedValue({ data: { double_counted_before: null } });

    const { result: first } = m.renderHook(() => m.useUsageHistory());
    await settle(m);
    const { result: second } = m.renderHook(() => m.useUsageHistory());
    await settle(m);

    expect(first.current).toBeNull();
    expect(second.current).toBeNull();
    expect(m.get).toHaveBeenCalledTimes(1);
  });
});

describe('useUsageHistory when the history cannot be read', () => {
  const m = freshModules();

  it('returns null and asks again on the next mount', async () => {
    m.get.mockRejectedValueOnce(new Error('Forbidden'));

    const { result: first } = m.renderHook(() => m.useUsageHistory());
    await settle(m);
    expect(first.current).toBeNull();

    m.get.mockResolvedValue({ data: { double_counted_before: 42 } });
    const { result: second } = m.renderHook(() => m.useUsageHistory());
    await m.waitFor(() => expect(second.current).toBe(42));
    expect(m.get).toHaveBeenCalledTimes(2);
  });
});

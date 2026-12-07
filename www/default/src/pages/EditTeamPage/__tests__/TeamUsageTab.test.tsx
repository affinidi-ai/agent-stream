import React from 'react';
import { render, screen, waitFor, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import { apiClient } from '../../../api';
import { type SeriesPoint } from '../../../components/usage/usageSeries';
import TeamUsageTab from '../TeamUsageTab';
import { type TeamUsageReport } from '../teamHelpers';

jest.mock('../../../api', () => ({
  apiClient: { get: jest.fn() },
}));

jest.mock('../../../components/usage/UsageCharts', () => () => null);
jest.mock('../../../components/usage/TimeRangeScrubber', () => () => null);
jest.mock('../../../components/usage/RejectionTimeline', () => () => null);
jest.mock('../../../components/usage/RejectionBreakdown', () => () => null);

let mockDoubleCountedBefore: number | null = null;

jest.mock('../../../components/usage/useUsageHistory', () => ({
  useUsageHistory: () => mockDoubleCountedBefore,
}));

const mockGet = apiClient.get as jest.Mock;

const REPORT: TeamUsageReport = {
  team_id: 't1',
  name: 'Platform',
  total_cost: 2,
  total_tokens: 300,
  members: [
    {
      member_id: 'm1',
      label: 'Dev',
      total_cost: 9,
      total_tokens: 900,
      period_start: '2026-12-01T00:00:00Z',
      period_end: '2027-01-01T00:00:00Z',
    },
  ],
};

const point = (cost: number, tokens: number): SeriesPoint => ({
  t: Math.floor(Date.now() / 1000 / 3600) * 3600 - 3600,
  cost,
  billed_cost: cost,
  tokens,
  requests: 1,
});

const SERIES: Record<string, SeriesPoint> = {
  'team:t1': point(2, 300),
  'team:t1:member:m1': point(0.4, 120),
  'member:m1': point(9, 900),
};

const requestedKeys = (): string[] =>
  mockGet.mock.calls.flatMap(
    ([url]) => new URLSearchParams(String(url).split('?')[1]).get('keys')?.split(',') ?? []
  );

const renderTab = () => render(<TeamUsageTab teamId="t1" usage={REPORT} usageLoading={false} />);

describe('TeamUsageTab', () => {
  beforeEach(() => {
    mockDoubleCountedBefore = null;
    mockGet.mockImplementation((url: string) => {
      const keys = new URLSearchParams(url.split('?')[1]).get('keys')?.split(',') ?? [];
      return Promise.resolve({
        data: keys
          .filter(key => SERIES[key])
          .map(key => ({ key, resolution: '1h', step_secs: 3600, points: [SERIES[key]] })),
      });
    });
  });

  it("shows each member's usage within this team", async () => {
    renderTab();

    const row = await screen.findByRole('row', { name: /Dev/ });
    await waitFor(() => expect(within(row).getAllByRole('cell')[1]).toHaveTextContent('$0.40'));
    expect(within(row).getAllByRole('cell')[3]).toHaveTextContent('120');
    expect(row).not.toHaveTextContent('$9.00');
    expect(requestedKeys()).toContain('team:t1:member:m1');
    expect(requestedKeys()).not.toContain('member:m1');
  });

  it('says when per-member figures start while the window reaches back before the upgrade', async () => {
    mockDoubleCountedBefore = Math.floor(Date.now() / 1000) - 3600;
    renderTab();

    expect(await screen.findByTestId('team-usage-history-notice')).toHaveTextContent(
      'Per-member figures start on'
    );
  });

  it('shows no history notice on an appliance without double-counted usage', async () => {
    renderTab();

    await screen.findByRole('row', { name: /Dev/ });
    expect(screen.queryByTestId('team-usage-history-notice')).not.toBeInTheDocument();
  });
});

import React from 'react';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { apiClient } from '../../../api';
import { BILLED_SPEND_HINT } from '../../../components/usage/usageSeries';
import TeamLimitsTab from '../TeamLimitsTab';
import { type Team, type TeamUsageReport } from '../teamHelpers';

jest.mock('../../../api', () => ({
  apiClient: { get: jest.fn() },
}));

const mockGet = apiClient.get as jest.Mock;

const TEAM: Team = {
  id: 't1',
  name: 'Platform',
  status: 'enabled',
  members: [],
  monthly_budget_usd: 10,
  monthly_token_cap: 1000,
};

const REPORT: TeamUsageReport = {
  team_id: 't1',
  name: 'Platform',
  total_cost: 2,
  total_tokens: 300,
  members: [],
};

const telemetry = () =>
  mockGet.mockResolvedValue({
    data: [
      {
        key: 'team:t1',
        resolution: '1d',
        step_secs: 86_400,
        points: [{ t: 0, cost: 5, billed_cost: 1, tokens: 600, requests: 3 }],
      },
    ],
  });

describe('TeamLimitsTab', () => {
  beforeEach(() => {
    mockGet.mockReset();
    telemetry();
  });

  it('draws the budget bar from the usage report the budget is enforced on', () => {
    render(<TeamLimitsTab team={TEAM} usage={REPORT} usageLoading={false} onUpdate={jest.fn()} />);

    const budget = screen.getByTitle(BILLED_SPEND_HINT);
    expect(budget).toHaveTextContent('$2.00 billed / $10.00');
    expect(budget).not.toHaveTextContent('$5.00');
    expect(budget).not.toHaveTextContent('$1.00');
    expect(screen.getByText('300 / 1.0K')).toBeInTheDocument();
    expect(screen.getByText(/The budget counts billed spend/)).toBeInTheDocument();
    expect(mockGet).not.toHaveBeenCalled();
  });

  it('falls back to the billed telemetry when there is no usage report', async () => {
    render(<TeamLimitsTab team={TEAM} usage={null} usageLoading={false} onUpdate={jest.fn()} />);

    const budget = await screen.findByTitle(BILLED_SPEND_HINT);
    expect(budget).toHaveTextContent('$1.00 billed / $10.00');
    expect(budget).not.toHaveTextContent('$5.00');
    expect(screen.getByText('600 / 1.0K')).toBeInTheDocument();
    expect(mockGet).toHaveBeenCalledWith(
      expect.stringContaining('/telemetry/series?keys=team%3At1'),
      expect.anything()
    );
  });

  it('draws no bars while the usage report is loading', () => {
    render(<TeamLimitsTab team={TEAM} usage={null} usageLoading onUpdate={jest.fn()} />);

    expect(screen.queryByTitle(BILLED_SPEND_HINT)).not.toBeInTheDocument();
    expect(screen.queryByRole('progressbar')).not.toBeInTheDocument();
    expect(mockGet).not.toHaveBeenCalled();
  });
});

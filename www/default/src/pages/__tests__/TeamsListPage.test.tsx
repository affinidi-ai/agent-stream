import React from 'react';
import { render, screen, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import TeamsListPage from '../TeamsListPage';
import { apiClient } from '../../api';
import { BILLED_SPEND_HINT } from '../../components/usage/usageSeries';

jest.mock('../../api', () => ({
  apiClient: { get: jest.fn(), delete: jest.fn() },
}));

jest.mock('../../hooks/useLimitGuard', () => ({
  useLimitGuard: () => ({ guard: jest.fn(), balloonNode: null }),
}));

jest.mock('../../context/PermissionsContext', () => ({
  usePermissions: () => ({ hasPermission: () => false, loading: false }),
}));

const mockGet = apiClient.get as jest.Mock;

const TEAM = {
  id: 't1',
  name: 'Platform',
  status: 'enabled',
  members: [],
  monthly_budget_usd: 10,
  monthly_token_cap: null,
};

describe('TeamsListPage budget bar', () => {
  beforeEach(() => {
    mockGet.mockImplementation((url: string) =>
      Promise.resolve({
        data: url.startsWith('/telemetry/series')
          ? [
              {
                key: 'team:t1',
                resolution: '1d',
                step_secs: 86_400,
                points: [{ t: 0, cost: 5, billed_cost: 1, tokens: 40, requests: 2 }],
              },
            ]
          : [TEAM],
      })
    );
  });

  it('draws the billed spend, not the catalog spend', async () => {
    render(
      <MemoryRouter>
        <TeamsListPage />
      </MemoryRouter>
    );

    const row = await screen.findByRole('row', { name: /Platform/ });
    const budget = await within(row).findByText('$1.00 billed / $10.00');
    expect(budget).toHaveAttribute('title', BILLED_SPEND_HINT);
    expect(row).not.toHaveTextContent('$5.00');
  });
});

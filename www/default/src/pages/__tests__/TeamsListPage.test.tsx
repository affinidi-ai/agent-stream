import React from 'react';
import { fireEvent, render, screen, within } from '@testing-library/react';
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

const team = (id: string, name: string) => ({
  id,
  name,
  status: 'enabled',
  members: [],
  monthly_budget_usd: 10,
  monthly_token_cap: 1000,
});

const summary = (teamId: string, totalCost: number, totalTokens: number) => ({
  team_id: teamId,
  name: teamId,
  total_cost: totalCost,
  total_tokens: totalTokens,
  monthly_budget_usd: 10,
  monthly_token_cap: 1000,
});

const serve = (teams: unknown[], usage: () => Promise<{ data: unknown }>) =>
  mockGet.mockImplementation((url: string) => {
    if (url === '/teams/usage') return usage();
    if (url.startsWith('/telemetry/series')) {
      return Promise.resolve({
        data: [
          {
            key: 'team:t1',
            resolution: '1d',
            step_secs: 86_400,
            points: [{ t: 0, cost: 5, billed_cost: 5, tokens: 500, requests: 2 }],
          },
        ],
      });
    }
    return Promise.resolve({ data: teams });
  });

const renderPage = () =>
  render(
    <MemoryRouter>
      <TeamsListPage />
    </MemoryRouter>
  );

const rowOrder = () => screen.getAllByText(/^(Alpha|Beta)$/).map(name => name.textContent);

describe('TeamsListPage budget bars', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('draws the billed spend and tokens from the teams usage report', async () => {
    serve([team('t1', 'Platform')], () => Promise.resolve({ data: [summary('t1', 1, 300)] }));
    renderPage();

    const row = await screen.findByRole('row', { name: /Platform/ });
    const budget = await within(row).findByText('$1.00 billed / $10.00');
    expect(budget).toHaveAttribute('title', BILLED_SPEND_HINT);
    expect(within(row).getByText('300 / 1.0K')).toBeInTheDocument();
    expect(row).not.toHaveTextContent('$5.00');
    expect(mockGet).toHaveBeenCalledWith('/teams/usage', expect.anything());
    expect(mockGet.mock.calls.some(([url]) => String(url).startsWith('/telemetry'))).toBe(false);
  });

  it('keeps the bars at zero when the usage report fails', async () => {
    serve([team('t1', 'Platform')], () => Promise.reject(new Error('forbidden')));
    renderPage();

    const row = await screen.findByRole('row', { name: /Platform/ });
    expect(await within(row).findByText('$0.00 billed / $10.00')).toBeInTheDocument();
    expect(within(row).getByText('0 / 1.0K')).toBeInTheDocument();
  });

  it('sorts by the enforced spend and tokens', async () => {
    serve([team('t1', 'Alpha'), team('t2', 'Beta')], () =>
      Promise.resolve({ data: [summary('t1', 4, 100), summary('t2', 2, 900)] })
    );
    renderPage();
    await screen.findByText('$4.00 billed / $10.00');

    fireEvent.click(screen.getByTestId('teams-sort-budget'));
    expect(rowOrder()).toEqual(['Beta', 'Alpha']);

    fireEvent.click(screen.getByTestId('teams-sort-tokens'));
    expect(rowOrder()).toEqual(['Alpha', 'Beta']);
  });
});

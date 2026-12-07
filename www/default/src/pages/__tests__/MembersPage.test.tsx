import React from 'react';
import { fireEvent, render, screen, within } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import MembersPage from '../MembersPage';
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

const member = (id: string, name: string, extra: Record<string, unknown> = {}) => ({
  id,
  name,
  status: 'enabled',
  identifiers: [{ kind: 'email', email: `${id}@example.com` }],
  monthly_budget_usd: 10,
  monthly_token_cap: 1000,
  ...extra,
});

const report = (memberId: string, totalCost: number, totalTokens: number) => ({
  member_id: memberId,
  label: memberId,
  total_cost: totalCost,
  total_tokens: totalTokens,
  monthly_budget_usd: 10,
  monthly_token_cap: 1000,
  period_start: '2026-11-15T00:00:00Z',
  period_end: '2026-12-15T00:00:00Z',
});

const telemetry = (key: string) => [
  {
    key,
    resolution: '1d',
    step_secs: 86_400,
    points: [{ t: 0, cost: 5, billed_cost: 5, tokens: 500, requests: 2 }],
  },
];

const serve = (members: unknown[], usage: () => Promise<{ data: unknown }>) =>
  mockGet.mockImplementation((url: string) => {
    if (url === '/members/usage') return usage();
    if (url.startsWith('/telemetry/series')) {
      return Promise.resolve({ data: telemetry('member:m1') });
    }
    return Promise.resolve({ data: members });
  });

const renderPage = () =>
  render(
    <MemoryRouter>
      <MembersPage />
    </MemoryRouter>
  );

const rowOrder = () => screen.getAllByText(/^(Alpha|Beta)$/).map(name => name.textContent);

describe('MembersPage budget bars', () => {
  beforeEach(() => {
    localStorage.clear();
  });

  it('draws the billed spend and tokens from the members usage report', async () => {
    serve([member('m1', 'Dev')], () => Promise.resolve({ data: [report('m1', 1, 300)] }));
    renderPage();

    const row = await screen.findByRole('row', { name: /Dev/ });
    const budget = await within(row).findByText('$1.00 billed / $10.00');
    expect(budget).toHaveAttribute('title', BILLED_SPEND_HINT);
    expect(within(row).getByText('300 / 1.0K')).toBeInTheDocument();
    expect(mockGet).toHaveBeenCalledWith('/members/usage', expect.anything());
  });

  it('shows the figure of an anchored budget period and never reads telemetry for the bars', async () => {
    serve([member('m1', 'Dev', { budget_period_anchor: '2026-01-15T00:00:00Z' })], () =>
      Promise.resolve({ data: [report('m1', 1, 300)] })
    );
    renderPage();

    const row = await screen.findByRole('row', { name: /Dev/ });
    await within(row).findByText('$1.00 billed / $10.00');
    expect(row).not.toHaveTextContent('$5.00');
    expect(row).not.toHaveTextContent('500');
    expect(mockGet.mock.calls.some(([url]) => String(url).startsWith('/telemetry'))).toBe(false);
  });

  it('says the figures could not be loaded, and shows no zero bars, when the usage report fails', async () => {
    serve([member('m1', 'Dev')], () => Promise.reject(new Error('forbidden')));
    renderPage();

    expect(await screen.findByTestId('members-budget-usage-unavailable')).toHaveAttribute(
      'role',
      'status'
    );
    const row = await screen.findByRole('row', { name: /Dev/ });
    expect(within(row).getByText('— / $10.00')).toBeInTheDocument();
    expect(within(row).getByText('— / 1.0K')).toBeInTheDocument();
    expect(row).not.toHaveTextContent('$0.00');
  });

  it('shows no unavailable notice when the usage report loads', async () => {
    serve([member('m1', 'Dev')], () => Promise.resolve({ data: [report('m1', 1, 300)] }));
    renderPage();

    await screen.findByText('$1.00 billed / $10.00');
    expect(screen.queryByTestId('members-budget-usage-unavailable')).not.toBeInTheDocument();
  });

  it('sorts by the enforced spend and tokens', async () => {
    serve([member('m1', 'Alpha'), member('m2', 'Beta')], () =>
      Promise.resolve({ data: [report('m1', 4, 100), report('m2', 2, 900)] })
    );
    renderPage();
    await screen.findByText('$4.00 billed / $10.00');

    fireEvent.click(screen.getByTestId('members-sort-budget'));
    expect(rowOrder()).toEqual(['Beta', 'Alpha']);

    fireEvent.click(screen.getByTestId('members-sort-tokens'));
    expect(rowOrder()).toEqual(['Alpha', 'Beta']);
  });
});

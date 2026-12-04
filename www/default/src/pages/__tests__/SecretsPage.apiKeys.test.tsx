import React from 'react';
import { MemoryRouter } from 'react-router-dom';
import { fireEvent, render, screen } from '@testing-library/react';
import SecretsPage from '../SecretsPage';

jest.mock('../../api', () => ({
  apiClient: {
    fetch: jest.fn(),
    listAllApiKeys: jest.fn(),
  },
}));

jest.mock('../../hooks/useLimitGuard', () => ({
  useLimitGuard: () => ({ guard: jest.fn(), balloonNode: null }),
}));

jest.mock('../SecretsPage/AccessTokensTab', () => () => null);

jest.mock('../../utils/toaster', () => ({ showToast: jest.fn() }));

const { apiClient } = jest.requireMock('../../api') as {
  apiClient: { fetch: jest.Mock; listAllApiKeys: jest.Mock };
};

const base = {
  agent_id: 'ide-1',
  status: 'active',
  labels: {},
  created_at: '2026-11-01T00:00:00Z',
  needs_rotation: false,
};

describe('SecretsPage — API Keys tab', () => {
  beforeEach(() => {
    jest.clearAllMocks();
    apiClient.fetch.mockResolvedValue({ ok: true, json: () => Promise.resolve([]) });
    apiClient.listAllApiKeys.mockResolvedValue([
      {
        ...base,
        key_id: 'personal-1',
        client_id: 'dana@example.com',
        expires_at: '2099-01-01T00:00:00Z',
        issuer: { actor: 'dana@example.com', method: 'ide_sign_in' },
      },
      {
        ...base,
        key_id: 'operator-1',
        client_id: 'ci-runner',
        issuer: { actor: 'admin', method: 'api' },
      },
      {
        ...base,
        key_id: 'expired-1',
        client_id: 'old-client',
        expires_at: '2020-01-01T00:00:00Z',
        issuer: { actor: 'admin', method: 'api' },
      },
    ]);
  });

  async function renderTab() {
    render(
      <MemoryRouter initialEntries={['/secrets?tab=api-keys']}>
        <SecretsPage />
      </MemoryRouter>
    );
    await screen.findByTestId('api-key-status-personal-1');
  }

  it('marks a personal key and offers no Rotate for it', async () => {
    await renderTab();
    expect(screen.getByTestId('api-key-personal-badge-personal-1')).toHaveTextContent('Personal');
    expect(screen.queryByTestId('api-key-rotate-personal-1')).not.toBeInTheDocument();
    expect(screen.getByTestId('api-key-expires-personal-1')).not.toHaveTextContent('Never');
  });

  it('keeps Rotate and no Personal badge on an operator key that never expires', async () => {
    await renderTab();
    expect(screen.queryByTestId('api-key-personal-badge-operator-1')).not.toBeInTheDocument();
    expect(screen.getByTestId('api-key-rotate-operator-1')).toBeInTheDocument();
    expect(screen.getByTestId('api-key-expires-operator-1')).toHaveTextContent('Never');
    expect(screen.getByTestId('api-key-status-operator-1')).toHaveTextContent('Active');
  });

  it('shows an active key past its expiry as Expired', async () => {
    await renderTab();
    expect(screen.getByTestId('api-key-status-expired-1')).toHaveTextContent('Expired');
  });

  it.each([
    ['expired', ['expired-1']],
    ['active', ['personal-1', 'operator-1']],
    ['personal', ['personal-1']],
  ])('finds the keys whose shown state matches "%s"', async (term, shown) => {
    await renderTab();
    fireEvent.change(screen.getByPlaceholderText(/Filter Secrets, API Keys/), {
      target: { value: term },
    });
    const listed = ['personal-1', 'operator-1', 'expired-1'].filter(keyId =>
      screen.queryByTestId(`api-key-status-${keyId}`)
    );
    expect(listed).toEqual(shown);
  });
});

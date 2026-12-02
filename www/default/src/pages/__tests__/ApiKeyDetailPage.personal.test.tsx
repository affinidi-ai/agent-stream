import React from 'react';
import { MemoryRouter, Route, Routes } from 'react-router-dom';
import { render, screen } from '@testing-library/react';
import ApiKeyDetailPage from '../ApiKeyDetailPage';

jest.mock('../../api', () => ({
  apiClient: {
    getApiKey: jest.fn(),
    revokeApiKey: jest.fn(),
    rotateApiKey: jest.fn(),
    deleteApiKey: jest.fn(),
  },
}));

jest.mock('../../context/AppContext', () => ({
  useApp: () => ({ getCurrentStats: () => ({ channels: [] }) }),
}));

jest.mock('../../utils/toaster', () => ({ showToast: jest.fn() }));

const { apiClient } = jest.requireMock('../../api') as {
  apiClient: { getApiKey: jest.Mock };
};

function key(overrides: Record<string, unknown>) {
  return {
    key_id: 'k1',
    agent_id: 'ide-1',
    client_id: 'dana@example.com',
    status: 'active',
    labels: {},
    created_at: '2026-11-01T00:00:00Z',
    needs_rotation: false,
    issuer: { actor: 'admin', method: 'api' },
    ...overrides,
  };
}

async function openKeyPage(record: Record<string, unknown>) {
  apiClient.getApiKey.mockResolvedValueOnce(record);
  render(
    <MemoryRouter initialEntries={['/api-keys/ide-1/k1']}>
      <Routes>
        <Route path="/api-keys/:agentId/:keyId" element={<ApiKeyDetailPage />} />
      </Routes>
    </MemoryRouter>
  );
  return screen.findByTestId('api-key-detail-status');
}

describe('ApiKeyDetailPage — personal keys', () => {
  beforeEach(() => jest.clearAllMocks());

  it('marks a personal key, shows its expiry and offers no Rotate', async () => {
    const status = await openKeyPage(
      key({
        issuer: { actor: 'dana@example.com', method: 'ide_sign_in' },
        expires_at: '2099-01-01T00:00:00Z',
      })
    );
    expect(status).toHaveTextContent('Active');
    expect(screen.getByTestId('api-key-detail-personal-notice')).toBeInTheDocument();
    expect(screen.getByTestId('api-key-detail-expires')).not.toHaveTextContent('Never');
    expect(screen.queryByTestId('api-key-detail-rotate')).not.toBeInTheDocument();
    expect(screen.getByRole('button', { name: /Revoke/ })).toBeInTheDocument();
  });

  it('offers Rotate on an operator key that never expires', async () => {
    const status = await openKeyPage(key({}));
    expect(status).toHaveTextContent('Active');
    expect(screen.queryByTestId('api-key-detail-personal-notice')).not.toBeInTheDocument();
    expect(screen.getByTestId('api-key-detail-expires')).toHaveTextContent('Never');
    expect(screen.getByTestId('api-key-detail-rotate')).toBeInTheDocument();
  });

  it('shows an active key past its expiry as Expired', async () => {
    const status = await openKeyPage(key({ expires_at: '2020-01-01T00:00:00Z' }));
    expect(status).toHaveTextContent('Expired');
  });
});

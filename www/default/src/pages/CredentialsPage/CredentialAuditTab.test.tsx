import React from 'react';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import CredentialAuditTab from './CredentialAuditTab';
import { apiClient } from '../../api';
import { formatDateTime } from '../../utils/stringUtils';

jest.mock('../../api', () => ({
  apiClient: {
    fetch: jest.fn(),
  },
}));

const mockFetch = apiClient.fetch as jest.Mock;

const OCCURRED_AT = '2026-08-13T14:00:00Z';

describe('credential audit time', () => {
  it('shows when each delegation event occurred', async () => {
    mockFetch.mockResolvedValue({
      ok: true,
      json: async () => ({
        events: [
          {
            event_id: '0f9c4d2e-6b1a-4c55-9d0e-7a2b8c1d3e44',
            occurred_at: OCCURRED_AT,
            event: 'token_injected',
            provider_id: 'github',
            via_fabric: false,
          },
        ],
        total: 1,
        page: 1,
        page_size: 25,
        total_pages: 1,
      }),
    });

    render(
      <MemoryRouter>
        <CredentialAuditTab />
      </MemoryRouter>
    );

    const time = await screen.findByTitle(formatDateTime(OCCURRED_AT, true));
    expect(time).toHaveTextContent(formatDateTime(OCCURRED_AT, true));
  });
});

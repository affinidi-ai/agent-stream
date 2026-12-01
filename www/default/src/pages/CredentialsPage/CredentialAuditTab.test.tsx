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

function answerOnePage(extra: Record<string, unknown> = {}) {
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
      ...extra,
    }),
  });
}

function renderTab() {
  render(
    <MemoryRouter>
      <CredentialAuditTab />
    </MemoryRouter>
  );
}

describe('credential audit time', () => {
  it('shows when each delegation event occurred', async () => {
    answerOnePage();

    renderTab();

    const time = await screen.findByTitle(formatDateTime(OCCURRED_AT, true));
    expect(time).toHaveTextContent(formatDateTime(OCCURRED_AT, true));
  });
});

describe('credential audit rows that cannot be read', () => {
  it('says how many rows the server could not read', async () => {
    answerOnePage({ unreadable_rows: 2 });

    renderTab();

    expect(await screen.findByTestId('credential-audit-unreadable-rows')).toHaveTextContent(
      '2 audit log rows could not be read and are not shown.'
    );
  });

  it('shows no notice when every row was read', async () => {
    answerOnePage();

    renderTab();

    await screen.findByTitle(formatDateTime(OCCURRED_AT, true));
    expect(screen.queryByTestId('credential-audit-unreadable-rows')).not.toBeInTheDocument();
  });
});

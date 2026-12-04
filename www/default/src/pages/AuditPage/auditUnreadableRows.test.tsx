import React from 'react';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import AuditPage from './index';
import { apiClient } from '../../api';

jest.mock('../../api', () => ({
  apiClient: {
    get: jest.fn(),
  },
}));

const mockGet = apiClient.get as jest.Mock;

function answerOnePage(extra: Record<string, unknown> = {}) {
  mockGet.mockResolvedValue({
    data: {
      events: [
        {
          event_id: '0f9c4d2e-6b1a-4c55-9d0e-7a2b8c1d3e44',
          occurred_at: '2026-08-13T14:00:00Z',
          event: 'token_injected',
        },
      ],
      total: 1,
      page: 1,
      limit: 50,
      ...extra,
    },
  });
}

describe('audit log rows that cannot be read', () => {
  it('says how many rows the server could not read', async () => {
    answerOnePage({ unreadable_rows: 1 });

    render(<AuditPage />);

    expect(await screen.findByTestId('audit-unreadable-rows')).toHaveTextContent(
      '1 audit log row could not be read and is not shown.'
    );
  });

  it('shows no notice when every row was read', async () => {
    answerOnePage();

    render(<AuditPage />);

    await screen.findByTestId('audit-total-badge');
    expect(screen.queryByTestId('audit-unreadable-rows')).not.toBeInTheDocument();
  });
});

import React from 'react';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import AuditDetailPanel from './AuditDetailPanel';
import AuditListItem from './AuditListItem';
import type { AuditEntry } from './types';
import { formatDateTime } from '../../utils/stringUtils';

const OCCURRED_AT = '2026-08-13T14:00:00Z';

const entry: AuditEntry = {
  event_id: '0f9c4d2e-6b1a-4c55-9d0e-7a2b8c1d3e44',
  occurred_at: OCCURRED_AT,
  event: 'token_injected',
};

describe('audit entry time', () => {
  it('shows when the event occurred in the list', () => {
    render(
      <ul>
        <AuditListItem entry={entry} idx={0} isSelected={false} onSelect={jest.fn()} />
      </ul>
    );

    expect(screen.getByTestId('audit-item-0')).toHaveTextContent(formatDateTime(OCCURRED_AT, true));
    expect(screen.getByTitle(formatDateTime(OCCURRED_AT, true))).toHaveTextContent('system');
  });

  it('shows when the event occurred in the detail panel', () => {
    render(<AuditDetailPanel entry={entry} onTitleClick={jest.fn()} onQuickFilter={jest.fn()} />);

    expect(screen.getByTestId('audit-detail-title')).toHaveTextContent(
      formatDateTime(OCCURRED_AT, true)
    );
  });
});

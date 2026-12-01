import React from 'react';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import { UnreadableAuditRowsNotice } from '../UnreadableAuditRowsNotice';

describe('unreadable audit rows notice', () => {
  it.each([undefined, 0])('shows nothing when every row was read (%p)', count => {
    render(<UnreadableAuditRowsNotice count={count} data-testid="unreadable" />);

    expect(screen.queryByTestId('unreadable')).not.toBeInTheDocument();
  });

  it('says one row could not be read', () => {
    render(<UnreadableAuditRowsNotice count={1} data-testid="unreadable" />);

    expect(screen.getByTestId('unreadable')).toHaveTextContent(
      '1 audit log row could not be read and is not shown.'
    );
    expect(screen.getByRole('status')).toBe(screen.getByTestId('unreadable'));
  });

  it('says how many rows could not be read', () => {
    render(<UnreadableAuditRowsNotice count={3} data-testid="unreadable" />);

    expect(screen.getByTestId('unreadable')).toHaveTextContent(
      '3 audit log rows could not be read and are not shown.'
    );
  });
});

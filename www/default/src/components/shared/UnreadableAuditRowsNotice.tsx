import React from 'react';

interface UnreadableAuditRowsNoticeProps {
  /** `unreadable_rows` from an audit log page; absent when every row was read. */
  count?: number;
  'data-testid': string;
}

/** Says how many audit log rows the server could not read, and shows nothing when there are none. */
export const UnreadableAuditRowsNotice: React.FC<UnreadableAuditRowsNoticeProps> = ({
  count,
  'data-testid': testId,
}) => {
  if (!count) return null;
  const rows =
    count === 1
      ? '1 audit log row could not be read and is not shown.'
      : `${count} audit log rows could not be read and are not shown.`;
  return (
    <div
      className="alert alert-warning d-flex align-items-start mb-3"
      role="status"
      data-testid={testId}
    >
      <i className="fas fa-exclamation-triangle mt-1 me-2" aria-hidden="true" />
      <div className="small">
        {rows} The appliance log records the count; the rows stay in the log file as written.
      </div>
    </div>
  );
};

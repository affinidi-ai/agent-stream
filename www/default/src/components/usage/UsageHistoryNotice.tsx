import React from 'react';
import { formatDateTime } from '../../utils/stringUtils';
import { windowForSecs } from './usageSeries';
import { useUsageHistory } from './useUsageHistory';

interface UsageHistoryNoticeProps {
  /** Width of the selected window in seconds. */
  windowSecs: number;
  /** Seconds the selected window's right edge sits behind now. */
  endOffset: number;
  /** Also says that per-member figures start then, for a Team's Usage tab. */
  perMember?: boolean;
  'data-testid': string;
}

/** Says that usage recorded before the `double_counted_before` marker may count calls made
 * through an IDE Surface twice, while the selected window starts before that instant. */
const UsageHistoryNotice: React.FC<UsageHistoryNoticeProps> = ({
  windowSecs,
  endOffset,
  perMember = false,
  'data-testid': testId,
}) => {
  const doubleCountedBefore = useUsageHistory();
  if (doubleCountedBefore === null) return null;
  if (windowForSecs(windowSecs, endOffset).from >= doubleCountedBefore) return null;
  const date = formatDateTime(new Date(doubleCountedBefore * 1000), true);
  return (
    <div
      className="alert alert-warning d-flex align-items-start mb-3"
      role="status"
      data-testid={testId}
    >
      <i className="fas fa-exclamation-triangle mt-1 me-2" aria-hidden="true" />
      <div className="small">
        Usage before {date} was recorded by an earlier version, which counted calls made through an
        IDE Surface twice.
        {perMember && ` Per-member figures start on ${date}.`}
      </div>
    </div>
  );
};

export default UsageHistoryNotice;

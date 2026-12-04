import React from 'react';

interface BudgetUsageUnavailableNoticeProps {
  'data-testid': string;
}

/** Says that a list's budget and token figures could not be read, so its bars show a dash
 * rather than zero. */
const BudgetUsageUnavailableNotice: React.FC<BudgetUsageUnavailableNoticeProps> = ({
  'data-testid': testId,
}) => (
  <div
    className="alert alert-warning d-flex align-items-start mb-3"
    role="status"
    data-testid={testId}
  >
    <i className="fas fa-exclamation-triangle mt-1 me-2" aria-hidden="true" />
    <div className="small">
      Budget and token usage could not be loaded, so the Budget and Tokens columns show no figures.
    </div>
  </div>
);

export default BudgetUsageUnavailableNotice;

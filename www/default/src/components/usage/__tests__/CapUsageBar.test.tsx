import React from 'react';
import { render, screen } from '@testing-library/react';
import CapUsageBar, { USAGE_UNAVAILABLE_HINT } from '../CapUsageBar';
import { BILLED_SPEND_HINT } from '../usageSeries';

describe('CapUsageBar', () => {
  it('labels a budget figure as billed against its cap', () => {
    render(<CapUsageBar used={1} cap={10} kind="usd" />);
    expect(screen.getByTitle(BILLED_SPEND_HINT)).toHaveTextContent('$1.00 billed / $10.00 (10%)');
    expect(screen.getByRole('progressbar')).toHaveAttribute(
      'aria-label',
      '$1.00 billed of $10.00 (10.0%)'
    );
  });

  it('labels a budget figure as billed when there is no limit', () => {
    render(<CapUsageBar used={1} kind="usd" />);
    expect(screen.getByTitle(BILLED_SPEND_HINT)).toHaveTextContent('$1.00 billed · no limit');
    expect(screen.queryByRole('progressbar')).not.toBeInTheDocument();
  });

  it('leaves a token figure without the billed label or hint', () => {
    render(<CapUsageBar used={1500} cap={3000} kind="tokens" />);
    expect(screen.getByText('1.5K / 3.0K')).toBeInTheDocument();
    expect(screen.getByRole('progressbar')).toHaveAttribute('aria-label', '1.5K of 3.0K (50.0%)');
    expect(screen.queryByText(/billed/)).not.toBeInTheDocument();
    expect(screen.queryByTitle(BILLED_SPEND_HINT)).not.toBeInTheDocument();
  });

  it('shows a dash against the cap, and no bar, when the figure could not be read', () => {
    render(<CapUsageBar used={null} cap={10} kind="usd" />);
    expect(screen.getByTitle(USAGE_UNAVAILABLE_HINT)).toHaveTextContent('— / $10.00');
    expect(screen.queryByRole('progressbar')).not.toBeInTheDocument();
    expect(screen.queryByText(/billed/)).not.toBeInTheDocument();
  });

  it('shows only a dash for an unreadable figure with no limit', () => {
    render(<CapUsageBar used={null} kind="tokens" />);
    expect(screen.getByTitle(USAGE_UNAVAILABLE_HINT)).toHaveTextContent(/^—$/);
    expect(screen.queryByText(/no limit/)).not.toBeInTheDocument();
  });

  it('leaves an unlimited token figure without the billed label', () => {
    render(<CapUsageBar used={1500} kind="tokens" />);
    expect(screen.getByText('1.5K')).toBeInTheDocument();
    expect(screen.getByText('· no limit')).toBeInTheDocument();
    expect(screen.queryByText(/billed/)).not.toBeInTheDocument();
  });
});

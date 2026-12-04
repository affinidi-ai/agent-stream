import React from 'react';
import { render, screen } from '@testing-library/react';
import '@testing-library/jest-dom';
import UsageHistoryNotice from '../UsageHistoryNotice';
import { formatDateTime } from '../../../utils/stringUtils';

let mockDoubleCountedBefore: number | null = null;

jest.mock('../useUsageHistory', () => ({
  useUsageHistory: () => mockDoubleCountedBefore,
}));

const NOW = 1_800_000_000;
const HOUR = 3_600;
const DAY = 86_400;
const TEST_ID = 'usage-history-notice';

const dateOf = (unixSecs: number) => formatDateTime(new Date(unixSecs * 1000), true);

const renderNotice = (windowSecs: number, endOffset: number, perMember?: boolean) =>
  render(
    <UsageHistoryNotice
      windowSecs={windowSecs}
      endOffset={endOffset}
      perMember={perMember}
      data-testid={TEST_ID}
    />
  );

describe('UsageHistoryNotice', () => {
  beforeEach(() => {
    jest.spyOn(Date, 'now').mockReturnValue(NOW * 1000);
  });

  afterEach(() => {
    jest.restoreAllMocks();
  });

  it('says usage before the upgrade double counted IDE Surface calls when the window starts before it', () => {
    mockDoubleCountedBefore = NOW - HOUR;
    renderNotice(DAY, 0);

    const notice = screen.getByTestId(TEST_ID);
    expect(notice).toHaveAttribute('role', 'status');
    expect(notice).toHaveTextContent(
      `Usage before ${dateOf(NOW - HOUR)} was recorded by an earlier version, which counted calls made through an IDE Surface twice.`
    );
    expect(notice).not.toHaveTextContent('Per-member');
  });

  it('adds when per-member figures start for a team', () => {
    mockDoubleCountedBefore = NOW - HOUR;
    renderNotice(DAY, 0, true);

    expect(screen.getByTestId(TEST_ID)).toHaveTextContent(
      `Per-member figures start on ${dateOf(NOW - HOUR)}.`
    );
  });

  it('counts a window panned into the past from where it starts', () => {
    mockDoubleCountedBefore = NOW - DAY;
    renderNotice(HOUR, DAY);

    expect(screen.getByTestId(TEST_ID)).toBeInTheDocument();
  });

  it('is hidden when the window starts at the upgrade', () => {
    mockDoubleCountedBefore = NOW - DAY;
    renderNotice(DAY, 0);

    expect(screen.queryByTestId(TEST_ID)).not.toBeInTheDocument();
  });

  it('is hidden when the window starts after the upgrade', () => {
    mockDoubleCountedBefore = NOW - 2 * DAY;
    renderNotice(DAY, 0, true);

    expect(screen.queryByTestId(TEST_ID)).not.toBeInTheDocument();
  });

  it('is hidden on an appliance with no double-counted history', () => {
    mockDoubleCountedBefore = null;
    renderNotice(DAY * 365, 0, true);

    expect(screen.queryByTestId(TEST_ID)).not.toBeInTheDocument();
  });
});

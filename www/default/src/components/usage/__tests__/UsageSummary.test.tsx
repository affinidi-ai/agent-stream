import React from 'react';
import { render, screen, within } from '@testing-library/react';
import UsageSummary from '../UsageSummary';
import { BILLED_SPEND_HINT, sumWindow, type SeriesResponse } from '../usageSeries';

const series = (key: string, points: SeriesResponse['points']): SeriesResponse => ({
  key,
  resolution: '1h',
  step_secs: 3600,
  points,
});

describe('sumWindow', () => {
  it('sums the billed part of the spend beside the catalog spend', () => {
    const totals = sumWindow(
      series('team:t1', [
        { t: 0, cost: 0.3, billed_cost: 0, tokens: 10, requests: 1 },
        { t: 3600, cost: 0.2, billed_cost: 0.2, tokens: 5, requests: 1 },
      ])
    );
    expect(totals.cost).toBeCloseTo(0.5);
    expect(totals.billed).toBeCloseTo(0.2);
    expect(totals.tokens).toBe(15);
    expect(totals.requests).toBe(2);
  });

  it('reports nothing billed for a missing series', () => {
    expect(sumWindow(undefined)).toEqual({ cost: 0, billed: 0, tokens: 0, requests: 0 });
  });
});

describe('UsageSummary', () => {
  it('heads with the team spend and shows what was billed, in total and per row', () => {
    render(
      <UsageSummary
        series={[
          series('team:t1', [{ t: 0, cost: 0.9, billed_cost: 0.25, tokens: 50, requests: 5 }]),
          series('member:m1', [{ t: 0, cost: 0.4, billed_cost: 0.1, tokens: 20, requests: 2 }]),
        ]}
        primaryKey="team:t1"
        items={[{ id: 'm1', label: 'Dev', key: 'member:m1' }]}
        itemHeading="Member"
        itemsTitle="Per member"
        emptyItemsText="No members."
      />
    );
    expect(screen.getByTestId('usage-summary-spend')).toHaveTextContent('$0.90');
    expect(screen.getByTestId('usage-summary-spend')).not.toHaveTextContent('$0.40');
    expect(screen.getByTestId('usage-summary-billed')).toHaveTextContent('$0.25 billed');
    expect(screen.getByTestId('usage-summary-billed')).toHaveAttribute('title', BILLED_SPEND_HINT);
    const cells = within(screen.getByRole('row', { name: /Dev/ })).getAllByRole('cell');
    expect(cells[1]).toHaveTextContent('$0.40');
    expect(cells[2]).toHaveTextContent('$0.10');
    expect(cells[3]).toHaveTextContent('20');
    expect(cells[4]).toHaveTextContent('2');
  });

  it('heads with the catalog spend while nothing is billed on owned keys', () => {
    render(
      <UsageSummary
        series={[series('team:t1', [{ t: 0, cost: 0.4, billed_cost: 0, tokens: 20, requests: 2 }])]}
        primaryKey="team:t1"
        items={[]}
        itemHeading="Member"
        itemsTitle="Per member"
        emptyItemsText="No members."
      />
    );
    expect(screen.getByTestId('usage-summary-spend')).toHaveTextContent('$0.40');
    expect(screen.getByTestId('usage-summary-billed')).toHaveTextContent('$0.00 billed');
  });
});

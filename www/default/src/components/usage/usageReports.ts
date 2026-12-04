/** A Member's spend in its current budget period, as enforcement counts it. */
export interface MemberPeriodUsage {
  total_cost: number;
  total_tokens: number;
  period_start: string;
  period_end: string;
}

/** A Member's budget-period usage with its label and caps, as `/members/usage` and a Team
 * usage report list it. */
export interface MemberUsageReport extends MemberPeriodUsage {
  member_id: string;
  label: string;
  monthly_budget_usd?: number | null;
  monthly_token_cap?: number | null;
}

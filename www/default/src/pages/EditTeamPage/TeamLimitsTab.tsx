import React from 'react';
import CapUsageBar from '../../components/usage/CapUsageBar';
import { teamKey } from '../../components/usage/usageSeries';
import { useCapUsage } from '../../components/usage/useCapUsage';
import { numberOrEmpty, toOptionalNumber, type Team, type TeamUsageReport } from './teamHelpers';

interface TeamLimitsTabProps {
  team: Team;
  /** The Team's `/teams/{id}/usage` report: the figures its caps are enforced on. */
  usage: TeamUsageReport | null;
  usageLoading: boolean;
  onUpdate: (patch: Partial<Team>) => void;
}

const TeamLimitsTab: React.FC<TeamLimitsTabProps> = ({ team, usage, usageLoading, onUpdate }) => {
  const reportMissing = !usage && !usageLoading;
  const telemetry = useCapUsage(team.id && reportMissing ? teamKey(team.id) : null);
  const used = usage
    ? { cost: usage.total_cost, tokens: usage.total_tokens }
    : telemetry && { cost: telemetry.billed, tokens: telemetry.tokens };
  return (
    <>
      <h6 className="text-primary mt-2">Team-wide monthly caps</h6>
      <p className="text-muted">
        <small>
          Applied across every surface the team&apos;s members call, on top of each member&apos;s
          own caps. The budget counts billed spend (calls on a platform key). Calls on a
          caller&apos;s own or a customer-stored key show under Spend on the Usage tab but
          don&apos;t count. The token cap counts every token.
        </small>
      </p>
      <div className="row">
        <div className="col-md-6 mb-3">
          <label className="form-label">Budget (USD)</label>
          <input
            type="number"
            min="0"
            className="form-control"
            value={numberOrEmpty(team.monthly_budget_usd)}
            onChange={e => onUpdate({ monthly_budget_usd: toOptionalNumber(e.target.value) })}
            placeholder="No limit"
          />
          {used && (
            <div className="mt-2">
              <CapUsageBar used={used.cost} cap={team.monthly_budget_usd} kind="usd" />
            </div>
          )}
        </div>
        <div className="col-md-6 mb-3">
          <label className="form-label">Token cap</label>
          <input
            type="number"
            min="0"
            className="form-control"
            value={numberOrEmpty(team.monthly_token_cap)}
            onChange={e => onUpdate({ monthly_token_cap: toOptionalNumber(e.target.value) })}
            placeholder="No limit"
          />
          {used && (
            <div className="mt-2">
              <CapUsageBar used={used.tokens} cap={team.monthly_token_cap} kind="tokens" />
            </div>
          )}
        </div>
      </div>
    </>
  );
};

export default TeamLimitsTab;

import React from 'react';
import {
  DidMethodSupport,
  didHostReason,
  needsReachableDidHost,
  webDidBlocked,
  webDidReason,
  webDidsBlocked,
} from '../../utils/didMethods';

interface DidMethodFieldProps {
  id?: string;
  value: string;
  onChange: (method: string) => void;
  /** Where this gateway's DIDs live; `null` when unknown. */
  support: DidMethodSupport | null;
  /**
   * The support is still loading. With no `value` yet, the select shows a placeholder
   * instead of committing a default.
   */
  loading?: boolean;
  /** Whether the mediator is on this machine or its private network; `undefined` while it isn't known. */
  mediatorIsLocal?: boolean;
  /** Whether the mediator is on this machine; `undefined` while it isn't known. */
  mediatorIsLoopback?: boolean;
  help: string;
  labelClassName?: string;
  testId?: string;
}

/**
 * The DID method select. On a gateway whose DIDs live on a loopback host it disables
 * did:web and did:webvh for a mediator known to be on another machine, and always explains why. On a
 * `localhost` name it disables did:web for every mediator, and always explains why. On a
 * local host (loopback or private) it explains the risk while did:web or did:webvh is
 * selected and the mediator isn't known to reach it (on this machine for a loopback host,
 * on this machine or the private network for a private one); a
 * private host gets the softer wording, since a mediator on the same network might reach it.
 */
const DidMethodField: React.FC<DidMethodFieldProps> = ({
  id = 'didMethod',
  value,
  onChange,
  support,
  loading = false,
  mediatorIsLocal,
  mediatorIsLoopback,
  help,
  labelClassName,
  testId,
}) => {
  const blocked = webDidsBlocked(support, mediatorIsLoopback);
  const mediatorReachesDidHost = support?.did_host_is_loopback
    ? mediatorIsLoopback
    : mediatorIsLocal;
  const webBlocked = webDidBlocked(support);
  // Whenever an option is disabled its reason shows, so a switch to Peer is never silent.
  const showReason =
    blocked ||
    (Boolean(support?.did_host_is_local) &&
      mediatorReachesDidHost !== true &&
      needsReachableDidHost(value) &&
      !(webBlocked && value === 'web'));
  // The hosted-mediator reason already covers did:web.
  const showWebReason = webBlocked && !blocked;
  const helpId = `${id}-help`;
  const reasonId = `${id}-local-host-reason`;
  const webReasonId = `${id}-web-reason`;
  const describedBy = [
    helpId,
    ...(showReason ? [reasonId] : []),
    ...(showWebReason ? [webReasonId] : []),
  ].join(' ');

  return (
    <div className="mb-3">
      <label htmlFor={id} className={labelClassName}>
        DID Method
      </label>
      <select
        className="form-select"
        id={id}
        value={value}
        onChange={e => onChange(e.target.value)}
        aria-describedby={describedBy}
        aria-busy={loading || undefined}
        data-testid={testId}
      >
        {!value && (
          <option value="" disabled>
            {loading ? 'Checking which DID methods work here...' : 'Select a DID method'}
          </option>
        )}
        <option value="web" disabled={blocked || webBlocked}>
          Web (did:web)
        </option>
        <option value="webvh" disabled={blocked}>
          WebVH (did:webvh)
        </option>
        <option value="peer">Peer (did:peer)</option>
      </select>
      <small id={helpId} className="form-text text-muted d-block">
        {help}
      </small>
      {showReason && support && (
        <small
          id={reasonId}
          className="form-text text-muted d-block"
          data-testid="did-method-local-host-reason"
        >
          <i className="fas fa-info-circle me-1" aria-hidden="true"></i>
          {didHostReason(support)}
        </small>
      )}
      {showWebReason && support && (
        <small
          id={webReasonId}
          className="form-text text-muted d-block"
          data-testid="did-method-web-reason"
        >
          <i className="fas fa-info-circle me-1" aria-hidden="true"></i>
          {webDidReason(support.did_host)}
        </small>
      )}
    </div>
  );
};

export default DidMethodField;

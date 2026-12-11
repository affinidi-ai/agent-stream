import React, { useState } from 'react';
import DidMethodField from '../shared/DidMethodField';
import {
  DidMethodSupport,
  effectiveDidMethod,
  isLocalMediatorUrl,
  isLoopbackMediatorUrl,
  mediatorHostOf,
} from '../../utils/didMethods';
import { decodeUrlInput } from '../../utils/urlValidation';

interface EnterDetailsStepProps {
  /**
   * Called with the method the connection uses (the pick, or Peer when it can't work)
   * and the user's own pick, which the wizard keeps.
   */
  onNext: (name: string, description: string, didMethod: string, pickedDidMethod: string) => void;
  /** Goes back to the link, handing over what was entered so it survives the trip. */
  onBack: (name: string, description: string, pickedDidMethod: string) => void;
  onCancel: () => void;
  initialName?: string;
  initialDescription?: string;
  /** The DID method picked before; empty when none was, so the default applies. */
  initialDidMethod?: string;
  /** Where this gateway's DIDs live; `null` when unknown. */
  didMethodSupport?: DidMethodSupport | null;
  /** `didMethodSupport` is still loading: no default yet, and Next waits for it. */
  didMethodLoading?: boolean;
  /** The invitation link entered on the previous step; its host is the inviter's mediator. */
  oobLink?: string;
}

const EnterDetailsStep: React.FC<EnterDetailsStepProps> = ({
  onNext,
  onBack,
  onCancel,
  initialName = '',
  initialDescription = '',
  initialDidMethod = '',
  didMethodSupport = null,
  didMethodLoading = false,
  oobLink = '',
}) => {
  const [name, setName] = useState(initialName);
  const [description, setDescription] = useState(initialDescription);
  const [pickedDidMethod, setPickedDidMethod] = useState(initialDidMethod);
  // The inviter's mediator is known from the link, so a pick it can't work with is
  // disabled with its reason and the connection uses Peer; the pick itself is kept.
  const linkUrl = decodeUrlInput(oobLink);
  const mediatorHost = mediatorHostOf(linkUrl);
  const mediatorIsLocal = isLocalMediatorUrl(linkUrl);
  const mediatorIsLoopback = isLoopbackMediatorUrl(linkUrl);
  const didMethod = effectiveDidMethod(
    pickedDidMethod,
    didMethodSupport,
    mediatorIsLoopback,
    didMethodLoading
  );
  const [error, setError] = useState('');

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();

    if (didMethodLoading) return;

    if (!name.trim()) {
      setError('Agent Stream name is required');
      return;
    }

    onNext(name.trim(), description.trim(), didMethod, pickedDidMethod);
  };

  return (
    <div className="card shadow">
      <div className="card-header py-3">
        <h6 className="m-0 font-weight-bold text-primary">
          <i className="fas fa-info-circle me-2"></i> Enter Agent Stream Details
        </h6>
      </div>
      <div className="card-body">
        <p className="text-muted">
          Provide a name and description for the Agent Stream you're connecting to. This will help
          you identify it in your Agent Stream list.
        </p>

        {error && (
          <div className="alert alert-danger alert-dismissible fade show" role="alert">
            {error}
            <button
              type="button"
              className="btn-close"
              onClick={() => setError('')}
              aria-label="Close"
            />
          </div>
        )}

        <form onSubmit={handleSubmit}>
          <div className="mb-3">
            <label htmlFor="gatewayName">
              Agent Stream Name <span className="text-danger">*</span>
            </label>
            <input
              type="text"
              className="form-control"
              id="gatewayName"
              value={name}
              onChange={e => setName(e.target.value)}
              required
            />
            <small className="form-text text-muted">
              Choose a descriptive name to easily identify this Agent Stream Connection Point
            </small>
          </div>

          <div className="mb-3">
            <label htmlFor="gatewayDescription">Description (Optional)</label>
            <input
              className="form-control"
              id="gatewayDescription"
              value={description}
              onChange={e => setDescription(e.target.value)}
            />
            <small className="form-text text-muted">
              Add any additional details about this Agent Stream Connection Point
            </small>
          </div>

          {mediatorHost && (
            <p className="mb-2" data-testid="oob-inviter-mediator">
              <span className="text-muted">Inviter's mediator:</span>{' '}
              <span className="font-monospace">{mediatorHost}</span>
            </p>
          )}

          <DidMethodField
            value={didMethod}
            onChange={setPickedDidMethod}
            support={didMethodSupport}
            loading={didMethodLoading}
            mediatorIsLocal={mediatorIsLocal}
            mediatorIsLoopback={mediatorIsLoopback}
            help="The DID method used to generate the identity for this connection. Web and WebVH are disabled when the inviter's mediator can't fetch DIDs from this gateway."
            testId="wizard-oob-did-method-select"
          />

          <div className="d-flex justify-content-between">
            <div>
              <button
                type="button"
                className="btn btn-secondary me-2"
                onClick={() => onBack(name, description, pickedDidMethod)}
                data-testid="wizard-back"
              >
                <i className="fas fa-arrow-left me-1"></i> Back
              </button>
              <button type="button" className="btn btn-secondary" onClick={onCancel}>
                <i className="fas fa-times me-1"></i> Cancel
              </button>
            </div>
            <button
              type="submit"
              className="btn btn-primary"
              disabled={didMethodLoading}
              data-testid="wizard-next"
            >
              Next <i className="fas fa-arrow-right ms-1"></i>
            </button>
          </div>
        </form>
      </div>
    </div>
  );
};

export default EnterDetailsStep;

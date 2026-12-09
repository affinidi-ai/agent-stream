import React, { useState } from 'react';
import DidMethodField from '../shared/DidMethodField';
import { DidMethodSupport, effectiveDidMethod } from '../../utils/didMethods';

interface EnterDetailsStepProps {
  onNext: (name: string, description: string, didMethod: string) => void;
  onCancel: () => void;
  initialName?: string;
  initialDescription?: string;
  /** The DID method picked earlier; empty when none was, so the default applies. */
  initialDidMethod?: string;
  /** Where this gateway's DIDs live; `null` when unknown. */
  didMethodSupport?: DidMethodSupport | null;
  /** `didMethodSupport` is still loading: no default yet, and Next waits for it. */
  didMethodLoading?: boolean;
  /**
   * Whether the mediator of the link entered earlier is local; `undefined` when no link
   * is known. A pick that link's mediator can't work with stays selected, with its reason.
   */
  linkMediatorIsLocal?: boolean;
}

const EnterDetailsStep: React.FC<EnterDetailsStepProps> = ({
  onNext,
  onCancel,
  initialName = '',
  initialDescription = '',
  initialDidMethod = '',
  didMethodSupport = null,
  didMethodLoading = false,
  linkMediatorIsLocal,
}) => {
  const [name, setName] = useState(initialName);
  const [description, setDescription] = useState(initialDescription);
  const [pickedDidMethod, setPickedDidMethod] = useState(initialDidMethod);
  const didMethod = effectiveDidMethod(
    pickedDidMethod,
    didMethodSupport,
    undefined,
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

    onNext(name.trim(), description.trim(), didMethod);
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

          <DidMethodField
            value={didMethod}
            onChange={setPickedDidMethod}
            support={didMethodSupport}
            loading={didMethodLoading}
            mediatorIsLocal={linkMediatorIsLocal}
            otherMediatorUnknown={linkMediatorIsLocal === undefined}
            help="The DID method used to generate the identity for this connection. A did:web or did:webvh is checked again once you enter the link."
            testId="wizard-oob-did-method-select"
          />

          <div className="d-flex justify-content-between">
            <button type="button" className="btn btn-secondary" onClick={onCancel}>
              <i className="fas fa-times me-1"></i> Cancel
            </button>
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

import React, { useEffect, useRef, useState } from 'react';
import { apiClient } from '../../api';
import type { MediatorAccessRefusal } from '../shared/MediatorAccessStep';
import { ADD_GATEWAY_DID_LABELS, mediatorAccessRefusal } from '../../utils/mediatorAccess';

interface ConnectStepProps {
  /** The gateway paused for mediator access, which this step continues. */
  gatewayId: string;
  /** Shown as the host being connected to; empty when the link isn't known (a resumed pairing). */
  oobLink: string;
  onConnected: (gateway: any) => void;
  /** Left out when there is no earlier step to go back to; the error then offers Try Again only. */
  onBack?: () => void;
  onCancel: () => void;
  /** The mediator still refuses one of the gateway's DIDs. */
  onRefused: (refusal: MediatorAccessRefusal) => void;
}

const ConnectStep: React.FC<ConnectStepProps> = ({
  gatewayId,
  oobLink,
  onConnected,
  onBack,
  onCancel,
  onRefused,
}) => {
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState('');
  const [progress, setProgress] = useState(0);
  const [statusMessage, setStatusMessage] = useState('Initializing connection...');

  const connectCalledRef = useRef(false);
  // A request that finishes after this step has left the screen (the wizard moved to
  // another pairing or page) must not call its callbacks or set its state.
  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  useEffect(() => {
    if (connectCalledRef.current) return;
    connectCalledRef.current = true;
    connectToGateway();
  }, [gatewayId]);

  const connectToGateway = async () => {
    try {
      setLoading(true);
      setError('');
      setProgress(10);
      setStatusMessage('Parsing connection point link...');

      await new Promise(resolve => setTimeout(resolve, 500));
      setProgress(30);
      setStatusMessage('Establishing DIDComm connection...');

      const response = await apiClient.post(
        `/gateways/${encodeURIComponent(gatewayId)}/continue`,
        {}
      );

      if (!mountedRef.current) return;
      setProgress(70);
      setStatusMessage('Retrieving gateway details...');

      await new Promise(resolve => setTimeout(resolve, 500));
      setProgress(100);
      setStatusMessage('Connection established successfully!');

      // Wait a moment before transitioning
      await new Promise(resolve => setTimeout(resolve, 800));

      if (!mountedRef.current) return;
      onConnected(response.data.gateway);
    } catch (err: any) {
      if (!mountedRef.current) return;
      console.error('Failed to connect to gateway:', err);
      const refusal = mediatorAccessRefusal(err, ADD_GATEWAY_DID_LABELS);
      if (refusal) {
        onRefused(refusal);
        return;
      }
      setError(
        err.response?.data?.error ||
          err.message ||
          'Failed to connect to gateway. Please check the link and try again.'
      );
      setLoading(false);
    }
  };

  const handleRetry = () => {
    connectToGateway();
  };

  return (
    <div className="card shadow" data-testid="wizard-step-connect">
      <div className="card-header py-3">
        <h6 className="m-0 font-weight-bold text-primary">
          <i className="fas fa-plug me-2"></i> Connecting to Gateway
        </h6>
      </div>
      <div className="card-body">
        {error ? (
          <>
            <div className="alert alert-danger" role="alert" data-testid="wizard-oob-connect-error">
              <i className="fas fa-exclamation-circle me-2"></i>
              <strong>Connection Failed</strong>
              <p className="mb-0 mt-2">{error}</p>
            </div>

            <div className="alert alert-info" role="alert">
              <i className="fas fa-info-circle me-2"></i>
              <strong>Troubleshooting Tips:</strong>
              <ul className="mb-0 mt-2">
                <li>Verify that the connection point link is correct and hasn't expired</li>
                <li>Ensure your network connection is stable</li>
                <li>Check that the gateway's mediator is accessible</li>
                <li>Contact the gateway owner if the problem persists</li>
              </ul>
            </div>

            <div className="d-flex justify-content-between mt-4">
              {onBack ? (
                <button type="button" className="btn btn-secondary" onClick={onBack}>
                  <i className="fas fa-arrow-left me-2"></i> Back
                </button>
              ) : (
                <span />
              )}
              <div>
                <button type="button" className="btn btn-outline-secondary me-2" onClick={onCancel}>
                  <i className="fas fa-times me-2"></i> Cancel
                </button>
                <button
                  type="button"
                  className="btn btn-primary"
                  onClick={handleRetry}
                  data-testid="wizard-oob-connect-retry-button"
                >
                  <i className="fas fa-redo me-2"></i> Try Again
                </button>
              </div>
            </div>
          </>
        ) : (
          <>
            <div className="text-center py-5">
              <div className="mb-4">
                <div
                  className="spinner-border text-primary"
                  style={{ width: '3rem', height: '3rem' }}
                  role="status"
                >
                  <span className="visually-hidden"></span>
                </div>
              </div>

              <h5 className="mb-3">{statusMessage}</h5>

              <div className="progress mb-3" style={{ height: '25px' }}>
                <div
                  className="progress-bar progress-bar-striped progress-bar-animated"
                  role="progressbar"
                  style={{ width: `${progress}%` }}
                  aria-valuenow={progress}
                  aria-valuemin={0}
                  aria-valuemax={100}
                >
                  {progress}%
                </div>
              </div>

              {oobLink && (
                <p className="text-muted small">
                  <i className="fas fa-link me-2"></i>
                  Connecting to: {new URL(oobLink).origin}
                </p>
              )}
            </div>

            <div className="alert alert-info" role="alert">
              <i className="fas fa-info-circle me-2"></i>
              <strong>What's happening?</strong>
              <p className="mb-0 mt-2">
                We're using the connection point link to establish a secure DIDComm connection with
                the gateway. This process authenticates both parties and sets up encrypted
                communication channels.
              </p>
            </div>
          </>
        )}
      </div>
    </div>
  );
};

export default ConnectStep;

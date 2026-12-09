import React, { useEffect, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import './OnboardWizard.css';
import { apiClient } from '../api';
import MediatorAccessStep, { MediatorAccessRefusal } from '../components/shared/MediatorAccessStep';
import ResumeUnavailableCard from '../components/shared/ResumeUnavailableCard';
import { formatDateTime } from '../utils/stringUtils';
import {
  ADD_GATEWAY_DID_LABELS,
  MediatorAccess,
  labelledDids,
  mediatorAccessExpired,
} from '../utils/mediatorAccess';
import { decodeUrlInput } from '../utils/urlValidation';
import {
  effectiveDidMethod,
  hostedInviterMediatorReason,
  isLocalMediatorUrl,
  useDidMethodSupport,
} from '../utils/didMethods';

// Import step components
import EnterDetailsStep from '../components/gateway-add-via-oob/EnterDetailsStep';
import EnterOOBLinkStep from '../components/gateway-add-via-oob/EnterOOBLinkStep';
import ConnectStep from '../components/gateway-add-via-oob/ConnectStep';
import CompleteStep from '../components/gateway-add-via-oob/CompleteStep';

// Define wizard steps
type WizardStep = 'enter-details' | 'enter-link' | 'mediator-access' | 'connect' | 'complete';

interface WizardState {
  currentStep: WizardStep;
  name: string | null;
  description: string | null;
  /** Empty until the details are entered, so the details step offers the default. */
  didMethod: string;
  oobLink: string | null;
  secret: string | null;
  gateway: any;
  mediatorAccess: MediatorAccess | null;
}

const AddGatewayViaOOBWizardPage: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const resumeId = searchParams.get('resume');

  const [wizardState, setWizardState] = useState<WizardState>({
    currentStep: 'enter-details',
    name: null,
    description: null,
    didMethod: '',
    oobLink: null,
    secret: null,
    gateway: null,
    mediatorAccess: null,
  });

  const { support: didMethodSupport, loading: didMethodLoading } = useDidMethodSupport();
  // `wizardState.didMethod` is the user's own pick. The method the connection uses is
  // derived from the current link only: once its mediator's host is known, a picked
  // did:web or did:webvh it can't work with becomes Peer, and the pick itself is kept.
  const linkMediatorIsLocal = wizardState.oobLink
    ? isLocalMediatorUrl(decodeUrlInput(wizardState.oobLink))
    : undefined;
  const didMethodForLink = (mediatorIsLocal: boolean | undefined) =>
    effectiveDidMethod(wizardState.didMethod, didMethodSupport, mediatorIsLocal, didMethodLoading);
  const didMethod = didMethodForLink(linkMediatorIsLocal);
  const didMethodNotice = (() => {
    if (!didMethodSupport || !wizardState.oobLink || didMethod === didMethodForLink(undefined)) {
      return '';
    }
    try {
      const mediatorHost = new URL(decodeUrlInput(wizardState.oobLink).trim()).host;
      return hostedInviterMediatorReason(mediatorHost, didMethodSupport.did_host);
    } catch {
      return '';
    }
  })();
  const [error, setError] = useState('');
  const [pausing, setPausing] = useState(false);
  const [refusal, setRefusal] = useState<MediatorAccessRefusal | null>(null);
  // Whether the running continue is the wizard's own first try: a refusal of that try
  // only shows the Mediator Access step, without a "still refuses" alert.
  const autoTrying = useRef(false);
  const [resumeUnavailable, setResumeUnavailable] = useState('');
  const [accessStepShown, setAccessStepShown] = useState(false);

  // Only the load for the current `?resume=` id may change the wizard: switching ids
  // clears the previous record, and a slower answer for the previous id is dropped.
  useEffect(() => {
    if (!resumeId) return;
    let current = true;
    setResumeUnavailable('');
    setRefusal(null);
    setError('');
    autoTrying.current = false;
    setWizardState(prev => ({ ...prev, gateway: null, mediatorAccess: null }));
    const resume = async () => {
      try {
        setPausing(true);
        const id = encodeURIComponent(resumeId);
        const [gateway, access] = await Promise.all([
          apiClient.get(`/gateways/${id}`),
          apiClient.get<MediatorAccess>(`/gateways/${id}/mediator-access`),
        ]);
        if (!current) return;
        if (mediatorAccessExpired(access.data)) {
          setResumeUnavailable(
            `Its invitation expired on ${formatDateTime(access.data.expires_at, true)}. Delete this gateway on Connections and ask the inviting gateway for a new invitation.`
          );
          return;
        }
        setWizardState(prev => ({
          ...prev,
          name: gateway.data.name,
          description: gateway.data.description,
          gateway: gateway.data,
          mediatorAccess: access.data,
          currentStep: 'mediator-access',
        }));
      } catch (err: any) {
        if (current) setResumeUnavailable(err.message || 'Failed to load the gateway.');
      } finally {
        if (current) setPausing(false);
      }
    };
    resume();
    return () => {
      current = false;
    };
  }, [resumeId]);

  // Mediator Access is listed only once the mediator has refused the DIDs, so a
  // mediator that admits them looks like a wizard with no pause.
  useEffect(() => {
    if (wizardState.currentStep === 'mediator-access') setAccessStepShown(true);
  }, [wizardState.currentStep]);

  const steps: { key: WizardStep; label: string }[] = [
    { key: 'enter-details', label: 'Enter Details' },
    { key: 'enter-link', label: 'Enter Connection Point Link' },
    ...(accessStepShown || wizardState.currentStep === 'mediator-access'
      ? [{ key: 'mediator-access' as WizardStep, label: 'Mediator Access' }]
      : []),
    { key: 'connect', label: 'Connect' },
    { key: 'complete', label: 'Complete' },
  ];

  const currentStepIndex = steps.findIndex(s => s.key === wizardState.currentStep);

  const goToStep = (step: WizardStep) => {
    setWizardState(prev => ({ ...prev, currentStep: step }));
  };

  const nextStep = () => {
    const nextIndex = currentStepIndex + 1;
    if (nextIndex < steps.length) {
      goToStep(steps[nextIndex].key);
    }
  };

  const prevStep = () => {
    const prevIndex = currentStepIndex - 1;
    if (prevIndex >= 0) {
      goToStep(steps[prevIndex].key);
    }
  };

  const handleDetailsEntered = (name: string, description: string, didMethod: string) => {
    setWizardState(prev => ({ ...prev, name, description, didMethod }));
    nextStep();
  };

  // Accepts the link up to the pause: the gateway mints its DIDs and waits for the
  // mediator, then Connect tries them once before asking the user for anything.
  const handleOOBLinkEntered = async (link: string, secret: string) => {
    // The submitted link is authoritative: derive its method here, not from the typed state.
    const linkDidMethod = didMethodForLink(isLocalMediatorUrl(link));
    setWizardState(prev => ({ ...prev, oobLink: link, secret }));
    try {
      setPausing(true);
      setError('');
      const response = await apiClient.post('/gateways/connect-via-oob', {
        oob_url: link,
        secret,
        name: wizardState.name,
        description: wizardState.description,
        did_method: linkDidMethod || 'web',
        await_mediator_access: true,
      });
      const access: MediatorAccess | undefined = response.data.mediator_access;
      autoTrying.current = Boolean(access);
      setWizardState(prev => ({
        ...prev,
        gateway: response.data.gateway,
        mediatorAccess: access ?? null,
        currentStep: access ? 'connect' : 'complete',
      }));
    } catch (err: any) {
      setError(err.message || 'Failed to accept the connection point link.');
    } finally {
      setPausing(false);
    }
  };

  const handleMediatorAccessConfirmed = () => {
    autoTrying.current = false;
    setRefusal(null);
    goToStep('connect');
  };

  const handleRefused = (refused: MediatorAccessRefusal) => {
    setRefusal(autoTrying.current ? null : refused);
    autoTrying.current = false;
    goToStep('mediator-access');
  };

  const handleConnected = (gateway: any) => {
    setWizardState(prev => ({ ...prev, gateway }));
    nextStep();
  };

  const handleFinish = () => {
    navigate('/connections?tab=gateways');
  };

  const handleViewGateway = () => {
    if (wizardState.gateway?.id) {
      navigate(`/gateways/${wizardState.gateway.id}`);
    }
  };

  const handleCancel = () => {
    navigate('/connections?tab=gateways');
  };

  // Render current step
  const renderStep = () => {
    if (resumeUnavailable) {
      return <ResumeUnavailableCard message={resumeUnavailable} onBack={handleCancel} />;
    }
    if (pausing) {
      return (
        <div className="card shadow">
          <div className="card-body text-center py-5">
            <div className="spinner-border text-primary mb-3" role="status">
              <span className="visually-hidden"></span>
            </div>
            <p className="text-muted">
              {resumeId ? 'Loading the gateway...' : 'Preparing the connection...'}
            </p>
          </div>
        </div>
      );
    }

    switch (wizardState.currentStep) {
      case 'enter-details':
        return (
          <EnterDetailsStep
            onNext={handleDetailsEntered}
            onCancel={handleCancel}
            initialName={wizardState.name || ''}
            initialDescription={wizardState.description || ''}
            initialDidMethod={wizardState.didMethod}
            linkMediatorIsLocal={linkMediatorIsLocal}
            didMethodSupport={didMethodSupport}
            didMethodLoading={didMethodLoading}
          />
        );
      case 'enter-link':
        return (
          <EnterOOBLinkStep
            onNext={handleOOBLinkEntered}
            onBack={prevStep}
            onCancel={handleCancel}
            initialLink={wizardState.oobLink || ''}
            initialSecret={wizardState.secret || ''}
            onLinkChange={link => setWizardState(prev => ({ ...prev, oobLink: link }))}
            didMethodNotice={didMethodNotice}
          />
        );
      case 'mediator-access':
        return wizardState.mediatorAccess ? (
          <MediatorAccessStep
            dids={labelledDids(wizardState.mediatorAccess, ADD_GATEWAY_DID_LABELS)}
            mediatorName={wizardState.mediatorAccess.mediator_name}
            refusal={refusal}
            continuing={false}
            onContinue={handleMediatorAccessConfirmed}
            onLater={handleCancel}
          />
        ) : null;
      case 'connect':
        return (
          <ConnectStep
            gatewayId={wizardState.gateway?.id}
            oobLink={wizardState.oobLink || ''}
            onRefused={handleRefused}
            onConnected={handleConnected}
            onBack={accessStepShown ? () => goToStep('mediator-access') : undefined}
            onCancel={handleCancel}
          />
        );
      case 'complete':
        return (
          <CompleteStep
            gateway={wizardState.gateway}
            onFinish={handleFinish}
            onViewGateway={handleViewGateway}
          />
        );
      default:
        return null;
    }
  };

  return (
    <div className="container-fluid" data-testid="page-gateway-connect">
      <div className="mb-3">
        <button className="btn btn-sm btn-secondary" onClick={handleCancel}>
          <i className="fas fa-arrow-left"></i>
        </button>
      </div>
      {/* Page Header */}
      <div className="d-sm-flex align-items-center justify-content-between mb-4">
        <h1 className="h3 mb-0 text-gray-800">
          <i className="fas fa-network-wired me-2"></i>
          Connect to Agent Stream via Connection Point
        </h1>
      </div>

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

      {/* Progress Bar */}
      <div className="card shadow mb-4">
        <div className="card-body">
          <div className="wizard-progress">
            <div className="wizard-steps">
              {steps.map((step, index) => (
                <div
                  key={step.key}
                  className={`wizard-step ${
                    index === currentStepIndex
                      ? 'active'
                      : index < currentStepIndex
                        ? 'completed'
                        : ''
                  }`}
                >
                  <div className="wizard-step-circle">
                    {index < currentStepIndex ? (
                      <i className="fas fa-check  me-1"></i>
                    ) : (
                      <span>{index + 1}</span>
                    )}
                  </div>
                  <div className="wizard-step-label">{step.label}</div>
                  {index < steps.length - 1 && <div className="wizard-step-line"></div>}
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Step Content */}
      <div className="wizard-content">{renderStep()}</div>
      <br />
    </div>
  );
};

export default AddGatewayViaOOBWizardPage;

import React, { useEffect, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { apiClient } from '../api';
import './OnboardWizard.css';

// Import step components
import EnterDidStep from '../components/mediator/EnterDidStep';
import ResolveStep from '../components/mediator/ResolveStep';
import ConfirmStep from '../components/mediator/ConfirmStep';
import CompleteStep from '../components/mediator/CompleteStep';
import MediatorAccessStep, { MediatorAccessRefusal } from '../components/shared/MediatorAccessStep';
import ResumeUnavailableCard from '../components/shared/ResumeUnavailableCard';
import { AppButton } from '../components/shared/AppButton';
import {
  MEDIATOR_DID_LABELS,
  checkMediatorAccess,
  labelledDids,
  mediatorOwnAccess,
} from '../utils/mediatorAccess';

// Define wizard steps
type WizardStep = 'enter-did' | 'resolve' | 'configure' | 'mediator-access' | 'complete';

interface WizardState {
  currentStep: WizardStep;
  did: string | null;
  didDocument: any;
  mediator: any;
}

const AddMediatorWizardPage: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const resumeId = searchParams.get('resume');

  const [wizardState, setWizardState] = useState<WizardState>({
    currentStep: 'enter-did',
    did: null,
    didDocument: null,
    mediator: null,
  });

  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [checking, setChecking] = useState(false);
  const [refusal, setRefusal] = useState<MediatorAccessRefusal | null>(null);
  const [checkError, setCheckError] = useState('');
  const [firstTryError, setFirstTryError] = useState('');
  const [retrying, setRetrying] = useState(false);
  const [resumeUnavailable, setResumeUnavailable] = useState('');
  const [accessStepShown, setAccessStepShown] = useState(false);
  // Changes whenever the mediator on screen does (another `?resume=` id, or leaving the
  // page), so an answer that arrives for an earlier mediator changes nothing.
  const generation = useRef(0);
  useEffect(
    () => () => {
      generation.current += 1;
    },
    []
  );

  // The Mediator Access step is listed only once the mediator has refused this Agent
  // Stream's DID, so a mediator that admits it looks like a wizard with no pause.
  useEffect(() => {
    if (wizardState.currentStep === 'mediator-access') setAccessStepShown(true);
  }, [wizardState.currentStep]);

  const steps: { key: WizardStep; label: string }[] = [
    { key: 'enter-did', label: 'Enter DID' },
    { key: 'resolve', label: 'Resolve' },
    { key: 'configure', label: 'Configure' },
    ...(accessStepShown || wizardState.currentStep === 'mediator-access'
      ? [{ key: 'mediator-access' as WizardStep, label: 'Mediator Access' }]
      : []),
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

  const handleDidEntered = (did: string) => {
    setWizardState(prev => ({ ...prev, did }));
    nextStep();
  };

  const handleDidResolved = (didDocument: any) => {
    setWizardState(prev => ({ ...prev, didDocument }));
    nextStep();
  };

  /**
   * Checks the saved mediator with its own DID. `auto` is the wizard's own first try,
   * made behind the usual spinner: a mediator that admits the DID goes straight to
   * Complete, and only a refusal shows the Mediator Access step, without a "still
   * refuses" alert. Any other failure of the first try offers to try again.
   */
  const tryCheck = async (mediator: any, auto: boolean) => {
    const current = generation.current;
    if (!auto) setChecking(true);
    setRefusal(null);
    setCheckError('');
    setFirstTryError('');
    const result = await checkMediatorAccess(mediator.id);
    if (current !== generation.current) return;
    setChecking(false);
    if (result.state === 'admitted') {
      setWizardState(prev => ({
        ...prev,
        mediator: { ...mediator, awaiting_mediator_access: false },
        currentStep: 'complete',
      }));
    } else if (result.state === 'waiting') {
      if (!auto) {
        setRefusal({ did: result.did, label: MEDIATOR_DID_LABELS.mediator });
      }
      setWizardState(prev => ({
        ...prev,
        mediator: { ...mediator, awaiting_mediator_access: true },
        currentStep: 'mediator-access',
      }));
    } else if (auto) {
      setFirstTryError(result.message);
    } else {
      setCheckError(result.message);
    }
  };

  // Only the load for the current `?resume=` id may change the wizard.
  useEffect(() => {
    if (!resumeId) return;
    let live = true;
    generation.current += 1;
    setResumeUnavailable('');
    setChecking(false);
    setRefusal(null);
    setCheckError('');
    setFirstTryError('');
    const resume = async () => {
      try {
        setSaving(true);
        const response = await apiClient.get(`/mediators/${encodeURIComponent(resumeId)}`);
        if (!live) return;
        if (!response.data.awaiting_mediator_access || !response.data.our_did) {
          setResumeUnavailable(
            'This mediator is not waiting for access any more. Go back to Connections to see its state.'
          );
          return;
        }
        setWizardState(prev => ({
          ...prev,
          mediator: response.data,
          currentStep: 'mediator-access',
        }));
      } catch (err: any) {
        if (live) setResumeUnavailable(err.message || 'Failed to load the mediator.');
      } finally {
        if (live) setSaving(false);
      }
    };
    resume();
    return () => {
      live = false;
      generation.current += 1;
    };
  }, [resumeId]);

  const handleConfigure = async (name: string, description: string) => {
    try {
      setSaving(true);
      setError('');

      // Create the mediator via the API, including the resolved DID document
      const response = await apiClient.post('/mediators', {
        name,
        description,
        did: wizardState.did,
        did_document: wizardState.didDocument,
      });

      setWizardState(prev => ({ ...prev, mediator: response.data }));
      await tryCheck(response.data, true);
    } catch (err: any) {
      console.error('Failed to create mediator:', err);
      setError(err.message || 'Failed to create mediator. Please try again.');
    } finally {
      setSaving(false);
    }
  };

  const handleRetryFirstTry = async () => {
    setRetrying(true);
    try {
      await tryCheck(wizardState.mediator, true);
    } finally {
      setRetrying(false);
    }
  };

  const handleFinish = () => {
    navigate('/connections?tab=mediators');
  };

  const handleCancel = () => {
    navigate('/connections?tab=mediators');
  };

  const handleViewMediator = () => {
    if (wizardState.mediator?.id) {
      navigate(`/mediators/${wizardState.mediator.id}`);
    }
  };

  // Render current step
  const renderStep = () => {
    if (resumeUnavailable) {
      return <ResumeUnavailableCard message={resumeUnavailable} onBack={handleCancel} />;
    }
    if (saving) {
      return (
        <div className="card shadow">
          <div className="card-body text-center py-5">
            <div className="spinner-border text-primary mb-3" role="status">
              <span className="visually-hidden"></span>
            </div>
            <p className="text-muted">
              {resumeId ? 'Loading the mediator...' : 'Creating mediator...'}
            </p>
          </div>
        </div>
      );
    }

    if (firstTryError && wizardState.currentStep === 'configure') {
      return (
        <div className="card shadow" data-testid="wizard-step-first-try-failed">
          <div className="card-header py-3">
            <h6 className="m-0 font-weight-bold text-primary">
              <i className="fas fa-plug me-2" aria-hidden="true"></i>
              Mediator Saved, Not Checked Yet
            </h6>
          </div>
          <div className="card-body">
            <div className="alert alert-danger" role="alert" data-testid="first-try-error">
              {firstTryError}
            </div>
            <p className="mb-0">
              The mediator is saved. Select <strong>Try Again</strong>, or select{' '}
              <strong>Continue Later</strong> and check it from Connections.
            </p>
            <div className="d-flex justify-content-end gap-2 mt-4">
              <AppButton
                type="button"
                variant="secondary"
                size="md"
                onClick={handleCancel}
                iconStart={<i className="fas fa-clock" aria-hidden="true"></i>}
                data-testid="first-try-later-button"
              >
                Continue Later
              </AppButton>
              <AppButton
                type="button"
                variant="primary"
                size="md"
                onClick={handleRetryFirstTry}
                loading={retrying}
                iconStart={<i className="fas fa-redo" aria-hidden="true"></i>}
                data-testid="first-try-retry-button"
              >
                Try Again
              </AppButton>
            </div>
          </div>
        </div>
      );
    }

    switch (wizardState.currentStep) {
      case 'enter-did':
        return <EnterDidStep onNext={handleDidEntered} onCancel={handleCancel} />;
      case 'resolve':
        return (
          <ResolveStep
            did={wizardState.did!}
            onResolved={handleDidResolved}
            onBack={prevStep}
            onCancel={handleCancel}
          />
        );
      case 'configure':
        return (
          <ConfirmStep
            did={wizardState.did!}
            didDocument={wizardState.didDocument}
            onConfirm={handleConfigure}
            onBack={prevStep}
            onCancel={handleCancel}
          />
        );
      case 'mediator-access': {
        const access = mediatorOwnAccess(wizardState.mediator);
        return (
          <MediatorAccessStep
            dids={labelledDids(access, MEDIATOR_DID_LABELS)}
            mediatorName={access.mediator_name}
            refusal={refusal}
            error={checkError}
            continuing={checking}
            onContinue={() => tryCheck(wizardState.mediator, false)}
            onLater={handleCancel}
          />
        );
      }
      case 'complete':
        return (
          <CompleteStep
            mediator={wizardState.mediator}
            onFinish={handleFinish}
            onViewMediator={handleViewMediator}
          />
        );
      default:
        return null;
    }
  };

  return (
    <div className="container-fluid">
      {/* Page Header */}
      <div className="d-sm-flex align-items-center justify-content-between mb-4">
        <h1 className="h3 mb-0 text-gray-800">
          <i className="fas fa-exchange-alt me-2"></i>
          Add Mediator Wizard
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
                      <i className="fas fa-check"></i>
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

export default AddMediatorWizardPage;

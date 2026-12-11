import React, { useEffect, useRef, useState } from 'react';
import { useNavigate, useSearchParams } from 'react-router-dom';
import { apiClient } from '../api';
import './OnboardWizard.css';

// Import step components
import SelectMediatorStep, {
  MediatorOption,
} from '../components/gateway-create-connection-point/SelectMediatorStep';
import EnterDetailsStep from '../components/gateway-create-connection-point/EnterDetailsStep';
import {
  integrationIntegration,
  IntegrationsStep,
} from '../components/connection-points/IntegrationsStep';
import CompleteStep from '../components/gateway-create-connection-point/CompleteStep';
import { getRuntimeVariablesForCategories } from '../utils/runtimeVariables';
import { useIntegrationsAccess } from '../hooks/useIntegrationsAccess';
import IntegrationsAdminOnlyNotice from '../components/integrations/IntegrationsAdminOnlyNotice';
import MediatorAccessStep, { MediatorAccessRefusal } from '../components/shared/MediatorAccessStep';
import ResumeUnavailableCard from '../components/shared/ResumeUnavailableCard';
import { AppButton } from '../components/shared/AppButton';
import { formatDateTime } from '../utils/stringUtils';
import {
  CONNECTION_POINT_DID_LABELS,
  MediatorAccess,
  labelledDids,
  mediatorAccessExpired,
  mediatorAccessRefusal,
} from '../utils/mediatorAccess';
import { useDidMethodSupport } from '../utils/didMethods';

// Define wizard steps
type WizardStep =
  | 'select-mediator'
  | 'enter-details'
  | 'integrations'
  | 'mediator-access'
  | 'complete';

interface WizardState {
  currentStep: WizardStep;
  mediatorId: string | null;
  gatewayId: string | null;
  name: string;
  description: string;
  secret: string;
  expirySeconds?: number;
  /** Empty until the details are entered, so the details step offers the default. */
  didMethod: string;
  mediatorEndpointIsLocal: boolean;
  mediatorEndpointIsLoopback: boolean;
  integrations: integrationIntegration[];
  connectionPoint: any;
  mediatorAccess: MediatorAccess | null;
}

const CreateGatewayConnectionPointWizardPage: React.FC = () => {
  const navigate = useNavigate();
  const [searchParams] = useSearchParams();
  const resumeId = searchParams.get('resume');

  const [wizardState, setWizardState] = useState<WizardState>({
    currentStep: 'select-mediator',
    mediatorId: null,
    gatewayId: null,
    name: '',
    description: '',
    secret: '',
    didMethod: '',
    mediatorEndpointIsLocal: false,
    mediatorEndpointIsLoopback: false,
    integrations: [] as any[],
    connectionPoint: null,
    mediatorAccess: null,
  });

  const { support: didMethodSupport, loading: didMethodLoading } = useDidMethodSupport();
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState('');
  const [continuing, setContinuing] = useState(false);
  const [refusal, setRefusal] = useState<MediatorAccessRefusal | null>(null);
  const [continueError, setContinueError] = useState('');
  const [firstTryError, setFirstTryError] = useState('');
  const [retrying, setRetrying] = useState(false);
  const [resumeUnavailable, setResumeUnavailable] = useState('');
  const [accessStepShown, setAccessStepShown] = useState(false);
  const autoTried = useRef<string | null>(null);
  // Changes whenever the pairing on screen does (another `?resume=` id, or leaving the
  // page), so an answer that arrives for an earlier pairing changes nothing.
  const pairing = useRef(0);
  useEffect(
    () => () => {
      pairing.current += 1;
    },
    []
  );
  const integrationsAccess = useIntegrationsAccess();
  const [integrations, setIntegrations] = useState<any[]>([]);
  const [integrationValidationErrors, setIntegrationValidationErrors] = useState(false);
  const [runtimeVariables, setRuntimeVariables] = useState<
    Record<string, { label: string; example: string; description?: string }>
  >({});

  // Fetch integrations and runtime variables for integrations step
  useEffect(() => {
    const fetchIntegrations = async () => {
      try {
        const response = await apiClient.get('/integrations');
        setIntegrations(response.data || []);
      } catch (err) {
        console.error('Failed to fetch integrations:', err);
      }
    };

    const fetchRuntimeVars = async () => {
      try {
        const vars = await getRuntimeVariablesForCategories(['general', 'connection_point']);
        setRuntimeVariables(vars);
      } catch (err) {
        console.error('Failed to fetch runtime variables:', err);
      }
    };

    if (integrationsAccess !== 'allowed') return;
    fetchIntegrations();
    fetchRuntimeVars();
  }, [integrationsAccess]);

  /**
   * Continues a paused connection point. `auto` is the wizard's own first try, made
   * behind the usual spinner: a mediator that admits the DIDs goes straight to
   * Complete, and only a refusal shows the Mediator Access step, without a "still
   * refuses" alert. Any other failure of the first try offers to try again.
   */
  const tryContinue = async (connectionPointId: string, auto: boolean) => {
    const generation = pairing.current;
    try {
      if (!auto) setContinuing(true);
      setRefusal(null);
      setContinueError('');
      setFirstTryError('');
      const response = await apiClient.post(
        `/connection-points/${encodeURIComponent(connectionPointId)}/continue`,
        {}
      );
      if (generation !== pairing.current) return;
      setWizardState(prev => ({
        ...prev,
        connectionPoint: response.data.connection_point,
        mediatorAccess: null,
        currentStep: 'complete',
      }));
    } catch (err: any) {
      if (generation !== pairing.current) return;
      const refused = mediatorAccessRefusal(err, CONNECTION_POINT_DID_LABELS);
      const message = err.message || 'Failed to continue. Please try again.';
      if (refused) {
        if (!auto) setRefusal(refused);
        setWizardState(prev => ({ ...prev, currentStep: 'mediator-access' }));
      } else if (auto) {
        setFirstTryError(message);
      } else {
        setContinueError(message);
      }
    } finally {
      if (generation === pairing.current) setContinuing(false);
    }
  };

  const autoTry = async (connectionPointId: string) => {
    if (autoTried.current === connectionPointId) return;
    autoTried.current = connectionPointId;
    await tryContinue(connectionPointId, true);
  };

  // Only the load for the current `?resume=` id may change the wizard: switching ids
  // clears the previous record, and a slower answer for the previous id is dropped.
  useEffect(() => {
    if (!resumeId) return;
    let current = true;
    pairing.current += 1;
    setResumeUnavailable('');
    setContinuing(false);
    setRefusal(null);
    setContinueError('');
    setFirstTryError('');
    setWizardState(prev => ({ ...prev, connectionPoint: null, mediatorAccess: null }));
    const resume = async () => {
      try {
        setSaving(true);
        const id = encodeURIComponent(resumeId);
        const [connectionPoint, access] = await Promise.all([
          apiClient.get(`/connection-points/${id}`),
          apiClient.get<MediatorAccess>(`/connection-points/${id}/mediator-access`),
        ]);
        if (!current) return;
        if (mediatorAccessExpired(access.data)) {
          setResumeUnavailable(
            `Its invitation expired on ${formatDateTime(access.data.expires_at, true)}. Delete this connection point on Connections and create a new one.`
          );
          return;
        }
        setWizardState(prev => ({
          ...prev,
          mediatorId: connectionPoint.data.mediator_id,
          connectionPoint: connectionPoint.data,
          mediatorAccess: access.data,
          currentStep: 'mediator-access',
        }));
      } catch (err: any) {
        if (current) setResumeUnavailable(err.message || 'Failed to load the connection point.');
      } finally {
        if (current) setSaving(false);
      }
    };
    resume();
    return () => {
      current = false;
      pairing.current += 1;
    };
  }, [resumeId]);

  // Mediator Access is listed only once the mediator has refused the DIDs, so a
  // mediator that admits them looks like a wizard with no pause.
  useEffect(() => {
    if (wizardState.currentStep === 'mediator-access') setAccessStepShown(true);
  }, [wizardState.currentStep]);

  const steps: { key: WizardStep; label: string }[] = [
    { key: 'select-mediator', label: 'Select Mediator' },
    { key: 'enter-details', label: 'Enter Details' },
    { key: 'integrations', label: 'Integrations' },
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

  const handleMediatorSelected = (mediatorId: string, mediator?: MediatorOption) => {
    setWizardState(prev => ({
      ...prev,
      mediatorId,
      mediatorEndpointIsLocal: mediator?.endpoint_is_local === true,
      mediatorEndpointIsLoopback: mediator?.endpoint_is_loopback === true,
    }));
    nextStep();
  };

  const handleDetailsSubmit = (
    gatewayId: string,
    name: string,
    description: string,
    secret: string,
    expirySeconds?: number,
    didMethod?: string
  ) => {
    setWizardState(prev => ({
      ...prev,
      gatewayId,
      name,
      description,
      secret,
      expirySeconds,
      didMethod: didMethod || 'web',
    }));
    nextStep();
  };

  const handleIntegrationsSubmit = () => {
    nextStep();
  };

  const handleCreate = async () => {
    try {
      setSaving(true);
      setError('');

      // Create the connection point via the API
      const payload: any = {
        gateway_id: wizardState.gatewayId,
        mediator_id: wizardState.mediatorId,
        name: wizardState.name,
        description: wizardState.description,
        secret: wizardState.secret,
        expiry_seconds: wizardState.expirySeconds,
        integrations: wizardState.integrations,
        did_method: wizardState.didMethod,
        await_mediator_access: true,
      };

      const response = await apiClient.post('/connection-points', payload);
      const access: MediatorAccess | undefined = response.data.mediator_access;

      setWizardState(prev => ({
        ...prev,
        connectionPoint: response.data.connection_point,
        mediatorAccess: access ?? null,
        currentStep: access ? prev.currentStep : 'complete',
      }));
      if (access) await autoTry(response.data.connection_point.id);
    } catch (err: any) {
      console.error('Failed to create connection point:', err);
      setError(err.message || 'Failed to create connection point. Please try again.');
    } finally {
      setSaving(false);
    }
  };

  const handleContinue = () => tryContinue(wizardState.connectionPoint.id, false);

  const handleRetryFirstTry = async () => {
    setRetrying(true);
    try {
      await tryContinue(wizardState.connectionPoint.id, true);
    } finally {
      setRetrying(false);
    }
  };

  const handleFinish = () => {
    navigate('/connections?tab=gateways');
  };

  const handleCancel = () => {
    navigate('/connections?tab=gateways');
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
              {resumeId ? 'Loading the connection point...' : 'Creating connection point...'}
            </p>
          </div>
        </div>
      );
    }

    if (firstTryError && wizardState.currentStep === 'integrations') {
      return (
        <div className="card shadow" data-testid="wizard-step-first-try-failed">
          <div className="card-header py-3">
            <h6 className="m-0 font-weight-bold text-primary">
              <i className="fas fa-plug me-2" aria-hidden="true"></i>
              Connection Point Saved, Not Connected Yet
            </h6>
          </div>
          <div className="card-body">
            <div className="alert alert-danger" role="alert" data-testid="first-try-error">
              {firstTryError}
            </div>
            <p className="mb-0">
              The connection point is saved. Select <strong>Try Again</strong>, or select{' '}
              <strong>Continue Later</strong> and continue from Connections.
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
      case 'select-mediator':
        return (
          <SelectMediatorStep
            onNext={handleMediatorSelected}
            onCancel={handleCancel}
            initialMediatorId={wizardState.mediatorId}
          />
        );
      case 'enter-details':
        return (
          <EnterDetailsStep
            onCreate={handleDetailsSubmit}
            onBack={prevStep}
            onCancel={handleCancel}
            initialGatewayId={wizardState.gatewayId}
            initialName={wizardState.name}
            initialDescription={wizardState.description}
            initialSecret={wizardState.secret}
            initialExpirySeconds={wizardState.expirySeconds}
            initialDidMethod={wizardState.didMethod}
            didMethodSupport={didMethodSupport}
            didMethodLoading={didMethodLoading}
            mediatorEndpointIsLocal={wizardState.mediatorEndpointIsLocal}
            mediatorEndpointIsLoopback={wizardState.mediatorEndpointIsLoopback}
          />
        );
      case 'integrations':
        return (
          <div className="card shadow">
            <div className="card-body">
              {integrationsAccess === 'denied' ? (
                <IntegrationsAdminOnlyNotice
                  className="alert alert-info"
                  data-testid="integrations-admin-only-notice"
                />
              ) : (
                <IntegrationsStep
                  integrations={wizardState.integrations}
                  onChange={integrations => setWizardState(prev => ({ ...prev, integrations }))}
                  availableIntegrations={integrations}
                  onValidationChange={setIntegrationValidationErrors}
                  runtimeVariables={runtimeVariables}
                  category="connection_point"
                />
              )}
              <div className="mt-4 d-flex justify-content-between">
                <button className="btn btn-secondary" onClick={handleCancel}>
                  <i className="fas fa-times me-1"></i>
                  Cancel
                </button>
                <div>
                  <button className="btn btn-secondary me-2" onClick={prevStep}>
                    <i className="fas fa-arrow-left me-1"></i>
                    Back
                  </button>
                  <button
                    className="btn btn-primary"
                    onClick={handleCreate}
                    data-testid="wizard-submit"
                    disabled={integrationValidationErrors}
                    title={
                      integrationValidationErrors
                        ? 'Please fill in all integration variable values'
                        : ''
                    }
                  >
                    Create
                    <i className="fas fa-arrow-right ms-1"></i>
                  </button>
                </div>
              </div>
            </div>
          </div>
        );
      case 'mediator-access':
        return wizardState.mediatorAccess ? (
          <MediatorAccessStep
            dids={labelledDids(wizardState.mediatorAccess, CONNECTION_POINT_DID_LABELS)}
            mediatorName={wizardState.mediatorAccess.mediator_name}
            refusal={refusal}
            error={continueError}
            continuing={continuing}
            onContinue={handleContinue}
            onLater={handleCancel}
          />
        ) : null;
      case 'complete':
        return (
          <CompleteStep connectionPoint={wizardState.connectionPoint} onFinish={handleFinish} />
        );
      default:
        return null;
    }
  };

  return (
    <div className="container-fluid" data-testid="page-gateway-publish">
      {/* Page Header */}
      <div className="d-sm-flex align-items-center justify-content-between mb-4">
        <h1 className="h3 mb-0 text-gray-800">
          <i className="fas fa-share-alt me-2"></i>
          Create Gateway Connection Point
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

export default CreateGatewayConnectionPointWizardPage;

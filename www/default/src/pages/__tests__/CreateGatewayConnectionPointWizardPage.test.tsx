import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import '@testing-library/jest-dom';
import { MemoryRouter } from 'react-router-dom';
import CreateGatewayConnectionPointWizardPage from '../CreateGatewayConnectionPointWizardPage';
import { ApiError, apiClient } from '../../api';

jest.mock('../../api', () => ({
  ...jest.requireActual('../../api'),
  apiClient: { get: jest.fn(), post: jest.fn() },
}));

const mockNavigate = jest.fn();
jest.mock('react-router-dom', () => ({
  ...jest.requireActual('react-router-dom'),
  useNavigate: () => mockNavigate,
}));

jest.mock('../../utils/runtimeVariables', () => ({
  getRuntimeVariablesForCategories: jest.fn().mockResolvedValue({}),
}));

jest.mock('../../components/gateway-create-connection-point/SelectMediatorStep', () => ({
  __esModule: true,
  default: ({ onNext }: { onNext: (mediatorId: string) => void }) => (
    <button type="button" onClick={() => onNext('med-1')}>
      Pick mediator
    </button>
  ),
}));

jest.mock('../../components/gateway-create-connection-point/EnterDetailsStep', () => ({
  __esModule: true,
  default: ({ onCreate }: { onCreate: (gatewayId: string, name: string) => void }) => (
    <button type="button" onClick={() => onCreate('gw-1', 'CP')}>
      Enter details
    </button>
  ),
}));

let mockPermissions: Record<string, boolean> = {};
jest.mock('../../context/PermissionsContext', () => ({
  usePermissions: () => ({
    hasPermission: (feature: string) => mockPermissions[feature] === true,
    loading: false,
  }),
}));

const mockGet = apiClient.get as jest.Mock;
const mockPost = apiClient.post as jest.Mock;

const renderWizard = (entry = '/') =>
  render(
    <MemoryRouter initialEntries={[entry]}>
      <CreateGatewayConnectionPointWizardPage />
    </MemoryRouter>
  );

const goToIntegrationsStep = () => {
  renderWizard();
  fireEvent.click(screen.getByText('Pick mediator'));
  fireEvent.click(screen.getByText('Enter details'));
};

describe('CreateGatewayConnectionPointWizardPage integrations access', () => {
  beforeEach(() => {
    mockPermissions = {};
    mockGet.mockReset();
    mockGet.mockResolvedValue({
      data: [{ id: 'int-1', name: 'Alerts', type: 'slack', category: 'connection_point' }],
    });
  });

  it('shows the administrators notice on the Integrations step without integrations.view', () => {
    goToIntegrationsStep();

    expect(screen.getByTestId('integrations-admin-only-notice')).toHaveTextContent(
      'Integrations are managed by administrators.'
    );
    expect(mockGet).not.toHaveBeenCalledWith('/integrations');
    expect(screen.getByRole('button', { name: /Create/ })).toBeEnabled();
  });

  it('reads integrations and offers the picker with integrations.view', async () => {
    mockPermissions = { 'integrations.view': true };
    goToIntegrationsStep();

    await waitFor(() => expect(mockGet).toHaveBeenCalledWith('/integrations'));
    expect(screen.queryByTestId('integrations-admin-only-notice')).toBeNull();
  });
});

const CP_DID = 'did:peer:2.test-connection-point';
const PERMANENT_DID = 'did:peer:2.test-permanent';

const access = {
  mediator_did: 'did:web:mediator.example',
  mediator_name: 'Test Mediator',
  dids: [
    { role: 'connection_point', did: CP_DID, mediator_did: 'did:web:mediator.example' },
    { role: 'permanent', did: PERMANENT_DID, mediator_did: 'did:web:mediator.example' },
  ],
  expires_at: '2999-12-11T10:00:00Z',
};

const pausedPoint = {
  id: 'cp-1',
  name: 'CP',
  mediator_id: 'med-1',
  awaiting_mediator_access: true,
};

const openPoint = { ...pausedPoint, awaiting_mediator_access: false, secret: 'test-secret' };

const refusal = (did: string, role = 'permanent') =>
  new ApiError(
    'The mediator still refuses this DID. Ask its administrator to add it, then continue. (409)',
    409,
    JSON.stringify({ code: 'mediator_access_refused', role, did, mediator_did: 'x' })
  );

const clickCreate = () => fireEvent.click(screen.getByRole('button', { name: /Create/ }));

describe('CreateGatewayConnectionPointWizardPage mediator access', () => {
  beforeEach(() => {
    mockPermissions = {};
    mockGet.mockReset();
    mockPost.mockReset();
    mockNavigate.mockReset();
    mockGet.mockResolvedValue({ data: [] });
  });

  it('creates the connection point paused and goes straight to Complete when the mediator admits it', async () => {
    mockPost.mockImplementation(async (path: string) =>
      path === '/connection-points'
        ? { data: { connection_point: pausedPoint, mediator_access: access } }
        : { data: { connection_point: openPoint } }
    );
    goToIntegrationsStep();

    clickCreate();

    await screen.findByText('Connection Point Created Successfully!');
    expect(mockPost).toHaveBeenNthCalledWith(
      1,
      '/connection-points',
      expect.objectContaining({ await_mediator_access: true, did_method: 'web' })
    );
    expect(mockPost).toHaveBeenNthCalledWith(2, '/connection-points/cp-1/continue', {});
    expect(screen.queryByTestId('wizard-step-mediator-access')).toBeNull();
    expect(screen.queryByText('Mediator Access')).toBeNull();
  });

  it('shows the step, without a refusal message, when the first try is refused', async () => {
    mockPost.mockImplementation(async (path: string) => {
      if (path === '/connection-points') {
        return { data: { connection_point: pausedPoint, mediator_access: access } };
      }
      throw refusal(PERMANENT_DID);
    });
    goToIntegrationsStep();

    clickCreate();

    await screen.findByTestId('wizard-step-mediator-access');
    expect(screen.getByText('Mediator Access')).toBeInTheDocument();
    expect(screen.getByTestId('mediator-access-did-connection_point')).toHaveTextContent(
      'Connection Point DID'
    );
    expect(screen.getByTestId('mediator-access-did-permanent')).toHaveTextContent(
      'Permanent DID for the paired gateway'
    );
    expect(screen.queryByTestId('mediator-access-refused')).toBeNull();
    expect(mockPost).toHaveBeenCalledTimes(2);
  });

  it('names the refused DID when Test Connection is refused, then completes once admitted', async () => {
    let admitted = false;
    mockPost.mockImplementation(async (path: string) => {
      if (path === '/connection-points') {
        return { data: { connection_point: pausedPoint, mediator_access: access } };
      }
      if (admitted) return { data: { connection_point: openPoint } };
      throw refusal(PERMANENT_DID);
    });
    goToIntegrationsStep();
    clickCreate();
    await screen.findByTestId('wizard-step-mediator-access');

    fireEvent.click(screen.getByTestId('mediator-access-continue-button'));

    expect(await screen.findByTestId('mediator-access-refused')).toHaveTextContent(
      'DIDComm Mediator Test Mediator still refuses the Permanent DID for the paired gateway'
    );

    admitted = true;
    fireEvent.click(screen.getByTestId('mediator-access-continue-button'));

    await screen.findByText('Connection Point Created Successfully!');
    expect(screen.queryByTestId('wizard-step-mediator-access')).toBeNull();
  });

  it('offers Try Again, and Continue Later, after another failure of the first try', async () => {
    let fail = true;
    mockPost.mockImplementation(async (path: string) => {
      if (path === '/connection-points') {
        return { data: { connection_point: pausedPoint, mediator_access: access } };
      }
      if (fail)
        throw new ApiError('Could not check whether the mediator admits the DID (502)', 502);
      return { data: { connection_point: openPoint } };
    });
    goToIntegrationsStep();
    clickCreate();

    const card = await screen.findByTestId('wizard-step-first-try-failed');
    expect(card).toHaveTextContent('Connection Point Saved, Not Connected Yet');
    expect(screen.getByTestId('first-try-error')).toHaveTextContent(
      'Could not check whether the mediator admits the DID (502)'
    );
    expect(card).toHaveTextContent(
      'The connection point is saved. Select Try Again, or select Continue Later and continue from Connections.'
    );
    expect(screen.queryByTestId('wizard-step-mediator-access')).toBeNull();

    fireEvent.click(screen.getByTestId('first-try-later-button'));
    expect(mockNavigate).toHaveBeenCalledWith('/connections?tab=gateways');

    fail = false;
    fireEvent.click(screen.getByTestId('first-try-retry-button'));

    await screen.findByText('Connection Point Created Successfully!');
    expect(mockPost).toHaveBeenCalledTimes(3);
  });

  it('goes to Complete when the API did not pause the connection point', async () => {
    mockPost.mockResolvedValue({ data: { connection_point: openPoint } });
    goToIntegrationsStep();

    clickCreate();

    await screen.findByText('Connection Point Created Successfully!');
    expect(mockPost).toHaveBeenCalledTimes(1);
  });

  it('shows an error when creating fails, and stays on the step', async () => {
    mockPost.mockRejectedValue(
      new ApiError("This gateway's DIDs are on localhost:8183 (400)", 400)
    );
    goToIntegrationsStep();

    clickCreate();

    expect(await screen.findByRole('alert')).toHaveTextContent(
      "This gateway's DIDs are on localhost:8183 (400)"
    );
    expect(screen.queryByTestId('wizard-step-first-try-failed')).toBeNull();
  });

  it('opens a resumed connection point on the step with the same DIDs, without calling Continue', async () => {
    mockGet.mockImplementation(async (path: string) =>
      path === '/connection-points/cp-1/mediator-access'
        ? { data: access }
        : path === '/connection-points/cp-1'
          ? { data: pausedPoint }
          : { data: [] }
    );
    renderWizard('/?resume=cp-1');

    await screen.findByTestId('wizard-step-mediator-access');
    expect(screen.getByTestId('mediator-access-did-connection_point')).toHaveTextContent(
      'did:peer:2.test-connection-point'
    );
    expect(screen.getByTestId('mediator-access-did-permanent')).toHaveTextContent(
      'did:peer:2.test-permanent'
    );
    expect(screen.queryByTestId('mediator-access-refused')).toBeNull();
    expect(mockPost).not.toHaveBeenCalled();

    mockPost.mockResolvedValue({ data: { connection_point: openPoint } });
    fireEvent.click(screen.getByTestId('mediator-access-continue-button'));

    await screen.findByText('Connection Point Created Successfully!');
    expect(mockPost).toHaveBeenCalledWith('/connection-points/cp-1/continue', {});
  });

  it('shows Back to Connections when the resumed connection point has expired', async () => {
    mockGet.mockImplementation(async (path: string) =>
      path.endsWith('/mediator-access')
        ? { data: { ...access, expires_at: '2020-01-02T10:00:00Z' } }
        : { data: pausedPoint }
    );
    renderWizard('/?resume=cp-1');

    const card = await screen.findByTestId('wizard-resume-unavailable');
    expect(card).toHaveTextContent("This Pairing Can't Continue");
    expect(screen.getByTestId('wizard-resume-unavailable-message')).toHaveTextContent(
      /^Its invitation expired on .*2020.*\. Delete this connection point on Connections and create a new one\.$/
    );
    expect(mockPost).not.toHaveBeenCalled();

    fireEvent.click(screen.getByTestId('wizard-resume-back-button'));
    expect(mockNavigate).toHaveBeenCalledWith('/connections?tab=gateways');
  });

  it('shows Back to Connections when the resumed connection point cannot continue', async () => {
    mockGet.mockImplementation(async (path: string) => {
      if (path.endsWith('/mediator-access')) {
        throw new ApiError('Connection point is not waiting for mediator access (404)', 404);
      }
      return { data: openPoint };
    });
    renderWizard('/?resume=cp-1');

    expect(await screen.findByTestId('wizard-resume-unavailable-message')).toHaveTextContent(
      'Connection point is not waiting for mediator access (404)'
    );
    expect(screen.getByRole('button', { name: /Back to Connections/ })).toBeInTheDocument();
    expect(mockPost).not.toHaveBeenCalled();
  });
});
